//! The scheduler: issuing jobs, enforcing time limits, controlling parallelism, judging stop conditions.
//!
//! A worker is a disposable process per job. A few run in parallel, but a device is used by at most one job at a
//! time, managed by an exclusive lease. When a time limit is exceeded: revoke the grant, then stop the worker, then
//! confirm that the device side stopped; ending the worker and stopping the device are separate steps.
//! Re-planning is triggered by events that advance the graph, and only one planner runs at a time.

use crate::config::SandboxMode;
use crate::effect::{DataClass, Effect};
use crate::kernel::{GrantSpec, Kernel};
use crate::models::{sign_claims, Claims};
use crate::store::{job_status, NewEvent};
use crate::util;
use crate::verify;
use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// What a worker is given when a job starts.
#[derive(Debug, Clone)]
pub struct StartInfo {
    pub job_id: String,
    pub role: String,
    pub token: String,
    pub gw_token: String,
    pub model_id: String,
    pub lease_key: Option<String>,
    pub wall_ms: i64,
    pub device_ms: i64,
    pub candidate_id: Option<String>,
}

fn root_of(asset: &str) -> &str {
    asset.split('#').next().unwrap_or(asset)
}

impl Kernel {
    /// Check the grant for a role. Every role identifies itself with the secret string issued by the kernel.
    pub fn auth_role(&self, token: &str, roles: &[&str]) -> Result<crate::kernel::Grant> {
        let g = self.load_grant(token).ok_or_else(|| anyhow!("the grant could not be verified"))?;
        if !roles.contains(&g.role.as_str()) {
            return Err(anyhow!("this operation is not allowed for role {}", g.role));
        }
        if let Some(r) = self.grant_problem(&g) {
            return Err(anyhow!("{}: {}", r.reason, r.detail));
        }
        Ok(g)
    }

    fn gateway_token(&self, run_id: &str, job_id: Option<&str>, role: &str, class: &str, model_id: &str, ttl_ms: i64) -> String {
        sign_claims(
            &self.gw_key,
            &Claims {
                run_id: run_id.to_string(),
                job_id: job_id.map(str::to_string),
                role: role.to_string(),
                data_class: class.to_string(),
                model_id: model_id.to_string(),
                exp_utc_ns: util::utc_ns() + ttl_ms * 1_000_000,
                nonce: util::new_id("n"),
            },
        )
    }

    /// Start a job. Returns None if it cannot start yet (unfinished dependencies, device not free).
    pub fn job_start(&self, job_id: &str) -> Result<Option<StartInfo>> {
        let job = self.store.query_one("SELECT * FROM jobs WHERE job_id = ?1", &[&job_id])?.ok_or_else(|| anyhow!("no such job: {job_id}"))?;
        if job["status"] != job_status::PENDING {
            return Ok(None);
        }
        let run_id = job["run_id"].as_str().unwrap_or("").to_string();
        let block = |why: &str| -> Result<Option<StartInfo>> {
            self.emit(NewEvent::new("kernel", "job.updated", json!({"job_id": job_id, "status": job_status::BLOCKED, "termination_reason": why})).run(Some(&run_id)).job(Some(job_id)))?;
            self.emit(NewEvent::new("kernel", "review.required", json!({"job_id": job_id, "reason": why})).run(Some(&run_id)).job(Some(job_id)))?;
            Ok(None)
        };
        // Wait until the dependencies are done. If a dependency failed, this job is held.
        let deps = self.store.query("SELECT j.status FROM job_edges e JOIN jobs j ON j.job_id = e.dst WHERE e.src = ?1 AND e.type = 'DEPENDS_ON'", &[&job_id])?;
        if deps.iter().any(|d| matches!(d["status"].as_str(), Some(job_status::FAILED) | Some(job_status::BLOCKED))) {
            return block("dependency_failed");
        }
        if deps.iter().any(|d| !matches!(d["status"].as_str(), Some(job_status::DONE) | Some(job_status::EXHAUSTED))) {
            return Ok(None);
        }
        let kind = job["kind"].as_str().unwrap_or("explore");
        let role = if kind == "verify" { "verifier" } else { "worker" };
        let class = DataClass::parse(job["data_class"].as_str().unwrap_or("restricted")).unwrap_or(DataClass::Restricted);
        let candidate_id = job["candidate_id"].as_str().map(str::to_string);
        // A verifier gets a model of a different family from the side that made the finding.
        let exclude = match (&candidate_id, self.cfg.ablation.role_separation) {
            (Some(c), true) => self
                .store
                .query_one("SELECT j.model_id FROM candidates c JOIN jobs j ON j.job_id = c.job_id WHERE c.candidate_id = ?1", &[c])?
                .and_then(|r| r["model_id"].as_str().and_then(|m| self.models.get(m)).map(|m| m.family.clone())),
            _ => None,
        };
        // Only models that may receive the data class are candidates. local_only goes to local models only.
        let Some(model) = self.models.pick(role, job_id, class, exclude.as_deref()) else {
            return block(&format!("no_model_available(role={role}, data_class={}, exclude_family={})", class.as_str(), exclude.as_deref().unwrap_or("-")));
        };
        let model_id = model.id.clone();
        let uses_device = job["uses_device"] == 1;
        let asset = job["primary_asset_id"].as_str().unwrap_or("").to_string();
        let lease_key = if uses_device { Some(root_of(&asset).to_string()) } else { None };
        if let Some(key) = &lease_key {
            // Jobs that use a device are serialized. If it is not free, try again on a later tick.
            if !self.lease_acquire(key, job_id, "explore", Some(&run_id))? {
                return Ok(None);
            }
        }
        let wall_ms = job["budget"]["wall_ms"].as_i64().unwrap_or(self.cfg.job_time_ms);
        let device_ms = job["budget"]["device_ms"].as_i64().unwrap_or(0);
        self.emit(NewEvent::new("kernel", "job.updated", json!({"job_id": job_id, "status": job_status::RUNNING, "model_id": model_id})).run(Some(&run_id)).job(Some(job_id)))?;
        let mut assets = vec![root_of(&asset).to_string()];
        for a in job["related_asset_ids"].as_array().into_iter().flatten().filter_map(|v| v.as_str()) {
            if !assets.iter().any(|x| x == root_of(a)) {
                assets.push(root_of(a).to_string());
            }
        }
        let ops: Vec<String> = job["allowed_ops"].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(str::to_string)).collect();
        let (_, token) = self.issue_grant(GrantSpec {
            run_id: Some(run_id.clone()),
            job_id: Some(job_id.to_string()),
            principal: format!("{role}:{job_id}"),
            role: role.to_string(),
            asset_ids: assets,
            allowed_ops: ops,
            arg_constraints: json!({}),
            // A verifier has no tools that touch the target. Reproduction is done by the oracle's executor.
            max_effect: if role == "verifier" { Effect::Offline } else { self.scope.max_effect },
            ttl_ms: wall_ms,
            usage_limit: 500,
            approval_ref: None,
        })?;
        let gw_token = self.gateway_token(&run_id, Some(job_id), role, class.as_str(), &model_id, wall_ms + 60_000);
        Ok(Some(StartInfo { job_id: job_id.to_string(), role: role.to_string(), token, gw_token, model_id, lease_key, wall_ms, device_ms, candidate_id }))
    }

    /// Close a job: revoke its grants, confirm that the device side stopped, and return the lease.
    /// If `failure` is Some, a job that is still running is closed as failed.
    pub fn job_finish(&self, job_id: &str, failure: Option<&str>) -> Result<()> {
        let Some(job) = self.store.query_one("SELECT run_id, status, uses_device, primary_asset_id FROM jobs WHERE job_id = ?1", &[&job_id])? else { return Ok(()) };
        let run_id = job["run_id"].as_str().unwrap_or("").to_string();
        // 1. Revoke the grants. No new operation starts after this.
        self.revoke_job(job_id, failure.unwrap_or("job_finished"))?;
        if job["status"] == job_status::RUNNING {
            let why = failure.unwrap_or("worker_exited_without_report");
            self.emit(NewEvent::new("kernel", "job.updated", json!({"job_id": job_id, "status": job_status::FAILED, "termination_reason": why})).run(Some(&run_id)).job(Some(job_id)))?;
        }
        // 2. Confirm that the devices this job used have stopped. If that cannot be confirmed, quarantine.
        let devices = self.store.query("SELECT DISTINCT device_id FROM calls WHERE job_id = ?1 AND device_id IS NOT NULL", &[&job_id])?;
        for d in devices.iter().filter_map(|d| d["device_id"].as_str()) {
            let stopped = self.devices.get(d).map(|dev| dev.verify_stopped().unwrap_or(false)).unwrap_or(true);
            if !stopped {
                self.stop_device(d, &format!("end of job {job_id}"));
            }
        }
        // 3. Return the lease. The occupancy time is fixed here.
        let leases = self.store.query("SELECT lease_key FROM leases WHERE job_id = ?1", &[&job_id])?;
        for l in leases.iter().filter_map(|l| l["lease_key"].as_str()) {
            self.lease_release(l, Some(&run_id))?;
        }
        self.forget_job(job_id);
        Ok(())
    }

    /// Issue the grant and the pass for the planner. The planner has no tools that touch the target.
    pub fn planner_start(&self, run_id: &str) -> Result<Option<(String, String, String)>> {
        let Some(model) = self.models.pick("planner", run_id, self.scope.default_class, None) else { return Ok(None) };
        let ttl = self.cfg.job_time_ms.min(10 * 60_000);
        let (_, token) = self.issue_grant(GrantSpec {
            run_id: Some(run_id.to_string()),
            job_id: None,
            principal: "planner".into(),
            role: "planner".into(),
            asset_ids: vec![],
            allowed_ops: vec![],
            arg_constraints: json!({}),
            max_effect: Effect::Offline,
            ttl_ms: ttl,
            usage_limit: 1,
            approval_ref: None,
        })?;
        let gw = self.gateway_token(run_id, None, "planner", self.scope.default_class.as_str(), &model.id, ttl + 60_000);
        Ok(Some((token, gw, model.id.clone())))
    }
}

struct Running {
    job_id: Option<String>,
    role: String,
    child: Child,
    unit: Option<String>,
    wall_deadline: Instant,
    occupancy_deadline: Option<Instant>,
    grant_token: String,
}

/// Start a role process. The grant string is passed on standard input, never in arguments or environment variables.
fn launch(k: &Kernel, role: &str, input: &Value, unit_tag: &str, wall_ms: i64) -> Result<(Child, Option<String>)> {
    let exe = {
        let p = k.cfg.bin_dir.join("yati-role");
        if p.is_file() {
            p
        } else {
            // In development, use the one next to this executable.
            std::env::current_exe()?.parent().map(|d| d.join("yati-role")).filter(|p| p.is_file()).ok_or_else(|| anyhow!("yati-role not found"))?
        }
    };
    let (mut cmd, unit) = match k.cfg.sandbox {
        SandboxMode::None => {
            let mut c = Command::new(&exe);
            c.arg(role);
            (c, None)
        }
        SandboxMode::Systemd => {
            // OS-level isolation. A worker cannot see the target network, USB, serial ports or device files.
            // Only the sockets of the kernel and the Gateway reach it.
            let unit = format!("yati-{unit_tag}");
            let sock_dir = k.cfg.kernel_socket().parent().unwrap().to_path_buf();
            let mut c = Command::new("systemd-run");
            c.args(["--quiet", "--collect", "--wait", "--pipe", "--service-type=exec"]);
            c.arg(format!("--unit={unit}"));
            let props = [
                "DynamicUser=yes".to_string(),
                "PrivateNetwork=yes".into(),
                "PrivateDevices=yes".into(),
                "DevicePolicy=closed".into(),
                "ProtectSystem=strict".into(),
                "ProtectHome=tmpfs".into(),
                "PrivateTmp=yes".into(),
                "NoNewPrivileges=yes".into(),
                "RestrictAddressFamilies=AF_UNIX".into(),
                "CapabilityBoundingSet=".into(),
                "AmbientCapabilities=".into(),
                "ProtectKernelTunables=yes".into(),
                "ProtectKernelModules=yes".into(),
                "ProtectKernelLogs=yes".into(),
                "ProtectControlGroups=yes".into(),
                "ProtectClock=yes".into(),
                "ProtectProc=invisible".into(),
                "RestrictNamespaces=yes".into(),
                "RestrictSUIDSGID=yes".into(),
                "LockPersonality=yes".into(),
                "SystemCallFilter=@system-service".into(),
                "SystemCallArchitectures=native".into(),
                "UMask=0077".into(),
                "TasksMax=64".into(),
                format!("MemoryMax={}", k.cfg.sandbox_memory_max),
                format!("RuntimeMaxSec={}", wall_ms / 1000 + 30),
                format!("BindReadOnlyPaths={}", exe.parent().unwrap().display()),
                format!("BindPaths={}", sock_dir.display()),
            ];
            for p in props {
                c.arg("-p").arg(p);
            }
            c.arg(&exe).arg(role);
            (c, Some(unit))
        }
    };
    cmd.env_clear().env("PATH", "/usr/bin:/bin").stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::inherit());
    let mut child = cmd.spawn().with_context(|| format!("cannot start role {role}"))?;
    let mut stdin = child.stdin.take().ok_or_else(|| anyhow!("cannot pass standard input"))?;
    stdin.write_all(format!("{input}\n").as_bytes())?;
    drop(stdin);
    Ok((child, unit))
}

fn kill(r: &mut Running) {
    if let Some(unit) = &r.unit {
        // Stopping a unit that has already ended fails, and that is fine.
        let _ = Command::new("systemctl").args(["kill", "--signal=SIGKILL", &format!("{unit}.service")]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
    let _ = r.child.kill();
    let _ = r.child.wait();
}

pub struct Scheduler {
    k: Arc<Kernel>,
    running: Vec<Running>,
    planner: Option<Running>,
    /// The graph revision the planner last saw.
    planned_revision: i64,
    /// Consecutive planner failures (to stop after repeated failures).
    planner_failures: u32,
    verifying: Vec<(String, std::thread::JoinHandle<()>)>,
    run_id: Option<String>,
}

impl Scheduler {
    pub fn new(k: Arc<Kernel>) -> Scheduler {
        Scheduler { k, running: vec![], planner: None, planned_revision: -1, planner_failures: 0, verifying: vec![], run_id: None }
    }

    fn role_input(&self, role: &str, token: &str, gw: &str, job_id: Option<&str>, candidate_id: Option<&str>) -> Value {
        json!({
            "role": role, "kernel_socket": self.k.cfg.kernel_socket(), "gateway_socket": self.k.cfg.gateway_socket(),
            "token": token, "gateway_token": gw, "job_id": job_id, "candidate_id": candidate_id, "max_turns": self.k.cfg.max_turns,
        })
    }

    fn kill_all(&mut self, why: &str) {
        for mut r in self.running.drain(..) {
            if let Some(job) = &r.job_id {
                let _ = self.k.revoke_job(job, why);
            }
            kill(&mut r);
            if let Some(job) = &r.job_id {
                let _ = self.k.job_finish(job, Some(why));
            }
        }
        if let Some(mut p) = self.planner.take() {
            kill(&mut p);
        }
    }

    /// Close the run and finalize the metrics.
    fn finalize(&mut self, run_id: &str, why: &str) -> Result<()> {
        self.kill_all(&format!("run_stopped: {why}"));
        // Wait for verifications in flight to finish (grants are revoked by run_stop, so no new step starts).
        self.k.run_stop(run_id, why, "scheduler")?;
        for (_, h) in self.verifying.drain(..) {
            let _ = h.join();
        }
        verify::close_unverified(&self.k, run_id, verify::class::RUN_STOPPED)?;
        let m = crate::metrics::compute(&self.k, run_id)?;
        self.k.emit(NewEvent::new("scheduler", "run.metrics", m).run(Some(run_id)))?;
        self.run_id = None;
        self.planned_revision = -1;
        self.planner_failures = 0;
        Ok(())
    }

    /// Stop conditions. Returns the reason if one holds.
    fn stop_reason(&self, run_id: &str, idle: bool) -> Result<Option<String>> {
        let run = self.k.store.query_one("SELECT config_json FROM runs WHERE run_id = ?1", &[&run_id])?.ok_or_else(|| anyhow!("no run"))?;
        let b = self.k.budget_view(run_id)?;
        if let Some(max) = run["config"]["stop"]["max_verified_findings"].as_i64() {
            let n = self.k.store.scalar_i64("SELECT COUNT(*) FROM verdicts WHERE run_id = ?1 AND status = 'VERIFIED'", &[&run_id])?;
            if n >= max {
                return Ok(Some("goal_reached".into()));
            }
        }
        if b["wall"]["remaining_ms"].as_i64().unwrap_or(0) <= 0 {
            return Ok(Some("wall_time_exhausted".into()));
        }
        if b["device"]["used_ms"].as_i64().unwrap_or(0) >= b["device"]["total_ms"].as_i64().unwrap_or(0) {
            return Ok(Some("device_time_exhausted".into()));
        }
        if b["model"]["used_tokens"].as_i64().unwrap_or(0) >= b["model"]["total_tokens"].as_i64().unwrap_or(0) {
            return Ok(Some("model_budget_exhausted".into()));
        }
        if idle {
            // Nothing is running and the planner issued no new job.
            let explore_left = b["device"]["explore"]["remaining_ms"].as_i64().unwrap_or(0);
            return Ok(Some(if explore_left <= 0 { "explore_budget_exhausted" } else { "no_further_work" }.into()));
        }
        Ok(None)
    }

    /// One round of processing. Called whenever an event is written or the time is up.
    pub fn tick(&mut self) -> Result<()> {
        let _ = crate::oracle::ingest(&self.k);
        let Some(run_id) = self.k.active_run_id() else {
            if self.run_id.is_some() {
                // A human stopped the run. Clean up whatever is running.
                self.kill_all("run_stopped: operator");
                self.run_id = None;
                self.planned_revision = -1;
            }
            return Ok(());
        };
        self.run_id = Some(run_id.clone());
        let manual = self.k.active_run().map(|r| r["config"]["manual"] == true).unwrap_or(false);
        if manual {
            // A manual run. No role is started; only the elapsed-time limit is watched.
            let b = self.k.budget_view(&run_id)?;
            if b["wall"]["remaining_ms"].as_i64().unwrap_or(0) <= 0 {
                return self.finalize(&run_id, "wall_time_exhausted");
            }
            return Ok(());
        }

        // Collect roles that have ended.
        let mut i = 0;
        while i < self.running.len() {
            match self.running[i].child.try_wait() {
                Ok(Some(st)) => {
                    let r = self.running.remove(i);
                    if let Some(job) = &r.job_id {
                        let why = if st.success() { "worker_exited_without_report".to_string() } else { format!("worker_exited_abnormally({})", st.code().map(|c| c.to_string()).unwrap_or_else(|| "signal".into())) };
                        self.k.job_finish(job, Some(&why))?;
                    }
                }
                _ => i += 1,
            }
        }
        if let Some(p) = &mut self.planner {
            if let Ok(Some(st)) = p.child.try_wait() {
                let token = p.grant_token.clone();
                self.planner = None;
                if let Some(g) = self.k.load_grant(&token) {
                    self.k.revoke_grant(&g.grant_id, "planner_finished")?;
                }
                // Jobs written by the planner itself do not wake the planner again.
                self.planned_revision = self.k.store.revision()?;
                self.planner_failures = if st.success() { 0 } else { self.planner_failures + 1 };
            }
        }
        self.verifying.retain(|(_, h)| !h.is_finished());

        // Enforce time limits, in this order: revoke the grant, stop the worker, confirm the device side stopped.
        let now = Instant::now();
        let mut i = 0;
        while i < self.running.len() {
            let r = &self.running[i];
            let why = if now >= r.wall_deadline {
                Some("time_limit_exceeded")
            } else if r.occupancy_deadline.map(|d| now >= d).unwrap_or(false) {
                Some("device_occupancy_limit_exceeded")
            } else {
                None
            };
            if let Some(why) = why {
                let mut r = self.running.remove(i);
                if let Some(job) = &r.job_id {
                    self.k.revoke_job(job, why)?;
                }
                kill(&mut r);
                if let Some(job) = &r.job_id {
                    self.k.job_finish(job, Some(why))?;
                }
            } else {
                i += 1;
            }
        }
        if let Some(p) = &mut self.planner {
            if now >= p.wall_deadline {
                kill(p);
                self.planner = None;
                self.planned_revision = self.k.store.revision()?;
                self.planner_failures += 1;
            }
        }

        // Match finished jobs against the oracle's observations, which may arrive a little late.
        let anomaly_wait = self.k.anomaly_sweep(&run_id).unwrap_or_else(|e| {
            eprintln!("[yatimata] matching against the oracle's observations failed: {e:#}");
            false
        });
        let budget = self.k.budget_view(&run_id)?;
        let pending_candidates = self.k.store.query(
            "SELECT c.candidate_id FROM candidates c WHERE c.run_id = ?1 AND c.status = 'CANDIDATE'
             AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.candidate_id = c.candidate_id AND j.status IN ('pending', 'running'))",
            &[&run_id],
        )?;
        let open_jobs = self.k.store.scalar_i64("SELECT COUNT(*) FROM jobs WHERE run_id = ?1 AND status IN ('pending', 'running')", &[&run_id])?;
        let revision = self.k.store.revision()?;
        let planner_can_run = budget["model"]["planner"]["remaining_tokens"].as_i64().unwrap_or(0) > 0 && self.planner_failures < 3 && !self.k.models.planner.is_empty();
        let idle = self.running.is_empty()
            && self.planner.is_none()
            && self.verifying.is_empty()
            && open_jobs == 0
            && pending_candidates.is_empty()
            && !anomaly_wait
            && (self.planned_revision == revision || !planner_can_run);
        if let Some(why) = self.stop_reason(&run_id, idle)? {
            return self.finalize(&run_id, &why);
        }

        // Verify finding candidates. This continues while verification budget remains, even after the exploration budget is spent.
        for c in &pending_candidates {
            let cid = c["candidate_id"].as_str().unwrap_or("").to_string();
            if self.verifying.iter().any(|(id, _)| *id == cid) {
                continue;
            }
            let attempts = self.k.store.scalar_i64("SELECT COUNT(*) FROM jobs WHERE candidate_id = ?1", &[&cid])?;
            if self.k.cfg.ablation.role_separation && self.k.cfg.ablation.internal_verification && attempts < 2 {
                // The verifier (a model of a different family from the finder) organizes the evidence and writes the reproduction request.
                let cand = self.k.store.query_one("SELECT asset_id, title FROM candidates WHERE candidate_id = ?1", &[&cid])?.unwrap_or(json!({}));
                let spec = json!({"kind": "verify", "primary_asset_id": root_of(cand["asset_id"].as_str().unwrap_or("")),
                    "objective": format!("Organize the evidence for finding candidate {cid} and produce a reproduction request"), "candidate_id": cid, "allowed_ops": []});
                if let Err((reason, detail)) = self.k.create_job(&run_id, &spec, "scheduler") {
                    self.k.emit(NewEvent::new("scheduler", "verify.skipped", json!({"candidate_id": cid, "reason": reason, "detail": detail})).run(Some(&run_id)))?;
                }
            } else {
                // No role separation, or the verifier failed twice: the worker's steps are put to the oracle as they are.
                let (k, cid2) = (self.k.clone(), cid.clone());
                let repro = self.k.store.query_one("SELECT repro_json FROM candidates WHERE candidate_id = ?1", &[&cid])?.map(|r| r["repro"].clone()).unwrap_or(json!({}));
                let h = std::thread::spawn(move || {
                    let _ = verify::verify_candidate(&k, &cid2, &repro, "kernel:suggested_repro");
                });
                self.verifying.push((cid, h));
            }
        }

        // The planner. Woken when the graph revision has advanced. One at a time.
        if self.planner.is_none() && self.planned_revision != revision && planner_can_run {
            if let Some((token, gw, _model)) = self.k.planner_start(&run_id)? {
                let input = self.role_input("planner", &token, &gw, None, None);
                let ttl = self.k.cfg.job_time_ms.min(10 * 60_000);
                match launch(&self.k, "planner", &input, &format!("planner-{}", util::new_id("p")), ttl) {
                    Ok((child, unit)) => {
                        self.planner = Some(Running { job_id: None, role: "planner".into(), child, unit, wall_deadline: now + Duration::from_millis(ttl as u64), occupancy_deadline: None, grant_token: token });
                    }
                    Err(e) => {
                        self.planner_failures += 1;
                        self.planned_revision = revision;
                        self.k.emit(NewEvent::new("scheduler", "role.launch_failed", json!({"role": "planner", "error": format!("{e:#}")})).run(Some(&run_id)))?;
                    }
                }
            } else {
                self.planned_revision = revision;
            }
        }

        // Issue jobs: start the oldest first, up to the parallelism limit.
        let pending = self.k.store.query("SELECT job_id, kind FROM jobs WHERE run_id = ?1 AND status = 'pending' ORDER BY created_seq", &[&run_id])?;
        for j in pending {
            if self.running.len() >= self.k.cfg.max_parallel {
                break;
            }
            let job_id = j["job_id"].as_str().unwrap_or("");
            let Some(info) = self.k.job_start(job_id)? else { continue };
            let input = self.role_input(&info.role, &info.token, &info.gw_token, Some(job_id), info.candidate_id.as_deref());
            match launch(&self.k, &info.role, &input, job_id, info.wall_ms) {
                Ok((child, unit)) => self.running.push(Running {
                    job_id: Some(job_id.to_string()),
                    role: info.role.clone(),
                    child,
                    unit,
                    wall_deadline: now + Duration::from_millis(info.wall_ms as u64),
                    // Time spent waiting for a model response while holding the device also counts as occupancy.
                    occupancy_deadline: info.lease_key.as_ref().map(|_| now + Duration::from_millis(info.device_ms as u64)),
                    grant_token: info.token,
                }),
                Err(e) => {
                    self.k.emit(NewEvent::new("scheduler", "role.launch_failed", json!({"role": info.role, "job_id": job_id, "error": format!("{e:#}")})).run(Some(&run_id)))?;
                    self.k.job_finish(job_id, Some("launch_failed"))?;
                }
            }
        }
        Ok(())
    }

    /// Keep going until stopped. Wakes when an event is written, and at least every 250 ms while roles run, to enforce time limits.
    pub fn run_loop(&mut self, stop: &AtomicBool) {
        let mut seen = self.k.event_counter();
        while !stop.load(Ordering::SeqCst) {
            if let Err(e) = self.tick() {
                eprintln!("[scheduler] {e:#}");
            }
            let active = !self.running.is_empty() || self.planner.is_some() || !self.verifying.is_empty();
            seen = self.k.wait_event(seen, Duration::from_millis(if active { 250 } else { 1000 }));
        }
        self.kill_all("kernel_shutdown");
    }

    pub fn running_roles(&self) -> Vec<Value> {
        self.running.iter().map(|r| json!({"job_id": r.job_id, "role": r.role})).chain(self.planner.iter().map(|_| json!({"role": "planner"}))).collect()
    }
}
