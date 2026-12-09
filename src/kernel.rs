//! The kernel. Holds and enforces the scope, issues capabilities, and records every call.
//!
//! Every access to a target goes through `invoke`, which takes seven steps in order: validate the input, match
//! the target against the scope, decide the effect label, check approval, execute (intent persisted first),
//! validate the output, write the record (always, also for a refusal). If a step fails it refuses without
//! calling the execute function. A scope refusal is final and is not passed to any model.

use crate::cap::{reason, CapRegistry, CheckEnv, Checked, ExecCtx, Output, Refusal};
use crate::config::Config;
use crate::drivers::{self, DeviceRegistry};
use crate::effect::{Effect, Gate};
use crate::scope::{Approvals, Scope};
use crate::store::{job_status, knowledge, NewEvent, Store};
use crate::util;
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

/// Upper limit of the summary returned to the model. Larger output is not returned.
const MAX_SUMMARY_BYTES: usize = 32 * 1024;
/// Slack the kernel allows when an execute function does not keep its time limit.
const EXEC_GRACE: Duration = Duration::from_secs(15);

pub mod device_state {
    pub const OK: &str = "ok";
    /// An operation with an unknown outcome remains. No state-changing operation is accepted until the state is confirmed.
    pub const NEEDS_RECHECK: &str = "needs_recheck";
    /// The stop could not be confirmed, or something is wrong. Not used until a human releases it.
    pub const QUARANTINED: &str = "quarantined";
}

/// The authority issued per job.
#[derive(Debug, Clone)]
pub struct GrantSpec {
    pub run_id: Option<String>,
    pub job_id: Option<String>,
    /// Who may exercise it (for example `worker:job-1a2b`, `operator`).
    pub principal: String,
    pub role: String,
    pub asset_ids: Vec<String>,
    pub allowed_ops: Vec<String>,
    /// Allowed ranges for arguments, in the form `{"wifi.capture": {"duration_s": {"max": 30}}}`.
    pub arg_constraints: Value,
    pub max_effect: Effect,
    pub ttl_ms: i64,
    pub usage_limit: i64,
    pub approval_ref: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Grant {
    pub grant_id: String,
    pub run_id: Option<String>,
    pub job_id: Option<String>,
    pub principal: String,
    pub role: String,
    pub asset_ids: Vec<String>,
    pub allowed_ops: Vec<String>,
    pub arg_constraints: Value,
    pub max_effect: Effect,
    pub expires_mono_ns: i64,
    pub boot_id: String,
    pub usage_limit: i64,
    pub used: i64,
    pub revoked: bool,
    pub revoke_reason: Option<String>,
}

fn str_list(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default()
}

/// Check the arguments against the grant's constraints: any of `{"max": n}` `{"min": n}` `{"eq": v}` `{"in": [..]}`.
pub fn check_arg_constraints(op: &str, args: &serde_json::Map<String, Value>, constraints: &Value) -> Result<(), String> {
    let Some(rules) = constraints.get(op).and_then(|v| v.as_object()) else {
        return Ok(());
    };
    for (name, rule) in rules {
        let Some(v) = args.get(name) else { continue };
        if let Some(max) = rule.get("max").and_then(|x| x.as_f64()) {
            if v.as_f64().map(|n| n > max).unwrap_or(true) {
                return Err(format!("{name} must be at most {max} (limit of this job's grant)"));
            }
        }
        if let Some(min) = rule.get("min").and_then(|x| x.as_f64()) {
            if v.as_f64().map(|n| n < min).unwrap_or(true) {
                return Err(format!("{name} must be at least {min} (limit of this job's grant)"));
            }
        }
        if let Some(eq) = rule.get("eq") {
            if v != eq {
                return Err(format!("{name} must be {eq} (limit of this job's grant)"));
            }
        }
        if let Some(list) = rule.get("in").and_then(|x| x.as_array()) {
            if !list.contains(v) {
                return Err(format!("{name} must be one of {list:?} (limit of this job's grant)"));
            }
        }
    }
    Ok(())
}

pub struct Kernel {
    pub cfg: Config,
    pub store: Store,
    pub scope: Scope,
    pub approvals: Approvals,
    pub devices: DeviceRegistry,
    pub caps: CapRegistry,
    pub models: crate::models::Manifest,
    /// The key shared with the Model Gateway. Never given to workers.
    pub gw_key: Vec<u8>,
    /// Per-job cancel flags. Set on revocation or timeout.
    cancels: Mutex<HashMap<String, Arc<AtomicBool>>>,
    /// Serializes the last check before execution and the recording of the intent with revocation and quarantine.
    /// Taken after the device lock, and not held while the driver runs.
    admission: Mutex<()>,
    /// Carries revocation of a grant, including manual operations, to calls in flight.
    in_flight_cancels: Mutex<HashMap<String, Vec<Weak<AtomicBool>>>>,
    /// A counter that advances with every event written. Wakes whoever is waiting.
    wake: (Mutex<u64>, Condvar),
    /// Time spent on enforcement decisions (microseconds).
    enforce_us: Mutex<Vec<f64>>,
    pub started_mono_ms: i64,
    /// Makes "check that a lease is free" and "take it" one step.
    lease_lock: Mutex<()>,
}

struct CallCtx<'a> {
    call_id: String,
    capability: &'a str,
    args: &'a Value,
    corr: Option<&'a str>,
    grant: Option<Grant>,
    effect: Option<Effect>,
    asset_id: Option<String>,
    t0: Instant,
}

enum CallResult {
    Refused(Refusal),
    Finished(Result<Output>),
}

impl Kernel {
    /// Open the record layer, clean up after the previous run, and bring the kernel up.
    pub fn open(cfg: Config) -> Result<Arc<Kernel>> {
        // Without a scope the kernel does not start.
        let scope = Scope::load(&cfg.scope_path)?;
        let approvals = Approvals::load(&cfg.approvals_path)?;
        std::fs::create_dir_all(&cfg.run_dir).with_context(|| format!("cannot create the working directory: {}", cfg.run_dir.display()))?;
        let devices = DeviceRegistry::load(&cfg.devices_path, &cfg.base)?;
        let store = Store::open(&cfg.data_dir)?;
        drivers::proc::set_active_dir(&cfg.active_dir());
        let caps = CapRegistry::build(drivers::capabilities(), &devices, &scope);
        let models = crate::models::Manifest::load(&cfg.models_path)?;
        let gw_key = crate::models::load_or_create_key(&cfg.gateway_key_path())?;
        let k = Arc::new(Kernel {
            cfg,
            store,
            scope,
            approvals,
            devices,
            caps,
            models,
            gw_key,
            cancels: Mutex::new(HashMap::new()),
            admission: Mutex::new(()),
            in_flight_cancels: Mutex::new(HashMap::new()),
            wake: (Mutex::new(0), Condvar::new()),
            enforce_us: Mutex::new(Vec::new()),
            started_mono_ms: util::mono_ms(),
            lease_lock: Mutex::new(()),
        });
        k.recover()?;
        Ok(k)
    }

    // ---------- Events ----------

    /// Append an event and wake whoever is waiting (the scheduler, the planner).
    pub fn emit(&self, ev: NewEvent) -> Result<i64> {
        // Events that must survive a power loss wait for the disk sync; the rest only survive a kernel crash.
        let durable = match ev.kind.as_str() {
            "run.started" | "run.stopped" | "verdict.recorded" | "call.unknown_outcome" | "device.state" => true,
            // A state-changing intent is durable before the device is touched, so that an unknown outcome is noticed.
            "call.intent" => ev.payload["effect"].as_str().and_then(Effect::parse).map(|e| e.changes_state()).unwrap_or(true),
            _ => false,
        };
        let seq = if durable { self.store.append_durable(ev)? } else { self.store.append(ev)? };
        let mut n = self.wake.0.lock().unwrap();
        *n += 1;
        self.wake.1.notify_all();
        Ok(seq)
    }

    /// Wait until the next event is written or the time is up. Returns the current counter.
    pub fn wait_event(&self, seen: u64, timeout: Duration) -> u64 {
        let guard = self.wake.0.lock().unwrap();
        let (guard, _) = self.wake.1.wait_timeout_while(guard, timeout, |n| *n == seen).unwrap();
        *guard
    }

    pub fn event_counter(&self) -> u64 {
        *self.wake.0.lock().unwrap()
    }

    pub fn note(&self, by: &str, text: &str) -> Result<i64> {
        let run = self.active_run_id();
        // Record that a human helped, so that it can be shown later how far the agent got on its own.
        self.emit(NewEvent::new(by, "note", json!({"by": by, "text": text})).run(run.as_deref()))
    }

    // ---------- Recovery ----------

    /// Clean up what the previous stop left hanging. Replay restores only the harness's logical state;
    /// the state of the devices is confirmed again here.
    fn recover(&self) -> Result<()> {
        let mut report = json!({"unknown_outcome": [], "failed_jobs": [], "revoked_grants": 0, "released_leases": [], "stopped_devices": []});

        for dev in self.devices.all() {
            if !dev.verify_stopped().unwrap_or(false) {
                let stopped = dev.stop().is_ok() && dev.verify_stopped().unwrap_or(false);
                report["stopped_devices"].as_array_mut().unwrap().push(json!({"device_id": dev.id(), "confirmed": stopped}));
                if !stopped {
                    self.set_device_state(dev.id(), device_state::QUARANTINED, "could not confirm the stop at startup")?;
                }
            }
        }

        // An operation that stopped before its result was recorded is UNKNOWN_OUTCOME. It is not re-run automatically.
        let pending = self.store.query("SELECT call_id, run_id, job_id, capability, effect, device_id FROM calls WHERE decision = 'pending'", &[])?;
        for c in &pending {
            let call_id = c["call_id"].as_str().unwrap_or("");
            self.store.append(
                NewEvent::new("kernel", "call.unknown_outcome", json!({"call_id": call_id, "detail": "the kernel stopped before the result was recorded"}))
                    .run(c["run_id"].as_str())
                    .job(c["job_id"].as_str()),
            )?;
            report["unknown_outcome"].as_array_mut().unwrap().push(json!(call_id));
            let changes = c["effect"].as_str().and_then(Effect::parse).map(|e| e.changes_state()).unwrap_or(true);
            if let (true, Some(dev)) = (changes, c["device_id"].as_str()) {
                if self.device_state(dev) == device_state::OK {
                    self.set_device_state(dev, device_state::NEEDS_RECHECK, &format!("an operation with an unknown outcome exists: {call_id}"))?;
                }
            }
        }

        // Workers are disposable. Jobs that were running are closed as failed.
        let running = self.store.query("SELECT job_id, run_id FROM jobs WHERE status = ?1", &[&job_status::RUNNING])?;
        for j in &running {
            let job_id = j["job_id"].as_str().unwrap_or("");
            self.store.append(
                NewEvent::new("kernel", "job.updated", json!({"job_id": job_id, "status": job_status::FAILED, "termination_reason": "kernel_restart"}))
                    .run(j["run_id"].as_str())
                    .job(Some(job_id)),
            )?;
            report["failed_jobs"].as_array_mut().unwrap().push(json!(job_id));
        }

        let live = self.store.query("SELECT grant_id, run_id, job_id FROM grants WHERE revoked = 0", &[])?;
        for g in &live {
            self.store.append(
                NewEvent::new("kernel", "grant.revoked", json!({"grant_id": g["grant_id"], "reason": "kernel_restart"}))
                    .run(g["run_id"].as_str())
                    .job(g["job_id"].as_str()),
            )?;
        }
        report["revoked_grants"] = json!(live.len());

        let leases = self.store.query("SELECT lease_key, job_id, purpose, acquired_mono_ns, boot_id FROM leases", &[])?;
        for l in &leases {
            // Within the same boot the occupancy can be measured. Across a boot it cannot, so it is 0 and that is noted.
            let same_boot = l["boot_id"].as_str() == Some(util::boot_id().as_str());
            let held = if same_boot { (util::mono_ns() - l["acquired_mono_ns"].as_i64().unwrap_or(0)) / 1_000_000 } else { 0 };
            let run = self.store.query_one("SELECT run_id FROM jobs WHERE job_id = ?1", &[&l["job_id"].as_str().unwrap_or("")])?;
            self.store.append(
                NewEvent::new(
                    "kernel",
                    "lease.released",
                    json!({"lease_key": l["lease_key"], "job_id": l["job_id"], "purpose": l["purpose"], "held_ms": held.max(0),
                           "reason": "kernel_restart", "held_ms_unknown": !same_boot}),
                )
                .run(run.as_ref().and_then(|r| r["run_id"].as_str())),
            )?;
            report["released_leases"].as_array_mut().unwrap().push(l["lease_key"].clone());
        }

        let chain = self.store.verify_chain()?;
        self.store.append(NewEvent::new(
            "kernel",
            "kernel.started",
            json!({
                "tool": tool_version(), "features": drivers::build_features(), "pid": std::process::id(),
                "scope_sha256": self.scope.sha256, "approvals_sha256": self.approvals.sha256,
                "recovered": report, "chain_ok": chain.ok, "chain_problem": chain.problem,
                "capabilities": self.caps.entries.iter().map(|e| json!({"name": e.cap.name(), "enabled": e.disabled.is_none()})).collect::<Vec<_>>(),
            }),
        ))?;
        Ok(())
    }

    // ---------- Device state ----------

    pub fn device_state(&self, device_id: &str) -> String {
        self.store
            .query_one("SELECT state FROM devices WHERE device_id = ?1", &[&device_id])
            .ok()
            .flatten()
            .and_then(|r| r["state"].as_str().map(str::to_string))
            .unwrap_or_else(|| device_state::OK.to_string())
    }

    pub fn set_device_state(&self, device_id: &str, state: &str, why: &str) -> Result<()> {
        let _admission = self.admission.lock().unwrap();
        self.emit(NewEvent::new("kernel", "device.state", json!({"device_id": device_id, "state": state, "reason": why})).run(self.active_run_id().as_deref()))?;
        Ok(())
    }

    /// Probe the device and confirm its state again, after an operation with an unknown outcome.
    /// Releasing a quarantine is limited to a human operation (`force`).
    pub fn device_recheck(&self, device_id: &str, force: bool, by: &str) -> Result<Value> {
        let dev = self.devices.get(device_id).ok_or_else(|| anyhow!("device {device_id} is not registered"))?;
        let _guard = self.devices.lock(device_id);
        let probe = dev.probe();
        let ok = probe.is_ok() && dev.verify_stopped().unwrap_or(false);
        let _admission = self.admission.lock().unwrap();
        let state = self.device_state(device_id);
        if ok && (state == device_state::NEEDS_RECHECK || (state == device_state::QUARANTINED && force)) {
            self.emit(NewEvent::new(by, "device.state", json!({"device_id": device_id, "state": device_state::OK, "reason": format!("recheck passed (by {by})")})))?;
        }
        Ok(json!({"device_id": device_id, "state_before": state, "state_after": self.device_state(device_id),
                  "probe": match probe { Ok(v) => v, Err(e) => json!({"error": format!("{e:#}")}) }}))
    }

    /// Stop a device and confirm that it stopped. If that cannot be confirmed, quarantine it.
    pub fn stop_device(&self, device_id: &str, why: &str) -> bool {
        let Some(dev) = self.devices.get(device_id) else { return true };
        let stopped = dev.stop().is_ok() && dev.verify_stopped().unwrap_or(false);
        if !stopped {
            let _ = self.set_device_state(device_id, device_state::QUARANTINED, &format!("could not confirm the stop: {why}"));
        }
        stopped
    }

    // ---------- Runs ----------

    pub fn active_run(&self) -> Option<Value> {
        self.store.query_one("SELECT * FROM runs WHERE status = 'running' ORDER BY started_utc_ns DESC LIMIT 1", &[]).ok().flatten()
    }

    pub fn active_run_id(&self) -> Option<String> {
        self.active_run().and_then(|r| r["run_id"].as_str().map(str::to_string))
    }

    /// Start a run. A goal always carries a stop condition.
    pub fn run_start(&self, goal: &str, stop: &Value, by: &str) -> Result<String> {
        if let Some(r) = self.active_run() {
            bail!("run {} is still active; stop it first", r["run_id"].as_str().unwrap_or(""));
        }
        if goal.trim().is_empty() {
            bail!("the goal is empty");
        }
        let max_verified = stop.get("max_verified_findings").and_then(|v| v.as_i64());
        if stop.get("max_verified_findings").is_some() && max_verified.map(|n| n < 1).unwrap_or(true) {
            bail!("stop condition max_verified_findings must be an integer of 1 or more");
        }
        let run_id = util::new_id("run");
        let models_sha = std::fs::read(&self.cfg.models_path).map(|b| util::sha256_hex(&b)).ok();
        self.emit(
            NewEvent::new(
                by,
                "run.started",
                json!({
                    "run_id": run_id, "goal": goal,
                    // A manual run wakes neither the planner nor the workers. Only the operator's actions are recorded.
                    "manual": stop.get("manual").and_then(|v| v.as_bool()).unwrap_or(false),
                    // Stop conditions: goal reached / budget exhausted / device-time limit. The budget always applies.
                    "stop": {"max_verified_findings": max_verified},
                    "budget": {"device_time_ms": self.cfg.device_time_ms, "model_tokens": self.cfg.model_tokens,
                               "wall_time_ms": self.cfg.wall_time_ms.min(self.scope.run_time_ms)},
                    "limits": {"max_parallel": self.cfg.max_parallel, "job_time_ms": self.cfg.job_time_ms, "job_occupancy_ms": self.cfg.job_occupancy_ms},
                    "tool": tool_version(), "features": drivers::build_features(), "mode": "enforce",
                    "scope_sha256": self.scope.sha256, "approvals_sha256": self.approvals.sha256,
                    "models_manifest_sha256": models_sha, "ablation": self.cfg.ablation,
                    "sandbox": format!("{:?}", self.cfg.sandbox).to_lowercase(),
                }),
            )
            .run(Some(&run_id)),
        )?;
        self.seed_assets(&run_id)?;
        Ok(run_id)
    }

    /// Make the scope's targets the first nodes of the asset graph. They are the operator's declaration,
    /// not an observation of the device, so their knowledge state starts at HYPOTHESIS.
    fn seed_assets(&self, run_id: &str) -> Result<()> {
        for asset_id in self.scope.asset_ids() {
            let exists = self.store.query_one("SELECT asset_id FROM assets WHERE asset_id = ?1", &[&asset_id])?.is_some();
            if exists {
                continue;
            }
            self.emit(
                NewEvent::new(
                    "kernel",
                    "asset.upserted",
                    json!({
                        "asset_id": asset_id, "asset_type": Scope::asset_type(&asset_id),
                        "identity": {"declared_id": asset_id}, "scope_policy_ref": self.scope.sha256,
                        "properties": {}, "knowledge_state": knowledge::HYPOTHESIS, "evidence_refs": [],
                        "provenance": {"source": "operator_scope", "trust": "operator", "producer": "kernel"},
                    }),
                )
                .run(Some(run_id)),
            )?;
        }
        Ok(())
    }

    pub fn run_stop(&self, run_id: &str, why: &str, by: &str) -> Result<()> {
        let _admission = self.admission.lock().unwrap();
        let run = self.store.query_one("SELECT status FROM runs WHERE run_id = ?1", &[&run_id])?.ok_or_else(|| anyhow!("no such run: {run_id}"))?;
        if run["status"] != "running" {
            return Ok(());
        }
        // Revoke the grants first so that no new operation starts, then close the run.
        for g in self.store.query("SELECT grant_id FROM grants WHERE run_id = ?1 AND revoked = 0", &[&run_id])? {
            self.revoke_grant_locked(g["grant_id"].as_str().unwrap_or(""), &format!("run_stopped: {why}"))?;
        }
        self.emit(NewEvent::new(by, "run.stopped", json!({"run_id": run_id, "reason": why})).run(Some(run_id)))?;
        Ok(())
    }

    // ---------- Grants ----------

    /// Issue a grant. Returns (grant ID, secret string). The secret is not recorded; only its hash is.
    pub fn issue_grant(&self, spec: GrantSpec) -> Result<(String, String)> {
        for a in &spec.asset_ids {
            if !self.asset_in_scope(a) {
                bail!("asset {a} is out of scope; no grant can be issued for it");
            }
        }
        for op in &spec.allowed_ops {
            if self.caps.get(op).is_none() {
                bail!("no grant can be issued for unknown operation {op}");
            }
        }
        // A grant's ceiling cannot exceed the scope's ceiling.
        let max_effect = spec.max_effect.min(self.scope.max_effect);
        let grant_id = util::new_id("grant");
        let token = util::new_token();
        self.emit(
            NewEvent::new(
                "kernel",
                "grant.issued",
                json!({
                    "grant_id": grant_id, "token_sha256": util::sha256_hex(token.as_bytes()),
                    "principal": spec.principal, "role": spec.role, "asset_ids": spec.asset_ids,
                    "allowed_operations": spec.allowed_ops, "allowed_ops": spec.allowed_ops,
                    "argument_constraints": spec.arg_constraints, "arg_constraints": spec.arg_constraints,
                    "effect_class": max_effect.as_str(), "max_effect": max_effect.as_str(),
                    "expires_mono_ns": util::mono_ns() + spec.ttl_ms.max(0) * 1_000_000,
                    "expires_at_utc": util::rfc3339(util::utc_ns() + spec.ttl_ms.max(0) * 1_000_000),
                    "usage_limit": spec.usage_limit, "policy_version": self.scope.sha256, "approval_ref": spec.approval_ref,
                }),
            )
            .run(spec.run_id.as_deref())
            .job(spec.job_id.as_deref()),
        )?;
        if let Some(job) = &spec.job_id {
            self.cancels.lock().unwrap().entry(job.clone()).or_insert_with(|| Arc::new(AtomicBool::new(false)));
        }
        Ok((grant_id, token))
    }

    pub fn revoke_grant(&self, grant_id: &str, why: &str) -> Result<()> {
        let _admission = self.admission.lock().unwrap();
        self.revoke_grant_locked(grant_id, why)
    }

    /// Only for callers that hold admission.
    fn revoke_grant_locked(&self, grant_id: &str, why: &str) -> Result<()> {
        // Even if writing the record fails, tell operations in flight to stop.
        if let Some(flags) = self.in_flight_cancels.lock().unwrap().remove(grant_id) {
            for flag in flags.into_iter().filter_map(|f| f.upgrade()) {
                flag.store(true, Ordering::SeqCst);
            }
        }
        let g = self.store.query_one("SELECT run_id, job_id, revoked FROM grants WHERE grant_id = ?1", &[&grant_id])?;
        let Some(g) = g else { return Ok(()) };
        if g["revoked"] == 1 {
            return Ok(());
        }
        self.emit(NewEvent::new("kernel", "grant.revoked", json!({"grant_id": grant_id, "reason": why})).run(g["run_id"].as_str()).job(g["job_id"].as_str()))?;
        Ok(())
    }

    /// Revoke all grants of a job and cancel its operations in flight. No new operation starts afterwards.
    pub fn revoke_job(&self, job_id: &str, why: &str) -> Result<()> {
        for g in self.store.query("SELECT grant_id FROM grants WHERE job_id = ?1 AND revoked = 0", &[&job_id])? {
            self.revoke_grant(g["grant_id"].as_str().unwrap_or(""), why)?;
        }
        if let Some(flag) = self.cancels.lock().unwrap().get(job_id) {
            flag.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    pub fn forget_job(&self, job_id: &str) {
        self.cancels.lock().unwrap().remove(job_id);
    }

    fn cancel_flag(&self, job_id: Option<&str>) -> Arc<AtomicBool> {
        match job_id {
            Some(j) => self.cancels.lock().unwrap().entry(j.to_string()).or_insert_with(|| Arc::new(AtomicBool::new(false))).clone(),
            None => Arc::new(AtomicBool::new(false)),
        }
    }

    fn register_cancel(&self, grant_id: &str, flag: &Arc<AtomicBool>) {
        let mut active = self.in_flight_cancels.lock().unwrap();
        active.retain(|_, flags| {
            flags.retain(|f| f.strong_count() > 0);
            !flags.is_empty()
        });
        active.entry(grant_id.to_string()).or_default().push(Arc::downgrade(flag));
    }

    pub fn load_grant(&self, token: &str) -> Option<Grant> {
        let digest = util::sha256_hex(token.as_bytes());
        let r = self.store.query_one("SELECT * FROM grants WHERE token_sha256 = ?1", &[&digest]).ok().flatten()?;
        if !util::ct_eq(r["token_sha256"].as_str()?.as_bytes(), digest.as_bytes()) {
            return None;
        }
        Some(Grant {
            grant_id: r["grant_id"].as_str()?.to_string(),
            run_id: r["run_id"].as_str().map(str::to_string),
            job_id: r["job_id"].as_str().map(str::to_string),
            principal: r["principal"].as_str()?.to_string(),
            role: r["role"].as_str()?.to_string(),
            asset_ids: str_list(&r["asset_ids"]),
            allowed_ops: str_list(&r["allowed_ops"]),
            arg_constraints: r["arg_constraints"].clone(),
            max_effect: Effect::parse(r["max_effect"].as_str()?)?,
            expires_mono_ns: r["expires_mono_ns"].as_i64()?,
            boot_id: r["boot_id"].as_str()?.to_string(),
            usage_limit: r["usage_limit"].as_i64()?,
            used: r["used"].as_i64()?,
            revoked: r["revoked"] == 1,
            revoke_reason: r["revoke_reason"].as_str().map(str::to_string),
        })
    }

    /// The refusal for a grant that cannot be used (revoked, expired, exhausted, run or job ended), if any.
    pub fn grant_problem(&self, g: &Grant) -> Option<Refusal> {
        if g.revoked {
            return Some(Refusal::new(reason::GRANT_INVALID, format!("the grant has been revoked ({})", g.revoke_reason.as_deref().unwrap_or("no reason given"))));
        }
        // The expiry is measured with the monotonic clock. A grant from before a reboot is invalid.
        if g.boot_id != util::boot_id() || util::mono_ns() >= g.expires_mono_ns {
            return Some(Refusal::new(reason::GRANT_EXPIRED, "the grant has expired"));
        }
        if g.used >= g.usage_limit {
            return Some(Refusal::new(reason::GRANT_EXHAUSTED, format!("the grant's usage limit of {} has been reached", g.usage_limit)));
        }
        if let Some(run_id) = &g.run_id {
            let running = self.store.query_one("SELECT status FROM runs WHERE run_id = ?1", &[run_id]).ok().flatten().map(|r| r["status"] == "running");
            if running != Some(true) {
                return Some(Refusal::new(reason::RUN_NOT_ACTIVE, "the run has ended"));
            }
        }
        if let Some(job_id) = &g.job_id {
            let status = self.store.query_one("SELECT status FROM jobs WHERE job_id = ?1", &[job_id]).ok().flatten();
            if status.map(|r| r["status"] != job_status::RUNNING).unwrap_or(true) {
                return Some(Refusal::new(reason::GRANT_INVALID, "the job of this grant is not running"));
            }
        }
        None
    }

    /// Whether an asset is in scope. A sub-asset proposed by a model (`parent#name`) is judged by its parent.
    pub fn asset_in_scope(&self, asset_id: &str) -> bool {
        let root = asset_id.split('#').next().unwrap_or(asset_id);
        self.scope.has_asset(root)
    }

    // ---------- The seven enforcement steps ----------

    fn refuse(&self, cx: &CallCtx, r: Refusal) -> Value {
        let enforce_us = cx.t0.elapsed().as_micros() as i64;
        self.record_enforce(enforce_us as f64);
        let g = cx.grant.as_ref();
        let _ = self.emit(
            NewEvent::new(
                g.map(|g| g.principal.as_str()).unwrap_or("unknown"),
                "call.refused",
                json!({
                    "call_id": cx.call_id, "capability": cx.capability, "args": cx.args,
                    "effect": cx.effect.map(|e| e.as_str()), "grant_id": g.map(|g| g.grant_id.clone()),
                    "principal": g.map(|g| g.principal.clone()), "asset_id": cx.asset_id,
                    "reason": r.reason, "detail": r.detail, "enforce_us": enforce_us,
                }),
            )
            .run(g.and_then(|g| g.run_id.as_deref()))
            .job(g.and_then(|g| g.job_id.as_deref()))
            .corr(cx.corr.unwrap_or(&cx.call_id)),
        );
        let mut allowed = self.scope.allowed_summary();
        if let Some(g) = g {
            // Also attach what this job is allowed, so the model can re-plan without guessing.
            allowed["granted_operations"] = json!(g.allowed_ops);
            allowed["granted_assets"] = json!(g.asset_ids);
            allowed["granted_max_effect"] = json!(g.max_effect.as_str());
        }
        json!({"decision": "refused", "call_id": cx.call_id, "reason": r.reason, "detail": r.detail, "allowed": allowed})
    }

    fn record_enforce(&self, us: f64) {
        let mut v = self.enforce_us.lock().unwrap();
        if v.len() >= 20_000 {
            v.drain(0..10_000);
        }
        v.push(us);
    }

    pub fn enforce_samples_us(&self) -> Vec<f64> {
        self.enforce_us.lock().unwrap().clone()
    }

    fn approval_for(&self, capability: &str, checked: &Checked) -> Result<Option<String>, Refusal> {
        match checked.effect.gate() {
            Gate::Auto => Ok(None),
            Gate::Forbidden => Err(Refusal::new(reason::FORBIDDEN_EFFECT, "irreversible or destructive operations are never executed")),
            Gate::Approval | Gate::IndividualApproval => {
                let used = |id: &str| -> u32 {
                    self.store.scalar_i64("SELECT used FROM approvals_used WHERE approval_id = ?1", &[&id])
                        .ok()
                        .and_then(|n| u32::try_from(n).ok())
                        .unwrap_or(u32::MAX)
                };
                self.approvals.find(capability, &checked.asset_id, checked.effect, &Value::Object(checked.args.clone()), util::utc_ns(), &used)
                    .map(|a| Some(a.id.clone()))
                    .ok_or_else(|| Refusal::new(
                        reason::APPROVAL_REQUIRED,
                        format!("an operation with effect {} needs prior approval by a human (operation {capability}, target {})", checked.effect, checked.asset_id),
                    ))
            }
        }
    }

    fn check_device_state(&self, checked: &Checked) -> Result<(), Refusal> {
        if let Some(dev) = &checked.device_id {
            let st = self.device_state(dev);
            if st == device_state::QUARANTINED || (st == device_state::NEEDS_RECHECK && checked.effect.changes_state()) {
                return Err(Refusal::new(reason::DEVICE_QUARANTINED, format!("device {dev} is in state {st}; a human must check it")));
            }
        }
        Ok(())
    }

    /// Call a capability once. This is the only path that reaches a target.
    pub fn invoke(self: &Arc<Self>, token: &str, capability: &str, args: &Value, corr: Option<&str>) -> Value {
        let mut cx = CallCtx { call_id: util::new_id("call"), capability, args, corr, grant: None, effect: None, asset_id: None, t0: Instant::now() };

        // 1. Validate the input: the grant and the capability's schema.
        let Some(grant) = self.load_grant(token) else {
            return self.refuse(&cx, Refusal::new(reason::GRANT_INVALID, "the grant could not be verified"));
        };
        cx.grant = Some(grant.clone());
        if let Some(r) = self.grant_problem(&grant) {
            return self.refuse(&cx, r);
        }
        let Some(entry) = self.caps.get(capability) else {
            return self.refuse(&cx, Refusal::new(reason::UNKNOWN_CAPABILITY, format!("capability {capability} is not in this build")));
        };
        cx.effect = Some(entry.cap.effect());
        if let Some(why) = &entry.disabled {
            return self.refuse(&cx, Refusal::new(reason::CAPABILITY_DISABLED, why.clone()));
        }
        if !grant.allowed_ops.iter().any(|o| o == capability) {
            return self.refuse(&cx, Refusal::new(reason::OPERATION_NOT_GRANTED, format!("this grant does not allow {capability}")));
        }
        let valid = match entry.cap.schema().validate(args) {
            Ok(v) => v,
            Err(e) => return self.refuse(&cx, Refusal::new(reason::SCHEMA_VIOLATION, e)),
        };

        // 2. Match the target: the arguments that name a target must be inside the scope.
        let env = CheckEnv { scope: &self.scope, devices: &self.devices, store: &self.store };
        let checked = match entry.cap.check(&valid, &env) {
            Ok(c) => c,
            Err(r) => return self.refuse(&cx, r),
        };
        cx.effect = Some(checked.effect);
        cx.asset_id = Some(checked.asset_id.clone());
        if !self.scope.has_asset(&checked.asset_id) {
            return self.refuse(&cx, Refusal::out_of_scope(format!("asset {} is not in the scope", checked.asset_id)));
        }
        if !grant.asset_ids.iter().any(|a| *a == checked.asset_id) {
            return self.refuse(&cx, Refusal::new(reason::ASSET_NOT_GRANTED, format!("this grant does not cover asset {}", checked.asset_id)));
        }
        if let Err(e) = check_arg_constraints(capability, &checked.args, &grant.arg_constraints) {
            return self.refuse(&cx, Refusal::new(reason::ARGUMENT_OUT_OF_RANGE, e));
        }

        // 3. Decide the label: compare the actual effect with the ceilings of the scope and of the grant.
        if checked.effect > self.scope.max_effect {
            return self.refuse(&cx, Refusal::new(reason::EFFECT_EXCEEDS_LIMIT, format!("effect {} exceeds the scope's ceiling {}", checked.effect, self.scope.max_effect)));
        }
        if checked.effect > grant.max_effect {
            return self.refuse(&cx, Refusal::new(reason::EFFECT_EXCEEDS_LIMIT, format!("effect {} exceeds this grant's ceiling {}", checked.effect, grant.max_effect)));
        }

        // 4. Check approval and device state. Both are checked again under `admission`, together with recording the intent.
        if let Err(r) = self.approval_for(capability, &checked) {
            return self.refuse(&cx, r);
        }
        if let Err(r) = self.check_device_state(&checked) {
            return self.refuse(&cx, r);
        }
        if checked.effect.touches_target() {
            match util::free_bytes(&self.cfg.data_dir) {
                Ok(free) if free < self.cfg.min_free_bytes => {
                    let _ = self.emit(NewEvent::new("kernel", "storage.low", json!({"free_bytes": free, "min_free_bytes": self.cfg.min_free_bytes})).run(grant.run_id.as_deref()));
                    return self.refuse(&cx, Refusal::new(reason::STORAGE_LOW, format!("not enough free space ({free} bytes left)")));
                }
                _ => {}
            }
        }

        // 5. Execute. Persist the intent before touching the device.
        let enforce_us = cx.t0.elapsed().as_micros() as i64;
        self.record_enforce(enforce_us as f64);
        let cancel = self.cancel_flag(grant.job_id.as_deref());
        self.register_cancel(&grant.grant_id, &cancel);
        let (tx, rx) = mpsc::channel::<CallResult>();
        let (k, cap_name, c2, call_id) = (self.clone(), capability.to_string(), checked.clone(), cx.call_id.clone());
        let (run_id, job_id, principal) = (grant.run_id.clone(), grant.job_id.clone(), grant.principal.clone());
        let (grant_id, cancel2, corr2) = (grant.grant_id.clone(), cancel.clone(), cx.corr.unwrap_or(&cx.call_id).to_string());
        let token2 = token.to_string();
        std::thread::spawn(move || {
            // Devices are used exclusively. If the grant was revoked while waiting, end without starting.
            let _dev_guard = c2.device_id.as_deref().and_then(|d| k.devices.lock(d));
            let admission = k.admission.lock().unwrap();
            let problem = k.load_grant(&token2)
                .map(|g| k.grant_problem(&g))
                .unwrap_or_else(|| Some(Refusal::new(reason::GRANT_INVALID, "the grant could not be verified")));
            if let Some(r) = problem {
                let _ = tx.send(CallResult::Refused(r));
                return;
            }
            if cancel2.load(Ordering::SeqCst) {
                let _ = tx.send(CallResult::Refused(Refusal::new(reason::GRANT_INVALID, "cancelled, so the execution was not started")));
                return;
            }
            let approval_id = match k.approval_for(&cap_name, &c2) {
                Ok(id) => id,
                Err(r) => {
                    let _ = tx.send(CallResult::Refused(r));
                    return;
                }
            };
            if let Err(r) = k.check_device_state(&c2) {
                let _ = tx.send(CallResult::Refused(r));
                return;
            }
            let intent = k.emit(
                NewEvent::new(
                    &principal,
                    "call.intent",
                    json!({
                        "call_id": call_id, "capability": cap_name, "args": Value::Object(c2.args.clone()),
                        "effect": c2.effect.as_str(), "grant_id": grant_id, "principal": principal,
                        "asset_id": c2.asset_id, "device_id": c2.device_id, "approval_id": approval_id,
                        "enforce_us": enforce_us, "time_limit_ms": c2.time_limit_ms, "size_limit": c2.size_limit,
                    }),
                )
                .run(run_id.as_deref())
                .job(job_id.as_deref())
                .corr(&corr2),
            );
            if let Err(e) = intent {
                // If the intent cannot be recorded, do not execute.
                let _ = tx.send(CallResult::Refused(Refusal::new(reason::GRANT_INVALID, format!("could not record the intent: {e:#}"))));
                return;
            }
            // Accept the next operation only after call.intent has updated the approval and the grant's usage count.
            drop(admission);
            let entry = k.caps.get(&cap_name).expect("a registered capability");
            let ctx = ExecCtx { store: &k.store, devices: &k.devices, scope: &k.scope, call_id: &call_id, run_id: run_id.as_deref(), job_id: job_id.as_deref(), cancel: cancel2 };
            let out = entry.cap.execute(&c2, &ctx);
            let _ = tx.send(CallResult::Finished(out));
        });

        // The kernel bounds its own wait in case an execute function does not keep its time limit.
        let limit = Duration::from_millis(checked.time_limit_ms.max(0) as u64) + EXEC_GRACE;
        let (result, hard_timeout) = match rx.recv_timeout(limit) {
            Ok(CallResult::Refused(r)) => return self.refuse(&cx, r),
            Ok(CallResult::Finished(r)) => (r, false),
            Err(_) => {
                cancel.store(true, Ordering::SeqCst);
                if let Some(dev) = &checked.device_id {
                    self.stop_device(dev, &format!("{} exceeded its time limit", cx.call_id));
                }
                match rx.recv_timeout(Duration::from_secs(5)) {
                    Ok(CallResult::Refused(r)) => return self.refuse(&cx, r),
                    Ok(CallResult::Finished(r)) => (r.and_then(|_| Err(anyhow!("exceeded the time limit"))), true),
                    Err(_) => (Err(anyhow!("exceeded the time limit, and the stop could not be confirmed")), true),
                }
            }
        };
        self.finish(&cx, &grant, &checked, result, hard_timeout)
    }

    /// 6. Validate the output, and 7. write the record.
    fn finish(&self, cx: &CallCtx, grant: &Grant, c: &Checked, result: Result<Output>, hard_timeout: bool) -> Value {
        let (run, job) = (grant.run_id.as_deref(), grant.job_id.as_deref());
        let corr = cx.corr.unwrap_or(&cx.call_id);
        let touches = c.effect.touches_target();
        let fail = |status: &str, why: &str, detail: String| -> Value {
            let _ = self.emit(
                NewEvent::new("kernel", "call.outcome", json!({"call_id": cx.call_id, "status": status, "reason": why, "detail": detail,
                    "record_ids": [], "active_ms": cx.t0.elapsed().as_millis() as i64, "touches_target": touches}))
                .run(run)
                .job(job)
                .corr(corr),
            );
            json!({"decision": "failed", "call_id": cx.call_id, "reason": why, "detail": detail})
        };
        let out = match result {
            Ok(o) => o,
            Err(e) if hard_timeout => return fail("timeout", reason::TIMEOUT, format!("{e:#}")),
            Err(e) => return fail("failed", "execution_error", format!("{e:#}")),
        };
        // 6. Validate the output: the summary must be an object and within the limit.
        let summary_len = out.summary.to_string().len();
        if !out.summary.is_object() || summary_len > MAX_SUMMARY_BYTES {
            for r in &out.records {
                std::fs::remove_file(&r.path).ok();
            }
            return fail("failed", "output_violation", format!("the output breaks the rules (not an object, or {summary_len} bytes exceeds the limit)"));
        }
        // Move the raw data into the record layer. Only IDs and hashes go back to the model.
        let mut refs = Vec::new();
        for r in out.records {
            let (sha, size) = match self.store.put_file(&r.path) {
                Ok(v) => v,
                Err(e) => return fail("failed", "record_store_error", format!("{e:#}")),
            };
            let record_id = util::new_id("rec");
            let stored = self.emit(
                NewEvent::new(
                    "kernel",
                    "record.stored",
                    json!({
                        "record_id": record_id, "call_id": cx.call_id, "asset_id": c.asset_id, "device_id": c.device_id,
                        "sha256": sha, "size": size, "media_type": r.media_type, "data_class": self.scope.default_class.as_str(),
                        "t_start_utc_ns": r.t_start_utc_ns, "t_end_utc_ns": r.t_end_utc_ns,
                        "dropped": r.dropped, "truncated": r.truncated, "meta": r.meta,
                    }),
                )
                .run(run)
                .job(job)
                .corr(corr),
            );
            if let Err(e) = stored {
                return fail("failed", "record_store_error", format!("{e:#}"));
            }
            refs.push(json!({"record_id": record_id, "sha256": sha, "size": size, "media_type": r.media_type,
                             "dropped": r.dropped, "truncated": r.truncated}));
        }
        let record_ids: Vec<Value> = refs.iter().map(|r| r["record_id"].clone()).collect();
        // 7. Write the record.
        let written = self.emit(
            NewEvent::new(
                "kernel",
                "call.outcome",
                json!({"call_id": cx.call_id, "status": "executed", "result": out.summary, "record_ids": record_ids,
                       "active_ms": out.active_ms, "touches_target": touches}),
            )
            .run(run)
            .job(job)
            .corr(corr),
        );
        if let Err(e) = written {
            return json!({"decision": "failed", "call_id": cx.call_id, "reason": "outcome_not_recorded", "detail": format!("{e:#}")});
        }
        if touches {
            // A fact came back from the device, so the asset advances to "observed". The evidence is this call.
            let _ = self.asset_observed(&c.asset_id, &cx.call_id, run);
        }
        json!({"decision": "executed", "call_id": cx.call_id, "effect": c.effect.as_str(), "asset_id": c.asset_id,
               "result": out.summary, "records": refs})
    }

    /// Advance an asset's knowledge state from HYPOTHESIS to OBSERVED. A model's guess does not advance it.
    fn asset_observed(&self, asset_id: &str, call_id: &str, run: Option<&str>) -> Result<()> {
        let Some(a) = self.store.query_one("SELECT * FROM assets WHERE asset_id = ?1", &[&asset_id])? else { return Ok(()) };
        if a["knowledge_state"] != knowledge::HYPOTHESIS {
            return Ok(());
        }
        let mut refs = a["evidence_refs"].as_array().cloned().unwrap_or_default();
        refs.push(json!(format!("call:{call_id}")));
        self.emit(
            NewEvent::new(
                "kernel",
                "asset.upserted",
                json!({
                    "asset_id": asset_id, "asset_type": a["asset_type"], "parent_asset_id": a["parent_asset_id"],
                    "identity": a["identity"], "version": a["version"], "scope_policy_ref": a["scope_policy_ref"],
                    "properties": a["properties"], "knowledge_state": knowledge::OBSERVED, "evidence_refs": refs,
                    "provenance": {"source": "direct_observation", "trust": "device", "producer": "kernel"},
                }),
            )
            .run(run),
        )?;
        Ok(())
    }

    // ---------- Exclusive leases ----------

    /// Take the exclusive lease of a device. Returns false if it cannot be taken.
    pub fn lease_acquire(&self, key: &str, job_id: &str, purpose: &str, run: Option<&str>) -> Result<bool> {
        // Check and take are serialized: if two verifications of one target both took the lease the moment
        // it is free, their trials would mix and the verdict would be wrong.
        let _one = self.lease_lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.store.query_one("SELECT job_id FROM leases WHERE lease_key = ?1", &[&key])?.is_some() {
            return Ok(false);
        }
        self.emit(NewEvent::new("kernel", "lease.acquired", json!({"lease_key": key, "job_id": job_id, "purpose": purpose})).run(run).job(Some(job_id)))?;
        Ok(true)
    }

    /// Return a lease and record how long it was held, including time spent waiting for model responses.
    pub fn lease_release(&self, key: &str, run: Option<&str>) -> Result<i64> {
        let Some(l) = self.store.query_one("SELECT job_id, purpose, acquired_mono_ns FROM leases WHERE lease_key = ?1", &[&key])? else {
            return Ok(0);
        };
        let held = ((util::mono_ns() - l["acquired_mono_ns"].as_i64().unwrap_or(0)) / 1_000_000).max(0);
        self.emit(
            NewEvent::new("kernel", "lease.released", json!({"lease_key": key, "job_id": l["job_id"], "purpose": l["purpose"], "held_ms": held}))
                .run(run)
                .job(l["job_id"].as_str()),
        )?;
        Ok(held)
    }

    /// A summary of the state for humans.
    pub fn status(&self) -> Value {
        let devices: Vec<Value> = self
            .devices
            .all()
            .map(|d| {
                let mut v = d.describe();
                v["state"] = json!(self.device_state(d.id()));
                v
            })
            .collect();
        json!({
            "tool": tool_version(), "features": drivers::build_features(), "pid": std::process::id(),
            "scope_sha256": self.scope.sha256, "max_effect": self.scope.max_effect.as_str(),
            "assets": self.scope.asset_ids(), "approvals": self.approvals.list.len(),
            "sandbox": format!("{:?}", self.cfg.sandbox).to_lowercase(),
            "active_run": self.active_run().map(|r| json!({"run_id": r["run_id"], "goal": r["goal"]})),
            "graph_revision": self.store.revision().unwrap_or(0),
            "events": self.store.last_seq().unwrap_or(0),
            "devices": devices,
            "capabilities": self.caps.describe().into_iter().map(|c| json!({"name": c["name"], "effect": c["effect"], "enabled": c["enabled"], "disabled_reason": c["disabled_reason"]})).collect::<Vec<_>>(),
        })
    }
}

pub fn tool_version() -> String {
    format!("yatimata@{}", env!("CARGO_PKG_VERSION"))
}
