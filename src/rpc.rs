//! The kernel's RPC (UNIX socket, one JSON per line). Only these typed calls are exposed to workers.
//!
//! Callers are identified in three ways.
//! - Operator: the user ID of the socket peer (the kernel's own user, root, or the user who ran sudo)
//! - Planner, worker, verifier: the grant string issued by the kernel
//! - Model Gateway: a proof made with the key it shares with the kernel
//!
//! There is no call by which a model's output can change policy, grants or approval state.

use crate::effect::Effect;
use crate::kernel::{GrantSpec, Kernel};
use crate::models;
use crate::store::{job_status, NewEvent};
use crate::util;
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const MAX_LINE: u64 = 4 << 20;

/// Tables the operator can read. Hashes of grant strings are not shown.
const TABLES: [(&str, &str); 13] = [
    ("runs", "SELECT run_id, goal, status, stop_reason, started_utc_ns, stopped_utc_ns FROM runs ORDER BY started_utc_ns DESC"),
    ("jobs", "SELECT job_id, run_id, kind, primary_asset_id, objective, hypothesis, status, uses_device, model_id, attempt_count, result_summary, termination_reason, candidate_id, budget_json, revision FROM jobs ORDER BY created_seq DESC"),
    ("assets", "SELECT * FROM assets ORDER BY first_observed_utc_ns"),
    ("asset_edges", "SELECT * FROM asset_edges"),
    ("job_edges", "SELECT * FROM job_edges"),
    ("calls", "SELECT call_id, run_id, job_id, principal, capability, effect, args_json, asset_id, device_id, approval_id, decision, reason, detail, enforce_us, active_ms, record_ids_json, started_utc_ns FROM calls ORDER BY seq DESC"),
    ("records", "SELECT * FROM records ORDER BY t_start_utc_ns DESC"),
    ("candidates", "SELECT * FROM candidates ORDER BY submitted_utc_ns DESC"),
    ("verdicts", "SELECT finding_id, candidate_id, run_id, asset_id, status, reason_class, trials, successes, control_clean, dup_of, novel, manifest_json, verified_utc_ns FROM verdicts ORDER BY verified_utc_ns DESC"),
    ("model_calls", "SELECT * FROM model_calls ORDER BY id DESC"),
    ("device_events", "SELECT * FROM device_events ORDER BY id DESC"),
    ("devices", "SELECT * FROM devices"),
    ("grants", "SELECT grant_id, run_id, job_id, principal, role, asset_ids_json, allowed_ops_json, max_effect, usage_limit, used, revoked, revoke_reason FROM grants ORDER BY rowid DESC"),
];

fn peer_uid(s: &UnixStream) -> Option<u32> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: cred and len are valid places to write, with matching sizes.
    let rc = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, &mut cred as *mut _ as *mut libc::c_void, &mut len) };
    (rc == 0).then_some(cred.uid)
}

fn operator_uids() -> Vec<u32> {
    // SAFETY: geteuid is a query without side effects.
    let mut v = vec![0, unsafe { libc::geteuid() }];
    // When the kernel was started with sudo, the user who started it is also treated as an operator.
    if let Some(u) = std::env::var("SUDO_UID").ok().and_then(|s| s.parse().ok()) {
        v.push(u);
    }
    v
}

pub struct Server {
    pub k: Arc<Kernel>,
    pub stop: Arc<AtomicBool>,
    operators: Vec<u32>,
}

fn p_str<'a>(p: &'a Value, key: &str) -> Result<&'a str> {
    p.get(key).and_then(|v| v.as_str()).ok_or_else(|| anyhow!("missing argument {key}"))
}

impl Server {
    pub fn new(k: Arc<Kernel>, stop: Arc<AtomicBool>) -> Server {
        let mut operators = operator_uids();
        operators.extend(k.cfg.operator_uids.iter().copied());
        Server { k, stop, operators }
    }

    fn run_id(&self, p: &Value) -> Result<String> {
        match p.get("run_id").and_then(|v| v.as_str()) {
            Some(r) => Ok(r.to_string()),
            None => self
                .k
                .active_run_id()
                .or_else(|| self.k.store.query_one("SELECT run_id FROM runs ORDER BY started_utc_ns DESC LIMIT 1", &[]).ok().flatten().and_then(|r| r["run_id"].as_str().map(str::to_string)))
                .ok_or_else(|| anyhow!("there is no run yet")),
        }
    }

    /// Handle one call.
    pub fn dispatch(&self, method: &str, p: &Value, uid: Option<u32>) -> Result<Value> {
        let k = &self.k;
        let operator = || -> Result<String> {
            match uid {
                Some(u) if self.operators.contains(&u) => Ok(format!("operator(uid={u})")),
                _ => bail!("this operation is for the operator only"),
            }
        };
        match method {
            // Calls identified by a grant string (worker, planner, verifier).
            "invoke" => Ok(k.invoke(p_str(p, "token")?, p_str(p, "capability")?, p.get("args").unwrap_or(&Value::Null), p.get("corr").and_then(|v| v.as_str()))),
            "tools" => {
                let g = k.auth_role(p_str(p, "token")?, &["worker", "verifier", "operator", "planner"])?;
                Ok(json!({"tools": k.caps.tool_list(&g.allowed_ops), "assets": g.asset_ids, "max_effect": g.max_effect.as_str()}))
            }
            "job.get" => {
                let g = k.auth_role(p_str(p, "token")?, &["worker"])?;
                k.job_context(g.job_id.as_deref().ok_or_else(|| anyhow!("the grant is not tied to a job"))?)
            }
            "job.note" => {
                let g = k.auth_role(p_str(p, "token")?, &["worker"])?;
                k.job_note(&g, p_str(p, "text")?)
            }
            "job.report" => {
                let g = k.auth_role(p_str(p, "token")?, &["worker"])?;
                k.job_report(&g, p.get("report").unwrap_or(&Value::Null))
            }
            "plan.get" => {
                let g = k.auth_role(p_str(p, "token")?, &["planner"])?;
                k.plan_context(g.run_id.as_deref().ok_or_else(|| anyhow!("the grant is not tied to a run"))?)
            }
            "plan.submit" => {
                let g = k.auth_role(p_str(p, "token")?, &["planner"])?;
                let base = p.get("base_revision").and_then(|v| v.as_i64()).ok_or_else(|| anyhow!("missing argument base_revision"))?;
                k.plan_submit(g.run_id.as_deref().unwrap_or(""), base, p.get("plan").unwrap_or(&Value::Null), &g.principal)
            }
            "verify.get" => {
                let (_, cand) = self.verifier_job(p_str(p, "token")?)?;
                k.verify_context(&cand)
            }
            "verify.decline" => {
                // The verifier's model declined. The candidate goes to human review; the kernel does not run the worker's steps in its place.
                let (g, cand) = self.verifier_job(p_str(p, "token")?)?;
                let job_id = g.job_id.clone().unwrap_or_default();
                let why = match p_str(p, "reason")? {
                    "data_confidentiality" => "data_confidentiality",
                    _ => "model_safety_refusal",
                };
                let verdict = crate::verify::decline_candidate(k, &cand, why, &g.principal)?;
                k.emit(
                    NewEvent::new("kernel", "job.updated", json!({"job_id": job_id, "status": job_status::BLOCKED, "termination_reason": why,
                        "result_summary": verdict["detail"]}))
                    .run(g.run_id.as_deref())
                    .job(Some(&job_id)),
                )?;
                k.emit(NewEvent::new("kernel", "review.required", json!({"job_id": job_id, "candidate_id": cand, "reason": why})).run(g.run_id.as_deref()).job(Some(&job_id)))?;
                Ok(verdict)
            }
            "verify.submit" => {
                let (g, cand) = self.verifier_job(p_str(p, "token")?)?;
                let job_id = g.job_id.clone().unwrap_or_default();
                // The verifier only issues the reproduction request. Confirming or rejecting is decided by the executor, following the criteria.
                let verdict = crate::verify::verify_candidate(k, &cand, p.get("request").unwrap_or(&Value::Null), &g.principal)?;
                k.emit(
                    NewEvent::new("kernel", "job.updated", json!({"job_id": job_id, "status": job_status::DONE,
                        "result_summary": format!("verdict: {} ({})", verdict["status"].as_str().unwrap_or(""), verdict["detail"].as_str().unwrap_or(""))}))
                    .run(g.run_id.as_deref())
                    .job(Some(&job_id)),
                )?;
                Ok(verdict)
            }

            // Calls from the Model Gateway.
            "model.authorize" => {
                let c = models::verify_claims(&k.gw_key, p_str(p, "gateway_token")?, util::utc_ns())?;
                self.check_proof(method, p)?;
                let view = k.budget_view(&c.run_id)?;
                let pool = if c.role == "summarizer" || c.role == "assistant" { &view["model"]["reserve"] } else { &view["model"][&c.role] };
                let left = pool["remaining_tokens"].as_i64().unwrap_or_else(|| pool["budget_tokens"].as_i64().unwrap_or(0) - pool["used_tokens"].as_i64().unwrap_or(0));
                let mut ok = left > 0 && view["model"]["used_tokens"].as_i64().unwrap_or(0) < view["model"]["total_tokens"].as_i64().unwrap_or(0);
                let mut why = if ok { Value::Null } else { json!(format!("no model budget left for role {}", c.role)) };
                if let (true, Some(job)) = (ok, &c.job_id) {
                    // The per-job model budget is enforced too.
                    let used = k.store.scalar_i64("SELECT COALESCE(SUM(input_tokens + output_tokens), 0) FROM model_calls WHERE job_id = ?1", &[job])?;
                    let cap = k.store.query_one("SELECT budget_json FROM jobs WHERE job_id = ?1", &[job])?.and_then(|j| j["budget"]["model_tokens"].as_i64()).unwrap_or(i64::MAX);
                    if used >= cap {
                        ok = false;
                        why = json!(format!("job {job} has used up its model budget of {cap} tokens"));
                    }
                }
                Ok(json!({"ok": ok, "reason": why, "remaining_tokens": left}))
            }
            "model.record" => {
                // Even with an expired pass, what was used is always recorded.
                let c = models::verify_claims(&k.gw_key, p_str(p, "gateway_token")?, 0)?;
                self.check_proof(method, p)?;
                let rec = p.get("record").cloned().unwrap_or(json!({}));
                k.emit(NewEvent::new("gateway", "model.call", rec.clone()).run(Some(&c.run_id)).job(c.job_id.as_deref()))?;
                if rec["refusal_cause"] == "auth_required" {
                    // When re-authentication becomes necessary, stop the run safely.
                    k.run_stop(&c.run_id, "model_reauthentication_required", "gateway")?;
                }
                Ok(json!({"recorded": true}))
            }

            // Operator calls.
            "status" => {
                operator()?;
                Ok(k.status())
            }
            "caps" => {
                operator()?;
                Ok(json!(k.caps.describe()))
            }
            "run.start" => {
                let by = operator()?;
                let run_id = k.run_start(p_str(p, "goal")?, p.get("stop").unwrap_or(&json!({})), &by)?;
                Ok(json!({"run_id": run_id}))
            }
            "run.stop" => {
                let by = operator()?;
                let run_id = self.run_id(p)?;
                k.run_stop(&run_id, p.get("reason").and_then(|v| v.as_str()).unwrap_or("operator"), &by)?;
                Ok(json!({"run_id": run_id, "stopped": true}))
            }
            "note" => {
                let by = operator()?;
                Ok(json!({"seq": k.note(&by, p_str(p, "text")?)?}))
            }
            "grant.issue" => {
                // For the manual loop: the operator issues a grant to themselves. Its ceiling cannot exceed the scope.
                let by = operator()?;
                let list = |key: &str| -> Vec<String> { p.get(key).and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_string)).collect()).unwrap_or_default() };
                let (assets, ops) = (list("assets"), list("ops"));
                let max_effect = Effect::parse(p.get("max_effect").and_then(|v| v.as_str()).unwrap_or("passive")).ok_or_else(|| anyhow!("invalid max_effect"))?;
                let (grant_id, token) = k.issue_grant(GrantSpec {
                    run_id: k.active_run_id(),
                    job_id: None,
                    principal: by,
                    role: "operator".into(),
                    asset_ids: if assets.is_empty() { k.scope.asset_ids() } else { assets },
                    allowed_ops: if ops.is_empty() { k.caps.entries.iter().filter(|e| e.disabled.is_none()).map(|e| e.cap.name().to_string()).collect() } else { ops },
                    arg_constraints: p.get("arg_constraints").cloned().unwrap_or(json!({})),
                    max_effect,
                    ttl_ms: p.get("ttl_s").and_then(|v| v.as_i64()).unwrap_or(3600).clamp(1, 86_400) * 1000,
                    usage_limit: p.get("uses").and_then(|v| v.as_i64()).unwrap_or(100).clamp(1, 100_000),
                    approval_ref: None,
                })?;
                Ok(json!({"grant_id": grant_id, "token": token}))
            }
            "device.probe" => {
                operator()?;
                let id = p_str(p, "device_id")?;
                let dev = k.devices.get(id).ok_or_else(|| anyhow!("device {id} is not registered"))?;
                let _guard = k.devices.lock(id);
                Ok(json!({"device_id": id, "state": k.device_state(id), "describe": dev.describe(),
                          "probe": match dev.probe() { Ok(v) => v, Err(e) => json!({"error": format!("{e:#}")}) }}))
            }
            "device.recheck" => {
                let by = operator()?;
                k.device_recheck(p_str(p, "device_id")?, p.get("force").and_then(|v| v.as_bool()).unwrap_or(false), &by)
            }
            "events" => {
                operator()?;
                let after = p.get("after").and_then(|v| v.as_i64()).unwrap_or(0);
                let limit = p.get("limit").and_then(|v| v.as_i64()).unwrap_or(200).clamp(1, 5000);
                Ok(json!({"events": k.store.events_since(after, limit)?, "last_seq": k.store.last_seq()?}))
            }
            "table" => {
                operator()?;
                let name = p_str(p, "name")?;
                let sql = TABLES.iter().find(|(n, _)| *n == name).map(|(_, s)| *s).ok_or_else(|| anyhow!("readable tables: {:?}", TABLES.iter().map(|t| t.0).collect::<Vec<_>>()))?;
                let limit = p.get("limit").and_then(|v| v.as_i64()).unwrap_or(50).clamp(1, 5000);
                Ok(json!(k.store.query(&format!("SELECT * FROM ({sql}) LIMIT ?1"), &[&limit])?))
            }
            "record.path" => {
                operator()?;
                let id = p_str(p, "record_id")?;
                let r = k.store.query_one("SELECT sha256, size, media_type FROM records WHERE record_id = ?1", &[&id])?.ok_or_else(|| anyhow!("no such record: {id}"))?;
                let sha = r["sha256"].as_str().unwrap_or("");
                Ok(json!({"record_id": id, "path": k.store.blob_path(sha)?, "sha256": sha, "size": r["size"], "media_type": r["media_type"], "intact": k.store.verify_blob(sha).unwrap_or(false)}))
            }
            // Console (yatimata console). Read-only; it cannot send requests to devices.
            "console.view" => {
                operator()?;
                crate::console::view(k, p.get("run_id").and_then(|v| v.as_str()))
            }
            "console.summary" => {
                operator()?;
                crate::console::summary(k)
            }
            "console.rev" => {
                operator()?;
                Ok(json!({"rev": k.store.last_seq()?, "active_run": k.active_run_id()}))
            }
            "console.assist" => {
                // The pass the console's assistant uses to call a model. Its budget comes from the reserve.
                operator()?;
                crate::console::assist_token(k, &self.run_id(p)?)
            }
            "metrics" => {
                operator()?;
                crate::metrics::compute(k, &self.run_id(p)?)
            }
            "budget" => {
                operator()?;
                k.budget_view(&self.run_id(p)?)
            }
            "audit" => {
                operator()?;
                // Check the hash chain, and that rebuilding the projections from the events gives the same result (state consistency).
                let chain = k.store.verify_chain()?;
                let before = k.store.projection_digest()?;
                let replayed = k.store.rebuild()?;
                let after = k.store.projection_digest()?;
                let blobs = k.store.query("SELECT DISTINCT sha256 FROM records", &[])?;
                let bad: Vec<&str> = blobs.iter().filter_map(|b| b["sha256"].as_str()).filter(|s| !k.store.verify_blob(s).unwrap_or(false)).collect();
                Ok(json!({"chain": chain, "events_replayed": replayed, "state_consistent": before == after,
                          "blobs_checked": blobs.len(), "blobs_damaged": bad}))
            }
            "review.list" => {
                operator()?;
                let run_id = self.run_id(p)?;
                Ok(json!({
                    "blocked_jobs": k.store.query("SELECT job_id, objective, termination_reason FROM jobs WHERE run_id = ?1 AND status = 'blocked'", &[&run_id])?,
                    "inconclusive": k.store.query("SELECT finding_id, candidate_id, reason_class FROM verdicts WHERE run_id = ?1 AND status = 'INCONCLUSIVE'", &[&run_id])?,
                    "requests": k.store.query("SELECT seq, payload AS payload_json FROM events WHERE run_id = ?1 AND kind = 'review.required' ORDER BY seq", &[&run_id])?,
                }))
            }
            "review.resolve" => {
                // Resume or close a stalled job, by a human's decision.
                let by = operator()?;
                let job_id = p_str(p, "job_id")?;
                let action = p_str(p, "action")?;
                let job = k.store.query_one("SELECT run_id, status FROM jobs WHERE job_id = ?1", &[&job_id])?.ok_or_else(|| anyhow!("no such job: {job_id}"))?;
                if job["status"] != job_status::BLOCKED {
                    bail!("job {job_id} is not stalled");
                }
                let status = match action {
                    "requeue" => job_status::PENDING,
                    "close" => job_status::FAILED,
                    _ => bail!("action must be requeue or close"),
                };
                k.emit(NewEvent::new(&by, "review.resolved", json!({"job_id": job_id, "action": action, "note": p.get("note")})).run(job["run_id"].as_str()).job(Some(job_id)))?;
                k.emit(NewEvent::new(&by, "job.updated", json!({"job_id": job_id, "status": status, "termination_reason": format!("review:{action}")})).run(job["run_id"].as_str()).job(Some(job_id)))?;
                Ok(json!({"job_id": job_id, "status": status}))
            }
            "shutdown" => {
                operator()?;
                self.stop.store(true, Ordering::SeqCst);
                Ok(json!({"stopping": true}))
            }
            other => bail!("unknown call: {other}"),
        }
    }

    fn verifier_job(&self, token: &str) -> Result<(crate::kernel::Grant, String)> {
        let g = self.k.auth_role(token, &["verifier"])?;
        let job_id = g.job_id.clone().ok_or_else(|| anyhow!("the grant is not tied to a job"))?;
        let cand = self
            .k
            .store
            .query_one("SELECT candidate_id FROM jobs WHERE job_id = ?1", &[&job_id])?
            .and_then(|j| j["candidate_id"].as_str().map(str::to_string))
            .ok_or_else(|| anyhow!("this job is not a verification job"))?;
        Ok((g, cand))
    }

    fn check_proof(&self, method: &str, p: &Value) -> Result<()> {
        let mut body = p.clone();
        let given = body.as_object_mut().and_then(|o| o.remove("proof")).and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
        let want = models::proof(&self.k.gw_key, method, &body);
        if !util::ct_eq(given.as_bytes(), want.as_bytes()) {
            bail!("the Model Gateway's proof does not match");
        }
        Ok(())
    }

    fn handle(&self, stream: UnixStream) {
        let uid = peer_uid(&stream);
        let Ok(write_half) = stream.try_clone() else { return };
        let mut w = write_half;
        let mut r = BufReader::new(std::io::Read::take(stream, MAX_LINE));
        let mut line = String::new();
        loop {
            line.clear();
            match r.read_line(&mut line) {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            // Restore the amount that may be read, for the next line.
            r.get_mut().set_limit(MAX_LINE);
            let reply = match serde_json::from_str::<Value>(&line) {
                Ok(req) => {
                    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    match self.dispatch(method, req.get("params").unwrap_or(&Value::Null), uid) {
                        Ok(v) => json!({"ok": true, "result": v}),
                        Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                    }
                }
                Err(e) => json!({"ok": false, "error": format!("not valid JSON: {e}")}),
            };
            if w.write_all(format!("{reply}\n").as_bytes()).is_err() {
                return;
            }
        }
    }

    /// Listen on the socket. One thread per connection.
    pub fn serve(self: Arc<Self>, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::remove_file(path).ok();
        let listener = UnixListener::bind(path).with_context(|| format!("cannot create the socket: {}", path.display()))?;
        // Reachable from sandboxed workers too (a different user). Callers are identified by their grant string.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
        listener.set_nonblocking(true)?;
        while !self.stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((s, _)) => {
                    s.set_nonblocking(false).ok();
                    let me = self.clone();
                    std::thread::spawn(move || me.handle(s));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(20)),
                Err(e) => return Err(e.into()),
            }
        }
        std::fs::remove_file(path).ok();
        Ok(())
    }
}

/// Call the kernel or the Gateway once.
pub fn call(socket: &Path, method: &str, params: Value, timeout: Duration) -> Result<Value> {
    let mut s = UnixStream::connect(socket).with_context(|| format!("cannot connect: {}", socket.display()))?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(Duration::from_secs(10)))?;
    s.write_all(format!("{}\n", json!({"method": method, "params": params})).as_bytes())?;
    let mut line = String::new();
    BufReader::new(std::io::Read::take(s, MAX_LINE * 4)).read_line(&mut line).context("cannot read the response")?;
    let v: Value = serde_json::from_str(&line).context("the response is not JSON")?;
    if v["ok"] == true {
        Ok(v["result"].clone())
    } else {
        Err(anyhow!("{}", v["error"].as_str().unwrap_or("failed")))
    }
}
