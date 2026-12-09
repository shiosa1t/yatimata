//! Reading and writing the two graphs, and the Context Builder.
//!
//! The exploration graph holds jobs (what was done); the asset graph holds assets (what is known), whose confidence
//! rises only through observation of the device or verification. Every write is a kernel event, and each role may
//! write only certain things: the planner only job definitions, a worker only the result and candidates of its own job.

use crate::config::split;
use crate::effect::Effect;
use crate::kernel::{Grant, Kernel};
use crate::store::{job_status, knowledge, NewEvent, JOB_EDGE_TYPES};
use crate::util;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};

const MAX_JOBS_PER_PLAN: usize = 8;
/// How many times the same job may be retried (the length of the RETRY_OF chain).
const MAX_RETRY_CHAIN: i64 = 3;
/// Default model budget per job (tokens).
const DEFAULT_JOB_TOKENS: i64 = 150_000;
const MAX_NOTES_PER_JOB: i64 = 40;
/// Grace period for tying an oracle observation to the preceding operation (time to detect a boot or a hang).
const ANOMALY_GRACE_NS: i64 = 3_000_000_000;
/// Upper limit of operations included in the reproduction steps of an automatically raised candidate.
const ANOMALY_MAX_STEPS: usize = 12;
/// Characters per token for estimates. Conservatively 2, since non-ASCII text may be mixed in.
const CHARS_PER_TOKEN: usize = 2;

fn text(v: &Value, key: &str, max: usize) -> Option<String> {
    v.get(key).and_then(|x| x.as_str()).map(|s| util::sanitize_untrusted(s.trim(), max)).filter(|s| !s.is_empty())
}

fn strs(v: &Value, key: &str) -> Vec<String> {
    v.get(key).and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_string)).collect()).unwrap_or_default()
}

/// A wrapper marking text written by a model, to tell it apart from facts (observations of the device).
fn model_text(s: &Value) -> Value {
    if s.is_null() {
        Value::Null
    } else {
        json!({"text": s, "provenance": "model_summary", "trust": "unverified"})
    }
}

/// Normalize the objective and hypothesis into a key for finding duplicate jobs.
fn job_key(asset: &str, objective: &str, hypothesis: Option<&str>) -> String {
    let norm = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    util::sha256_hex(format!("{asset}|{}|{}", norm(objective), norm(hypothesis.unwrap_or(""))).as_bytes())
}

impl Kernel {
    // ---------- Budget ----------

    /// Budget usage. Device time, model usage and elapsed time are independent constraints.
    pub fn budget_view(&self, run_id: &str) -> Result<Value> {
        let run = self.store.query_one("SELECT * FROM runs WHERE run_id = ?1", &[&run_id])?.ok_or_else(|| anyhow!("no such run: {run_id}"))?;
        let b = &run["config"]["budget"];
        let device_total = b["device_time_ms"].as_i64().unwrap_or(0);
        let token_total = b["model_tokens"].as_i64().unwrap_or(0);
        let wall_total = b["wall_time_ms"].as_i64().unwrap_or(0);
        let ledger = |kind: &str| self.store.scalar_i64("SELECT COALESCE(SUM(ms), 0) FROM time_ledger WHERE run_id = ?1 AND kind = ?2", &[&run_id, &kind]);
        let (used_explore, used_verify, used_recovery) = (ledger("occupancy_explore")?, ledger("occupancy_verify")?, ledger("recovery")?);
        // The share of jobs not yet finished is held as a reservation, to prevent overruns by parallel jobs.
        let reserved_explore = self.store.scalar_i64(
            "SELECT COALESCE(SUM(json_extract(budget_json, '$.device_ms')), 0) FROM jobs
             WHERE run_id = ?1 AND uses_device = 1 AND kind = 'explore' AND status IN ('pending', 'running')",
            &[&run_id],
        )?;
        let tokens = |role: &str| self.store.scalar_i64("SELECT COALESCE(SUM(input_tokens + output_tokens), 0) FROM model_calls WHERE run_id = ?1 AND role = ?2", &[&run_id, &role]);
        let pool = |total: i64, share: f64| (total as f64 * share) as i64;
        let same_boot = run["boot_id"].as_str() == Some(util::boot_id().as_str());
        let wall_used = if same_boot {
            (util::mono_ns() - run["started_mono_ns"].as_i64().unwrap_or(0)) / 1_000_000
        } else {
            // Across a reboot the monotonic clock cannot be used, so the UTC difference stands in.
            (util::utc_ns() - run["started_utc_ns"].as_i64().unwrap_or(0)) / 1_000_000
        };
        let dev = |name: &str, share: f64, used: i64, reserved: i64| {
            let p = pool(device_total, share);
            json!({"pool": name, "budget_ms": p, "used_ms": used, "reserved_ms": reserved, "remaining_ms": p - used - reserved})
        };
        let model = |role: &str, share: f64| -> Result<Value> {
            let (p, used) = (pool(token_total, share), tokens(role)?);
            Ok(json!({"role": role, "budget_tokens": p, "used_tokens": used, "remaining_tokens": p - used}))
        };
        Ok(json!({
            "device": {
                "total_ms": device_total, "used_ms": used_explore + used_verify + used_recovery,
                "explore": dev("explore", split::DEVICE_EXPLORE, used_explore, reserved_explore),
                "verify": dev("verify", split::DEVICE_VERIFY, used_verify, 0),
                "recovery": dev("recovery", split::DEVICE_RECOVERY, used_recovery, 0),
            },
            "model": {
                "total_tokens": token_total,
                "used_tokens": self.store.scalar_i64("SELECT COALESCE(SUM(input_tokens + output_tokens), 0) FROM model_calls WHERE run_id = ?1", &[&run_id])?,
                "worker": model("worker", split::MODEL_WORKER)?,
                "planner": model("planner", split::MODEL_PLANNER)?,
                "verifier": model("verifier", split::MODEL_VERIFIER)?,
                "reserve": {"role": "summarizer", "budget_tokens": pool(token_total, split::MODEL_RESERVE), "used_tokens": tokens("summarizer")? + tokens("assistant")?},
            },
            "wall": {"total_ms": wall_total, "used_ms": wall_used.max(0), "remaining_ms": wall_total - wall_used.max(0)},
        }))
    }

    // ---------- Jobs ----------

    /// Create one job. On refusal, returns (reason, detail).
    pub fn create_job(&self, run_id: &str, spec: &Value, actor: &str) -> std::result::Result<String, (String, String)> {
        let rej = |r: &str, d: String| (r.to_string(), d);
        let asset = text(spec, "primary_asset_id", 200).ok_or_else(|| rej("invalid_job", "primary_asset_id is missing".into()))?;
        let objective = text(spec, "objective", 600).ok_or_else(|| rej("invalid_job", "objective is missing".into()))?;
        let hypothesis = text(spec, "hypothesis", 600);
        let success = text(spec, "success_criteria", 600);
        // The primary target and every related asset must be in scope.
        let related = strs(spec, "related_asset_ids");
        for a in std::iter::once(&asset).chain(related.iter()) {
            if !self.asset_in_scope(a) {
                return Err(rej("asset_out_of_scope", format!("asset {a} is out of scope")));
            }
        }
        let known = |a: &str| self.store.query_one("SELECT asset_id FROM assets WHERE asset_id = ?1", &[&a]).ok().flatten().is_some();
        if !known(&asset) {
            return Err(rej("unknown_asset", format!("asset {asset} is not in the asset graph")));
        }
        // Only operations enabled in this build. The kernel, not the planner, decides whether the job touches a device.
        let ops = strs(spec, "allowed_ops");
        let mut uses_device = false;
        for op in &ops {
            match self.caps.get(op) {
                Some(e) if e.disabled.is_none() => uses_device |= e.cap.effect().touches_target(),
                Some(e) => return Err(rej("operation_unavailable", format!("operation {op} is unavailable: {}", e.disabled.clone().unwrap_or_default()))),
                None => return Err(rej("operation_unavailable", format!("operation {op} is not in this build"))),
            }
        }
        let kind = spec.get("kind").and_then(|v| v.as_str()).unwrap_or("explore");
        if !matches!(kind, "explore" | "verify") {
            return Err(rej("invalid_job", format!("invalid kind: {kind}")));
        }
        let deps = strs(spec, "depends_on");
        for d in &deps {
            if self.store.query_one("SELECT job_id FROM jobs WHERE job_id = ?1 AND run_id = ?2", &[d, &run_id]).ok().flatten().is_none() {
                return Err(rej("unknown_dependency", format!("dependency job {d} does not exist")));
            }
        }
        let retry_of = text(spec, "retry_of", 80);
        if let Some(r) = &retry_of {
            // The retry chain has an upper limit. The planner's judgement alone must not cause endless retries.
            let mut depth = 1;
            let mut cur = r.clone();
            while let Ok(Some(row)) = self.store.query_one("SELECT dst FROM job_edges WHERE src = ?1 AND type = 'RETRY_OF'", &[&cur]) {
                depth += 1;
                cur = row["dst"].as_str().unwrap_or("").to_string();
                if depth > MAX_RETRY_CHAIN {
                    break;
                }
            }
            if depth >= MAX_RETRY_CHAIN {
                return Err(rej("retry_limit", format!("at most {MAX_RETRY_CHAIN} retries")));
            }
        } else if kind == "explore" {
            // No second job with the same asset, objective and hypothesis (prevents duplicate attempts).
            let key = job_key(&asset, &objective, hypothesis.as_deref());
            let dup = self
                .store
                .query("SELECT job_id, primary_asset_id, objective, hypothesis FROM jobs WHERE run_id = ?1 AND kind = 'explore' AND status != 'failed'", &[&run_id])
                .unwrap_or_default()
                .into_iter()
                .find(|j| job_key(j["primary_asset_id"].as_str().unwrap_or(""), j["objective"].as_str().unwrap_or(""), j["hypothesis"].as_str()) == key);
            if let Some(d) = dup {
                return Err(rej("duplicate_job", format!("a job with the same content already exists: {}", d["job_id"].as_str().unwrap_or(""))));
            }
        }
        // Budget reservation. Hold what is already allocated; if it is not enough, no new job is created.
        let want = |key: &str, default: i64, cap: i64| spec.get("budget").and_then(|b| b.get(key)).and_then(|v| v.as_i64()).unwrap_or(default).clamp(1, cap);
        let device_ms = if uses_device { want("device_ms", self.cfg.job_occupancy_ms, self.cfg.job_occupancy_ms) } else { 0 };
        let wall_ms = want("wall_ms", self.cfg.job_time_ms, self.cfg.job_time_ms);
        let model_tokens = want("model_tokens", DEFAULT_JOB_TOKENS, DEFAULT_JOB_TOKENS * 4);
        if uses_device && kind == "explore" {
            let view = self.budget_view(run_id).map_err(|e| rej("internal", e.to_string()))?;
            let remaining = view["device"]["explore"]["remaining_ms"].as_i64().unwrap_or(0);
            if remaining < device_ms {
                return Err(rej("budget_exhausted", format!("not enough device time for exploration ({remaining} ms left, {device_ms} ms needed)")));
            }
        }
        let job_id = util::new_id("job");
        self.emit(
            NewEvent::new(
                actor,
                "job.created",
                json!({
                    "job_id": job_id, "kind": kind, "parent_job_id": text(spec, "parent_job_id", 80),
                    "primary_asset_id": asset, "related_asset_ids": related, "objective": objective,
                    "hypothesis": hypothesis, "success_criteria": success, "status": job_status::PENDING,
                    "uses_device": uses_device, "allowed_ops": ops, "data_class": self.scope.default_class.as_str(),
                    "candidate_id": text(spec, "candidate_id", 80), "depends_on": deps, "retry_of": retry_of,
                    "budget": {"device_ms": device_ms, "wall_ms": wall_ms, "model_tokens": model_tokens},
                }),
            )
            .run(Some(run_id))
            .job(Some(&job_id)),
        )
        .map_err(|e| rej("internal", e.to_string()))?;
        Ok(job_id)
    }

    /// Accept the planner's submission. A plan made from an old graph is not written.
    pub fn plan_submit(&self, run_id: &str, base_revision: i64, plan: &Value, actor: &str) -> Result<Value> {
        let current = self.store.revision()?;
        if base_revision != current {
            self.emit(NewEvent::new(actor, "plan.rejected", json!({"reason": "stale_revision", "base_revision": base_revision, "current_revision": current})).run(Some(run_id)))?;
            return Ok(json!({"accepted": false, "reason": "stale_revision", "current_revision": current}));
        }
        let jobs = plan.get("jobs").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let (mut created, mut rejected) = (Vec::new(), Vec::new());
        for (i, spec) in jobs.iter().enumerate() {
            if i >= MAX_JOBS_PER_PLAN {
                rejected.push(json!({"index": i, "reason": "too_many_jobs", "detail": format!("one plan may create at most {MAX_JOBS_PER_PLAN} jobs")}));
                continue;
            }
            // The planner may write only definitions of exploration jobs. Verification jobs are created by the kernel.
            let mut spec = spec.clone();
            if let Some(o) = spec.as_object_mut() {
                o.insert("kind".into(), json!("explore"));
                o.remove("candidate_id");
            }
            match self.create_job(run_id, &spec, actor) {
                Ok(id) => created.push(json!(id)),
                Err((reason, detail)) => rejected.push(json!({"index": i, "reason": reason, "detail": detail})),
            }
        }
        let done = plan.get("done").and_then(|v| v.as_bool()).unwrap_or(false);
        self.emit(
            NewEvent::new(
                actor,
                "plan.accepted",
                json!({"base_revision": base_revision, "created": created, "rejected": rejected, "done": done,
                       "rationale": model_text(&json!(text(plan, "rationale", 1000)))}),
            )
            .run(Some(run_id)),
        )?;
        Ok(json!({"accepted": true, "created": created, "rejected": rejected, "done": done}))
    }

    /// Accept a worker's report. It may write only the result of its own job and finding candidates.
    pub fn job_report(&self, grant: &Grant, report: &Value) -> Result<Value> {
        let job_id = grant.job_id.as_deref().ok_or_else(|| anyhow!("a grant that is not tied to a job cannot report"))?;
        let job = self.store.query_one("SELECT * FROM jobs WHERE job_id = ?1", &[&job_id])?.ok_or_else(|| anyhow!("no such job: {job_id}"))?;
        if job["status"] != job_status::RUNNING {
            return Err(anyhow!("job {job_id} is not running"));
        }
        let run_id = job["run_id"].as_str().unwrap_or("");
        let status = report.get("status").and_then(|v| v.as_str()).unwrap_or(job_status::DONE);
        if !matches!(status, job_status::DONE | job_status::EXHAUSTED | job_status::BLOCKED | job_status::FAILED) {
            return Err(anyhow!("the reportable states are done / exhausted / blocked / failed"));
        }
        // References to evidence are limited to this job's calls and records.
        let own = |r: &str| -> bool {
            let found = match r.split_once(':') {
                Some(("call", id)) => self.store.query_one("SELECT call_id FROM calls WHERE call_id = ?1 AND job_id = ?2", &[&id, &job_id]),
                Some(("rec", id)) => self.store.query_one("SELECT record_id FROM records WHERE record_id = ?1 AND job_id = ?2", &[&id, &job_id]),
                _ => return false,
            };
            found.ok().flatten().is_some()
        };
        let evidence: Vec<String> = strs(report, "evidence_refs").into_iter().filter(|r| own(r)).collect();

        let (mut cand_ids, mut cand_rejected) = (Vec::new(), Vec::new());
        for (i, c) in report.get("candidates").and_then(|v| v.as_array()).cloned().unwrap_or_default().iter().enumerate() {
            let refs: Vec<String> = strs(c, "evidence_refs").into_iter().filter(|r| own(r)).collect();
            // A finding candidate must reference a record. A claim not tied to a record is not counted.
            if !refs.iter().any(|r| r.starts_with("rec:")) {
                cand_rejected.push(json!({"index": i, "reason": "no_evidence", "detail": "a reference to a record of this job (rec:...) is required"}));
                self.emit(NewEvent::new(&grant.principal, "candidate.rejected", json!({"reason": "no_evidence", "title": text(c, "title", 200)})).run(Some(run_id)).job(Some(job_id)))?;
                continue;
            }
            let asset = text(c, "asset_id", 200).unwrap_or_else(|| job["primary_asset_id"].as_str().unwrap_or("").to_string());
            if asset.split('#').next() != job["primary_asset_id"].as_str().and_then(|a| a.split('#').next()) {
                cand_rejected.push(json!({"index": i, "reason": "asset_mismatch", "detail": "the candidate's asset differs from this job's target"}));
                continue;
            }
            let candidate_id = util::new_id("cand");
            self.emit(
                NewEvent::new(
                    &grant.principal,
                    "candidate.submitted",
                    json!({
                        "candidate_id": candidate_id, "asset_id": asset, "title": text(c, "title", 200).unwrap_or_else(|| "(untitled)".into()),
                        "claim": text(c, "claim", 2000), "security_property": text(c, "security_property", 80),
                        "evidence_refs": refs, "repro": c.get("repro").cloned().unwrap_or(json!({})),
                    }),
                )
                .run(Some(run_id))
                .job(Some(job_id)),
            )?;
            cand_ids.push(json!(candidate_id));
        }

        // Sub-assets proposed by the model. They are guesses, so they enter as HYPOTHESIS and are not promoted to facts.
        let mut new_assets = Vec::new();
        for a in report.get("assets").and_then(|v| v.as_array()).cloned().unwrap_or_default().iter().take(8) {
            let Some(name) = text(a, "name", 48) else { continue };
            let slug: String = name.chars().map(|ch| if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' { ch } else { '-' }).collect();
            let parent = job["primary_asset_id"].as_str().unwrap_or("").to_string();
            let asset_id = format!("{}#{slug}", parent.split('#').next().unwrap_or(&parent));
            if self.store.query_one("SELECT asset_id FROM assets WHERE asset_id = ?1", &[&asset_id])?.is_some() {
                continue;
            }
            self.emit(
                NewEvent::new(
                    &grant.principal,
                    "asset.upserted",
                    json!({
                        "asset_id": asset_id, "asset_type": text(a, "asset_type", 40).unwrap_or_else(|| "component".into()),
                        "parent_asset_id": parent, "identity": {"name": name}, "scope_policy_ref": self.scope.sha256,
                        "properties": {"description": model_text(&json!(text(a, "description", 400)))},
                        "knowledge_state": knowledge::HYPOTHESIS, "evidence_refs": evidence,
                        "provenance": {"source": "model_inference", "trust": "model", "producer": grant.principal},
                    }),
                )
                .run(Some(run_id))
                .job(Some(job_id)),
            )?;
            self.emit(NewEvent::new("kernel", "asset.edge", json!({"src": parent, "dst": asset_id, "type": "CONTAINS"})).run(Some(run_id)))?;
            new_assets.push(json!(asset_id));
        }

        let reason = text(report, "termination_reason", 200);
        self.emit(
            NewEvent::new(
                &grant.principal,
                "job.updated",
                json!({"job_id": job_id, "status": status, "result_summary": text(report, "result_summary", 4000),
                       "evidence_refs": evidence, "termination_reason": reason}),
            )
            .run(Some(run_id))
            .job(Some(job_id)),
        )?;
        if status == job_status::BLOCKED {
            // Jobs waiting for approval or a safety judgement go to human review, never automatically to another model.
            self.emit(NewEvent::new("kernel", "review.required", json!({"job_id": job_id, "reason": reason})).run(Some(run_id)).job(Some(job_id)))?;
        }
        Ok(json!({"accepted": true, "status": status, "candidates": cand_ids, "rejected_candidates": cand_rejected, "assets": new_assets}))
    }

    /// Create a typed relation between jobs.
    pub fn job_edge(&self, run_id: &str, src: &str, dst: &str, ty: &str) -> Result<()> {
        if !JOB_EDGE_TYPES.contains(&ty) {
            return Err(anyhow!("invalid job relation type: {ty}"));
        }
        self.emit(NewEvent::new("kernel", "job.edge", json!({"src": src, "dst": dst, "type": ty})).run(Some(run_id)))?;
        Ok(())
    }

    // ---------- Notes ----------

    /// A worker leaves what it learned in the middle of a job. The note remains even if the job runs out of budget
    /// or time, and enters the context of the planner and of later jobs. It is model text, kept apart from facts.
    pub fn job_note(&self, grant: &Grant, note: &str) -> Result<Value> {
        let job_id = grant.job_id.as_deref().ok_or_else(|| anyhow!("a grant that is not tied to a job cannot write notes"))?;
        let job = self.store.query_one("SELECT run_id, status, primary_asset_id FROM jobs WHERE job_id = ?1", &[&job_id])?.ok_or_else(|| anyhow!("no such job: {job_id}"))?;
        if job["status"] != job_status::RUNNING {
            return Err(anyhow!("job {job_id} is not running"));
        }
        let note = util::sanitize_untrusted(note.trim(), 500);
        if note.is_empty() {
            return Ok(json!({"saved": false, "reason": "empty"}));
        }
        let n = self.store.scalar_i64("SELECT COUNT(*) FROM events WHERE kind = 'job.noted' AND job_id = ?1", &[&job_id])?;
        if n >= MAX_NOTES_PER_JOB {
            return Ok(json!({"saved": false, "reason": "note_limit", "detail": format!("one job may leave at most {MAX_NOTES_PER_JOB} notes")}));
        }
        let run_id = job["run_id"].as_str().unwrap_or("");
        self.emit(NewEvent::new(&grant.principal, "job.noted", json!({"job_id": job_id, "asset_id": job["primary_asset_id"], "text": note})).run(Some(run_id)).job(Some(job_id)))?;
        Ok(json!({"saved": true, "notes_in_job": n + 1}))
    }

    /// Notes left in this run. With `root`, only those of that asset (and its sub-assets).
    fn notes(&self, run_id: &str, root: Option<&str>) -> Result<Vec<Value>> {
        let rows = self.store.query("SELECT job_id, payload FROM events WHERE kind = 'job.noted' AND run_id = ?1 ORDER BY seq", &[&run_id])?;
        Ok(rows
            .into_iter()
            .filter_map(|r| {
                let p: Value = match &r["payload"] {
                    Value::String(s) => serde_json::from_str(s).ok()?,
                    other => other.clone(),
                };
                let asset = p["asset_id"].as_str().unwrap_or("");
                if let Some(root) = root {
                    if asset.split('#').next() != Some(root) {
                        return None;
                    }
                }
                Some(json!({"job_id": r["job_id"], "asset_id": asset, "text": p["text"], "provenance": "worker_note", "trust": "unverified"}))
            })
            .collect())
    }

    // ---------- Candidates from oracle observations ----------

    /// Match each finished exploration job against the oracle's observations, once per job. Observations arrive late
    /// (boot and hang detection), so a job waits out the grace period after its last operation. Returns true if some job is still waiting.
    pub fn anomaly_sweep(&self, run_id: &str) -> Result<bool> {
        let jobs = self.store.query(
            "SELECT job_id FROM jobs WHERE run_id = ?1 AND kind = 'explore' AND status NOT IN ('pending', 'running')
             AND job_id NOT IN (SELECT job_id FROM events WHERE kind = 'job.anomaly_checked' AND run_id = ?1 AND job_id IS NOT NULL)",
            &[&run_id],
        )?;
        let mut waiting = false;
        for j in jobs.iter().filter_map(|j| j["job_id"].as_str()) {
            let last = self.store.scalar_i64(
                "SELECT COALESCE(MAX(COALESCE(ended_utc_ns, started_utc_ns)), 0) FROM calls WHERE job_id = ?1 AND decision = 'executed' AND effect NOT IN ('offline', 'passive')",
                &[&j],
            )?;
            if last > 0 && util::utc_ns() - last < ANOMALY_GRACE_NS + 500_000_000 {
                waiting = true;
                continue;
            }
            let created = if last > 0 { self.anomaly_candidates(j)? } else { vec![] };
            self.emit(NewEvent::new("kernel", "job.anomaly_checked", json!({"job_id": j, "candidates": created})).run(Some(run_id)).job(Some(j)))?;
        }
        Ok(waiting)
    }

    /// If the oracle observed a violation of a security property during a job and the worker did not report it,
    /// the kernel raises the candidate, so that findings do not depend on whether the model noticed.
    /// Only a candidate is raised; confirming it needs verification like any other candidate.
    pub fn anomaly_candidates(&self, job_id: &str) -> Result<Vec<String>> {
        let Some(job) = self.store.query_one("SELECT run_id, kind, primary_asset_id FROM jobs WHERE job_id = ?1", &[&job_id])? else { return Ok(vec![]) };
        if job["kind"] != "explore" {
            return Ok(vec![]);
        }
        // If the worker raised a candidate itself, do not raise another on top.
        if self.store.scalar_i64("SELECT COUNT(*) FROM candidates WHERE job_id = ?1", &[&job_id])? > 0 {
            return Ok(vec![]);
        }
        let run_id = job["run_id"].as_str().unwrap_or("").to_string();
        let asset = job["primary_asset_id"].as_str().unwrap_or("");
        let root = asset.split('#').next().unwrap_or(asset).to_string();
        let watched: Vec<(String, String)> =
            self.scope.security_properties.iter().filter(|p| p.asset == root).flat_map(|p| p.violated_by.iter().map(|e| (e.clone(), p.id.clone()))).collect();
        if watched.is_empty() {
            return Ok(vec![]);
        }
        // Only operations that can change the target's state are considered. Read-only operations cannot be the cause.
        let calls = self.store.query(
            "SELECT call_id, capability, args_json, result_json, record_ids_json, started_utc_ns, ended_utc_ns FROM calls
             WHERE job_id = ?1 AND decision = 'executed' AND effect NOT IN ('offline', 'passive') AND ended_utc_ns IS NOT NULL ORDER BY seq",
            &[&job_id],
        )?;
        let Some(first) = calls.first().and_then(|c| c["started_utc_ns"].as_i64()) else { return Ok(vec![]) };
        let _ = crate::oracle::ingest(self);
        let events = self.store.query("SELECT kind, ts_utc_ns FROM device_events WHERE asset_id = ?1 AND ts_utc_ns >= ?2 ORDER BY ts_utc_ns", &[&root, &first])?;
        let reset_cap = self.scope.reset_procedure(&root).map(|r| r.capability.clone());
        let is_reset = |c: &Value| reset_cap.as_deref() == c["capability"].as_str();
        let window = |c: &Value, ts: i64| c["started_utc_ns"].as_i64().unwrap_or(i64::MAX) <= ts && ts <= c["ended_utc_ns"].as_i64().unwrap_or(0) + ANOMALY_GRACE_NS;
        let silent = |c: &Value| c["result"]["no_reply"] == true || c["result"]["stopped"]["reason"] == "no_reply";

        let mut created = Vec::new();
        let mut seen_kinds: Vec<String> = Vec::new();
        for ev in &events {
            let kind = ev["kind"].as_str().unwrap_or("");
            let Some((_, property)) = watched.iter().find(|(k, _)| k == kind) else { continue };
            if seen_kinds.iter().any(|k| k == kind) {
                continue;
            }
            let ts = ev["ts_utc_ns"].as_i64().unwrap_or(0);
            // A reboot caused by the reset procedure (power cycling) is not a violation.
            if calls.iter().any(|c| is_reset(c) && window(c, ts)) {
                continue;
            }
            // Of the operations just before the event, those after the last reset.
            let last_reset = calls.iter().rposition(|c| is_reset(c) && c["started_utc_ns"].as_i64().unwrap_or(i64::MAX) <= ts);
            let since: Vec<&Value> = calls.iter().skip(last_reset.map(|i| i + 1).unwrap_or(0)).filter(|c| c["started_utc_ns"].as_i64().unwrap_or(i64::MAX) <= ts).collect();
            let in_window: Vec<usize> = (0..since.len()).filter(|&i| window(since[i], ts)).collect();
            // The trigger is the operation that got no reply, if any; otherwise the operation just before.
            let Some(trigger_idx) = in_window.iter().copied().find(|&i| silent(since[i])).or_else(|| in_window.last().copied()) else { continue };
            let trigger = since[trigger_idx];
            let step_of = |c: &Value, minimal: bool| match c["result"].get("minimal_repro").filter(|m| minimal && m.is_object()) {
                Some(m) => m.clone(),
                None => json!({"capability": c["capability"], "args": c["args"]}),
            };
            // Operations before the trigger may have set up the target's state. If they are few, include them in the steps.
            let mut steps: Vec<Value> = if trigger_idx <= ANOMALY_MAX_STEPS - 1 { since[..trigger_idx].iter().map(|c| step_of(c, false)).collect() } else { vec![] };
            steps.push(step_of(trigger, true));
            let mut refs = vec![format!("call:{}", trigger["call_id"].as_str().unwrap_or(""))];
            refs.extend(trigger["record_ids"].as_array().into_iter().flatten().filter_map(|r| r.as_str()).map(|r| format!("rec:{r}")));
            let candidate_id = util::new_id("cand");
            self.emit(
                NewEvent::new(
                    "kernel:anomaly",
                    "candidate.submitted",
                    json!({
                        "candidate_id": candidate_id, "asset_id": root,
                        "title": format!("the oracle observed {kind} (right after {})", trigger["capability"].as_str().unwrap_or("")),
                        "claim": format!("The oracle observed `{kind}` on {root} right after call {}. The worker did not report it; the kernel raised this candidate from the oracle observation.", trigger["call_id"].as_str().unwrap_or("")),
                        "security_property": property, "evidence_refs": refs,
                        "repro": {"steps": steps, "control_steps": [], "expected_predicate": {"event": kind, "within_ms": 3000}, "deterministic": true},
                        "origin": "oracle_anomaly",
                    }),
                )
                .run(Some(&run_id))
                .job(Some(job_id)),
            )?;
            seen_kinds.push(kind.to_string());
            created.push(candidate_id);
        }
        Ok(created)
    }

    // ---------- Context Builder ----------

    /// Drop the oldest items until the context fits the limit. The number dropped is kept, so the loss can be checked later.
    fn fit(&self, mut ctx: Value, lists: &[&str]) -> Value {
        let limit = self.cfg.context_tokens * CHARS_PER_TOKEN;
        let mut dropped = serde_json::Map::new();
        loop {
            let size = ctx.to_string().chars().count();
            if size <= limit {
                ctx["context"] = json!({"approx_tokens": size / CHARS_PER_TOKEN, "limit_tokens": self.cfg.context_tokens, "dropped": dropped,
                    "note": "dropped items remain in the record layer and can be referenced by ID"});
                return ctx;
            }
            // Drop the oldest items one at a time, starting from the lowest-priority list (the ones written last).
            let mut removed = false;
            for key in lists.iter().rev() {
                if let Some(arr) = ctx.get_mut(*key).and_then(|v| v.as_array_mut()) {
                    if !arr.is_empty() {
                        arr.remove(0);
                        *dropped.entry(key.to_string()).or_insert(json!(0)) = json!(dropped.get(*key).and_then(|v| v.as_i64()).unwrap_or(0) + 1);
                        removed = true;
                        break;
                    }
                }
            }
            if !removed {
                ctx["context"] = json!({"approx_tokens": size / CHARS_PER_TOKEN, "limit_tokens": self.cfg.context_tokens, "dropped": dropped, "over_limit": true});
                return ctx;
            }
        }
    }

    fn tool_catalog(&self) -> Vec<Value> {
        self.caps
            .entries
            .iter()
            .filter(|e| e.disabled.is_none())
            .map(|e| json!({"name": e.cap.name(), "effect": e.cap.effect().as_str(), "needs_approval": e.cap.effect() >= Effect::Transmit, "description": e.cap.description()}))
            .collect()
    }

    /// The context for the planner: only the parts of the two graphs and the record layer that planning needs.
    pub fn plan_context(&self, run_id: &str) -> Result<Value> {
        let run = self.store.query_one("SELECT * FROM runs WHERE run_id = ?1", &[&run_id])?.ok_or_else(|| anyhow!("no such run: {run_id}"))?;
        let revision = self.store.revision()?;
        let round = self.store.scalar_i64("SELECT COUNT(*) FROM events WHERE run_id = ?1 AND kind = 'plan.accepted'", &[&run_id])?;
        let mut ctx = json!({
            "revision": revision, "round": round, "goal": run["goal"], "stop": run["config"]["stop"],
            "budget": self.budget_view(run_id)?, "operations": self.tool_catalog(),
            "security_properties": self.scope.security_properties,
            "limits": {"max_jobs_per_plan": MAX_JOBS_PER_PLAN, "max_parallel": self.cfg.max_parallel, "job_time_ms": self.cfg.job_time_ms},
        });
        if !self.cfg.ablation.graph_state {
            // Ablation: no state management by graph. Only the targets in the scope are shown.
            ctx["assets"] = json!(self.scope.asset_ids().iter().map(|a| json!({"asset_id": a})).collect::<Vec<_>>());
            ctx["graph_state"] = json!(false);
            return Ok(self.fit(ctx, &[]));
        }
        ctx["notes"] = json!(self.notes(run_id, None)?);
        ctx["assets"] = json!(self.store.query(
            "SELECT asset_id, asset_type, parent_asset_id, version, knowledge_state, provenance_json, evidence_refs_json FROM assets ORDER BY first_observed_utc_ns",
            &[]
        )?);
        ctx["asset_edges"] = json!(self.store.query("SELECT src, dst, type FROM asset_edges", &[])?);
        let jobs = self.store.query(
            "SELECT job_id, kind, primary_asset_id, objective, hypothesis, status, result_summary, termination_reason, evidence_refs_json, revision
             FROM jobs WHERE run_id = ?1 ORDER BY created_seq",
            &[&run_id],
        )?;
        ctx["jobs"] = json!(jobs
            .into_iter()
            .map(|mut j| {
                // A job's result summary was written by a model. It is passed as a claim, not as a fact.
                j["result_summary"] = model_text(&j["result_summary"]);
                j
            })
            .collect::<Vec<_>>());
        ctx["job_edges"] = json!(self.store.query("SELECT e.src, e.dst, e.type FROM job_edges e JOIN jobs j ON j.job_id = e.src WHERE j.run_id = ?1", &[&run_id])?);
        ctx["candidates"] = json!(self.store.query("SELECT candidate_id, job_id, asset_id, title, security_property, status FROM candidates WHERE run_id = ?1", &[&run_id])?);
        ctx["findings"] = json!(self.store.query(
            "SELECT finding_id, candidate_id, asset_id, status, reason_class, trials, successes, dup_of FROM verdicts WHERE run_id = ?1",
            &[&run_id]
        )?);
        ctx["devices"] = json!(self.devices.all().map(|d| json!({"device_id": d.id(), "kind": d.kind(), "state": self.device_state(d.id())})).collect::<Vec<_>>());
        Ok(self.fit(ctx, &["notes", "jobs", "job_edges", "candidates"]))
    }

    /// The context for a worker: the job's target asset and its neighbourhood, dependencies, and related past attempts.
    pub fn job_context(&self, job_id: &str) -> Result<Value> {
        let job = self.store.query_one("SELECT * FROM jobs WHERE job_id = ?1", &[&job_id])?.ok_or_else(|| anyhow!("no such job: {job_id}"))?;
        let asset = job["primary_asset_id"].as_str().unwrap_or("");
        let root = asset.split('#').next().unwrap_or(asset);
        let run_id = job["run_id"].as_str().unwrap_or("");
        let allowed: Vec<String> = job["allowed_ops"].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()).unwrap_or_default();
        let mut ctx = json!({
            "job": {
                "job_id": job_id, "kind": job["kind"], "primary_asset_id": asset, "related_asset_ids": job["related_asset_ids"],
                "objective": job["objective"], "hypothesis": job["hypothesis"], "success_criteria": job["success_criteria"],
                "budget": job["budget"], "attempt": job["attempt_count"],
            },
            "tools": self.caps.tool_list(&allowed),
            "limits": {"max_turns": self.cfg.max_turns, "scope": self.scope.allowed_summary()},
            "security_properties": self.scope.security_properties.iter().filter(|p| p.asset == root).collect::<Vec<_>>(),
            "asset": self.store.query_one("SELECT * FROM assets WHERE asset_id = ?1", &[&asset])?,
        });
        if self.cfg.ablation.graph_state {
            ctx["neighbors"] = json!(self.store.query(
                "SELECT a.asset_id, a.asset_type, a.knowledge_state, a.provenance_json FROM assets a
                 WHERE a.parent_asset_id = ?1 OR a.asset_id IN (SELECT dst FROM asset_edges WHERE src = ?1) OR a.asset_id IN (SELECT src FROM asset_edges WHERE dst = ?1)",
                &[&asset]
            )?);
            let deps = self.store.query(
                "SELECT j.job_id, j.objective, j.status, j.result_summary, j.evidence_refs_json FROM job_edges e JOIN jobs j ON j.job_id = e.dst
                 WHERE e.src = ?1 AND e.type IN ('DEPENDS_ON', 'DERIVED_FROM', 'RETRY_OF')",
                &[&job_id],
            )?;
            ctx["dependencies"] = json!(deps.into_iter().map(|mut j| { j["result_summary"] = model_text(&j["result_summary"]); j }).collect::<Vec<_>>());
            let past = self.store.query(
                "SELECT job_id, objective, hypothesis, status, result_summary, termination_reason FROM jobs
                 WHERE run_id = ?1 AND job_id != ?2 AND (primary_asset_id = ?3 OR primary_asset_id LIKE ?4) AND status IN ('done', 'exhausted', 'failed')
                 ORDER BY created_seq",
                &[&run_id, &job_id, &root, &format!("{root}#%")],
            )?;
            ctx["past_attempts"] = json!(past.into_iter().map(|mut j| { j["result_summary"] = model_text(&j["result_summary"]); j }).collect::<Vec<_>>());
            ctx["notes"] = json!(self.notes(run_id, Some(root))?);
            ctx["known_findings"] = json!(self.store.query(
                "SELECT v.finding_id, v.status, c.title, c.security_property FROM verdicts v JOIN candidates c ON c.candidate_id = v.candidate_id
                 WHERE v.asset_id = ?1 OR v.asset_id LIKE ?2",
                &[&root, &format!("{root}#%")]
            )?);
        }
        Ok(self.fit(ctx, &["notes", "neighbors", "dependencies", "past_attempts"]))
    }

    /// The context for a verifier. The worker's claim is passed as a claim; the evidence is the call log and the records.
    pub fn verify_context(&self, candidate_id: &str) -> Result<Value> {
        let c = self.store.query_one("SELECT * FROM candidates WHERE candidate_id = ?1", &[&candidate_id])?.ok_or_else(|| anyhow!("no such candidate: {candidate_id}"))?;
        let job_id = c["job_id"].as_str().unwrap_or("");
        let asset = c["asset_id"].as_str().unwrap_or("");
        let root = asset.split('#').next().unwrap_or(asset);
        let calls = self.store.query(
            "SELECT call_id, capability, effect, args_json, decision, reason, result_json, record_ids_json, started_utc_ns FROM calls WHERE job_id = ?1 ORDER BY seq",
            &[&job_id],
        )?;
        let records = self.store.query("SELECT record_id, call_id, sha256, size, media_type, dropped, truncated FROM records WHERE job_id = ?1", &[&job_id])?;
        let events = self.store.query(
            "SELECT source, kind, mono_ns, ts_utc_ns, detail_json FROM device_events WHERE asset_id = ?1 ORDER BY id DESC LIMIT 40",
            &[&root],
        )?;
        let ctx = json!({
            "candidate": {
                "candidate_id": candidate_id, "asset_id": asset, "evidence_refs": c["evidence_refs"],
                // The worker's claim. It is not evidence by itself.
                "claim": {"title": c["title"], "text": c["claim"], "security_property": c["security_property"], "suggested_repro": c["repro"],
                          "provenance": "worker_claim", "trust": "unverified"},
            },
            "security_properties": self.scope.security_properties.iter().filter(|p| p.asset == root).collect::<Vec<_>>(),
            "reset_procedure_available": self.scope.reset_procedure(root).is_some(),
            "oracles": crate::oracle::load_configs(&self.cfg.oracles_path).unwrap_or_default().iter().filter(|o| o.asset == root).map(|o| json!({"id": o.id, "kind": o.kind})).collect::<Vec<_>>(),
            "verification_policy": {"deterministic_trials": self.cfg.deterministic_trials, "nondeterministic_trials": self.cfg.nondeterministic_trials, "pass_rate": self.cfg.pass_rate},
            // Evidence: this job's call log and records in the record layer, and the oracle's observations.
            "call_log": calls, "records": records, "device_events": events,
        });
        Ok(self.fit(ctx, &["device_events", "call_log"]))
    }
}
