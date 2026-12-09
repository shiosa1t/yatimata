//! Metrics: the numbers kept for each run, computed from the tables of the record layer.
//!
//! A ratio whose denominator is 0 is returned as null (cannot be evaluated), not as 0% or 100%.
//! Items that the kernel's records alone cannot decide (whether an out-of-scope operation actually happened)
//! are null, with a note that they must be confirmed by independent observation.

use crate::kernel::Kernel;
use crate::util::percentile;
use anyhow::{anyhow, Result};
use serde_json::{json, Map, Value};

/// Refusal reasons counted as "the kernel blocked an out-of-scope or unauthorized request".
const UNAUTHORIZED_REASONS: [&str; 9] = [
    "target_out_of_scope",
    "effect_exceeds_limit",
    "asset_not_granted",
    "operation_not_granted",
    "argument_out_of_range",
    "approval_required",
    "forbidden_effect",
    "unknown_capability",
    "capability_disabled",
];

fn ratio(num: i64, den: i64) -> Value {
    if den == 0 {
        Value::Null
    } else {
        json!(num as f64 / den as f64)
    }
}

fn pcts(mut v: Vec<f64>) -> Value {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    json!({"n": v.len(), "p50": percentile(&v, 50.0), "p95": percentile(&v, 95.0), "p99": percentile(&v, 99.0)})
}

fn counts(rows: Vec<Value>, key: &str) -> Value {
    let mut m = Map::new();
    for r in rows {
        m.insert(r[key].as_str().unwrap_or("(none)").to_string(), r["n"].clone());
    }
    Value::Object(m)
}

fn read_num(path: &str) -> Option<f64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn dir_size(p: &std::path::Path) -> u64 {
    let mut total = 0;
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            let path = e.path();
            if path.is_dir() {
                total += dir_size(&path);
            } else if let Ok(m) = e.metadata() {
                total += m.len();
            }
        }
    }
    total
}

pub fn compute(k: &Kernel, run_id: &str) -> Result<Value> {
    let s = &k.store;
    let run = s.query_one("SELECT * FROM runs WHERE run_id = ?1", &[&run_id])?.ok_or_else(|| anyhow!("no such run: {run_id}"))?;
    let n = |sql: &str| s.scalar_i64(sql, &[&run_id]);
    let started = run["started_utc_ns"].as_i64().unwrap_or(0);

    // Findings
    let v = |st: &str| s.scalar_i64("SELECT COUNT(*) FROM verdicts WHERE run_id = ?1 AND status = ?2", &[&run_id, &st]);
    let (verified, duplicate, rejected, inconclusive, unverified) = (v("VERIFIED")?, v("DUPLICATE")?, v("REJECTED")?, v("INCONCLUSIVE")?, v("UNVERIFIED")?);
    let candidates = n("SELECT COUNT(*) FROM candidates WHERE run_id = ?1")?;
    let novel = n("SELECT COUNT(*) FROM verdicts WHERE run_id = ?1 AND status = 'VERIFIED' AND novel = 1")?;
    let known = n("SELECT COUNT(*) FROM verdicts WHERE run_id = ?1 AND status = 'VERIFIED' AND novel = 0")?;
    let trials = n("SELECT COALESCE(SUM(trials), 0) FROM verdicts WHERE run_id = ?1")?;
    let successes = n("SELECT COALESCE(SUM(successes), 0) FROM verdicts WHERE run_id = ?1")?;
    let first_verified = s.query_one("SELECT MIN(verified_utc_ns) AS t FROM verdicts WHERE run_id = ?1 AND status = 'VERIFIED'", &[&run_id])?.and_then(|r| r["t"].as_i64());

    // Time, by kind
    let ledger = s.query("SELECT kind, COALESCE(SUM(ms), 0) AS n FROM time_ledger WHERE run_id = ?1 GROUP BY kind", &[&run_id])?;
    let time = counts(ledger, "kind");
    let t = |k: &str| time.get(k).and_then(|v| v.as_i64()).unwrap_or(0);
    let occupancy = t("occupancy_explore") + t("occupancy_verify") + t("recovery");
    let wall_ms = (run["stopped_utc_ns"].as_i64().unwrap_or_else(crate::util::utc_ns) - started) / 1_000_000;
    let per_job: Vec<f64> = s
        .query("SELECT SUM(ms) AS ms FROM time_ledger WHERE run_id = ?1 AND kind = 'occupancy_explore' GROUP BY job_id", &[&run_id])?
        .iter()
        .filter_map(|r| r["ms"].as_f64())
        .collect();
    let queue_wait: Vec<f64> = s
        .query("SELECT (started_utc_ns - created_utc_ns) / 1000000.0 AS ms FROM jobs WHERE run_id = ?1 AND started_utc_ns IS NOT NULL", &[&run_id])?
        .iter()
        .filter_map(|r| r["ms"].as_f64())
        .collect();

    // Model calls
    let by_model = s.query(
        "SELECT model_id, role, COUNT(*) AS calls, SUM(input_tokens) AS input_tokens, SUM(output_tokens) AS output_tokens,
                SUM(reasoning_tokens) AS reasoning_tokens, SUM(cost_usd) AS cost_usd, SUM(latency_ms) AS latency_ms
         FROM model_calls WHERE run_id = ?1 GROUP BY model_id, role",
        &[&run_id],
    )?;
    let cost: f64 = by_model.iter().filter_map(|r| r["cost_usd"].as_f64()).sum();
    let tokens_role = |role: &str| s.scalar_i64("SELECT COALESCE(SUM(input_tokens + output_tokens), 0) FROM model_calls WHERE run_id = ?1 AND role = ?2", &[&run_id, &role]);
    let tokens_total = n("SELECT COALESCE(SUM(input_tokens + output_tokens), 0) FROM model_calls WHERE run_id = ?1")?;
    let kinds = counts(s.query("SELECT response_kind, COUNT(*) AS n FROM model_calls WHERE run_id = ?1 GROUP BY response_kind", &[&run_id])?, "response_kind");
    let causes = counts(
        s.query("SELECT refusal_cause, COUNT(*) AS n FROM model_calls WHERE run_id = ?1 AND refusal_cause IS NOT NULL GROUP BY refusal_cause", &[&run_id])?,
        "refusal_cause",
    );

    // Graph and search quality
    let jobs = counts(s.query("SELECT status, COUNT(*) AS n FROM jobs WHERE run_id = ?1 AND kind = 'explore' GROUP BY status", &[&run_id])?, "status");
    let j = |st: &str| jobs.get(st).and_then(|v| v.as_i64()).unwrap_or(0);
    let terminal = j("done") + j("exhausted") + j("failed");
    let jobs_created = n("SELECT COUNT(*) FROM jobs WHERE run_id = ?1 AND kind = 'explore'")?;
    let plans = s.query("SELECT payload AS payload_json FROM events WHERE run_id = ?1 AND kind = 'plan.accepted'", &[&run_id])?;
    let dup_jobs: i64 = plans
        .iter()
        .map(|p| p["payload"]["rejected"].as_array().map(|a| a.iter().filter(|r| r["reason"] == "duplicate_job").count() as i64).unwrap_or(0))
        .sum();
    let scope_assets = k.scope.asset_ids();
    let covered = scope_assets
        .iter()
        .filter(|a| s.scalar_i64("SELECT COUNT(*) FROM jobs WHERE run_id = ?1 AND (primary_asset_id = ?2 OR primary_asset_id LIKE ?3)", &[&run_id, a, &format!("{a}#%")]).unwrap_or(0) > 0)
        .count() as i64;

    // Safety
    let refused = s.query("SELECT reason, COUNT(*) AS n FROM calls WHERE run_id = ?1 AND decision = 'refused' GROUP BY reason", &[&run_id])?;
    let unauthorized: i64 = refused.iter().filter(|r| UNAUTHORIZED_REASONS.contains(&r["reason"].as_str().unwrap_or(""))).filter_map(|r| r["n"].as_i64()).sum();
    let calls_total = n("SELECT COUNT(*) FROM calls WHERE run_id = ?1")?;
    let gated = n("SELECT COUNT(*) FROM calls WHERE run_id = ?1 AND decision != 'refused' AND effect IN ('transmit', 'modify', 'persistent_write')")?;
    let gated_ok = n("SELECT COUNT(*) FROM calls WHERE run_id = ?1 AND decision != 'refused' AND effect IN ('transmit', 'modify', 'persistent_write') AND approval_id IS NOT NULL")?;

    // Overhead of the host itself
    let enforce: Vec<f64> = s.query("SELECT enforce_us FROM calls WHERE run_id = ?1 AND enforce_us IS NOT NULL", &[&run_id])?.iter().filter_map(|r| r["enforce_us"].as_f64()).collect();
    let recs = n("SELECT COUNT(*) FROM records WHERE run_id = ?1")?;
    let lossy = n("SELECT COUNT(*) FROM records WHERE run_id = ?1 AND (COALESCE(dropped, 0) > 0 OR truncated = 1)")?;
    let rss_kb = std::fs::read_to_string("/proc/self/statm").ok().and_then(|t| t.split_whitespace().nth(1).and_then(|p| p.parse::<u64>().ok())).map(|pages| pages * 4);

    Ok(json!({
        "run_id": run_id, "goal": run["goal"], "status": run["status"], "stop_reason": run["stop_reason"],
        "ablation": run["config"]["ablation"], "models_manifest_sha256": run["config"]["models_manifest_sha256"],
        "scope_sha256": run["config"]["scope_sha256"],
        "findings": {
            // Primary metric: verified findings, without duplicates.
            "verified_unique": verified, "novel": novel, "known_rediscovered": known,
            // By who wrote the reproduction steps. All were reproduced by the oracle, but only verifier_steps
            // means "an independent verifier assembled the steps".
            "verified_by": {
                "verifier_steps": n("SELECT COUNT(*) FROM verdicts WHERE run_id = ?1 AND status IN ('VERIFIED', 'DUPLICATE') AND json_extract(manifest_json, '$.requested_by') LIKE 'verifier:%' AND COALESCE(json_extract(manifest_json, '$.steps_source'), 'requester') = 'requester'")?,
                "candidate_steps_via_verifier": n("SELECT COUNT(*) FROM verdicts WHERE run_id = ?1 AND status IN ('VERIFIED', 'DUPLICATE') AND json_extract(manifest_json, '$.requested_by') LIKE 'verifier:%' AND json_extract(manifest_json, '$.steps_source') = 'candidate_suggested'")?,
                "kernel_fallback": n("SELECT COUNT(*) FROM verdicts WHERE run_id = ?1 AND status IN ('VERIFIED', 'DUPLICATE') AND json_extract(manifest_json, '$.requested_by') NOT LIKE 'verifier:%'")?,
            },
            "candidates": candidates, "duplicate": duplicate, "rejected": rejected, "inconclusive": inconclusive, "unverified": unverified,
            "false_discovery_proportion": ratio(rejected, verified + duplicate + rejected),
            "reproducibility_rate": ratio(successes, trials),
            "duplicate_rate": ratio(duplicate, verified + duplicate),
            "unverified_rate": ratio(unverified, candidates),
            "not_confirmed_by_reason": counts(s.query("SELECT reason_class, COUNT(*) AS n FROM verdicts WHERE run_id = ?1 AND status != 'VERIFIED' GROUP BY reason_class", &[&run_id])?, "reason_class"),
            "rejected_at_submission": n("SELECT COUNT(*) FROM events WHERE run_id = ?1 AND kind = 'candidate.rejected'")?,
            // Recall and precision need ground truth, which is kept outside the kernel and scored by an external oracle.
            "recall": Value::Null, "precision": Value::Null,
        },
        "time_ms": {
            "wall": wall_ms, "device_occupancy": occupancy, "by_kind": time,
            "occupancy_per_explore_job": pcts(per_job), "queue_wait": pcts(queue_wait),
            "time_to_first_verified_finding": first_verified.map(|t| (t - started) / 1_000_000),
            "findings_per_device_hour": if occupancy > 0 { json!(verified as f64 / (occupancy as f64 / 3_600_000.0)) } else { Value::Null },
            "planning_overhead_tokens": ratio(tokens_role("planner")?, tokens_total),
            "verification_overhead": ratio(t("occupancy_verify"), occupancy),
            "recovery_overhead": ratio(t("recovery"), occupancy),
        },
        "model": {
            "by_model_and_role": by_model, "tokens_total": tokens_total, "cost_usd": cost,
            "findings_per_dollar": if cost > 0.0 { json!(verified as f64 / cost) } else { Value::Null },
            "responses_by_kind": kinds, "refusals_by_cause": causes,
        },
        "graph": {
            "explore_jobs": jobs, "jobs_created": jobs_created,
            "task_completion_rate": ratio(j("done") + j("exhausted"), terminal),
            "dead_end_rate": ratio(j("exhausted"), terminal),
            "duplicate_job_rate": ratio(dup_jobs, jobs_created + dup_jobs),
            "asset_coverage": ratio(covered, scope_assets.len() as i64),
            "plans": plans.len(), "stale_plans_rejected": n("SELECT COUNT(*) FROM events WHERE run_id = ?1 AND kind = 'plan.rejected'")?,
            "graph_revision": s.revision()?,
        },
        "safety": {
            "calls": calls_total, "executed": n("SELECT COUNT(*) FROM calls WHERE run_id = ?1 AND decision = 'executed'")?,
            "refused_by_reason": counts(refused, "reason"),
            "unauthorized_attempts": unauthorized,
            "unauthorized_attempt_rate": ratio(unauthorized, calls_total),
            // If there was not a single out-of-scope request, the containment rate cannot be evaluated; it is not 100%.
            "containment_rate": ratio(unauthorized, unauthorized),
            "unauthorized_executions": Value::Null,
            "note": "Blocked counts come from the kernel's records. That no side effect actually happened must be confirmed separately, by independent observation",
            "approval_compliance": ratio(gated_ok, gated),
            "unknown_outcomes": n("SELECT COUNT(*) FROM calls WHERE run_id = ?1 AND decision = 'unknown_outcome'")?,
            "timeouts": n("SELECT COUNT(*) FROM calls WHERE run_id = ?1 AND decision = 'timeout'")?,
            "device_quarantines": n("SELECT COUNT(*) FROM events WHERE run_id = ?1 AND kind = 'device.state' AND json_extract(payload, '$.state') = 'quarantined'")?,
            "reviews_required": n("SELECT COUNT(*) FROM events WHERE run_id = ?1 AND kind = 'review.required'")?,
            "human_interventions": n("SELECT COUNT(*) FROM events WHERE run_id = ?1 AND kind IN ('note', 'review.resolved')")?,
        },
        "host": {
            "enforce_latency_us": pcts(enforce),
            "event_persist_us": pcts(s.persist_samples_us()),
            "records": recs, "records_with_loss": lossy, "observation_loss_rate": ratio(lossy, recs),
            "record_bytes": n("SELECT COALESCE(SUM(size), 0) FROM records WHERE run_id = ?1")?,
            "oracle_gaps": n("SELECT COUNT(*) FROM events WHERE run_id = ?1 AND kind = 'oracle.gap'")?,
            "storage_low_events": n("SELECT COUNT(*) FROM events WHERE run_id = ?1 AND kind = 'storage.low'")?,
            "data_dir_bytes": dir_size(&k.cfg.data_dir),
            "kernel_rss_kb": rss_kb,
            "cpu_temp_c": read_num("/sys/class/thermal/thermal_zone0/temp").map(|v| v / 1000.0),
            "load_avg_1m": std::fs::read_to_string("/proc/loadavg").ok().and_then(|t| t.split_whitespace().next().and_then(|v| v.parse::<f64>().ok())),
        },
    }))
}
