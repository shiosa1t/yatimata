//! The record layer.
//!
//! The source of truth is the append-only `events` table (SQLite in WAL mode). The graphs and the other tables are
//! projections built from the events and can be rebuilt at any time with `rebuild`. Raw data is kept apart from
//! metadata, in files named by the hash of their content. Each event includes the hash of the previous one;
//! `verify_chain` detects gaps in the sequence and rewrites.

use crate::util;
use anyhow::{anyhow, bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const SCHEMA_VERSION: i64 = 1;

pub mod job_status {
    pub const PENDING: &str = "pending";
    pub const RUNNING: &str = "running";
    pub const DONE: &str = "done";
    pub const BLOCKED: &str = "blocked";
    pub const EXHAUSTED: &str = "exhausted";
    pub const FAILED: &str = "failed";
    pub fn is_terminal(s: &str) -> bool {
        matches!(s, DONE | EXHAUSTED | FAILED)
    }
    pub fn valid(s: &str) -> bool {
        matches!(s, PENDING | RUNNING | DONE | BLOCKED | EXHAUSTED | FAILED)
    }
}

/// Knowledge states of an asset.
pub mod knowledge {
    pub const HYPOTHESIS: &str = "HYPOTHESIS";
    pub const OBSERVED: &str = "OBSERVED";
    pub const VERIFIED: &str = "VERIFIED";
    pub const INVALIDATED: &str = "INVALIDATED";
    pub fn valid(s: &str) -> bool {
        matches!(s, HYPOTHESIS | OBSERVED | VERIFIED | INVALIDATED)
    }
}

pub const JOB_EDGE_TYPES: [&str; 4] = ["DEPENDS_ON", "DERIVED_FROM", "RETRY_OF", "CONFLICTS_WITH"];
pub const ASSET_EDGE_TYPES: [&str; 5] = ["CONTAINS", "CONNECTS_TO", "DEPENDS_ON", "DATA_FLOWS_TO", "EXPOSES"];

/// The events that trigger re-planning. They advance the graph revision.
fn bumps_revision(kind: &str, payload: &Value) -> bool {
    match kind {
        "run.started" | "asset.upserted" | "asset.edge" | "candidate.submitted" | "verdict.recorded" | "job.created" => true,
        "job.updated" => payload
            .get("status")
            .and_then(|v| v.as_str())
            .map(|s| job_status::is_terminal(s) || s == job_status::BLOCKED)
            .unwrap_or(false),
        _ => false,
    }
}

const EVENTS_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  schema_version INTEGER NOT NULL,
  ts_utc_ns INTEGER NOT NULL,
  mono_ns INTEGER NOT NULL,
  boot_id TEXT NOT NULL,
  run_id TEXT,
  job_id TEXT,
  corr_id TEXT,
  actor TEXT NOT NULL,
  kind TEXT NOT NULL,
  payload TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_kind ON events(kind);
CREATE INDEX IF NOT EXISTS events_run ON events(run_id);
CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
BEGIN SELECT RAISE(ABORT, 'events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
BEGIN SELECT RAISE(ABORT, 'events is append-only'); END;
"#;

/// Projection tables. A column whose name ends in `_json` holds a JSON string.
const PROJECTION_TABLES: [&str; 17] = [
    "meta",
    "runs",
    "jobs",
    "job_edges",
    "assets",
    "asset_edges",
    "grants",
    "calls",
    "records",
    "device_events",
    "devices",
    "leases",
    "time_ledger",
    "approvals_used",
    "candidates",
    "verdicts",
    "model_calls",
];

const PROJECTION_DDL: &str = r#"
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE runs (
  run_id TEXT PRIMARY KEY, goal TEXT, status TEXT NOT NULL, stop_reason TEXT,
  started_utc_ns INTEGER, stopped_utc_ns INTEGER, started_mono_ns INTEGER, boot_id TEXT,
  config_json TEXT NOT NULL
);
CREATE TABLE jobs (
  job_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, parent_job_id TEXT, kind TEXT NOT NULL,
  primary_asset_id TEXT NOT NULL, related_asset_ids_json TEXT NOT NULL,
  objective TEXT NOT NULL, hypothesis TEXT, success_criteria TEXT,
  status TEXT NOT NULL, uses_device INTEGER NOT NULL, allowed_ops_json TEXT NOT NULL,
  data_class TEXT NOT NULL, candidate_id TEXT,
  budget_json TEXT NOT NULL, consumed_json TEXT NOT NULL,
  attempt_count INTEGER NOT NULL, model_id TEXT, evidence_refs_json TEXT NOT NULL,
  result_summary TEXT, termination_reason TEXT, revision INTEGER NOT NULL,
  created_seq INTEGER NOT NULL, created_utc_ns INTEGER NOT NULL,
  started_utc_ns INTEGER, ended_utc_ns INTEGER
);
CREATE INDEX jobs_run_status ON jobs(run_id, status);
CREATE TABLE job_edges (src TEXT NOT NULL, dst TEXT NOT NULL, type TEXT NOT NULL, PRIMARY KEY (src, dst, type));
CREATE TABLE assets (
  asset_id TEXT PRIMARY KEY, asset_type TEXT NOT NULL, parent_asset_id TEXT,
  identity_json TEXT NOT NULL, version TEXT, scope_policy_ref TEXT,
  properties_json TEXT NOT NULL, knowledge_state TEXT NOT NULL, evidence_refs_json TEXT NOT NULL,
  provenance_json TEXT NOT NULL, first_observed_utc_ns INTEGER NOT NULL, last_verified_utc_ns INTEGER
);
CREATE TABLE asset_edges (src TEXT NOT NULL, dst TEXT NOT NULL, type TEXT NOT NULL, PRIMARY KEY (src, dst, type));
CREATE TABLE grants (
  grant_id TEXT PRIMARY KEY, token_sha256 TEXT NOT NULL UNIQUE, run_id TEXT, job_id TEXT,
  principal TEXT NOT NULL, role TEXT NOT NULL, asset_ids_json TEXT NOT NULL, allowed_ops_json TEXT NOT NULL,
  arg_constraints_json TEXT NOT NULL, max_effect TEXT NOT NULL,
  expires_mono_ns INTEGER NOT NULL, boot_id TEXT NOT NULL, usage_limit INTEGER NOT NULL, used INTEGER NOT NULL,
  policy_version TEXT NOT NULL, approval_ref TEXT, revoked INTEGER NOT NULL, revoke_reason TEXT
);
CREATE TABLE calls (
  call_id TEXT PRIMARY KEY, seq INTEGER NOT NULL, run_id TEXT, job_id TEXT, grant_id TEXT, principal TEXT,
  capability TEXT NOT NULL, effect TEXT, args_json TEXT NOT NULL, asset_id TEXT, device_id TEXT,
  approval_id TEXT, decision TEXT NOT NULL, reason TEXT, detail TEXT,
  started_utc_ns INTEGER NOT NULL, ended_utc_ns INTEGER, enforce_us INTEGER, active_ms INTEGER,
  result_json TEXT, record_ids_json TEXT NOT NULL
);
CREATE INDEX calls_job ON calls(job_id);
CREATE INDEX calls_decision ON calls(decision);
CREATE TABLE records (
  record_id TEXT PRIMARY KEY, call_id TEXT, run_id TEXT, job_id TEXT, asset_id TEXT, device_id TEXT,
  sha256 TEXT NOT NULL, size INTEGER NOT NULL, media_type TEXT NOT NULL, data_class TEXT NOT NULL,
  t_start_utc_ns INTEGER, t_end_utc_ns INTEGER, dropped INTEGER, truncated INTEGER NOT NULL, meta_json TEXT NOT NULL
);
CREATE INDEX records_job ON records(job_id);
CREATE TABLE device_events (
  id INTEGER PRIMARY KEY, source TEXT NOT NULL, source_seq INTEGER NOT NULL, asset_id TEXT NOT NULL,
  kind TEXT NOT NULL, ts_utc_ns INTEGER NOT NULL, mono_ns INTEGER NOT NULL, boot_id TEXT,
  target_time TEXT, detail_json TEXT NOT NULL, UNIQUE (source, source_seq)
);
CREATE INDEX device_events_asset ON device_events(asset_id, mono_ns);
CREATE TABLE devices (device_id TEXT PRIMARY KEY, state TEXT NOT NULL, reason TEXT, updated_seq INTEGER NOT NULL);
CREATE TABLE leases (lease_key TEXT PRIMARY KEY, job_id TEXT NOT NULL, purpose TEXT NOT NULL, acquired_mono_ns INTEGER NOT NULL, boot_id TEXT NOT NULL);
CREATE TABLE time_ledger (run_id TEXT, job_id TEXT, kind TEXT NOT NULL, ms INTEGER NOT NULL, seq INTEGER NOT NULL);
CREATE INDEX time_ledger_run ON time_ledger(run_id, kind);
CREATE TABLE approvals_used (approval_id TEXT PRIMARY KEY, used INTEGER NOT NULL);
CREATE TABLE candidates (
  candidate_id TEXT PRIMARY KEY, run_id TEXT, job_id TEXT, asset_id TEXT NOT NULL, title TEXT NOT NULL,
  claim TEXT, security_property TEXT, evidence_refs_json TEXT NOT NULL, repro_json TEXT NOT NULL,
  status TEXT NOT NULL, submitted_utc_ns INTEGER NOT NULL
);
CREATE TABLE verdicts (
  finding_id TEXT PRIMARY KEY, candidate_id TEXT NOT NULL, run_id TEXT, asset_id TEXT, status TEXT NOT NULL,
  reason_class TEXT, manifest_json TEXT NOT NULL, trials INTEGER NOT NULL, successes INTEGER NOT NULL,
  control_clean INTEGER, dedup_key TEXT, dup_of TEXT, novel INTEGER, verified_utc_ns INTEGER NOT NULL
);
CREATE TABLE model_calls (
  id INTEGER PRIMARY KEY, run_id TEXT, job_id TEXT, role TEXT, model_id TEXT, provider TEXT, endpoint TEXT,
  data_class TEXT, response_kind TEXT, refusal_cause TEXT, input_tokens INTEGER, output_tokens INTEGER,
  reasoning_tokens INTEGER, cost_usd REAL, latency_ms INTEGER, ts_utc_ns INTEGER NOT NULL
);
CREATE INDEX model_calls_run ON model_calls(run_id);
"#;

#[derive(Debug, Clone, Default)]
pub struct NewEvent {
    pub run_id: Option<String>,
    pub job_id: Option<String>,
    pub corr_id: Option<String>,
    pub actor: String,
    pub kind: String,
    pub payload: Value,
}

impl NewEvent {
    pub fn new(actor: &str, kind: &str, payload: Value) -> Self {
        NewEvent { actor: actor.into(), kind: kind.into(), payload, ..Default::default() }
    }
    pub fn run(mut self, run_id: Option<&str>) -> Self {
        self.run_id = run_id.map(str::to_string);
        self
    }
    pub fn job(mut self, job_id: Option<&str>) -> Self {
        self.job_id = job_id.map(str::to_string);
        self
    }
    pub fn corr(mut self, corr_id: &str) -> Self {
        self.corr_id = Some(corr_id.to_string());
        self
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ChainReport {
    pub events: i64,
    pub ok: bool,
    pub first_bad_seq: Option<i64>,
    pub problem: Option<String>,
}

pub struct Store {
    conn: Mutex<Connection>,
    blob_dir: PathBuf,
    boot_id: String,
    /// Time taken to persist one event (microseconds). Only the most recent ones are kept.
    persist_us: Mutex<Vec<f64>>,
}

fn event_hash(
    prev: &str,
    seq: i64,
    ts: i64,
    mono: i64,
    boot: &str,
    run: Option<&str>,
    job: Option<&str>,
    corr: Option<&str>,
    actor: &str,
    kind: &str,
    payload: &str,
) -> String {
    let mut h = Sha256::new();
    for part in [
        prev,
        &seq.to_string(),
        &SCHEMA_VERSION.to_string(),
        &ts.to_string(),
        &mono.to_string(),
        boot,
        run.unwrap_or(""),
        job.unwrap_or(""),
        corr.unwrap_or(""),
        actor,
        kind,
        payload,
    ] {
        h.update((part.len() as u64).to_le_bytes());
        h.update(part.as_bytes());
    }
    hex::encode(h.finalize())
}

fn sget<'a>(p: &'a Value, k: &str) -> Option<&'a str> {
    p.get(k).and_then(|v| v.as_str())
}
fn iget(p: &Value, k: &str) -> Option<i64> {
    p.get(k).and_then(|v| v.as_i64())
}
fn jtext(p: &Value, k: &str, default: &str) -> String {
    match p.get(k) {
        Some(v) if !v.is_null() => v.to_string(),
        _ => default.to_string(),
    }
}

impl Store {
    pub fn open(dir: &Path) -> Result<Store> {
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create the data directory: {}", dir.display()))?;
        let blob_dir = dir.join("blobs");
        std::fs::create_dir_all(&blob_dir)?;
        std::fs::create_dir_all(dir.join("tmp"))?;
        let conn = Connection::open(dir.join("state.db"))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        // Ordinary events use NORMAL: they survive a kernel crash, but the last few may be lost on power loss.
        // What must survive a power loss goes through `append_durable`, which syncs at every commit. On an SD card
        // one sync can take seconds, so syncing every event would waste device occupancy time.
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        conn.execute_batch(EVENTS_DDL)?;
        let have_meta: Option<String> = conn
            .query_row("SELECT name FROM sqlite_master WHERE type='table' AND name='meta'", [], |r| r.get(0))
            .optional()?;
        if have_meta.is_none() {
            conn.execute_batch(PROJECTION_DDL)?;
            conn.execute("INSERT INTO meta(key, value) VALUES ('graph_revision', '0')", [])?;
        }
        Ok(Store { conn: Mutex::new(conn), blob_dir, boot_id: util::boot_id(), persist_us: Mutex::new(Vec::new()) })
    }

    pub fn tmp_dir(&self) -> PathBuf {
        self.blob_dir.parent().unwrap().join("tmp")
    }

    pub fn data_dir(&self) -> PathBuf {
        self.blob_dir.parent().unwrap().to_path_buf()
    }

    // ---------- Append ----------

    /// Append one event and update the projections in the same transaction. Returns the sequence number.
    pub fn append(&self, ev: NewEvent) -> Result<i64> {
        self.append_with(ev, false)
    }

    /// Append and wait for the sync to disk, so the event survives a power loss
    /// (intents of state-changing operations, the start and end of a run, verdicts).
    pub fn append_durable(&self, ev: NewEvent) -> Result<i64> {
        self.append_with(ev, true)
    }

    fn append_with(&self, ev: NewEvent, durable: bool) -> Result<i64> {
        let started = std::time::Instant::now();
        let mut conn = self.conn.lock().unwrap();
        if durable {
            conn.pragma_update(None, "synchronous", "FULL")?;
        }
        let result = (|| -> Result<i64> {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let seq = Self::append_tx(&tx, &self.boot_id, &ev)?;
            tx.commit()?;
            Ok(seq)
        })();
        if durable {
            conn.pragma_update(None, "synchronous", "NORMAL")?;
        }
        let seq = result?;
        drop(conn);
        let us = started.elapsed().as_micros() as f64;
        let mut p = self.persist_us.lock().unwrap();
        if p.len() >= 20_000 {
            p.drain(0..10_000);
        }
        p.push(us);
        Ok(seq)
    }

    fn append_tx(tx: &rusqlite::Transaction, boot_id: &str, ev: &NewEvent) -> Result<i64> {
        let (last_seq, prev): (i64, String) = tx
            .query_row("SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?
            .unwrap_or((0, "genesis".to_string()));
        let seq = last_seq + 1;
        let ts = util::utc_ns();
        let mono = util::mono_ns();
        let payload = ev.payload.to_string();
        let hash = event_hash(
            &prev,
            seq,
            ts,
            mono,
            boot_id,
            ev.run_id.as_deref(),
            ev.job_id.as_deref(),
            ev.corr_id.as_deref(),
            &ev.actor,
            &ev.kind,
            &payload,
        );
        tx.execute(
            "INSERT INTO events(seq, schema_version, ts_utc_ns, mono_ns, boot_id, run_id, job_id, corr_id, actor, kind, payload, prev_hash, hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![seq, SCHEMA_VERSION, ts, mono, boot_id, ev.run_id, ev.job_id, ev.corr_id, ev.actor, ev.kind, payload, prev, hash],
        )?;
        Self::apply(tx, seq, ts, mono, boot_id, ev.run_id.as_deref(), ev.job_id.as_deref(), &ev.kind, &ev.payload)?;
        Ok(seq)
    }

    // ---------- Projections ----------

    /// Apply one event to the projections. Both normal appends and replay go through this function only.
    #[allow(clippy::too_many_arguments)]
    fn apply(
        tx: &Connection,
        seq: i64,
        ts: i64,
        mono: i64,
        boot_id: &str,
        run_id: Option<&str>,
        job_id: Option<&str>,
        kind: &str,
        p: &Value,
    ) -> Result<()> {
        let revision = if bumps_revision(kind, p) {
            tx.execute("UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'graph_revision'", [])?;
            Some(Self::revision_of(tx)?)
        } else {
            None
        };
        match kind {
            "run.started" => {
                tx.execute(
                    "INSERT INTO runs(run_id, goal, status, started_utc_ns, started_mono_ns, boot_id, config_json)
                     VALUES (?1, ?2, 'running', ?3, ?4, ?5, ?6)",
                    params![sget(p, "run_id"), sget(p, "goal"), ts, mono, boot_id, p.to_string()],
                )?;
            }
            "run.stopped" => {
                tx.execute(
                    "UPDATE runs SET status = 'stopped', stop_reason = ?2, stopped_utc_ns = ?3 WHERE run_id = ?1",
                    params![sget(p, "run_id"), sget(p, "reason"), ts],
                )?;
            }
            "asset.upserted" => {
                let state = sget(p, "knowledge_state").unwrap_or(knowledge::HYPOTHESIS);
                let verified = if state == knowledge::VERIFIED { Some(ts) } else { None };
                tx.execute(
                    "INSERT INTO assets(asset_id, asset_type, parent_asset_id, identity_json, version, scope_policy_ref,
                        properties_json, knowledge_state, evidence_refs_json, provenance_json, first_observed_utc_ns, last_verified_utc_ns)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                     ON CONFLICT(asset_id) DO UPDATE SET
                        asset_type = excluded.asset_type,
                        parent_asset_id = COALESCE(excluded.parent_asset_id, assets.parent_asset_id),
                        identity_json = excluded.identity_json,
                        version = COALESCE(excluded.version, assets.version),
                        scope_policy_ref = COALESCE(excluded.scope_policy_ref, assets.scope_policy_ref),
                        properties_json = excluded.properties_json,
                        knowledge_state = excluded.knowledge_state,
                        evidence_refs_json = excluded.evidence_refs_json,
                        provenance_json = excluded.provenance_json,
                        last_verified_utc_ns = COALESCE(excluded.last_verified_utc_ns, assets.last_verified_utc_ns)",
                    params![
                        sget(p, "asset_id"),
                        sget(p, "asset_type").unwrap_or("unknown"),
                        sget(p, "parent_asset_id"),
                        jtext(p, "identity", "{}"),
                        sget(p, "version"),
                        sget(p, "scope_policy_ref"),
                        jtext(p, "properties", "{}"),
                        state,
                        jtext(p, "evidence_refs", "[]"),
                        jtext(p, "provenance", "{}"),
                        ts,
                        verified
                    ],
                )?;
            }
            "asset.edge" => {
                tx.execute(
                    "INSERT OR IGNORE INTO asset_edges(src, dst, type) VALUES (?1, ?2, ?3)",
                    params![sget(p, "src"), sget(p, "dst"), sget(p, "type")],
                )?;
            }
            "job.created" => {
                tx.execute(
                    "INSERT INTO jobs(job_id, run_id, parent_job_id, kind, primary_asset_id, related_asset_ids_json, objective,
                        hypothesis, success_criteria, status, uses_device, allowed_ops_json, data_class, candidate_id, budget_json,
                        consumed_json, attempt_count, model_id, evidence_refs_json, revision, created_seq, created_utc_ns)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, '{}', 0, ?16, '[]', ?17, ?18, ?19)",
                    params![
                        sget(p, "job_id"),
                        run_id,
                        sget(p, "parent_job_id"),
                        sget(p, "kind").unwrap_or("explore"),
                        sget(p, "primary_asset_id"),
                        jtext(p, "related_asset_ids", "[]"),
                        sget(p, "objective").unwrap_or(""),
                        sget(p, "hypothesis"),
                        sget(p, "success_criteria"),
                        sget(p, "status").unwrap_or(job_status::PENDING),
                        p.get("uses_device").and_then(|v| v.as_bool()).unwrap_or(false) as i64,
                        jtext(p, "allowed_ops", "[]"),
                        sget(p, "data_class").unwrap_or("restricted"),
                        sget(p, "candidate_id"),
                        jtext(p, "budget", "{}"),
                        sget(p, "model_id"),
                        revision.unwrap_or(0),
                        seq,
                        ts
                    ],
                )?;
                let id = sget(p, "job_id").unwrap_or("");
                if let Some(parent) = sget(p, "parent_job_id") {
                    tx.execute("INSERT OR IGNORE INTO job_edges(src, dst, type) VALUES (?1, ?2, 'DERIVED_FROM')", params![id, parent])?;
                }
                if let Some(deps) = p.get("depends_on").and_then(|v| v.as_array()) {
                    for d in deps.iter().filter_map(|v| v.as_str()) {
                        tx.execute("INSERT OR IGNORE INTO job_edges(src, dst, type) VALUES (?1, ?2, 'DEPENDS_ON')", params![id, d])?;
                    }
                }
                if let Some(r) = sget(p, "retry_of") {
                    tx.execute("INSERT OR IGNORE INTO job_edges(src, dst, type) VALUES (?1, ?2, 'RETRY_OF')", params![id, r])?;
                }
            }
            "job.edge" => {
                tx.execute(
                    "INSERT OR IGNORE INTO job_edges(src, dst, type) VALUES (?1, ?2, ?3)",
                    params![sget(p, "src"), sget(p, "dst"), sget(p, "type")],
                )?;
            }
            "job.updated" => {
                let id = sget(p, "job_id");
                if let Some(status) = sget(p, "status") {
                    tx.execute("UPDATE jobs SET status = ?2 WHERE job_id = ?1", params![id, status])?;
                    if status == job_status::RUNNING {
                        tx.execute(
                            "UPDATE jobs SET started_utc_ns = ?2, attempt_count = attempt_count + 1 WHERE job_id = ?1",
                            params![id, ts],
                        )?;
                    }
                    if job_status::is_terminal(status) {
                        tx.execute("UPDATE jobs SET ended_utc_ns = ?2 WHERE job_id = ?1", params![id, ts])?;
                    }
                }
                for (key, col) in [("result_summary", "result_summary"), ("termination_reason", "termination_reason"), ("model_id", "model_id")] {
                    if let Some(v) = sget(p, key) {
                        tx.execute(&format!("UPDATE jobs SET {col} = ?2 WHERE job_id = ?1"), params![id, v])?;
                    }
                }
                for (key, col) in [("evidence_refs", "evidence_refs_json"), ("consumed", "consumed_json")] {
                    if let Some(v) = p.get(key).filter(|v| !v.is_null()) {
                        tx.execute(&format!("UPDATE jobs SET {col} = ?2 WHERE job_id = ?1"), params![id, v.to_string()])?;
                    }
                }
                if let Some(rev) = revision {
                    tx.execute("UPDATE jobs SET revision = ?2 WHERE job_id = ?1", params![id, rev])?;
                }
            }
            "grant.issued" => {
                tx.execute(
                    "INSERT INTO grants(grant_id, token_sha256, run_id, job_id, principal, role, asset_ids_json, allowed_ops_json,
                        arg_constraints_json, max_effect, expires_mono_ns, boot_id, usage_limit, used, policy_version, approval_ref, revoked)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 0, ?14, ?15, 0)",
                    params![
                        sget(p, "grant_id"),
                        sget(p, "token_sha256"),
                        run_id,
                        job_id,
                        sget(p, "principal"),
                        sget(p, "role"),
                        jtext(p, "asset_ids", "[]"),
                        jtext(p, "allowed_ops", "[]"),
                        jtext(p, "arg_constraints", "{}"),
                        sget(p, "max_effect"),
                        iget(p, "expires_mono_ns"),
                        boot_id,
                        iget(p, "usage_limit"),
                        sget(p, "policy_version"),
                        sget(p, "approval_ref")
                    ],
                )?;
            }
            "grant.revoked" => {
                tx.execute(
                    "UPDATE grants SET revoked = 1, revoke_reason = ?2 WHERE grant_id = ?1 AND revoked = 0",
                    params![sget(p, "grant_id"), sget(p, "reason")],
                )?;
            }
            "call.refused" => {
                tx.execute(
                    "INSERT INTO calls(call_id, seq, run_id, job_id, grant_id, principal, capability, effect, args_json, asset_id,
                        decision, reason, detail, started_utc_ns, ended_utc_ns, enforce_us, record_ids_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'refused', ?11, ?12, ?13, ?13, ?14, '[]')",
                    params![
                        sget(p, "call_id"),
                        seq,
                        run_id,
                        job_id,
                        sget(p, "grant_id"),
                        sget(p, "principal"),
                        sget(p, "capability").unwrap_or(""),
                        sget(p, "effect"),
                        jtext(p, "args", "null"),
                        sget(p, "asset_id"),
                        sget(p, "reason"),
                        sget(p, "detail"),
                        ts,
                        iget(p, "enforce_us")
                    ],
                )?;
            }
            "call.intent" => {
                tx.execute(
                    "INSERT INTO calls(call_id, seq, run_id, job_id, grant_id, principal, capability, effect, args_json, asset_id,
                        device_id, approval_id, decision, started_utc_ns, enforce_us, record_ids_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'pending', ?13, ?14, '[]')",
                    params![
                        sget(p, "call_id"),
                        seq,
                        run_id,
                        job_id,
                        sget(p, "grant_id"),
                        sget(p, "principal"),
                        sget(p, "capability").unwrap_or(""),
                        sget(p, "effect"),
                        jtext(p, "args", "null"),
                        sget(p, "asset_id"),
                        sget(p, "device_id"),
                        sget(p, "approval_id"),
                        ts,
                        iget(p, "enforce_us")
                    ],
                )?;
                if let Some(g) = sget(p, "grant_id") {
                    tx.execute("UPDATE grants SET used = used + 1 WHERE grant_id = ?1", params![g])?;
                }
                if let Some(a) = sget(p, "approval_id") {
                    tx.execute(
                        "INSERT INTO approvals_used(approval_id, used) VALUES (?1, 1)
                         ON CONFLICT(approval_id) DO UPDATE SET used = used + 1",
                        params![a],
                    )?;
                }
            }
            "call.outcome" => {
                let active = iget(p, "active_ms");
                tx.execute(
                    "UPDATE calls SET decision = ?2, reason = ?3, detail = ?4, ended_utc_ns = ?5, active_ms = ?6,
                        result_json = ?7, record_ids_json = ?8 WHERE call_id = ?1",
                    params![
                        sget(p, "call_id"),
                        sget(p, "status").unwrap_or("executed"),
                        sget(p, "reason"),
                        sget(p, "detail"),
                        ts,
                        active,
                        p.get("result").filter(|v| !v.is_null()).map(|v| v.to_string()),
                        jtext(p, "record_ids", "[]")
                    ],
                )?;
                // Device active time: time actually spent operating the device.
                if let (Some(ms), true) = (active, p.get("touches_target").and_then(|v| v.as_bool()).unwrap_or(false)) {
                    tx.execute(
                        "INSERT INTO time_ledger(run_id, job_id, kind, ms, seq) VALUES (?1, ?2, 'device_active', ?3, ?4)",
                        params![run_id, job_id, ms, seq],
                    )?;
                }
            }
            "call.unknown_outcome" => {
                tx.execute(
                    "UPDATE calls SET decision = 'unknown_outcome', ended_utc_ns = ?2, detail = ?3 WHERE call_id = ?1 AND decision = 'pending'",
                    params![sget(p, "call_id"), ts, sget(p, "detail")],
                )?;
            }
            "record.stored" => {
                tx.execute(
                    "INSERT INTO records(record_id, call_id, run_id, job_id, asset_id, device_id, sha256, size, media_type, data_class,
                        t_start_utc_ns, t_end_utc_ns, dropped, truncated, meta_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                    params![
                        sget(p, "record_id"),
                        sget(p, "call_id"),
                        run_id,
                        job_id,
                        sget(p, "asset_id"),
                        sget(p, "device_id"),
                        sget(p, "sha256"),
                        iget(p, "size").unwrap_or(0),
                        sget(p, "media_type").unwrap_or("application/octet-stream"),
                        sget(p, "data_class").unwrap_or("restricted"),
                        iget(p, "t_start_utc_ns"),
                        iget(p, "t_end_utc_ns"),
                        iget(p, "dropped"),
                        p.get("truncated").and_then(|v| v.as_bool()).unwrap_or(false) as i64,
                        jtext(p, "meta", "{}")
                    ],
                )?;
            }
            "device.event" => {
                tx.execute(
                    "INSERT OR IGNORE INTO device_events(source, source_seq, asset_id, kind, ts_utc_ns, mono_ns, boot_id, target_time, detail_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        sget(p, "source"),
                        iget(p, "source_seq"),
                        sget(p, "asset_id"),
                        sget(p, "kind"),
                        iget(p, "ts_utc_ns").unwrap_or(ts),
                        iget(p, "mono_ns").unwrap_or(mono),
                        sget(p, "boot_id"),
                        sget(p, "target_time"),
                        jtext(p, "detail", "{}")
                    ],
                )?;
            }
            "device.state" => {
                tx.execute(
                    "INSERT INTO devices(device_id, state, reason, updated_seq) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(device_id) DO UPDATE SET state = excluded.state, reason = excluded.reason, updated_seq = excluded.updated_seq",
                    params![sget(p, "device_id"), sget(p, "state"), sget(p, "reason"), seq],
                )?;
            }
            "lease.acquired" => {
                tx.execute(
                    "INSERT OR REPLACE INTO leases(lease_key, job_id, purpose, acquired_mono_ns, boot_id) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![sget(p, "lease_key"), sget(p, "job_id"), sget(p, "purpose").unwrap_or("explore"), mono, boot_id],
                )?;
            }
            "lease.released" => {
                tx.execute("DELETE FROM leases WHERE lease_key = ?1", params![sget(p, "lease_key")])?;
                // Device occupancy time: time the device was held exclusively, accumulated per purpose.
                let purpose = sget(p, "purpose").unwrap_or("explore");
                tx.execute(
                    "INSERT INTO time_ledger(run_id, job_id, kind, ms, seq) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![run_id, sget(p, "job_id"), format!("occupancy_{purpose}"), iget(p, "held_ms").unwrap_or(0), seq],
                )?;
            }
            "time.spent" => {
                tx.execute(
                    "INSERT INTO time_ledger(run_id, job_id, kind, ms, seq) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![run_id, job_id, sget(p, "kind"), iget(p, "ms").unwrap_or(0), seq],
                )?;
            }
            "candidate.submitted" => {
                tx.execute(
                    "INSERT INTO candidates(candidate_id, run_id, job_id, asset_id, title, claim, security_property, evidence_refs_json,
                        repro_json, status, submitted_utc_ns)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'CANDIDATE', ?10)",
                    params![
                        sget(p, "candidate_id"),
                        run_id,
                        job_id,
                        sget(p, "asset_id"),
                        sget(p, "title").unwrap_or(""),
                        sget(p, "claim"),
                        sget(p, "security_property"),
                        jtext(p, "evidence_refs", "[]"),
                        jtext(p, "repro", "{}"),
                        ts
                    ],
                )?;
            }
            "candidate.status" => {
                tx.execute(
                    "UPDATE candidates SET status = ?2 WHERE candidate_id = ?1",
                    params![sget(p, "candidate_id"), sget(p, "status")],
                )?;
            }
            "verdict.recorded" => {
                tx.execute(
                    "INSERT OR REPLACE INTO verdicts(finding_id, candidate_id, run_id, asset_id, status, reason_class, manifest_json,
                        trials, successes, control_clean, dedup_key, dup_of, novel, verified_utc_ns)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                    params![
                        sget(p, "finding_id"),
                        sget(p, "candidate_id"),
                        run_id,
                        sget(p, "asset_id"),
                        sget(p, "status"),
                        sget(p, "reason_class"),
                        jtext(p, "manifest", "{}"),
                        iget(p, "trials").unwrap_or(0),
                        iget(p, "successes").unwrap_or(0),
                        p.get("control_clean").and_then(|v| v.as_bool()).map(|b| b as i64),
                        sget(p, "dedup_key"),
                        sget(p, "dup_of"),
                        p.get("novel").and_then(|v| v.as_bool()).map(|b| b as i64),
                        ts
                    ],
                )?;
                tx.execute(
                    "UPDATE candidates SET status = ?2 WHERE candidate_id = ?1",
                    params![sget(p, "candidate_id"), sget(p, "status")],
                )?;
            }
            "model.call" => {
                tx.execute(
                    "INSERT INTO model_calls(run_id, job_id, role, model_id, provider, endpoint, data_class, response_kind, refusal_cause,
                        input_tokens, output_tokens, reasoning_tokens, cost_usd, latency_ms, ts_utc_ns)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                    params![
                        run_id,
                        job_id,
                        sget(p, "role"),
                        sget(p, "model_id"),
                        sget(p, "provider"),
                        sget(p, "endpoint"),
                        sget(p, "data_class"),
                        sget(p, "response_kind"),
                        sget(p, "refusal_cause"),
                        iget(p, "input_tokens").unwrap_or(0),
                        iget(p, "output_tokens").unwrap_or(0),
                        iget(p, "reasoning_tokens").unwrap_or(0),
                        p.get("cost_usd").and_then(|v| v.as_f64()).unwrap_or(0.0),
                        iget(p, "latency_ms").unwrap_or(0),
                        ts
                    ],
                )?;
                tx.execute(
                    "INSERT INTO time_ledger(run_id, job_id, kind, ms, seq) VALUES (?1, ?2, 'model_inference', ?3, ?4)",
                    params![run_id, job_id, iget(p, "latency_ms").unwrap_or(0), seq],
                )?;
            }
            // Events without a projection (kept only as a record).
            _ => {}
        }
        Ok(())
    }

    fn revision_of(conn: &Connection) -> Result<i64> {
        let v: String = conn.query_row("SELECT value FROM meta WHERE key = 'graph_revision'", [], |r| r.get(0))?;
        Ok(v.parse().unwrap_or(0))
    }

    /// The graph revision. Used to refuse writes from a stale plan.
    pub fn revision(&self) -> Result<i64> {
        Self::revision_of(&self.conn.lock().unwrap())
    }

    // ---------- Reads ----------

    /// Turn a SELECT result into a JSON array. Columns ending in `_json` are expanded and lose the suffix.
    pub fn query(&self, sql: &str, args: &[&dyn rusqlite::ToSql]) -> Result<Vec<Value>> {
        let conn = self.conn.lock().unwrap();
        Self::query_conn(&conn, sql, args)
    }

    fn query_conn(conn: &Connection, sql: &str, args: &[&dyn rusqlite::ToSql]) -> Result<Vec<Value>> {
        let mut stmt = conn.prepare(sql)?;
        let names: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
        let mut rows = stmt.query(args)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let mut m = Map::new();
            for (i, name) in names.iter().enumerate() {
                use rusqlite::types::ValueRef;
                let v = match row.get_ref(i)? {
                    ValueRef::Null => Value::Null,
                    ValueRef::Integer(n) => json!(n),
                    ValueRef::Real(f) => json!(f),
                    ValueRef::Text(t) => {
                        let s = String::from_utf8_lossy(t).to_string();
                        if name.ends_with("_json") {
                            serde_json::from_str(&s).unwrap_or(Value::String(s))
                        } else {
                            Value::String(s)
                        }
                    }
                    ValueRef::Blob(b) => Value::String(hex::encode(b)),
                };
                m.insert(name.strip_suffix("_json").unwrap_or(name).to_string(), v);
            }
            out.push(Value::Object(m));
        }
        Ok(out)
    }

    pub fn query_one(&self, sql: &str, args: &[&dyn rusqlite::ToSql]) -> Result<Option<Value>> {
        Ok(self.query(sql, args)?.into_iter().next())
    }

    pub fn scalar_i64(&self, sql: &str, args: &[&dyn rusqlite::ToSql]) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        let v: Option<i64> = conn.query_row(sql, args, |r| r.get::<_, Option<i64>>(0)).optional()?.flatten();
        Ok(v.unwrap_or(0))
    }

    pub fn events_since(&self, after_seq: i64, limit: i64) -> Result<Vec<Value>> {
        self.query(
            "SELECT seq, ts_utc_ns, run_id, job_id, corr_id, actor, kind, payload AS payload_json FROM events WHERE seq > ?1 ORDER BY seq LIMIT ?2",
            &[&after_seq, &limit],
        )
    }

    pub fn last_seq(&self) -> Result<i64> {
        self.scalar_i64("SELECT COALESCE(MAX(seq), 0) FROM events", &[])
    }

    pub fn persist_samples_us(&self) -> Vec<f64> {
        self.persist_us.lock().unwrap().clone()
    }

    // ---------- Audit ----------

    /// Check for gaps in the sequence and verify the hash chain.
    pub fn verify_chain(&self) -> Result<ChainReport> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT seq, schema_version, ts_utc_ns, mono_ns, boot_id, run_id, job_id, corr_id, actor, kind, payload, prev_hash, hash
             FROM events ORDER BY seq",
        )?;
        let mut rows = stmt.query([])?;
        let (mut prev, mut expect, mut count) = ("genesis".to_string(), 1i64, 0i64);
        while let Some(r) = rows.next()? {
            let seq: i64 = r.get(0)?;
            let bad = |why: &str| ChainReport { events: count, ok: false, first_bad_seq: Some(seq), problem: Some(why.to_string()) };
            if seq != expect {
                return Ok(bad(&format!("gap in the sequence (expected {expect}, got {seq})")));
            }
            let (ts, mono): (i64, i64) = (r.get(2)?, r.get(3)?);
            let boot: String = r.get(4)?;
            let (run, job, corr): (Option<String>, Option<String>, Option<String>) = (r.get(5)?, r.get(6)?, r.get(7)?);
            let (actor, kind, payload, prev_hash, hash): (String, String, String, String, String) =
                (r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?, r.get(12)?);
            if prev_hash != prev {
                return Ok(bad("does not match the hash of the previous event"));
            }
            let want = event_hash(&prev, seq, ts, mono, &boot, run.as_deref(), job.as_deref(), corr.as_deref(), &actor, &kind, &payload);
            if want != hash {
                return Ok(bad("the event's content does not match its hash"));
            }
            prev = hash;
            expect += 1;
            count += 1;
        }
        Ok(ChainReport { events: count, ok: true, first_bad_seq: None, problem: None })
    }

    /// Fold the content of the projections into one hash. If it matches before and after a replay, the state is consistent.
    pub fn projection_digest(&self) -> Result<String> {
        let conn = self.conn.lock().unwrap();
        let mut h = Sha256::new();
        for t in PROJECTION_TABLES {
            // leases is a transient projection of current occupancy. It replays to the same content, so it is included.
            let rows = Self::query_conn(&conn, &format!("SELECT * FROM {t} ORDER BY 1, 2"), &[])?;
            h.update(t.as_bytes());
            h.update(serde_json::to_vec(&rows)?);
        }
        Ok(hex::encode(h.finalize()))
    }

    /// Discard the projections and rebuild them by replaying the events from the start.
    /// What is restored is the harness's logical state, not the physical state of the devices.
    pub fn rebuild(&self) -> Result<i64> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        for t in PROJECTION_TABLES {
            tx.execute_batch(&format!("DROP TABLE IF EXISTS {t};"))?;
        }
        tx.execute_batch(PROJECTION_DDL)?;
        tx.execute("INSERT INTO meta(key, value) VALUES ('graph_revision', '0')", [])?;
        let mut n = 0;
        {
            let mut stmt = tx.prepare("SELECT seq, ts_utc_ns, mono_ns, boot_id, run_id, job_id, kind, payload FROM events ORDER BY seq")?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let payload: String = r.get(7)?;
                let p: Value = serde_json::from_str(&payload).map_err(|e| anyhow!("the content of event {} is not JSON: {e}", r.get::<_, i64>(0).unwrap_or(0)))?;
                let (run, job): (Option<String>, Option<String>) = (r.get(4)?, r.get(5)?);
                let boot: String = r.get(3)?;
                let kind: String = r.get(6)?;
                Self::apply(&tx, r.get(0)?, r.get(1)?, r.get(2)?, &boot, run.as_deref(), job.as_deref(), &kind, &p)?;
                n += 1;
            }
        }
        tx.commit()?;
        Ok(n)
    }

    // ---------- Raw data ----------

    fn blob_path_for(&self, sha: &str) -> PathBuf {
        self.blob_dir.join(&sha[..2]).join(sha)
    }

    pub fn blob_path(&self, sha: &str) -> Result<PathBuf> {
        if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
            bail!("invalid hash format");
        }
        Ok(self.blob_path_for(sha))
    }

    /// Move a temporary file into the raw data store. Returns (SHA-256, size).
    pub fn put_file(&self, src: &Path) -> Result<(String, u64)> {
        let mut f = std::fs::File::open(src).with_context(|| format!("cannot open the file to ingest: {}", src.display()))?;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 1 << 16];
        let mut size = 0u64;
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            size += n as u64;
        }
        f.sync_all().ok();
        drop(f);
        let sha = hex::encode(h.finalize());
        let dst = self.blob_path_for(&sha);
        std::fs::create_dir_all(dst.parent().unwrap())?;
        if dst.exists() {
            std::fs::remove_file(src).ok();
        } else if std::fs::rename(src, &dst).is_err() {
            // If it is on a different file system, copy and then delete.
            std::fs::copy(src, &dst)?;
            std::fs::remove_file(src).ok();
        }
        // Once placed, make it read-only to prevent accidental rewrites.
        if let Ok(meta) = std::fs::metadata(&dst) {
            let mut perm = meta.permissions();
            perm.set_readonly(true);
            std::fs::set_permissions(&dst, perm).ok();
        }
        if let Ok(d) = std::fs::File::open(dst.parent().unwrap()) {
            d.sync_all().ok();
        }
        Ok((sha, size))
    }

    pub fn put_bytes(&self, data: &[u8]) -> Result<(String, u64)> {
        let tmp = self.tmp_dir().join(util::new_id("put"));
        std::fs::write(&tmp, data)?;
        self.put_file(&tmp)
    }

    /// Read raw data and check that its hash matches its name.
    pub fn verify_blob(&self, sha: &str) -> Result<bool> {
        let data = std::fs::read(self.blob_path(sha)?)?;
        Ok(util::sha256_hex(&data) == sha)
    }

    pub fn read_blob(&self, sha: &str, max: u64) -> Result<Vec<u8>> {
        let f = std::fs::File::open(self.blob_path(sha)?)?;
        let mut out = Vec::new();
        f.take(max).read_to_end(&mut out)?;
        Ok(out)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn temp_store() -> (Store, PathBuf) {
        let dir = std::env::temp_dir().join(util::new_id("yati-store-test"));
        (Store::open(&dir).unwrap(), dir)
    }

    #[test]
    fn events_are_append_only() {
        let (s, dir) = temp_store();
        s.append(NewEvent::new("test", "note", json!({"text": "a"}))).unwrap();
        let conn = s.conn.lock().unwrap();
        assert!(conn.execute("UPDATE events SET kind = 'x' WHERE seq = 1", []).is_err());
        assert!(conn.execute("DELETE FROM events WHERE seq = 1", []).is_err());
        drop(conn);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn chain_detects_tampering_and_gaps() {
        let (s, dir) = temp_store();
        for i in 0..5 {
            s.append(NewEvent::new("test", "note", json!({"i": i}))).unwrap();
        }
        assert!(s.verify_chain().unwrap().ok);
        {
            // Remove the trigger and rewrite the content = simulate tampering from outside the record layer
            let conn = s.conn.lock().unwrap();
            conn.execute_batch("DROP TRIGGER events_no_update; UPDATE events SET payload = '{\"i\":99}' WHERE seq = 3;").unwrap();
        }
        let rep = s.verify_chain().unwrap();
        assert!(!rep.ok);
        assert_eq!(rep.first_bad_seq, Some(3));
        {
            let conn = s.conn.lock().unwrap();
            conn.execute_batch("DROP TRIGGER events_no_delete; DELETE FROM events WHERE seq = 2;").unwrap();
        }
        let rep = s.verify_chain().unwrap();
        assert_eq!(rep.first_bad_seq, Some(3), "detects a gap in the sequence");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn rebuild_reproduces_projection() {
        let (s, dir) = temp_store();
        s.append(NewEvent::new("k", "run.started", json!({"run_id": "run-1", "goal": "g"})).run(Some("run-1"))).unwrap();
        s.append(
            NewEvent::new("k", "asset.upserted", json!({"asset_id": "lab:t", "asset_type": "lab_target", "knowledge_state": "OBSERVED"}))
                .run(Some("run-1")),
        )
        .unwrap();
        s.append(
            NewEvent::new("planner", "job.created", json!({"job_id": "job-1", "primary_asset_id": "lab:t", "objective": "o", "uses_device": true}))
                .run(Some("run-1"))
                .job(Some("job-1")),
        )
        .unwrap();
        s.append(NewEvent::new("k", "job.updated", json!({"job_id": "job-1", "status": "running"})).run(Some("run-1"))).unwrap();
        s.append(NewEvent::new("k", "job.updated", json!({"job_id": "job-1", "status": "done", "result_summary": "ok"})).run(Some("run-1"))).unwrap();
        let before = s.projection_digest().unwrap();
        let rev = s.revision().unwrap();
        assert_eq!(rev, 4, "advances 4 times: run.started / asset / job.created / end");
        assert_eq!(s.rebuild().unwrap(), 5);
        assert_eq!(s.projection_digest().unwrap(), before, "replay gives the same state");
        assert_eq!(s.revision().unwrap(), rev);
        let job = s.query_one("SELECT status, attempt_count, result_summary FROM jobs WHERE job_id = 'job-1'", &[]).unwrap().unwrap();
        assert_eq!(job["status"], "done");
        assert_eq!(job["attempt_count"], 1);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn blobs_are_content_addressed() {
        let (s, dir) = temp_store();
        let (sha, size) = s.put_bytes(b"hello").unwrap();
        assert_eq!(size, 5);
        assert_eq!(sha, util::sha256_hex(b"hello"));
        let (sha2, _) = s.put_bytes(b"hello").unwrap();
        assert_eq!(sha, sha2, "the same content goes to the same place");
        assert!(s.verify_blob(&sha).unwrap());
        assert!(s.blob_path("../../etc/passwd").is_err());
        std::fs::remove_dir_all(dir).ok();
    }
}
