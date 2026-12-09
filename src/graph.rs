//! 2 つのグラフへの読み書き(設計書 4 章)と Context Builder。
//!
//! - 探索グラフ: 仕事(やったこと)。計画役が切り出し、作業役が結果を書く。
//! - 資産グラフ: 資産(分かったこと)。実機の観測か検証でしか確からしさは上がらない。
//!
//! 書き込みはすべて核のイベントとして行い、役割ごとに書けるものを分ける(設計書 6 章)。
//! 計画役は仕事の定義だけ、作業役は自分の仕事の結果と候補だけを書ける。

use crate::config::split;
use crate::effect::Effect;
use crate::kernel::{Grant, Kernel};
use crate::store::{job_status, knowledge, NewEvent, JOB_EDGE_TYPES};
use crate::util;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};

/// 1 回の計画で切り出せる仕事の上限。
const MAX_JOBS_PER_PLAN: usize = 8;
/// 同じ仕事をやり直せる回数(RETRY_OF の連なりの長さ)。
const MAX_RETRY_CHAIN: i64 = 3;
/// 仕事 1 つあたりのモデル予算の既定値(トークン)。
const DEFAULT_JOB_TOKENS: i64 = 150_000;
/// 仕事 1 つが残せる覚え書きの数。
const MAX_NOTES_PER_JOB: i64 = 40;
/// 判定器の観測を、直前の操作に結び付けるときの猶予(起動や無応答の検出にかかる時間)。
const ANOMALY_GRACE_NS: i64 = 3_000_000_000;
/// 自動で立てる候補の再現手順に含める操作の数の上限。
const ANOMALY_MAX_STEPS: usize = 12;
/// 文字数からトークン数を見積もる係数。日本語が混ざるので控えめに 2 文字 1 トークンとする。
const CHARS_PER_TOKEN: usize = 2;

fn text(v: &Value, key: &str, max: usize) -> Option<String> {
    v.get(key).and_then(|x| x.as_str()).map(|s| util::sanitize_untrusted(s.trim(), max)).filter(|s| !s.is_empty())
}

fn strs(v: &Value, key: &str) -> Vec<String> {
    v.get(key).and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_string)).collect()).unwrap_or_default()
}

/// モデルが書いた文章であることを示す包み。事実(実機の観測)と区別する(設計書 2.2)。
fn model_text(s: &Value) -> Value {
    if s.is_null() {
        Value::Null
    } else {
        json!({"text": s, "provenance": "model_summary", "trust": "unverified"})
    }
}

/// 目的と仮説を正規化して、重複した仕事を見つけるための鍵にする。
fn job_key(asset: &str, objective: &str, hypothesis: Option<&str>) -> String {
    let norm = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    util::sha256_hex(format!("{asset}|{}|{}", norm(objective), norm(hypothesis.unwrap_or(""))).as_bytes())
}

impl Kernel {
    // ---------- 予算 ----------

    /// 予算の使用状況(設計書 5.2、11 章)。実機時間・モデル呼び出し量・経過時間は独立した制約。
    pub fn budget_view(&self, run_id: &str) -> Result<Value> {
        let run = self.store.query_one("SELECT * FROM runs WHERE run_id = ?1", &[&run_id])?.ok_or_else(|| anyhow!("実行 {run_id} はない"))?;
        let b = &run["config"]["budget"];
        let device_total = b["device_time_ms"].as_i64().unwrap_or(0);
        let token_total = b["model_tokens"].as_i64().unwrap_or(0);
        let wall_total = b["wall_time_ms"].as_i64().unwrap_or(0);
        let ledger = |kind: &str| self.store.scalar_i64("SELECT COALESCE(SUM(ms), 0) FROM time_ledger WHERE run_id = ?1 AND kind = ?2", &[&run_id, &kind]);
        let (used_explore, used_verify, used_recovery) = (ledger("occupancy_explore")?, ledger("occupancy_verify")?, ledger("recovery")?);
        // まだ終わっていない仕事の分は予約として押さえ、並列の仕事による超過を防ぐ。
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
            // 起動をまたいだ場合は単調時計が使えないので、UTC の差で代える。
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

    // ---------- 仕事 ----------

    /// 仕事を 1 つ作る。拒否の場合は (理由, 詳細) を返す。
    pub fn create_job(&self, run_id: &str, spec: &Value, actor: &str) -> std::result::Result<String, (String, String)> {
        let rej = |r: &str, d: String| (r.to_string(), d);
        let asset = text(spec, "primary_asset_id", 200).ok_or_else(|| rej("invalid_job", "primary_asset_id がない".into()))?;
        let objective = text(spec, "objective", 600).ok_or_else(|| rej("invalid_job", "objective がない".into()))?;
        let hypothesis = text(spec, "hypothesis", 600);
        let success = text(spec, "success_criteria", 600);
        // 主対象と関連資産のそれぞれについて、許可範囲を検査する(設計書 5.1)。
        let related = strs(spec, "related_asset_ids");
        for a in std::iter::once(&asset).chain(related.iter()) {
            if !self.asset_in_scope(a) {
                return Err(rej("asset_out_of_scope", format!("資産 {a} は許可範囲の外")));
            }
        }
        let known = |a: &str| self.store.query_one("SELECT asset_id FROM assets WHERE asset_id = ?1", &[&a]).ok().flatten().is_some();
        if !known(&asset) {
            return Err(rej("unknown_asset", format!("資産 {asset} は資産グラフにない")));
        }
        // 操作は、このビルドで有効なものに限る。実機に触れる操作を含むかどうかは核が決める。
        let ops = strs(spec, "allowed_ops");
        let mut uses_device = false;
        for op in &ops {
            match self.caps.get(op) {
                Some(e) if e.disabled.is_none() => uses_device |= e.cap.effect().touches_target(),
                Some(e) => return Err(rej("operation_unavailable", format!("操作 {op} は使えない: {}", e.disabled.clone().unwrap_or_default()))),
                None => return Err(rej("operation_unavailable", format!("操作 {op} はこのビルドにない"))),
            }
        }
        let kind = spec.get("kind").and_then(|v| v.as_str()).unwrap_or("explore");
        if !matches!(kind, "explore" | "verify") {
            return Err(rej("invalid_job", format!("kind が不正: {kind}")));
        }
        let deps = strs(spec, "depends_on");
        for d in &deps {
            if self.store.query_one("SELECT job_id FROM jobs WHERE job_id = ?1 AND run_id = ?2", &[d, &run_id]).ok().flatten().is_none() {
                return Err(rej("unknown_dependency", format!("依存先の仕事 {d} がない")));
            }
        }
        let retry_of = text(spec, "retry_of", 80);
        if let Some(r) = &retry_of {
            // やり直しの連なりに上限を置く。計画役の判断だけで際限なく再試行させない。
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
                return Err(rej("retry_limit", format!("やり直しは {MAX_RETRY_CHAIN} 回まで")));
            }
        } else if kind == "explore" {
            // 同じ資産・目的・仮説の仕事がすでにあれば作らない(重複試行の防止)。
            let key = job_key(&asset, &objective, hypothesis.as_deref());
            let dup = self
                .store
                .query("SELECT job_id, primary_asset_id, objective, hypothesis FROM jobs WHERE run_id = ?1 AND kind = 'explore' AND status != 'failed'", &[&run_id])
                .unwrap_or_default()
                .into_iter()
                .find(|j| job_key(j["primary_asset_id"].as_str().unwrap_or(""), j["objective"].as_str().unwrap_or(""), j["hypothesis"].as_str()) == key);
            if let Some(d) = dup {
                return Err(rej("duplicate_job", format!("同じ内容の仕事がすでにある: {}", d["job_id"].as_str().unwrap_or(""))));
            }
        }
        // 予算の予約。割り当て済みの分を押さえ、足りなければ新しい仕事は作らない。
        let want = |key: &str, default: i64, cap: i64| spec.get("budget").and_then(|b| b.get(key)).and_then(|v| v.as_i64()).unwrap_or(default).clamp(1, cap);
        let device_ms = if uses_device { want("device_ms", self.cfg.job_occupancy_ms, self.cfg.job_occupancy_ms) } else { 0 };
        let wall_ms = want("wall_ms", self.cfg.job_time_ms, self.cfg.job_time_ms);
        let model_tokens = want("model_tokens", DEFAULT_JOB_TOKENS, DEFAULT_JOB_TOKENS * 4);
        if uses_device && kind == "explore" {
            let view = self.budget_view(run_id).map_err(|e| rej("internal", e.to_string()))?;
            let remaining = view["device"]["explore"]["remaining_ms"].as_i64().unwrap_or(0);
            if remaining < device_ms {
                return Err(rej("budget_exhausted", format!("探索用の実機時間が足りない(残り {remaining} ms、必要 {device_ms} ms)")));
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

    /// 計画役の提出を受け入れる。古いグラフを見て立てた計画は書き込ませない(設計書 2.2)。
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
                rejected.push(json!({"index": i, "reason": "too_many_jobs", "detail": format!("1 回の計画で作れる仕事は {MAX_JOBS_PER_PLAN} 個まで")}));
                continue;
            }
            // 計画役が書けるのは探索の仕事の定義だけ。検証の仕事は核が作る。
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

    /// 作業役の報告を受け入れる。書けるのは自分の仕事の結果と発見候補だけ。
    pub fn job_report(&self, grant: &Grant, report: &Value) -> Result<Value> {
        let job_id = grant.job_id.as_deref().ok_or_else(|| anyhow!("仕事に結び付いていない権限では報告できない"))?;
        let job = self.store.query_one("SELECT * FROM jobs WHERE job_id = ?1", &[&job_id])?.ok_or_else(|| anyhow!("仕事 {job_id} はない"))?;
        if job["status"] != job_status::RUNNING {
            return Err(anyhow!("仕事 {job_id} は実行中ではない"));
        }
        let run_id = job["run_id"].as_str().unwrap_or("");
        let status = report.get("status").and_then(|v| v.as_str()).unwrap_or(job_status::DONE);
        if !matches!(status, job_status::DONE | job_status::EXHAUSTED | job_status::BLOCKED | job_status::FAILED) {
            return Err(anyhow!("報告できる状態は done / exhausted / blocked / failed"));
        }
        // 証拠への参照は、この仕事の呼び出しと通信記録に限る。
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
            // 発見候補は通信記録への参照が必須。記録にひも付かない申告は数えない。
            if !refs.iter().any(|r| r.starts_with("rec:")) {
                cand_rejected.push(json!({"index": i, "reason": "no_evidence", "detail": "この仕事の通信記録(rec:...)への参照が要る"}));
                self.emit(NewEvent::new(&grant.principal, "candidate.rejected", json!({"reason": "no_evidence", "title": text(c, "title", 200)})).run(Some(run_id)).job(Some(job_id)))?;
                continue;
            }
            let asset = text(c, "asset_id", 200).unwrap_or_else(|| job["primary_asset_id"].as_str().unwrap_or("").to_string());
            if asset.split('#').next() != job["primary_asset_id"].as_str().and_then(|a| a.split('#').next()) {
                cand_rejected.push(json!({"index": i, "reason": "asset_mismatch", "detail": "候補の資産がこの仕事の対象と違う"}));
                continue;
            }
            let candidate_id = util::new_id("cand");
            self.emit(
                NewEvent::new(
                    &grant.principal,
                    "candidate.submitted",
                    json!({
                        "candidate_id": candidate_id, "asset_id": asset, "title": text(c, "title", 200).unwrap_or_else(|| "(無題)".into()),
                        "claim": text(c, "claim", 2000), "security_property": text(c, "security_property", 80),
                        "evidence_refs": refs, "repro": c.get("repro").cloned().unwrap_or(json!({})),
                    }),
                )
                .run(Some(run_id))
                .job(Some(job_id)),
            )?;
            cand_ids.push(json!(candidate_id));
        }

        // モデルが提案した下位の資産。推測なので HYPOTHESIS として入れ、事実には昇格させない。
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
            // 承認待ち・安全上の判断が要る仕事は、人間の審査に回す。別のモデルへ自動では回さない(設計書 7.2)。
            self.emit(NewEvent::new("kernel", "review.required", json!({"job_id": job_id, "reason": reason})).run(Some(run_id)).job(Some(job_id)))?;
        }
        Ok(json!({"accepted": true, "status": status, "candidates": cand_ids, "rejected_candidates": cand_rejected, "assets": new_assets}))
    }

    /// 仕事の間に型付きの関係を張る。
    pub fn job_edge(&self, run_id: &str, src: &str, dst: &str, ty: &str) -> Result<()> {
        if !JOB_EDGE_TYPES.contains(&ty) {
            return Err(anyhow!("仕事の関係の型が不正: {ty}"));
        }
        self.emit(NewEvent::new("kernel", "job.edge", json!({"src": src, "dst": dst, "type": ty})).run(Some(run_id)))?;
        Ok(())
    }

    // ---------- 覚え書き ----------

    /// 作業役が、仕事の途中でわかったことを残す。
    /// 仕事が予算切れや時間切れで終わっても残り、計画役と後続の仕事の文脈に入る。
    /// モデルが書いた文章なので、事実(実機の観測)とは区別して扱う。
    pub fn job_note(&self, grant: &Grant, note: &str) -> Result<Value> {
        let job_id = grant.job_id.as_deref().ok_or_else(|| anyhow!("仕事に結び付いていない権限では書けない"))?;
        let job = self.store.query_one("SELECT run_id, status, primary_asset_id FROM jobs WHERE job_id = ?1", &[&job_id])?.ok_or_else(|| anyhow!("仕事 {job_id} はない"))?;
        if job["status"] != job_status::RUNNING {
            return Err(anyhow!("仕事 {job_id} は実行中ではない"));
        }
        let note = util::sanitize_untrusted(note.trim(), 500);
        if note.is_empty() {
            return Ok(json!({"saved": false, "reason": "empty"}));
        }
        let n = self.store.scalar_i64("SELECT COUNT(*) FROM events WHERE kind = 'job.noted' AND job_id = ?1", &[&job_id])?;
        if n >= MAX_NOTES_PER_JOB {
            return Ok(json!({"saved": false, "reason": "note_limit", "detail": format!("覚え書きは 1 つの仕事で {MAX_NOTES_PER_JOB} 個まで")}));
        }
        let run_id = job["run_id"].as_str().unwrap_or("");
        self.emit(NewEvent::new(&grant.principal, "job.noted", json!({"job_id": job_id, "asset_id": job["primary_asset_id"], "text": note})).run(Some(run_id)).job(Some(job_id)))?;
        Ok(json!({"saved": true, "notes_in_job": n + 1}))
    }

    /// この実行で残された覚え書き。`root` を渡すと、その資産(と下位の資産)の分だけを返す。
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

    // ---------- 判定器の観測からの候補 ----------

    /// 終わった探索の仕事を、判定器の観測と突き合わせる。仕事ごとに 1 回だけ行う。
    /// 判定器の観測は遅れて届く(起動の検出、無応答の判定)ので、最後の操作から猶予が過ぎるまで待つ。
    /// まだ待っている仕事があれば true を返す。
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

    /// 仕事の間に、判定器がセキュリティ要件の違反にあたる事象を観測していて、作業役がそれを候補として
    /// 報告していなければ、核が候補を立てる。発見が「モデルが気づくかどうか」に依存しないようにするため。
    ///
    /// 立てるのは候補まで。確定には、ほかの候補と同じく検証(再現と対照条件)が要る。
    pub fn anomaly_candidates(&self, job_id: &str) -> Result<Vec<String>> {
        let Some(job) = self.store.query_one("SELECT run_id, kind, primary_asset_id FROM jobs WHERE job_id = ?1", &[&job_id])? else { return Ok(vec![]) };
        if job["kind"] != "explore" {
            return Ok(vec![]);
        }
        // 作業役が自分で候補を出していれば、重ねて立てない。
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
        // 対象の状態を変えうる操作だけを見る。読むだけの操作は原因にならない。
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
            // 初期化の手順(電源の入れ直し)による再起動は、違反ではない。
            if calls.iter().any(|c| is_reset(c) && window(c, ts)) {
                continue;
            }
            // 事象の直前の操作のうち、最後の初期化より後のもの。
            let last_reset = calls.iter().rposition(|c| is_reset(c) && c["started_utc_ns"].as_i64().unwrap_or(i64::MAX) <= ts);
            let since: Vec<&Value> = calls.iter().skip(last_reset.map(|i| i + 1).unwrap_or(0)).filter(|c| c["started_utc_ns"].as_i64().unwrap_or(i64::MAX) <= ts).collect();
            let in_window: Vec<usize> = (0..since.len()).filter(|&i| window(since[i], ts)).collect();
            // 応答が返らなかった操作があればそれを、なければ直前の操作を引き金とみなす。
            let Some(trigger_idx) = in_window.iter().copied().find(|&i| silent(since[i])).or_else(|| in_window.last().copied()) else { continue };
            let trigger = since[trigger_idx];
            let step_of = |c: &Value, minimal: bool| match c["result"].get("minimal_repro").filter(|m| minimal && m.is_object()) {
                Some(m) => m.clone(),
                None => json!({"capability": c["capability"], "args": c["args"]}),
            };
            // 引き金より前の操作は、対象の状態を作っている可能性がある。数が少なければ手順に含める。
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
                        "title": format!("判定器が {kind} を観測した({} の直後)", trigger["capability"].as_str().unwrap_or("")),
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

    /// 上限に収まるまで、古い項目から落とす。落とした数と原記録への参照を残し、情報損失を後から確かめられるようにする。
    fn fit(&self, mut ctx: Value, lists: &[&str]) -> Value {
        let limit = self.cfg.context_tokens * CHARS_PER_TOKEN;
        let mut dropped = serde_json::Map::new();
        loop {
            let size = ctx.to_string().chars().count();
            if size <= limit {
                ctx["context"] = json!({"approx_tokens": size / CHARS_PER_TOKEN, "limit_tokens": self.cfg.context_tokens, "dropped": dropped,
                    "note": "落とした項目は記録層に残っている。ID で参照できる"});
                return ctx;
            }
            // 優先度の低い一覧(後ろに書いたもの)から、古い項目を 1 つずつ落とす。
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

    /// 計画役に渡す文脈。探索グラフ・資産グラフ・記録層から、計画に要る部分だけを取り出す。
    pub fn plan_context(&self, run_id: &str) -> Result<Value> {
        let run = self.store.query_one("SELECT * FROM runs WHERE run_id = ?1", &[&run_id])?.ok_or_else(|| anyhow!("実行 {run_id} はない"))?;
        let revision = self.store.revision()?;
        let round = self.store.scalar_i64("SELECT COUNT(*) FROM events WHERE run_id = ?1 AND kind = 'plan.accepted'", &[&run_id])?;
        let mut ctx = json!({
            "revision": revision, "round": round, "goal": run["goal"], "stop": run["config"]["stop"],
            "budget": self.budget_view(run_id)?, "operations": self.tool_catalog(),
            "security_properties": self.scope.security_properties,
            "limits": {"max_jobs_per_plan": MAX_JOBS_PER_PLAN, "max_parallel": self.cfg.max_parallel, "job_time_ms": self.cfg.job_time_ms},
        });
        if !self.cfg.ablation.graph_state {
            // 段階比較 A1: グラフによる状態管理なし。許可範囲にある対象だけを見せる。
            ctx["assets"] = json!(self.scope.asset_ids().iter().map(|a| json!({"asset_id": a})).collect::<Vec<_>>());
            ctx["graph_state"] = json!(false);
            return Ok(self.fit(ctx, &[]));
        }
        // 作業役が途中で残した覚え書き。仕事が失敗で終わっても、ここには残る。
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
                // 仕事の結果の要約は作業役(モデル)が書いたもの。事実ではなく申告として渡す。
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

    /// 作業役に渡す文脈。仕事の対象資産とその近傍、未解決の依存、直近の結果、関連する過去の試行を優先する。
    pub fn job_context(&self, job_id: &str) -> Result<Value> {
        let job = self.store.query_one("SELECT * FROM jobs WHERE job_id = ?1", &[&job_id])?.ok_or_else(|| anyhow!("仕事 {job_id} はない"))?;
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

    /// 検証役に渡す文脈。作業役の申告は申告として渡し、根拠には記録層の呼び出しログと通信記録を渡す。
    pub fn verify_context(&self, candidate_id: &str) -> Result<Value> {
        let c = self.store.query_one("SELECT * FROM candidates WHERE candidate_id = ?1", &[&candidate_id])?.ok_or_else(|| anyhow!("候補 {candidate_id} はない"))?;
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
                // 作業役の申告。これ自体は根拠にしない。
                "claim": {"title": c["title"], "text": c["claim"], "security_property": c["security_property"], "suggested_repro": c["repro"],
                          "provenance": "worker_claim", "trust": "unverified"},
            },
            "security_properties": self.scope.security_properties.iter().filter(|p| p.asset == root).collect::<Vec<_>>(),
            "reset_procedure_available": self.scope.reset_procedure(root).is_some(),
            "oracles": crate::oracle::load_configs(&self.cfg.oracles_path).unwrap_or_default().iter().filter(|o| o.asset == root).map(|o| json!({"id": o.id, "kind": o.kind})).collect::<Vec<_>>(),
            "verification_policy": {"deterministic_trials": self.cfg.deterministic_trials, "nondeterministic_trials": self.cfg.nondeterministic_trials, "pass_rate": self.cfg.pass_rate},
            // 根拠: 記録層にある、この仕事の呼び出しログと通信記録、判定器の観測。
            "call_log": calls, "records": records, "device_events": events,
        });
        Ok(self.fit(ctx, &["device_events", "call_log"]))
    }
}
