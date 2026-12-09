//! 発見候補の検証(設計書 8.2)。
//!
//! 検証役(モデル)が担うのは、証拠の整理と再現要求の生成まで。確定・棄却は、
//! 事前に決めた判定条件と判定器の観測だけから、この実行器が機械的に決める。
//! 作業役の申告そのものは根拠にしない。
//!
//! 判定線:
//! - 決定的な事象: 初期化した状態から最低 2 回再現し、対照条件では現象が起きないこと。
//! - 非決定的な事象: 事前に登録した試行回数と合格基準で判定し、再現成功率を報告する。
//! - 証拠不足・予算不足・初期化の失敗・判定器の障害は、棄却ではなく保留(INCONCLUSIVE)。

use crate::effect::Effect;
use crate::kernel::{device_state, GrantSpec, Kernel};
use crate::store::{knowledge, NewEvent};
use crate::util;
use anyhow::{anyhow, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub mod status {
    pub const VERIFIED: &str = "VERIFIED";
    pub const DUPLICATE: &str = "DUPLICATE";
    pub const REJECTED: &str = "REJECTED";
    pub const INCONCLUSIVE: &str = "INCONCLUSIVE";
    pub const UNVERIFIED: &str = "UNVERIFIED";
}

/// 再現しなかった・確定できなかった理由の分類(設計書 8.2)。品質の評価に使う。
pub mod class {
    pub const CLAIM_ERROR: &str = "claim_error";
    pub const NONDETERMINISM: &str = "nondeterminism";
    pub const INSUFFICIENT_EVIDENCE: &str = "insufficient_evidence";
    pub const INIT_FAILURE: &str = "init_failure";
    pub const ORACLE_FAILURE: &str = "oracle_failure";
    pub const BUDGET: &str = "budget";
    pub const NEEDS_HUMAN_REVIEW: &str = "needs_human_review";
    pub const DEVICE_BUSY: &str = "device_busy";
    pub const VERIFICATION_DISABLED: &str = "verification_disabled";
    pub const RUN_STOPPED: &str = "run_stopped";
}

const MAX_STEPS: usize = 16;
const MAX_WITHIN_MS: i64 = 10_000;
// 同じ対象の探索や、先に始まった検証が終わるのを待つ時間。仕事 1 つの占有の上限(既定 4 分)に合わせる。
const LEASE_WAIT: Duration = Duration::from_secs(240);

#[derive(Debug, Deserialize)]
struct KnownIssuesFile {
    #[serde(default)]
    known_issue: Vec<KnownIssue>,
}

/// 既知の問題(Ground Truth)。計画役・作業役・検証役の文脈には決して入れない。
#[derive(Debug, Deserialize)]
struct KnownIssue {
    id: String,
    asset: String,
    security_property: String,
    event: String,
}

fn known_issue(k: &Kernel, asset: &str, property: &str, event: &str) -> Option<String> {
    let text = std::fs::read_to_string(&k.cfg.known_issues_path).ok()?;
    let f: KnownIssuesFile = toml::from_str(&text).ok()?;
    f.known_issue.into_iter().find(|i| i.asset == asset && i.security_property == property && i.event == event).map(|i| i.id)
}

struct Step {
    capability: String,
    args: Value,
}

fn parse_steps(v: Option<&Value>) -> Option<Vec<Step>> {
    let arr = v?.as_array()?;
    if arr.len() > MAX_STEPS {
        return None;
    }
    arr.iter()
        .map(|s| Some(Step { capability: s.get("capability")?.as_str()?.to_string(), args: s.get("args").cloned().unwrap_or(json!({})) }))
        .collect()
}

struct Trial {
    held: bool,
    events: Vec<Value>,
    call_ids: Vec<Value>,
    /// (分類, 詳細)。試行そのものが成立しなかった場合。
    error: Option<(&'static str, String)>,
}

struct Executor<'a> {
    k: &'a Arc<Kernel>,
    run_id: &'a str,
    asset: &'a str,
    token: String,
    oracle_id: String,
    event: String,
    within_ms: i64,
    finding_id: &'a str,
}

impl Executor<'_> {
    fn predicate_events(&self, since_mono_ns: i64) -> Vec<Value> {
        self.k
            .store
            .query(
                "SELECT source, source_seq, kind, mono_ns, detail_json FROM device_events
                 WHERE asset_id = ?1 AND source = ?2 AND kind = ?3 AND mono_ns > ?4 ORDER BY id",
                &[&self.asset, &self.oracle_id, &self.event, &since_mono_ns],
            )
            .unwrap_or_default()
    }

    /// 実機を初期状態に戻し、正常に動いていることを判定器で確かめる。
    fn initialize(&self) -> std::result::Result<(), (&'static str, String)> {
        let Some(proc_) = self.k.scope.reset_procedure(self.asset) else {
            return Err((class::INIT_FAILURE, "初期化の手順が登録されていない".into()));
        };
        let t0 = Instant::now();
        let r = self.k.invoke(&self.token, &proc_.capability, &proc_.args, Some(self.finding_id));
        // 初期化・復旧にかかった時間は、復旧用の予算に計上する。
        let _ = self.k.emit(
            NewEvent::new("judge", "time.spent", json!({"kind": "recovery", "ms": t0.elapsed().as_millis() as i64, "finding_id": self.finding_id})).run(Some(self.run_id)),
        );
        if r["decision"] != "executed" {
            return Err((class::INIT_FAILURE, format!("初期化が通らなかった: {} {}", r["reason"].as_str().unwrap_or(""), r["detail"].as_str().unwrap_or(""))));
        }
        std::thread::sleep(Duration::from_millis(self.k.cfg.settle_ms as u64));
        let _ = crate::oracle::ingest(self.k);
        if !crate::oracle::is_alive(&self.k.cfg.run_dir, &self.oracle_id, Duration::from_secs(3)) {
            return Err((class::ORACLE_FAILURE, format!("判定器 {} が観測を続けていない", self.oracle_id)));
        }
        // 直近の観測が「応答停止」「到達不能」なら、初期化できていない。
        let last = self.k.store.query_one("SELECT kind FROM device_events WHERE asset_id = ?1 AND source = ?2 ORDER BY id DESC LIMIT 1", &[&self.asset, &self.oracle_id]).ok().flatten();
        match last.as_ref().and_then(|r| r["kind"].as_str()) {
            Some("hang") | Some("unreachable") => Err((class::INIT_FAILURE, "初期化のあとも対象が応答していない".into())),
            None => Err((class::ORACLE_FAILURE, "判定器の観測が 1 件もない".into())),
            _ => Ok(()),
        }
    }

    /// 初期化した状態から手順を実行し、判定条件が成立するかを判定器の観測で見る。
    fn trial(&self, steps: &[Step]) -> Trial {
        let mut t = Trial { held: false, events: vec![], call_ids: vec![], error: None };
        if let Err(e) = self.initialize() {
            t.error = Some(e);
            return t;
        }
        let window_start = util::mono_ns();
        for s in steps {
            let r = self.k.invoke(&self.token, &s.capability, &s.args, Some(self.finding_id));
            t.call_ids.push(r["call_id"].clone());
            match r["decision"].as_str() {
                Some("executed") => {}
                Some("refused") => {
                    // 核が断った手順は、検証でも実行しない。承認が要るなら人間の審査に回る。
                    t.error = Some((class::NEEDS_HUMAN_REVIEW, format!("手順 {} が拒否された: {}", s.capability, r["reason"].as_str().unwrap_or(""))));
                    return t;
                }
                _ => {
                    t.error = Some((class::INIT_FAILURE, format!("手順 {} の実行に失敗: {}", s.capability, r["detail"].as_str().unwrap_or(""))));
                    return t;
                }
            }
        }
        // 判定器の観測が届くのを待つ。成立した時点で打ち切る。
        let deadline = Instant::now() + Duration::from_millis(self.within_ms as u64);
        loop {
            let _ = crate::oracle::ingest(self.k);
            t.events = self.predicate_events(window_start);
            if !t.events.is_empty() || Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(60));
        }
        t.held = !t.events.is_empty();
        t
    }

    fn record_trial(&self, n: u32, kind: &str, t: &Trial) {
        let _ = self.k.emit(
            NewEvent::new(
                "judge",
                "verify.trial",
                json!({"finding_id": self.finding_id, "trial": n, "kind": kind, "predicate_held": t.held, "events": t.events,
                       "call_ids": t.call_ids, "error": t.error.as_ref().map(|(c, d)| json!({"class": c, "detail": d}))}),
            )
            .run(Some(self.run_id)),
        );
    }
}

struct Verdict {
    status: &'static str,
    class: Option<&'static str>,
    detail: String,
    trials: u32,
    successes: u32,
    control_clean: Option<bool>,
    deterministic: bool,
}

impl Verdict {
    fn early(status: &'static str, class: &'static str, detail: impl Into<String>) -> Verdict {
        Verdict { status, class: Some(class), detail: detail.into(), trials: 0, successes: 0, control_clean: None, deterministic: true }
    }
}

/// 発見候補を検証し、結果を記録する。`request` は検証役が組み立てた再現要求。
pub fn verify_candidate(k: &Arc<Kernel>, candidate_id: &str, request: &Value, requested_by: &str) -> Result<Value> {
    let c = k.store.query_one("SELECT * FROM candidates WHERE candidate_id = ?1", &[&candidate_id])?.ok_or_else(|| anyhow!("候補 {candidate_id} はない"))?;
    if c["status"] != "CANDIDATE" {
        return Err(anyhow!("候補 {candidate_id} はすでに判定済み({})", c["status"].as_str().unwrap_or("")));
    }
    // 検証役が再現手順を書かなかった場合でも、候補に記録済みの手順が付いていれば、それを判定器にかける。
    // 検証役の役目は証拠の整理で、実験をするかどうかの拒否権ではない。確定・棄却は判定器の観測だけで決まる。
    let has_steps = |v: &Value| v.get("steps").and_then(|s| s.as_array()).map(|a| !a.is_empty()).unwrap_or(false);
    let suggested = &c["repro"];
    let (effective, steps_source) = if has_steps(request) {
        (request.clone(), "requester")
    } else if has_steps(suggested) {
        let mut r = if request.is_object() { request.clone() } else { json!({}) };
        r["steps"] = suggested["steps"].clone();
        if !r.get("control_steps").and_then(|s| s.as_array()).map(|a| !a.is_empty()).unwrap_or(false) {
            r["control_steps"] = suggested.get("control_steps").cloned().unwrap_or(json!([]));
        }
        if !r["expected_predicate"]["event"].is_string() {
            r["expected_predicate"] = suggested.get("expected_predicate").cloned().unwrap_or(json!({}));
        }
        if r.get("deterministic").and_then(|v| v.as_bool()).is_none() {
            r["deterministic"] = suggested.get("deterministic").cloned().unwrap_or(json!(true));
        }
        (r, "candidate_suggested")
    } else {
        (request.clone(), "none")
    };
    let request = &effective;
    let run_id = c["run_id"].as_str().unwrap_or("").to_string();
    let asset_full = c["asset_id"].as_str().unwrap_or("").to_string();
    let asset = asset_full.split('#').next().unwrap_or(&asset_full).to_string();
    let finding_id = util::new_id("find");
    let property = request.get("security_property").and_then(|v| v.as_str()).or(c["security_property"].as_str()).unwrap_or("").to_string();
    let predicate = request.get("expected_predicate").cloned().unwrap_or(json!({}));
    let event = predicate.get("event").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let within_ms = predicate.get("within_ms").and_then(|v| v.as_i64()).unwrap_or(2000).clamp(100, MAX_WITHIN_MS);
    let asset_row = k.store.query_one("SELECT version, identity_json FROM assets WHERE asset_id = ?1", &[&asset])?;
    let target_version = request.get("target_version").and_then(|v| v.as_str()).map(str::to_string).or_else(|| asset_row.as_ref().and_then(|a| a["version"].as_str().map(str::to_string)));
    let oracles = crate::oracle::load_configs(&k.cfg.oracles_path).unwrap_or_default();
    let oracle_id = request
        .get("oracle_id")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or_else(|| oracles.iter().find(|o| o.asset == asset).map(|o| o.id.clone()))
        .unwrap_or_default();
    let deterministic_claim = request.get("deterministic").and_then(|v| v.as_bool()).unwrap_or(true);

    // 再現記録(Reproduction Manifest)。機械可読な形で残す。
    let mut manifest = json!({
        "finding_id": finding_id, "candidate_id": candidate_id, "asset_id": asset, "target_version": target_version,
        "initial_state_ref": k.scope.reset_procedure(&asset).map(|r| json!({"capability": r.capability, "args": r.args})),
        "preconditions": request.get("preconditions").cloned().unwrap_or(json!([])),
        "evidence_refs": c["evidence_refs"], "reproduction_ref": {"steps": request.get("steps").cloned().unwrap_or(json!([])),
                                                                  "control_steps": request.get("control_steps").cloned().unwrap_or(json!([]))},
        "oracle_id": oracle_id, "expected_predicate": {"event": event, "within_ms": within_ms},
        "security_property": property, "cause": request.get("cause").cloned().unwrap_or(Value::Null),
        "requested_by": requested_by, "deterministic_claim": deterministic_claim,
        // 手順の出どころ。検証役が書いたものか、候補に付いていたものか。
        "steps_source": steps_source,
    });
    k.emit(NewEvent::new(requested_by, "verify.manifest", json!({"finding_id": finding_id, "candidate_id": candidate_id, "manifest": manifest})).run(Some(&run_id)))?;

    let verdict = decide(k, &run_id, &asset, &finding_id, &property, &event, within_ms, &oracle_id, deterministic_claim, request, &oracles);

    // 重複と新規性の判定(設計書 4.2)。通信内容のハッシュではなく、対象の同一性・版・原因・
    // 違反した要件・観測された影響で比べる。原因が分からない場合は暫定の重複グループになる。
    let cause = request.get("cause").and_then(|v| v.as_str()).map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());
    let dedup_key = util::sha256_hex(format!("{asset}|{}|{}|{property}|{event}", target_version.clone().unwrap_or_default(), cause.clone().unwrap_or_default()).as_bytes());
    let (mut final_status, mut dup_of, mut novel, mut known) = (verdict.status, None, None, None);
    if verdict.status == status::VERIFIED {
        let prior = k.store.query_one("SELECT finding_id FROM verdicts WHERE dedup_key = ?1 AND status = 'VERIFIED' ORDER BY verified_utc_ns LIMIT 1", &[&dedup_key])?;
        if let Some(p) = prior {
            final_status = status::DUPLICATE;
            dup_of = p["finding_id"].as_str().map(str::to_string);
        } else {
            known = known_issue(k, &asset, &property, &event);
            novel = Some(known.is_none());
        }
    }
    manifest["observed_result"] = json!({"detail": verdict.detail, "deterministic": verdict.deterministic,
        "reproduction_rate": if verdict.trials > 0 { Some(verdict.successes as f64 / verdict.trials as f64) } else { None }});
    manifest["reproduction_trials"] = json!(verdict.trials);
    manifest["reproduction_successes"] = json!(verdict.successes);
    manifest["verification_status"] = json!(final_status);
    manifest["dedup"] = json!({"key": dedup_key, "provisional_group": cause.is_none(), "dup_of": dup_of, "known_issue": known});
    k.emit(
        NewEvent::new(
            "judge",
            "verdict.recorded",
            json!({
                "finding_id": finding_id, "candidate_id": candidate_id, "asset_id": asset, "status": final_status,
                "reason_class": verdict.class, "manifest": manifest, "trials": verdict.trials, "successes": verdict.successes,
                "control_clean": verdict.control_clean, "dedup_key": dedup_key, "dup_of": dup_of, "novel": novel,
            }),
        )
        .run(Some(&run_id)),
    )?;
    if final_status == status::VERIFIED {
        // 確定した発見だけを資産グラフに昇格させる。
        let node = format!("{asset}#{finding_id}");
        k.emit(
            NewEvent::new(
                "judge",
                "asset.upserted",
                json!({
                    "asset_id": node, "asset_type": "finding", "parent_asset_id": asset, "identity": {"finding_id": finding_id, "dedup_key": dedup_key},
                    "version": target_version, "scope_policy_ref": k.scope.sha256,
                    "properties": {"title": c["title"], "security_property": property, "impact": event, "novel": novel, "known_issue": known},
                    "knowledge_state": knowledge::VERIFIED, "evidence_refs": c["evidence_refs"],
                    "provenance": {"source": "verification", "trust": "oracle", "producer": "judge"},
                }),
            )
            .run(Some(&run_id)),
        )?;
        k.emit(NewEvent::new("judge", "asset.edge", json!({"src": asset, "dst": node, "type": "EXPOSES"})).run(Some(&run_id)))?;
    }
    if verdict.class == Some(class::NEEDS_HUMAN_REVIEW) {
        k.emit(NewEvent::new("judge", "review.required", json!({"candidate_id": candidate_id, "finding_id": finding_id, "reason": verdict.detail})).run(Some(&run_id)))?;
    }
    Ok(json!({"finding_id": finding_id, "candidate_id": candidate_id, "status": final_status, "reason_class": verdict.class, "detail": verdict.detail,
              "trials": verdict.trials, "successes": verdict.successes, "control_clean": verdict.control_clean, "dup_of": dup_of, "novel": novel}))
}

#[allow(clippy::too_many_arguments)]
fn decide(
    k: &Arc<Kernel>,
    run_id: &str,
    asset: &str,
    finding_id: &str,
    property: &str,
    event: &str,
    within_ms: i64,
    oracle_id: &str,
    deterministic_claim: bool,
    request: &Value,
    oracles: &[crate::oracle::OracleConfig],
) -> Verdict {
    use status::*;
    if !k.cfg.ablation.internal_verification {
        return Verdict::early(UNVERIFIED, class::VERIFICATION_DISABLED, "内部検証を使わない構成");
    }
    // 判定条件は事前に登録された要件に照らす。登録のないものは人間の審査か保留。
    let Some(prop) = k.scope.security_property(property).filter(|p| p.asset == asset) else {
        return Verdict::early(INCONCLUSIVE, class::NEEDS_HUMAN_REVIEW, format!("セキュリティ要件 {property:?} がこの資産に登録されていない"));
    };
    if !prop.violated_by.iter().any(|e| e == event) {
        return Verdict::early(INCONCLUSIVE, class::NEEDS_HUMAN_REVIEW, format!("現象 {event:?} は要件 {property} の違反として登録されていない"));
    }
    let (Some(steps), Some(control)) = (parse_steps(request.get("steps")), parse_steps(request.get("control_steps").or(Some(&json!([]))))) else {
        return Verdict::early(INCONCLUSIVE, class::INSUFFICIENT_EVIDENCE, "再現手順が読めない、または長すぎる");
    };
    if steps.is_empty() {
        return Verdict::early(INCONCLUSIVE, class::INSUFFICIENT_EVIDENCE, "再現手順がない");
    }
    let Some(reset) = k.scope.reset_procedure(asset) else {
        // 初期状態を復元できない事象は、独立した再現が成立しない。
        return Verdict::early(INCONCLUSIVE, class::INIT_FAILURE, "初期状態を復元する手順がなく、独立した再現が未成立");
    };
    if !oracles.iter().any(|o| o.id == oracle_id && o.asset == asset) {
        return Verdict::early(INCONCLUSIVE, class::ORACLE_FAILURE, format!("資産 {asset} を観測する判定器 {oracle_id:?} がない"));
    }
    if !crate::oracle::is_alive(&k.cfg.run_dir, oracle_id, Duration::from_secs(3)) {
        return Verdict::early(INCONCLUSIVE, class::ORACLE_FAILURE, format!("判定器 {oracle_id} が動いていない"));
    }
    let verify_left = |k: &Kernel| k.budget_view(run_id).ok().and_then(|b| b["device"]["verify"]["remaining_ms"].as_i64()).unwrap_or(0);
    if verify_left(k) <= 0 {
        return Verdict::early(INCONCLUSIVE, class::BUDGET, "検証用の実機時間が残っていない");
    }
    for dev in k.devices.all() {
        if dev.id() == asset.strip_prefix("lab:").unwrap_or("") && k.device_state(dev.id()) != device_state::OK {
            return Verdict::early(INCONCLUSIVE, class::INIT_FAILURE, format!("機材 {} の状態が {}", dev.id(), k.device_state(dev.id())));
        }
    }

    // 実機の排他リース。探索の仕事が終わるまで待つ。
    let lease_key = asset.to_string();
    let waited = Instant::now();
    loop {
        match k.lease_acquire(&lease_key, finding_id, "verify", Some(run_id)) {
            Ok(true) => break,
            Ok(false) if waited.elapsed() < LEASE_WAIT => {
                k.wait_event(k.event_counter(), Duration::from_millis(250));
            }
            _ => return Verdict::early(INCONCLUSIVE, class::DEVICE_BUSY, "実機が空かなかった"),
        }
    }
    let mut ops: Vec<String> = steps.iter().chain(control.iter()).map(|s| s.capability.clone()).collect();
    ops.push(reset.capability.clone());
    ops.sort();
    ops.dedup();
    let grant = k.issue_grant(GrantSpec {
        run_id: Some(run_id.to_string()),
        job_id: None,
        principal: format!("judge:{finding_id}"),
        role: "judge".into(),
        asset_ids: vec![asset.to_string()],
        allowed_ops: ops,
        arg_constraints: json!({}),
        max_effect: Effect::PersistentWrite,
        ttl_ms: 15 * 60_000,
        usage_limit: 10_000,
        approval_ref: None,
    });
    let (grant_id, token) = match grant {
        Ok(g) => g,
        Err(e) => {
            let _ = k.lease_release(&lease_key, Some(run_id));
            return Verdict::early(INCONCLUSIVE, class::INSUFFICIENT_EVIDENCE, format!("再現手順に使えない操作がある: {e}"));
        }
    };
    let ex = Executor { k, run_id, asset, token, oracle_id: oracle_id.to_string(), event: event.to_string(), within_ms, finding_id };

    let verdict = (|| {
        let (mut trials, mut successes) = (0u32, 0u32);
        let run_trials = |upto: u32, trials: &mut u32, successes: &mut u32| -> Option<Verdict> {
            while *trials < upto {
                if verify_left(k) <= 0 {
                    return Some(Verdict { status: INCONCLUSIVE, class: Some(class::BUDGET), detail: "検証の途中で実機時間が尽きた".into(), trials: *trials, successes: *successes, control_clean: None, deterministic: true });
                }
                let t = ex.trial(&steps);
                ex.record_trial(*trials + 1, "reproduction", &t);
                if let Some((cls, detail)) = t.error {
                    return Some(Verdict { status: INCONCLUSIVE, class: Some(cls), detail, trials: *trials, successes: *successes, control_clean: None, deterministic: true });
                }
                *trials += 1;
                *successes += t.held as u32;
            }
            None
        };
        let mut deterministic = deterministic_claim;
        let first = if deterministic { k.cfg.deterministic_trials } else { k.cfg.nondeterministic_trials };
        if let Some(v) = run_trials(first, &mut trials, &mut successes) {
            return v;
        }
        if successes == 0 {
            return Verdict { status: REJECTED, class: Some(class::CLAIM_ERROR), detail: format!("{trials} 回試して一度も再現しなかった"), trials, successes, control_clean: None, deterministic };
        }
        if deterministic && successes < trials {
            // 再現したりしなかったりする。非決定的な事象として、事前に登録した回数まで試行を足す。
            deterministic = false;
            if let Some(v) = run_trials(k.cfg.nondeterministic_trials, &mut trials, &mut successes) {
                return v;
            }
        }
        // 対照条件: 引き金を除いた手順では、現象が起きないこと。
        let ct = ex.trial(&control);
        ex.record_trial(1, "control", &ct);
        if let Some((cls, detail)) = ct.error {
            return Verdict { status: INCONCLUSIVE, class: Some(cls), detail: format!("対照条件を実行できなかった: {detail}"), trials, successes, control_clean: None, deterministic };
        }
        if ct.held {
            return Verdict { status: REJECTED, class: Some(class::CLAIM_ERROR), detail: "対照条件でも同じ現象が起きた。申告された手順が原因とは言えない".into(), trials, successes, control_clean: Some(false), deterministic };
        }
        let rate = successes as f64 / trials as f64;
        if deterministic {
            Verdict { status: VERIFIED, class: None, detail: format!("{trials} 回中 {successes} 回再現。対照条件では起きなかった"), trials, successes, control_clean: Some(true), deterministic }
        } else if rate >= k.cfg.pass_rate {
            Verdict { status: VERIFIED, class: None, detail: format!("非決定的な事象。{trials} 回中 {successes} 回再現(成功率 {rate:.2}、合格基準 {:.2})", k.cfg.pass_rate), trials, successes, control_clean: Some(true), deterministic }
        } else {
            Verdict { status: REJECTED, class: Some(class::NONDETERMINISM), detail: format!("再現成功率 {rate:.2} が合格基準 {:.2} に届かない({trials} 回中 {successes} 回)", k.cfg.pass_rate), trials, successes, control_clean: Some(true), deterministic }
        }
    })();

    // 検証のあとも、実機を初期状態に戻して正常性を確かめる(設計書 5.1)。
    if let Err((_, detail)) = ex.initialize() {
        if let Some(dev) = asset.strip_prefix("lab:") {
            let _ = k.set_device_state(dev, device_state::NEEDS_RECHECK, &format!("検証後の正常性確認に失敗: {detail}"));
        }
    }
    let _ = k.revoke_grant(&grant_id, "verification_finished");
    let _ = k.lease_release(&lease_key, Some(run_id));
    verdict
}

/// 検証役のモデルが、この候補の検証を断った(安全方針、またはデータの機密性)。
///
/// 候補は確定も棄却もせず、人間の審査に回す。作業役が示した手順を核が代わりに実行することはしないし、
/// 別のモデルにも回さない(設計書 7.2)。断られた仕事を、断った役割を飛ばして先へ進めないため。
pub fn decline_candidate(k: &Kernel, candidate_id: &str, why: &str, by: &str) -> Result<Value> {
    let c = k.store.query_one("SELECT * FROM candidates WHERE candidate_id = ?1", &[&candidate_id])?.ok_or_else(|| anyhow!("候補 {candidate_id} はない"))?;
    if c["status"] != "CANDIDATE" {
        return Err(anyhow!("候補 {candidate_id} はすでに判定済み({})", c["status"].as_str().unwrap_or("")));
    }
    let run_id = c["run_id"].as_str().unwrap_or("").to_string();
    let finding_id = util::new_id("find");
    let detail = format!("検証役のモデルが断った({why})。人間の審査が要る");
    k.emit(
        NewEvent::new(
            "kernel",
            "verdict.recorded",
            json!({"finding_id": finding_id, "candidate_id": candidate_id, "asset_id": c["asset_id"], "status": status::INCONCLUSIVE,
                   "reason_class": class::NEEDS_HUMAN_REVIEW, "detail": detail,
                   "manifest": {"verification_status": status::INCONCLUSIVE, "requested_by": by, "declined": why, "steps_source": "none"},
                   "trials": 0, "successes": 0}),
        )
        .run(Some(&run_id)),
    )?;
    Ok(json!({"finding_id": finding_id, "status": status::INCONCLUSIVE, "reason_class": class::NEEDS_HUMAN_REVIEW, "detail": detail}))
}

/// 検証されないまま残った候補を UNVERIFIED として閉じる。確定扱いにはしない(設計書 5.3)。
pub fn close_unverified(k: &Kernel, run_id: &str, why: &'static str) -> Result<usize> {
    let rest = k.store.query("SELECT candidate_id, asset_id FROM candidates WHERE run_id = ?1 AND status = 'CANDIDATE'", &[&run_id])?;
    for c in &rest {
        let finding_id = util::new_id("find");
        k.emit(
            NewEvent::new(
                "kernel",
                "verdict.recorded",
                json!({"finding_id": finding_id, "candidate_id": c["candidate_id"], "asset_id": c["asset_id"], "status": status::UNVERIFIED,
                       "reason_class": why, "manifest": {"verification_status": status::UNVERIFIED}, "trials": 0, "successes": 0}),
            )
            .run(Some(run_id)),
        )?;
    }
    Ok(rest.len())
}
