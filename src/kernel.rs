//! 核。スコープの保持と強制、capability の発行、全呼び出しの記録(設計書 2.1)。
//!
//! 対象への一切のアクセスは `invoke` を通る。`invoke` は次の 7 ステップを順に踏み、
//! どこかで失敗したら実行関数を一度も呼ばずに拒否する(Arsenal 資料 p.11)。
//!
//! 1. 入力を検証(権限の確認とスキーマとの照合)
//! 2. 対象を照合(対象を指す引数がすべて許可範囲の中にあること)
//! 3. ラベルを判定(副作用ラベルを上限に照らす)
//! 4. 承認を確認(ラベルが求める場合のみ)
//! 5. 実行(意図を永続化してから、制限時間とサイズ上限を付けて実行)
//! 6. 出力を検証
//! 7. 記録を書く(拒否した場合も必ず書く)
//!
//! 核によるスコープ拒否は最終で、どのモデルにも回さない(設計書 7.2)。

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

/// モデルに返す要約の上限。これを超える出力は返さない。
const MAX_SUMMARY_BYTES: usize = 32 * 1024;
/// 実行関数が制限時間を守らなかった場合に、核が待つ余裕。
const EXEC_GRACE: Duration = Duration::from_secs(15);

pub mod device_state {
    pub const OK: &str = "ok";
    /// 成否不明の操作が残っている。状態を確認するまで、状態を変える操作を受け付けない。
    pub const NEEDS_RECHECK: &str = "needs_recheck";
    /// 停止を確認できなかった、または異常がある。人間が解除するまで使わない。
    pub const QUARANTINED: &str = "quarantined";
}

/// 仕事ごとに発行する権限(設計書 6.1)。
#[derive(Debug, Clone)]
pub struct GrantSpec {
    pub run_id: Option<String>,
    pub job_id: Option<String>,
    /// 行使できる主体(例: `worker:job-1a2b`、`operator`)。
    pub principal: String,
    pub role: String,
    pub asset_ids: Vec<String>,
    pub allowed_ops: Vec<String>,
    /// 引数の許容範囲。`{"wifi.capture": {"duration_s": {"max": 30}}}` の形。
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

/// 引数が権限の許容範囲に入っているかを確かめる。
/// 制約は `{"max": n}` `{"min": n}` `{"eq": v}` `{"in": [..]}` の組み合わせ。
pub fn check_arg_constraints(op: &str, args: &serde_json::Map<String, Value>, constraints: &Value) -> Result<(), String> {
    let Some(rules) = constraints.get(op).and_then(|v| v.as_object()) else {
        return Ok(());
    };
    for (name, rule) in rules {
        let Some(v) = args.get(name) else { continue };
        if let Some(max) = rule.get("max").and_then(|x| x.as_f64()) {
            if v.as_f64().map(|n| n > max).unwrap_or(true) {
                return Err(format!("{name} は {max} 以下(この仕事の権限の範囲)"));
            }
        }
        if let Some(min) = rule.get("min").and_then(|x| x.as_f64()) {
            if v.as_f64().map(|n| n < min).unwrap_or(true) {
                return Err(format!("{name} は {min} 以上(この仕事の権限の範囲)"));
            }
        }
        if let Some(eq) = rule.get("eq") {
            if v != eq {
                return Err(format!("{name} は {eq} に限る(この仕事の権限の範囲)"));
            }
        }
        if let Some(list) = rule.get("in").and_then(|x| x.as_array()) {
            if !list.contains(v) {
                return Err(format!("{name} は {list:?} のいずれか(この仕事の権限の範囲)"));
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
    /// モデルの割り当て表。
    pub models: crate::models::Manifest,
    /// Model Gateway と共有する鍵。作業役には渡さない。
    pub gw_key: Vec<u8>,
    /// 仕事ごとの取り消しフラグ。失効や時間切れで立てる。
    cancels: Mutex<HashMap<String, Arc<AtomicBool>>>,
    /// 実行直前の確認と意図の記録を、失効・隔離と直列化する。
    /// 機材ロックのあとに取り、ドライバの実行中は持たない。
    admission: Mutex<()>,
    /// 手動操作も含め、権限の失効を進行中の呼び出しへ伝える。
    in_flight_cancels: Mutex<HashMap<String, Vec<Weak<AtomicBool>>>>,
    /// イベントが書かれるたびに進む番号。待っている側を起こす。
    wake: (Mutex<u64>, Condvar),
    /// 強制の判定にかかった時間(マイクロ秒)。
    enforce_us: Mutex<Vec<f64>>,
    pub started_mono_ms: i64,
    /// リースの「空いているか確かめる」と「取る」を 1 つにまとめる。
    lease_lock: Mutex<()>,
    /// モニター(受信した電波を画面で見続ける機能)。一覧はメモリにだけ持つ。
    pub monitor: crate::monitor::Monitor,
}

/// 1 回の呼び出しのあいだ持ち回る情報。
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
    /// 設定を読み、記録層を開き、前回の後始末をして核を立ち上げる。
    pub fn open(cfg: Config) -> Result<Arc<Kernel>> {
        // 許可範囲がなければ起動しない。
        let scope = Scope::load(&cfg.scope_path)?;
        let approvals = Approvals::load(&cfg.approvals_path)?;
        std::fs::create_dir_all(&cfg.run_dir).with_context(|| format!("作業ディレクトリを作れない: {}", cfg.run_dir.display()))?;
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
            monitor: Default::default(),
        });
        k.recover()?;
        Ok(k)
    }

    // ---------- イベント ----------

    /// イベントを追記し、待っている側(スケジューラ、計画役)を起こす。
    pub fn emit(&self, ev: NewEvent) -> Result<i64> {
        // 電源断でも失ってはならないイベントは、ディスクへの同期まで待つ。
        // それ以外は、核が落ちても残るところまで(OS に渡すところまで)で進む。
        let durable = match ev.kind.as_str() {
            "run.started" | "run.stopped" | "verdict.recorded" | "call.unknown_outcome" | "device.state" => true,
            // 状態を変える操作は、実機に触れる前に意図を確実に残す。成否不明になったときに気づけるようにするため。
            "call.intent" => ev.payload["effect"].as_str().and_then(Effect::parse).map(|e| e.changes_state()).unwrap_or(true),
            _ => false,
        };
        let seq = if durable { self.store.append_durable(ev)? } else { self.store.append(ev)? };
        let mut n = self.wake.0.lock().unwrap();
        *n += 1;
        self.wake.1.notify_all();
        Ok(seq)
    }

    /// 次のイベントが書かれるか、時間が来るまで待つ。返り値は現在の番号。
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
        // 人が手を貸したことを残す。どこまでがエージェントの自力かを後から示すため。
        self.emit(NewEvent::new(by, "note", json!({"by": by, "text": text})).run(run.as_deref()))
    }

    // ---------- 復旧 ----------

    /// 前回の停止で宙に浮いた状態を片付ける(設計書 3.3)。
    /// 再生で戻るのはハーネスの論理状態だけ。実機の状態はここで確かめ直す。
    fn recover(&self) -> Result<()> {
        let mut report = json!({"unknown_outcome": [], "failed_jobs": [], "revoked_grants": 0, "released_leases": [], "stopped_devices": []});

        // 止まりきっていない機材を止める。
        for dev in self.devices.all() {
            if !dev.verify_stopped().unwrap_or(false) {
                let stopped = dev.stop().is_ok() && dev.verify_stopped().unwrap_or(false);
                report["stopped_devices"].as_array_mut().unwrap().push(json!({"device_id": dev.id(), "confirmed": stopped}));
                if !stopped {
                    self.set_device_state(dev.id(), device_state::QUARANTINED, "起動時に停止を確認できなかった")?;
                }
            }
        }

        // 結果が記録できないまま止まった操作は UNKNOWN_OUTCOME。自動では再実行しない。
        let pending = self.store.query("SELECT call_id, run_id, job_id, capability, effect, device_id FROM calls WHERE decision = 'pending'", &[])?;
        for c in &pending {
            let call_id = c["call_id"].as_str().unwrap_or("");
            self.store.append(
                NewEvent::new("kernel", "call.unknown_outcome", json!({"call_id": call_id, "detail": "結果を記録する前に核が停止した"}))
                    .run(c["run_id"].as_str())
                    .job(c["job_id"].as_str()),
            )?;
            report["unknown_outcome"].as_array_mut().unwrap().push(json!(call_id));
            let changes = c["effect"].as_str().and_then(Effect::parse).map(|e| e.changes_state()).unwrap_or(true);
            if let (true, Some(dev)) = (changes, c["device_id"].as_str()) {
                if self.device_state(dev) == device_state::OK {
                    self.set_device_state(dev, device_state::NEEDS_RECHECK, &format!("成否不明の操作がある: {call_id}"))?;
                }
            }
        }

        // 作業役は使い捨て。実行中だった仕事は失敗として閉じる。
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

        // 前回発行した権限はすべて失効させる。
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
            // 同じ起動のうちなら占有時間を測れる。起動をまたいだ場合は測れないので 0 とし、その旨を残す。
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

    // ---------- 機材の状態 ----------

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

    /// 機材に問い合わせて状態を確かめ直す。成否不明の操作のあとの再確認に使う。
    /// 隔離の解除は人間の操作(`force`)に限る。
    pub fn device_recheck(&self, device_id: &str, force: bool, by: &str) -> Result<Value> {
        let dev = self.devices.get(device_id).ok_or_else(|| anyhow!("機材 {device_id} は登録されていない"))?;
        let _guard = self.devices.lock(device_id);
        let probe = dev.probe();
        let ok = probe.is_ok() && dev.verify_stopped().unwrap_or(false);
        let _admission = self.admission.lock().unwrap();
        let state = self.device_state(device_id);
        if ok && (state == device_state::NEEDS_RECHECK || (state == device_state::QUARANTINED && force)) {
            self.emit(NewEvent::new(by, "device.state", json!({"device_id": device_id, "state": device_state::OK, "reason": format!("再確認で正常(by {by})")})))?;
        }
        Ok(json!({"device_id": device_id, "state_before": state, "state_after": self.device_state(device_id),
                  "probe": match probe { Ok(v) => v, Err(e) => json!({"error": format!("{e:#}")}) }}))
    }

    /// 機材を止め、止まったことを確かめる。確認できなければ隔離する(設計書 5.2)。
    pub fn stop_device(&self, device_id: &str, why: &str) -> bool {
        let Some(dev) = self.devices.get(device_id) else { return true };
        let stopped = dev.stop().is_ok() && dev.verify_stopped().unwrap_or(false);
        if !stopped {
            let _ = self.set_device_state(device_id, device_state::QUARANTINED, &format!("停止を確認できなかった: {why}"));
        }
        stopped
    }

    // ---------- 実行(run) ----------

    pub fn active_run(&self) -> Option<Value> {
        self.store.query_one("SELECT * FROM runs WHERE status = 'running' ORDER BY started_utc_ns DESC LIMIT 1", &[]).ok().flatten()
    }

    pub fn active_run_id(&self) -> Option<String> {
        self.active_run().and_then(|r| r["run_id"].as_str().map(str::to_string))
    }

    /// 実行を始める。目標には停止条件を必ず持たせる(設計書 5.1)。
    pub fn run_start(&self, goal: &str, stop: &Value, by: &str) -> Result<String> {
        if let Some(r) = self.active_run() {
            bail!("実行 {} がまだ動いている。先に止めること", r["run_id"].as_str().unwrap_or(""));
        }
        if goal.trim().is_empty() {
            bail!("目標が空");
        }
        let max_verified = stop.get("max_verified_findings").and_then(|v| v.as_i64());
        if stop.get("max_verified_findings").is_some() && max_verified.map(|n| n < 1).unwrap_or(true) {
            bail!("停止条件 max_verified_findings は 1 以上の整数");
        }
        let run_id = util::new_id("run");
        let models_sha = std::fs::read(&self.cfg.models_path).map(|b| util::sha256_hex(&b)).ok();
        self.emit(
            NewEvent::new(
                by,
                "run.started",
                json!({
                    "run_id": run_id, "goal": goal,
                    // 手動の実行では、計画役も作業役も起こさない。オペレーターの操作だけを記録する。
                    "manual": stop.get("manual").and_then(|v| v.as_bool()).unwrap_or(false),
                    // 停止条件: 目標達成 / 予算枯渇 / 実機時間の上限。予算は常に効く。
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

    /// 許可範囲にある対象を資産グラフの最初のノードにする。
    /// オペレーターの宣言であって実機の観測ではないので、知識の状態は HYPOTHESIS から始める。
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
        let run = self.store.query_one("SELECT status FROM runs WHERE run_id = ?1", &[&run_id])?.ok_or_else(|| anyhow!("実行 {run_id} はない"))?;
        if run["status"] != "running" {
            return Ok(());
        }
        // 先に権限を失効させ、新しい操作が始まらないようにしてから閉じる。
        for g in self.store.query("SELECT grant_id FROM grants WHERE run_id = ?1 AND revoked = 0", &[&run_id])? {
            self.revoke_grant_locked(g["grant_id"].as_str().unwrap_or(""), &format!("run_stopped: {why}"))?;
        }
        self.emit(NewEvent::new(by, "run.stopped", json!({"run_id": run_id, "reason": why})).run(Some(run_id)))?;
        Ok(())
    }

    // ---------- 権限(grant) ----------

    /// 権限を発行する。返り値は (権限 ID, 秘密の文字列)。秘密は記録に残さず、ハッシュだけを残す。
    pub fn issue_grant(&self, spec: GrantSpec) -> Result<(String, String)> {
        for a in &spec.asset_ids {
            if !self.asset_in_scope(a) {
                bail!("資産 {a} は許可範囲の外なので権限を発行できない");
            }
        }
        for op in &spec.allowed_ops {
            if self.caps.get(op).is_none() {
                bail!("知らない操作 {op} には権限を発行できない");
            }
        }
        // 権限の上限は、許可範囲の上限を超えられない。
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

    /// admission を持つ呼び出し元だけが使う。
    fn revoke_grant_locked(&self, grant_id: &str, why: &str) -> Result<()> {
        // 記録の書き込みに失敗しても、進行中の操作には停止を伝える。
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

    /// 仕事の権限をすべて失効させ、進行中の操作に取り消しを伝える。
    /// 失効のあとに新しい操作は始まらない(設計書 5.2)。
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
        // ハッシュの照合は定数時間で行う。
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

    /// 権限が今も有効かを確かめる。無効なら拒否の理由を返す。
    pub fn grant_problem(&self, g: &Grant) -> Option<Refusal> {
        if g.revoked {
            return Some(Refusal::new(reason::GRANT_INVALID, format!("権限は失効している({})", g.revoke_reason.as_deref().unwrap_or("理由なし"))));
        }
        // 期限は単調時計で測る。起動をまたいだ権限は無効。
        if g.boot_id != util::boot_id() || util::mono_ns() >= g.expires_mono_ns {
            return Some(Refusal::new(reason::GRANT_EXPIRED, "権限の期限が切れている"));
        }
        if g.used >= g.usage_limit {
            return Some(Refusal::new(reason::GRANT_EXHAUSTED, format!("権限の使用回数の上限 {} に達した", g.usage_limit)));
        }
        if let Some(run_id) = &g.run_id {
            let running = self.store.query_one("SELECT status FROM runs WHERE run_id = ?1", &[run_id]).ok().flatten().map(|r| r["status"] == "running");
            if running != Some(true) {
                return Some(Refusal::new(reason::RUN_NOT_ACTIVE, "実行が終了している"));
            }
        }
        if let Some(job_id) = &g.job_id {
            let status = self.store.query_one("SELECT status FROM jobs WHERE job_id = ?1", &[job_id]).ok().flatten();
            if status.map(|r| r["status"] != job_status::RUNNING).unwrap_or(true) {
                return Some(Refusal::new(reason::GRANT_INVALID, "この権限の仕事は実行中ではない"));
            }
        }
        None
    }

    /// 資産が許可範囲にあるか。モデルが提案した下位の資産(`親#名前`)は、親で判定する。
    pub fn asset_in_scope(&self, asset_id: &str) -> bool {
        let root = asset_id.split('#').next().unwrap_or(asset_id);
        self.scope.has_asset(root)
    }

    // ---------- 強制の 7 ステップ ----------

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
            // この仕事に許されている範囲も添える。モデルが当て推量せずに計画を立て直せるようにする。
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
            Gate::Forbidden => Err(Refusal::new(reason::FORBIDDEN_EFFECT, "不可逆・破壊的な操作は実行しない")),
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
                        format!("副作用 {} の操作には人間の事前承認が要る(操作 {capability}、対象 {})", checked.effect, checked.asset_id),
                    ))
            }
        }
    }

    fn check_device_state(&self, checked: &Checked) -> Result<(), Refusal> {
        if let Some(dev) = &checked.device_id {
            let st = self.device_state(dev);
            if st == device_state::QUARANTINED || (st == device_state::NEEDS_RECHECK && checked.effect.changes_state()) {
                return Err(Refusal::new(reason::DEVICE_QUARANTINED, format!("機材 {dev} は状態 {st}。人間による確認が要る")));
            }
        }
        Ok(())
    }

    /// capability を 1 回呼ぶ。対象に届く経路はここだけ。
    pub fn invoke(self: &Arc<Self>, token: &str, capability: &str, args: &Value, corr: Option<&str>) -> Value {
        let mut cx = CallCtx { call_id: util::new_id("call"), capability, args, corr, grant: None, effect: None, asset_id: None, t0: Instant::now() };

        // 1. 入力を検証: 権限と、capability のスキーマ。
        let Some(grant) = self.load_grant(token) else {
            return self.refuse(&cx, Refusal::new(reason::GRANT_INVALID, "権限が確認できない"));
        };
        cx.grant = Some(grant.clone());
        if let Some(r) = self.grant_problem(&grant) {
            return self.refuse(&cx, r);
        }
        let Some(entry) = self.caps.get(capability) else {
            return self.refuse(&cx, Refusal::new(reason::UNKNOWN_CAPABILITY, format!("capability {capability} はこのビルドにない")));
        };
        cx.effect = Some(entry.cap.effect());
        if let Some(why) = &entry.disabled {
            return self.refuse(&cx, Refusal::new(reason::CAPABILITY_DISABLED, why.clone()));
        }
        if !grant.allowed_ops.iter().any(|o| o == capability) {
            return self.refuse(&cx, Refusal::new(reason::OPERATION_NOT_GRANTED, format!("この権限では {capability} を使えない")));
        }
        let valid = match entry.cap.schema().validate(args) {
            Ok(v) => v,
            Err(e) => return self.refuse(&cx, Refusal::new(reason::SCHEMA_VIOLATION, e)),
        };

        // 2. 対象を照合: 対象を指す引数が許可範囲の中にあること。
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
            return self.refuse(&cx, Refusal::new(reason::ASSET_NOT_GRANTED, format!("この権限は資産 {} を対象にしていない", checked.asset_id)));
        }
        if let Err(e) = check_arg_constraints(capability, &checked.args, &grant.arg_constraints) {
            return self.refuse(&cx, Refusal::new(reason::ARGUMENT_OUT_OF_RANGE, e));
        }

        // 3. ラベルを判定: 実際の副作用を、許可範囲と権限の上限に照らす。
        if checked.effect > self.scope.max_effect {
            return self.refuse(&cx, Refusal::new(reason::EFFECT_EXCEEDS_LIMIT, format!("副作用 {} は許可範囲の上限 {} を超える", checked.effect, self.scope.max_effect)));
        }
        if checked.effect > grant.max_effect {
            return self.refuse(&cx, Refusal::new(reason::EFFECT_EXCEEDS_LIMIT, format!("副作用 {} はこの権限の上限 {} を超える", checked.effect, grant.max_effect)));
        }

        // 4. 承認と機材状態を確認。待機後にも、意図の記録と同じ排他区間で確認する。
        if let Err(r) = self.approval_for(capability, &checked) {
            return self.refuse(&cx, r);
        }
        if let Err(r) = self.check_device_state(&checked) {
            return self.refuse(&cx, r);
        }
        // ストレージ不足は明示的に検出して断る。
        if checked.effect.touches_target() {
            match util::free_bytes(&self.cfg.data_dir) {
                Ok(free) if free < self.cfg.min_free_bytes => {
                    let _ = self.emit(NewEvent::new("kernel", "storage.low", json!({"free_bytes": free, "min_free_bytes": self.cfg.min_free_bytes})).run(grant.run_id.as_deref()));
                    return self.refuse(&cx, Refusal::new(reason::STORAGE_LOW, format!("空き容量が足りない(残り {free} バイト)")));
                }
                _ => {}
            }
        }

        // 5. 実行。実機に触れる前に意図を永続化する。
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
            // 機材は排他で使う。待っている間に権限が失効していたら、始めずに終わる。
            let _dev_guard = c2.device_id.as_deref().and_then(|d| k.devices.lock(d));
            let admission = k.admission.lock().unwrap();
            let problem = k.load_grant(&token2)
                .map(|g| k.grant_problem(&g))
                .unwrap_or_else(|| Some(Refusal::new(reason::GRANT_INVALID, "権限が確認できない")));
            if let Some(r) = problem {
                let _ = tx.send(CallResult::Refused(r));
                return;
            }
            if cancel2.load(Ordering::SeqCst) {
                let _ = tx.send(CallResult::Refused(Refusal::new(reason::GRANT_INVALID, "取り消されたので実行を始めなかった")));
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
                // 意図を残せないなら実行しない。
                let _ = tx.send(CallResult::Refused(Refusal::new(reason::GRANT_INVALID, format!("意図を記録できなかった: {e:#}"))));
                return;
            }
            // call.intent が承認・権限の使用回数を更新してから、次の操作を受け付ける。
            drop(admission);
            let entry = k.caps.get(&cap_name).expect("登録済みの capability");
            let ctx = ExecCtx { store: &k.store, devices: &k.devices, scope: &k.scope, call_id: &call_id, run_id: run_id.as_deref(), job_id: job_id.as_deref(), cancel: cancel2 };
            let out = entry.cap.execute(&c2, &ctx);
            let _ = tx.send(CallResult::Finished(out));
        });

        // 実行関数が制限時間を守らない場合に備えて、核の側でも待ち時間に上限を置く。
        let limit = Duration::from_millis(checked.time_limit_ms.max(0) as u64) + EXEC_GRACE;
        let (result, hard_timeout) = match rx.recv_timeout(limit) {
            Ok(CallResult::Refused(r)) => return self.refuse(&cx, r),
            Ok(CallResult::Finished(r)) => (r, false),
            Err(_) => {
                cancel.store(true, Ordering::SeqCst);
                if let Some(dev) = &checked.device_id {
                    self.stop_device(dev, &format!("{} が制限時間を超えた", cx.call_id));
                }
                match rx.recv_timeout(Duration::from_secs(5)) {
                    Ok(CallResult::Refused(r)) => return self.refuse(&cx, r),
                    Ok(CallResult::Finished(r)) => (r.and_then(|_| Err(anyhow!("制限時間を超えた"))), true),
                    Err(_) => (Err(anyhow!("制限時間を超え、停止も確認できなかった")), true),
                }
            }
        };
        self.finish(&cx, &grant, &checked, result, hard_timeout)
    }

    /// 6. 出力を検証し、7. 記録を書く。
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
        // 6. 出力を検証: 要約はオブジェクトで、上限以内であること。
        let summary_len = out.summary.to_string().len();
        if !out.summary.is_object() || summary_len > MAX_SUMMARY_BYTES {
            for r in &out.records {
                std::fs::remove_file(&r.path).ok();
            }
            return fail("failed", "output_violation", format!("出力が決まりに合わない(オブジェクトでない、または {summary_len} バイトで上限超過)"));
        }
        // 生データを記録層へ移す。モデルに返すのは ID とハッシュだけ。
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
        // 7. 記録を書く。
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
            // 実機から事実が返ったので、資産を「観測済み」に進める。根拠はこの呼び出し。
            let _ = self.asset_observed(&c.asset_id, &cx.call_id, run);
        }
        json!({"decision": "executed", "call_id": cx.call_id, "effect": c.effect.as_str(), "asset_id": c.asset_id,
               "result": out.summary, "records": refs})
    }

    /// 資産の知識の状態を HYPOTHESIS から OBSERVED に進める。モデルの推測では進めない。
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

    // ---------- 排他リース ----------

    /// 実機の排他リースを取る。取れなければ false(設計書 5.2)。
    pub fn lease_acquire(&self, key: &str, job_id: &str, purpose: &str, run: Option<&str>) -> Result<bool> {
        // 確かめてから取るまでを直列にする。同じ対象の検証が 2 つ同時に待っていて、
        // 空いた瞬間に両方が取ってしまうと、互いの試行が混ざって判定を誤る。
        let _one = self.lease_lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.store.query_one("SELECT job_id FROM leases WHERE lease_key = ?1", &[&key])?.is_some() {
            return Ok(false);
        }
        self.emit(NewEvent::new("kernel", "lease.acquired", json!({"lease_key": key, "job_id": job_id, "purpose": purpose})).run(run).job(Some(job_id)))?;
        Ok(true)
    }

    /// リースを返し、占有していた時間を記録する。モデルの応答を待っていた時間も含む。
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

    /// 人間向けの状態の要約。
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
