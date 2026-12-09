//! スケジューラ(設計書 5 章)。仕事の発行、時間制限の執行、並列数の制御、停止条件の判定。
//!
//! - 作業役は仕事ごとに使い捨てのプロセスとして起動し、終わったら破棄する(設計書 3.3)。
//! - 並列は最大 3 つ。実機への排他アクセスは常に最大 1 つで、排他リースで管理する。
//! - 制限時間を超えたら、まず権限を失効させ、次に作業役を止め、最後に実機側の停止を確かめる。
//!   作業役の終了と実機側の操作の停止は別の処理として扱う(設計書 5.2)。
//! - 再計画は意味のあるイベントを契機にし、計画役の同時実行は 1 つに限る。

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

/// 仕事を始めるときに作業役へ渡すもの。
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
    /// 役割ごとの権限を確かめる。作業役・計画役・検証役は、核が発行した秘密の文字列で名乗る。
    pub fn auth_role(&self, token: &str, roles: &[&str]) -> Result<crate::kernel::Grant> {
        let g = self.load_grant(token).ok_or_else(|| anyhow!("権限が確認できない"))?;
        if !roles.contains(&g.role.as_str()) {
            return Err(anyhow!("この操作は役割 {} には許されていない", g.role));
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

    /// 仕事を始める。始められない(依存が未完、実機が空いていない)なら None。
    pub fn job_start(&self, job_id: &str) -> Result<Option<StartInfo>> {
        let job = self.store.query_one("SELECT * FROM jobs WHERE job_id = ?1", &[&job_id])?.ok_or_else(|| anyhow!("仕事 {job_id} はない"))?;
        if job["status"] != job_status::PENDING {
            return Ok(None);
        }
        let run_id = job["run_id"].as_str().unwrap_or("").to_string();
        let block = |why: &str| -> Result<Option<StartInfo>> {
            self.emit(NewEvent::new("kernel", "job.updated", json!({"job_id": job_id, "status": job_status::BLOCKED, "termination_reason": why})).run(Some(&run_id)).job(Some(job_id)))?;
            self.emit(NewEvent::new("kernel", "review.required", json!({"job_id": job_id, "reason": why})).run(Some(&run_id)).job(Some(job_id)))?;
            Ok(None)
        };
        // 依存先が終わるまで待つ。依存先が失敗していたら、この仕事は止めておく。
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
        // 検証役には、発見した側と別の系統のモデルを割り当てる。
        let exclude = match (&candidate_id, self.cfg.ablation.role_separation) {
            (Some(c), true) => self
                .store
                .query_one("SELECT j.model_id FROM candidates c JOIN jobs j ON j.job_id = c.job_id WHERE c.candidate_id = ?1", &[c])?
                .and_then(|r| r["model_id"].as_str().and_then(|m| self.models.get(m)).map(|m| m.family.clone())),
            _ => None,
        };
        // データ分類を送れるモデルだけが候補になる。local_only はローカルモデルにしか行かない。
        let Some(model) = self.models.pick(role, job_id, class, exclude.as_deref()) else {
            return block(&format!("no_model_available(role={role}, data_class={}, exclude_family={})", class.as_str(), exclude.as_deref().unwrap_or("-")));
        };
        let model_id = model.id.clone();
        let uses_device = job["uses_device"] == 1;
        let asset = job["primary_asset_id"].as_str().unwrap_or("").to_string();
        let lease_key = if uses_device { Some(root_of(&asset).to_string()) } else { None };
        if let Some(key) = &lease_key {
            // 実機を使う仕事は直列化する。空いていなければ次の機会まで待つ。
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
            // 検証役は対象に触るツールを持たない。再現は判定器の実行器が行う。
            max_effect: if role == "verifier" { Effect::Offline } else { self.scope.max_effect },
            ttl_ms: wall_ms,
            usage_limit: 500,
            approval_ref: None,
        })?;
        let gw_token = self.gateway_token(&run_id, Some(job_id), role, class.as_str(), &model_id, wall_ms + 60_000);
        Ok(Some(StartInfo { job_id: job_id.to_string(), role: role.to_string(), token, gw_token, model_id, lease_key, wall_ms, device_ms, candidate_id }))
    }

    /// 仕事を閉じる。権限を失効させ、実機側の停止を確かめ、リースを返す。
    /// `failure` が Some なら、まだ実行中の仕事を失敗として閉じる。
    pub fn job_finish(&self, job_id: &str, failure: Option<&str>) -> Result<()> {
        let Some(job) = self.store.query_one("SELECT run_id, status, uses_device, primary_asset_id FROM jobs WHERE job_id = ?1", &[&job_id])? else { return Ok(()) };
        let run_id = job["run_id"].as_str().unwrap_or("").to_string();
        // 1. 権限を失効させる。これ以降、新しい操作は始まらない。
        self.revoke_job(job_id, failure.unwrap_or("job_finished"))?;
        if job["status"] == job_status::RUNNING {
            let why = failure.unwrap_or("worker_exited_without_report");
            self.emit(NewEvent::new("kernel", "job.updated", json!({"job_id": job_id, "status": job_status::FAILED, "termination_reason": why})).run(Some(&run_id)).job(Some(job_id)))?;
        }
        // 2. この仕事が使った機材について、進行中の操作が止まったことを確かめる。確認できなければ隔離する。
        let devices = self.store.query("SELECT DISTINCT device_id FROM calls WHERE job_id = ?1 AND device_id IS NOT NULL", &[&job_id])?;
        for d in devices.iter().filter_map(|d| d["device_id"].as_str()) {
            let stopped = self.devices.get(d).map(|dev| dev.verify_stopped().unwrap_or(false)).unwrap_or(true);
            if !stopped {
                self.stop_device(d, &format!("仕事 {job_id} の終了"));
            }
        }
        // 3. リースを返す。占有時間はここで確定する。
        let leases = self.store.query("SELECT lease_key FROM leases WHERE job_id = ?1", &[&job_id])?;
        for l in leases.iter().filter_map(|l| l["lease_key"].as_str()) {
            self.lease_release(l, Some(&run_id))?;
        }
        self.forget_job(job_id);
        Ok(())
    }

    /// 計画役用の権限と通行証を発行する。計画役は対象に触るツールを持たない。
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

// ---------- 作業役の起動 ----------

struct Running {
    job_id: Option<String>,
    role: String,
    child: Child,
    unit: Option<String>,
    wall_deadline: Instant,
    occupancy_deadline: Option<Instant>,
    grant_token: String,
}

/// 役割のプロセスを起動する。権限の文字列は引数や環境変数に載せず、標準入力で渡す。
fn launch(k: &Kernel, role: &str, input: &Value, unit_tag: &str, wall_ms: i64) -> Result<(Child, Option<String>)> {
    let exe = {
        let p = k.cfg.bin_dir.join("yati-role");
        if p.is_file() {
            p
        } else {
            // 開発時は、自分と同じ場所にあるものを使う。
            std::env::current_exe()?.parent().map(|d| d.join("yati-role")).filter(|p| p.is_file()).ok_or_else(|| anyhow!("yati-role が見つからない"))?
        }
    };
    let (mut cmd, unit) = match k.cfg.sandbox {
        SandboxMode::None => {
            let mut c = Command::new(&exe);
            c.arg(role);
            (c, None)
        }
        SandboxMode::Systemd => {
            // OS レベルの隔離(設計書 2.2)。作業役からは対象ネットワーク・USB・シリアル・
            // デバイスファイルが見えない。届くのは核と Gateway のソケットだけ。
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
    let mut child = cmd.spawn().with_context(|| format!("役割 {role} を起動できない"))?;
    let mut stdin = child.stdin.take().ok_or_else(|| anyhow!("標準入力を渡せない"))?;
    stdin.write_all(format!("{input}\n").as_bytes())?;
    drop(stdin);
    Ok((child, unit))
}

fn kill(r: &mut Running) {
    if let Some(unit) = &r.unit {
        // すでに終わっているユニットへの停止は失敗するが、それで構わない。
        let _ = Command::new("systemctl").args(["kill", "--signal=SIGKILL", &format!("{unit}.service")]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
    let _ = r.child.kill();
    let _ = r.child.wait();
}

pub struct Scheduler {
    k: Arc<Kernel>,
    running: Vec<Running>,
    planner: Option<Running>,
    /// 計画役が最後に見たグラフの世代番号。
    planned_revision: i64,
    /// 計画役を起動した回数(連続して失敗したら止めるため)。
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

    /// 実行中の役割をすべて止める。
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

    /// 実行を閉じ、計測を確定させる(設計書 5.1 の 6)。
    fn finalize(&mut self, run_id: &str, why: &str) -> Result<()> {
        self.kill_all(&format!("run_stopped: {why}"));
        // 進行中の検証が終わるのを待つ(権限は run_stop で失効するので、新しい手順は始まらない)。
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

    /// 停止条件(設計書 5.3)。成立していれば理由を返す。
    fn stop_reason(&self, run_id: &str, idle: bool) -> Result<Option<String>> {
        let run = self.k.store.query_one("SELECT config_json FROM runs WHERE run_id = ?1", &[&run_id])?.ok_or_else(|| anyhow!("実行がない"))?;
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
            // 動いているものがなく、計画役も新しい仕事を出さなかった。
            let explore_left = b["device"]["explore"]["remaining_ms"].as_i64().unwrap_or(0);
            return Ok(Some(if explore_left <= 0 { "explore_budget_exhausted" } else { "no_further_work" }.into()));
        }
        Ok(None)
    }

    /// 1 巡分の処理。イベントが書かれるたび、または時間が来るたびに呼ばれる。
    pub fn tick(&mut self) -> Result<()> {
        let _ = crate::oracle::ingest(&self.k);
        let Some(run_id) = self.k.active_run_id() else {
            if self.run_id.is_some() {
                // 人間が実行を止めた。動いているものを片付ける。
                self.kill_all("run_stopped: operator");
                self.run_id = None;
                self.planned_revision = -1;
            }
            return Ok(());
        };
        self.run_id = Some(run_id.clone());
        let manual = self.k.active_run().map(|r| r["config"]["manual"] == true).unwrap_or(false);
        if manual {
            // 手動の実行。役割は起こさず、経過時間の上限だけを見る。
            let b = self.k.budget_view(&run_id)?;
            if b["wall"]["remaining_ms"].as_i64().unwrap_or(0) <= 0 {
                return self.finalize(&run_id, "wall_time_exhausted");
            }
            return Ok(());
        }

        // 終わった役割を回収する。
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
                // 計画役が自分で書いた仕事では、計画役を起こし直さない。
                self.planned_revision = self.k.store.revision()?;
                self.planner_failures = if st.success() { 0 } else { self.planner_failures + 1 };
            }
        }
        self.verifying.retain(|(_, h)| !h.is_finished());

        // 制限時間の執行。権限の失効 → 作業役の停止 → 実機側の停止確認、の順。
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

        // 終わった仕事について、判定器の観測と突き合わせる。観測が届くまで少し待つ必要がある。
        let anomaly_wait = self.k.anomaly_sweep(&run_id).unwrap_or_else(|e| {
            eprintln!("[yatimata] 判定器の観測との突き合わせに失敗: {e:#}");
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

        // 発見候補の検証。探索予算が尽きても、検証予算が残っていれば続ける(設計書 5.3)。
        for c in &pending_candidates {
            let cid = c["candidate_id"].as_str().unwrap_or("").to_string();
            if self.verifying.iter().any(|(id, _)| *id == cid) {
                continue;
            }
            let attempts = self.k.store.scalar_i64("SELECT COUNT(*) FROM jobs WHERE candidate_id = ?1", &[&cid])?;
            if self.k.cfg.ablation.role_separation && self.k.cfg.ablation.internal_verification && attempts < 2 {
                // 検証役(発見側と別系統のモデル)に、証拠の整理と再現要求の生成を任せる。
                let cand = self.k.store.query_one("SELECT asset_id, title FROM candidates WHERE candidate_id = ?1", &[&cid])?.unwrap_or(json!({}));
                let spec = json!({"kind": "verify", "primary_asset_id": root_of(cand["asset_id"].as_str().unwrap_or("")),
                    "objective": format!("発見候補 {cid} の証拠を整理し、再現要求を作る"), "candidate_id": cid, "allowed_ops": []});
                if let Err((reason, detail)) = self.k.create_job(&run_id, &spec, "scheduler") {
                    self.k.emit(NewEvent::new("scheduler", "verify.skipped", json!({"candidate_id": cid, "reason": reason, "detail": detail})).run(Some(&run_id)))?;
                }
            } else {
                // 役割分離なしの構成、または検証役が 2 回失敗した場合。作業役が示した手順をそのまま判定器にかける。
                let (k, cid2) = (self.k.clone(), cid.clone());
                let repro = self.k.store.query_one("SELECT repro_json FROM candidates WHERE candidate_id = ?1", &[&cid])?.map(|r| r["repro"].clone()).unwrap_or(json!({}));
                let h = std::thread::spawn(move || {
                    let _ = verify::verify_candidate(&k, &cid2, &repro, "kernel:suggested_repro");
                });
                self.verifying.push((cid, h));
            }
        }

        // 計画役。意味のあるイベントでグラフが進んでいれば起こす。同時実行は 1 つ。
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

        // 仕事の発行。並列数の上限まで、古い順に始める。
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
                    // 実機を占有したままモデルの応答を待つ時間も、占有時間に数える。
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

    /// 止められるまで回し続ける。イベントが書かれたら起き、ポーリングはしない。
    /// 制限時間の執行のために、最長でも 250 ミリ秒ごとには起きる。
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
