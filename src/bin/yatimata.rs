//! Yatimata の実行ファイル。
//!
//! 常駐するもの(それぞれ独立したプロセスとして動かす):
//!   yatimata daemon      核 + スケジューラ
//!   yatimata gateway     Model Gateway(認証情報はこのプロセスだけが持つ)
//!   yatimata oracle      判定器
//!   yatimata watchdog    ウォッチドッグ
//!
//! それ以外は、核に話しかけるオペレーター用の操作。`yatimata help` で一覧を出す。

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use yatimata::config::Config;
use yatimata::{console, gateway, setup, kernel, models, oracle, rpc, sched, siwc, util, watchdog};

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

fn install_signals() {
    // SAFETY: ハンドラはアトミック変数に書くだけで、シグナルの中で安全に呼べる。
    unsafe {
        libc::signal(libc::SIGINT, on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t);
    }
}

const HELP: &str = "\
yatimata — ハードウェアセキュリティ研究のための実行基盤

常駐:
  daemon                         核とスケジューラを起動する
  gateway                        Model Gateway を起動する
  oracle                         判定器を起動する
  watchdog                       ウォッチドッグを起動する
                                 模擬ターゲットを起動する(--fixed は修正版)
                                 --variant は仕込む欠陥: overflow(既定) / hang / stateful / offset

画面:
  console [--port 8787]          実行画面を 127.0.0.1 に出す(読み取りと「すべて停止」だけ)
                                 別の PC から見るときは `ssh -L 8787:127.0.0.1:8787 <このホスト>`

はじめに:
  setup [--port 8788]            ブラウザで設定を作る(機材・許可範囲・モデル)。設定がまだ無くても動く
  doctor                         足りない所と、次に打つコマンドを並べる
  monitor start|stop|status      受信した電波を画面で見続ける(スペクトラム、Wi-Fi の AP、BLE の広告)。受信だけ
  features                       このビルドに入っている機能(公開版は passive だけ = 受信専用)

状態と記録:
  status                         核・機材・capability の状態
  caps                           capability の一覧(無効なものは理由つき)
  events [--after N] [--limit N] [--follow]
  table NAME [--limit N]         runs jobs assets calls records candidates verdicts model_calls device_events ...
  record RECORD_ID               通信記録の置き場所とハッシュ
  export                         全イベントを JSONL で出力する
  metrics | budget | audit

実行:
  run start --goal TEXT [--max-findings N] [--manual]
                                 --manual は手動操作用。計画役・作業役を起こさない
  run stop [--reason TEXT]
  note TEXT                      人が手を貸したことを記録に残す
  review list | review requeue JOB_ID | review close JOB_ID

手動操作(核の強制を通る):
  grant [--ops a,b] [--assets x,y] [--effect passive] [--ttl SECONDS] [--uses N]
  invoke CAPABILITY JSON [--token T] [--effect passive]
                                 --token がなければ、その 1 回分の権限を発行して呼ぶ
  probe DEVICE_ID                機材の同一性を確かめる
  recheck DEVICE_ID [--force]    成否不明の操作のあとの再確認(--force は隔離の解除)
  shutdown

モデルの認証(Model Gateway と同じユーザーで実行する。Pi では sudo):
  login openai [--port 1455] [--new]
                                 Sign in with ChatGPT。ChatGPT プランの利用枠でモデルを呼べるようにする
                                 --new は別のアカウントで登録し直す
  login status                   ログインの状態(トークンは表示しない)
  logout openai                  セッションを取り消し、手元のトークンを消す
  models openai                  このアカウントで使えるモデルの一覧

共通: --config PATH(既定は $YATI_CONFIG、なければ ./config/harness.toml)
";

struct Args {
    pos: Vec<String>,
    flags: Vec<(String, Option<String>)>,
}

/// 値を取らないフラグ。
const SWITCHES: [&str; 6] = ["--fixed", "--follow", "--force", "--help", "--manual", "--new"];

impl Args {
    fn parse() -> Args {
        let raw: Vec<String> = std::env::args().skip(1).collect();
        let (mut pos, mut flags) = (Vec::new(), Vec::new());
        let mut i = 0;
        while i < raw.len() {
            let a = &raw[i];
            if a.starts_with("--") && a.len() > 2 {
                if SWITCHES.contains(&a.as_str()) {
                    flags.push((a.clone(), None));
                } else {
                    flags.push((a.clone(), raw.get(i + 1).cloned()));
                    i += 1;
                }
            } else {
                pos.push(a.clone());
            }
            i += 1;
        }
        Args { pos, flags }
    }
    fn get(&self, name: &str) -> Option<&str> {
        self.flags.iter().find(|(k, _)| k == name).and_then(|(_, v)| v.as_deref())
    }
    fn has(&self, name: &str) -> bool {
        self.flags.iter().any(|(k, _)| k == name)
    }
    fn pos(&self, i: usize, what: &str) -> Result<&str> {
        self.pos.get(i).map(String::as_str).ok_or_else(|| anyhow!("{what} を指定すること(`yatimata help` を参照)"))
    }
    fn list(&self, name: &str) -> Vec<String> {
        self.get(name).map(|s| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()).unwrap_or_default()
    }
}

/// 実行画面に出すプロジェクト。既定のもの(--config)、`projects/<名前>/`、お試し(`demo/`)。
/// どれも「設定・記録・許可範囲の 1 組」で、核を 1 つずつ持つ。
fn console_projects(cfg: &Config, a: &Args) -> Vec<console::Project> {
    let mut list = vec![console::Project {
        id: "main".into(),
        label: cfg.project_name.clone().unwrap_or_else(|| "本体".into()),
        demo: false,
        kernel: cfg.kernel_socket(),
        gateway: cfg.gateway_socket(),
        setup: setup::Ctx { config: config_path(a), key: None },
        start_cmd: "scripts/up.sh".into(),
    }];
    let mut add = |id: String, dir: PathBuf, demo: bool, start_cmd: String| {
        let config = dir.join("config").join("harness.toml");
        if !config.is_file() || list.iter().any(|p| p.id == id) {
            return;
        }
        let ctx = setup::Ctx { config: config.clone(), key: None };
        let (kernel, gateway) = ctx.sockets();
        let label = Config::load(&config).ok().and_then(|c| c.project_name).unwrap_or_else(|| if demo { "お試し".into() } else { id.clone() });
        list.push(console::Project { id, label, demo, kernel, gateway, setup: ctx, start_cmd });
    };
    let mut names: Vec<String> = std::fs::read_dir(cfg.base.join("projects"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| yatimata::scope::is_plain_id(n) && n != "main" && n != "demo")
        .collect();
    names.sort();
    for n in names {
        add(n.clone(), cfg.base.join("projects").join(&n), false, format!("YATI_PROJECT={n} scripts/up.sh"));
    }
    add("demo".into(), cfg.base.join("demo"), true, "demo/up.sh".into());
    list
}

fn config_path(a: &Args) -> PathBuf {
    a.get("--config").map(PathBuf::from).or_else(|| std::env::var_os("YATI_CONFIG").map(PathBuf::from)).unwrap_or_else(|| PathBuf::from("config/harness.toml"))
}

fn load_config(a: &Args) -> Result<Config> {
    let path = config_path(a);
    Config::load(&path).with_context(|| format!("設定 {} を読めない", path.display()))
}

fn show(v: &Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

fn daemon(cfg: Config) -> Result<()> {
    install_signals();
    let k = kernel::Kernel::open(cfg)?;
    watchdog::ingest(&k)?;
    oracle::ingest(&k)?;
    eprintln!("[yatimata] 核を起動した: {} / 許可範囲 {} / 副作用の上限 {}", kernel::tool_version(), &k.scope.sha256[..12], k.scope.max_effect);
    for e in &k.caps.entries {
        match &e.disabled {
            None => eprintln!("  capability {:<16} {:<8} 有効", e.cap.name(), e.cap.effect()),
            Some(why) => eprintln!("  capability {:<16} {:<8} 無効: {why}", e.cap.name(), e.cap.effect()),
        }
    }
    let stop = Arc::new(AtomicBool::new(false));
    let server = Arc::new(rpc::Server::new(k.clone(), stop.clone()));
    let sock = k.cfg.kernel_socket();
    let stop_on_error = stop.clone();
    let srv = std::thread::spawn(move || {
        if let Err(e) = server.serve(&sock) {
            // 呼び出しを受けられない核を動かし続けても意味がないので、止める。
            eprintln!("[yatimata] RPC が止まった: {e:#}");
            stop_on_error.store(true, Ordering::SeqCst);
        }
    });
    // 生存の印。ウォッチドッグが見る。
    let (k2, stop2) = (k.clone(), stop.clone());
    std::thread::spawn(move || {
        while !stop2.load(Ordering::SeqCst) {
            watchdog::beat(&k2.cfg);
            if SHUTDOWN.load(Ordering::SeqCst) {
                stop2.store(true, Ordering::SeqCst);
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    });
    sched::Scheduler::new(k.clone()).run_loop(&stop);
    // 止まる前に、モニターを止め、機材を元の状態に戻す。
    let _ = k.monitor.stop(&k, "kernel");
    for dev in k.devices.all() {
        k.stop_device(dev.id(), "kernel_shutdown");
    }
    let _ = k.emit(yatimata::store::NewEvent::new("kernel", "kernel.stopped", json!({"pid": std::process::id()})));
    let _ = srv.join();
    std::fs::remove_file(k.cfg.heartbeat_path()).ok();
    Ok(())
}

fn run_gateway(cfg: Config) -> Result<()> {
    install_signals();
    let manifest = models::Manifest::load(&cfg.models_path)?;
    let key = models::load_or_create_key(&cfg.gateway_key_path())?;
    eprintln!("[gateway] モデル {} 個、割り当て表 {}", manifest.models.len(), &manifest.sha256[..12]);
    for m in &manifest.models {
        eprintln!("  {:<24} {:<14} 系統 {:<12} 送信上限 {}", m.id, m.provider, m.family, m.max_data_class);
    }
    let gw = Arc::new(gateway::Gateway::new(manifest, key, &cfg.kernel_socket(), &cfg.base));
    gw.serve(&cfg.gateway_socket(), &SHUTDOWN)
}

fn run_oracles(cfg: Config) -> Result<()> {
    install_signals();
    let list = oracle::load_configs(&cfg.oracles_path)?;
    if list.is_empty() {
        bail!("判定器の設定がない: {}", cfg.oracles_path.display());
    }
    for o in list {
        let (base, run) = (cfg.base.clone(), cfg.run_dir.clone());
        eprintln!("[oracle] {} が {} を観測する({})", o.id, o.asset, o.kind);
        std::thread::spawn(move || {
            if let Err(e) = oracle::run_oracle(&o, &base, &run, &|| SHUTDOWN.load(Ordering::SeqCst)) {
                eprintln!("[oracle {}] {e:#}", o.id);
            }
        });
    }
    while !SHUTDOWN.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}


/// Sign in with ChatGPT の認証情報の置き場所。割り当て表に指定があればそれを使う。
fn siwc_path(cfg: &Config) -> PathBuf {
    let from_manifest = models::Manifest::load(&cfg.models_path).ok().and_then(|m| m.models.iter().find(|m| m.provider == "openai_siwc").and_then(|m| m.auth_file.clone()));
    match from_manifest {
        Some(f) if std::path::Path::new(&f).is_absolute() => PathBuf::from(f),
        Some(f) => cfg.base.join(f),
        None => siwc::default_path(&cfg.base),
    }
}

fn siwc_status(c: &siwc::Cred) -> Value {
    let left = c.expires_at - util::utc_ns() / 1_000_000_000;
    json!({
        "signed_in": c.signed_in(),
        "chatgpt_plan_usage": c.plan_enabled(),
        "client_registered": !c.client_id.is_empty(),
        "scopes": c.scopes,
        "access_token_expires_in_s": left.max(0),
        "saved_at": c.saved_at,
    })
}

fn login_cmd(cfg: &Config, a: &Args) -> Result<()> {
    let path = siwc_path(cfg);
    match a.pos(1, "openai か status")? {
        "status" => {
            match siwc::load(&path)? {
                Some(c) => show(&siwc_status(&c)),
                None => show(&json!({"signed_in": false, "path": path})),
            }
            Ok(())
        }
        "openai" => {
            let port = a.get("--port").map(|p| p.parse::<u16>().context("--port は数")).transpose()?.unwrap_or(siwc::DEFAULT_PORT);
            let c = siwc::login(&path, port, a.has("--new"), &|url| {
                println!("次の URL をブラウザで開き、ChatGPT でログインして、プランの利用に同意してください。");
                println!("ブラウザが別の PC にあるときは、先に `ssh -L {port}:127.0.0.1:{port} <このホスト>` でポートを転送しておくこと。\n");
                println!("{url}\n");
                println!("ブラウザからの戻りを待っています(127.0.0.1:{port})...");
            })?;
            println!("ログインした。認証情報: {}(所有者だけが読める)", path.display());
            show(&siwc_status(&c));
            if !c.plan_enabled() {
                bail!("ChatGPT プランの利用が許可されなかった。このままではモデルを呼べない");
            }
            Ok(())
        }
        other => bail!("login の後は openai か status: {other}"),
    }
}

fn client(cfg: &Config, method: &str, params: Value) -> Result<Value> {
    rpc::call(&cfg.kernel_socket(), method, params, Duration::from_secs(900)).with_context(|| "核に届かない。`yatimata daemon` が動いているか確かめること".to_string())
}

fn main() {
    let a = Args::parse();
    if let Err(e) = real_main(&a) {
        eprintln!("エラー: {e:#}");
        std::process::exit(1);
    }
}

fn real_main(a: &Args) -> Result<()> {
    let cmd = a.pos.first().map(String::as_str).unwrap_or("help");
    if cmd == "help" || a.has("--help") {
        print!("{HELP}");
        return Ok(());
    }
    if cmd == "features" {
        // このビルドに入っている機能フラグ。公開版は passive だけ。
        println!("{}", yatimata::drivers::build_features().join(" "));
        return Ok(());
    }
    // 設定がまだ無くても動くもの。
    match cmd {
        "doctor" => {
            let (text, all) = setup::doctor(&setup::Ctx { config: config_path(a), key: None });
            print!("{text}");
            if !all {
                println!("\n画面で進めるなら: bin/yatimata setup");
            }
            return Ok(());
        }
        "setup" => {
            install_signals();
            let port = a.get("--port").map(|p| p.parse::<u16>().context("--port は数")).transpose()?.unwrap_or(setup::DEFAULT_PORT);
            let key = util::new_token();
            let ctx = setup::Ctx { config: config_path(a), key: Some(key.clone()) };
            let (kernel, gateway) = ctx.sockets();
            eprintln!("[setup] 次の URL を、この機械のブラウザで開く(合言葉つき。人に渡さないこと):");
            eprintln!("  http://127.0.0.1:{port}/p/main/setup#k={key}");
            eprintln!("[setup] 別の PC からは、先に ssh -L {port}:127.0.0.1:{port} <このホスト> で転送してから同じ URL を開く。終えたら Ctrl-C。");
            let main = console::Project { id: "main".into(), label: "本体".into(), demo: false, kernel, gateway, setup: ctx, start_cmd: "scripts/up.sh".into() };
            return console::serve(vec![main], port, vec![], &|| SHUTDOWN.load(Ordering::SeqCst));
        }
        _ => {}
    }
    let cfg = load_config(a)?;
    match cmd {
        "daemon" => daemon(cfg),
        "gateway" => run_gateway(cfg),
        "oracle" => run_oracles(cfg),
        "watchdog" => {
            install_signals();
            eprintln!("[watchdog] 核を見張る: {}", cfg.heartbeat_path().display());
            watchdog::run(&cfg, &|| SHUTDOWN.load(Ordering::SeqCst));
            Ok(())
        }
        "console" => {
            install_signals();
            let port = a.get("--port").map(|p| p.parse::<u16>().context("--port は数")).transpose()?.unwrap_or(console::DEFAULT_PORT);
            eprintln!("[console] http://127.0.0.1:{port}/ (待ち受けは 127.0.0.1 だけ。別の PC からは ssh -L {port}:127.0.0.1:{port} か、前に置いた中継)");
            if !cfg.console_hosts.is_empty() {
                eprintln!("[console] 追加で受け付ける名前: {}", cfg.console_hosts.join(", "));
            }
            console::serve(console_projects(&cfg, a), port, cfg.console_hosts.clone(), &|| SHUTDOWN.load(Ordering::SeqCst))
        }
        "login" => login_cmd(&cfg, a),
        "logout" => {
            if a.pos(1, "openai")? != "openai" {
                bail!("logout の後は openai");
            }
            let revoked = siwc::logout(&siwc_path(&cfg))?;
            println!("{}", if revoked { "ログアウトした" } else { "手元のトークンは消したが、取り消しを確認できなかった。ChatGPT の設定からアプリの接続を切ること" });
            Ok(())
        }
        "models" => {
            if a.pos(1, "openai")? != "openai" {
                bail!("models の後は openai");
            }
            let agent = siwc::http();
            let token = siwc::access_token(&agent, &siwc_path(&cfg), false).map_err(|e| anyhow!("{e}"))?;
            for (slug, name) in siwc::list_models(&agent, &token)? {
                println!("{slug:<32} {name}");
            }
            Ok(())
        }
        "status" | "caps" | "metrics" | "budget" | "audit" | "shutdown" => {
            show(&client(&cfg, cmd, json!({}))?);
            Ok(())
        }
        "monitor" => {
            let method = match a.pos(1, "start か stop か status")? {
                "start" => "monitor.start",
                "stop" => "monitor.stop",
                "status" => "monitor.view",
                other => bail!("monitor の後は start / stop / status: {other:?}"),
            };
            let mut v = client(&cfg, method, json!({}))?;
            // 端末では、スペクトラムの履歴は最新の 1 行だけにする。
            if let Some(rows) = v.pointer_mut("/spectrum/rows").and_then(|r| r.as_array_mut()) {
                let keep = rows.len().saturating_sub(1);
                rows.drain(..keep);
            }
            show(&v);
            Ok(())
        }
        "run" => match a.pos(1, "start か stop")? {
            "start" => {
                let goal = a.get("--goal").ok_or_else(|| anyhow!("--goal を指定すること"))?;
                let mut stop = json!({"manual": a.has("--manual")});
                if let Some(n) = a.get("--max-findings") {
                    stop["max_verified_findings"] = json!(n.parse::<i64>().context("--max-findings は整数")?);
                }
                show(&client(&cfg, "run.start", json!({"goal": goal, "stop": stop}))?);
                Ok(())
            }
            "stop" => {
                show(&client(&cfg, "run.stop", json!({"reason": a.get("--reason").unwrap_or("operator")}))?);
                Ok(())
            }
            other => bail!("run の後は start か stop: {other}"),
        },
        "note" => {
            show(&client(&cfg, "note", json!({"text": a.pos[1..].join(" ")}))?);
            Ok(())
        }
        "grant" => {
            let mut p = json!({"ops": a.list("--ops"), "assets": a.list("--assets"), "max_effect": a.get("--effect").unwrap_or("passive")});
            if let Some(t) = a.get("--ttl") {
                p["ttl_s"] = json!(t.parse::<i64>().context("--ttl は秒数")?);
            }
            if let Some(u) = a.get("--uses") {
                p["uses"] = json!(u.parse::<i64>().context("--uses は整数")?);
            }
            show(&client(&cfg, "grant.issue", p)?);
            Ok(())
        }
        "invoke" => {
            let cap = a.pos(1, "capability の名前")?;
            let args: Value = serde_json::from_str(a.pos.get(2).map(String::as_str).unwrap_or("{}")).context("引数が JSON でない")?;
            let token = match a.get("--token").map(str::to_string).or_else(|| std::env::var("YATI_TOKEN").ok()) {
                Some(t) => t,
                // その 1 回分だけの権限を発行する。上限は許可範囲を超えられない。
                None => client(&cfg, "grant.issue", json!({"ops": [cap], "max_effect": a.get("--effect").unwrap_or("passive"), "ttl_s": 3600, "uses": 1}))?["token"]
                    .as_str()
                    .unwrap_or("")
                    .to_string(),
            };
            show(&client(&cfg, "invoke", json!({"token": token, "capability": cap, "args": args}))?);
            Ok(())
        }
        "probe" => {
            show(&client(&cfg, "device.probe", json!({"device_id": a.pos(1, "機材 ID")?}))?);
            Ok(())
        }
        "recheck" => {
            show(&client(&cfg, "device.recheck", json!({"device_id": a.pos(1, "機材 ID")?, "force": a.has("--force")}))?);
            Ok(())
        }
        "table" => {
            let limit = a.get("--limit").and_then(|s| s.parse::<i64>().ok()).unwrap_or(50);
            show(&client(&cfg, "table", json!({"name": a.pos(1, "テーブル名")?, "limit": limit}))?);
            Ok(())
        }
        "record" => {
            show(&client(&cfg, "record.path", json!({"record_id": a.pos(1, "通信記録の ID")?}))?);
            Ok(())
        }
        "review" => {
            match a.pos(1, "list / requeue / close")? {
                "list" => show(&client(&cfg, "review.list", json!({}))?),
                action @ ("requeue" | "close") => show(&client(&cfg, "review.resolve", json!({"job_id": a.pos(2, "仕事の ID")?, "action": action}))?),
                other => bail!("review の後は list / requeue / close: {other}"),
            }
            Ok(())
        }
        "events" | "export" => {
            let mut after = a.get("--after").and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
            let limit = if cmd == "export" { 5000 } else { a.get("--limit").and_then(|s| s.parse::<i64>().ok()).unwrap_or(200) };
            loop {
                let r = client(&cfg, "events", json!({"after": after, "limit": limit}))?;
                let events = r["events"].as_array().cloned().unwrap_or_default();
                for e in &events {
                    if cmd == "export" {
                        println!("{e}");
                    } else {
                        let ts = util::rfc3339(e["ts_utc_ns"].as_i64().unwrap_or(0));
                        let payload = e["payload"].to_string();
                        let short: String = payload.chars().take(220).collect();
                        println!("{:>6} {} {:<22} {:<18} {}", e["seq"], ts, e["kind"].as_str().unwrap_or(""), e["actor"].as_str().unwrap_or(""), short);
                    }
                    after = e["seq"].as_i64().unwrap_or(after);
                }
                let more = events.len() as i64 == limit;
                if cmd == "export" && more {
                    continue;
                }
                if !a.has("--follow") {
                    break;
                }
                if !more {
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
            Ok(())
        }
        other => bail!("知らないコマンド: {other}(`yatimata help` を参照)"),
    }
}
