//! The Yatimata executable.
//!
//! Long-running services, each its own process: daemon (kernel + scheduler, one per project), gateway (Model Gateway,
//! the only process that holds credentials), oracle, watchdog, monitord (device-level monitor, not part of any
//! project) and console.
//! Everything else is an operator command that talks to a kernel. `yatimata help` lists them.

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
    // SAFETY: the handler only writes an atomic, which is safe inside a signal handler.
    unsafe {
        libc::signal(libc::SIGINT, on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t);
    }
}


const HELP: &str = "\
yatimata — a scope-enforcing harness for hardware security research

Layout:
  config/                        global settings: devices, default models, monitor ranges, console
  projects/<id>/                 one project = its own scope and records, with its own kernel
                                 start one with `YATI_PROJECT=<id> scripts/up.sh`
  scripts/up.sh                  with no project: starts the console and the monitor service only

Services:
  daemon                         start the kernel and scheduler
  gateway                        start the Model Gateway
  oracle                         start the oracles
  watchdog                       start the watchdog
  monitord                       start the device-level monitor service (scripts/up.sh does this)

Console:
  console [--port 61787]         serve the console on 127.0.0.1 (dashboard, runs, settings, monitor)
                                 from another PC: `ssh -L 61787:127.0.0.1:61787 <this host>`

Settings:
  setup [--port 61788]           open global settings in a browser; prints a /settings URL with a one-time key
                                 works before any config exists; the same key also creates projects and writes their scope
  doctor                         list what is missing and the next command to run
  monitor start|stop|status      live view of what the devices receive (spectrum, Wi-Fi APs, BLE advertising); receive only
  features                       features in this build (the public build has only passive = receive-only)

State and records:
  status                         state of the kernel, devices and capabilities
  caps                           list capabilities (disabled ones with the reason)
  events [--after N] [--limit N] [--follow]
  table NAME [--limit N]         runs jobs assets calls records candidates verdicts model_calls device_events ...
  record RECORD_ID               location and hash of a record
  export                         print all events as JSONL
  metrics | budget | audit

Runs:
  run start --goal TEXT [--max-findings N] [--manual]
                                 --manual is for manual operation: no planner or worker is started
  run stop [--reason TEXT]
  note TEXT                      record that a human stepped in
  review list | review requeue JOB_ID | review close JOB_ID

Manual operation (still goes through the kernel's enforcement):
  grant [--ops a,b] [--assets x,y] [--effect passive] [--ttl SECONDS] [--uses N]
  invoke CAPABILITY JSON [--token T] [--effect passive]
                                 without --token, a single-use grant is issued for this call
  probe DEVICE_ID                check that the device is the expected one
  recheck DEVICE_ID [--force]    re-check after an operation with an unknown outcome (--force lifts quarantine)
  shutdown

Model authentication (run as the same user as the Model Gateway; with sudo on the Pi):
  login openai [--port 1455] [--new]
                                 Sign in with ChatGPT: call models on your ChatGPT plan
                                 --new registers again with a different account
  login status                   login state (tokens are never printed)
  logout openai                  revoke the session and delete the local tokens
  models openai                  list the models this account can use

Common: --config PATH (default: $YATI_CONFIG, else ./config/harness.toml)
";

struct Args {
    pos: Vec<String>,
    flags: Vec<(String, Option<String>)>,
}

/// Flags that take no value.
const SWITCHES: [&str; 6] = ["--fixed", "--follow", "--force", "--help", "--manual", "--new"];

impl Args {
    fn port(&self, default: u16) -> Result<u16> {
        Ok(self.get("--port").map(|p| p.parse::<u16>().context("--port must be a number")).transpose()?.unwrap_or(default))
    }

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
        self.pos.get(i).map(String::as_str).ok_or_else(|| anyhow!("missing {what} (see `yatimata help`)"))
    }
    fn list(&self, name: &str) -> Vec<String> {
        self.get(name).map(|s| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()).unwrap_or_default()
    }
}

/// Projects shown in the console: the root (--config; global settings, first in the list), `projects/<id>/`, and the demo (`demo/`).
fn console_projects(cfg: &Config, a: &Args) -> Vec<console::Project> {
    let mut list = vec![console::Project {
        id: "main".into(),
        label: cfg.project_name.clone().unwrap_or_else(|| "Main".into()),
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
        let label = Config::load(&config).ok().and_then(|c| c.project_name).unwrap_or_else(|| if demo { "Demo".into() } else { id.clone() });
        list.push(console::Project { id, label, demo, kernel, gateway, setup: ctx, start_cmd });
    };
    let mut names: Vec<String> = std::fs::read_dir(cfg.base.join("projects"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| yatimata::scope::is_plain_id(n) && !n.starts_with('.') && n != "main" && n != "demo")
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
    Config::load(&path).with_context(|| format!("cannot read config {}", path.display()))
}

fn show(v: &Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

fn daemon(cfg: Config) -> Result<()> {
    install_signals();
    let k = kernel::Kernel::open(cfg)?;
    watchdog::ingest(&k)?;
    oracle::ingest(&k)?;
    eprintln!("[yatimata] kernel started: {} / scope {} / effect ceiling {}", kernel::tool_version(), &k.scope.sha256[..12], k.scope.max_effect);
    for e in &k.caps.entries {
        match &e.disabled {
            None => eprintln!("  capability {:<16} {:<8} enabled", e.cap.name(), e.cap.effect()),
            Some(why) => eprintln!("  capability {:<16} {:<8} disabled: {why}", e.cap.name(), e.cap.effect()),
        }
    }
    let stop = Arc::new(AtomicBool::new(false));
    let server = Arc::new(rpc::Server::new(k.clone(), stop.clone()));
    let sock = k.cfg.kernel_socket();
    let stop_on_error = stop.clone();
    let srv = std::thread::spawn(move || {
        if let Err(e) = server.serve(&sock) {
            // A kernel that cannot take calls is useless: stop.
            eprintln!("[yatimata] RPC stopped: {e:#}");
            stop_on_error.store(true, Ordering::SeqCst);
        }
    });
    // Liveness mark, watched by the watchdog.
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
    // Before stopping, put the devices back the way they were.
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
    eprintln!("[gateway] {} models, manifest {}", manifest.models.len(), &manifest.sha256[..12]);
    for m in &manifest.models {
        eprintln!("  {:<24} {:<14} family {:<12} max data class {}", m.id, m.provider, m.family, m.max_data_class);
    }
    let gw = Arc::new(gateway::Gateway::new(manifest, key, &cfg.kernel_socket(), &cfg.cred_base()));
    gw.serve(&cfg.gateway_socket(), &SHUTDOWN)
}

fn run_oracles(cfg: Config) -> Result<()> {
    install_signals();
    let list = oracle::load_configs(&cfg.oracles_path)?;
    if list.is_empty() {
        bail!("no oracle config: {}", cfg.oracles_path.display());
    }
    for o in list {
        let (base, run) = (cfg.base.clone(), cfg.run_dir.clone());
        eprintln!("[oracle] {} observes {} ({})", o.id, o.asset, o.kind);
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


/// Where the Sign in with ChatGPT credentials live. The manifest can override the default.
fn siwc_path(cfg: &Config) -> PathBuf {
    let from_manifest = models::Manifest::load(&cfg.models_path).ok().and_then(|m| m.models.iter().find(|m| m.provider == "openai_siwc").and_then(|m| m.auth_file.clone()));
    match from_manifest {
        Some(f) if std::path::Path::new(&f).is_absolute() => PathBuf::from(f),
        Some(f) => cfg.cred_base().join(f),
        None => siwc::default_path(&cfg.cred_base()),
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
    match a.pos(1, "openai or status")? {
        "status" => {
            match siwc::load(&path)? {
                Some(c) => show(&siwc_status(&c)),
                None => show(&json!({"signed_in": false, "path": path})),
            }
            Ok(())
        }
        "openai" => {
            let port = a.port(siwc::DEFAULT_PORT)?;
            let c = siwc::login(&path, port, a.has("--new"), &|url| {
                println!("Open this URL in a browser, sign in to ChatGPT and agree to the plan usage.");
                println!("If the browser is on another PC, forward the port first: `ssh -L {port}:127.0.0.1:{port} <this host>`.\n");
                println!("{url}\n");
                println!("Waiting for the browser to come back (127.0.0.1:{port})...");
            })?;
            println!("Signed in. Credentials: {} (readable by the owner only)", path.display());
            show(&siwc_status(&c));
            if !c.plan_enabled() {
                bail!("ChatGPT plan usage was not granted; models cannot be called like this");
            }
            Ok(())
        }
        other => bail!("login takes openai or status: {other}"),
    }
}

fn client(cfg: &Config, method: &str, params: Value) -> Result<Value> {
    rpc::call(&cfg.kernel_socket(), method, params, Duration::from_secs(900)).with_context(|| "cannot reach the kernel; check that `yatimata daemon` is running".to_string())
}

fn main() {
    let a = Args::parse();
    if let Err(e) = real_main(&a) {
        eprintln!("error: {e:#}");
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
        println!("{}", yatimata::drivers::build_features().join(" "));
        return Ok(());
    }
    // Commands that work before any config exists.
    match cmd {
        "doctor" => {
            let (text, all) = setup::doctor(&setup::Ctx { config: config_path(a), key: None });
            print!("{text}");
            if !all {
                println!("\nTo continue in a browser: bin/yatimata setup");
            }
            return Ok(());
        }
        "setup" => {
            install_signals();
            let port = a.port(setup::DEFAULT_PORT)?;
            let key = util::new_token();
            // The key opens global settings; the same key also creates projects and writes their scope.
            let mut list = match Config::load(&config_path(a)) {
                Ok(cfg) => console_projects(&cfg, a),
                Err(_) => {
                    let ctx = setup::Ctx { config: config_path(a), key: None };
                    let (kernel, gateway) = ctx.sockets();
                    vec![console::Project { id: "main".into(), label: "Main".into(), demo: false, kernel, gateway, setup: ctx, start_cmd: "scripts/up.sh".into() }]
                }
            };
            list[0].setup.key = Some(key.clone());
            eprintln!("[setup] Open this URL in a browser on this machine (it carries a one-time key; do not share it):");
            eprintln!("  http://127.0.0.1:{port}/settings#k={key}");
            eprintln!("[setup] From another PC, forward the port first (ssh -L {port}:127.0.0.1:{port} <this host>) and open the same URL. Press Ctrl-C when done.");
            return console::serve(list, port, vec![], false, &|| SHUTDOWN.load(Ordering::SeqCst));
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
            eprintln!("[watchdog] watching the kernel: {}", cfg.heartbeat_path().display());
            watchdog::run(&cfg, &|| SHUTDOWN.load(Ordering::SeqCst));
            Ok(())
        }
        "console" => {
            install_signals();
            let port = a.port(console::DEFAULT_PORT)?;
            eprintln!("[console] http://127.0.0.1:{port}/ (listens on 127.0.0.1 only; from another PC use ssh -L {port}:127.0.0.1:{port} or a relay in front)");
            if !cfg.console_hosts.is_empty() {
                eprintln!("[console] extra host names accepted: {}", cfg.console_hosts.join(", "));
            }
            console::serve(console_projects(&cfg, a), port, cfg.console_hosts.clone(), cfg.console_setup_writes, &|| SHUTDOWN.load(Ordering::SeqCst))
        }
        "login" => login_cmd(&cfg, a),
        "logout" => {
            if a.pos(1, "openai")? != "openai" {
                bail!("logout takes openai");
            }
            let revoked = siwc::logout(&siwc_path(&cfg))?;
            println!("{}", if revoked { "Signed out" } else { "Local tokens were deleted, but the revocation could not be confirmed. Disconnect the app in your ChatGPT settings" });
            Ok(())
        }
        "models" => {
            if a.pos(1, "openai")? != "openai" {
                bail!("models takes openai");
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
            let method = match a.pos(1, "start, stop or status")? {
                "start" => "monitor.start",
                "stop" => "monitor.stop",
                "status" => "monitor.view",
                other => bail!("monitor takes start / stop / status: {other:?}"),
            };
            // The monitor is a service of its own (yatimata monitord), separate from any kernel.
            let mut v = rpc::call(&yatimata::monitor::socket_path(&cfg), method, json!({}), Duration::from_secs(30)).with_context(|| "cannot reach the monitor service; check that scripts/up.sh started it".to_string())?;
            // In a terminal, keep only the latest row of the spectrum history.
            if let Some(rows) = v.pointer_mut("/spectrum/rows").and_then(|r| r.as_array_mut()) {
                let keep = rows.len().saturating_sub(1);
                rows.drain(..keep);
            }
            show(&v);
            Ok(())
        }
        "monitord" => {
            install_signals();
            yatimata::monitor::serve(&cfg, &SHUTDOWN)
        }
        "run" => match a.pos(1, "start or stop")? {
            "start" => {
                let goal = a.get("--goal").ok_or_else(|| anyhow!("--goal is required"))?;
                let mut stop = json!({"manual": a.has("--manual")});
                if let Some(n) = a.get("--max-findings") {
                    stop["max_verified_findings"] = json!(n.parse::<i64>().context("--max-findings must be an integer")?);
                }
                show(&client(&cfg, "run.start", json!({"goal": goal, "stop": stop}))?);
                Ok(())
            }
            "stop" => {
                show(&client(&cfg, "run.stop", json!({"reason": a.get("--reason").unwrap_or("operator")}))?);
                Ok(())
            }
            other => bail!("run takes start or stop: {other}"),
        },
        "note" => {
            show(&client(&cfg, "note", json!({"text": a.pos[1..].join(" ")}))?);
            Ok(())
        }
        "grant" => {
            let mut p = json!({"ops": a.list("--ops"), "assets": a.list("--assets"), "max_effect": a.get("--effect").unwrap_or("passive")});
            if let Some(t) = a.get("--ttl") {
                p["ttl_s"] = json!(t.parse::<i64>().context("--ttl must be a number of seconds")?);
            }
            if let Some(u) = a.get("--uses") {
                p["uses"] = json!(u.parse::<i64>().context("--uses must be an integer")?);
            }
            show(&client(&cfg, "grant.issue", p)?);
            Ok(())
        }
        "invoke" => {
            let cap = a.pos(1, "capability name")?;
            let args: Value = serde_json::from_str(a.pos.get(2).map(String::as_str).unwrap_or("{}")).context("the arguments are not JSON")?;
            let token = match a.get("--token").map(str::to_string).or_else(|| std::env::var("YATI_TOKEN").ok()) {
                Some(t) => t,
                // Issue a grant for this one call only. It cannot exceed the scope.
                None => client(&cfg, "grant.issue", json!({"ops": [cap], "max_effect": a.get("--effect").unwrap_or("passive"), "ttl_s": 3600, "uses": 1}))?["token"]
                    .as_str()
                    .unwrap_or("")
                    .to_string(),
            };
            show(&client(&cfg, "invoke", json!({"token": token, "capability": cap, "args": args}))?);
            Ok(())
        }
        "probe" => {
            show(&client(&cfg, "device.probe", json!({"device_id": a.pos(1, "device ID")?}))?);
            Ok(())
        }
        "recheck" => {
            show(&client(&cfg, "device.recheck", json!({"device_id": a.pos(1, "device ID")?, "force": a.has("--force")}))?);
            Ok(())
        }
        "table" => {
            let limit = a.get("--limit").and_then(|s| s.parse::<i64>().ok()).unwrap_or(50);
            show(&client(&cfg, "table", json!({"name": a.pos(1, "table name")?, "limit": limit}))?);
            Ok(())
        }
        "record" => {
            show(&client(&cfg, "record.path", json!({"record_id": a.pos(1, "record ID")?}))?);
            Ok(())
        }
        "review" => {
            match a.pos(1, "list / requeue / close")? {
                "list" => show(&client(&cfg, "review.list", json!({}))?),
                action @ ("requeue" | "close") => show(&client(&cfg, "review.resolve", json!({"job_id": a.pos(2, "job ID")?, "action": action}))?),
                other => bail!("review takes list / requeue / close: {other}"),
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
        other => bail!("unknown command: {other} (see `yatimata help`)"),
    }
}
