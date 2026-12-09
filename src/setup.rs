//! First-time setup (`yatimata setup` and `yatimata doctor`): lists what is missing and the next command to run
//! (read-only), finds the attached devices from sysfs (nothing is sent to them), and writes config files from what
//! was chosen in the console (only when started by `yatimata setup`).
//!
//! It writes devices, scope and model assignments, never approvals (approvals.toml). Things that need root (starting
//! the kernel, model login) are not run: the command is shown instead.
//! Writes are accepted only from a page that holds the key printed on the terminal of whoever started it.

use crate::config::Config;
use crate::drivers::DeviceRegistry;
use crate::models::Manifest;
use crate::scope::Scope;
use crate::{rpc, util};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DEFAULT_PORT: u16 = 61788;

const EX_HARNESS: &str = include_str!("../config.example/harness.toml");
const EX_APPROVALS: &str = include_str!("../config.example/approvals.toml");
const EX_ORACLES: &str = include_str!("../config.example/oracles.toml");
const EX_KNOWN: &str = include_str!("../config.example/known_issues.toml");
const EX_MODELS: &str = include_str!("../config.example/models.toml");

/// Where the config lives, and the key that allows writing.
#[derive(Clone)]
pub struct Ctx {
    /// Path of harness.toml (may not exist yet).
    pub config: PathBuf,
    /// Writable when set. `yatimata setup` creates it at start and prints it on the terminal.
    pub key: Option<String>,
}

struct Paths {
    base: PathBuf,
    /// Root for credentials (secrets/ and keys/). For a project that uses the global model manifest, the global root.
    cred: PathBuf,
    harness: PathBuf,
    devices: PathBuf,
    scope: PathBuf,
    approvals: PathBuf,
    models: PathBuf,
    oracles: PathBuf,
    known: PathBuf,
    bin: PathBuf,
    kernel_sock: PathBuf,
    cfg: std::result::Result<Config, String>,
}

impl Ctx {
    /// Base directory (parent of data/ run/ secrets/ keys/ projects/). Same rule as the kernel.
    pub fn base(&self) -> PathBuf {
        self.paths().base
    }

    fn paths(&self) -> Paths {
        let harness = if self.config.is_absolute() { self.config.clone() } else { std::env::current_dir().unwrap_or_default().join(&self.config) };
        let dir = harness.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
        // Same rule as the kernel: when the file is under config/, its parent is the base.
        let base = if dir.file_name().map(|n| n == "config").unwrap_or(false) { dir.parent().map(Path::to_path_buf).unwrap_or_else(|| dir.clone()) } else { dir.clone() };
        let cfg = if harness.exists() { Config::load(&harness).map_err(|e| format!("{e:#}")) } else { Err("not created yet".to_string()) };
        match &cfg {
            Ok(c) => Paths {
                base: c.base.clone(),
                cred: c.cred_base(),
                harness,
                devices: c.devices_path.clone(),
                scope: c.scope_path.clone(),
                approvals: c.approvals_path.clone(),
                models: c.models_path.clone(),
                oracles: c.oracles_path.clone(),
                known: c.known_issues_path.clone(),
                bin: c.bin_dir.clone(),
                kernel_sock: c.kernel_socket(),
                cfg,
            },
            Err(_) => Paths {
                harness,
                devices: dir.join("devices.toml"),
                scope: dir.join("scope.toml"),
                approvals: dir.join("approvals.toml"),
                models: dir.join("models.toml"),
                oracles: dir.join("oracles.toml"),
                known: dir.join("known_issues.toml"),
                bin: base.join("bin"),
                kernel_sock: base.join("run").join("sock").join("kernel.sock"),
                cred: base.clone(),
                base,
                cfg,
            },
        }
    }
}

impl Ctx {
    /// Kernel and Gateway sockets. The default location when the config cannot be read yet.
    pub fn sockets(&self) -> (PathBuf, PathBuf) {
        let p = self.paths();
        let gw = p.kernel_sock.with_file_name("gateway.sock");
        (p.kernel_sock, gw)
    }
}

// ---------- Finding devices ----------

fn read_trim(p: &Path) -> Option<String> {
    std::fs::read_to_string(p).ok().map(|s| s.trim().to_string())
}

/// Interfaces that carry the default route (this host's own traffic).
fn default_route_ifaces() -> Vec<String> {
    let text = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    text.lines().skip(1).filter_map(|l| {
        let mut f = l.split_whitespace();
        let (iface, dest) = (f.next()?, f.next()?);
        (dest == "00000000").then(|| iface.to_string())
    }).collect()
}

#[derive(Debug, Clone)]
struct WifiFound {
    iface: String,
    driver: String,
    mac: String,
    /// Why it cannot be used. Interfaces this machine uses for its own traffic are not offered.
    busy: Option<String>,
}

/// Whether this adapter supports monitor mode, from `iw phy <name> info` (nothing is sent to the device). None when unknown.
fn monitor_capable(net: &Path) -> Option<bool> {
    let phy = read_trim(&net.join("phy80211/name"))?;
    if !phy.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let iw = ["/usr/sbin/iw", "/sbin/iw", "/usr/bin/iw", "/usr/local/sbin/iw"].into_iter().find(|p| Path::new(p).is_file())?;
    let out = std::process::Command::new(iw).args(["phy", &phy, "info"]).stdin(std::process::Stdio::null()).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(monitor_in_iw_info(&String::from_utf8_lossy(&out.stdout)))
}

/// Whether "monitor" is listed under "Supported interface modes" in `iw phy info`.
fn monitor_in_iw_info(text: &str) -> bool {
    let mut inside = false;
    for l in text.lines() {
        let t = l.trim();
        if t.starts_with("Supported interface modes") {
            inside = true;
        } else if inside {
            match t.strip_prefix("* ") {
                Some(m) if m.trim() == "monitor" => return true,
                Some(_) => {}
                None => inside = false,
            }
        }
    }
    false
}

fn find_wifi() -> Vec<WifiFound> {
    let routes = default_route_ifaces();
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/sys/class/net") else { return out };
    for e in rd.flatten() {
        let p = e.path();
        if !p.join("phy80211").exists() {
            continue;
        }
        // 803 is monitor mode: a receive interface the kernel created, not a device of its own.
        if read_trim(&p.join("type")).as_deref() == Some("803") {
            continue;
        }
        let iface = e.file_name().to_string_lossy().to_string();
        // Driver name. Read from uevent on machines where the link is not visible.
        let driver = std::fs::read_link(p.join("device/driver"))
            .ok()
            .and_then(|d| d.file_name().map(|n| n.to_string_lossy().to_string()))
            .or_else(|| std::fs::read_to_string(p.join("device/uevent")).ok().and_then(|u| u.lines().find_map(|l| l.strip_prefix("DRIVER=").map(str::to_string))))
            .unwrap_or_default();
        let Some(mac) = read_trim(&p.join("address")).and_then(|m| util::normalize_mac(&m)) else { continue };
        let busy = if routes.contains(&iface) {
            Some("carries this machine's default route".to_string())
        } else if read_trim(&p.join("carrier")).as_deref() == Some("1") {
            Some("currently connected".to_string())
        } else if monitor_capable(&p) == Some(false) {
            Some("no monitor mode".to_string())
        } else {
            None
        };
        out.push(WifiFound { iface, driver, mac, busy });
    }
    out.sort_by(|a, b| a.iface.cmp(&b.iface));
    out
}

/// Wi-Fi adapters visible on USB but without a network interface: the driver failed to initialise (not enough power,
/// behind a hub, other software touching it first). Returns (USB location, driver name). Only reads sysfs.
fn find_wifi_stuck() -> Vec<(String, String)> {
    const WIFI_DRIVERS: [&str; 8] = ["mt76", "mt79", "rtl8", "rtw", "rt2800usb", "rt73usb", "ath9k_htc", "carl9170"];
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/sys/bus/usb/devices") else { return out };
    for e in rd.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        // Interface entries only (for example 2-1.4.1:1.0).
        if !name.contains(':') {
            continue;
        }
        let Some(driver) = std::fs::read_link(p.join("driver")).ok().and_then(|d| d.file_name().map(|n| n.to_string_lossy().to_string())) else { continue };
        if WIFI_DRIVERS.iter().any(|w| driver.starts_with(w)) && !p.join("net").is_dir() {
            out.push((name, driver));
        }
    }
    out.sort();
    out
}

/// Serial numbers of HackRF One devices (USB 1d50:6089).
fn find_hackrf() -> Vec<String> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/sys/bus/usb/devices") else { return out };
    for e in rd.flatten() {
        let p = e.path();
        if read_trim(&p.join("idVendor")).as_deref() == Some("1d50") && read_trim(&p.join("idProduct")).as_deref() == Some("6089") {
            if let Some(s) = read_trim(&p.join("serial")).filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())) {
                out.push(s);
            }
        }
    }
    out.sort();
    out
}

/// Whether this is the public (receive-only) build, without the mock-target operations.
pub fn passive_only() -> bool {
    !crate::drivers::build_features().contains(&"lab")
}

pub fn detect() -> Value {
    json!({
        "wifi": find_wifi().iter().map(|w| json!({"iface": w.iface, "driver": w.driver, "mac": w.mac, "busy": w.busy})).collect::<Vec<_>>(),
        "hackrf": find_hackrf().iter().map(|s| json!({"serial": s})).collect::<Vec<_>>(),
        "wifiStuck": find_wifi_stuck().iter().map(|(at, drv)| json!({"usb": at, "driver": drv})).collect::<Vec<_>>(),
    })
}

// ---------- Checks ----------

fn in_path(tool: &str) -> bool {
    let path = std::env::var("PATH").unwrap_or_default();
    let found = path.split(':').chain(["/usr/sbin", "/sbin", "/usr/local/sbin"]).any(|d| !d.is_empty() && Path::new(d).join(tool).is_file());
    found
}

fn read_table(p: &Path) -> Option<toml::Table> {
    std::fs::read_to_string(p).ok().and_then(|t| toml::from_str(&t).ok())
}

fn device_rows(p: &Path) -> Vec<toml::Table> {
    read_table(p)
        .and_then(|t| t.get("device").and_then(|d| d.as_array()).cloned())
        .map(|a| a.into_iter().filter_map(|v| v.as_table().cloned()).collect())
        .unwrap_or_default()
}

fn s<'a>(t: &'a toml::Table, k: &str) -> &'a str {
    t.get(k).and_then(|v| v.as_str()).unwrap_or("")
}

fn step(id: &str, title: &str, state: &str, lines: Vec<String>, cmds: Vec<String>) -> Value {
    json!({"id": id, "title": title, "state": state, "lines": lines, "cmds": cmds})
}

/// The list of steps. state is "ok" (done) / "todo" (not yet) / "warn" (usable, but needs attention).
pub fn steps(ctx: &Ctx) -> Vec<Value> {
    let p = ctx.paths();
    let cfg_flag = if ctx.config == Path::new("config/harness.toml") { String::new() } else { format!(" --config {}", ctx.config.display()) };
    let mut out = Vec::new();

    // 1. Base
    {
        let mut lines = Vec::new();
        let mut cmds = Vec::new();
        let mut state = "ok";
        let bins = ["yatimata", "yati-role"].iter().all(|b| p.bin.join(b).is_file());
        if bins {
            lines.push(format!("Binaries: {}", p.bin.display()));
        } else {
            state = "todo";
            lines.push(format!("Binaries not found in {}", p.bin.display()));
            cmds.push("cargo build --release && mkdir -p bin && cp target/release/yatimata target/release/yati-role bin/".to_string());
        }
        let missing: Vec<&str> = ["systemd-run", "sudo"].into_iter().filter(|t| !in_path(t)).collect();
        if missing.is_empty() {
            lines.push("systemd-run and sudo found".to_string());
        } else {
            state = "todo";
            lines.push(format!("Missing: {} (needed to start the kernel and sandbox the workers)", missing.join(", ")));
        }
        if passive_only() {
            lines.push("Receive-only build: wifi.capture, sdr.sweep, sdr.capture, ble.scan, pcap.summarize. Nothing is transmitted".to_string());
        } else {
            lines.push("This build includes the mock-target operations (feature lab). The public build is made without it".to_string());
        }
        out.push(step("base", "Base", state, lines, cmds));
    }

    // 2. Devices
    let rows = device_rows(&p.devices);
    {
        let mut lines = Vec::new();
        let mut cmds = Vec::new();
        let mut state = "ok";
        let parsed = std::fs::read_to_string(&p.devices).ok().map(|t| DeviceRegistry::parse(&t, &p.base).map(|_| ()).map_err(|e| format!("{e:#}")));
        match parsed {
            None => {
                state = "todo";
                lines.push("No devices registered".to_string());
                for (at, drv) in find_wifi_stuck() {
                    lines.push(format!("A Wi-Fi adapter ({drv}, {at}) is on USB but has no interface: the driver failed to initialise. Replug it, connect it without a hub, or stop NetworkManager from managing it; see dmesg"));
                }
            }
            Some(Err(e)) => {
                state = "todo";
                lines.push(format!("Cannot read devices.toml: {e}"));
            }
            Some(Ok(())) if rows.is_empty() => {
                state = "todo";
                lines.push("No devices registered".to_string());
            }
            Some(Ok(())) => {
                let wifi = find_wifi();
                let sdr = find_hackrf();
                let mut tools: Vec<&str> = Vec::new();
                for r in &rows {
                    let (id, kind) = (s(r, "id"), s(r, "kind"));
                    match kind {
                        "wifi_monitor" => {
                            tools.extend(["iw", "ip", "tcpdump"]);
                            let want = util::normalize_mac(s(r, "expect_mac"));
                            match wifi.iter().find(|w| w.iface == s(r, "iface")) {
                                Some(w) if want.is_none() || want.as_deref() == Some(w.mac.as_str()) => lines.push(format!("{id}: Wi-Fi adapter {} ({}) connected", w.iface, w.driver)),
                                Some(w) => {
                                    state = "warn";
                                    lines.push(format!("{id}: MAC of {} differs from the registered one ({}). The kernel will not use this device", w.iface, w.mac));
                                }
                                None => {
                                    state = "warn";
                                    lines.push(format!("{id}: Wi-Fi adapter {} not found", s(r, "iface")));
                                    for (at, drv) in find_wifi_stuck() {
                                        lines.push(format!("A Wi-Fi adapter ({drv}, {at}) is on USB but has no interface: the driver failed to initialise. Replug it, connect it without a hub, or stop NetworkManager from managing it; see dmesg"));
                                    }
                                }
                            }
                        }
                        "hackrf" => {
                            tools.extend(["hackrf_info", "hackrf_sweep", "hackrf_transfer"]);
                            let serial = s(r, "serial");
                            if sdr.iter().any(|x| serial.is_empty() || x == serial) {
                                lines.push(format!("{id}: HackRF One connected"));
                            } else {
                                state = "warn";
                                lines.push(format!("{id}: HackRF One not found"));
                            }
                        }
                        other => lines.push(format!("{id}: {other}")),
                    }
                }
                tools.sort();
                tools.dedup();
                let missing: Vec<&str> = tools.into_iter().filter(|t| !in_path(t)).collect();
                if !missing.is_empty() {
                    state = "warn";
                    lines.push(format!("Missing tools: {}", missing.join(", ")));
                    let mut pk = Vec::new();
                    if missing.iter().any(|m| m.starts_with("hackrf")) {
                        pk.push("hackrf");
                    }
                    for m in ["iw", "tcpdump"] {
                        if missing.contains(&m) {
                            pk.push(m);
                        }
                    }
                    if missing.contains(&"ip") {
                        pk.push("iproute2");
                    }
                    cmds.push(format!("sudo apt install {}", pk.join(" ")));
                }
            }
        }
        out.push(step("devices", "Devices", state, lines, cmds));
    }

    // 3. Scope
    {
        let mut lines = Vec::new();
        let mut state = "ok";
        match std::fs::read_to_string(&p.scope) {
            Err(_) => {
                state = "todo";
                lines.push("No scope yet. The kernel lets nothing through until one is written".to_string());
            }
            Ok(t) => match Scope::parse(&t) {
                Err(e) => {
                    state = "todo";
                    lines.push(format!("{e:#}"));
                }
                Ok(sc) => {
                    lines.push(format!("Targets: {}   SDR receive ranges: {}", sc.bssid.len() + sc.mac.len() + sc.lab.len(), sc.sdr_rx_mhz.len()));
                    lines.push(format!("Effect ceiling: {}", sc.max_effect.as_str()));
                    if passive_only() && sc.max_effect > crate::effect::Effect::Passive {
                        state = "warn";
                        lines.push("This build only has receive operations. Raising the ceiling adds nothing; set it back to passive".to_string());
                    }
                    let kinds: Vec<&str> = rows.iter().map(|r| s(r, "kind")).collect();
                    if kinds.contains(&"wifi_monitor") && (sc.bssid.is_empty() || sc.channels.is_empty()) {
                        state = "warn";
                        lines.push("A Wi-Fi adapter is registered but no BSSID or channel is set: no Wi-Fi capture will pass".to_string());
                    }
                    if kinds.contains(&"hackrf") && sc.sdr_rx_mhz.is_empty() {
                        state = "warn";
                        lines.push("A HackRF One is registered but no receive range is set: no SDR capture will pass".to_string());
                    }
                }
            },
        }
        out.push(step("scope", "Scope", state, lines, vec![]));
    }

    // 4. Models
    {
        let mut lines = Vec::new();
        let mut cmds = Vec::new();
        let mut state = "ok";
        match std::fs::read_to_string(&p.models) {
            Err(_) => {
                state = "todo";
                lines.push("No model assignments yet".to_string());
            }
            Ok(t) => match Manifest::parse(&t) {
                Err(e) => {
                    state = "todo";
                    lines.push(format!("{e:#}"));
                }
                Ok(m) => {
                    for (role, ids, label) in [("planner", &m.planner, "Planner"), ("worker", &m.worker, "Worker"), ("verifier", &m.verifier, "Verifier")] {
                        if ids.is_empty() {
                            state = "todo";
                            lines.push(format!("{label} ({role}): no model assigned"));
                        } else {
                            let names: Vec<String> = ids.iter().filter_map(|i| m.get(i)).map(|d| d.api_model.clone().unwrap_or_else(|| d.id.clone())).collect();
                            lines.push(format!("{label}: {}", names.join(", ")));
                        }
                    }
                    if m.models.iter().any(|d| d.provider == "openai_siwc") {
                        match std::fs::metadata(p.cred.join("secrets").join("openai_siwc.json")) {
                            Ok(_) => lines.push("Sign in with ChatGPT: logged in".to_string()),
                            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                                lines.push("Sign in with ChatGPT: cannot check from here (credentials are readable by root only)".to_string());
                                cmds.push(format!("sudo bin/yatimata login status{cfg_flag}"));
                            }
                            Err(_) => {
                                if state == "ok" {
                                    state = "todo";
                                }
                                lines.push("Sign in with ChatGPT: not logged in. The callback goes to 127.0.0.1:1455; from another PC, forward it first with ssh -L 1455:127.0.0.1:1455 <this host>".to_string());
                                cmds.push(format!("sudo bin/yatimata login openai{cfg_flag}"));
                            }
                        }
                    }
                    for name in KEY_NAMES {
                        let file = format!("keys/{name}.key");
                        if m.models.iter().any(|d| d.auth_file.as_deref() == Some(file.as_str())) {
                            if key_registered(&p.cred, name) {
                                lines.push(format!("API key ({name}): saved"));
                            } else {
                                if state == "ok" {
                                    state = "todo";
                                }
                                lines.push(format!("API key ({name}): not set"));
                            }
                        }
                    }
                    for d in m.models.iter().filter(|d| d.auth_env.is_some()) {
                        lines.push(format!("{}: key read from environment variable {} by the Gateway only", d.id, d.auth_env.as_deref().unwrap_or("")));
                    }
                }
            },
        }
        out.push(step("models", "Models", state, lines, cmds));
    }

    // Language of the console. Global only.
    {
        let lang = p.cfg.as_ref().map(|c| c.console_lang.clone()).unwrap_or_else(|_| "en".to_string());
        out.push(step("general", "Language", "ok", vec![format!("Current: {}", if lang == "ja" { "Japanese" } else { "English" })], vec![]));
    }

    // Monitor ranges: a device-level setting, shown only in global settings.
    {
        let (state, lines) = match std::fs::read_to_string(monitor_path(&p)) {
            Err(_) => ("todo", vec!["Monitor ranges are not set. The monitor receives nothing until they are.".to_string()]),
            Ok(t) => match crate::monitor::MonitorCfg::parse(&t) {
                Err(e) => ("todo", vec![format!("{e:#}")]),
                Ok(c) if c.channels.is_empty() && c.rx_mhz.is_empty() => ("todo", vec!["Monitor ranges are not set. The monitor receives nothing until they are.".to_string()]),
                Ok(c) => (
                    "ok",
                    vec![
                        format!("Wi-Fi channels: {}", if c.channels.is_empty() { "none".to_string() } else { c.channels.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ") }),
                        format!("SDR ranges: {}", if c.rx_mhz.is_empty() { "none".to_string() } else { c.rx_mhz.iter().map(|(a, b)| format!("{a}–{b} MHz")).collect::<Vec<_>>().join(", ") }),
                        format!("Nearby APs: {} · BLE advertising: {}", if c.survey { "listed" } else { "hidden" }, if c.ble_adv { "decoded" } else { "off" }),
                    ],
                ),
            },
        };
        out.push(step("monitor", "Monitor", state, lines, vec![]));
    }

    // Tag the device and model steps of a project that borrows them from global settings (they are changed there).
    let own_dir = p.harness.parent().map(Path::to_path_buf).unwrap_or_default();
    for (id, path) in [("devices", &p.devices), ("models", &p.models)] {
        if path.parent() != Some(own_dir.as_path()) {
            if let Some(s) = out.iter_mut().find(|s| s["id"] == id) {
                s["shared"] = json!(true);
            }
        }
    }

    // 5. Start
    let up = rpc::call(&p.kernel_sock, "status", json!({}), Duration::from_secs(3));
    {
        let (state, lines, cmds) = match &up {
            Ok(_) => (
                "ok",
                vec!["The kernel is running. Start a run from the dashboard or with the command below".to_string()],
                vec![format!("bin/yatimata run start{cfg_flag} --goal \"<what to examine>\""), format!("bin/yatimata run stop{cfg_flag}")],
            ),
            Err(_) => {
                let mut lines = vec!["The kernel is not running".to_string()];
                if let Err(e) = &p.cfg {
                    lines.push(format!("harness.toml: {e}"));
                }
                // projects/<ID>/config/harness.toml can be started by ID.
                let project_id = p.harness.parent().and_then(|c| c.parent()).filter(|d| d.parent().and_then(|x| x.file_name()).map(|n| n == "projects").unwrap_or(false)).and_then(|d| d.file_name()).map(|n| n.to_string_lossy().to_string());
                let up_cmd = match project_id {
                    Some(id) => format!("YATI_PROJECT={id} scripts/up.sh"),
                    None if cfg_flag.is_empty() => "scripts/up.sh".to_string(),
                    None => format!("YATI_CONFIG={} scripts/up.sh", ctx.config.display()),
                };
                ("todo", lines, vec![up_cmd])
            }
        };
        out.push(step("start", "Start", state, lines, cmds));
    }

    // 6. First run
    {
        let run = up.ok().and_then(|_| rpc::call(&p.kernel_sock, "console.view", json!({}), Duration::from_secs(5)).ok()).map(|v| v["run"].clone());
        let (state, lines) = match run {
            Some(r) if !r.is_null() => ("ok", vec![format!("Run {} exists", r["id"].as_str().unwrap_or(""))]),
            Some(_) => ("todo", vec!["No runs yet".to_string()]),
            None => ("todo", vec!["Start the kernel first".to_string()]),
        };
        let goal = if passive_only() { "Survey the allowed ranges by receiving only and summarize what is seen" } else { "<what to examine>" };
        out.push(step("run", "First run", state, lines, vec![format!("bin/yatimata run start{cfg_flag} --goal \"{goal}\""), format!("bin/yatimata run stop{cfg_flag}")]));
    }
    out
}

/// Everything the console needs. Steps are limited to what is set from the console:
/// base and first run are left out (they appear in `yatimata doctor`), as are devices and models borrowed from global settings.
pub fn state(ctx: &Ctx) -> Value {
    let mut v = state_all(ctx);
    let mut uses_global = false;
    if let Some(steps) = v["steps"].as_array_mut() {
        uses_global = steps.iter().any(|s| s["shared"] == json!(true));
        steps.retain(|s| !matches!(s["id"].as_str(), Some("base" | "run" | "monitor" | "general")) && s["shared"] != json!(true));
    }
    v["usesGlobal"] = json!(uses_global);
    v
}

fn state_all(ctx: &Ctx) -> Value {
    let p = ctx.paths();
    let scope = read_table(&p.scope).unwrap_or_default();
    let get = |a: &str, b: &str| scope.get(a).and_then(|t| t.get(b)).cloned().map(|v| serde_json::to_value(v).unwrap_or(Value::Null)).unwrap_or(Value::Null);
    let models = std::fs::read_to_string(&p.models).ok().and_then(|t| Manifest::parse(&t).ok());
    json!({
        "writable": ctx.key.is_some(),
        "passiveOnly": passive_only(),
        "modelTemplate": model_template(),
        "configDir": p.harness.parent().map(|d| d.display().to_string()).unwrap_or_default(),
        "steps": steps(ctx),
        "detected": detect(),
        "files": {
            "harness": p.harness.exists(), "devices": p.devices.exists(), "scope": p.scope.exists(), "models": p.models.exists(),
        },
        "devices": device_rows(&p.devices).iter().map(|r| json!({"id": s(r, "id"), "kind": s(r, "kind"), "iface": s(r, "iface"), "serial": s(r, "serial")})).collect::<Vec<_>>(),
        "scope": {
            "bssid": get("targets", "bssid"), "mac": get("targets", "mac"), "lab": get("targets", "lab"),
            "band": get("radio", "band"), "channels": get("radio", "channels"), "sdr_rx_mhz": get("radio", "sdr_rx_mhz"),
            "max_effect": get("limits", "max_effect"),
        },
        "keys": key_status(&p),
        "monitor": monitor_view(&p),
        "lang": p.cfg.as_ref().map(|c| c.console_lang.clone()).unwrap_or_else(|_| "en".to_string()),
        "models": models.map(|m| json!({
            "models": m.models.iter().map(|d| json!({"id": d.id, "provider": d.provider, "api_model": d.api_model.clone().unwrap_or_else(|| d.id.clone()), "family": d.family, "endpoint": d.endpoint})).collect::<Vec<_>>(),
            "roles": {"planner": m.planner, "worker": m.worker, "verifier": m.verifier},
        })),
    })
}

/// What the global settings page gets: devices, models and monitor. Scope and start are per project.
pub fn state_global(ctx: &Ctx) -> Value {
    let mut v = state_all(ctx);
    if let Some(steps) = v["steps"].as_array_mut() {
        steps.retain(|s| matches!(s["id"].as_str(), Some("devices" | "models" | "monitor" | "general")));
        for s in steps.iter_mut() {
            s.as_object_mut().map(|o| o.remove("shared"));
        }
    }
    v["global"] = json!(true);
    v
}

/// The console language set in the root harness.toml ("en" unless it says "ja").
pub fn console_lang(ctx: &Ctx) -> String {
    Config::load(&ctx.config).map(|c| c.console_lang).unwrap_or_else(|_| "en".to_string())
}

/// Set the console language: rewrites `lang` in the `[console]` section of harness.toml and leaves the rest alone.
pub fn write_lang(ctx: &Ctx, body: &Value) -> Result<Value> {
    let lang = match body["lang"].as_str() {
        Some("en") => "en",
        Some("ja") => "ja",
        _ => bail!("lang must be \"en\" or \"ja\""),
    };
    let p = ctx.paths();
    init_files(&p)?;
    let old = std::fs::read_to_string(&p.harness).context("cannot read harness.toml")?;
    let line = format!("lang = \"{lang}\"");
    let mut lines: Vec<String> = old.lines().map(str::to_string).collect();
    match lines.iter().position(|l| l.trim() == "[console]") {
        Some(start) => {
            let end = lines.iter().enumerate().skip(start + 1).find(|(_, l)| l.trim_start().starts_with('[')).map(|(i, _)| i).unwrap_or(lines.len());
            match (start + 1..end).find(|i| lines[*i].trim_start().starts_with("lang") && lines[*i].contains('=')) {
                Some(i) => lines[i] = line,
                None => lines.insert(start + 1, line),
            }
        }
        None => {
            lines.push(String::new());
            lines.push("[console]".to_string());
            lines.push(line);
        }
    }
    let text = lines.join("\n") + "\n";
    Config::parse(&text, &p.base).context("the rewritten harness.toml does not parse")?;
    let backup = write_file(&p.harness, &text)?;
    Ok(json!({"written": "harness.toml", "backup": backup, "lang": lang}))
}

fn monitor_path(p: &Paths) -> PathBuf {
    p.devices.with_file_name("monitor.toml")
}

fn monitor_view(p: &Paths) -> Value {
    let c = std::fs::read_to_string(monitor_path(p)).ok().and_then(|t| crate::monitor::MonitorCfg::parse(&t).ok()).unwrap_or_default();
    json!({"channels": c.channels, "survey": c.survey, "mine": c.mine, "rx_mhz": c.rx_mhz.iter().map(|(a, b)| json!([a, b])).collect::<Vec<_>>(), "ble_adv": c.ble_adv})
}

/// Write the monitor settings (config/monitor.toml). The operator must confirm they may receive in these ranges.
pub fn write_monitor(ctx: &Ctx, body: &Value) -> Result<Value> {
    if body["authorized"] != json!(true) {
        bail!("Confirm that you are allowed to receive on these channels and frequencies");
    }
    let p = ctx.paths();
    let channels: Vec<toml::Value> = match &body["channels"] {
        Value::Null => vec![],
        Value::Array(a) => a.iter().map(|c| c.as_i64().map(toml::Value::Integer).ok_or_else(|| anyhow!("Channels must be numbers"))).collect::<Result<_>>()?,
        _ => bail!("Channels must be a list"),
    };
    let mine: Vec<toml::Value> = str_list(&body["mine"], "mine", 64)?.iter().map(|m| util::normalize_mac(m).map(|m| toml::Value::String(m.to_ascii_uppercase())).ok_or_else(|| anyhow!("Not a MAC address: {m:?}"))).collect::<Result<_>>()?;
    let ranges: Vec<toml::Value> = match &body["rx_mhz"] {
        Value::Null => vec![],
        Value::Array(a) => a
            .iter()
            .map(|r| match (r[0].as_f64(), r[1].as_f64()) {
                (Some(lo), Some(hi)) => Ok(toml::Value::Array(vec![toml::Value::Float(lo), toml::Value::Float(hi)])),
                _ => Err(anyhow!("Ranges must be [low, high] in MHz")),
            })
            .collect::<Result<_>>()?,
        _ => bail!("Ranges must be a list"),
    };
    let mut wifi = toml::Table::new();
    wifi.insert("channels".into(), toml::Value::Array(channels));
    wifi.insert("survey".into(), (body["survey"] == json!(true)).into());
    wifi.insert("mine".into(), toml::Value::Array(mine));
    let mut sdr = toml::Table::new();
    sdr.insert("rx_mhz".into(), toml::Value::Array(ranges));
    sdr.insert("ble_adv".into(), (body["ble_adv"] == json!(true)).into());
    let mut doc = toml::Table::new();
    doc.insert("wifi".into(), toml::Value::Table(wifi));
    doc.insert("sdr".into(), toml::Value::Table(sdr));
    let text = format!(
        "# Monitor: what the devices may receive while monitoring (a device-level setting, not part of any project).\n# Receive only. Only headlines (identifier, name, strength) are kept, in memory.\n\n{}",
        toml::to_string(&doc).context("could not serialize monitor settings")?
    );
    crate::monitor::MonitorCfg::parse(&text)?;
    let made = init_files(&p)?;
    let backup = write_file(&monitor_path(&p), &text)?;
    Ok(json!({"written": "monitor.toml", "backup": backup, "created": made}))
}

/// Whether this project has its own scope.
pub fn has_scope(ctx: &Ctx) -> bool {
    ctx.paths().scope.is_file()
}

// ---------- Writing ----------

/// Keep the previous contents as a backup, then write.
fn write_file(path: &Path, text: &str) -> Result<Option<String>> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    let mut backup = None;
    if let Ok(old) = std::fs::read_to_string(path) {
        if old == text {
            return Ok(None);
        }
        let b = PathBuf::from(format!("{}.bak-{}", path.display(), util::utc_ns() / 1_000_000_000));
        std::fs::write(&b, old).with_context(|| format!("cannot write backup {}", b.display()))?;
        backup = b.file_name().map(|n| n.to_string_lossy().to_string());
    }
    // Use a different temp-file name each time so concurrent writes in one process do not collide.
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = PathBuf::from(format!("{}.tmp-{}-{}", path.display(), std::process::id(), SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)));
    std::fs::write(&tmp, text).with_context(|| format!("cannot write {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("cannot move {} into place", path.display()))?;
    Ok(backup)
}

fn display_name(name: &str) -> Result<String> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > 40 || n.chars().any(char::is_control) {
        bail!("The name must be 1 to 40 characters");
    }
    Ok(n.to_string())
}

/// Rewrite `[project] name` in the text of harness.toml (add it when missing). Other lines and comments are left alone.
fn set_project_name(text: &str, name: &str) -> String {
    let line = format!("name = {}", toml::Value::String(name.to_string()));
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    match lines.iter().position(|l| l.trim() == "[project]") {
        Some(start) => {
            let end = lines.iter().enumerate().skip(start + 1).find(|(_, l)| l.trim_start().starts_with('[')).map(|(i, _)| i).unwrap_or(lines.len());
            match (start + 1..end).find(|i| lines[*i].trim_start().starts_with("name") && lines[*i].contains('=')) {
                Some(i) => lines[i] = line,
                None => lines.insert(start + 1, line),
            }
        }
        None => {
            lines.push(String::new());
            lines.push("# Name shown on the dashboard.".to_string());
            lines.push("[project]".to_string());
            lines.push(line);
        }
    }
    lines.join("\n") + "\n"
}

/// Make the ID used in URLs and paths from the name. Names without ASCII letters or digits get a short random ID.
fn project_id_from(name: &str, taken: &dyn Fn(&str) -> bool) -> String {
    let mut slug = String::new();
    for c in name.trim().chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug: String = slug.trim_matches('-').chars().take(16).collect();
    let slug = slug.trim_matches('-').to_string();
    let base = if slug.len() < 2 || matches!(slug.as_str(), "main" | "demo") { format!("p-{}", &util::new_token()[..6].to_ascii_lowercase()) } else { slug };
    let mut id = base.clone();
    let mut n = 2;
    while taken(&id) {
        id = format!("{base}-{n}");
        n += 1;
    }
    id
}

/// Create the directory for a new project (one set of config, records and scope). The ID comes from the name.
/// Only `projects/<id>/config/harness.toml` is created: no devices, no scope, and nothing runs until it is started.
/// It is built under a temporary name and renamed at the end, so a half-made project is never visible.
pub fn create_project(base: &Path, name: &str, use_defaults: bool) -> Result<(String, Ctx)> {
    let name = display_name(name)?;
    let root = base.join("projects");
    let id = project_id_from(&name, &|id| root.join(id).exists());
    if !crate::scope::is_plain_id(&id) || id.len() > 24 {
        bail!("Could not make an ID");
    }
    let dir = root.join(&id);
    let staging = root.join(format!(".new-{}-{}", std::process::id(), &util::new_token()[..8]));
    // SAFETY: getuid cannot fail.
    let uid = unsafe { libc::getuid() };
    // Binaries are the global ones (two levels up from projects/<id>/); scope and records are the project's own.
    // With the default settings the project borrows the global devices and models; without, it keeps its own (and its own credentials).
    let paths = if use_defaults { "bin = \"../../bin\"\n# Devices and models come from global settings. To give this project its own, delete the two lines below and put the files in config/.\ndevices = \"../../config/devices.toml\"\nmodels = \"../../config/models.toml\"" } else { "bin = \"../../bin\"" };
    let template = EX_HARNESS.replace("uids = [1000]", &format!("uids = [{uid}]")).replace("bin = \"bin\"", paths);
    let text = set_project_name(&template, &name);
    let parsed = Config::parse(&text, &dir).context("the new config does not parse")?;
    let shared = parsed.devices_path == base.join("config").join("devices.toml") && parsed.models_path == base.join("config").join("models.toml") && parsed.cred_base() == base;
    let own = parsed.devices_path == dir.join("config").join("devices.toml") && parsed.models_path == dir.join("config").join("models.toml");
    if parsed.bin_dir != base.join("bin") || (use_defaults && !shared) || (!use_defaults && !own) {
        bail!("could not locate global settings");
    }
    let made = (|| -> Result<()> {
        write_file(&staging.join("config").join("harness.toml"), &text)?;
        // Fails if it already exists (including two requests creating the same ID at once).
        std::fs::rename(&staging, &dir).with_context(|| format!("cannot move {} into place", dir.display()))
    })();
    if made.is_err() {
        std::fs::remove_dir_all(&staging).ok();
    }
    made?;
    Ok((id, Ctx { config: dir.join("config").join("harness.toml"), key: None }))
}

/// Change the project's display name. Nothing is written for a project without a config yet.
pub fn rename_project(ctx: &Ctx, name: &str) -> Result<String> {
    let name = display_name(name)?;
    let p = ctx.paths();
    let old = std::fs::read_to_string(&p.harness).map_err(|_| anyhow!("This project has no config (harness.toml) yet. Set it up in Settings first"))?;
    let text = set_project_name(&old, &name);
    Config::parse(&text, &p.base).context("the rewritten config does not parse")?;
    write_file(&p.harness, &text)?;
    Ok(name)
}

/// Display name from the config (None when not set). The console re-reads it every time.
pub fn project_name(ctx: &Ctx) -> Option<String> {
    Config::load(&ctx.config).ok().and_then(|c| c.project_name)
}

/// Create missing config files from the templates. Existing ones are not touched.
fn init_files(p: &Paths) -> Result<Vec<String>> {
    let mut made = Vec::new();
    // SAFETY: getuid cannot fail.
    let uid = unsafe { libc::getuid() };
    let harness = EX_HARNESS.replace("uids = [1000]", &format!("uids = [{uid}]"));
    for (path, text) in [(&p.harness, harness.as_str()), (&p.approvals, EX_APPROVALS), (&p.oracles, EX_ORACLES), (&p.known, EX_KNOWN)] {
        if !path.exists() {
            write_file(path, text)?;
            made.push(path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default());
        }
    }
    Ok(made)
}

fn str_list(v: &Value, what: &str, max: usize) -> Result<Vec<String>> {
    let a = match v {
        Value::Null => return Ok(vec![]),
        Value::Array(a) => a,
        _ => bail!("{what} must be a list"),
    };
    if a.len() > max {
        bail!("{what}: too many (at most {max})");
    }
    a.iter().map(|x| x.as_str().map(|s| s.trim().to_string()).ok_or_else(|| anyhow!("{what} contains a non-string"))).collect()
}

/// Write one `[[device]]`. Built from the table so hand-written entries (other device kinds) come out unchanged.
fn device_block(t: &toml::Table) -> String {
    let mut out = String::from("[[device]]\n");
    let first = ["id", "kind"];
    for k in first.iter().copied().chain(t.keys().map(String::as_str).filter(|k| !first.contains(k))) {
        if let Some(v) = t.get(k) {
            out.push_str(&format!("{k} = {v}\n"));
        }
    }
    out
}

/// Write the chosen devices to devices.toml. Only Wi-Fi and HackRF entries are replaced; other kinds are kept.
/// Driver name and MAC are not taken from the browser: they are re-read from sysfs here.
pub fn write_devices(ctx: &Ctx, body: &Value) -> Result<Value> {
    let p = ctx.paths();
    let ifaces = str_list(&body["wifi"], "wifi", 8)?;
    let serials = str_list(&body["hackrf"], "hackrf", 8)?;
    let found = find_wifi();
    let sdr = find_hackrf();
    let old = device_rows(&p.devices);
    let keep: Vec<&toml::Table> = old.iter().filter(|r| !matches!(s(r, "kind"), "wifi_monitor" | "hackrf")).collect();
    let mut text = String::from(
        "# Devices under the kernel. Written by `yatimata setup`.\n# expect_* guards against mix-ups: when driver or MAC differ, the kernel will not use the device.\n",
    );
    for (i, iface) in ifaces.iter().enumerate() {
        let w = found.iter().find(|w| &w.iface == iface).ok_or_else(|| anyhow!("Wi-Fi adapter {iface} not found"))?;
        if let Some(why) = &w.busy {
            bail!("{iface} cannot be selected: {why}");
        }
        let mut t = toml::Table::new();
        t.insert("id".into(), format!("wifi{i}").into());
        t.insert("kind".into(), "wifi_monitor".into());
        t.insert("iface".into(), w.iface.clone().into());
        t.insert("mon_iface".into(), format!("ymon{i}").into());
        if !w.driver.is_empty() {
            t.insert("expect_driver".into(), w.driver.clone().into());
        }
        t.insert("expect_mac".into(), w.mac.clone().into());
        text.push_str("\n# USB Wi-Fi adapter. Monitor mode, receive only.\n");
        text.push_str(&device_block(&t));
    }
    for (i, serial) in serials.iter().enumerate() {
        if !sdr.contains(serial) {
            bail!("HackRF One {serial} not found");
        }
        let mut t = toml::Table::new();
        t.insert("id".into(), format!("sdr{i}").into());
        t.insert("kind".into(), "hackrf".into());
        t.insert("serial".into(), serial.clone().into());
        text.push_str("\n# HackRF One. Receive only.\n");
        text.push_str(&device_block(&t));
    }
    for r in keep {
        text.push('\n');
        text.push_str(&device_block(r));
    }
    DeviceRegistry::parse(&text, &p.base).context("the device config to be written does not parse")?;
    let made = init_files(&p)?;
    let backup = write_file(&p.devices, &text)?;
    Ok(json!({"written": "devices.toml", "backup": backup, "created": made}))
}

/// Write the scope. Only targets and radio ranges are replaced; limits, properties, reset procedures and display names are kept.
/// A newly created scope gets the effect ceiling "passive" (receive-only).
pub fn write_scope(ctx: &Ctx, body: &Value) -> Result<Value> {
    if body["authorized"] != json!(true) {
        bail!("Confirm that you are authorized to test everything listed");
    }
    let p = ctx.paths();
    let mac_list = |v: &Value, what: &str| -> Result<Vec<toml::Value>> {
        str_list(v, what, 64)?.iter().map(|m| util::normalize_mac(m).map(|m| toml::Value::String(m.to_ascii_uppercase())).ok_or_else(|| anyhow!("{what}: not a MAC address: {m:?}"))).collect()
    };
    let bssid = mac_list(&body["bssid"], "BSSID")?;
    let mac = mac_list(&body["mac"], "MAC")?;
    let channels: Vec<toml::Value> = match &body["channels"] {
        Value::Null => vec![],
        Value::Array(a) => a.iter().map(|c| c.as_i64().map(toml::Value::Integer).ok_or_else(|| anyhow!("Channels must be numbers"))).collect::<Result<_>>()?,
        _ => bail!("Channels must be a list"),
    };
    let ranges: Vec<toml::Value> = match &body["sdr_rx_mhz"] {
        Value::Null => vec![],
        Value::Array(a) => a
            .iter()
            .map(|r| match (r[0].as_f64(), r[1].as_f64()) {
                (Some(lo), Some(hi)) => Ok(toml::Value::Array(vec![toml::Value::Float(lo), toml::Value::Float(hi)])),
                _ => Err(anyhow!("Ranges must be [low, high] in MHz")),
            })
            .collect::<Result<_>>()?,
        _ => bail!("Ranges must be a list"),
    };
    let mut doc = match std::fs::read_to_string(&p.scope) {
        Ok(t) => toml::from_str::<toml::Table>(&t).context("cannot read the current scope.toml. Fix it by hand or move it away, then retry")?,
        Err(_) => toml::Table::new(),
    };
    let table = |doc: &mut toml::Table, k: &str| -> Result<()> {
        if !doc.contains_key(k) {
            doc.insert(k.to_string(), toml::Value::Table(toml::Table::new()));
        }
        doc[k].as_table().map(|_| ()).ok_or_else(|| anyhow!("{k} in scope.toml is not a table"))
    };
    for k in ["targets", "radio", "limits", "data"] {
        table(&mut doc, k)?;
    }
    let t = doc["targets"].as_table_mut().unwrap();
    t.insert("bssid".into(), toml::Value::Array(bssid));
    t.insert("mac".into(), toml::Value::Array(mac));
    let r = doc["radio"].as_table_mut().unwrap();
    if let Some(b) = body["band"].as_str().filter(|b| !b.is_empty()) {
        r.insert("band".into(), b.into());
    }
    r.insert("channels".into(), toml::Value::Array(channels));
    r.insert("sdr_rx_mhz".into(), toml::Value::Array(ranges));
    let l = doc["limits"].as_table_mut().unwrap();
    if passive_only() {
        l.insert("max_effect".into(), "passive".into());
    }
    for (k, v) in [("max_effect", "passive"), ("run_time", "2h"), ("capture_size", "64MB"), ("op_time", "60s")] {
        if !l.contains_key(k) {
            l.insert(k.into(), v.into());
        }
    }
    let d = doc["data"].as_table_mut().unwrap();
    if !d.contains_key("default_class") {
        d.insert("default_class".into(), "restricted".into());
    }
    let text = format!(
        "# Scope. Written by the operator, never by a model. Written by `yatimata setup`.\n# Any target, band or effect not listed here is refused mechanically, whatever a model decides.\n# List only equipment you are authorized to test.\n\n{}",
        toml::to_string(&doc).context("cannot serialize the scope")?
    );
    Scope::parse(&text)?;
    let made = init_files(&p)?;
    let backup = write_file(&p.scope, &text)?;
    Ok(json!({"written": "scope.toml", "backup": backup, "created": made}))
}

// ---------- API keys ----------
//
// Keys live in `keys/<name>.key` (readable by this user only; the Model Gateway runs as root and can read them).
// Config files never hold a key: they point to it with `auth_file = "keys/<name>.key"`.
// Worker and verifier processes are sandboxed and cannot read this directory. The key itself never appears on screen or in records.

/// Key names (one per provider choice). `compat` is any other endpoint that speaks the OpenAI format (DeepSeek and so on).
const KEY_NAMES: [&str; 3] = ["openai", "anthropic", "compat"];

fn key_path(base: &Path, name: &str) -> Result<PathBuf> {
    if !KEY_NAMES.contains(&name) {
        bail!("invalid key name");
    }
    Ok(base.join("keys").join(format!("{name}.key")))
}

/// Store a key. Only its shape is checked (8 to 512 ASCII characters, no whitespace or control characters).
fn store_key(base: &Path, name: &str, key: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let key = key.trim();
    if key.len() < 8 || key.len() > 512 || !key.bytes().all(|b| b.is_ascii_graphic()) {
        // The key itself is never put in an error message.
        bail!("The API key is malformed (8 to 512 characters, no whitespace)");
    }
    let path = key_path(base, name)?;
    let dir = path.parent().unwrap();
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let tmp = dir.join(format!(".{name}.key.tmp-{}", std::process::id()));
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp).with_context(|| format!("cannot write {}", tmp.display()))?;
    f.write_all(key.as_bytes())?;
    f.write_all(b"\n")?;
    f.sync_all().ok();
    std::fs::rename(&tmp, &path).with_context(|| format!("cannot move {} into place", path.display()))?;
    Ok(())
}

/// Whether a key is stored. The contents are not read.
fn key_registered(base: &Path, name: &str) -> bool {
    key_path(base, name).ok().and_then(|p| std::fs::metadata(p).ok()).map(|m| m.len() > 0).unwrap_or(false)
}

/// Key status for the console. Only keys that the model manifest points to as `keys/<name>.key`.
fn key_status(p: &Paths) -> Vec<Value> {
    let Some(m) = std::fs::read_to_string(&p.models).ok().and_then(|t| Manifest::parse(&t).ok()) else { return vec![] };
    KEY_NAMES
        .iter()
        .filter_map(|name| {
            let file = format!("keys/{name}.key");
            let users: Vec<&str> = m.models.iter().filter(|d| d.auth_file.as_deref() == Some(file.as_str())).map(|d| d.id.as_str()).collect();
            (!users.is_empty()).then(|| json!({"name": name, "registered": key_registered(&p.cred, name), "models": users}))
        })
        .collect()
}

/// Store, replace or delete a key (an empty `key` deletes it).
pub fn write_key(ctx: &Ctx, body: &Value) -> Result<Value> {
    let p = ctx.paths();
    let name = body["name"].as_str().unwrap_or("");
    match body["key"].as_str().map(str::trim).filter(|k| !k.is_empty()) {
        Some(k) => {
            store_key(&p.cred, name, k)?;
            Ok(json!({"written": format!("keys/{name}.key")}))
        }
        None => {
            std::fs::remove_file(key_path(&p.cred, name)?).ok();
            Ok(json!({"written": format!("keys/{name}.key (deleted)")}))
        }
    }
}

/// Whether the value can be passed as a model name. It is handed to the provider as is, so only the character set is checked.
fn model_name(v: &Value, what: &str) -> Result<String> {
    let name = v.as_str().map(str::trim).unwrap_or("");
    if name.is_empty() || name.len() > 80 || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '/')) {
        bail!("{what} model name is empty or has invalid characters");
    }
    Ok(name.to_string())
}

/// Write an assignment that uses an API key. Planner and worker share one model; the verifier gets a different one.
/// The key goes in `keys/`; the manifest only records where it is.
fn write_models_api(ctx: &Ctx, body: &Value) -> Result<Value> {
    let p = ctx.paths();
    let provider = body["provider"].as_str().unwrap_or("");
    let given = body["endpoint"].as_str().map(str::trim).filter(|e| !e.is_empty());
    // The endpoint is fixed for OpenAI and Anthropic. Only the compatible choice takes a URL.
    let (kind, endpoint, scheme) = match provider {
        "anthropic" => ("anthropic", "https://api.anthropic.com/v1/messages".to_string(), None),
        "openai" => ("openai_compat", "https://api.openai.com/v1/chat/completions".to_string(), Some("bearer")),
        "compat" => ("openai_compat", given.ok_or_else(|| anyhow!("Enter the endpoint URL (for example https://api.deepseek.com/chat/completions)"))?.to_string(), Some("bearer")),
        _ => bail!("The provider must be openai, anthropic or compat"),
    };
    if endpoint.len() > 200 || !endpoint.starts_with("https://") || endpoint.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!("The endpoint URL is invalid (it must start with https:// and point at chat/completions)");
    }
    let worker = model_name(&body["worker_model"], "Worker")?;
    let verifier = model_name(&body["verifier_model"], "Verifier")?;
    if worker == verifier {
        bail!("The verifier must use a different model from the worker (the same model is not an independent check)");
    }
    let key = body["key"].as_str().map(str::trim).filter(|k| !k.is_empty());
    if key.is_none() && !key_registered(&p.cred, provider) {
        bail!("Enter the API key");
    }
    let model = |id: &str, api: &str| -> toml::Value {
        let mut t = toml::Table::new();
        t.insert("id".into(), id.into());
        t.insert("provider".into(), kind.into());
        // The family is derived from the model name, so the same model always has the same family.
        t.insert("family".into(), format!("{provider}:{api}").into());
        t.insert("endpoint".into(), endpoint.clone().into());
        t.insert("api_model".into(), api.into());
        t.insert("auth_file".into(), format!("keys/{provider}.key").into());
        if let Some(s) = scheme {
            t.insert("auth_scheme".into(), s.into());
        }
        t.insert("max_data_class".into(), "restricted".into());
        toml::Value::Table(t)
    };
    let mut roles = toml::Table::new();
    for (role, id) in [("planner", "api-worker"), ("worker", "api-worker"), ("verifier", "api-verifier"), ("assistant", "api-worker")] {
        roles.insert(role.into(), toml::Value::Array(vec![id.into()]));
    }
    let mut doc = toml::Table::new();
    doc.insert("roles".into(), toml::Value::Table(roles));
    doc.insert("model".into(), toml::Value::Array(vec![model("api-worker", &worker), model("api-verifier", &verifier)]));
    let text = format!(
        "# Model manifest. Written by the settings page. The annotated template is config.example/models.toml.\n# No credentials in this file. The API key is in keys/{provider}.key and only the Model Gateway reads it.\n\n{}",
        toml::to_string(&doc)?
    );
    Manifest::parse(&text)?;
    if let Some(k) = key {
        store_key(&p.cred, provider, k)?;
    }
    let made = init_files(&p)?;
    let backup = write_file(&p.models, &text)?;
    Ok(json!({"written": "models.toml", "backup": backup, "created": made}))
}

/// Write the model assignments from the template (Sign in with ChatGPT for the three roles and the assistant).
/// When the file exists, it is replaced only when `replace` is set.
pub fn write_models(ctx: &Ctx, body: &Value) -> Result<Value> {
    let p = ctx.paths();
    if p.models.exists() && body["replace"] != json!(true) {
        bail!("models.toml already exists. Choose replace to overwrite it");
    }
    if body["mode"] == json!("api") {
        return write_models_api(ctx, body);
    }
    let mut doc: toml::Table = toml::from_str(EX_MODELS).context("cannot read the template")?;
    // Optional model name per role. As in `model_name`, only the character set is checked.
    if let Some(names) = body["api_models"].as_object() {
        let list = doc.get_mut("model").and_then(|m| m.as_array_mut()).ok_or_else(|| anyhow!("the template has no model"))?;
        for (id, name) in names {
            let name = name.as_str().map(str::trim).unwrap_or("");
            if name.is_empty() {
                continue;
            }
            if name.len() > 80 || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '/')) {
                bail!("The model name has invalid characters: {name:?}");
            }
            if let Some(m) = list.iter_mut().filter_map(|m| m.as_table_mut()).find(|m| m.get("id").and_then(|v| v.as_str()) == Some(id.as_str())) {
                m.insert("api_model".into(), name.into());
            }
        }
    }
    let changed = body["api_models"].as_object().map(|o| o.values().any(|v| v.as_str().map(|s| !s.trim().is_empty()).unwrap_or(false))).unwrap_or(false);
    let text = if changed {
        format!("# Model manifest. Written by `yatimata setup`. The annotated template is config.example/models.toml.\n# No credentials in this file.\n\n{}", toml::to_string(&doc)?)
    } else {
        EX_MODELS.to_string()
    };
    Manifest::parse(&text)?;
    let made = init_files(&p)?;
    let backup = write_file(&p.models, &text)?;
    Ok(json!({"written": "models.toml", "backup": backup, "created": made}))
}

/// Models in the template (initial values for the form).
pub fn model_template() -> Value {
    let m = Manifest::parse(EX_MODELS).ok();
    json!(m.map(|m| m.models.iter().map(|d| json!({"id": d.id, "api_model": d.api_model.clone().unwrap_or_else(|| d.id.clone()), "family": d.family})).collect::<Vec<_>>()).unwrap_or_default())
}

/// Output of `yatimata doctor`.
pub fn doctor(ctx: &Ctx) -> (String, bool) {
    let mut out = String::new();
    let mut all = true;
    for st in steps(ctx) {
        let mark = match st["state"].as_str() {
            Some("ok") => "ok",
            Some("warn") => "!!",
            _ => "--",
        };
        if st["state"] != "ok" {
            all = false;
        }
        out.push_str(&format!("[{mark}] {}\n", st["title"].as_str().unwrap_or("")));
        for l in st["lines"].as_array().into_iter().flatten() {
            out.push_str(&format!("      {}\n", l.as_str().unwrap_or("")));
        }
        if st["state"] != "ok" || st["id"] == "run" {
            for c in st["cmds"].as_array().into_iter().flatten() {
                out.push_str(&format!("      $ {}\n", c.as_str().unwrap_or("")));
            }
        }
    }
    (out, all)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(dir: &Path) -> Ctx {
        Ctx { config: dir.join("config").join("harness.toml"), key: Some("k".into()) }
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("yati-setup-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn examples_are_valid() {
        Config::parse(EX_HARNESS, Path::new("/x")).unwrap();
        Manifest::parse(EX_MODELS).unwrap();
        crate::scope::Approvals::parse(EX_APPROVALS).unwrap();
        // The template scope has no targets, so it does not parse as is (nothing is allowed by default).
        assert!(Scope::parse(include_str!("../config.example/scope.toml")).is_err());
    }

    #[test]
    fn api_keys_are_stored_apart_from_the_config_and_never_echoed() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmp("keys");
        let c = ctx(&d);
        let secret = "sk-test-0123456789abcdef";
        let body = json!({"mode": "api", "provider": "anthropic", "worker_model": "model-a", "verifier_model": "model-b", "key": secret});
        let r = write_models(&c, &body).unwrap();
        let models = std::fs::read_to_string(d.join("config/models.toml")).unwrap();
        assert!(!models.contains(secret) && models.contains("keys/anthropic.key"));
        assert!(!r.to_string().contains(secret) && !state(&c).to_string().contains(secret));
        assert_eq!(std::fs::read_to_string(d.join("keys/anthropic.key")).unwrap().trim(), secret);
        assert_eq!(std::fs::metadata(d.join("keys/anthropic.key")).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(d.join("keys")).unwrap().permissions().mode() & 0o777, 0o700);
        let m = Manifest::parse(&models).unwrap();
        assert_eq!((m.worker.len(), m.verifier.len()), (1, 1));
        assert_eq!((state(&c)["keys"][0]["name"].as_str(), state(&c)["keys"][0]["registered"].as_bool()), (Some("anthropic"), Some(true)));
        // The same model cannot be the verifier. Nothing is written without a key. A malformed key is not stored.
        let mut same = body.clone();
        same["verifier_model"] = json!("model-a");
        same["replace"] = json!(true);
        assert!(write_models(&c, &same).is_err());
        let d2 = tmp("keys2");
        let no_key = json!({"mode": "api", "provider": "openai", "worker_model": "a", "verifier_model": "b"});
        assert!(write_models(&ctx(&d2), &no_key).is_err());
        assert!(write_key(&c, &json!({"name": "anthropic", "key": "has space in it"})).is_err());
        assert!(write_key(&c, &json!({"name": "../x", "key": "0123456789"})).is_err());
        // Another compatible endpoint: a URL is required, and the key is stored under its own name.
        let d3 = tmp("keys3");
        let compat = json!({"mode": "api", "provider": "compat", "worker_model": "m-chat", "verifier_model": "m-reasoner", "key": "sk-compat-0123456789"});
        assert!(write_models(&ctx(&d3), &compat).is_err(), "not written without a URL");
        let mut with_url = compat.clone();
        with_url["endpoint"] = json!("http://example.com/v1/chat/completions");
        assert!(write_models(&ctx(&d3), &with_url).is_err(), "not written for an unencrypted endpoint");
        with_url["endpoint"] = json!("https://api.deepseek.com/chat/completions");
        write_models(&ctx(&d3), &with_url).unwrap();
        let m3 = Manifest::parse(&std::fs::read_to_string(d3.join("config/models.toml")).unwrap()).unwrap();
        assert!(m3.models.iter().all(|x| x.provider == "openai_compat" && x.endpoint.as_deref() == Some("https://api.deepseek.com/chat/completions") && x.auth_file.as_deref() == Some("keys/compat.key")));
        assert!(d3.join("keys/compat.key").is_file() && !d3.join("keys/openai.key").exists());
        std::fs::remove_dir_all(&d3).ok();
        // It can be deleted.
        write_key(&c, &json!({"name": "anthropic", "key": ""})).unwrap();
        assert_eq!(state(&c)["keys"][0]["registered"], json!(false));
        std::fs::remove_dir_all(&d).ok();
        std::fs::remove_dir_all(&d2).ok();
    }

    #[test]
    fn console_language_is_switched_in_place() {
        let d = tmp("lang");
        let c = ctx(&d);
        assert_eq!(console_lang(&c), "en");
        assert!(write_lang(&c, &json!({"lang": "fr"})).is_err());
        write_lang(&c, &json!({"lang": "ja"})).unwrap();
        assert_eq!(console_lang(&c), "ja");
        let before = std::fs::read_to_string(d.join("config/harness.toml")).unwrap();
        write_lang(&c, &json!({"lang": "en"})).unwrap();
        let after = std::fs::read_to_string(d.join("config/harness.toml")).unwrap();
        // Only the one line changes; the rest of the file (comments included) is kept.
        assert_eq!(before.lines().count(), after.lines().count());
        assert_eq!(before.lines().zip(after.lines()).filter(|(a, b)| a != b).count(), 1);
        assert_eq!(state_global(&c)["lang"], json!("en"));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn projects_are_created_empty_and_renamed_in_place() {
        let d = tmp("proj");
        assert!(create_project(&d, " ", true).is_err());
        assert!(create_project(&d, "a\nb", true).is_err());
        // The ID comes from the name. Equal names do not collide. main / demo and names without ASCII letters or digits get another ID.
        let (id, c) = create_project(&d, "Lab A / 2.4GHz", true).unwrap();
        assert_eq!(id, "lab-a-2-4ghz");
        assert_eq!(create_project(&d, "Lab A / 2.4GHz", true).unwrap().0, "lab-a-2-4ghz-2");
        for name in ["main", "demo", "研究室", "../x"] {
            let (id, _) = create_project(&d, name, true).unwrap();
            assert!(crate::scope::is_plain_id(&id) && !matches!(id.as_str(), "main" | "demo") && d.join("projects").join(&id).is_dir(), "{name} -> {id}");
        }
        assert_eq!(project_name(&c).as_deref(), Some("Lab A / 2.4GHz"));
        // Without the default settings, the project keeps its own devices and models (and credentials).
        let (own_id, own) = create_project(&d, "Own settings", false).unwrap();
        let own_cfg = Config::load(&own.config).unwrap();
        let own_dir = d.join("projects").join(&own_id);
        assert_eq!((own_cfg.bin_dir.clone(), own_cfg.devices_path.clone(), own_cfg.models_path.clone(), own_cfg.cred_base()), (d.join("bin"), own_dir.join("config/devices.toml"), own_dir.join("config/models.toml"), own_dir.clone()));
        let own_steps: Vec<String> = state(&own)["steps"].as_array().unwrap().iter().filter_map(|s| s["id"].as_str().map(str::to_string)).collect();
        assert_eq!(own_steps, ["devices", "scope", "models", "start"]);
        // Binaries, devices, models and credentials are the global ones; scope and records are the project's own.
        let cfg = Config::load(&c.config).unwrap();
        assert_eq!((cfg.bin_dir.clone(), cfg.devices_path.clone(), cfg.models_path.clone(), cfg.cred_base()), (d.join("bin"), d.join("config/devices.toml"), d.join("config/models.toml"), d.clone()));
        assert_eq!((cfg.scope_path.clone(), cfg.data_dir.clone()), (d.join("projects/lab-a-2-4ghz/config/scope.toml"), d.join("projects/lab-a-2-4ghz/data")));
        let all = steps(&c);
        let shared: Vec<&str> = all.iter().filter(|s| s["shared"] == json!(true)).filter_map(|s| s["id"].as_str()).collect();
        assert_eq!(shared, ["devices", "models"]);
        // Steps shown in the console: scope and start for a project; devices, models and monitor for global settings.
        let ids = |v: &Value| -> Vec<String> { v["steps"].as_array().unwrap().iter().filter_map(|s| s["id"].as_str().map(str::to_string)).collect() };
        let st = state(&c);
        assert_eq!(ids(&st), ["scope", "start"]);
        assert_eq!(st["usesGlobal"], json!(true));
        assert_eq!(ids(&state_global(&ctx(&d))), ["devices", "models", "general", "monitor"]);
        // A layout that does not borrow global settings shows devices and models on its own page too.
        assert_eq!(ids(&state(&ctx(&d))), ["devices", "scope", "models", "start"]);
        // Only the skeleton is created: no scope, no devices, and no half-made directory left behind.
        assert!(!d.join("projects/lab-a-2-4ghz/config/scope.toml").exists());
        assert!(std::fs::read_dir(d.join("projects")).unwrap().flatten().all(|e| !e.file_name().to_string_lossy().starts_with('.')));
        // Renaming keeps the other settings and comments.
        let before = std::fs::read_to_string(&c.config).unwrap();
        assert_eq!(rename_project(&c, "ひき\"つぎ").unwrap(), "ひき\"つぎ");
        let after = std::fs::read_to_string(&c.config).unwrap();
        assert_eq!(project_name(&c).as_deref(), Some("ひき\"つぎ"));
        assert_eq!(before.lines().count(), after.lines().count());
        assert!(rename_project(&c, "a\nb").is_err());
        assert!(rename_project(&ctx(&d.join("none")), "x").is_err());
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn monitor_mode_is_read_from_the_supported_modes_only() {
        let yes = "Wiphy phy1\n\tSupported interface modes:\n\t\t * IBSS\n\t\t * managed\n\t\t * monitor\n\tBand 1:\n";
        let no = "Wiphy phy0\n\tSupported interface modes:\n\t\t * managed\n\t\t * AP\n\tsoftware interface modes (can always be added):\n\t\t * monitor\n";
        assert!(monitor_in_iw_info(yes));
        assert!(!monitor_in_iw_info(no));
    }

    #[test]
    fn receive_only_scope_needs_no_target_but_is_never_empty() {
        let d = tmp("rxonly");
        let c = ctx(&d);
        // Starting with a HackRF only: no targets, just a receive range.
        write_scope(&c, &json!({"sdr_rx_mhz": [[2400, 2483.5]], "authorized": true})).unwrap();
        let sc = Scope::parse(&std::fs::read_to_string(d.join("config/scope.toml")).unwrap()).unwrap();
        assert!(sc.bssid.is_empty() && sc.sdr_rx_mhz.len() == 1);
        assert_eq!(sc.max_effect.as_str(), "passive");
        // Monitor settings are global (config/monitor.toml), not part of a project's scope.
        assert!(write_monitor(&c, &json!({"channels": [1, 6], "rx_mhz": [[2400, 2483.5]], "survey": true})).is_err(), "needs the confirmation");
        write_monitor(&c, &json!({"channels": [1, 6], "rx_mhz": [[2400, 2483.5]], "survey": true, "ble_adv": true, "mine": ["aa:bb:cc:dd:ee:01"], "authorized": true})).unwrap();
        let mc = crate::monitor::MonitorCfg::parse(&std::fs::read_to_string(d.join("config/monitor.toml")).unwrap()).unwrap();
        assert_eq!((mc.channels.clone(), mc.survey, mc.ble_adv, mc.mine.len()), (vec![1, 6], true, true, 1));
        assert!(write_monitor(&c, &json!({"channels": [200], "authorized": true})).is_err());
        assert!(!std::fs::read_to_string(d.join("config/scope.toml")).unwrap().contains("[monitor]"));
        // Nothing is written when there is neither a target nor a range.
        assert!(write_scope(&c, &json!({"authorized": true})).is_err());
        // In the public build, a ceiling raised by hand goes back to passive when the scope is written from the console.
        let p = d.join("config/scope.toml");
        let raised = std::fs::read_to_string(&p).unwrap().replace("max_effect = \"passive\"", "max_effect = \"modify\"");
        std::fs::write(&p, raised).unwrap();
        write_scope(&c, &json!({"sdr_rx_mhz": [[2400, 2483.5]], "authorized": true})).unwrap();
        let sc = Scope::parse(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(sc.max_effect.as_str() == "passive", passive_only());
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn scope_needs_the_authorization_check_and_starts_passive() {
        let d = tmp("scope");
        let c = ctx(&d);
        let body = json!({"bssid": ["aa:bb:cc:dd:ee:01"], "channels": [1, 6], "band": "2.4GHz", "sdr_rx_mhz": [[2400, 2483.5]]});
        assert!(write_scope(&c, &body).is_err());
        let mut ok = body.clone();
        ok["authorized"] = json!(true);
        let r = write_scope(&c, &ok).unwrap();
        assert!(r["created"].as_array().unwrap().iter().any(|f| f == "harness.toml"));
        let sc = Scope::parse(&std::fs::read_to_string(d.join("config/scope.toml")).unwrap()).unwrap();
        assert_eq!(sc.max_effect.as_str(), "passive");
        // Approvals stay empty.
        assert!(!std::fs::read_to_string(d.join("config/approvals.toml")).unwrap().contains("[[approval]]"));
        assert!(write_scope(&c, &json!({"bssid": ["nope"], "authorized": true})).is_err());
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn rewriting_scope_keeps_hand_written_parts_and_a_backup() {
        let d = tmp("keep");
        let c = ctx(&d);
        std::fs::create_dir_all(d.join("config")).unwrap();
        std::fs::write(
            d.join("config/scope.toml"),
            "[targets]\nlab = [\"mock-dut-1\"]\n[limits]\nmax_effect = \"modify\"\nrun_time = \"1h\"\ncapture_size = \"64MB\"\nop_time = \"60s\"\n[names]\n\"lab:mock-dut-1\" = \"模擬\"\n",
        )
        .unwrap();
        let r = write_scope(&c, &json!({"bssid": ["AA:BB:CC:DD:EE:02"], "channels": [11], "authorized": true})).unwrap();
        assert!(r["backup"].is_string());
        let text = std::fs::read_to_string(d.join("config/scope.toml")).unwrap();
        let sc = Scope::parse(&text).unwrap();
        // The ceiling is kept in a build with the mock target and reset to passive in the public (receive-only) build.
        assert_eq!(sc.max_effect.as_str(), if passive_only() { "passive" } else { "modify" });
        assert!(sc.asset_ids().iter().any(|a| a == "lab:mock-dut-1"));
        assert_eq!(sc.names.get("lab:mock-dut-1").map(String::as_str), Some("模擬"));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn devices_not_on_this_machine_are_refused_and_other_kinds_survive() {
        let d = tmp("dev");
        let c = ctx(&d);
        assert!(write_devices(&c, &json!({"wifi": ["no-such-if0"]})).is_err());
        assert!(write_devices(&c, &json!({"hackrf": ["00ff"]})).is_err());
        std::fs::create_dir_all(d.join("config")).unwrap();
        std::fs::write(d.join("config/devices.toml"), "[[device]]\nid = \"mock-dut-1\"\nkind = \"lab_mock\"\ndir = \"run/mock-dut-1\"\n").unwrap();
        if passive_only() {
            // The public build has no mock-target driver. A config that does not parse is not written, and the existing file is left alone.
            assert!(write_devices(&c, &json!({})).is_err());
        } else {
            write_devices(&c, &json!({})).unwrap();
        }
        let rows = device_rows(&d.join("config/devices.toml"));
        assert_eq!(rows.len(), 1);
        assert_eq!(s(&rows[0], "kind"), "lab_mock");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn models_are_not_replaced_unless_asked() {
        let d = tmp("models");
        let c = ctx(&d);
        write_models(&c, &json!({})).unwrap();
        assert!(write_models(&c, &json!({})).is_err());
        write_models(&c, &json!({"replace": true, "api_models": {"gpt-worker": "some-model"}})).unwrap();
        let m = Manifest::parse(&std::fs::read_to_string(d.join("config/models.toml")).unwrap()).unwrap();
        assert_eq!(m.get("gpt-worker").unwrap().api_model.as_deref(), Some("some-model"));
        assert!(write_models(&c, &json!({"replace": true, "api_models": {"gpt-worker": "a b"}})).is_err());
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn doctor_lists_what_is_missing() {
        let d = tmp("doctor");
        let (text, all) = doctor(&ctx(&d));
        assert!(!all);
        assert!(text.contains("Scope") && text.contains("[--]"));
        std::fs::remove_dir_all(&d).ok();
    }
}
