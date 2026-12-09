//! はじめの設定(`yatimata setup` と `yatimata doctor`)。
//!
//! やることは 3 つだけ:
//!   - いまの状態を点検して、足りない所と、次に打つコマンドを並べる(読み取りだけ)
//!   - この機械につながっている機材を sysfs から探す(機材へは何も送らない)
//!   - 画面で選んだ内容から設定ファイルを書く(`yatimata setup` で起動したときだけ)
//!
//! 書くのは機材・許可範囲・モデルの割り当てまで。承認(approvals.toml)は書かない。
//! 核の起動やモデルの認証のように root の権限が要るものは実行せず、打つコマンドを見せる。
//! 書き込みは、起動した人の端末に出した合言葉を持つページからだけ受ける。

use crate::config::Config;
use crate::drivers::DeviceRegistry;
use crate::models::Manifest;
use crate::scope::Scope;
use crate::{rpc, util};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DEFAULT_PORT: u16 = 8788;

const EX_HARNESS: &str = include_str!("../config.example/harness.toml");
const EX_APPROVALS: &str = include_str!("../config.example/approvals.toml");
const EX_ORACLES: &str = include_str!("../config.example/oracles.toml");
const EX_KNOWN: &str = include_str!("../config.example/known_issues.toml");
const EX_MODELS: &str = include_str!("../config.example/models.toml");

/// 設定の置き場所と、書き込みの合言葉。
#[derive(Clone)]
pub struct Ctx {
    /// harness.toml の場所(まだ無くてもよい)。
    pub config: PathBuf,
    /// あれば書き込める。`yatimata setup` が起動時に作って端末に出す。
    pub key: Option<String>,
}

struct Paths {
    base: PathBuf,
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
    fn paths(&self) -> Paths {
        let harness = if self.config.is_absolute() { self.config.clone() } else { std::env::current_dir().unwrap_or_default().join(&self.config) };
        let dir = harness.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
        // 核と同じ決まり: config/ の下にあれば、その親が根。
        let base = if dir.file_name().map(|n| n == "config").unwrap_or(false) { dir.parent().map(Path::to_path_buf).unwrap_or_else(|| dir.clone()) } else { dir.clone() };
        let cfg = if harness.exists() { Config::load(&harness).map_err(|e| format!("{e:#}")) } else { Err("まだない".to_string()) };
        match &cfg {
            Ok(c) => Paths {
                base: c.base.clone(),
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
                base,
                cfg,
            },
        }
    }
}

impl Ctx {
    /// 核と Gateway のソケット。設定がまだ読めないときは、既定の場所。
    pub fn sockets(&self) -> (PathBuf, PathBuf) {
        let p = self.paths();
        let gw = p.kernel_sock.with_file_name("gateway.sock");
        (p.kernel_sock, gw)
    }
}

// ---------- 機材を探す ----------

fn read_trim(p: &Path) -> Option<String> {
    std::fs::read_to_string(p).ok().map(|s| s.trim().to_string())
}

/// 既定の経路(このホスト自身の通信)が通っているインタフェース。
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
    /// 使えない理由。この機械の通信に使っているものは選ばせない。
    busy: Option<String>,
}

/// このアダプタがモニターモードを持つか。`iw phy <名前> info` を読むだけで、機材には何も送らない。
/// iw が無い、読めないときは None(分からない)。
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

/// `iw phy info` の「Supported interface modes」の並びに monitor があるか。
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
        // 803 はモニターモード。核が作った受信用のインタフェースなので、機材としては数えない。
        if read_trim(&p.join("type")).as_deref() == Some("803") {
            continue;
        }
        let iface = e.file_name().to_string_lossy().to_string();
        // ドライバ名。リンクが見えない機械では uevent から読む。
        let driver = std::fs::read_link(p.join("device/driver"))
            .ok()
            .and_then(|d| d.file_name().map(|n| n.to_string_lossy().to_string()))
            .or_else(|| std::fs::read_to_string(p.join("device/uevent")).ok().and_then(|u| u.lines().find_map(|l| l.strip_prefix("DRIVER=").map(str::to_string))))
            .unwrap_or_default();
        let Some(mac) = read_trim(&p.join("address")).and_then(|m| util::normalize_mac(&m)) else { continue };
        let busy = if routes.contains(&iface) {
            Some("この機械の通信(既定の経路)に使っている".to_string())
        } else if read_trim(&p.join("carrier")).as_deref() == Some("1") {
            Some("いま接続中".to_string())
        } else if monitor_capable(&p) == Some(false) {
            Some("モニターモード(受信専用の動作)を持たない".to_string())
        } else {
            None
        };
        out.push(WifiFound { iface, driver, mac, busy });
    }
    out.sort_by(|a, b| a.iface.cmp(&b.iface));
    out
}

/// USB には見えているのに、ネットワークのインタフェースができていない Wi-Fi アダプタ。
/// ドライバが初期化に失敗している(電力不足、ハブ越し、ほかのソフトが先に触っている、など)。
/// 返すのは (USB の場所, ドライバ名)。sysfs を読むだけ。
fn find_wifi_stuck() -> Vec<(String, String)> {
    const WIFI_DRIVERS: [&str; 8] = ["mt76", "mt79", "rtl8", "rtw", "rt2800usb", "rt73usb", "ath9k_htc", "carl9170"];
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/sys/bus/usb/devices") else { return out };
    for e in rd.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        // インタフェースの項目だけ(例: 2-1.4.1:1.0)。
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

/// HackRF One(USB 1d50:6089)のシリアル番号。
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

/// 公開版のビルド(受信専用)か。模擬ターゲット向けの操作が入っていない。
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

// ---------- 点検 ----------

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

/// 手順の一覧。state は "ok"(済み)/ "todo"(まだ)/ "warn"(進めるが気をつける所がある)。
pub fn steps(ctx: &Ctx) -> Vec<Value> {
    let p = ctx.paths();
    let cfg_flag = if ctx.config == Path::new("config/harness.toml") { String::new() } else { format!(" --config {}", ctx.config.display()) };
    let mut out = Vec::new();

    // 1. 土台
    {
        let mut lines = Vec::new();
        let mut cmds = Vec::new();
        let mut state = "ok";
        let bins = ["yatimata", "yati-role"].iter().all(|b| p.bin.join(b).is_file());
        if bins {
            lines.push(format!("実行ファイル: {}", p.bin.display()));
        } else {
            state = "todo";
            lines.push(format!("実行ファイルが {} にない", p.bin.display()));
            cmds.push("cargo build --release && mkdir -p bin && cp target/release/yatimata target/release/yati-role bin/".to_string());
        }
        let missing: Vec<&str> = ["systemd-run", "sudo"].into_iter().filter(|t| !in_path(t)).collect();
        if missing.is_empty() {
            lines.push("systemd-run と sudo がある(核は root で、作業役は隔離して動かす)".to_string());
        } else {
            state = "todo";
            lines.push(format!("見つからない: {}(核の起動と、作業役の隔離に使う)", missing.join(", ")));
        }
        if passive_only() {
            lines.push("このビルドは受信専用: Wi-Fi の受信(wifi.capture)、HackRF の受信(sdr.sweep / sdr.capture / ble.scan)、取得済みデータの解析(pcap.summarize)。電波もパケットも送らない".to_string());
        } else {
            lines.push("このビルドには模擬ターゲット向けの操作(機能フラグ lab)が入っている。公開版は付けずに組み立てる".to_string());
        }
        out.push(step("base", "土台", state, lines, cmds));
    }

    // 2. 機材
    let rows = device_rows(&p.devices);
    {
        let mut lines = Vec::new();
        let mut cmds = Vec::new();
        let mut state = "ok";
        let parsed = std::fs::read_to_string(&p.devices).ok().map(|t| DeviceRegistry::parse(&t, &p.base).map(|_| ()).map_err(|e| format!("{e:#}")));
        match parsed {
            None => {
                state = "todo";
                lines.push("機材をまだ登録していない".to_string());
                for (at, drv) in find_wifi_stuck() {
                    lines.push(format!("USB には Wi-Fi アダプタ({drv}、{at})が見えているが、インタフェースができていない。ドライバが初期化に失敗している。挿し直す、ハブを介さず本体の口につなぐ、NetworkManager の管理から外す、のどれかを試し、dmesg を見ること"));
                }
            }
            Some(Err(e)) => {
                state = "todo";
                lines.push(format!("devices.toml を読めない: {e}"));
            }
            Some(Ok(())) if rows.is_empty() => {
                state = "todo";
                lines.push("機材をまだ登録していない".to_string());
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
                                Some(w) if want.is_none() || want.as_deref() == Some(w.mac.as_str()) => lines.push(format!("{id}: Wi-Fi アダプタ {}({})がつながっている", w.iface, w.driver)),
                                Some(w) => {
                                    state = "warn";
                                    lines.push(format!("{id}: {} の MAC が登録と違う({})。取り違えを防ぐため、核はこの機材を使わない", w.iface, w.mac));
                                }
                                None => {
                                    state = "warn";
                                    lines.push(format!("{id}: Wi-Fi アダプタ {} が見つからない", s(r, "iface")));
                                    for (at, drv) in find_wifi_stuck() {
                                        lines.push(format!("USB には Wi-Fi アダプタ({drv}、{at})が見えているが、インタフェースができていない。ドライバが初期化に失敗している。挿し直す、ハブを介さず本体の口につなぐ、NetworkManager の管理から外す、のどれかを試し、dmesg を見ること"));
                                    }
                                }
                            }
                        }
                        "hackrf" => {
                            tools.extend(["hackrf_info", "hackrf_sweep", "hackrf_transfer"]);
                            let serial = s(r, "serial");
                            if sdr.iter().any(|x| serial.is_empty() || x == serial) {
                                lines.push(format!("{id}: HackRF One がつながっている"));
                            } else {
                                state = "warn";
                                lines.push(format!("{id}: HackRF One が見つからない"));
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
                    lines.push(format!("見つからない道具: {}", missing.join(", ")));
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
        out.push(step("devices", "機材", state, lines, cmds));
    }

    // 3. 許可範囲
    {
        let mut lines = Vec::new();
        let mut state = "ok";
        match std::fs::read_to_string(&p.scope) {
            Err(_) => {
                state = "todo";
                lines.push("許可範囲をまだ書いていない。書くまで、核は何も通さない".to_string());
            }
            Ok(t) => match Scope::parse(&t) {
                Err(e) => {
                    state = "todo";
                    lines.push(format!("{e:#}"));
                }
                Ok(sc) => {
                    lines.push(format!("検査対象 {} 件、SDR で受信してよい範囲 {} 件", sc.bssid.len() + sc.mac.len() + sc.lab.len(), sc.sdr_rx_mhz.len()));
                    lines.push(format!("副作用の上限: {}", sc.max_effect.as_str()));
                    if passive_only() && sc.max_effect > crate::effect::Effect::Passive {
                        state = "warn";
                        lines.push("このビルドに入っているのは受信までの操作だけ。上限を上げても、できることは増えない。passive に戻しておくこと".to_string());
                    }
                    let mut mon = vec!["スペクトラム", "許可範囲の BSSID"];
                    if sc.monitor_wifi_survey {
                        mon.push("周辺の AP の一覧");
                    }
                    if sc.monitor_ble_adv {
                        mon.push("BLE の広告");
                    }
                    lines.push(format!("モニターで見せるもの: {}", mon.join("、")));
                    let kinds: Vec<&str> = rows.iter().map(|r| s(r, "kind")).collect();
                    if kinds.contains(&"wifi_monitor") && (sc.bssid.is_empty() || sc.channels.is_empty()) {
                        state = "warn";
                        lines.push("Wi-Fi アダプタを登録しているが、BSSID かチャンネルが空。このままだと Wi-Fi の受信は 1 つも通らない".to_string());
                    }
                    if kinds.contains(&"hackrf") && sc.sdr_rx_mhz.is_empty() {
                        state = "warn";
                        lines.push("HackRF One を登録しているが、受信してよい周波数の範囲が空。このままだと SDR の受信は 1 つも通らない".to_string());
                    }
                }
            },
        }
        out.push(step("scope", "許可範囲", state, lines, vec![]));
    }

    // 4. モデル
    {
        let mut lines = Vec::new();
        let mut cmds = Vec::new();
        let mut state = "ok";
        match std::fs::read_to_string(&p.models) {
            Err(_) => {
                state = "todo";
                lines.push("モデルの割り当てをまだ書いていない".to_string());
            }
            Ok(t) => match Manifest::parse(&t) {
                Err(e) => {
                    state = "todo";
                    lines.push(format!("{e:#}"));
                }
                Ok(m) => {
                    for (role, ids, label) in [("planner", &m.planner, "計画役"), ("worker", &m.worker, "作業役"), ("verifier", &m.verifier, "検証役")] {
                        if ids.is_empty() {
                            state = "todo";
                            lines.push(format!("{label}({role})にモデルを割り当てていない"));
                        } else {
                            let names: Vec<String> = ids.iter().filter_map(|i| m.get(i)).map(|d| d.api_model.clone().unwrap_or_else(|| d.id.clone())).collect();
                            lines.push(format!("{label}: {}", names.join(", ")));
                        }
                    }
                    if m.models.iter().any(|d| d.provider == "openai_siwc") {
                        match std::fs::metadata(p.base.join("secrets").join("openai_siwc.json")) {
                            Ok(_) => lines.push("Sign in with ChatGPT: ログイン済み".to_string()),
                            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                                lines.push("Sign in with ChatGPT: ここからは確かめられない(認証情報は root だけが読める)".to_string());
                                cmds.push(format!("sudo bin/yatimata login status{cfg_flag}"));
                            }
                            Err(_) => {
                                if state == "ok" {
                                    state = "todo";
                                }
                                lines.push("Sign in with ChatGPT: まだログインしていない。戻り先は 127.0.0.1:1455 なので、別の PC からは先に ssh -L 1455:127.0.0.1:1455 <このホスト> で転送する".to_string());
                                cmds.push(format!("sudo bin/yatimata login openai{cfg_flag}"));
                            }
                        }
                    }
                    for d in m.models.iter().filter(|d| d.auth_env.is_some()) {
                        lines.push(format!("{}: 鍵は環境変数 {} から Gateway だけが読む", d.id, d.auth_env.as_deref().unwrap_or("")));
                    }
                }
            },
        }
        out.push(step("models", "モデル", state, lines, cmds));
    }

    // 5. 起動
    let up = rpc::call(&p.kernel_sock, "status", json!({}), Duration::from_secs(3));
    {
        let (state, lines, cmds) = match &up {
            Ok(_) => ("ok", vec!["核が動いている".to_string()], vec![]),
            Err(_) => {
                let mut lines = vec!["核がまだ動いていない".to_string()];
                if let Err(e) = &p.cfg {
                    lines.push(format!("harness.toml: {e}"));
                }
                let up_cmd = if cfg_flag.is_empty() { "scripts/up.sh".to_string() } else { format!("YATI_CONFIG={} scripts/up.sh", ctx.config.display()) };
                ("todo", lines, vec![up_cmd])
            }
        };
        out.push(step("start", "起動", state, lines, cmds));
    }

    // 6. 最初の実行
    {
        let run = up.ok().and_then(|_| rpc::call(&p.kernel_sock, "console.view", json!({}), Duration::from_secs(5)).ok()).map(|v| v["run"].clone());
        let (state, lines) = match run {
            Some(r) if !r.is_null() => ("ok", vec![format!("実行 {} がある。実行画面で見られる", r["id"].as_str().unwrap_or(""))]),
            Some(_) => ("todo", vec!["まだ実行がない。目的を書いて始める".to_string()]),
            None => ("todo", vec!["核を起動してから".to_string()]),
        };
        let goal = if passive_only() { "許可した範囲の電波を受信だけで調べ、見えたものをまとめる" } else { "<調べたいこと>" };
        out.push(step("run", "最初の実行", state, lines, vec![format!("bin/yatimata run start{cfg_flag} --goal \"{goal}\""), format!("bin/yatimata run stop{cfg_flag}")]));
    }
    out
}

/// 画面に渡す全体。
pub fn state(ctx: &Ctx) -> Value {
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
            "monitor_wifi_survey": get("monitor", "wifi_survey"), "monitor_ble_adv": get("monitor", "ble_adv"),
        },
        "models": models.map(|m| json!({
            "models": m.models.iter().map(|d| json!({"id": d.id, "provider": d.provider, "api_model": d.api_model.clone().unwrap_or_else(|| d.id.clone()), "family": d.family})).collect::<Vec<_>>(),
        })),
    })
}

// ---------- 書き込み ----------

/// 置き換える前の中身を控えに残してから、書き込む。
fn write_file(path: &Path, text: &str) -> Result<Option<String>> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("{} を作れない", dir.display()))?;
    }
    let mut backup = None;
    if let Ok(old) = std::fs::read_to_string(path) {
        if old == text {
            return Ok(None);
        }
        let b = PathBuf::from(format!("{}.bak-{}", path.display(), util::utc_ns() / 1_000_000_000));
        std::fs::write(&b, old).with_context(|| format!("控え {} を書けない", b.display()))?;
        backup = b.file_name().map(|n| n.to_string_lossy().to_string());
    }
    let tmp = PathBuf::from(format!("{}.tmp-{}", path.display(), std::process::id()));
    std::fs::write(&tmp, text).with_context(|| format!("{} を書けない", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("{} を置けない", path.display()))?;
    Ok(backup)
}

/// まだ無い設定ファイルを、ひな形から作る。あるものには触らない。
fn init_files(p: &Paths) -> Result<Vec<String>> {
    let mut made = Vec::new();
    // SAFETY: getuid は失敗しない。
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
        _ => bail!("{what} は並びで渡す"),
    };
    if a.len() > max {
        bail!("{what} が多すぎる(最大 {max})");
    }
    a.iter().map(|x| x.as_str().map(|s| s.trim().to_string()).ok_or_else(|| anyhow!("{what} に文字列でないものがある"))).collect()
}

/// `[[device]]` の 1 件を書く。手で書いた項目(ほかの種類の機材)もそのまま出せるように、表から組み立てる。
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

/// 選んだ機材を devices.toml に書く。Wi-Fi と HackRF の項目だけを入れ替え、ほかの種類の項目は残す。
/// ドライバ名と MAC は、ブラウザから受け取らず、ここで sysfs から読み直す。
pub fn write_devices(ctx: &Ctx, body: &Value) -> Result<Value> {
    let p = ctx.paths();
    let ifaces = str_list(&body["wifi"], "wifi", 8)?;
    let serials = str_list(&body["hackrf"], "hackrf", 8)?;
    let found = find_wifi();
    let sdr = find_hackrf();
    let old = device_rows(&p.devices);
    let keep: Vec<&toml::Table> = old.iter().filter(|r| !matches!(s(r, "kind"), "wifi_monitor" | "hackrf")).collect();
    let mut text = String::from(
        "# 核の下につながる機材。`yatimata setup` が書いた。\n# expect_* は取り違えの防止。ドライバ名と MAC が一致しないとき、核はその機材を使わない。\n",
    );
    for (i, iface) in ifaces.iter().enumerate() {
        let w = found.iter().find(|w| &w.iface == iface).ok_or_else(|| anyhow!("Wi-Fi アダプタ {iface} が見つからない"))?;
        if let Some(why) = &w.busy {
            bail!("{iface} は選べない: {why}");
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
        text.push_str("\n# USB Wi-Fi アダプタ。モニターモードで受信専用。\n");
        text.push_str(&device_block(&t));
    }
    for (i, serial) in serials.iter().enumerate() {
        if !sdr.contains(serial) {
            bail!("HackRF One {serial} が見つからない");
        }
        let mut t = toml::Table::new();
        t.insert("id".into(), format!("sdr{i}").into());
        t.insert("kind".into(), "hackrf".into());
        t.insert("serial".into(), serial.clone().into());
        text.push_str("\n# HackRF One。受信専用。\n");
        text.push_str(&device_block(&t));
    }
    for r in keep {
        text.push('\n');
        text.push_str(&device_block(r));
    }
    DeviceRegistry::parse(&text, &p.base).context("書こうとした機材の設定が通らない")?;
    let made = init_files(&p)?;
    let backup = write_file(&p.devices, &text)?;
    Ok(json!({"written": "devices.toml", "backup": backup, "created": made}))
}

/// 許可範囲を書く。対象と電波の範囲だけを入れ替え、上限・要件・復旧手順・表示名は残す。
/// 新しく作るときの副作用の上限は "passive"(受信専用)。
pub fn write_scope(ctx: &Ctx, body: &Value) -> Result<Value> {
    if body["authorized"] != json!(true) {
        bail!("自分が検査する権限を持つ機材だけを書いた、という確認が要る");
    }
    let p = ctx.paths();
    let mac_list = |v: &Value, what: &str| -> Result<Vec<toml::Value>> {
        str_list(v, what, 64)?.iter().map(|m| util::normalize_mac(m).map(|m| toml::Value::String(m.to_ascii_uppercase())).ok_or_else(|| anyhow!("{what} に MAC アドレスでないものがある: {m:?}"))).collect()
    };
    let bssid = mac_list(&body["bssid"], "BSSID")?;
    let mac = mac_list(&body["mac"], "MAC")?;
    let channels: Vec<toml::Value> = match &body["channels"] {
        Value::Null => vec![],
        Value::Array(a) => a.iter().map(|c| c.as_i64().map(toml::Value::Integer).ok_or_else(|| anyhow!("チャンネルは数で渡す"))).collect::<Result<_>>()?,
        _ => bail!("チャンネルは並びで渡す"),
    };
    let ranges: Vec<toml::Value> = match &body["sdr_rx_mhz"] {
        Value::Null => vec![],
        Value::Array(a) => a
            .iter()
            .map(|r| match (r[0].as_f64(), r[1].as_f64()) {
                (Some(lo), Some(hi)) => Ok(toml::Value::Array(vec![toml::Value::Float(lo), toml::Value::Float(hi)])),
                _ => Err(anyhow!("受信の範囲は [下限, 上限](MHz)で渡す")),
            })
            .collect::<Result<_>>()?,
        _ => bail!("受信の範囲は並びで渡す"),
    };
    let mut doc = match std::fs::read_to_string(&p.scope) {
        Ok(t) => toml::from_str::<toml::Table>(&t).context("いまの scope.toml を読めない。手で直すか、退けてからやり直すこと")?,
        Err(_) => toml::Table::new(),
    };
    let table = |doc: &mut toml::Table, k: &str| -> Result<()> {
        if !doc.contains_key(k) {
            doc.insert(k.to_string(), toml::Value::Table(toml::Table::new()));
        }
        doc[k].as_table().map(|_| ()).ok_or_else(|| anyhow!("scope.toml の {k} が表でない"))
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
    // モニターで、対象のほかに見せてよいもの。画面から渡されたときだけ書き換える。
    for (key, field) in [("monitor_wifi_survey", "wifi_survey"), ("monitor_ble_adv", "ble_adv")] {
        if let Some(on) = body[key].as_bool() {
            table(&mut doc, "monitor")?;
            doc["monitor"].as_table_mut().unwrap().insert(field.into(), on.into());
        }
    }
    let d = doc["data"].as_table_mut().unwrap();
    if !d.contains_key("default_class") {
        d.insert("default_class".into(), "restricted".into());
    }
    let text = format!(
        "# 許可範囲。オペレーターが書く。モデルには書けない。`yatimata setup` が書いた。\n# ここに無い対象・帯域・副作用は、モデルの判断に関係なく機械的に拒否される。\n# 書いてよいのは、自分が検査する権限を持つ機材だけ。\n\n{}",
        toml::to_string(&doc).context("許可範囲を書き出せない")?
    );
    Scope::parse(&text)?;
    let made = init_files(&p)?;
    let backup = write_file(&p.scope, &text)?;
    Ok(json!({"written": "scope.toml", "backup": backup, "created": made}))
}

/// モデルの割り当てを、ひな形(Sign in with ChatGPT で 3 役とアシスタント)から書く。
/// すでにあるときは、`replace` を付けたときだけ置き換える。
pub fn write_models(ctx: &Ctx, body: &Value) -> Result<Value> {
    let p = ctx.paths();
    if p.models.exists() && body["replace"] != json!(true) {
        bail!("models.toml がすでにある。置き換えるなら、置き換えを選ぶこと");
    }
    let mut doc: toml::Table = toml::from_str(EX_MODELS).context("ひな形が読めない")?;
    // 役ごとのモデル名を変えたいとき。名前はそのまま接続先に渡すだけなので、文字の種類だけ確かめる。
    if let Some(names) = body["api_models"].as_object() {
        let list = doc.get_mut("model").and_then(|m| m.as_array_mut()).ok_or_else(|| anyhow!("ひな形に model がない"))?;
        for (id, name) in names {
            let name = name.as_str().map(str::trim).unwrap_or("");
            if name.is_empty() {
                continue;
            }
            if name.len() > 80 || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '/')) {
                bail!("モデル名に使えない文字がある: {name:?}");
            }
            if let Some(m) = list.iter_mut().filter_map(|m| m.as_table_mut()).find(|m| m.get("id").and_then(|v| v.as_str()) == Some(id.as_str())) {
                m.insert("api_model".into(), name.into());
            }
        }
    }
    let changed = body["api_models"].as_object().map(|o| o.values().any(|v| v.as_str().map(|s| !s.trim().is_empty()).unwrap_or(false))).unwrap_or(false);
    let text = if changed {
        format!("# モデルの割り当て表。`yatimata setup` が書いた。説明つきのひな形は config.example/models.toml。\n# 認証情報はこのファイルに書かない。\n\n{}", toml::to_string(&doc)?)
    } else {
        EX_MODELS.to_string()
    };
    Manifest::parse(&text)?;
    let made = init_files(&p)?;
    let backup = write_file(&p.models, &text)?;
    Ok(json!({"written": "models.toml", "backup": backup, "created": made}))
}

/// ひな形のモデル(画面の入力欄の初期値)。
pub fn model_template() -> Value {
    let m = Manifest::parse(EX_MODELS).ok();
    json!(m.map(|m| m.models.iter().map(|d| json!({"id": d.id, "api_model": d.api_model.clone().unwrap_or_else(|| d.id.clone()), "family": d.family})).collect::<Vec<_>>()).unwrap_or_default())
}

/// `yatimata doctor` の出力。
pub fn doctor(ctx: &Ctx) -> (String, bool) {
    let mut out = String::new();
    let mut all = true;
    for st in steps(ctx) {
        let mark = match st["state"].as_str() {
            Some("ok") => "済",
            Some("warn") => "注",
            _ => "未",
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
        // ひな形の許可範囲は対象が空なので、そのままでは通らない(既定で全許可にしない)。
        assert!(Scope::parse(include_str!("../config.example/scope.toml")).is_err());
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
        // HackRF だけで始める人: 対象は無く、受信してよい範囲だけ。
        write_scope(&c, &json!({"sdr_rx_mhz": [[2400, 2483.5]], "authorized": true})).unwrap();
        let sc = Scope::parse(&std::fs::read_to_string(d.join("config/scope.toml")).unwrap()).unwrap();
        assert!(sc.bssid.is_empty() && sc.sdr_rx_mhz.len() == 1);
        assert_eq!(sc.max_effect.as_str(), "passive");
        assert!(!sc.monitor_wifi_survey && !sc.monitor_ble_adv, "モニターの追加の許しは、既定では付けない");
        write_scope(&c, &json!({"sdr_rx_mhz": [[2400, 2483.5]], "monitor_wifi_survey": true, "monitor_ble_adv": true, "authorized": true})).unwrap();
        let sc = Scope::parse(&std::fs::read_to_string(d.join("config/scope.toml")).unwrap()).unwrap();
        assert!(sc.monitor_wifi_survey && sc.monitor_ble_adv);
        // 渡さなければ、前の設定のまま。
        write_scope(&c, &json!({"sdr_rx_mhz": [[2400, 2483.5]], "authorized": true})).unwrap();
        assert!(Scope::parse(&std::fs::read_to_string(d.join("config/scope.toml")).unwrap()).unwrap().monitor_ble_adv);
        // 対象も範囲も無いものは、書かない。
        assert!(write_scope(&c, &json!({"authorized": true})).is_err());
        // 公開版のビルドでは、手で上げた上限も、画面から書くときに passive へ戻す。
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
        // 承認は空のまま。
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
        // 上限は、模擬ターゲット入りのビルドでは残し、公開版(受信専用)では passive に戻す。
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
            // 公開版には模擬ターゲットのドライバが無い。通らない設定は書かず、元の中身も変えない。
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
        assert!(text.contains("許可範囲") && text.contains("[未]"));
        std::fs::remove_dir_all(&d).ok();
    }
}
