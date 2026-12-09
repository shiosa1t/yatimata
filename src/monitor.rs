//! Monitor: keeps receiving with the registered Wi-Fi adapter and HackRF and shows what is on the air right now.
//!
//! A device-level service (`yatimata monitord`) that belongs to no project and runs apart from any kernel. Rules:
//! - Receive only, and only within the ranges in `config/monitor.toml`. Listing nearby APs and decoding BLE
//!   advertising are opt-in there; otherwise Wi-Fi shows only the BSSIDs listed as own APs.
//! - Only headlines are kept (identifier, name, strength, count), in memory, until stop. Frame and IQ contents are dropped once read.
//! - Devices are shared exclusively with the project kernels. While a kernel uses a device, the monitor pauses on it.

use crate::ble;
use crate::config::Config;
use crate::drivers::{hackrf, pcap, wifi, DeviceRegistry};
use crate::util;
use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

// ---------- Settings (config/monitor.toml) ----------

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct WifiFile {
    #[serde(default)]
    channels: Vec<u32>,
    /// List every AP heard, not only own ones.
    #[serde(default)]
    survey: bool,
    /// BSSIDs of own APs. Marked in the list; with `survey = false`, the only ones shown.
    #[serde(default)]
    mine: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct SdrFile {
    /// Frequency ranges that may be received (MHz, [low, high]).
    #[serde(default)]
    rx_mhz: Vec<[f64; 2]>,
    #[serde(default)]
    ble_adv: bool,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct MonitorFile {
    #[serde(default)]
    wifi: WifiFile,
    #[serde(default)]
    sdr: SdrFile,
}

/// What the monitor may receive. Written by the operator.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MonitorCfg {
    pub channels: Vec<u32>,
    pub survey: bool,
    pub mine: Vec<String>,
    pub rx_mhz: Vec<(f64, f64)>,
    pub ble_adv: bool,
}

impl MonitorCfg {
    pub fn parse(text: &str) -> Result<MonitorCfg> {
        let f: MonitorFile = toml::from_str(text).context("monitor.toml is malformed")?;
        if f.wifi.channels.len() > 40 || f.sdr.rx_mhz.len() > 8 || f.wifi.mine.len() > 64 {
            bail!("too many entries in monitor.toml");
        }
        for ch in &f.wifi.channels {
            if crate::scope::wifi_channel_mhz(*ch).is_none() {
                bail!("wifi.channels has an unsupported channel: {ch}");
            }
        }
        let mine = f.wifi.mine.iter().map(|m| util::normalize_mac(m).ok_or_else(|| anyhow!("wifi.mine: not a MAC address: {m:?}"))).collect::<Result<Vec<_>>>()?;
        let mut rx = Vec::new();
        for r in &f.sdr.rx_mhz {
            if !(r[0].is_finite() && r[1].is_finite()) || r[0] <= 0.0 || r[1] <= r[0] || r[1] > 7250.0 {
                bail!("sdr.rx_mhz has an invalid range: {r:?}");
            }
            rx.push((r[0], r[1]));
        }
        Ok(MonitorCfg { channels: f.wifi.channels, survey: f.wifi.survey, mine, rx_mhz: rx, ble_adv: f.sdr.ble_adv })
    }

    /// Without the file, a configuration that receives nothing.
    pub fn load(path: &Path) -> Result<MonitorCfg> {
        match std::fs::read_to_string(path) {
            Ok(t) => Self::parse(&t),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(MonitorCfg::default()),
            Err(e) => Err(anyhow!("cannot read {}: {e}", path.display())),
        }
    }

    fn rf_allows(&self, lo: f64, hi: f64) -> bool {
        self.rx_mhz.iter().any(|(a, b)| lo >= *a && hi <= *b)
    }

    fn is_mine(&self, bssid: &str) -> bool {
        self.mine.iter().any(|x| x.eq_ignore_ascii_case(bssid))
    }
}

/// Where the monitor settings live: next to the global devices file.
pub fn config_path(cfg: &Config) -> PathBuf {
    cfg.devices_path.with_file_name("monitor.toml")
}

/// Socket of the monitor service.
pub fn socket_path(cfg: &Config) -> PathBuf {
    cfg.kernel_socket().with_file_name("monitor.sock")
}

const SPECTRUM_ROWS: usize = 80;
/// Maximum entries per list, and how long an entry stays after it was last seen.
const MAX_ENTRIES: usize = 300;
const FORGET_AFTER_MS: i64 = 180_000;
const WIFI_DWELL: Duration = Duration::from_millis(1300);
/// BLE capture: 0.25 s at 4 Msps.
const BLE_RATE: u32 = 4_000_000;
const BLE_SAMPLES: u64 = 1_000_000;

#[derive(Default, Clone)]
struct Source {
    /// "off" (not used) / "ok" / "paused" (yielding the device) / "error"
    state: &'static str,
    detail: String,
    last_ok_ms: Option<i64>,
    cycles: u64,
}

#[derive(Clone)]
struct Ap {
    ssid: String,
    channel: Option<u32>,
    signal_dbm: Option<i8>,
    security: &'static str,
    beacons: u64,
    last_ms: i64,
}

#[derive(Clone)]
struct BleDev {
    random: bool,
    name: Option<String>,
    pdu_type: u8,
    power_dbfs: f32,
    channel: u8,
    packets: u64,
    last_ms: i64,
}

#[derive(Default)]
struct Inner {
    cancel: Option<Arc<AtomicBool>>,
    by: String,
    started_utc_ns: i64,
    sources: BTreeMap<&'static str, Source>,
    freqs_hz: Vec<i64>,
    rows: VecDeque<(i64, Vec<f32>)>,
    aps: BTreeMap<String, Ap>,
    ble: BTreeMap<String, BleDev>,
    ble_packets: u64,
    ble_no_addr: u64,
}

/// The monitor service. Devices and settings are re-read on every start.
pub struct Service {
    /// For the console's settings assistant: where the global model assignment and credentials are.
    models_path: PathBuf,
    cred_base: PathBuf,
    assist_calls: Mutex<Vec<std::time::Instant>>,
    base: PathBuf,
    devices_path: PathBuf,
    cfg_path: PathBuf,
    /// Devices and settings used by the capture that is running now.
    live: Mutex<Option<(Arc<DeviceRegistry>, Arc<MonitorCfg>)>>,
    inner: Mutex<Inner>,
}

fn sleep_unless(cancel: &AtomicBool, ms: u64) {
    let mut left = ms;
    while left > 0 && !cancel.load(Ordering::SeqCst) {
        let step = left.min(100);
        std::thread::sleep(Duration::from_millis(step));
        left -= step;
    }
}

/// Advertising channels that may be received: enabled, and with the whole captured band (centre ± half) inside a range.
fn ble_channels(cfg: &MonitorCfg) -> Vec<(u8, u32)> {
    if !cfg.ble_adv {
        return Vec::new();
    }
    let half = BLE_RATE as f64 / 2e6;
    ble::ADV_CHANNELS.iter().copied().filter(|(_, mhz)| cfg.rf_allows(*mhz as f64 - half, *mhz as f64 + half)).collect()
}

impl Service {
    pub fn new(cfg: &Config) -> Service {
        Service { models_path: cfg.models_path.clone(), cred_base: cfg.cred_base(), assist_calls: Mutex::new(Vec::new()), base: cfg.base.clone(), devices_path: cfg.devices_path.clone(), cfg_path: config_path(cfg), live: Mutex::new(None), inner: Mutex::new(Inner::default()) }
    }

    fn set(&self, name: &'static str, state: &'static str, detail: impl Into<String>) {
        let mut g = self.inner.lock().unwrap();
        let s = g.sources.entry(name).or_default();
        s.state = state;
        s.detail = detail.into();
        if state == "ok" {
            s.last_ok_ms = Some(util::mono_ms());
            s.cycles += 1;
        }
    }

    pub fn running(&self) -> bool {
        self.inner.lock().unwrap().cancel.is_some()
    }

    /// Stop. Does nothing when not running. Also stops capture tools in progress and removes the monitor interface.
    pub fn stop(&self, by: &str) -> bool {
        let cancel = {
            let mut g = self.inner.lock().unwrap();
            let c = g.cancel.take();
            // The lists are not kept.
            g.aps.clear();
            g.ble.clear();
            g.rows.clear();
            g.freqs_hz.clear();
            g.sources.clear();
            g.ble_packets = 0;
            g.ble_no_addr = 0;
            c
        };
        let Some(c) = cancel else { return false };
        c.store(true, Ordering::SeqCst);
        if let Some((devices, _)) = self.live.lock().unwrap().take() {
            // Stop only our own capture tools (tools a kernel runs on the same device are left alone).
            crate::drivers::proc::kill_all();
            for kind in [wifi::KIND, hackrf::KIND] {
                if let Some(d) = devices.first_of_kind(kind) {
                    if let Some(_guard) = devices.try_lock(d.id()) {
                        d.stop().ok();
                    }
                }
            }
        }
        eprintln!("[monitor] stopped (by {by})");
        true
    }

    /// Start. Does nothing when already running.
    pub fn start(self: &Arc<Self>, by: &str) -> Result<bool> {
        if self.running() {
            return Ok(false);
        }
        let devices = Arc::new(DeviceRegistry::load(&self.devices_path, &self.base)?);
        let cfg = Arc::new(MonitorCfg::load(&self.cfg_path)?);
        let sdr = devices.first_of_kind(hackrf::KIND).map(|d| d.id().to_string());
        let wifi_dev = devices.first_of_kind(wifi::KIND).map(|d| d.id().to_string());
        if sdr.is_none() && wifi_dev.is_none() {
            bail!("No monitor device (Wi-Fi adapter or HackRF One) is registered in global settings");
        }
        if cfg.channels.is_empty() && cfg.rx_mhz.is_empty() {
            bail!("No monitor range (channels or frequencies) is set in global settings");
        }
        let cancel = Arc::new(AtomicBool::new(false));
        {
            let mut g = self.inner.lock().unwrap();
            if g.cancel.is_some() {
                return Ok(false);
            }
            g.cancel = Some(cancel.clone());
            g.by = by.to_string();
            g.started_utc_ns = util::utc_ns();
            g.sources.clear();
        }
        *self.live.lock().unwrap() = Some((devices.clone(), cfg.clone()));
        eprintln!("[monitor] started (by {by}): channels {:?}, nearby APs {}, ranges {:?}, BLE advertising {}", cfg.channels, cfg.survey, cfg.rx_mhz, cfg.ble_adv);
        match sdr {
            Some(id) if !cfg.rx_mhz.is_empty() => {
                self.set("sdr", "paused", "starting");
                let ble_off = if !cfg.ble_adv {
                    "BLE advertising is not enabled"
                } else if ble_channels(&cfg).is_empty() {
                    "no advertising channel (2402 / 2426 / 2480 MHz) is inside the ranges"
                } else {
                    "starting"
                };
                self.set("ble", if ble_channels(&cfg).is_empty() { "off" } else { "paused" }, ble_off);
                let (me, d, c, x) = (self.clone(), devices.clone(), cfg.clone(), cancel.clone());
                std::thread::spawn(move || sdr_loop(&me, &d, &c, &id, &x));
            }
            Some(_) => {
                self.set("sdr", "off", "no frequency range set");
                self.set("ble", "off", "no frequency range set");
            }
            None => {
                self.set("sdr", "off", "no HackRF One registered");
                self.set("ble", "off", "no HackRF One registered");
            }
        }
        match wifi_dev {
            Some(_) if cfg.channels.is_empty() => self.set("wifi", "off", "no channels set"),
            Some(_) if !cfg.survey && cfg.mine.is_empty() => self.set("wifi", "off", "no own APs listed and the survey is off"),
            Some(id) => {
                self.set("wifi", "paused", "starting");
                let (me, d, c) = (self.clone(), devices, cfg);
                std::thread::spawn(move || wifi_loop(&me, &d, &c, &id, &cancel));
            }
            None => self.set("wifi", "off", "no Wi-Fi adapter registered"),
        }
        Ok(true)
    }

    /// The shape handed to the console.
    pub fn view(&self) -> Value {
        // Show the current settings even while stopped.
        let (devices, cfg) = match self.live.lock().unwrap().clone() {
            Some(x) => x,
            None => (
                Arc::new(DeviceRegistry::load(&self.devices_path, &self.base).unwrap_or_else(|_| DeviceRegistry::empty())),
                Arc::new(MonitorCfg::load(&self.cfg_path).unwrap_or_default()),
            ),
        };
        let g = self.inner.lock().unwrap();
        let now = util::mono_ms();
        let src = |name: &str| -> Value {
            match g.sources.get(name) {
                Some(s) => json!({"state": s.state, "detail": s.detail, "ago_ms": s.last_ok_ms.map(|t| now - t), "cycles": s.cycles}),
                None => json!({"state": "off", "detail": "", "ago_ms": null, "cycles": 0}),
            }
        };
        let mut aps: Vec<Value> = g
            .aps
            .iter()
            .map(|(b, a)| json!({"bssid": b, "ssid": a.ssid, "channel": a.channel, "signal_dbm": a.signal_dbm, "security": a.security,
                                 "beacons": a.beacons, "ago_ms": now - a.last_ms, "target": cfg.is_mine(b)}))
            .collect();
        aps.sort_by_key(|a| (!a["target"].as_bool().unwrap_or(false), -a["signal_dbm"].as_i64().unwrap_or(-200)));
        let mut bles: Vec<Value> = g
            .ble
            .iter()
            .map(|(addr, d)| json!({"addr": addr, "random": d.random, "name": d.name, "pdu": ble::pdu_name(d.pdu_type), "power_dbfs": (d.power_dbfs as f64 * 10.0).round() / 10.0,
                                    "channel": d.channel, "packets": d.packets, "ago_ms": now - d.last_ms}))
            .collect();
        bles.sort_by(|a, b| b["power_dbfs"].as_f64().partial_cmp(&a["power_dbfs"].as_f64()).unwrap_or(std::cmp::Ordering::Equal));
        let has = |kind: &str| devices.first_of_kind(kind).is_some();
        json!({
            "running": g.cancel.is_some(),
            "by": g.by,
            "started_utc_ns": if g.cancel.is_some() { json!(g.started_utc_ns) } else { Value::Null },
            "allowed": {
                "wifi_survey": cfg.survey,
                "ble_adv": cfg.ble_adv,
                "channels": cfg.channels,
                "bssid": cfg.mine,
                "sdr_rx_mhz": cfg.rx_mhz.iter().map(|(a, b)| json!([a, b])).collect::<Vec<_>>(),
                "ble_channels": ble_channels(&cfg).iter().map(|(c, f)| json!({"channel": c, "mhz": f})).collect::<Vec<_>>(),
                "wifi_marks": cfg.channels.iter().filter_map(|c| crate::scope::wifi_channel_mhz(*c).map(|f| json!({"channel": c, "mhz": f}))).collect::<Vec<_>>(),
                "devices": {"wifi": has(wifi::KIND), "sdr": has(hackrf::KIND)},
            },
            "sources": {"sdr": src("sdr"), "wifi": src("wifi"), "ble": src("ble")},
            "spectrum": {
                "freqs_mhz": g.freqs_hz.iter().map(|f| *f as f64 / 1e6).collect::<Vec<_>>(),
                "rows": g.rows.iter().map(|(t, r)| json!({"t_ms": t, "db": r})).collect::<Vec<_>>(),
            },
            "aps": aps,
            "ble": bles,
            "ble_packets": g.ble_packets,
            "ble_no_addr": g.ble_no_addr,
        })
    }
}

fn sdr_loop(m: &Service, devices: &DeviceRegistry, cfg: &MonitorCfg, dev_id: &str, cancel: &AtomicBool) {
    let ble_ch = ble_channels(cfg);
    let mut turn = 0usize;
    while !cancel.load(Ordering::SeqCst) {
        // While a project kernel is using the same device, pause instead of waiting.
        let Some(guard) = devices.try_lock(dev_id) else {
            m.set("sdr", "paused", "device in use by a project");
            if !ble_ch.is_empty() {
                m.set("ble", "paused", "device in use by a project");
            }
            sleep_unless(cancel, 500);
            continue;
        };
        let Some(dev) = devices.downcast::<hackrf::HackRf>(dev_id) else {
            m.set("sdr", "off", "simulated device");
            m.set("ble", "off", "simulated device");
            return;
        };
        // The ranges are merged onto one axis.
        let mut bins: Vec<(f64, f64)> = Vec::new();
        let mut err = None;
        for (lo, hi) in &cfg.rx_mhz {
            match hackrf::monitor_sweep(dev, lo * 1e6, hi * 1e6, cancel) {
                Ok(b) => bins.extend(b),
                Err(e) => err = Some(format!("{e:#}")),
            }
        }
        if cancel.load(Ordering::SeqCst) {
            break;
        }
        if bins.is_empty() {
            m.set("sdr", "error", err.unwrap_or_else(|| "the sweep returned nothing".into()));
        } else {
            bins.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap());
            let freqs: Vec<i64> = bins.iter().map(|b| b.0 as i64).collect();
            let row: Vec<f32> = bins.iter().map(|b| (b.1 * 10.0).round() as f32 / 10.0).collect();
            let mut g = m.inner.lock().unwrap();
            if g.cancel.is_some() {
                if g.freqs_hz != freqs {
                    g.freqs_hz = freqs;
                    g.rows.clear();
                }
                g.rows.push_back((util::utc_ns() / 1_000_000, row));
                while g.rows.len() > SPECTRUM_ROWS {
                    g.rows.pop_front();
                }
            }
            drop(g);
            m.set("sdr", "ok", "");
        }
        // BLE advertising: one channel per cycle.
        if !ble_ch.is_empty() && !cancel.load(Ordering::SeqCst) {
            let (ch, mhz) = ble_ch[turn % ble_ch.len()];
            turn += 1;
            match hackrf::monitor_iq(dev, mhz as u64 * 1_000_000, BLE_RATE, BLE_SAMPLES, cancel) {
                Ok(iq) => {
                    let found = ble::demod(&iq, (BLE_RATE / 1_000_000) as usize, ch);
                    drop(iq);
                    let now = util::mono_ms();
                    let mut g = m.inner.lock().unwrap();
                    if g.cancel.is_some() {
                        for a in found {
                            g.ble_packets += 1;
                            let Some(addr) = a.addr else {
                                g.ble_no_addr += 1;
                                continue;
                            };
                            if g.ble.len() >= MAX_ENTRIES && !g.ble.contains_key(&addr) {
                                continue;
                            }
                            let e = g.ble.entry(addr).or_insert(BleDev { random: a.addr_random, name: None, pdu_type: a.pdu_type, power_dbfs: a.power_dbfs, channel: a.channel, packets: 0, last_ms: now });
                            e.packets += 1;
                            e.last_ms = now;
                            e.power_dbfs = a.power_dbfs;
                            e.channel = a.channel;
                            e.pdu_type = a.pdu_type;
                            if a.name.is_some() {
                                e.name = a.name;
                            }
                        }
                        g.ble.retain(|_, d| now - d.last_ms < FORGET_AFTER_MS);
                    }
                    drop(g);
                    m.set("ble", "ok", "");
                }
                Err(e) => {
                    if !cancel.load(Ordering::SeqCst) {
                        m.set("ble", "error", format!("{e:#}"));
                    }
                }
            }
        }
        drop(guard);
        sleep_unless(cancel, 300);
    }
}

fn wifi_loop(m: &Service, devices: &DeviceRegistry, cfg: &MonitorCfg, dev_id: &str, cancel: &AtomicBool) {
    let survey = cfg.survey;
    let only: Option<&[String]> = if survey { None } else { Some(&cfg.mine) };
    let mut turn = 0usize;
    while !cancel.load(Ordering::SeqCst) {
        let Some(guard) = devices.try_lock(dev_id) else {
            m.set("wifi", "paused", "device in use by a project");
            sleep_unless(cancel, 500);
            continue;
        };
        let Some(dev) = devices.downcast::<wifi::WifiAdapter>(dev_id) else {
            m.set("wifi", "off", "simulated device");
            return;
        };
        let channel = cfg.channels[turn % cfg.channels.len()];
        turn += 1;
        let got = wifi::survey(dev, channel, WIFI_DWELL, only, cancel).and_then(|d| pcap::beacons(&d));
        drop(guard);
        match got {
            Ok(list) => {
                let now = util::mono_ms();
                let mut g = m.inner.lock().unwrap();
                if g.cancel.is_some() {
                    for b in list {
                        // When the survey is off, keep only own APs here as well as in the capture filter.
                        if !survey && !cfg.is_mine(&b.bssid) {
                            continue;
                        }
                        if g.aps.len() >= MAX_ENTRIES && !g.aps.contains_key(&b.bssid) {
                            continue;
                        }
                        let e = g.aps.entry(b.bssid).or_insert(Ap { ssid: String::new(), channel: None, signal_dbm: None, security: b.security, beacons: 0, last_ms: now });
                        e.beacons += 1;
                        e.last_ms = now;
                        e.security = b.security;
                        // A beacon can leak in from a neighbouring channel. Prefer the channel it announces.
                        e.channel = b.channel.or(Some(channel));
                        if b.signal_dbm.is_some() {
                            e.signal_dbm = b.signal_dbm;
                        }
                        if !b.ssid.is_empty() {
                            e.ssid = b.ssid;
                        }
                    }
                    g.aps.retain(|_, a| now - a.last_ms < FORGET_AFTER_MS);
                }
                drop(g);
                m.set("wifi", "ok", format!("ch {channel}"));
            }
            Err(e) => {
                if !cancel.load(Ordering::SeqCst) {
                    m.set("wifi", "error", format!("{e:#}"));
                    sleep_unless(cancel, 2000);
                }
            }
        }
        sleep_unless(cancel, 200);
    }
}

// ---------- Service (yatimata monitord) ----------

fn peer_uid(s: &UnixStream) -> Option<u32> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: cred and len are valid for writes and correctly sized.
    let rc = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, &mut cred as *mut _ as *mut libc::c_void, &mut len) };
    (rc == 0).then_some(cred.uid)
}

/// Answer one request. Only operators may call (root, the user running this service, `[operator] uids`).
pub fn dispatch(svc: &Arc<Service>, operators: &[u32], method: &str, params: &Value, uid: Option<u32>) -> Result<Value> {
    let by = match uid {
        Some(u) if operators.contains(&u) => format!("operator(uid={u})"),
        _ => bail!("operators only"),
    };
    match method {
        "monitor.view" => Ok(svc.view()),
        "monitor.start" => Ok(json!({"started": svc.start(&by)?, "running": true})),
        "monitor.stop" => Ok(json!({"stopped": svc.stop(&by), "running": false})),
        // The settings assistant of the console. This service holds the credentials (it runs as root);
        // the console does not. At most 30 calls per 10 minutes.
        "assist.call" => {
            {
                let mut recent = svc.assist_calls.lock().unwrap();
                let now = std::time::Instant::now();
                recent.retain(|t| now.duration_since(*t) < Duration::from_secs(600));
                if recent.len() >= 30 {
                    bail!("too many assistant calls; try again in a few minutes");
                }
                recent.push(now);
            }
            let r = crate::gateway::host_assistant_call(&svc.models_path, &svc.cred_base, params);
            match &r {
                Ok(v) => eprintln!("[assist] model call by {by}: {} tokens, {}", v["tokens"], v["stop_reason"].as_str().unwrap_or("")),
                Err(e) => eprintln!("[assist] model call by {by} failed: {e:#}"),
            }
            r
        }
        other => bail!("unknown method: {other}"),
    }
}

/// Run the monitor service. Listens until `stop` is set.
pub fn serve(cfg: &Config, stop: &AtomicBool) -> Result<()> {
    crate::drivers::proc::set_active_dir(&cfg.run_dir.join("monitor-active"));
    let svc = Arc::new(Service::new(cfg));
    // SAFETY: geteuid is a query without side effects.
    let mut operators = vec![0, unsafe { libc::geteuid() }];
    operators.extend(cfg.operator_uids.iter().copied());
    let path = socket_path(cfg);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::remove_file(&path).ok();
    let listener = UnixListener::bind(&path).with_context(|| format!("cannot create socket {}", path.display()))?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))?;
    listener.set_nonblocking(true)?;
    eprintln!("[monitor] listening on {} (settings {})", path.display(), svc.cfg_path.display());
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(false).ok();
                let (svc, operators) = (svc.clone(), operators.clone());
                std::thread::spawn(move || {
                    let uid = peer_uid(&s);
                    let Ok(mut w) = s.try_clone() else { return };
                    let mut line = String::new();
                    if BufReader::new(std::io::Read::take(s, 512 << 10)).read_line(&mut line).is_err() {
                        return;
                    }
                    let reply = match serde_json::from_str::<Value>(&line) {
                        Ok(req) => match dispatch(&svc, &operators, req["method"].as_str().unwrap_or(""), &req["params"], uid) {
                            Ok(v) => json!({"ok": true, "result": v}),
                            Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                        },
                        Err(e) => json!({"ok": false, "error": format!("not valid JSON: {e}")}),
                    };
                    let _ = w.write_all(format!("{reply}\n").as_bytes());
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(e.into()),
        }
    }
    // Before exiting, stop receiving and put the devices back.
    svc.stop("shutdown");
    std::fs::remove_file(&path).ok();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monitor_settings_are_validated_and_default_to_nothing() {
        let c = MonitorCfg::parse("[wifi]\nchannels = [1, 6, 11]\nsurvey = true\nmine = [\"aa:bb:cc:dd:ee:01\"]\n[sdr]\nrx_mhz = [[2400.0, 2483.5]]\nble_adv = true\n").unwrap();
        assert_eq!((c.channels.clone(), c.survey, c.ble_adv), (vec![1, 6, 11], true, true));
        assert!(c.is_mine("AA:BB:CC:DD:EE:01") && !c.is_mine("AA:BB:CC:DD:EE:02"));
        assert_eq!(ble_channels(&c).len(), 3);
        let narrow = MonitorCfg::parse("[sdr]\nrx_mhz = [[2420.0, 2440.0]]\nble_adv = true\n").unwrap();
        assert_eq!(ble_channels(&narrow), vec![(38, 2426)]);
        assert!(ble_channels(&MonitorCfg::parse("[sdr]\nrx_mhz = [[2400.0, 2483.5]]\n").unwrap()).is_empty(), "not decoded unless enabled");
        assert_eq!(MonitorCfg::parse("").unwrap(), MonitorCfg::default());
        assert_eq!(MonitorCfg::load(Path::new("/nonexistent/monitor.toml")).unwrap(), MonitorCfg::default());
        for bad in ["[wifi]\nchannels = [200]\n", "[sdr]\nrx_mhz = [[2483.5, 2400.0]]\n", "[wifi]\nmine = [\"nope\"]\n", "[wifi]\nall = true\n"] {
            assert!(MonitorCfg::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_operators_may_drive_the_monitor_and_it_needs_devices_and_ranges() {
        let dir = std::env::temp_dir().join(format!("yati-monitor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("config")).unwrap();
        let cfg = Config::parse("", &dir).unwrap();
        let svc = Arc::new(Service::new(&cfg));
        assert!(dispatch(&svc, &[0, 1000], "monitor.view", &Value::Null, Some(1234)).is_err());
        assert!(dispatch(&svc, &[0, 1000], "monitor.start", &Value::Null, None).is_err());
        let v = dispatch(&svc, &[0, 1000], "monitor.view", &Value::Null, Some(1000)).unwrap();
        assert_eq!((v["running"].as_bool(), v["allowed"]["devices"]["wifi"].as_bool()), (Some(false), Some(false)));
        assert!(dispatch(&svc, &[0, 1000], "monitor.start", &Value::Null, Some(1000)).is_err());
        std::fs::write(dir.join("config/devices.toml"), "[[device]]\nid = \"sdr0\"\nkind = \"hackrf\"\n").unwrap();
        let e = dispatch(&svc, &[0, 1000], "monitor.start", &Value::Null, Some(1000)).unwrap_err().to_string();
        assert!(e.contains("range"), "{e}");
        assert!(!svc.running());
        std::fs::remove_dir_all(&dir).ok();
    }
}
