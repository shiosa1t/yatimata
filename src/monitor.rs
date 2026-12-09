//! モニター: 登録した Wi-Fi アダプタと HackRF で受信し続け、いま見えている電波を画面に出す。
//!
//! 実行(モデルの探索)とは別の、オペレーターのための表示。守ること:
//! - 受信だけ。送信の操作はここに無い。
//! - 受けるのは許可範囲の中だけ。周波数は `radio.sdr_rx_mhz`、Wi-Fi は `radio.channels`。
//!   周辺の AP の一覧と BLE の広告は、許可範囲の `[monitor]` で許したときだけ。
//!   許していなければ、Wi-Fi は許可範囲の BSSID のビーコンだけを見る。
//! - 残すのは見出し(識別子・名前・強さ・回数)だけ。フレームや IQ の中身は読んだら捨て、
//!   通信記録にも、モデルに渡すものにも入れない。一覧は核のメモリにだけあり、止めると消える。
//! - 実行が動いているあいだは機材を実行に譲り、モニターは休む。
//! - 始めた・止めたことはイベントとして記録に残す。

use crate::ble;
use crate::drivers::{hackrf, pcap, wifi};
use crate::kernel::{device_state, Kernel};
use crate::store::NewEvent;
use crate::util;
use anyhow::Result;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// スペクトラムの履歴として持つ行数。
const SPECTRUM_ROWS: usize = 80;
/// 一覧に持つ件数の上限と、見えなくなってから消すまでの時間。
const MAX_ENTRIES: usize = 300;
const FORGET_AFTER_MS: i64 = 180_000;
/// 1 チャンネルに留まる時間。
const WIFI_DWELL: Duration = Duration::from_millis(1300);
/// BLE の受信: 4 Msps で 0.25 秒ぶん。
const BLE_RATE: u32 = 4_000_000;
const BLE_SAMPLES: u64 = 1_000_000;

#[derive(Default, Clone)]
struct Source {
    /// "off"(使わない)/ "ok" / "paused"(譲っている)/ "error"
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

#[derive(Default)]
pub struct Monitor {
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

impl Monitor {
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

    /// 止める。動いていなければ何もしない。受信中の道具は、機材ごとに止める。
    pub fn stop(&self, k: &Kernel, by: &str) -> Result<bool> {
        let cancel = {
            let mut g = self.inner.lock().unwrap();
            let c = g.cancel.take();
            // 一覧は残さない。
            g.aps.clear();
            g.ble.clear();
            g.rows.clear();
            g.freqs_hz.clear();
            g.sources.clear();
            g.ble_packets = 0;
            g.ble_no_addr = 0;
            c
        };
        match cancel {
            Some(c) => {
                c.store(true, Ordering::SeqCst);
                k.emit(NewEvent::new(by, "monitor.stopped", json!({})))?;
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

/// 始める。すでに動いていれば何もしない。
pub fn start(k: &Arc<Kernel>, by: &str) -> Result<bool> {
    let sdr = k.devices.first_of_kind(hackrf::KIND).map(|d| d.id().to_string());
    let wifi_dev = k.devices.first_of_kind(wifi::KIND).map(|d| d.id().to_string());
    if sdr.is_none() && wifi_dev.is_none() {
        anyhow::bail!("モニターに使える機材(Wi-Fi アダプタ、HackRF One)が登録されていない");
    }
    let cancel = Arc::new(AtomicBool::new(false));
    {
        let mut g = k.monitor.inner.lock().unwrap();
        if g.cancel.is_some() {
            return Ok(false);
        }
        g.cancel = Some(cancel.clone());
        g.by = by.to_string();
        g.started_utc_ns = util::utc_ns();
        g.sources.clear();
    }
    k.emit(NewEvent::new(
        by,
        "monitor.started",
        json!({"wifi_survey": k.scope.monitor_wifi_survey, "ble_adv": k.scope.monitor_ble_adv,
               "channels": k.scope.channels, "sdr_rx_mhz": k.scope.sdr_rx_mhz.iter().map(|(a, b)| json!([a, b])).collect::<Vec<_>>(),
               "devices": [&sdr, &wifi_dev]}),
    ))?;
    let m = &k.monitor;
    match sdr {
        Some(id) if !k.scope.sdr_rx_mhz.is_empty() => {
            m.set("sdr", "paused", "始めている");
            m.set("ble", if ble_channels(k).is_empty() { "off" } else { "paused" }, ble_off_reason(k));
            let (k2, c2) = (k.clone(), cancel.clone());
            std::thread::spawn(move || sdr_loop(&k2, &id, &c2));
        }
        Some(_) => {
            m.set("sdr", "off", "受信してよい周波数の範囲が許可範囲に無い");
            m.set("ble", "off", "受信してよい周波数の範囲が許可範囲に無い");
        }
        None => {
            m.set("sdr", "off", "HackRF One が登録されていない");
            m.set("ble", "off", "HackRF One が登録されていない");
        }
    }
    match wifi_dev {
        Some(_) if k.scope.channels.is_empty() => m.set("wifi", "off", "受信してよいチャンネルが許可範囲に無い"),
        Some(_) if !k.scope.monitor_wifi_survey && k.scope.bssid.is_empty() => m.set("wifi", "off", "許可範囲に BSSID が無く、周辺の一覧も許していない"),
        Some(id) => {
            m.set("wifi", "paused", "始めている");
            let (k2, c2) = (k.clone(), cancel);
            std::thread::spawn(move || wifi_loop(&k2, &id, &c2));
        }
        None => m.set("wifi", "off", "Wi-Fi アダプタが登録されていない"),
    }
    Ok(true)
}

/// 受けてよい広告チャンネル。許しがあり、受ける帯域(中心 ± 半分)ごと許可範囲に入っているものだけ。
fn ble_channels(k: &Kernel) -> Vec<(u8, u32)> {
    if !k.scope.monitor_ble_adv {
        return Vec::new();
    }
    let half = BLE_RATE as f64 / 2e6;
    ble::ADV_CHANNELS.iter().copied().filter(|(_, mhz)| k.scope.rf_allows(*mhz as f64 - half, *mhz as f64 + half)).collect()
}

fn ble_off_reason(k: &Kernel) -> &'static str {
    if !k.scope.monitor_ble_adv {
        "許可範囲で BLE の広告を許していない([monitor] ble_adv)"
    } else if ble_channels(k).is_empty() {
        "広告チャンネル(2402 / 2426 / 2480 MHz)が、受信してよい周波数の範囲に入っていない"
    } else {
        "始めている"
    }
}

/// 譲る理由があればそれを返す。
fn yield_reason(k: &Kernel, dev: &str) -> Option<&'static str> {
    if k.active_run_id().is_some() {
        Some("実行が動いているあいだは、機材を実行に譲る")
    } else if k.device_state(dev) != device_state::OK {
        Some("機材が確認待ち(device recheck が要る)")
    } else {
        None
    }
}

fn sdr_loop(k: &Arc<Kernel>, dev_id: &str, cancel: &AtomicBool) {
    let m = &k.monitor;
    let ble_ch = ble_channels(k);
    let mut turn = 0usize;
    while !cancel.load(Ordering::SeqCst) {
        if let Some(why) = yield_reason(k, dev_id) {
            m.set("sdr", "paused", why);
            if !ble_ch.is_empty() {
                m.set("ble", "paused", why);
            }
            sleep_unless(cancel, 1000);
            continue;
        }
        let Some(guard) = k.devices.try_lock(dev_id) else {
            m.set("sdr", "paused", "機材をほかの操作が使っている");
            sleep_unless(cancel, 500);
            continue;
        };
        let Some(dev) = k.devices.downcast::<hackrf::HackRf>(dev_id) else {
            m.set("sdr", "off", "模擬の機材ではモニターは動かない");
            m.set("ble", "off", "模擬の機材ではモニターは動かない");
            return;
        };
        // 掃引。範囲ごとに受け、1 本の軸にまとめる。
        let mut bins: Vec<(f64, f64)> = Vec::new();
        let mut err = None;
        for (lo, hi) in &k.scope.sdr_rx_mhz {
            match hackrf::monitor_sweep(dev, lo * 1e6, hi * 1e6, cancel) {
                Ok(b) => bins.extend(b),
                Err(e) => err = Some(format!("{e:#}")),
            }
        }
        if cancel.load(Ordering::SeqCst) {
            break;
        }
        if bins.is_empty() {
            m.set("sdr", "error", err.unwrap_or_else(|| "掃引から何も読めなかった".into()));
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
        // BLE の広告。1 周につき 1 チャンネルずつ回る。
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
                Err(e) => m.set("ble", "error", format!("{e:#}")),
            }
        }
        drop(guard);
        sleep_unless(cancel, 300);
    }
}

fn wifi_loop(k: &Arc<Kernel>, dev_id: &str, cancel: &AtomicBool) {
    let m = &k.monitor;
    let survey = k.scope.monitor_wifi_survey;
    let only: Option<&[String]> = if survey { None } else { Some(&k.scope.bssid) };
    let mut turn = 0usize;
    while !cancel.load(Ordering::SeqCst) {
        if let Some(why) = yield_reason(k, dev_id) {
            m.set("wifi", "paused", why);
            sleep_unless(cancel, 1000);
            continue;
        }
        let Some(guard) = k.devices.try_lock(dev_id) else {
            m.set("wifi", "paused", "機材をほかの操作が使っている");
            sleep_unless(cancel, 500);
            continue;
        };
        let Some(dev) = k.devices.downcast::<wifi::WifiAdapter>(dev_id) else {
            m.set("wifi", "off", "模擬の機材ではモニターは動かない");
            return;
        };
        let channel = k.scope.channels[turn % k.scope.channels.len()];
        turn += 1;
        let got = wifi::survey(dev, channel, WIFI_DWELL, only, cancel).and_then(|d| pcap::beacons(&d));
        drop(guard);
        match got {
            Ok(list) => {
                let now = util::mono_ms();
                let mut g = m.inner.lock().unwrap();
                if g.cancel.is_some() {
                    for b in list {
                        // 許していないときは、フィルタに加えてここでも、許可範囲の BSSID だけを残す。
                        if !survey && !k.scope.bssid.iter().any(|x| x.eq_ignore_ascii_case(&b.bssid)) {
                            continue;
                        }
                        if g.aps.len() >= MAX_ENTRIES && !g.aps.contains_key(&b.bssid) {
                            continue;
                        }
                        let e = g.aps.entry(b.bssid).or_insert(Ap { ssid: String::new(), channel: None, signal_dbm: None, security: b.security, beacons: 0, last_ms: now });
                        e.beacons += 1;
                        e.last_ms = now;
                        e.security = b.security;
                        // となりのチャンネルから漏れて聞こえることがある。名乗っているチャンネルを優先する。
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

/// 画面に渡す形。
pub fn view(k: &Kernel) -> Value {
    let g = k.monitor.inner.lock().unwrap();
    let now = util::mono_ms();
    let src = |name: &str| -> Value {
        match g.sources.get(name) {
            Some(s) => json!({"state": s.state, "detail": s.detail, "ago_ms": s.last_ok_ms.map(|t| now - t), "cycles": s.cycles}),
            None => json!({"state": "off", "detail": "", "ago_ms": null, "cycles": 0}),
        }
    };
    let in_scope = |b: &str| k.scope.bssid.iter().any(|x| x.eq_ignore_ascii_case(b));
    let mut aps: Vec<Value> = g
        .aps
        .iter()
        .map(|(b, a)| json!({"bssid": b, "ssid": a.ssid, "channel": a.channel, "signal_dbm": a.signal_dbm, "security": a.security,
                             "beacons": a.beacons, "ago_ms": now - a.last_ms, "target": in_scope(b)}))
        .collect();
    aps.sort_by_key(|a| (!a["target"].as_bool().unwrap_or(false), -a["signal_dbm"].as_i64().unwrap_or(-200)));
    let mut bles: Vec<Value> = g
        .ble
        .iter()
        .map(|(addr, d)| json!({"addr": addr, "random": d.random, "name": d.name, "pdu": ble::pdu_name(d.pdu_type), "power_dbfs": (d.power_dbfs as f64 * 10.0).round() / 10.0,
                                "channel": d.channel, "packets": d.packets, "ago_ms": now - d.last_ms}))
        .collect();
    bles.sort_by(|a, b| b["power_dbfs"].as_f64().partial_cmp(&a["power_dbfs"].as_f64()).unwrap_or(std::cmp::Ordering::Equal));
    let has = |kind: &str| k.devices.first_of_kind(kind).is_some();
    json!({
        "running": g.cancel.is_some(),
        "by": g.by,
        "started_utc_ns": if g.cancel.is_some() { json!(g.started_utc_ns) } else { Value::Null },
        "active_run": k.active_run_id(),
        "allowed": {
            "wifi_survey": k.scope.monitor_wifi_survey,
            "ble_adv": k.scope.monitor_ble_adv,
            "channels": k.scope.channels,
            "bssid": k.scope.bssid,
            "sdr_rx_mhz": k.scope.sdr_rx_mhz.iter().map(|(a, b)| json!([a, b])).collect::<Vec<_>>(),
            "ble_channels": ble_channels(k).iter().map(|(c, f)| json!({"channel": c, "mhz": f})).collect::<Vec<_>>(),
            "wifi_marks": k.scope.channels.iter().filter_map(|c| crate::scope::wifi_channel_mhz(*c).map(|f| json!({"channel": c, "mhz": f}))).collect::<Vec<_>>(),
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
