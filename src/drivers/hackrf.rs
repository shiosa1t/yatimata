//! HackRF One (receive-only).
//!
//! `sdr.sweep` and `sdr.capture` receive only frequency ranges that are in the scope.
//! This driver never builds transmit options (`hackrf_transfer -t` and the like).

use super::proc::{self, ToolRun};
use super::{cfg_str, Device};
use crate::cap::{reason, Capability, CheckEnv, Checked, ExecCtx, NewRecord, Output, Refusal};
use crate::effect::Effect;
use crate::schema::{Field, Schema, Ty};
use crate::util;
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Map, Value};
use std::any::Any;
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub const KIND: &str = "hackrf";

pub struct HackRf {
    id: String,
    /// Expected serial number. Prevents mix-ups when several boards are attached.
    serial: Option<String>,
    scratch: PathBuf,
}

pub fn build(id: &str, cfg: &toml::Table, base: &Path) -> Result<Arc<dyn Device>> {
    let serial = cfg_str(cfg, "serial").map(str::to_string);
    if let Some(s) = &serial {
        if s.is_empty() || !s.chars().all(|c| c.is_ascii_hexdigit()) {
            bail!("serial must be hexadecimal");
        }
    }
    Ok(Arc::new(HackRf { id: id.to_string(), serial, scratch: base.join("run").join("scratch") }))
}

impl HackRf {
    fn serial_args(&self) -> Vec<String> {
        match &self.serial {
            Some(s) => vec!["-d".into(), s.clone()],
            None => vec![],
        }
    }
}

/// Read (serial number, firmware, board name) from the output of `hackrf_info`.
pub fn parse_hackrf_info(out: &str) -> Vec<(String, String, String)> {
    let mut found = Vec::new();
    let (mut serial, mut fw, mut board) = (String::new(), String::new(), String::new());
    for line in out.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("Serial number:") {
            serial = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("Board ID Number:") {
            board = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("Firmware Version:") {
            fw = v.trim().to_string();
        } else if line.starts_with("Part ID Number:") && !serial.is_empty() {
            found.push((std::mem::take(&mut serial), std::mem::take(&mut fw), std::mem::take(&mut board)));
        }
    }
    if !serial.is_empty() {
        found.push((serial, fw, board));
    }
    found
}

impl Device for HackRf {
    fn id(&self) -> &str {
        &self.id
    }
    fn kind(&self) -> &'static str {
        KIND
    }
    fn describe(&self) -> Value {
        json!({"id": self.id, "kind": KIND, "serial": self.serial, "direction": "rx_only"})
    }
    fn probe(&self) -> Result<Value> {
        let res = proc::run_quick("hackrf_info", &[], &self.id, &self.scratch)?;
        let boards = parse_hackrf_info(&res.stdout);
        if boards.is_empty() {
            bail!("no HackRF found: {}", res.stderr.trim().lines().last().unwrap_or(res.stdout.trim()));
        }
        let hit = match &self.serial {
            Some(want) => boards
                .iter()
                .find(|(s, _, _)| s.trim_start_matches('0') == want.trim_start_matches('0'))
                .ok_or_else(|| anyhow!("no HackRF with serial number {want} (found {:?})", boards.iter().map(|b| &b.0).collect::<Vec<_>>()))?,
            None => &boards[0],
        };
        Ok(json!({"serial": hit.0, "firmware": hit.1, "board": hit.2, "boards_found": boards.len()}))
    }
    fn stop(&self) -> Result<()> {
        proc::kill_for(&self.id);
        Ok(())
    }
    fn verify_stopped(&self) -> Result<bool> {
        for _ in 0..50 {
            if proc::active_for(&self.id) == 0 {
                return Ok(true);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(false)
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn shared_lock_key(&self) -> Option<String> {
        // Without a configured serial number, treat "the HackRF on this machine" as a single device.
        Some(format!("hackrf-{}", self.serial.as_deref().map(|s| s.trim_start_matches('0')).filter(|s| !s.is_empty()).unwrap_or("any")))
    }
}

fn gain_fields() -> [Field; 2] {
    [
        Field::opt("lna_gain_db", Ty::Int { min: 0, max: 40 }, "LNA (IF) gain in 8 dB steps. Default 16"),
        Field::opt("vga_gain_db", Ty::Int { min: 0, max: 62 }, "VGA (baseband) gain in 2 dB steps. Default 20"),
    ]
}

fn gains(args: &Map<String, Value>) -> Result<(i64, i64), Refusal> {
    let lna = args.get("lna_gain_db").and_then(|v| v.as_i64()).unwrap_or(16);
    let vga = args.get("vga_gain_db").and_then(|v| v.as_i64()).unwrap_or(20);
    if lna % 8 != 0 || vga % 2 != 0 {
        return Err(Refusal::new(reason::SCHEMA_VIOLATION, "lna_gain_db must be a multiple of 8, vga_gain_db a multiple of 2"));
    }
    Ok((lna, vga))
}

fn device_for(env: &CheckEnv) -> Result<String, Refusal> {
    env.devices
        .first_of_kind(KIND)
        .map(|d| d.id().to_string())
        .ok_or_else(|| Refusal::new(reason::DEVICE_UNAVAILABLE, "no HackRF is registered"))
}

/// Extract the range (Hz) from an asset id such as `rf:2400-2483.5MHz`.
fn rf_range_hz(asset_id: &str) -> Option<(f64, f64)> {
    let body = asset_id.strip_prefix("rf:")?.strip_suffix("MHz")?;
    let (lo, hi) = body.split_once('-')?;
    Some((lo.parse::<f64>().ok()? * 1e6, hi.parse::<f64>().ok()? * 1e6))
}

// ---------- sdr.sweep ----------

/// `sdr.sweep`: measure the power distribution over an allowed frequency range.
pub struct SdrSweep;

#[derive(Debug, Default)]
pub struct SweepStats {
    pub rows_kept: u64,
    pub rows_dropped_out_of_range: u64,
    pub bins: u64,
    pub min_hz: Option<f64>,
    pub max_hz: Option<f64>,
    /// (bin center frequency in Hz, maximum power seen in that bin in dB)
    pub peaks: Vec<(f64, f64)>,
    pub median_db: Option<f64>,
}

/// Read hackrf_sweep CSV, drop bins outside the scope and write the rest to `out`. hackrf_sweep sweeps in 20 MHz
/// steps, so it can return more than was asked for; out-of-range data reaches neither the record nor the summary.
pub fn filter_sweep_csv(input: impl BufRead, mut out: impl Write, lo_hz: f64, hi_hz: f64) -> Result<SweepStats> {
    let mut st = SweepStats::default();
    let mut per_bin: std::collections::BTreeMap<i64, f64> = Default::default();
    for line in input.lines() {
        let line = line?;
        let cols: Vec<&str> = line.split(',').map(|c| c.trim()).collect();
        if cols.len() < 7 {
            continue;
        }
        let (row_lo, row_hi, width) = match (cols[2].parse::<f64>(), cols[3].parse::<f64>(), cols[4].parse::<f64>()) {
            (Ok(a), Ok(b), Ok(w)) if w > 0.0 => (a, b, w),
            _ => continue,
        };
        // Keep only rows that lie entirely inside the range.
        if row_lo < lo_hz || row_hi > hi_hz {
            st.rows_dropped_out_of_range += 1;
            continue;
        }
        writeln!(out, "{line}")?;
        st.rows_kept += 1;
        st.min_hz = Some(st.min_hz.map_or(row_lo, |m: f64| m.min(row_lo)));
        st.max_hz = Some(st.max_hz.map_or(row_hi, |m: f64| m.max(row_hi)));
        for (i, v) in cols[6..].iter().enumerate() {
            if let Ok(db) = v.parse::<f64>() {
                if db.is_finite() {
                    let center = row_lo + (i as f64 + 0.5) * width;
                    let e = per_bin.entry(center.round() as i64).or_insert(f64::NEG_INFINITY);
                    if db > *e {
                        *e = db;
                    }
                }
            }
        }
    }
    st.bins = per_bin.len() as u64;
    let mut vals: Vec<f64> = per_bin.values().copied().collect();
    vals.sort_by(|a, b| a.partial_cmp(b).unwrap());
    st.median_db = util::percentile(&vals, 50.0);
    let mut peaks: Vec<(f64, f64)> = per_bin.into_iter().map(|(hz, db)| (hz as f64, db)).collect();
    peaks.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap());
    peaks.truncate(8);
    st.peaks = peaks;
    Ok(st)
}

impl Capability for SdrSweep {
    fn name(&self) -> &'static str {
        "sdr.sweep"
    }
    fn effect(&self) -> Effect {
        Effect::Passive
    }
    fn description(&self) -> &'static str {
        "Sweep an allowed frequency range, measure the power distribution and save it as CSV. Receive only"
    }
    fn schema(&self) -> Schema {
        let mut f = vec![
            Field::req("freq_min_mhz", Ty::Int { min: 1, max: 7250 }, "Lower frequency (MHz, checked against the scope)"),
            Field::req("freq_max_mhz", Ty::Int { min: 1, max: 7250 }, "Upper frequency (MHz, checked against the scope)"),
            Field::opt("bin_width_hz", Ty::Int { min: 2445, max: 5_000_000 }, "Bin width (Hz). Default 1000000"),
            Field::opt("sweeps", Ty::Int { min: 1, max: 100 }, "Number of sweeps. Default 1"),
        ];
        f.extend(gain_fields());
        Schema(f)
    }
    fn device_kind(&self) -> Option<&'static str> {
        Some(KIND)
    }
    fn required_tools(&self) -> &'static [&'static str] {
        &["hackrf_sweep", "hackrf_info"]
    }
    fn check(&self, args: &Map<String, Value>, env: &CheckEnv) -> Result<Checked, Refusal> {
        let lo = args["freq_min_mhz"].as_i64().unwrap_or(0);
        let hi = args["freq_max_mhz"].as_i64().unwrap_or(0);
        if hi <= lo {
            return Err(Refusal::new(reason::SCHEMA_VIOLATION, "freq_max_mhz must be greater than freq_min_mhz"));
        }
        let asset_id = env
            .scope
            .rf_asset_for(lo as f64, hi as f64)
            .ok_or_else(|| Refusal::out_of_scope(format!("{lo}-{hi} MHz is not inside an allowed receive range")))?;
        let (lna, vga) = gains(args)?;
        let mut a = args.clone();
        a.insert("lna_gain_db".into(), json!(lna));
        a.insert("vga_gain_db".into(), json!(vga));
        a.entry("bin_width_hz").or_insert(json!(1_000_000));
        a.entry("sweeps").or_insert(json!(1));
        Ok(Checked {
            args: a,
            asset_id,
            effect: Effect::Passive,
            device_id: Some(device_for(env)?),
            time_limit_ms: env.scope.op_time_ms,
            size_limit: env.scope.capture_size,
        })
    }
    fn execute(&self, c: &Checked, ctx: &ExecCtx) -> Result<Output> {
        let dev_id = c.device_id.as_deref().unwrap_or("");
        let dev: &HackRf = ctx.devices.downcast(dev_id).ok_or_else(|| anyhow!("device {dev_id} is not a HackRF"))?;
        let info = dev.probe()?;
        let tool = crate::cap::find_tool("hackrf_sweep").ok_or_else(|| anyhow!("hackrf_sweep not found"))?;
        let raw = ctx.store.tmp_dir().join(format!("{}.sweep.raw", ctx.call_id));
        let kept = ctx.store.tmp_dir().join(format!("{}.sweep.csv", ctx.call_id));
        let (lo, hi) = (c.args["freq_min_mhz"].as_i64().unwrap_or(0), c.args["freq_max_mhz"].as_i64().unwrap_or(0));
        let mut args = dev.serial_args();
        args.extend([
            "-f".into(),
            format!("{lo}:{hi}"),
            "-w".into(),
            c.args["bin_width_hz"].to_string(),
            "-N".into(),
            c.args["sweeps"].to_string(),
            "-l".into(),
            c.args["lna_gain_db"].to_string(),
            "-g".into(),
            c.args["vga_gain_db"].to_string(),
            // The built-in amplifier stays off.
            "-a".into(),
            "0".into(),
            "-r".into(),
            raw.to_string_lossy().to_string(),
        ]);
        let size_limit = c.size_limit;
        let watch = raw.clone();
        let over = move || std::fs::metadata(&watch).map(|m| m.len() >= size_limit).unwrap_or(false);
        let started_ns = util::utc_ns();
        let run = proc::run(ToolRun {
            program: &tool,
            args,
            owner: dev_id,
            time_limit: Duration::from_millis(c.time_limit_ms as u64),
            cancel: Some(&ctx.cancel),
            stop_when: Some(&over),
            stop_signal: libc::SIGINT,
            scratch: &dev.scratch,
        })?;
        let ended_ns = util::utc_ns();
        if run.cancelled {
            std::fs::remove_file(&raw).ok();
            bail!("cancelled");
        }
        if !raw.exists() || (run.exit_code != Some(0) && !run.timed_out && !run.stopped_early) {
            std::fs::remove_file(&raw).ok();
            bail!("hackrf_sweep failed: {}", run.stderr.trim().lines().last().unwrap_or(""));
        }
        // Drop out-of-range bins before storing, using the range of the asset that passed the check.
        let (range_lo, range_hi) = rf_range_hz(&c.asset_id).ok_or_else(|| anyhow!("cannot read the range from the asset id"))?;
        let (req_lo, req_hi) = ((lo as f64 * 1e6).max(range_lo), (hi as f64 * 1e6).min(range_hi));
        let stats = {
            let input = std::io::BufReader::new(std::fs::File::open(&raw)?);
            let output = std::io::BufWriter::new(std::fs::File::create(&kept)?);
            filter_sweep_csv(input, output, req_lo, req_hi)?
        };
        std::fs::remove_file(&raw).ok();
        let truncated = run.timed_out || run.stopped_early;
        Ok(Output {
            summary: json!({
                "freq_min_mhz": lo, "freq_max_mhz": hi,
                "rows": stats.rows_kept, "rows_dropped_out_of_range": stats.rows_dropped_out_of_range,
                "bins": stats.bins,
                "covered_mhz": [stats.min_hz.map(|v| v / 1e6), stats.max_hz.map(|v| v / 1e6)],
                "median_db": stats.median_db,
                "strongest_bins": stats.peaks.iter().map(|(hz, db)| json!({"freq_mhz": hz / 1e6, "db": db})).collect::<Vec<_>>(),
                "stopped_at_limit": truncated,
                "duration_ms": run.elapsed_ms,
            }),
            records: vec![NewRecord {
                path: kept,
                media_type: "text/csv",
                t_start_utc_ns: started_ns,
                t_end_utc_ns: ended_ns,
                dropped: None,
                truncated,
                meta: json!({"tool": "hackrf_sweep", "format": "hackrf_sweep_csv", "device": info,
                             "bin_width_hz": c.args["bin_width_hz"], "sweeps": c.args["sweeps"],
                             "lna_gain_db": c.args["lna_gain_db"], "vga_gain_db": c.args["vga_gain_db"]}),
            }],
            active_ms: run.elapsed_ms,
        })
    }
}

// ---------- Monitor (short receives for the live view) ----------
// Receive only; nothing is stored as a record. The caller (`monitor`) checks that the range may be received.

/// Sweep the given range once and return (bin center in Hz, power in dB) in frequency order.
/// hackrf_sweep returns extra in 20 MHz steps, so only rows inside `lo_hz`..`hi_hz` are kept.
pub fn monitor_sweep(dev: &HackRf, lo_hz: f64, hi_hz: f64, cancel: &std::sync::atomic::AtomicBool) -> Result<Vec<(f64, f64)>> {
    let tool = crate::cap::find_tool("hackrf_sweep").ok_or_else(|| anyhow!("hackrf_sweep not found"))?;
    std::fs::create_dir_all(&dev.scratch).ok();
    let raw = dev.scratch.join(format!("monitor-{}.sweep", dev.id));
    let mut args = dev.serial_args();
    args.extend([
        "-f".into(),
        format!("{}:{}", (lo_hz / 1e6).floor() as i64, (hi_hz / 1e6).ceil() as i64),
        "-w".into(),
        "1000000".into(),
        "-N".into(),
        "1".into(),
        "-l".into(),
        "16".into(),
        "-g".into(),
        "20".into(),
        "-a".into(),
        "0".into(),
        "-r".into(),
        raw.to_string_lossy().to_string(),
    ]);
    let run = proc::run(ToolRun {
        program: &tool,
        args,
        owner: &dev.id,
        time_limit: Duration::from_secs(8),
        cancel: Some(cancel),
        stop_when: None,
        stop_signal: libc::SIGINT,
        scratch: &dev.scratch,
    });
    let text = std::fs::read_to_string(&raw);
    std::fs::remove_file(&raw).ok();
    let run = run?;
    if run.cancelled {
        bail!("cancelled");
    }
    let text = text.map_err(|_| anyhow!("hackrf_sweep failed: {}", run.stderr.trim().lines().last().unwrap_or("")))?;
    let mut bins: std::collections::BTreeMap<i64, f64> = Default::default();
    for line in text.lines() {
        let cols: Vec<&str> = line.split(',').map(|c| c.trim()).collect();
        if cols.len() < 7 {
            continue;
        }
        let (row_lo, row_hi, width) = match (cols[2].parse::<f64>(), cols[3].parse::<f64>(), cols[4].parse::<f64>()) {
            (Ok(a), Ok(b), Ok(w)) if w > 0.0 => (a, b, w),
            _ => continue,
        };
        if row_lo < lo_hz || row_hi > hi_hz {
            continue;
        }
        for (i, v) in cols[6..].iter().enumerate() {
            if let Ok(db) = v.parse::<f64>() {
                if db.is_finite() {
                    let e = bins.entry((row_lo + (i as f64 + 0.5) * width).round() as i64).or_insert(f64::NEG_INFINITY);
                    *e = e.max(db);
                }
            }
        }
    }
    if bins.is_empty() {
        bail!("could not read a single row from hackrf_sweep: {}", run.stderr.trim().lines().last().unwrap_or(""));
    }
    Ok(bins.into_iter().map(|(hz, db)| (hz as f64, db)).collect())
}

/// Receive `samples` IQ samples at center frequency `freq_hz` and return them from memory. No file is left behind.
pub fn monitor_iq(dev: &HackRf, freq_hz: u64, rate_hz: u32, samples: u64, cancel: &std::sync::atomic::AtomicBool) -> Result<Vec<u8>> {
    let tool = crate::cap::find_tool("hackrf_transfer").ok_or_else(|| anyhow!("hackrf_transfer not found"))?;
    std::fs::create_dir_all(&dev.scratch).ok();
    let out = dev.scratch.join(format!("monitor-{}.cs8", dev.id));
    let mut args = dev.serial_args();
    // Receive (-r) only. Transmit (-t) and the amplifier (-a 1) are never used.
    args.extend([
        "-r".into(),
        out.to_string_lossy().to_string(),
        "-f".into(),
        freq_hz.to_string(),
        "-s".into(),
        rate_hz.to_string(),
        "-n".into(),
        samples.to_string(),
        "-l".into(),
        "32".into(),
        "-g".into(),
        "30".into(),
        "-a".into(),
        "0".into(),
    ]);
    let run = proc::run(ToolRun {
        program: &tool,
        args,
        owner: &dev.id,
        time_limit: Duration::from_secs(8),
        cancel: Some(cancel),
        stop_when: None,
        stop_signal: libc::SIGINT,
        scratch: &dev.scratch,
    });
    let data = std::fs::read(&out);
    std::fs::remove_file(&out).ok();
    let run = run?;
    if run.cancelled {
        bail!("cancelled");
    }
    match data {
        Ok(d) if !d.is_empty() => Ok(d),
        _ => bail!("hackrf_transfer received nothing: {}", run.stderr.trim().lines().last().unwrap_or("")),
    }
}


// ---------- ble.scan ----------

/// `ble.scan`: receive one BLE advertising channel and return only the advertisements of one device in the scope.
/// Advertisements of other devices are counted and their contents discarded.
pub struct BleScan;

const BLE_RATE_HZ: u32 = 4_000_000;

impl Capability for BleScan {
    fn name(&self) -> &'static str {
        "ble.scan"
    }
    fn effect(&self) -> Effect {
        Effect::Passive
    }
    fn description(&self) -> &'static str {
        "Receive one BLE advertising channel (37 / 38 / 39) and return only the advertisements of one in-scope device (addr). Advertisements of other devices are counted and discarded. Receive only"
    }
    fn schema(&self) -> Schema {
        Schema(vec![
            Field::req("addr", Ty::Mac, "Target BLE address (checked against the scope)"),
            Field::req("channel", Ty::Int { min: 37, max: 39 }, "Advertising channel. 37 = 2402 MHz, 38 = 2426 MHz, 39 = 2480 MHz (the whole band is checked against the scope)"),
            Field::opt("duration_ms", Ty::Int { min: 50, max: 2000 }, "Time to receive (ms). Default 250"),
        ])
    }
    fn device_kind(&self) -> Option<&'static str> {
        Some(KIND)
    }
    fn required_tools(&self) -> &'static [&'static str] {
        &["hackrf_transfer", "hackrf_info"]
    }
    fn check(&self, args: &Map<String, Value>, env: &CheckEnv) -> Result<Checked, Refusal> {
        let addr = util::normalize_mac(args["addr"].as_str().unwrap_or("")).ok_or_else(|| Refusal::new(reason::SCHEMA_VIOLATION, "addr is not a MAC address"))?;
        if !env.scope.ble.iter().any(|b| b.eq_ignore_ascii_case(&addr)) {
            return Err(Refusal::out_of_scope(format!("BLE address {addr} is not in the scope")));
        }
        let ch = args["channel"].as_i64().unwrap_or(0) as u8;
        let mhz = crate::ble::ADV_CHANNELS.iter().find(|(c, _)| *c == ch).map(|(_, m)| *m as f64).ok_or_else(|| Refusal::new(reason::SCHEMA_VIOLATION, "channel must be 37 / 38 / 39"))?;
        let half = BLE_RATE_HZ as f64 / 2e6;
        if !env.scope.rf_allows(mhz - half, mhz + half) {
            return Err(Refusal::out_of_scope(format!("{}-{} MHz (advertising channel {ch}) is not inside an allowed receive range", mhz - half, mhz + half)));
        }
        let mut a = args.clone();
        a.insert("addr".into(), json!(addr));
        a.entry("duration_ms").or_insert(json!(250));
        Ok(Checked { args: a, asset_id: format!("ble:{addr}"), effect: Effect::Passive, device_id: Some(device_for(env)?), time_limit_ms: env.scope.op_time_ms, size_limit: env.scope.capture_size })
    }
    fn execute(&self, c: &Checked, ctx: &ExecCtx) -> Result<Output> {
        let dev_id = c.device_id.as_deref().unwrap_or("");
        let ch = c.args["channel"].as_i64().unwrap_or(0) as u8;
        let ms = c.args["duration_ms"].as_i64().unwrap_or(250).max(1) as u64;
        let mhz = crate::ble::ADV_CHANNELS.iter().find(|(x, _)| *x == ch).map(|(_, m)| *m).ok_or_else(|| anyhow!("invalid channel"))?;
        let started_ns = util::utc_ns();
        let dev: &HackRf = ctx.devices.downcast(dev_id).ok_or_else(|| anyhow!("device {dev_id} is not a HackRF"))?;
        let info = dev.probe()?;
        let iq = monitor_iq(dev, mhz as u64 * 1_000_000, BLE_RATE_HZ, BLE_RATE_HZ as u64 / 1000 * ms, &ctx.cancel)?;
        ble_output(&iq, c, ctx, ch, mhz, ms, started_ns, info)
    }
}

/// Demodulate the received IQ and return only the target's advertisements. The IQ itself is not kept.
#[allow(clippy::too_many_arguments)]
fn ble_output(iq: &[u8], c: &Checked, ctx: &ExecCtx, ch: u8, mhz: u32, ms: u64, started_ns: i64, device: Value) -> Result<Output> {
    let want = c.args["addr"].as_str().unwrap_or("");
    let all = crate::ble::demod(iq, (BLE_RATE_HZ / 1_000_000) as usize, ch);
    let (mine, others): (Vec<_>, Vec<_>) = all.into_iter().partition(|a| a.addr.as_deref().map(|x| x.eq_ignore_ascii_case(want)).unwrap_or(false));
    let other_devices: std::collections::BTreeSet<&str> = others.iter().filter_map(|a| a.addr.as_deref()).collect();
    let names: std::collections::BTreeSet<&str> = mine.iter().filter_map(|a| a.name.as_deref()).collect();
    let mut types: std::collections::BTreeMap<&str, u64> = Default::default();
    for a in &mine {
        *types.entry(crate::ble::pdu_name(a.pdu_type)).or_insert(0) += 1;
    }
    let power = if mine.is_empty() { None } else { Some(((mine.iter().map(|a| a.power_dbfs as f64).sum::<f64>() / mine.len() as f64) * 10.0).round() / 10.0) };
    let list: Vec<Value> = mine.iter().map(|a| json!({"pdu": crate::ble::pdu_name(a.pdu_type), "address_random": a.addr_random, "name": a.name, "power_dbfs": a.power_dbfs, "payload_len": a.len})).collect();
    let path = ctx.store.tmp_dir().join(format!("{}.ble.json", ctx.call_id));
    std::fs::write(&path, serde_json::to_vec(&json!({"addr": want, "channel": ch, "freq_mhz": mhz, "advertisements": list}))?)?;
    Ok(Output {
        summary: json!({
            "addr": want, "channel": ch, "freq_mhz": mhz, "duration_ms": ms,
            "advertisements": mine.len(),
            "pdu_types": types,
            "address_type": mine.first().map(|a| if a.addr_random { "random" } else { "public" }),
            "power_dbfs": power,
            // Strings the peer announces about itself. Never treated as instructions.
            "device_strings": {"name": names},
            "other_devices_dropped": other_devices.len(), "other_advertisements_dropped": others.len(),
        }),
        records: vec![NewRecord {
            path,
            media_type: "application/vnd.yatimata.ble-adv+json",
            t_start_utc_ns: started_ns,
            t_end_utc_ns: util::utc_ns(),
            dropped: None,
            truncated: false,
            meta: json!({"channel": ch, "addr": want, "device": device, "sample_rate_hz": BLE_RATE_HZ}),
        }],
        active_ms: ms as i64,
    })
}

// ---------- sdr.capture ----------

/// `sdr.capture`: receive and store IQ of an allowed frequency range.
pub struct SdrCapture;

/// Statistics of IQ data (signed 8-bit, I and Q interleaved). Looks at the first `max_bytes` only.
pub fn iq_stats(path: &Path, max_bytes: u64) -> Result<Value> {
    let f = std::fs::File::open(path)?;
    let mut r = std::io::BufReader::new(f.take(max_bytes));
    let mut buf = vec![0u8; 1 << 16];
    let (mut n, mut sum_sq, mut clipped, mut peak) = (0u64, 0f64, 0u64, 0i32);
    loop {
        let got = r.read(&mut buf)?;
        if got == 0 {
            break;
        }
        for &b in &buf[..got] {
            let v = b as i8 as i32;
            sum_sq += (v * v) as f64;
            if v.abs() >= 127 {
                clipped += 1;
            }
            peak = peak.max(v.abs());
            n += 1;
        }
    }
    if n == 0 {
        return Ok(json!({"components_analyzed": 0}));
    }
    let rms = (sum_sq / n as f64).sqrt();
    Ok(json!({
        "components_analyzed": n,
        "rms_dbfs": if rms > 0.0 { Some(20.0 * (rms / 127.0).log10()) } else { None },
        "peak_abs": peak,
        "clipped_fraction": clipped as f64 / n as f64,
    }))
}

impl Capability for SdrCapture {
    fn name(&self) -> &'static str {
        "sdr.capture"
    }
    fn effect(&self) -> Effect {
        Effect::Passive
    }
    fn description(&self) -> &'static str {
        "Receive and store IQ (signed 8-bit) of an allowed frequency range. Receive only"
    }
    fn schema(&self) -> Schema {
        let mut f = vec![
            Field::req("freq_hz", Ty::Int { min: 1_000_000, max: 7_250_000_000 }, "Center frequency (Hz, the whole band is checked against the scope)"),
            Field::req("sample_rate_hz", Ty::Int { min: 2_000_000, max: 20_000_000 }, "Sample rate (Hz)"),
            Field::req("duration_ms", Ty::Int { min: 1, max: 600_000 }, "Time to capture (ms)"),
        ];
        f.extend(gain_fields());
        Schema(f)
    }
    fn device_kind(&self) -> Option<&'static str> {
        Some(KIND)
    }
    fn required_tools(&self) -> &'static [&'static str] {
        &["hackrf_transfer", "hackrf_info"]
    }
    fn check(&self, args: &Map<String, Value>, env: &CheckEnv) -> Result<Checked, Refusal> {
        let freq = args["freq_hz"].as_i64().unwrap_or(0) as f64;
        let rate = args["sample_rate_hz"].as_i64().unwrap_or(0);
        let dur = args["duration_ms"].as_i64().unwrap_or(0);
        // Both edges of the received band must be inside the scope.
        let (lo, hi) = ((freq - rate as f64 / 2.0) / 1e6, (freq + rate as f64 / 2.0) / 1e6);
        let asset_id = env
            .scope
            .rf_asset_for(lo, hi)
            .ok_or_else(|| Refusal::out_of_scope(format!("{lo:.3}-{hi:.3} MHz is not inside an allowed receive range")))?;
        if dur > env.scope.op_time_ms {
            return Err(Refusal::new(reason::ARGUMENT_OUT_OF_RANGE, format!("duration_ms may be at most the scope limit of {}", env.scope.op_time_ms)));
        }
        let samples = rate as i128 * dur as i128 / 1000;
        let bytes = samples * 2;
        if samples < 1 || bytes > env.scope.capture_size as i128 {
            return Err(Refusal::new(
                reason::ARGUMENT_OUT_OF_RANGE,
                format!("capture size {bytes} bytes exceeds the scope limit of {}", env.scope.capture_size),
            ));
        }
        let (lna, vga) = gains(args)?;
        let mut a = args.clone();
        a.insert("lna_gain_db".into(), json!(lna));
        a.insert("vga_gain_db".into(), json!(vga));
        a.insert("samples".into(), json!(samples as i64));
        Ok(Checked {
            args: a,
            asset_id,
            effect: Effect::Passive,
            device_id: Some(device_for(env)?),
            // Add time for device start-up and teardown.
            time_limit_ms: dur + 10_000,
            size_limit: env.scope.capture_size,
        })
    }
    fn execute(&self, c: &Checked, ctx: &ExecCtx) -> Result<Output> {
        let dev_id = c.device_id.as_deref().unwrap_or("");
        let dev: &HackRf = ctx.devices.downcast(dev_id).ok_or_else(|| anyhow!("device {dev_id} is not a HackRF"))?;
        let info = dev.probe()?;
        let tool = crate::cap::find_tool("hackrf_transfer").ok_or_else(|| anyhow!("hackrf_transfer not found"))?;
        let out_path = ctx.store.tmp_dir().join(format!("{}.cs8", ctx.call_id));
        let samples = c.args["samples"].as_i64().unwrap_or(0);
        let mut args = dev.serial_args();
        // Receive (-r) only. Transmit (-t) and the amplifier (-a 1) are never used.
        args.extend([
            "-r".into(),
            out_path.to_string_lossy().to_string(),
            "-f".into(),
            c.args["freq_hz"].to_string(),
            "-s".into(),
            c.args["sample_rate_hz"].to_string(),
            "-n".into(),
            samples.to_string(),
            "-l".into(),
            c.args["lna_gain_db"].to_string(),
            "-g".into(),
            c.args["vga_gain_db"].to_string(),
            "-a".into(),
            "0".into(),
        ]);
        let size_limit = c.size_limit;
        let watch = out_path.clone();
        let over = move || std::fs::metadata(&watch).map(|m| m.len() > size_limit).unwrap_or(false);
        let started_ns = util::utc_ns();
        let run = proc::run(ToolRun {
            program: &tool,
            args,
            owner: dev_id,
            time_limit: Duration::from_millis(c.time_limit_ms as u64),
            cancel: Some(&ctx.cancel),
            stop_when: Some(&over),
            stop_signal: libc::SIGINT,
            scratch: &dev.scratch,
        })?;
        let ended_ns = util::utc_ns();
        if run.cancelled {
            std::fs::remove_file(&out_path).ok();
            bail!("cancelled");
        }
        let size = std::fs::metadata(&out_path).map(|m| m.len()).unwrap_or(0);
        if size == 0 {
            std::fs::remove_file(&out_path).ok();
            bail!("hackrf_transfer received nothing: {}", run.stderr.trim().lines().last().unwrap_or(""));
        }
        let want = samples as u64 * 2;
        let stats = iq_stats(&out_path, 16 << 20)?;
        Ok(Output {
            summary: json!({
                "freq_hz": c.args["freq_hz"], "sample_rate_hz": c.args["sample_rate_hz"],
                "samples_requested": samples, "samples_received": size / 2,
                "short_read": size < want,
                "stopped_at_limit": run.timed_out || run.stopped_early,
                "iq": stats,
                "duration_ms": run.elapsed_ms,
            }),
            records: vec![NewRecord {
                path: out_path,
                media_type: "application/x-iq-cs8",
                t_start_utc_ns: started_ns,
                t_end_utc_ns: ended_ns,
                // If fewer samples arrived than requested, record the shortfall as dropped.
                dropped: Some((want.saturating_sub(size) / 2) as i64),
                truncated: run.timed_out || run.stopped_early,
                meta: json!({"tool": "hackrf_transfer", "format": "cs8", "device": info,
                             "freq_hz": c.args["freq_hz"], "sample_rate_hz": c.args["sample_rate_hz"],
                             "lna_gain_db": c.args["lna_gain_db"], "vga_gain_db": c.args["vga_gain_db"]}),
            }],
            active_ms: run.elapsed_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hackrf_info_output() {
        let out = "hackrf_info version: 2024.02.1\nFound HackRF\nIndex: 0\nSerial number: 0000000000000000a1b2c3d4e5f60718\nBoard ID Number: 2 (HackRF One)\nFirmware Version: 2021.03.1 (API:1.04)\nPart ID Number: 0xa000cb3c 0x004b435e\n";
        let b = parse_hackrf_info(out);
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].0, "0000000000000000a1b2c3d4e5f60718");
        assert!(b[0].1.starts_with("2021.03.1"));
        assert!(parse_hackrf_info("No HackRF boards found.\n").is_empty());
    }

    #[test]
    fn sweep_filter_drops_out_of_range_rows() {
        let csv = "\
2026-11-30, 10:00:00.000000, 2400000000, 2405000000, 1000000.00, 20, -60.0, -61.0, -30.0, -62.0, -63.0
2026-11-30, 10:00:00.000100, 2480000000, 2485000000, 1000000.00, 20, -10.0, -10.0, -10.0, -10.0, -10.0
2026-11-30, 10:00:00.000200, 2395000000, 2400000000, 1000000.00, 20, -5.0, -5.0, -5.0, -5.0, -5.0
broken,line
";
        let mut out = Vec::new();
        let st = filter_sweep_csv(csv.as_bytes(), &mut out, 2400e6, 2483.5e6).unwrap();
        assert_eq!(st.rows_kept, 1);
        assert_eq!(st.rows_dropped_out_of_range, 2, "rows straddling the range and rows outside it are dropped");
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(text.contains("2400000000"));
        assert_eq!(st.peaks[0], (2402.5e6, -30.0));
        assert_eq!(st.bins, 5);
    }

    #[test]
    fn rf_asset_range_round_trip() {
        assert_eq!(rf_range_hz(&crate::scope::rf_asset_id(2400.0, 2483.5)), Some((2400e6, 2483.5e6)));
        assert_eq!(rf_range_hz("wifi:AA"), None);
    }

    #[test]
    fn iq_statistics() {
        let p = std::env::temp_dir().join(util::new_id("yati-iq"));
        std::fs::write(&p, [127u8, 129, 0, 0]).unwrap(); // 127, -127, 0, 0
        let s = iq_stats(&p, 1024).unwrap();
        assert_eq!(s["components_analyzed"], 4);
        assert_eq!(s["peak_abs"], 127);
        assert_eq!(s["clipped_fraction"], 0.5);
        std::fs::remove_file(p).ok();
    }
}
