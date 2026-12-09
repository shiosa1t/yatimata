//! The watchdog, independent of the kernel, and the emergency stop.
//!
//! The kernel writes a liveness mark every second. When the mark stops, the watchdog stops the external
//! commands the kernel started (a running tcpdump, hackrf_transfer, ...) and returns the devices to their original
//! state, so that operations on real devices do not keep running when the kernel dies.
//! It writes what it did to its own journal; the kernel takes that into the record layer at its next start.

use crate::config::Config;
use crate::drivers::DeviceRegistry;
use crate::store::NewEvent;
use crate::util;
use anyhow::Result;
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// If the mark is older than this, the kernel is considered stopped.
pub const STALE_AFTER: Duration = Duration::from_secs(5);

pub fn journal_path(run_dir: &Path) -> PathBuf {
    run_dir.join("watchdog.jsonl")
}

/// Write the mark that shows the kernel is alive.
pub fn beat(cfg: &Config) {
    let tmp = cfg.heartbeat_path().with_extension("tmp");
    if std::fs::write(&tmp, format!("{} {} {}", util::mono_ns(), util::boot_id(), std::process::id())).is_ok() {
        let _ = std::fs::rename(&tmp, cfg.heartbeat_path());
    }
}

#[derive(Debug, PartialEq)]
pub enum KernelState {
    Alive,
    /// The mark is old, or the process that wrote it is gone.
    Dead(String),
    /// The kernel has never been started.
    NeverStarted,
}

pub fn kernel_state(cfg: &Config) -> KernelState {
    let Ok(s) = std::fs::read_to_string(cfg.heartbeat_path()) else { return KernelState::NeverStarted };
    let mut it = s.split_whitespace();
    let (Some(ns), Some(boot), Some(pid)) = (it.next().and_then(|n| n.parse::<i64>().ok()), it.next(), it.next().and_then(|p| p.parse::<i32>().ok())) else {
        return KernelState::Dead("cannot read the liveness mark".into());
    };
    if boot != util::boot_id() {
        return KernelState::Dead("the host was rebooted".into());
    }
    // SAFETY: signal 0 only checks whether the process exists; nothing is sent.
    let exists = unsafe { libc::kill(pid, 0) } == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
    if !exists {
        return KernelState::Dead(format!("kernel process {pid} is gone"));
    }
    let age = util::mono_ns() - ns;
    if age > STALE_AFTER.as_nanos() as i64 {
        return KernelState::Dead(format!("the liveness mark has been stale for {} ms", age / 1_000_000));
    }
    KernelState::Alive
}

fn log(cfg: &Config, kind: &str, detail: Value) {
    let line = json!({"ts_utc_ns": util::utc_ns(), "mono_ns": util::mono_ns(), "boot_id": util::boot_id(), "kind": kind, "detail": detail});
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(journal_path(&cfg.run_dir)) {
        let _ = writeln!(f, "{line}");
        let _ = f.sync_data();
    }
}

/// Emergency stop. Stops the external commands the kernel started and returns the devices to their original state.
pub fn emergency_stop(cfg: &Config, why: &str) -> Value {
    let mut killed = Vec::new();
    if let Ok(rd) = std::fs::read_dir(cfg.active_dir()) {
        for e in rd.flatten() {
            if let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) {
                // SAFETY: only sends a signal to the process group of a child the kernel started.
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
                killed.push(pid);
            }
            std::fs::remove_file(e.path()).ok();
        }
    }
    // Per-device cleanup (removing the monitor interface, and so on).
    let mut devices = Vec::new();
    if let Ok(reg) = DeviceRegistry::load(&cfg.devices_path, &cfg.base) {
        for dev in reg.all() {
            let stopped = dev.stop().is_ok() && dev.verify_stopped().unwrap_or(false);
            devices.push(json!({"device_id": dev.id(), "stop_confirmed": stopped}));
        }
    }
    let detail = json!({"reason": why, "killed_pids": killed, "devices": devices});
    log(cfg, "emergency_stop", detail.clone());
    detail
}

/// Keep watching the kernel.
pub fn run(cfg: &Config, stop: &dyn Fn() -> bool) {
    log(cfg, "watchdog_started", json!({"pid": std::process::id()}));
    let mut handled = false;
    while !stop() {
        match kernel_state(cfg) {
            KernelState::Alive => handled = false,
            KernelState::Dead(why) if !handled => {
                emergency_stop(cfg, &why);
                handled = true;
            }
            _ => {}
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Take the watchdog's journal into the record layer. Called when the kernel starts.
pub fn ingest(k: &crate::kernel::Kernel) -> Result<usize> {
    let Ok(text) = std::fs::read_to_string(journal_path(&k.cfg.run_dir)) else { return Ok(0) };
    let done = k.store.scalar_i64("SELECT COUNT(*) FROM events WHERE kind = 'watchdog.event'", &[])? as usize;
    let mut n = 0;
    for line in text.lines().skip(done) {
        if let Ok(v) = serde_json::from_str::<Value>(line) {
            k.emit(NewEvent::new("watchdog", "watchdog.event", v))?;
            n += 1;
        }
    }
    Ok(n)
}
