//! 核から独立したウォッチドッグと緊急停止(設計書 5.2)。
//!
//! 核は 1 秒ごとに生存の印を書く。印が途絶えたら、ウォッチドッグは核が起動した
//! 外部コマンド(受信中の tcpdump や hackrf_transfer など)を止め、機材を元の状態に戻す。
//! 核が落ちても、実機側の操作が動き続けないようにするための仕組み。
//! やったことは自分の日誌に書き、核は次の起動時にそれを記録層へ取り込む。

use crate::config::Config;
use crate::drivers::DeviceRegistry;
use crate::store::NewEvent;
use crate::util;
use anyhow::Result;
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// 印がこれより古ければ、核は止まっているとみなす。
pub const STALE_AFTER: Duration = Duration::from_secs(5);

pub fn journal_path(run_dir: &Path) -> PathBuf {
    run_dir.join("watchdog.jsonl")
}

/// 核が生きていることを示す印を書く。
pub fn beat(cfg: &Config) {
    let tmp = cfg.heartbeat_path().with_extension("tmp");
    if std::fs::write(&tmp, format!("{} {} {}", util::mono_ns(), util::boot_id(), std::process::id())).is_ok() {
        let _ = std::fs::rename(&tmp, cfg.heartbeat_path());
    }
}

#[derive(Debug, PartialEq)]
pub enum KernelState {
    Alive,
    /// 印が古い、または印を書いたプロセスがいない。
    Dead(String),
    /// 核がまだ一度も起動していない。
    NeverStarted,
}

pub fn kernel_state(cfg: &Config) -> KernelState {
    let Ok(s) = std::fs::read_to_string(cfg.heartbeat_path()) else { return KernelState::NeverStarted };
    let mut it = s.split_whitespace();
    let (Some(ns), Some(boot), Some(pid)) = (it.next().and_then(|n| n.parse::<i64>().ok()), it.next(), it.next().and_then(|p| p.parse::<i32>().ok())) else {
        return KernelState::Dead("生存の印が読めない".into());
    };
    if boot != util::boot_id() {
        return KernelState::Dead("ホストが再起動した".into());
    }
    // SAFETY: シグナル 0 は、プロセスの有無を確かめるだけで何も送らない。
    let exists = unsafe { libc::kill(pid, 0) } == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
    if !exists {
        return KernelState::Dead(format!("核のプロセス {pid} がいない"));
    }
    let age = util::mono_ns() - ns;
    if age > STALE_AFTER.as_nanos() as i64 {
        return KernelState::Dead(format!("生存の印が {} ms 途絶えている", age / 1_000_000));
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

/// 緊急停止。核が起動した外部コマンドを止め、機材を元に戻す。
pub fn emergency_stop(cfg: &Config, why: &str) -> Value {
    let mut killed = Vec::new();
    if let Ok(rd) = std::fs::read_dir(cfg.active_dir()) {
        for e in rd.flatten() {
            if let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) {
                // SAFETY: 核が起動した子プロセスのグループへシグナルを送るだけ。
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
                killed.push(pid);
            }
            std::fs::remove_file(e.path()).ok();
        }
    }
    // 機材ごとの後片付け(モニター用インタフェースの削除など)。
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

/// 核を見張り続ける。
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

/// ウォッチドッグの日誌を記録層へ取り込む。核の起動時に呼ぶ。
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
