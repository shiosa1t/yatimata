//! Launching external commands.
//!
//! Child processes are always started with an argument array, never through a shell. Strings
//! supplied by the model are never used as command names or options.
//! Every launch has a time limit, and the PIDs of running children are written to files,
//! so that an independent watchdog can find and stop them even if the kernel dies.

use anyhow::{anyhow, Context, Result};
use std::collections::BTreeMap;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

static ACTIVE_DIR: OnceLock<PathBuf> = OnceLock::new();
static ACTIVE: Mutex<BTreeMap<i32, String>> = Mutex::new(BTreeMap::new());

/// Set where the PIDs of running children are written. Called once when the kernel starts.
pub fn set_active_dir(dir: &Path) {
    std::fs::create_dir_all(dir).ok();
    // Remove stale PID files only. Stopping children of an earlier run is the job of kernel recovery and the watchdog.
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            std::fs::remove_file(e.path()).ok();
        }
    }
    let _ = ACTIVE_DIR.set(dir.to_path_buf());
}

fn register(pid: i32, owner: &str) {
    ACTIVE.lock().unwrap().insert(pid, owner.to_string());
    if let Some(dir) = ACTIVE_DIR.get() {
        std::fs::write(dir.join(pid.to_string()), owner).ok();
    }
}

fn unregister(pid: i32) {
    ACTIVE.lock().unwrap().remove(&pid);
    if let Some(dir) = ACTIVE_DIR.get() {
        std::fs::remove_file(dir.join(pid.to_string())).ok();
    }
}

/// Number of child processes running for a device. Used to verify that it stopped.
pub fn active_for(owner: &str) -> usize {
    ACTIVE.lock().unwrap().values().filter(|o| o.as_str() == owner).count()
}

/// Stop the child processes running for a device.
pub fn kill_for(owner: &str) {
    let pids: Vec<i32> = ACTIVE.lock().unwrap().iter().filter(|(_, o)| o.as_str() == owner).map(|(p, _)| *p).collect();
    for pid in pids {
        signal_group(pid, libc::SIGKILL);
    }
}

/// Stop all child processes (emergency stop).
pub fn kill_all() {
    let pids: Vec<i32> = ACTIVE.lock().unwrap().keys().copied().collect();
    for pid in pids {
        signal_group(pid, libc::SIGKILL);
    }
}

fn signal_group(pid: i32, sig: i32) {
    // SAFETY: only signals the process group of a child we started ourselves.
    unsafe {
        libc::kill(-pid, sig);
    }
}

#[derive(Debug)]
pub struct ToolResult {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    /// Stopped because the time limit was reached.
    pub timed_out: bool,
    /// Stopped by cancellation (revocation, emergency stop).
    pub cancelled: bool,
    /// Stopped because `stop_when` became true (size limit, etc.).
    pub stopped_early: bool,
    pub elapsed_ms: i64,
}

pub struct ToolRun<'a> {
    pub program: &'a Path,
    pub args: Vec<String>,
    /// Which device this launch is for.
    pub owner: &'a str,
    pub time_limit: Duration,
    pub cancel: Option<&'a AtomicBool>,
    /// Called periodically; the child is stopped when it returns true. Used for the capture size limit.
    pub stop_when: Option<&'a dyn Fn() -> bool>,
    /// Signal sent first when stopping. tcpdump prints its statistics and exits on SIGINT.
    pub stop_signal: i32,
    /// Working directory for the output.
    pub scratch: &'a Path,
}

const MAX_CAPTURED_OUTPUT: u64 = 256 * 1024;

fn read_capped(path: &Path) -> String {
    use std::io::Read;
    let mut s = Vec::new();
    if let Ok(f) = std::fs::File::open(path) {
        f.take(MAX_CAPTURED_OUTPUT).read_to_end(&mut s).ok();
    }
    String::from_utf8_lossy(&s).to_string()
}

/// Start one external command and wait for it to finish.
pub fn run(r: ToolRun) -> Result<ToolResult> {
    std::fs::create_dir_all(r.scratch).ok();
    let tag = crate::util::new_id("tool");
    let out_path = r.scratch.join(format!("{tag}.out"));
    let err_path = r.scratch.join(format!("{tag}.err"));
    let out = std::fs::File::create(&out_path)?;
    let err = std::fs::File::create(&err_path)?;
    let started = Instant::now();
    let mut child = Command::new(r.program)
        .args(&r.args)
        .stdin(Stdio::null())
        .stdout(out)
        .stderr(err)
        // Pass only a minimal environment.
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        // Use a separate process group so that grandchildren can be stopped too.
        .process_group(0)
        .spawn()
        .with_context(|| format!("cannot start: {}", r.program.display()))?;
    let pid = child.id() as i32;
    register(pid, r.owner);

    let (mut timed_out, mut cancelled, mut stopped_early) = (false, false, false);
    let mut stop_sent_at: Option<Instant> = None;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Ok(st),
            Ok(None) => {}
            Err(e) => break Err(e),
        }
        if stop_sent_at.is_none() {
            if started.elapsed() >= r.time_limit {
                timed_out = true;
            } else if r.cancel.map(|c| c.load(Ordering::SeqCst)).unwrap_or(false) {
                cancelled = true;
            } else if r.stop_when.map(|f| f()).unwrap_or(false) {
                stopped_early = true;
            }
            if timed_out || cancelled || stopped_early {
                signal_group(pid, if cancelled { libc::SIGKILL } else { r.stop_signal });
                stop_sent_at = Some(Instant::now());
            }
        } else if stop_sent_at.map(|t| t.elapsed() > Duration::from_secs(3)).unwrap_or(false) {
            // Kill it if it does not respond to the gentle stop.
            signal_group(pid, libc::SIGKILL);
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    unregister(pid);
    let status = status.map_err(|e| anyhow!("waiting for the child process failed: {e}"))?;
    let res = ToolResult {
        exit_code: status.code(),
        stdout: read_capped(&out_path),
        stderr: read_capped(&err_path),
        timed_out,
        cancelled,
        stopped_early,
        elapsed_ms: started.elapsed().as_millis() as i64,
    };
    std::fs::remove_file(&out_path).ok();
    std::fs::remove_file(&err_path).ok();
    Ok(res)
}

/// Run a short configuration command (`ip`, `iw`, ...).
pub fn run_quick(program: &str, args: &[&str], owner: &str, scratch: &Path) -> Result<ToolResult> {
    let path = crate::cap::find_tool(program).ok_or_else(|| anyhow!("external command not found: {program}"))?;
    run(ToolRun {
        program: &path,
        args: args.iter().map(|s| s.to_string()).collect(),
        owner,
        time_limit: Duration::from_secs(15),
        cancel: None,
        stop_when: None,
        stop_signal: libc::SIGTERM,
        scratch,
    })
}

/// Turn anything but success (exit code 0) into an error.
pub fn expect_ok(res: ToolResult, what: &str) -> Result<ToolResult> {
    if res.exit_code == Some(0) {
        Ok(res)
    } else {
        Err(anyhow!("{what} failed (exit code {:?}): {}", res.exit_code, res.stderr.trim().lines().last().unwrap_or("")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch() -> PathBuf {
        let d = std::env::temp_dir().join(crate::util::new_id("yati-proc-test"));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn runs_with_argument_array_not_shell() {
        let d = scratch();
        // Check that a string a shell would expand is passed through as a single argument
        let res = run_quick("echo", &["$(id); echo injected"], "t", &d).unwrap();
        assert_eq!(res.stdout.trim(), "$(id); echo injected");
        std::fs::remove_dir_all(d).ok();
    }

    #[test]
    fn enforces_time_limit() {
        let d = scratch();
        let sleep = crate::cap::find_tool("sleep").unwrap();
        let res = run(ToolRun {
            program: &sleep,
            args: vec!["30".into()],
            owner: "t",
            time_limit: Duration::from_millis(150),
            cancel: None,
            stop_when: None,
            stop_signal: libc::SIGTERM,
            scratch: &d,
        })
        .unwrap();
        assert!(res.timed_out);
        assert!(res.elapsed_ms < 5000);
        assert_eq!(active_for("t"), 0, "finished children are removed from the list");
        std::fs::remove_dir_all(d).ok();
    }

    #[test]
    fn cancel_stops_the_child() {
        let d = scratch();
        let sleep = crate::cap::find_tool("sleep").unwrap();
        let cancel = AtomicBool::new(true);
        let res = run(ToolRun {
            program: &sleep,
            args: vec!["30".into()],
            owner: "t2",
            time_limit: Duration::from_secs(20),
            cancel: Some(&cancel),
            stop_when: None,
            stop_signal: libc::SIGTERM,
            scratch: &d,
        })
        .unwrap();
        assert!(res.cancelled);
        assert!(res.elapsed_ms < 5000);
        std::fs::remove_dir_all(d).ok();
    }
}
