//! 外部コマンドの起動。
//!
//! 子プロセスは必ず引数の配列で起動し、シェルを通さない。モデルが渡した文字列を
//! コマンド名やオプションとして使わない(Arsenal 資料 p.13)。
//! すべての起動に時間の上限があり、起動中の PID はファイルに残す。
//! 核が落ちても、独立したウォッチドッグがこのファイルを見て止められるようにするため。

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

/// 起動中の PID を書き出す場所を決める。核の起動時に一度だけ呼ぶ。
pub fn set_active_dir(dir: &Path) {
    std::fs::create_dir_all(dir).ok();
    // 前回の残りを消す。前回の子プロセスの後始末は、核の復旧処理とウォッチドッグが担う。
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

/// ある機材のために動いている子プロセスの数。停止の確認に使う。
pub fn active_for(owner: &str) -> usize {
    ACTIVE.lock().unwrap().values().filter(|o| o.as_str() == owner).count()
}

/// ある機材のために動いている子プロセスを止める。
pub fn kill_for(owner: &str) {
    let pids: Vec<i32> = ACTIVE.lock().unwrap().iter().filter(|(_, o)| o.as_str() == owner).map(|(p, _)| *p).collect();
    for pid in pids {
        signal_group(pid, libc::SIGKILL);
    }
}

/// すべての子プロセスを止める(緊急停止)。
pub fn kill_all() {
    let pids: Vec<i32> = ACTIVE.lock().unwrap().keys().copied().collect();
    for pid in pids {
        signal_group(pid, libc::SIGKILL);
    }
}

fn signal_group(pid: i32, sig: i32) {
    // SAFETY: 自分が起動した子プロセスのグループへシグナルを送るだけ。
    unsafe {
        libc::kill(-pid, sig);
    }
}

#[derive(Debug)]
pub struct ToolResult {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    /// 制限時間に達して止めた。
    pub timed_out: bool,
    /// 取り消し(失効・緊急停止)で止めた。
    pub cancelled: bool,
    /// `stop_when` が真になって止めた(サイズ上限など)。
    pub stopped_early: bool,
    pub elapsed_ms: i64,
}

pub struct ToolRun<'a> {
    pub program: &'a Path,
    pub args: Vec<String>,
    /// どの機材のための起動か。
    pub owner: &'a str,
    pub time_limit: Duration,
    pub cancel: Option<&'a AtomicBool>,
    /// 定期的に呼ばれ、真を返したら止める。取得サイズの上限に使う。
    pub stop_when: Option<&'a dyn Fn() -> bool>,
    /// 止めるときに最初に送るシグナル。tcpdump は SIGINT で統計を出して終わる。
    pub stop_signal: i32,
    /// 出力を置く作業ディレクトリ。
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

/// 外部コマンドを 1 つ起動して終わるまで待つ。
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
        // 環境変数は最小限だけ渡す。
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        // 独立したプロセスグループにして、孫プロセスごと止められるようにする。
        .process_group(0)
        .spawn()
        .with_context(|| format!("起動できない: {}", r.program.display()))?;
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
            // 穏やかな停止に応じなければ強制終了する。
            signal_group(pid, libc::SIGKILL);
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    unregister(pid);
    let status = status.map_err(|e| anyhow!("子プロセスの待機に失敗: {e}"))?;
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

/// 短い設定用コマンドを起動する(`ip` `iw` など)。
pub fn run_quick(program: &str, args: &[&str], owner: &str, scratch: &Path) -> Result<ToolResult> {
    let path = crate::cap::find_tool(program).ok_or_else(|| anyhow!("外部コマンドがない: {program}"))?;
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

/// 成功(終了コード 0)でなければエラーにする。
pub fn expect_ok(res: ToolResult, what: &str) -> Result<ToolResult> {
    if res.exit_code == Some(0) {
        Ok(res)
    } else {
        Err(anyhow!("{what} に失敗(終了コード {:?}): {}", res.exit_code, res.stderr.trim().lines().last().unwrap_or("")))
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
        // シェルなら展開される文字列が、そのまま 1 つの引数として渡ることを確かめる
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
        assert_eq!(active_for("t"), 0, "終わった子プロセスは一覧から消える");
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
