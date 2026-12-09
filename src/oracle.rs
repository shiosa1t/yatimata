//! 判定器(設計書 8.1)。実機から事実を返す装置で、モデルの解釈を介さない。
//!
//! 判定器は核から独立したプロセスとして動き、観測を自分の日誌(追記専用の JSONL)に書く。
//! 核が落ちていても観測は続き、核は起動後に日誌から取り込む。実機の異常と核の生死を
//! 切り分けて記録できる(設計書 3.3)。
//!
//! 観測の種類を足すには、`Probe` を実装して `build_probe` に 1 行足す(例: シリアルの起動表示、ping)。

use crate::store::NewEvent;
use crate::util;
use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OracleConfig {
    pub id: String,
    /// 観測する対象の資産 ID。
    pub asset: String,
    pub kind: String,
    #[serde(default)]
    pub path: Option<String>,
    /// これだけ生存通知が途絶えたら「応答停止」とする。
    #[serde(default)]
    pub hang_after: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OraclesFile {
    #[serde(default)]
    oracle: Vec<OracleConfig>,
}

pub fn load_configs(path: &Path) -> Result<Vec<OracleConfig>> {
    if !path.exists() {
        return Ok(vec![]);
    }
    let text = std::fs::read_to_string(path).with_context(|| format!("判定器の設定が読めない: {}", path.display()))?;
    let f: OraclesFile = toml::from_str(&text).context("判定器の設定の書式が不正")?;
    for o in &f.oracle {
        if !crate::scope::is_plain_id(&o.id) {
            bail!("判定器の ID に使えない文字がある: {:?}", o.id);
        }
    }
    Ok(f.oracle)
}

pub fn journal_dir(run_dir: &Path) -> PathBuf {
    run_dir.join("oracle")
}

fn journal_path(run_dir: &Path, id: &str) -> PathBuf {
    journal_dir(run_dir).join(format!("{id}.jsonl"))
}

/// 生存の印の置き場所。メモリ上(/dev/shm)に置く。
/// 記録と同じ SD カードに置くと、書き出し待ちで印が何秒も遅れ、動いている判定器を「動いていない」と誤って判定した。
/// /dev/shm は誰でも書けるので、読む側は印の持ち主が日誌の持ち主と同じことを確かめる(`is_alive`)。
fn alive_path(run_dir: &Path, id: &str) -> PathBuf {
    let shm = Path::new("/dev/shm");
    if shm.is_dir() {
        let dir = run_dir.canonicalize().unwrap_or_else(|_| run_dir.to_path_buf());
        let key = util::sha256_hex(format!("{}\0{id}", dir.display()).as_bytes());
        shm.join(format!("yatimata-{}.alive", &key[..24]))
    } else {
        journal_dir(run_dir).join(format!("{id}.alive"))
    }
}

/// 判定器の日誌。連番とハッシュの連鎖を持ち、欠落と書き換えを検出できる。
pub struct Journal {
    file: std::fs::File,
    source: String,
    asset: String,
    seq: i64,
    prev: String,
    /// 生存の印。開いたまま、同じ場所に上書きする。
    alive: Option<std::fs::File>,
    alive_written: std::cell::Cell<Option<Instant>>,
    /// 日誌を記憶装置へ書き出す係への合図。観測の輪は、書き出しの完了を待たない。
    sync: Option<std::sync::mpsc::Sender<()>>,
    alive_at: PathBuf,
}

impl Drop for Journal {
    fn drop(&mut self) {
        // 合図の口を閉じると、書き出しの係は残りを書き出して終わる。
        self.sync.take();
        // 止まった判定器の印は残さない。
        if self.alive.is_some() {
            std::fs::remove_file(&self.alive_at).ok();
        }
    }
}

fn write_alive(f: &std::fs::File) -> bool {
    // 同じ長さの 1 行を、同じ場所に上書きする。別名で書いて置き換える方法は、SD カードでは
    // 置き換えのたびに書き出しを待たされ、印が何秒も遅れた。1 回の短い上書きなので、読む側が書きかけを見ることはない。
    use std::os::unix::fs::FileExt;
    let line = format!("{:020} {}\n", util::mono_ns(), util::boot_id());
    f.write_at(line.as_bytes(), 0).is_ok()
}

impl Journal {
    pub fn open(run_dir: &Path, source: &str, asset: &str) -> Result<Journal> {
        std::fs::create_dir_all(journal_dir(run_dir))?;
        let path = journal_path(run_dir, source);
        // 既存の日誌の続きから書く。
        let (mut seq, mut prev) = (0, "genesis".to_string());
        if let Ok(f) = std::fs::File::open(&path) {
            for line in BufReader::new(f).lines().map_while(Result::ok) {
                if let Ok(v) = serde_json::from_str::<Value>(&line) {
                    seq = v["seq"].as_i64().unwrap_or(seq);
                    prev = v["hash"].as_str().unwrap_or(&prev).to_string();
                }
            }
        }
        let file = std::fs::OpenOptions::new().create(true).append(true).open(&path)?;
        // リンクはたどらない。ほかの人が先に同じ名前を置いていたら開けず、印は打てない(判定器は動いていない扱いになる)。
        use std::os::unix::fs::OpenOptionsExt;
        let alive_at = alive_path(run_dir, source);
        let alive = std::fs::OpenOptions::new().create(true).truncate(false).write(true).mode(0o644).custom_flags(libc::O_NOFOLLOW).open(&alive_at).ok();
        // 記憶装置への書き出し(fsync)は、SD カードでは数秒かかることがある。観測の輪の中で待つと、その間に届いた
        // 通知の時刻が遅れて記録され、検証が「入れ直しの再起動」を「手順のあとの再起動」と取り違えた。
        // 書き出しは別のスレッドに任せ、観測の輪は止めない。核は日誌を読んですぐ自分の記録に取り込む。
        let sync = file.try_clone().ok().map(|f| {
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            std::thread::spawn(move || {
                while rx.recv().is_ok() {
                    while rx.try_recv().is_ok() {}
                    let _ = f.sync_data();
                }
                let _ = f.sync_data();
            });
            tx
        });
        Ok(Journal { file, source: source.to_string(), asset: asset.to_string(), seq, prev, alive, alive_written: std::cell::Cell::new(None), sync, alive_at })
    }

    /// 観測を 1 件書く。対象由来の時刻は信用しない前提で、別のフィールドに入れる。
    pub fn write(&mut self, kind: &str, target_time: Option<&str>, detail: Value) -> Result<()> {
        self.seq += 1;
        let mut ev = json!({
            "seq": self.seq, "source": self.source, "asset_id": self.asset, "kind": kind,
            "ts_utc_ns": util::utc_ns(), "mono_ns": util::mono_ns(), "boot_id": util::boot_id(),
            "target_time": target_time, "detail": detail, "prev": self.prev,
        });
        let hash = util::sha256_hex(ev.to_string().as_bytes());
        ev["hash"] = json!(hash);
        writeln!(self.file, "{ev}")?;
        match &self.sync {
            Some(tx) => {
                let _ = tx.send(());
            }
            None => self.file.sync_data()?,
        }
        self.prev = hash;
        Ok(())
    }

    /// 判定器が生きていることを示す。核は、この印が新しいときだけ判定器の結果を信用する。
    pub fn mark_alive(&self) {
        // 書き込みは 0.5 秒に 1 回まで(SD カードへの書き込みを減らす)。
        if self.alive_written.get().map(|t| t.elapsed() < Duration::from_millis(500)).unwrap_or(false) {
            return;
        }
        if self.alive.as_ref().map(|f| write_alive(f)).unwrap_or(false) {
            self.alive_written.set(Some(Instant::now()));
        }
    }
}

/// 生存の印を消す。判定器を止めたあとの片付け用。
pub fn forget_alive(run_dir: &Path, id: &str) {
    std::fs::remove_file(alive_path(run_dir, id)).ok();
}

/// 判定器が今も観測を続けているか。印が `max_age` より古ければ false。
pub fn is_alive(run_dir: &Path, id: &str, max_age: Duration) -> bool {
    use std::os::unix::fs::MetadataExt;
    let path = alive_path(run_dir, id);
    // 印は、日誌を書いている本人(判定器)が置いた普通のファイルに限る。
    let (Ok(mark), Ok(journal)) = (std::fs::symlink_metadata(&path), std::fs::metadata(journal_path(run_dir, id))) else { return false };
    if !mark.file_type().is_file() || mark.uid() != journal.uid() {
        return false;
    }
    let Ok(s) = std::fs::read_to_string(&path) else { return false };
    let mut it = s.split_whitespace();
    let (Some(ns), Some(boot)) = (it.next().and_then(|n| n.parse::<i64>().ok()), it.next()) else { return false };
    boot == util::boot_id() && util::mono_ns() - ns <= max_age.as_nanos() as i64
}

/// 観測の方法。
pub trait Probe {
    /// 観測を続ける。戻るのは、対象への接続が切れたときなど、やり直しが要るとき。
    fn run(&mut self, journal: &mut Journal) -> Result<()>;
}

pub fn build_probe(cfg: &OracleConfig, base: &Path) -> Result<Box<dyn Probe>> {
    match cfg.kind.as_str() {
        "status_socket" => {
            let p = cfg.path.as_deref().ok_or_else(|| anyhow!("status_socket には path が要る"))?;
            let path = if Path::new(p).is_absolute() { PathBuf::from(p) } else { base.join(p) };
            let hang_after = Duration::from_millis(util::parse_duration_ms(cfg.hang_after.as_deref().unwrap_or("600ms"))? as u64);
            Ok(Box::new(StatusSocketProbe { path, hang_after, last_boot: None, hung: false }))
        }
        other => bail!("知らない判定器の種類: {other:?}"),
    }
}

/// 対象の状態通知(`BOOT <回数> <起動からの時間>` と `HB ...`)を読む。
/// 起動回数が変われば再起動、通知が途絶えれば応答停止として記録する。
pub struct StatusSocketProbe {
    path: PathBuf,
    hang_after: Duration,
    last_boot: Option<u64>,
    hung: bool,
}

impl Probe for StatusSocketProbe {
    fn run(&mut self, journal: &mut Journal) -> Result<()> {
        let s = UnixStream::connect(&self.path).with_context(|| format!("対象の状態通知に接続できない: {}", self.path.display()))?;
        s.set_read_timeout(Some(Duration::from_millis(100)))?;
        let mut r = BufReader::new(s);
        let mut last_seen = Instant::now();
        let mut line = String::new();
        loop {
            journal.mark_alive();
            line.clear();
            match r.read_line(&mut line) {
                Ok(0) => bail!("対象の状態通知が閉じた"),
                Ok(_) => {
                    last_seen = Instant::now();
                    let mut it = line.split_whitespace();
                    let (tag, boot, uptime) = (it.next().unwrap_or(""), it.next().and_then(|n| n.parse::<u64>().ok()), it.next());
                    let Some(boot) = boot else { continue };
                    if self.hung {
                        self.hung = false;
                        journal.write("recovered", uptime, json!({"boot_count": boot}))?;
                    }
                    if tag == "BOOT" || self.last_boot.map(|b| b != boot).unwrap_or(true) {
                        match self.last_boot {
                            None => journal.write("online", uptime, json!({"boot_count": boot}))?,
                            Some(prev) if prev != boot => journal.write("reboot", uptime, json!({"boot_count": boot, "previous_boot_count": prev}))?,
                            _ => {}
                        }
                        self.last_boot = Some(boot);
                    }
                }
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                    // 再起動の途中でも通知は途絶える。しばらく続いた場合だけ応答停止とする。
                    if !self.hung && last_seen.elapsed() > self.hang_after {
                        self.hung = true;
                        journal.write("hang", None, json!({"silent_ms": last_seen.elapsed().as_millis() as u64}))?;
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
}

/// 判定器を 1 つ動かし続ける。対象に届かない間は、その旨を記録して待つ。
pub fn run_oracle(cfg: &OracleConfig, base: &Path, run_dir: &Path, stop: &dyn Fn() -> bool) -> Result<()> {
    let mut journal = Journal::open(run_dir, &cfg.id, &cfg.asset)?;
    let mut probe = build_probe(cfg, base)?;
    journal.write("oracle_started", None, json!({"kind": cfg.kind}))?;
    let mut reported_unreachable = false;
    while !stop() {
        journal.mark_alive();
        match probe.run(&mut journal) {
            Ok(()) => {}
            Err(e) => {
                if !reported_unreachable {
                    journal.write("unreachable", None, json!({"error": format!("{e:#}")}))?;
                    reported_unreachable = true;
                }
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
        }
        reported_unreachable = false;
    }
    Ok(())
}

/// 判定器の日誌を記録層へ取り込む。返り値は取り込んだ件数。
/// 連番の飛びとハッシュの不一致は `oracle.gap` として残す。
pub fn ingest(kernel: &crate::kernel::Kernel) -> Result<usize> {
    let dir = journal_dir(&kernel.cfg.run_dir);
    let Ok(rd) = std::fs::read_dir(&dir) else { return Ok(0) };
    let run = kernel.active_run_id();
    let mut n = 0;
    for entry in rd.flatten() {
        let path = entry.path();
        if path.extension().map(|e| e != "jsonl").unwrap_or(true) {
            continue;
        }
        let Some(source) = path.file_stem().map(|s| s.to_string_lossy().to_string()) else { continue };
        let last = kernel.store.scalar_i64("SELECT COALESCE(MAX(source_seq), 0) FROM device_events WHERE source = ?1", &[&source])?;
        let Ok(f) = std::fs::File::open(&path) else { continue };
        let (mut expect, mut prev_hash): (i64, Option<String>) = (0, None);
        for line in BufReader::new(f).lines().map_while(Result::ok) {
            let Ok(mut v) = serde_json::from_str::<Value>(&line) else {
                // 書きかけの最終行はまだ取り込まない。
                continue;
            };
            let seq = v["seq"].as_i64().unwrap_or(0);
            let hash = v["hash"].as_str().unwrap_or("").to_string();
            // 日誌そのものの整合性(連番と連鎖)を確かめる。
            let body_ok = {
                let obj = v.as_object_mut().unwrap();
                obj.remove("hash");
                util::sha256_hex(v.to_string().as_bytes()) == hash
            };
            let chain_ok = prev_hash.as_deref().map(|p| v["prev"].as_str() == Some(p)).unwrap_or(true);
            let seq_ok = expect == 0 || seq == expect + 1;
            if seq > last && (!body_ok || !chain_ok || !seq_ok) {
                kernel.emit(
                    NewEvent::new("kernel", "oracle.gap", json!({"source": source, "seq": seq, "expected_seq": expect + 1,
                        "hash_ok": body_ok, "chain_ok": chain_ok}))
                    .run(run.as_deref()),
                )?;
            }
            expect = seq;
            prev_hash = Some(hash);
            if seq <= last {
                continue;
            }
            // 判定器が名乗る資産が許可範囲にないものは取り込まない。
            let asset = v["asset_id"].as_str().unwrap_or("");
            if !kernel.scope.has_asset(asset) {
                continue;
            }
            kernel.emit(
                NewEvent::new(
                    &format!("oracle:{source}"),
                    "device.event",
                    json!({"source": source, "source_seq": seq, "asset_id": asset, "kind": v["kind"], "ts_utc_ns": v["ts_utc_ns"],
                           "mono_ns": v["mono_ns"], "boot_id": v["boot_id"], "target_time": v["target_time"], "detail": v["detail"]}),
                )
                .run(run.as_deref()),
            )?;
            n += 1;
        }
    }
    Ok(n)
}

