//! Oracles: devices that return facts from the real target, without a model's interpretation in between.
//!
//! An oracle runs as a process independent of the kernel and writes its observations to its own journal (append-only JSONL).
//! Observation continues even when the kernel is down, and the kernel ingests the journal after it starts. Anomalies of the target
//! and the life or death of the kernel can thus be recorded separately.
//! To add a kind of observation, implement `Probe` and add one line to `build_probe` (for example a serial boot banner, or ping).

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
    /// The asset ID of the observed target.
    pub asset: String,
    pub kind: String,
    #[serde(default)]
    pub path: Option<String>,
    /// If heartbeats stop for this long, it is a "hang".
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
    let text = std::fs::read_to_string(path).with_context(|| format!("cannot read the oracle configuration: {}", path.display()))?;
    let f: OraclesFile = toml::from_str(&text).context("the oracle configuration is malformed")?;
    for o in &f.oracle {
        if !crate::scope::is_plain_id(&o.id) {
            bail!("the oracle ID contains characters that are not allowed: {:?}", o.id);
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

/// Where the liveness mark lives: in memory (/dev/shm). On the same SD card as the records, writeback can delay the
/// mark by seconds, and a running oracle would be judged "not running".
/// Anyone can write to /dev/shm, so the reader checks that the mark's owner is the journal's owner (`is_alive`).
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

/// The oracle's journal. It has sequence numbers and a hash chain, so gaps and rewrites can be detected.
pub struct Journal {
    file: std::fs::File,
    source: String,
    asset: String,
    seq: i64,
    prev: String,
    /// The liveness mark. Kept open and overwritten in place.
    alive: Option<std::fs::File>,
    alive_written: std::cell::Cell<Option<Instant>>,
    /// The signal to the thread that flushes the journal to storage. The observation loop does not wait for the flush.
    sync: Option<std::sync::mpsc::Sender<()>>,
    alive_at: PathBuf,
}

impl Drop for Journal {
    fn drop(&mut self) {
        // Closing the signal's sender makes the flushing thread write out the rest and end.
        self.sync.take();
        // A stopped oracle leaves no mark behind.
        if self.alive.is_some() {
            std::fs::remove_file(&self.alive_at).ok();
        }
    }
}

fn write_alive(f: &std::fs::File) -> bool {
    // Overwrite one fixed-length line in place. Write-then-rename waits for writeback on an SD card and delays the mark
    // by seconds. It is one short overwrite, so a reader never sees a partial mark.
    use std::os::unix::fs::FileExt;
    let line = format!("{:020} {}\n", util::mono_ns(), util::boot_id());
    f.write_at(line.as_bytes(), 0).is_ok()
}

impl Journal {
    pub fn open(run_dir: &Path, source: &str, asset: &str) -> Result<Journal> {
        std::fs::create_dir_all(journal_dir(run_dir))?;
        let path = journal_path(run_dir, source);
        // Continue from the end of an existing journal.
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
        // Links are not followed. If someone else put the same name there first, it cannot be opened and no mark is written (the oracle counts as not running).
        use std::os::unix::fs::OpenOptionsExt;
        let alive_at = alive_path(run_dir, source);
        let alive = std::fs::OpenOptions::new().create(true).truncate(false).write(true).mode(0o644).custom_flags(libc::O_NOFOLLOW).open(&alive_at).ok();
        // fsync can take seconds on an SD card. Waiting for it inside the observation loop would delay the recorded time of
        // notifications arriving meanwhile, and verification could mistake "the reboot of the reset" for "a reboot after the steps".
        // So another thread flushes and the observation loop never blocks. The kernel reads and ingests the journal right away.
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

    /// Write one observation. Times that come from the target are not trusted and go in a separate field.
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

    /// Show that the oracle is alive. The kernel trusts the oracle's results only while this mark is fresh.
    pub fn mark_alive(&self) {
        // Write at most once every 0.5 seconds (to reduce writes to the SD card).
        if self.alive_written.get().map(|t| t.elapsed() < Duration::from_millis(500)).unwrap_or(false) {
            return;
        }
        if self.alive.as_ref().map(|f| write_alive(f)).unwrap_or(false) {
            self.alive_written.set(Some(Instant::now()));
        }
    }
}

/// Remove the liveness mark. For cleanup after an oracle is stopped.
pub fn forget_alive(run_dir: &Path, id: &str) {
    std::fs::remove_file(alive_path(run_dir, id)).ok();
}

/// Whether the oracle is still observing. False if the mark is older than `max_age`.
pub fn is_alive(run_dir: &Path, id: &str, max_age: Duration) -> bool {
    use std::os::unix::fs::MetadataExt;
    let path = alive_path(run_dir, id);
    // The mark must be a regular file placed by the one who writes the journal (the oracle).
    let (Ok(mark), Ok(journal)) = (std::fs::symlink_metadata(&path), std::fs::metadata(journal_path(run_dir, id))) else { return false };
    if !mark.file_type().is_file() || mark.uid() != journal.uid() {
        return false;
    }
    let Ok(s) = std::fs::read_to_string(&path) else { return false };
    let mut it = s.split_whitespace();
    let (Some(ns), Some(boot)) = (it.next().and_then(|n| n.parse::<i64>().ok()), it.next()) else { return false };
    boot == util::boot_id() && util::mono_ns() - ns <= max_age.as_nanos() as i64
}

/// A way of observing.
pub trait Probe {
    /// Keep observing. Returns when a restart is needed, for example when the connection to the target is lost.
    fn run(&mut self, journal: &mut Journal) -> Result<()>;
}

pub fn build_probe(cfg: &OracleConfig, base: &Path) -> Result<Box<dyn Probe>> {
    match cfg.kind.as_str() {
        "status_socket" => {
            let p = cfg.path.as_deref().ok_or_else(|| anyhow!("status_socket needs a path"))?;
            let path = if Path::new(p).is_absolute() { PathBuf::from(p) } else { base.join(p) };
            let hang_after = Duration::from_millis(util::parse_duration_ms(cfg.hang_after.as_deref().unwrap_or("600ms"))? as u64);
            Ok(Box::new(StatusSocketProbe { path, hang_after, last_boot: None, hung: false }))
        }
        other => bail!("unknown oracle kind: {other:?}"),
    }
}

/// Read the target's status notifications (`BOOT <count> <time since boot>` and `HB ...`).
/// A change of the boot count is recorded as a reboot; notifications stopping is recorded as a hang.
pub struct StatusSocketProbe {
    path: PathBuf,
    hang_after: Duration,
    last_boot: Option<u64>,
    hung: bool,
}

impl Probe for StatusSocketProbe {
    fn run(&mut self, journal: &mut Journal) -> Result<()> {
        let s = UnixStream::connect(&self.path).with_context(|| format!("cannot connect to the target's status notifications: {}", self.path.display()))?;
        s.set_read_timeout(Some(Duration::from_millis(100)))?;
        let mut r = BufReader::new(s);
        let mut last_seen = Instant::now();
        let mut line = String::new();
        loop {
            journal.mark_alive();
            line.clear();
            match r.read_line(&mut line) {
                Ok(0) => bail!("the target's status notifications were closed"),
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
                    // Notifications also stop in the middle of a reboot. Only a longer silence counts as a hang.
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

/// Keep one oracle running. While the target is unreachable, record that and wait.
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

/// Ingest the oracles' journals into the record layer. Returns the number ingested.
/// Gaps in the sequence and hash mismatches are kept as `oracle.gap`.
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
                // A final line still being written is not ingested yet.
                continue;
            };
            let seq = v["seq"].as_i64().unwrap_or(0);
            let hash = v["hash"].as_str().unwrap_or("").to_string();
            // Check the integrity of the journal itself (sequence and chain).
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
            // Observations whose claimed asset is not in the scope are not ingested.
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

