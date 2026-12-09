//! Harness configuration (harness.toml): paths, limits, budgets and the like.
//! The scope and approvals are separate files written only by the operator (the scope module).

use crate::util;
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    paths: PathsFile,
    #[serde(default)]
    limits: LimitsFile,
    #[serde(default)]
    sandbox: SandboxFile,
    #[serde(default)]
    verify: VerifyFile,
    #[serde(default)]
    budget: BudgetFile,
    #[serde(default)]
    ablation: Ablation,
    #[serde(default)]
    operator: OperatorFile,
    #[serde(default)]
    console: ConsoleFile,
    #[serde(default)]
    project: ProjectFile,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ProjectFile {
    name: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ConsoleFile {
    #[serde(default)]
    hosts: Vec<String>,
    /// Whether settings (project creation, devices, scope, models, API keys) may be written from the screen.
    /// When false (default), only a page holding the key printed by `yatimata setup` (on this host's 127.0.0.1) may write.
    #[serde(default)]
    setup_writes: bool,
    #[serde(default)]
    lang: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct OperatorFile {
    /// Needed when the kernel runs as root as a systemd service.
    #[serde(default)]
    uids: Vec<u32>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct PathsFile {
    data: Option<String>,
    run: Option<String>,
    scope: Option<String>,
    approvals: Option<String>,
    devices: Option<String>,
    models: Option<String>,
    known_issues: Option<String>,
    oracles: Option<String>,
    bin: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct LimitsFile {
    max_parallel: Option<usize>,
    job_time: Option<String>,
    job_occupancy: Option<String>,
    min_free: Option<String>,
    max_turns: Option<u32>,
    context_tokens: Option<usize>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct SandboxFile {
    mode: Option<String>,
    memory_max: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct VerifyFile {
    deterministic_trials: Option<u32>,
    nondeterministic_trials: Option<u32>,
    pass_rate: Option<f64>,
    settle: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct BudgetFile {
    device_time: Option<String>,
    model_tokens: Option<i64>,
    wall_time: Option<String>,
}

/// Switches for the staged (ablation) comparison. The full version has all of them true.
#[derive(Debug, Clone, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Ablation {
    /// When false, the planner is not shown past jobs and assets.
    #[serde(default = "yes")]
    pub graph_state: bool,
    /// When false, no verifier is started and candidates stay UNVERIFIED.
    #[serde(default = "yes")]
    pub role_separation: bool,
    /// When false, no reproduction with the oracle is done.
    #[serde(default = "yes")]
    pub internal_verification: bool,
}

fn yes() -> bool {
    true
}

impl Default for Ablation {
    fn default() -> Self {
        Ablation { graph_state: true, role_separation: true, internal_verification: true }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxMode {
    /// No OS-level isolation of the worker. For development and tests only.
    None,
    /// Isolation through systemd-run (network, devices and home are hidden).
    Systemd,
}

#[derive(Debug, Clone)]
pub struct Config {
    /// Base for relative paths (the parent of the directory holding harness.toml, or the project root).
    pub base: PathBuf,
    pub data_dir: PathBuf,
    pub run_dir: PathBuf,
    pub scope_path: PathBuf,
    pub approvals_path: PathBuf,
    pub devices_path: PathBuf,
    pub models_path: PathBuf,
    pub known_issues_path: PathBuf,
    pub oracles_path: PathBuf,
    pub bin_dir: PathBuf,
    pub max_parallel: usize,
    /// Upper limit of elapsed time per job.
    pub job_time_ms: i64,
    /// Upper limit of time one job may occupy a device.
    pub job_occupancy_ms: i64,
    /// Free space below which captures are refused.
    pub min_free_bytes: u64,
    /// Upper limit of exchanges between a worker and its model.
    pub max_turns: u32,
    /// Upper limit of the context assembled by the Context Builder (approximate tokens).
    pub context_tokens: usize,
    pub sandbox: SandboxMode,
    pub sandbox_memory_max: String,
    /// Number of reproductions for deterministic events (at least 2).
    pub deterministic_trials: u32,
    /// Pre-registered number of trials and pass criterion for non-deterministic events.
    pub nondeterministic_trials: u32,
    pub pass_rate: f64,
    /// How long to wait for the oracle's observation after an operation.
    pub settle_ms: i64,
    /// Budget for the whole run, held as an independent constraint.
    pub device_time_ms: i64,
    pub model_tokens: i64,
    pub wall_time_ms: i64,
    pub ablation: Ablation,
    /// User IDs treated as operators in addition to the kernel's own user and root.
    pub operator_uids: Vec<u32>,
    /// Host names besides 127.0.0.1 / localhost under which the console may be opened, for a relay in front (lowercase, no port).
    pub console_hosts: Vec<String>,
    pub console_setup_writes: bool,
    /// Language of the console: "en" or "ja".
    pub console_lang: String,
    /// Project name shown on the dashboard.
    pub project_name: Option<String>,
}

/// Fixed budget split. Initial values for pilot experiments.
pub mod split {
    pub const DEVICE_EXPLORE: f64 = 0.60;
    pub const DEVICE_VERIFY: f64 = 0.25;
    pub const DEVICE_RECOVERY: f64 = 0.15;
    pub const MODEL_WORKER: f64 = 0.50;
    pub const MODEL_PLANNER: f64 = 0.20;
    pub const MODEL_VERIFIER: f64 = 0.20;
    pub const MODEL_RESERVE: f64 = 0.10;
}

impl Config {
    /// Root of where credentials (secrets/ and keys/) live: `<root>` for a manifest at `<root>/config/models.toml`, otherwise the manifest's directory.
    /// A project that uses the global manifest therefore also uses the global login and API keys.
    pub fn cred_base(&self) -> PathBuf {
        let dir = self.models_path.parent().unwrap_or(&self.base);
        if dir.file_name().map(|n| n == "config").unwrap_or(false) {
            dir.parent().unwrap_or(dir).to_path_buf()
        } else {
            dir.to_path_buf()
        }
    }

    pub fn load(path: &Path) -> Result<Config> {
        let text = std::fs::read_to_string(path).with_context(|| format!("cannot read the configuration: {}", path.display()))?;
        // If the configuration file is under config/, its parent is taken as the project root.
        let dir = path.canonicalize()?.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
        let base = if dir.file_name().map(|n| n == "config").unwrap_or(false) { dir.parent().unwrap().to_path_buf() } else { dir };
        Self::parse(&text, &base)
    }

    pub fn parse(text: &str, base: &Path) -> Result<Config> {
        let f: File = toml::from_str(text).context("malformed configuration")?;
        let p = |v: &Option<String>, default: &str| -> PathBuf {
            let s = v.as_deref().unwrap_or(default);
            // Fold `..` lexically. Paths shown to the isolated worker (BindPaths) are rejected unless folded.
            let joined = if Path::new(s).is_absolute() { PathBuf::from(s) } else { base.join(s) };
            let mut out = PathBuf::new();
            for c in joined.components() {
                match c {
                    std::path::Component::ParentDir => {
                        out.pop();
                    }
                    std::path::Component::CurDir => {}
                    other => out.push(other),
                }
            }
            out
        };
        let dur = |v: &Option<String>, default: &str, what: &str| -> Result<i64> {
            util::parse_duration_ms(v.as_deref().unwrap_or(default)).with_context(|| what.to_string())
        };
        let sandbox = match f.sandbox.mode.as_deref().unwrap_or("none") {
            "none" => SandboxMode::None,
            "systemd" => SandboxMode::Systemd,
            other => bail!("sandbox.mode must be \"none\" or \"systemd\": {other:?}"),
        };
        let cfg = Config {
            base: base.to_path_buf(),
            data_dir: p(&f.paths.data, "data"),
            run_dir: p(&f.paths.run, "run"),
            scope_path: p(&f.paths.scope, "config/scope.toml"),
            approvals_path: p(&f.paths.approvals, "config/approvals.toml"),
            devices_path: p(&f.paths.devices, "config/devices.toml"),
            models_path: p(&f.paths.models, "config/models.toml"),
            known_issues_path: p(&f.paths.known_issues, "config/known_issues.toml"),
            oracles_path: p(&f.paths.oracles, "config/oracles.toml"),
            bin_dir: p(&f.paths.bin, "bin"),
            max_parallel: f.limits.max_parallel.unwrap_or(3),
            job_time_ms: dur(&f.limits.job_time, "20m", "limits.job_time")?,
            job_occupancy_ms: dur(&f.limits.job_occupancy, "10m", "limits.job_occupancy")?,
            min_free_bytes: util::parse_size_bytes(f.limits.min_free.as_deref().unwrap_or("500MB")).context("limits.min_free")?,
            max_turns: f.limits.max_turns.unwrap_or(24),
            context_tokens: f.limits.context_tokens.unwrap_or(6000),
            sandbox,
            sandbox_memory_max: f.sandbox.memory_max.unwrap_or_else(|| "512M".into()),
            deterministic_trials: f.verify.deterministic_trials.unwrap_or(2),
            nondeterministic_trials: f.verify.nondeterministic_trials.unwrap_or(8),
            pass_rate: f.verify.pass_rate.unwrap_or(0.5),
            settle_ms: dur(&f.verify.settle, "600ms", "verify.settle")?,
            device_time_ms: dur(&f.budget.device_time, "30m", "budget.device_time")?,
            model_tokens: f.budget.model_tokens.unwrap_or(2_000_000),
            wall_time_ms: dur(&f.budget.wall_time, "2h", "budget.wall_time")?,
            ablation: f.ablation,
            operator_uids: f.operator.uids,
            console_setup_writes: f.console.setup_writes,
            console_lang: match f.console.lang.as_deref() {
                None | Some("en") => "en".to_string(),
                Some("ja") => "ja".to_string(),
                Some(other) => bail!("console.lang must be \"en\" or \"ja\": {other:?}"),
            },
            console_hosts: f.console.hosts.iter().map(|h| h.trim().to_ascii_lowercase()).collect(),
            project_name: f.project.name.map(|n| n.trim().chars().take(40).collect::<String>()).filter(|n| !n.is_empty()),
        };
        for h in &cfg.console_hosts {
            let ok = !h.is_empty() && h.len() <= 253 && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
            if !ok {
                bail!("{h:?} in console.hosts is not a host name (no port, no http://)");
            }
        }
        if cfg.max_parallel == 0 || cfg.max_parallel > 16 {
            bail!("limits.max_parallel must be 1-16");
        }
        if cfg.deterministic_trials < 2 {
            bail!("verify.deterministic_trials must be at least 2 (deterministic events are reproduced at least twice)");
        }
        if cfg.nondeterministic_trials < 2 || !(0.0..=1.0).contains(&cfg.pass_rate) {
            bail!("verify.nondeterministic_trials must be at least 2 and verify.pass_rate between 0 and 1");
        }
        Ok(cfg)
    }

    pub fn kernel_socket(&self) -> PathBuf {
        // This directory is all the isolated worker sees. No keys and no mock target sockets go here.
        self.run_dir.join("sock").join("kernel.sock")
    }
    pub fn gateway_socket(&self) -> PathBuf {
        self.run_dir.join("sock").join("gateway.sock")
    }
    /// File showing that the kernel is alive. Watched by the watchdog.
    pub fn heartbeat_path(&self) -> PathBuf {
        self.run_dir.join("kernel.heartbeat")
    }
    /// Where the PIDs of running external commands are kept.
    pub fn active_dir(&self) -> PathBuf {
        self.run_dir.join("active")
    }
    /// Key shared by the kernel and the Model Gateway. Never given to the worker.
    pub fn gateway_key_path(&self) -> PathBuf {
        self.run_dir.join("gateway.key")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_follow_design() {
        let c = Config::parse("", Path::new("/proj")).unwrap();
        assert_eq!(c.max_parallel, 3);
        assert_eq!(c.job_time_ms, 20 * 60_000);
        assert_eq!(c.deterministic_trials, 2);
        assert_eq!(c.scope_path, PathBuf::from("/proj/config/scope.toml"));
        assert!(c.ablation.graph_state && c.ablation.role_separation && c.ablation.internal_verification);
        let c = Config::parse("[paths]\nbin = \"../bin\"\n", Path::new("/srv/yati/demo")).unwrap();
        assert_eq!(c.bin_dir, PathBuf::from("/srv/yati/bin"));
        let sum = split::DEVICE_EXPLORE + split::DEVICE_VERIFY + split::DEVICE_RECOVERY;
        assert!((sum - 1.0).abs() < 1e-9);
        let sum = split::MODEL_WORKER + split::MODEL_PLANNER + split::MODEL_VERIFIER + split::MODEL_RESERVE;
        assert!((sum - 1.0).abs() < 1e-9);
    }

    #[test]
    fn rejects_unsafe_values() {
        assert!(Config::parse("[verify]\ndeterministic_trials = 1\n", Path::new("/p")).is_err());
        assert!(Config::parse("[sandbox]\nmode = \"chroot\"\n", Path::new("/p")).is_err());
        assert!(Config::parse("[limits]\nmax_parallel = 0\n", Path::new("/p")).is_err());
        assert!(Config::parse("[limits]\nunknown = 1\n", Path::new("/p")).is_err());
    }
}
