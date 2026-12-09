//! ハーネスの設定(harness.toml)。
//!
//! 役割とモデルの対応、予算、並列数などは設計に固定せず、ここに分ける(設計書 7.1)。
//! 許可範囲と承認は別ファイルで、オペレーターだけが書く(scope モジュール)。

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
    /// ダッシュボードに出すプロジェクトの名前。
    name: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ConsoleFile {
    /// 127.0.0.1 / localhost のほかに、実行画面を開いてよいホスト名(中継を前に置くとき)。
    #[serde(default)]
    hosts: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct OperatorFile {
    /// オペレーターとして扱うユーザー ID。核を systemd のサービスとして root で動かすときに使う。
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

/// 段階比較(実験 A)のための切り替え(設計書 9 章)。完全版はすべて true。
#[derive(Debug, Clone, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Ablation {
    /// A2: グラフによる状態管理。false にすると、計画役に過去の仕事と資産を見せない。
    #[serde(default = "yes")]
    pub graph_state: bool,
    /// A3: 役割の分離。false にすると、検証役を立てず候補を UNVERIFIED のまま残す。
    #[serde(default = "yes")]
    pub role_separation: bool,
    /// A4: 内部検証。false にすると、判定器による再現を行わない。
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
    /// 隔離なし。開発とテスト専用。作業役の OS レベルの隔離は効かない。
    None,
    /// systemd-run による隔離(ネットワーク・デバイス・ホームを見せない)。
    Systemd,
}

#[derive(Debug, Clone)]
pub struct Config {
    /// 相対パスの基準(harness.toml のあるディレクトリの親、またはプロジェクトの根)。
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
    /// 作業役の並列数の上限(初期値 3)。
    pub max_parallel: usize,
    /// 仕事 1 つの経過時間の上限(初期値 20 分)。
    pub job_time_ms: i64,
    /// 仕事 1 つが実機を占有できる時間の上限。
    pub job_occupancy_ms: i64,
    /// これを下回ったら取得を断る空き容量。
    pub min_free_bytes: u64,
    /// 作業役がモデルとやり取りする回数の上限。
    pub max_turns: u32,
    /// Context Builder が組み立てる文脈の上限(概算トークン数)。
    pub context_tokens: usize,
    pub sandbox: SandboxMode,
    pub sandbox_memory_max: String,
    /// 決定的な事象の再現回数(最低 2)。
    pub deterministic_trials: u32,
    /// 非決定的な事象について事前に登録する試行回数と合格基準。
    pub nondeterministic_trials: u32,
    pub pass_rate: f64,
    /// 操作のあと、判定器の観測が届くのを待つ時間。
    pub settle_ms: i64,
    /// 実行全体の予算。独立した制約として持つ(設計書 5.2)。
    pub device_time_ms: i64,
    pub model_tokens: i64,
    pub wall_time_ms: i64,
    pub ablation: Ablation,
    /// 核と同じユーザーと root に加えて、オペレーターとして扱うユーザー ID。
    pub operator_uids: Vec<u32>,
    /// 実行画面を開いてよい追加のホスト名(小文字、ポートなし)。
    pub console_hosts: Vec<String>,
    /// ダッシュボードに出すプロジェクトの名前。
    pub project_name: Option<String>,
}

/// 予算の固定配分(設計書 11 章)。予備実験用の初期値。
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
    pub fn load(path: &Path) -> Result<Config> {
        let text = std::fs::read_to_string(path).with_context(|| format!("設定が読めない: {}", path.display()))?;
        // 設定ファイルが config/ の下にあれば、その親をプロジェクトの根とみなす。
        let dir = path.canonicalize()?.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
        let base = if dir.file_name().map(|n| n == "config").unwrap_or(false) { dir.parent().unwrap().to_path_buf() } else { dir };
        Self::parse(&text, &base)
    }

    pub fn parse(text: &str, base: &Path) -> Result<Config> {
        let f: File = toml::from_str(text).context("設定の書式が不正")?;
        let p = |v: &Option<String>, default: &str| -> PathBuf {
            let s = v.as_deref().unwrap_or(default);
            // `..` を字面で畳む。隔離した作業役に見せる経路(BindPaths)は、畳んでいないと通らない。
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
            other => bail!("sandbox.mode は \"none\" か \"systemd\": {other:?}"),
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
            console_hosts: f.console.hosts.iter().map(|h| h.trim().to_ascii_lowercase()).collect(),
            project_name: f.project.name.map(|n| n.trim().chars().take(40).collect::<String>()).filter(|n| !n.is_empty()),
        };
        for h in &cfg.console_hosts {
            let ok = !h.is_empty() && h.len() <= 253 && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
            if !ok {
                bail!("console.hosts の {h:?} はホスト名ではない(ポートや http:// は付けない)");
            }
        }
        if cfg.max_parallel == 0 || cfg.max_parallel > 16 {
            bail!("limits.max_parallel は 1〜16");
        }
        if cfg.deterministic_trials < 2 {
            bail!("verify.deterministic_trials は 2 以上(決定的な事象は最低 2 回再現する)");
        }
        if cfg.nondeterministic_trials < 2 || !(0.0..=1.0).contains(&cfg.pass_rate) {
            bail!("verify.nondeterministic_trials は 2 以上、verify.pass_rate は 0〜1");
        }
        Ok(cfg)
    }

    pub fn kernel_socket(&self) -> PathBuf {
        // 作業役の隔離環境に見せるのはこのディレクトリだけ。鍵や模擬ターゲットのソケットは置かない。
        self.run_dir.join("sock").join("kernel.sock")
    }
    pub fn gateway_socket(&self) -> PathBuf {
        self.run_dir.join("sock").join("gateway.sock")
    }
    /// 核が生きていることを示すファイル。ウォッチドッグが見る。
    pub fn heartbeat_path(&self) -> PathBuf {
        self.run_dir.join("kernel.heartbeat")
    }
    /// 起動中の外部コマンドの PID を置く場所。
    pub fn active_dir(&self) -> PathBuf {
        self.run_dir.join("active")
    }
    /// 核と Model Gateway が共有する鍵。作業役には渡さない。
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
        // 親をたどる経路は畳まれる。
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
