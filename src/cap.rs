//! capability(型付きの道具)の定義。
//!
//! 用語: Arsenal 資料の「ケイパビリティ」はこの `Capability`(道具の定義)にあたる。
//! 設計書 6.1 の「capability」(仕事ごとに発行され、終了で失効する権限)は `grant` モジュールが持つ。
//!
//! 副作用ラベル(`effect`)に既定値はない。実装を書かなければコンパイルが通らない。

use crate::drivers::DeviceRegistry;
use crate::effect::Effect;
use crate::schema::Schema;
use crate::scope::Scope;
use crate::store::Store;
use serde_json::{Map, Value};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

/// 検査を通った呼び出し。実行関数はこれだけを受け取る。
#[derive(Debug, Clone)]
pub struct Checked {
    /// 正規化済みの引数。
    pub args: Map<String, Value>,
    /// 許可範囲と照合済みの対象資産。
    pub asset_id: String,
    /// 引数から決まる、この呼び出しの実際の副作用。
    pub effect: Effect,
    /// 使う機材。排他で使う。
    pub device_id: Option<String>,
    /// 実行の制限時間(許可範囲から決まる)。
    pub time_limit_ms: i64,
    /// 取得サイズの上限(許可範囲から決まる)。
    pub size_limit: u64,
}

/// 拒否。理由は構造化してモデルに返し、計画を立て直せるようにする(Arsenal 資料 p.12)。
#[derive(Debug, Clone)]
pub struct Refusal {
    pub reason: &'static str,
    pub detail: String,
}

/// 拒否の理由。
pub mod reason {
    pub const SCHEMA_VIOLATION: &str = "schema_violation";
    pub const TARGET_OUT_OF_SCOPE: &str = "target_out_of_scope";
    pub const EFFECT_EXCEEDS_LIMIT: &str = "effect_exceeds_limit";
    pub const TIMEOUT: &str = "timeout";
    pub const UNKNOWN_CAPABILITY: &str = "unknown_capability";
    pub const CAPABILITY_DISABLED: &str = "capability_disabled";
    pub const GRANT_INVALID: &str = "grant_invalid";
    pub const GRANT_EXPIRED: &str = "grant_expired";
    pub const GRANT_EXHAUSTED: &str = "grant_usage_exhausted";
    pub const OPERATION_NOT_GRANTED: &str = "operation_not_granted";
    pub const ASSET_NOT_GRANTED: &str = "asset_not_granted";
    pub const ARGUMENT_OUT_OF_RANGE: &str = "argument_out_of_range";
    pub const APPROVAL_REQUIRED: &str = "approval_required";
    pub const FORBIDDEN_EFFECT: &str = "forbidden_effect";
    pub const DEVICE_UNAVAILABLE: &str = "device_unavailable";
    pub const DEVICE_QUARANTINED: &str = "device_quarantined";
    pub const BUDGET_EXHAUSTED: &str = "budget_exhausted";
    pub const STORAGE_LOW: &str = "storage_low";
    pub const RUN_NOT_ACTIVE: &str = "run_not_active";
}

impl Refusal {
    pub fn new(reason: &'static str, detail: impl Into<String>) -> Refusal {
        Refusal { reason, detail: detail.into() }
    }
    pub fn out_of_scope(detail: impl Into<String>) -> Refusal {
        Refusal::new(reason::TARGET_OUT_OF_SCOPE, detail)
    }
}

/// 検査に渡す環境。読み取りだけに使う。
pub struct CheckEnv<'a> {
    pub scope: &'a Scope,
    pub devices: &'a DeviceRegistry,
    pub store: &'a Store,
}

/// 実行関数に渡す環境。
pub struct ExecCtx<'a> {
    pub store: &'a Store,
    pub devices: &'a DeviceRegistry,
    pub scope: &'a Scope,
    pub call_id: &'a str,
    pub run_id: Option<&'a str>,
    pub job_id: Option<&'a str>,
    /// 立ったら速やかに止める(制限時間の超過、capability の失効、緊急停止)。
    pub cancel: Arc<AtomicBool>,
}

/// 実行で得た生データ。核が記録層に取り込む。
#[derive(Debug, Clone)]
pub struct NewRecord {
    /// 一時ファイル。取り込み後は生データ置き場に移る。
    pub path: PathBuf,
    pub media_type: &'static str,
    pub t_start_utc_ns: i64,
    pub t_end_utc_ns: i64,
    /// 取りこぼした数(分かる場合)。欠落は明示的に記録する。
    pub dropped: Option<i64>,
    /// 上限に達して打ち切ったか。
    pub truncated: bool,
    pub meta: Value,
}

/// 実行結果。モデルに返すのは要約と成果物の ID だけで、生データは返さない。
#[derive(Debug, Clone, Default)]
pub struct Output {
    pub summary: Value,
    pub records: Vec<NewRecord>,
    /// 実機へ実際に操作していた時間。
    pub active_ms: i64,
}

pub trait Capability: Send + Sync {
    fn name(&self) -> &'static str;
    /// 副作用ラベルの下限。引数によっては `check` がより強いラベルを返す。
    fn effect(&self) -> Effect;
    fn description(&self) -> &'static str;
    fn schema(&self) -> Schema;
    /// 必要な機材の種類。機材がなければ無効になり、理由付きで一覧に出る。
    fn device_kind(&self) -> Option<&'static str> {
        None
    }
    /// 裏で使う外部コマンド。見つからなければ無効になる。
    fn required_tools(&self) -> &'static [&'static str] {
        &[]
    }
    /// 対象を指す引数を許可範囲と照合し、副作用と上限を決める。実機には触れない。
    fn check(&self, args: &Map<String, Value>, env: &CheckEnv) -> Result<Checked, Refusal>;
    /// 実機に触れる唯一の場所。
    fn execute(&self, c: &Checked, ctx: &ExecCtx) -> anyhow::Result<Output>;
}

/// 起動時に決まる capability の一覧。
pub struct CapEntry {
    pub cap: Box<dyn Capability>,
    /// 無効の理由。None なら使える。
    pub disabled: Option<String>,
}

pub struct CapRegistry {
    pub entries: Vec<CapEntry>,
}

/// PATH から外部コマンドを探す。
pub fn find_tool(name: &str) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    // iw や tcpdump は sbin にあり、非ログインシェルの PATH に入っていないことがある。
    for extra in ["/usr/sbin", "/sbin", "/usr/bin", "/bin", "/usr/local/bin"] {
        let p = PathBuf::from(extra);
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    dirs.into_iter().map(|d| d.join(name)).find(|p| p.is_file())
}

impl CapRegistry {
    /// 機材と外部コマンドを確かめて、使える capability を決める。
    pub fn build(caps: Vec<Box<dyn Capability>>, devices: &DeviceRegistry, scope: &Scope) -> CapRegistry {
        let entries = caps
            .into_iter()
            .map(|cap| {
                let mut disabled = None;
                if cap.effect() > scope.max_effect {
                    disabled = Some(format!("副作用ラベル {} が許可範囲の上限 {} を超える", cap.effect(), scope.max_effect));
                } else if let Some(kind) = cap.device_kind() {
                    if devices.of_kind(kind).is_empty() {
                        disabled = Some(format!("機材がない(種類: {kind})"));
                    }
                }
                // 模擬の機材(お試し用)は外部コマンドを使わない。
                let simulated = cap.device_kind().map(|kind| devices.of_kind(kind).iter().all(|d| d.describe()["simulated"] == serde_json::json!(true))).unwrap_or(false);
                if disabled.is_none() && !simulated {
                    if let Some(missing) = cap.required_tools().iter().find(|t| find_tool(t).is_none()) {
                        disabled = Some(format!("外部コマンドがない: {missing}"));
                    }
                }
                CapEntry { cap, disabled }
            })
            .collect();
        CapRegistry { entries }
    }

    pub fn get(&self, name: &str) -> Option<&CapEntry> {
        self.entries.iter().find(|e| e.cap.name() == name)
    }

    /// モデルに見せる道具の一覧。`allowed` にある、有効なものだけを出す。
    pub fn tool_list(&self, allowed: &[String]) -> Vec<Value> {
        self.entries
            .iter()
            .filter(|e| e.disabled.is_none() && allowed.iter().any(|a| a == e.cap.name()))
            .map(|e| {
                serde_json::json!({
                    "name": e.cap.name(),
                    "description": format!("{}(副作用: {})", e.cap.description(), e.cap.effect()),
                    "input_schema": e.cap.schema().json_schema(),
                })
            })
            .collect()
    }

    /// 人間向けの一覧。無効なものも理由付きで出す。
    pub fn describe(&self) -> Vec<Value> {
        self.entries
            .iter()
            .map(|e| {
                serde_json::json!({
                    "name": e.cap.name(),
                    "effect": e.cap.effect().as_str(),
                    "description": e.cap.description(),
                    "device_kind": e.cap.device_kind(),
                    "enabled": e.disabled.is_none(),
                    "disabled_reason": e.disabled,
                    "input_schema": e.cap.schema().json_schema(),
                })
            })
            .collect()
    }
}
