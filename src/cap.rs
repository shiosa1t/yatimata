//! Definition of a capability (a typed tool).
//!
//! A `Capability` is the definition of a tool. The authority to use one (issued per job, expiring when the job ends) is a grant.
//! There is no default for the effect label (`effect`): the code does not compile unless it is written.

use crate::drivers::DeviceRegistry;
use crate::effect::Effect;
use crate::schema::Schema;
use crate::scope::Scope;
use crate::store::Store;
use serde_json::{Map, Value};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

/// A call that passed the checks. The execute function receives only this.
#[derive(Debug, Clone)]
pub struct Checked {
    pub args: Map<String, Value>,
    /// The target asset, already matched against the scope.
    pub asset_id: String,
    /// The actual effect of this call, decided from its arguments.
    pub effect: Effect,
    /// The device to use. Used exclusively.
    pub device_id: Option<String>,
    /// Time limit for the execution (decided from the scope).
    pub time_limit_ms: i64,
    /// Upper limit on the capture size (decided from the scope).
    pub size_limit: u64,
}

/// A refusal. The reason is returned to the model in structured form so it can re-plan.
#[derive(Debug, Clone)]
pub struct Refusal {
    pub reason: &'static str,
    pub detail: String,
}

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

/// The environment passed to the check. Read-only.
pub struct CheckEnv<'a> {
    pub scope: &'a Scope,
    pub devices: &'a DeviceRegistry,
    pub store: &'a Store,
}

pub struct ExecCtx<'a> {
    pub store: &'a Store,
    pub devices: &'a DeviceRegistry,
    pub scope: &'a Scope,
    pub call_id: &'a str,
    pub run_id: Option<&'a str>,
    pub job_id: Option<&'a str>,
    /// Stop promptly once this is set (time limit exceeded, capability revoked, emergency stop).
    pub cancel: Arc<AtomicBool>,
}

/// Raw data obtained by the execution. The kernel takes it into the record layer.
#[derive(Debug, Clone)]
pub struct NewRecord {
    /// A temporary file. It moves to the raw data store after ingestion.
    pub path: PathBuf,
    pub media_type: &'static str,
    pub t_start_utc_ns: i64,
    pub t_end_utc_ns: i64,
    /// Number of items dropped, if known. Losses are recorded explicitly.
    pub dropped: Option<i64>,
    pub truncated: bool,
    pub meta: Value,
}

/// The result of an execution. Only the summary and the IDs of the artifacts go back to the model, never the raw data.
#[derive(Debug, Clone, Default)]
pub struct Output {
    pub summary: Value,
    pub records: Vec<NewRecord>,
    /// Time actually spent operating the device.
    pub active_ms: i64,
}

pub trait Capability: Send + Sync {
    fn name(&self) -> &'static str;
    /// Lower bound of the effect label. Depending on the arguments, `check` may return a stronger label.
    fn effect(&self) -> Effect;
    fn description(&self) -> &'static str;
    fn schema(&self) -> Schema;
    /// The kind of device required. Without the device the capability is disabled and listed with the reason.
    fn device_kind(&self) -> Option<&'static str> {
        None
    }
    /// External commands used underneath. The capability is disabled if one is missing.
    fn required_tools(&self) -> &'static [&'static str] {
        &[]
    }
    /// Match the arguments that name the target against the scope, and decide the effect and the limits. Does not touch the device.
    fn check(&self, args: &Map<String, Value>, env: &CheckEnv) -> Result<Checked, Refusal>;
    /// The only place that touches the device.
    fn execute(&self, c: &Checked, ctx: &ExecCtx) -> anyhow::Result<Output>;
}

/// One capability and whether it is usable.
pub struct CapEntry {
    pub cap: Box<dyn Capability>,
    /// Why it is disabled. None means usable.
    pub disabled: Option<String>,
}

pub struct CapRegistry {
    pub entries: Vec<CapEntry>,
}

/// Look for an external command in PATH.
pub fn find_tool(name: &str) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    // iw and tcpdump live in sbin, which may be missing from the PATH of a non-login shell.
    for extra in ["/usr/sbin", "/sbin", "/usr/bin", "/bin", "/usr/local/bin"] {
        let p = PathBuf::from(extra);
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    dirs.into_iter().map(|d| d.join(name)).find(|p| p.is_file())
}

impl CapRegistry {
    /// Check devices and external commands, and decide which capabilities are usable.
    pub fn build(caps: Vec<Box<dyn Capability>>, devices: &DeviceRegistry, scope: &Scope) -> CapRegistry {
        let entries = caps
            .into_iter()
            .map(|cap| {
                let mut disabled = None;
                if cap.effect() > scope.max_effect {
                    disabled = Some(format!("effect label {} exceeds the scope's ceiling {}", cap.effect(), scope.max_effect));
                } else if let Some(kind) = cap.device_kind() {
                    if devices.of_kind(kind).is_empty() {
                        disabled = Some(format!("no device (kind: {kind})"));
                    }
                }
                // Simulated devices (for the demo) use no external commands.
                let simulated = cap.device_kind().map(|kind| devices.of_kind(kind).iter().all(|d| d.describe()["simulated"] == serde_json::json!(true))).unwrap_or(false);
                if disabled.is_none() && !simulated {
                    if let Some(missing) = cap.required_tools().iter().find(|t| find_tool(t).is_none()) {
                        disabled = Some(format!("external command not found: {missing}"));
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

    /// The tool list shown to the model: only those in `allowed` that are enabled.
    pub fn tool_list(&self, allowed: &[String]) -> Vec<Value> {
        self.entries
            .iter()
            .filter(|e| e.disabled.is_none() && allowed.iter().any(|a| a == e.cap.name()))
            .map(|e| {
                serde_json::json!({
                    "name": e.cap.name(),
                    "description": format!("{} (effect: {})", e.cap.description(), e.cap.effect()),
                    "input_schema": e.cap.schema().json_schema(),
                })
            })
            .collect()
    }

    /// The list for humans. Disabled ones are shown too, with the reason.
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
