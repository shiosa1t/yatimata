//! Scope (scope.toml) and approvals (approvals.toml).
//!
//! Both files are written by the operator, and the kernel reads them once at start.
//! They do not change during a run and no capability can read or write them.
//! Without a scope the kernel does not start. Nothing is allowed by default.

use crate::effect::{DataClass, Effect};
use crate::util;
use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

// ---------- File shapes ----------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeFile {
    targets: TargetsFile,
    #[serde(default)]
    radio: RadioFile,
    limits: LimitsFile,
    #[serde(default)]
    data: DataFile,
    #[serde(default)]
    security_property: Vec<SecurityProperty>,
    #[serde(default)]
    reset_procedure: Vec<ResetProcedureFile>,
    /// Display names shown on screen (asset id -> name). Not used for enforcement.
    #[serde(default)]
    names: BTreeMap<String, String>,
    /// Accepted and ignored, so scope files that still carry it keep loading. The monitor's ranges are in
    /// `config/monitor.toml`.
    #[serde(default, rename = "monitor")]
    _monitor: MonitorFile,
    #[serde(default)]
    screen: ScreenFile,
}

/// Presentation on the screen (yatimata console). Display only; none of it affects enforcement.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ScreenFile {
    /// Heading of the target column (the device's name, when every target is a surface of one device).
    #[serde(default)]
    subject: Option<String>,
    /// Surfaces not handled yet. Shown as grey boxes with just the name.
    #[serde(default)]
    later: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct MonitorFile {
    #[serde(default, rename = "wifi_survey")]
    _wifi_survey: bool,
    #[serde(default, rename = "ble_adv")]
    _ble_adv: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResetProcedureFile {
    asset: String,
    capability: String,
    #[serde(default)]
    args: BTreeMap<String, toml::Value>,
}

/// Procedure that returns a device to its initial state, used between exploration and verification and before each
/// reproduction trial. An asset without one cannot be restored, so independent reproduction is not possible for it.
#[derive(Debug, Clone)]
pub struct ResetProcedure {
    pub asset: String,
    pub capability: String,
    pub args: Value,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct TargetsFile {
    #[serde(default)]
    bssid: Vec<String>,
    #[serde(default)]
    mac: Vec<String>,
    /// IDs of targets in the lab, such as the mock target.
    #[serde(default)]
    lab: Vec<String>,
    /// Advertised addresses of BLE devices that may be examined.
    #[serde(default)]
    ble: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RadioFile {
    #[serde(default)]
    band: Option<String>,
    #[serde(default)]
    channels: Vec<u32>,
    /// Frequency ranges the SDR may receive (MHz, [low, high]).
    #[serde(default)]
    sdr_rx_mhz: Vec<[f64; 2]>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitsFile {
    max_effect: String,
    run_time: String,
    capture_size: String,
    /// Time limit for a single operation.
    op_time: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct DataFile {
    #[serde(default)]
    default_class: Option<String>,
}

/// A security requirement defined in advance. Confirming a finding requires a violation of one registered here.
#[derive(Debug, Clone, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityProperty {
    pub id: String,
    pub asset: String,
    pub description: String,
    /// Observed events that count as violations (e.g. "reboot", "hang").
    pub violated_by: Vec<String>,
}

// ---------- After loading ----------

#[derive(Debug, Clone)]
pub struct Scope {
    /// SHA-256 of the file. Recorded as policy_version.
    pub sha256: String,
    pub bssid: Vec<String>,
    pub mac: Vec<String>,
    pub lab: Vec<String>,
    pub ble: Vec<String>,
    pub band: Option<String>,
    pub channels: Vec<u32>,
    pub sdr_rx_mhz: Vec<(f64, f64)>,
    pub max_effect: Effect,
    pub run_time_ms: i64,
    pub capture_size: u64,
    pub op_time_ms: i64,
    pub default_class: DataClass,
    pub security_properties: Vec<SecurityProperty>,
    pub reset_procedures: Vec<ResetProcedure>,
    /// Display names shown on screen (asset id -> name).
    pub names: BTreeMap<String, String>,
    /// Heading of the target column on screen.
    pub screen_subject: Option<String>,
    /// Names of surfaces not handled yet, shown in grey on screen.
    pub screen_later: Vec<String>,
}

/// Convert a 2.4 GHz / 5 GHz channel number into its center frequency (MHz).
pub fn wifi_channel_mhz(ch: u32) -> Option<u32> {
    match ch {
        1..=13 => Some(2407 + ch * 5),
        14 => Some(2484),
        32..=177 => Some(5000 + ch * 5),
        _ => None,
    }
}

impl Scope {
    pub fn load(path: &Path) -> Result<Scope> {
        let raw = std::fs::read(path).with_context(|| format!("cannot read the scope: {}", path.display()))?;
        let text = std::str::from_utf8(&raw).context("the scope is not UTF-8")?;
        Self::parse(text)
    }

    pub fn parse(text: &str) -> Result<Scope> {
        let f: ScopeFile = toml::from_str(text).context("malformed scope")?;
        let norm = |list: &[String], what: &str| -> Result<Vec<String>> {
            list.iter()
                .map(|m| util::normalize_mac(m).ok_or_else(|| anyhow!("a value in {what} is not a MAC address: {m:?}")))
                .collect()
        };
        let bssid = norm(&f.targets.bssid, "targets.bssid")?;
        let mac = norm(&f.targets.mac, "targets.mac")?;
        let ble = norm(&f.targets.ble, "targets.ble")?;
        for id in &f.targets.lab {
            if !is_plain_id(id) {
                bail!("an id in targets.lab contains characters that are not allowed: {id:?}");
            }
        }
        // Without targets, a scope with allowed receive ranges still passes: it permits receiving in those ranges only.
        if bssid.is_empty() && mac.is_empty() && ble.is_empty() && f.targets.lab.is_empty() && f.radio.sdr_rx_mhz.is_empty() {
            bail!("the scope has neither a target nor an allowed receive range (nothing is allowed by default)");
        }
        for ch in &f.radio.channels {
            if wifi_channel_mhz(*ch).is_none() {
                bail!("radio.channels contains an unsupported channel: {ch}");
            }
        }
        if let Some(band) = &f.radio.band {
            for ch in &f.radio.channels {
                let ok = match band.as_str() {
                    "2.4GHz" => (1..=14).contains(ch),
                    "5GHz" => (32..=177).contains(ch),
                    other => bail!("radio.band must be \"2.4GHz\" or \"5GHz\": {other:?}"),
                };
                if !ok {
                    bail!("channel {ch} is outside radio.band = {band:?}");
                }
            }
        }
        let mut sdr = Vec::new();
        for r in &f.radio.sdr_rx_mhz {
            if !(r[0].is_finite() && r[1].is_finite()) || r[0] <= 0.0 || r[1] <= r[0] {
                bail!("invalid range in radio.sdr_rx_mhz: {r:?}");
            }
            sdr.push((r[0], r[1]));
        }
        let max_effect = Effect::parse(&f.limits.max_effect)
            .ok_or_else(|| anyhow!("invalid limits.max_effect: {:?}", f.limits.max_effect))?;
        if max_effect == Effect::Destructive {
            bail!("limits.max_effect may not be destructive (forbidden on principle)");
        }
        let default_class = match &f.data.default_class {
            None => DataClass::Restricted,
            Some(s) => DataClass::parse(s).ok_or_else(|| anyhow!("invalid data.default_class: {s:?}"))?,
        };
        let scope = Scope {
            sha256: util::sha256_hex(text.as_bytes()),
            bssid,
            mac,
            lab: f.targets.lab,
            ble,
            band: f.radio.band,
            channels: f.radio.channels,
            sdr_rx_mhz: sdr,
            max_effect,
            run_time_ms: util::parse_duration_ms(&f.limits.run_time).context("limits.run_time")?,
            capture_size: util::parse_size_bytes(&f.limits.capture_size).context("limits.capture_size")?,
            op_time_ms: util::parse_duration_ms(&f.limits.op_time).context("limits.op_time")?,
            default_class,
            security_properties: f.security_property,
            reset_procedures: f
                .reset_procedure
                .into_iter()
                .map(|r| Ok(ResetProcedure { asset: r.asset, capability: r.capability, args: serde_json::to_value(r.args)? }))
                .collect::<Result<Vec<_>>>()?,
            names: f.names,
            screen_subject: f.screen.subject,
            screen_later: f.screen.later,
        };
        let assets = scope.asset_ids();
        for (asset, name) in &scope.names {
            if !assets.contains(asset) {
                bail!("{asset:?} in names is not in the scope (usable ids: {assets:?})");
            }
            if name.trim().is_empty() || name.chars().count() > 40 || name.chars().any(char::is_control) {
                bail!("the display name of {asset:?} in names must be 1-40 characters");
            }
        }
        let plain = |s: &str, max: usize| !s.trim().is_empty() && s.chars().count() <= max && !s.chars().any(char::is_control);
        if scope.screen_subject.as_deref().map(|s| !plain(s, 40)).unwrap_or(false) {
            bail!("screen.subject must be 1-40 characters");
        }
        if scope.screen_later.len() > 4 || scope.screen_later.iter().any(|s| !plain(s, 24)) {
            bail!("screen.later may have at most 4 entries of 1-24 characters each");
        }
        for r in &scope.reset_procedures {
            if !assets.contains(&r.asset) {
                bail!("the asset {:?} of a reset_procedure is not in the scope", r.asset);
            }
        }
        for p in &scope.security_properties {
            if !assets.contains(&p.asset) {
                bail!("the asset {:?} of security_property {:?} is not in the scope", p.asset, p.id);
            }
            if p.violated_by.is_empty() {
                bail!("security_property {:?} has no violated_by", p.id);
            }
        }
        Ok(scope)
    }

    /// The asset ids that follow from the scope. They become the first nodes of the asset graph.
    pub fn asset_ids(&self) -> Vec<String> {
        let mut v = Vec::new();
        v.extend(self.bssid.iter().map(|b| format!("wifi:{b}")));
        v.extend(self.mac.iter().map(|m| format!("mac:{m}")));
        v.extend(self.lab.iter().map(|l| format!("lab:{l}")));
        v.extend(self.ble.iter().map(|b| format!("ble:{b}")));
        v.extend(self.sdr_rx_mhz.iter().map(|(lo, hi)| rf_asset_id(*lo, *hi)));
        v
    }

    pub fn has_asset(&self, asset_id: &str) -> bool {
        self.asset_ids().iter().any(|a| a == asset_id)
    }

    pub fn asset_type(asset_id: &str) -> &'static str {
        match asset_id.split(':').next().unwrap_or("") {
            "wifi" => "wifi_bss",
            "mac" => "station",
            "lab" => "lab_target",
            "ble" => "ble_device",
            "rf" => "rf_band",
            _ => "unknown",
        }
    }

    /// Whether a frequency range (MHz) fits inside one of the allowed receive ranges.
    pub fn rf_allows(&self, lo_mhz: f64, hi_mhz: f64) -> bool {
        self.sdr_rx_mhz.iter().any(|(a, b)| lo_mhz >= *a && hi_mhz <= *b)
    }

    pub fn rf_asset_for(&self, lo_mhz: f64, hi_mhz: f64) -> Option<String> {
        self.sdr_rx_mhz
            .iter()
            .find(|(a, b)| lo_mhz >= *a && hi_mhz <= *b)
            .map(|(a, b)| rf_asset_id(*a, *b))
    }

    /// Summary of what is allowed, attached to refusals so the model can re-plan without guessing.
    pub fn allowed_summary(&self) -> Value {
        json!({
            "bssid": self.bssid,
            "mac": self.mac,
            "lab": self.lab,
            "ble": self.ble,
            "channels": self.channels,
            "sdr_rx_mhz": self.sdr_rx_mhz.iter().map(|(a, b)| json!([a, b])).collect::<Vec<_>>(),
            "max_effect": self.max_effect.as_str(),
            "op_time_ms": self.op_time_ms,
            "capture_size_bytes": self.capture_size,
        })
    }

    pub fn reset_procedure(&self, asset_id: &str) -> Option<&ResetProcedure> {
        self.reset_procedures.iter().find(|r| r.asset == asset_id)
    }

    pub fn security_property(&self, id: &str) -> Option<&SecurityProperty> {
        self.security_properties.iter().find(|p| p.id == id)
    }
}

pub fn rf_asset_id(lo: f64, hi: f64) -> String {
    format!("rf:{lo}-{hi}MHz")
}

/// Whether this is a short id of alphanumerics and `-` `_` `.` only: a form that is harmless in paths and commands.
pub fn is_plain_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

// ---------- Approvals ----------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalsFile {
    #[serde(default)]
    approval: Vec<ApprovalFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalFile {
    id: String,
    operation: String,
    asset: String,
    effect: String,
    expires: String,
    usage_limit: u32,
    approved_by: String,
    /// Exact match of the arguments (SHA-256 of the normalized JSON).
    #[serde(default)]
    args_sha256: Option<String>,
    /// Partial match of the arguments. Keys written here must have the same value.
    #[serde(default)]
    args_match: Option<BTreeMap<String, toml::Value>>,
    /// Any arguments. Binds only the operation and the target. Valid only when stated explicitly.
    #[serde(default)]
    args_any: bool,
}

#[derive(Debug, Clone)]
pub enum ArgsBinding {
    Exact(String),
    Match(BTreeMap<String, Value>),
    Any,
}

/// Prior approval by a human. Bound to a specific operation, target, arguments and expiry; it cannot be reused elsewhere.
#[derive(Debug, Clone)]
pub struct Approval {
    pub id: String,
    pub operation: String,
    pub asset: String,
    pub effect: Effect,
    pub expires_utc_ns: i64,
    pub usage_limit: u32,
    pub approved_by: String,
    pub args: ArgsBinding,
}

#[derive(Debug, Clone, Default)]
pub struct Approvals {
    pub sha256: String,
    pub list: Vec<Approval>,
}

/// The arguments as a normalized JSON string. serde_json's Map is ordered by key, so key order does not matter.
pub fn canonical_args(args: &Value) -> String {
    serde_json::to_string(args).unwrap_or_default()
}

pub fn args_sha256(args: &Value) -> String {
    util::sha256_hex(canonical_args(args).as_bytes())
}

impl Approvals {
    pub fn load(path: &Path) -> Result<Approvals> {
        if !path.exists() {
            return Ok(Approvals { sha256: util::sha256_hex(b""), list: vec![] });
        }
        let text = std::fs::read_to_string(path).with_context(|| format!("cannot read the approvals file: {}", path.display()))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Approvals> {
        let f: ApprovalsFile = toml::from_str(text).context("malformed approvals file")?;
        let mut list = Vec::new();
        for a in f.approval {
            if !is_plain_id(&a.id) {
                bail!("approval id contains characters that are not allowed: {:?}", a.id);
            }
            if list.iter().any(|x: &Approval| x.id == a.id) {
                bail!("duplicate approval id: {:?}", a.id);
            }
            let effect = Effect::parse(&a.effect).ok_or_else(|| anyhow!("invalid effect in approval {}", a.id))?;
            if effect == Effect::Destructive {
                bail!("approval {}: destructive cannot be approved (forbidden on principle)", a.id);
            }
            if a.usage_limit == 0 {
                bail!("approval {}: usage_limit must be at least 1", a.id);
            }
            if a.approved_by.trim().is_empty() {
                bail!("approval {}: approved_by is empty", a.id);
            }
            let bindings = a.args_sha256.is_some() as u8 + a.args_match.is_some() as u8 + a.args_any as u8;
            if bindings != 1 {
                bail!("approval {}: specify exactly one of args_sha256 / args_match / args_any", a.id);
            }
            let args = if let Some(h) = a.args_sha256 {
                ArgsBinding::Exact(h.to_ascii_lowercase())
            } else if let Some(m) = a.args_match {
                let mut out = BTreeMap::new();
                for (k, v) in m {
                    out.insert(k, serde_json::to_value(v)?);
                }
                ArgsBinding::Match(out)
            } else {
                ArgsBinding::Any
            };
            // Persistent writes need individual approval: only approvals matching the arguments exactly count.
            if effect == Effect::PersistentWrite && !matches!(args, ArgsBinding::Exact(_)) {
                bail!("approval {}: persistent_write needs an individual approval through args_sha256", a.id);
            }
            list.push(Approval {
                id: a.id.clone(),
                operation: a.operation,
                asset: a.asset,
                effect,
                expires_utc_ns: util::parse_rfc3339(&a.expires).with_context(|| format!("expires of approval {}", a.id))?,
                usage_limit: a.usage_limit,
                approved_by: a.approved_by,
                args,
            });
        }
        Ok(Approvals { sha256: util::sha256_hex(text.as_bytes()), list })
    }

    /// Find an approval that applies to this call. `used` returns how often each approval id has been used.
    pub fn find(
        &self,
        operation: &str,
        asset: &str,
        effect: Effect,
        args: &Value,
        now_utc_ns: i64,
        used: &dyn Fn(&str) -> u32,
    ) -> Option<&Approval> {
        let digest = args_sha256(args);
        self.list.iter().find(|a| {
            if a.operation != operation || a.asset != asset || effect > a.effect {
                return false;
            }
            if now_utc_ns >= a.expires_utc_ns || used(&a.id) >= a.usage_limit {
                return false;
            }
            // Persistent writes pass only with an approval whose arguments match exactly.
            if effect == Effect::PersistentWrite && !matches!(a.args, ArgsBinding::Exact(_)) {
                return false;
            }
            match &a.args {
                ArgsBinding::Exact(h) => *h == digest,
                ArgsBinding::Match(m) => m.iter().all(|(k, v)| args.get(k) == Some(v)),
                ArgsBinding::Any => true,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub const SAMPLE: &str = r#"
[targets]
bssid = ["aa:bb:cc:dd:ee:01"]
lab = ["mock-dut-1"]

[radio]
band = "2.4GHz"
channels = [1, 6, 11]
sdr_rx_mhz = [[2400.0, 2483.5]]

[limits]
max_effect = "modify"
run_time = "30m"
capture_size = "200MB"
op_time = "60s"

[[security_property]]
id = "sp-availability"
asset = "lab:mock-dut-1"
description = "pre-authentication input must not reboot the device"
violated_by = ["reboot"]
"#;

    #[test]
    fn parses_and_normalizes() {
        let s = Scope::parse(SAMPLE).unwrap();
        assert_eq!(s.bssid, vec!["AA:BB:CC:DD:EE:01"]);
        assert_eq!(s.max_effect, Effect::Modify);
        assert_eq!(s.op_time_ms, 60_000);
        assert!(s.has_asset("wifi:AA:BB:CC:DD:EE:01"));
        assert!(s.has_asset("lab:mock-dut-1"));
        assert!(s.has_asset("rf:2400-2483.5MHz"));
        assert!(!s.has_asset("wifi:AA:BB:CC:DD:EE:99"));
        assert_eq!(s.rf_asset_for(2402.0, 2480.0).as_deref(), Some("rf:2400-2483.5MHz"));
        assert_eq!(s.rf_asset_for(2390.0, 2480.0), None);
    }

    #[test]
    fn refuses_empty_or_unsafe_scope() {
        let empty = "[targets]\n[limits]\nmax_effect=\"passive\"\nrun_time=\"1m\"\ncapture_size=\"1MB\"\nop_time=\"1s\"\n";
        assert!(Scope::parse(empty).is_err(), "no targets: does not start");
        let destructive = SAMPLE.replace("\"modify\"", "\"destructive\"");
        assert!(Scope::parse(&destructive).is_err());
        let unknown_key = SAMPLE.replace("[radio]", "[radio]\nallow_all = true");
        assert!(Scope::parse(&unknown_key).is_err(), "unknown keys are not accepted");
        let out_of_band = SAMPLE.replace("[1, 6, 11]", "[1, 36]");
        assert!(Scope::parse(&out_of_band).is_err());
    }

    #[test]
    fn approval_binding() {
        let a = Approvals::parse(
            r#"
[[approval]]
id = "apr-1"
operation = "lab.send"
asset = "lab:mock-dut-1"
effect = "modify"
expires = "2030-01-01T00:00:00Z"
usage_limit = 2
approved_by = "operator"
args_match = { target = "mock-dut-1" }
"#,
        )
        .unwrap();
        let now = util::parse_rfc3339("2026-12-01T00:00:00Z").unwrap();
        let none = |_: &str| 0u32;
        let args = json!({"target": "mock-dut-1", "data_hex": "00"});
        assert!(a.find("lab.send", "lab:mock-dut-1", Effect::Modify, &args, now, &none).is_some());
        // cannot be reused for another operation, target or arguments
        assert!(a.find("lab.reset", "lab:mock-dut-1", Effect::Modify, &args, now, &none).is_none());
        assert!(a.find("lab.send", "lab:other", Effect::Modify, &args, now, &none).is_none());
        let other = json!({"target": "mock-dut-2", "data_hex": "00"});
        assert!(a.find("lab.send", "lab:mock-dut-1", Effect::Modify, &other, now, &none).is_none());
        // cannot be used for a stronger label than approved
        assert!(a.find("lab.send", "lab:mock-dut-1", Effect::PersistentWrite, &args, now, &none).is_none());
        // expiry and usage limit
        let late = util::parse_rfc3339("2031-01-01T00:00:00Z").unwrap();
        assert!(a.find("lab.send", "lab:mock-dut-1", Effect::Modify, &args, late, &none).is_none());
        let spent = |_: &str| 2u32;
        assert!(a.find("lab.send", "lab:mock-dut-1", Effect::Modify, &args, now, &spent).is_none());
    }

    #[test]
    fn approval_file_rules() {
        let base = |extra: &str, effect: &str| {
            format!(
                "[[approval]]\nid=\"a\"\noperation=\"x\"\nasset=\"lab:t\"\neffect=\"{effect}\"\nexpires=\"2030-01-01T00:00:00Z\"\nusage_limit=1\napproved_by=\"op\"\n{extra}\n"
            )
        };
        assert!(Approvals::parse(&base("", "modify")).is_err(), "must bind the arguments");
        assert!(Approvals::parse(&base("args_any = true", "modify")).is_ok());
        assert!(Approvals::parse(&base("args_any = true", "destructive")).is_err());
        assert!(Approvals::parse(&base("args_any = true", "persistent_write")).is_err(), "persistent writes need individual approval");
        assert!(Approvals::parse(&base("args_sha256 = \"00\"", "persistent_write")).is_ok());
    }

    #[test]
    fn canonical_args_ignore_key_order() {
        let a: Value = serde_json::from_str(r#"{"b":1,"a":2}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"a":2,"b":1}"#).unwrap();
        assert_eq!(args_sha256(&a), args_sha256(&b));
    }
}
