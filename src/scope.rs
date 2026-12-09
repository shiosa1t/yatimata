//! 許可範囲(scope.toml)と承認(approvals.toml)。
//!
//! どちらもオペレーターが書くファイルで、核は起動時に一度だけ読む。
//! 実行中は変えず、どの capability からも読み書きできない(設計書 6.2、Arsenal 資料 p.10)。
//! 許可範囲がなければ起動しない。既定で全許可にはしない。

use crate::effect::{DataClass, Effect};
use crate::util;
use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

// ---------- ファイルの形 ----------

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
    /// 画面に出す表示名(資産 ID → 名前)。強制には使わない。
    #[serde(default)]
    names: BTreeMap<String, String>,
    /// モニター(受信した電波を画面で見続ける機能)で、対象のほかに見せてよいもの。
    #[serde(default)]
    monitor: MonitorFile,
    /// 画面の見せ方。強制には使わない。
    #[serde(default)]
    screen: ScreenFile,
}

/// 画面(yatimata console)の見せ方。どれも表示だけで、強制には関わらない。
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ScreenFile {
    /// 検査対象の列の見出し(対象がどれも 1 台の機器の面であるときの、その機器の名前)。
    #[serde(default)]
    subject: Option<String>,
    /// まだ扱っていない面。灰色の枠で名前だけ出す。
    #[serde(default)]
    later: Vec<String>,
}

/// モニターの許可。どちらも既定では許さない。
/// 許しても受信だけで、残すのは一覧(識別子・名前・強さ)だけ。フレームの中身は保存しない。
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct MonitorFile {
    /// 許可したチャンネルで、周辺の AP(許可範囲に無いものを含む)のビーコンから一覧を作る。
    #[serde(default)]
    wifi_survey: bool,
    /// 受信してよい周波数の範囲に入っている BLE の広告チャンネルで、広告パケットを読む。
    #[serde(default)]
    ble_adv: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResetProcedureFile {
    asset: String,
    capability: String,
    #[serde(default)]
    args: BTreeMap<String, toml::Value>,
}

/// 実機を初期状態に戻す手順(設計書 5.1、8.2)。探索と検証の間、再現の各試行の前に使う。
/// 手順のない資産は初期状態を復元できないので、独立した再現は成立しない。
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
    /// 模擬ターゲットなど、実験室内の対象の ID。
    #[serde(default)]
    lab: Vec<String>,
    /// 診断してよい BLE 機器の、広告に出るアドレス。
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
    /// SDR で受信してよい周波数範囲(MHz、[下限, 上限])。
    #[serde(default)]
    sdr_rx_mhz: Vec<[f64; 2]>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitsFile {
    max_effect: String,
    run_time: String,
    capture_size: String,
    /// 1 回の操作の上限時間。
    op_time: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct DataFile {
    #[serde(default)]
    default_class: Option<String>,
}

/// 事前に定義したセキュリティ要件(設計書 8.2)。
/// 発見の確定には、ここに登録された要件への違反が必要になる。
#[derive(Debug, Clone, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityProperty {
    pub id: String,
    pub asset: String,
    pub description: String,
    /// 違反として数える観測イベント(例: "reboot" "hang")。
    pub violated_by: Vec<String>,
}

// ---------- 読み込んだ後の形 ----------

#[derive(Debug, Clone)]
pub struct Scope {
    /// ファイルの SHA-256。policy_version として記録に残す。
    pub sha256: String,
    pub bssid: Vec<String>,
    pub mac: Vec<String>,
    pub lab: Vec<String>,
    /// 診断してよい BLE 機器の、広告に出るアドレス。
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
    /// 画面に出す表示名(資産 ID → 名前)。
    pub names: BTreeMap<String, String>,
    /// 画面の、検査対象の列の見出し。
    pub screen_subject: Option<String>,
    /// 画面に灰色で出す、まだ扱っていない面の名前。
    pub screen_later: Vec<String>,
    /// モニターで周辺の AP の一覧を出してよいか。
    pub monitor_wifi_survey: bool,
    /// モニターで BLE の広告を読んでよいか。
    pub monitor_ble_adv: bool,
}

/// 2.4GHz / 5GHz のチャンネル番号を中心周波数(MHz)にする。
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
        let raw = std::fs::read(path).with_context(|| format!("許可範囲が読めない: {}", path.display()))?;
        let text = std::str::from_utf8(&raw).context("許可範囲が UTF-8 でない")?;
        Self::parse(text)
    }

    pub fn parse(text: &str) -> Result<Scope> {
        let f: ScopeFile = toml::from_str(text).context("許可範囲の書式が不正")?;
        let norm = |list: &[String], what: &str| -> Result<Vec<String>> {
            list.iter()
                .map(|m| util::normalize_mac(m).ok_or_else(|| anyhow!("{what} の値が MAC アドレスでない: {m:?}")))
                .collect()
        };
        let bssid = norm(&f.targets.bssid, "targets.bssid")?;
        let mac = norm(&f.targets.mac, "targets.mac")?;
        let ble = norm(&f.targets.ble, "targets.ble")?;
        for id in &f.targets.lab {
            if !is_plain_id(id) {
                bail!("targets.lab の ID に使えない文字がある: {id:?}");
            }
        }
        // 対象が無くても、受信してよい周波数の範囲があれば、その範囲の受信だけを許す設定として通す。
        if bssid.is_empty() && mac.is_empty() && ble.is_empty() && f.targets.lab.is_empty() && f.radio.sdr_rx_mhz.is_empty() {
            bail!("許可範囲に対象も、受信してよい周波数の範囲も 1 つもない(既定で全許可にはしない)");
        }
        for ch in &f.radio.channels {
            if wifi_channel_mhz(*ch).is_none() {
                bail!("radio.channels に扱えないチャンネルがある: {ch}");
            }
        }
        if let Some(band) = &f.radio.band {
            for ch in &f.radio.channels {
                let ok = match band.as_str() {
                    "2.4GHz" => (1..=14).contains(ch),
                    "5GHz" => (32..=177).contains(ch),
                    other => bail!("radio.band は \"2.4GHz\" か \"5GHz\": {other:?}"),
                };
                if !ok {
                    bail!("チャンネル {ch} は radio.band = {band:?} の外");
                }
            }
        }
        let mut sdr = Vec::new();
        for r in &f.radio.sdr_rx_mhz {
            if !(r[0].is_finite() && r[1].is_finite()) || r[0] <= 0.0 || r[1] <= r[0] {
                bail!("radio.sdr_rx_mhz の範囲が不正: {r:?}");
            }
            sdr.push((r[0], r[1]));
        }
        let max_effect = Effect::parse(&f.limits.max_effect)
            .ok_or_else(|| anyhow!("limits.max_effect が不正: {:?}", f.limits.max_effect))?;
        if max_effect == Effect::Destructive {
            bail!("limits.max_effect に destructive は指定できない(原則禁止)");
        }
        let default_class = match &f.data.default_class {
            None => DataClass::Restricted,
            Some(s) => DataClass::parse(s).ok_or_else(|| anyhow!("data.default_class が不正: {s:?}"))?,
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
            monitor_wifi_survey: f.monitor.wifi_survey,
            monitor_ble_adv: f.monitor.ble_adv,
        };
        let assets = scope.asset_ids();
        for (asset, name) in &scope.names {
            if !assets.contains(asset) {
                bail!("names の {asset:?} が許可範囲にない(使える ID: {assets:?})");
            }
            if name.trim().is_empty() || name.chars().count() > 40 || name.chars().any(char::is_control) {
                bail!("names の {asset:?} の表示名は 1〜40 文字にすること");
            }
        }
        let plain = |s: &str, max: usize| !s.trim().is_empty() && s.chars().count() <= max && !s.chars().any(char::is_control);
        if scope.screen_subject.as_deref().map(|s| !plain(s, 40)).unwrap_or(false) {
            bail!("screen.subject は 1〜40 文字にすること");
        }
        if scope.screen_later.len() > 4 || scope.screen_later.iter().any(|s| !plain(s, 24)) {
            bail!("screen.later は 4 件まで、それぞれ 1〜24 文字にすること");
        }
        for r in &scope.reset_procedures {
            if !assets.contains(&r.asset) {
                bail!("reset_procedure の asset {:?} が許可範囲にない", r.asset);
            }
        }
        for p in &scope.security_properties {
            if !assets.contains(&p.asset) {
                bail!("security_property {:?} の asset {:?} が許可範囲にない", p.id, p.asset);
            }
            if p.violated_by.is_empty() {
                bail!("security_property {:?} に violated_by がない", p.id);
            }
        }
        Ok(scope)
    }

    /// 許可範囲から決まる資産 ID の一覧。資産グラフの最初のノードになる。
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

    /// 周波数範囲 [lo, hi](MHz)を丸ごと含む受信許可範囲の資産 ID。
    /// 周波数の範囲(MHz)が、受信してよい範囲のどれかに収まっているか。
    pub fn rf_allows(&self, lo_mhz: f64, hi_mhz: f64) -> bool {
        self.sdr_rx_mhz.iter().any(|(a, b)| lo_mhz >= *a && hi_mhz <= *b)
    }

    pub fn rf_asset_for(&self, lo_mhz: f64, hi_mhz: f64) -> Option<String> {
        self.sdr_rx_mhz
            .iter()
            .find(|(a, b)| lo_mhz >= *a && hi_mhz <= *b)
            .map(|(a, b)| rf_asset_id(*a, *b))
    }

    /// 拒否の応答に付ける「許されている範囲の要約」(Arsenal 資料 p.12)。
    /// モデルが当て推量せずに計画を立て直せるようにする。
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

/// 英数字と `-` `_` `.` だけの短い ID か。パスやコマンドに混ざっても害がない形に限る。
pub fn is_plain_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

// ---------- 承認 ----------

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
    /// 引数の完全一致(正規化した JSON の SHA-256)。
    #[serde(default)]
    args_sha256: Option<String>,
    /// 引数の部分一致。ここに書いたキーは同じ値でなければならない。
    #[serde(default)]
    args_match: Option<BTreeMap<String, toml::Value>>,
    /// 引数を問わない。操作と対象だけに束縛する。明示したときだけ有効。
    #[serde(default)]
    args_any: bool,
}

#[derive(Debug, Clone)]
pub enum ArgsBinding {
    Exact(String),
    Match(BTreeMap<String, Value>),
    Any,
}

/// 人間による事前承認。具体的な操作・対象・引数・期限に束縛し、転用できない(設計書 6.2)。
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

/// 引数を正規化した JSON 文字列。serde_json の Map はキー順に並ぶので、表記ゆれが出ない。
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
        let text = std::fs::read_to_string(path).with_context(|| format!("承認ファイルが読めない: {}", path.display()))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Approvals> {
        let f: ApprovalsFile = toml::from_str(text).context("承認ファイルの書式が不正")?;
        let mut list = Vec::new();
        for a in f.approval {
            if !is_plain_id(&a.id) {
                bail!("承認 ID に使えない文字がある: {:?}", a.id);
            }
            if list.iter().any(|x: &Approval| x.id == a.id) {
                bail!("承認 ID が重複している: {:?}", a.id);
            }
            let effect = Effect::parse(&a.effect).ok_or_else(|| anyhow!("承認 {} の effect が不正", a.id))?;
            if effect == Effect::Destructive {
                bail!("承認 {}: destructive は承認できない(原則禁止)", a.id);
            }
            if a.usage_limit == 0 {
                bail!("承認 {}: usage_limit は 1 以上", a.id);
            }
            if a.approved_by.trim().is_empty() {
                bail!("承認 {}: approved_by が空", a.id);
            }
            let bindings = a.args_sha256.is_some() as u8 + a.args_match.is_some() as u8 + a.args_any as u8;
            if bindings != 1 {
                bail!("承認 {}: args_sha256 / args_match / args_any のうち 1 つだけを指定する", a.id);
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
            // 永続書き込みは個別承認。引数まで完全一致する承認だけを認める。
            if effect == Effect::PersistentWrite && !matches!(args, ArgsBinding::Exact(_)) {
                bail!("承認 {}: persistent_write は args_sha256 による個別承認が必要", a.id);
            }
            list.push(Approval {
                id: a.id.clone(),
                operation: a.operation,
                asset: a.asset,
                effect,
                expires_utc_ns: util::parse_rfc3339(&a.expires).with_context(|| format!("承認 {} の expires", a.id))?,
                usage_limit: a.usage_limit,
                approved_by: a.approved_by,
                args,
            });
        }
        Ok(Approvals { sha256: util::sha256_hex(text.as_bytes()), list })
    }

    /// この呼び出しに当てはまる承認を探す。`used` は承認 ID ごとの使用済み回数を返す関数。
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
            // 永続書き込みは、引数が完全一致する承認でなければ通さない。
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
description = "認証前の入力で機器が再起動してはならない"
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
        assert!(Scope::parse(empty).is_err(), "対象なしは起動しない");
        let destructive = SAMPLE.replace("\"modify\"", "\"destructive\"");
        assert!(Scope::parse(&destructive).is_err());
        let unknown_key = SAMPLE.replace("[radio]", "[radio]\nallow_all = true");
        assert!(Scope::parse(&unknown_key).is_err(), "知らないキーは受け付けない");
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
        // 別の操作・別の対象・別の引数には転用できない
        assert!(a.find("lab.reset", "lab:mock-dut-1", Effect::Modify, &args, now, &none).is_none());
        assert!(a.find("lab.send", "lab:other", Effect::Modify, &args, now, &none).is_none());
        let other = json!({"target": "mock-dut-2", "data_hex": "00"});
        assert!(a.find("lab.send", "lab:mock-dut-1", Effect::Modify, &other, now, &none).is_none());
        // 承認より強いラベルには使えない
        assert!(a.find("lab.send", "lab:mock-dut-1", Effect::PersistentWrite, &args, now, &none).is_none());
        // 期限切れ・使用回数の上限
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
        assert!(Approvals::parse(&base("", "modify")).is_err(), "引数の束縛なしは不可");
        assert!(Approvals::parse(&base("args_any = true", "modify")).is_ok());
        assert!(Approvals::parse(&base("args_any = true", "destructive")).is_err());
        assert!(Approvals::parse(&base("args_any = true", "persistent_write")).is_err(), "永続書き込みは個別承認");
        assert!(Approvals::parse(&base("args_sha256 = \"00\"", "persistent_write")).is_ok());
    }

    #[test]
    fn canonical_args_ignore_key_order() {
        let a: Value = serde_json::from_str(r#"{"b":1,"a":2}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"a":2,"b":1}"#).unwrap();
        assert_eq!(args_sha256(&a), args_sha256(&b));
    }
}
