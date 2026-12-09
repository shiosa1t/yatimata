//! 機材のドライバ。核とともに TCB に入る(設計書 2.4)。
//!
//! # 機材を足すには(例: BLE)
//!
//! 1. `drivers/ble.rs` を作り、`Device` を実装する(同一性の確認、停止、停止の確認)。
//! 2. その機材を使う `Capability` を同じファイルに書く。副作用ラベルは必須。
//! 3. この下の `device_builders()` に種類名と組み立て関数を、
//!    `capabilities()` に capability を 1 行ずつ足す。
//! 4. `config/devices.toml` に `[[device]]` を足し、`scope.toml` に対象を書く。
//!
//! 核・記録層・スケジューラには手を入れない。

pub mod hackrf;
pub mod pcap;
pub mod proc;
pub mod wifi;

use crate::cap::Capability;
use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value;
use std::any::Any;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

/// 核の下につながる機材。
pub trait Device: Send + Sync {
    fn id(&self) -> &str;
    fn kind(&self) -> &'static str;
    /// 設定から分かる情報(人間向け)。実機には触れない。
    fn describe(&self) -> Value;
    /// 実機に問い合わせて、想定どおりの機材かを確かめる。
    /// 別の機材(たとえば SSH が通っている LAN)を誤って操作しないための検査。
    fn probe(&self) -> Result<Value>;
    /// 進行中の操作を止め、機材を元の状態に戻す。何度呼んでもよい。
    fn stop(&self) -> Result<()>;
    /// 止まったことを確かめる。確認できなければ核が機材を隔離する(設計書 5.2)。
    fn verify_stopped(&self) -> Result<bool>;
    fn as_any(&self) -> &dyn Any;
}

type Builder = fn(id: &str, cfg: &toml::Table, base: &Path) -> Result<Arc<dyn Device>>;

/// 種類名と組み立て関数の対応表。機材を足すときはここに 1 行足す。
pub fn device_builders() -> Vec<(&'static str, Builder)> {
    #[allow(unused_mut)]
    let mut v: Vec<(&'static str, Builder)> = vec![(wifi::KIND, wifi::build), (hackrf::KIND, hackrf::build)];
    v
}

/// このビルドに含まれる capability。副作用ラベルごとの機能フラグで出し入れする。
pub fn capabilities() -> Vec<Box<dyn Capability>> {
    #[allow(unused_mut)]
    let mut v: Vec<Box<dyn Capability>> = vec![
        Box::new(wifi::WifiCapture),
        Box::new(pcap::PcapSummarize),
        Box::new(hackrf::SdrSweep),
        Box::new(hackrf::SdrCapture),
        Box::new(hackrf::BleScan),
    ];
    v
}

/// ビルドに入っている機能フラグ。実行の記録に残す。
pub fn build_features() -> Vec<&'static str> {
    let mut v = vec![];
    v.push("passive");
    v
}

pub struct DeviceRegistry {
    devices: BTreeMap<String, Arc<dyn Device>>,
    /// 機材ごとの排他。1 つの機材を同時に 2 つの操作が使わないようにする。
    locks: BTreeMap<String, Mutex<()>>,
}

impl DeviceRegistry {
    pub fn empty() -> DeviceRegistry {
        DeviceRegistry { devices: BTreeMap::new(), locks: BTreeMap::new() }
    }

    /// devices.toml を読む。相対パスは `base` から解決する。
    pub fn load(path: &Path, base: &Path) -> Result<DeviceRegistry> {
        if !path.exists() {
            return Ok(Self::empty());
        }
        let text = std::fs::read_to_string(path).with_context(|| format!("機材の設定が読めない: {}", path.display()))?;
        Self::parse(&text, base)
    }

    pub fn parse(text: &str, base: &Path) -> Result<DeviceRegistry> {
        let doc: toml::Table = toml::from_str(text).context("機材の設定の書式が不正")?;
        let builders = device_builders();
        let mut reg = Self::empty();
        let list = match doc.get("device") {
            None => return Ok(reg),
            Some(toml::Value::Array(a)) => a,
            Some(_) => bail!("device は [[device]] の並びで書く"),
        };
        for item in list {
            let t = item.as_table().ok_or_else(|| anyhow!("[[device]] の中身が表でない"))?;
            let id = t.get("id").and_then(|v| v.as_str()).ok_or_else(|| anyhow!("[[device]] に id がない"))?;
            if !crate::scope::is_plain_id(id) {
                bail!("機材 ID に使えない文字がある: {id:?}");
            }
            let kind = t.get("kind").and_then(|v| v.as_str()).ok_or_else(|| anyhow!("機材 {id} に kind がない"))?;
            let build = builders
                .iter()
                .find(|(k, _)| *k == kind)
                .map(|(_, b)| *b)
                .ok_or_else(|| anyhow!("機材 {id}: 知らない種類 {kind:?}(このビルドにあるのは {:?})", builders.iter().map(|b| b.0).collect::<Vec<_>>()))?;
            if reg.devices.contains_key(id) {
                bail!("機材 ID が重複している: {id}");
            }
            reg.add(build(id, t, base).with_context(|| format!("機材 {id} の設定"))?);
        }
        Ok(reg)
    }

    pub fn add(&mut self, dev: Arc<dyn Device>) {
        self.locks.insert(dev.id().to_string(), Mutex::new(()));
        self.devices.insert(dev.id().to_string(), dev);
    }

    pub fn get(&self, id: &str) -> Option<&Arc<dyn Device>> {
        self.devices.get(id)
    }

    pub fn all(&self) -> impl Iterator<Item = &Arc<dyn Device>> {
        self.devices.values()
    }

    pub fn of_kind(&self, kind: &str) -> Vec<&Arc<dyn Device>> {
        self.devices.values().filter(|d| d.kind() == kind).collect()
    }

    /// 種類で最初の 1 台を選ぶ。
    pub fn first_of_kind(&self, kind: &str) -> Option<&Arc<dyn Device>> {
        self.devices.values().find(|d| d.kind() == kind)
    }

    /// 機材を排他で確保する。
    pub fn lock(&self, id: &str) -> Option<MutexGuard<'_, ()>> {
        self.locks.get(id).map(|m| m.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// 具体的な型として取り出す。
    /// 空いていれば機材の排他を取る。ほかが使っているあいだは待たずに None を返す。
    pub fn try_lock(&self, id: &str) -> Option<MutexGuard<'_, ()>> {
        match self.locks.get(id)?.try_lock() {
            Ok(g) => Some(g),
            Err(std::sync::TryLockError::Poisoned(e)) => Some(e.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }

    pub fn downcast<T: 'static>(&self, id: &str) -> Option<&T> {
        self.devices.get(id).and_then(|d| d.as_any().downcast_ref::<T>())
    }
}

/// 設定の表から文字列を取り出す。
pub fn cfg_str<'a>(t: &'a toml::Table, key: &str) -> Option<&'a str> {
    t.get(key).and_then(|v| v.as_str())
}

pub fn cfg_req<'a>(t: &'a toml::Table, key: &str) -> Result<&'a str> {
    cfg_str(t, key).ok_or_else(|| anyhow!("{key} がない"))
}
