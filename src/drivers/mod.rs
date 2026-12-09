//! Device drivers. They are part of the TCB together with the kernel.
//!
//! To add a device: implement `Device` (identity check, stop, stop verification) and the `Capability` that
//! uses it (an effect label is mandatory) in a new `drivers/<name>.rs`, add one line each to `device_builders()`
//! and `capabilities()` below, then add a `[[device]]` to `config/devices.toml` and the targets to `scope.toml`.
//! The kernel, the record layer and the scheduler stay untouched.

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

/// A device attached below the kernel.
pub trait Device: Send + Sync {
    fn id(&self) -> &str;
    fn kind(&self) -> &'static str;
    /// What the configuration says about it (for humans). Does not touch the hardware.
    fn describe(&self) -> Value;
    /// Ask the hardware and check that it is the device we expect, so a different device
    /// (for example the LAN that carries SSH) is never operated by mistake.
    fn probe(&self) -> Result<Value>;
    /// Stop any operation in progress and put the device back. Safe to call repeatedly.
    fn stop(&self) -> Result<()>;
    /// Check that it stopped. If that cannot be confirmed, the kernel quarantines the device.
    fn verify_stopped(&self) -> Result<bool>;
    fn as_any(&self) -> &dyn Any;
    /// Name used for mutual exclusion between kernels that point at the same hardware. None for simulated devices.
    /// Devices can be shared globally, so per-project kernels must not drive the same adapter at once.
    fn shared_lock_key(&self) -> Option<String> {
        None
    }
}

/// Exclusive hold on a device. While held, other operations in this kernel and other kernels using the same hardware wait.
pub struct DeviceGuard<'a> {
    _mutex: MutexGuard<'a, ()>,
    /// Lock between kernels (flock). Released when closed.
    _file: Option<std::fs::File>,
}

/// Open the file used for locking between kernels. It lives in `/run/lock/yatimata-<uid>/`, writable only by this effective user.
/// If it cannot be set up (the directory belongs to someone else, etc.), return None and rely on the in-kernel lock only.
fn shared_lock_file(key: &str) -> Option<std::fs::File> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    // SAFETY: geteuid is a query with no side effects.
    let uid = unsafe { libc::geteuid() };
    let dir = std::path::PathBuf::from(format!("/run/lock/yatimata-{uid}"));
    let _ = std::fs::DirBuilder::new().mode(0o700).create(&dir);
    let meta = std::fs::symlink_metadata(&dir).ok()?;
    if !meta.is_dir() || meta.uid() != uid {
        return None;
    }
    let name: String = key.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' }).take(80).collect();
    std::fs::OpenOptions::new().read(true).write(true).create(true).mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(dir.join(format!("{name}.lock"))).ok()
}

fn flock(file: &std::fs::File, wait: bool) -> bool {
    use std::os::unix::io::AsRawFd;
    loop {
        // SAFETY: flock on an open file.
        let r = unsafe { libc::flock(file.as_raw_fd(), if wait { libc::LOCK_EX } else { libc::LOCK_EX | libc::LOCK_NB }) };
        if r == 0 {
            return true;
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return false;
        }
    }
}

type Builder = fn(id: &str, cfg: &toml::Table, base: &Path) -> Result<Arc<dyn Device>>;

/// Table of kind names and builders. Add one line here when adding a device.
pub fn device_builders() -> Vec<(&'static str, Builder)> {
    #[allow(unused_mut)]
    let mut v: Vec<(&'static str, Builder)> = vec![(wifi::KIND, wifi::build), (hackrf::KIND, hackrf::build)];
    v
}

/// Capabilities included in this build. Feature flags per effect label switch them in and out.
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

/// Feature flags compiled into this build. Recorded with each run.
pub fn build_features() -> Vec<&'static str> {
    let mut v = vec![];
    v.push("passive");
    v
}

pub struct DeviceRegistry {
    devices: BTreeMap<String, Arc<dyn Device>>,
    /// One lock per device, so two operations never use the same device at once.
    locks: BTreeMap<String, Mutex<()>>,
}

impl DeviceRegistry {
    pub fn empty() -> DeviceRegistry {
        DeviceRegistry { devices: BTreeMap::new(), locks: BTreeMap::new() }
    }

    /// Read devices.toml. Relative paths are resolved from `base`.
    pub fn load(path: &Path, base: &Path) -> Result<DeviceRegistry> {
        if !path.exists() {
            return Ok(Self::empty());
        }
        let text = std::fs::read_to_string(path).with_context(|| format!("cannot read the device configuration: {}", path.display()))?;
        Self::parse(&text, base)
    }

    pub fn parse(text: &str, base: &Path) -> Result<DeviceRegistry> {
        let doc: toml::Table = toml::from_str(text).context("malformed device configuration")?;
        let builders = device_builders();
        let mut reg = Self::empty();
        let list = match doc.get("device") {
            None => return Ok(reg),
            Some(toml::Value::Array(a)) => a,
            Some(_) => bail!("device must be written as a list of [[device]] tables"),
        };
        for item in list {
            let t = item.as_table().ok_or_else(|| anyhow!("a [[device]] entry is not a table"))?;
            let id = t.get("id").and_then(|v| v.as_str()).ok_or_else(|| anyhow!("a [[device]] entry has no id"))?;
            if !crate::scope::is_plain_id(id) {
                bail!("device id contains characters that are not allowed: {id:?}");
            }
            let kind = t.get("kind").and_then(|v| v.as_str()).ok_or_else(|| anyhow!("device {id} has no kind"))?;
            let build = builders
                .iter()
                .find(|(k, _)| *k == kind)
                .map(|(_, b)| *b)
                .ok_or_else(|| anyhow!("device {id}: unknown kind {kind:?} (this build has {:?})", builders.iter().map(|b| b.0).collect::<Vec<_>>()))?;
            if reg.devices.contains_key(id) {
                bail!("duplicate device id: {id}");
            }
            reg.add(build(id, t, base).with_context(|| format!("configuration of device {id}"))?);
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

    /// Pick the first device of a kind.
    pub fn first_of_kind(&self, kind: &str) -> Option<&Arc<dyn Device>> {
        self.devices.values().find(|d| d.kind() == kind)
    }

    /// The lock file shared by every kernel that uses this hardware, if the device has one.
    fn shared_file(&self, id: &str) -> Option<std::fs::File> {
        self.devices.get(id).and_then(|d| d.shared_lock_key()).and_then(|k| shared_lock_file(&k))
    }

    /// Take the device exclusively. Also waits for other kernels using the same hardware to finish.
    pub fn lock(&self, id: &str) -> Option<DeviceGuard<'_>> {
        let mutex = self.locks.get(id).map(|m| m.lock().unwrap_or_else(|e| e.into_inner()))?;
        let file = self.shared_file(id);
        if let Some(f) = &file {
            flock(f, true);
        }
        Some(DeviceGuard { _mutex: mutex, _file: file })
    }

    /// Take the device lock if it is free. Returns None without waiting while something else uses it.
    pub fn try_lock(&self, id: &str) -> Option<DeviceGuard<'_>> {
        let mutex = match self.locks.get(id)?.try_lock() {
            Ok(g) => g,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return None,
        };
        let file = self.shared_file(id);
        if let Some(f) = &file {
            // Another kernel is using the same hardware.
            if !flock(f, false) {
                return None;
            }
        }
        Some(DeviceGuard { _mutex: mutex, _file: file })
    }

    pub fn downcast<T: 'static>(&self, id: &str) -> Option<&T> {
        self.devices.get(id).and_then(|d| d.as_any().downcast_ref::<T>())
    }
}

/// Read a string from a configuration table.
pub fn cfg_str<'a>(t: &'a toml::Table, key: &str) -> Option<&'a str> {
    t.get(key).and_then(|v| v.as_str())
}

pub fn cfg_req<'a>(t: &'a toml::Table, key: &str) -> Result<&'a str> {
    cfg_str(t, key).ok_or_else(|| anyhow!("{key} is missing"))
}
