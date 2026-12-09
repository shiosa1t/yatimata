//! Shared pieces: time, IDs, hashes.
//!
//! Time is handled by kind: time limits use the host's monotonic clock (`mono_ns`, CLOCK_BOOTTIME), audit uses
//! UTC (`utc_ns`), and times that come from the target are not trusted and are stored in a separate field.

use anyhow::{anyhow, bail, Result};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

/// The current UTC time (nanoseconds). For audit. Not used to judge time limits.
pub fn utc_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

/// The monotonic clock (nanoseconds). Uses CLOCK_BOOTTIME, which keeps advancing during suspend.
/// It goes back to 0 across a reboot, so always store it together with `boot_id`.
pub fn mono_ns() -> i64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: ts is an exclusive reference to a valid timespec.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    if rc != 0 {
        // Fall back to CLOCK_MONOTONIC where CLOCK_BOOTTIME does not exist.
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    }
    ts.tv_sec as i64 * 1_000_000_000 + ts.tv_nsec as i64
}

pub fn mono_ms() -> i64 {
    mono_ns() / 1_000_000
}

/// An ID that changes at every boot; tells which boot a monotonic clock value belongs to.
pub fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown-boot".to_string())
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    getrandom::getrandom(&mut b).expect("the OS random source is unavailable");
    b
}

/// An ID of the form `job-1a2b3c4d5e6f`.
pub fn new_id(prefix: &str) -> String {
    format!("{}-{}", prefix, hex::encode(random_bytes(6)))
}

/// The secret string (256 bits) used to exercise a capability.
pub fn new_token() -> String {
    hex::encode(random_bytes(32))
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Constant-time comparison. Used to match token hashes.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// Calendar conversion, written here to avoid adding an external crate.

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Turn UTC nanoseconds into `2026-12-10T10:02:11.123Z`.
pub fn rfc3339(ns: i64) -> String {
    let secs = ns.div_euclid(1_000_000_000);
    let ms = ns.rem_euclid(1_000_000_000) / 1_000_000;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60,
        ms
    )
}

/// Turn `2026-12-31T00:00:00Z` into UTC nanoseconds. Only the `Z` time zone is accepted, to leave no ambiguity.
pub fn parse_rfc3339(s: &str) -> Result<i64> {
    let s = s.trim();
    let bad = || anyhow!("invalid time format: {s:?} (example: 2026-12-31T00:00:00Z)");
    if !s.ends_with('Z') || s.len() < 20 {
        return Err(bad());
    }
    let b = s.as_bytes();
    if b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b' ') || b[13] != b':' || b[16] != b':' {
        return Err(bad());
    }
    let num = |r: std::ops::Range<usize>| -> Result<i64> { s.get(r).ok_or_else(bad)?.parse::<i64>().map_err(|_| bad()) };
    let (y, mo, d, h, mi, se) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return Err(bad());
    }
    Ok((days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + se) * 1_000_000_000)
}

/// Turn `30m` `20s` `500ms` `2h` into milliseconds.
pub fn parse_duration_ms(s: &str) -> Result<i64> {
    let s = s.trim();
    let (num, mul) = if let Some(n) = s.strip_suffix("ms") {
        (n, 1)
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1000)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60_000)
    } else if let Some(n) = s.strip_suffix('h') {
        (n, 3_600_000)
    } else {
        bail!("duration has no unit: {s:?} (add ms / s / m / h)");
    };
    let v: i64 = num.trim().parse().map_err(|_| anyhow!("invalid duration: {s:?}"))?;
    if v < 0 {
        bail!("a duration cannot be negative: {s:?}");
    }
    Ok(v * mul)
}

/// Turn `200MB` `64KB` `1GB` into bytes (base 1024).
pub fn parse_size_bytes(s: &str) -> Result<u64> {
    let t = s.trim().to_ascii_uppercase();
    let (num, mul) = if let Some(n) = t.strip_suffix("GB") {
        (n.to_string(), 1u64 << 30)
    } else if let Some(n) = t.strip_suffix("MB") {
        (n.to_string(), 1u64 << 20)
    } else if let Some(n) = t.strip_suffix("KB") {
        (n.to_string(), 1u64 << 10)
    } else if let Some(n) = t.strip_suffix('B') {
        (n.to_string(), 1)
    } else {
        bail!("size has no unit: {s:?} (add B / KB / MB / GB)");
    };
    let v: u64 = num.trim().parse().map_err(|_| anyhow!("invalid size: {s:?}"))?;
    Ok(v * mul)
}

/// Normalize a MAC address to upper-case `AA:BB:CC:DD:EE:01` form.
pub fn normalize_mac(s: &str) -> Option<String> {
    let parts: Vec<&str> = s.trim().split(|c| c == ':' || c == '-').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = Vec::with_capacity(6);
    for p in parts {
        if p.len() != 2 || !p.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        out.push(p.to_ascii_uppercase());
    }
    Some(out.join(":"))
}

/// Truncate a string that comes from the target and drop control characters before it goes to the model.
/// This is a supplement; the real defence is the kernel's authority checks.
pub fn sanitize_untrusted(s: &str, max_chars: usize) -> String {
    let mut out: String = s
        .chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .take(max_chars)
        .collect();
    if s.chars().count() > max_chars {
        out.push('…');
    }
    out
}

/// Free space of the file system (bytes).
pub fn free_bytes(path: &std::path::Path) -> Result<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: c is NUL-terminated, st is a valid place to write.
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        bail!("statvfs failed: {}", std::io::Error::last_os_error());
    }
    Ok(st.f_bavail as u64 * st.f_frsize as u64)
}

/// Percentile (p is 0–100). None if empty.
pub fn percentile(sorted: &[f64], p: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = (p / 100.0) * (sorted.len() - 1) as f64;
    let lo = rank.floor() as usize;
    let hi = rank.ceil() as usize;
    Some(sorted[lo] + (sorted[hi] - sorted[lo]) * (rank - lo as f64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_round_trip() {
        let ns = parse_rfc3339("2026-12-10T10:02:11Z").unwrap();
        assert_eq!(rfc3339(ns), "2026-12-10T10:02:11.000Z");
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000Z");
        assert!(parse_rfc3339("2026-12-10T10:02:11+09:00").is_err());
        assert!(parse_rfc3339("2026-13-10T10:02:11Z").is_err());
    }

    #[test]
    fn durations_and_sizes() {
        assert_eq!(parse_duration_ms("30m").unwrap(), 1_800_000);
        assert_eq!(parse_duration_ms("500ms").unwrap(), 500);
        assert!(parse_duration_ms("30").is_err());
        assert_eq!(parse_size_bytes("200MB").unwrap(), 200 << 20);
        assert!(parse_size_bytes("200").is_err());
    }

    #[test]
    fn mac_normalization() {
        assert_eq!(normalize_mac("aa-bb-cc-dd-ee-01").as_deref(), Some("AA:BB:CC:DD:EE:01"));
        assert_eq!(normalize_mac("aa:bb:cc:dd:ee"), None);
        assert_eq!(normalize_mac("aa:bb:cc:dd:ee:zz"), None);
    }

    #[test]
    fn monotonic_clock_advances() {
        let a = mono_ns();
        std::thread::sleep(std::time::Duration::from_millis(2));
        assert!(mono_ns() > a);
    }

    #[test]
    fn percentile_edges() {
        assert_eq!(percentile(&[], 50.0), None);
        assert_eq!(percentile(&[1.0, 2.0, 3.0], 50.0), Some(2.0));
        assert_eq!(percentile(&[1.0, 3.0], 50.0), Some(2.0));
    }
}
