//! 時刻・ID・ハッシュなどの共通部品。
//!
//! 時間は種類を分けて扱う(設計書 3.3 / 5.2)。
//! - 制限時間の執行: Pi 側の単調増加時計(`mono_ns`、CLOCK_BOOTTIME)
//! - 監査: UTC(`utc_ns`)
//! - 対象由来の時刻: 信用しない前提で、別フィールドに保存する

use anyhow::{anyhow, bail, Result};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

/// UTC の現在時刻(ナノ秒)。監査用。制限時間の判定には使わない。
pub fn utc_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

/// 単調増加時計(ナノ秒)。サスペンド中も進む CLOCK_BOOTTIME を使う。
/// 再起動をまたぐと 0 に戻るので、必ず `boot_id` と組で保存する。
pub fn mono_ns() -> i64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: ts は有効な timespec への排他参照。
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    if rc != 0 {
        // CLOCK_BOOTTIME が無い環境では CLOCK_MONOTONIC に落とす。
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    }
    ts.tv_sec as i64 * 1_000_000_000 + ts.tv_nsec as i64
}

pub fn mono_ms() -> i64 {
    mono_ns() / 1_000_000
}

/// ホストの起動ごとに変わる ID。単調時計の値がどの起動のものかを区別する。
pub fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown-boot".to_string())
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    getrandom::getrandom(&mut b).expect("OS の乱数源が使えない");
    b
}

/// `job-1a2b3c4d5e6f` の形の ID。
pub fn new_id(prefix: &str) -> String {
    format!("{}-{}", prefix, hex::encode(random_bytes(6)))
}

/// capability の行使に使う秘密の文字列(256 ビット)。
pub fn new_token() -> String {
    hex::encode(random_bytes(32))
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// 定数時間の比較。トークンのハッシュ照合に使う。
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ---- 暦の変換(外部クレートを増やさないため自前) ----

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

/// ナノ秒の UTC を `2026-12-10T10:02:11.123Z` にする。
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

/// `2026-12-31T00:00:00Z` を UTC ナノ秒にする。承認の期限に使う。
/// タイムゾーンは `Z` だけを受け付ける(あいまいさを残さないため)。
pub fn parse_rfc3339(s: &str) -> Result<i64> {
    let s = s.trim();
    let bad = || anyhow!("時刻の形式が不正: {s:?}(例 2026-12-31T00:00:00Z)");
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

/// `30m` `20s` `500ms` `2h` をミリ秒にする。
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
        bail!("時間の単位がない: {s:?}(ms / s / m / h を付ける)");
    };
    let v: i64 = num.trim().parse().map_err(|_| anyhow!("時間の値が不正: {s:?}"))?;
    if v < 0 {
        bail!("時間は負にできない: {s:?}");
    }
    Ok(v * mul)
}

/// `200MB` `64KB` `1GB` をバイト数にする(1024 基準)。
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
        bail!("サイズの単位がない: {s:?}(B / KB / MB / GB を付ける)");
    };
    let v: u64 = num.trim().parse().map_err(|_| anyhow!("サイズの値が不正: {s:?}"))?;
    Ok(v * mul)
}

/// MAC アドレスを `AA:BB:CC:DD:EE:01` の大文字表記にそろえる。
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

/// 対象由来の文字列をモデルに渡す前に切り詰め、制御文字を落とす。
/// これは補助であり、防御の本体は核の権限検査にある(設計書 2.2)。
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

/// ファイルシステムの空き容量(バイト)。ストレージ不足を明示的に検出するために使う。
pub fn free_bytes(path: &std::path::Path) -> Result<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: c は NUL 終端、st は有効な書き込み先。
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        bail!("statvfs に失敗: {}", std::io::Error::last_os_error());
    }
    Ok(st.f_bavail as u64 * st.f_frsize as u64)
}

/// パーセンタイル(p は 0〜100)。空なら None。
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
