//! Read BLE advertising packets from HackRF IQ (receive-only).
//!
//! The advertising channels (37 / 38 / 39 = 2402 / 2426 / 2480 MHz) carry 1 Mbps GFSK.
//! Take the frequency change (phase difference), look for the fixed pattern (the access address),
//! undo the whitening and return only packets whose CRC matches. Anything else is discarded as noise.
//! This module only computes; it never touches a device. It returns headlines, not the payload.

use crate::util;

/// Access address shared by the advertising channels.
pub const ACCESS_ADDRESS: u32 = 0x8E89_BED6;
/// Upper limit (characters) for the name a peer announces.
const MAX_NAME_CHARS: usize = 32;

/// Advertising channel numbers and their center frequencies (MHz).
pub const ADV_CHANNELS: [(u8, u32); 3] = [(37, 2402), (38, 2426), (39, 2480)];

/// One advertisement that was read.
#[derive(Debug, Clone, PartialEq)]
pub struct Adv {
    pub channel: u8,
    /// PDU type (0 = ADV_IND, ...).
    pub pdu_type: u8,
    /// Address of the advertiser. None when it is not in this layer, as with extended advertising.
    pub addr: Option<String>,
    /// Whether the address is random (true) or public (false).
    pub addr_random: bool,
    /// The name the peer announces. Truncated, control characters dropped.
    pub name: Option<String>,
    /// Mean power during the packet (relative to full scale, dB). Not an absolute value (dBm).
    pub power_dbfs: f32,
    /// Payload length (bytes).
    pub len: usize,
}

pub fn pdu_name(t: u8) -> &'static str {
    match t {
        0 => "ADV_IND",
        1 => "ADV_DIRECT_IND",
        2 => "ADV_NONCONN_IND",
        3 => "SCAN_REQ",
        4 => "SCAN_RSP",
        5 => "CONNECT_IND",
        6 => "ADV_SCAN_IND",
        7 => "ADV_EXT_IND",
        _ => "?",
    }
}

/// Whitening (x^7 + x^4 + 1). Applying and removing it are the same operation.
pub fn whiten(data: &mut [u8], channel: u8) {
    let mut lfsr = channel.reverse_bits() | 2;
    for b in data.iter_mut() {
        for i in 0..8 {
            if lfsr & 0x80 != 0 {
                lfsr ^= 0x11;
                *b ^= 1 << i;
            }
            lfsr <<= 1;
        }
    }
}

/// CRC of the advertising channels (24 bits, initial value 0x555555). Returned as 3 bytes in transmission order.
pub fn crc24(data: &[u8]) -> [u8; 3] {
    let mut c = [0x55u8; 3];
    for &byte in data {
        let mut d = byte;
        for _ in 0..8 {
            let t = (c[0] >> 7) & 1;
            c[0] <<= 1;
            if c[1] & 0x80 != 0 {
                c[0] |= 1;
            }
            c[1] <<= 1;
            if c[2] & 0x80 != 0 {
                c[1] |= 1;
            }
            c[2] <<= 1;
            if t != (d & 1) {
                c[2] ^= 0x5B;
                c[1] ^= 0x06;
            }
            d >>= 1;
        }
    }
    [c[0].reverse_bits(), c[1].reverse_bits(), c[2].reverse_bits()]
}

fn addr_string(b: &[u8]) -> String {
    // On air, the least significant byte comes first.
    b.iter().rev().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(":")
}

/// Find the name in the advertising data (a sequence of length, type, content).
fn name_from_ad(mut ad: &[u8]) -> Option<String> {
    while ad.len() >= 2 {
        let l = ad[0] as usize;
        if l == 0 || l + 1 > ad.len() {
            break;
        }
        if matches!(ad[1], 0x08 | 0x09) {
            let s = util::sanitize_untrusted(&String::from_utf8_lossy(&ad[2..l + 1]), MAX_NAME_CHARS);
            let s: String = s.chars().filter(|c| !c.is_control()).collect();
            if !s.trim().is_empty() {
                return Some(s);
            }
        }
        ad = &ad[l + 1..];
    }
    None
}

/// Build the headline from a de-whitened PDU (2 header bytes + payload).
fn headline(pdu: &[u8], channel: u8, power_dbfs: f32) -> Adv {
    let pdu_type = pdu[0] & 0x0f;
    let body = &pdu[2..];
    let (addr, addr_random, name) = match pdu_type {
        0 | 2 | 4 | 6 if body.len() >= 6 => (Some(addr_string(&body[..6])), pdu[0] & 0x40 != 0, name_from_ad(&body[6..])),
        1 if body.len() >= 6 => (Some(addr_string(&body[..6])), pdu[0] & 0x40 != 0, None),
        // In scan requests and connect requests, the last 6 bytes are the advertiser.
        3 | 5 if body.len() >= 12 => (Some(addr_string(&body[6..12])), pdu[0] & 0x80 != 0, None),
        _ => (None, false, None),
    };
    Adv { channel, pdu_type, addr, addr_random, name, power_dbfs, len: body.len() }
}

/// Extract advertisements with a matching CRC from IQ (signed 8-bit, I and Q interleaved).
/// `sps` is the number of samples per symbol (4 at 4 Msps).
pub fn demod(iq: &[u8], sps: usize, channel: u8) -> Vec<Adv> {
    let n = iq.len() / 2;
    if sps < 2 || n < sps * 80 {
        return Vec::new();
    }
    // Subtract the DC component (the spurious signal at the receiver's center).
    let (mut mi, mut mq) = (0f64, 0f64);
    for k in 0..n {
        mi += iq[2 * k] as i8 as f64;
        mq += iq[2 * k + 1] as i8 as f64;
    }
    let (mi, mq) = ((mi / n as f64) as f32, (mq / n as f64) as f32);
    let i: Vec<f32> = (0..n).map(|k| iq[2 * k] as i8 as f32 - mi).collect();
    let q: Vec<f32> = (0..n).map(|k| iq[2 * k + 1] as i8 as f32 - mq).collect();
    // Apply a moving average of half a symbol to attenuate adjacent channels.
    let w = (sps / 2).max(1);
    let smooth = |x: &[f32]| -> Vec<f32> {
        let mut out = vec![0f32; n];
        let mut acc = 0f32;
        for k in 0..n {
            acc += x[k];
            if k >= w {
                acc -= x[k - w];
            }
            out[k] = acc;
        }
        out
    };
    let (fi, fq) = (smooth(&i), smooth(&q));
    // Frequency change = phase difference between neighboring samples.
    let mut d = vec![0f32; n];
    for k in 1..n {
        d[k] = (fq[k] * fi[k - 1] - fi[k] * fq[k - 1]).atan2(fi[k] * fi[k - 1] + fq[k] * fq[k - 1]);
    }
    // Cumulative power, used to report the strength of a packet.
    let mut pw = vec![0f64; n + 1];
    for k in 0..n {
        pw[k + 1] = pw[k] + (i[k] * i[k] + q[k] * q[k]) as f64;
    }

    let mut found: Vec<(usize, Vec<u8>, f32)> = Vec::new();
    for phase in 0..sps {
        // At this offset, sum over each symbol and turn the sign into a bit.
        let nbits = (n - phase) / sps;
        let bits: Vec<u8> = (0..nbits)
            .map(|b| {
                let s: f32 = d[phase + b * sps..phase + (b + 1) * sps].iter().sum();
                (s > 0.0) as u8
            })
            .collect();
        let mut reg = 0u32;
        let mut b = 0;
        while b < nbits {
            reg = (reg >> 1) | ((bits[b] as u32) << 31);
            b += 1;
            if reg != ACCESS_ADDRESS || b < 40 {
                continue;
            }
            // Right after the access address. First learn the length from the 2 header bytes.
            let byte_at = |k: usize| -> Option<u8> {
                let s = b + k * 8;
                bits.get(s..s + 8).map(|bs| bs.iter().enumerate().fold(0u8, |a, (j, v)| a | (v << j)))
            };
            let (Some(h0), Some(h1)) = (byte_at(0), byte_at(1)) else { continue };
            let mut head = [h0, h1];
            whiten(&mut head, channel);
            let len = head[1] as usize;
            // Legacy advertising has a payload of 6-37 bytes. The extended advertising entry (type 7) can be up to 255; we read up to 64.
            if len > 64 || (head[0] & 0x0f != 7 && !(6..=37).contains(&len)) {
                continue;
            }
            let total = 2 + len + 3;
            let Some(mut raw) = (0..total).map(byte_at).collect::<Option<Vec<u8>>>() else { continue };
            whiten(&mut raw, channel);
            let (pdu, crc) = raw.split_at(2 + len);
            if crc24(pdu) != [crc[0], crc[1], crc[2]] {
                continue;
            }
            let (s0, s1) = (phase + (b - 40) * sps, (phase + (b + total * 8) * sps).min(n));
            let mean = (pw[s1] - pw[s0]) / (s1 - s0).max(1) as f64;
            let dbfs = (10.0 * (mean / (2.0 * 127.0 * 127.0)).max(1e-12).log10()) as f32;
            found.push((s0, pdu.to_vec(), dbfs));
            b += total * 8;
        }
    }
    // The same packet can be read at neighboring offsets too. Entries with the same position and content count once.
    found.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out: Vec<Adv> = Vec::new();
    let mut last: Option<(usize, Vec<u8>)> = None;
    for (pos, pdu, dbfs) in found {
        if let Some((lp, lpdu)) = &last {
            if pos.abs_diff(*lp) < sps * 16 && *lpdu == pdu {
                continue;
            }
        }
        out.push(headline(&pdu, channel, dbfs));
        last = Some((pos, pdu));
    }
    out
}

/// Simulated transmitter (tests and the demo's simulated devices): turns a PDU into an advertising packet as
/// phase-continuous FSK IQ. There is no path to real hardware; all it can do is build bytes.
pub fn modulate(pdu: &[u8], channel: u8, sps: usize, amp: f32, offset_hz: f32, rate: f32, seed: &mut u32) -> Vec<u8> {
    let mut body = pdu.to_vec();
    body.extend(crc24(pdu));
    whiten(&mut body, channel);
    let mut bytes = vec![0xAAu8];
    bytes.extend(ACCESS_ADDRESS.to_le_bytes());
    bytes.extend(body);
    let mut noise = move || {
        *seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        ((*seed >> 16) as f32 / 65536.0 - 0.5) * 12.0
    };
    let mut out = Vec::new();
    let push = |i: f32, q: f32, out: &mut Vec<u8>| {
        out.push((i.round().clamp(-127.0, 127.0) as i8) as u8);
        out.push((q.round().clamp(-127.0, 127.0) as i8) as u8);
    };
    // Only noise before and after.
    for _ in 0..sps * 60 {
        let (a, b) = (noise(), noise());
        push(a, b, &mut out);
    }
    let mut ph = 0f32;
    let step = std::f32::consts::FRAC_PI_2 / sps as f32;
    let off = 2.0 * std::f32::consts::PI * offset_hz / rate;
    for byte in bytes {
        for j in 0..8 {
            let bit = (byte >> j) & 1;
            for _ in 0..sps {
                ph += if bit == 1 { step } else { -step } + off;
                let (a, b) = (noise(), noise());
                push(amp * ph.cos() + a, amp * ph.sin() + b, &mut out);
            }
        }
    }
    for _ in 0..sps * 60 {
        let (a, b) = (noise(), noise());
        push(a, b, &mut out);
    }
    out
}

/// Build the PDU of an ADV_IND with a name (random address). `addr` is in on-air order (least significant byte first).
pub fn adv_ind(addr: [u8; 6], name: &[u8]) -> Vec<u8> {
    let mut body = addr.to_vec();
    body.extend([2, 0x01, 0x06]);
    body.push(name.len() as u8 + 1);
    body.push(0x09);
    body.extend(name);
    let mut pdu = vec![0x40, body.len() as u8];
    pdu.extend(body);
    pdu
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whitening_undoes_itself_and_crc_catches_a_flipped_bit() {
        let mut a = b"yatimata".to_vec();
        whiten(&mut a, 37);
        assert_ne!(a, b"yatimata");
        whiten(&mut a, 37);
        assert_eq!(a, b"yatimata");
        let pdu = adv_ind([1, 2, 3, 4, 5, 6], b"x");
        let mut bad = pdu.clone();
        bad[4] ^= 0x10;
        assert_ne!(crc24(&pdu), crc24(&bad));
    }

    #[test]
    fn reads_advertisements_out_of_noisy_iq() {
        let mut seed = 7u32;
        let mut iq = Vec::new();
        let p1 = adv_ind([0x66, 0x55, 0x44, 0x33, 0x22, 0x11], b"lab-tag");
        let p2 = adv_ind([0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa], b"evil\x1b[2Jname");
        iq.extend(modulate(&p1, 38, 4, 50.0, 30_000.0, 4e6, &mut seed));
        iq.extend(modulate(&p2, 38, 4, 25.0, -40_000.0, 4e6, &mut seed));
        let got = demod(&iq, 4, 38);
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(got[0].addr.as_deref(), Some("11:22:33:44:55:66"));
        assert_eq!(got[0].name.as_deref(), Some("lab-tag"));
        assert!(got[0].addr_random);
        assert_eq!(got[0].pdu_type, 0);
        assert!(got[0].power_dbfs > got[1].power_dbfs);
        assert!(!got[1].name.as_deref().unwrap().chars().any(char::is_control), "control characters in the name announced by the peer are dropped");
        // With the wrong channel the whitening does not match and nothing can be read.
        assert!(demod(&iq, 4, 37).is_empty());
        // Noise alone yields nothing.
        let mut noise = Vec::new();
        for _ in 0..200_000 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            noise.push((seed >> 24) as u8);
        }
        assert!(demod(&noise, 4, 38).is_empty());
    }
}
