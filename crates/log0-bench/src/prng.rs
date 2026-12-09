// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

/// Deterministic SplitMix64 PRNG so dataset generation is bit-for-bit identical
/// across platforms, Rust versions, and CPU architectures.
#[derive(Clone, Debug)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[inline]
    pub fn next_f64(&mut self) -> f64 {
        // 53 bits of precision in [0, 1)
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }

    #[inline]
    pub fn gen_range(&mut self, upper: u64) -> u64 {
        debug_assert!(upper > 0);
        self.next_u64() % upper
    }

    /// Approximate Zipfian sampler over `0..n` using power-law transform.
    /// Produces realistic heavy-hitter skew (top IPs, URIs, hosts, UAs).
    #[inline]
    pub fn zipf_index(&mut self, n: usize, skew: f64) -> usize {
        let u = self.next_f64().max(1e-12);
        let idx = ((n as f64) * u.powf(skew)) as usize;
        idx.min(n - 1)
    }

    /// Formats a deterministic UUIDv4-shaped string without heap churn.
    pub fn write_uuid(&mut self, buf: &mut String) {
        use std::fmt::Write;
        let a = self.next_u64();
        let b = self.next_u64();
        let _ = write!(
            buf,
            "{:08x}-{:04x}-4{:03x}-{:04x}-{:012x}",
            (a >> 32) as u32,
            ((a >> 16) & 0xffff) as u16,
            (a & 0x0fff) as u16,
            (0x8000 | ((b >> 48) & 0x3fff)) as u16,
            b & 0xffff_ffff_ffff
        );
    }
}

/// Formats UTC epoch nanoseconds into RFC3339 (`YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`)
/// using Howard Hinnant's civil-from-days algorithm (zero external date crates).
pub fn write_rfc3339_ns(ts_ns: i64, out: &mut String) {
    use std::fmt::Write;
    let secs = ts_ns.div_euclid(1_000_000_000);
    let nanos = ts_ns.rem_euclid(1_000_000_000) as u32;
    let days = secs.div_euclid(86_400);
    let sec_of_day = secs.rem_euclid(86_400);
    let hour = sec_of_day / 3600;
    let min = (sec_of_day % 3600) / 60;
    let sec = sec_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    let _ = write!(
        out,
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:09}Z",
        year, m, d, hour, min, sec, nanos
    );
}

/// Parses RFC3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`) back into epoch nanoseconds.
pub fn parse_rfc3339_ns(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: i64 = s[5..7].parse().ok()?;
    let day: i64 = s[8..10].parse().ok()?;
    let hour: i64 = s[11..13].parse().ok()?;
    let min: i64 = s[14..16].parse().ok()?;
    let sec: i64 = s[17..19].parse().ok()?;

    let nanos: i64 = if b.len() > 20 && b[19] == b'.' {
        let frac = s[20..].trim_end_matches('Z');
        let mut val: i64 = 0;
        let mut digits = 0;
        for ch in frac.bytes().take(9) {
            if !ch.is_ascii_digit() {
                return None;
            }
            val = val * 10 + (ch - b'0') as i64;
            digits += 1;
        }
        for _ in digits..9 {
            val *= 10;
        }
        val
    } else {
        0
    };

    // Days from civil (Howard Hinnant)
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    let total_secs = days * 86_400 + hour * 3600 + min * 60 + sec;
    Some(total_secs * 1_000_000_000 + nanos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_round_trip() {
        let samples = [
            0i64,
            1_704_067_200_000_000_000, // 2024-01-01T00:00:00Z
            1_770_000_000_123_456_789,
            1_796_745_600_999_999_999,
        ];
        for ts in samples {
            let mut buf = String::new();
            write_rfc3339_ns(ts, &mut buf);
            assert_eq!(parse_rfc3339_ns(&buf), Some(ts), "failed for {buf}");
        }
    }
}
