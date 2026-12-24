// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

/// Parses exactly `len` ASCII digits at `pos`.
fn digits(b: &[u8], pos: usize, len: usize) -> Option<i64> {
    let mut v = 0i64;
    for &c in b.get(pos..pos + len)? {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + i64::from(c - b'0');
    }
    Some(v)
}

/// Parses a UTC offset suffix (`Z`, `+HH:MM`, `+HHMM`, `+HH`, or empty meaning UTC) into seconds.
fn parse_offset_secs(b: &[u8]) -> Option<i64> {
    let sign = match b.first() {
        None => return Some(0),
        Some(b'Z' | b'z') => return (b.len() == 1).then_some(0),
        Some(b'+') => 1,
        Some(b'-') => -1,
        Some(_) => return None,
    };
    let hours = digits(b, 1, 2)?;
    let mins = match b.len() {
        3 => 0,
        5 => digits(b, 3, 2)?,
        6 if b[3] == b':' => digits(b, 4, 2)?,
        _ => return None,
    };
    if hours > 23 || mins > 59 {
        return None;
    }
    Some(sign * (hours * 3600 + mins * 60))
}

/// Converts a numeric Unix epoch in seconds, milliseconds, microseconds, or nanoseconds into
/// nanoseconds. The unit is the coarsest one whose value still fits the nanosecond `i64` range,
/// which is unambiguous for every date after April 1970.
pub fn epoch_to_ns(n: i64) -> i64 {
    match n.unsigned_abs() {
        0..=9_223_372_036 => n * 1_000_000_000,
        9_223_372_037..=9_223_372_036_854 => n * 1_000_000,
        9_223_372_036_855..=9_223_372_036_854_775 => n * 1_000,
        _ => n,
    }
}

/// Like [`epoch_to_ns`] for fractional epochs (e.g. Caddy's `"ts": 1767225600.25`).
pub fn epoch_f64_to_ns(f: f64) -> Option<i64> {
    if !f.is_finite() || f.abs() >= i64::MAX as f64 {
        return None;
    }
    let whole = f.trunc() as i64;
    let unit = match whole.unsigned_abs() {
        0..=9_223_372_035 => 1e9,
        9_223_372_036..=9_223_372_036_853 => 1e6,
        9_223_372_036_854..=9_223_372_036_854_774 => 1e3,
        _ => return Some(whole),
    };
    whole
        .checked_mul(unit as i64)?
        .checked_add((f.fract() * unit) as i64)
}

/// Parses an RFC3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.fraction][Z|+HH:MM]`) into epoch
/// nanoseconds. A timestamp without a zone is read as UTC; digits past nanoseconds are ignored.
pub fn parse_rfc3339_ns(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 19
        || b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b't' && b[10] != b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let mut end = 19;
    let mut nanos = 0i64;
    if b.get(19) == Some(&b'.') {
        end = 20;
        let mut n = 0;
        while end < b.len() && b[end].is_ascii_digit() {
            if n < 9 {
                nanos = nanos * 10 + i64::from(b[end] - b'0');
                n += 1;
            }
            end += 1;
        }
        if n == 0 {
            return None;
        }
        nanos *= 10i64.pow(9 - n);
    }
    let offset = parse_offset_secs(&b[end..])?;
    civil_to_ns(
        digits(b, 0, 4)?,
        digits(b, 5, 2)?,
        digits(b, 8, 2)?,
        (digits(b, 11, 2)?, digits(b, 14, 2)?, digits(b, 17, 2)?),
        nanos,
        offset,
    )
}

/// Parses the Common Log Format timestamp (`10/Oct/2000:13:55:36 -0700`) into epoch nanoseconds.
pub fn parse_clf_ns(s: &str) -> Option<i64> {
    const MONTHS: [&[u8]; 12] = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ];
    let b = s.as_bytes();
    if b.len() != 26
        || b[2] != b'/'
        || b[6] != b'/'
        || b[11] != b':'
        || b[14] != b':'
        || b[17] != b':'
        || b[20] != b' '
    {
        return None;
    }
    let month = MONTHS.iter().position(|m| *m == &b[3..6])? as i64 + 1;
    civil_to_ns(
        digits(b, 7, 4)?,
        month,
        digits(b, 0, 2)?,
        (digits(b, 12, 2)?, digits(b, 15, 2)?, digits(b, 18, 2)?),
        0,
        parse_offset_secs(&b[21..])?,
    )
}

fn civil_to_ns(
    year: i64,
    month: i64,
    day: i64,
    (hour, min, sec): (i64, i64, i64),
    nanos: i64,
    offset_secs: i64,
) -> Option<i64> {
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let month_days = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    if !(1678..=2261).contains(&year)
        || !(1..=month_days).contains(&day)
        || hour > 23
        || min > 59
        || sec > 60
    {
        return None;
    }

    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era
        .checked_mul(146_097)?
        .checked_add(doe as i64)?
        .checked_sub(719_468)?;
    let total_secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + min * 60 + sec - offset_secs)?;
    total_secs.checked_mul(1_000_000_000)?.checked_add(nanos)
}

/// Formats UTC epoch nanoseconds into RFC3339 (`YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`).
pub fn format_rfc3339_ns(ts_ns: i64) -> String {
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

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:09}Z",
        year, m, d, hour, min, sec, nanos
    )
}
