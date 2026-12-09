// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompressionCodec {
    Zstd,
    Lz4,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColumnType {
    Int64,
    Float64,
    Bool,
    IpAddr,
    DictIpAddr,
    UuidOrStr,
    DictString,
    RawString,
    TemplatedMsg,
}

#[derive(Clone, Debug, PartialEq)]
pub enum CellValue {
    Null,
    Int64(i64),
    Float64(f64),
    Bool(bool),
    Str(String),
}

impl CellValue {
    pub fn to_lossless_string(&self) -> String {
        match self {
            CellValue::Null => String::new(),
            CellValue::Int64(v) => v.to_string(),
            CellValue::Float64(v) => v.to_string(),
            CellValue::Bool(v) => {
                if *v {
                    "true".to_string()
                } else {
                    "false".to_string()
                }
            }
            CellValue::Str(s) => s.clone(),
        }
    }
}

/// Fast canonical lowercase UUIDv4/standard-hyphenated parser (36 ASCII bytes -> 16 raw bytes).
/// Only matches canonical lowercase hex so round-trip formatting is 100% bit-exact.
pub fn parse_canonical_uuid(s: &str) -> Option<[u8; 16]> {
    let b = s.as_bytes();
    if b.len() != 36 || b[8] != b'-' || b[13] != b'-' || b[18] != b'-' || b[23] != b'-' {
        return None;
    }
    const OFFSETS: [usize; 16] = [0, 2, 4, 6, 9, 11, 14, 16, 19, 21, 24, 26, 28, 30, 32, 34];
    let mut out = [0u8; 16];
    for (i, &pos) in OFFSETS.iter().enumerate() {
        let hi = hex_nibble_lower(b[pos])?;
        let lo = hex_nibble_lower(b[pos + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

#[inline]
fn hex_nibble_lower(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

pub fn format_canonical_uuid(bytes: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 36];
    let mut j = 0usize;
    for (i, &byte) in bytes.iter().enumerate() {
        if i == 4 || i == 6 || i == 8 || i == 10 {
            out[j] = b'-';
            j += 1;
        }
        out[j] = HEX[(byte >> 4) as usize];
        out[j + 1] = HEX[(byte & 0x0f) as usize];
        j += 2;
    }
    // Safe: all bytes are ASCII hex or '-'
    String::from_utf8(out.to_vec()).unwrap()
}

/// Checks whether a string parses as a canonical IPv4 or IPv6 whose Display matches identically.
pub fn parse_canonical_ip(s: &str) -> Option<IpAddr> {
    if let Ok(v4) = s.parse::<Ipv4Addr>() {
        // Standard decimal dotted quad always round-trips identically if no leading zeros
        if v4.to_string() == s {
            return Some(IpAddr::V4(v4));
        }
    } else if s.contains(':')
        && let Ok(v6) = s.parse::<Ipv6Addr>()
        && v6.to_string() == s
    {
        return Some(IpAddr::V6(v6));
    }
    None
}

/// Severity encoding for fixed envelope (`u8`).
pub fn severity_to_u8(s: &str) -> u8 {
    match s {
        "trace" => 1,
        "debug" => 2,
        "info" => 3,
        "warn" | "warning" => 4,
        "error" => 5,
        "fatal" | "critical" => 6,
        _ => 0,
    }
}

pub fn u8_to_severity(v: u8) -> &'static str {
    match v {
        1 => "trace",
        2 => "debug",
        3 => "info",
        4 => "warn",
        5 => "error",
        6 => "fatal",
        _ => "unknown",
    }
}
