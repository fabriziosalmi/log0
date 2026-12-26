// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::skip_index::ZoneMap;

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
    /// Bytes of text held outside of the value itself.
    pub fn text_len(&self) -> usize {
        match self {
            CellValue::Str(s) => s.len(),
            _ => 0,
        }
    }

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

    pub fn to_json(&self) -> serde_json::Value {
        match self {
            CellValue::Null => serde_json::Value::Null,
            CellValue::Int64(v) => serde_json::Value::from(*v),
            CellValue::Float64(v) => serde_json::Value::from(*v),
            CellValue::Bool(v) => serde_json::Value::from(*v),
            CellValue::Str(s) => serde_json::Value::from(s.as_str()),
        }
    }

    /// Converts a JSON value into a cell. Integers beyond `i64::MAX` are kept as exact decimal
    /// strings, and nested objects/arrays as compact JSON text.
    pub fn from_json(v: serde_json::Value) -> Self {
        use serde_json::Value;
        match v {
            Value::Null => CellValue::Null,
            Value::Bool(b) => CellValue::Bool(b),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    CellValue::Int64(i)
                } else if n.is_u64() {
                    CellValue::Str(n.to_string())
                } else if let Some(f) = n.as_f64() {
                    CellValue::Float64(f)
                } else {
                    CellValue::Str(n.to_string())
                }
            }
            Value::String(s) => CellValue::Str(s),
            other => CellValue::Str(other.to_string()),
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

/// A range of addresses, such as `10.0.0.0/8` or `2001:db8::/32`. An IPv4 range has no IPv6
/// address in it, and the other way around.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IpRange {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl IpRange {
    /// Parses `<address>/<prefix length>`, or a single address. Bits after the prefix are ignored.
    pub fn parse(s: &str) -> Option<Self> {
        let (ip, len) = match s.split_once('/') {
            Some((ip, len)) => (ip, Some(len.parse::<u32>().ok()?)),
            None => (s, None),
        };
        Some(match ip.parse().ok()? {
            IpAddr::V4(ip) => {
                let host_bits = 32u32.checked_sub(len.unwrap_or(32))?;
                let mask = u32::MAX.checked_shl(host_bits).unwrap_or(0);
                let net = u32::from(ip) & mask;
                Self::V4 { net, mask }
            }
            IpAddr::V6(ip) => {
                let host_bits = 128u32.checked_sub(len.unwrap_or(128))?;
                let mask = u128::MAX.checked_shl(host_bits).unwrap_or(0);
                let net = u128::from(ip) & mask;
                Self::V6 { net, mask }
            }
        })
    }

    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { net, mask }, IpAddr::V4(ip)) => u32::from(ip) & mask == *net,
            (Self::V6 { net, mask }, IpAddr::V6(ip)) => u128::from(ip) & mask == *net,
            _ => false,
        }
    }

    /// False only if no address of a block with this zone map is in the range.
    pub fn may_match(&self, zone: &ZoneMap) -> bool {
        match (self, zone) {
            (Self::V4 { net, mask }, ZoneMap::Ipv4 { min, max, .. }) => {
                *min <= (net | !mask) && *max >= *net
            }
            (Self::V6 { .. }, ZoneMap::Ipv4 { has_v6, .. }) => *has_v6,
            _ => true,
        }
    }
}

/// Severity encoding for fixed envelope (`u8`). Case-insensitive; unrecognized names map to 0.
pub fn severity_to_u8(s: &str) -> u8 {
    const NAMES: [(&str, u8); 16] = [
        ("info", 3),
        ("error", 5),
        ("warn", 4),
        ("debug", 2),
        ("trace", 1),
        ("fatal", 6),
        ("warning", 4),
        ("critical", 6),
        ("err", 5),
        ("crit", 6),
        ("notice", 3),
        ("information", 3),
        ("informational", 3),
        ("alert", 6),
        ("emerg", 6),
        ("panic", 6),
    ];
    NAMES
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(s))
        .map_or(0, |&(_, code)| code)
}

/// Resolves a severity name used in a query. Returns `None` when the name can never match,
/// so a typo is not confused with rows whose severity is `unknown`.
pub fn severity_query_code(s: &str) -> Option<u8> {
    match severity_to_u8(s) {
        0 if s.eq_ignore_ascii_case("unknown") => Some(0),
        0 => None,
        code => Some(code),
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
