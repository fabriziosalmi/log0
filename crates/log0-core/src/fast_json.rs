// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::segment::SegmentError;
use crate::time::parse_rfc3339_ns;
use crate::types::{CellValue, parse_canonical_ip, severity_to_u8};

pub struct ParsedRow {
    pub ts_ns: i64,
    pub stream: String,
    pub severity: u8,
    pub fields: Vec<(String, CellValue)>,
}

#[inline]
fn skip_ws(b: &[u8], i: &mut usize) {
    while *i < b.len() && matches!(b[*i], b' ' | b'\t' | b'\r' | b'\n') {
        *i += 1;
    }
}

/// Scans an unescaped JSON string starting at the opening `"`.
/// Returns `None` if an escape (`\`) is encountered (triggering clean `serde_json` fallback).
#[inline]
fn scan_simple_str<'a>(s: &'a str, b: &[u8], i: &mut usize) -> Option<&'a str> {
    if *i >= b.len() || b[*i] != b'"' {
        return None;
    }
    *i += 1;
    let start = *i;
    while *i < b.len() {
        let c = b[*i];
        if c == b'"' {
            let slice = &s[start..*i];
            *i += 1;
            return Some(slice);
        }
        if c == b'\\' {
            return None;
        }
        *i += 1;
    }
    None
}

/// Auto-detecting log line parser:
/// 1. Starts with `{` -> fast zero-`BTreeMap` NDJSON parser (with `serde_json` fallback).
/// 2. Matches Nginx/Apache/Caddy Common/Combined Log Format -> structured fields (`client_ip`, `method`, `uri`, `status`, `bytes_sent`, `msg`).
/// 3. Anything else (plain text / syslog) -> lossless `msg` with optional RFC3339 prefix and inferred severity.
pub fn parse_log_line_auto(line: &str) -> Result<ParsedRow, SegmentError> {
    let trimmed = line.trim();
    if trimmed.starts_with('{') {
        return parse_ndjson_line_fast(trimmed);
    }
    if let Some(row) = try_parse_clf(trimmed) {
        return Ok(row);
    }
    Ok(parse_plain_text(trimmed))
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

/// Parses Nginx/Apache Combined/Common Log Format:
/// `<ip> <ident> <user> [<ts>] "<method> <uri> <proto>" <status> <bytes>[ "<ref>" "<ua>"]`
fn try_parse_clf(line: &str) -> Option<ParsedRow> {
    let (ip_str, rest) = line.split_once(' ')?;
    // Validate leading token is a real IP so arbitrary sentences aren't misparsed as CLF
    parse_canonical_ip(ip_str)?;

    let lb = rest.find('[')?;
    let rb = rest[lb + 1..].find(']')? + lb + 1;
    let after_ts = rest[rb + 1..].trim_start();
    let after_q1 = after_ts.strip_prefix('"')?;
    let q2 = after_q1.find('"')?;
    let req_line = &after_q1[..q2];
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts.next()?;
    let uri = req_parts.next()?;

    let after_req = after_q1[q2 + 1..].trim_start();
    let mut tail = after_req.split_whitespace();
    let status: i64 = tail.next()?.parse().ok()?;
    let bytes_str = tail.next().unwrap_or("0");
    let bytes_sent: i64 = bytes_str.parse().unwrap_or(0);

    let severity = if status >= 500 {
        severity_to_u8("error")
    } else if status >= 400 {
        severity_to_u8("warn")
    } else {
        severity_to_u8("info")
    };

    let fields = vec![
        ("client_ip".to_string(), CellValue::Str(ip_str.to_string())),
        ("method".to_string(), CellValue::Str(method.to_string())),
        ("uri".to_string(), CellValue::Str(uri.to_string())),
        ("status".to_string(), CellValue::Int64(status)),
        ("bytes_sent".to_string(), CellValue::Int64(bytes_sent)),
        ("msg".to_string(), CellValue::Str(line.to_string())),
    ];

    Some(ParsedRow {
        ts_ns: now_ns(),
        stream: "access/clf".to_string(),
        severity,
        fields,
    })
}

fn parse_plain_text(line: &str) -> ParsedRow {
    let mut ts_ns = now_ns();
    if let Some(first_tok) = line.split_whitespace().next()
        && let Some(parsed) = parse_rfc3339_ns(first_tok)
    {
        ts_ns = parsed;
    }
    let upper = line.to_ascii_uppercase();
    let severity = if upper.contains("FATAL") || upper.contains("CRIT") {
        severity_to_u8("fatal")
    } else if upper.contains("ERROR") || upper.contains("ERR ") {
        severity_to_u8("error")
    } else if upper.contains("WARN") {
        severity_to_u8("warn")
    } else if upper.contains("DEBUG") {
        severity_to_u8("debug")
    } else {
        severity_to_u8("info")
    };

    ParsedRow {
        ts_ns,
        stream: "plain".to_string(),
        severity,
        fields: vec![("msg".to_string(), CellValue::Str(line.to_string()))],
    }
}

/// Fast zero-`BTreeMap` parser for flat NDJSON log lines (handles >99.5% of log rows
/// directly on `&[u8]` slices). Falls back cleanly to `serde_json::from_str` on escaped
/// strings (e.g. multi-line stack traces with `\n`) or nested JSON objects/arrays.
pub fn parse_ndjson_line_fast(line: &str) -> Result<ParsedRow, SegmentError> {
    if let Some(row) = try_parse_flat(line) {
        return Ok(row);
    }
    parse_fallback_serde(line)
}

fn try_parse_flat(s: &str) -> Option<ParsedRow> {
    let b = s.as_bytes();
    let mut i = 0usize;
    skip_ws(b, &mut i);
    if i >= b.len() || b[i] != b'{' {
        return None;
    }
    i += 1;
    skip_ws(b, &mut i);

    let mut ts_ns: i64 = 0;
    let mut stream = String::new();
    let mut severity: u8 = 0;
    let mut fields: Vec<(String, CellValue)> = Vec::with_capacity(16);

    if i < b.len() && b[i] == b'}' {
        return Some(ParsedRow {
            ts_ns,
            stream,
            severity,
            fields,
        });
    }

    loop {
        skip_ws(b, &mut i);
        let key = scan_simple_str(s, b, &mut i)?;
        skip_ws(b, &mut i);
        if i >= b.len() || b[i] != b':' {
            return None;
        }
        i += 1;
        skip_ws(b, &mut i);
        if i >= b.len() {
            return None;
        }

        let first = b[i];
        match first {
            b'"' => {
                let val_str = scan_simple_str(s, b, &mut i)?;
                match key {
                    "ts" => ts_ns = parse_rfc3339_ns(val_str).unwrap_or(0),
                    "stream" => stream.push_str(val_str),
                    "severity" => severity = severity_to_u8(val_str),
                    _ => fields.push((key.to_string(), CellValue::Str(val_str.to_string()))),
                }
            }
            b't' => {
                if i + 4 <= b.len() && &b[i..i + 4] == b"true" {
                    i += 4;
                    fields.push((key.to_string(), CellValue::Bool(true)));
                } else {
                    return None;
                }
            }
            b'f' => {
                if i + 5 <= b.len() && &b[i..i + 5] == b"false" {
                    i += 5;
                    fields.push((key.to_string(), CellValue::Bool(false)));
                } else {
                    return None;
                }
            }
            b'n' => {
                if i + 4 <= b.len() && &b[i..i + 4] == b"null" {
                    i += 4;
                    fields.push((key.to_string(), CellValue::Null));
                } else {
                    return None;
                }
            }
            b'-' | b'0'..=b'9' => {
                let start = i;
                let mut is_float = false;
                if b[i] == b'-' {
                    i += 1;
                }
                while i < b.len() {
                    match b[i] {
                        b'0'..=b'9' => i += 1,
                        b'.' | b'e' | b'E' | b'+' | b'-' => {
                            is_float = true;
                            i += 1;
                        }
                        _ => break,
                    }
                }
                let num_str = &s[start..i];
                if is_float {
                    let f: f64 = num_str.parse().ok()?;
                    fields.push((key.to_string(), CellValue::Float64(f)));
                } else if let Ok(v) = num_str.parse::<i64>() {
                    if key == "ts" {
                        ts_ns = v;
                    } else {
                        fields.push((key.to_string(), CellValue::Int64(v)));
                    }
                } else if let Ok(u) = num_str.parse::<u64>() {
                    fields.push((key.to_string(), CellValue::Int64(u as i64)));
                } else {
                    return None;
                }
            }
            // Nested object/array -> clean serde_json fallback
            _ => return None,
        }

        skip_ws(b, &mut i);
        if i >= b.len() {
            return None;
        }
        if b[i] == b',' {
            i += 1;
            continue;
        }
        if b[i] == b'}' {
            i += 1;
            skip_ws(b, &mut i);
            if i == b.len() {
                return Some(ParsedRow {
                    ts_ns,
                    stream,
                    severity,
                    fields,
                });
            }
            return None;
        }
        return None;
    }
}

fn parse_fallback_serde(trimmed: &str) -> Result<ParsedRow, SegmentError> {
    let val: Value = serde_json::from_str(trimmed)?;
    let obj = match val {
        Value::Object(m) => m,
        _ => return Err(SegmentError::Invalid("NDJSON row is not an object".into())),
    };

    let mut ts_ns: i64 = 0;
    let mut stream = String::new();
    let mut severity: u8 = 0;
    let mut fields = Vec::with_capacity(obj.len());

    for (k, v) in obj {
        match k.as_str() {
            "ts" => {
                if let Some(s) = v.as_str() {
                    ts_ns = parse_rfc3339_ns(s).unwrap_or(0);
                } else if let Some(n) = v.as_i64() {
                    ts_ns = n;
                }
            }
            "stream" => {
                if let Some(s) = v.as_str() {
                    stream = s.to_string();
                }
            }
            "severity" => {
                if let Some(s) = v.as_str() {
                    severity = severity_to_u8(s);
                }
            }
            _ => {
                let cell = match v {
                    Value::Null => CellValue::Null,
                    Value::Bool(b) => CellValue::Bool(b),
                    Value::Number(num) => {
                        if let Some(i) = num.as_i64() {
                            CellValue::Int64(i)
                        } else if let Some(u) = num.as_u64() {
                            CellValue::Int64(u as i64)
                        } else if let Some(f) = num.as_f64() {
                            CellValue::Float64(f)
                        } else {
                            CellValue::Str(num.to_string())
                        }
                    }
                    Value::String(s) => CellValue::Str(s),
                    other => CellValue::Str(other.to_string()),
                };
                fields.push((k, cell));
            }
        }
    }

    Ok(ParsedRow {
        ts_ns,
        stream,
        severity,
        fields,
    })
}
