// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::segment::SegmentError;
use crate::time::{epoch_f64_to_ns, epoch_to_ns, parse_clf_ns, parse_rfc3339_ns};
use crate::types::{CellValue, parse_canonical_ip, severity_to_u8};

#[derive(Clone, Debug, PartialEq)]
pub struct ParsedRow {
    pub ts_ns: i64,
    pub stream: String,
    pub severity: u8,
    pub fields: Vec<(String, CellValue)>,
}

/// Largest row accepted, by `ParsedRow::mem_bytes`. Its text must fit in one column chunk, also
/// once escaped. Longer lines are binary data or a missing line break rather than logs.
pub const MAX_ROW_BYTES: usize = 16 * 1024 * 1024;

impl ParsedRow {
    /// Memory taken by the row, roughly.
    pub fn mem_bytes(&self) -> usize {
        let field = |(name, value): &(String, CellValue)| name.len() + value.text_len();
        size_of::<Self>()
            + self.stream.len()
            + self.fields.capacity() * size_of::<(String, CellValue)>()
            + self.fields.iter().map(field).sum::<usize>()
    }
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
    // A truncated or malformed JSON line is kept as plain text instead of aborting the batch.
    if trimmed.starts_with('{')
        && let Ok(row) = parse_ndjson_line_fast(trimmed)
    {
        return Ok(row);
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
    let ts_ns = parse_clf_ns(&rest[lb + 1..rb]).unwrap_or_else(now_ns);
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
        ts_ns,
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
    ParsedRow {
        ts_ns,
        stream: "plain".to_string(),
        severity: infer_severity(line),
        fields: vec![("msg".to_string(), CellValue::Str(line.to_string()))],
    }
}

/// Guesses the severity of a line that does not state it in a known field.
pub fn infer_severity(line: &str) -> u8 {
    let upper = line.to_ascii_uppercase();
    if upper.contains("FATAL") || upper.contains("CRIT") {
        severity_to_u8("fatal")
    } else if upper.contains("ERROR") || upper.contains("ERR ") {
        severity_to_u8("error")
    } else if upper.contains("WARN") {
        severity_to_u8("warn")
    } else if upper.contains("DEBUG") {
        severity_to_u8("debug")
    } else {
        severity_to_u8("info")
    }
}

/// Reads a timestamp cell: RFC3339 text, or a numeric epoch in s/ms/us/ns.
pub fn cell_to_ts_ns(cell: &CellValue) -> Option<i64> {
    match cell {
        CellValue::Str(s) => {
            parse_rfc3339_ns(s).or_else(|| s.trim().parse::<i64>().ok().map(epoch_to_ns))
        }
        CellValue::Int64(n) => Some(epoch_to_ns(*n)),
        CellValue::Float64(f) => epoch_f64_to_ns(*f),
        _ => None,
    }
}

/// 1980-01-01T00:00:00Z.
const MIN_ALIAS_TS_NS: i64 = 315_532_800_000_000_000;

/// Fills the envelope from the field names used by common shippers when the canonical `ts` or
/// `severity` keys are absent. Rows without any usable timestamp get the ingestion time.
fn finish_row(
    ts_ns: Option<i64>,
    stream: String,
    severity: Option<u8>,
    mut fields: Vec<(String, CellValue)>,
) -> ParsedRow {
    let ts_ns = ts_ns.unwrap_or_else(|| {
        for alias in ["@timestamp", "_timestamp", "timestamp", "time"] {
            if let Some(i) = fields.iter().position(|(k, _)| k == alias)
                && let Some(ns) = cell_to_ts_ns(&fields[i].1)
                // A small number under a generic key is a duration, not an epoch.
                && ns >= MIN_ALIAS_TS_NS
            {
                fields.remove(i);
                return ns;
            }
        }
        now_ns()
    });
    let severity = severity.unwrap_or_else(|| {
        fields
            .iter()
            .find_map(|(k, v)| match v {
                CellValue::Str(s) if k == "level" => Some(severity_to_u8(s)),
                _ => None,
            })
            .unwrap_or(0)
    });
    ParsedRow {
        ts_ns,
        stream,
        severity,
        fields,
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

    let mut ts_ns: Option<i64> = None;
    let mut stream = String::new();
    let mut severity: Option<u8> = None;
    let mut fields: Vec<(String, CellValue)> = Vec::with_capacity((s.len() / 12).min(16));

    if i < b.len() && b[i] == b'}' {
        return Some(finish_row(ts_ns, stream, severity, fields));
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
                    "ts" => {
                        let cell = CellValue::Str(val_str.to_string());
                        ts_ns = cell_to_ts_ns(&cell);
                        if ts_ns.is_none() {
                            // Not a time, but still data.
                            fields.push((key.to_string(), cell));
                        }
                    }
                    "stream" => stream = val_str.to_string(),
                    "severity" => severity = Some(severity_to_u8(val_str)),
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
                    if key == "ts" {
                        ts_ns = epoch_f64_to_ns(f);
                    } else {
                        fields.push((key.to_string(), CellValue::Float64(f)));
                    }
                } else if let Ok(v) = num_str.parse::<i64>() {
                    if key == "ts" {
                        ts_ns = Some(epoch_to_ns(v));
                    } else {
                        fields.push((key.to_string(), CellValue::Int64(v)));
                    }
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
                return Some(finish_row(ts_ns, stream, severity, fields));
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

    let mut ts_ns: Option<i64> = None;
    let mut stream = String::new();
    let mut severity: Option<u8> = None;
    let mut fields = Vec::with_capacity(obj.len());

    for (k, v) in obj {
        match k.as_str() {
            "stream" if v.is_string() => stream = v.as_str().unwrap_or_default().to_string(),
            "severity" if v.is_string() => {
                severity = Some(severity_to_u8(v.as_str().unwrap_or_default()));
            }
            "ts" => {
                let cell = CellValue::from_json(v);
                ts_ns = cell_to_ts_ns(&cell);
                if ts_ns.is_none() {
                    fields.push((k, cell));
                }
            }
            _ => fields.push((k, CellValue::from_json(v))),
        }
    }

    Ok(finish_row(ts_ns, stream, severity, fields))
}
