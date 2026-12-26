// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;
use serde_json::value::RawValue;

use crate::exec::LINE_FIELDS;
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
/// 2. Matches Nginx/Apache/Caddy Common/Combined Log Format -> structured fields (`client_ip`, `user`, `method`, `uri`, `status`, `bytes_sent`, `referer`, `user_agent`, `msg`).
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

/// Splits `"text" rest`. A backslash escapes the character after it, and is kept.
fn take_quoted(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start().strip_prefix('"')?;
    let mut escaped = false;
    let end = s.bytes().position(|b| {
        let end = b == b'"' && !escaped;
        escaped = b == b'\\' && !escaped;
        end
    })?;
    Some((&s[..end], &s[end + 1..]))
}

fn split_word(s: &str) -> (&str, &str) {
    let s = s.trim_start();
    s.split_at(s.find(char::is_whitespace).unwrap_or(s.len()))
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
    let (req_line, after_req) = take_quoted(after_ts)?;
    // Scanners send anything, or nothing: such a request still has a status.
    let mut req_parts = req_line.split_whitespace();
    let request = req_parts.next().zip(req_parts.next());

    let (status, after_status) = split_word(after_req);
    let status: i64 = status.parse().ok()?;
    let (bytes_str, after_bytes) = split_word(after_status);
    let bytes_sent: i64 = bytes_str.parse().unwrap_or(0);

    let severity = if status >= 500 {
        severity_to_u8("error")
    } else if status >= 400 {
        severity_to_u8("warn")
    } else {
        severity_to_u8("info")
    };

    let text = |name: &str, value: &str| (name.to_string(), CellValue::Str(value.to_string()));
    let mut fields = Vec::with_capacity(9);
    fields.push(text("client_ip", ip_str));
    if let Some((method, uri)) = request {
        fields.push(text("method", method));
        fields.push(text("uri", uri));
    }
    fields.push(("status".to_string(), CellValue::Int64(status)));
    fields.push(("bytes_sent".to_string(), CellValue::Int64(bytes_sent)));
    let user = rest[..lb].split_whitespace().nth(1);
    let referer = take_quoted(after_bytes);
    let user_agent = referer.and_then(|(_, rest)| take_quoted(rest));
    for (name, value) in [
        ("user", user),
        ("referer", referer.map(|(value, _)| value)),
        ("user_agent", user_agent.map(|(value, _)| value)),
    ] {
        if let Some(value) = value.filter(|v| !matches!(*v, "" | "-")) {
            fields.push(text(name, value));
        }
    }
    fields.push(text("msg", line));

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

fn known_severity(s: &str) -> Option<u8> {
    Some(severity_to_u8(s)).filter(|&code| code != 0)
}

/// Whether `s` says nothing that the envelope cannot hold.
fn is_severity(s: &str) -> bool {
    s.is_empty() || s.eq_ignore_ascii_case("unknown") || known_severity(s).is_some()
}

/// Fields that state the severity of a row under another name.
const LEVEL_FIELDS: [&str; 3] = ["level", "lvl", "log.level"];

/// Guesses the severity of a line that does not state it in a known field.
pub fn infer_severity(line: &str) -> u8 {
    // The level of a JSON line is not in words such as those of `{"level":"info","errors":0}`.
    if line.trim_start().starts_with('{')
        && let Ok(Value::Object(map)) = serde_json::from_str(line)
    {
        let text = |name: &str| map.get(name).and_then(Value::as_str);
        let level = ["severity"].iter().chain(&LEVEL_FIELDS);
        let level = level.filter_map(|k| text(k)).map(severity_to_u8);
        return level
            .into_iter()
            .find(|&code| code != 0)
            .unwrap_or_else(|| {
                let line = LINE_FIELDS.iter().find_map(|k| text(k));
                infer_severity_of_text(line.unwrap_or_default())
            });
    }
    infer_severity_of_text(line)
}

fn infer_severity_of_text(line: &str) -> u8 {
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
        let level = LEVEL_FIELDS.iter().find_map(|name| {
            let is_level = |(k, v): &(String, CellValue)| match v {
                CellValue::Str(s) if k == name => known_severity(s),
                _ => None,
            };
            fields.iter().find_map(is_level)
        });
        level.unwrap_or(0)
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
                    "severity" if is_severity(val_str) => severity = known_severity(val_str),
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
                // Rust accepts more than JSON: `01` and `1.` are not numbers there.
                let (int, rest) =
                    num_str.split_at(num_str.find(['.', 'e', 'E', '+']).unwrap_or(num_str.len()));
                let dot = rest.strip_prefix('.');
                if !is_json_integer(int)
                    || dot.is_some_and(|d| !d.starts_with(|c: char| c.is_ascii_digit()))
                {
                    return None;
                }
                if is_float {
                    let f: f64 = num_str.parse().ok()?;
                    if key == "ts" && epoch_f64_to_ns(f).is_some() {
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
                    // Rounding it could make two identifiers equal.
                    fields.push((key.to_string(), CellValue::Str(num_str.to_string())));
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

fn is_json_integer(s: &str) -> bool {
    let digits = s.strip_prefix('-').unwrap_or(s);
    let no_leading_zero = digits == "0" || !digits.starts_with('0');
    no_leading_zero && !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Reads a value without rounding integers of any size, also inside objects and arrays.
fn cell_from_raw(raw: &RawValue) -> Result<CellValue, SegmentError> {
    let text = raw.get();
    Ok(match text.as_bytes().first() {
        Some(b'{' | b'[') => CellValue::Str(compact_json(text)?),
        _ if is_json_integer(text) && text.parse::<i64>().is_err() => CellValue::Str(text.into()),
        _ => CellValue::from_json(serde_json::from_str(text)?),
    })
}

/// Valid JSON without white space, and with strings in their shortest form, so that text can be
/// searched as it was before some client escaped it.
fn compact_json(text: &str) -> Result<String, SegmentError> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(quote) = rest.find('"') {
        out.extend(rest[..quote].split_ascii_whitespace());
        let mut end = quote + 1;
        while rest.as_bytes()[end] != b'"' {
            end += if rest.as_bytes()[end] == b'\\' { 2 } else { 1 };
        }
        let literal: String = serde_json::from_str(&rest[quote..=end])?;
        out.push_str(&serde_json::to_string(&literal)?);
        rest = &rest[end + 1..];
    }
    out.extend(rest.split_ascii_whitespace());
    Ok(out)
}

fn parse_fallback_serde(trimmed: &str) -> Result<ParsedRow, SegmentError> {
    let obj: BTreeMap<String, &RawValue> = serde_json::from_str(trimmed)?;
    let mut ts_ns: Option<i64> = None;
    let mut stream = String::new();
    let mut severity: Option<u8> = None;
    let mut fields = Vec::with_capacity(obj.len());

    for (k, raw) in obj {
        let cell = cell_from_raw(raw)?;
        match (k.as_str(), &cell) {
            ("stream", CellValue::Str(s)) if raw.get().starts_with('"') => {
                stream.clone_from(s);
                continue;
            }
            ("severity", CellValue::Str(s)) if is_severity(s) => {
                severity = known_severity(s);
                continue;
            }
            ("ts", cell) if cell_to_ts_ns(cell).is_some() => {
                ts_ns = cell_to_ts_ns(cell);
                continue;
            }
            // Elastic Common Schema.
            ("log", _) if raw.get().starts_with('{') && severity.is_none() => {
                let log: Value = serde_json::from_str(raw.get())?;
                let level = log.get("level").and_then(Value::as_str);
                severity = level.and_then(known_severity);
            }
            _ => {}
        }
        fields.push((k, cell));
    }

    Ok(finish_row(ts_ns, stream, severity, fields))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(line: &str, name: &str) -> Option<CellValue> {
        let row = parse_ndjson_line_fast(line).unwrap();
        let mut found = row.fields.into_iter().filter(|(k, _)| k == name);
        found.next().map(|(_, v)| v)
    }

    /// Both parsers must agree. An escape anywhere selects the general one.
    fn both(value: &str, name: &str) -> Option<CellValue> {
        let fast = field(&format!(r#"{{"{name}":{value}}}"#), name);
        let general = field(&format!(r#"{{"{name}":{value},"e":"\n"}}"#), name);
        assert_eq!(fast, general, "{value}");
        fast
    }

    #[test]
    fn access_logs() {
        let parse = |tail: &str| {
            let line = format!("2001:db8::7 - {tail}");
            let row = parse_log_line_auto(&line).unwrap();
            assert_eq!(row.stream, "access/clf", "{line}");
            assert_eq!(row.ts_ns, 1_760_097_336_000_000_000, "{line}");
            let fields = row.fields.into_iter().filter(|(k, _)| k != "msg");
            let fields = fields.map(|(k, v)| format!("{k}={}", v.to_lossless_string()));
            fields.collect::<Vec<_>>().join("|")
        };
        const T: &str = "[10/Oct/2025:13:55:36 +0200]";
        for (tail, fields) in [
            (
                format!(r#"frank {T} "GET /a HTTP/1.1" 200 23 "http://r/" "Mozilla (X)" "x""#),
                "method=GET|uri=/a|status=200|bytes_sent=23|user=frank|referer=http://r/|user_agent=Mozilla (X)",
            ),
            (
                format!(r#"- {T} "GET /a HTTP/1.1" 304 -"#),
                "method=GET|uri=/a|status=304|bytes_sent=0",
            ),
            (
                format!(r#"- {T} "-" 408 0 "-" "-""#),
                "status=408|bytes_sent=0",
            ),
            (format!(r#"- {T} "" 400 0"#), "status=400|bytes_sent=0"),
            (
                format!(r#"- {T} "\x16\x03\x01" 400 150 "-" "zgrab""#),
                "status=400|bytes_sent=150|user_agent=zgrab",
            ),
            (
                format!(r#"- {T} "GET /q\"x\\ HTTP/1.1" 404 1 "-" "a \"b\" c\\""#),
                r#"method=GET|uri=/q\"x\\|status=404|bytes_sent=1|user_agent=a \"b\" c\\"#,
            ),
        ] {
            assert_eq!(parse(&tail), format!("client_ip=2001:db8::7|{fields}"));
        }
        for other in [
            r#"10.0.0.1 - - [x] "GET / HTTP/1.1"#,
            r#"10.0.0.1 - - [x] "GET /" abc"#,
        ] {
            assert_eq!(parse_log_line_auto(other).unwrap().stream, "plain");
        }
    }

    #[test]
    fn values_are_not_rounded_or_dropped() {
        let str = |s: &str| Some(CellValue::Str(s.into()));
        for n in [
            "18446744073709551616",
            "-9223372036854775809",
            "123456789012345678901234",
        ] {
            assert_eq!(both(n, "id"), str(n));
        }
        assert_eq!(
            both("-9223372036854775808", "id"),
            Some(CellValue::Int64(i64::MIN))
        );
        assert_eq!(both("1e3", "id"), Some(CellValue::Float64(1000.0)));
        assert_eq!(both("1e300", "ts"), Some(CellValue::Float64(1e300)));
        assert_eq!(both("\"soon\"", "ts"), str("soon"));
        assert_eq!(both("\"verbose\"", "severity"), str("verbose"));
        for known in ["\"warn\"", "\"unknown\"", "\"\""] {
            assert_eq!(both(known, "severity"), None);
        }
        for bad in ["01", "-", "1.", "00000000000000000000001"] {
            assert!(
                parse_ndjson_line_fast(&format!(r#"{{"n":{bad}}}"#)).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn nested_json_is_compact_and_exact() {
        let nested =
            r#"{ "b" : [1 , 2.50, {"id": 123456789012345678901}], "a\u00e8\/\"\\" : "x  y\n" }"#;
        let expected = r#"{"b":[1,2.50,{"id":123456789012345678901}],"aè/\"\\":"x  y\n"}"#;
        assert_eq!(
            field(&format!(r#"{{"o":{nested}}}"#), "o"),
            Some(CellValue::Str(expected.into()))
        );
        let parse = |s: &str| serde_json::from_str::<Value>(s).unwrap();
        assert_eq!(parse(nested), parse(expected));
    }
}
