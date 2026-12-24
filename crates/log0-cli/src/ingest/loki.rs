// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! Loki push API (`/loki/api/v1/push`), in protobuf (Promtail, Alloy, Vector) and JSON.

use std::collections::HashSet;
use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use log0_core::fast_json::infer_severity;
use log0_core::types::severity_to_u8;
use log0_core::{CellValue, ParsedRow, free_name};
use rayon::prelude::*;
use serde::Deserialize;
use serde_json::{Map, Value};

use super::admission::{Body, Budget};
use super::{content_type_has, protobuf, submit};
use crate::gostring::{take_go_string, take_loose_string};
use crate::server::{AppState, HttpError, now_ns};

pub async fn push_handler(
    State(state): State<Arc<AppState>>,
    mut headers: HeaderMap,
    body: Body,
) -> Result<StatusCode, HttpError> {
    let is_json = content_type_has(&headers, "json")
        || (!content_type_has(&headers, "protobuf") && body.bytes.starts_with(b"{"));
    if !is_json {
        // Implied by the protocol: most clients do not declare it.
        headers.insert(
            header::CONTENT_ENCODING,
            header::HeaderValue::from_static("snappy"),
        );
    }
    submit(&state, &headers, body, move |decoded, budget| {
        let streams = if is_json {
            budget.spend_json(decoded)?;
            parse_json(decoded)?
        } else {
            parse_protobuf(decoded, budget)?
        };
        let rows: Vec<Vec<_>> = streams
            .into_par_iter()
            .map(|stream| {
                let rows = stream_rows(stream).map(|row| budget.accept(row));
                rows.collect::<Result<_, _>>()
            })
            .collect::<Result<_, _>>()?;
        Ok(rows.into_iter().flatten().collect())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

type Labels = Vec<(String, String)>;

struct Stream {
    labels: Labels,
    entries: Vec<Entry>,
}

struct Entry {
    ts_ns: i64,
    line: String,
    metadata: Labels,
}

fn parse_json(body: &[u8]) -> Result<Vec<Stream>, String> {
    #[derive(Deserialize)]
    struct JsonPush {
        streams: Vec<JsonStream>,
    }
    #[derive(Deserialize)]
    struct JsonStream {
        stream: Map<String, Value>,
        values: Vec<JsonEntry>,
    }
    /// `[ts, line]` or `[ts, line, {structured metadata}]`.
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum JsonEntry {
        WithMetadata(String, String, Map<String, Value>),
        Plain(String, String),
    }
    let labels = |map: Map<String, Value>| -> Labels {
        map.into_iter()
            .map(|(k, v)| match v {
                Value::String(s) => (k, s),
                other => (k, other.to_string()),
            })
            .collect()
    };
    let push: JsonPush =
        serde_json::from_slice(body).map_err(|e| format!("invalid Loki JSON: {e}"))?;
    let entry = |entry| {
        let (ts, line, metadata) = match entry {
            JsonEntry::WithMetadata(ts, line, meta) => (ts, line, labels(meta)),
            JsonEntry::Plain(ts, line) => (ts, line, Vec::new()),
        };
        Entry {
            ts_ns: ts.parse().unwrap_or_else(|_| now_ns()),
            line,
            metadata,
        }
    };
    Ok(push
        .streams
        .into_iter()
        .map(|s| Stream {
            labels: labels(s.stream),
            entries: s.values.into_iter().map(entry).collect(),
        })
        .collect())
}

fn parse_protobuf(body: &[u8], budget: &Budget) -> Result<Vec<Stream>, String> {
    let mut streams = Vec::new();
    protobuf::read_message(body, |field, value| {
        if field == 1 {
            let mut stream = Stream {
                labels: Vec::new(),
                entries: Vec::new(),
            };
            protobuf::read_message(value.bytes(), |field, value| {
                match field {
                    1 => stream.labels = parse_label_set(&value.string())?,
                    2 => stream.entries.push(parse_entry(value.bytes(), budget)?),
                    _ => {}
                }
                Ok(())
            })?;
            budget.spend(size_of::<Stream>())?;
            streams.push(stream);
        }
        Ok(())
    })?;
    Ok(streams)
}

fn parse_entry(message: &[u8], budget: &Budget) -> Result<Entry, String> {
    budget.spend(size_of::<Entry>())?;
    let mut entry = Entry {
        ts_ns: now_ns(),
        line: String::new(),
        metadata: Vec::new(),
    };
    protobuf::read_message(message, |field, value| {
        match field {
            1 => {
                let (mut seconds, mut nanos) = (0, 0);
                protobuf::read_message(value.bytes(), |field, value| {
                    match field {
                        1 => seconds = value.int() as i64,
                        2 => nanos = value.int() as i64,
                        _ => {}
                    }
                    Ok(())
                })?;
                entry.ts_ns = seconds.saturating_mul(1_000_000_000).saturating_add(nanos);
            }
            2 => entry.line = value.string(),
            3 => {
                let mut pair = (String::new(), String::new());
                protobuf::read_message(value.bytes(), |field, value| {
                    match field {
                        1 => pair.0 = value.string(),
                        2 => pair.1 = value.string(),
                        _ => {}
                    }
                    Ok(())
                })?;
                budget.spend(size_of::<(String, String)>())?;
                entry.metadata.push(pair);
            }
            _ => {}
        }
        Ok(())
    })?;
    Ok(entry)
}

/// Parses `{app="web", env="prod"}`.
fn parse_label_set(s: &str) -> Result<Labels, String> {
    let invalid = || format!("invalid label set: {s}");
    let mut rest = s.trim().strip_prefix('{').ok_or_else(invalid)?;
    let mut labels = Vec::new();
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == ',');
        if rest == "}" {
            return Ok(labels);
        }
        let (name, after) = rest.split_once('=').ok_or_else(invalid)?;
        let (value, after) = take_go_string(after)?;
        labels.push((name.trim().to_string(), value));
        rest = after;
    }
}

/// Labels that name the source of a log, the most specific first.
const SOURCE_LABELS: [&str; 5] = ["service", "service_name", "job", "app", "container"];
const LEVEL_FIELDS: [&str; 4] = ["level", "severity", "detected_level", "lvl"];

fn stream_rows(stream: Stream) -> impl Iterator<Item = ParsedRow> {
    let mut labels = stream.labels;
    let find = |name: &str| labels.iter().position(|(k, _)| k == name);
    let source = SOURCE_LABELS.into_iter().find_map(find);
    let name = match (source, find("stream")) {
        (Some(i), _) => labels[i].1.clone(),
        // Elsewhere this label usually holds "stdout" or "stderr".
        (None, Some(i)) => labels.remove(i).1,
        (None, None) => "loki".to_string(),
    };
    stream
        .entries
        .into_iter()
        .map(move |entry| entry_row(&name, &labels, entry))
}

fn entry_row(stream: &str, labels: &Labels, entry: Entry) -> ParsedRow {
    let mut fields: Vec<(String, CellValue)> = labels
        .iter()
        .cloned()
        .chain(entry.metadata)
        .map(|(k, v)| (k, CellValue::Str(v)))
        .collect();
    // `msg` is the line.
    if let Some(i) = fields.iter().position(|(k, _)| k == "msg") {
        fields[i].0 = free_name("msg", "_field", |n| fields.iter().any(|(k, _)| k == n));
    }

    // What `| json` and `| logfmt` extract at query time in Loki is extracted here, so that
    // filters on it run on columns.
    let mut extracted = extract_fields(&entry.line);
    let given: HashSet<&str> = fields.iter().map(|(k, _)| k.as_str()).collect();
    for i in 0..extracted.len() {
        let name = extracted[i].0.as_str();
        if matches!(name, "msg" | "ts" | "stream" | "severity") || given.contains(name) {
            let taken = |n: &str| given.contains(n) || extracted.iter().any(|(k, _)| k == n);
            extracted[i].0 = free_name(name, "_extracted", taken);
        }
    }
    fields.extend(extracted);

    let level = LEVEL_FIELDS.into_iter().find_map(|name| {
        let extracted = format!("{name}_extracted");
        fields.iter().enumerate().find_map(|(i, (k, v))| match v {
            CellValue::Str(s) if k == name || *k == extracted => {
                Some((i, severity_to_u8(s))).filter(|&(_, code)| code != 0)
            }
            _ => None,
        })
    });
    let severity = match level {
        Some((i, code)) => {
            if fields[i].0 == "severity" {
                fields.remove(i);
            }
            code
        }
        None => infer_severity(&entry.line),
    };
    fields.push(("msg".into(), CellValue::Str(entry.line)));
    ParsedRow {
        ts_ns: entry.ts_ns,
        stream: stream.to_string(),
        severity,
        fields,
    }
}

/// Limits on the fields extracted from one line, and on the length of their names: those of
/// nested objects repeat the names around them.
const MAX_EXTRACTED: usize = 1024;
const MAX_EXTRACTED_NAMES: usize = 64 * 1024;

/// Fields of a JSON or logfmt line, named as Loki does. None for a line with too many: it is
/// data rather than a log, and still searchable as text.
fn extract_fields(line: &str) -> Vec<(String, CellValue)> {
    let mut fields = Vec::new();
    if line.trim_start().starts_with('{') {
        if let Ok(Value::Object(map)) = serde_json::from_str(line) {
            let mut names = MAX_EXTRACTED_NAMES;
            if flatten("", map, &mut fields, &mut names).is_none() {
                fields.clear();
            }
        }
    } else {
        fields = parse_logfmt(line).unwrap_or_default();
    }
    fields
}

fn label_name(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn flatten(
    prefix: &str,
    map: Map<String, Value>,
    out: &mut Vec<(String, CellValue)>,
    names_left: &mut usize,
) -> Option<()> {
    for (k, v) in map {
        *names_left = names_left.checked_sub(prefix.len() + k.len())?;
        if out.len() == MAX_EXTRACTED {
            return None;
        }
        let name = format!("{prefix}{}", label_name(&k));
        match v {
            Value::Object(inner) => flatten(&format!("{name}_"), inner, out, names_left)?,
            // Loki skips these too. They are still in the line.
            Value::Array(_) | Value::Null => {}
            v => out.push((name, CellValue::from_json(v))),
        }
    }
    Some(())
}

/// Parses `level=info msg="request done" ms=12`. `None` if any part of the line is not a pair,
/// as in a sentence that merely contains one.
fn parse_logfmt(line: &str) -> Option<Vec<(String, CellValue)>> {
    let mut fields = Vec::new();
    let mut rest = line.trim();
    while !rest.is_empty() {
        let (key, after) = rest.split_once('=')?;
        if key.is_empty() || key.contains(|c: char| c.is_whitespace() || c == '"') {
            return None;
        }
        let value;
        (value, rest) = if after.starts_with('"') {
            let (text, after) = take_loose_string(after).ok()?;
            (CellValue::Str(text), after)
        } else {
            let end = after.find(char::is_whitespace).unwrap_or(after.len());
            (typed(&after[..end]), &after[end..])
        };
        if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
            return None;
        }
        rest = rest.trim_start();
        if fields.len() == MAX_EXTRACTED {
            return None;
        }
        fields.push((label_name(key), value));
    }
    Some(fields)
}

/// Numbers that print back exactly as they were written are stored as numbers.
fn typed(s: &str) -> CellValue {
    match s.parse::<i64>() {
        Ok(v) if v.to_string() == s => CellValue::Int64(v),
        _ => match s.parse::<f64>() {
            Ok(v) if v.is_finite() && v.to_string() == s => CellValue::Float64(v),
            _ => CellValue::Str(s.to_string()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::protobuf::encode;
    use super::*;

    fn row(json: Value) -> ParsedRow {
        let streams = parse_json(json.to_string().as_bytes()).unwrap();
        streams.into_iter().flat_map(stream_rows).next().unwrap()
    }

    fn text(row: &ParsedRow, name: &str) -> Option<String> {
        let mut found = row.fields.iter().filter(|(k, _)| k == name);
        let value = found.next().map(|(_, v)| v.to_lossless_string());
        assert!(found.next().is_none(), "duplicate {name}");
        value
    }

    #[test]
    fn protobuf_and_json_agree() {
        let pair = |k: &str, v: &str| {
            encode::message(
                3,
                &[
                    encode::bytes(1, k.as_bytes()),
                    encode::bytes(2, v.as_bytes()),
                ],
            )
        };
        let timestamp = [encode::int(1, 1_767_225_600), encode::int(2, 5)];
        let entry = [
            encode::message(1, &timestamp),
            encode::bytes(2, b"boom"),
            pair("trace_id", "t1"),
            pair("detected_level", "error"),
        ];
        let stream = [
            encode::bytes(1, br#"{job="web", q="a\"b"}"#),
            encode::message(2, &entry),
            encode::int(3, 99),
        ];
        let from_protobuf = parse_protobuf(&encode::message(1, &stream), &Budget::new()).unwrap();
        let from_protobuf = from_protobuf
            .into_iter()
            .flat_map(stream_rows)
            .next()
            .unwrap();
        let from_json = row(serde_json::json!({ "streams": [{
            "stream": { "job": "web", "q": "a\"b" },
            "values": [["1767225600000000005", "boom", { "trace_id": "t1", "detected_level": "error" }]],
        }]}));
        for row in [&from_protobuf, &from_json] {
            assert_eq!(row.ts_ns, 1_767_225_600_000_000_005);
            assert_eq!((row.stream.as_str(), row.severity), ("web", 5));
            assert_eq!(text(row, "q").unwrap(), "a\"b");
            assert_eq!(text(row, "trace_id").unwrap(), "t1");
            assert_eq!(text(row, "msg").unwrap(), "boom");
        }
        assert!(parse_protobuf(b"\x0a\xff", &Budget::new()).is_err());
    }

    #[test]
    fn envelope_from_labels_and_line() {
        let push = |labels: Value, line: &str| {
            row(serde_json::json!({ "streams": [{ "stream": labels, "values": [["1", line]] }] }))
        };
        let row = push(
            serde_json::json!({ "app": "a", "stream": "stdout" }),
            "WARN x",
        );
        assert_eq!((row.stream.as_str(), row.severity), ("a", 4));
        assert_eq!(text(&row, "stream").unwrap(), "stdout");
        let row = push(
            serde_json::json!({ "stream": "edge", "severity": "err" }),
            "x",
        );
        assert_eq!((row.stream.as_str(), row.severity), ("edge", 5));
        assert_eq!((text(&row, "stream"), text(&row, "severity")), (None, None));

        let line =
            r#"{"level":"error","msg":"m","http":{"status":500},"app":"b","l":[1],"a-b":1.5}"#;
        let row = push(serde_json::json!({ "app": "a" }), line);
        assert_eq!(row.severity, 5);
        for (name, value) in [
            ("msg", line),
            ("msg_extracted", "m"),
            ("http_status", "500"),
            ("app", "a"),
            ("app_extracted", "b"),
            ("a_b", "1.5"),
        ] {
            assert_eq!(text(&row, name).as_deref(), Some(value), "{name}");
        }
    }

    #[test]
    fn logfmt_lines() {
        let parse = |line| parse_logfmt(line).unwrap();
        let s = |v: &str| CellValue::Str(v.into());
        assert_eq!(
            parse(r#"ts=2026-01-01 msg="a \"b\" c" n=5 f=0.25 zero=007 e= x.y=z"#),
            [
                ("ts".into(), s("2026-01-01")),
                ("msg".into(), s("a \"b\" c")),
                ("n".into(), CellValue::Int64(5)),
                ("f".into(), CellValue::Float64(0.25)),
                ("zero".into(), s("007")),
                ("e".into(), s("")),
                ("x_y".into(), s("z")),
            ]
        );
        for not_logfmt in ["took a=5", "a=5 done", r#"a="x"y"#, "=5", r#"a="x"#] {
            assert_eq!(parse_logfmt(not_logfmt), None, "{not_logfmt}");
        }
    }

    #[test]
    fn deeply_nested_names_are_not_extracted() {
        let push = |line: String| {
            row(serde_json::json!({ "streams": [{ "stream": {}, "values": [["1", line]] }] }))
        };
        let inner: Map<_, _> = (0..100).map(|i| (format!("k{i}"), 1.into())).collect();
        let nested = |name: String| serde_json::json!({ name: inner.clone() }).to_string();
        assert_eq!(push(nested("a".into())).fields.len(), 101);
        // Each of the 100 names would repeat the long one.
        let line = nested("a".repeat(10_000));
        let row = push(line.clone());
        assert_eq!(row.fields, [("msg".to_string(), CellValue::Str(line))]);
        let logfmt = |n: usize| (0..n).map(|i| format!("k{i}=1 ")).collect::<String>();
        assert_eq!(push(logfmt(1024)).fields.len(), 1025);
        assert_eq!(push(logfmt(1025)).fields.len(), 1);
    }
}
