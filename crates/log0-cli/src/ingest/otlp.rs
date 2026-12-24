// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! OTLP/HTTP logs receiver (`/v1/logs`), in protobuf (the default of every SDK) and JSON.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Response};
use base64::prelude::{BASE64_STANDARD, Engine as _};
use log0_core::fast_json::infer_severity;
use log0_core::types::severity_to_u8;
use log0_core::{CellValue, ParsedRow, free_name};
use serde_json::{Map, Value};

use super::admission::{Body, Budget};
use super::{content_type_has, protobuf, submit};
use crate::server::{AppState, HttpError, now_ns};

pub async fn logs_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, HttpError> {
    let is_protobuf = content_type_has(&headers, "protobuf");
    let parse = if is_protobuf {
        parse_protobuf
    } else {
        parse_json
    };
    submit(&state, &headers, body, parse).await?;
    // The response has the format of the request. An empty protobuf message has no bytes.
    Ok(if is_protobuf {
        [(header::CONTENT_TYPE, "application/x-protobuf")].into_response()
    } else {
        ([(header::CONTENT_TYPE, "application/json")], "{}").into_response()
    })
}

type Attributes = Vec<(String, Value)>;

/// Attributes shared by the records of a resource and scope.
#[derive(Clone, Default)]
struct Origin {
    attributes: Attributes,
}

#[derive(Default)]
struct Record {
    time_ns: i64,
    observed_ns: i64,
    severity_number: u64,
    severity_text: String,
    body: Value,
    attributes: Attributes,
    trace_id: String,
    span_id: String,
    event_name: String,
}

impl Record {
    fn into_row(self, origin: &Origin) -> ParsedRow {
        let msg = match self.body {
            Value::Null => String::new(),
            Value::String(s) => s,
            other => other.to_string(),
        };
        let severity = match (severity_to_u8(&self.severity_text), self.severity_number) {
            (0, n @ 1..=24) => ((n - 1) / 4 + 1) as u8,
            (0, _) => infer_severity(&msg),
            (code, _) => code,
        };
        let stream = origin
            .attributes
            .iter()
            .find(|(k, _)| k == "service.name")
            .and_then(|(_, v)| v.as_str())
            .unwrap_or("otlp")
            .to_string();
        let ids = [
            ("trace_id", self.trace_id),
            ("span_id", self.span_id),
            ("event_name", self.event_name),
        ];
        // For a repeated name the last value wins, so the record's own come last.
        let mut fields: Vec<_> = origin
            .attributes
            .iter()
            .cloned()
            .chain(self.attributes)
            .map(|(k, v)| (k, CellValue::from_json(v)))
            .collect();
        let own = ids.into_iter().filter(|(_, v)| !v.is_empty());
        for (name, value) in own.chain([("msg", msg)]) {
            // An attribute with the name of a part of the record is something else.
            if fields.iter().any(|(k, _)| k == name) {
                let free = free_name(name, "_field", |n| fields.iter().any(|(k, _)| k == n));
                for (k, _) in fields.iter_mut().filter(|(k, _)| k == name) {
                    k.clone_from(&free);
                }
            }
            fields.push((name.to_string(), CellValue::Str(value)));
        }
        ParsedRow {
            // Zero means unknown.
            ts_ns: [self.time_ns, self.observed_ns]
                .into_iter()
                .find(|&ns| ns > 0)
                .unwrap_or_else(now_ns),
            stream,
            severity,
            fields,
        }
    }
}

/// Adds the name of the instrumentation scope, often the logger, as an attribute.
fn scoped(resource: &Origin, name: &str, attributes: Attributes) -> Origin {
    let mut origin = resource.clone();
    if !name.is_empty() {
        origin
            .attributes
            .push(("scope_name".into(), name.to_string().into()));
    }
    origin.attributes.extend(attributes);
    origin
}

// --- JSON ---

fn items<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> + use<'a> {
    v.get(key).and_then(Value::as_array).into_iter().flatten()
}

fn string(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .into()
}

/// 64-bit integers are strings in OTLP JSON, but numbers are accepted too.
fn json_int(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| v.as_str()?.parse().ok())
}

fn json_attributes(v: &Value, key: &str) -> Attributes {
    items(v, key)
        .filter_map(|a| {
            let name = a.get("key")?.as_str()?.to_string();
            Some((name, a.get("value").map_or(Value::Null, json_any_value)))
        })
        .collect()
}

/// Turns an OTLP `AnyValue` into the plain JSON value it stands for.
fn json_any_value(v: &Value) -> Value {
    let Some((kind, inner)) = v.as_object().and_then(|m| m.iter().next()) else {
        return Value::Null;
    };
    match kind.as_str() {
        "intValue" => json_int(inner).map_or_else(|| inner.clone(), Value::from),
        "arrayValue" => items(inner, "values").map(json_any_value).collect(),
        "kvlistValue" => {
            let map: Map<_, _> = json_attributes(inner, "values").into_iter().collect();
            map.into()
        }
        _ => inner.clone(),
    }
}

fn parse_json(body: &[u8], budget: &Budget) -> Result<Vec<ParsedRow>, String> {
    budget.spend_json(body)?;
    let root: Value =
        serde_json::from_slice(body).map_err(|e| format!("invalid OTLP JSON: {e}"))?;
    let mut rows = Vec::new();
    for resource_logs in items(&root, "resourceLogs") {
        let resource = Origin {
            attributes: resource_logs
                .get("resource")
                .map_or_else(Vec::new, |r| json_attributes(r, "attributes")),
        };
        for scope_logs in items(resource_logs, "scopeLogs") {
            let origin = scope_logs.get("scope").map_or_else(
                || resource.clone(),
                |s| {
                    scoped(
                        &resource,
                        &string(s, "name"),
                        json_attributes(s, "attributes"),
                    )
                },
            );
            for r in items(scope_logs, "logRecords") {
                let int = |key: &str| r.get(key).and_then(json_int).unwrap_or(0);
                let record = Record {
                    time_ns: int("timeUnixNano"),
                    observed_ns: int("observedTimeUnixNano"),
                    severity_number: int("severityNumber") as u64,
                    severity_text: string(r, "severityText"),
                    body: r.get("body").map_or(Value::Null, json_any_value),
                    attributes: json_attributes(r, "attributes"),
                    trace_id: string(r, "traceId"),
                    span_id: string(r, "spanId"),
                    event_name: string(r, "eventName"),
                };
                rows.push(budget.accept(record.into_row(&origin))?);
            }
        }
    }
    Ok(rows)
}

// --- Protobuf ---

/// Nesting allowed in attribute values, against stack exhaustion. Protobuf's own limit is 100.
const MAX_DEPTH: usize = 64;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// JSON has no numbers for these three, and OTLP JSON uses the same names.
fn double(f: f64) -> Value {
    match f {
        f64::INFINITY => "Infinity".into(),
        f64::NEG_INFINITY => "-Infinity".into(),
        f if f.is_nan() => "NaN".into(),
        f => f.into(),
    }
}

fn proto_any_value(message: &[u8], depth: usize, budget: &Budget) -> Result<Value, String> {
    budget.spend(size_of::<Value>())?;
    if depth == MAX_DEPTH {
        return Err("OTLP value nested too deeply".into());
    }
    let mut out = Value::Null;
    protobuf::read_message(message, |field, value| {
        out = match field {
            1 => value.string().into(),
            2 => (value.int() != 0).into(),
            3 => (value.int() as i64).into(),
            4 => double(f64::from_bits(value.int())),
            5 => {
                let mut array = Vec::new();
                protobuf::read_message(value.bytes(), |_, value| {
                    array.push(proto_any_value(value.bytes(), depth + 1, budget)?);
                    Ok(())
                })?;
                array.into()
            }
            6 => {
                let mut map = Map::new();
                protobuf::read_message(value.bytes(), |_, value| {
                    let (k, v) = proto_key_value(value.bytes(), depth + 1, budget)?;
                    map.insert(k, v);
                    Ok(())
                })?;
                map.into()
            }
            7 => BASE64_STANDARD.encode(value.bytes()).into(),
            _ => return Ok(()),
        };
        Ok(())
    })?;
    Ok(out)
}

fn proto_key_value(
    message: &[u8],
    depth: usize,
    budget: &Budget,
) -> Result<(String, Value), String> {
    budget.spend(size_of::<(String, Value)>())?;
    let mut pair = (String::new(), Value::Null);
    protobuf::read_message(message, |field, value| {
        match field {
            1 => pair.0 = value.string(),
            2 => pair.1 = proto_any_value(value.bytes(), depth, budget)?,
            _ => {}
        }
        Ok(())
    })?;
    Ok(pair)
}

fn proto_record(message: &[u8], budget: &Budget) -> Result<Record, String> {
    budget.spend(size_of::<Record>())?;
    let mut record = Record::default();
    protobuf::read_message(message, |field, value| {
        match field {
            1 => record.time_ns = value.int() as i64,
            2 => record.severity_number = value.int(),
            3 => record.severity_text = value.string(),
            5 => record.body = proto_any_value(value.bytes(), 0, budget)?,
            6 => record
                .attributes
                .push(proto_key_value(value.bytes(), 0, budget)?),
            9 => record.trace_id = hex(value.bytes()),
            10 => record.span_id = hex(value.bytes()),
            11 => record.observed_ns = value.int() as i64,
            12 => record.event_name = value.string(),
            _ => {}
        }
        Ok(())
    })?;
    Ok(record)
}

fn parse_protobuf(body: &[u8], budget: &Budget) -> Result<Vec<ParsedRow>, String> {
    let mut rows = Vec::new();
    protobuf::read_message(body, |field, resource_logs| {
        if field != 1 {
            return Ok(());
        }
        let mut resource = Origin::default();
        // Fields can come in any order, and the records need the attributes.
        let mut scopes = Vec::new();
        protobuf::read_message(resource_logs.bytes(), |field, value| {
            match field {
                1 => protobuf::read_message(value.bytes(), |field, value| {
                    if field == 1 {
                        resource
                            .attributes
                            .push(proto_key_value(value.bytes(), 0, budget)?);
                    }
                    Ok(())
                })?,
                2 => {
                    budget.spend(size_of::<&[u8]>())?;
                    scopes.push(value.bytes());
                }
                _ => {}
            }
            Ok(())
        })?;
        for scope_logs in scopes {
            let mut origin = resource.clone();
            let mut records = Vec::new();
            protobuf::read_message(scope_logs, |field, value| {
                match field {
                    1 => {
                        let (mut name, mut attributes) = (String::new(), Vec::new());
                        protobuf::read_message(value.bytes(), |field, value| {
                            match field {
                                1 => name = value.string(),
                                3 => attributes.push(proto_key_value(value.bytes(), 0, budget)?),
                                _ => {}
                            }
                            Ok(())
                        })?;
                        origin = scoped(&resource, &name, attributes);
                    }
                    2 => records.push(proto_record(value.bytes(), budget)?),
                    _ => {}
                }
                Ok(())
            })?;
            for record in records {
                rows.push(budget.accept(record.into_row(&origin))?);
            }
        }
        Ok(())
    })
    .map_err(|e| format!("invalid OTLP protobuf: {e}"))?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::protobuf::encode::{bytes, fixed64, int, message};
    use super::*;

    fn attribute(field: u64, key: &str, value: Vec<u8>) -> Vec<u8> {
        message(field, &[bytes(1, key.as_bytes()), message(2, &[value])])
    }

    #[test]
    fn protobuf_and_json_agree() {
        let nested = message(
            6,
            &[attribute(1, "k", int(3, 7)), attribute(1, "l", int(2, 1))],
        );
        let array = message(
            5,
            &[message(1, &[bytes(1, b"x")]), message(1, &[int(3, 2)])],
        );
        let record = [
            fixed64(1, 1_767_225_600_000_000_001),
            int(2, 17),
            message(5, &[bytes(1, b"boom")]),
            attribute(6, "n", int(3, (-5i64) as u64)),
            attribute(6, "f", fixed64(4, 1.5f64.to_bits())),
            attribute(6, "map", nested),
            attribute(6, "list", array),
            attribute(6, "raw", bytes(7, b"\x01\x02")),
            attribute(6, "msg", bytes(1, b"other")),
            bytes(9, &[0xab; 16]),
            bytes(10, &[0x0c; 8]),
        ];
        let scope = [message(1, &[bytes(1, b"logger")]), message(2, &record)];
        // The resource after its records, which is valid.
        let body = message(
            1,
            &[
                message(2, &scope),
                message(1, &[attribute(1, "service.name", bytes(1, b"api"))]),
            ],
        );
        let json = serde_json::json!({ "resourceLogs": [{
            "resource": { "attributes": [
                { "key": "service.name", "value": { "stringValue": "api" } }
            ]},
            "scopeLogs": [{ "scope": { "name": "logger" }, "logRecords": [{
                "timeUnixNano": "1767225600000000001",
                "severityNumber": 17,
                "body": { "stringValue": "boom" },
                "attributes": [
                    { "key": "n", "value": { "intValue": "-5" } },
                    { "key": "f", "value": { "doubleValue": 1.5 } },
                    { "key": "map", "value": { "kvlistValue": { "values": [
                        { "key": "k", "value": { "intValue": 7 } },
                        { "key": "l", "value": { "boolValue": true } },
                    ]}}},
                    { "key": "list", "value": { "arrayValue": { "values": [
                        { "stringValue": "x" }, { "intValue": "2" },
                    ]}}},
                    { "key": "raw", "value": { "bytesValue": "AQI=" } },
                    { "key": "msg", "value": { "stringValue": "other" } },
                ],
                "traceId": "ab".repeat(16),
                "spanId": "0c".repeat(8),
            }]}],
        }]});
        let str = |s: &str| CellValue::Str(s.into());
        let expected = [
            ("service.name", str("api")),
            ("scope_name", str("logger")),
            ("n", CellValue::Int64(-5)),
            ("f", CellValue::Float64(1.5)),
            ("map", str(r#"{"k":7,"l":true}"#)),
            ("list", str(r#"["x",2]"#)),
            ("raw", str("AQI=")),
            ("msg_field", str("other")),
            ("trace_id", str(&"ab".repeat(16))),
            ("span_id", str(&"0c".repeat(8))),
            ("msg", str("boom")),
        ]
        .map(|(k, v)| (k.to_string(), v));
        for rows in [
            parse_protobuf(&body, &Budget::new()).unwrap(),
            parse_json(json.to_string().as_bytes(), &Budget::new()).unwrap(),
        ] {
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].ts_ns, 1_767_225_600_000_000_001);
            assert_eq!((rows[0].stream.as_str(), rows[0].severity), ("api", 5));
            assert_eq!(rows[0].fields, expected);
        }
    }

    #[test]
    fn severity_and_hostile_input() {
        let severity = |record: Value| {
            let body = serde_json::json!({
                "resourceLogs": [{ "scopeLogs": [{ "logRecords": [record] }] }]
            });
            parse_json(body.to_string().as_bytes(), &Budget::new()).unwrap()[0].severity
        };
        assert_eq!(severity(serde_json::json!({ "severityText": "WARN" })), 4);
        assert_eq!(severity(serde_json::json!({ "severityNumber": 1 })), 1);
        assert_eq!(severity(serde_json::json!({})), 3);

        let mut value = bytes(1, b"x");
        for _ in 0..10_000 {
            value = message(5, &[message(1, &[value])]);
        }
        let record = message(2, &[message(5, &[value])]);
        let body = message(1, &[message(2, &[record])]);
        assert!(
            parse_protobuf(&body, &Budget::new())
                .unwrap_err()
                .contains("deeply")
        );
    }

    /// Attributes shared by many records, and messages of two bytes, make small bodies large.
    #[test]
    fn amplification_is_limited() {
        let shared = attribute(1, "k", bytes(1, &[b'x'; 10_000]));
        let scope = message(2, &vec![message(2, &[]); 10_000]);
        let body = message(1, &[message(1, &[shared]), scope]);
        assert!(body.len() < 40_000);
        let budget = Budget::of(10 << 20);
        assert!(parse_protobuf(&body, &budget).is_err() && budget.is_exceeded());
        let budget = Budget::of(200 << 20);
        assert_eq!(parse_protobuf(&body, &budget).unwrap().len(), 10_000);

        let budget = Budget::of(1 << 20);
        let empty_values = message(
            6,
            &[message(2, &[message(5, &vec![message(1, &[]); 100_000])])],
        );
        let body = message(1, &[message(2, &[message(2, &[empty_values])])]);
        assert!(parse_protobuf(&body, &budget).is_err() && budget.is_exceeded());
    }
}
