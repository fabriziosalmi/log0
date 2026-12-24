// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! The part of the Elasticsearch API that Filebeat, Logstash, Vector, Fluent Bit, and others need
//! to ship logs.

use std::sync::Arc;
use std::time::Instant;

use axum::Json;
use axum::extract::{Path as AxumPath, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use log0_core::fast_json::{infer_severity, parse_log_line_auto};
use log0_core::{CellValue, LINE_FIELDS};
use rayon::prelude::*;
use serde_json::{Value, json};

use super::admission::{Body, Budget};
use super::submit_with;
use crate::server::{AppState, HttpError};

/// Clients refuse to talk to servers that do not send this header.
const PRODUCT: [(&str, &str); 1] = [("x-elastic-product", "Elasticsearch")];

pub async fn info_handler() -> impl IntoResponse {
    let info = json!({
        "name": "log0",
        "cluster_name": "log0",
        "version": {
            // Clients check that the server is at least as recent as they are.
            "number": "8.99.0",
            "build_flavor": "default",
            "minimum_wire_compatibility_version": "7.17.0",
            "minimum_index_compatibility_version": "7.0.0",
        },
        "tagline": "You Know, for Search",
    });
    (PRODUCT, Json(info))
}

pub async fn license_handler() -> impl IntoResponse {
    let license = json!({ "license": { "uid": "log0", "type": "basic", "status": "active" } });
    (PRODUCT, Json(license))
}

pub async fn bulk_handler(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> Result<impl IntoResponse, HttpError> {
    bulk(&state, String::new(), &headers, body).await
}

pub async fn index_bulk_handler(
    state: State<Arc<AppState>>,
    AxumPath(index): AxumPath<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<impl IntoResponse, HttpError> {
    bulk(&state, index, &headers, body).await
}

async fn bulk(
    state: &AppState,
    index: String,
    headers: &HeaderMap,
    body: Body,
) -> Result<impl IntoResponse + use<>, HttpError> {
    let start = Instant::now();
    let (count, items) = submit_with(state, headers, body, move |decoded, budget| {
        let text = String::from_utf8_lossy(decoded);
        let ops = parse_bulk(&text, &index, budget)?;
        let docs: Vec<_> = ops.iter().filter_map(|op| Some((op, op.doc?))).collect();
        let rows: Result<Vec<_>, String> = docs
            .into_par_iter()
            .map(|(op, line)| {
                let mut row =
                    parse_log_line_auto(budget.check_line(line)?).map_err(|e| e.to_string())?;
                if row.stream.is_empty() {
                    row.stream.clone_from(&op.index);
                }
                if row.severity == 0 {
                    // Shippers of plain files send the line as is, without a level.
                    let line = row.fields.iter().find_map(|(k, v)| match v {
                        CellValue::Str(s) if LINE_FIELDS.contains(&k.as_str()) => Some(s),
                        _ => None,
                    });
                    row.severity = line.map_or(0, |line| infer_severity(line));
                }
                budget.accept(row)
            })
            .collect();
        Ok((
            rows?,
            ops.iter().map(BulkOp::response).collect::<Vec<Value>>(),
        ))
    })
    .await?;
    let errors = items
        .iter()
        .flat_map(|item| item.as_object())
        .any(|item| item.values().any(|op| op.get("error").is_some()));
    let response = json!({
        "took": start.elapsed().as_millis() as u64,
        "errors": errors,
        "ingested": count,
        "items": items,
    });
    Ok((PRODUCT, Json(response)))
}

/// One operation of a bulk request.
#[derive(Debug, PartialEq)]
struct BulkOp<'a> {
    action: &'static str,
    index: String,
    id: Option<String>,
    /// The document to store. `None` for actions that log0 cannot perform.
    doc: Option<&'a str>,
}

impl BulkOp<'_> {
    /// The entry of this operation in the response. Clients match entries to documents by
    /// position, and retry or drop each document according to its status.
    fn response(&self) -> Value {
        let mut body = json!({ "_index": self.index, "_id": self.id });
        let (status, result) = match (self.doc, self.action) {
            (Some(_), _) => (201, "created"),
            (None, "delete") => (404, "not_found"),
            (None, _) => (400, "error"),
        };
        body["status"] = status.into();
        if status == 400 {
            body["error"] = json!({
                "type": "illegal_argument_exception",
                "reason": "missing document, or an update, which log0 does not support",
            });
        } else {
            body["result"] = result.into();
            body["_version"] = 1.into();
        }
        json!({ self.action: body })
    }
}

/// Splits a bulk body into operations. Lines without an action are accepted as documents.
fn parse_bulk<'a>(
    text: &'a str,
    default_index: &str,
    budget: &Budget,
) -> Result<Vec<BulkOp<'a>>, String> {
    // Of an operation, and of its entry in the response.
    const OP_BYTES: usize = 512;
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let mut ops = Vec::new();
    while let Some(line) = lines.next() {
        let op = match parse_action(line) {
            Some((action, meta)) => {
                let text = |key: &str| Some(meta.get(key)?.as_str()?.to_string());
                let body = if action == "delete" {
                    None
                } else {
                    lines.next()
                };
                BulkOp {
                    action,
                    index: text("_index").unwrap_or_else(|| default_index.to_string()),
                    id: text("_id"),
                    doc: body.filter(|_| action != "update"),
                }
            }
            None => BulkOp {
                action: "index",
                index: default_index.to_string(),
                id: None,
                doc: Some(line),
            },
        };
        budget.spend(OP_BYTES + op.index.len())?;
        ops.push(op);
    }
    Ok(ops)
}

/// Parses an action line such as `{"index": {"_index": "logs"}}`.
fn parse_action(line: &str) -> Option<(&'static str, Value)> {
    // Cheap test first, as a document without an action can be large.
    let key = line.strip_prefix('{')?.trim_start().strip_prefix('"')?;
    let action = ["index", "create", "update", "delete"]
        .into_iter()
        .find(|a| {
            key.strip_prefix(a)
                .is_some_and(|rest| rest.starts_with('"'))
        })?;
    let mut parsed: Value = serde_json::from_str(line).ok()?;
    let obj = parsed.as_object_mut().filter(|o| o.len() == 1)?;
    let meta = obj.remove(action)?;
    meta.is_object().then_some((action, meta))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bulk_operations_and_their_responses() {
        let body = r#"{"index":{}}
{"msg":"a"}
{ "create" : { "_index" : "x", "_id": "7" } }
{"index":{"looks":"like an action"}}

{"delete":{"_index":"x","_id":"1"}}
{"update":{"_index":"x","_id":"1"}}
{"doc":{"a":1}}
{"index":"a document"}
{"index":{},"msg":"a document too"}
plain text
{"create":{"_index":"y"}}"#;
        let ops = parse_bulk(body, "dflt", &Budget::new()).unwrap();
        let docs: Vec<_> = ops
            .iter()
            .map(|o| (o.action, o.index.as_str(), o.doc))
            .collect();
        assert_eq!(
            docs,
            [
                ("index", "dflt", Some(r#"{"msg":"a"}"#)),
                (
                    "create",
                    "x",
                    Some(r#"{"index":{"looks":"like an action"}}"#)
                ),
                ("delete", "x", None),
                ("update", "x", None),
                ("index", "dflt", Some(r#"{"index":"a document"}"#)),
                (
                    "index",
                    "dflt",
                    Some(r#"{"index":{},"msg":"a document too"}"#)
                ),
                ("index", "dflt", Some("plain text")),
                // Cut short: reported as failed.
                ("create", "y", None),
            ]
        );
        let status: Vec<_> = ops
            .iter()
            .map(|op| op.response()[op.action]["status"].as_u64().unwrap())
            .collect();
        assert_eq!(status, [201, 201, 404, 400, 201, 201, 201, 400]);
        assert_eq!(ops[1].response()["create"]["_id"], "7");
    }
}
