// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! HTTP ingestion endpoints. Each protocol turns a request body into rows, and `submit` stores
//! them.

mod admission;
mod elastic;
mod loki;
mod otlp;
mod protobuf;

use std::io::Read;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::{get, post};
use axum::{Json, Router};
use flate2::read::{MultiGzDecoder, ZlibDecoder};
use log0_core::fast_json::{infer_severity, parse_log_line_auto, parse_ndjson_line_fast};
use log0_core::types::severity_to_u8;
use log0_core::{CellValue, LINE_FIELDS, ParsedRow, free_name};
use rayon::prelude::*;
use serde_json::Value;
use serde_json::value::RawValue;

pub use admission::{Admission, MAX_BODY_BYTES};
use admission::{Body, Budget};

use crate::engine::Batch;
use crate::server::{AppState, HttpError};

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/insert/ndjson", post(insert_ndjson_handler))
        .route("/api/{org}/{stream}/_json", post(openobserve_json_handler))
        .route(
            "/api/{org}/{stream}/_multi",
            post(openobserve_multi_handler),
        )
        .route("/", get(elastic::info_handler))
        .route("/_license", get(elastic::license_handler))
        .route(
            "/_bulk",
            post(elastic::bulk_handler).put(elastic::bulk_handler),
        )
        .route(
            "/{index}/_bulk",
            post(elastic::index_bulk_handler).put(elastic::index_bulk_handler),
        )
        .route("/api/{org}/_bulk", post(elastic::bulk_handler))
        .route("/v1/logs", post(otlp::logs_handler))
        .route("/api/{org}/v1/logs", post(otlp::logs_handler))
        .route("/loki/api/v1/push", post(loki::push_handler))
}

/// Limit on the decompressed size of a request body, against decompression bombs.
const MAX_DECOMPRESSED_HTTP_BYTES: u64 = 128 * 1024 * 1024;

fn content_type_has(headers: &HeaderMap, what: &str) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains(what))
}

/// Transparently decompresses `Content-Encoding` HTTP request bodies
/// with a strict decompressed size cap (`MAX_DECOMPRESSED_HTTP_BYTES`).
pub fn decode_http_body(headers: &HeaderMap, body: Bytes) -> Result<Bytes, HttpError> {
    let bad = |e: String| (StatusCode::BAD_REQUEST, e);
    let read = |name: &str, reader: &mut dyn Read| {
        let mut out = Vec::with_capacity(body.len().saturating_mul(2).min(4 * 1024 * 1024));
        reader
            .take(MAX_DECOMPRESSED_HTTP_BYTES + 1)
            .read_to_end(&mut out)
            .map_err(|e| bad(format!("invalid {name} body: {e}")))?;
        check_decompressed_len(out.len())?;
        Ok(out.into())
    };
    let encoding = headers
        .get(header::CONTENT_ENCODING)
        .map(|v| v.to_str().unwrap_or("?").trim().to_ascii_lowercase());
    match encoding.as_deref() {
        None | Some("" | "identity") => Ok(body),
        Some("gzip") => read("gzip", &mut MultiGzDecoder::new(body.as_ref())),
        Some("deflate") => read("deflate", &mut ZlibDecoder::new(body.as_ref())),
        Some("zstd") => {
            let mut decoder = zstd::stream::read::Decoder::new(body.as_ref())
                .map_err(|e| bad(format!("invalid zstd body: {e}")))?;
            read("zstd", &mut decoder)
        }
        Some("snappy") => decode_snappy(&body).map(Bytes::from),
        Some(other) => Err((
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            format!("unsupported Content-Encoding: {other}"),
        )),
    }
}

/// Decompresses the raw Snappy block format used by Loki and Prometheus clients.
fn decode_snappy(body: &[u8]) -> Result<Vec<u8>, HttpError> {
    let bad = |e: snap::Error| (StatusCode::BAD_REQUEST, format!("invalid snappy body: {e}"));
    check_decompressed_len(snap::raw::decompress_len(body).map_err(bad)?)?;
    snap::raw::Decoder::new().decompress_vec(body).map_err(bad)
}

fn check_decompressed_len(len: usize) -> Result<(), HttpError> {
    if len as u64 > MAX_DECOMPRESSED_HTTP_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("decompressed body exceeds {MAX_DECOMPRESSED_HTTP_BYTES} bytes"),
        ));
    }
    Ok(())
}

/// Parses a request body and stores its rows. On success they survive a crash.
pub async fn submit(
    state: &AppState,
    headers: &HeaderMap,
    body: Body,
    parse: impl FnOnce(&[u8], &Budget) -> Result<Vec<ParsedRow>, String> + Send + 'static,
) -> Result<usize, HttpError> {
    let parse = |body: &[u8], budget: &Budget| Ok((parse(body, budget)?, ()));
    submit_with(state, headers, body, parse)
        .await
        .map(|(rows, ())| rows)
}

/// Like `submit`, for a parser that also returns something the response needs.
pub async fn submit_with<T: Send + 'static>(
    state: &AppState,
    headers: &HeaderMap,
    body: Body,
    parse: impl FnOnce(&[u8], &Budget) -> Result<(Vec<ParsedRow>, T), String> + Send + 'static,
) -> Result<(usize, T), HttpError> {
    let working = state.admission.work().await;
    let headers = headers.clone();
    // The permits go along, as the work goes on even if the client gives up.
    let (bytes, mut batch, extra, working) = tokio::task::spawn_blocking(move || {
        let decoded = decode_http_body(&headers, body.bytes.clone())?;
        let budget = Budget::new();
        let (rows, extra) = parse(&decoded, &budget).map_err(|e| {
            let status = match budget.is_exceeded() {
                true => StatusCode::PAYLOAD_TOO_LARGE,
                false => StatusCode::BAD_REQUEST,
            };
            (status, e)
        })?;
        Ok::<_, HttpError>((decoded.len(), Batch::new(rows), extra, working))
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))??;
    batch.permit = Some(state.admission.rows(batch.mem_bytes()).await);
    drop(working);
    let rows = batch.len();
    // Shippers retry on 503.
    state
        .ingest
        .store(batch)
        .await
        .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
    state.metrics.count_ingested(rows, bytes);
    Ok((rows, extra))
}

async fn insert_ndjson_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> Result<(StatusCode, String), HttpError> {
    let count = submit(&state, &headers, body, move |decoded, budget| {
        String::from_utf8_lossy(decoded)
            .par_lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(|line| {
                let row = parse_log_line_auto(budget.check_line(line)?);
                budget.accept(row.map_err(|e| e.to_string())?)
            })
            .collect()
    })
    .await?;

    Ok((StatusCode::OK, format!("{{\"ingested\":{count}}}\n")))
}

/// OpenObserve-compatible JSON array ingestion (`POST /api/{org}/{stream}/_json`).
async fn openobserve_json_handler(
    State(state): State<Arc<AppState>>,
    AxumPath((org, stream)): AxumPath<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> Result<(StatusCode, Json<Value>), HttpError> {
    let default_stream = format!("{org}/{stream}");
    let count = submit(&state, &headers, body, move |decoded, budget| {
        let text = String::from_utf8_lossy(decoded);
        let text = text.trim();
        if text.starts_with('{') {
            return Ok(vec![openobserve_row(text, &default_stream, &org, budget)?]);
        }
        budget.spend_json(decoded)?;
        let items: Vec<&RawValue> = serde_json::from_str(text)
            .map_err(|e| format!("OpenObserve _json expects a JSON array or object: {e}"))?;
        items
            .into_par_iter()
            .map(|item| openobserve_row(item.get(), &default_stream, &org, budget))
            .collect()
    })
    .await?;

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "code": 200,
            "status": [{
                "name": stream,
                "successful": count,
                "failed": 0
            }]
        })),
    ))
}

/// OpenObserve-compatible NDJSON ingestion (`POST /api/{org}/{stream}/_multi`).
async fn openobserve_multi_handler(
    State(state): State<Arc<AppState>>,
    AxumPath((org, stream)): AxumPath<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> Result<(StatusCode, Json<Value>), HttpError> {
    let default_stream = format!("{org}/{stream}");
    let count = submit(&state, &headers, body, move |decoded, budget| {
        String::from_utf8_lossy(decoded)
            .par_lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(|line| openobserve_row(line, &default_stream, &org, budget))
            .collect()
    })
    .await?;

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "code": 200,
            "status": [{
                "name": stream,
                "successful": count,
                "failed": 0
            }]
        })),
    ))
}

/// Shippers of plain files send the line as is, without a level.
fn infer_missing_severity(row: &mut ParsedRow) {
    if row.severity == 0 {
        let line = LINE_FIELDS.iter().find_map(|name| {
            row.fields.iter().find_map(|(k, v)| match v {
                CellValue::Str(s) if k == name => Some(s),
                _ => None,
            })
        });
        row.severity = line.map_or(0, |line| infer_severity(line));
    }
}

fn openobserve_row(
    json: &str,
    stream: &str,
    org: &str,
    budget: &Budget,
) -> Result<ParsedRow, String> {
    let mut row = parse_ndjson_line_fast(budget.check_line(json)?)
        .map_err(|e| format!("invalid OpenObserve entry, expected a JSON object: {e}"))?;
    // The path decides the stream and the organization. Fields with these names are data.
    if !row.stream.is_empty() {
        let own = CellValue::Str(std::mem::take(&mut row.stream));
        row.fields.push(("stream".into(), own));
    }
    row.stream = stream.to_string();
    let has = |row: &ParsedRow, name: &str| row.fields.iter().any(|(k, _)| k == name);
    if has(&row, "org") {
        let free = free_name("org", "_field", |n| has(&row, n));
        for (k, _) in row.fields.iter_mut().filter(|(k, _)| k == "org") {
            k.clone_from(&free);
        }
    }
    row.fields.push(("org".into(), CellValue::Str(org.into())));
    infer_missing_severity(&mut row);
    if row.severity == 0 {
        row.severity = severity_to_u8("info");
    }
    if !has(&row, "msg") {
        let line = ["message", "log"].into_iter().find(|name| has(&row, name));
        for (k, _) in row
            .fields
            .iter_mut()
            .filter(|(k, _)| Some(k.as_str()) == line)
        {
            *k = "msg".into();
        }
    }
    budget.accept(row)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn decode_http_body_rejects_gzip_decompression_bomb() {
        // Compress 130 MiB of zeros into a tiny ~130 KiB gzip bomb (< 32 MiB wire limit).
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let zeros = vec![0u8; 1024 * 1024];
        for _ in 0..130 {
            enc.write_all(&zeros).unwrap();
        }
        let gz = enc.finish().unwrap();
        assert!(gz.len() < 1024 * 1024, "bomb should be tiny on wire");

        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_ENCODING, "gzip".parse().unwrap());
        let err = decode_http_body(&headers, Bytes::from(gz)).unwrap_err();
        assert_eq!(err.0, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn content_encodings() {
        let decode = |encoding: &str, body: Vec<u8>| {
            let mut headers = HeaderMap::new();
            headers.insert(header::CONTENT_ENCODING, encoding.parse().unwrap());
            decode_http_body(&headers, Bytes::from(body))
        };
        let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        zlib.write_all(b"hello").unwrap();
        let snappy = snap::raw::Encoder::new().compress_vec(b"hello").unwrap();
        assert_eq!(decode("deflate", zlib.finish().unwrap()).unwrap(), "hello");
        assert_eq!(decode("snappy", snappy).unwrap(), "hello");
        assert_eq!(decode("identity", b"hello".into()).unwrap(), "hello");
        // Storing a body that cannot be decoded would fill the database with garbage.
        assert_eq!(decode("br", b"x".into()).unwrap_err().0, 415);
        // Claims 4 GiB.
        let bomb = vec![0xff, 0xff, 0xff, 0xff, 0x0f, 0];
        assert_eq!(decode("snappy", bomb).unwrap_err().0, 413);
    }

    #[test]
    fn openobserve_path_scoping() {
        let spoofed = serde_json::json!({
            "org": "evil-tenant",
            "stream": "evil/stream",
            "severity": "error",
            "log": "hello"
        });
        let row =
            openobserve_row(&spoofed.to_string(), "prod/waf", "prod", &Budget::new()).unwrap();
        assert_eq!(row.stream, "prod/waf");
        assert!(
            row.fields
                .iter()
                .filter(|(k, _)| k == "org")
                .all(|(_, v)| v.to_lossless_string() == "prod")
        );
    }

    #[test]
    fn openobserve_keeps_every_field() {
        let row = |json: &str| openobserve_row(json, "o/s", "o", &Budget::new()).unwrap();
        let get = |row: &ParsedRow, name: &str| {
            let mut found = row.fields.iter().filter(|(k, _)| k == name);
            let value = found.next().map(|(_, v)| v.to_lossless_string());
            assert!(found.next().is_none(), "duplicate {name}");
            value.unwrap_or_default()
        };
        let r = row(
            r#"{"timestamp":"2026-01-01T00:00:00Z","level":30,"stream":"x","log":"a","message":"an ERROR","org":"evil","org_field":1}"#,
        );
        assert_eq!((r.ts_ns, r.severity), (1_767_225_600_000_000_000, 5));
        for (name, value) in [
            ("level", "30"),
            ("stream", "x"),
            ("log", "a"),
            ("msg", "an ERROR"),
            ("org", "o"),
            ("org_field", "1"),
            ("org_field_field", "evil"),
        ] {
            assert_eq!(get(&r, name), value, "{name}");
        }
        let r = row(r#"{"severity":"verbose","log":"x"}"#);
        assert_eq!((r.severity, get(&r, "severity")), (3, "verbose".into()));
        assert_eq!(get(&r, "msg"), "x");
    }

    #[test]
    fn severity_of_shipped_lines() {
        let severity = |json: &str| {
            let mut row = parse_log_line_auto(json).unwrap();
            infer_missing_severity(&mut row);
            row.severity
        };
        // Filebeat: `log` is an object, here with a misleading path.
        let path = r#""log":{"file":{"path":"/var/log/error.log"}}"#;
        assert_eq!(severity(&format!(r#"{{{path},"message":"all good"}}"#)), 3);
        assert_eq!(severity(&format!(r#"{{{path}}}"#)), 3);
        assert_eq!(severity(r#"{"log":{"level":"warn"},"message":"x"}"#), 4);
        assert_eq!(severity(r#"{"log.level":"ERROR","message":"x"}"#), 5);
        assert_eq!(
            severity(r#"{"severity":"?","level":"debug","message":"x"}"#),
            2
        );
        assert_eq!(
            severity(r#"{"log":"{\"level\":\"info\",\"errors\":0}"}"#),
            3
        );
        assert_eq!(severity(r#"{"n":1}"#), 0);
    }
}
