// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! HTTP ingestion endpoints. Each protocol turns a request body into rows, and `submit` stores
//! them.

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
use log0_core::fast_json::{cell_to_ts_ns, parse_log_line_auto};
use log0_core::types::severity_to_u8;
use log0_core::{CellValue, ParsedRow};
use rayon::prelude::*;
use serde_json::Value;

use crate::engine::Batch;
use crate::server::{AppState, HttpError, now_ns};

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
pub fn decode_http_body(headers: &HeaderMap, body: Bytes) -> Result<Vec<u8>, HttpError> {
    let bad = |e: String| (StatusCode::BAD_REQUEST, e);
    let read = |name: &str, reader: &mut dyn Read| {
        let mut out = Vec::with_capacity(body.len().saturating_mul(2).min(4 * 1024 * 1024));
        reader
            .take(MAX_DECOMPRESSED_HTTP_BYTES + 1)
            .read_to_end(&mut out)
            .map_err(|e| bad(format!("invalid {name} body: {e}")))?;
        check_decompressed_len(out.len())?;
        Ok(out)
    };
    let encoding = headers
        .get(header::CONTENT_ENCODING)
        .map(|v| v.to_str().unwrap_or("?").trim().to_ascii_lowercase());
    match encoding.as_deref() {
        None | Some("" | "identity") => Ok(body.to_vec()),
        Some("gzip") => read("gzip", &mut MultiGzDecoder::new(body.as_ref())),
        Some("deflate") => read("deflate", &mut ZlibDecoder::new(body.as_ref())),
        Some("zstd") => {
            let mut decoder = zstd::stream::read::Decoder::new(body.as_ref())
                .map_err(|e| bad(format!("invalid zstd body: {e}")))?;
            read("zstd", &mut decoder)
        }
        Some("snappy") => decode_snappy(&body),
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
    body: Bytes,
    parse: impl FnOnce(&[u8]) -> Result<Vec<ParsedRow>, String> + Send + 'static,
) -> Result<usize, HttpError> {
    let parse = |body: &[u8]| Ok((parse(body)?, ()));
    submit_with(state, headers, body, parse)
        .await
        .map(|(rows, ())| rows)
}

/// Like `submit`, for a parser that also returns something the response needs.
pub async fn submit_with<T: Send + 'static>(
    state: &AppState,
    headers: &HeaderMap,
    body: Bytes,
    parse: impl FnOnce(&[u8]) -> Result<(Vec<ParsedRow>, T), String> + Send + 'static,
) -> Result<(usize, T), HttpError> {
    let _permit = state.ingest.reserve(body.len()).await;
    let headers = headers.clone();
    let (bytes, batch, extra) = tokio::task::spawn_blocking(move || {
        let decoded = decode_http_body(&headers, body)?;
        let (rows, extra) = parse(&decoded).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        Ok::<_, HttpError>((decoded.len(), Batch::new(rows), extra))
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))??;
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
    body: Bytes,
) -> Result<(StatusCode, String), HttpError> {
    let count = submit(&state, &headers, body, move |decoded| {
        let text = String::from_utf8_lossy(decoded);
        let lines: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        lines
            .par_iter()
            .map(|line| parse_log_line_auto(line).map_err(|e| e.to_string()))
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
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), HttpError> {
    let default_stream = format!("{org}/{stream}");
    let count = submit(&state, &headers, body, move |decoded| {
        let parsed: Value = serde_json::from_slice(decoded)
            .map_err(|e| format!("invalid OpenObserve _json payload: {e}"))?;
        let items = match parsed {
            Value::Array(arr) => arr,
            Value::Object(_) => vec![parsed],
            _ => return Err("OpenObserve _json expects a JSON array or object".into()),
        };
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            out.push(openobserve_value_to_row(item, &default_stream, &org)?);
        }
        Ok(out)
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
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), HttpError> {
    let default_stream = format!("{org}/{stream}");
    let count = submit(&state, &headers, body, move |decoded| {
        let text = String::from_utf8_lossy(decoded);
        let mut out = Vec::new();
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let val: Value = serde_json::from_str(line)
                .map_err(|e| format!("invalid NDJSON line in _multi: {e}"))?;
            out.push(openobserve_value_to_row(val, &default_stream, &org)?);
        }
        Ok(out)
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

fn openobserve_value_to_row(
    val: Value,
    default_stream: &str,
    org: &str,
) -> Result<ParsedRow, String> {
    let map = match val {
        Value::Object(m) => m,
        _ => return Err("OpenObserve log entry must be a JSON object".into()),
    };
    let ts_ns = map
        .get("_timestamp")
        .or_else(|| map.get("@timestamp"))
        .or_else(|| map.get("ts"))
        .and_then(|v| cell_to_ts_ns(&CellValue::from_json(v.clone())))
        .unwrap_or_else(now_ns);
    // Enforce URL path-scoped stream and org (prevent body fields from spoofing tenant/stream).
    let stream = default_stream.to_string();
    let sev_str = map
        .get("severity")
        .or_else(|| map.get("level"))
        .and_then(|v| v.as_str())
        .unwrap_or("info");
    let severity = severity_to_u8(sev_str);

    let mut fields = Vec::with_capacity(map.len() + 1);
    fields.push(("org".to_string(), CellValue::Str(org.to_string())));
    for (k, v) in map {
        if matches!(
            k.as_str(),
            "_timestamp" | "@timestamp" | "ts" | "stream" | "org" | "severity" | "level"
        ) {
            continue;
        }
        let key = if k == "log" || k == "message" {
            "msg".to_string()
        } else {
            k
        };
        fields.push((key, CellValue::from_json(v)));
    }
    Ok(ParsedRow {
        ts_ns,
        stream,
        severity,
        fields,
    })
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
        assert_eq!(decode("deflate", zlib.finish().unwrap()).unwrap(), b"hello");
        assert_eq!(decode("snappy", snappy).unwrap(), b"hello");
        assert_eq!(decode("identity", b"hello".into()).unwrap(), b"hello");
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
        let row = openobserve_value_to_row(spoofed, "prod/waf", "prod").unwrap();
        assert_eq!(row.stream, "prod/waf");
        assert!(
            row.fields
                .iter()
                .filter(|(k, _)| k == "org")
                .all(|(_, v)| v.to_lossless_string() == "prod")
        );
    }
}
