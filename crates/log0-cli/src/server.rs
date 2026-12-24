// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use log0_core::fast_json::{cell_to_ts_ns, parse_log_line_auto};
use log0_core::ql::CmpOp;
use log0_core::time::{epoch_f64_to_ns, epoch_to_ns, parse_rfc3339_ns};
use log0_core::types::severity_to_u8;
use log0_core::{
    CellValue, CompressionCodec, Database, IngestConfig, OutputStage, Predicate, QueryOptions,
    QueryOutput, QueryPlan, RowOrder, SegmentBuilder, SegmentReader, compact_segments,
    count_compactable, parse_query,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, oneshot};

use crate::peers::{
    PeerFailure, merge_query_outputs, normalize_peer_addr, prepare_fanout_query, query_peer_http,
};

pub struct ServeConfig {
    pub db_dir: PathBuf,
    pub listen_addr: String,
    pub syslog_udp: Option<String>,
    pub flush_secs: u64,
    pub max_buffer_rows: usize,
    pub codec: CompressionCodec,
    pub zstd_level: i32,
    pub compact_interval_secs: u64,
    pub compact_min_segments: usize,
    pub compact_target_rows: usize,
    pub peers: Vec<String>,
    pub peer_timeout_ms: u64,
    pub peer_strict: bool,
    pub auth_token: Option<String>,
}

struct IngestRow {
    ts_ns: i64,
    stream: String,
    severity: u8,
    fields: Vec<(String, CellValue)>,
}

enum FlusherMsg {
    Batch(Vec<IngestRow>),
    Flush(oneshot::Sender<Result<usize, String>>),
    Compact(oneshot::Sender<Result<log0_core::CompactReport, String>>),
}

struct Metrics {
    ingested_rows: AtomicU64,
    ingested_bytes: AtomicU64,
    flushed_segments: AtomicU64,
    compactions_total: AtomicU64,
    queries_total: AtomicU64,
    blocks_scanned: AtomicU64,
    blocks_pruned: AtomicU64,
    flush_errors: AtomicU64,
    compact_errors: AtomicU64,
    peer_errors: AtomicU64,
}

impl Metrics {
    fn new() -> Self {
        Self {
            ingested_rows: AtomicU64::new(0),
            ingested_bytes: AtomicU64::new(0),
            flushed_segments: AtomicU64::new(0),
            compactions_total: AtomicU64::new(0),
            queries_total: AtomicU64::new(0),
            blocks_scanned: AtomicU64::new(0),
            blocks_pruned: AtomicU64::new(0),
            flush_errors: AtomicU64::new(0),
            compact_errors: AtomicU64::new(0),
            peer_errors: AtomicU64::new(0),
        }
    }
}

struct AppState {
    db: Arc<RwLock<Database>>,
    tx: mpsc::Sender<FlusherMsg>,
    metrics: Arc<Metrics>,
    peers: Vec<String>,
    peer_timeout: Duration,
    peer_strict: bool,
    auth_token: Option<String>,
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

fn next_seg_index(db_dir: &Path) -> usize {
    let mut max_idx: Option<usize> = None;
    if let Ok(entries) = fs::read_dir(db_dir) {
        for e in entries.flatten() {
            let s = e.file_name().to_string_lossy().to_string();
            if let Some(rest) = s.strip_prefix("seg_")
                && let Ok(idx) = rest.parse::<usize>()
            {
                max_idx = Some(max_idx.map_or(idx, |m| m.max(idx)));
            }
        }
    }
    max_idx.map_or(0, |m| m + 1)
}

fn flush_builder(
    builder: SegmentBuilder,
    db_dir: &Path,
    seg_idx: &mut usize,
    db: &Arc<RwLock<Database>>,
    metrics: &Arc<Metrics>,
) -> Result<usize, String> {
    let res = write_segment(builder, db_dir, seg_idx, db, metrics);
    if res.is_err() {
        metrics.flush_errors.fetch_add(1, Ordering::Relaxed);
    }
    res
}

fn write_segment(
    builder: SegmentBuilder,
    db_dir: &Path,
    seg_idx: &mut usize,
    db: &Arc<RwLock<Database>>,
    metrics: &Arc<Metrics>,
) -> Result<usize, String> {
    let nrows = builder.len();
    if nrows == 0 {
        return Ok(0);
    }
    // Another process (e.g. `log0 ingest`) may have added segments since the last flush.
    let idx = (*seg_idx).max(next_seg_index(db_dir));
    *seg_idx = idx + 1;
    let tmp_dir = db_dir.join(format!("tmp_seg_{idx:06}"));
    let final_dir = db_dir.join(format!("seg_{idx:06}"));

    builder
        .flush(&tmp_dir)
        .map_err(|e| format!("segment flush failed: {e}"))?;
    fs::rename(&tmp_dir, &final_dir).map_err(|e| format!("segment rename failed: {e}"))?;
    let reader =
        SegmentReader::open(&final_dir).map_err(|e| format!("segment open failed: {e}"))?;
    {
        let mut guard = db
            .write()
            .map_err(|_| "db write lock poisoned".to_string())?;
        guard.segments.push(reader);
    }
    metrics.flushed_segments.fetch_add(1, Ordering::Relaxed);
    Ok(nrows)
}

fn run_compaction_and_reload(
    db_dir: &Path,
    db: &Arc<RwLock<Database>>,
    metrics: &Arc<Metrics>,
    target_rows: usize,
    codec: CompressionCodec,
    zstd_level: i32,
) -> Result<log0_core::CompactReport, String> {
    let cfg = IngestConfig {
        max_segment_rows: target_rows,
        block_rows: 65_536,
        codec,
        zstd_level,
        max_columns: 256,
    };
    let rep =
        compact_segments(db_dir, target_rows, &cfg).map_err(|e| format!("compact failed: {e}"))?;
    let reloaded = Database::open(db_dir).map_err(|e| format!("db reload failed: {e}"))?;
    {
        let mut guard = db
            .write()
            .map_err(|_| "db write lock poisoned".to_string())?;
        *guard = reloaded;
    }
    if rep.segments_after < rep.segments_before {
        metrics.compactions_total.fetch_add(1, Ordering::Relaxed);
    }
    Ok(rep)
}

#[allow(clippy::too_many_arguments)]
async fn run_flusher(
    mut rx: mpsc::Receiver<FlusherMsg>,
    db_dir: PathBuf,
    db: Arc<RwLock<Database>>,
    metrics: Arc<Metrics>,
    max_buffer_rows: usize,
    flush_secs: u64,
    codec: CompressionCodec,
    zstd_level: i32,
    compact_interval_secs: u64,
    compact_min_segments: usize,
    compact_target_rows: usize,
) {
    let mut seg_idx = next_seg_index(&db_dir);
    let mut builder = SegmentBuilder::new(max_buffer_rows, 65_536, codec, zstd_level, 256);
    let mut ticker = tokio::time::interval(Duration::from_secs(flush_secs.max(1)));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let compact_enabled = compact_interval_secs > 0;
    let mut compact_ticker =
        tokio::time::interval(Duration::from_secs(compact_interval_secs.max(1)));
    compact_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Skip immediate first tick at t=0
    compact_ticker.tick().await;

    loop {
        tokio::select! {
            msg = rx.recv() => {
                match msg {
                    Some(FlusherMsg::Batch(rows)) => {
                        for row in rows {
                            builder.push_row(row.ts_ns, &row.stream, row.severity, row.fields);
                            if builder.len() >= max_buffer_rows {
                                let to_flush = std::mem::replace(
                                    &mut builder,
                                    SegmentBuilder::new(max_buffer_rows, 65_536, codec, zstd_level, 256),
                                );
                                if let Err(e) = flush_builder(to_flush, &db_dir, &mut seg_idx, &db, &metrics) {
                                    eprintln!("[log0 serve] flush error: {e}");
                                }
                            }
                        }
                    }
                    Some(FlusherMsg::Flush(reply)) => {
                        let res = if builder.is_empty() {
                            Ok(0)
                        } else {
                            let to_flush = std::mem::replace(
                                &mut builder,
                                SegmentBuilder::new(max_buffer_rows, 65_536, codec, zstd_level, 256),
                            );
                            flush_builder(to_flush, &db_dir, &mut seg_idx, &db, &metrics)
                        };
                        let _ = reply.send(res);
                    }
                    Some(FlusherMsg::Compact(reply)) => {
                        if !builder.is_empty() {
                            let to_flush = std::mem::replace(
                                &mut builder,
                                SegmentBuilder::new(max_buffer_rows, 65_536, codec, zstd_level, 256),
                            );
                            if let Err(e) =
                                flush_builder(to_flush, &db_dir, &mut seg_idx, &db, &metrics)
                            {
                                let _ = reply.send(Err(format!("pre-compact flush failed: {e}")));
                                continue;
                            }
                        }
                        let res = run_compaction_and_reload(
                            &db_dir,
                            &db,
                            &metrics,
                            compact_target_rows,
                            codec,
                            zstd_level,
                        );
                        if res.is_err() {
                            metrics.compact_errors.fetch_add(1, Ordering::Relaxed);
                        }
                        seg_idx = next_seg_index(&db_dir);
                        let _ = reply.send(res);
                    }
                    None => {
                        if !builder.is_empty() {
                            let _ = flush_builder(builder, &db_dir, &mut seg_idx, &db, &metrics);
                        }
                        break;
                    }
                }
            }
            _ = ticker.tick() => {
                if !builder.is_empty() {
                    let to_flush = std::mem::replace(
                        &mut builder,
                        SegmentBuilder::new(max_buffer_rows, 65_536, codec, zstd_level, 256),
                    );
                    if let Err(e) = flush_builder(to_flush, &db_dir, &mut seg_idx, &db, &metrics) {
                        eprintln!("[log0 serve] periodic flush error: {e}");
                    }
                }
            }
            _ = compact_ticker.tick(), if compact_enabled => {
                let small = db
                    .read()
                    .map(|d| count_compactable(&d, compact_target_rows))
                    .unwrap_or(0);
                if small >= compact_min_segments.max(2) {
                    if let Err(e) = run_compaction_and_reload(
                        &db_dir,
                        &db,
                        &metrics,
                        compact_target_rows,
                        codec,
                        zstd_level,
                    ) {
                        metrics.compact_errors.fetch_add(1, Ordering::Relaxed);
                        eprintln!("[log0 serve] auto-compact error: {e}");
                    } else {
                        seg_idx = next_seg_index(&db_dir);
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP Handlers
// ---------------------------------------------------------------------------

async fn health() -> &'static str {
    "ok\n"
}

async fn metrics_handler(State(state): State<Arc<AppState>>) -> String {
    let segs = state.db.read().map(|d| d.segments.len()).unwrap_or(0);
    format!(
        "# TYPE log0_ingested_rows_total counter\n\
         log0_ingested_rows_total {}\n\
         # TYPE log0_ingested_bytes_total counter\n\
         log0_ingested_bytes_total {}\n\
         # TYPE log0_flushed_segments_total counter\n\
         log0_flushed_segments_total {}\n\
         # TYPE log0_compactions_total counter\n\
         log0_compactions_total {}\n\
         # TYPE log0_segments_active gauge\n\
         log0_segments_active {}\n\
         # TYPE log0_queries_total counter\n\
         log0_queries_total {}\n\
         # TYPE log0_query_blocks_scanned_total counter\n\
         log0_query_blocks_scanned_total {}\n\
         # TYPE log0_query_blocks_pruned_total counter\n\
         log0_query_blocks_pruned_total {}\n\
         # TYPE log0_flush_errors_total counter\n\
         log0_flush_errors_total {}\n\
         # TYPE log0_compact_errors_total counter\n\
         log0_compact_errors_total {}\n\
         # TYPE log0_peer_errors_total counter\n\
         log0_peer_errors_total {}\n",
        state.metrics.ingested_rows.load(Ordering::Relaxed),
        state.metrics.ingested_bytes.load(Ordering::Relaxed),
        state.metrics.flushed_segments.load(Ordering::Relaxed),
        state.metrics.compactions_total.load(Ordering::Relaxed),
        segs,
        state.metrics.queries_total.load(Ordering::Relaxed),
        state.metrics.blocks_scanned.load(Ordering::Relaxed),
        state.metrics.blocks_pruned.load(Ordering::Relaxed),
        state.metrics.flush_errors.load(Ordering::Relaxed),
        state.metrics.compact_errors.load(Ordering::Relaxed),
        state.metrics.peer_errors.load(Ordering::Relaxed),
    )
}

/// Hard ceiling on decompressed HTTP request body size (128 MiB) to prevent OOM decompression bombs.
const MAX_DECOMPRESSED_HTTP_BYTES: u64 = 128 * 1024 * 1024;

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn bearer_auth_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let Some(expected) = state.auth_token.as_deref() else {
        return next.run(req).await;
    };
    if expected.is_empty() || req.uri().path() == "/health" {
        return next.run(req).await;
    }
    let supplied = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        });
    match supplied {
        Some(tok) if constant_time_eq(tok.as_bytes(), expected.as_bytes()) => next.run(req).await,
        _ => (StatusCode::UNAUTHORIZED, "unauthorized\n").into_response(),
    }
}

/// Transparently decompresses `Content-Encoding: gzip` or `zstd` HTTP request bodies
/// with a strict decompressed size cap (`MAX_DECOMPRESSED_HTTP_BYTES`).
fn decode_http_body(headers: &HeaderMap, body: Bytes) -> Result<Vec<u8>, (StatusCode, String)> {
    let enc = headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase());
    let init_cap = body.len().saturating_mul(2).min(4 * 1024 * 1024);
    match enc.as_deref() {
        Some("gzip") => {
            let dec = flate2::read::MultiGzDecoder::new(body.as_ref());
            let mut out = Vec::with_capacity(init_cap);
            dec.take(MAX_DECOMPRESSED_HTTP_BYTES + 1)
                .read_to_end(&mut out)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid gzip body: {e}")))?;
            if out.len() as u64 > MAX_DECOMPRESSED_HTTP_BYTES {
                return Err((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!("decompressed gzip body exceeds {MAX_DECOMPRESSED_HTTP_BYTES} bytes"),
                ));
            }
            Ok(out)
        }
        Some("zstd") => {
            let dec = zstd::stream::read::Decoder::new(body.as_ref())
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid zstd body: {e}")))?;
            let mut out = Vec::with_capacity(init_cap);
            dec.take(MAX_DECOMPRESSED_HTTP_BYTES + 1)
                .read_to_end(&mut out)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("zstd decode failed: {e}")))?;
            if out.len() as u64 > MAX_DECOMPRESSED_HTTP_BYTES {
                return Err((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!("decompressed zstd body exceeds {MAX_DECOMPRESSED_HTTP_BYTES} bytes"),
                ));
            }
            Ok(out)
        }
        _ => Ok(body.to_vec()),
    }
}

async fn insert_ndjson_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, String), (StatusCode, String)> {
    let decoded = decode_http_body(&headers, body)?;
    let byte_len = decoded.len() as u64;
    let rows = tokio::task::spawn_blocking(move || -> Result<Vec<IngestRow>, String> {
        let text = std::str::from_utf8(&decoded).map_err(|e| format!("invalid utf8: {e}"))?;
        let lines: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        lines
            .par_iter()
            .map(|line| {
                let p = parse_log_line_auto(line).map_err(|e| e.to_string())?;
                Ok(IngestRow {
                    ts_ns: p.ts_ns,
                    stream: p.stream,
                    severity: p.severity,
                    fields: p.fields,
                })
            })
            .collect()
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    let count = rows.len() as u64;
    state.tx.send(FlusherMsg::Batch(rows)).await.map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "ingest channel closed".into(),
        )
    })?;
    state
        .metrics
        .ingested_rows
        .fetch_add(count, Ordering::Relaxed);
    state
        .metrics
        .ingested_bytes
        .fetch_add(byte_len, Ordering::Relaxed);
    Ok((StatusCode::OK, format!("{{\"ingested\":{count}}}\n")))
}

/// OpenObserve-compatible JSON array ingestion (`POST /api/{org}/{stream}/_json`).
async fn openobserve_json_handler(
    State(state): State<Arc<AppState>>,
    AxumPath((org, stream)): AxumPath<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), (StatusCode, String)> {
    let decoded = decode_http_body(&headers, body)?;
    let byte_len = decoded.len() as u64;
    let default_stream = format!("{org}/{stream}");
    let rows = tokio::task::spawn_blocking(move || -> Result<Vec<IngestRow>, String> {
        let parsed: Value = serde_json::from_slice(&decoded)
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
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    let count = rows.len() as u64;
    state.tx.send(FlusherMsg::Batch(rows)).await.map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "ingest channel closed".into(),
        )
    })?;
    state
        .metrics
        .ingested_rows
        .fetch_add(count, Ordering::Relaxed);
    state
        .metrics
        .ingested_bytes
        .fetch_add(byte_len, Ordering::Relaxed);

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
) -> Result<(StatusCode, Json<Value>), (StatusCode, String)> {
    let decoded = decode_http_body(&headers, body)?;
    let byte_len = decoded.len() as u64;
    let default_stream = format!("{org}/{stream}");
    let rows = tokio::task::spawn_blocking(move || -> Result<Vec<IngestRow>, String> {
        let text = std::str::from_utf8(&decoded).map_err(|e| format!("invalid utf8: {e}"))?;
        let mut out = Vec::new();
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let val: Value = serde_json::from_str(line)
                .map_err(|e| format!("invalid NDJSON line in _multi: {e}"))?;
            out.push(openobserve_value_to_row(val, &default_stream, &org)?);
        }
        Ok(out)
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    let count = rows.len() as u64;
    state.tx.send(FlusherMsg::Batch(rows)).await.map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "ingest channel closed".into(),
        )
    })?;
    state
        .metrics
        .ingested_rows
        .fetch_add(count, Ordering::Relaxed);
    state
        .metrics
        .ingested_bytes
        .fetch_add(byte_len, Ordering::Relaxed);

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
) -> Result<IngestRow, String> {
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
    Ok(IngestRow {
        ts_ns,
        stream,
        severity,
        fields,
    })
}

async fn openobserve_bulk_alias(
    state: State<Arc<AppState>>,
    _path: AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, String), (StatusCode, String)> {
    elastic_bulk_handler(state, headers, body).await
}

async fn openobserve_otlp_alias(
    state: State<Arc<AppState>>,
    _path: AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, String), (StatusCode, String)> {
    otlp_logs_handler(state, headers, body).await
}

/// Returns the action of an Elasticsearch bulk metadata line such as `{"index": {...}}`.
fn bulk_action(line: &str) -> Option<&'static str> {
    let key = line.strip_prefix('{')?.trim_start().strip_prefix('"')?;
    let (name, rest) = key.split_once('"')?;
    let action = ["index", "create", "update", "delete"]
        .into_iter()
        .find(|a| *a == name)?;
    rest.trim_start()
        .strip_prefix(':')?
        .trim_start()
        .starts_with('{')
        .then_some(action)
}

/// Elasticsearch / OpenSearch Bulk API shim (`POST /_bulk`) for Filebeat, Logstash, Vector.
async fn elastic_bulk_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, String), (StatusCode, String)> {
    let t0 = Instant::now();
    let decoded = decode_http_body(&headers, body)?;
    let byte_len = decoded.len() as u64;
    let rows = tokio::task::spawn_blocking(move || -> Result<Vec<IngestRow>, String> {
        let text = std::str::from_utf8(&decoded).map_err(|e| format!("invalid utf8: {e}"))?;
        let lines: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        let mut doc_lines = Vec::with_capacity(lines.len() / 2 + 1);
        let mut i = 0;
        while i < lines.len() {
            match bulk_action(lines[i]) {
                Some("delete") => i += 1,
                Some("update") => return Err("_bulk update is not supported".into()),
                Some(_) if i + 1 < lines.len() => {
                    doc_lines.push(lines[i + 1]);
                    i += 2;
                }
                _ => {
                    doc_lines.push(lines[i]);
                    i += 1;
                }
            }
        }
        doc_lines
            .par_iter()
            .map(|line| {
                let p = parse_log_line_auto(line).map_err(|e| e.to_string())?;
                Ok(IngestRow {
                    ts_ns: p.ts_ns,
                    stream: p.stream,
                    severity: p.severity,
                    fields: p.fields,
                })
            })
            .collect()
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    let count = rows.len() as u64;
    state.tx.send(FlusherMsg::Batch(rows)).await.map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "ingest channel closed".into(),
        )
    })?;
    state
        .metrics
        .ingested_rows
        .fetch_add(count, Ordering::Relaxed);
    state
        .metrics
        .ingested_bytes
        .fetch_add(byte_len, Ordering::Relaxed);
    let took_ms = t0.elapsed().as_millis();
    Ok((
        StatusCode::OK,
        format!("{{\"took\":{took_ms},\"errors\":false,\"ingested\":{count},\"items\":[]}}\n"),
    ))
}

#[derive(Deserialize)]
struct LokiPushRequest {
    streams: Vec<LokiStream>,
}

#[derive(Deserialize)]
struct LokiStream {
    stream: std::collections::BTreeMap<String, String>,
    values: Vec<LokiEntry>,
}

/// `[ts, line]` or `[ts, line, {structured metadata}]`.
#[derive(Deserialize)]
#[serde(untagged)]
enum LokiEntry {
    WithMetadata(String, String, serde_json::Map<String, Value>),
    Plain(String, String),
}

/// Loki-compatible push API (`/loki/api/v1/push`) for Vector, Alloy, Promtail, Fluent Bit.
async fn loki_push_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, (StatusCode, String)> {
    let decoded = decode_http_body(&headers, body)?;
    let byte_len = decoded.len() as u64;
    let payload: LokiPushRequest = serde_json::from_slice(&decoded)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid Loki JSON: {e}")))?;

    let mut rows = Vec::new();
    for s in payload.streams {
        let stream_name = s
            .stream
            .get("service")
            .or_else(|| s.stream.get("job"))
            .or_else(|| s.stream.get("app"))
            .cloned()
            .unwrap_or_else(|| "loki".to_string());
        let default_sev = s
            .stream
            .get("level")
            .map(|l| severity_to_u8(l))
            .unwrap_or_else(|| severity_to_u8("info"));

        for entry in s.values {
            let (ts_str, line, metadata) = match entry {
                LokiEntry::WithMetadata(ts, line, meta) => (ts, line, meta),
                LokiEntry::Plain(ts, line) => (ts, line, serde_json::Map::new()),
            };
            let ts_ns = ts_str.parse::<i64>().unwrap_or_else(|_| now_ns());
            let mut fields = Vec::with_capacity(s.stream.len() + 1);
            for (k, v) in &s.stream {
                fields.push((k.clone(), CellValue::Str(v.clone())));
            }
            fields.extend(
                metadata
                    .into_iter()
                    .map(|(k, v)| (k, CellValue::from_json(v))),
            );
            fields.push(("msg".to_string(), CellValue::Str(line)));
            rows.push(IngestRow {
                ts_ns,
                stream: stream_name.clone(),
                severity: default_sev,
                fields,
            });
        }
    }

    let count = rows.len() as u64;
    state.tx.send(FlusherMsg::Batch(rows)).await.map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "ingest channel closed".into(),
        )
    })?;
    state
        .metrics
        .ingested_rows
        .fetch_add(count, Ordering::Relaxed);
    state
        .metrics
        .ingested_bytes
        .fetch_add(byte_len, Ordering::Relaxed);
    Ok(StatusCode::NO_CONTENT)
}

/// Converts an OTLP `AnyValue` into a cell; arrays, maps, and bytes are kept as JSON text.
fn otlp_any_value(v: &Value) -> CellValue {
    let Some((kind, inner)) = v.as_object().and_then(|m| m.iter().next()) else {
        return CellValue::Null;
    };
    match kind.as_str() {
        // 64-bit integers are strings in the OTLP JSON encoding.
        "intValue" => inner
            .as_str()
            .and_then(|s| s.parse().ok())
            .map_or_else(|| CellValue::from_json(inner.clone()), CellValue::Int64),
        _ => CellValue::from_json(inner.clone()),
    }
}

/// Reads an OTLP nanosecond timestamp, where 0 means "unknown".
fn otlp_time_ns(rec: &Value, key: &str) -> Option<i64> {
    let v = rec.get(key)?;
    v.as_str()
        .and_then(|s| s.parse::<i64>().ok())
        .or_else(|| v.as_i64())
        .filter(|&ns| ns > 0)
}

/// Severity from `severityText`, else from the `severityNumber` ranges of the OTLP spec.
fn otlp_severity(rec: &Value) -> u8 {
    let from_text = rec
        .get("severityText")
        .and_then(Value::as_str)
        .map_or(0, severity_to_u8);
    if from_text != 0 {
        return from_text;
    }
    match rec.get("severityNumber").and_then(Value::as_u64) {
        Some(n @ 1..=24) => ((n - 1) / 4 + 1) as u8,
        _ => severity_to_u8("info"),
    }
}

/// OTLP/HTTP JSON logs receiver (`/v1/logs`).
async fn otlp_logs_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, String), (StatusCode, String)> {
    let decoded = decode_http_body(&headers, body)?;
    let byte_len = decoded.len() as u64;
    let root: Value = serde_json::from_slice(&decoded)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid OTLP JSON: {e}")))?;

    let mut rows = Vec::new();
    if let Some(res_logs) = root.get("resourceLogs").and_then(Value::as_array) {
        for rl in res_logs {
            let mut service = "otlp".to_string();
            if let Some(attrs) = rl
                .get("resource")
                .and_then(|r| r.get("attributes"))
                .and_then(Value::as_array)
            {
                for a in attrs {
                    if a.get("key").and_then(Value::as_str) == Some("service.name")
                        && let Some(sv) = a
                            .get("value")
                            .and_then(|v| v.get("stringValue"))
                            .and_then(Value::as_str)
                    {
                        service = sv.to_string();
                    }
                }
            }

            if let Some(scope_logs) = rl.get("scopeLogs").and_then(Value::as_array) {
                for sl in scope_logs {
                    if let Some(records) = sl.get("logRecords").and_then(Value::as_array) {
                        for rec in records {
                            let ts_ns = otlp_time_ns(rec, "timeUnixNano")
                                .or_else(|| otlp_time_ns(rec, "observedTimeUnixNano"))
                                .unwrap_or_else(now_ns);
                            let sev = otlp_severity(rec);
                            let msg = rec
                                .get("body")
                                .map(|b| otlp_any_value(b).to_lossless_string())
                                .unwrap_or_default();

                            let mut fields = vec![("msg".to_string(), CellValue::Str(msg))];
                            if let Some(tid) = rec.get("traceId").and_then(Value::as_str)
                                && !tid.is_empty()
                            {
                                fields.push(("trace_id".into(), CellValue::Str(tid.into())));
                            }
                            if let Some(attrs) = rec.get("attributes").and_then(Value::as_array) {
                                for a in attrs {
                                    if let (Some(k), Some(vobj)) =
                                        (a.get("key").and_then(Value::as_str), a.get("value"))
                                    {
                                        fields.push((k.into(), otlp_any_value(vobj)));
                                    }
                                }
                            }
                            rows.push(IngestRow {
                                ts_ns,
                                stream: service.clone(),
                                severity: sev,
                                fields,
                            });
                        }
                    }
                }
            }
        }
    }

    let count = rows.len() as u64;
    state.tx.send(FlusherMsg::Batch(rows)).await.map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "ingest channel closed".into(),
        )
    })?;
    state
        .metrics
        .ingested_rows
        .fetch_add(count, Ordering::Relaxed);
    state
        .metrics
        .ingested_bytes
        .fetch_add(byte_len, Ordering::Relaxed);
    Ok((StatusCode::OK, "{}\n".into()))
}

async fn flush_handler(
    State(state): State<Arc<AppState>>,
) -> Result<(StatusCode, String), (StatusCode, String)> {
    let (reply_tx, reply_rx) = oneshot::channel();
    state
        .tx
        .send(FlusherMsg::Flush(reply_tx))
        .await
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "flusher closed".into()))?;
    let flushed = reply_rx
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "flusher dropped".into()))?
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok((StatusCode::OK, format!("{{\"flushed_rows\":{flushed}}}\n")))
}

async fn compact_handler(
    State(state): State<Arc<AppState>>,
) -> Result<Json<log0_core::CompactReport>, (StatusCode, String)> {
    let (reply_tx, reply_rx) = oneshot::channel();
    state
        .tx
        .send(FlusherMsg::Compact(reply_tx))
        .await
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "flusher closed".into()))?;
    let rep = reply_rx
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "flusher dropped".into()))?
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(rep))
}

#[derive(Deserialize)]
struct QueryParams {
    q: String,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Serialize)]
struct QueryHttpResponse {
    output: log0_core::QueryOutput,
    blocks_total: u64,
    blocks_scanned: u64,
    chunks_decompressed: u64,
    bytes_read: u64,
    query_ms: f64,
    #[serde(skip_serializing_if = "is_zero_usize")]
    peers_queried: usize,
    #[serde(skip_serializing_if = "is_zero_usize")]
    peers_succeeded: usize,
    #[serde(skip_serializing_if = "is_false")]
    partial: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    failed_peers: Vec<PeerFailure>,
}

fn is_local_only(headers: &HeaderMap) -> bool {
    headers
        .get("x-log0-local-only")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

async fn query_get_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<QueryParams>,
) -> Result<Json<QueryHttpResponse>, (StatusCode, String)> {
    run_query_async(state, params.q, is_local_only(&headers)).await
}

async fn query_post_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<QueryHttpResponse>, (StatusCode, String)> {
    let text = std::str::from_utf8(&body)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid utf8: {e}")))?
        .trim()
        .to_string();
    let q = if text.starts_with('{') {
        let p: QueryParams = serde_json::from_str(&text)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid query JSON: {e}")))?;
        p.q
    } else {
        text
    };
    run_query_async(state, q, is_local_only(&headers)).await
}

async fn run_query_async(
    state: Arc<AppState>,
    q: String,
    local_only: bool,
) -> Result<Json<QueryHttpResponse>, (StatusCode, String)> {
    let t_total = Instant::now();
    let do_fanout = !local_only && !state.peers.is_empty();
    let (exec_q, topk_limit, rows_limit) = if do_fanout {
        prepare_fanout_query(&q)
    } else {
        (q.clone(), None, None)
    };

    // Launch peer fan-out tasks concurrently with local execution.
    let mut peer_handles = Vec::new();
    if do_fanout {
        for peer in &state.peers {
            let peer_addr = peer.clone();
            let peer_q = exec_q.clone();
            let timeout = state.peer_timeout;
            let peer_auth = state.auth_token.clone();
            peer_handles.push((
                peer_addr.clone(),
                tokio::spawn(async move {
                    query_peer_http(&peer_addr, &peer_q, timeout, peer_auth.as_deref()).await
                }),
            ));
        }
    }

    let db = state.db.clone();
    let metrics = state.metrics.clone();
    let local_q = exec_q;
    let mut res = tokio::task::spawn_blocking(move || {
        let guard = db
            .read()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db lock poisoned".into()))?;
        let t0 = Instant::now();
        let (output, stats) = guard
            .execute_query(&local_q, QueryOptions::default())
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        let query_ms = t0.elapsed().as_secs_f64() * 1000.0;
        metrics.queries_total.fetch_add(1, Ordering::Relaxed);
        metrics
            .blocks_scanned
            .fetch_add(stats.blocks_scanned, Ordering::Relaxed);
        metrics.blocks_pruned.fetch_add(
            stats.blocks_total.saturating_sub(stats.blocks_scanned),
            Ordering::Relaxed,
        );
        Ok(QueryHttpResponse {
            output,
            blocks_total: stats.blocks_total,
            blocks_scanned: stats.blocks_scanned,
            chunks_decompressed: stats.chunks_decompressed,
            bytes_read: stats.bytes_read,
            query_ms,
            peers_queried: 0,
            peers_succeeded: 0,
            partial: false,
            failed_peers: Vec::new(),
        })
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))??;

    if do_fanout {
        let peers_queried = peer_handles.len();
        let mut remote_outputs = Vec::with_capacity(peers_queried);
        let mut failed_peers = Vec::new();
        for (peer_addr, handle) in peer_handles {
            match handle.await {
                Ok(Ok(pr)) => {
                    res.blocks_total = res.blocks_total.saturating_add(pr.blocks_total);
                    res.blocks_scanned = res.blocks_scanned.saturating_add(pr.blocks_scanned);
                    res.chunks_decompressed = res
                        .chunks_decompressed
                        .saturating_add(pr.chunks_decompressed);
                    res.bytes_read = res.bytes_read.saturating_add(pr.bytes_read);
                    remote_outputs.push(pr.output);
                }
                Ok(Err(err)) => {
                    state.metrics.peer_errors.fetch_add(1, Ordering::Relaxed);
                    failed_peers.push(PeerFailure {
                        peer: peer_addr,
                        error: err,
                    });
                }
                Err(join_err) => {
                    failed_peers.push(PeerFailure {
                        peer: peer_addr,
                        error: format!("peer task panicked: {join_err}"),
                    });
                }
            }
        }

        if state.peer_strict && !failed_peers.is_empty() {
            let detail = serde_json::to_string(&failed_peers).unwrap_or_default();
            return Err((
                StatusCode::BAD_GATEWAY,
                format!("federated query failed in strict mode: {detail}"),
            ));
        }

        let peers_succeeded = remote_outputs.len();
        res.output = merge_query_outputs(res.output, remote_outputs, topk_limit, rows_limit)
            .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
        res.peers_queried = peers_queried;
        res.peers_succeeded = peers_succeeded;
        res.partial = !failed_peers.is_empty();
        res.failed_peers = failed_peers;
        res.query_ms = t_total.elapsed().as_secs_f64() * 1000.0;
    }

    Ok(Json(res))
}

// ---------------------------------------------------------------------------
// Grafana-compatible Loki Query API (`/loki/api/v1/labels`, `/label/{name}/values`, `/query_range`)
// ---------------------------------------------------------------------------

async fn loki_labels_handler(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let guard = state
        .db
        .read()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db lock poisoned".into()))?;
    let mut labels = BTreeSet::new();
    labels.insert("stream".to_string());
    labels.insert("severity".to_string());
    for seg in &guard.segments {
        for col in &seg.manifest.columns {
            labels.insert(col.name.clone());
        }
    }
    let data: Vec<String> = labels.into_iter().collect();
    Ok(Json(
        serde_json::json!({ "status": "success", "data": data }),
    ))
}

async fn loki_label_values_handler(
    State(state): State<Arc<AppState>>,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let guard = state
        .db
        .read()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db lock poisoned".into()))?;
    let mut vals = BTreeSet::new();
    if name == "stream" {
        for seg in &guard.segments {
            for s in &seg.manifest.streams {
                vals.insert(s.clone());
            }
        }
    } else if name == "severity" {
        for s in ["trace", "debug", "info", "warn", "error", "fatal"] {
            vals.insert(s.to_string());
        }
    }
    let data: Vec<String> = vals.into_iter().collect();
    Ok(Json(
        serde_json::json!({ "status": "success", "data": data }),
    ))
}

#[derive(Deserialize)]
struct LokiRangeParams {
    query: String,
    start: Option<String>,
    end: Option<String>,
    limit: Option<usize>,
    direction: Option<String>,
}

/// Takes a LogQL string literal (`"..."` with escapes, or a raw `` `...` ``) off the front of `s`.
fn take_logql_string(s: &str) -> Result<(String, &str), String> {
    let s = s.trim_start();
    if let Some(raw) = s.strip_prefix('`') {
        let (lit, rest) = raw.split_once('`').ok_or("unterminated LogQL string")?;
        return Ok((lit.to_string(), rest));
    }
    let body = s
        .strip_prefix('"')
        .ok_or_else(|| format!("expected a LogQL string at: {s}"))?;
    let mut out = String::new();
    let mut chars = body.char_indices();
    while let Some((i, ch)) = chars.next() {
        match ch {
            '"' => return Ok((out, &body[i + 1..])),
            '\\' => match chars.next() {
                Some((_, 'n')) => out.push('\n'),
                Some((_, 't')) => out.push('\t'),
                Some((_, c)) => out.push(c),
                None => break,
            },
            c => out.push(c),
        }
    }
    Err("unterminated LogQL string".into())
}

/// Takes a `label = "value"` or `label =~ "regex"` matcher off the front of `s`.
/// Returns `None` as the predicate when it matches every row.
fn take_logql_matcher(s: &str) -> Result<(Option<Predicate>, &str), String> {
    let s = s.trim_start();
    let end = s
        .find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '.' | '-')))
        .filter(|&i| i > 0)
        .ok_or_else(|| format!("expected a LogQL label matcher at: {s}"))?;
    let field = s[..end].to_string();
    let rest = s[end..].trim_start();
    if let Some(rest) = rest.strip_prefix("=~") {
        let (re, rest) = take_logql_string(rest)?;
        let always_set = matches!(field.as_str(), "stream" | "severity");
        let pred = (re != ".*" && !(re == ".+" && always_set)).then(|| Predicate::Regex {
            field,
            pattern: format!("^(?:{re})$"),
        });
        Ok((pred, rest))
    } else if let Some(rest) = rest.strip_prefix('=') {
        let (value, rest) = take_logql_string(rest)?;
        Ok((Some(Predicate::Eq { field, value }), rest))
    } else {
        Err(format!("unsupported LogQL operator at: {rest}"))
    }
}

/// Translates a LogQL log query (`{stream="x", severity=~"error|warn"} |= "timeout"`) into
/// `log0` predicates. A query not starting with `{` is read as a native `log0` filter.
/// Anything that cannot be honored is an error: ignoring it would return wrong rows.
fn logql_to_filters(logql: &str) -> Result<Vec<Predicate>, String> {
    let Some(mut rest) = logql.trim().strip_prefix('{') else {
        let head = logql.split('"').next().unwrap_or_default();
        if head.contains(['{', '(']) {
            return Err("LogQL metric queries are not supported".into());
        }
        return parse_query(logql.trim())
            .map(|plan| plan.filters)
            .map_err(|e| e.to_string());
    };
    let mut filters = Vec::new();
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == ',');
        if let Some(after) = rest.strip_prefix('}') {
            rest = after;
            break;
        }
        let (pred, after) = take_logql_matcher(rest)?;
        filters.extend(pred);
        rest = after;
    }
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            return Ok(filters);
        }
        let field = "msg".to_string();
        if let Some(after) = rest.strip_prefix("|=") {
            let (substring, after) = take_logql_string(after)?;
            if !substring.is_empty() {
                filters.push(Predicate::Contains { field, substring });
            }
            rest = after;
        } else if let Some(after) = rest.strip_prefix("|~") {
            let (pattern, after) = take_logql_string(after)?;
            if !pattern.is_empty() {
                filters.push(Predicate::Regex { field, pattern });
            }
            rest = after;
        } else if let Some(after) = rest.strip_prefix('|') {
            let stage = after.trim_start();
            // Fields are already parsed at ingestion, so bare parser stages are no-ops.
            let parser = ["json", "logfmt", "unpack"].into_iter().find_map(|p| {
                let tail = stage.strip_prefix(p)?.trim_start();
                (tail.is_empty() || tail.starts_with('|')).then_some(tail)
            });
            rest = match parser {
                Some(tail) => tail,
                None => {
                    let (pred, tail) = take_logql_matcher(stage)?;
                    filters.extend(pred);
                    tail
                }
            };
        } else {
            return Err(format!("unsupported LogQL at: {rest}"));
        }
    }
}

/// Parses a Loki API time bound: Unix epoch (integer or fractional) or RFC3339.
fn parse_loki_time(s: &str) -> Result<i64, String> {
    s.parse::<i64>()
        .ok()
        .map(epoch_to_ns)
        .or_else(|| s.parse::<f64>().ok().and_then(epoch_f64_to_ns))
        .or_else(|| parse_rfc3339_ns(s))
        .ok_or_else(|| format!("invalid time: {s}"))
}

fn loki_range_plan(params: &LokiRangeParams) -> Result<QueryPlan, String> {
    let mut filters = logql_to_filters(&params.query)?;
    for (bound, op) in [(&params.start, CmpOp::Gte), (&params.end, CmpOp::Lt)] {
        if let Some(s) = bound {
            let ts_ns = parse_loki_time(s)?;
            filters.push(Predicate::TsCmp { op, ts_ns });
        }
    }
    let limit = params.limit.unwrap_or(100).min(5_000);
    Ok(QueryPlan {
        filters,
        stage: OutputStage::Rows { limit },
    })
}

async fn loki_query_range_handler(
    State(state): State<Arc<AppState>>,
    Query(params): Query<LokiRangeParams>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let plan = loki_range_plan(&params).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let opts = QueryOptions {
        row_order: match params.direction.as_deref() {
            Some(d) if d.eq_ignore_ascii_case("forward") => RowOrder::OldestFirst,
            _ => RowOrder::NewestFirst,
        },
        ..QueryOptions::default()
    };
    let db = state.db.clone();
    let metrics = state.metrics.clone();

    let streams_json =
        tokio::task::spawn_blocking(move || -> Result<Vec<Value>, (StatusCode, String)> {
            let guard = db
                .read()
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db lock poisoned".into()))?;
            let (output, stats) = guard
                .execute_plan(&plan, opts)
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
            metrics.queries_total.fetch_add(1, Ordering::Relaxed);
            metrics
                .blocks_scanned
                .fetch_add(stats.blocks_scanned, Ordering::Relaxed);
            metrics.blocks_pruned.fetch_add(
                stats.blocks_total.saturating_sub(stats.blocks_scanned),
                Ordering::Relaxed,
            );

            let mut grouped: BTreeMap<String, Vec<[String; 2]>> = BTreeMap::new();
            if let QueryOutput::Rows { rows } = output {
                for row in rows {
                    let stream = row
                        .get("stream")
                        .and_then(Value::as_str)
                        .unwrap_or("default")
                        .to_string();
                    let ts_ns = row
                        .get("ts")
                        .and_then(Value::as_str)
                        .and_then(parse_rfc3339_ns)
                        .unwrap_or(0);
                    let line = row
                        .get("msg")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| row.to_string());
                    grouped
                        .entry(stream)
                        .or_default()
                        .push([ts_ns.to_string(), line]);
                }
            }
            let result: Vec<Value> = grouped
                .into_iter()
                .map(|(stream, values)| {
                    serde_json::json!({
                        "stream": { "stream": stream },
                        "values": values
                    })
                })
                .collect();
            Ok(result)
        })
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))??;

    Ok(Json(serde_json::json!({
        "status": "success",
        "data": {
            "resultType": "streams",
            "result": streams_json
        }
    })))
}

fn parse_syslog_line(raw: &str) -> IngestRow {
    let mut severity = severity_to_u8("info");
    let mut rest = raw.trim();
    if let Some(after_lt) = rest.strip_prefix('<')
        && let Some((pri_s, after_gt)) = after_lt.split_once('>')
    {
        if let Ok(pri) = pri_s.parse::<u8>() {
            let sev_code = pri & 0x07;
            severity = match sev_code {
                0..=2 => severity_to_u8("fatal"),
                3 => severity_to_u8("error"),
                4 => severity_to_u8("warn"),
                5..=6 => severity_to_u8("info"),
                _ => severity_to_u8("debug"),
            };
        }
        rest = after_gt.trim();
    }
    IngestRow {
        ts_ns: now_ns(),
        stream: "syslog/udp".to_string(),
        severity,
        fields: vec![("msg".to_string(), CellValue::Str(rest.to_string()))],
    }
}

pub fn run_serve(cfg: ServeConfig) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(&cfg.db_dir)?;
    let initial_db = Database::open(&cfg.db_dir)?;
    let db = Arc::new(RwLock::new(initial_db));
    let metrics = Arc::new(Metrics::new());

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    rt.block_on(async move {
        let (tx, rx) = mpsc::channel::<FlusherMsg>(64);
        let flusher_handle = tokio::spawn(run_flusher(
            rx,
            cfg.db_dir.clone(),
            db.clone(),
            metrics.clone(),
            cfg.max_buffer_rows,
            cfg.flush_secs,
            cfg.codec,
            cfg.zstd_level,
            cfg.compact_interval_secs,
            cfg.compact_min_segments,
            cfg.compact_target_rows,
        ));

        let mut syslog_task = None;
        if let Some(udp_addr) = cfg.syslog_udp {
            let sock = UdpSocket::bind(&udp_addr).await?;
            let udp_tx = tx.clone();
            let udp_metrics = metrics.clone();
            println!("[log0 serve] syslog UDP listening on {udp_addr}");
            syslog_task = Some(tokio::spawn(async move {
                let mut buf = vec![0u8; 65_535];
                loop {
                    let n = match sock.recv_from(&mut buf).await {
                        Ok((n, _peer)) => n,
                        Err(e) => {
                            eprintln!("[log0 serve] syslog UDP receive error: {e}");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    let text = String::from_utf8_lossy(&buf[..n]);
                    let rows: Vec<IngestRow> = text
                        .lines()
                        .filter(|l| !l.trim().is_empty())
                        .map(parse_syslog_line)
                        .collect();
                    let cnt = rows.len() as u64;
                    if cnt > 0 && udp_tx.send(FlusherMsg::Batch(rows)).await.is_ok() {
                        udp_metrics.ingested_rows.fetch_add(cnt, Ordering::Relaxed);
                        udp_metrics
                            .ingested_bytes
                            .fetch_add(n as u64, Ordering::Relaxed);
                    }
                }
            }));
        }

        let mut peers = Vec::new();
        for p in cfg.peers {
            let norm = normalize_peer_addr(&p).map_err(std::io::Error::other)?;
            if !norm.is_empty() {
                peers.push(norm);
            }
        }
        let peers_display = if peers.is_empty() {
            "none".to_string()
        } else {
            peers.join(",")
        };
        let auth_enabled = cfg.auth_token.as_deref().is_some_and(|t| !t.is_empty());
        let state = Arc::new(AppState {
            db,
            tx: tx.clone(),
            metrics,
            peers,
            peer_timeout: Duration::from_millis(cfg.peer_timeout_ms),
            peer_strict: cfg.peer_strict,
            auth_token: cfg.auth_token,
        });

        let app = Router::new()
            .route("/health", get(health))
            .route("/metrics", get(metrics_handler))
            .route("/insert/ndjson", post(insert_ndjson_handler))
            .route("/_bulk", post(elastic_bulk_handler))
            .route("/api/{org}/{stream}/_json", post(openobserve_json_handler))
            .route(
                "/api/{org}/{stream}/_multi",
                post(openobserve_multi_handler),
            )
            .route("/api/{org}/_bulk", post(openobserve_bulk_alias))
            .route("/api/{org}/v1/logs", post(openobserve_otlp_alias))
            .route("/loki/api/v1/push", post(loki_push_handler))
            .route("/loki/api/v1/labels", get(loki_labels_handler))
            .route(
                "/loki/api/v1/label/{name}/values",
                get(loki_label_values_handler),
            )
            .route("/loki/api/v1/query_range", get(loki_query_range_handler))
            .route("/v1/logs", post(otlp_logs_handler))
            .route("/internal/flush", post(flush_handler))
            .route("/internal/compact", post(compact_handler))
            .route("/query", get(query_get_handler).post(query_post_handler))
            .layer(middleware::from_fn_with_state(
                state.clone(),
                bearer_auth_middleware,
            ))
            .layer(DefaultBodyLimit::max(32 * 1024 * 1024))
            .with_state(state);

        let listener = TcpListener::bind(&cfg.listen_addr).await?;
        println!(
            "[log0 serve] HTTP listening on {} | db={} | peers={} | auth={}",
            cfg.listen_addr,
            cfg.db_dir.display(),
            peers_display,
            if auth_enabled { "bearer" } else { "none" }
        );

        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await?;

        // The flusher writes its last segment once every sender is gone, syslog's included.
        if let Some(task) = syslog_task {
            task.abort();
            let _ = task.await;
        }
        drop(tx);
        let _ = flusher_handle.await;
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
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

    fn eq(field: &str, value: &str) -> Predicate {
        Predicate::Eq {
            field: field.into(),
            value: value.into(),
        }
    }

    #[test]
    fn logql_is_translated_or_rejected_but_never_ignored() {
        assert_eq!(logql_to_filters(r#"{stream=~".+"}"#).unwrap(), []);
        assert_eq!(
            logql_to_filters(r#"{app="a,b}c", stream = "x"} |= `up "s"` |= "" | json"#).unwrap(),
            [
                eq("app", "a,b}c"),
                eq("stream", "x"),
                Predicate::Contains {
                    field: "msg".into(),
                    substring: r#"up "s""#.into(),
                },
            ]
        );
        assert_eq!(
            logql_to_filters(r#"{severity=~"error|warn"} |~ "\\d+ms" | level="x""#).unwrap(),
            [
                Predicate::Regex {
                    field: "severity".into(),
                    pattern: "^(?:error|warn)$".into(),
                },
                Predicate::Regex {
                    field: "msg".into(),
                    pattern: r"\d+ms".into(),
                },
                eq("level", "x"),
            ]
        );
        for unsupported in [
            r#"{app!="x"}"#,
            r#"{app="x"} != "noise""#,
            r#"{app="x"} |= "a" or "b""#,
            r#"{app="x"} | line_format "y""#,
            r#"{app="x""#,
            r#"rate({app="x"}[1m])"#,
        ] {
            assert!(logql_to_filters(unsupported).is_err(), "{unsupported}");
        }
    }

    #[test]
    fn bulk_action_lines_with_any_spacing() {
        assert_eq!(bulk_action(r#"{"index":{}}"#), Some("index"));
        assert_eq!(
            bulk_action(r#"{ "create" : { "_index" : "x" } }"#),
            Some("create")
        );
        assert_eq!(bulk_action(r#"{"index":"a document field"}"#), None);
        assert_eq!(bulk_action(r#"{"msg":"index"}"#), None);
    }

    #[test]
    fn otlp_values_and_severity() {
        let v = |j| otlp_any_value(&j);
        assert_eq!(
            v(serde_json::json!({"intValue": "42"})),
            CellValue::Int64(42)
        );
        assert_eq!(
            v(serde_json::json!({"doubleValue": 1.5})),
            CellValue::Float64(1.5)
        );
        assert_eq!(
            v(serde_json::json!({"boolValue": true})),
            CellValue::Bool(true)
        );
        assert_eq!(otlp_severity(&serde_json::json!({"severityNumber": 17})), 5);
        assert_eq!(
            otlp_severity(&serde_json::json!({"severityText": "WARN"})),
            4
        );
        assert_eq!(otlp_severity(&serde_json::json!({})), 3);
    }

    #[test]
    fn constant_time_eq_and_openobserve_path_scoping() {
        assert!(constant_time_eq(b"secret-token-123", b"secret-token-123"));
        assert!(!constant_time_eq(b"secret-token-123", b"secret-token-124"));
        assert!(!constant_time_eq(b"short", b"longer"));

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
