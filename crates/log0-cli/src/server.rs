// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::prelude::{BASE64_STANDARD, Engine as _};
use log0_core::ql::CmpOp;
use log0_core::time::{epoch_f64_to_ns, epoch_to_ns, parse_rfc3339_ns};
use log0_core::types::severity_to_u8;
use log0_core::wal::{self, Recovery};
use log0_core::{
    CellValue, CompactReport, CompressionCodec, DEFAULT_MAX_SPAN_NS, IngestConfig, MaintenanceLock,
    OutputStage, ParsedRow, Predicate, QueryOptions, QueryOutput, QueryPlan, RowOrder, WalSync,
    parse_query,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::net::{TcpListener, UdpSocket};

use crate::engine::{
    Batch, Buffer, Compactor, IngestQueue, Metrics, Store, lock_for_serving, run_auto_compaction,
    run_retention,
};
use crate::gostring::take_go_string;
use crate::ingest;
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
    pub wal_sync: WalSync,
    pub retention: Option<Duration>,
}

pub struct AppState {
    store: Arc<Store>,
    compactor: Arc<Compactor>,
    pub ingest: IngestQueue,
    pub metrics: Arc<Metrics>,
    peers: Vec<String>,
    peer_timeout: Duration,
    peer_strict: bool,
    auth_token: Option<String>,
}

pub type HttpError = (StatusCode, String);

pub fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// HTTP Handlers
// ---------------------------------------------------------------------------

async fn health() -> &'static str {
    "ok\n"
}

async fn metrics_handler(State(state): State<Arc<AppState>>) -> String {
    let segs = state.store.snapshot().segments.len();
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
         log0_peer_errors_total {}\n\
         # TYPE log0_wal_errors_total counter\n\
         log0_wal_errors_total {}\n\
         # TYPE log0_rejected_rows_total counter\n\
         log0_rejected_rows_total {}\n\
         # TYPE log0_buffered_rows gauge\n\
         log0_buffered_rows {}\n",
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
        state.metrics.wal_errors.load(Ordering::Relaxed),
        state.metrics.rejected_rows.load(Ordering::Relaxed),
        state.metrics.buffered_rows.load(Ordering::Relaxed),
    )
}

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

/// The secret sent with a request: a bearer token, or the password of `Basic` or `ApiKey`
/// credentials, which is all that Elasticsearch clients can send.
fn auth_secret(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, credentials) = value.split_once(' ')?;
    let credentials = credentials.trim();
    if scheme.eq_ignore_ascii_case("bearer") {
        return Some(credentials.to_string());
    }
    if !scheme.eq_ignore_ascii_case("basic") && !scheme.eq_ignore_ascii_case("apikey") {
        return None;
    }
    let decoded = String::from_utf8(BASE64_STANDARD.decode(credentials).ok()?).ok()?;
    decoded
        .split_once(':')
        .map(|(_, secret)| secret.to_string())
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
    match auth_secret(req.headers()) {
        Some(tok) if constant_time_eq(tok.as_bytes(), expected.as_bytes()) => next.run(req).await,
        _ => (StatusCode::UNAUTHORIZED, "unauthorized\n").into_response(),
    }
}

async fn flush_buffer(state: &AppState) -> Result<usize, HttpError> {
    state
        .ingest
        .flush()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))
}

async fn flush_handler(
    State(state): State<Arc<AppState>>,
) -> Result<(StatusCode, String), HttpError> {
    let flushed = flush_buffer(&state).await?;
    Ok((StatusCode::OK, format!("{{\"flushed_rows\":{flushed}}}\n")))
}

async fn compact_handler(
    State(state): State<Arc<AppState>>,
) -> Result<Json<CompactReport>, HttpError> {
    flush_buffer(&state).await?;
    tokio::task::spawn_blocking(move || state.compactor.run(&state.store, &state.metrics))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))
        .map(Json)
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
) -> Result<Json<QueryHttpResponse>, HttpError> {
    run_query_async(state, params.q, is_local_only(&headers)).await
}

async fn query_post_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<QueryHttpResponse>, HttpError> {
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
) -> Result<Json<QueryHttpResponse>, HttpError> {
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

    let db = state.store.snapshot();
    let metrics = state.metrics.clone();
    let local_q = exec_q;
    let mut res = tokio::task::spawn_blocking(move || {
        let t0 = Instant::now();
        let (output, stats) = db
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

async fn loki_labels_handler(State(state): State<Arc<AppState>>) -> Result<Json<Value>, HttpError> {
    let db = state.store.snapshot();
    let mut labels = BTreeSet::new();
    labels.insert("stream".to_string());
    labels.insert("severity".to_string());
    for seg in &db.segments {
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
) -> Result<Json<Value>, HttpError> {
    let db = state.store.snapshot();
    let mut vals = BTreeSet::new();
    if name == "stream" {
        for seg in &db.segments {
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
        let (re, rest) = take_go_string(rest)?;
        let always_set = matches!(field.as_str(), "stream" | "severity");
        let pred = (re != ".*" && !(re == ".+" && always_set)).then(|| Predicate::Regex {
            field,
            pattern: format!("^(?:{re})$"),
        });
        Ok((pred, rest))
    } else if let Some(rest) = rest.strip_prefix('=') {
        let (value, rest) = take_go_string(rest)?;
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
            let (substring, after) = take_go_string(after)?;
            if !substring.is_empty() {
                filters.push(Predicate::Contains { field, substring });
            }
            rest = after;
        } else if let Some(after) = rest.strip_prefix("|~") {
            let (pattern, after) = take_go_string(after)?;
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
) -> Result<Json<Value>, HttpError> {
    let plan = loki_range_plan(&params).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let opts = QueryOptions {
        row_order: match params.direction.as_deref() {
            Some(d) if d.eq_ignore_ascii_case("forward") => RowOrder::OldestFirst,
            _ => RowOrder::NewestFirst,
        },
        ..QueryOptions::default()
    };
    let db = state.store.snapshot();
    let metrics = state.metrics.clone();

    let streams_json = tokio::task::spawn_blocking(move || -> Result<Vec<Value>, HttpError> {
        let (output, stats) = db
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

fn parse_syslog_line(raw: &str) -> ParsedRow {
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
    ParsedRow {
        ts_ns: now_ns(),
        stream: "syslog/udp".to_string(),
        severity,
        fields: vec![("msg".to_string(), CellValue::Str(rest.to_string()))],
    }
}

/// Stores syslog datagrams. Senders get no answer, so rows the server cannot store are lost.
async fn receive_syslog(sock: UdpSocket, ingest: IngestQueue, metrics: Arc<Metrics>) {
    const MAX_DATAGRAMS: usize = 1024;
    let mut buf = vec![0u8; 65_535];
    loop {
        let mut received = sock.recv_from(&mut buf).await;
        let mut rows = Vec::new();
        let mut bytes = 0;
        // Takes everything that is waiting, so that a burst is written to disk in one go.
        for _ in 0..MAX_DATAGRAMS {
            match received {
                Ok((n, _)) => {
                    bytes += n;
                    let text = String::from_utf8_lossy(&buf[..n]);
                    let lines = text.lines().filter(|l| !l.trim().is_empty());
                    rows.extend(lines.map(parse_syslog_line));
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => {
                    eprintln!("[log0 serve] syslog UDP receive error: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    break;
                }
            }
            received = sock.try_recv_from(&mut buf);
        }
        let batch = Batch::new(rows);
        let count = batch.len();
        // The socket buffer is small: keep reading while the batch is written.
        if ingest.store_unacknowledged(batch).await.is_ok() {
            metrics.count_ingested(count, bytes);
        }
    }
}

pub fn run_serve(cfg: ServeConfig) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(&cfg.db_dir)?;
    let _serving = lock_for_serving(&cfg.db_dir)?;
    // Completes what a crash left halfway before serving.
    drop(MaintenanceLock::acquire(&cfg.db_dir)?);
    let ingest_cfg = |max_segment_rows| IngestConfig {
        max_segment_rows,
        codec: cfg.codec,
        zstd_level: cfg.zstd_level,
        ..IngestConfig::default()
    };
    let buffer_cfg = ingest_cfg(cfg.max_buffer_rows);
    let recovery = wal::recover(&cfg.db_dir, &buffer_cfg)
        .map_err(|e| format!("cannot recover the write-ahead log: {e}"))?;
    if recovery != Recovery::default() {
        println!(
            "[log0 serve] recovered {} rows from the write-ahead log ({} bytes of incomplete writes dropped)",
            recovery.rows, recovery.incomplete_bytes
        );
    }
    for path in &recovery.damaged {
        eprintln!(
            "[log0 serve] WARNING: {} is damaged: its unreadable rows were skipped",
            path.display()
        );
    }
    let store = Arc::new(Store::open(cfg.db_dir.clone())?);
    let metrics = Arc::new(Metrics::default());

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let served = rt.block_on(async move {
        let buffer = Buffer::new(store.clone(), metrics.clone(), buffer_cfg, cfg.wal_sync)?;
        let (ingest, writer) = buffer.spawn(Duration::from_secs(cfg.flush_secs.max(1)));

        let mut syslog_task = None;
        if let Some(udp_addr) = cfg.syslog_udp {
            let sock = UdpSocket::bind(&udp_addr).await?;
            println!("[log0 serve] syslog UDP listening on {udp_addr}");
            syslog_task = Some(tokio::spawn(receive_syslog(
                sock,
                ingest.clone(),
                metrics.clone(),
            )));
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
            store,
            compactor: Arc::new(Compactor {
                target_rows: cfg.compact_target_rows,
                // Wider segments would outlive the retention period noticeably.
                max_span_ns: cfg.retention.map_or(DEFAULT_MAX_SPAN_NS, |r| {
                    DEFAULT_MAX_SPAN_NS.min(r.as_nanos() as i64 / 8)
                }),
                ingest: ingest_cfg(cfg.compact_target_rows),
            }),
            ingest: ingest.clone(),
            metrics,
            peers,
            peer_timeout: Duration::from_millis(cfg.peer_timeout_ms),
            peer_strict: cfg.peer_strict,
            auth_token: cfg.auth_token,
        });

        let mut compaction_task = None;
        if cfg.compact_interval_secs > 0 {
            compaction_task = Some(tokio::spawn(run_auto_compaction(
                state.store.clone(),
                state.compactor.clone(),
                state.metrics.clone(),
                Duration::from_secs(cfg.compact_interval_secs),
                cfg.compact_min_segments,
            )));
        }

        let retention_task = cfg
            .retention
            .map(|r| tokio::spawn(run_retention(state.store.clone(), r)));

        let app = Router::new()
            .route("/health", get(health))
            .route("/metrics", get(metrics_handler))
            .merge(ingest::routes())
            .route("/loki/api/v1/labels", get(loki_labels_handler))
            .route(
                "/loki/api/v1/label/{name}/values",
                get(loki_label_values_handler),
            )
            .route("/loki/api/v1/query_range", get(loki_query_range_handler))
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

        // The writer flushes its last segment once every sender is gone, including those held by
        // background tasks.
        for task in [syslog_task, compaction_task, retention_task]
            .into_iter()
            .flatten()
        {
            task.abort();
            let _ = task.await;
        }
        drop(ingest);
        let _ = writer.await;
        Ok::<(), Box<dyn std::error::Error>>(())
    });
    // A compaction in progress can be cut short: its sources are still in place.
    rt.shutdown_timeout(Duration::from_secs(5));
    served
}

pub async fn shutdown_signal() {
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
    fn constant_time_comparison() {
        assert!(constant_time_eq(b"secret-token-123", b"secret-token-123"));
        assert!(!constant_time_eq(b"secret-token-123", b"secret-token-124"));
        assert!(!constant_time_eq(b"short", b"longer"));
    }

    #[test]
    fn auth_secret_from_every_scheme() {
        let secret = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::AUTHORIZATION, value.parse().unwrap());
            auth_secret(&headers)
        };
        let encoded = BASE64_STANDARD.encode("user:to:ken");
        assert_eq!(secret("Bearer to:ken").as_deref(), Some("to:ken"));
        for scheme in ["Basic", "ApiKey", "basic"] {
            let secret = secret(&format!("{scheme} {encoded}"));
            assert_eq!(secret.as_deref(), Some("to:ken"));
        }
        for invalid in ["Basic", "Basic %%%", "Digest x", "to:ken"] {
            assert_eq!(secret(invalid), None);
        }
    }
}
