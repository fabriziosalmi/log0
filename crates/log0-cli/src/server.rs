// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::prelude::{BASE64_STANDARD, Engine as _};
use log0_core::types::severity_to_u8;
use log0_core::wal::{self, Recovery};
use log0_core::{
    CellValue, CompactReport, CompressionCodec, DEFAULT_MAX_SPAN_NS, Database, IngestConfig,
    MaintenanceLock, OutputStage, ParsedRow, QueryOptions, QueryOutput, QueryStats, SegmentError,
    WalSync, lock_for_serving, parse_query,
};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, UdpSocket};

use crate::engine::{
    Batch, Buffer, Compactor, IngestQueue, Metrics, Store, run_auto_compaction, run_cleanup,
    run_retention,
};
pub use crate::peers::PeerCall;
use crate::peers::{
    PeerFailure, merge_query_outputs, normalize_peer_addr, prepare_fanout_query, query_peer_http,
};
use crate::{ingest, loki_api};
use ingest::{Admission, MAX_BODY_BYTES};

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
    pub admission: Arc<Admission>,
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

async fn metrics_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let db = state.store.snapshot();
    let m = &state.metrics;
    let get = |value: &AtomicU64| value.load(Ordering::Relaxed);
    let metrics: [(&str, &str, u64); 15] = [
        (
            "log0_ingested_rows_total",
            "Rows accepted for storage.",
            get(&m.ingested_rows),
        ),
        (
            "log0_ingested_bytes_total",
            "Bytes of accepted requests, once decompressed.",
            get(&m.ingested_bytes),
        ),
        (
            "log0_flushed_segments_total",
            "Segments written from the buffer.",
            get(&m.flushed_segments),
        ),
        (
            "log0_compactions_total",
            "Compactions that merged segments.",
            get(&m.compactions_total),
        ),
        (
            "log0_segments_active",
            "Segments that queries read.",
            db.segments.len() as u64,
        ),
        (
            "log0_segments_unreadable",
            "Damaged segments, whose rows are missing from results.",
            db.unreadable.len() as u64,
        ),
        (
            "log0_queries_total",
            "Queries executed.",
            get(&m.queries_total),
        ),
        (
            "log0_query_blocks_scanned_total",
            "Blocks read by queries.",
            get(&m.blocks_scanned),
        ),
        (
            "log0_query_blocks_pruned_total",
            "Blocks that queries skipped thanks to indexes.",
            get(&m.blocks_pruned),
        ),
        (
            "log0_flush_errors_total",
            "Failed attempts to write a segment.",
            get(&m.flush_errors),
        ),
        (
            "log0_compact_errors_total",
            "Failed compactions.",
            get(&m.compact_errors),
        ),
        (
            "log0_peer_errors_total",
            "Failed queries to peers.",
            get(&m.peer_errors),
        ),
        (
            "log0_wal_errors_total",
            "Failed writes to the write-ahead log.",
            get(&m.wal_errors),
        ),
        (
            "log0_rejected_rows_total",
            "Rows that could not be stored.",
            get(&m.rejected_rows),
        ),
        (
            "log0_buffered_rows",
            "Rows accepted but not in a segment yet.",
            get(&m.buffered_rows),
        ),
    ];
    let mut text = String::new();
    for (name, help, value) in metrics {
        let kind = match name.ends_with("_total") {
            true => "counter",
            false => "gauge",
        };
        text += &format!("# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {value}\n");
    }
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        text,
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
        _ => {
            // Required with a 401 (RFC 9110).
            let challenge = [(header::WWW_AUTHENTICATE, "Bearer realm=\"log0\"")];
            (StatusCode::UNAUTHORIZED, challenge, "unauthorized\n").into_response()
        }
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
) -> Result<Json<serde_json::Value>, HttpError> {
    let flushed = flush_buffer(&state).await?;
    Ok(Json(serde_json::json!({ "flushed_rows": flushed })))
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
pub struct QueryHttpResponse {
    pub output: log0_core::QueryOutput,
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
    pub failed_peers: Vec<PeerFailure>,
}

pub fn is_local_only(headers: &HeaderMap) -> bool {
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
    /// All of them are in memory at the same time.
    const MAX_ROWS: usize = 1_000_000;
    if let Ok(plan) = parse_query(&q)
        && let OutputStage::Rows { limit } = plan.stage
        && limit > MAX_ROWS
    {
        let message = format!("limit is over the maximum of {MAX_ROWS}: split the query by time");
        return Err((StatusCode::BAD_REQUEST, message));
    }
    let fans_out = !local_only && !state.peers.is_empty();
    let (exec_q, topk_limit, rows_limit) = if fans_out {
        prepare_fanout_query(&q)
    } else {
        (q, None, None)
    };
    let call = fans_out.then(|| PeerCall {
        path: "/query",
        content_type: "text/plain",
        body: exec_q.clone(),
    });
    run_federated(
        state,
        call,
        move |db| db.execute_query(&exec_q, QueryOptions::default()),
        move |local, remotes| merge_query_outputs(local, remotes, topk_limit, rows_limit),
    )
    .await
    .map(Json)
}

/// Runs `local` on the data of this node while the peers answer `call`, if there is one, and
/// combines the results with `merge`.
pub async fn run_federated(
    state: Arc<AppState>,
    call: Option<PeerCall>,
    local: impl FnOnce(&Database) -> Result<(QueryOutput, QueryStats), SegmentError> + Send + 'static,
    merge: impl FnOnce(QueryOutput, Vec<QueryOutput>) -> Result<QueryOutput, String> + Send + 'static,
) -> Result<QueryHttpResponse, HttpError> {
    let started = Instant::now();
    let mut peer_tasks = Vec::new();
    if let Some(call) = call {
        for peer in state.peers.iter().cloned() {
            let (call, timeout, auth) =
                (call.clone(), state.peer_timeout, state.auth_token.clone());
            let task = {
                let peer = peer.clone();
                tokio::spawn(async move {
                    query_peer_http(&peer, &call, timeout, auth.as_deref()).await
                })
            };
            peer_tasks.push((peer, task));
        }
    }

    let db = state.store.snapshot();
    let (output, stats) = tokio::task::spawn_blocking(move || local(&db))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let metrics = &state.metrics;
    metrics.queries_total.fetch_add(1, Ordering::Relaxed);
    metrics
        .blocks_scanned
        .fetch_add(stats.blocks_scanned, Ordering::Relaxed);
    metrics.blocks_pruned.fetch_add(
        stats.blocks_total.saturating_sub(stats.blocks_scanned),
        Ordering::Relaxed,
    );
    let mut res = QueryHttpResponse {
        output,
        blocks_total: stats.blocks_total,
        blocks_scanned: stats.blocks_scanned,
        chunks_decompressed: stats.chunks_decompressed,
        bytes_read: stats.bytes_read,
        query_ms: 0.0,
        peers_queried: peer_tasks.len(),
        peers_succeeded: 0,
        partial: false,
        failed_peers: Vec::new(),
    };

    if !peer_tasks.is_empty() {
        let mut remotes = Vec::with_capacity(peer_tasks.len());
        for (peer, task) in peer_tasks {
            let result = match task.await {
                Ok(result) => result,
                Err(e) => Err(format!("peer task panicked: {e}")),
            };
            match result {
                Ok(pr) => {
                    res.blocks_total += pr.blocks_total;
                    res.blocks_scanned += pr.blocks_scanned;
                    res.chunks_decompressed += pr.chunks_decompressed;
                    res.bytes_read += pr.bytes_read;
                    remotes.push(pr.output);
                }
                Err(error) => {
                    metrics.peer_errors.fetch_add(1, Ordering::Relaxed);
                    res.failed_peers.push(PeerFailure { peer, error });
                }
            }
        }
        if state.peer_strict && !res.failed_peers.is_empty() {
            let detail = serde_json::to_string(&res.failed_peers).unwrap_or_default();
            return Err((
                StatusCode::BAD_GATEWAY,
                format!("federated query failed in strict mode: {detail}"),
            ));
        }
        res.peers_succeeded = remotes.len();
        res.partial = !res.failed_peers.is_empty();
        let local = res.output;
        res.output = tokio::task::spawn_blocking(move || merge(local, remotes))
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
    }
    res.query_ms = started.elapsed().as_secs_f64() * 1000.0;
    Ok(res)
}

fn parse_syslog_line(raw: &str) -> ParsedRow {
    let mut severity = severity_to_u8("info");
    let mut rest = raw.trim();
    if let Some(after_lt) = rest.strip_prefix('<')
        && let Some((pri_s, after_gt)) = after_lt.split_once('>')
        && pri_s.bytes().all(|b| b.is_ascii_digit())
        && let Some(pri) = pri_s.parse::<u8>().ok().filter(|&pri| pri < 192)
    {
        severity = match pri & 0x07 {
            0..=2 => severity_to_u8("fatal"),
            3 => severity_to_u8("error"),
            4 => severity_to_u8("warn"),
            5..=6 => severity_to_u8("info"),
            _ => severity_to_u8("debug"),
        };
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
async fn receive_syslog(
    sock: UdpSocket,
    ingest: IngestQueue,
    admission: Arc<Admission>,
    metrics: Arc<Metrics>,
) {
    const MAX_BATCH_BYTES: usize = 4 * 1024 * 1024;
    let mut buf = vec![0u8; 65_535];
    loop {
        let mut received = sock.recv_from(&mut buf).await;
        let mut rows = Vec::new();
        let mut bytes = 0;
        let mut mem_bytes = 0;
        // Takes everything that is waiting, so that a burst is written to disk in one go.
        loop {
            match received {
                Ok((n, _)) => {
                    bytes += n;
                    let text = String::from_utf8_lossy(&buf[..n]);
                    let lines = text.lines().filter(|l| !l.trim().is_empty());
                    for row in lines.map(parse_syslog_line) {
                        mem_bytes += row.mem_bytes();
                        rows.push(row);
                    }
                    if mem_bytes >= MAX_BATCH_BYTES {
                        break;
                    }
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
        let mut batch = Batch::new(rows);
        batch.permit = Some(admission.rows(batch.mem_bytes()).await);
        let count = batch.len();
        // The socket buffer is small: keep reading while the batch is written.
        if ingest.store_unacknowledged(batch).await.is_ok() {
            metrics.count_ingested(count, bytes);
        }
    }
}

pub fn run_serve(cfg: ServeConfig) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(&cfg.db_dir)?;
    let _serving = lock_for_serving(&cfg.db_dir)?.ok_or_else(|| {
        format!(
            "{} is already served by another log0 process",
            cfg.db_dir.display()
        )
    })?;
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

        let admission = Arc::new(Admission::new());
        let mut syslog_task = None;
        if let Some(udp_addr) = cfg.syslog_udp {
            let sock = UdpSocket::bind(&udp_addr)
                .await
                .map_err(|e| format!("cannot receive syslog on {udp_addr}: {e}"))?;
            println!("[log0 serve] syslog UDP listening on {udp_addr}");
            syslog_task = Some(tokio::spawn(receive_syslog(
                sock,
                ingest.clone(),
                admission.clone(),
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
            admission,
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

        let cleanup_task = Some(tokio::spawn(run_cleanup(state.store.clone())));

        let app = Router::new()
            .route("/health", get(health))
            .route("/metrics", get(metrics_handler))
            .merge(ingest::routes())
            .merge(loki_api::routes())
            .route("/internal/flush", post(flush_handler))
            .route("/internal/compact", post(compact_handler))
            .route("/query", get(query_get_handler).post(query_post_handler))
            .layer(middleware::from_fn_with_state(
                state.clone(),
                bearer_auth_middleware,
            ))
            .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
            .with_state(state);

        let listener = TcpListener::bind(&cfg.listen_addr)
            .await
            .map_err(|e| format!("cannot listen on {}: {e}", cfg.listen_addr))?;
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
        for task in [syslog_task, compaction_task, retention_task, cleanup_task]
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
