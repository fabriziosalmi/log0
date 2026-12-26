// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::path::Path;
use std::time::Instant;

use base64::prelude::{BASE64_STANDARD, Engine as _};
use log0_core::http::{self, Response};
use log0_core::time::parse_rfc3339_ns;
use log0_core::{Database, Endpoint, parse_query, split_pipeline};
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Serialize)]
pub struct OpenObserveExportReport {
    pub rows_exported: u64,
    pub batches_sent: usize,
    pub compressed_bytes_sent: u64,
    pub raw_bytes_sent: u64,
    pub elapsed_ms: f64,
}

fn resolve_openobserve_basic_auth() -> Result<String, String> {
    let user = std::env::var("OPENOBSERVE_USER")
        .or_else(|_| std::env::var("ZO_ROOT_USER_EMAIL"))
        .map_err(|_| {
            "missing OpenObserve user (set OPENOBSERVE_USER or ZO_ROOT_USER_EMAIL)".to_string()
        })?;
    let pass = std::env::var("OPENOBSERVE_PASSWORD")
        .or_else(|_| std::env::var("ZO_ROOT_USER_PASSWORD"))
        .map_err(|_| {
            "missing OpenObserve password (set OPENOBSERVE_PASSWORD or ZO_ROOT_USER_PASSWORD)"
                .to_string()
        })?;
    let token = BASE64_STANDARD.encode(format!("{user}:{pass}"));
    Ok(format!("Basic {token}"))
}

fn post_openobserve_multi_zstd(
    endpoint: &Endpoint,
    org: &str,
    stream_name: &str,
    auth_header: &str,
    ndjson_batch: &[u8],
) -> Result<usize, String> {
    let compressed =
        zstd::bulk::compress(ndjson_batch, 3).map_err(|e| format!("zstd compress failed: {e}"))?;
    let path = format!(
        "/api/{}/{}/_multi",
        org.trim_matches('/'),
        stream_name.trim_matches('/')
    );
    let req_head = format!(
        "POST {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: {auth_header}\r\nContent-Type: application/x-ndjson\r\nContent-Encoding: zstd\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        endpoint.host_header(),
        compressed.len()
    );

    const MAX_OO_RESP_BYTES: u64 = 1024 * 1024;
    let Response { status, body } =
        http::request(endpoint, &req_head, &compressed, MAX_OO_RESP_BYTES)
            .map_err(|e| format!("OpenObserve: {e}"))?;
    if status != 200 {
        let body = String::from_utf8_lossy(&body);
        return Err(format!(
            "OpenObserve POST {path} returned HTTP {status}: {body}"
        ));
    }
    Ok(compressed.len())
}

/// Exports logs from a local `log0` DB (full DB or filtered query) into OpenObserve
/// via `POST /api/{org}/{stream}/_multi` with `Content-Encoding: zstd` and Basic Auth.
pub fn export_to_openobserve(
    db_dir: &Path,
    openobserve_url: &str,
    org: &str,
    stream_name: &str,
    query_filter: Option<&str>,
    batch_rows: usize,
) -> Result<OpenObserveExportReport, Box<dyn std::error::Error>> {
    let t0 = Instant::now();
    let endpoint = Endpoint::parse(openobserve_url, 5080)?;
    let auth_header = resolve_openobserve_basic_auth()?;
    let db = Database::open(db_dir)?;
    if let Some((dir, e)) = db.unreadable.first() {
        return Err(format!(
            "nothing was exported: {} cannot be read: {e}",
            dir.display()
        )
        .into());
    }
    let batch_cap = batch_rows.max(1);

    let mut rows_exported = 0u64;
    let mut batches_sent = 0usize;
    let mut compressed_bytes_sent = 0u64;
    let mut raw_bytes_sent = 0u64;
    let mut batch_buf: Vec<u8> = Vec::with_capacity(256 * 1024);
    let mut batch_count = 0usize;

    let mut flush_batch = |buf: &mut Vec<u8>, cnt: &mut usize| -> Result<(), String> {
        if *cnt == 0 {
            return Ok(());
        }
        let cbytes = post_openobserve_multi_zstd(&endpoint, org, stream_name, &auth_header, buf)?;
        raw_bytes_sent += buf.len() as u64;
        compressed_bytes_sent += cbytes as u64;
        batches_sent += 1;
        buf.clear();
        *cnt = 0;
        Ok(())
    };

    let filters = match query_filter {
        Some(q) if split_pipeline(q)?.len() > 1 => {
            return Err("--query takes only a filter here, without pipe stages".into());
        }
        Some(q) => parse_query(q)?.filters,
        None => Vec::new(),
    };
    db.for_each_row(
        &filters,
        |mut row| -> Result<(), Box<dyn std::error::Error>> {
            if let Value::Object(obj) = &mut row
                && let Some(ts_ns) = obj
                    .get("ts")
                    .and_then(Value::as_str)
                    .and_then(parse_rfc3339_ns)
            {
                obj.insert("_timestamp".to_string(), Value::from(ts_ns / 1_000));
            }
            serde_json::to_writer(&mut batch_buf, &row)?;
            batch_buf.push(b'\n');
            rows_exported += 1;
            batch_count += 1;
            if batch_count >= batch_cap {
                flush_batch(&mut batch_buf, &mut batch_count)?;
            }
            Ok(())
        },
    )?;

    flush_batch(&mut batch_buf, &mut batch_count)?;

    Ok(OpenObserveExportReport {
        rows_exported,
        batches_sent,
        compressed_bytes_sent,
        raw_bytes_sent,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}
