// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::{Duration, Instant};

use log0_core::time::format_rfc3339_ns;
use log0_core::{Database, QueryOptions, QueryOutput};
use serde::Serialize;
use serde_json::{Map, Value};

#[derive(Debug, Serialize)]
pub struct OpenObserveExportReport {
    pub rows_exported: u64,
    pub batches_sent: usize,
    pub compressed_bytes_sent: u64,
    pub raw_bytes_sent: u64,
    pub elapsed_ms: f64,
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn parse_http_host_port(url: &str) -> Result<String, String> {
    let trimmed = url.trim().trim_end_matches('/');
    if trimmed.starts_with("https://") {
        return Err(
            "HTTPS OpenObserve endpoints are not yet enabled in the minimal HTTP client; use http:// or a local TLS tunnel"
                .into(),
        );
    }
    let rest = trimmed.strip_prefix("http://").unwrap_or(trimmed);
    if rest.is_empty() || rest.contains('/') {
        return Err(format!(
            "invalid OpenObserve URL '{url}' (expected http://host:port)"
        ));
    }
    if rest.contains(':') {
        Ok(rest.to_string())
    } else {
        Ok(format!("{rest}:5080"))
    }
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
    let token = base64_encode(format!("{user}:{pass}").as_bytes());
    Ok(format!("Basic {token}"))
}

fn post_openobserve_multi_zstd(
    host_port: &str,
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
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nAuthorization: {auth_header}\r\nContent-Type: application/x-ndjson\r\nContent-Encoding: zstd\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        compressed.len()
    );

    let mut conn = TcpStream::connect(host_port)
        .map_err(|e| format!("connect OpenObserve {host_port} failed: {e}"))?;
    conn.set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| e.to_string())?;
    conn.set_write_timeout(Some(Duration::from_secs(60)))
        .map_err(|e| e.to_string())?;
    conn.write_all(req_head.as_bytes())
        .map_err(|e| format!("write headers failed: {e}"))?;
    conn.write_all(&compressed)
        .map_err(|e| format!("write body failed: {e}"))?;
    conn.flush().map_err(|e| format!("flush failed: {e}"))?;

    const MAX_OO_RESP_BYTES: u64 = 1024 * 1024;
    let mut resp = Vec::with_capacity(1024);
    conn.take(MAX_OO_RESP_BYTES + 1)
        .read_to_end(&mut resp)
        .map_err(|e| format!("read response failed: {e}"))?;
    if resp.len() as u64 > MAX_OO_RESP_BYTES {
        return Err("OpenObserve response exceeded 1 MiB limit".into());
    }

    let header_end = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| format!("malformed HTTP response from {host_port}"))?;
    let head = std::str::from_utf8(&resp[..header_end])
        .map_err(|e| format!("invalid response header utf8: {e}"))?;
    let status_code = head
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status_code != 200 {
        let body = String::from_utf8_lossy(&resp[header_end + 4..]);
        return Err(format!(
            "OpenObserve POST {path} returned HTTP {status_code}: {body}"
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
    let host_port = parse_http_host_port(openobserve_url)?;
    let auth_header = resolve_openobserve_basic_auth()?;
    let db = Database::open(db_dir)?;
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
        let cbytes = post_openobserve_multi_zstd(&host_port, org, stream_name, &auth_header, buf)?;
        raw_bytes_sent += buf.len() as u64;
        compressed_bytes_sent += cbytes as u64;
        batches_sent += 1;
        buf.clear();
        *cnt = 0;
        Ok(())
    };

    if let Some(filter) = query_filter {
        let q = format!("{filter} | limit 10000000");
        let (out, _stats) = db.execute_query(&q, QueryOptions::default())?;
        if let QueryOutput::Rows { rows } = out {
            for mut row in rows {
                if let Value::Object(ref mut obj) = row
                    && let Some(ts_str) = obj.get("ts").and_then(|v| v.as_str())
                    && let Some(ts_ns) = log0_core::time::parse_rfc3339_ns(ts_str)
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
            }
        }
    } else {
        for seg in &db.segments {
            for b_idx in 0..seg.manifest.blocks.len() {
                let blk = seg.read_block(b_idx)?;
                for i in 0..blk.ts.len() {
                    let mut obj = Map::with_capacity(blk.columns.len() + 4);
                    obj.insert("_timestamp".to_string(), Value::from(blk.ts[i] / 1_000));
                    obj.insert(
                        "ts".to_string(),
                        Value::String(format_rfc3339_ns(blk.ts[i])),
                    );
                    obj.insert("stream".to_string(), Value::String(blk.streams[i].clone()));
                    obj.insert(
                        "severity".to_string(),
                        Value::String(blk.severities[i].to_string()),
                    );
                    for (col_name, vals) in &blk.columns {
                        if !matches!(vals[i], log0_core::CellValue::Null) {
                            obj.insert(
                                col_name.clone(),
                                Value::String(vals[i].to_lossless_string()),
                            );
                        }
                    }
                    serde_json::to_writer(&mut batch_buf, &Value::Object(obj))?;
                    batch_buf.push(b'\n');
                    rows_exported += 1;
                    batch_count += 1;
                    if batch_count >= batch_cap {
                        flush_batch(&mut batch_buf, &mut batch_count)?;
                    }
                }
            }
        }
    }

    flush_batch(&mut batch_buf, &mut batch_count)?;

    Ok(OpenObserveExportReport {
        rows_exported,
        batches_sent,
        compressed_bytes_sent,
        raw_bytes_sent,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}
