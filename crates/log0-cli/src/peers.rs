use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use log0_core::QueryOutput;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerFailure {
    pub peer: String,
    pub error: String,
}

#[derive(Debug, Deserialize)]
pub struct PeerQueryResponse {
    pub output: QueryOutput,
    pub blocks_total: u64,
    pub blocks_scanned: u64,
    pub chunks_decompressed: u64,
    pub bytes_read: u64,
}

/// Normalizes `http://host:port/` or `host:port` to `host:port`.
pub fn normalize_peer_addr(raw: &str) -> String {
    let trimmed = raw.trim();
    let no_scheme = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed);
    no_scheme.trim_end_matches('/').to_string()
}

/// Rewrites `| topk K field` with an oversampled `K` during multi-node fan-out
/// so heavy hitters that rank just outside local top-K are still merged accurately.
/// Returns `(fanout_query, final_topk_limit, final_rows_limit)`.
pub fn prepare_fanout_query(q: &str) -> (String, Option<usize>, Option<usize>) {
    if let Some(pipe_idx) = q.rfind('|') {
        let prefix = &q[..pipe_idx];
        let stage = q[pipe_idx + 1..].trim();
        let parts: Vec<&str> = stage.split_whitespace().collect();
        if parts.len() == 3
            && parts[0].eq_ignore_ascii_case("topk")
            && let Ok(k) = parts[1].parse::<usize>()
        {
            let oversample = k.saturating_mul(8).max(256);
            let rewritten = format!("{prefix}| topk {oversample} {}", parts[2]);
            return (rewritten, Some(k), None);
        }
        if parts.len() == 2
            && parts[0].eq_ignore_ascii_case("limit")
            && let Ok(limit) = parts[1].parse::<usize>()
        {
            return (q.to_string(), None, Some(limit));
        }
    }
    (q.to_string(), None, None)
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut pos = 0usize;
    while pos < raw.len() {
        let rel_crlf = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "malformed chunked response (missing CRLF)".to_string())?;
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_crlf])
            .map_err(|e| format!("invalid chunk size utf8: {e}"))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|e| format!("invalid chunk hex '{size_hex}': {e}"))?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > raw.len() {
            return Err("truncated chunked response body".to_string());
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if pos + 2 <= raw.len() && &raw[pos..pos + 2] == b"\r\n" {
            pos += 2;
        }
    }
    Ok(out)
}

/// Executes a local-only HTTP/1.1 `POST /query` against a single peer with timeout.
pub async fn query_peer_http(
    peer_addr: &str,
    query: &str,
    timeout: Duration,
) -> Result<PeerQueryResponse, String> {
    let addr = normalize_peer_addr(peer_addr);
    let body_bytes = query.as_bytes();
    let req = format!(
        "POST /query HTTP/1.1\r\nHost: {addr}\r\nContent-Type: text/plain\r\nX-Log0-Local-Only: 1\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body_bytes.len()
    );

    tokio::time::timeout(timeout, async move {
        let mut stream = TcpStream::connect(&addr)
            .await
            .map_err(|e| format!("connect {addr} failed: {e}"))?;
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("write headers to {addr} failed: {e}"))?;
        stream
            .write_all(body_bytes)
            .await
            .map_err(|e| format!("write body to {addr} failed: {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("flush to {addr} failed: {e}"))?;

        let mut resp = Vec::with_capacity(4096);
        stream
            .read_to_end(&mut resp)
            .await
            .map_err(|e| format!("read from {addr} failed: {e}"))?;

        let header_end = resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| format!("malformed HTTP response from {addr}"))?;
        let head = std::str::from_utf8(&resp[..header_end])
            .map_err(|e| format!("invalid header utf8 from {addr}: {e}"))?;
        let status_line = head.lines().next().unwrap_or("");
        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let is_chunked = head.lines().any(|l| {
            let lower = l.to_ascii_lowercase();
            lower.starts_with("transfer-encoding:") && lower.contains("chunked")
        });

        let raw_body = &resp[header_end + 4..];
        let body = if is_chunked {
            decode_chunked_body(raw_body)?
        } else {
            raw_body.to_vec()
        };

        if status_code != 200 {
            let msg = String::from_utf8_lossy(&body);
            return Err(format!("peer {addr} returned HTTP {status_code}: {msg}"));
        }

        serde_json::from_slice::<PeerQueryResponse>(&body)
            .map_err(|e| format!("invalid JSON from {addr}: {e}"))
    })
    .await
    .map_err(|_| {
        format!(
            "peer {peer_addr} timed out after {} ms",
            timeout.as_millis()
        )
    })?
}

/// Deterministically merges local + peer `QueryOutput` results.
pub fn merge_query_outputs(
    local: QueryOutput,
    remotes: Vec<QueryOutput>,
    topk_limit: Option<usize>,
    rows_limit: Option<usize>,
) -> Result<QueryOutput, String> {
    match local {
        QueryOutput::Count { mut count } => {
            for r in remotes {
                match r {
                    QueryOutput::Count { count: c } => count = count.saturating_add(c),
                    _ => return Err("mismatched peer output variant for Count".into()),
                }
            }
            Ok(QueryOutput::Count { count })
        }
        QueryOutput::TopK { entries } => {
            let mut acc: HashMap<String, u64> = HashMap::with_capacity(entries.len() * 2);
            for (k, v) in entries {
                *acc.entry(k).or_insert(0) += v;
            }
            for r in remotes {
                match r {
                    QueryOutput::TopK { entries: re } => {
                        for (k, v) in re {
                            *acc.entry(k).or_insert(0) += v;
                        }
                    }
                    _ => return Err("mismatched peer output variant for TopK".into()),
                }
            }
            let mut merged: Vec<(String, u64)> = acc.into_iter().collect();
            merged.sort_by(|a, b| Reverse(a.1).cmp(&Reverse(b.1)).then_with(|| a.0.cmp(&b.0)));
            if let Some(k) = topk_limit {
                merged.truncate(k);
            }
            Ok(QueryOutput::TopK { entries: merged })
        }
        QueryOutput::Histogram { mut total, buckets } => {
            let mut acc: BTreeMap<String, u64> = BTreeMap::new();
            for (b, c) in buckets {
                *acc.entry(b).or_insert(0) += c;
            }
            for r in remotes {
                match r {
                    QueryOutput::Histogram {
                        total: rt,
                        buckets: rb,
                    } => {
                        total = total.saturating_add(rt);
                        for (b, c) in rb {
                            *acc.entry(b).or_insert(0) += c;
                        }
                    }
                    _ => return Err("mismatched peer output variant for Histogram".into()),
                }
            }
            Ok(QueryOutput::Histogram {
                total,
                buckets: acc.into_iter().collect(),
            })
        }
        QueryOutput::Rows { mut rows } => {
            for r in remotes {
                match r {
                    QueryOutput::Rows { rows: mut rr } => rows.append(&mut rr),
                    _ => return Err("mismatched peer output variant for Rows".into()),
                }
            }
            rows.sort_by(|a, b| {
                let ta = a.get("ts").and_then(|v| v.as_str()).unwrap_or("");
                let tb = b.get("ts").and_then(|v| v.as_str()).unwrap_or("");
                ta.cmp(tb)
            });
            if let Some(lim) = rows_limit {
                rows.truncate(lim);
            }
            Ok(QueryOutput::Rows { rows })
        }
    }
}
