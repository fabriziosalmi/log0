// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use log0_core::{OutputStage, QueryOutput, parse_query, split_pipeline};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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

/// Normalizes `http://host:port/` or `host:port` to `host:port`, rejecting `https://`
/// explicitly rather than silently downgrading to plaintext TCP.
pub fn normalize_peer_addr(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.starts_with("https://") {
        return Err(format!(
            "HTTPS peer '{trimmed}' is not supported without TLS; use http:// over a private/mesh network or TLS proxy"
        ));
    }
    let no_scheme = trimmed.strip_prefix("http://").unwrap_or(trimmed);
    Ok(no_scheme.trim_end_matches('/').to_string())
}

/// Rewrites `| topk K field` with an oversampled `K` during multi-node fan-out
/// so heavy hitters that rank just outside local top-K are still merged accurately.
/// Returns `(fanout_query, final_topk_limit, final_rows_limit)`.
pub fn prepare_fanout_query(q: &str) -> (String, Option<usize>, Option<usize>) {
    // An invalid query is forwarded as is: local execution reports the error.
    let (Ok(plan), Ok(parts)) = (parse_query(q), split_pipeline(q)) else {
        return (q.to_string(), None, None);
    };
    match plan.stage {
        OutputStage::TopK { k, field } => {
            // 100_000 is the parser's own ceiling for topk.
            let oversample = k.saturating_mul(8).clamp(256, 100_000);
            let rewritten = format!("{}| topk {oversample} {field}", parts[0]);
            (rewritten, Some(k), None)
        }
        OutputStage::Rows { limit } => (q.to_string(), None, Some(limit)),
        _ => (q.to_string(), None, None),
    }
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
        let end = pos
            .checked_add(chunk_len)
            .ok_or_else(|| "chunked response length overflow".to_string())?;
        let slice = raw
            .get(pos..end)
            .ok_or_else(|| "truncated chunked response body".to_string())?;
        out.extend_from_slice(slice);
        pos = end;
        if pos.checked_add(2).is_some_and(|e| e <= raw.len()) && &raw[pos..pos + 2] == b"\r\n" {
            pos += 2;
        }
    }
    Ok(out)
}

/// A request that a peer answers with a `PeerQueryResponse` about its own data only.
#[derive(Clone, Debug)]
pub struct PeerCall {
    pub path: &'static str,
    pub content_type: &'static str,
    pub body: String,
}

/// Sends a `POST` over HTTP/1.1 to a single peer, with a timeout.
pub async fn query_peer_http(
    peer_addr: &str,
    call: &PeerCall,
    timeout: Duration,
    auth_token: Option<&str>,
) -> Result<PeerQueryResponse, String> {
    const MAX_PEER_RESP_BYTES: u64 = 64 * 1024 * 1024;
    let addr = normalize_peer_addr(peer_addr)?;
    let body_bytes = call.body.as_bytes();
    let auth_hdr = match auth_token {
        Some(tok) if !tok.is_empty() => format!("Authorization: Bearer {tok}\r\n"),
        _ => String::new(),
    };
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {}\r\n{auth_hdr}X-Log0-Local-Only: 1\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        call.path,
        call.content_type,
        body_bytes.len()
    );

    tokio::time::timeout(timeout, async move {
        let mut stream = tokio::net::TcpStream::connect(&addr)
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
            .take(MAX_PEER_RESP_BYTES + 1)
            .read_to_end(&mut resp)
            .await
            .map_err(|e| format!("read from {addr} failed: {e}"))?;
        if resp.len() as u64 > MAX_PEER_RESP_BYTES {
            return Err(format!(
                "peer {addr} response exceeded {MAX_PEER_RESP_BYTES} bytes"
            ));
        }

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
        // Not reachable from the query language that `/query` accepts.
        QueryOutput::Series { .. } => Err("series cannot be merged".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fanout_query_rewrite() {
        // The implicit default limit also applies to the merged result.
        assert_eq!(prepare_fanout_query("status>=500").2, Some(20));
        assert_eq!(prepare_fanout_query("* | limit 7").2, Some(7));

        let (q, k, _) = prepare_fanout_query("* | topk 5 uri");
        assert_eq!((q.as_str(), k), ("* | topk 256 uri", Some(5)));
        let (q, k, _) = prepare_fanout_query("* | topk 50000 uri");
        assert_eq!((q.as_str(), k), ("* | topk 100000 uri", Some(50_000)));

        let quoted = r#"msg~"x | topk 5 uri""#;
        assert_eq!(prepare_fanout_query(quoted).0, quoted);
    }
}
