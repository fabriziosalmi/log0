// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::time::Duration;

use log0_core::http::{Response, check_end, tls_config};
use log0_core::{Endpoint, OutputStage, QueryOutput, parse_query, split_pipeline};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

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

/// A request that a peer answers with a `PeerQueryResponse` about its own data only.
#[derive(Clone, Debug)]
pub struct PeerCall {
    pub path: &'static str,
    pub content_type: &'static str,
    pub body: String,
}

/// Sends a `POST` to a single peer, with a timeout.
pub async fn query_peer(
    peer: &Endpoint,
    call: &PeerCall,
    timeout: Duration,
    auth_token: Option<&str>,
) -> Result<PeerQueryResponse, String> {
    let auth_hdr = match auth_token {
        Some(tok) if !tok.is_empty() => format!("Authorization: Bearer {tok}\r\n"),
        _ => String::new(),
    };
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: {}\r\n{auth_hdr}X-Log0-Local-Only: 1\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
        call.path,
        peer.host_header(),
        call.content_type,
        call.body.len(),
        call.body,
    );
    let answer = async {
        let tcp = TcpStream::connect((peer.host.as_str(), peer.port))
            .await
            .map_err(|e| format!("connect {peer} failed: {e}"))?;
        let response = if peer.tls {
            let tls = async {
                let connector = TlsConnector::from(tls_config()?);
                connector.connect(peer.server_name()?, tcp).await
            };
            let tls = tls
                .await
                .map_err(|e| format!("TLS with {peer} failed: {e}"))?;
            exchange(tls, &req).await
        } else {
            exchange(tcp, &req).await
        };
        let Response { status, body } = response.map_err(|e| format!("peer {peer}: {e}"))?;
        if status != 200 {
            let msg = String::from_utf8_lossy(&body);
            return Err(format!("peer {peer} returned HTTP {status}: {msg}"));
        }
        serde_json::from_slice(&body).map_err(|e| format!("invalid JSON from {peer}: {e}"))
    };
    tokio::time::timeout(timeout, answer)
        .await
        .unwrap_or_else(|_| {
            let ms = timeout.as_millis();
            Err(format!("peer {peer} timed out after {ms} ms"))
        })
}

async fn exchange(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    request: &str,
) -> io::Result<Response> {
    const MAX_PEER_RESP_BYTES: u64 = 64 * 1024 * 1024;
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let mut raw = Vec::with_capacity(4096);
    let mut limited = stream.take(MAX_PEER_RESP_BYTES + 1);
    let closed_cleanly = check_end(limited.read_to_end(&mut raw).await.map(|_| ()))?;
    if raw.len() as u64 > MAX_PEER_RESP_BYTES {
        return Err(io::Error::other(format!(
            "the response is over {MAX_PEER_RESP_BYTES} bytes"
        )));
    }
    Response::parse(&raw, closed_cleanly)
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
