// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::Ipv4Addr;
use std::path::Path;

use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::prng::parse_rfc3339_ns;
use crate::schema::{HistogramSummary, Manifest, OracleResult, TopKEntry};

fn parse_ipv4_cidr(cidr: &str) -> Result<(u32, u32), Box<dyn std::error::Error>> {
    let (ip_str, prefix_str) = cidr.split_once('/').ok_or("invalid CIDR")?;
    let ip: Ipv4Addr = ip_str.parse()?;
    let prefix: u32 = prefix_str.parse()?;
    let mask = if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    };
    Ok((u32::from(ip) & mask, mask))
}

#[inline]
fn ip_in_cidr(ip_str: &str, network: u32, mask: u32) -> bool {
    match ip_str.parse::<Ipv4Addr>() {
        Ok(ip) => (u32::from(ip) & mask) == network,
        Err(_) => false,
    }
}

pub fn run_oracle(
    data_path: &Path,
    manifest: &Manifest,
) -> Result<OracleResult, Box<dyn std::error::Error>> {
    let qp = &manifest.query_params;
    let (cidr_net, cidr_mask) = parse_ipv4_cidr(&qp.q3_cidr)?;
    let q6_re = Regex::new(&qp.q6_uri_regex)?;

    let file = File::open(data_path)?;
    let mut reader = BufReader::with_capacity(1024 * 1024, file);
    let mut line = String::with_capacity(1024);

    let mut rows_scanned: u64 = 0;
    let mut q1_count: u64 = 0;
    let mut q2_count: u64 = 0;
    let mut q3_count: u64 = 0;
    let mut q4_count: u64 = 0;
    let mut q5_count: u64 = 0;
    let mut q6_count: u64 = 0;
    let mut q7_count: u64 = 0;
    let mut q8_ip_counts: HashMap<String, u64> = HashMap::with_capacity(32_768);
    let mut q9_buckets: BTreeMap<i64, u64> = BTreeMap::new();
    let mut q9_total: u64 = 0;
    let mut q10_count: u64 = 0;

    let bucket_ns = qp.q9_bucket_secs * 1_000_000_000;

    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(&['\n', '\r'][..]);
        if trimmed.is_empty() {
            continue;
        }

        let val: Value = serde_json::from_str(trimmed)?;
        let obj = val.as_object().ok_or("row is not a JSON object")?;
        rows_scanned += 1;

        let ts_str = obj.get("ts").and_then(Value::as_str).ok_or("missing ts")?;
        let ts_ns = parse_rfc3339_ns(ts_str).ok_or("invalid ts")?;
        let stream = obj.get("stream").and_then(Value::as_str).unwrap_or("");
        let severity = obj.get("severity").and_then(Value::as_str).unwrap_or("");
        let client_ip = obj.get("client_ip").and_then(Value::as_str).unwrap_or("");
        let uri = obj.get("uri").and_then(Value::as_str).unwrap_or("");
        let msg = obj.get("msg").and_then(Value::as_str).unwrap_or("");
        let latency_ms = obj.get("latency_ms").and_then(Value::as_i64).unwrap_or(0);
        let status = obj.get("status").and_then(Value::as_i64).unwrap_or(0);

        // Q1: Needle lookup
        if let Some(needle) = obj.get(&qp.q1_needle_field).and_then(Value::as_str)
            && needle == qp.q1_needle_value
        {
            q1_count += 1;
        }

        // Q2: Exact IP match
        if client_ip == qp.q2_exact_ip {
            q2_count += 1;
        }

        // Q3: IP CIDR in 24h window
        if ts_ns >= qp.q3_window_start_ns
            && ts_ns < qp.q3_window_end_ns
            && ip_in_cidr(client_ip, cidr_net, cidr_mask)
        {
            q3_count += 1;
        }

        // Q4: Static log phrase
        if msg.contains(&qp.q4_static_phrase) {
            q4_count += 1;
        }

        // Q5: Rare substring match (both tokens present)
        if msg.contains(&qp.q5_substring_a) && msg.contains(&qp.q5_substring_b) {
            q5_count += 1;
        }

        // Q6: URI regex
        if q6_re.is_match(uri) {
            q6_count += 1;
        }

        // Q7: Numeric range (latency_ms > min AND status >= min)
        if latency_ms > qp.q7_min_latency_ms && status >= qp.q7_min_status {
            q7_count += 1;
        }

        // Q8: High-cardinality top-k client_ip
        if let Some(cnt) = q8_ip_counts.get_mut(client_ip) {
            *cnt += 1;
        } else {
            q8_ip_counts.insert(client_ip.to_string(), 1);
        }

        // Q9: Time-bucket histogram (5m) with stream + severity filter
        if stream == qp.q9_stream && severity == qp.q9_severity {
            let bucket_sec = (ts_ns.div_euclid(bucket_ns)) * qp.q9_bucket_secs;
            *q9_buckets.entry(bucket_sec).or_insert(0) += 1;
            q9_total += 1;
        }

        // Q10: Multi-field boolean predicate
        if stream == qp.q10_stream
            && ts_ns >= qp.q10_window_start_ns
            && ts_ns < qp.q10_window_end_ns
            && latency_ms > qp.q10_min_latency_ms
            && msg.contains(&qp.q10_msg_substring)
        {
            q10_count += 1;
        }
    }

    let mut topk: Vec<TopKEntry> = q8_ip_counts
        .into_iter()
        .map(|(key, count)| TopKEntry { key, count })
        .collect();
    topk.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
    topk.truncate(qp.q8_topk);

    let mut hist_hasher = Sha256::new();
    let mut sample_first_5 = Vec::with_capacity(5);
    for (idx, (b_sec, cnt)) in q9_buckets.iter().enumerate() {
        hist_hasher.update(b_sec.to_le_bytes());
        hist_hasher.update(cnt.to_le_bytes());
        if idx < 5 {
            sample_first_5.push((*b_sec, *cnt));
        }
    }

    Ok(OracleResult {
        corpus: manifest.corpus,
        tier: manifest.tier,
        rows_scanned,
        q1_needle_count: q1_count,
        q2_exact_ip_count: q2_count,
        q3_cidr_24h_count: q3_count,
        q4_static_phrase_count: q4_count,
        q5_rare_substring_count: q5_count,
        q6_uri_regex_count: q6_count,
        q7_numeric_range_count: q7_count,
        q8_topk_client_ip: topk,
        q9_time_histogram: HistogramSummary {
            total_matched_rows: q9_total,
            non_empty_buckets: q9_buckets.len(),
            buckets_sha256: format!("{:x}", hist_hasher.finalize()),
            sample_first_5,
        },
        q10_multi_field_count: q10_count,
    })
}
