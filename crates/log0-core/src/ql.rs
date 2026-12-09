// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;

use memchr::memmem;
use regex::bytes::Regex as BytesRegex;
use serde::Serialize;

use crate::query::{Database, QueryOptions, QueryStats};
use crate::segment::SegmentError;
use crate::time::{format_rfc3339_ns, parse_rfc3339_ns};
use crate::types::CellValue;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CmpOp {
    Eq,
    Gt,
    Gte,
    Lt,
    Lte,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Predicate {
    Eq {
        field: String,
        value: String,
    },
    NumCmp {
        field: String,
        op: CmpOp,
        value: i64,
    },
    TsCmp {
        op: CmpOp,
        ts_ns: i64,
    },
    Cidr {
        field: String,
        cidr: String,
    },
    Contains {
        field: String,
        substring: String,
    },
    Regex {
        field: String,
        pattern: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OutputStage {
    Count,
    TopK { k: usize, field: String },
    Histogram { bucket_secs: i64 },
    Rows { limit: usize },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QueryPlan {
    pub filters: Vec<Predicate>,
    pub stage: OutputStage,
}

#[derive(Clone, Debug, Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum QueryOutput {
    Count {
        count: u64,
    },
    TopK {
        entries: Vec<(String, u64)>,
    },
    Histogram {
        total: u64,
        buckets: Vec<(String, u64)>,
    },
    Rows {
        rows: Vec<serde_json::Value>,
    },
}

/// Tokenizes a filter expression respecting double-quoted strings.
fn tokenize_filter(input: &str) -> Result<Vec<String>, SegmentError> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '\\' {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else if ch == '"' {
                cur.push('"');
                in_quotes = false;
            } else {
                cur.push(ch);
            }
        } else if ch == '"' {
            cur.push('"');
            in_quotes = true;
        } else if ch.is_whitespace() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if in_quotes {
        return Err(SegmentError::Invalid(
            "unterminated quoted string in query".into(),
        ));
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    Ok(tokens)
}

fn unquote(s: &str) -> String {
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

fn parse_duration_secs(s: &str) -> Result<i64, SegmentError> {
    let (num_str, mult): (&str, i64) = if let Some(v) = s.strip_suffix('s') {
        (v, 1)
    } else if let Some(v) = s.strip_suffix('m') {
        (v, 60)
    } else if let Some(v) = s.strip_suffix('h') {
        (v, 3_600)
    } else if let Some(v) = s.strip_suffix('d') {
        (v, 86_400)
    } else {
        (s, 1)
    };
    let n = num_str
        .parse::<i64>()
        .map_err(|_| SegmentError::Invalid(format!("invalid duration {s}")))?;
    let secs = n
        .checked_mul(mult)
        .ok_or_else(|| SegmentError::Invalid(format!("duration overflow: {s}")))?;
    if secs <= 0 || secs.checked_mul(1_000_000_000).is_none() {
        return Err(SegmentError::Invalid(format!(
            "duration must be positive and within nanosecond range: {s}"
        )));
    }
    Ok(secs)
}

/// Parses a pipe query string:
///   `<filters> [| count | topk <N> <field> | histogram <interval> | limit <N>]`
pub fn parse_query(input: &str) -> Result<QueryPlan, SegmentError> {
    // Split on top-level `|` outside quotes
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in input.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
            cur.push(ch);
        } else if ch == '|' && !in_quotes {
            parts.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    if in_quotes {
        return Err(SegmentError::Invalid("unterminated quote in query".into()));
    }
    parts.push(cur);

    let filter_str = parts[0].trim();
    let mut filters = Vec::new();
    if !filter_str.is_empty() && filter_str != "*" {
        let toks = tokenize_filter(filter_str)?;
        let mut i = 0;
        while i < toks.len() {
            let tok = &toks[i];
            if tok.eq_ignore_ascii_case("AND") {
                i += 1;
                continue;
            }
            // Support `field in <cidr>` or `field contains <sub`>
            if i + 2 < toks.len() && toks[i + 1].eq_ignore_ascii_case("in") {
                filters.push(Predicate::Cidr {
                    field: tok.clone(),
                    cidr: unquote(&toks[i + 2]),
                });
                i += 3;
                continue;
            }
            if i + 2 < toks.len() && toks[i + 1].eq_ignore_ascii_case("contains") {
                filters.push(Predicate::Contains {
                    field: tok.clone(),
                    substring: unquote(&toks[i + 2]),
                });
                i += 3;
                continue;
            }

            if let Some((f, v)) = tok.split_once("=~") {
                filters.push(Predicate::Regex {
                    field: f.to_string(),
                    pattern: unquote(v),
                });
            } else if let Some((f, v)) = tok.split_once(">=") {
                parse_cmp_pred(f, CmpOp::Gte, &unquote(v), &mut filters)?;
            } else if let Some((f, v)) = tok.split_once("<=") {
                parse_cmp_pred(f, CmpOp::Lte, &unquote(v), &mut filters)?;
            } else if let Some((f, v)) = tok.split_once('>') {
                parse_cmp_pred(f, CmpOp::Gt, &unquote(v), &mut filters)?;
            } else if let Some((f, v)) = tok.split_once('<') {
                parse_cmp_pred(f, CmpOp::Lt, &unquote(v), &mut filters)?;
            } else if let Some((f, v)) = tok.split_once('~') {
                filters.push(Predicate::Contains {
                    field: f.to_string(),
                    substring: unquote(v),
                });
            } else if let Some((f, v)) = tok.split_once('=') {
                filters.push(Predicate::Eq {
                    field: f.to_string(),
                    value: unquote(v),
                });
            } else {
                return Err(SegmentError::Invalid(format!(
                    "cannot parse filter token: {tok}"
                )));
            }
            i += 1;
        }
    }

    let mut stage = OutputStage::Rows { limit: 20 };
    for raw_stage in parts.iter().skip(1) {
        let s = raw_stage.trim();
        if s.is_empty() {
            continue;
        }
        let stoks: Vec<&str> = s.split_whitespace().collect();
        match stoks[0].to_ascii_lowercase().as_str() {
            "count" => stage = OutputStage::Count,
            "stats" => {
                // Accept `stats count()` or `stats count`
                stage = OutputStage::Count;
            }
            "topk" => {
                if stoks.len() < 3 {
                    return Err(SegmentError::Invalid("usage: | topk <N> <field>".into()));
                }
                let k: usize = stoks[1]
                    .parse()
                    .map_err(|_| SegmentError::Invalid("invalid topk N".into()))?;
                if k == 0 || k > 100_000 {
                    return Err(SegmentError::Invalid(
                        "topk N must be between 1 and 100000".into(),
                    ));
                }
                stage = OutputStage::TopK {
                    k,
                    field: stoks[2].to_string(),
                };
            }
            "histogram" => {
                if stoks.len() < 2 {
                    return Err(SegmentError::Invalid(
                        "usage: | histogram <interval>".into(),
                    ));
                }
                let bucket_secs = parse_duration_secs(stoks[1])?;
                stage = OutputStage::Histogram { bucket_secs };
            }
            "limit" => {
                if stoks.len() < 2 {
                    return Err(SegmentError::Invalid("usage: | limit <N>".into()));
                }
                let limit: usize = stoks[1]
                    .parse()
                    .map_err(|_| SegmentError::Invalid("invalid limit N".into()))?;
                stage = OutputStage::Rows { limit };
            }
            other => {
                return Err(SegmentError::Invalid(format!(
                    "unknown pipe stage: {other}"
                )));
            }
        }
    }

    Ok(QueryPlan { filters, stage })
}

fn parse_cmp_pred(
    field: &str,
    op: CmpOp,
    val: &str,
    out: &mut Vec<Predicate>,
) -> Result<(), SegmentError> {
    if field == "ts" {
        let ts_ns = parse_rfc3339_ns(val)
            .or_else(|| val.parse::<i64>().ok())
            .ok_or_else(|| SegmentError::Invalid(format!("invalid timestamp: {val}")))?;
        out.push(Predicate::TsCmp { op, ts_ns });
    } else {
        let num: i64 = val
            .parse()
            .map_err(|_| SegmentError::Invalid(format!("expected integer for {field}: {val}")))?;
        out.push(Predicate::NumCmp {
            field: field.to_string(),
            op,
            value: num,
        });
    }
    Ok(())
}

/// Extracts an anchored literal prefix from a regex like `^/api/v[12]/...` -> `Some("/api/v")`.
fn extract_anchored_prefix(pattern: &str) -> Option<String> {
    let rest = pattern.strip_prefix('^')?;
    let mut pfx = String::new();
    for ch in rest.chars() {
        if matches!(
            ch,
            '[' | ']' | '(' | ')' | '{' | '}' | '.' | '*' | '+' | '?' | '|' | '\\' | '$' | '^'
        ) {
            break;
        }
        pfx.push(ch);
    }
    if pfx.is_empty() { None } else { Some(pfx) }
}

impl Database {
    /// Parses and executes a pipe query string using fast-path vectorized kernels when possible,
    /// falling back to the general block evaluator for arbitrary ad-hoc predicates.
    pub fn execute_query(
        &self,
        query_str: &str,
        opts: QueryOptions,
    ) -> Result<(QueryOutput, QueryStats), SegmentError> {
        let plan = parse_query(query_str)?;
        self.execute_plan(&plan, opts)
    }

    pub fn execute_plan(
        &self,
        plan: &QueryPlan,
        opts: QueryOptions,
    ) -> Result<(QueryOutput, QueryStats), SegmentError> {
        // Fast-path dispatches for Q1-Q10 shapes
        match &plan.stage {
            OutputStage::Count => {
                if let Some((cnt, st)) = self.try_fast_count(&plan.filters, opts)? {
                    return Ok((QueryOutput::Count { count: cnt }, st));
                }
            }
            OutputStage::TopK { k, field } if plan.filters.is_empty() && field == "client_ip" => {
                let (entries, st) = self.query_q8_topk_ip(*k)?;
                return Ok((QueryOutput::TopK { entries }, st));
            }
            OutputStage::Histogram { bucket_secs } if plan.filters.len() == 2 => {
                let mut stream_v = None;
                let mut sev_v = None;
                for p in &plan.filters {
                    if let Predicate::Eq { field, value } = p {
                        if field == "stream" {
                            stream_v = Some(value.as_str());
                        } else if field == "severity" {
                            sev_v = Some(value.as_str());
                        }
                    }
                }
                if let (Some(s), Some(sev)) = (stream_v, sev_v) {
                    let (total, map, st) = self.query_q9_histogram(s, sev, *bucket_secs, opts)?;
                    let buckets = map
                        .into_iter()
                        .map(|(sec, c)| (format_rfc3339_ns(sec * 1_000_000_000), c))
                        .collect();
                    return Ok((QueryOutput::Histogram { total, buckets }, st));
                }
            }
            _ => {}
        }

        // General evaluator for arbitrary ad-hoc queries & row materialization
        self.execute_general(plan, opts)
    }

    fn try_fast_count(
        &self,
        filters: &[Predicate],
        opts: QueryOptions,
    ) -> Result<Option<(u64, QueryStats)>, SegmentError> {
        // Q1 / Q2: single Eq on request_id/trace_id or client_ip
        if filters.len() == 1 {
            match &filters[0] {
                Predicate::Eq { field, value }
                    if matches!(field.as_str(), "request_id" | "trace_id") =>
                {
                    return Ok(Some(self.query_q1_needle(field, value, opts)?));
                }
                Predicate::Eq { field, value } if field == "client_ip" => {
                    return Ok(Some(self.query_q2_exact_ip(value, opts)?));
                }
                Predicate::Contains { field, substring } if field == "msg" => {
                    return Ok(Some(
                        self.query_msg_substrings(&[substring.as_str()], opts)?,
                    ));
                }
                Predicate::Regex { field, pattern } if field == "uri" => {
                    let pfx = extract_anchored_prefix(pattern);
                    return Ok(Some(self.query_q6_uri_regex(
                        pattern,
                        pfx.as_deref(),
                        opts,
                    )?));
                }
                _ => {}
            }
        }

        // Q5: 2 Contains on msg
        if filters.len() == 2 {
            if let (
                Predicate::Contains {
                    field: f1,
                    substring: s1,
                },
                Predicate::Contains {
                    field: f2,
                    substring: s2,
                },
            ) = (&filters[0], &filters[1])
                && f1 == "msg"
                && f2 == "msg"
            {
                return Ok(Some(
                    self.query_msg_substrings(&[s1.as_str(), s2.as_str()], opts)?,
                ));
            }

            // Q7: latency_ms > X AND status >= Y
            let mut min_lat = None;
            let mut min_st = None;
            for p in filters {
                if let Predicate::NumCmp { field, op, value } = p {
                    if field == "latency_ms" && *op == CmpOp::Gt {
                        min_lat = Some(*value);
                    } else if field == "status" && *op == CmpOp::Gte {
                        min_st = Some(*value);
                    }
                }
            }
            if let (Some(ml), Some(ms)) = (min_lat, min_st) {
                return Ok(Some(self.query_q7_numeric_range(ml, ms, opts)?));
            }
        }

        // Q3: ts >= A AND ts < B AND client_ip in CIDR
        if filters.len() == 3 {
            let mut start_ns = None;
            let mut end_ns = None;
            let mut cidr = None;
            for p in filters {
                match p {
                    Predicate::TsCmp {
                        op: CmpOp::Gte,
                        ts_ns,
                    } => start_ns = Some(*ts_ns),
                    Predicate::TsCmp {
                        op: CmpOp::Lt,
                        ts_ns,
                    } => end_ns = Some(*ts_ns),
                    Predicate::Cidr { field, cidr: c } if field == "client_ip" => {
                        cidr = Some(c.as_str());
                    }
                    _ => {}
                }
            }
            if let (Some(s), Some(e), Some(c)) = (start_ns, end_ns, cidr) {
                return Ok(Some(self.query_q3_cidr_window(c, s, e, opts)?));
            }
        }

        // Q10: stream=X AND ts>=A AND ts<B AND latency_ms>M AND msg~S
        if filters.len() == 5 {
            let mut stream = None;
            let mut start_ns = None;
            let mut end_ns = None;
            let mut min_lat = None;
            let mut msg_sub = None;
            for p in filters {
                match p {
                    Predicate::Eq { field, value } if field == "stream" => {
                        stream = Some(value.as_str());
                    }
                    Predicate::TsCmp {
                        op: CmpOp::Gte,
                        ts_ns,
                    } => start_ns = Some(*ts_ns),
                    Predicate::TsCmp {
                        op: CmpOp::Lt,
                        ts_ns,
                    } => end_ns = Some(*ts_ns),
                    Predicate::NumCmp {
                        field,
                        op: CmpOp::Gt,
                        value,
                    } if field == "latency_ms" => {
                        min_lat = Some(*value);
                    }
                    Predicate::Contains { field, substring } if field == "msg" => {
                        msg_sub = Some(substring.as_str());
                    }
                    _ => {}
                }
            }
            if let (Some(st), Some(s), Some(e), Some(ml), Some(ms)) =
                (stream, start_ns, end_ns, min_lat, msg_sub)
            {
                return Ok(Some(self.query_q10_multi_field(st, s, e, ml, ms, opts)?));
            }
        }

        Ok(None)
    }

    fn execute_general(
        &self,
        plan: &QueryPlan,
        opts: QueryOptions,
    ) -> Result<(QueryOutput, QueryStats), SegmentError> {
        let mut stats = QueryStats::default();
        let mut count: u64 = 0;
        let mut topk_map: HashMap<String, u64> = HashMap::new();
        let mut hist_map: BTreeMap<i64, u64> = BTreeMap::new();
        let mut out_rows: Vec<serde_json::Value> = Vec::new();

        // Pre-compile regexes & CIDRs
        let mut compiled_re: Vec<Option<BytesRegex>> = Vec::with_capacity(plan.filters.len());
        let mut compiled_cidr: Vec<Option<(u32, u32)>> = Vec::with_capacity(plan.filters.len());
        for p in &plan.filters {
            match p {
                Predicate::Regex { pattern, .. } => {
                    let re = BytesRegex::new(pattern)
                        .map_err(|e| SegmentError::Invalid(format!("regex: {e}")))?;
                    compiled_re.push(Some(re));
                    compiled_cidr.push(None);
                }
                Predicate::Cidr { cidr, .. } => {
                    let (ip_s, pref_s) = cidr
                        .split_once('/')
                        .ok_or_else(|| SegmentError::Invalid("invalid CIDR".into()))?;
                    let ip: Ipv4Addr = ip_s
                        .parse()
                        .map_err(|_| SegmentError::Invalid("invalid CIDR IP".into()))?;
                    let pref: u32 = pref_s
                        .parse()
                        .map_err(|_| SegmentError::Invalid("invalid CIDR prefix".into()))?;
                    if pref > 32 {
                        return Err(SegmentError::Invalid(format!(
                            "invalid IPv4 CIDR prefix /{pref} (must be 0..=32)"
                        )));
                    }
                    let mask = if pref == 0 { 0 } else { !0u32 << (32 - pref) };
                    compiled_re.push(None);
                    compiled_cidr.push(Some((u32::from(ip) & mask, mask)));
                }
                _ => {
                    compiled_re.push(None);
                    compiled_cidr.push(None);
                }
            }
        }

        let row_limit = match plan.stage {
            OutputStage::Rows { limit } => Some(limit),
            _ => None,
        };

        'seg_loop: for seg in &self.segments {
            for b_idx in 0..seg.manifest.blocks.len() {
                stats.blocks_total += 1;
                let blk_meta = &seg.manifest.blocks[b_idx];

                // Basic ts & stream pruning even in general path
                if opts.enable_zone_maps {
                    let mut pruned = false;
                    for p in &plan.filters {
                        match p {
                            Predicate::TsCmp {
                                op: CmpOp::Gte,
                                ts_ns,
                            } if blk_meta.max_ts_ns < *ts_ns => pruned = true,
                            Predicate::TsCmp {
                                op: CmpOp::Gt,
                                ts_ns,
                            } if blk_meta.max_ts_ns <= *ts_ns => pruned = true,
                            Predicate::TsCmp {
                                op: CmpOp::Lt,
                                ts_ns,
                            } if blk_meta.min_ts_ns >= *ts_ns => pruned = true,
                            Predicate::TsCmp {
                                op: CmpOp::Lte,
                                ts_ns,
                            } if blk_meta.min_ts_ns > *ts_ns => pruned = true,
                            Predicate::Eq { field, value } if field == "stream" => {
                                match seg.stream_index.get(value) {
                                    Some(&sid) if !blk_meta.stream_ids_present.contains(&sid) => {
                                        pruned = true
                                    }
                                    None => pruned = true,
                                    _ => {}
                                }
                            }
                            _ => {}
                        }
                        if pruned {
                            break;
                        }
                    }
                    if pruned {
                        continue;
                    }
                }

                stats.blocks_scanned += 1;
                let blk = seg.read_block(b_idx)?;
                let col_lookup: HashMap<&str, usize> = blk
                    .columns
                    .iter()
                    .enumerate()
                    .map(|(i, (n, _))| (n.as_str(), i))
                    .collect();

                for r in 0..blk.ts.len() {
                    let mut matched = true;
                    for (p_idx, p) in plan.filters.iter().enumerate() {
                        let ok = match p {
                            Predicate::TsCmp { op, ts_ns } => match op {
                                CmpOp::Eq => blk.ts[r] == *ts_ns,
                                CmpOp::Gt => blk.ts[r] > *ts_ns,
                                CmpOp::Gte => blk.ts[r] >= *ts_ns,
                                CmpOp::Lt => blk.ts[r] < *ts_ns,
                                CmpOp::Lte => blk.ts[r] <= *ts_ns,
                            },
                            Predicate::Eq { field, value } => match field.as_str() {
                                "stream" => blk.streams[r] == *value,
                                "severity" => blk.severities[r] == value.as_str(),
                                f => col_lookup
                                    .get(f)
                                    .map(|&ci| blk.columns[ci].1[r].to_lossless_string() == *value)
                                    .unwrap_or(false),
                            },
                            Predicate::NumCmp { field, op, value } => col_lookup
                                .get(field.as_str())
                                .and_then(|&ci| match blk.columns[ci].1[r] {
                                    CellValue::Int64(v) => Some(v),
                                    _ => None,
                                })
                                .map(|v| match op {
                                    CmpOp::Eq => v == *value,
                                    CmpOp::Gt => v > *value,
                                    CmpOp::Gte => v >= *value,
                                    CmpOp::Lt => v < *value,
                                    CmpOp::Lte => v <= *value,
                                })
                                .unwrap_or(false),
                            Predicate::Contains { field, substring } => {
                                let s = match field.as_str() {
                                    "stream" => blk.streams[r].clone(),
                                    f => col_lookup
                                        .get(f)
                                        .map(|&ci| blk.columns[ci].1[r].to_lossless_string())
                                        .unwrap_or_default(),
                                };
                                memmem::find(s.as_bytes(), substring.as_bytes()).is_some()
                            }
                            Predicate::Regex { field, .. } => {
                                let re = compiled_re[p_idx].as_ref().unwrap();
                                col_lookup
                                    .get(field.as_str())
                                    .map(|&ci| {
                                        let s = blk.columns[ci].1[r].to_lossless_string();
                                        re.is_match(s.as_bytes())
                                    })
                                    .unwrap_or(false)
                            }
                            Predicate::Cidr { field, .. } => {
                                let (net, mask) = compiled_cidr[p_idx].unwrap();
                                col_lookup
                                    .get(field.as_str())
                                    .and_then(|&ci| {
                                        blk.columns[ci].1[r]
                                            .to_lossless_string()
                                            .parse::<Ipv4Addr>()
                                            .ok()
                                    })
                                    .map(|ip| (u32::from(ip) & mask) == net)
                                    .unwrap_or(false)
                            }
                        };
                        if !ok {
                            matched = false;
                            break;
                        }
                    }

                    if !matched {
                        continue;
                    }

                    match &plan.stage {
                        OutputStage::Count => count += 1,
                        OutputStage::TopK { field, .. } => {
                            let key = match field.as_str() {
                                "stream" => blk.streams[r].clone(),
                                "severity" => blk.severities[r].to_string(),
                                f => col_lookup
                                    .get(f)
                                    .map(|&ci| blk.columns[ci].1[r].to_lossless_string())
                                    .unwrap_or_default(),
                            };
                            *topk_map.entry(key).or_insert(0) += 1;
                        }
                        OutputStage::Histogram { bucket_secs } => {
                            let b_ns = bucket_secs.checked_mul(1_000_000_000).ok_or_else(|| {
                                SegmentError::Invalid("histogram bucket_secs overflow".into())
                            })?;
                            if b_ns <= 0 {
                                return Err(SegmentError::Invalid(
                                    "histogram bucket_secs must be positive".into(),
                                ));
                            }
                            let b_sec = (blk.ts[r].div_euclid(b_ns)) * *bucket_secs;
                            *hist_map.entry(b_sec).or_insert(0) += 1;
                            count += 1;
                        }
                        OutputStage::Rows { .. } => {
                            let mut obj = serde_json::Map::new();
                            obj.insert(
                                "ts".into(),
                                serde_json::Value::from(format_rfc3339_ns(blk.ts[r])),
                            );
                            obj.insert(
                                "stream".into(),
                                serde_json::Value::from(blk.streams[r].clone()),
                            );
                            obj.insert(
                                "severity".into(),
                                serde_json::Value::from(blk.severities[r]),
                            );
                            for (name, vals) in &blk.columns {
                                match &vals[r] {
                                    CellValue::Null => {}
                                    CellValue::Int64(v) => {
                                        obj.insert(name.clone(), serde_json::Value::from(*v));
                                    }
                                    CellValue::Float64(v) => {
                                        obj.insert(name.clone(), serde_json::Value::from(*v));
                                    }
                                    CellValue::Bool(v) => {
                                        obj.insert(name.clone(), serde_json::Value::from(*v));
                                    }
                                    CellValue::Str(s) => {
                                        obj.insert(
                                            name.clone(),
                                            serde_json::Value::from(s.clone()),
                                        );
                                    }
                                }
                            }
                            out_rows.push(serde_json::Value::Object(obj));
                            if let Some(lim) = row_limit
                                && out_rows.len() >= lim
                            {
                                break 'seg_loop;
                            }
                        }
                    }
                }
            }
        }

        let output = match &plan.stage {
            OutputStage::Count => QueryOutput::Count { count },
            OutputStage::TopK { k, .. } => {
                let mut entries: Vec<(String, u64)> = topk_map.into_iter().collect();
                entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                entries.truncate(*k);
                QueryOutput::TopK { entries }
            }
            OutputStage::Histogram { .. } => {
                let buckets = hist_map
                    .into_iter()
                    .map(|(sec, c)| (format_rfc3339_ns(sec * 1_000_000_000), c))
                    .collect();
                QueryOutput::Histogram {
                    total: count,
                    buckets,
                }
            }
            OutputStage::Rows { .. } => QueryOutput::Rows { rows: out_rows },
        };

        Ok((output, stats))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_canonical_queries() {
        let p1 = parse_query(r#"request_id="needle-1" | count"#).unwrap();
        assert_eq!(p1.stage, OutputStage::Count);
        assert_eq!(p1.filters.len(), 1);

        let p3 = parse_query(
            r#"ts>=2026-01-07T00:00:00Z ts<2026-01-08T00:00:00Z client_ip in 10.24.0.0/16 | count"#,
        )
        .unwrap();
        assert_eq!(p3.filters.len(), 3);

        let p8 = parse_query(r#"* | topk 20 client_ip"#).unwrap();
        assert_eq!(
            p8.stage,
            OutputStage::TopK {
                k: 20,
                field: "client_ip".into()
            }
        );

        let p9 =
            parse_query(r#"stream="edge-eu-01/caddy-waf" severity=error | histogram 5m"#).unwrap();
        assert_eq!(p9.stage, OutputStage::Histogram { bucket_secs: 300 });
    }
}
