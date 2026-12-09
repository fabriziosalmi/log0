// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Corpus {
    InfraWaf,
    AppJson,
}

impl Corpus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Corpus::InfraWaf => "infra-waf",
            Corpus::AppJson => "app-json",
        }
    }

    pub fn needle_field(&self) -> &'static str {
        match self {
            Corpus::InfraWaf => "request_id",
            Corpus::AppJson => "trace_id",
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tier {
    Tiny,
    Smoke,
    Dev,
    Scale,
}

impl Tier {
    pub fn row_count(&self) -> u64 {
        match self {
            Tier::Tiny => 100_000,
            Tier::Smoke => 1_000_000,
            Tier::Dev => 10_000_000,
            Tier::Scale => 50_000_000,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Tier::Tiny => "tiny",
            Tier::Smoke => "smoke",
            Tier::Dev => "dev",
            Tier::Scale => "scale",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QueryParams {
    pub q1_needle_field: String,
    pub q1_needle_value: String,
    pub q2_exact_ip: String,
    pub q3_cidr: String,
    pub q3_window_start_ns: i64,
    pub q3_window_end_ns: i64,
    pub q4_static_phrase: String,
    pub q5_substring_a: String,
    pub q5_substring_b: String,
    pub q6_uri_regex: String,
    pub q7_min_latency_ms: i64,
    pub q7_min_status: i64,
    pub q8_topk: usize,
    pub q9_stream: String,
    pub q9_severity: String,
    pub q9_bucket_secs: i64,
    pub q10_stream: String,
    pub q10_window_start_ns: i64,
    pub q10_window_end_ns: i64,
    pub q10_min_latency_ms: i64,
    pub q10_msg_substring: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Manifest {
    pub corpus: Corpus,
    pub tier: Tier,
    pub seed: u64,
    pub rows: u64,
    pub bytes: u64,
    pub sha256: String,
    pub start_ts_ns: i64,
    pub end_ts_ns: i64,
    pub data_file: String,
    pub query_params: QueryParams,
}

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct TopKEntry {
    pub key: String,
    pub count: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct HistogramSummary {
    pub total_matched_rows: u64,
    pub non_empty_buckets: usize,
    pub buckets_sha256: String,
    pub sample_first_5: Vec<(i64, u64)>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct OracleResult {
    pub corpus: Corpus,
    pub tier: Tier,
    pub rows_scanned: u64,
    pub q1_needle_count: u64,
    pub q2_exact_ip_count: u64,
    pub q3_cidr_24h_count: u64,
    pub q4_static_phrase_count: u64,
    pub q5_rare_substring_count: u64,
    pub q6_uri_regex_count: u64,
    pub q7_numeric_range_count: u64,
    pub q8_topk_client_ip: Vec<TopKEntry>,
    pub q9_time_histogram: HistogramSummary,
    pub q10_multi_field_count: u64,
}
