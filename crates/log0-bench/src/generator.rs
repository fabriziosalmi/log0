// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::fmt::Write as FmtWrite;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::prng::{SplitMix64, write_rfc3339_ns};
use crate::schema::{Corpus, Manifest, QueryParams, Tier};

const START_TS_NS: i64 = 1_767_225_600_000_000_000; // 2026-01-01T00:00:00Z
const SEVEN_DAYS_NS: i64 = 7 * 86_400 * 1_000_000_000;
const ONE_DAY_NS: i64 = 86_400 * 1_000_000_000;

const Q2_EXACT_IP: &str = "198.51.100.77";
const Q3_CIDR: &str = "10.24.0.0/16";
const Q4_PHRASE: &str = "upstream timed out";
const Q5_SUB_A: &str = "deadlock";
const Q5_SUB_B: &str = "retry";
const Q6_REGEX: &str = r"^/api/v[12]/orders/[0-9]+$";

const INFRA_STREAMS: &[&str] = &[
    "edge-eu-01/caddy-waf",
    "edge-eu-02/caddy-waf",
    "edge-eu-03/nginx-gw",
    "edge-eu-04/nginx-gw",
    "edge-us-01/caddy-waf",
    "edge-us-02/caddy-waf",
    "edge-us-03/cloudflare-edge",
    "edge-us-04/cloudflare-edge",
    "edge-ap-01/nginx-gw",
    "edge-ap-02/caddy-waf",
    "edge-sa-01/caddy-waf",
    "edge-uk-01/nginx-gw",
    "edge-de-01/caddy-waf",
    "edge-it-01/caddy-waf",
    "edge-fr-01/nginx-gw",
    "edge-nl-01/cloudflare-edge",
];

const APP_STREAMS: &[&str] = &[
    "prod-eu/orders-api",
    "prod-eu/payments-svc",
    "prod-eu/auth-svc",
    "prod-eu/billing-worker",
    "prod-eu/catalog-api",
    "prod-eu/search-gateway",
    "prod-us/orders-api",
    "prod-us/payments-svc",
    "prod-us/auth-svc",
    "prod-us/billing-worker",
    "prod-us/catalog-api",
    "prod-us/search-gateway",
    "staging-eu/orders-api",
    "staging-eu/payments-svc",
    "prod-ap/orders-api",
    "prod-ap/edge-proxy",
];

const METHODS: &[&str] = &["GET", "POST", "HEAD", "PUT", "DELETE"];
const HOSTS: &[&str] = &[
    "api.example.net",
    "cdn.example.net",
    "app.example.net",
    "auth.example.net",
    "media.example.net",
    "checkout.example.net",
    "static.example.net",
    "metrics.example.net",
];
const BACKENDS: &[&str] = &[
    "10.0.1.11:8080",
    "10.0.1.12:8080",
    "10.0.2.21:8443",
    "10.0.2.22:8443",
    "10.0.3.31:9000",
    "10.0.3.32:9000",
];
const USER_AGENTS: &[&str] = &[
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
    "curl/8.11.0",
    "Go-http-client/2.0",
    "python-httpx/0.28.1",
    "Googlebot/2.1 (+http://www.google.com/bot.html)",
];
const REGIONS: &[&str] = &["eu-west-1", "eu-central-1", "us-east-1", "ap-southeast-1"];
const RELEASES: &[&str] = &["a1b2c3d", "e4f5a6b", "9f8e7d6", "1234abc"];

fn build_ip_pool(rng: &mut SplitMix64, size: usize) -> Vec<String> {
    let mut pool = Vec::with_capacity(size);
    for i in 0..size {
        if i % 10 == 9 {
            // 10% IPv6
            let a = (rng.next_u64() & 0xffff) as u16;
            let b = (rng.next_u64() & 0xffff) as u16;
            let c = (rng.next_u64() & 0xffff) as u16;
            let d = (rng.next_u64() & 0xffff) as u16;
            pool.push(format!("2001:db8:{:x}:{:x}::{:x}:{:x}", a, b, c, d));
        } else {
            // Public/RFC5737-like IPv4 avoiding 10.24.0.0/16 and 198.51.100.77
            let first = match rng.gen_range(5) {
                0 => 192,
                1 => 203,
                2 => 172,
                3 => 185,
                _ => 91,
            };
            let b = (rng.gen_range(250) + 1) as u8;
            let c = (rng.gen_range(250) + 1) as u8;
            let d = (rng.gen_range(250) + 1) as u8;
            pool.push(format!("{}.{}.{}.{}", first, b, c, d));
        }
    }
    pool
}

fn pick_status(rng: &mut SplitMix64) -> i64 {
    let r = rng.gen_range(10_000);
    if r < 8_400 {
        200
    } else if r < 8_700 {
        204
    } else if r < 9_100 {
        304
    } else if r < 9_300 {
        400
    } else if r < 9_550 {
        403
    } else if r < 9_800 {
        404
    } else if r < 9_880 {
        500
    } else if r < 9_950 {
        502
    } else {
        504
    }
}

fn pick_latency_ms(rng: &mut SplitMix64, status: i64) -> i64 {
    if status >= 500 {
        // Higher tail latency on 5xx
        let r = rng.gen_range(100);
        if r < 35 {
            501 + rng.gen_range(4_500) as i64
        } else {
            40 + rng.gen_range(450) as i64
        }
    } else {
        let r = rng.gen_range(1_000);
        if r < 850 {
            1 + rng.gen_range(45) as i64
        } else if r < 980 {
            46 + rng.gen_range(250) as i64
        } else {
            300 + rng.gen_range(1_200) as i64
        }
    }
}

fn pick_ip<'a>(rng: &mut SplitMix64, pool: &'a [String], scratch: &'a mut String) -> &'a str {
    let r = rng.gen_range(10_000);
    if r < 2 {
        // 0.02% planted exact IP for Q2
        return Q2_EXACT_IP;
    }
    if r < 52 {
        // 0.50% planted 10.24.0.0/16 subnet for Q3
        scratch.clear();
        let c = rng.gen_range(256);
        let d = rng.gen_range(254) + 1;
        let _ = write!(scratch, "10.24.{}.{}", c, d);
        return scratch.as_str();
    }
    let idx = rng.zipf_index(pool.len(), 2.2);
    &pool[idx]
}

fn write_uri(rng: &mut SplitMix64, out: &mut String) {
    out.clear();
    let r = rng.gen_range(100);
    if r < 4 {
        // 4% exact match for Q6 regex: ^/api/v[12]/orders/[0-9]+$
        let v = if rng.gen_range(2) == 0 { 1 } else { 2 };
        let id = 10_000 + rng.gen_range(9_900_000);
        let _ = write!(out, "/api/v{}/orders/{}", v, id);
    } else if r < 20 {
        let id = rng.gen_range(500_000);
        let _ = write!(out, "/api/v2/items/{}?expand=pricing", id);
    } else if r < 45 {
        let chunk = rng.gen_range(500);
        let _ = write!(out, "/static/assets/bundle-{:04}.js", chunk);
    } else if r < 65 {
        let _ = out.write_str("/healthz");
    } else if r < 80 {
        let page = rng.gen_range(200) + 1;
        let _ = write!(out, "/catalog/search?q=stream&page={}", page);
    } else {
        let uid = rng.gen_range(100_000);
        let _ = write!(out, "/api/v1/users/{}/profile", uid);
    }
}

fn write_msg(
    rng: &mut SplitMix64,
    status: i64,
    latency_ms: i64,
    backend: &str,
    ip: &str,
    out: &mut String,
) {
    out.clear();
    let r = rng.gen_range(10_000);
    if r < 3 {
        // 0.03% rare substring for Q5
        let attempt = rng.gen_range(5) + 1;
        let _ = write!(
            out,
            "storage engine deadlock detected during session retry #{} on {}",
            attempt, backend
        );
    } else if r < 123 || status == 504 {
        // ~1.2%+ static phrase for Q4
        let _ = write!(
            out,
            "{} after {}ms waiting for backend {}",
            Q4_PHRASE, latency_ms, backend
        );
    } else if status == 403 {
        let rule = 942100 + rng.gen_range(50);
        let _ = write!(out, "waf rule {} blocked client {}", rule, ip);
    } else if status >= 500 {
        let _ = write!(
            out,
            "upstream {} returned status {} in {}ms",
            backend, status, latency_ms
        );
    } else {
        let _ = write!(
            out,
            "request routed to upstream {} in {}ms",
            backend, latency_ms
        );
    }
}

pub fn generate_corpus(
    corpus: Corpus,
    tier: Tier,
    out_dir: &Path,
    seed: u64,
) -> Result<Manifest, Box<dyn std::error::Error>> {
    fs::create_dir_all(out_dir)?;
    let rows = tier.row_count();
    let file_name = format!("{}-{}.ndjson", corpus.as_str(), tier.as_str());
    let data_path = out_dir.join(&file_name);

    let file = File::create(&data_path)?;
    let mut writer = BufWriter::with_capacity(1024 * 1024, file);
    let mut hasher = Sha256::new();

    // Mix corpus into seed so infra-waf and app-json have distinct streams under the same base seed.
    let corpus_salt: u64 = match corpus {
        Corpus::InfraWaf => 0x1111_2222_3333_4444,
        Corpus::AppJson => 0x5555_6666_7777_8888,
    };
    let mut rng = SplitMix64::new(seed ^ corpus_salt);
    let ip_pool = build_ip_pool(&mut rng, 20_000);

    let needle_row = (rows * 73) / 100;
    let planted_needle = match corpus {
        Corpus::InfraWaf => format!("needle-{:016x}-req-0001", seed),
        Corpus::AppJson => format!("needle-{:016x}-trc-0001", seed),
    };

    let mut line = String::with_capacity(1024);
    let mut ts_buf = String::with_capacity(32);
    let mut id_buf = String::with_capacity(40);
    let mut ip_scratch = String::with_capacity(32);
    let mut uri_buf = String::with_capacity(128);
    let mut msg_buf = String::with_capacity(256);

    let mut total_bytes: u64 = 0;
    let mut first_ts: i64 = START_TS_NS;
    let mut last_ts: i64 = START_TS_NS;

    let step_ns = (SEVEN_DAYS_NS as f64) / (rows.max(1) as f64);

    for row in 0..rows {
        let base_ts = START_TS_NS + ((row as f64) * step_ns) as i64;
        let jitter = (rng.gen_range(1_000_000)) as i64;
        let ts_ns = (base_ts + jitter).min(START_TS_NS + SEVEN_DAYS_NS - 1);
        if row == 0 {
            first_ts = ts_ns;
        }
        last_ts = ts_ns;

        ts_buf.clear();
        write_rfc3339_ns(ts_ns, &mut ts_buf);

        let status = pick_status(&mut rng);
        let latency_ms = pick_latency_ms(&mut rng, status);
        let severity = if status >= 500 {
            "error"
        } else if status >= 400 {
            "warn"
        } else {
            "info"
        };

        let ip = pick_ip(&mut rng, &ip_pool, &mut ip_scratch);
        let backend = BACKENDS[rng.gen_range(BACKENDS.len() as u64) as usize];
        write_uri(&mut rng, &mut uri_buf);
        write_msg(&mut rng, status, latency_ms, backend, ip, &mut msg_buf);

        id_buf.clear();
        if row == needle_row {
            id_buf.push_str(&planted_needle);
        } else {
            rng.write_uuid(&mut id_buf);
        }

        line.clear();
        match corpus {
            Corpus::InfraWaf => {
                let stream = INFRA_STREAMS[rng.zipf_index(INFRA_STREAMS.len(), 1.4)];
                let method = METHODS[rng.zipf_index(METHODS.len(), 2.5)];
                let host = HOSTS[rng.zipf_index(HOSTS.len(), 1.8)];
                let ua = USER_AGENTS[rng.zipf_index(USER_AGENTS.len(), 1.7)];
                let bytes_sent = 128 + rng.gen_range(524_288);
                let waf_action = if status == 403 {
                    "block"
                } else if rng.gen_range(100) < 3 {
                    "log"
                } else {
                    "allow"
                };

                let _ = write!(
                    line,
                    r#"{{"ts":"{}","stream":"{}","severity":"{}","request_id":"{}","client_ip":"{}","method":"{}","host":"{}","uri":"{}","status":{},"latency_ms":{},"bytes_sent":{},"waf_action":"{}","user_agent":"{}","msg":"{}"}}"#,
                    ts_buf,
                    stream,
                    severity,
                    id_buf,
                    ip,
                    method,
                    host,
                    uri_buf,
                    status,
                    latency_ms,
                    bytes_sent,
                    waf_action,
                    ua,
                    msg_buf
                );
            }
            Corpus::AppJson => {
                let stream = APP_STREAMS[rng.zipf_index(APP_STREAMS.len(), 1.4)];
                let service = stream.split('/').nth(1).unwrap_or("app");
                let env = if stream.starts_with("staging") {
                    "staging"
                } else {
                    "prod"
                };
                let span_id = rng.next_u64();
                let user_id = 1_000 + rng.gen_range(500_000);

                // 3 schema-drift epochs across the 7-day timeline
                let epoch = if row < rows / 3 {
                    1
                } else if row < (rows * 2) / 3 {
                    2
                } else {
                    3
                };

                let _ = write!(
                    line,
                    r#"{{"ts":"{}","stream":"{}","severity":"{}","trace_id":"{}","span_id":"{:016x}","service":"{}","env":"{}","client_ip":"{}","uri":"{}","status":{},"latency_ms":{},"user_id":{},"msg":"{}""#,
                    ts_buf,
                    stream,
                    severity,
                    id_buf,
                    span_id,
                    service,
                    env,
                    ip,
                    uri_buf,
                    status,
                    latency_ms,
                    user_id,
                    msg_buf
                );

                if epoch == 2 {
                    let region = REGIONS[rng.gen_range(REGIONS.len() as u64) as usize];
                    let pod_num = rng.gen_range(32);
                    let retries = rng.gen_range(4);
                    let cache_hit = rng.gen_range(10) < 7;
                    let _ = write!(
                        line,
                        r#","region":"{}","pod":"{}-{}","retry_count":{},"cache_hit":{}"#,
                        region, service, pod_num, retries, cache_hit
                    );
                } else if epoch == 3 {
                    let region = REGIONS[rng.gen_range(REGIONS.len() as u64) as usize];
                    let release = RELEASES[rng.gen_range(RELEASES.len() as u64) as usize];
                    let retries = rng.gen_range(4);
                    // 10% type drift on retry_count (string instead of int)
                    if rng.gen_range(10) == 0 {
                        let _ = write!(
                            line,
                            r#","region":"{}","release_sha":"{}","http_version":"2.0","retry_count":"{}""#,
                            region, release, retries
                        );
                    } else {
                        let _ = write!(
                            line,
                            r#","region":"{}","release_sha":"{}","http_version":"2.0","retry_count":{}"#,
                            region, release, retries
                        );
                    }
                    // 0.5% of error rows include a multi-line stack trace
                    if severity == "error" && rng.gen_range(200) == 0 {
                        let _ = write!(
                            line,
                            r#","stack_trace":"RuntimeError: downstream timeout\n  at handler.rs:142\n  at worker.rs:88\n  at tokio::runtime::task:401""#
                        );
                    }
                }
                line.push('}');
            }
        }
        line.push('\n');

        let bytes = line.as_bytes();
        writer.write_all(bytes)?;
        hasher.update(bytes);
        total_bytes += bytes.len() as u64;
    }

    writer.flush()?;
    let sha256 = format!("{:x}", hasher.finalize());

    let target_stream = match corpus {
        Corpus::InfraWaf => INFRA_STREAMS[0].to_string(),
        Corpus::AppJson => APP_STREAMS[0].to_string(),
    };

    let manifest = Manifest {
        corpus,
        tier,
        seed,
        rows,
        bytes: total_bytes,
        sha256,
        start_ts_ns: first_ts,
        end_ts_ns: last_ts,
        data_file: file_name,
        query_params: QueryParams {
            q1_needle_field: corpus.needle_field().to_string(),
            q1_needle_value: planted_needle,
            q2_exact_ip: Q2_EXACT_IP.to_string(),
            q3_cidr: Q3_CIDR.to_string(),
            q3_window_start_ns: START_TS_NS + 6 * ONE_DAY_NS,
            q3_window_end_ns: START_TS_NS + SEVEN_DAYS_NS,
            q4_static_phrase: Q4_PHRASE.to_string(),
            q5_substring_a: Q5_SUB_A.to_string(),
            q5_substring_b: Q5_SUB_B.to_string(),
            q6_uri_regex: Q6_REGEX.to_string(),
            q7_min_latency_ms: 500,
            q7_min_status: 500,
            q8_topk: 20,
            q9_stream: target_stream.clone(),
            q9_severity: "error".to_string(),
            q9_bucket_secs: 300,
            q10_stream: target_stream,
            q10_window_start_ns: START_TS_NS + 2 * ONE_DAY_NS,
            q10_window_end_ns: START_TS_NS + 4 * ONE_DAY_NS,
            q10_min_latency_ms: 200,
            q10_msg_substring: "upstream".to_string(),
        },
    };

    let manifest_path = out_dir.join(format!(
        "{}-{}.manifest.json",
        corpus.as_str(),
        tier.as_str()
    ));
    let manifest_json = serde_json::to_string_pretty(&manifest)?;
    fs::write(manifest_path, manifest_json)?;

    Ok(manifest)
}

/// Streams `rows` of `infra-waf` NDJSON directly into any `Write` sink (e.g. an OS pipe)
/// without writing raw NDJSON to disk, enabling 50M-100M scale benchmarks on tight disks.
pub fn stream_infra_waf_ndjson<W: Write>(
    sink: &mut W,
    rows: u64,
    seed: u64,
) -> Result<u64, Box<dyn std::error::Error>> {
    let mut writer = BufWriter::with_capacity(1024 * 1024, sink);
    let mut rng = SplitMix64::new(seed ^ 0x1111_2222_3333_4444);
    let ip_pool = build_ip_pool(&mut rng, 20_000);
    let needle_row = (rows * 73) / 100;
    let planted_needle = format!("needle-{:016x}-req-0001", seed);

    let mut line = String::with_capacity(1024);
    let mut ts_buf = String::with_capacity(32);
    let mut id_buf = String::with_capacity(40);
    let mut ip_scratch = String::with_capacity(32);
    let mut uri_buf = String::with_capacity(128);
    let mut msg_buf = String::with_capacity(256);

    let mut total_bytes: u64 = 0;
    let step_ns = (SEVEN_DAYS_NS as f64) / (rows.max(1) as f64);

    for row in 0..rows {
        let base_ts = START_TS_NS + ((row as f64) * step_ns) as i64;
        let jitter = (rng.gen_range(1_000_000)) as i64;
        let ts_ns = (base_ts + jitter).min(START_TS_NS + SEVEN_DAYS_NS - 1);

        ts_buf.clear();
        write_rfc3339_ns(ts_ns, &mut ts_buf);

        let status = pick_status(&mut rng);
        let latency_ms = pick_latency_ms(&mut rng, status);
        let severity = if status >= 500 {
            "error"
        } else if status >= 400 {
            "warn"
        } else {
            "info"
        };

        let ip = pick_ip(&mut rng, &ip_pool, &mut ip_scratch);
        let backend = BACKENDS[rng.gen_range(BACKENDS.len() as u64) as usize];
        write_uri(&mut rng, &mut uri_buf);
        write_msg(&mut rng, status, latency_ms, backend, ip, &mut msg_buf);

        id_buf.clear();
        if row == needle_row {
            id_buf.push_str(&planted_needle);
        } else {
            rng.write_uuid(&mut id_buf);
        }

        let stream = INFRA_STREAMS[rng.zipf_index(INFRA_STREAMS.len(), 1.4)];
        let method = METHODS[rng.zipf_index(METHODS.len(), 2.5)];
        let host = HOSTS[rng.zipf_index(HOSTS.len(), 1.8)];
        let ua = USER_AGENTS[rng.zipf_index(USER_AGENTS.len(), 1.7)];
        let bytes_sent = 128 + rng.gen_range(524_288);
        let waf_action = if status == 403 {
            "block"
        } else if rng.gen_range(100) < 3 {
            "log"
        } else {
            "allow"
        };

        line.clear();
        let _ = write!(
            line,
            r#"{{"ts":"{}","stream":"{}","severity":"{}","request_id":"{}","client_ip":"{}","method":"{}","host":"{}","uri":"{}","status":{},"latency_ms":{},"bytes_sent":{},"waf_action":"{}","user_agent":"{}","msg":"{}"}}"#,
            ts_buf,
            stream,
            severity,
            id_buf,
            ip,
            method,
            host,
            uri_buf,
            status,
            latency_ms,
            bytes_sent,
            waf_action,
            ua,
            msg_buf
        );
        line.push('\n');
        let bytes = line.as_bytes();
        writer.write_all(bytes)?;
        total_bytes += bytes.len() as u64;
    }
    writer.flush()?;
    Ok(total_bytes)
}
