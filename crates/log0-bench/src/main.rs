// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

mod generator;
mod oracle;
mod prng;
mod schema;

use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use clap::{Parser, Subcommand};

use crate::schema::{Corpus, Manifest, Tier};

#[derive(Parser)]
#[command(
    name = "log0-bench",
    about = "Deterministic dataset generator and Q1-Q10 oracle for log0"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate deterministic NDJSON corpora and manifest files
    Generate {
        #[arg(long, value_enum)]
        corpus: Option<Corpus>,
        #[arg(long, value_enum, default_value_t = Tier::Smoke)]
        tier: Tier,
        #[arg(long, default_value = "bench-data")]
        out: PathBuf,
        #[arg(long, default_value_t = 42)]
        seed: u64,
    },
    /// Compute exact Q1-Q10 ground truth oracle from a generated dataset
    Oracle {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Ingest NDJSON into l0seg v1 segments and optionally verify 100% round-trip decoding
    IngestL0 {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "zstd")]
        codec: String,
        #[arg(long, default_value_t = 3)]
        zstd_level: i32,
        #[arg(long, default_value_t = 262_144)]
        max_segment_rows: usize,
        #[arg(long, default_value_t = false)]
        verify: bool,
    },
    /// Run Q1-Q10 query benchmark + oracle exactness + break-tests on an ingested l0seg database
    BenchL0 {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        oracle: PathBuf,
        #[arg(long, default_value_t = 10)]
        runs: usize,
    },
    /// Stream N rows of infra-waf directly into l0seg v2 (zero raw NDJSON on disk) and benchmark Q1-Q10
    ScaleBench {
        #[arg(long, default_value_t = 50_000_000)]
        rows: u64,
        #[arg(long)]
        db: PathBuf,
        #[arg(long, default_value_t = 42)]
        seed: u64,
        #[arg(long, default_value_t = 524_288)]
        max_segment_rows: usize,
        #[arg(long, default_value_t = 5)]
        runs: usize,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Generate {
            corpus,
            tier,
            out,
            seed,
        } => {
            let corpora = match corpus {
                Some(c) => vec![c],
                None => vec![Corpus::InfraWaf, Corpus::AppJson],
            };
            for c in corpora {
                let t0 = Instant::now();
                let manifest = generator::generate_corpus(c, tier, &out, seed)?;
                let elapsed = t0.elapsed().as_secs_f64();
                let mb = (manifest.bytes as f64) / (1024.0 * 1024.0);
                println!(
                    "generated {}-{} | rows={} | size={:.1} MiB ({:.1} B/row) | {:.1} MiB/s | sha256={}",
                    manifest.corpus.as_str(),
                    manifest.tier.as_str(),
                    manifest.rows,
                    mb,
                    (manifest.bytes as f64) / (manifest.rows as f64),
                    mb / elapsed.max(1e-6),
                    &manifest.sha256[..16]
                );
            }
        }
        Commands::Oracle { manifest, out } => {
            let raw = fs::read_to_string(&manifest)?;
            let m: Manifest = serde_json::from_str(&raw)?;
            let data_path = manifest
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join(&m.data_file);

            let t0 = Instant::now();
            let result = oracle::run_oracle(&data_path, &m)?;
            let elapsed = t0.elapsed().as_secs_f64();

            let out_path = out.unwrap_or_else(|| {
                manifest
                    .parent()
                    .unwrap_or_else(|| std::path::Path::new("."))
                    .join(format!(
                        "{}-{}.oracle.json",
                        m.corpus.as_str(),
                        m.tier.as_str()
                    ))
            });
            fs::write(&out_path, serde_json::to_string_pretty(&result)?)?;

            println!(
                "oracle {}-{} | rows={} | {:.2}s | Q1={} Q2={} Q3={} Q4={} Q5={} Q6={} Q7={} Q8_top1={}:{} Q9_rows={} (buckets={}) Q10={}",
                result.corpus.as_str(),
                result.tier.as_str(),
                result.rows_scanned,
                elapsed,
                result.q1_needle_count,
                result.q2_exact_ip_count,
                result.q3_cidr_24h_count,
                result.q4_static_phrase_count,
                result.q5_rare_substring_count,
                result.q6_uri_regex_count,
                result.q7_numeric_range_count,
                result
                    .q8_topk_client_ip
                    .first()
                    .map(|e| e.key.as_str())
                    .unwrap_or("-"),
                result
                    .q8_topk_client_ip
                    .first()
                    .map(|e| e.count)
                    .unwrap_or(0),
                result.q9_time_histogram.total_matched_rows,
                result.q9_time_histogram.non_empty_buckets,
                result.q10_multi_field_count,
            );
        }
        Commands::IngestL0 {
            input,
            out,
            codec,
            zstd_level,
            max_segment_rows,
            verify,
        } => {
            let _ = fs::remove_dir_all(&out);
            let comp = match codec.as_str() {
                "lz4" => log0_core::CompressionCodec::Lz4,
                _ => log0_core::CompressionCodec::Zstd,
            };
            let cfg = log0_core::IngestConfig {
                max_segment_rows,
                block_rows: 65_536,
                codec: comp,
                zstd_level,
                max_columns: 256,
            };
            let t0 = Instant::now();
            let stats = log0_core::ingest_ndjson(&input, &out, &cfg)?;
            let elapsed = t0.elapsed().as_secs_f64();
            let raw_mib = (stats.raw_bytes_read as f64) / (1024.0 * 1024.0);
            let disk_mib = (stats.disk_bytes as f64) / (1024.0 * 1024.0);
            println!(
                "l0seg ingest ({}) | rows={} | segs={} | {:.3}s | {:.1} rows/s | {:.2} MiB/s | disk={:.2} MiB ({:.2} B/row, {:.2}x)",
                codec,
                stats.rows_ingested,
                stats.segments_written,
                elapsed,
                (stats.rows_ingested as f64) / elapsed.max(1e-6),
                raw_mib / elapsed.max(1e-6),
                disk_mib,
                (stats.disk_bytes as f64) / (stats.rows_ingested.max(1) as f64),
                (stats.raw_bytes_read as f64) / (stats.disk_bytes.max(1) as f64),
            );
            println!("inferred schema: {:?}", stats.sample_schema);

            if verify {
                let tv = Instant::now();
                let mut decoded_rows: u64 = 0;
                for seg_dir in &stats.segment_dirs {
                    let reader = log0_core::SegmentReader::open(seg_dir)?;
                    for b in 0..reader.manifest.blocks.len() {
                        let blk = reader.read_block(b)?;
                        decoded_rows += blk.ts.len() as u64;
                    }
                }
                assert_eq!(
                    decoded_rows, stats.rows_ingested,
                    "decoded row count mismatch!"
                );
                println!(
                    "verified 100% CRC32 + full decode: {} rows in {:.3}s",
                    decoded_rows,
                    tv.elapsed().as_secs_f64()
                );
            }
        }
        Commands::BenchL0 {
            db,
            manifest,
            oracle: oracle_path,
            runs,
        } => {
            let m: Manifest = serde_json::from_str(&fs::read_to_string(&manifest)?)?;
            let exp: crate::schema::OracleResult =
                serde_json::from_str(&fs::read_to_string(&oracle_path)?)?;
            let qp = &m.query_params;

            let t_open = Instant::now();
            let database = log0_core::Database::open(&db)?;
            println!(
                "opened l0seg DB ({} segments) in {:.2} ms",
                database.segments.len(),
                t_open.elapsed().as_secs_f64() * 1000.0
            );

            fn measure<
                T,
                F: Fn() -> Result<(T, log0_core::QueryStats), log0_core::SegmentError>,
            >(
                runs: usize,
                f: F,
            ) -> Result<(T, log0_core::QueryStats, f64, f64), log0_core::SegmentError> {
                let _ = f()?; // 1 warmup
                let mut times = Vec::with_capacity(runs);
                let mut last = None;
                for _ in 0..runs {
                    let t0 = Instant::now();
                    let res = f()?;
                    times.push(t0.elapsed().as_secs_f64() * 1000.0);
                    last = Some(res);
                }
                times.sort_by(|a, b| a.partial_cmp(b).unwrap());
                let p50 = times[(runs - 1) / 2];
                let p99 = times[(runs * 99 / 100).min(runs - 1)];
                let (val, st) = last.unwrap();
                Ok((val, st, p50, p99))
            }

            let opts = log0_core::QueryOptions::default();

            let (q1, st1, p50_1, p99_1) = measure(runs, || {
                database.query_q1_needle(&qp.q1_needle_field, &qp.q1_needle_value, opts)
            })?;
            assert_eq!(q1, exp.q1_needle_count, "Q1 mismatch");
            println!(
                "Q1  PASS | got={:<7} | p50={:6.2} ms | p99={:6.2} ms | blocks={}/{} | read={:.1} KiB",
                q1,
                p50_1,
                p99_1,
                st1.blocks_scanned,
                st1.blocks_total,
                st1.bytes_read as f64 / 1024.0
            );

            let (q2, st2, p50_2, p99_2) =
                measure(runs, || database.query_q2_exact_ip(&qp.q2_exact_ip, opts))?;
            assert_eq!(q2, exp.q2_exact_ip_count, "Q2 mismatch");
            println!(
                "Q2  PASS | got={:<7} | p50={:6.2} ms | p99={:6.2} ms | blocks={}/{} | read={:.1} KiB",
                q2,
                p50_2,
                p99_2,
                st2.blocks_scanned,
                st2.blocks_total,
                st2.bytes_read as f64 / 1024.0
            );

            let (q3, st3, p50_3, p99_3) = measure(runs, || {
                database.query_q3_cidr_window(
                    &qp.q3_cidr,
                    qp.q3_window_start_ns,
                    qp.q3_window_end_ns,
                    opts,
                )
            })?;
            assert_eq!(q3, exp.q3_cidr_24h_count, "Q3 mismatch");
            println!(
                "Q3  PASS | got={:<7} | p50={:6.2} ms | p99={:6.2} ms | blocks={}/{} | read={:.1} KiB",
                q3,
                p50_3,
                p99_3,
                st3.blocks_scanned,
                st3.blocks_total,
                st3.bytes_read as f64 / 1024.0
            );

            let (q4, st4, p50_4, p99_4) = measure(runs, || {
                database.query_msg_substrings(&[&qp.q4_static_phrase], opts)
            })?;
            assert_eq!(q4, exp.q4_static_phrase_count, "Q4 mismatch");
            println!(
                "Q4  PASS | got={:<7} | p50={:6.2} ms | p99={:6.2} ms | blocks={}/{} | read={:.1} KiB",
                q4,
                p50_4,
                p99_4,
                st4.blocks_scanned,
                st4.blocks_total,
                st4.bytes_read as f64 / 1024.0
            );

            let (q5, st5, p50_5, p99_5) = measure(runs, || {
                database.query_msg_substrings(&[&qp.q5_substring_a, &qp.q5_substring_b], opts)
            })?;
            assert_eq!(q5, exp.q5_rare_substring_count, "Q5 mismatch");
            println!(
                "Q5  PASS | got={:<7} | p50={:6.2} ms | p99={:6.2} ms | blocks={}/{} | read={:.1} KiB",
                q5,
                p50_5,
                p99_5,
                st5.blocks_scanned,
                st5.blocks_total,
                st5.bytes_read as f64 / 1024.0
            );

            let (q6, st6, p50_6, p99_6) = measure(runs, || {
                database.query_q6_uri_regex(&qp.q6_uri_regex, Some("/api/v"), opts)
            })?;
            assert_eq!(q6, exp.q6_uri_regex_count, "Q6 mismatch");
            println!(
                "Q6  PASS | got={:<7} | p50={:6.2} ms | p99={:6.2} ms | blocks={}/{} | read={:.1} KiB",
                q6,
                p50_6,
                p99_6,
                st6.blocks_scanned,
                st6.blocks_total,
                st6.bytes_read as f64 / 1024.0
            );

            let (q7, st7, p50_7, p99_7) = measure(runs, || {
                database.query_q7_numeric_range(qp.q7_min_latency_ms, qp.q7_min_status, opts)
            })?;
            assert_eq!(q7, exp.q7_numeric_range_count, "Q7 mismatch");
            println!(
                "Q7  PASS | got={:<7} | p50={:6.2} ms | p99={:6.2} ms | blocks={}/{} | read={:.1} KiB",
                q7,
                p50_7,
                p99_7,
                st7.blocks_scanned,
                st7.blocks_total,
                st7.bytes_read as f64 / 1024.0
            );

            let (q8, st8, p50_8, p99_8) = measure(runs, || database.query_q8_topk_ip(qp.q8_topk))?;
            let exp_q8: Vec<(String, u64)> = exp
                .q8_topk_client_ip
                .iter()
                .map(|e| (e.key.clone(), e.count))
                .collect();
            assert_eq!(q8, exp_q8, "Q8 top-20 mismatch");
            println!(
                "Q8  PASS | top1={:<6} | p50={:6.2} ms | p99={:6.2} ms | blocks={}/{} | read={:.1} KiB",
                q8[0].1,
                p50_8,
                p99_8,
                st8.blocks_scanned,
                st8.blocks_total,
                st8.bytes_read as f64 / 1024.0
            );

            let ((q9_tot, q9_buckets), st9, p50_9, p99_9) = measure(runs, || {
                let (tot, b, st) = database.query_q9_histogram(
                    &qp.q9_stream,
                    &qp.q9_severity,
                    qp.q9_bucket_secs,
                    opts,
                )?;
                Ok(((tot, b), st))
            })?;
            assert_eq!(
                q9_tot, exp.q9_time_histogram.total_matched_rows,
                "Q9 total mismatch"
            );
            assert_eq!(
                q9_buckets.len(),
                exp.q9_time_histogram.non_empty_buckets,
                "Q9 bucket count mismatch"
            );
            println!(
                "Q9  PASS | got={:<7} | p50={:6.2} ms | p99={:6.2} ms | blocks={}/{} | read={:.1} KiB",
                q9_tot,
                p50_9,
                p99_9,
                st9.blocks_scanned,
                st9.blocks_total,
                st9.bytes_read as f64 / 1024.0
            );

            let (q10, st10, p50_10, p99_10) = measure(runs, || {
                database.query_q10_multi_field(
                    &qp.q10_stream,
                    qp.q10_window_start_ns,
                    qp.q10_window_end_ns,
                    qp.q10_min_latency_ms,
                    &qp.q10_msg_substring,
                    opts,
                )
            })?;
            assert_eq!(q10, exp.q10_multi_field_count, "Q10 mismatch");
            println!(
                "Q10 PASS | got={:<7} | p50={:6.2} ms | p99={:6.2} ms | blocks={}/{} | read={:.1} KiB",
                q10,
                p50_10,
                p99_10,
                st10.blocks_scanned,
                st10.blocks_total,
                st10.bytes_read as f64 / 1024.0
            );

            // Break-tests: disable each pruning optimization and verify identical results + higher I/O
            let no_bloom = log0_core::QueryOptions {
                enable_bloom_filters: false,
                ..opts
            };
            let (q1_nb, st1_nb) =
                database.query_q1_needle(&qp.q1_needle_field, &qp.q1_needle_value, no_bloom)?;
            assert_eq!(q1_nb, q1);
            assert!(
                st1.blocks_scanned < st1_nb.blocks_scanned,
                "Bloom break-test failed: {} vs {}",
                st1.blocks_scanned,
                st1_nb.blocks_scanned
            );

            let no_tpl = log0_core::QueryOptions {
                enable_template_pruning: false,
                ..opts
            };
            let (q4_nt, st4_nt) = database.query_msg_substrings(&[&qp.q4_static_phrase], no_tpl)?;
            assert_eq!(q4_nt, q4);
            assert!(
                st4.bytes_read < st4_nt.bytes_read,
                "Template break-test failed: {} vs {}",
                st4.bytes_read,
                st4_nt.bytes_read
            );

            let no_zm = log0_core::QueryOptions {
                enable_zone_maps: false,
                ..opts
            };
            let (q3_nz, st3_nz) = database.query_q3_cidr_window(
                &qp.q3_cidr,
                qp.q3_window_start_ns,
                qp.q3_window_end_ns,
                no_zm,
            )?;
            assert_eq!(q3_nz, q3);
            assert!(
                st3.blocks_scanned < st3_nz.blocks_scanned,
                "ZoneMap break-test failed: {} vs {}",
                st3.blocks_scanned,
                st3_nz.blocks_scanned
            );

            let (q6_nt, st6_nt) =
                database.query_q6_uri_regex(&qp.q6_uri_regex, Some("/api/v"), no_tpl)?;
            assert_eq!(q6_nt, q6);
            assert!(
                st6.bytes_read < st6_nt.bytes_read,
                "Template regex break-test failed: {} vs {}",
                st6.bytes_read,
                st6_nt.bytes_read
            );

            println!(
                "BREAK-TESTS PASS | Bloom Q1: {}/{} -> {}/{} blks | Template Q4: {:.1} KiB -> {:.1} KiB | Template Q6: {:.1} KiB -> {:.1} KiB | ZoneMap Q3: {}/{} -> {}/{} blks",
                st1.blocks_scanned,
                st1.blocks_total,
                st1_nb.blocks_scanned,
                st1_nb.blocks_total,
                st4.bytes_read as f64 / 1024.0,
                st4_nt.bytes_read as f64 / 1024.0,
                st6.bytes_read as f64 / 1024.0,
                st6_nt.bytes_read as f64 / 1024.0,
                st3.blocks_scanned,
                st3.blocks_total,
                st3_nz.blocks_scanned,
                st3_nz.blocks_total,
            );
        }
        Commands::ScaleBench {
            rows,
            db,
            seed,
            max_segment_rows,
            runs,
        } => {
            let _ = fs::remove_dir_all(&db);
            fs::create_dir_all(&db)?;

            // Stream generated infra-waf NDJSON through an in-memory OS pipe directly into log0_core::ingest_ndjson_reader
            // so zero raw NDJSON touches disk (50M rows raw would be ~22 GB; l0seg v2 is only ~1.9 GB!).
            let (mut reader_end, mut writer_end) = std::io::pipe()?;
            let gen_handle = std::thread::spawn(move || -> Result<u64, String> {
                generator::stream_infra_waf_ndjson(&mut writer_end, rows, seed)
                    .map_err(|e| e.to_string())
            });

            let cfg = log0_core::IngestConfig {
                max_segment_rows,
                block_rows: 65_536,
                codec: log0_core::CompressionCodec::Zstd,
                zstd_level: 3,
                max_columns: 256,
            };
            let t_ing = Instant::now();
            let mut buf_reader = std::io::BufReader::with_capacity(1024 * 1024, &mut reader_end);
            let stats = log0_core::ingest_ndjson_reader(&mut buf_reader, &db, &cfg)?;
            let ing_s = t_ing.elapsed().as_secs_f64();
            let raw_bytes = gen_handle.join().unwrap()?;

            let raw_gib = (raw_bytes as f64) / (1024.0 * 1024.0 * 1024.0);
            let disk_gib = (stats.disk_bytes as f64) / (1024.0 * 1024.0 * 1024.0);
            println!(
                "SCALE INGEST | rows={} | segs={} | {:.2}s | {:.1} rows/s | {:.2} MiB/s | raw={:.2} GiB -> disk={:.2} GiB ({:.2} B/row, {:.2}x)",
                stats.rows_ingested,
                stats.segments_written,
                ing_s,
                (stats.rows_ingested as f64) / ing_s.max(1e-6),
                ((raw_bytes as f64) / (1024.0 * 1024.0)) / ing_s.max(1e-6),
                raw_gib,
                disk_gib,
                (stats.disk_bytes as f64) / (stats.rows_ingested.max(1) as f64),
                (raw_bytes as f64) / (stats.disk_bytes.max(1) as f64),
            );

            let t_open = Instant::now();
            let database = log0_core::Database::open(&db)?;
            println!(
                "opened scale DB ({} segments) in {:.2} ms",
                database.segments.len(),
                t_open.elapsed().as_secs_f64() * 1000.0
            );

            let opts = log0_core::QueryOptions::default();
            let needle = format!("needle-{:016x}-req-0001", seed);
            let start_ns: i64 = 1_767_225_600_000_000_000;
            let day_ns: i64 = 86_400 * 1_000_000_000;

            macro_rules! bench_q {
                ($label:expr, $expr:expr) => {{
                    let _ = $expr?; // 1 warmup
                    let mut times = Vec::with_capacity(runs);
                    let mut last = None;
                    for _ in 0..runs {
                        let t0 = Instant::now();
                        let res = $expr?;
                        times.push(t0.elapsed().as_secs_f64() * 1000.0);
                        last = Some(res);
                    }
                    times.sort_by(|a, b| a.partial_cmp(b).unwrap());
                    let p50 = times[(runs - 1) / 2];
                    let p99 = times[(runs * 99 / 100).min(runs - 1)];
                    let (val, st) = last.unwrap();
                    println!(
                        "{:<3} | val={:<10} | p50={:7.2} ms | p99={:7.2} ms | blocks={}/{} ({:.1}% pruned) | read={:.1} KiB",
                        $label,
                        val,
                        p50,
                        p99,
                        st.blocks_scanned,
                        st.blocks_total,
                        100.0 * (1.0 - (st.blocks_scanned as f64) / (st.blocks_total.max(1) as f64)),
                        (st.bytes_read as f64) / 1024.0
                    );
                    (val, st)
                }};
            }

            let (q1, st1) = bench_q!("Q1", database.query_q1_needle("request_id", &needle, opts));
            assert_eq!(q1, 1, "Q1 scale needle must match exactly 1 row");
            let _ = bench_q!("Q2", database.query_q2_exact_ip("198.51.100.77", opts));
            let _ = bench_q!(
                "Q3",
                database.query_q3_cidr_window(
                    "10.24.0.0/16",
                    start_ns + 6 * day_ns,
                    start_ns + 7 * day_ns,
                    opts
                )
            );
            let _ = bench_q!(
                "Q4",
                database.query_msg_substrings(&["upstream timed out"], opts)
            );
            let _ = bench_q!(
                "Q5",
                database.query_msg_substrings(&["deadlock", "retry"], opts)
            );
            let _ = bench_q!(
                "Q6",
                database.query_q6_uri_regex(r"^/api/v[12]/orders/[0-9]+$", Some("/api/v"), opts)
            );
            let _ = bench_q!("Q7", database.query_q7_numeric_range(500, 500, opts));
            let _ = bench_q!("Q8", {
                let (top, st) = database.query_q8_topk_ip(20)?;
                Ok::<(u64, log0_core::QueryStats), log0_core::SegmentError>((top[0].1, st))
            });
            let _ = bench_q!("Q9", {
                let (tot, _, st) =
                    database.query_q9_histogram("edge-eu-01/caddy-waf", "error", 300, opts)?;
                Ok::<(u64, log0_core::QueryStats), log0_core::SegmentError>((tot, st))
            });
            let _ = bench_q!(
                "Q10",
                database.query_q10_multi_field(
                    "edge-eu-01/caddy-waf",
                    start_ns + 2 * day_ns,
                    start_ns + 4 * day_ns,
                    200,
                    "upstream",
                    opts
                )
            );

            let no_bloom = log0_core::QueryOptions {
                enable_bloom_filters: false,
                ..opts
            };
            let (q1_nb, st1_nb) = database.query_q1_needle("request_id", &needle, no_bloom)?;
            assert_eq!(q1_nb, 1);
            println!(
                "SCALE BLOOM BREAK-TEST PASS | Q1: {}/{} blocks ({:.2}% pruned) -> {}/{} blocks",
                st1.blocks_scanned,
                st1.blocks_total,
                100.0 * (1.0 - (st1.blocks_scanned as f64) / (st1.blocks_total as f64)),
                st1_nb.blocks_scanned,
                st1_nb.blocks_total
            );
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    #[test]
    fn generator_is_deterministic_and_oracle_nonzero_both_corpora() {
        let tmp = env::temp_dir().join(format!("log0-bench-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);

        for corpus in [Corpus::InfraWaf, Corpus::AppJson] {
            let m1 = generator::generate_corpus(corpus, Tier::Tiny, &tmp.join("run1"), 42).unwrap();
            let m2 = generator::generate_corpus(corpus, Tier::Tiny, &tmp.join("run2"), 42).unwrap();
            assert_eq!(
                m1.sha256, m2.sha256,
                "non-deterministic output for {:?}",
                corpus
            );
            assert_eq!(m1.bytes, m2.bytes);

            let data_path = tmp.join("run1").join(&m1.data_file);
            let oracle_res = oracle::run_oracle(&data_path, &m1).unwrap();
            assert_eq!(oracle_res.rows_scanned, Tier::Tiny.row_count());
            assert_eq!(
                oracle_res.q1_needle_count, 1,
                "Q1 needle must match exactly once"
            );
            assert!(oracle_res.q2_exact_ip_count > 0, "Q2 must be non-zero");
            assert!(oracle_res.q3_cidr_24h_count > 0, "Q3 must be non-zero");
            assert!(oracle_res.q4_static_phrase_count > 0, "Q4 must be non-zero");
            assert!(
                oracle_res.q5_rare_substring_count > 0,
                "Q5 must be non-zero"
            );
            assert!(oracle_res.q6_uri_regex_count > 0, "Q6 must be non-zero");
            assert!(oracle_res.q7_numeric_range_count > 0, "Q7 must be non-zero");
            assert_eq!(
                oracle_res.q8_topk_client_ip.len(),
                20,
                "Q8 must return 20 entries"
            );
            assert!(
                oracle_res.q9_time_histogram.total_matched_rows > 0,
                "Q9 must be non-zero"
            );
            assert!(oracle_res.q10_multi_field_count > 0, "Q10 must be non-zero");
        }

        let _ = fs::remove_dir_all(&tmp);
    }
}
