// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

mod engine;
mod gostring;
mod ingest;
mod loki_api;
mod mcp;
mod openobserve;
mod output;
mod peers;
mod server;
mod syslog;

use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand, ValueEnum};
use log0_core::{
    CompressionCodec, DEFAULT_MAX_SPAN_NS, Database, Endpoint, IngestConfig, IngestStats, Ingestor,
    QueryOptions, WalSync, archive_segments_to_s3, compact_segments, ingest_ndjson,
    inspect_database, prune_before, ql::parse_duration_secs, time::parse_rfc3339_ns,
};
use output::{OutputFormat, to_stdout, write_inspect, write_query};

/// Ingestion makes many small allocations on several threads, and is about twice as fast as with
/// the allocator of glibc.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Parser)]
#[command(
    name = "log0",
    version,
    about = "Single-node, NVMe-first, log-shaped data search engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum CodecArg {
    Zstd,
    Lz4,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum WalSyncArg {
    Always,
    Os,
    Off,
}

#[derive(Subcommand)]
enum Commands {
    /// Ingest NDJSON, access, or plain-text logs (file, .zst, .gz, or '-' for stdin) into l0seg v2 segments
    Ingest {
        /// Database directory, created if missing
        #[arg(long)]
        db: PathBuf,
        /// Input file path (plain, .zst, .gz, or '-' for stdin)
        input: String,
        /// Compression of column data: zstd is smaller, lz4 is faster
        #[arg(long, value_enum, default_value_t = CodecArg::Zstd)]
        codec: CodecArg,
        /// Compression level of zstd
        #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(i32).range(1..=22))]
        zstd_level: i32,
        /// Rows per segment
        #[arg(long, default_value_t = 262_144, value_parser = parse_rows)]
        max_segment_rows: usize,
        /// With '-': store rows at most this many seconds after they are read
        #[arg(long, default_value_t = 5)]
        flush_secs: u64,
    },
    /// Query a log0 database using the pipe query language
    Query {
        /// Database directory
        #[arg(long)]
        db: PathBuf,
        /// Pipe query string, e.g. `msg~"upstream timed out" | count`
        query: String,
        /// Output format. Rows are printed as NDJSON also with table
        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        format: OutputFormat,
        /// Print block pruning, decompression, byte read, and timing diagnostics to stderr
        #[arg(long, default_value_t = false)]
        explain: bool,
    },
    /// Inspect segment inventory, compression ratios, template counts, and inferred schemas
    Inspect {
        /// Database directory
        #[arg(long)]
        db: PathBuf,
        /// Print the full report, with the columns of each segment, as JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Merge local segments smaller than --target-rows into target-sized immutable segments
    Compact {
        /// Database directory
        #[arg(long)]
        db: PathBuf,
        /// Rows per merged segment, at most
        #[arg(long, default_value_t = 1_048_576, value_parser = parse_rows)]
        target_rows: usize,
        /// Compression of column data: zstd is smaller, lz4 is faster
        #[arg(long, value_enum, default_value_t = CodecArg::Zstd)]
        codec: CodecArg,
        /// Compression level of zstd
        #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(i32).range(1..=22))]
        zstd_level: i32,
    },
    /// Drop segments, S3 objects included, whose rows are all older than a cutoff
    Prune {
        /// Database directory
        #[arg(long)]
        db: PathBuf,
        /// RFC3339 UTC timestamp cutoff (e.g. 2026-01-04T00:00:00Z)
        #[arg(
            long,
            required_unless_present = "older_than",
            conflicts_with = "older_than"
        )]
        before: Option<String>,
        /// Cutoff as an age, e.g. 30d or 12h
        #[arg(long, value_parser = parse_duration)]
        older_than: Option<Duration>,
    },
    /// Run single-binary HTTP/OTLP/Syslog/Loki-push live ingestion and query daemon
    Serve {
        /// Database directory
        #[arg(long)]
        db: PathBuf,
        /// Address and port of the HTTP server
        #[arg(long, default_value = "127.0.0.1:9420")]
        listen: String,
        /// Also receive syslog over UDP on this address, e.g. 127.0.0.1:5514
        #[arg(long)]
        syslog_udp: Option<String>,
        /// Seconds until new rows become visible to queries, at most
        #[arg(long, default_value_t = 2)]
        flush_secs: u64,
        /// Rows buffered in memory before they are written as a segment
        #[arg(long, default_value_t = 262_144, value_parser = parse_rows)]
        max_buffer_rows: usize,
        /// Compression of column data: zstd is smaller, lz4 is faster
        #[arg(long, value_enum, default_value_t = CodecArg::Zstd)]
        codec: CodecArg,
        /// Compression level of zstd
        #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(i32).range(1..=22))]
        zstd_level: i32,
        /// Auto-compaction check interval in seconds (0 disables background compaction)
        #[arg(long, default_value_t = 300)]
        compact_interval_secs: u64,
        /// Minimum active segments before background auto-compaction triggers
        #[arg(long, default_value_t = 8)]
        compact_min_segments: usize,
        /// Target rows per compacted segment
        #[arg(long, default_value_t = 1_048_576, value_parser = parse_rows)]
        compact_target_rows: usize,
        /// Optional comma-separated list of peer log0 serve endpoints for stateless fan-out queries,
        /// e.g. node2:9420,https://node3.example.com
        #[arg(long, value_delimiter = ',', value_parser = parse_peer)]
        peers: Vec<Endpoint>,
        /// Per-peer HTTP query timeout in milliseconds
        #[arg(long, default_value_t = 5000)]
        peer_timeout_ms: u64,
        /// Fail federated queries with HTTP 502 if any peer is unreachable (default: explicit partial=true)
        #[arg(long, default_value_t = false)]
        peer_strict: bool,
        /// Optional bearer token protecting all HTTP routes except /health
        #[arg(long, env = "LOG0_AUTH_TOKEN", hide_env_values = true)]
        auth_token: Option<String>,
        /// When an ingestion request is acknowledged: once its rows are on stable storage (always),
        /// in the OS cache (os: lost on power failure), or only in memory (off: lost on any crash)
        #[arg(long, value_enum, default_value_t = WalSyncArg::Always)]
        wal_sync: WalSyncArg,
        /// Drop segments, S3 objects included, once all their rows are older than this, e.g. 30d
        #[arg(long, value_parser = parse_duration)]
        retention: Option<Duration>,
    },
    /// Offload immutable segment data.l0b files to S3 cold storage (keeping manifest.json + index.l0i local)
    Archive {
        /// Database directory
        #[arg(long)]
        db: PathBuf,
        /// S3 endpoint, e.g. http://127.0.0.1:3900 or https://s3.eu-west-1.amazonaws.com. The credentials are read from
        /// LOG0_S3_ACCESS_KEY_ID and LOG0_S3_SECRET_ACCESS_KEY, or those with AWS_ in place of LOG0_S3_
        #[arg(long)]
        s3_endpoint: String,
        /// Bucket, which must exist
        #[arg(long)]
        s3_bucket: String,
        /// Region used to sign requests
        #[arg(long, default_value = "garage")]
        s3_region: String,
        /// Prefix of the object keys
        #[arg(long, default_value = "segments")]
        s3_prefix: String,
        /// Keep the N most recent segments on local NVMe
        #[arg(long, default_value_t = 0)]
        keep_local: usize,
    },
    /// Export logs from a local log0 DB into OpenObserve via POST /api/{org}/{stream}/_multi (zstd + Basic Auth)
    Export {
        /// Database directory
        #[arg(long)]
        db: PathBuf,
        /// OpenObserve address, e.g. http://127.0.0.1:5080 or https://o2.example.com. The credentials are read from
        /// OPENOBSERVE_USER and OPENOBSERVE_PASSWORD
        #[arg(long)]
        openobserve_url: String,
        /// OpenObserve organization
        #[arg(long, default_value = "default")]
        org: String,
        /// OpenObserve stream to write to
        #[arg(long, default_value = "log0")]
        stream: String,
        /// Optional log0 filter expression (e.g. 'severity=error'); exports entire DB when omitted
        #[arg(long)]
        query: Option<String>,
        /// Rows per request
        #[arg(long, default_value_t = 4096, value_parser = parse_rows)]
        batch_rows: usize,
    },
    /// Run native stdio MCP server exposing log0_inspect, log0_templates, and log0_query to AI agents
    Mcp {
        /// Database directory
        #[arg(long)]
        db: PathBuf,
    },
}

fn parse_duration(s: &str) -> Result<Duration, String> {
    parse_duration_secs(s)
        .map(|secs| Duration::from_secs(secs as u64))
        .map_err(|e| e.to_string())
}

fn parse_peer(s: &str) -> Result<Endpoint, String> {
    Endpoint::parse(s, 9420)
}

/// A number of rows. With 0, every row would become a segment of its own.
fn parse_rows(s: &str) -> Result<usize, String> {
    match s.parse() {
        Ok(0) => Err("must be at least 1".into()),
        Ok(n) => Ok(n),
        Err(e) => Err(format!("{e}")),
    }
}

/// Fails with the path, which I/O errors do not tell.
fn check_db(db: &Path) -> Result<(), String> {
    match std::fs::read_dir(db) {
        Ok(_) => Ok(()),
        Err(e) => Err(format!("cannot open the database {}: {e}", db.display())),
    }
}

/// Ingests lines from stdin, which may never end (`tail -F app.log | log0 ingest --db logs -`):
/// rows are stored every `flush_every`, and on Ctrl-C or SIGTERM.
fn ingest_stdin(
    db: &Path,
    cfg: &IngestConfig,
    flush_every: Duration,
) -> Result<IngestStats, Box<dyn std::error::Error>> {
    enum Input {
        Lines(Vec<Vec<u8>>),
        Failed(io::Error),
        Stop,
    }
    let (tx, rx) = std::sync::mpsc::sync_channel(16);
    let signals = tx.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        if let Ok(rt) = rt {
            rt.block_on(server::shutdown_signal());
            let _ = signals.send(Input::Stop);
        }
    });
    std::thread::spawn(move || {
        const MAX_LINES: usize = 4096;
        let mut stdin = BufReader::with_capacity(1024 * 1024, io::stdin());
        let mut lines = Vec::new();
        loop {
            let mut line = Vec::new();
            let read = stdin.read_until(b'\n', &mut line);
            let more = matches!(read, Ok(n) if n > 0);
            if more {
                lines.push(line);
            }
            // Passes on what was read before a read that may block.
            if (!more || stdin.buffer().is_empty() || lines.len() >= MAX_LINES)
                && !lines.is_empty()
                && tx.send(Input::Lines(std::mem::take(&mut lines))).is_err()
            {
                return;
            }
            if let Err(e) = read {
                let _ = tx.send(Input::Failed(e));
                return;
            }
            if !more {
                let _ = tx.send(Input::Stop);
                return;
            }
        }
    });

    let mut ingestor = Ingestor::new(db, cfg)?;
    // When the oldest line not stored yet is due.
    let mut due: Option<Instant> = None;
    loop {
        let wait = due.map_or(Duration::MAX, |t| {
            t.saturating_duration_since(Instant::now())
        });
        match rx.recv_timeout(wait) {
            Ok(Input::Lines(lines)) => {
                for line in lines {
                    ingestor.push_line(&line)?;
                }
                due.get_or_insert_with(|| Instant::now() + flush_every);
            }
            Ok(Input::Failed(e)) => {
                ingestor.finish()?;
                return Err(e.into());
            }
            Ok(Input::Stop) | Err(RecvTimeoutError::Disconnected) => {
                return Ok(ingestor.finish()?);
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
        if due.is_some_and(|t| t <= Instant::now()) {
            ingestor.flush()?;
            due = None;
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(command: Commands) -> Result<(), Box<dyn std::error::Error>> {
    match &command {
        Commands::Query { db, .. }
        | Commands::Inspect { db, .. }
        | Commands::Compact { db, .. }
        | Commands::Prune { db, .. }
        | Commands::Archive { db, .. }
        | Commands::Export { db, .. } => check_db(db)?,
        // These create it, or wait for it.
        Commands::Ingest { .. } | Commands::Serve { .. } | Commands::Mcp { .. } => {}
    }
    match command {
        Commands::Ingest {
            db,
            input,
            codec,
            zstd_level,
            max_segment_rows,
            flush_secs,
        } => {
            let cfg = IngestConfig {
                max_segment_rows,
                codec: match codec {
                    CodecArg::Zstd => CompressionCodec::Zstd,
                    CodecArg::Lz4 => CompressionCodec::Lz4,
                },
                zstd_level,
                ..IngestConfig::default()
            };
            let t0 = Instant::now();
            let stats = if input == "-" {
                ingest_stdin(&db, &cfg, Duration::from_secs(flush_secs.max(1)))?
            } else {
                std::fs::File::open(&input).map_err(|e| format!("cannot open {input}: {e}"))?;
                ingest_ndjson(Path::new(&input), &db, &cfg)?
            };
            let elapsed = t0.elapsed().as_secs_f64();
            let raw_mib = (stats.raw_bytes_read as f64) / (1024.0 * 1024.0);
            let disk_mib = (stats.disk_bytes as f64) / (1024.0 * 1024.0);
            println!(
                "ingested {} rows ({:.2} MiB) into {} segments in {:.3}s ({:.1} rows/s, {:.2} MiB/s) | disk={:.2} MiB ({:.2} B/row)",
                stats.rows_ingested,
                raw_mib,
                stats.segments_written,
                elapsed,
                (stats.rows_ingested as f64) / elapsed.max(1e-6),
                raw_mib / elapsed.max(1e-6),
                disk_mib,
                (stats.disk_bytes as f64) / (stats.rows_ingested.max(1) as f64),
            );
        }
        Commands::Query {
            db,
            query,
            format,
            explain,
        } => {
            let t_open = Instant::now();
            let database = Database::open(&db)?;
            for (dir, e) in &database.unreadable {
                eprintln!(
                    "WARNING: {} cannot be read, and its rows are missing below: {e}",
                    dir.display()
                );
            }
            let open_ms = t_open.elapsed().as_secs_f64() * 1000.0;

            let t_q = Instant::now();
            let (output, stats) = database.execute_query(&query, QueryOptions::default())?;
            let q_ms = t_q.elapsed().as_secs_f64() * 1000.0;

            to_stdout(|out| write_query(out, &output, format))?;

            if explain {
                let skip_pct = if stats.blocks_total > 0 {
                    100.0 * (1.0 - (stats.blocks_scanned as f64) / (stats.blocks_total as f64))
                } else {
                    0.0
                };
                eprintln!(
                    "[explain] open={:.2}ms | query={:.2}ms | blocks={}/{} (pruned {:.1}%) | chunks={} | read={:.1} KiB",
                    open_ms,
                    q_ms,
                    stats.blocks_scanned,
                    stats.blocks_total,
                    skip_pct,
                    stats.chunks_decompressed,
                    (stats.bytes_read as f64) / 1024.0
                );
            }
        }
        Commands::Inspect { db, json } => {
            let report = inspect_database(&db)?;
            to_stdout(|out| match json {
                true => writeln!(out, "{}", serde_json::to_string_pretty(&report)?),
                false => write_inspect(out, &report),
            })?;
        }
        Commands::Compact {
            db,
            target_rows,
            codec,
            zstd_level,
        } => {
            let cfg = IngestConfig {
                max_segment_rows: target_rows,
                codec: match codec {
                    CodecArg::Zstd => CompressionCodec::Zstd,
                    CodecArg::Lz4 => CompressionCodec::Lz4,
                },
                zstd_level,
                ..IngestConfig::default()
            };
            let t0 = Instant::now();
            let rep = compact_segments(&db, target_rows, DEFAULT_MAX_SPAN_NS, &cfg)?;
            println!(
                "compacted {} -> {} segments ({} rows) in {:.3}s | disk {:.2} MiB -> {:.2} MiB",
                rep.segments_before,
                rep.segments_after,
                rep.rows_compacted,
                t0.elapsed().as_secs_f64(),
                (rep.disk_bytes_before as f64) / (1024.0 * 1024.0),
                (rep.disk_bytes_after as f64) / (1024.0 * 1024.0),
            );
        }
        Commands::Prune {
            db,
            before,
            older_than,
        } => {
            let cutoff_ns = match (&before, older_than) {
                (Some(ts), _) => parse_rfc3339_ns(ts)
                    .ok_or_else(|| format!("invalid RFC3339 timestamp: {ts}"))?,
                (None, age) => server::now_ns() - age.unwrap_or(Duration::ZERO).as_nanos() as i64,
            };
            let rep = prune_before(&db, cutoff_ns)?;
            println!(
                "pruned {} segments ({} rows, {:.2} MiB freed) | {} segments remaining",
                rep.segments_removed,
                rep.rows_removed,
                (rep.bytes_freed as f64) / (1024.0 * 1024.0),
                rep.segments_remaining
            );
            if rep.s3_error.is_none() && rep.s3_deletes_pending > 0 {
                println!(
                    "{} S3 objects are kept a few minutes for running queries; `log0 serve` will delete them",
                    rep.s3_deletes_pending
                );
            }
            if let Some(e) = rep.s3_error {
                return Err(format!(
                    "{} S3 objects of removed segments could not be deleted; run prune again to retry: {e}",
                    rep.s3_deletes_pending
                )
                .into());
            }
        }
        Commands::Serve {
            db,
            listen,
            syslog_udp,
            flush_secs,
            max_buffer_rows,
            codec,
            zstd_level,
            compact_interval_secs,
            compact_min_segments,
            compact_target_rows,
            peers,
            peer_timeout_ms,
            peer_strict,
            auth_token,
            wal_sync,
            retention,
        } => {
            server::run_serve(server::ServeConfig {
                db_dir: db,
                listen_addr: listen,
                syslog_udp,
                flush_secs,
                max_buffer_rows,
                codec: match codec {
                    CodecArg::Zstd => CompressionCodec::Zstd,
                    CodecArg::Lz4 => CompressionCodec::Lz4,
                },
                zstd_level,
                compact_interval_secs,
                compact_min_segments,
                compact_target_rows,
                peers,
                peer_timeout_ms,
                peer_strict,
                auth_token,
                wal_sync: match wal_sync {
                    WalSyncArg::Always => WalSync::Always,
                    WalSyncArg::Os => WalSync::Os,
                    WalSyncArg::Off => WalSync::Off,
                },
                retention,
            })?;
        }
        Commands::Archive {
            db,
            s3_endpoint,
            s3_bucket,
            s3_region,
            s3_prefix,
            keep_local,
        } => {
            let rep = archive_segments_to_s3(
                &db,
                &s3_endpoint,
                &s3_region,
                &s3_bucket,
                &s3_prefix,
                keep_local,
            )?;
            println!(
                "archived {} segments (skipped {}) to s3://{}/{} | local disk freed={:.2} MiB",
                rep.segments_archived,
                rep.segments_skipped,
                rep.bucket,
                rep.prefix,
                (rep.local_bytes_freed as f64) / (1024.0 * 1024.0)
            );
        }
        Commands::Export {
            db,
            openobserve_url,
            org,
            stream,
            query,
            batch_rows,
        } => {
            let rep = openobserve::export_to_openobserve(
                &db,
                &openobserve_url,
                &org,
                &stream,
                query.as_deref(),
                batch_rows,
            )?;
            println!(
                "exported {} rows in {} zstd batches ({:.2} KiB compressed / {:.2} KiB raw) to {}/api/{}/{}/_multi in {:.2} ms",
                rep.rows_exported,
                rep.batches_sent,
                (rep.compressed_bytes_sent as f64) / 1024.0,
                (rep.raw_bytes_sent as f64) / 1024.0,
                openobserve_url.trim_end_matches('/'),
                org,
                stream,
                rep.elapsed_ms
            );
        }
        Commands::Mcp { db } => {
            mcp::run_mcp(&db)?;
        }
    }

    Ok(())
}
