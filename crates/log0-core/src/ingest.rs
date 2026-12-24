// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::fast_json::{ParsedRow, parse_log_line_auto};
use crate::segment::{SegmentBuilder, SegmentError};
use crate::store::write_segment;
use crate::types::CompressionCodec;

#[derive(Clone, Debug)]
pub struct IngestConfig {
    pub max_segment_rows: usize,
    pub block_rows: usize,
    pub codec: CompressionCodec,
    pub zstd_level: i32,
    pub max_columns: usize,
}

impl Default for IngestConfig {
    fn default() -> Self {
        Self {
            max_segment_rows: 262_144, // 4 blocks of 64k rows -> bounded RSS
            block_rows: 65_536,
            codec: CompressionCodec::Zstd,
            zstd_level: 3,
            max_columns: 256,
        }
    }
}

impl IngestConfig {
    pub fn new_builder(&self) -> SegmentBuilder {
        SegmentBuilder::new(
            self.max_segment_rows,
            self.block_rows,
            self.codec,
            self.zstd_level,
            self.max_columns,
        )
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct IngestStats {
    pub rows_ingested: u64,
    pub raw_bytes_read: u64,
    pub segments_written: usize,
    pub disk_bytes: u64,
    pub segment_dirs: Vec<PathBuf>,
    pub sample_schema: Vec<(String, String)>,
}

/// Streams an NDJSON, CLF, or plain-text log file (plain, `.zst`, or `.gz`)
/// into immutable `l0seg` v2 segments under `out_dir` with bounded RSS.
pub fn ingest_ndjson(
    input_path: &Path,
    out_dir: &Path,
    cfg: &IngestConfig,
) -> Result<IngestStats, SegmentError> {
    let file = File::open(input_path)?;
    if input_path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("zst"))
    {
        let dec = zstd::stream::read::Decoder::new(file)?;
        let mut reader = BufReader::with_capacity(1024 * 1024, dec);
        ingest_ndjson_reader(&mut reader, out_dir, cfg)
    } else if input_path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("gz"))
    {
        let dec = flate2::read::MultiGzDecoder::new(file);
        let mut reader = BufReader::with_capacity(1024 * 1024, dec);
        ingest_ndjson_reader(&mut reader, out_dir, cfg)
    } else {
        let mut reader = BufReader::with_capacity(1024 * 1024, file);
        ingest_ndjson_reader(&mut reader, out_dir, cfg)
    }
}

/// Streams NDJSON lines from any `BufRead` (file, stdin, or zstd decoder) into immutable `l0seg` v2
/// segments, parsing raw line batches in parallel with `rayon` using the zero-`BTreeMap` fast parser.
pub fn ingest_ndjson_reader<R: BufRead>(
    reader: &mut R,
    out_dir: &Path,
    cfg: &IngestConfig,
) -> Result<IngestStats, SegmentError> {
    let mut ingestor = Ingestor::new(out_dir, cfg)?;
    let mut buf = Vec::with_capacity(512);
    while reader.read_until(b'\n', &mut buf)? > 0 {
        ingestor.push_line(&buf)?;
        buf.clear();
    }
    ingestor.finish()
}

/// Incremental ingestion of raw log lines, parsed in parallel batches.
pub struct Ingestor<'a> {
    out_dir: &'a Path,
    cfg: &'a IngestConfig,
    lines: Vec<String>,
    builder: SegmentBuilder,
    stats: IngestStats,
}

impl<'a> Ingestor<'a> {
    const PARSE_BATCH: usize = 32_768;

    pub fn new(out_dir: &'a Path, cfg: &'a IngestConfig) -> Result<Self, SegmentError> {
        fs::create_dir_all(out_dir)?;
        Ok(Self {
            out_dir,
            cfg,
            lines: Vec::with_capacity(Self::PARSE_BATCH),
            builder: cfg.new_builder(),
            stats: IngestStats::default(),
        })
    }

    /// Adds one line, with or without its line ending.
    pub fn push_line(&mut self, line: &[u8]) -> Result<(), SegmentError> {
        self.stats.raw_bytes_read += line.len() as u64;
        let line = line.trim_ascii_end();
        if line.is_empty() {
            return Ok(());
        }
        // Real-world logs contain stray non-UTF-8 bytes: replace them instead of aborting.
        self.lines.push(String::from_utf8_lossy(line).into_owned());
        if self.lines.len() >= Self::PARSE_BATCH {
            self.parse_batch()?;
        }
        Ok(())
    }

    fn parse_batch(&mut self) -> Result<(), SegmentError> {
        let parsed: Result<Vec<ParsedRow>, SegmentError> = self
            .lines
            .par_iter()
            .map(|l| parse_log_line_auto(l))
            .collect();
        self.lines.clear();
        for row in parsed? {
            self.builder
                .push_row(row.ts_ns, &row.stream, row.severity, row.fields);
            self.stats.rows_ingested += 1;
            if self.builder.len() >= self.cfg.max_segment_rows {
                self.write_segment()?;
            }
        }
        Ok(())
    }

    fn write_segment(&mut self) -> Result<(), SegmentError> {
        if self.builder.is_empty() {
            return Ok(());
        }
        let (dir, manifest, bytes) = write_segment(self.out_dir, &self.builder)?;
        self.builder = self.cfg.new_builder();
        self.stats.disk_bytes += bytes;
        self.stats.segments_written += 1;
        self.stats.segment_dirs.push(dir);
        self.stats.sample_schema = manifest
            .columns
            .into_iter()
            .map(|c| (c.name, format!("{:?}", c.col_type)))
            .collect();
        Ok(())
    }

    /// Makes every line pushed so far durable and visible to queries.
    pub fn flush(&mut self) -> Result<(), SegmentError> {
        self.parse_batch()?;
        self.write_segment()
    }

    pub fn finish(mut self) -> Result<IngestStats, SegmentError> {
        self.flush()?;
        Ok(self.stats)
    }
}
