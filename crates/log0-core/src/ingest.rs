// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::fast_json::{ParsedRow, parse_log_line_auto};
use crate::segment::{SegmentBuilder, SegmentError, SegmentManifest};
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

#[derive(Clone, Debug, Serialize, Deserialize)]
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

fn next_segment_index(out_dir: &Path) -> usize {
    let mut max_idx: Option<usize> = None;
    if let Ok(entries) = fs::read_dir(out_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if let Some(rest) = s.strip_prefix("seg_")
                && let Ok(idx) = rest.parse::<usize>()
            {
                max_idx = Some(max_idx.map_or(idx, |m| m.max(idx)));
            }
        }
    }
    max_idx.map_or(0, |m| m + 1)
}

/// Streams NDJSON lines from any `BufRead` (file, stdin, or zstd decoder) into immutable `l0seg` v2
/// segments, parsing raw line batches in parallel with `rayon` using the zero-`BTreeMap` fast parser.
pub fn ingest_ndjson_reader<R: BufRead>(
    reader: &mut R,
    out_dir: &Path,
    cfg: &IngestConfig,
) -> Result<IngestStats, SegmentError> {
    fs::create_dir_all(out_dir)?;

    let mut seg_idx: usize = next_segment_index(out_dir);
    let mut rows_ingested: u64 = 0;
    let mut raw_bytes_read: u64 = 0;
    let mut total_disk_bytes: u64 = 0;
    let mut segment_dirs = Vec::new();
    let mut last_manifest: Option<SegmentManifest> = None;

    const PARSE_BATCH: usize = 32_768;
    let mut raw_lines: Vec<String> = Vec::with_capacity(PARSE_BATCH);
    let mut builder = SegmentBuilder::new(
        cfg.max_segment_rows,
        cfg.block_rows,
        cfg.codec,
        cfg.zstd_level,
        cfg.max_columns,
    );

    let flush_batch = |raw_lines: &mut Vec<String>,
                       builder: &mut SegmentBuilder,
                       rows_ingested: &mut u64,
                       seg_idx: &mut usize,
                       total_disk_bytes: &mut u64,
                       segment_dirs: &mut Vec<PathBuf>,
                       last_manifest: &mut Option<SegmentManifest>|
     -> Result<(), SegmentError> {
        if raw_lines.is_empty() {
            return Ok(());
        }
        let parsed: Result<Vec<ParsedRow>, SegmentError> = raw_lines
            .par_iter()
            .map(|l| parse_log_line_auto(l))
            .collect();
        raw_lines.clear();

        for row in parsed? {
            builder.push_row(row.ts_ns, &row.stream, row.severity, row.fields);
            *rows_ingested += 1;

            if builder.len() >= cfg.max_segment_rows {
                let to_flush = std::mem::replace(
                    builder,
                    SegmentBuilder::new(
                        cfg.max_segment_rows,
                        cfg.block_rows,
                        cfg.codec,
                        cfg.zstd_level,
                        cfg.max_columns,
                    ),
                );
                let tmp_dir = out_dir.join(format!("tmp_seg_{:06}", *seg_idx));
                let seg_dir = out_dir.join(format!("seg_{:06}", *seg_idx));
                let (m, bytes) = to_flush.flush(&tmp_dir)?;
                fs::rename(&tmp_dir, &seg_dir)?;
                *total_disk_bytes += bytes;
                segment_dirs.push(seg_dir);
                *last_manifest = Some(m);
                *seg_idx += 1;
            }
        }
        Ok(())
    };

    loop {
        let mut buf = Vec::with_capacity(512);
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        raw_bytes_read += n as u64;
        while matches!(buf.last(), Some(b'\n' | b'\r')) {
            buf.pop();
        }
        if buf.is_empty() {
            continue;
        }
        // Real-world logs contain stray non-UTF-8 bytes: replace them instead of aborting.
        raw_lines.push(
            String::from_utf8(buf)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
        );

        if raw_lines.len() >= PARSE_BATCH {
            flush_batch(
                &mut raw_lines,
                &mut builder,
                &mut rows_ingested,
                &mut seg_idx,
                &mut total_disk_bytes,
                &mut segment_dirs,
                &mut last_manifest,
            )?;
        }
    }

    flush_batch(
        &mut raw_lines,
        &mut builder,
        &mut rows_ingested,
        &mut seg_idx,
        &mut total_disk_bytes,
        &mut segment_dirs,
        &mut last_manifest,
    )?;

    if !builder.is_empty() {
        let tmp_dir = out_dir.join(format!("tmp_seg_{:06}", seg_idx));
        let seg_dir = out_dir.join(format!("seg_{:06}", seg_idx));
        let (m, bytes) = builder.flush(&tmp_dir)?;
        fs::rename(&tmp_dir, &seg_dir)?;
        total_disk_bytes += bytes;
        segment_dirs.push(seg_dir);
        last_manifest = Some(m);
    }

    let sample_schema = last_manifest
        .map(|m| {
            m.columns
                .into_iter()
                .map(|c| (c.name, format!("{:?}", c.col_type)))
                .collect()
        })
        .unwrap_or_default();

    Ok(IngestStats {
        rows_ingested,
        raw_bytes_read,
        segments_written: segment_dirs.len(),
        disk_bytes: total_disk_bytes,
        segment_dirs,
        sample_schema,
    })
}
