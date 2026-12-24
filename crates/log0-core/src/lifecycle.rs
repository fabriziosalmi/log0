// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::ingest::IngestConfig;
use crate::segment::{EXTRA_KV, SegmentBuilder, SegmentError, SegmentReader};
use crate::time::format_rfc3339_ns;
use crate::types::{CellValue, severity_to_u8};

#[derive(Clone, Debug, Serialize)]
pub struct SegmentInfo {
    pub name: String,
    pub rows: usize,
    pub blocks: usize,
    pub disk_bytes: u64,
    pub bytes_per_row: f64,
    pub templates: usize,
    pub streams: usize,
    pub min_ts: String,
    pub max_ts: String,
    pub columns: Vec<(String, String)>,
}

#[derive(Clone, Debug, Serialize)]
pub struct InspectReport {
    pub total_segments: usize,
    pub total_rows: u64,
    pub total_disk_bytes: u64,
    pub bytes_per_row: f64,
    pub segments: Vec<SegmentInfo>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CompactReport {
    pub segments_before: usize,
    pub segments_after: usize,
    pub rows_compacted: u64,
    pub disk_bytes_before: u64,
    pub disk_bytes_after: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct PruneReport {
    pub segments_removed: usize,
    pub rows_removed: u64,
    pub bytes_freed: u64,
    pub segments_remaining: usize,
}

fn dir_disk_bytes(dir: &Path) -> u64 {
    fs::read_dir(dir)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .sum()
}

pub(crate) fn list_segment_dirs(db_dir: &Path) -> Result<Vec<PathBuf>, SegmentError> {
    let mut dirs = Vec::new();
    if !db_dir.exists() {
        return Ok(dirs);
    }
    for entry in fs::read_dir(db_dir)? {
        let entry = entry?;
        let path = entry.path();
        let fname = entry.file_name();
        let fname_s = fname.to_string_lossy();
        // Skip incomplete crash-leftover temporary directories
        if fname_s.contains(".tmp") || fname_s.starts_with("tmp_") {
            continue;
        }
        if path.is_dir() && path.join("manifest.json").exists() {
            dirs.push(path);
        }
    }
    dirs.sort();
    Ok(dirs)
}

pub fn inspect_database(db_dir: &Path) -> Result<InspectReport, SegmentError> {
    let dirs = list_segment_dirs(db_dir)?;
    let mut segments = Vec::with_capacity(dirs.len());
    let mut total_rows: u64 = 0;
    let mut total_disk: u64 = 0;

    for d in dirs {
        let reader = SegmentReader::open(&d)?;
        let m = &reader.manifest;
        let dbytes = dir_disk_bytes(&d);
        total_rows += m.rows as u64;
        total_disk += dbytes;
        segments.push(SegmentInfo {
            name: d
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default(),
            rows: m.rows,
            blocks: m.blocks.len(),
            disk_bytes: dbytes,
            bytes_per_row: (dbytes as f64) / (m.rows.max(1) as f64),
            templates: m.templates.len().saturating_sub(1),
            streams: m.streams.len(),
            min_ts: format_rfc3339_ns(m.min_ts_ns),
            max_ts: format_rfc3339_ns(m.max_ts_ns),
            columns: m
                .columns
                .iter()
                .map(|c| (c.name.clone(), format!("{:?}", c.col_type)))
                .collect(),
        });
    }

    Ok(InspectReport {
        total_segments: segments.len(),
        total_rows,
        total_disk_bytes: total_disk,
        bytes_per_row: (total_disk as f64) / (total_rows.max(1) as f64),
        segments,
    })
}

/// Number of segments `compact_segments` would merge: local and smaller than `target_rows`.
pub fn count_compactable(db: &crate::query::Database, target_rows: usize) -> usize {
    db.segments
        .iter()
        .filter(|s| !s.is_remote() && s.manifest.rows < target_rows)
        .count()
}

/// Segment compaction: merges local segments smaller than `target_rows` into target-sized ones
/// (rebuilding unified template tables, dictionaries, and Bloom filters). Segments already at
/// the target size, or offloaded to S3, are left alone.
///
/// Merged segments are built in temporary directories that readers ignore, and are renamed into
/// place only once all of them are complete. A failure before that point leaves the database
/// untouched.
pub fn compact_segments(
    db_dir: &Path,
    target_rows: usize,
    cfg: &IngestConfig,
) -> Result<CompactReport, SegmentError> {
    let all_dirs = list_segment_dirs(db_dir)?;
    let segments_before = all_dirs.len();
    let disk_bytes_before: u64 = all_dirs.iter().map(|d| dir_disk_bytes(d)).sum();

    let mut old: Vec<(PathBuf, SegmentReader)> = Vec::new();
    for d in all_dirs {
        let reader = SegmentReader::open(&d)?;
        if !reader.is_remote() && reader.manifest.rows < target_rows {
            old.push((d, reader));
        }
    }
    if old.len() <= 1 {
        return Ok(CompactReport {
            segments_before,
            segments_after: segments_before,
            rows_compacted: 0,
            disk_bytes_before,
            disk_bytes_after: disk_bytes_before,
        });
    }

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let mut staged: Vec<(PathBuf, PathBuf)> = Vec::new();
    let merged = merge_segments(&old, db_dir, target_rows, cfg, stamp, &mut staged);
    let rows_compacted = match merged {
        Ok(rows) => rows,
        Err(e) => {
            for (tmp_dir, _) in &staged {
                let _ = fs::remove_dir_all(tmp_dir);
            }
            return Err(e);
        }
    };

    for (tmp_dir, final_dir) in &staged {
        if let Err(e) = fs::rename(tmp_dir, final_dir) {
            // Roll back, or the rows already in place would be served twice.
            for (tmp_dir, final_dir) in &staged {
                let _ = fs::remove_dir_all(tmp_dir);
                let _ = fs::remove_dir_all(final_dir);
            }
            return Err(e.into());
        }
    }
    let segments_after = segments_before - old.len() + staged.len();
    for (old_dir, reader) in old {
        drop(reader);
        fs::remove_dir_all(&old_dir)?;
    }

    Ok(CompactReport {
        segments_before,
        segments_after,
        rows_compacted,
        disk_bytes_before,
        disk_bytes_after: list_segment_dirs(db_dir)?
            .iter()
            .map(|d| dir_disk_bytes(d))
            .sum(),
    })
}

/// Writes the rows of `old` into new segments under temporary directories, recording each
/// `(temporary, final)` pair in `staged` before writing it.
fn merge_segments(
    old: &[(PathBuf, SegmentReader)],
    db_dir: &Path,
    target_rows: usize,
    cfg: &IngestConfig,
    stamp: u128,
    staged: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<u64, SegmentError> {
    let new_builder = || {
        SegmentBuilder::new(
            target_rows,
            cfg.block_rows,
            cfg.codec,
            cfg.zstd_level,
            cfg.max_columns,
        )
    };
    let mut flush = |builder: SegmentBuilder| -> Result<(), SegmentError> {
        let idx = staged.len();
        let tmp_dir = db_dir.join(format!("tmp_compact_{stamp}_{idx:06}"));
        let final_dir = db_dir.join(format!("seg_c{stamp}_{idx:06}"));
        staged.push((tmp_dir.clone(), final_dir));
        builder.flush(&tmp_dir)?;
        Ok(())
    };

    let mut builder = new_builder();
    let mut rows = 0u64;
    for (_, reader) in old {
        for b_idx in 0..reader.manifest.blocks.len() {
            let blk = reader.read_block(b_idx)?;
            for r in 0..blk.ts.len() {
                let mut fields = Vec::with_capacity(blk.columns.len());
                for (name, vals) in &blk.columns {
                    match &vals[r] {
                        CellValue::Null => {}
                        // Unpack overflow columns so they are not nested into a new one.
                        CellValue::Str(s) if name == EXTRA_KV => {
                            match serde_json::from_str::<serde_json::Map<_, _>>(s) {
                                Ok(map) => fields.extend(
                                    map.into_iter().map(|(k, v)| (k, CellValue::from_json(v))),
                                ),
                                Err(_) => fields.push((name.clone(), vals[r].clone())),
                            }
                        }
                        v => fields.push((name.clone(), v.clone())),
                    }
                }
                builder.push_row(
                    blk.ts[r],
                    &blk.streams[r],
                    severity_to_u8(blk.severities[r]),
                    fields,
                );
                rows += 1;
                if builder.len() >= target_rows {
                    flush(std::mem::replace(&mut builder, new_builder()))?;
                }
            }
        }
    }
    if !builder.is_empty() {
        flush(builder)?;
    }
    Ok(rows)
}

/// Instant segment-level TTL retention drop: removes any segment whose `max_ts_ns < cutoff_ts_ns`.
pub fn prune_before(db_dir: &Path, cutoff_ts_ns: i64) -> Result<PruneReport, SegmentError> {
    let dirs = list_segment_dirs(db_dir)?;
    let mut removed = 0usize;
    let mut rows_removed = 0u64;
    let mut bytes_freed = 0u64;
    let mut remaining = 0usize;

    for d in dirs {
        let reader = SegmentReader::open(&d)?;
        if reader.manifest.max_ts_ns < cutoff_ts_ns {
            rows_removed += reader.manifest.rows as u64;
            bytes_freed += dir_disk_bytes(&d);
            fs::remove_dir_all(&d)?;
            removed += 1;
        } else {
            remaining += 1;
        }
    }

    Ok(PruneReport {
        segments_removed: removed,
        rows_removed,
        bytes_freed,
        segments_remaining: remaining,
    })
}
