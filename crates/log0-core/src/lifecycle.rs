// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::column::unpack_overflow;
use crate::ingest::IngestConfig;
use crate::query::Database;
use crate::segment::{EXTRA_KV, SegmentBuilder, SegmentError, SegmentManifest, SegmentReader};
use crate::store::{
    MaintenanceLock, empty_trash_locked, list_segment_dirs, replace_segments, trash_segment,
};
use crate::time::format_rfc3339_ns;
use crate::types::{CellValue, severity_to_u8};
use crate::wal;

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
    /// Segments that cannot be read, with the reason.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unreadable: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CompactReport {
    pub segments_before: usize,
    pub segments_after: usize,
    pub rows_compacted: u64,
    pub disk_bytes_before: u64,
    pub disk_bytes_after: u64,
}

#[derive(Default, Clone, Debug, Serialize)]
pub struct PruneReport {
    pub segments_removed: usize,
    pub rows_removed: u64,
    pub bytes_freed: u64,
    pub segments_remaining: usize,
    /// Removed segments whose S3 object could not be deleted yet, and why.
    pub s3_deletes_pending: usize,
    pub s3_error: Option<String>,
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

pub fn inspect_database(db_dir: &Path) -> Result<InspectReport, SegmentError> {
    let db = Database::open(db_dir)?;
    let mut segments = Vec::with_capacity(db.segments.len());
    let mut total_rows: u64 = 0;
    let mut total_disk: u64 = 0;

    for reader in &db.segments {
        let d = &reader.dir;
        let m = &reader.manifest;
        let dbytes = dir_disk_bytes(d);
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
        unreadable: db
            .unreadable
            .iter()
            .map(|(dir, e)| format!("{}: {e}", dir.display()))
            .collect(),
    })
}

/// Default cap on the time covered by a merged segment. Retention drops whole segments, so one
/// covering months would keep its oldest rows for that long.
pub const DEFAULT_MAX_SPAN_NS: i64 = 24 * 3_600 * 1_000_000_000;

/// Groups of segments, by index, that compaction should merge into one each: local, adjacent in
/// time, and together within `target_rows` rows, `max_span_ns`, and `max_bytes` of memory.
fn plan_compaction<'a>(
    segments: impl Iterator<Item = &'a SegmentReader>,
    target_rows: usize,
    max_span_ns: i64,
    max_bytes: usize,
) -> Vec<Vec<usize>> {
    struct Seg {
        min: i64,
        max: i64,
        rows: usize,
        bytes: usize,
        idx: usize,
    }
    let span = |min: i64, max: i64| max.saturating_sub(min);
    let mut small: Vec<Seg> = segments
        .enumerate()
        .filter(|(_, s)| !s.is_remote() && s.manifest.rows < target_rows)
        .map(|(idx, s)| Seg {
            min: s.manifest.min_ts_ns,
            max: s.manifest.max_ts_ns,
            rows: s.manifest.rows,
            bytes: s.mem_bytes(),
            idx,
        })
        .collect();
    small.sort_by_key(|s| (s.min, s.idx));

    let mut groups = Vec::new();
    let mut group: Vec<usize> = Vec::new();
    let (mut min, mut max, mut rows, mut bytes, mut widest) = (0, 0, 0, 0, 0);
    for s in small {
        // Segments that already exceed the span may still absorb what they overlap.
        let limit = max_span_ns.max(widest).max(span(s.min, s.max));
        let fits = rows + s.rows <= target_rows
            && bytes + s.bytes <= max_bytes
            && span(min.min(s.min), max.max(s.max)) <= limit;
        if group.is_empty() || !fits {
            groups.push(std::mem::take(&mut group));
            (min, max, rows, bytes, widest) = (s.min, s.max, 0, 0, 0);
        }
        group.push(s.idx);
        (min, max) = (min.min(s.min), max.max(s.max));
        rows += s.rows;
        bytes += s.bytes;
        widest = widest.max(span(s.min, s.max));
    }
    groups.push(group);
    groups.retain(|g| g.len() > 1);
    groups
}

/// Number of segments `compact_segments` would merge.
pub fn count_compactable(
    db: &crate::query::Database,
    target_rows: usize,
    max_span_ns: i64,
    max_bytes: usize,
) -> usize {
    let segments = db.segments.iter().map(|s| s.as_ref());
    plan_compaction(segments, target_rows, max_span_ns, max_bytes)
        .iter()
        .map(Vec::len)
        .sum()
}

/// Segment compaction: merges local segments smaller than `target_rows` that are close in time
/// (rebuilding unified template tables, dictionaries, and Bloom filters). Segments already at
/// the target size, or offloaded to S3, are left alone.
///
/// Each merged segment replaces its sources in one atomic step, so an error or a crash leaves
/// every row in exactly one visible segment.
pub fn compact_segments(
    db_dir: &Path,
    target_rows: usize,
    max_span_ns: i64,
    cfg: &IngestConfig,
) -> Result<CompactReport, SegmentError> {
    let lock = MaintenanceLock::acquire(db_dir)?;
    let disk_bytes = || -> Result<u64, SegmentError> {
        let dirs = list_segment_dirs(db_dir)?;
        Ok(dirs.iter().map(|d| dir_disk_bytes(d)).sum())
    };
    let db = Database::open(db_dir)?;
    let mut report = CompactReport {
        segments_before: db.segments.len(),
        segments_after: db.segments.len(),
        rows_compacted: 0,
        disk_bytes_before: disk_bytes()?,
        disk_bytes_after: 0,
    };
    let groups = plan_compaction(
        db.segments.iter().map(|s| s.as_ref()),
        target_rows,
        max_span_ns,
        cfg.max_segment_bytes,
    );
    let mut first_err = None;
    for group in groups {
        let segments: Vec<&SegmentReader> =
            group.iter().map(|&i| db.segments[i].as_ref()).collect();
        let dirs: Vec<PathBuf> = segments.iter().map(|s| s.dir.clone()).collect();
        let merged = merge_segments(&segments, cfg)
            .map(|mut merged| {
                let ids = segments.iter().flat_map(|s| &s.manifest.wal_ids);
                merged.wal_ids = ids.filter(|id| wal::exists(db_dir, id)).cloned().collect();
                merged
            })
            .and_then(|merged| replace_segments(db_dir, &merged, &dirs).map(|()| merged.len()));
        match merged {
            Ok(rows) => {
                report.segments_after -= dirs.len() - 1;
                report.rows_compacted += rows as u64;
            }
            // One unreadable segment must not keep all the others from being merged.
            Err(e) => _ = first_err.get_or_insert(e),
        }
    }
    // What cannot be deleted now is not an error here: it stays for the next time.
    let _ = empty_trash_locked(db_dir, &lock);
    if let Some(e) = first_err {
        return Err(e);
    }
    report.disk_bytes_after = disk_bytes()?;
    Ok(report)
}

fn merge_segments(
    segments: &[&SegmentReader],
    cfg: &IngestConfig,
) -> Result<SegmentBuilder, SegmentError> {
    let mut builder = SegmentBuilder::new(
        segments.iter().map(|s| s.manifest.rows).sum(),
        cfg.block_rows,
        cfg.codec,
        cfg.zstd_level,
        cfg.max_columns,
    );
    for reader in segments {
        for b_idx in 0..reader.manifest.blocks.len() {
            let blk = reader.read_block(b_idx)?;
            for r in 0..blk.ts.len() {
                let mut fields = Vec::with_capacity(blk.columns.len());
                for (name, vals) in &blk.columns {
                    match &vals[r] {
                        CellValue::Null => {}
                        // Unpack overflow columns so they are not nested into a new one.
                        CellValue::Str(s) if name == EXTRA_KV => match unpack_overflow(s) {
                            Some(map) => fields
                                .extend(map.into_iter().map(|(k, v)| (k, CellValue::from_json(v)))),
                            None => fields.push((name.clone(), vals[r].clone())),
                        },
                        v => fields.push((name.clone(), v.clone())),
                    }
                }
                builder.push_row(
                    blk.ts[r],
                    &blk.streams[r],
                    severity_to_u8(blk.severities[r]),
                    fields,
                );
            }
        }
    }
    Ok(builder)
}

/// Instant segment-level TTL retention drop: removes any segment whose `max_ts_ns < cutoff_ts_ns`.
///
/// The S3 objects of offloaded segments are deleted too. If that fails, the segments are gone
/// for queries, and the next call tries again.
pub fn prune_before(db_dir: &Path, cutoff_ts_ns: i64) -> Result<PruneReport, SegmentError> {
    let lock = MaintenanceLock::acquire(db_dir)?;
    let mut report = PruneReport::default();
    for dir in list_segment_dirs(db_dir)? {
        // The age of a damaged segment is unknown. `Database` reports it.
        let Ok(manifest) = SegmentManifest::read(&dir) else {
            report.segments_remaining += 1;
            continue;
        };
        if manifest.max_ts_ns < cutoff_ts_ns {
            report.rows_removed += manifest.rows as u64;
            report.bytes_freed += dir_disk_bytes(&dir);
            report.segments_removed += 1;
            // The rows are all in this segment. Replaying them would bring them back.
            for id in &manifest.wal_ids {
                wal::forget(db_dir, id)?;
            }
            trash_segment(db_dir, &dir)?;
        } else {
            report.segments_remaining += 1;
        }
    }
    let trash = empty_trash_locked(db_dir, &lock)?;
    report.s3_deletes_pending = trash.left;
    report.s3_error = trash.error.map(|e| e.to_string());
    Ok(report)
}
