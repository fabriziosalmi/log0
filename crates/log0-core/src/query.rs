// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use memchr::memmem;
use rayon::prelude::*;
use regex::bytes::Regex as BytesRegex;
use rustc_hash::FxHashMap;

use crate::encoding::{
    agg_ip_counts_fx, count_dict_ip_cidr_with_ts, count_dict_ip_eq, count_i64_pair_range,
    count_ip_cidr_with_ts, count_ip_eq, count_uuid_or_str_eq, decode_i64_col, decode_null_bitmap,
    decode_rle_u8, decode_rle_u32, decode_ts_dod, for_each_dict_ip_count, get_varint_u64,
};
use crate::exec::LINE_FIELD;
use crate::segment::{ChunkRef, EXTRA_KV, SegmentError, SegmentReader, manifest_modified};
use crate::skip_index::{ZoneMap, hash_bytes_64};
use crate::store::list_segment_dirs;
use crate::template::{
    RAW_FALLBACK_TID, RegexShape, TemplateMatch, classify_template_regex,
    classify_template_substring, decode_template_ids, decode_template_params, reconstruct_template,
};
use crate::types::{ColumnType, severity_query_code};

#[derive(Copy, Clone, Debug)]
pub struct QueryOptions {
    pub enable_zone_maps: bool,
    pub enable_bloom_filters: bool,
    pub enable_template_pruning: bool,
    pub row_order: RowOrder,
}

/// Which rows a `limit` keeps, and in which order they are returned.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub enum RowOrder {
    /// First matches in physical order (segment, stream, time): cheapest, stops early.
    #[default]
    Storage,
    NewestFirst,
    OldestFirst,
}

impl Default for QueryOptions {
    fn default() -> Self {
        Self {
            enable_zone_maps: true,
            enable_bloom_filters: true,
            enable_template_pruning: true,
            row_order: RowOrder::Storage,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct QueryStats {
    pub blocks_total: u64,
    pub blocks_scanned: u64,
    pub chunks_decompressed: u64,
    pub bytes_read: u64,
}

#[derive(Default)]
pub(crate) struct AtomicStats {
    pub(crate) blocks_total: AtomicU64,
    pub(crate) blocks_scanned: AtomicU64,
    chunks_decompressed: AtomicU64,
    bytes_read: AtomicU64,
}

impl AtomicStats {
    pub(crate) fn count_read(&self, chunk: &ChunkRef) {
        self.chunks_decompressed.fetch_add(1, Ordering::Relaxed);
        self.bytes_read
            .fetch_add(u64::from(chunk.compressed_len), Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> QueryStats {
        QueryStats {
            blocks_total: self.blocks_total.load(Ordering::Relaxed),
            blocks_scanned: self.blocks_scanned.load(Ordering::Relaxed),
            chunks_decompressed: self.chunks_decompressed.load(Ordering::Relaxed),
            bytes_read: self.bytes_read.load(Ordering::Relaxed),
        }
    }
}

/// Adds each timestamp to its time bucket, keyed by the bucket start in seconds. Nearby rows
/// mostly share a bucket, so that it is looked up only when it changes.
pub(crate) fn count_buckets(
    ts: impl Iterator<Item = i64>,
    bucket_secs: i64,
    bucket_ns: i64,
    counts: &mut BTreeMap<i64, u64>,
) {
    let (mut bucket, mut first, mut last, mut n) = (0, 0, 0, 0);
    for ts in ts {
        if n == 0 || ts < first || ts > last {
            if n > 0 {
                *counts.entry(bucket * bucket_secs).or_default() += n;
            }
            bucket = ts.div_euclid(bucket_ns);
            let offset = ts.rem_euclid(bucket_ns);
            first = ts.saturating_sub(offset);
            last = ts.saturating_add(bucket_ns - 1 - offset);
            n = 0;
        }
        n += 1;
    }
    if n > 0 {
        *counts.entry(bucket * bucket_secs).or_default() += n;
    }
}

/// `topk` counts are split by hash into this many parts, each summed by one thread. No map has to
/// be merged with another, and each one fits better in the CPU cache.
pub(crate) const COUNT_PARTS: usize = 32;

pub(crate) fn count_part(hash: u64) -> usize {
    (hash.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 59) as usize
}

/// Blocks counted before their counts are summed, which bounds the memory they take.
pub(crate) fn count_batch() -> usize {
    8 * rayon::current_num_threads()
}

/// Sorts by count and keeps the first `k` entries, and those with the same count as the last one.
fn truncate_to_top<T>(entries: &mut Vec<(T, u64)>, k: usize) {
    entries.sort_unstable_by_key(|e| std::cmp::Reverse(e.1));
    truncate_keeping_ties(entries, k);
}

/// Truncates a list sorted by descending count to `k` entries plus any tied with the last one,
/// so that the final tie-break by key is deterministic.
fn truncate_keeping_ties<T>(entries: &mut Vec<(T, u64)>, k: usize) {
    if let Some(last) = k.checked_sub(1).and_then(|i| entries.get(i)) {
        let cutoff = last.1;
        let keep = entries.partition_point(|e| e.1 >= cutoff);
        entries.truncate(keep);
    }
}

/// An immutable set of open segments. Cloning is cheap, and a clone keeps reading its own
/// segments even after they are compacted or pruned.
#[derive(Clone, Default)]
pub struct Database {
    pub segments: Vec<Arc<SegmentReader>>,
    /// Segments that cannot be opened, with the reason. Their rows are missing from every
    /// result, so callers must tell the user.
    pub unreadable: Vec<(PathBuf, String)>,
}

impl Database {
    pub fn open(root_dir: &Path) -> Result<Self, SegmentError> {
        Self::default().refreshed(root_dir)
    }

    /// Opens the segments currently in `root_dir`, reusing those already open in `self`.
    pub fn refreshed(&self, root_dir: &Path) -> Result<Self, SegmentError> {
        let known: FxHashMap<&Path, &Arc<SegmentReader>> =
            self.segments.iter().map(|s| (s.dir.as_path(), s)).collect();
        let reusable = |dir: &Path| {
            let seg = *known.get(dir)?;
            // Archiving to S3 replaces the local data file.
            let same = seg.modified.is_some()
                && seg.modified == manifest_modified(dir)
                && (seg.is_remote() || dir.join("data.l0b").exists());
            same.then(|| seg.clone())
        };
        let mut attempts = 0;
        loop {
            let opened: Vec<_> = list_segment_dirs(root_dir)?
                .into_par_iter()
                .map(|dir| match reusable(&dir) {
                    Some(seg) => Ok(seg),
                    None => SegmentReader::open(&dir)
                        .map(Arc::new)
                        .map_err(|e| (dir, e)),
                })
                .collect();
            // Another process removed or archived a segment after it was listed: list again. A
            // file that is really missing stays so.
            let changed = |res: &Result<_, (PathBuf, SegmentError)>| match res {
                Err((dir, SegmentError::Io(e))) if e.kind() == ErrorKind::NotFound => {
                    attempts < if dir.exists() { 3 } else { 50 }
                }
                _ => false,
            };
            if opened.iter().any(changed) {
                attempts += 1;
                continue;
            }
            let mut db = Self::default();
            for res in opened {
                match res {
                    Ok(segment) => db.segments.push(segment),
                    // Too many open files, for example, says nothing about the segment.
                    Err((_, SegmentError::Io(e))) if e.kind() != ErrorKind::NotFound => {
                        return Err(e.into());
                    }
                    Err((dir, e)) => db.unreadable.push((dir, e.to_string())),
                }
            }
            return Ok(db);
        }
    }

    /// True if `field` has one of `types` in every segment that contains it. The typed kernels
    /// below decode a fixed physical layout, but types are inferred per segment.
    pub(crate) fn column_is(&self, field: &str, types: &[ColumnType]) -> bool {
        self.segments
            .iter()
            .all(|seg| match seg.col_index.get(field) {
                Some(&i) => types.contains(&seg.manifest.columns[i].col_type),
                None => field != LINE_FIELD && !seg.col_index.contains_key(EXTRA_KV),
            })
    }

    fn read_chunk_tracked(
        seg: &SegmentReader,
        cref: &ChunkRef,
        stats: &AtomicStats,
    ) -> Result<Vec<u8>, SegmentError> {
        stats.count_read(cref);
        seg.read_chunk(cref)
    }

    /// Q1: Needle exact lookup on `UuidOrStr` / `RawString` column.
    pub fn query_q1_needle(
        &self,
        field: &str,
        needle: &str,
        opts: QueryOptions,
    ) -> Result<(u64, QueryStats), SegmentError> {
        let stats = AtomicStats::default();
        let needle_hash = hash_bytes_64(needle.as_bytes());

        let total: u64 = self
            .segments
            .par_iter()
            .map(|seg| -> Result<u64, SegmentError> {
                let Some(&c_idx) = seg.col_index.get(field) else {
                    return Ok(0);
                };
                let col_type = seg.manifest.columns[c_idx].col_type;
                let seg_cnt: u64 = (0..seg.manifest.blocks.len())
                    .into_par_iter()
                    .map(|b_idx| -> Result<u64, SegmentError> {
                        stats.blocks_total.fetch_add(1, Ordering::Relaxed);
                        let blk = &seg.manifest.blocks[b_idx];
                        let Some(cref) = blk.col_chunks[c_idx].as_ref() else {
                            return Ok(0);
                        };
                        if opts.enable_bloom_filters
                            && let Some(bf) = seg.blooms[b_idx][c_idx].as_ref()
                            && !bf.might_contain_hash(needle_hash)
                        {
                            return Ok(0);
                        }
                        stats.blocks_scanned.fetch_add(1, Ordering::Relaxed);
                        let raw = Self::read_chunk_tracked(seg, cref, &stats)?;
                        let cnt = match col_type {
                            ColumnType::UuidOrStr => {
                                count_uuid_or_str_eq(&raw, blk.row_count, needle)?
                            }
                            ColumnType::DictString => {
                                crate::encoding::decode_dict_str_col(&raw, blk.row_count)?
                                    .iter()
                                    .flatten()
                                    .filter(|v| v.as_str() == needle)
                                    .count() as u64
                            }
                            _ => {
                                let vals =
                                    crate::encoding::decode_raw_str_col(&raw, blk.row_count)?;
                                vals.iter()
                                    .flatten()
                                    .filter(|v| v.as_str() == needle)
                                    .count() as u64
                            }
                        };
                        Ok(cnt)
                    })
                    .try_reduce(|| 0u64, |a, b| Ok(a + b))?;
                Ok(seg_cnt)
            })
            .try_reduce(|| 0u64, |a, b| Ok(a + b))?;

        Ok((total, stats.snapshot()))
    }

    /// Q2: Exact IPv4/IPv6 match on `client_ip` (`IpAddr` native binary column).
    pub fn query_q2_exact_ip(
        &self,
        ip_str: &str,
        opts: QueryOptions,
    ) -> Result<(u64, QueryStats), SegmentError> {
        let target_ip: IpAddr = ip_str
            .parse()
            .map_err(|_| SegmentError::Invalid(format!("invalid ip {ip_str}")))?;
        let ip_hash = match target_ip {
            IpAddr::V4(v4) => hash_bytes_64(&v4.octets()),
            IpAddr::V6(v6) => hash_bytes_64(&v6.octets()),
        };
        let target_v4_u32 = match target_ip {
            IpAddr::V4(v4) => Some(u32::from(v4)),
            IpAddr::V6(_) => None,
        };
        let stats = AtomicStats::default();

        let total: u64 = self
            .segments
            .par_iter()
            .map(|seg| -> Result<u64, SegmentError> {
                let Some(&c_idx) = seg.col_index.get("client_ip") else {
                    return Ok(0);
                };
                let seg_cnt: u64 = (0..seg.manifest.blocks.len())
                    .into_par_iter()
                    .map(|b_idx| -> Result<u64, SegmentError> {
                        stats.blocks_total.fetch_add(1, Ordering::Relaxed);
                        let blk = &seg.manifest.blocks[b_idx];
                        let Some(cref) = blk.col_chunks[c_idx].as_ref() else {
                            return Ok(0);
                        };
                        if opts.enable_zone_maps
                            && let (Some(u), Some(ZoneMap::Ipv4 { min, max, .. })) =
                                (target_v4_u32, blk.col_zone_maps[c_idx].as_ref())
                            && (u < *min || u > *max)
                        {
                            return Ok(0);
                        }
                        if opts.enable_bloom_filters
                            && let Some(bf) = seg.blooms[b_idx][c_idx].as_ref()
                            && !bf.might_contain_hash(ip_hash)
                        {
                            return Ok(0);
                        }
                        stats.blocks_scanned.fetch_add(1, Ordering::Relaxed);
                        let raw = Self::read_chunk_tracked(seg, cref, &stats)?;
                        if seg.manifest.columns[c_idx].col_type == ColumnType::DictIpAddr {
                            Ok(count_dict_ip_eq(&raw, blk.row_count, target_ip)?)
                        } else {
                            Ok(count_ip_eq(&raw, blk.row_count, target_ip)?)
                        }
                    })
                    .try_reduce(|| 0u64, |a, b| Ok(a + b))?;
                Ok(seg_cnt)
            })
            .try_reduce(|| 0u64, |a, b| Ok(a + b))?;

        Ok((total, stats.snapshot()))
    }

    /// Q3: IPv4 CIDR match within a timestamp window `[start_ns, end_ns)`.
    pub fn query_q3_cidr_window(
        &self,
        cidr: &str,
        start_ns: i64,
        end_ns: i64,
        opts: QueryOptions,
    ) -> Result<(u64, QueryStats), SegmentError> {
        let (net, mask) = crate::ql::parse_ipv4_cidr(cidr)?;
        let net_end = net | !mask;
        let stats = AtomicStats::default();

        let total: u64 = self
            .segments
            .par_iter()
            .map(|seg| -> Result<u64, SegmentError> {
                if opts.enable_zone_maps
                    && (seg.manifest.max_ts_ns < start_ns || seg.manifest.min_ts_ns >= end_ns)
                {
                    stats
                        .blocks_total
                        .fetch_add(seg.manifest.blocks.len() as u64, Ordering::Relaxed);
                    return Ok(0);
                }
                let Some(&c_idx) = seg.col_index.get("client_ip") else {
                    return Ok(0);
                };
                let seg_cnt: u64 = (0..seg.manifest.blocks.len())
                    .into_par_iter()
                    .map(|b_idx| -> Result<u64, SegmentError> {
                        stats.blocks_total.fetch_add(1, Ordering::Relaxed);
                        let blk = &seg.manifest.blocks[b_idx];
                        if opts.enable_zone_maps
                            && (blk.max_ts_ns < start_ns || blk.min_ts_ns >= end_ns)
                        {
                            return Ok(0);
                        }
                        if opts.enable_zone_maps
                            && let Some(ZoneMap::Ipv4 { min, max, .. }) =
                                blk.col_zone_maps[c_idx].as_ref()
                            && (*max < net || *min > net_end)
                        {
                            return Ok(0);
                        }
                        let Some(cref) = blk.col_chunks[c_idx].as_ref() else {
                            return Ok(0);
                        };
                        stats.blocks_scanned.fetch_add(1, Ordering::Relaxed);
                        let ts_raw = Self::read_chunk_tracked(seg, &blk.ts_chunk, &stats)?;
                        let ip_raw = Self::read_chunk_tracked(seg, cref, &stats)?;
                        if seg.manifest.columns[c_idx].col_type == ColumnType::DictIpAddr {
                            Ok(count_dict_ip_cidr_with_ts(
                                &ts_raw,
                                &ip_raw,
                                blk.row_count,
                                start_ns,
                                end_ns,
                                net,
                                mask,
                            )?)
                        } else {
                            Ok(count_ip_cidr_with_ts(
                                &ts_raw,
                                &ip_raw,
                                blk.row_count,
                                start_ns,
                                end_ns,
                                net,
                                mask,
                            )?)
                        }
                    })
                    .try_reduce(|| 0u64, |a, b| Ok(a + b))?;
                Ok(seg_cnt)
            })
            .try_reduce(|| 0u64, |a, b| Ok(a + b))?;

        Ok((total, stats.snapshot()))
    }

    /// Evaluates 1 or 2 substring predicates (`AND`) on the `msg` (`TemplatedMsg`) column.
    /// Used for Q4 (single static phrase) and Q5 (dual rare substring).
    pub fn query_msg_substrings(
        &self,
        needles: &[&str],
        opts: QueryOptions,
    ) -> Result<(u64, QueryStats), SegmentError> {
        let stats = AtomicStats::default();
        let finders: Vec<memmem::Finder<'_>> = needles
            .iter()
            .map(|n| memmem::Finder::new(n.as_bytes()))
            .collect();

        let total: u64 = self
            .segments
            .par_iter()
            .map(|seg| -> Result<u64, SegmentError> {
                let Some(&c_idx) = seg.col_index.get("msg") else {
                    return Ok(0);
                };
                // Classify each template in this segment against all needles (AND)
                let n_tpl = seg.manifest.templates.len();
                let mut tpl_state = vec![TemplateMatch::CandidateNeedsParams; n_tpl];
                let mut any_possible = false;
                let mut need_params = false;

                if opts.enable_template_pruning {
                    for (tid, entry) in seg.manifest.templates.iter().enumerate() {
                        let mut combined = TemplateMatch::DefiniteMatch;
                        for &needle in needles {
                            match classify_template_substring(entry, tid as u16, needle) {
                                TemplateMatch::DefiniteNoMatch => {
                                    combined = TemplateMatch::DefiniteNoMatch;
                                    break;
                                }
                                TemplateMatch::CandidateNeedsParams => {
                                    combined = TemplateMatch::CandidateNeedsParams;
                                }
                                TemplateMatch::DefiniteMatch => {}
                            }
                        }
                        tpl_state[tid] = combined;
                        if combined != TemplateMatch::DefiniteNoMatch {
                            any_possible = true;
                        }
                        if combined == TemplateMatch::CandidateNeedsParams {
                            need_params = true;
                        }
                    }
                    // Note: tid 0 (RAW_FALLBACK) is always CandidateNeedsParams, so check if any block actually uses it
                    if !any_possible {
                        stats
                            .blocks_total
                            .fetch_add(seg.manifest.blocks.len() as u64, Ordering::Relaxed);
                        return Ok(0);
                    }
                } else {
                    need_params = true;
                }

                let seg_cnt: u64 = (0..seg.manifest.blocks.len())
                    .into_par_iter()
                    .map(|b_idx| -> Result<u64, SegmentError> {
                        stats.blocks_total.fetch_add(1, Ordering::Relaxed);
                        let blk = &seg.manifest.blocks[b_idx];
                        let Some(cref) = blk.col_chunks[c_idx].as_ref() else {
                            return Ok(0);
                        };
                        stats.blocks_scanned.fetch_add(1, Ordering::Relaxed);
                        let raw_tids = Self::read_chunk_tracked(seg, cref, &stats)?;
                        let tids = decode_template_ids(&raw_tids, blk.row_count)?;

                        if opts.enable_template_pruning {
                            let mut definite_cnt = 0u64;
                            let mut has_candidate_row = false;
                            for &tid in &tids {
                                match tpl_state[tid as usize] {
                                    TemplateMatch::DefiniteMatch => definite_cnt += 1,
                                    TemplateMatch::CandidateNeedsParams => has_candidate_row = true,
                                    TemplateMatch::DefiniteNoMatch => {}
                                }
                            }
                            if !has_candidate_row || !need_params {
                                // Fast path: ZERO param decompression!
                                return Ok(definite_cnt);
                            }
                            // Only decode params if at least one row in this block has a Candidate template
                            let aux_ref = blk.col_aux_chunks[c_idx].as_ref().unwrap();
                            let raw_params = Self::read_chunk_tracked(seg, aux_ref, &stats)?;
                            let params = decode_template_params(&raw_params, blk.row_count)?;
                            let mut cnt = definite_cnt;
                            for (i, &tid) in tids.iter().enumerate() {
                                if tpl_state[tid as usize] == TemplateMatch::CandidateNeedsParams {
                                    let full = if tid == RAW_FALLBACK_TID {
                                        match params[i].first() {
                                            Some(raw) => raw.clone(),
                                            None => continue, // null
                                        }
                                    } else {
                                        let refs: Vec<&str> =
                                            params[i].iter().map(String::as_str).collect();
                                        reconstruct_template(
                                            &seg.manifest.templates[tid as usize].pattern,
                                            &refs,
                                        )
                                    };
                                    let b = full.as_bytes();
                                    if finders.iter().all(|f| f.find(b).is_some()) {
                                        cnt += 1;
                                    }
                                }
                            }
                            Ok(cnt)
                        } else {
                            // Break-test path: template pruning disabled -> always decompress params and scan all rows
                            let aux_ref = blk.col_aux_chunks[c_idx].as_ref().unwrap();
                            let raw_params = Self::read_chunk_tracked(seg, aux_ref, &stats)?;
                            let params = decode_template_params(&raw_params, blk.row_count)?;
                            let mut cnt = 0u64;
                            for (i, &tid) in tids.iter().enumerate() {
                                let full = if tid == RAW_FALLBACK_TID {
                                    match params[i].first() {
                                        Some(raw) => raw.clone(),
                                        None => continue, // null
                                    }
                                } else {
                                    let refs: Vec<&str> =
                                        params[i].iter().map(String::as_str).collect();
                                    reconstruct_template(
                                        &seg.manifest.templates[tid as usize].pattern,
                                        &refs,
                                    )
                                };
                                let b = full.as_bytes();
                                if finders.iter().all(|f| f.find(b).is_some()) {
                                    cnt += 1;
                                }
                            }
                            Ok(cnt)
                        }
                    })
                    .try_reduce(|| 0u64, |a, b| Ok(a + b))?;
                Ok(seg_cnt)
            })
            .try_reduce(|| 0u64, |a, b| Ok(a + b))?;

        Ok((total, stats.snapshot()))
    }

    /// Q6: Regex scan on `uri` (uses sound template-regex pre-filtering on `TemplatedMsg`,
    /// or zero-allocation byte-slice scan on `RawString`).
    pub fn query_q6_uri_regex(
        &self,
        pattern: &str,
        literal_prefix: Option<&str>,
        opts: QueryOptions,
    ) -> Result<(u64, QueryStats), SegmentError> {
        let re = BytesRegex::new(pattern)
            .map_err(|e| SegmentError::Invalid(format!("invalid regex: {e}")))?;
        let mut shape = RegexShape::analyze(pattern);
        if let Some(pfx) = literal_prefix {
            shape.literal_prefix = Some(pfx.as_bytes().to_vec());
        }
        let prefix_bytes = shape.literal_prefix.as_deref();
        let stats = AtomicStats::default();

        let total: u64 = self
            .segments
            .par_iter()
            .map(|seg| -> Result<u64, SegmentError> {
                let Some(&c_idx) = seg.col_index.get("uri") else {
                    return Ok(0);
                };
                let col_type = seg.manifest.columns[c_idx].col_type;

                if col_type == ColumnType::TemplatedMsg {
                    let tpl_state: Vec<TemplateMatch> = if opts.enable_template_pruning {
                        seg.manifest
                            .templates
                            .iter()
                            .enumerate()
                            .map(|(tid, e)| classify_template_regex(e, tid as u16, &re, &shape))
                            .collect()
                    } else {
                        vec![TemplateMatch::CandidateNeedsParams; seg.manifest.templates.len()]
                    };

                    let seg_cnt: u64 = (0..seg.manifest.blocks.len())
                        .into_par_iter()
                        .map(|b_idx| -> Result<u64, SegmentError> {
                            stats.blocks_total.fetch_add(1, Ordering::Relaxed);
                            let blk = &seg.manifest.blocks[b_idx];
                            let Some(cref) = blk.col_chunks[c_idx].as_ref() else {
                                return Ok(0);
                            };
                            stats.blocks_scanned.fetch_add(1, Ordering::Relaxed);
                            let raw_tids = Self::read_chunk_tracked(seg, cref, &stats)?;
                            let tids = decode_template_ids(&raw_tids, blk.row_count)?;

                            let mut definite_cnt = 0u64;
                            let mut has_candidate = false;
                            for &tid in &tids {
                                match tpl_state[tid as usize] {
                                    TemplateMatch::DefiniteMatch => definite_cnt += 1,
                                    TemplateMatch::CandidateNeedsParams => has_candidate = true,
                                    TemplateMatch::DefiniteNoMatch => {}
                                }
                            }
                            if !has_candidate {
                                return Ok(definite_cnt);
                            }

                            let aux_ref = blk.col_aux_chunks[c_idx].as_ref().unwrap();
                            let raw_params = Self::read_chunk_tracked(seg, aux_ref, &stats)?;
                            let params = decode_template_params(&raw_params, blk.row_count)?;
                            let mut cnt = definite_cnt;
                            for (i, &tid) in tids.iter().enumerate() {
                                if tpl_state[tid as usize] == TemplateMatch::CandidateNeedsParams {
                                    let full = if tid == RAW_FALLBACK_TID {
                                        let Some(raw) = params[i].first() else {
                                            continue; // null
                                        };
                                        raw.clone()
                                    } else {
                                        let refs: Vec<&str> =
                                            params[i].iter().map(String::as_str).collect();
                                        reconstruct_template(
                                            &seg.manifest.templates[tid as usize].pattern,
                                            &refs,
                                        )
                                    };
                                    let b = full.as_bytes();
                                    if let Some(pfx) = prefix_bytes
                                        && !b.starts_with(pfx)
                                    {
                                        continue;
                                    }
                                    if re.is_match(b) {
                                        cnt += 1;
                                    }
                                }
                            }
                            Ok(cnt)
                        })
                        .try_reduce(|| 0u64, |a, b| Ok(a + b))?;
                    return Ok(seg_cnt);
                }

                // RawString fallback: zero-allocation byte-slice scan
                let seg_cnt: u64 = (0..seg.manifest.blocks.len())
                    .into_par_iter()
                    .map(|b_idx| -> Result<u64, SegmentError> {
                        stats.blocks_total.fetch_add(1, Ordering::Relaxed);
                        let blk = &seg.manifest.blocks[b_idx];
                        let Some(cref) = blk.col_chunks[c_idx].as_ref() else {
                            return Ok(0);
                        };
                        stats.blocks_scanned.fetch_add(1, Ordering::Relaxed);
                        let raw = Self::read_chunk_tracked(seg, cref, &stats)?;
                        let mut pos = 0usize;
                        let present = decode_null_bitmap(&raw, blk.row_count, &mut pos)?;
                        let mut cnt = 0u64;
                        for p in present {
                            if p {
                                let len = usize::try_from(get_varint_u64(&raw, &mut pos)?)
                                    .map_err(|_| {
                                        SegmentError::Invalid("uri len overflow".into())
                                    })?;
                                let end = pos.checked_add(len).ok_or_else(|| {
                                    SegmentError::Invalid("uri range overflow".into())
                                })?;
                                let slice = raw
                                    .get(pos..end)
                                    .ok_or_else(|| SegmentError::Invalid("uri slice OOB".into()))?;
                                pos = end;
                                if let Some(pfx) = prefix_bytes
                                    && !slice.starts_with(pfx)
                                {
                                    continue;
                                }
                                if re.is_match(slice) {
                                    cnt += 1;
                                }
                            }
                        }
                        Ok(cnt)
                    })
                    .try_reduce(|| 0u64, |a, b| Ok(a + b))?;
                Ok(seg_cnt)
            })
            .try_reduce(|| 0u64, |a, b| Ok(a + b))?;

        Ok((total, stats.snapshot()))
    }

    /// Q7: Numeric range filter (`latency_ms > min_latency AND status >= min_status`).
    pub fn query_q7_numeric_range(
        &self,
        min_latency: i64,
        min_status: i64,
        opts: QueryOptions,
    ) -> Result<(u64, QueryStats), SegmentError> {
        let stats = AtomicStats::default();
        let total: u64 = self
            .segments
            .par_iter()
            .map(|seg| -> Result<u64, SegmentError> {
                let (Some(&lat_idx), Some(&st_idx)) =
                    (seg.col_index.get("latency_ms"), seg.col_index.get("status"))
                else {
                    return Ok(0);
                };
                let seg_cnt: u64 = (0..seg.manifest.blocks.len())
                    .into_par_iter()
                    .map(|b_idx| -> Result<u64, SegmentError> {
                        stats.blocks_total.fetch_add(1, Ordering::Relaxed);
                        let blk = &seg.manifest.blocks[b_idx];
                        if opts.enable_zone_maps {
                            if let Some(ZoneMap::Int64 { max, .. }) =
                                blk.col_zone_maps[lat_idx].as_ref()
                                && *max <= min_latency
                            {
                                return Ok(0);
                            }
                            if let Some(ZoneMap::Int64 { max, .. }) =
                                blk.col_zone_maps[st_idx].as_ref()
                                && *max < min_status
                            {
                                return Ok(0);
                            }
                        }
                        let (Some(lat_ref), Some(st_ref)) = (
                            blk.col_chunks[lat_idx].as_ref(),
                            blk.col_chunks[st_idx].as_ref(),
                        ) else {
                            return Ok(0);
                        };
                        stats.blocks_scanned.fetch_add(1, Ordering::Relaxed);
                        let st_raw = Self::read_chunk_tracked(seg, st_ref, &stats)?;
                        let lat_raw = Self::read_chunk_tracked(seg, lat_ref, &stats)?;
                        Ok(count_i64_pair_range(
                            &st_raw,
                            &lat_raw,
                            blk.row_count,
                            min_status,
                            min_latency,
                        )?)
                    })
                    .try_reduce(|| 0u64, |a, b| Ok(a + b))?;
                Ok(seg_cnt)
            })
            .try_reduce(|| 0u64, |a, b| Ok(a + b))?;

        Ok((total, stats.snapshot()))
    }

    fn all_blocks(&self) -> Vec<(&SegmentReader, usize)> {
        self.segments
            .iter()
            .flat_map(|seg| (0..seg.manifest.blocks.len()).map(move |b| (seg.as_ref(), b)))
            .collect()
    }

    /// Q8: High-cardinality `topk(k)` on `client_ip`, on native `u32`/`u128` keys.
    pub fn query_q8_topk_ip(
        &self,
        k: usize,
    ) -> Result<(Vec<(String, u64)>, QueryStats), SegmentError> {
        #[derive(Clone, Default)]
        struct Part {
            v4: Vec<(u32, u64)>,
            v6: Vec<(u128, u64)>,
        }
        let stats = AtomicStats::default();
        let count_block = |&(seg, b_idx): &(&SegmentReader, usize)| {
            stats.blocks_total.fetch_add(1, Ordering::Relaxed);
            let blk = &seg.manifest.blocks[b_idx];
            let Some(&c_idx) = seg.col_index.get("client_ip") else {
                return Ok(Vec::new());
            };
            let Some(cref) = blk.col_chunks[c_idx].as_ref() else {
                return Ok(Vec::new());
            };
            stats.blocks_scanned.fetch_add(1, Ordering::Relaxed);
            let raw = Self::read_chunk_tracked(seg, cref, &stats)?;
            let mut parts = vec![Part::default(); COUNT_PARTS];
            let mut add = |ip: IpAddr, n: u64| match ip {
                IpAddr::V4(ip) => {
                    let ip = u32::from(ip);
                    parts[count_part(ip.into())].v4.push((ip, n));
                }
                IpAddr::V6(ip) => {
                    let ip = u128::from(ip);
                    let part = count_part((ip >> 64) as u64 ^ ip as u64);
                    parts[part].v6.push((ip, n));
                }
            };
            if seg.manifest.columns[c_idx].col_type == ColumnType::DictIpAddr {
                for_each_dict_ip_count(&raw, blk.row_count, add)?;
            } else {
                let (mut v4, mut v6) = (FxHashMap::default(), FxHashMap::default());
                agg_ip_counts_fx(&raw, blk.row_count, &mut v4, &mut v6)?;
                v4.into_iter()
                    .for_each(|(ip, n)| add(Ipv4Addr::from(ip).into(), n));
                v6.into_iter()
                    .for_each(|(ip, n)| add(Ipv6Addr::from(ip).into(), n));
            }
            Ok(parts)
        };

        type Sums = (FxHashMap<u32, u64>, FxHashMap<u128, u64>);
        let mut sums: Vec<Sums> = vec![Sums::default(); COUNT_PARTS];
        for blocks in self.all_blocks().chunks(count_batch()) {
            let split: Vec<Vec<Part>> = blocks
                .par_iter()
                .map(count_block)
                .collect::<Result<_, SegmentError>>()?;
            sums.par_iter_mut().enumerate().for_each(|(p, (v4, v6))| {
                for part in split.iter().filter_map(|parts| parts.get(p)) {
                    for &(ip, n) in &part.v4 {
                        *v4.entry(ip).or_default() += n;
                    }
                    for &(ip, n) in &part.v6 {
                        *v6.entry(ip).or_default() += n;
                    }
                }
            });
        }
        fn top<K>(sums: FxHashMap<K, u64>, k: usize) -> Vec<(K, u64)> {
            let mut top = sums.into_iter().collect();
            truncate_to_top(&mut top, k);
            top
        }
        let tops: Vec<_> = sums
            .into_par_iter()
            .map(|(v4, v6)| (top(v4, k), top(v6, k)))
            .collect();
        let (v4, v6): (Vec<_>, Vec<_>) = tops.into_iter().unzip();
        let (mut v4_top, mut v6_top) = (v4.concat(), v6.concat());
        // Only materialize String for the top candidates!
        truncate_to_top(&mut v4_top, k);
        truncate_to_top(&mut v6_top, k);

        let mut combined: Vec<(String, u64)> = Vec::with_capacity(v4_top.len() + v6_top.len());
        for (ip, cnt) in v4_top {
            combined.push((Ipv4Addr::from(ip).to_string(), cnt));
        }
        for (ip, cnt) in v6_top {
            combined.push((Ipv6Addr::from(ip).to_string(), cnt));
        }
        combined.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        combined.truncate(k);

        Ok((combined, stats.snapshot()))
    }

    /// Q9: 5-minute time-bucket histogram filtered by `stream` and `severity`.
    pub fn query_q9_histogram(
        &self,
        stream: &str,
        severity: &str,
        bucket_secs: i64,
        opts: QueryOptions,
    ) -> Result<(u64, BTreeMap<i64, u64>, QueryStats), SegmentError> {
        let Some(target_sev) = severity_query_code(severity) else {
            return Ok((0, BTreeMap::new(), QueryStats::default()));
        };
        let bucket_ns = bucket_secs
            .checked_mul(1_000_000_000)
            .ok_or_else(|| SegmentError::Invalid("histogram bucket_secs overflow".into()))?;
        if bucket_ns <= 0 {
            return Err(SegmentError::Invalid(
                "histogram bucket_secs must be positive".into(),
            ));
        }
        let stats = AtomicStats::default();

        let partial: Vec<BTreeMap<i64, u64>> = self
            .all_blocks()
            .into_par_iter()
            .map(|(seg, b_idx)| -> Result<BTreeMap<i64, u64>, SegmentError> {
                stats.blocks_total.fetch_add(1, Ordering::Relaxed);
                let blk = &seg.manifest.blocks[b_idx];
                let mut counts = BTreeMap::new();
                let Some(&target_sid) = seg.stream_index.get(stream) else {
                    return Ok(counts);
                };
                if opts.enable_zone_maps && !blk.stream_ids_present.contains(&target_sid) {
                    return Ok(counts);
                }
                stats.blocks_scanned.fetch_add(1, Ordering::Relaxed);
                let sid_raw = Self::read_chunk_tracked(seg, &blk.stream_chunk, &stats)?;
                let sids = decode_rle_u32(&sid_raw, blk.row_count)?;
                let sev_raw = Self::read_chunk_tracked(seg, &blk.severity_chunk, &stats)?;
                let sevs = decode_rle_u8(&sev_raw, blk.row_count)?;
                // Rows are sorted by stream: those after the last one of this stream do not matter.
                let end = sids.iter().rposition(|&sid| sid == target_sid);
                let end = end.map_or(0, |last| last + 1);
                let ts_raw = Self::read_chunk_tracked(seg, &blk.ts_chunk, &stats)?;
                let ts = decode_ts_dod(&ts_raw, end)?;
                let rows = sids.iter().zip(&sevs).zip(&ts);
                count_buckets(
                    rows.filter(|((sid, sev), _)| **sid == target_sid && **sev == target_sev)
                        .map(|(_, &ts)| ts),
                    bucket_secs,
                    bucket_ns,
                    &mut counts,
                );
                Ok(counts)
            })
            .collect::<Result<_, _>>()?;

        let mut merged: BTreeMap<i64, u64> = BTreeMap::new();
        let mut total = 0u64;
        for (b, c) in partial.into_iter().flatten() {
            *merged.entry(b).or_insert(0) += c;
            total += c;
        }
        Ok((total, merged, stats.snapshot()))
    }

    /// Q10: Multi-field boolean predicate (`stream` + `ts` window + `latency_ms > min` + `msg` contains sub).
    pub fn query_q10_multi_field(
        &self,
        stream: &str,
        start_ns: i64,
        end_ns: i64,
        min_latency: i64,
        msg_sub: &str,
        opts: QueryOptions,
    ) -> Result<(u64, QueryStats), SegmentError> {
        let stats = AtomicStats::default();
        let finder = memmem::Finder::new(msg_sub.as_bytes());

        let total: u64 = self
            .segments
            .par_iter()
            .map(|seg| -> Result<u64, SegmentError> {
                if opts.enable_zone_maps
                    && (seg.manifest.max_ts_ns < start_ns || seg.manifest.min_ts_ns >= end_ns)
                {
                    stats
                        .blocks_total
                        .fetch_add(seg.manifest.blocks.len() as u64, Ordering::Relaxed);
                    return Ok(0);
                }
                let Some(&target_sid) = seg.stream_index.get(stream) else {
                    stats
                        .blocks_total
                        .fetch_add(seg.manifest.blocks.len() as u64, Ordering::Relaxed);
                    return Ok(0);
                };
                let (Some(&lat_idx), Some(&msg_idx)) =
                    (seg.col_index.get("latency_ms"), seg.col_index.get("msg"))
                else {
                    return Ok(0);
                };

                let tpl_state: Vec<TemplateMatch> = if opts.enable_template_pruning {
                    seg.manifest
                        .templates
                        .iter()
                        .enumerate()
                        .map(|(tid, e)| classify_template_substring(e, tid as u16, msg_sub))
                        .collect()
                } else {
                    vec![TemplateMatch::CandidateNeedsParams; seg.manifest.templates.len()]
                };

                let seg_cnt: u64 = (0..seg.manifest.blocks.len())
                    .into_par_iter()
                    .map(|b_idx| -> Result<u64, SegmentError> {
                        stats.blocks_total.fetch_add(1, Ordering::Relaxed);
                        let blk = &seg.manifest.blocks[b_idx];
                        if opts.enable_zone_maps {
                            if blk.max_ts_ns < start_ns || blk.min_ts_ns >= end_ns {
                                return Ok(0);
                            }
                            if !blk.stream_ids_present.contains(&target_sid) {
                                return Ok(0);
                            }
                            if let Some(ZoneMap::Int64 { max, .. }) =
                                blk.col_zone_maps[lat_idx].as_ref()
                                && *max <= min_latency
                            {
                                return Ok(0);
                            }
                        }
                        let (Some(lat_ref), Some(msg_ref)) = (
                            blk.col_chunks[lat_idx].as_ref(),
                            blk.col_chunks[msg_idx].as_ref(),
                        ) else {
                            return Ok(0);
                        };
                        stats.blocks_scanned.fetch_add(1, Ordering::Relaxed);

                        // Cheapest-first selection vector: stream -> ts -> latency -> msg
                        let sid_raw = Self::read_chunk_tracked(seg, &blk.stream_chunk, &stats)?;
                        let sids = decode_rle_u32(&sid_raw, blk.row_count)?;
                        let ts_raw = Self::read_chunk_tracked(seg, &blk.ts_chunk, &stats)?;
                        let ts = decode_ts_dod(&ts_raw, blk.row_count)?;
                        let lat_raw = Self::read_chunk_tracked(seg, lat_ref, &stats)?;
                        let lats = decode_i64_col(&lat_raw, blk.row_count)?;

                        let mut sel: Vec<usize> = Vec::new();
                        for i in 0..blk.row_count {
                            if sids[i] == target_sid
                                && ts[i] >= start_ns
                                && ts[i] < end_ns
                                && let Some(lv) = lats[i]
                                && lv > min_latency
                            {
                                sel.push(i);
                            }
                        }
                        if sel.is_empty() {
                            return Ok(0);
                        }

                        let raw_tids = Self::read_chunk_tracked(seg, msg_ref, &stats)?;
                        let tids = decode_template_ids(&raw_tids, blk.row_count)?;

                        let mut cnt = 0u64;
                        let mut candidate_rows = Vec::new();
                        for &r in &sel {
                            match tpl_state[tids[r] as usize] {
                                TemplateMatch::DefiniteMatch => cnt += 1,
                                TemplateMatch::CandidateNeedsParams => candidate_rows.push(r),
                                TemplateMatch::DefiniteNoMatch => {}
                            }
                        }
                        if !candidate_rows.is_empty() {
                            let aux_ref = blk.col_aux_chunks[msg_idx].as_ref().unwrap();
                            let raw_params = Self::read_chunk_tracked(seg, aux_ref, &stats)?;
                            let params = decode_template_params(&raw_params, blk.row_count)?;
                            for r in candidate_rows {
                                let tid = tids[r];
                                let full = if tid == RAW_FALLBACK_TID {
                                    match params[r].first() {
                                        Some(raw) => raw.clone(),
                                        None => continue, // null
                                    }
                                } else {
                                    let refs: Vec<&str> =
                                        params[r].iter().map(String::as_str).collect();
                                    reconstruct_template(
                                        &seg.manifest.templates[tid as usize].pattern,
                                        &refs,
                                    )
                                };
                                if finder.find(full.as_bytes()).is_some() {
                                    cnt += 1;
                                }
                            }
                        }
                        Ok(cnt)
                    })
                    .try_reduce(|| 0u64, |a, b| Ok(a + b))?;
                Ok(seg_cnt)
            })
            .try_reduce(|| 0u64, |a, b| Ok(a + b))?;

        Ok((total, stats.snapshot()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_match_a_division_per_row() {
        let ts = [
            i64::MIN,
            i64::MIN + 1,
            -300_000_000_001,
            -300_000_000_000,
            -1,
            0,
            1,
            299_999_999_999,
            300_000_000_000,
            5,
            i64::MAX - 1,
            i64::MAX,
        ];
        for secs in [1, 300, 86_400, i64::MAX / 1_000_000_000] {
            let ns = secs * 1_000_000_000;
            let mut expected = BTreeMap::new();
            for t in ts {
                *expected.entry(t.div_euclid(ns) * secs).or_insert(0) += 1;
            }
            let mut counts = BTreeMap::new();
            count_buckets(ts.into_iter(), secs, ns, &mut counts);
            assert_eq!(counts, expected);
        }
    }
}
