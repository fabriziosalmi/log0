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
    agg_dict_ip_counts_fx, agg_ip_counts_fx, count_dict_ip_cidr_with_ts, count_dict_ip_eq,
    count_i64_pair_range, count_ip_cidr_with_ts, count_ip_eq, count_uuid_or_str_eq, decode_i64_col,
    decode_null_bitmap, decode_rle_u8, decode_rle_u32, decode_ts_dod, get_varint_u64,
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

    /// Q8: High-cardinality `topk(k)` on `client_ip` using zero-string native `u32`/`u128` hash maps.
    pub fn query_q8_topk_ip(
        &self,
        k: usize,
    ) -> Result<(Vec<(String, u64)>, QueryStats), SegmentError> {
        let stats = AtomicStats::default();

        let (merged_v4, merged_v6): (FxHashMap<u32, u64>, FxHashMap<u128, u64>) = self
            .segments
            .par_iter()
            .flat_map(|seg| {
                let c_idx = seg.col_index.get("client_ip").copied();
                (0..seg.manifest.blocks.len())
                    .into_par_iter()
                    .map(move |b_idx| (seg, c_idx, b_idx))
            })
            .try_fold(
                || {
                    (
                        FxHashMap::with_capacity_and_hasher(16_384, Default::default()),
                        FxHashMap::with_capacity_and_hasher(2048, Default::default()),
                    )
                },
                |(mut v4_map, mut v6_map), (seg, c_idx_opt, b_idx)| -> Result<_, SegmentError> {
                    stats.blocks_total.fetch_add(1, Ordering::Relaxed);
                    let Some(c_idx) = c_idx_opt else {
                        return Ok((v4_map, v6_map));
                    };
                    let blk = &seg.manifest.blocks[b_idx];
                    let Some(cref) = blk.col_chunks[c_idx].as_ref() else {
                        return Ok((v4_map, v6_map));
                    };
                    stats.blocks_scanned.fetch_add(1, Ordering::Relaxed);
                    let raw = Self::read_chunk_tracked(seg, cref, &stats)?;
                    if seg.manifest.columns[c_idx].col_type == ColumnType::DictIpAddr {
                        agg_dict_ip_counts_fx(&raw, blk.row_count, &mut v4_map, &mut v6_map)?;
                    } else {
                        agg_ip_counts_fx(&raw, blk.row_count, &mut v4_map, &mut v6_map)?;
                    }
                    Ok((v4_map, v6_map))
                },
            )
            .try_reduce(
                || (FxHashMap::default(), FxHashMap::default()),
                |(mut a4, mut a6), (b4, b6)| {
                    if b4.len() > a4.len() {
                        let mut big = b4;
                        for (ip, cnt) in a4 {
                            *big.entry(ip).or_insert(0) += cnt;
                        }
                        a4 = big;
                    } else {
                        for (ip, cnt) in b4 {
                            *a4.entry(ip).or_insert(0) += cnt;
                        }
                    }
                    if b6.len() > a6.len() {
                        let mut big = b6;
                        for (ip, cnt) in a6 {
                            *big.entry(ip).or_insert(0) += cnt;
                        }
                        a6 = big;
                    } else {
                        for (ip, cnt) in b6 {
                            *a6.entry(ip).or_insert(0) += cnt;
                        }
                    }
                    Ok((a4, a6))
                },
            )?;

        // Only materialize String for the top candidates!
        let mut v4_top: Vec<(u32, u64)> = merged_v4.into_iter().collect();
        v4_top.sort_unstable_by_key(|a| std::cmp::Reverse(a.1));
        truncate_keeping_ties(&mut v4_top, k);

        let mut v6_top: Vec<(u128, u64)> = merged_v6.into_iter().collect();
        v6_top.sort_unstable_by_key(|a| std::cmp::Reverse(a.1));
        truncate_keeping_ties(&mut v6_top, k);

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

        let partial: Result<Vec<BTreeMap<i64, u64>>, SegmentError> = self
            .segments
            .par_iter()
            .map(|seg| -> Result<BTreeMap<i64, u64>, SegmentError> {
                let Some(&target_sid) = seg.stream_index.get(stream) else {
                    stats
                        .blocks_total
                        .fetch_add(seg.manifest.blocks.len() as u64, Ordering::Relaxed);
                    return Ok(BTreeMap::new());
                };
                let mut seg_map: BTreeMap<i64, u64> = BTreeMap::new();
                for blk in &seg.manifest.blocks {
                    stats.blocks_total.fetch_add(1, Ordering::Relaxed);
                    if opts.enable_zone_maps && !blk.stream_ids_present.contains(&target_sid) {
                        continue;
                    }
                    stats.blocks_scanned.fetch_add(1, Ordering::Relaxed);
                    let sid_raw = Self::read_chunk_tracked(seg, &blk.stream_chunk, &stats)?;
                    let sids = decode_rle_u32(&sid_raw, blk.row_count)?;
                    let sev_raw = Self::read_chunk_tracked(seg, &blk.severity_chunk, &stats)?;
                    let sevs = decode_rle_u8(&sev_raw, blk.row_count)?;
                    let ts_raw = Self::read_chunk_tracked(seg, &blk.ts_chunk, &stats)?;
                    let ts = decode_ts_dod(&ts_raw, blk.row_count)?;

                    for i in 0..blk.row_count {
                        if sids[i] == target_sid && sevs[i] == target_sev {
                            let b_sec = (ts[i].div_euclid(bucket_ns)) * bucket_secs;
                            *seg_map.entry(b_sec).or_insert(0) += 1;
                        }
                    }
                }
                Ok(seg_map)
            })
            .collect();

        let mut merged: BTreeMap<i64, u64> = BTreeMap::new();
        let mut total = 0u64;
        for m in partial? {
            for (b, c) in m {
                *merged.entry(b).or_insert(0) += c;
                total += c;
            }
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
