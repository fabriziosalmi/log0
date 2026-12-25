// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use memmap2::Mmap;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::column::{ChunkReader, Column};
use crate::encoding::{
    CodecError, MAX_CHUNK_RAW_LEN, compress_chunk, decode_rle_u8, decode_rle_u32, decode_ts_dod,
    decompress_chunk, encode_bool_col, encode_dict_ip_col, encode_dict_str_col, encode_f64_col,
    encode_i64_col, encode_ip_col, encode_raw_str_col, encode_rle_u8, encode_rle_u32,
    encode_ts_dod, encode_uuid_or_str_col,
};
use crate::skip_index::{SplitBlockBloom, ZoneMap};
use crate::store::sync_dir;
use crate::template::{
    RAW_FALLBACK_TID, TemplateEntry, TemplateTableBuilder, encode_template_ids,
    encode_template_params,
};
use crate::types::{
    CellValue, ColumnType, CompressionCodec, parse_canonical_ip, parse_canonical_uuid,
    u8_to_severity,
};

#[derive(Debug, Error)]
pub enum SegmentError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("codec error: {0}")]
    Codec(#[from] CodecError),
    #[error("{0}")]
    Invalid(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChunkRef {
    pub offset: u64,
    pub compressed_len: u32,
    pub raw_len: u32,
    pub crc32: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ColumnSchema {
    pub name: String,
    pub col_type: ColumnType,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockMeta {
    pub row_count: usize,
    pub min_ts_ns: i64,
    pub max_ts_ns: i64,
    pub stream_ids_present: Vec<u32>,
    pub ts_chunk: ChunkRef,
    pub stream_chunk: ChunkRef,
    pub severity_chunk: ChunkRef,
    /// Primary chunk per column (for TemplatedMsg: template_ids chunk).
    pub col_chunks: Vec<Option<ChunkRef>>,
    /// Auxiliary chunk per column (for TemplatedMsg: template_params chunk).
    pub col_aux_chunks: Vec<Option<ChunkRef>>,
    /// Per-block zone map per column.
    pub col_zone_maps: Vec<Option<ZoneMap>>,
    /// Offset/len inside `index.l0i` for Split-block Bloom filter per column.
    pub col_bloom_refs: Vec<Option<ChunkRef>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SegmentManifest {
    pub version: u32,
    pub codec: CompressionCodec,
    pub rows: usize,
    pub min_ts_ns: i64,
    pub max_ts_ns: i64,
    pub streams: Vec<String>,
    pub templates: Vec<TemplateEntry>,
    pub columns: Vec<ColumnSchema>,
    /// Names of the fields in `EXTRA_KV`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub overflow_fields: BTreeSet<String>,
    /// Whether `overflow_fields` has all of them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub overflow_fields_complete: bool,
    pub blocks: Vec<BlockMeta>,
    /// Write-ahead log files whose rows are in this segment, and need no replay.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wal_ids: Vec<String>,
}

impl SegmentManifest {
    pub(crate) fn read(seg_dir: &Path) -> Result<Self, SegmentError> {
        let raw = fs::read(seg_dir.join("manifest.json"))?;
        Ok(serde_json::from_slice(&raw)?)
    }
}

/// Column holding, as a JSON object, the fields beyond the per-segment column limit.
pub const EXTRA_KV: &str = "extra_kv";

/// Names of the fixed envelope, which fields cannot have.
fn is_reserved(field: &str) -> bool {
    matches!(field, "ts" | "stream" | "severity" | EXTRA_KV)
}

/// `name` with `suffix`, repeated until the result is not `taken`.
pub fn free_name(name: &str, suffix: &str, taken: impl Fn(&str) -> bool) -> String {
    let mut name = format!("{name}{suffix}");
    while taken(&name) {
        name.push_str(suffix);
    }
    name
}

/// Renames the fields that have a reserved name, without hiding any other field.
fn rename_reserved<T>(fields: &mut [T], name: impl Fn(&mut T) -> &mut String) {
    for i in 0..fields.len() {
        if is_reserved(name(&mut fields[i])) {
            let names: HashSet<String> = fields.iter_mut().map(|f| name(f).clone()).collect();
            let field = name(&mut fields[i]);
            *field = free_name(field, "_field", |n| names.contains(n));
        }
    }
}

/// In-memory columnar staging buffer for one segment prior to sort + flush.
pub struct SegmentBuilder {
    pub block_rows: usize,
    pub codec: CompressionCodec,
    pub zstd_level: i32,
    pub max_columns: usize,

    ts: Vec<i64>,
    stream_ids: Vec<u32>,
    severities: Vec<u8>,
    stream_map: HashMap<String, u32>,
    streams: Vec<String>,

    col_map: HashMap<String, usize>,
    /// Column of each field of the last row. Most rows have the same fields in the same order.
    last_cols: Vec<usize>,
    col_names: Vec<String>,
    col_values: Vec<Vec<CellValue>>,
    extra_kv_col: Option<usize>,
    overflow_fields: BTreeSet<String>,
    /// Bytes of names that `overflow_fields` may still take. `None` once some did not fit.
    overflow_names_left: Option<usize>,
    text_bytes: usize,
    /// Write-ahead log files whose rows are all in this buffer.
    pub wal_ids: Vec<String>,
}

impl SegmentBuilder {
    /// Field names made of data, such as identifiers, must not swell the manifest.
    const MAX_OVERFLOW_NAMES: usize = 64 * 1024;

    pub fn new(
        capacity: usize,
        block_rows: usize,
        codec: CompressionCodec,
        zstd_level: i32,
        max_columns: usize,
    ) -> Self {
        Self {
            block_rows,
            codec,
            zstd_level,
            max_columns,
            ts: Vec::with_capacity(capacity),
            stream_ids: Vec::with_capacity(capacity),
            severities: Vec::with_capacity(capacity),
            stream_map: HashMap::with_capacity(64),
            streams: Vec::with_capacity(64),
            col_map: HashMap::with_capacity(32),
            last_cols: Vec::with_capacity(32),
            col_names: Vec::with_capacity(32),
            col_values: Vec::with_capacity(32),
            extra_kv_col: None,
            overflow_fields: BTreeSet::new(),
            overflow_names_left: Some(Self::MAX_OVERFLOW_NAMES),
            text_bytes: 0,
            wal_ids: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.ts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ts.is_empty()
    }

    /// Memory taken by the rows, roughly.
    pub fn mem_bytes(&self) -> usize {
        self.text_bytes + self.len() * self.col_names.len() * size_of::<CellValue>()
    }

    fn intern_stream(&mut self, stream: &str) -> u32 {
        if let Some(&id) = self.stream_map.get(stream) {
            return id;
        }
        let id = self.streams.len() as u32;
        self.streams.push(stream.to_string());
        self.stream_map.insert(stream.to_string(), id);
        id
    }

    /// Column of the field at `pos` in a row.
    fn find_col(&mut self, name: &str, pos: usize) -> Option<usize> {
        if let Some(&idx) = self.last_cols.get(pos)
            && self.col_names[idx] == name
        {
            return Some(idx);
        }
        let idx = *self.col_map.get(name)?;
        if pos < self.last_cols.len() {
            self.last_cols[pos] = idx;
        } else if pos == self.last_cols.len() {
            self.last_cols.push(idx);
        }
        Some(idx)
    }

    fn intern_col(&mut self, name: &str, pos: usize, row_idx: usize) -> Option<usize> {
        if let Some(idx) = self.find_col(name, pos) {
            return Some(idx);
        }
        if self.col_names.len() >= self.max_columns {
            return None;
        }
        let idx = self.col_names.len();
        self.col_names.push(name.to_string());
        self.col_map.insert(name.to_string(), idx);
        let mut vec = Vec::with_capacity(self.ts.capacity());
        vec.resize(row_idx, CellValue::Null);
        self.col_values.push(vec);
        Some(idx)
    }

    pub fn push_row(
        &mut self,
        ts_ns: i64,
        stream: &str,
        severity: u8,
        mut fields: Vec<(String, CellValue)>,
    ) {
        rename_reserved(&mut fields, |(name, _)| name);
        let row_idx = self.ts.len();
        let sid = self.intern_stream(stream);
        self.ts.push(ts_ns);
        self.stream_ids.push(sid);
        self.severities.push(severity);

        for col in &mut self.col_values {
            col.push(CellValue::Null);
        }

        let mut overflow: Option<serde_json::Map<String, serde_json::Value>> = None;
        for (pos, (name, val)) in fields.into_iter().enumerate() {
            if matches!(val, CellValue::Null) && !self.col_map.contains_key(&name) {
                continue;
            }
            self.text_bytes += val.text_len();
            if let Some(cidx) = self.intern_col(&name, pos, row_idx) {
                if self.col_values[cidx].len() == row_idx {
                    self.col_values[cidx].push(val);
                } else {
                    self.col_values[cidx][row_idx] = val;
                }
            } else {
                if !self.overflow_fields.contains(&name)
                    && let Some(left) = self.overflow_names_left
                {
                    self.overflow_names_left = left.checked_sub(name.len());
                    if self.overflow_names_left.is_some() {
                        self.overflow_fields.insert(name.clone());
                    }
                }
                let map = overflow.get_or_insert_with(serde_json::Map::new);
                map.insert(name, val.to_json());
            }
        }

        if let Some(map) = overflow {
            let extra_idx = match self.extra_kv_col {
                Some(idx) => idx,
                None => {
                    let idx = self.col_names.len();
                    self.col_names.push(EXTRA_KV.to_string());
                    let mut vec = Vec::with_capacity(self.ts.capacity());
                    vec.resize(row_idx + 1, CellValue::Null);
                    self.col_values.push(vec);
                    self.extra_kv_col = Some(idx);
                    idx
                }
            };
            self.col_values[extra_idx][row_idx] =
                CellValue::Str(serde_json::Value::Object(map).to_string());
        }
    }

    fn infer_column_type(name: &str, values: &[CellValue]) -> ColumnType {
        let mut saw_int = false;
        let mut saw_float = false;
        let mut exact_as_float = true;
        let mut saw_bool = false;
        let mut saw_str = false;

        let mut total_str = 0usize;
        let mut all_ip = true;
        let mut uuid_hits = 0usize;
        let mut distinct: HashSet<&str> = HashSet::new();
        let mut distinct_overflow = false;
        const DICT_CAP: usize = 4096;
        let is_text = matches!(name, "msg" | "_msg" | "message" | "uri" | "path" | "url");
        // Then the values do not matter, unless other types are mixed in.
        if is_text
            && values
                .iter()
                .all(|v| matches!(v, CellValue::Str(_) | CellValue::Null))
            && values.iter().any(|v| matches!(v, CellValue::Str(_)))
        {
            return ColumnType::TemplatedMsg;
        }

        for v in values {
            match v {
                CellValue::Null => {}
                CellValue::Int64(v) => {
                    saw_int = true;
                    // `i64::MAX as f64` rounds up to 2^63, which casts back to `i64::MAX`.
                    exact_as_float &= *v != i64::MAX && *v as f64 as i64 == *v;
                }
                CellValue::Float64(_) => saw_float = true,
                CellValue::Bool(_) => saw_bool = true,
                CellValue::Str(s) => {
                    saw_str = true;
                    total_str += 1;
                    if all_ip && parse_canonical_ip(s).is_none() {
                        all_ip = false;
                    }
                    if parse_canonical_uuid(s).is_some() {
                        uuid_hits += 1;
                    }
                    if !distinct_overflow {
                        distinct.insert(s.as_str());
                        if distinct.len() > DICT_CAP {
                            distinct_overflow = true;
                        }
                    }
                }
            }
        }

        if !saw_str && !saw_float && !saw_bool && saw_int {
            return ColumnType::Int64;
        }
        // Mixed integers and floats share a float column unless that would round an integer.
        if !saw_str && !saw_bool && saw_float && exact_as_float {
            return ColumnType::Float64;
        }
        if !saw_str && !saw_int && !saw_float && saw_bool {
            return ColumnType::Bool;
        }
        if saw_str && !saw_int && !saw_float && !saw_bool {
            if all_ip && total_str > 0 {
                return ColumnType::DictIpAddr;
            }
            if total_str > 0 && uuid_hits * 2 >= total_str {
                return ColumnType::UuidOrStr;
            }
            if !distinct_overflow && distinct.len() * 4 <= total_str.max(1) {
                return ColumnType::DictString;
            }
            return ColumnType::RawString;
        }
        if !distinct_overflow && distinct.len() <= 256 {
            ColumnType::DictString
        } else {
            ColumnType::RawString
        }
    }

    /// Splits sorted rows into micro-blocks of at most `block_rows` rows, closing a block early
    /// when its text would push a column chunk towards `MAX_CHUNK_RAW_LEN`.
    fn block_ranges(&self, order: &[usize]) -> Vec<(usize, usize)> {
        const MAX_BLOCK_TEXT_BYTES: usize = MAX_CHUNK_RAW_LEN / 2;
        let max_rows = self.block_rows.max(1);
        let mut ranges = Vec::with_capacity(order.len().div_ceil(max_rows));
        let mut start = 0usize;
        let mut bytes = 0usize;
        for (i, &r) in order.iter().enumerate() {
            let row_bytes: usize = self
                .col_values
                .iter()
                .map(|col| match &col[r] {
                    CellValue::Str(s) => s.len(),
                    _ => 0,
                })
                .sum();
            if i > start && (i - start >= max_rows || bytes + row_bytes > MAX_BLOCK_TEXT_BYTES) {
                ranges.push((start, i));
                start = i;
                bytes = 0;
            }
            bytes += row_bytes;
        }
        ranges.push((start, order.len()));
        ranges
    }

    /// Writes the buffered rows into `seg_dir`. The buffer is left untouched, so that a failed
    /// write can be retried.
    pub fn flush(&self, seg_dir: &Path) -> Result<(SegmentManifest, u64), SegmentError> {
        fs::create_dir_all(seg_dir)?;
        let nrows = self.ts.len();
        if nrows == 0 {
            return Err(SegmentError::Invalid("cannot flush empty segment".into()));
        }

        // 1. Sort permutation by (stream_id, ts_ns)
        let mut order: Vec<usize> = (0..nrows).collect();
        order.par_sort_unstable_by_key(|&i| (self.stream_ids[i], self.ts[i]));

        // 2. Infer segment-local column types in parallel
        let col_types: Vec<ColumnType> = self
            .col_names
            .par_iter()
            .zip(self.col_values.par_iter())
            .map(|(name, vals)| Self::infer_column_type(name, vals))
            .collect();

        // 3. Extract segment-level templates for any TemplatedMsg column
        let mut tb = TemplateTableBuilder::new();
        let mut templated_cols: HashMap<usize, (Vec<u16>, Vec<Vec<&str>>)> = HashMap::new();
        for (c_idx, &ct) in col_types.iter().enumerate() {
            if ct == ColumnType::TemplatedMsg {
                let mut tids = Vec::with_capacity(nrows);
                let mut all_params = Vec::with_capacity(nrows);
                for &r in &order {
                    match &self.col_values[c_idx][r] {
                        CellValue::Str(s) => {
                            let (tid, params) = tb.intern(s);
                            tids.push(tid);
                            all_params.push(params);
                        }
                        _ => {
                            tids.push(RAW_FALLBACK_TID);
                            // Zero params = null, distinct from an empty message.
                            all_params.push(Vec::new());
                        }
                    }
                }
                templated_cols.insert(c_idx, (tids, all_params));
            }
        }
        let templates = tb.finish();

        let schema: Vec<ColumnSchema> = self
            .col_names
            .iter()
            .zip(col_types.iter())
            .map(|(name, &col_type)| ColumnSchema {
                name: name.clone(),
                col_type,
            })
            .collect();

        // 4. Encode + compress micro-blocks & build zone maps + Split-block Bloom filters in parallel
        let block_ranges = self.block_ranges(&order);

        let codec = self.codec;
        let zstd_level = self.zstd_level;

        struct EncodedBlock {
            row_count: usize,
            min_ts_ns: i64,
            max_ts_ns: i64,
            stream_ids_present: Vec<u32>,
            ts_data: (Vec<u8>, u32, u32),
            stream_data: (Vec<u8>, u32, u32),
            sev_data: (Vec<u8>, u32, u32),
            col_data: Vec<Option<(Vec<u8>, u32, u32)>>,
            col_aux_data: Vec<Option<(Vec<u8>, u32, u32)>>,
            col_zone_maps: Vec<Option<ZoneMap>>,
            col_bloom_data: Vec<Option<(Vec<u8>, u32, u32)>>,
        }

        let encoded_blocks: Result<Vec<EncodedBlock>, CodecError> = block_ranges
            .par_iter()
            .map(|&(start, end)| {
                let slice = &order[start..end];
                let count = slice.len();

                let mut b_ts = Vec::with_capacity(count);
                let mut b_sid = Vec::with_capacity(count);
                let mut b_sev = Vec::with_capacity(count);
                let mut min_ts = i64::MAX;
                let mut max_ts = i64::MIN;
                let mut streams_present = Vec::new();
                let mut last_sid = u32::MAX;

                for &idx in slice {
                    let t = self.ts[idx];
                    if t < min_ts {
                        min_ts = t;
                    }
                    if t > max_ts {
                        max_ts = t;
                    }
                    let sid = self.stream_ids[idx];
                    if sid != last_sid {
                        streams_present.push(sid);
                        last_sid = sid;
                    }
                    b_ts.push(t);
                    b_sid.push(sid);
                    b_sev.push(self.severities[idx]);
                }

                let raw_ts = encode_ts_dod(&b_ts);
                let (c_ts, crc_ts) = compress_chunk(&raw_ts, codec, zstd_level)?;

                let raw_sid = encode_rle_u32(&b_sid);
                let (c_sid, crc_sid) = compress_chunk(&raw_sid, codec, zstd_level)?;

                let raw_sev = encode_rle_u8(&b_sev);
                let (c_sev, crc_sev) = compress_chunk(&raw_sev, codec, zstd_level)?;

                let ncols = self.col_values.len();
                let mut col_data = Vec::with_capacity(ncols);
                let mut col_aux_data = Vec::with_capacity(ncols);
                let mut col_zone_maps = Vec::with_capacity(ncols);
                let mut col_bloom_data = Vec::with_capacity(ncols);

                for (c_idx, col_vals) in self.col_values.iter().enumerate() {
                    let all_null = slice
                        .iter()
                        .all(|&r| matches!(col_vals[r], CellValue::Null));
                    if all_null {
                        col_data.push(None);
                        col_aux_data.push(None);
                        col_zone_maps.push(None);
                        col_bloom_data.push(None);
                        continue;
                    }

                    let mut zm: Option<ZoneMap> = None;
                    let mut aux_chunk: Option<(Vec<u8>, u32, u32)> = None;
                    let mut bloom_chunk: Option<(Vec<u8>, u32, u32)> = None;

                    let raw = match col_types[c_idx] {
                        ColumnType::Int64 => {
                            let mut min_v = i64::MAX;
                            let mut max_v = i64::MIN;
                            let mut any = false;
                            let vals: Vec<Option<i64>> = slice
                                .iter()
                                .map(|&r| match &col_vals[r] {
                                    CellValue::Int64(v) => {
                                        any = true;
                                        if *v < min_v {
                                            min_v = *v;
                                        }
                                        if *v > max_v {
                                            max_v = *v;
                                        }
                                        Some(*v)
                                    }
                                    _ => None,
                                })
                                .collect();
                            if any {
                                zm = Some(ZoneMap::Int64 {
                                    min: min_v,
                                    max: max_v,
                                });
                            }
                            encode_i64_col(&vals)
                        }
                        ColumnType::Float64 => {
                            let mut min_v = f64::INFINITY;
                            let mut max_v = f64::NEG_INFINITY;
                            let mut any = false;
                            let vals: Vec<Option<f64>> = slice
                                .iter()
                                .map(|&r| match &col_vals[r] {
                                    CellValue::Float64(v) => {
                                        any = true;
                                        if *v < min_v {
                                            min_v = *v;
                                        }
                                        if *v > max_v {
                                            max_v = *v;
                                        }
                                        Some(*v)
                                    }
                                    CellValue::Int64(v) => {
                                        let fv = *v as f64;
                                        any = true;
                                        if fv < min_v {
                                            min_v = fv;
                                        }
                                        if fv > max_v {
                                            max_v = fv;
                                        }
                                        Some(fv)
                                    }
                                    _ => None,
                                })
                                .collect();
                            if any {
                                zm = Some(ZoneMap::Float64 {
                                    min: min_v,
                                    max: max_v,
                                });
                            }
                            encode_f64_col(&vals)
                        }
                        ColumnType::Bool => {
                            let vals: Vec<Option<bool>> = slice
                                .iter()
                                .map(|&r| match &col_vals[r] {
                                    CellValue::Bool(v) => Some(*v),
                                    _ => None,
                                })
                                .collect();
                            encode_bool_col(&vals)
                        }
                        ColumnType::IpAddr | ColumnType::DictIpAddr => {
                            let mut min_v4 = u32::MAX;
                            let mut max_v4 = 0u32;
                            let mut any_v4 = false;
                            let mut has_v6 = false;
                            let mut distinct_ips: HashSet<IpAddr> = HashSet::new();
                            let vals: Vec<Option<IpAddr>> = slice
                                .iter()
                                .map(|&r| match &col_vals[r] {
                                    CellValue::Str(s) => {
                                        let ip = parse_canonical_ip(s)?;
                                        distinct_ips.insert(ip);
                                        match ip {
                                            IpAddr::V4(v4) => {
                                                let u = u32::from(v4);
                                                any_v4 = true;
                                                if u < min_v4 {
                                                    min_v4 = u;
                                                }
                                                if u > max_v4 {
                                                    max_v4 = u;
                                                }
                                            }
                                            IpAddr::V6(_) => has_v6 = true,
                                        }
                                        Some(ip)
                                    }
                                    _ => None,
                                })
                                .collect();
                            if any_v4 || has_v6 {
                                zm = Some(ZoneMap::Ipv4 {
                                    min: if any_v4 { min_v4 } else { u32::MAX },
                                    max: if any_v4 { max_v4 } else { 0 },
                                    has_v6,
                                });
                            }
                            let mut bf = SplitBlockBloom::with_capacity(distinct_ips.len());
                            for ip in &distinct_ips {
                                match ip {
                                    IpAddr::V4(v4) => bf.insert_bytes(&v4.octets()),
                                    IpAddr::V6(v6) => bf.insert_bytes(&v6.octets()),
                                }
                            }
                            let bf_raw = bf.to_bytes();
                            let (bf_comp, bf_crc) = compress_chunk(&bf_raw, codec, zstd_level)?;
                            bloom_chunk = Some((bf_comp, bf_raw.len() as u32, bf_crc));

                            if col_types[c_idx] == ColumnType::DictIpAddr {
                                encode_dict_ip_col(&vals)
                            } else {
                                encode_ip_col(&vals)
                            }
                        }
                        ColumnType::UuidOrStr => {
                            let owned: Vec<Option<String>> = slice
                                .iter()
                                .map(|&r| match &col_vals[r] {
                                    CellValue::Null => None,
                                    v => Some(v.to_lossless_string()),
                                })
                                .collect();
                            let refs: Vec<Option<&str>> =
                                owned.iter().map(|o| o.as_deref()).collect();
                            let mut bf = SplitBlockBloom::with_capacity(count);
                            for s in refs.iter().flatten() {
                                bf.insert_bytes(s.as_bytes());
                            }
                            let bf_raw = bf.to_bytes();
                            let (bf_comp, bf_crc) = compress_chunk(&bf_raw, codec, zstd_level)?;
                            bloom_chunk = Some((bf_comp, bf_raw.len() as u32, bf_crc));

                            encode_uuid_or_str_col(&refs)
                        }
                        ColumnType::DictString => {
                            let owned: Vec<Option<String>> = slice
                                .iter()
                                .map(|&r| match &col_vals[r] {
                                    CellValue::Null => None,
                                    v => Some(v.to_lossless_string()),
                                })
                                .collect();
                            let refs: Vec<Option<&str>> =
                                owned.iter().map(|o| o.as_deref()).collect();
                            encode_dict_str_col(&refs)
                        }
                        ColumnType::RawString => {
                            let owned: Vec<Option<String>> = slice
                                .iter()
                                .map(|&r| match &col_vals[r] {
                                    CellValue::Null => None,
                                    v => Some(v.to_lossless_string()),
                                })
                                .collect();
                            let refs: Vec<Option<&str>> =
                                owned.iter().map(|o| o.as_deref()).collect();
                            encode_raw_str_col(&refs)
                        }
                        ColumnType::TemplatedMsg => {
                            let (all_tids, all_params) = &templated_cols[&c_idx];
                            let b_tids = &all_tids[start..end];
                            let raw_params = encode_template_params(&all_params[start..end]);
                            let (comp_p, crc_p) = compress_chunk(&raw_params, codec, zstd_level)?;
                            aux_chunk = Some((comp_p, raw_params.len() as u32, crc_p));

                            encode_template_ids(b_tids)
                        }
                    };

                    let (comp, crc) = compress_chunk(&raw, codec, zstd_level)?;
                    col_data.push(Some((comp, raw.len() as u32, crc)));
                    col_aux_data.push(aux_chunk);
                    col_zone_maps.push(zm);
                    col_bloom_data.push(bloom_chunk);
                }

                Ok(EncodedBlock {
                    row_count: count,
                    min_ts_ns: min_ts,
                    max_ts_ns: max_ts,
                    stream_ids_present: streams_present,
                    ts_data: (c_ts, raw_ts.len() as u32, crc_ts),
                    stream_data: (c_sid, raw_sid.len() as u32, crc_sid),
                    sev_data: (c_sev, raw_sev.len() as u32, crc_sev),
                    col_data,
                    col_aux_data,
                    col_zone_maps,
                    col_bloom_data,
                })
            })
            .collect();

        let encoded_blocks = encoded_blocks?;

        // 5. Write data.l0b and index.l0i sequentially
        let data_path = seg_dir.join("data.l0b");
        let idx_path = seg_dir.join("index.l0i");
        let mut data_writer = BufWriter::with_capacity(1024 * 1024, File::create(&data_path)?);
        let mut idx_writer = BufWriter::with_capacity(256 * 1024, File::create(&idx_path)?);
        let mut data_off: u64 = 0;
        let mut idx_off: u64 = 0;

        let mut write_data =
            |bytes: &[u8], raw_len: u32, crc32: u32| -> Result<ChunkRef, std::io::Error> {
                let cref = ChunkRef {
                    offset: data_off,
                    compressed_len: bytes.len() as u32,
                    raw_len,
                    crc32,
                };
                data_writer.write_all(bytes)?;
                data_off += bytes.len() as u64;
                Ok(cref)
            };

        let mut write_idx =
            |bytes: &[u8], raw_len: u32, crc32: u32| -> Result<ChunkRef, std::io::Error> {
                let cref = ChunkRef {
                    offset: idx_off,
                    compressed_len: bytes.len() as u32,
                    raw_len,
                    crc32,
                };
                idx_writer.write_all(bytes)?;
                idx_off += bytes.len() as u64;
                Ok(cref)
            };

        let mut blocks_meta = Vec::with_capacity(encoded_blocks.len());
        let mut seg_min_ts = i64::MAX;
        let mut seg_max_ts = i64::MIN;

        for blk in encoded_blocks {
            if blk.min_ts_ns < seg_min_ts {
                seg_min_ts = blk.min_ts_ns;
            }
            if blk.max_ts_ns > seg_max_ts {
                seg_max_ts = blk.max_ts_ns;
            }
            let ts_chunk = write_data(&blk.ts_data.0, blk.ts_data.1, blk.ts_data.2)?;
            let stream_chunk =
                write_data(&blk.stream_data.0, blk.stream_data.1, blk.stream_data.2)?;
            let severity_chunk = write_data(&blk.sev_data.0, blk.sev_data.1, blk.sev_data.2)?;

            let mut col_chunks = Vec::with_capacity(blk.col_data.len());
            for item in blk.col_data {
                col_chunks.push(match item {
                    Some((b, rl, crc)) => Some(write_data(&b, rl, crc)?),
                    None => None,
                });
            }

            let mut col_aux_chunks = Vec::with_capacity(blk.col_aux_data.len());
            for item in blk.col_aux_data {
                col_aux_chunks.push(match item {
                    Some((b, rl, crc)) => Some(write_data(&b, rl, crc)?),
                    None => None,
                });
            }

            let mut col_bloom_refs = Vec::with_capacity(blk.col_bloom_data.len());
            for item in blk.col_bloom_data {
                col_bloom_refs.push(match item {
                    Some((b, rl, crc)) => Some(write_idx(&b, rl, crc)?),
                    None => None,
                });
            }

            blocks_meta.push(BlockMeta {
                row_count: blk.row_count,
                min_ts_ns: blk.min_ts_ns,
                max_ts_ns: blk.max_ts_ns,
                stream_ids_present: blk.stream_ids_present,
                ts_chunk,
                stream_chunk,
                severity_chunk,
                col_chunks,
                col_aux_chunks,
                col_zone_maps: blk.col_zone_maps,
                col_bloom_refs,
            });
        }
        data_writer.flush()?;
        data_writer.get_ref().sync_all()?;
        idx_writer.flush()?;
        idx_writer.get_ref().sync_all()?;

        let manifest = SegmentManifest {
            version: 2,
            codec,
            rows: nrows,
            min_ts_ns: seg_min_ts,
            max_ts_ns: seg_max_ts,
            streams: self.streams.clone(),
            wal_ids: self.wal_ids.clone(),
            templates,
            columns: schema,
            overflow_fields: self.overflow_fields.clone(),
            overflow_fields_complete: self.overflow_names_left.is_some()
                && self.extra_kv_col.is_some(),
            blocks: blocks_meta,
        };

        let manifest_bytes = serde_json::to_vec(&manifest)?;
        let tmp_manifest = seg_dir.join("manifest.json.tmp");
        let final_manifest = seg_dir.join("manifest.json");
        {
            let mut mf = File::create(&tmp_manifest)?;
            mf.write_all(&manifest_bytes)?;
            mf.sync_all()?;
        }
        fs::rename(&tmp_manifest, &final_manifest)?;
        sync_dir(seg_dir)?;

        let total_disk_bytes = data_off + idx_off + manifest_bytes.len() as u64;
        Ok((manifest, total_disk_bytes))
    }
}

#[derive(Debug)]
pub struct DecodedBlock {
    pub ts: Vec<i64>,
    pub streams: Vec<String>,
    pub severities: Vec<&'static str>,
    pub columns: Vec<(String, Vec<CellValue>)>,
}

use crate::s3::{RemoteSegmentPointer, S3ObjectHandle};

enum DataBackend {
    LocalMmap(Mmap),
    RemoteS3(std::sync::Arc<S3ObjectHandle>),
}

/// Thread-safe (`Sync`) segment reader using read-only `mmap` on local `data.l0b`
/// or S3 HTTP Range reads when `data.l0b` has been offloaded (`remote.json`),
/// with resident in-memory Bloom filters loaded from local `index.l0i`.
pub struct SegmentReader {
    pub dir: PathBuf,
    /// Tells apart segments that reuse the same directory name.
    pub(crate) modified: Option<SystemTime>,
    pub manifest: SegmentManifest,
    data_backend: DataBackend,
    /// Resident Bloom filters: `blooms[block_idx][col_idx]`.
    pub blooms: Vec<Vec<Option<SplitBlockBloom>>>,
    pub col_index: HashMap<String, usize>,
    pub stream_index: HashMap<String, u32>,
}

pub(crate) fn manifest_modified(seg_dir: &Path) -> Option<SystemTime> {
    let meta = fs::metadata(seg_dir.join("manifest.json")).ok()?;
    meta.modified().ok()
}

impl SegmentReader {
    pub fn open(seg_dir: &Path) -> Result<Self, SegmentError> {
        let modified = manifest_modified(seg_dir);
        let mut manifest = SegmentManifest::read(seg_dir)?;
        if manifest.version != 2 {
            return Err(SegmentError::Invalid(format!(
                "unsupported l0seg version {}",
                manifest.version
            )));
        }
        // Older segments can have any name. `EXTRA_KV` holds the fields beyond the limit there.
        let mut columns: Vec<_> = manifest.columns.iter_mut().collect();
        columns.retain(|c| c.name != EXTRA_KV);
        rename_reserved(&mut columns, |c| &mut c.name);
        let local_data_path = seg_dir.join("data.l0b");
        let remote_ptr_path = seg_dir.join("remote.json");
        let data_backend = if local_data_path.exists() {
            let data_file = File::open(&local_data_path)?;
            // Safety: l0seg files are immutable write-once segments never modified after manifest commit.
            let data_mmap = unsafe { Mmap::map(&data_file)? };
            DataBackend::LocalMmap(data_mmap)
        } else if remote_ptr_path.exists() {
            let ptr_raw = fs::read(&remote_ptr_path)?;
            let ptr: RemoteSegmentPointer = serde_json::from_slice(&ptr_raw)?;
            DataBackend::RemoteS3(std::sync::Arc::new(S3ObjectHandle::new(ptr)?))
        } else {
            // Also the case of a segment that is being removed.
            let e = "segment has neither data.l0b nor remote.json";
            return Err(std::io::Error::new(std::io::ErrorKind::NotFound, e).into());
        };
        let idx_bytes = fs::read(seg_dir.join("index.l0i"))?;

        const MAX_BLOCK_ROWS: usize = 1_048_576;
        let num_cols = manifest.columns.len();
        let mut blooms = Vec::with_capacity(manifest.blocks.len());
        for blk in &manifest.blocks {
            if blk.row_count > MAX_BLOCK_ROWS {
                return Err(SegmentError::Invalid(format!(
                    "block row_count {} exceeds MAX_BLOCK_ROWS",
                    blk.row_count
                )));
            }
            if blk.col_chunks.len() != num_cols
                || blk.col_aux_chunks.len() != num_cols
                || blk.col_zone_maps.len() != num_cols
                || blk.col_bloom_refs.len() != num_cols
            {
                return Err(SegmentError::Invalid(
                    "manifest block column metadata length mismatch".into(),
                ));
            }
            let mut b_blooms = Vec::with_capacity(num_cols);
            for cref_opt in &blk.col_bloom_refs {
                if let Some(cref) = cref_opt {
                    let start = usize::try_from(cref.offset)
                        .map_err(|_| SegmentError::Invalid("index.l0i offset overflow".into()))?;
                    let end = start
                        .checked_add(cref.compressed_len as usize)
                        .ok_or_else(|| SegmentError::Invalid("index.l0i range overflow".into()))?;
                    let slice = idx_bytes
                        .get(start..end)
                        .ok_or_else(|| SegmentError::Invalid("index.l0i truncated".into()))?;
                    let raw_bf =
                        decompress_chunk(slice, manifest.codec, cref.raw_len as usize, cref.crc32)?;
                    let bf = SplitBlockBloom::from_bytes(&raw_bf)
                        .ok_or_else(|| SegmentError::Invalid("corrupt bloom filter".into()))?;
                    b_blooms.push(Some(bf));
                } else {
                    b_blooms.push(None);
                }
            }
            blooms.push(b_blooms);
        }

        let col_index: HashMap<String, usize> = manifest
            .columns
            .iter()
            .enumerate()
            .map(|(i, c)| (c.name.clone(), i))
            .collect();
        let stream_index: HashMap<String, u32> = manifest
            .streams
            .iter()
            .enumerate()
            .map(|(i, s)| (s.clone(), i as u32))
            .collect();

        Ok(Self {
            dir: seg_dir.to_path_buf(),
            modified,
            manifest,
            data_backend,
            blooms,
            col_index,
            stream_index,
        })
    }

    /// Memory that the rows would take in a `SegmentBuilder`, roughly.
    pub(crate) fn mem_bytes(&self) -> usize {
        let m = &self.manifest;
        let raw = |chunks: &[Option<ChunkRef>]| -> usize {
            chunks.iter().flatten().map(|c| c.raw_len as usize).sum()
        };
        let text = m
            .blocks
            .iter()
            .map(|b| raw(&b.col_chunks) + raw(&b.col_aux_chunks));
        text.sum::<usize>() + m.rows * m.columns.len() * size_of::<CellValue>()
    }

    /// Returns true if this segment's `data.l0b` is backed by S3 cold storage.
    pub fn is_remote(&self) -> bool {
        matches!(self.data_backend, DataBackend::RemoteS3(_))
    }

    /// Zero-copy `mmap` slice (or S3 HTTP Range read) + thread-local Zstd/LZ4 decompression + CRC32 verification.
    pub fn read_chunk(&self, cref: &ChunkRef) -> Result<Vec<u8>, SegmentError> {
        match &self.data_backend {
            DataBackend::LocalMmap(data_mmap) => {
                let start = usize::try_from(cref.offset)
                    .map_err(|_| SegmentError::Invalid("data.l0b offset overflow".into()))?;
                let end = start
                    .checked_add(cref.compressed_len as usize)
                    .ok_or_else(|| SegmentError::Invalid("data.l0b range overflow".into()))?;
                let slice = data_mmap
                    .get(start..end)
                    .ok_or_else(|| SegmentError::Invalid("data.l0b chunk OOB".into()))?;
                Ok(decompress_chunk(
                    slice,
                    self.manifest.codec,
                    cref.raw_len as usize,
                    cref.crc32,
                )?)
            }
            DataBackend::RemoteS3(handle) => {
                let compressed = handle.get_range(cref.offset, u64::from(cref.compressed_len))?;
                Ok(decompress_chunk(
                    &compressed,
                    self.manifest.codec,
                    cref.raw_len as usize,
                    cref.crc32,
                )?)
            }
        }
    }

    pub fn read_block(&self, block_idx: usize) -> Result<DecodedBlock, SegmentError> {
        let blk = self
            .manifest
            .blocks
            .get(block_idx)
            .ok_or_else(|| SegmentError::Invalid(format!("block index {block_idx} OOB")))?;
        let count = blk.row_count;

        let ts_raw = self.read_chunk(&blk.ts_chunk)?;
        let ts = decode_ts_dod(&ts_raw, count)?;

        let sid_raw = self.read_chunk(&blk.stream_chunk)?;
        let sids = decode_rle_u32(&sid_raw, count)?;
        let streams: Vec<String> = sids
            .into_iter()
            .map(|id| self.manifest.streams[id as usize].clone())
            .collect();

        let sev_raw = self.read_chunk(&blk.severity_chunk)?;
        let sevs = decode_rle_u8(&sev_raw, count)?;
        let severities: Vec<&'static str> = sevs.into_iter().map(u8_to_severity).collect();

        let columns = self
            .manifest
            .columns
            .iter()
            .enumerate()
            .map(|(c_idx, schema)| {
                let reader = ChunkReader {
                    seg: self,
                    stats: None,
                };
                let col = Column::decode(reader, block_idx, c_idx)?;
                let cells = (0..count).map(|r| col.cell(r)).collect::<Result<_, _>>()?;
                Ok((schema.name.clone(), cells))
            })
            .collect::<Result<_, SegmentError>>()?;

        Ok(DecodedBlock {
            ts,
            streams,
            severities,
            columns,
        })
    }
}
