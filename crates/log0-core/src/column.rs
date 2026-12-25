// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! One decoded column of one block, kept as close as possible to its encoding.

use std::cell::OnceCell;
use std::net::IpAddr;

use crate::encoding::{
    NULL_CODE, decode_bool_col, decode_dict_ip_codes, decode_dict_str_codes, decode_f64_col,
    decode_i64_col, decode_ip_col, decode_raw_str_col, decode_uuid_or_str_col,
};
use crate::query::AtomicStats;
use crate::segment::EXTRA_KV;
use crate::segment::{ChunkRef, SegmentError, SegmentReader};
use crate::template::{RAW_FALLBACK_TID, TemplateEntry, TemplateParams, decode_template_ids};
use crate::types::{CellValue, ColumnType};

/// Reads and decompresses chunks of one segment, accounting for the I/O of queries.
#[derive(Copy, Clone)]
pub struct ChunkReader<'a> {
    pub seg: &'a SegmentReader,
    pub stats: Option<&'a AtomicStats>,
}

impl ChunkReader<'_> {
    pub fn read(&self, chunk: &ChunkRef) -> Result<Vec<u8>, SegmentError> {
        if let Some(stats) = self.stats {
            stats.count_read(chunk);
        }
        self.seg.read_chunk(chunk)
    }
}

pub enum Column<'a> {
    /// Null in every row.
    Null,
    Int64(Vec<Option<i64>>),
    Plain(Vec<CellValue>),
    DictIp {
        values: Vec<IpAddr>,
        /// Index into `values`, or `NULL_CODE`.
        codes: Vec<u32>,
    },
    Dict {
        values: Vec<CellValue>,
        /// Index into `values`, or `NULL_CODE`.
        codes: Vec<u32>,
    },
    Templated(Templated<'a>),
}

/// Template IDs with parameters that are only read if some row needs its full text.
pub struct Templated<'a> {
    pub templates: &'a [TemplateEntry],
    pub tids: Vec<u16>,
    params_ref: &'a ChunkRef,
    params: OnceCell<TemplateParams>,
    reader: ChunkReader<'a>,
}

impl Templated<'_> {
    pub fn params(&self) -> Result<&TemplateParams, SegmentError> {
        if let Some(p) = self.params.get() {
            return Ok(p);
        }
        let raw = self.reader.read(self.params_ref)?;
        let params = TemplateParams::new(raw, self.tids.len())?;
        Ok(self.params.get_or_init(|| params))
    }

    /// Renders the text of `row` into `buf`. Returns false when the row is null.
    pub fn render(&self, row: usize, buf: &mut Vec<u8>) -> Result<bool, SegmentError> {
        let tid = self.tids[row];
        let pattern = &self.templates[usize::from(tid)].pattern;
        Ok(self.params()?.render(row, tid, pattern, buf))
    }
}

fn cells<T>(vals: Vec<Option<T>>, f: impl Fn(T) -> CellValue) -> Vec<CellValue> {
    vals.into_iter()
        .map(|v| v.map_or(CellValue::Null, &f))
        .collect()
}

impl<'a> Column<'a> {
    pub fn decode(
        reader: ChunkReader<'a>,
        b_idx: usize,
        c_idx: usize,
    ) -> Result<Self, SegmentError> {
        let seg = reader.seg;
        let blk = &seg.manifest.blocks[b_idx];
        let n = blk.row_count;
        let Some(cref) = &blk.col_chunks[c_idx] else {
            return Ok(Column::Null);
        };
        let raw = reader.read(cref)?;
        Ok(match seg.manifest.columns[c_idx].col_type {
            ColumnType::Int64 => Column::Int64(decode_i64_col(&raw, n)?),
            ColumnType::Float64 => {
                Column::Plain(cells(decode_f64_col(&raw, n)?, CellValue::Float64))
            }
            ColumnType::Bool => Column::Plain(cells(decode_bool_col(&raw, n)?, CellValue::Bool)),
            ColumnType::IpAddr => Column::Plain(cells(decode_ip_col(&raw, n)?, |ip| {
                CellValue::Str(ip.to_string())
            })),
            ColumnType::UuidOrStr => {
                Column::Plain(cells(decode_uuid_or_str_col(&raw, n)?, CellValue::Str))
            }
            ColumnType::RawString => {
                Column::Plain(cells(decode_raw_str_col(&raw, n)?, CellValue::Str))
            }
            ColumnType::DictIpAddr => {
                let (values, codes) = decode_dict_ip_codes(&raw, n)?;
                Column::DictIp { values, codes }
            }
            ColumnType::DictString => {
                let (dict, codes) = decode_dict_str_codes(&raw, n)?;
                let values = dict.into_iter().map(CellValue::Str).collect();
                Column::Dict { values, codes }
            }
            ColumnType::TemplatedMsg => {
                let tids = decode_template_ids(&raw, n)?;
                let templates = seg.manifest.templates.as_slice();
                if tids.iter().any(|&t| usize::from(t) >= templates.len()) {
                    return Err(SegmentError::Invalid("template id out of range".into()));
                }
                let params_ref = blk.col_aux_chunks[c_idx]
                    .as_ref()
                    .ok_or_else(|| SegmentError::Invalid("missing template params chunk".into()))?;
                Column::Templated(Templated {
                    templates,
                    tids,
                    params_ref,
                    params: OnceCell::new(),
                    reader,
                })
            }
        })
    }

    /// Extracts one field from the overflow column of a segment that hit its column limit.
    pub fn from_overflow(
        reader: ChunkReader<'a>,
        b_idx: usize,
        name: &str,
    ) -> Result<Self, SegmentError> {
        let Some(&c_idx) = reader.seg.col_index.get(EXTRA_KV) else {
            return Ok(Column::Null);
        };
        let packed = Self::decode(reader, b_idx, c_idx)?;
        let rows = 0..reader.seg.manifest.blocks[b_idx].row_count;
        let field = |r| {
            Ok(match packed.cell(r)? {
                CellValue::Str(s) => unpack_overflow(&s)
                    .and_then(|mut map| map.remove(name))
                    .map_or(CellValue::Null, CellValue::from_json),
                _ => CellValue::Null,
            })
        };
        Ok(Column::Plain(
            rows.map(field).collect::<Result<_, SegmentError>>()?,
        ))
    }

    pub fn is_null(&self, row: usize) -> Result<bool, SegmentError> {
        Ok(match self {
            Column::Null => true,
            Column::Int64(vals) => vals[row].is_none(),
            Column::Plain(vals) => vals[row] == CellValue::Null,
            Column::Dict { codes, .. } | Column::DictIp { codes, .. } => codes[row] == NULL_CODE,
            // Only rows outside any template can be null.
            Column::Templated(t) => t.tids[row] == RAW_FALLBACK_TID && t.params()?.is_null(row),
        })
    }

    /// Splits `rows` into those that have a value and those that do not.
    pub fn split_present(&self, rows: Vec<u32>) -> Result<(Vec<u32>, Vec<u32>), SegmentError> {
        let (mut present, mut missing) = (Vec::new(), Vec::new());
        for r in rows {
            if self.is_null(r as usize)? {
                missing.push(r);
            } else {
                present.push(r);
            }
        }
        Ok((present, missing))
    }

    pub fn cell(&self, row: usize) -> Result<CellValue, SegmentError> {
        Ok(match self {
            Column::Null => CellValue::Null,
            Column::Int64(vals) => vals[row].map_or(CellValue::Null, CellValue::Int64),
            Column::Plain(vals) => vals[row].clone(),
            Column::DictIp { values, codes } => values
                .get(codes[row] as usize)
                .map_or(CellValue::Null, |ip| CellValue::Str(ip.to_string())),
            Column::Dict { values, codes } => values
                .get(codes[row] as usize)
                .cloned()
                .unwrap_or(CellValue::Null),
            Column::Templated(t) => {
                let mut buf = Vec::new();
                if t.render(row, &mut buf)? {
                    CellValue::Str(
                        String::from_utf8(buf).map_err(|_| {
                            SegmentError::Invalid("template text is not UTF-8".into())
                        })?,
                    )
                } else {
                    CellValue::Null
                }
            }
        })
    }
}

pub fn unpack_overflow(s: &str) -> Option<serde_json::Map<String, serde_json::Value>> {
    serde_json::from_str(s).ok()
}
