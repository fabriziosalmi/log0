// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! General query evaluator. Each block narrows a selection vector predicate by predicate,
//! cheapest first, and reads a column only when some selected row still needs it.

use std::cell::{OnceCell, RefCell};
use std::collections::BTreeMap;
use std::collections::hash_map::Entry;
use std::net::{IpAddr, Ipv4Addr};
use std::rc::Rc;
use std::sync::OnceLock;
use std::sync::atomic::Ordering;

use memchr::memmem;
use rayon::prelude::*;
use regex::bytes::Regex;
use rustc_hash::FxHashMap;
use serde_json::Value;

use crate::column::{ChunkReader, Column, unpack_overflow};
use crate::encoding::{NULL_CODE, decode_rle_u8, decode_rle_u32, decode_ts_dod};
use crate::ql::{
    CmpOp, GroupLabel, OutputStage, Predicate, QueryOutput, QueryPlan, Series, SeriesSpec,
    parse_ipv4_cidr,
};
use crate::query::{
    AtomicStats, COUNT_PARTS, Database, QueryOptions, QueryStats, RowOrder, count_batch,
    count_buckets, count_part,
};
use crate::segment::{BlockMeta, EXTRA_KV, SegmentError, SegmentReader};
use crate::skip_index::{ZoneMap, hash_bytes_64};
use crate::template::{
    RegexShape, TemplateMatch, classify_template_regex, classify_template_substring,
};
use crate::time::format_rfc3339_ns;
use crate::types::{
    CellValue, ColumnType, parse_canonical_ip, severity_query_code, u8_to_severity,
};

/// Row indices within a block, in ascending order.
type Selection = Vec<u32>;

/// Like `Vec::retain`, without a branch on the result. For cheap tests, where a wrong prediction
/// would cost more than the test.
fn retain_rows(sel: &mut Selection, keep: impl Fn(u32) -> bool) {
    let mut n = 0;
    for i in 0..sel.len() {
        let r = sel[i];
        sel[n] = r;
        n += usize::from(keep(r));
    }
    sel.truncate(n);
}

fn cmp_matches<T: PartialOrd>(op: &CmpOp, a: &T, b: &T) -> bool {
    match op {
        CmpOp::Eq => a == b,
        CmpOp::Gt => a > b,
        CmpOp::Gte => a >= b,
        CmpOp::Lt => a < b,
        CmpOp::Lte => a <= b,
    }
}

/// False only if no value in `[min, max]` can satisfy the comparison.
fn range_may_match<T: PartialOrd>(op: &CmpOp, min: &T, max: &T, b: &T) -> bool {
    match op {
        CmpOp::Eq => min <= b && b <= max,
        CmpOp::Gt | CmpOp::Gte => cmp_matches(op, max, b),
        CmpOp::Lt | CmpOp::Lte => cmp_matches(op, min, b),
    }
}

/// A test on the value of one field, with its operand resolved once per query.
enum Test<'p> {
    Eq(&'p str),
    Contains(&'p str, Box<memmem::Finder<'p>>),
    Regex(Regex, RegexShape),
    Cidr(u32, u32),
    /// Compares as integers when both sides are, else as floats.
    Num(&'p CmpOp, Option<i64>, f64),
}

impl Test<'_> {
    fn number(op: &CmpOp, int: Option<i64>, float: f64, cell: &CellValue) -> bool {
        match (cell, int) {
            (CellValue::Int64(v), Some(i)) => cmp_matches(op, v, &i),
            (CellValue::Int64(v), None) => cmp_matches(op, &(*v as f64), &float),
            (CellValue::Float64(v), _) => cmp_matches(op, v, &float),
            _ => false,
        }
    }

    fn text(&self, s: &[u8]) -> bool {
        let utf8 = || std::str::from_utf8(s).ok();
        match self {
            Test::Eq(v) => s == v.as_bytes(),
            Test::Contains(_, finder) => finder.find(s).is_some(),
            Test::Regex(re, _) => re.is_match(s),
            Test::Cidr(..) => utf8()
                .and_then(|s| s.parse::<Ipv4Addr>().ok())
                .is_some_and(|ip| self.ip(ip.into())),
            // Columns whose type drifted within a segment are stored as text, so numeric
            // strings compare as numbers.
            Test::Num(op, int, float) => utf8()
                .and_then(|s| {
                    let as_int = s.parse().map(CellValue::Int64).ok();
                    as_int.or_else(|| s.parse().map(CellValue::Float64).ok())
                })
                .is_some_and(|n| Self::number(op, *int, *float, &n)),
        }
    }

    fn ip(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Test::Cidr(net, mask), IpAddr::V4(ip)) => u32::from(ip) & mask == *net,
            (Test::Cidr(..), IpAddr::V6(_)) => false,
            _ => self.text(ip.to_string().as_bytes()),
        }
    }

    /// Null never matches.
    fn cell(&self, cell: &CellValue) -> bool {
        match (cell, self) {
            (CellValue::Null, _) => false,
            (CellValue::Str(s), _) => self.text(s.as_bytes()),
            (_, Test::Num(op, int, float)) => Self::number(op, *int, *float, cell),
            (CellValue::Float64(f), Test::Eq(v)) => v.parse() == Ok(*f),
            (CellValue::Int64(i), Test::Eq(v)) => equals_int(v, *i),
            _ => self.text(cell.to_lossless_string().as_bytes()),
        }
    }

    fn cost(&self) -> u8 {
        match self {
            Test::Num(..) => 2,
            Test::Eq(_) | Test::Cidr(..) => 3,
            Test::Contains(..) => 4,
            Test::Regex(..) => 5,
        }
    }
}

/// Whether text denotes the number `i`. Like a float column, where 7 cannot be told from 7.0, an
/// integer column accepts both: which of the two a segment has depends on its other rows.
fn equals_int(text: &str, i: i64) -> bool {
    match text.parse::<i64>() {
        Ok(n) => n == i,
        Err(_) => text
            .parse::<f64>()
            .is_ok_and(|f| f == i as f64 && f as i64 == i),
    }
}

/// Virtual field: the log line, as in `row_line`.
pub const LINE_FIELD: &str = "__line__";
/// Fields that hold the line in the formats of common shippers, in order of preference.
pub const LINE_FIELDS: [&str; 5] = ["msg", "_msg", "message", "log", "Body"];

/// The original text of a row: the first of `LINE_FIELDS` it has, else the whole row as JSON.
pub fn row_line(row: &Value) -> String {
    let field = LINE_FIELDS.iter().find_map(|f| row.get(f));
    match field {
        Some(v) => CellValue::from_json(v.clone()).to_lossless_string(),
        None => row.to_string(),
    }
}

enum Node<'p> {
    Ts(&'p CmpOp, i64),
    /// `None` is a name that is not a severity, which never matches.
    Severity(Option<u8>),
    Field {
        name: &'p str,
        test: Test<'p>,
        /// Position in `SegmentPlan::templates`.
        id: usize,
    },
    Exists(&'p str),
    Not(Box<Node<'p>>),
    And(Vec<Node<'p>>),
    Or(Vec<Node<'p>>),
}

impl<'p> Node<'p> {
    fn compile(p: &'p Predicate, next_id: &mut usize) -> Result<Self, SegmentError> {
        let (name, test) = match p {
            Predicate::TsCmp { op, ts_ns } => return Ok(Node::Ts(op, *ts_ns)),
            Predicate::Eq { field, value } if field == "severity" => {
                return Ok(Node::Severity(severity_query_code(value)));
            }
            Predicate::Not(inner) => {
                return Ok(Node::Not(Box::new(Self::compile(inner, next_id)?)));
            }
            Predicate::And(all) => return Self::all(all, next_id),
            Predicate::Exists { field } => return Ok(Node::Exists(field)),
            Predicate::Or(any) => {
                let any = any.iter().map(|p| Self::compile(p, next_id));
                return Ok(Node::Or(any.collect::<Result<_, _>>()?));
            }
            Predicate::Eq { field, value } => (field, Test::Eq(value)),
            Predicate::Contains { field, substring } => (
                field,
                Test::Contains(substring, memmem::Finder::new(substring.as_bytes()).into()),
            ),
            Predicate::Regex { field, pattern } => {
                let re = Regex::new(pattern)
                    .map_err(|e| SegmentError::Invalid(format!("regex: {e}")))?;
                (field, Test::Regex(re, RegexShape::analyze(pattern)))
            }
            Predicate::Cidr { field, cidr } => {
                let (net, mask) = parse_ipv4_cidr(cidr)?;
                (field, Test::Cidr(net, mask))
            }
            Predicate::NumCmp { field, op, value } => {
                (field, Test::Num(op, Some(*value), *value as f64))
            }
            Predicate::FloatCmp { field, op, value } => (field, Test::Num(op, None, *value)),
        };
        let id = *next_id;
        *next_id += 1;
        Ok(Node::Field { name, test, id })
    }

    fn all(preds: &'p [Predicate], next_id: &mut usize) -> Result<Self, SegmentError> {
        let mut nodes = preds
            .iter()
            .map(|p| Self::compile(p, next_id))
            .collect::<Result<Vec<_>, _>>()?;
        nodes.sort_by_key(Node::cost);
        Ok(Node::And(nodes))
    }

    fn cost(&self) -> u8 {
        match self {
            Node::Ts(..) => 0,
            Node::Severity(_) => 1,
            Node::Field { name, .. } if *name == "stream" => 1,
            Node::Exists(_) => 3,
            Node::Field { test, .. } => test.cost(),
            Node::Not(inner) => inner.cost(),
            Node::And(nodes) | Node::Or(nodes) => {
                nodes.iter().map(Node::cost).max().unwrap_or(0).max(3)
            }
        }
    }

    /// False only if the block metadata proves that no row matches.
    fn may_match(&self, seg: &SegmentReader, b_idx: usize, opts: QueryOptions) -> bool {
        let blk = &seg.manifest.blocks[b_idx];
        match self {
            Node::Ts(op, ts) => {
                !opts.enable_zone_maps || range_may_match(op, &blk.min_ts_ns, &blk.max_ts_ns, ts)
            }
            Node::Severity(code) => code.is_some(),
            Node::Not(_) | Node::Exists(_) => true,
            Node::And(all) => all.iter().all(|n| n.may_match(seg, b_idx, opts)),
            Node::Or(any) => any.iter().any(|n| n.may_match(seg, b_idx, opts)),
            Node::Field { name, test, .. } => match *name {
                "ts" | "severity" | LINE_FIELD => true,
                "stream" => {
                    !opts.enable_zone_maps
                        || blk.stream_ids_present.iter().any(|&sid| {
                            let stream = seg.manifest.streams.get(sid as usize);
                            stream.is_some_and(|s| test.text(s.as_bytes()))
                        })
                }
                _ => field_may_match(seg, blk, b_idx, name, test, opts),
            },
        }
    }
}

fn field_may_match(
    seg: &SegmentReader,
    blk: &BlockMeta,
    b_idx: usize,
    name: &str,
    test: &Test<'_>,
    opts: QueryOptions,
) -> bool {
    let Some(&c) = seg.col_index.get(name) else {
        return seg.col_index.contains_key(EXTRA_KV);
    };
    if blk.col_chunks[c].is_none() {
        return false;
    }
    let col_type = seg.manifest.columns[c].col_type;
    if opts.enable_zone_maps {
        let possible = match (blk.col_zone_maps[c].as_ref(), test) {
            (Some(ZoneMap::Int64 { min, max }), Test::Num(op, Some(v), _)) => {
                range_may_match(op, min, max, v)
            }
            (Some(ZoneMap::Int64 { min, max }), Test::Num(op, None, v)) => {
                range_may_match(op, &(*min as f64), &(*max as f64), v)
            }
            (Some(ZoneMap::Float64 { min, max }), Test::Num(op, _, v)) => {
                range_may_match(op, min, max, v)
            }
            (Some(ZoneMap::Int64 { min, max }), Test::Eq(v)) => match v.parse::<i64>() {
                Ok(v) => *min <= v && v <= *max,
                Err(_) => v
                    .parse::<f64>()
                    .is_ok_and(|v| *min as f64 <= v && v <= *max as f64),
            },
            (Some(ZoneMap::Float64 { min, max }), Test::Eq(v)) => {
                v.parse::<f64>().is_ok_and(|v| *min <= v && v <= *max)
            }
            (Some(ZoneMap::Ipv4 { min, max, .. }), Test::Cidr(net, mask)) => {
                *min <= (net | !mask) && *max >= *net
            }
            _ => true,
        };
        if !possible {
            return false;
        }
    }
    if opts.enable_bloom_filters
        && let Test::Eq(v) = test
        && let Some(bloom) = &seg.blooms[b_idx][c]
    {
        return match col_type {
            ColumnType::IpAddr | ColumnType::DictIpAddr => match parse_canonical_ip(v) {
                Some(IpAddr::V4(ip)) => bloom.might_contain_bytes(&ip.octets()),
                Some(IpAddr::V6(ip)) => bloom.might_contain_bytes(&ip.octets()),
                // These columns only hold canonical addresses.
                None => false,
            },
            _ => bloom.might_contain_hash(hash_bytes_64(v.as_bytes())),
        };
    }
    true
}

/// Per-segment state shared by all of its blocks: how each predicate classifies each template.
struct SegmentPlan<'a> {
    seg: &'a SegmentReader,
    templates: Vec<OnceLock<Vec<TemplateMatch>>>,
}

impl SegmentPlan<'_> {
    fn classify(&self, id: usize, test: &Test<'_>, opts: QueryOptions) -> &[TemplateMatch] {
        self.templates[id].get_or_init(|| {
            let entries = &self.seg.manifest.templates;
            entries
                .iter()
                .enumerate()
                .map(|(tid, e)| match test {
                    _ if !opts.enable_template_pruning => TemplateMatch::CandidateNeedsParams,
                    Test::Contains(needle, _) => classify_template_substring(e, tid as u16, needle),
                    Test::Regex(re, shape) => classify_template_regex(e, tid as u16, re, shape),
                    _ => TemplateMatch::CandidateNeedsParams,
                })
                .collect()
        })
    }
}

/// Rows of `sel` that are not in `remove`. Both ascending, `remove` a subset of `sel`.
fn difference(sel: Selection, remove: &[u32]) -> Selection {
    let mut remove = remove.iter().peekable();
    let mut sel = sel;
    sel.retain(|r| remove.next_if_eq(&r).is_none());
    sel
}

fn union(mut a: Selection, b: Selection) -> Selection {
    if a.is_empty() {
        return b;
    }
    if !b.is_empty() {
        a.extend(b);
        a.sort_unstable();
    }
    a
}

/// Caches the result of a test for each dictionary code.
fn memo_by_code(len: usize, mut test: impl FnMut(usize) -> bool) -> impl FnMut(u32) -> bool {
    let mut memo: Vec<Option<bool>> = vec![None; len];
    move |code| {
        memo.get_mut(code as usize)
            .is_some_and(|m| *m.get_or_insert_with(|| test(code as usize)))
    }
}

/// Lazily decoded columns of one block, with I/O accounted in `stats`.
struct Block<'a> {
    plan: &'a SegmentPlan<'a>,
    b_idx: usize,
    opts: QueryOptions,
    reader: ChunkReader<'a>,
    ts: OnceCell<Vec<i64>>,
    streams: OnceCell<Vec<u32>>,
    severities: OnceCell<Vec<u8>>,
    columns: RefCell<FxHashMap<usize, Rc<Column<'a>>>>,
}

fn init<T>(
    cell: &OnceCell<T>,
    f: impl FnOnce() -> Result<T, SegmentError>,
) -> Result<&T, SegmentError> {
    if cell.get().is_none() {
        let _ = cell.set(f()?);
    }
    Ok(cell.get_or_init(|| unreachable!()))
}

impl<'a> Block<'a> {
    fn meta(&self) -> &'a BlockMeta {
        &self.plan.seg.manifest.blocks[self.b_idx]
    }

    fn ts(&self) -> Result<&[i64], SegmentError> {
        let m = self.meta();
        init(&self.ts, || {
            Ok(decode_ts_dod(&self.reader.read(&m.ts_chunk)?, m.row_count)?)
        })
        .map(Vec::as_slice)
    }

    fn streams(&self) -> Result<&[u32], SegmentError> {
        let m = self.meta();
        init(&self.streams, || {
            let sids = decode_rle_u32(&self.reader.read(&m.stream_chunk)?, m.row_count)?;
            if sids
                .iter()
                .any(|&s| s as usize >= self.stream_names().len())
            {
                return Err(SegmentError::Invalid("stream id out of range".into()));
            }
            Ok(sids)
        })
        .map(Vec::as_slice)
    }

    fn stream_names(&self) -> &'a [String] {
        &self.plan.seg.manifest.streams
    }

    fn severities(&self) -> Result<&[u8], SegmentError> {
        let m = self.meta();
        init(&self.severities, || {
            Ok(decode_rle_u8(
                &self.reader.read(&m.severity_chunk)?,
                m.row_count,
            )?)
        })
        .map(Vec::as_slice)
    }

    fn column(&self, name: &str) -> Result<Rc<Column<'a>>, SegmentError> {
        match self.plan.seg.col_index.get(name) {
            Some(&c_idx) => self.column_at(c_idx),
            None => Ok(Rc::new(Column::from_overflow(
                self.reader,
                self.b_idx,
                name,
            )?)),
        }
    }

    fn column_at(&self, c_idx: usize) -> Result<Rc<Column<'a>>, SegmentError> {
        if let Some(col) = self.columns.borrow().get(&c_idx) {
            return Ok(col.clone());
        }
        let col = Rc::new(Column::decode(self.reader, self.b_idx, c_idx)?);
        self.columns.borrow_mut().insert(c_idx, col.clone());
        Ok(col)
    }

    /// Returns the rows of `sel` that match `node`.
    fn filter(&self, node: &Node<'_>, mut sel: Selection) -> Result<Selection, SegmentError> {
        if sel.is_empty() {
            return Ok(sel);
        }
        match node {
            Node::Ts(op, v) => {
                let ts = self.ts()?;
                sel.retain(|&r| cmp_matches(op, &ts[r as usize], v));
            }
            Node::Severity(None) => sel.clear(),
            Node::Severity(Some(code)) => {
                let sevs = self.severities()?;
                // Codes above the known range are displayed, and so match, as `unknown`.
                let name = u8_to_severity(*code);
                sel.retain(|&r| u8_to_severity(sevs[r as usize]) == name);
            }
            Node::And(all) => {
                for n in all {
                    sel = self.filter(n, sel)?;
                }
            }
            Node::Or(any) => {
                let mut matched = Vec::new();
                for n in any {
                    let hits = self.filter(n, sel.clone())?;
                    sel = difference(sel, &hits);
                    matched = union(matched, hits);
                }
                return Ok(matched);
            }
            Node::Not(inner) => {
                let hits = self.filter(inner, sel.clone())?;
                sel = difference(sel, &hits);
            }
            Node::Exists("ts" | "stream" | "severity" | LINE_FIELD) => {}
            Node::Exists(name) => {
                let col = self.column(name)?;
                sel = col.split_present(sel)?.0;
            }
            Node::Field { name, test, id } => match *name {
                LINE_FIELD => return self.filter_line(test, *id, sel),
                "ts" => {
                    let ts = self.ts()?;
                    sel.retain(|&r| test.text(format_rfc3339_ns(ts[r as usize]).as_bytes()));
                }
                "stream" => {
                    let names = self.stream_names();
                    let sids = self.streams()?;
                    let mut hit = memo_by_code(names.len(), |s| test.text(names[s].as_bytes()));
                    sel.retain(|&r| hit(sids[r as usize]));
                }
                "severity" => {
                    let sevs = self.severities()?;
                    let mut hit =
                        memo_by_code(256, |s| test.text(u8_to_severity(s as u8).as_bytes()));
                    sel.retain(|&r| hit(u32::from(sevs[r as usize])));
                }
                _ => return self.filter_column(&*self.column(name)?, test, *id, sel),
            },
        }
        Ok(sel)
    }

    fn filter_line(
        &self,
        test: &Test<'_>,
        id: usize,
        mut sel: Selection,
    ) -> Result<Selection, SegmentError> {
        let mut matched = Vec::new();
        for name in LINE_FIELDS {
            if sel.is_empty() {
                return Ok(matched);
            }
            let col = self.column(name)?;
            let (here, rest) = col.split_present(sel)?;
            matched = union(matched, self.filter_column(&col, test, id, here)?);
            sel = rest;
        }
        if !sel.is_empty() {
            let mut rows = self.rows_json(&sel)?.into_iter();
            sel.retain(|_| {
                rows.next()
                    .is_some_and(|row| test.text(row.to_string().as_bytes()))
            });
        }
        Ok(union(matched, sel))
    }

    /// Text of a field in each row of `sel`, as positions in a list of distinct values. Rows
    /// without the field get the empty string.
    fn codes(
        &self,
        label: &GroupLabel,
        sel: &[u32],
    ) -> Result<(Vec<String>, Vec<u32>), SegmentError> {
        let mut values = vec![String::new()];
        let mut ids: FxHashMap<String, u32> = FxHashMap::from_iter([(String::new(), 0)]);
        let mut intern = |text: String| {
            *ids.entry(text).or_insert_with_key(|text| {
                values.push(text.clone());
                values.len() as u32 - 1
            })
        };
        let mut out: Vec<Option<u32>> = vec![None; sel.len()];
        for name in &label.fields {
            if out.iter().all(Option::is_some) {
                break;
            }
            // Dictionary codes are looked up once each.
            let mut by_code: FxHashMap<u32, u32> = FxHashMap::default();
            let missing = out.iter_mut().zip(sel).filter(|(code, _)| code.is_none());
            match name.as_str() {
                "stream" => {
                    let sids = self.streams()?;
                    for (code, &r) in missing {
                        let sid = sids[r as usize];
                        let text = || self.stream_names()[sid as usize].clone();
                        *code = Some(*by_code.entry(sid).or_insert_with(|| intern(text())));
                    }
                }
                "severity" => {
                    let sevs = self.severities()?;
                    for (code, &r) in missing {
                        let sev = sevs[r as usize];
                        let text = || u8_to_severity(sev).to_string();
                        *code = Some(*by_code.entry(sev.into()).or_insert_with(|| intern(text())));
                    }
                }
                _ => {
                    let col = self.column(name)?;
                    for (code, &r) in missing {
                        let r = r as usize;
                        if col.is_null(r)? {
                            continue;
                        }
                        *code = Some(match &*col {
                            Column::DictIp { values, codes } => {
                                let text = || values[codes[r] as usize].to_string();
                                *by_code.entry(codes[r]).or_insert_with(|| intern(text()))
                            }
                            Column::Dict { values, codes } => {
                                let text = || values[codes[r] as usize].to_lossless_string();
                                *by_code.entry(codes[r]).or_insert_with(|| intern(text()))
                            }
                            _ => intern(col.cell(r)?.to_lossless_string()),
                        });
                    }
                }
            }
        }
        Ok((values, out.into_iter().map(|c| c.unwrap_or(0)).collect()))
    }

    fn filter_column(
        &self,
        col: &Column<'a>,
        test: &Test<'_>,
        id: usize,
        mut sel: Selection,
    ) -> Result<Selection, SegmentError> {
        match col {
            Column::Null => sel.clear(),
            Column::Int64(vals) => {
                let int = |r: u32| vals[r as usize];
                match test {
                    Test::Num(CmpOp::Eq, Some(i), _) => {
                        retain_rows(&mut sel, |r| int(r) == Some(*i));
                    }
                    Test::Num(CmpOp::Gt, Some(i), _) => {
                        retain_rows(&mut sel, |r| int(r).is_some_and(|v| v > *i));
                    }
                    Test::Num(CmpOp::Gte, Some(i), _) => {
                        retain_rows(&mut sel, |r| int(r).is_some_and(|v| v >= *i));
                    }
                    Test::Num(CmpOp::Lt, Some(i), _) => {
                        retain_rows(&mut sel, |r| int(r).is_some_and(|v| v < *i));
                    }
                    Test::Num(CmpOp::Lte, Some(i), _) => {
                        retain_rows(&mut sel, |r| int(r).is_some_and(|v| v <= *i));
                    }
                    _ => sel.retain(|&r| int(r).is_some_and(|v| test.cell(&CellValue::Int64(v)))),
                }
            }
            Column::Plain(vals) => sel.retain(|&r| test.cell(&vals[r as usize])),
            Column::DictIp { values, codes } => {
                let mut hit = memo_by_code(values.len(), |c| test.ip(values[c]));
                sel.retain(|&r| hit(codes[r as usize]));
            }
            Column::Dict { values, codes } => {
                let mut hit = memo_by_code(values.len(), |c| test.cell(&values[c]));
                sel.retain(|&r| hit(codes[r as usize]));
            }
            Column::Templated(t) => {
                let class = self.plan.classify(id, test, self.opts);
                let mut buf = Vec::new();
                let mut kept = Vec::new();
                for r in sel {
                    let hit = match class[usize::from(t.tids[r as usize])] {
                        TemplateMatch::DefiniteMatch => true,
                        TemplateMatch::DefiniteNoMatch => false,
                        TemplateMatch::CandidateNeedsParams => {
                            t.render(r as usize, &mut buf)? && test.text(&buf)
                        }
                    };
                    if hit {
                        kept.push(r);
                    }
                }
                return Ok(kept);
            }
        }
        Ok(sel)
    }

    /// Calls `f` with the text of `name` in each row of `sel` that has it, and a row count.
    /// Repeated values may be passed once with a higher count.
    fn count_texts(
        &self,
        name: &str,
        sel: &[u32],
        mut f: impl FnMut(&str, u64),
    ) -> Result<(), SegmentError> {
        let mut by_code =
            |len: usize, codes: &mut dyn Iterator<Item = u32>, text: &dyn Fn(usize) -> String| {
                let mut counts = vec![0u64; len];
                codes
                    .filter(|&c| c != NULL_CODE)
                    .for_each(|c| counts[c as usize] += 1);
                for (code, n) in counts.into_iter().enumerate().filter(|&(_, n)| n > 0) {
                    f(&text(code), n);
                }
            };
        let rows = || sel.iter().map(|&r| r as usize);
        match name {
            "ts" => {
                let ts = self.ts()?;
                rows().for_each(|r| f(&format_rfc3339_ns(ts[r]), 1));
            }
            "stream" => {
                let sids = self.streams()?;
                let names = self.stream_names();
                by_code(names.len(), &mut rows().map(|r| sids[r]), &|c| {
                    names[c].clone()
                });
            }
            "severity" => {
                let sevs = self.severities()?;
                by_code(256, &mut rows().map(|r| u32::from(sevs[r])), &|c| {
                    u8_to_severity(c as u8).to_string()
                });
            }
            _ => match &*self.column(name)? {
                Column::Null => {}
                Column::DictIp { values, codes } => {
                    by_code(values.len(), &mut rows().map(|r| codes[r]), &|c| {
                        values[c].to_string()
                    });
                }
                Column::Dict { values, codes } => {
                    by_code(values.len(), &mut rows().map(|r| codes[r]), &|c| {
                        values[c].to_lossless_string()
                    });
                }
                Column::Int64(vals) => {
                    let mut ints: FxHashMap<i64, u64> = FxHashMap::default();
                    for v in rows().filter_map(|r| vals[r]) {
                        *ints.entry(v).or_default() += 1;
                    }
                    ints.into_iter().for_each(|(v, n)| f(&v.to_string(), n));
                }
                Column::Plain(vals) => {
                    for r in rows() {
                        match &vals[r] {
                            CellValue::Null => {}
                            CellValue::Str(s) => f(s, 1),
                            other => f(&other.to_lossless_string(), 1),
                        }
                    }
                }
                Column::Templated(t) => {
                    // Text is only rebuilt once for each distinct value.
                    let params = t.params()?;
                    let mut counts: FxHashMap<(u16, &[u8]), (usize, u64)> = FxHashMap::default();
                    for r in rows() {
                        let key = (t.tids[r], params.encoded(r));
                        counts.entry(key).or_insert((r, 0)).1 += 1;
                    }
                    let mut buf = Vec::new();
                    for (r, n) in counts.into_values() {
                        if t.render(r, &mut buf)? {
                            f(&String::from_utf8_lossy(&buf), n);
                        }
                    }
                }
            },
        }
        Ok(())
    }

    fn rows_json(&self, sel: &[u32]) -> Result<Vec<Value>, SegmentError> {
        let ts = self.ts()?;
        let sids = self.streams()?;
        let sevs = self.severities()?;
        let mut rows: Vec<serde_json::Map<String, Value>> = sel
            .iter()
            .map(|&r| {
                let r = r as usize;
                let stream = self.stream_names()[sids[r] as usize].as_str();
                let mut obj = serde_json::Map::new();
                obj.insert("ts".into(), format_rfc3339_ns(ts[r]).into());
                obj.insert("stream".into(), stream.into());
                obj.insert("severity".into(), u8_to_severity(sevs[r]).into());
                obj
            })
            .collect();
        for (c_idx, schema) in self.plan.seg.manifest.columns.iter().enumerate() {
            let col = self.column_at(c_idx)?;
            for (obj, &r) in rows.iter_mut().zip(sel) {
                let cell = col.cell(r as usize)?;
                match cell {
                    CellValue::Null => {}
                    CellValue::Str(s) if schema.name == EXTRA_KV => match unpack_overflow(&s) {
                        Some(map) => obj.extend(map),
                        None => _ = obj.insert(EXTRA_KV.into(), s.into()),
                    },
                    cell => _ = obj.insert(schema.name.clone(), cell.to_json()),
                }
            }
        }
        Ok(rows.into_iter().map(Value::Object).collect())
    }
}

/// A compiled query bound to the segments of a database.
struct Execution<'a> {
    root: Node<'a>,
    segments: Vec<SegmentPlan<'a>>,
    /// In physical order.
    blocks: Vec<BlockId>,
    opts: QueryOptions,
    stats: AtomicStats,
}

impl<'a> Execution<'a> {
    fn new(
        db: &'a Database,
        filters: &'a [Predicate],
        opts: QueryOptions,
    ) -> Result<Self, SegmentError> {
        let mut fields = 0;
        let root = Node::all(filters, &mut fields)?;
        let segments: Vec<SegmentPlan<'a>> = db
            .segments
            .iter()
            .map(|seg| SegmentPlan {
                seg,
                templates: (0..fields).map(|_| OnceLock::new()).collect(),
            })
            .collect();
        let blocks: Vec<BlockId> = segments
            .iter()
            .enumerate()
            .flat_map(|(s, p)| (0..p.seg.manifest.blocks.len()).map(move |b| (s, b)))
            .collect();
        let stats = AtomicStats::default();
        stats
            .blocks_total
            .store(blocks.len() as u64, Ordering::Relaxed);
        Ok(Self {
            root,
            segments,
            blocks,
            opts,
            stats,
        })
    }

    fn block(&self, (s, b_idx): BlockId) -> Block<'_> {
        let plan = &self.segments[s];
        Block {
            plan,
            b_idx,
            opts: self.opts,
            reader: ChunkReader {
                seg: plan.seg,
                stats: Some(&self.stats),
            },
            ts: OnceCell::new(),
            streams: OnceCell::new(),
            severities: OnceCell::new(),
            columns: RefCell::default(),
        }
    }

    fn meta(&self, (s, b_idx): BlockId) -> &BlockMeta {
        &self.segments[s].seg.manifest.blocks[b_idx]
    }

    /// Opens a block and selects its matching rows. `None` if nothing matches.
    fn select(&self, id: BlockId) -> Result<Option<(Block<'_>, Selection)>, SegmentError> {
        if !self
            .root
            .may_match(self.segments[id.0].seg, id.1, self.opts)
        {
            return Ok(None);
        }
        self.stats.blocks_scanned.fetch_add(1, Ordering::Relaxed);
        let block = self.block(id);
        let all = (0..self.meta(id).row_count as u32).collect();
        let sel = block.filter(&self.root, all)?;
        Ok((!sel.is_empty()).then_some((block, sel)))
    }

    /// Aggregates the matching rows of every block in parallel.
    fn aggregate<A: Send + Default>(
        &self,
        visit: impl Fn(&mut A, &Block<'_>, &[u32]) -> Result<(), SegmentError> + Sync,
        merge: impl Fn(A, A) -> A + Sync + Send,
    ) -> Result<A, SegmentError> {
        self.blocks
            .par_iter()
            .try_fold(A::default, |mut acc, &id| {
                if let Some((block, sel)) = self.select(id)? {
                    visit(&mut acc, &block, &sel)?;
                }
                Ok(acc)
            })
            .try_reduce(A::default, |a, b| Ok(merge(a, b)))
    }

    fn top_k(&self, field: &str, k: usize) -> Result<Vec<(String, u64)>, SegmentError> {
        /// Texts, one after the other, each with its end and its number of rows.
        #[derive(Default)]
        struct Counts {
            text: String,
            ends: Vec<(usize, u64)>,
        }
        let mut sums: Vec<FxHashMap<String, u64>> = vec![FxHashMap::default(); COUNT_PARTS];
        for blocks in self.blocks.chunks(count_batch()) {
            let split: Vec<Vec<Counts>> = blocks
                .par_iter()
                .map(|&id| {
                    let Some((block, sel)) = self.select(id)? else {
                        return Ok(Vec::new());
                    };
                    let mut parts: Vec<Counts> = Vec::new();
                    parts.resize_with(COUNT_PARTS, Counts::default);
                    block.count_texts(field, &sel, |text, n| {
                        let part = &mut parts[count_part(hash_bytes_64(text.as_bytes()))];
                        part.text.push_str(text);
                        part.ends.push((part.text.len(), n));
                    })?;
                    Ok(parts)
                })
                .collect::<Result<_, SegmentError>>()?;
            sums.par_iter_mut().enumerate().for_each(|(p, sums)| {
                for part in split.iter().filter_map(|parts| parts.get(p)) {
                    let mut start = 0;
                    for &(end, n) in &part.ends {
                        let text = &part.text[start..end];
                        start = end;
                        if let Some(total) = sums.get_mut(text) {
                            *total += n;
                        } else {
                            sums.insert(text.to_string(), n);
                        }
                    }
                }
            });
        }
        let by_count =
            |a: &(String, u64), b: &(String, u64)| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0));
        let tops: Vec<Vec<(String, u64)>> = sums
            .into_par_iter()
            .map(|sums| {
                let mut top: Vec<(String, u64)> = sums.into_iter().collect();
                if k > 0 && k < top.len() {
                    top.select_nth_unstable_by(k - 1, by_count);
                }
                top.truncate(k);
                top
            })
            .collect();
        let mut entries: Vec<(String, u64)> = tops.into_iter().flatten().collect();
        entries.sort_unstable_by(by_count);
        entries.truncate(k);
        Ok(entries)
    }

    /// Matching rows per time bucket, keyed by the bucket start in seconds.
    fn histogram(&self, bucket_secs: i64) -> Result<BTreeMap<i64, u64>, SegmentError> {
        let bucket_ns = bucket_secs
            .checked_mul(1_000_000_000)
            .filter(|&ns| ns > 0)
            .ok_or_else(|| {
                SegmentError::Invalid("histogram bucket must be positive and in range".into())
            })?;
        self.aggregate(
            |acc: &mut BTreeMap<i64, u64>, block, sel| {
                let ts = block.ts()?;
                let ts = sel.iter().map(|&r| ts[r as usize]);
                count_buckets(ts, bucket_secs, bucket_ns, acc);
                Ok(())
            },
            |mut a, b| {
                b.into_iter()
                    .for_each(|(k, n)| *a.entry(k).or_default() += n);
                a
            },
        )
    }

    fn series(&self, spec: &SeriesSpec) -> Result<Vec<Series>, SegmentError> {
        /// Together with the limits on points, bounds the memory used.
        const MAX_CELLS: usize = 5_000_000;
        const MAX_LABELS: usize = 64;
        if spec.step_ns <= 0 || spec.range_ns <= 0 || spec.points == 0 {
            return Err(SegmentError::Invalid(
                "step, range, and points must be positive".into(),
            ));
        }
        if spec.points >= MAX_CELLS || spec.by.len() > MAX_LABELS {
            return Err(SegmentError::Invalid(
                "too many points or grouping labels".into(),
            ));
        }
        let max_series = MAX_CELLS / (spec.points + 1);
        let too_many = || {
            SegmentError::Invalid(format!(
                "too many series: over {max_series} for {} points. Group by fewer labels, or use a larger step",
                spec.points
            ))
        };
        // Index of the first point at or after `t`.
        let first_at = |t: i128| -> usize {
            let after_start = t - i128::from(spec.start_ns);
            let step = i128::from(spec.step_ns);
            // Rounds up. Before the start is the first point.
            let i = (after_start + step - 1).div_euclid(step).max(0);
            usize::try_from(i).map_or(spec.points, |i| i.min(spec.points))
        };
        // Each row adds one over a run of points, stored as a step up and a step down.
        type Steps = FxHashMap<Vec<String>, Vec<i64>>;
        let add = |acc: &mut Steps, key: Vec<String>, steps: Vec<i64>| {
            match acc.entry(key) {
                Entry::Occupied(mut e) => {
                    let total = e.get_mut().iter_mut().zip(steps);
                    total.for_each(|(a, b)| *a += b);
                }
                Entry::Vacant(e) => _ = e.insert(steps),
            }
            if acc.len() > max_series {
                Err(too_many())
            } else {
                Ok(())
            }
        };
        let steps = self.blocks.par_iter().map(|&id| {
            let mut groups: Vec<(Vec<String>, Vec<i64>)> = Vec::new();
            let Some((block, sel)) = self.select(id)? else {
                return Ok(groups);
            };
            // Combines the labels one at a time into a group number per row.
            let mut keys: Vec<Vec<String>> = vec![Vec::new()];
            let mut group_of = vec![0u32; sel.len()];
            for label in &spec.by {
                let (values, codes) = block.codes(label, &sel)?;
                let mut numbers: FxHashMap<(u32, u32), u32> = FxHashMap::default();
                let mut next = Vec::new();
                for (group, code) in group_of.iter_mut().zip(codes) {
                    *group = *numbers.entry((*group, code)).or_insert_with(|| {
                        let mut key: Vec<String> = keys[*group as usize].clone();
                        key.push(values[code as usize].clone());
                        next.push(key);
                        next.len() as u32 - 1
                    });
                }
                if next.len() > max_series {
                    return Err(too_many());
                }
                keys = next;
            }
            groups.extend(keys.into_iter().map(|k| (k, vec![0; spec.points + 1])));
            let ts = block.ts()?;
            for (&r, &group) in sel.iter().zip(&group_of) {
                let t = i128::from(ts[r as usize]);
                let steps = &mut groups[group as usize].1;
                steps[first_at(t)] += 1;
                steps[first_at(t + i128::from(spec.range_ns))] -= 1;
            }
            Ok(groups)
        });
        let total = steps
            .try_fold(Steps::default, |mut acc, groups| {
                for (key, steps) in groups? {
                    add(&mut acc, key, steps)?;
                }
                Ok::<_, SegmentError>(acc)
            })
            .try_reduce(Steps::default, |mut a, b| {
                for (key, steps) in b {
                    add(&mut a, key, steps)?;
                }
                Ok(a)
            })?;
        let mut series: Vec<Series> = total
            .into_iter()
            .map(|(labels, steps)| {
                let mut count = 0;
                let counts = steps[..spec.points].iter().map(|step| {
                    count += step;
                    count as u64
                });
                Series {
                    labels,
                    points: counts.enumerate().filter(|&(_, n)| n > 0).collect(),
                }
            })
            .filter(|s| !s.points.is_empty())
            .collect();
        series.sort_unstable_by(|a, b| a.labels.cmp(&b.labels));
        Ok(series)
    }

    /// Finds the rows a `limit` keeps, without building them.
    fn find_rows(&self, limit: usize) -> Result<Vec<Hit>, SegmentError> {
        let newest_first = self.opts.row_order == RowOrder::NewestFirst;
        let time_ordered = self.opts.row_order != RowOrder::Storage;
        // Ascending ranks are the requested order.
        let rank = |ts: i64| match (time_ordered, newest_first) {
            (false, _) => 0,
            (true, false) => ts,
            (true, true) => !ts,
        };
        let block_rank = |id: BlockId| {
            let m = self.meta(id);
            rank(if newest_first {
                m.max_ts_ns
            } else {
                m.min_ts_ns
            })
        };
        let mut blocks = self.blocks.clone();
        blocks.sort_by_key(|&id| block_rank(id));

        let mut hits: Vec<Hit> = Vec::new();
        // Start with one block, as a small limit is often satisfied by it, then widen.
        let max_batch = rayon::current_num_threads() * 4;
        let (mut batch, mut from) = (1, 0);
        while from < blocks.len() {
            // Only rows ranked before the last kept one can still make it.
            let cutoff = (hits.len() >= limit).then(|| hits[limit - 1].rank);
            let next: Vec<BlockId> = blocks[from..]
                .iter()
                .copied()
                .take(batch)
                .take_while(|&id| cutoff.is_none_or(|c| block_rank(id) < c))
                .collect();
            if next.is_empty() {
                break;
            }
            let found = next
                .par_iter()
                .enumerate()
                .map(|(i, &id)| {
                    let Some((block, sel)) = self.select(id)? else {
                        return Ok(Vec::new());
                    };
                    let hit = |rank, row| Hit {
                        rank,
                        order: from + i,
                        row,
                        block: id,
                    };
                    if !time_ordered {
                        return Ok(sel.into_iter().take(limit).map(|r| hit(0, r)).collect());
                    }
                    let ts = block.ts()?;
                    let mut found: Vec<Hit> = sel
                        .into_iter()
                        .map(|r| hit(rank(ts[r as usize]), r))
                        .filter(|h| cutoff.is_none_or(|c| h.rank < c))
                        .collect();
                    found.sort_unstable();
                    found.truncate(limit);
                    Ok(found)
                })
                .collect::<Result<Vec<_>, SegmentError>>()?;
            from += next.len();
            batch = (batch * 2).min(max_batch);
            hits.extend(found.into_iter().flatten());
            hits.sort_unstable();
            hits.truncate(limit);
        }
        Ok(hits)
    }

    fn build_rows(&self, hits: &[Hit]) -> Result<Vec<Value>, SegmentError> {
        let mut by_block: BTreeMap<BlockId, Vec<(u32, usize)>> = BTreeMap::new();
        for (pos, hit) in hits.iter().enumerate() {
            by_block.entry(hit.block).or_default().push((hit.row, pos));
        }
        let built = by_block
            .into_par_iter()
            .map(|(id, rows)| {
                let (sel, positions): (Selection, Vec<usize>) = rows.into_iter().unzip();
                Ok((positions, self.block(id).rows_json(&sel)?))
            })
            .collect::<Result<Vec<_>, SegmentError>>()?;
        let mut out = vec![Value::Null; hits.len()];
        for (positions, rows) in built {
            for (pos, row) in positions.into_iter().zip(rows) {
                out[pos] = row;
            }
        }
        Ok(out)
    }
}

/// See `Database::estimate`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Estimate {
    pub blocks: u64,
    pub rows: u64,
    /// Uncompressed.
    pub bytes: u64,
}

/// `(segment, block)`.
type BlockId = (usize, usize);

/// A matching row. The field order defines the order of results.
#[derive(Eq, PartialEq, Ord, PartialOrd)]
struct Hit {
    rank: i64,
    /// Position of the block in scan order.
    order: usize,
    row: u32,
    block: BlockId,
}

impl Database {
    pub(crate) fn execute_general(
        &self,
        plan: &QueryPlan,
        opts: QueryOptions,
    ) -> Result<(QueryOutput, QueryStats), SegmentError> {
        let exec = Execution::new(self, &plan.filters, opts)?;
        let output = match &plan.stage {
            OutputStage::Count => QueryOutput::Count {
                count: exec.aggregate(
                    |n, _, sel| {
                        *n += sel.len() as u64;
                        Ok(())
                    },
                    |a: u64, b| a + b,
                )?,
            },
            OutputStage::TopK { k, field } => QueryOutput::TopK {
                entries: exec.top_k(field, *k)?,
            },
            OutputStage::Histogram { bucket_secs } => {
                let buckets = exec.histogram(*bucket_secs)?;
                QueryOutput::Histogram {
                    total: buckets.values().sum(),
                    buckets: buckets
                        .into_iter()
                        .map(|(sec, n)| (format_rfc3339_ns(sec * 1_000_000_000), n))
                        .collect(),
                }
            }
            OutputStage::Series(spec) => QueryOutput::Series {
                series: exec.series(spec)?,
            },
            OutputStage::Rows { limit: 0 } => QueryOutput::Rows { rows: Vec::new() },
            OutputStage::Rows { limit } => QueryOutput::Rows {
                rows: exec.build_rows(&exec.find_rows(*limit)?)?,
            },
        };
        Ok((output, exec.stats.snapshot()))
    }

    /// What a query would read, judging only from metadata.
    pub fn estimate(&self, filters: &[Predicate]) -> Result<Estimate, SegmentError> {
        let exec = Execution::new(self, filters, QueryOptions::default())?;
        let mut estimate = Estimate::default();
        for &id in &exec.blocks {
            if exec
                .root
                .may_match(exec.segments[id.0].seg, id.1, exec.opts)
            {
                let meta = exec.meta(id);
                let columns = meta.col_chunks.iter().chain(&meta.col_aux_chunks);
                let envelope = [&meta.ts_chunk, &meta.stream_chunk, &meta.severity_chunk];
                let chunks = columns.flatten().chain(envelope);
                estimate.blocks += 1;
                estimate.rows += meta.row_count as u64;
                estimate.bytes += chunks.map(|c| u64::from(c.raw_len)).sum::<u64>();
            }
        }
        Ok(estimate)
    }

    /// Calls `f` with every matching row in physical order, holding only a few blocks in memory.
    pub fn for_each_row<E: From<SegmentError>>(
        &self,
        filters: &[Predicate],
        mut f: impl FnMut(Value) -> Result<(), E>,
    ) -> Result<(), E> {
        let exec = Execution::new(self, filters, QueryOptions::default())?;
        for ids in exec.blocks.chunks(rayon::current_num_threads().min(4)) {
            let built = ids
                .par_iter()
                .map(|&id| match exec.select(id)? {
                    Some((block, sel)) => block.rows_json(&sel),
                    None => Ok(Vec::new()),
                })
                .collect::<Result<Vec<_>, SegmentError>>()?;
            built.into_iter().flatten().try_for_each(&mut f)?;
        }
        Ok(())
    }
}
