// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;

use memchr::memmem;
use regex::bytes::Regex as BytesRegex;
use serde::{Deserialize, Serialize};

use crate::query::{Database, QueryOptions, QueryStats, RowOrder};
use crate::segment::{DecodedBlock, SegmentError};
use crate::time::{epoch_to_ns, format_rfc3339_ns, parse_rfc3339_ns};
use crate::types::{
    CellValue, ColumnType, parse_canonical_ip, severity_query_code, severity_to_u8,
};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CmpOp {
    Eq,
    Gt,
    Gte,
    Lt,
    Lte,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Predicate {
    Eq {
        field: String,
        value: String,
    },
    NumCmp {
        field: String,
        op: CmpOp,
        value: i64,
    },
    /// Numeric comparison against a non-integer literal.
    FloatCmp {
        field: String,
        op: CmpOp,
        value: f64,
    },
    TsCmp {
        op: CmpOp,
        ts_ns: i64,
    },
    Cidr {
        field: String,
        cidr: String,
    },
    Contains {
        field: String,
        substring: String,
    },
    Regex {
        field: String,
        pattern: String,
    },
    /// Exact complement: rows without the field are rows that do not match, so they are kept.
    Not(Box<Predicate>),
    And(Vec<Predicate>),
    Or(Vec<Predicate>),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum OutputStage {
    Count,
    TopK { k: usize, field: String },
    Histogram { bucket_secs: i64 },
    Rows { limit: usize },
}

/// `filters` are implicitly ANDed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QueryPlan {
    pub filters: Vec<Predicate>,
    pub stage: OutputStage,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum QueryOutput {
    Count {
        count: u64,
    },
    TopK {
        entries: Vec<(String, u64)>,
    },
    Histogram {
        total: u64,
        buckets: Vec<(String, u64)>,
    },
    Rows {
        rows: Vec<serde_json::Value>,
    },
}

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Open,
    Close,
    /// Text outside parentheses. Quoted parts keep their quotes, so `"or"` is not a keyword.
    Word(String),
}

impl Token {
    fn is_keyword(&self, kw: &str) -> bool {
        matches!(self, Token::Word(w) if w.eq_ignore_ascii_case(kw))
    }
}

/// Tokenizes a filter expression respecting double-quoted strings. Inside quotes only `\"` and
/// `\\` are escapes: any other backslash is literal, so regexes like `"\d+\.php"` work as typed.
///
/// A parenthesis groups terms only where a term starts. Within a word it is plain text, so
/// `uri=~^/(a)$` needs no quotes.
fn tokenize_filter(input: &str) -> Result<Vec<Token>, SegmentError> {
    fn end_word(cur: &mut String, tokens: &mut Vec<Token>) {
        if !cur.is_empty() {
            tokens.push(Token::Word(std::mem::take(cur)));
        }
    }

    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    // Open groups, and parentheses opened inside the current word.
    let (mut groups, mut word_parens) = (0usize, 0usize);
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '\\' {
                match chars.peek() {
                    Some('"' | '\\') => cur.extend(chars.next()),
                    _ => cur.push('\\'),
                }
            } else {
                cur.push(ch);
                in_quotes = ch != '"';
            }
            continue;
        }
        match ch {
            '(' if cur.is_empty() => {
                groups += 1;
                tokens.push(Token::Open);
            }
            ')' if word_parens == 0 && groups > 0 => {
                end_word(&mut cur, &mut tokens);
                groups -= 1;
                tokens.push(Token::Close);
            }
            c if c.is_whitespace() => {
                end_word(&mut cur, &mut tokens);
                word_parens = 0;
            }
            _ => {
                match ch {
                    '(' => word_parens += 1,
                    ')' => word_parens = word_parens.saturating_sub(1),
                    '"' => in_quotes = true,
                    _ => {}
                }
                cur.push(ch);
            }
        }
    }
    if in_quotes {
        return Err(SegmentError::Invalid(
            "unterminated quoted string in query".into(),
        ));
    }
    end_word(&mut cur, &mut tokens);
    Ok(tokens)
}

/// Recursive-descent parser for filter expressions, loosest binding first:
///   `or := and ("OR" and)*`, `and := unary (["AND"] unary)*`,
///   `unary := "NOT" unary | "(" or ")" | term`
struct FilterParser<'t> {
    tokens: &'t [Token],
    pos: usize,
    depth: usize,
}

impl FilterParser<'_> {
    /// Bounds recursion on hostile input such as a million opening parentheses.
    const MAX_DEPTH: usize = 64;

    fn keyword(&mut self, kw: &str) -> bool {
        let found = self.tokens.get(self.pos).is_some_and(|t| t.is_keyword(kw));
        self.pos += usize::from(found);
        found
    }

    fn or(&mut self) -> Result<Predicate, SegmentError> {
        let mut any = vec![self.and()?];
        while self.keyword("OR") {
            any.push(self.and()?);
        }
        Ok(match any.len() {
            1 => any.swap_remove(0),
            _ => Predicate::Or(any),
        })
    }

    fn and(&mut self) -> Result<Predicate, SegmentError> {
        let mut all = Vec::new();
        loop {
            let dangling = self.keyword("AND");
            match self.tokens.get(self.pos) {
                Some(t) if *t != Token::Close && !t.is_keyword("OR") => all.push(self.unary()?),
                _ if dangling => {
                    return Err(SegmentError::Invalid("expected a term after AND".into()));
                }
                _ => break,
            }
        }
        match all.len() {
            0 => Err(SegmentError::Invalid("expected a filter term".into())),
            1 => Ok(all.swap_remove(0)),
            _ => Ok(Predicate::And(all)),
        }
    }

    fn unary(&mut self) -> Result<Predicate, SegmentError> {
        self.depth += 1;
        if self.depth > Self::MAX_DEPTH {
            return Err(SegmentError::Invalid(
                "filter expression is nested too deeply".into(),
            ));
        }
        let pred = if self.keyword("NOT") {
            Predicate::Not(Box::new(self.unary()?))
        } else if self.tokens.get(self.pos) == Some(&Token::Open) {
            self.pos += 1;
            let inner = self.or()?;
            if self.tokens.get(self.pos) != Some(&Token::Close) {
                return Err(SegmentError::Invalid("missing ) in filter".into()));
            }
            self.pos += 1;
            inner
        } else {
            self.term()?
        };
        self.depth -= 1;
        Ok(pred)
    }

    /// `<field><op><value>`, `<field> [NOT] in <cidr>`, or `<field> [NOT] contains <text>`.
    fn term(&mut self) -> Result<Predicate, SegmentError> {
        let Some(Token::Word(word)) = self.tokens.get(self.pos) else {
            return Err(SegmentError::Invalid("expected a filter term".into()));
        };
        let after_not = |i: usize| self.tokens.get(i).is_some_and(|t| t.is_keyword("NOT"));
        let negated = after_not(self.pos + 1);
        let op_at = self.pos + 1 + usize::from(negated);
        if let (Some(op), Some(Token::Word(value))) =
            (self.tokens.get(op_at), self.tokens.get(op_at + 1))
        {
            let field = word.clone();
            let pred = if op.is_keyword("in") {
                Some(Predicate::Cidr {
                    field,
                    cidr: unquote(value),
                })
            } else if op.is_keyword("contains") {
                Some(Predicate::Contains {
                    field,
                    substring: unquote(value),
                })
            } else {
                None
            };
            if let Some(pred) = pred {
                self.pos = op_at + 2;
                return Ok(if negated {
                    Predicate::Not(Box::new(pred))
                } else {
                    pred
                });
            }
        }
        self.pos += 1;
        // `*` matches every row, as it does on its own.
        if word == "*" {
            return Ok(Predicate::And(Vec::new()));
        }
        parse_filter_token(word)
    }
}

fn parse_filters(input: &str) -> Result<Vec<Predicate>, SegmentError> {
    let tokens = tokenize_filter(input)?;
    let mut parser = FilterParser {
        tokens: &tokens,
        pos: 0,
        depth: 0,
    };
    let pred = parser.or()?;
    if parser.pos != tokens.len() {
        return Err(SegmentError::Invalid("unbalanced ) in filter".into()));
    }
    Ok(match pred {
        Predicate::And(all) => all,
        single => vec![single],
    })
}

fn unquote(s: &str) -> String {
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

fn parse_duration_secs(s: &str) -> Result<i64, SegmentError> {
    let (num_str, mult): (&str, i64) = if let Some(v) = s.strip_suffix('s') {
        (v, 1)
    } else if let Some(v) = s.strip_suffix('m') {
        (v, 60)
    } else if let Some(v) = s.strip_suffix('h') {
        (v, 3_600)
    } else if let Some(v) = s.strip_suffix('d') {
        (v, 86_400)
    } else {
        (s, 1)
    };
    let n = num_str
        .parse::<i64>()
        .map_err(|_| SegmentError::Invalid(format!("invalid duration {s}")))?;
    let secs = n
        .checked_mul(mult)
        .ok_or_else(|| SegmentError::Invalid(format!("duration overflow: {s}")))?;
    if secs <= 0 || secs.checked_mul(1_000_000_000).is_none() {
        return Err(SegmentError::Invalid(format!(
            "duration must be positive and within nanosecond range: {s}"
        )));
    }
    Ok(secs)
}

/// Splits a query on top-level `|`, ignoring pipes inside double-quoted strings.
/// The first part is the filter expression, the others are the pipe stages.
pub fn split_pipeline(input: &str) -> Result<Vec<String>, SegmentError> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch == '|' && !in_quotes {
            parts.push(std::mem::take(&mut cur));
            continue;
        }
        cur.push(ch);
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == '\\' && in_quotes {
            cur.extend(chars.next());
        }
    }
    if in_quotes {
        return Err(SegmentError::Invalid("unterminated quote in query".into()));
    }
    parts.push(cur);
    Ok(parts)
}

/// Parses a pipe query string:
///   `<filter> [| count | topk <N> <field> | histogram <interval> | limit <N>]`
pub fn parse_query(input: &str) -> Result<QueryPlan, SegmentError> {
    let parts = split_pipeline(input)?;

    let filter_str = parts[0].trim();
    let filters = if filter_str.is_empty() || filter_str == "*" {
        Vec::new()
    } else {
        parse_filters(filter_str)?
    };

    let mut stage = OutputStage::Rows { limit: 20 };
    for raw_stage in parts.iter().skip(1) {
        let s = raw_stage.trim();
        if s.is_empty() {
            continue;
        }
        let stoks: Vec<&str> = s.split_whitespace().collect();
        match stoks[0].to_ascii_lowercase().as_str() {
            "count" => stage = OutputStage::Count,
            "stats" => {
                // Accept `stats count()` or `stats count`
                stage = OutputStage::Count;
            }
            "topk" => {
                if stoks.len() < 3 {
                    return Err(SegmentError::Invalid("usage: | topk <N> <field>".into()));
                }
                let k: usize = stoks[1]
                    .parse()
                    .map_err(|_| SegmentError::Invalid("invalid topk N".into()))?;
                if k == 0 || k > 100_000 {
                    return Err(SegmentError::Invalid(
                        "topk N must be between 1 and 100000".into(),
                    ));
                }
                stage = OutputStage::TopK {
                    k,
                    field: stoks[2].to_string(),
                };
            }
            "histogram" => {
                if stoks.len() < 2 {
                    return Err(SegmentError::Invalid(
                        "usage: | histogram <interval>".into(),
                    ));
                }
                let bucket_secs = parse_duration_secs(stoks[1])?;
                stage = OutputStage::Histogram { bucket_secs };
            }
            "limit" => {
                if stoks.len() < 2 {
                    return Err(SegmentError::Invalid("usage: | limit <N>".into()));
                }
                let limit: usize = stoks[1]
                    .parse()
                    .map_err(|_| SegmentError::Invalid("invalid limit N".into()))?;
                stage = OutputStage::Rows { limit };
            }
            other => {
                return Err(SegmentError::Invalid(format!(
                    "unknown pipe stage: {other}"
                )));
            }
        }
    }

    Ok(QueryPlan { filters, stage })
}

/// Parses `<field><op><value>`. The operator is the first one in the token, so operator
/// characters inside the value are plain text.
fn parse_filter_token(tok: &str) -> Result<Predicate, SegmentError> {
    let bad = || SegmentError::Invalid(format!("cannot parse filter token: {tok}"));
    let op_at = tok
        .find(['=', '<', '>', '~', '!', '"'])
        .filter(|&i| i > 0)
        .ok_or_else(bad)?;
    let (field, rest) = tok.split_at(op_at);
    // Longest first: `!=~` negates a regex, `!~` a substring, `!=` an equality.
    const OPS: [&str; 10] = ["!=~", "=~", ">=", "<=", "!=", "!~", ">", "<", "~", "="];
    let op = OPS
        .into_iter()
        .find(|op| rest.starts_with(op))
        .ok_or_else(bad)?;
    let value = unquote(&rest[op.len()..]);
    let field = field.to_string();
    let positive = match op {
        "=~" | "!=~" => Predicate::Regex {
            field,
            pattern: value,
        },
        "~" | "!~" => Predicate::Contains {
            field,
            substring: value,
        },
        "=" | "!=" if field == "ts" => cmp_pred(field, CmpOp::Eq, &value)?,
        "=" | "!=" => Predicate::Eq { field, value },
        ">=" => cmp_pred(field, CmpOp::Gte, &value)?,
        "<=" => cmp_pred(field, CmpOp::Lte, &value)?,
        ">" => cmp_pred(field, CmpOp::Gt, &value)?,
        _ => cmp_pred(field, CmpOp::Lt, &value)?,
    };
    Ok(if op.starts_with('!') {
        Predicate::Not(Box::new(positive))
    } else {
        positive
    })
}

fn cmp_pred(field: String, op: CmpOp, val: &str) -> Result<Predicate, SegmentError> {
    if field == "ts" {
        let ts_ns = parse_rfc3339_ns(val)
            .or_else(|| val.parse().ok().map(epoch_to_ns))
            .ok_or_else(|| SegmentError::Invalid(format!("invalid timestamp: {val}")))?;
        return Ok(Predicate::TsCmp { op, ts_ns });
    }
    if let Ok(value) = val.parse::<i64>() {
        return Ok(Predicate::NumCmp { field, op, value });
    }
    match val.parse::<f64>() {
        Ok(value) if value.is_finite() => Ok(Predicate::FloatCmp { field, op, value }),
        _ => Err(SegmentError::Invalid(format!(
            "expected a number for {field}: {val}"
        ))),
    }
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

/// Numeric value of a cell. Columns whose type drifted within a segment are stored as text,
/// so numeric strings compare as numbers.
fn cell_number(cell: &CellValue) -> Option<CellValue> {
    match cell {
        CellValue::Int64(_) | CellValue::Float64(_) => Some(cell.clone()),
        CellValue::Str(s) => s
            .parse()
            .map(CellValue::Int64)
            .ok()
            .or_else(|| s.parse().map(CellValue::Float64).ok()),
        _ => None,
    }
}

/// Row-wise access to a decoded block by field name, including the fixed envelope.
struct BlockView<'a> {
    blk: &'a DecodedBlock,
    cols: HashMap<&'a str, &'a [CellValue]>,
}

impl<'a> BlockView<'a> {
    fn new(blk: &'a DecodedBlock) -> Self {
        let cols = blk
            .columns
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_slice()))
            .collect();
        Self { blk, cols }
    }

    fn cell(&self, field: &str, r: usize) -> Option<&'a CellValue> {
        self.cols
            .get(field)
            .map(|vals| &vals[r])
            .filter(|c| !matches!(c, CellValue::Null))
    }

    /// Text of a field, or `None` when it is null or missing.
    fn text(&self, field: &str, r: usize) -> Option<Cow<'a, str>> {
        match field {
            "stream" => Some(Cow::Borrowed(self.blk.streams[r].as_str())),
            "severity" => Some(Cow::Borrowed(self.blk.severities[r])),
            _ => self.cell(field, r).map(|c| match c {
                CellValue::Str(s) => Cow::Borrowed(s.as_str()),
                other => Cow::Owned(other.to_lossless_string()),
            }),
        }
    }

    fn row_json(&self, r: usize) -> serde_json::Value {
        let mut obj = serde_json::Map::new();
        obj.insert("ts".into(), format_rfc3339_ns(self.blk.ts[r]).into());
        obj.insert("stream".into(), self.blk.streams[r].as_str().into());
        obj.insert("severity".into(), self.blk.severities[r].into());
        for (name, vals) in &self.blk.columns {
            if !matches!(vals[r], CellValue::Null) {
                obj.insert(name.clone(), vals[r].to_json());
            }
        }
        serde_json::Value::Object(obj)
    }
}

/// A predicate with its regex, CIDR, and severity operands resolved once per query.
enum Compiled<'p> {
    Plain(&'p Predicate),
    Severity(Option<u8>),
    Regex(&'p str, BytesRegex),
    Cidr(&'p str, u32, u32),
    Not(Box<Compiled<'p>>),
    And(Vec<Compiled<'p>>),
    Or(Vec<Compiled<'p>>),
}

impl<'p> Compiled<'p> {
    fn new(p: &'p Predicate) -> Result<Self, SegmentError> {
        Ok(match p {
            Predicate::Eq { field, value } if field == "severity" => {
                Compiled::Severity(severity_query_code(value))
            }
            Predicate::Regex { field, pattern } => Compiled::Regex(
                field,
                BytesRegex::new(pattern)
                    .map_err(|e| SegmentError::Invalid(format!("regex: {e}")))?,
            ),
            Predicate::Cidr { field, cidr } => {
                let (net, mask) = parse_ipv4_cidr(cidr)?;
                Compiled::Cidr(field, net, mask)
            }
            Predicate::Not(inner) => Compiled::Not(Box::new(Compiled::new(inner)?)),
            Predicate::And(all) => Compiled::And(Self::all(all)?),
            Predicate::Or(any) => Compiled::Or(Self::all(any)?),
            other => Compiled::Plain(other),
        })
    }

    fn all(preds: &'p [Predicate]) -> Result<Vec<Self>, SegmentError> {
        preds.iter().map(Self::new).collect()
    }

    fn matches(&self, view: &BlockView<'_>, r: usize) -> bool {
        match self {
            Compiled::Not(inner) => !inner.matches(view, r),
            Compiled::And(all) => all.iter().all(|p| p.matches(view, r)),
            Compiled::Or(any) => any.iter().any(|p| p.matches(view, r)),
            Compiled::Severity(code) => {
                code.is_some_and(|c| severity_to_u8(view.blk.severities[r]) == c)
            }
            Compiled::Regex(field, re) => view
                .text(field, r)
                .is_some_and(|s| re.is_match(s.as_bytes())),
            Compiled::Cidr(field, net, mask) => view
                .text(field, r)
                .and_then(|s| s.parse::<Ipv4Addr>().ok())
                .is_some_and(|ip| (u32::from(ip) & mask) == *net),
            Compiled::Plain(p) => match p {
                Predicate::TsCmp { op, ts_ns } => cmp_matches(op, &view.blk.ts[r], ts_ns),
                Predicate::Eq { field, value } => match view.cell(field, r) {
                    Some(CellValue::Float64(f)) => value.parse() == Ok(*f),
                    _ => view.text(field, r).is_some_and(|s| s == value.as_str()),
                },
                Predicate::NumCmp { field, op, value } => {
                    match view.cell(field, r).and_then(cell_number) {
                        Some(CellValue::Int64(v)) => cmp_matches(op, &v, value),
                        Some(CellValue::Float64(v)) => cmp_matches(op, &v, &(*value as f64)),
                        _ => false,
                    }
                }
                Predicate::FloatCmp { field, op, value } => {
                    match view.cell(field, r).and_then(cell_number) {
                        Some(CellValue::Int64(v)) => cmp_matches(op, &(v as f64), value),
                        Some(CellValue::Float64(v)) => cmp_matches(op, &v, value),
                        _ => false,
                    }
                }
                Predicate::Contains { field, substring } => view
                    .text(field, r)
                    .is_some_and(|s| memmem::find(s.as_bytes(), substring.as_bytes()).is_some()),
                // Always compiled by `new`.
                Predicate::Regex { .. }
                | Predicate::Cidr { .. }
                | Predicate::Not(_)
                | Predicate::And(_)
                | Predicate::Or(_) => false,
            },
        }
    }
}

/// Parses `a.b.c.d/len` into `(network, mask)`.
pub(crate) fn parse_ipv4_cidr(cidr: &str) -> Result<(u32, u32), SegmentError> {
    let (ip_s, pref_s) = cidr
        .split_once('/')
        .ok_or_else(|| SegmentError::Invalid("invalid CIDR".into()))?;
    let ip: Ipv4Addr = ip_s
        .parse()
        .map_err(|_| SegmentError::Invalid("invalid CIDR IP".into()))?;
    let prefix: u32 = pref_s
        .parse()
        .map_err(|_| SegmentError::Invalid("invalid CIDR prefix".into()))?;
    if prefix > 32 {
        return Err(SegmentError::Invalid(format!(
            "invalid IPv4 CIDR prefix /{prefix} (must be 0..=32)"
        )));
    }
    let mask = if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    };
    Ok((u32::from(ip) & mask, mask))
}

/// Physical layouts understood by the typed fast-path kernels.
const IP_COLS: &[ColumnType] = &[ColumnType::IpAddr, ColumnType::DictIpAddr];
const INT_COLS: &[ColumnType] = &[ColumnType::Int64];
const MSG_COLS: &[ColumnType] = &[ColumnType::TemplatedMsg];
const ID_COLS: &[ColumnType] = &[
    ColumnType::UuidOrStr,
    ColumnType::RawString,
    ColumnType::DictString,
];
const URI_COLS: &[ColumnType] = &[ColumnType::TemplatedMsg, ColumnType::RawString];

impl Database {
    /// Parses and executes a pipe query string using fast-path vectorized kernels when possible,
    /// falling back to the general block evaluator for arbitrary ad-hoc predicates.
    pub fn execute_query(
        &self,
        query_str: &str,
        opts: QueryOptions,
    ) -> Result<(QueryOutput, QueryStats), SegmentError> {
        let plan = parse_query(query_str)?;
        self.execute_plan(&plan, opts)
    }

    pub fn execute_plan(
        &self,
        plan: &QueryPlan,
        opts: QueryOptions,
    ) -> Result<(QueryOutput, QueryStats), SegmentError> {
        // Fast-path dispatches for Q1-Q10 shapes
        match &plan.stage {
            OutputStage::Count => {
                if let Some((cnt, st)) = self.try_fast_count(&plan.filters, opts)? {
                    return Ok((QueryOutput::Count { count: cnt }, st));
                }
            }
            OutputStage::TopK { k, field }
                if plan.filters.is_empty()
                    && field == "client_ip"
                    && self.column_is(field, IP_COLS) =>
            {
                let (entries, st) = self.query_q8_topk_ip(*k)?;
                return Ok((QueryOutput::TopK { entries }, st));
            }
            OutputStage::Histogram { bucket_secs } if plan.filters.len() == 2 => {
                let mut stream_v = None;
                let mut sev_v = None;
                for p in &plan.filters {
                    if let Predicate::Eq { field, value } = p {
                        if field == "stream" {
                            stream_v = Some(value.as_str());
                        } else if field == "severity" {
                            sev_v = Some(value.as_str());
                        }
                    }
                }
                if let (Some(s), Some(sev)) = (stream_v, sev_v) {
                    let (total, map, st) = self.query_q9_histogram(s, sev, *bucket_secs, opts)?;
                    let buckets = map
                        .into_iter()
                        .map(|(sec, c)| (format_rfc3339_ns(sec * 1_000_000_000), c))
                        .collect();
                    return Ok((QueryOutput::Histogram { total, buckets }, st));
                }
            }
            _ => {}
        }

        // General evaluator for arbitrary ad-hoc queries & row materialization
        self.execute_general(plan, opts)
    }

    fn try_fast_count(
        &self,
        filters: &[Predicate],
        opts: QueryOptions,
    ) -> Result<Option<(u64, QueryStats)>, SegmentError> {
        // Q1 / Q2: single Eq on request_id/trace_id or client_ip
        if filters.len() == 1 {
            match &filters[0] {
                Predicate::Eq { field, value }
                    if matches!(field.as_str(), "request_id" | "trace_id")
                        && self.column_is(field, ID_COLS) =>
                {
                    return Ok(Some(self.query_q1_needle(field, value, opts)?));
                }
                Predicate::Eq { field, value }
                    if field == "client_ip"
                        && parse_canonical_ip(value).is_some()
                        && self.column_is(field, IP_COLS) =>
                {
                    return Ok(Some(self.query_q2_exact_ip(value, opts)?));
                }
                Predicate::Contains { field, substring }
                    if field == "msg" && self.column_is(field, MSG_COLS) =>
                {
                    return Ok(Some(
                        self.query_msg_substrings(&[substring.as_str()], opts)?,
                    ));
                }
                Predicate::Regex { field, pattern }
                    if field == "uri" && self.column_is(field, URI_COLS) =>
                {
                    return Ok(Some(self.query_q6_uri_regex(pattern, None, opts)?));
                }
                _ => {}
            }
        }

        // Q5: 2 Contains on msg
        if filters.len() == 2 {
            if let (
                Predicate::Contains {
                    field: f1,
                    substring: s1,
                },
                Predicate::Contains {
                    field: f2,
                    substring: s2,
                },
            ) = (&filters[0], &filters[1])
                && f1 == "msg"
                && f2 == "msg"
                && self.column_is("msg", MSG_COLS)
            {
                return Ok(Some(
                    self.query_msg_substrings(&[s1.as_str(), s2.as_str()], opts)?,
                ));
            }

            // Q7: latency_ms > X AND status >= Y
            let mut min_lat = None;
            let mut min_st = None;
            for p in filters {
                if let Predicate::NumCmp { field, op, value } = p {
                    if field == "latency_ms" && *op == CmpOp::Gt {
                        min_lat = Some(*value);
                    } else if field == "status" && *op == CmpOp::Gte {
                        min_st = Some(*value);
                    }
                }
            }
            if let (Some(ml), Some(ms)) = (min_lat, min_st)
                && self.column_is("latency_ms", INT_COLS)
                && self.column_is("status", INT_COLS)
            {
                return Ok(Some(self.query_q7_numeric_range(ml, ms, opts)?));
            }
        }

        // Q3: ts >= A AND ts < B AND client_ip in CIDR
        if filters.len() == 3 {
            let mut start_ns = None;
            let mut end_ns = None;
            let mut cidr = None;
            for p in filters {
                match p {
                    Predicate::TsCmp {
                        op: CmpOp::Gte,
                        ts_ns,
                    } => start_ns = Some(*ts_ns),
                    Predicate::TsCmp {
                        op: CmpOp::Lt,
                        ts_ns,
                    } => end_ns = Some(*ts_ns),
                    Predicate::Cidr { field, cidr: c } if field == "client_ip" => {
                        cidr = Some(c.as_str());
                    }
                    _ => {}
                }
            }
            if let (Some(s), Some(e), Some(c)) = (start_ns, end_ns, cidr)
                && self.column_is("client_ip", IP_COLS)
            {
                return Ok(Some(self.query_q3_cidr_window(c, s, e, opts)?));
            }
        }

        // Q10: stream=X AND ts>=A AND ts<B AND latency_ms>M AND msg~S
        if filters.len() == 5 {
            let mut stream = None;
            let mut start_ns = None;
            let mut end_ns = None;
            let mut min_lat = None;
            let mut msg_sub = None;
            for p in filters {
                match p {
                    Predicate::Eq { field, value } if field == "stream" => {
                        stream = Some(value.as_str());
                    }
                    Predicate::TsCmp {
                        op: CmpOp::Gte,
                        ts_ns,
                    } => start_ns = Some(*ts_ns),
                    Predicate::TsCmp {
                        op: CmpOp::Lt,
                        ts_ns,
                    } => end_ns = Some(*ts_ns),
                    Predicate::NumCmp {
                        field,
                        op: CmpOp::Gt,
                        value,
                    } if field == "latency_ms" => {
                        min_lat = Some(*value);
                    }
                    Predicate::Contains { field, substring } if field == "msg" => {
                        msg_sub = Some(substring.as_str());
                    }
                    _ => {}
                }
            }
            if let (Some(st), Some(s), Some(e), Some(ml), Some(ms)) =
                (stream, start_ns, end_ns, min_lat, msg_sub)
                && self.column_is("latency_ms", INT_COLS)
                && self.column_is("msg", MSG_COLS)
            {
                return Ok(Some(self.query_q10_multi_field(st, s, e, ml, ms, opts)?));
            }
        }

        Ok(None)
    }

    fn execute_general(
        &self,
        plan: &QueryPlan,
        opts: QueryOptions,
    ) -> Result<(QueryOutput, QueryStats), SegmentError> {
        let mut stats = QueryStats::default();
        let mut count: u64 = 0;
        let mut topk_map: HashMap<String, u64> = HashMap::new();
        let mut hist_map: BTreeMap<i64, u64> = BTreeMap::new();
        let mut out_rows: Vec<serde_json::Value> = Vec::new();

        let compiled = Compiled::all(&plan.filters)?;
        let row_limit = match plan.stage {
            OutputStage::Rows { limit: 0 } => {
                return Ok((QueryOutput::Rows { rows: Vec::new() }, stats));
            }
            OutputStage::Rows { limit } => limit,
            _ => usize::MAX,
        };

        let mut blocks: Vec<(usize, usize)> = self
            .segments
            .iter()
            .enumerate()
            .flat_map(|(s, seg)| (0..seg.manifest.blocks.len()).map(move |b| (s, b)))
            .collect();
        // Time-ordered rows are ranked by a key whose ascending order is the requested one.
        let newest_first = opts.row_order == RowOrder::NewestFirst;
        let time_ordered =
            opts.row_order != RowOrder::Storage && matches!(plan.stage, OutputStage::Rows { .. });
        let rank = |ts: i64| if newest_first { !ts } else { ts };
        let block_rank = |s: usize, b: usize| {
            let m = &self.segments[s].manifest.blocks[b];
            rank(if newest_first {
                m.max_ts_ns
            } else {
                m.min_ts_ns
            })
        };
        if time_ordered {
            blocks.sort_by_key(|&(s, b)| block_rank(s, b));
        }
        // Best candidates so far, trimmed to `row_limit` whenever they reach twice that size.
        // Once trimmed, only rows ranked before `cutoff` can still make it.
        let mut ranked: Vec<(i64, serde_json::Value)> = Vec::new();
        let mut cutoff: Option<i64> = None;

        stats.blocks_total = blocks.len() as u64;
        'blocks: for (s_idx, b_idx) in blocks {
            let seg = &self.segments[s_idx];
            let blk_meta = &seg.manifest.blocks[b_idx];
            if cutoff.is_some_and(|c| block_rank(s_idx, b_idx) >= c) {
                break;
            }

            // Basic ts & stream pruning even in general path
            if opts.enable_zone_maps {
                let mut pruned = false;
                for p in &plan.filters {
                    match p {
                        Predicate::TsCmp {
                            op: CmpOp::Gte,
                            ts_ns,
                        } if blk_meta.max_ts_ns < *ts_ns => pruned = true,
                        Predicate::TsCmp {
                            op: CmpOp::Gt,
                            ts_ns,
                        } if blk_meta.max_ts_ns <= *ts_ns => pruned = true,
                        Predicate::TsCmp {
                            op: CmpOp::Lt,
                            ts_ns,
                        } if blk_meta.min_ts_ns >= *ts_ns => pruned = true,
                        Predicate::TsCmp {
                            op: CmpOp::Lte,
                            ts_ns,
                        } if blk_meta.min_ts_ns > *ts_ns => pruned = true,
                        Predicate::Eq { field, value } if field == "stream" => {
                            match seg.stream_index.get(value) {
                                Some(&sid) if !blk_meta.stream_ids_present.contains(&sid) => {
                                    pruned = true
                                }
                                None => pruned = true,
                                _ => {}
                            }
                        }
                        _ => {}
                    }
                    if pruned {
                        break;
                    }
                }
                if pruned {
                    continue;
                }
            }

            stats.blocks_scanned += 1;
            let blk = seg.read_block(b_idx)?;
            let view = BlockView::new(&blk);

            for r in 0..blk.ts.len() {
                if cutoff.is_some_and(|c| rank(blk.ts[r]) >= c)
                    || !compiled.iter().all(|p| p.matches(&view, r))
                {
                    continue;
                }

                match &plan.stage {
                    OutputStage::Count => count += 1,
                    OutputStage::TopK { field, .. } => {
                        if let Some(key) = view.text(field, r) {
                            *topk_map.entry(key.into_owned()).or_insert(0) += 1;
                        }
                    }
                    OutputStage::Histogram { bucket_secs } => {
                        let b_ns = bucket_secs.checked_mul(1_000_000_000).ok_or_else(|| {
                            SegmentError::Invalid("histogram bucket_secs overflow".into())
                        })?;
                        if b_ns <= 0 {
                            return Err(SegmentError::Invalid(
                                "histogram bucket_secs must be positive".into(),
                            ));
                        }
                        let b_sec = (blk.ts[r].div_euclid(b_ns)) * *bucket_secs;
                        *hist_map.entry(b_sec).or_insert(0) += 1;
                        count += 1;
                    }
                    OutputStage::Rows { .. } if time_ordered => {
                        ranked.push((rank(blk.ts[r]), view.row_json(r)));
                        if ranked.len() >= row_limit.saturating_mul(2) {
                            ranked.sort_by_key(|(k, _)| *k);
                            ranked.truncate(row_limit);
                            cutoff = ranked.last().map(|(k, _)| *k);
                        }
                    }
                    OutputStage::Rows { .. } => {
                        out_rows.push(view.row_json(r));
                        if out_rows.len() >= row_limit {
                            break 'blocks;
                        }
                    }
                }
            }
        }
        if time_ordered {
            ranked.sort_by_key(|(k, _)| *k);
            ranked.truncate(row_limit);
            out_rows = ranked.into_iter().map(|(_, row)| row).collect();
        }

        let output = match &plan.stage {
            OutputStage::Count => QueryOutput::Count { count },
            OutputStage::TopK { k, .. } => {
                let mut entries: Vec<(String, u64)> = topk_map.into_iter().collect();
                entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                entries.truncate(*k);
                QueryOutput::TopK { entries }
            }
            OutputStage::Histogram { .. } => {
                let buckets = hist_map
                    .into_iter()
                    .map(|(sec, c)| (format_rfc3339_ns(sec * 1_000_000_000), c))
                    .collect();
                QueryOutput::Histogram {
                    total: count,
                    buckets,
                }
            }
            OutputStage::Rows { .. } => QueryOutput::Rows { rows: out_rows },
        };

        Ok((output, stats))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_pipeline_ignores_quoted_pipes() {
        let parts = split_pipeline(r#"msg~"a \"| b" | count"#).unwrap();
        assert_eq!(parts, [r#"msg~"a \"| b" "#, " count"]);
        assert!(split_pipeline(r#"msg~"a"#).is_err());
    }

    #[test]
    fn parse_canonical_queries() {
        let p1 = parse_query(r#"request_id="needle-1" | count"#).unwrap();
        assert_eq!(p1.stage, OutputStage::Count);
        assert_eq!(p1.filters.len(), 1);

        let p3 = parse_query(
            r#"ts>=2026-01-07T00:00:00Z ts<2026-01-08T00:00:00Z client_ip in 10.24.0.0/16 | count"#,
        )
        .unwrap();
        assert_eq!(p3.filters.len(), 3);

        let p8 = parse_query(r#"* | topk 20 client_ip"#).unwrap();
        assert_eq!(
            p8.stage,
            OutputStage::TopK {
                k: 20,
                field: "client_ip".into()
            }
        );

        let p9 =
            parse_query(r#"stream="edge-eu-01/caddy-waf" severity=error | histogram 5m"#).unwrap();
        assert_eq!(p9.stage, OutputStage::Histogram { bucket_secs: 300 });
    }
}
