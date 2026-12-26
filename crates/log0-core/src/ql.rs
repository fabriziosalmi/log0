// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::query::{Database, QueryOptions, QueryStats};
use crate::segment::SegmentError;
use crate::time::{epoch_to_ns, format_rfc3339_ns, parse_rfc3339_ns};
use crate::types::{ColumnType, parse_canonical_ip};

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
    /// The row has the field.
    Exists {
        field: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum OutputStage {
    Count,
    TopK { k: usize, field: String },
    Histogram { bucket_secs: i64 },
    Rows { limit: usize },
    Series(SeriesSpec),
}

/// Counts rows per group in sliding windows. Point `i` covers `(t - range_ns, t]`, where `t` is
/// `start_ns + i * step_ns`. The filters should select that time span.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SeriesSpec {
    pub start_ns: i64,
    pub step_ns: i64,
    pub points: usize,
    pub range_ns: i64,
    pub by: Vec<GroupLabel>,
}

/// The value of the first of `fields` that a row has, or the empty string.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GroupLabel {
    pub name: String,
    pub fields: Vec<String>,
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
    Series {
        series: Vec<Series>,
    },
}

/// One group of `SeriesSpec`: a value per label, and the non-zero points as `(index, count)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Series {
    pub labels: Vec<String>,
    pub points: Vec<(usize, u64)>,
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

/// Parses a positive duration such as `90`, `30s`, `5m`, `1h`, `7d`, or `2w` into seconds.
pub fn parse_duration_secs(s: &str) -> Result<i64, SegmentError> {
    let (num_str, mult): (&str, i64) = if let Some(v) = s.strip_suffix('s') {
        (v, 1)
    } else if let Some(v) = s.strip_suffix('m') {
        (v, 60)
    } else if let Some(v) = s.strip_suffix('h') {
        (v, 3_600)
    } else if let Some(v) = s.strip_suffix('d') {
        (v, 86_400)
    } else if let Some(v) = s.strip_suffix('w') {
        (v, 7 * 86_400)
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

/// Longest query accepted, as the cost of a query grows with its length.
pub const MAX_QUERY_BYTES: usize = 64 * 1024;

/// Parses a pipe query string:
///   `<filter> [| count | topk <N> <field> | histogram <interval> | limit <N>]`
pub fn parse_query(input: &str) -> Result<QueryPlan, SegmentError> {
    if input.len() > MAX_QUERY_BYTES {
        return Err(SegmentError::Invalid("the query is too long".into()));
    }
    let parts = split_pipeline(input)?;

    let filter_str = parts[0].trim();
    let filters = if filter_str.is_empty() || filter_str == "*" {
        Vec::new()
    } else {
        parse_filters(filter_str)?
    };

    let mut stage = OutputStage::Rows { limit: 20 };
    let mut stages = parts[1..]
        .iter()
        .map(|s| s.split_whitespace().collect::<Vec<_>>())
        .filter(|stoks| !stoks.is_empty());
    if let Some(stoks) = stages.next() {
        match stoks[0].to_ascii_lowercase().as_str() {
            "count" => {
                if stoks.len() != 1 {
                    return Err(SegmentError::Invalid(
                        "usage: | count (to count per value, use topk)".into(),
                    ));
                }
                stage = OutputStage::Count;
            }
            "stats" => {
                let what: String = stoks[1..].concat();
                if !matches!(what.to_ascii_lowercase().as_str(), "count" | "count()") {
                    return Err(SegmentError::Invalid(
                        "only `stats count()` is supported".into(),
                    ));
                }
                stage = OutputStage::Count;
            }
            "topk" => {
                if stoks.len() != 3 {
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
                if stoks.len() != 2 {
                    return Err(SegmentError::Invalid(
                        "usage: | histogram <interval>".into(),
                    ));
                }
                let bucket_secs = parse_duration_secs(stoks[1])?;
                stage = OutputStage::Histogram { bucket_secs };
            }
            "limit" => {
                if stoks.len() != 2 {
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
    // Ignoring one of them would give the answer to another question.
    if let Some(stoks) = stages.next() {
        return Err(SegmentError::Invalid(format!(
            "only one pipe stage is supported: unexpected `| {}`",
            stoks.join(" ")
        )));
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

/// Parses `a.b.c.d/len` into `(network, mask)`.
pub(crate) fn parse_ipv4_cidr(cidr: &str) -> Result<(u32, u32), SegmentError> {
    let bad = || {
        SegmentError::Invalid(format!(
            "invalid IPv4 range {cidr}: expected for example 10.0.0.0/8"
        ))
    };
    let (ip_s, pref_s) = cidr.split_once('/').ok_or_else(bad)?;
    let ip: Ipv4Addr = ip_s.parse().map_err(|_| bad())?;
    let prefix: u32 = pref_s.parse().map_err(|_| bad())?;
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
    fn stages_are_never_ignored() {
        for query in [
            "* | topk 5 uri | limit 2",
            "* | limit 5 | count",
            "* | count | | count",
            "* | count by uri",
            "* | topk 5 uri by stream",
            "* | histogram 5m stream",
            "* | limit 5 offset 5",
        ] {
            assert!(parse_query(query).is_err(), "{query}");
        }
        for query in [
            "*",
            "* |",
            "* | count |",
            "* | | limit 5",
            "* | stats count()",
        ] {
            assert!(parse_query(query).is_ok(), "{query}");
        }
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
