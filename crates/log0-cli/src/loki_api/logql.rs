// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! Parser for the part of LogQL that log0 supports. Anything else is an error: ignoring it would
//! return wrong results.

use log0_core::{CmpOp, MAX_QUERY_BYTES, Predicate, parse_query};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::gostring::take_go_string;

/// A test on the text of a line or a label.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Text {
    Eq(String),
    Contains(String),
    Regex(String),
}

/// One condition of a log query. All of them are serializable, as they are sent to peers.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Filter {
    Line(Text),
    /// A missing label is the empty string.
    Label(String, Text),
    /// Never matches rows without the label.
    Number(String, CmpOp, Number),
    Cidr(String, String),
    /// A condition in the query language of log0.
    Native(Predicate),
    Not(Box<Filter>),
    And(Vec<Filter>),
    Or(Vec<Filter>),
}

#[derive(Copy, Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Number {
    Int(i64),
    Float(f64),
}

/// `count_over_time` or `rate` of the rows that match `filters`.
#[derive(Clone, Debug, PartialEq)]
pub struct RangeCount {
    pub filters: Vec<Filter>,
    pub range_ns: i64,
    pub offset_ns: i64,
    pub per_second: bool,
    /// Labels to group by besides or, if `exact`, instead of the default ones.
    pub by: Vec<String>,
    pub exact: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    Number(f64),
    /// `vector(n)`.
    Vector(f64),
    /// Position in `MetricQuery::ranges`.
    Range(usize),
    Aggregate {
        op: AggOp,
        grouping: Grouping,
        inner: Box<Expr>,
    },
    Binary {
        op: BinOp,
        /// Comparisons return 0 or 1 instead of filtering.
        as_bool: bool,
        left: Box<Expr>,
        right: Box<Expr>,
    },
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AggOp {
    Sum,
    Min,
    Max,
    Avg,
    Count,
    TopK(usize),
    BottomK(usize),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Grouping {
    By(Vec<String>),
    Without(Vec<String>),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Pow,
    Eq,
    Ne,
    Gt,
    Gte,
    Lt,
    Lte,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MetricQuery {
    pub expr: Expr,
    pub ranges: Vec<RangeCount>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum LogQl {
    Logs(Vec<Filter>),
    Metric(MetricQuery),
}

pub fn parse(query: &str) -> Result<LogQl, String> {
    let query = query.trim();
    if query.len() > MAX_QUERY_BYTES {
        return Err("the query is too long".into());
    }
    if !is_logql(query) {
        match parse_query(query) {
            Ok(plan) => {
                let filters = plan.filters.into_iter().map(Filter::Native);
                return Ok(LogQl::Logs(filters.collect()));
            }
            // Such as `1 + 1`, which has nothing that is specific to LogQL.
            Err(e) if !query.starts_with(|c: char| c.is_ascii_digit()) => {
                return Err(e.to_string());
            }
            Err(_) => {}
        }
    }
    let mut p = Parser {
        rest: query,
        depth: 0,
        operators: 0,
        ranges: Vec::new(),
    };
    let parsed = if query.starts_with('{') {
        LogQl::Logs(p.log_query()?)
    } else {
        let mut expr = p.expr(0)?;
        push_down_grouping(&mut expr, &mut p.ranges, &[], false);
        LogQl::Metric(MetricQuery {
            expr,
            ranges: std::mem::take(&mut p.ranges),
        })
    };
    p.skip_space();
    if p.rest.is_empty() {
        Ok(parsed)
    } else {
        Err(p.unsupported())
    }
}

/// True unless `query` is a filter in the query language of log0, which has no braces.
fn is_logql(query: &str) -> bool {
    let mut quote = None;
    let mut escaped = false;
    for c in query.chars() {
        match quote {
            Some(_) if escaped => escaped = false,
            Some('"') if c == '\\' => escaped = true,
            Some(q) if q == c => quote = None,
            Some(_) => {}
            None if c == '{' => return true,
            None if c == '"' || c == '`' => quote = Some(c),
            None => {}
        }
    }
    query.contains("vector(")
}

/// Tells each range which labels its enclosing aggregations need, so that rows are only counted
/// per group that matters.
fn push_down_grouping(expr: &mut Expr, ranges: &mut [RangeCount], needed: &[String], exact: bool) {
    match expr {
        Expr::Number(_) | Expr::Vector(_) => {}
        Expr::Range(i) => {
            ranges[*i].by = needed.to_vec();
            ranges[*i].exact = exact;
        }
        Expr::Binary { left, right, .. } => {
            push_down_grouping(left, ranges, needed, exact);
            push_down_grouping(right, ranges, needed, exact);
        }
        Expr::Aggregate {
            op,
            grouping,
            inner,
        } => match grouping {
            // These keep the labels of what they select, so those needed outside too.
            Grouping::By(labels) if matches!(op, AggOp::TopK(_) | AggOp::BottomK(_)) => {
                let outer = needed.iter().filter(|l| !labels.contains(l));
                let all: Vec<_> = labels.iter().chain(outer).cloned().collect();
                push_down_grouping(inner, ranges, &all, false);
            }
            // Adding up counts gives the same result whatever the groups in between.
            Grouping::By(labels) => {
                let summed = *op == AggOp::Sum && matches!(**inner, Expr::Range(_));
                push_down_grouping(inner, ranges, labels, summed);
            }
            Grouping::Without(_) => push_down_grouping(inner, ranges, needed, false),
        },
    }
}

struct Parser<'q> {
    rest: &'q str,
    depth: usize,
    operators: usize,
    ranges: Vec<RangeCount>,
}

impl<'q> Parser<'q> {
    fn skip_space(&mut self) {
        self.rest = self.rest.trim_start();
    }

    fn eat(&mut self, token: &str) -> bool {
        self.skip_space();
        match self.rest.strip_prefix(token) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    fn expect(&mut self, token: &str) -> Result<(), String> {
        if self.eat(token) {
            Ok(())
        } else {
            Err(format!("expected {token} at: {}", self.here()))
        }
    }

    fn here(&self) -> &'q str {
        let end = self.rest.char_indices().nth(60).map(|(i, _)| i);
        match end {
            Some(end) => &self.rest[..end],
            None if self.rest.is_empty() => "the end of the query",
            None => self.rest,
        }
    }

    fn unsupported(&self) -> String {
        format!("unsupported LogQL at: {}", self.here())
    }

    /// The name at the front, without taking it.
    fn peek_name(&mut self) -> &'q str {
        self.skip_space();
        let is_part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '.');
        let end = self.rest.find(|c| !is_part(c)).unwrap_or(self.rest.len());
        &self.rest[..end]
    }

    fn eat_word(&mut self, word: &str) -> bool {
        let found = self.peek_name() == word;
        if found {
            self.rest = &self.rest[word.len()..];
        }
        found
    }

    fn name(&mut self) -> Result<String, String> {
        let name = self.peek_name();
        if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
            return Err(format!("expected a label name at: {}", self.here()));
        }
        self.rest = &self.rest[name.len()..];
        Ok(name.to_string())
    }

    fn string(&mut self) -> Result<String, String> {
        let (s, rest) = take_go_string(self.rest)?;
        self.rest = rest;
        Ok(s)
    }

    fn nested<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T, String>) -> Result<T, String> {
        const MAX_DEPTH: usize = 64;
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err("the query is nested too deeply".into());
        }
        let result = f(self);
        self.depth -= 1;
        result
    }

    /// `{app="x", env!="y"} |= "text" | json | status >= 500`.
    fn log_query(&mut self) -> Result<Vec<Filter>, String> {
        self.expect("{")?;
        let mut filters = Vec::new();
        while !self.eat("}") {
            if !filters.is_empty() {
                self.expect(",")?;
                if self.eat("}") {
                    break;
                }
            }
            filters.push(self.matcher()?);
        }
        self.pipeline(&mut filters)?;
        Ok(filters)
    }

    fn matcher(&mut self) -> Result<Filter, String> {
        let name = self.name()?;
        match self.text_test(&name)? {
            Some(filter) => Ok(filter),
            None => Err(format!("expected =, !=, =~ or !~ at: {}", self.here())),
        }
    }

    /// The rest of `name = "text"`. `None` if an operator and a string do not follow.
    fn text_test(&mut self, name: &str) -> Result<Option<Filter>, String> {
        self.skip_space();
        let before = self.rest;
        let (is_regex, negated) = if self.eat("=~") {
            (true, false)
        } else if self.eat("!~") {
            (true, true)
        } else if self.eat("!=") {
            (false, true)
        } else if !self.rest.starts_with("==") && self.eat("=") {
            (false, false)
        } else {
            return Ok(None);
        };
        self.skip_space();
        if !self.rest.starts_with(['"', '`']) {
            self.rest = before;
            return Ok(None);
        }
        let value = self.string()?;
        let test = if is_regex {
            Text::Regex(valid_regex(format!("^(?s:{value})$"))?)
        } else {
            Text::Eq(value)
        };
        Ok(Some(negate_if(
            negated,
            Filter::Label(name.to_string(), test),
        )))
    }

    fn pipeline(&mut self, filters: &mut Vec<Filter>) -> Result<(), String> {
        loop {
            let is_regex = if self.eat("|=") {
                Some((false, false))
            } else if self.eat("!=") {
                Some((false, true))
            } else if self.eat("|~") {
                Some((true, false))
            } else if self.eat("!~") {
                Some((true, true))
            } else {
                None
            };
            if let Some((is_regex, negated)) = is_regex {
                filters.push(self.line_filter(is_regex, negated)?);
            } else if self.eat("|>") || self.eat("!>") {
                return Err("LogQL pattern match filters are not supported".into());
            } else if self.eat("|") {
                self.stage(filters)?;
            } else {
                return Ok(());
            }
        }
    }

    fn line_filter(&mut self, is_regex: bool, negated: bool) -> Result<Filter, String> {
        let mut any = Vec::new();
        loop {
            let text = self.string()?;
            any.push(Filter::Line(if is_regex {
                Text::Regex(valid_regex(text)?)
            } else {
                Text::Contains(text)
            }));
            if !self.eat_word("or") {
                return Ok(negate_if(negated, one_or(any, Filter::Or)));
            }
        }
    }

    fn stage(&mut self, filters: &mut Vec<Filter>) -> Result<(), String> {
        match self.peek_name() {
            // Fields are extracted at ingestion.
            parser @ ("json" | "logfmt" | "unpack") => {
                self.rest = &self.rest[parser.len()..];
                self.skip_space();
                let ends = self.rest.is_empty() || self.rest.starts_with(['|', '!', '[', ')']);
                if ends {
                    Ok(())
                } else {
                    Err(format!("parameters of | {parser} are not supported"))
                }
            }
            "drop" => {
                self.rest = &self.rest["drop".len()..];
                loop {
                    let name = self.name()?;
                    // log0 has no parsing errors to report in these.
                    if !matches!(name.as_str(), "__error__" | "__error_details__") {
                        return Err(format!("| drop {name} is not supported"));
                    }
                    if !self.eat(",") {
                        return Ok(());
                    }
                }
            }
            stage @ ("line_format" | "label_format" | "regexp" | "pattern" | "unwrap"
            | "decolorize" | "keep" | "distinct") => {
                Err(format!("LogQL stage | {stage} is not supported"))
            }
            _ => {
                filters.push(self.label_or()?);
                Ok(())
            }
        }
    }

    fn label_or(&mut self) -> Result<Filter, String> {
        let mut any = vec![self.label_and()?];
        while self.eat_word("or") {
            any.push(self.label_and()?);
        }
        Ok(one_or(any, Filter::Or))
    }

    fn label_and(&mut self) -> Result<Filter, String> {
        let mut all = vec![self.label_filter()?];
        while self.eat_word("and") || self.eat(",") {
            all.push(self.label_filter()?);
        }
        Ok(one_or(all, Filter::And))
    }

    fn label_filter(&mut self) -> Result<Filter, String> {
        if self.eat("(") {
            let inner = self.nested(Self::label_or)?;
            self.expect(")")?;
            return Ok(inner);
        }
        let name = self.name()?;
        if let Some(filter) = self.text_test(&name)? {
            return Ok(filter);
        }
        let op = self
            .comparison()
            .ok_or_else(|| format!("expected an operator at: {}", self.here()))?;
        if self.eat_word("ip") {
            self.expect("(")?;
            let mut cidr = self.string()?;
            self.expect(")")?;
            if !cidr.contains('/') {
                cidr.push_str("/32");
            }
            let filter = Filter::Cidr(name, cidr);
            return match op {
                BinOp::Eq => Ok(filter),
                BinOp::Ne => Ok(negate_if(true, filter)),
                _ => Err("ip() only supports = and !=".into()),
            };
        }
        let value = self.number_literal()?;
        let number = |op| Filter::Number(name.clone(), op, value);
        Ok(match op {
            BinOp::Eq => number(CmpOp::Eq),
            // Unlike `Not`, does not match rows without the label.
            BinOp::Ne => Filter::Or(vec![number(CmpOp::Lt), number(CmpOp::Gt)]),
            BinOp::Gt => number(CmpOp::Gt),
            BinOp::Gte => number(CmpOp::Gte),
            BinOp::Lt => number(CmpOp::Lt),
            _ => number(CmpOp::Lte),
        })
    }

    fn comparison(&mut self) -> Option<BinOp> {
        let ops = [
            ("==", BinOp::Eq),
            ("!=", BinOp::Ne),
            (">=", BinOp::Gte),
            ("<=", BinOp::Lte),
            (">", BinOp::Gt),
            ("<", BinOp::Lt),
            ("=", BinOp::Eq),
        ];
        let found = ops.into_iter().find(|(token, _)| self.eat(token));
        found.map(|(_, op)| op)
    }

    fn number_literal(&mut self) -> Result<Number, String> {
        self.skip_space();
        let is_part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-');
        let end = self.rest.find(|c| !is_part(c)).unwrap_or(self.rest.len());
        let text = &self.rest[..end];
        let number = match (text.parse(), text.parse::<f64>()) {
            (Ok(i), _) => Number::Int(i),
            (_, Ok(f)) if text.starts_with(|c: char| c.is_ascii_digit() || "+-.".contains(c)) => {
                Number::Float(f)
            }
            _ if text.starts_with(|c: char| c.is_ascii_digit()) => {
                return Err(format!(
                    "comparing with the duration or size {text} is not supported"
                ));
            }
            _ => return Err(format!("expected a number at: {}", self.here())),
        };
        self.rest = &self.rest[end..];
        Ok(number)
    }

    /// Precedence climbing. `min` is the lowest precedence that may be taken.
    fn expr(&mut self, min: u8) -> Result<Expr, String> {
        let mut left = self.nested(Self::operand)?;
        loop {
            self.skip_space();
            let before = self.rest;
            let arithmetic = [
                ("+", BinOp::Add, 2),
                ("-", BinOp::Sub, 2),
                ("*", BinOp::Mul, 3),
                ("/", BinOp::Div, 3),
                ("%", BinOp::Mod, 3),
                ("^", BinOp::Pow, 4),
            ];
            let found = arithmetic.into_iter().find(|(token, ..)| self.eat(token));
            let (op, precedence) = match found {
                Some((_, op, precedence)) => (op, precedence),
                None => match self.comparison() {
                    Some(op) => (op, 1),
                    None => return Ok(left),
                },
            };
            if precedence < min {
                self.rest = before;
                return Ok(left);
            }
            // Unlike parentheses, a chain nests to the left without any nesting in the parser.
            const MAX_OPERATORS: usize = 64;
            self.operators += 1;
            if self.operators > MAX_OPERATORS {
                return Err(format!("the query has over {MAX_OPERATORS} operators"));
            }
            let is_comparison = precedence == 1;
            let as_bool = is_comparison && self.eat_word("bool");
            // `^` groups to the right.
            let next = precedence + u8::from(op != BinOp::Pow);
            let right = self.nested(|p| p.expr(next))?;
            left = Expr::Binary {
                op,
                as_bool,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
    }

    fn operand(&mut self) -> Result<Expr, String> {
        if self.eat("(") {
            let inner = self.expr(0)?;
            self.expect(")")?;
            return Ok(inner);
        }
        self.skip_space();
        if self
            .rest
            .starts_with(|c: char| c.is_ascii_digit() || matches!(c, '.' | '+' | '-'))
        {
            return self.scalar().map(Expr::Number);
        }
        let name = self.peek_name();
        self.rest = &self.rest[name.len()..];
        let op = match name {
            "vector" => {
                self.expect("(")?;
                let n = self.scalar()?;
                self.expect(")")?;
                return Ok(Expr::Vector(n));
            }
            "count_over_time" | "rate" => return self.range(name == "rate"),
            "sum" => AggOp::Sum,
            "min" => AggOp::Min,
            "max" => AggOp::Max,
            "avg" => AggOp::Avg,
            "count" => AggOp::Count,
            "topk" => AggOp::TopK(0),
            "bottomk" => AggOp::BottomK(0),
            "" => return Err(self.unsupported()),
            _ => return Err(format!("LogQL function {name} is not supported")),
        };
        self.aggregate(op)
    }

    /// A number without an exponent sign, so that `1-2` is a subtraction.
    fn scalar(&mut self) -> Result<f64, String> {
        self.skip_space();
        let sign = self.rest.starts_with(['+', '-']) as usize;
        let digits = &self.rest[sign..];
        let len = digits
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(digits.len());
        let (number, rest) = self.rest.split_at(sign + len);
        let value = number
            .parse()
            .map_err(|_| format!("expected a number at: {}", self.here()))?;
        self.rest = rest;
        Ok(value)
    }

    fn aggregate(&mut self, op: AggOp) -> Result<Expr, String> {
        let mut grouping = self.grouping()?;
        self.expect("(")?;
        let op = match op {
            AggOp::TopK(_) | AggOp::BottomK(_) => {
                let k = self.scalar()?;
                if k < 1.0 || k.fract() != 0.0 {
                    return Err("topk and bottomk need a positive whole number".into());
                }
                self.expect(",")?;
                match op {
                    AggOp::TopK(_) => AggOp::TopK(k as usize),
                    _ => AggOp::BottomK(k as usize),
                }
            }
            op => op,
        };
        let inner = Box::new(self.expr(0)?);
        self.expect(")")?;
        if grouping.is_none() {
            grouping = self.grouping()?;
        }
        Ok(Expr::Aggregate {
            op,
            grouping: grouping.unwrap_or(Grouping::By(Vec::new())),
            inner,
        })
    }

    fn grouping(&mut self) -> Result<Option<Grouping>, String> {
        let is_by = self.eat_word("by");
        if !is_by && !self.eat_word("without") {
            return Ok(None);
        }
        self.expect("(")?;
        let mut labels = Vec::new();
        while !self.eat(")") {
            if !labels.is_empty() {
                self.expect(",")?;
            }
            const MAX_LABELS: usize = 32;
            let name = self.name()?;
            if !labels.contains(&name) {
                labels.push(name);
            }
            if labels.len() > MAX_LABELS {
                return Err(format!("grouping by over {MAX_LABELS} labels"));
            }
        }
        Ok(Some(if is_by {
            Grouping::By(labels)
        } else {
            Grouping::Without(labels)
        }))
    }

    /// `({app="x"} |= "y" [5m] offset 1h)`, where the range can also follow the braces.
    fn range(&mut self, per_second: bool) -> Result<Expr, String> {
        self.expect("(")?;
        let mut filters = self.log_query()?;
        self.expect("[")?;
        let range_ns = self.duration()?;
        self.expect("]")?;
        let mut offset_ns = 0;
        if self.eat_word("offset") {
            offset_ns = self.duration()?;
        }
        self.pipeline(&mut filters)?;
        self.expect(")")?;
        // Each is a query of its own, and all results are in memory together.
        const MAX_RANGES: usize = 16;
        if self.ranges.len() == MAX_RANGES {
            return Err(format!("the query has over {MAX_RANGES} ranges"));
        }
        self.ranges.push(RangeCount {
            filters,
            range_ns,
            offset_ns,
            per_second,
            by: Vec::new(),
            exact: false,
        });
        Ok(Expr::Range(self.ranges.len() - 1))
    }

    fn duration(&mut self) -> Result<i64, String> {
        self.skip_space();
        let is_part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | 'µ');
        let end = self.rest.find(|c| !is_part(c)).unwrap_or(self.rest.len());
        let (text, rest) = self.rest.split_at(end);
        let ns = parse_duration_ns(text)
            .ok_or_else(|| format!("expected a duration at: {}", self.here()))?;
        self.rest = rest;
        Ok(ns)
    }
}

fn valid_regex(pattern: String) -> Result<String, String> {
    Regex::new(&pattern).map_err(|e| format!("invalid regular expression: {e}"))?;
    Ok(pattern)
}

fn negate_if(negated: bool, filter: Filter) -> Filter {
    if negated {
        Filter::Not(Box::new(filter))
    } else {
        filter
    }
}

fn one_or(mut filters: Vec<Filter>, join: impl Fn(Vec<Filter>) -> Filter) -> Filter {
    if filters.len() == 1 {
        filters.remove(0)
    } else {
        join(filters)
    }
}

/// Parses a positive Go or Prometheus duration such as `1h30m`.
pub fn parse_duration_ns(s: &str) -> Option<i64> {
    let mut rest = s;
    let mut total = 0.0;
    while !rest.is_empty() {
        let digits = rest.find(|c: char| !(c.is_ascii_digit() || c == '.'))?;
        let (number, after) = rest.split_at(digits);
        let unit_len = after
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(after.len());
        let (unit, after) = after.split_at(unit_len);
        let unit_ns = match unit {
            "ns" => 1.0,
            "us" | "µs" => 1e3,
            "ms" => 1e6,
            "s" => 1e9,
            "m" => 60e9,
            "h" => 3600e9,
            "d" => 86_400e9,
            "w" => 604_800e9,
            "y" => 31_536_000e9,
            _ => return None,
        };
        total += number.parse::<f64>().ok()? * unit_ns;
        rest = after;
    }
    (total >= 1.0 && total < i64::MAX as f64).then_some(total as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn logs(q: &str) -> Vec<Filter> {
        match parse(q) {
            Ok(LogQl::Logs(filters)) => filters,
            other => panic!("{q}: {other:?}"),
        }
    }

    fn metric(q: &str) -> MetricQuery {
        match parse(q) {
            Ok(LogQl::Metric(m)) => m,
            other => panic!("{q}: {other:?}"),
        }
    }

    fn label(name: &str, value: &str) -> Filter {
        Filter::Label(name.into(), Text::Eq(value.into()))
    }

    fn not(f: Filter) -> Filter {
        Filter::Not(Box::new(f))
    }

    #[test]
    fn log_queries() {
        let contains = |s: &str| Filter::Line(Text::Contains(s.into()));
        assert_eq!(
            logs(r#"{app="a,b}c", stream != "x",} |= `up "s"` != "a" or "b" | json"#),
            [
                label("app", "a,b}c"),
                not(label("stream", "x")),
                contains(r#"up "s""#),
                not(Filter::Or(vec![contains("a"), contains("b")])),
            ]
        );
        assert_eq!(
            logs(
                r#"{severity=~"error|warn"} |~ "\\d+ms" !~ `x$` | logfmt | drop __error__, __error_details__"#
            ),
            [
                Filter::Label("severity".into(), Text::Regex("^(?s:error|warn)$".into())),
                Filter::Line(Text::Regex(r"\d+ms".into())),
                not(Filter::Line(Text::Regex("x$".into()))),
            ]
        );
        let number = |name: &str, op, v| Filter::Number(name.into(), op, v);
        assert_eq!(
            logs(
                r#"{} | json | status >= 500 and (host="a" or ms > 1.5), n == -1 or addr = ip("10.0.0.0/8")"#
            ),
            [Filter::Or(vec![
                Filter::And(vec![
                    number("status", CmpOp::Gte, Number::Int(500)),
                    Filter::Or(vec![
                        label("host", "a"),
                        number("ms", CmpOp::Gt, Number::Float(1.5)),
                    ]),
                    number("n", CmpOp::Eq, Number::Int(-1)),
                ]),
                Filter::Cidr("addr".into(), "10.0.0.0/8".into()),
            ])]
        );
        assert_eq!(
            logs("(status>=500 OR msg~\"{\")").len(),
            1,
            "native filters still work"
        );
    }

    #[test]
    fn metric_queries() {
        let q = metric(
            r#"topk(5, sum by (host) (rate({app="x"} |= "y" [1h30m] offset 1d))) / 2 > bool 1 + 1"#,
        );
        assert_eq!(q.ranges.len(), 1);
        let range = &q.ranges[0];
        assert_eq!(range.range_ns, 5_400_000_000_000);
        assert_eq!(range.offset_ns, 86_400_000_000_000);
        assert!(range.per_second && range.exact);
        assert_eq!(
            (range.by.as_slice(), range.filters.len()),
            (&["host".to_string()][..], 2)
        );
        let Expr::Binary {
            op: BinOp::Gt,
            as_bool: true,
            left,
            right,
        } = &q.expr
        else {
            panic!("{:?}", q.expr)
        };
        assert!(matches!(**left, Expr::Binary { op: BinOp::Div, .. }));
        assert!(matches!(**right, Expr::Binary { op: BinOp::Add, .. }));

        // Both positions of the grouping and of the range.
        assert_eq!(
            metric(r#"sum(count_over_time({a="b"}[1m] | json)) by (x)"#),
            metric(r#"sum by (x) (count_over_time({a="b"} | json [1m]))"#),
        );
        assert!(!metric(r#"max by (x) (count_over_time({a="b"}[1m]))"#).ranges[0].exact);
        assert_eq!(metric("1").expr, Expr::Number(1.0));
        let one = || Box::new(Expr::Vector(1.0));
        assert_eq!(
            metric("vector(1)+vector(1)").expr,
            Expr::Binary {
                op: BinOp::Add,
                as_bool: false,
                left: one(),
                right: one()
            }
        );
    }

    /// What an outer aggregation groups by must survive the inner ones that keep labels.
    #[test]
    fn grouping_reaches_the_range() {
        let range = r#"count_over_time({a="b"}[1m])"#;
        for (query, by) in [
            ("sum by (host) (topk(2, R))", "host"),
            ("count by (host) (bottomk by (app) (2, R))", "app host"),
            ("sum by (host) (sum without (severity) (R))", "host"),
            ("sum by (host) (R / 2)", "host"),
            ("sum by (host) (max by (host, app) (R))", "host app"),
            ("topk(2, sum by (host) (R))", "host"),
        ] {
            let q = metric(&query.replace('R', range));
            assert_eq!(q.ranges[0].by.join(" "), by, "{query}");
        }
    }

    #[test]
    fn size_is_limited() {
        let chain = |n: usize, term: &str| parse(&vec![term; n].join("*"));
        assert!(chain(65, "1").is_ok() && chain(16, r#"rate({a="b"}[1m])"#).is_ok());
        assert!(chain(66, "1").is_err() && chain(500_000, "1").is_err());
        assert!(chain(17, r#"rate({a="b"}[1m])"#).is_err());
        let labels = |n: usize| {
            (0..n)
                .map(|i| format!("l{i}"))
                .collect::<Vec<_>>()
                .join(",")
        };
        let sum = |n| parse(&format!(r#"sum by ({}) (rate({{a="b"}}[1m]))"#, labels(n)));
        assert!(sum(32).is_ok() && sum(33).is_err());
    }

    #[test]
    fn unsupported_queries_are_errors() {
        for q in [
            r#"{app="x""#,
            r#"{app="x" env="y"}"#,
            r#"{app>"x"}"#,
            r#"{app="x"} | line_format "y""#,
            r#"{app="x"} | json status="a.b""#,
            r#"{app="x"} | drop app"#,
            r#"{app="x"} | took > 10ms"#,
            r#"{app="x"} |> "<_> a""#,
            r#"{app=~"("}"#,
            r#"{app="x"} trailing"#,
            r#"bytes_rate({app="x"}[1m])"#,
            r#"sum_over_time({app="x"} | unwrap ms [1m])"#,
            r#"rate({app="x"})"#,
            r#"rate({app="x"}[0s])"#,
            r#"topk(0, rate({app="x"}[1m]))"#,
            r#"sum(rate({app="x"}[1m])) and vector(1)"#,
        ] {
            assert!(parse(q).is_err(), "{q}");
        }
        let deep = format!("{{}} | {}a=1{}", "(".repeat(100_000), ")".repeat(100_000));
        assert!(parse(&deep).is_err());
        assert!(parse(&format!("{}vector(1)", "(".repeat(100_000))).is_err());
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration_ns("1h30m"), Some(5_400_000_000_000));
        assert_eq!(parse_duration_ns("1.5ms"), Some(1_500_000));
        for bad in ["", "5", "m", "0s", "5x", "99999999y"] {
            assert_eq!(parse_duration_ns(bad), None, "{bad}");
        }
    }
}
