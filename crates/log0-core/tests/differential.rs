// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! Differential test: random filters over random, type-drifting rows must agree with a naive
//! evaluation of the original JSON, for every output stage and with pruning on and off.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::Path;

use log0_core::ql::CmpOp;
use log0_core::time::{format_rfc3339_ns, parse_rfc3339_ns};
use log0_core::{
    Database, GroupLabel, IngestConfig, LINE_FIELD, OutputStage, Predicate, QueryOptions,
    QueryOutput, QueryPlan, RowOrder, Series, SeriesSpec, ingest_ndjson_reader, parse_query,
    row_line,
};
use regex::Regex;
use serde_json::{Map, Value, json};

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }

    fn pick<T: Clone>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())].clone()
    }
}

const T0: i64 = 1_767_225_600_000_000_000;
const STREAMS: [&str; 4] = ["api", "web/1", "db", ""];
const SEVERITIES: [&str; 4] = ["info", "warn", "error", "unknown"];
const FIELDS: [&str; 12] = [
    "status",
    "latency",
    "mixed",
    "ok",
    "client_ip",
    "addr",
    "trace_id",
    "host",
    "msg",
    "uri",
    "rare",
    "missing",
];

/// Values each field can take in a segment. Later segments drift to other types.
fn value(rng: &mut Rng, field: &str, drift: usize) -> Value {
    match (field, drift) {
        ("status", 0 | 1) => json!(rng.pick(&[200, 404, 500, -1])),
        ("status", _) => rng.pick(&[json!(200), json!("404"), json!("-"), json!(true)]),
        ("latency", 0) => json!(rng.below(2000)),
        ("latency", _) => rng.pick(&[json!(1.5), json!(900.25), json!(3), json!(-0.5)]),
        ("mixed", 0) => rng.pick(&[json!(9_007_199_254_740_993_i64), json!(0.5), json!(7)]),
        ("mixed", _) => rng.pick(&[json!(i64::MAX), json!("7"), json!(7), json!(u64::MAX)]),
        ("ok", _) => json!(rng.below(2) == 0),
        ("client_ip", 0) => json!(format!("10.{}.0.{}", rng.below(3), rng.below(40))),
        ("client_ip", _) => rng.pick(&[
            json!("10.1.0.7"),
            json!("::1"),
            json!("2001:DB8::1"),
            json!("-"),
        ]),
        ("addr", _) => rng.pick(&[
            json!("192.168.1.1"),
            json!("2001:db8::1"),
            json!("2001:db8:1::ff"),
            json!("fe80::1"),
            json!("10.2.0.1"),
        ]),
        ("trace_id", 0) => json!(format!(
            "550e8400-e29b-41d4-a716-{:012x}",
            rng.below(1 << 20)
        )),
        ("trace_id", _) => json!(rng.pick(&["t1", "t2", ""])),
        ("host", _) => json!(format!("h{}", rng.below(5))),
        ("msg" | "uri", 2) => rng.pick(&[json!(42), json!("plain"), json!("")]),
        ("msg", _) => json!(format!(
            "{} {} after {}ms{}",
            rng.pick(&["timeout", "retry", "ok"]),
            rng.pick(&["db", "cache 7", "é"]),
            rng.below(300),
            rng.pick(&["", " end", "."])
        )),
        ("uri", _) => json!(format!(
            "/{}/{}",
            rng.pick(&["api", "v1", "x"]),
            rng.below(50)
        )),
        _ => json!(rng.below(4)),
    }
}

/// A literal for a predicate, usually one that occurs.
fn literal(rng: &mut Rng, rows: &[Value], field: &str) -> String {
    match rows[rng.below(rows.len())].get(field) {
        Some(v) if rng.below(10) > 0 => text(v),
        _ => rng.pick(&["7", "10.1.0.7", "x", "", "::1", "0.5"]).into(),
    }
}

fn leaf(rng: &mut Rng, rows: &[Value]) -> Predicate {
    let field: String = match rng.below(8) {
        0 => rng.pick(&["stream", "severity"]).into(),
        _ => rng.pick(&FIELDS).into(),
    };
    let op = rng.pick(&[CmpOp::Eq, CmpOp::Gt, CmpOp::Gte, CmpOp::Lt, CmpOp::Lte]);
    match rng.below(7) {
        0 => Predicate::TsCmp {
            op,
            ts_ns: T0 + rng.below(1000) as i64 * 1_000_000_000,
        },
        1 => {
            // `field=1` is a text comparison, so `Eq` is not a numeric operator here.
            let op = if op == CmpOp::Eq { CmpOp::Gt } else { op };
            match rng.pick(&[200.0, 404.0, 1.5, 7.0, -1.0, 900.0, 9.007e15]) {
                v if v == f64::floor(v) => Predicate::NumCmp {
                    field,
                    op,
                    value: v as i64,
                },
                value => Predicate::FloatCmp { field, op, value },
            }
        }
        2 => Predicate::Cidr {
            field,
            cidr: rng
                .pick(&[
                    "10.0.0.0/8",
                    "10.1.0.0/16",
                    "10.1.0.7/32",
                    "10.1.0.7",
                    "0.0.0.0/0",
                    "2001:db8::/32",
                    "2001:db8::/47",
                    "2001:db8::1",
                    "fe80::/10",
                    "::/0",
                ])
                .into(),
        },
        3 => {
            let lit: Vec<char> = literal(rng, rows, &field).chars().collect();
            let from = rng.below(lit.len() + 1);
            let to = from + rng.below(lit.len() - from + 1);
            Predicate::Contains {
                field,
                substring: lit[from..to].iter().collect(),
            }
        }
        4 => Predicate::Regex {
            field,
            pattern: rng
                .pick(&[
                    "^/api/",
                    r"\d+$",
                    "^$",
                    "1",
                    "^10\\.",
                    "(time|re).*ms$",
                    "é",
                    "true|7",
                ])
                .into(),
        },
        _ => Predicate::Eq {
            value: literal(rng, rows, &field),
            field,
        },
    }
}

fn tree(rng: &mut Rng, rows: &[Value], depth: usize) -> Predicate {
    if depth == 0 || rng.below(3) == 0 {
        return leaf(rng, rows);
    }
    let kids = |rng: &mut Rng| {
        (0..2 + rng.below(2))
            .map(|_| tree(rng, rows, depth - 1))
            .collect()
    };
    match rng.below(3) {
        0 => Predicate::And(kids(rng)),
        1 => Predicate::Or(kids(rng)),
        _ => Predicate::Not(Box::new(tree(rng, rows, depth - 1))),
    }
}

/// Renders a predicate in the query language, so that the parser is tested too.
fn render(p: &Predicate) -> String {
    let q = |s: &str| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""));
    let sym = |op: &CmpOp| match op {
        CmpOp::Eq => "=",
        CmpOp::Gt => ">",
        CmpOp::Gte => ">=",
        CmpOp::Lt => "<",
        CmpOp::Lte => "<=",
    };
    let join = |kids: &[Predicate], sep: &str| {
        let kids: Vec<String> = kids.iter().map(render).collect();
        format!("({})", kids.join(sep))
    };
    match p {
        Predicate::Eq { field, value } => format!("{field}={}", q(value)),
        Predicate::NumCmp { field, op, value } => format!("{field}{}{value}", sym(op)),
        Predicate::FloatCmp { field, op, value } => format!("{field}{}{value}", sym(op)),
        Predicate::TsCmp { op, ts_ns } => format!("ts{}{}", sym(op), format_rfc3339_ns(*ts_ns)),
        Predicate::Cidr { field, cidr } => format!("{field} in {cidr}"),
        Predicate::Contains { field, substring } => format!("{field}~{}", q(substring)),
        Predicate::Regex { field, pattern } => format!("{field}=~{}", q(pattern)),
        Predicate::Not(inner) => format!("NOT {}", render(inner)),
        Predicate::And(all) => join(all, " "),
        Predicate::Or(any) => join(any, " OR "),
        Predicate::Exists { .. } => unreachable!("not in the query language"),
    }
}

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) if n.is_f64() => n.as_f64().unwrap().to_string(),
        other => other.to_string(),
    }
}

fn regex(pattern: &str) -> Regex {
    thread_local!(static CACHE: RefCell<HashMap<String, Regex>> = RefCell::default());
    CACHE.with_borrow_mut(|c| {
        c.entry(pattern.into())
            .or_insert_with(|| Regex::new(pattern).unwrap())
            .clone()
    })
}

fn naive(p: &Predicate, row: &Value) -> bool {
    let line = Value::String(row_line(row));
    let field = |f: &str| match f {
        LINE_FIELD => Some(&line),
        _ => row.get(f),
    };
    let cmp = |op: &CmpOp, o: Option<std::cmp::Ordering>| {
        use std::cmp::Ordering::*;
        o.is_some_and(|o| match op {
            CmpOp::Eq => o == Equal,
            CmpOp::Gt => o == Greater,
            CmpOp::Gte => o != Less,
            CmpOp::Lt => o == Less,
            CmpOp::Lte => o != Greater,
        })
    };
    let num = |f: &str, op: &CmpOp, int: Option<i64>, float: f64| {
        let Some(s) = field(f).filter(|v| !v.is_boolean()).map(text) else {
            return false;
        };
        match (s.parse::<i64>(), int) {
            (Ok(v), Some(i)) => cmp(op, Some(v.cmp(&i))),
            _ => s
                .parse::<f64>()
                .is_ok_and(|v| cmp(op, v.partial_cmp(&float))),
        }
    };
    match p {
        Predicate::Eq { field: f, value } => field(f).is_some_and(|v| text(v) == *value),
        Predicate::NumCmp { field, op, value } => num(field, op, Some(*value), *value as f64),
        Predicate::FloatCmp { field, op, value } => num(field, op, None, *value),
        Predicate::TsCmp { op, ts_ns } => {
            let ts = parse_rfc3339_ns(row["ts"].as_str().unwrap()).unwrap();
            cmp(op, Some(ts.cmp(ts_ns)))
        }
        Predicate::Cidr { field: f, cidr } => {
            let bits = |ip: IpAddr| -> String {
                let octets = match ip {
                    IpAddr::V4(ip) => ip.octets().to_vec(),
                    IpAddr::V6(ip) => ip.octets().to_vec(),
                };
                octets.iter().map(|o| format!("{o:08b}")).collect()
            };
            let (net, len) = cidr.split_once('/').unwrap_or((cidr, "128"));
            let net = bits(net.parse().unwrap());
            let prefix = &net[..net.len().min(len.parse().unwrap())];
            field(f)
                .and_then(|v| text(v).parse().ok())
                .map(bits)
                .is_some_and(|ip| ip.len() == net.len() && ip.starts_with(prefix))
        }
        Predicate::Contains {
            field: f,
            substring,
        } => field(f).is_some_and(|v| text(v).contains(substring.as_str())),
        Predicate::Regex { field: f, pattern } => {
            field(f).is_some_and(|v| regex(pattern).is_match(&text(v)))
        }
        Predicate::Not(inner) => !naive(inner, row),
        Predicate::And(all) => all.iter().all(|p| naive(p, row)),
        Predicate::Or(any) => any.iter().any(|p| naive(p, row)),
        Predicate::Exists { field: f } => field(f).is_some(),
    }
}

/// Rows with values as text, because a drifted column returns numbers as strings.
fn canonical<'a>(rows: impl IntoIterator<Item = &'a Value>) -> Vec<BTreeMap<String, String>> {
    let mut out: Vec<BTreeMap<String, String>> = rows
        .into_iter()
        .map(|r| {
            let obj = r.as_object().unwrap();
            obj.iter().map(|(k, v)| (k.clone(), text(v))).collect()
        })
        .collect();
    out.sort();
    out
}

#[test]
fn random_filters_match_a_naive_scan_1() {
    check(0x2545_F491_4F6C_DD1D);
}

#[test]
fn random_filters_match_a_naive_scan_2() {
    check(0x9E37_79B9_7F4A_7C15);
}

#[test]
fn random_filters_match_a_naive_scan_3() {
    check(0xD1B5_4A32_D192_ED03);
}

/// Ingests random rows into `dir` and returns them.
fn random_db(rng: &mut Rng, dir: &Path) -> Vec<Value> {
    let _ = std::fs::remove_dir_all(dir);
    let mut rows: Vec<Value> = Vec::new();
    for segment in 0..6 {
        let mut data = String::new();
        for i in 0..150 {
            let mut obj = Map::new();
            // Unique, so that the order of time-sorted rows is defined.
            let ts = T0 + rng.below(1000) as i64 * 1_000_000_000 + (segment * 1000 + i) as i64;
            obj.insert("ts".into(), format_rfc3339_ns(ts).into());
            obj.insert("stream".into(), rng.pick(&STREAMS).into());
            obj.insert("severity".into(), rng.pick(&SEVERITIES).into());
            for f in &FIELDS[..11] {
                // Some fields are often missing, and `rare` is absent from most segments.
                if rng.below(6) > 0 && (*f != "rare" || segment == 3) {
                    obj.insert((*f).into(), value(rng, f, segment % 3));
                }
            }
            let row = Value::Object(obj);
            data.push_str(&format!("{row}\n"));
            rows.push(row);
        }
        let cfg = IngestConfig {
            block_rows: 40,
            // Half of the segments overflow into `extra_kv`.
            max_columns: if segment % 2 == 0 { 256 } else { 6 },
            ..IngestConfig::default()
        };
        ingest_ndjson_reader(&mut data.as_bytes(), dir, &cfg).unwrap();
    }
    rows
}

fn check(seed: u64) {
    let mut rng = Rng(seed);
    let dir = std::env::temp_dir().join(format!("log0-diff-{seed}-{}", std::process::id()));
    let rows = random_db(&mut rng, &dir);
    let db = Database::open(&dir).unwrap();
    let no_pruning = QueryOptions {
        enable_zone_maps: false,
        enable_bloom_filters: false,
        enable_template_pruning: false,
        ..QueryOptions::default()
    };

    let mut non_trivial = 0;
    for round in 0..2000 {
        let depth = round % 4;
        let pred = tree(&mut rng, &rows, depth);
        let filter = render(&pred);
        let expected: Vec<&Value> = rows.iter().filter(|r| naive(&pred, r)).collect();
        non_trivial += usize::from(!expected.is_empty() && expected.len() < rows.len());

        for opts in [QueryOptions::default(), no_pruning] {
            let run = |q: &str| {
                db.execute_query(q, opts)
                    .unwrap_or_else(|e| panic!("{q}: {e}"))
                    .0
            };
            let QueryOutput::Count { count } = run(&format!("{filter} | count")) else {
                panic!()
            };
            assert_eq!(count as usize, expected.len(), "{filter}");
        }
        if round % 5 != 0 {
            continue;
        }

        let run = |q: &str| db.execute_query(q, QueryOptions::default()).unwrap().0;
        let QueryOutput::Rows { rows: got } = run(&format!("{filter} | limit 10000")) else {
            panic!()
        };
        assert_eq!(
            canonical(&got),
            canonical(expected.iter().copied()),
            "{filter}"
        );

        let field = rng.pick(&FIELDS);
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        for v in expected.iter().filter_map(|r| r.get(field)) {
            *counts.entry(text(v)).or_default() += 1;
        }
        let mut top: Vec<(String, u64)> = counts.into_iter().collect();
        top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        top.truncate(5);
        let QueryOutput::TopK { entries } = run(&format!("{filter} | topk 5 {field}")) else {
            panic!()
        };
        assert_eq!(entries, top, "{filter} | topk 5 {field}");

        let QueryOutput::Histogram { total, buckets } = run(&format!("{filter} | histogram 1m"))
        else {
            panic!()
        };
        assert_eq!(total as usize, expected.len(), "{filter} | histogram");
        assert_eq!(buckets.iter().map(|b| b.1).sum::<u64>(), total);

        let limit = 1 + rng.below(60);
        let mut times: Vec<&str> = expected.iter().map(|r| r["ts"].as_str().unwrap()).collect();
        times.sort_unstable();
        for row_order in [RowOrder::OldestFirst, RowOrder::NewestFirst] {
            if row_order == RowOrder::NewestFirst {
                times.reverse();
            }
            let plan = QueryPlan {
                filters: parse_query(&filter).unwrap().filters,
                stage: OutputStage::Rows { limit },
            };
            let opts = QueryOptions {
                row_order,
                ..QueryOptions::default()
            };
            let QueryOutput::Rows { rows: got } = db.execute_plan(&plan, opts).unwrap().0 else {
                panic!()
            };
            let got: Vec<&str> = got.iter().map(|r| r["ts"].as_str().unwrap()).collect();
            assert_eq!(
                got,
                times[..limit.min(times.len())],
                "{filter} {row_order:?}"
            );
        }
    }
    assert!(non_trivial > 800, "only {non_trivial} selective filters");
    let _ = std::fs::remove_dir_all(&dir);
}

/// What only the Loki API uses: `Exists`, the line of a row, and counts in sliding windows.
#[test]
fn series_match_a_naive_count() {
    let mut rng = Rng(0xA076_1D64_78BD_642F);
    let dir = std::env::temp_dir().join(format!("log0-diff-series-{}", std::process::id()));
    let rows = random_db(&mut rng, &dir);
    let db = Database::open(&dir).unwrap();
    let ts_of = |row: &Value| parse_rfc3339_ns(row["ts"].as_str().unwrap()).unwrap();
    let mut counted = 0;
    for round in 0..1500 {
        let depth = round % 3;
        let mut pred = tree(&mut rng, &rows, depth);
        if rng.below(2) == 0 {
            let field = rng.pick(&["rare", "msg", "uri", "stream", "missing", LINE_FIELD]);
            let exists = Predicate::Exists {
                field: field.into(),
            };
            pred = Predicate::Or(vec![pred, Predicate::Not(Box::new(exists))]);
        }
        if rng.below(2) == 0 {
            let field = LINE_FIELD.to_string();
            let on_line = match rng.below(3) {
                0 => Predicate::Contains {
                    field,
                    substring: rng
                        .pick(&["timeout", "status\":404", "é", " end", "4"])
                        .into(),
                },
                1 => Predicate::Regex {
                    field,
                    pattern: rng
                        .pick(&["^retry", r"after \d+ms\.$", r"^\{.*api", "^$"])
                        .into(),
                },
                _ => Predicate::Eq {
                    field,
                    value: rng.pick(&["plain", "42", ""]).into(),
                },
            };
            pred = Predicate::And(vec![pred, on_line]);
        }
        let second = 1_000_000_000;
        let fields = |rng: &mut Rng, n: usize| -> Vec<String> {
            let all = ["stream", "severity", "host", "status", "msg", "rare", "ok"];
            (0..n).map(|_| rng.pick(&all).to_string()).collect()
        };
        let by: Vec<GroupLabel> = (0..rng.below(3))
            .map(|i| {
                let n = 1 + rng.below(2);
                GroupLabel {
                    name: format!("l{i}"),
                    fields: fields(&mut rng, n),
                }
            })
            .collect();
        let spec = SeriesSpec {
            start_ns: T0 + rng.below(800) as i64 * second - 100 * second,
            step_ns: rng.pick(&[1, 7, 60, 333]) * second,
            points: 1 + rng.below(20),
            range_ns: rng.pick(&[1, 10, 60, 500]) * second,
            by: by.clone(),
        };

        let mut expected: BTreeMap<Vec<String>, BTreeMap<usize, u64>> = BTreeMap::new();
        for row in rows.iter().filter(|r| naive(&pred, r)) {
            let label = |l: &GroupLabel| {
                l.fields
                    .iter()
                    .find_map(|f| row.get(f))
                    .map_or(String::new(), text)
            };
            let labels: Vec<String> = by.iter().map(label).collect();
            for i in 0..spec.points {
                let t = spec.start_ns + i as i64 * spec.step_ns;
                if t - spec.range_ns < ts_of(row) && ts_of(row) <= t {
                    *expected
                        .entry(labels.clone())
                        .or_default()
                        .entry(i)
                        .or_default() += 1;
                }
            }
        }
        let expected: Vec<Series> = expected
            .into_iter()
            .map(|(labels, points)| Series {
                labels,
                points: points.into_iter().collect(),
            })
            .collect();
        counted += usize::from(expected.len() > 1);
        let plan = QueryPlan {
            filters: vec![pred],
            stage: OutputStage::Series(spec),
        };
        let QueryOutput::Series { series } =
            db.execute_plan(&plan, QueryOptions::default()).unwrap().0
        else {
            panic!()
        };
        assert_eq!(series, expected, "{plan:?}");
    }
    assert!(counted > 300, "only {counted} queries with several series");
    let _ = std::fs::remove_dir_all(&dir);
}
