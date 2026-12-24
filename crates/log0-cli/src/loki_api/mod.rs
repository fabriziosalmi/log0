// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! Loki query API, for the Loki data source of Grafana and for `logcli`.
//!
//! Every field of a row can be used as a label. The labels of a stream are `stream`, `severity`,
//! and `detected_level`, which is the same as `severity`. Other fields are structured metadata.

mod eval;
mod logql;
mod resolve;

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::{Form, Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{MethodRouter, get, post};
use axum::{Json, Router};
use log0_core::time::{epoch_f64_to_ns, epoch_to_ns, parse_rfc3339_ns};
use log0_core::{
    CmpOp, Database, LINE_FIELDS, OutputStage, Predicate, QueryOptions, QueryOutput, QueryPlan,
    QueryStats, RowOrder, SegmentError, Series, SeriesSpec, row_line,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::server::{
    AppState, HttpError, PeerCall, QueryHttpResponse, is_local_only, now_ns, run_federated,
};
use eval::{Evaluated, Labels, Line, eval};
use logql::{Filter, LogQl, MetricQuery, RangeCount, parse, parse_duration_ns};
use resolve::{Fields, label_name};

const STREAM_LABELS: [&str; 3] = ["stream", "severity", "detected_level"];
/// Same as the default of Loki.
const MAX_LINES: usize = 5_000;
const MAX_POINTS: i64 = 11_000;
const MAX_SERIES: usize = 5_000;
const MAX_LABEL_VALUES: usize = 10_000;
const HOUR_NS: i64 = 3_600_000_000_000;

pub fn routes() -> Router<Arc<AppState>> {
    fn both<H, T>(handler: H) -> MethodRouter<Arc<AppState>>
    where
        H: axum::handler::Handler<T, Arc<AppState>>,
        T: 'static,
    {
        get(handler.clone()).post(handler)
    }
    Router::new()
        .route("/loki/api/v1/query_range", both(query_range_handler))
        .route("/loki/api/v1/query", both(query_handler))
        .route("/loki/api/v1/labels", both(labels_handler))
        .route("/loki/api/v1/label", both(labels_handler))
        .route(
            "/loki/api/v1/label/{name}/values",
            both(label_values_handler),
        )
        .route("/loki/api/v1/series", both(series_handler))
        .route("/loki/api/v1/index/stats", both(stats_handler))
        .route(NODE_PATH, post(node_handler))
}

fn bad(e: impl ToString) -> HttpError {
    (StatusCode::BAD_REQUEST, e.to_string())
}

// ---------------------------------------------------------------------------
// Queries, on this node and its peers
// ---------------------------------------------------------------------------

/// Path at which peers answer a `NodeQuery`.
const NODE_PATH: &str = "/internal/loki";

/// What one node contributes to a query. Peers resolve labels by themselves, as each node knows
/// only the fields it stores.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct NodeQuery {
    filters: Vec<Filter>,
    time: Vec<Predicate>,
    what: What,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum What {
    Rows {
        limit: usize,
        newest_first: bool,
    },
    Series {
        start_ns: i64,
        step_ns: i64,
        points: usize,
        range_ns: i64,
        by: Vec<String>,
    },
    LabelNames,
    Stats,
}

impl NodeQuery {
    fn run(&self, db: &Database) -> Result<(QueryOutput, QueryStats), SegmentError> {
        let fields = Fields::of(db);
        let mut opts = QueryOptions::default();
        let mut filters = self.time.clone();
        filters.extend(self.filters.iter().filter_map(|f| fields.predicate(f)));
        let stage = match &self.what {
            What::Stats => {
                let estimate = db.estimate(&filters)?;
                let entries = [
                    ("bytes", estimate.bytes),
                    ("chunks", estimate.blocks),
                    ("entries", estimate.rows),
                ];
                let entries = entries.map(|(name, n)| (name.to_string(), n)).to_vec();
                return Ok((QueryOutput::TopK { entries }, QueryStats::default()));
            }
            What::LabelNames => {
                let entries = fields.label_names(db, &self.time);
                let entries = entries.into_iter().map(|name| (name, 1)).collect();
                return Ok((QueryOutput::TopK { entries }, QueryStats::default()));
            }
            What::Rows {
                limit,
                newest_first,
            } => {
                opts.row_order = if *newest_first {
                    RowOrder::NewestFirst
                } else {
                    RowOrder::OldestFirst
                };
                OutputStage::Rows { limit: *limit }
            }
            What::Series {
                start_ns,
                step_ns,
                points,
                range_ns,
                by,
            } => OutputStage::Series(SeriesSpec {
                start_ns: *start_ns,
                step_ns: *step_ns,
                points: *points,
                range_ns: *range_ns,
                by: by.iter().map(|name| fields.group_label(name)).collect(),
            }),
        };
        db.execute_plan(&QueryPlan { filters, stage }, opts)
    }
}

async fn node_handler(
    State(state): State<Arc<AppState>>,
    Json(query): Json<NodeQuery>,
) -> Result<Json<QueryHttpResponse>, HttpError> {
    let merge = |local, _| Ok(local);
    run_federated(state, None, move |db| query.run(db), merge)
        .await
        .map(Json)
}

/// Runs queries and collects the peers that failed, which are reported as warnings.
struct Runner {
    state: Arc<AppState>,
    local_only: bool,
    warnings: Vec<String>,
}

impl Runner {
    fn new(state: Arc<AppState>, headers: &HeaderMap) -> Self {
        Self {
            state,
            local_only: is_local_only(headers),
            warnings: Vec::new(),
        }
    }

    async fn run(&mut self, query: NodeQuery) -> Result<QueryOutput, HttpError> {
        let call = (!self.local_only).then(|| PeerCall {
            path: NODE_PATH,
            content_type: "application/json",
            body: json!(query).to_string(),
        });
        let what = query.what.clone();
        let result = run_federated(
            self.state.clone(),
            call,
            move |db| query.run(db),
            move |local, remotes| merge(&what, local, remotes),
        )
        .await?;
        for failure in result.failed_peers {
            let warning = format!("peer {} failed: {}", failure.peer, failure.error);
            if !self.warnings.contains(&warning) {
                self.warnings.push(warning);
            }
        }
        Ok(result.output)
    }

    async fn series(&mut self, query: NodeQuery) -> Result<Vec<Series>, HttpError> {
        match self.run(query).await? {
            QueryOutput::Series { series } => Ok(series),
            _ => Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "unexpected result".into(),
            )),
        }
    }

    fn success(self, data: Value) -> Json<Value> {
        let mut response = json!({ "status": "success", "data": data });
        if !self.warnings.is_empty() {
            response["warnings"] = json!(self.warnings);
        }
        Json(response)
    }
}

/// Combines the results of several nodes.
fn merge(
    what: &What,
    local: QueryOutput,
    remotes: Vec<QueryOutput>,
) -> Result<QueryOutput, String> {
    let all = std::iter::once(local).chain(remotes);
    let mismatched = || "mismatched peer output".to_string();
    Ok(match what {
        What::Rows {
            limit,
            newest_first,
        } => {
            let mut merged = Vec::new();
            for output in all {
                match output {
                    QueryOutput::Rows { rows } => merged.extend(rows),
                    _ => return Err(mismatched()),
                }
            }
            // Timestamps have a fixed width, so they sort as text.
            let ts = |row: &Value| row["ts"].as_str().unwrap_or_default().to_string();
            merged.sort_by_cached_key(ts);
            if *newest_first {
                merged.reverse();
            }
            merged.truncate(*limit);
            QueryOutput::Rows { rows: merged }
        }
        What::Series { .. } => {
            let mut merged: BTreeMap<Vec<String>, BTreeMap<usize, u64>> = BTreeMap::new();
            for output in all {
                let QueryOutput::Series { series } = output else {
                    return Err(mismatched());
                };
                for one in series {
                    let points = merged.entry(one.labels).or_default();
                    for (i, n) in one.points {
                        *points.entry(i).or_default() += n;
                    }
                }
            }
            let series = merged.into_iter().map(|(labels, points)| Series {
                labels,
                points: points.into_iter().collect(),
            });
            QueryOutput::Series {
                series: series.collect(),
            }
        }
        What::LabelNames | What::Stats => {
            let mut merged: BTreeMap<String, u64> = BTreeMap::new();
            for output in all {
                let QueryOutput::TopK { entries } = output else {
                    return Err(mismatched());
                };
                for (name, n) in entries {
                    *merged.entry(name).or_default() += n;
                }
            }
            QueryOutput::TopK {
                entries: merged.into_iter().collect(),
            }
        }
    })
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// Parameters from the query string of a GET or the form of a POST.
struct Params(Vec<(String, String)>);

impl Params {
    fn get(&self, name: &str) -> Option<&str> {
        let found = self.0.iter().find(|(k, v)| k == name && !v.is_empty());
        found.map(|(_, v)| v.as_str())
    }

    fn query(&self) -> Result<LogQl, HttpError> {
        let query = self
            .get("query")
            .ok_or_else(|| bad("missing parameter: query"))?;
        parse(query).map_err(bad)
    }

    /// Unix epoch, whole or fractional, or RFC 3339.
    fn time(&self, name: &str) -> Result<Option<i64>, HttpError> {
        let parse = |s: &str| {
            s.parse::<i64>()
                .ok()
                .map(epoch_to_ns)
                .or_else(|| s.parse::<f64>().ok().and_then(epoch_f64_to_ns))
                .or_else(|| parse_rfc3339_ns(s))
                .ok_or_else(|| bad(format!("invalid {name}: {s}")))
        };
        self.get(name).map(parse).transpose()
    }

    /// Conditions for `start <= ts < end`.
    fn time_filter(&self) -> Result<Vec<Predicate>, HttpError> {
        let mut filter = Vec::new();
        for (name, op) in [("start", CmpOp::Gte), ("end", CmpOp::Lt)] {
            if let Some(ts_ns) = self.time(name)? {
                filter.push(Predicate::TsCmp { op, ts_ns });
            }
        }
        Ok(filter)
    }

    /// A duration, or a number of seconds.
    fn step_ns(&self) -> Result<Option<i64>, HttpError> {
        let parse = |s: &str| {
            let secs = s.parse::<f64>().ok().map(|secs| secs * 1e9);
            secs.filter(|&ns| ns >= 1.0 && ns < i64::MAX as f64)
                .map(|ns| ns as i64)
                .or_else(|| parse_duration_ns(s))
                .ok_or_else(|| bad(format!("invalid step: {s}")))
        };
        self.get("step").map(parse).transpose()
    }
}

type ParamsForm = Form<Vec<(String, String)>>;

async fn query_range_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(params): ParamsForm,
) -> Result<Json<Value>, HttpError> {
    let params = Params(params);
    let mut runner = Runner::new(state, &headers);
    let filters = match params.query()? {
        LogQl::Logs(filters) => filters,
        LogQl::Metric(query) => {
            let end = params.time("end")?.unwrap_or_else(now_ns);
            let start = params
                .time("start")?
                .unwrap_or_else(|| end.saturating_sub(HOUR_NS));
            let span = end
                .checked_sub(start)
                .filter(|&span| span >= 0)
                .ok_or_else(|| bad("end is before start"))?;
            let default_step = (span / 250).max(1_000_000_000);
            let step_ns = params.step_ns()?.unwrap_or(default_step);
            if span / step_ns >= MAX_POINTS {
                return Err(bad(format!(
                    "over {MAX_POINTS} points per series: use a larger step or a shorter time range"
                )));
            }
            let points = span / step_ns + 1;
            let at = |i: usize| start + i as i64 * step_ns;
            let result = metric(&mut runner, query, start, step_ns, points as usize).await?;
            return Ok(runner.success(matrix(result, points as usize, at)));
        }
    };
    let limit = match params.get("limit") {
        Some(s) => s.parse().map_err(|_| bad(format!("invalid limit: {s}")))?,
        None => 100,
    };
    if limit > MAX_LINES {
        return Err(bad(format!("limit is over the maximum of {MAX_LINES}")));
    }
    let direction = params.get("direction").unwrap_or("backward");
    let newest_first = !direction.eq_ignore_ascii_case("forward");
    let query = NodeQuery {
        filters,
        time: params.time_filter()?,
        what: What::Rows {
            limit,
            newest_first,
        },
    };
    let output = runner.run(query).await?;
    let QueryOutput::Rows { rows } = output else {
        return Ok(runner.success(Value::Null));
    };
    let categorize = headers
        .get("x-loki-response-encoding-flags")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|f| f.trim() == CATEGORIZE_LABELS));
    Ok(runner.success(streams(rows, categorize)))
}

async fn query_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(params): ParamsForm,
) -> Result<Json<Value>, HttpError> {
    let params = Params(params);
    let LogQl::Metric(query) = params.query()? else {
        return Err(bad(
            "log queries are not supported as an instant query type, use query_range",
        ));
    };
    let time = params.time("time")?.unwrap_or_else(now_ns);
    let mut runner = Runner::new(state, &headers);
    let result = metric(&mut runner, query, time, 1, 1).await?;
    let sample = |v: f64| json!([seconds(time), sample_value(v)]);
    let data = match result {
        Evaluated::Scalar(n) => json!({ "resultType": "scalar", "result": sample(n) }),
        Evaluated::Vector(lines) => {
            let lines = lines.into_iter().filter_map(|l| {
                let value = l.values[0]?;
                Some(json!({ "metric": l.labels, "value": sample(value) }))
            });
            json!({ "resultType": "vector", "result": lines.collect::<Vec<_>>() })
        }
    };
    Ok(runner.success(data))
}

async fn labels_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(params): ParamsForm,
) -> Result<Json<Value>, HttpError> {
    let mut runner = Runner::new(state, &headers);
    let query = NodeQuery {
        filters: Vec::new(),
        time: Params(params).time_filter()?,
        what: What::LabelNames,
    };
    let names: Vec<String> = match runner.run(query).await? {
        QueryOutput::TopK { entries } => entries.into_iter().map(|(name, _)| name).collect(),
        _ => Vec::new(),
    };
    Ok(runner.success(json!(names)))
}

/// Counts the rows of all time, or of what `time` selects, by group.
fn count_groups(filters: Vec<Filter>, time: Vec<Predicate>, by: Vec<String>) -> NodeQuery {
    NodeQuery {
        filters,
        time,
        what: What::Series {
            start_ns: i64::MAX,
            step_ns: 1,
            points: 1,
            range_ns: i64::MAX,
            by,
        },
    }
}

fn log_selector(query: &str) -> Result<Vec<Filter>, HttpError> {
    match parse(query).map_err(bad)? {
        LogQl::Logs(filters) => Ok(filters),
        LogQl::Metric(_) => Err(bad("expected a stream selector, found a metric query")),
    }
}

async fn label_values_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
    Form(params): ParamsForm,
) -> Result<Json<Value>, HttpError> {
    let params = Params(params);
    let mut filters = match params.get("query") {
        Some(query) => log_selector(query)?,
        None => Vec::new(),
    };
    let is_missing = Filter::Label(name.clone(), logql::Text::Eq(String::new()));
    filters.push(Filter::Not(Box::new(is_missing)));
    let mut runner = Runner::new(state, &headers);
    let query = count_groups(filters, params.time_filter()?, vec![name]);
    let mut values: Vec<(u64, String)> = runner
        .series(query)
        .await?
        .into_iter()
        .filter_map(|mut s| Some((s.points.first()?.1, s.labels.pop()?)))
        .collect();
    // Keeps the most frequent ones.
    values.sort_unstable_by(|a, b| b.cmp(a));
    values.truncate(MAX_LABEL_VALUES);
    let mut values: Vec<String> = values.into_iter().map(|(_, value)| value).collect();
    values.sort_unstable();
    Ok(runner.success(json!(values)))
}

async fn series_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(params): ParamsForm,
) -> Result<Json<Value>, HttpError> {
    let params = Params(params);
    let mut selectors = Vec::new();
    for (name, value) in &params.0 {
        if matches!(name.as_str(), "match" | "match[]") {
            selectors.push(Filter::And(log_selector(value)?));
        }
    }
    let filters = match selectors.len() {
        0 => Vec::new(),
        _ => vec![Filter::Or(selectors)],
    };
    let mut runner = Runner::new(state, &headers);
    let by = STREAM_LABELS.map(str::to_string).to_vec();
    let query = count_groups(filters, params.time_filter()?, by.clone());
    let series = runner.series(query).await?;
    let labels: Vec<Labels> = series.into_iter().map(|s| named(&by, s.labels)).collect();
    Ok(runner.success(json!(labels)))
}

/// The size of a query, which Grafana shows before running it.
async fn stats_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(params): ParamsForm,
) -> Result<Json<Value>, HttpError> {
    let params = Params(params);
    let query = NodeQuery {
        filters: log_selector(params.get("query").unwrap_or("{}"))?,
        time: params.time_filter()?,
        what: What::Stats,
    };
    let mut stats = json!({});
    if let QueryOutput::TopK { entries } = Runner::new(state, &headers).run(query).await? {
        for (name, n) in entries {
            stats[name] = json!(n);
        }
    }
    Ok(Json(stats))
}

// ---------------------------------------------------------------------------
// Metric queries
// ---------------------------------------------------------------------------

/// Pairs names with values. An empty value is the same as no label.
fn named(names: &[String], values: Vec<String>) -> Labels {
    let pairs = names.iter().cloned().zip(values);
    pairs.filter(|(_, value)| !value.is_empty()).collect()
}

async fn metric(
    runner: &mut Runner,
    query: MetricQuery,
    start_ns: i64,
    step_ns: i64,
    points: usize,
) -> Result<Evaluated, HttpError> {
    let mut ranges = Vec::new();
    for range in query.ranges {
        ranges.push(count_range(runner, range, start_ns, step_ns, points).await?);
    }
    let result = eval(&query.expr, &ranges, points).map_err(bad)?;
    match &result {
        Evaluated::Vector(lines) if lines.len() > MAX_SERIES => Err(bad(format!(
            "the result has {} series, over the maximum of {MAX_SERIES}: aggregate by fewer labels",
            lines.len()
        ))),
        _ => Ok(result),
    }
}

async fn count_range(
    runner: &mut Runner,
    range: RangeCount,
    start_ns: i64,
    step_ns: i64,
    points: usize,
) -> Result<Vec<Line>, HttpError> {
    let mut by = range.by;
    if !range.exact {
        for label in STREAM_LABELS {
            if !by.iter().any(|l| l == label) {
                by.push(label.to_string());
            }
        }
    }
    let start_ns = start_ns.saturating_sub(range.offset_ns);
    let last_ns = start_ns.saturating_add(step_ns.saturating_mul(points as i64 - 1));
    let bound = |op, ts_ns| Predicate::TsCmp { op, ts_ns };
    let query = NodeQuery {
        filters: range.filters,
        time: vec![
            bound(CmpOp::Gt, start_ns.saturating_sub(range.range_ns)),
            bound(CmpOp::Lte, last_ns),
        ],
        what: What::Series {
            start_ns,
            step_ns,
            points,
            range_ns: range.range_ns,
            by: by.clone(),
        },
    };
    let divisor = if range.per_second {
        range.range_ns as f64 / 1e9
    } else {
        1.0
    };
    let series = runner.series(query).await?;
    let lines = series.into_iter().map(|s| {
        let mut values = vec![None; points];
        for (i, n) in s.points {
            if let Some(value) = values.get_mut(i) {
                *value = Some(n as f64 / divisor);
            }
        }
        Line {
            labels: named(&by, s.labels),
            values,
        }
    });
    Ok(lines.collect())
}

/// Prometheus timestamps are seconds with millisecond precision.
fn seconds(ts_ns: i64) -> f64 {
    ts_ns.div_euclid(1_000_000) as f64 / 1e3
}

fn sample_value(v: f64) -> String {
    if v.is_infinite() {
        return if v > 0.0 { "+Inf" } else { "-Inf" }.to_string();
    }
    v.to_string()
}

fn matrix(result: Evaluated, points: usize, at: impl Fn(usize) -> i64) -> Value {
    let lines = match result {
        Evaluated::Vector(lines) => lines,
        Evaluated::Scalar(n) => vec![Line {
            labels: Labels::new(),
            values: vec![Some(n); points],
        }],
    };
    let result: Vec<Value> = lines
        .into_iter()
        .filter_map(|line| {
            let samples = line.values.into_iter().enumerate();
            let values: Vec<Value> = samples
                .filter_map(|(i, v)| Some(json!([seconds(at(i)), sample_value(v?)])))
                .collect();
            (!values.is_empty()).then(|| json!({ "metric": line.labels, "values": values }))
        })
        .collect();
    json!({ "resultType": "matrix", "result": result })
}

// ---------------------------------------------------------------------------
// Log lines
// ---------------------------------------------------------------------------

/// Asks for structured metadata separately from the labels of the stream.
const CATEGORIZE_LABELS: &str = "categorize-labels";

struct LogLine {
    ts_ns: i64,
    line: String,
    labels: Labels,
    metadata: Labels,
}

fn log_line(row: Value) -> LogLine {
    let line = row_line(&row);
    let mut fields = match row {
        Value::Object(fields) => fields,
        _ => Map::new(),
    };
    let mut take = |name: &str| match fields.remove(name) {
        Some(Value::String(s)) => s,
        Some(other) => other.to_string(),
        None => String::new(),
    };
    let ts_ns = parse_rfc3339_ns(&take("ts")).unwrap_or(0);
    let severity = take("severity");
    let mut stream = take("stream");
    let label = take(resolve::STREAM_FIELD);
    if !label.is_empty() {
        stream = label;
    }
    // The rest of the row must not repeat the line.
    if let Some(name) = LINE_FIELDS.iter().find(|name| fields.contains_key(**name)) {
        fields.remove(*name);
    }
    let labels = [
        ("stream", stream),
        ("detected_level", severity.clone()),
        ("severity", severity),
    ];
    let metadata = fields.into_iter().filter_map(|(name, value)| {
        let name = label_name(&name);
        let value = match value {
            Value::String(s) => s,
            other => other.to_string(),
        };
        let keep = !value.is_empty() && !STREAM_LABELS.contains(&name.as_str());
        keep.then_some((name, value))
    });
    LogLine {
        ts_ns,
        line,
        labels: labels
            .into_iter()
            .filter(|(_, value)| !value.is_empty())
            .map(|(name, value)| (name.to_string(), value))
            .collect(),
        metadata: metadata.collect(),
    }
}

fn streams(rows: Vec<Value>, categorize: bool) -> Value {
    let mut streams: BTreeMap<Labels, Vec<Value>> = BTreeMap::new();
    for row in rows {
        let LogLine {
            ts_ns,
            line,
            mut labels,
            metadata,
        } = log_line(row);
        let ts = ts_ns.to_string();
        let entry = if !categorize {
            labels.extend(metadata);
            json!([ts, line])
        } else if metadata.is_empty() {
            json!([ts, line, {}])
        } else {
            json!([ts, line, { "structuredMetadata": metadata }])
        };
        streams.entry(labels).or_default().push(entry);
    }
    let result: Vec<Value> = streams
        .into_iter()
        .map(|(labels, values)| json!({ "stream": labels, "values": values }))
        .collect();
    let mut data = json!({ "resultType": "streams", "result": result });
    if categorize {
        data["encodingFlags"] = json!([CATEGORIZE_LABELS]);
    }
    data
}

#[cfg(test)]
mod tests;
