// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use log0_core::{IngestConfig, ingest_ndjson_reader};

use super::*;

struct TestDb(PathBuf);

impl TestDb {
    fn new(name: &str, segments: &[&[&str]]) -> Self {
        let dir = std::env::temp_dir().join(format!("log0-loki-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for rows in segments {
            let data = rows.join("\n");
            ingest_ndjson_reader(&mut data.as_bytes(), &dir, &IngestConfig::default()).unwrap();
        }
        Self(dir)
    }

    fn run(&self, filters: Vec<Filter>, time: Vec<Predicate>, what: What) -> QueryOutput {
        let query = NodeQuery {
            filters,
            time,
            what,
        };
        // As a peer would receive it.
        let query: NodeQuery = serde_json::from_value(json!(query)).unwrap();
        query.run(&Database::open(&self.0).unwrap()).unwrap().0
    }

    /// The `id` of the rows that match, in order.
    fn ids(&self, query: &str) -> String {
        let Ok(LogQl::Logs(filters)) = parse(query) else {
            panic!("{query}")
        };
        let what = What::Rows {
            limit: 100,
            newest_first: false,
        };
        let QueryOutput::Rows { rows } = self.run(filters, Vec::new(), what) else {
            panic!()
        };
        rows.iter().map(|r| r["id"].as_str().unwrap()).collect()
    }
}

impl Drop for TestDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sample(name: &str) -> TestDb {
    TestDb::new(
        name,
        &[
            &[
                r#"{"id":"a","ts":"2026-01-01T00:00:01Z","stream":"web","severity":"error","msg":"boom 1","status":500,"http.method":"GET"}"#,
                r#"{"id":"b","ts":"2026-01-01T00:00:02Z","stream":"web","severity":"info","msg":"fine","status":200,"level":"INFO"}"#,
                r#"{"id":"c","ts":"2026-01-01T00:00:03Z","stream":"k8s","severity":"info","stream_field":"stderr","msg":"{\"msg\":\"inner\"}","msg_extracted":"inner"}"#,
            ],
            &[
                r#"{"id":"d","ts":"2026-01-01T00:01:01Z","stream":"es","severity":"warn","message":"boom 2","http_method":"POST","empty":""}"#,
                r#"{"id":"e","ts":"2026-01-01T00:01:02Z","stream":"raw","status":404,"addr":"10.1.2.3"}"#,
            ],
        ],
    )
}

#[test]
fn labels_resolve_to_stored_fields() {
    let db = sample("resolve");
    for (query, ids) in [
        ("{}", "abcde"),
        (r#"{stream=~".+"}"#, "abcde"),
        (r#"{stream=~".*", status=~".*"}"#, "abcde"),
        (r#"{stream="web"}"#, "ab"),
        (r#"{stream!="web"}"#, "cde"),
        // The label of the container, not the name of the stream.
        (r#"{stream="stderr"}"#, "c"),
        (r#"{stream="k8s"}"#, ""),
        (r#"{severity="error"}"#, "a"),
        (r#"{detected_level=~"error|warn"}"#, "ad"),
        // The field, or the severity of rows without it.
        (r#"{level=~"IN.*"}"#, "b"),
        (r#"{level=~"in.*"}"#, "c"),
        // Dots are not valid in label names.
        (r#"{http_method="GET"}"#, "a"),
        (r#"{http_method=~"GET|POST"}"#, "ad"),
        (r#"{http_method!="GET"}"#, "bcde"),
        // A missing label is empty.
        (r#"{http_method=""}"#, "bce"),
        (r#"{http_method!=""}"#, "ad"),
        (r#"{http_method=~"|GET"}"#, "abce"),
        (r#"{http_method!~"GET|"}"#, "d"),
        (r#"{nowhere=""}"#, "abcde"),
        (r#"{nowhere!=""}"#, ""),
        (r#"{empty=""}"#, "abcde"),
        (r#"{} | json | __error__="" | status >= 404"#, "ae"),
        (r#"{} | status == 500 or status = 200"#, "ab"),
        (r#"{} | status != 200"#, "ae"),
        (
            r#"{} | status != 200, status < 500.5 and (stream="raw")"#,
            "e",
        ),
        (r#"{} | addr = ip("10.0.0.0/8")"#, "e"),
        (r#"{} | addr != ip("10.1.2.3")"#, "abcd"),
        (r#"{} | addr = ip("2001:db8::1")"#, ""),
        (r#"{} | addr != ip("2001:db8::/32")"#, "abcde"),
        (r#"{} | json | msg="inner""#, "c"),
        (r#"{} | json | msg="fine""#, "b"),
        // Lines come from `msg`, from other fields, or are the whole row.
        (r#"{} |= "boom""#, "ad"),
        (r#"{} |= "boom" != "2""#, "a"),
        (r#"{} |= "boom" or "fine""#, "abd"),
        (r#"{} != "boom" or "fine""#, "ce"),
        (r#"{} |~ "^boom \\d$""#, "ad"),
        (r#"{} |= "\"status\":404""#, "e"),
        (r#"{} |= """#, "abcde"),
        ("severity=error OR status=404", "ae"),
    ] {
        assert_eq!(db.ids(query), ids, "{query}");
    }
}

/// Fields beyond the column limit of a segment have the same labels as the others.
#[test]
fn labels_of_overflow_fields() {
    let dir = std::env::temp_dir().join(format!("log0-loki-overflow-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cfg = IngestConfig {
        max_columns: 1,
        ..IngestConfig::default()
    };
    let data = r#"{"id":"a","http.method":"GET"}
{"id":"b","http.method":"POST"}
{"id":"c"}"#;
    ingest_ndjson_reader(&mut data.as_bytes(), &dir, &cfg).unwrap();
    let db = TestDb(dir);
    for (query, ids) in [
        (r#"{http_method="GET"}"#, "a"),
        (r#"{http_method!="GET"}"#, "bc"),
        (r#"{http_method=""}"#, "c"),
        (r#"{id=~".+"} | http_method=~"P.*""#, "b"),
    ] {
        let mut found: Vec<char> = db.ids(query).chars().collect();
        found.sort();
        assert_eq!(found.into_iter().collect::<String>(), ids, "{query}");
    }
    let QueryOutput::TopK { entries } = db.run(Vec::new(), Vec::new(), What::LabelNames) else {
        panic!()
    };
    assert!(entries.iter().any(|(name, _)| name == "http_method"));
}

#[test]
fn hostile_series_requests_are_refused() {
    let db = sample("hostile");
    let db = Database::open(&db.0).unwrap();
    for points in [100_000_000_000, usize::MAX] {
        let mut query = count_groups(Vec::new(), Vec::new(), Vec::new());
        if let What::Series { points: p, .. } = &mut query.what {
            *p = points;
        }
        assert!(query.run(&db).is_err());
    }
}

#[test]
fn label_names_and_values() {
    let db = sample("names");
    let names = |time: Vec<Predicate>| match db.run(Vec::new(), time, What::LabelNames) {
        QueryOutput::TopK { entries } => entries.into_iter().map(|e| e.0).collect::<Vec<_>>(),
        _ => panic!(),
    };
    let all = [
        "addr",
        "detected_level",
        "empty",
        "http_method",
        "id",
        "level",
        "message",
        "msg",
        "severity",
        "status",
        "stream",
    ];
    assert_eq!(names(Vec::new()), all);
    let stats = |filters| match db.run(filters, Vec::new(), What::Stats) {
        QueryOutput::TopK { entries } => (entries[1].1, entries[2].1),
        _ => panic!(),
    };
    assert_eq!(stats(Vec::new()), (2, 5));
    assert_eq!(stats(log_selector("{} | status > 450").unwrap()), (1, 3));
    let before = Predicate::TsCmp {
        op: CmpOp::Lt,
        ts_ns: parse_rfc3339_ns("2026-01-01T00:01:00Z").unwrap(),
    };
    assert_eq!(
        names(vec![before]),
        [
            "detected_level",
            "http_method",
            "id",
            "level",
            "msg",
            "severity",
            "status",
            "stream"
        ]
    );
    let values = |label: &str| {
        let query = count_groups(Vec::new(), Vec::new(), vec![label.into()]);
        match db.run(query.filters, query.time, query.what) {
            QueryOutput::Series { series } => series
                .into_iter()
                .map(|s| (s.labels[0].clone(), s.points[0].1))
                .collect::<Vec<_>>(),
            _ => panic!(),
        }
    };
    let expect = |pairs: &[(&str, u64)]| -> Vec<(String, u64)> {
        pairs.iter().map(|(v, n)| (v.to_string(), *n)).collect()
    };
    assert_eq!(
        values("http_method"),
        expect(&[("", 3), ("GET", 1), ("POST", 1)])
    );
    assert_eq!(
        values("status"),
        expect(&[("", 2), ("200", 1), ("404", 1), ("500", 1)])
    );
    assert_eq!(
        values("stream"),
        expect(&[("es", 1), ("raw", 1), ("stderr", 1), ("web", 2)])
    );
}

#[test]
fn nodes_are_merged() {
    let row = |ts: &str| json!({ "ts": ts });
    let rows = |rows: &[&str]| QueryOutput::Rows {
        rows: rows.iter().map(|ts| row(ts)).collect(),
    };
    for (newest_first, expected) in [(true, ["4", "3", "2"]), (false, ["1", "2", "3"])] {
        let what = What::Rows {
            limit: 3,
            newest_first,
        };
        let merged = merge(&what, rows(&["1", "4"]), vec![rows(&["3"]), rows(&["2"])]);
        assert_eq!(json!(merged.unwrap()), json!(rows(&expected)));
    }

    let series = |all: &[(&str, &[(usize, u64)])]| QueryOutput::Series {
        series: all
            .iter()
            .map(|(label, points)| Series {
                labels: vec![label.to_string()],
                points: points.to_vec(),
            })
            .collect(),
    };
    let what = count_groups(Vec::new(), Vec::new(), Vec::new()).what;
    let merged = merge(
        &what,
        series(&[("a", &[(0, 1), (2, 5)])]),
        vec![series(&[("a", &[(0, 2), (1, 1)]), ("b", &[(1, 1)])])],
    );
    let expected = series(&[("a", &[(0, 3), (1, 1), (2, 5)]), ("b", &[(1, 1)])]);
    assert_eq!(json!(merged.unwrap()), json!(expected));
    assert!(merge(&what, series(&[]), vec![rows(&[])]).is_err());
}

#[test]
fn log_lines_and_their_labels() {
    let row = json!({
        "ts": "2026-01-01T00:00:00.000000001Z", "stream": "k8s", "severity": "warn",
        "stream_field": "stdout", "msg": "{}", "msg_extracted": "m", "http.status": 500, "e": "",
    });
    let labels = json!({ "stream": "stdout", "severity": "warn", "detected_level": "warn" });
    let fields = json!({ "msg": "m", "http_status": "500" });
    assert_eq!(
        streams(vec![row.clone()], true),
        json!({
            "resultType": "streams",
            "encodingFlags": ["categorize-labels"],
            "result": [{
                "stream": labels,
                "values": [["1767225600000000001", "{}", { "structuredMetadata": fields }]],
            }],
        })
    );
    let mut merged = labels;
    merged["msg"] = json!("m");
    merged["http_status"] = json!("500");
    assert_eq!(
        streams(vec![row], false),
        json!({
            "resultType": "streams",
            "result": [{ "stream": merged, "values": [["1767225600000000001", "{}"]] }],
        })
    );
}
