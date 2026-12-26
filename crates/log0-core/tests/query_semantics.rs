// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! End-to-end query correctness: every query is checked against the ingested rows.

use std::path::{Path, PathBuf};

use log0_core::time::{epoch_to_ns, format_rfc3339_ns, parse_rfc3339_ns};
use log0_core::{
    CompactReport, Database, IngestConfig, MaintenanceLock, OutputStage, QueryOptions, QueryOutput,
    QueryPlan, RowOrder, SegmentError, compact_segments, ingest_ndjson_reader, parse_query,
};
use serde_json::Value;

struct TestDb(PathBuf);

impl TestDb {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("log0-qs-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Self(dir)
    }

    fn with(name: &str, lines: &[&str]) -> Self {
        let db = Self::new(name);
        db.ingest(lines.join("\n").as_bytes(), &IngestConfig::default());
        db
    }

    fn ingest(&self, data: &[u8], cfg: &IngestConfig) {
        ingest_ndjson_reader(&mut std::io::Cursor::new(data), &self.0, cfg).unwrap();
    }

    fn run(&self, q: &str) -> QueryOutput {
        Database::open(&self.0)
            .unwrap()
            .execute_query(q, QueryOptions::default())
            .unwrap_or_else(|e| panic!("{q}: {e}"))
            .0
    }

    fn count(&self, filter: &str) -> u64 {
        match self.run(&format!("{filter} | count")) {
            QueryOutput::Count { count } => count,
            other => panic!("{other:?}"),
        }
    }

    fn rows(&self, q: &str) -> Vec<Value> {
        match self.run(q) {
            QueryOutput::Rows { rows } => rows,
            other => panic!("{other:?}"),
        }
    }

    fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }
}

impl Drop for TestDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Fast paths assume a column type, which is inferred from the data and may be different.
#[test]
fn fast_paths_accept_any_inferred_column_type() {
    let db = TestDb::with(
        "types",
        &[
            r#"{"ts":"2026-01-01T00:00:01Z","stream":"a","trace_id":"t1","client_ip":"10.0.0.1","status":500,"latency_ms":1.5,"msg":"m1","uri":7}"#,
            r#"{"ts":"2026-01-01T00:00:02Z","stream":"a","trace_id":"t1","client_ip":"-","status":500,"latency_ms":900.5,"msg":42,"uri":"/x"}"#,
            r#"{"ts":"2026-01-01T00:00:03Z","stream":"a","trace_id":"t1","client_ip":"-","status":200,"latency_ms":3,"msg":"m3","uri":"/x"}"#,
            r#"{"ts":"2026-01-01T00:00:04Z","stream":"a","trace_id":"t1","status":200,"latency_ms":3,"msg":"m4","uri":"/y"}"#,
        ],
    );
    let window = "ts>=2026-01-01T00:00:00Z ts<2026-01-02T00:00:00Z";
    for (filter, expected) in [
        ("trace_id=t1", 4),
        ("client_ip=10.0.0.1", 1),
        ("client_ip=\"-\"", 2),
        ("latency_ms>100 status>=500", 1),
        ("latency_ms>100", 1),
        ("latency_ms>0.5", 4),
        ("latency_ms=1.5", 1),
        ("latency_ms=3", 2),
        ("msg~m", 3),
        ("msg~4 msg~2", 1),
        ("uri=~\"^/x$\"", 2),
        (&format!("{window} client_ip in 10.0.0.0/8"), 1),
        (&format!("{window} stream=a latency_ms>100 msg~42"), 1),
    ] {
        assert_eq!(db.count(filter), expected, "{filter}");
    }
    let QueryOutput::TopK { entries } = db.run("* | topk 5 client_ip") else {
        panic!()
    };
    // The row without a client_ip is not counted under an empty key.
    assert_eq!(entries, [("-".to_string(), 2), ("10.0.0.1".to_string(), 1)]);
}

#[test]
fn numeric_strings_from_type_drift_still_compare_as_numbers() {
    let db = TestDb::with(
        "drift",
        &[
            r#"{"n":5}"#,
            r#"{"n":"7"}"#,
            r#"{"n":"x"}"#,
            r#"{"n":18446744073709551615}"#,
        ],
    );
    assert_eq!(db.count("n>=5"), 3);
    assert_eq!(db.count("n<6.5"), 1);
    assert_eq!(db.count("n=18446744073709551615"), 1);
}

#[test]
fn query_syntax() {
    let db = TestDb::with(
        "syntax",
        &[
            r#"{"ts":"2026-01-01T00:00:01Z","stream":"a","severity":"ERROR","status":1,"msg":"a>=b | c=~d","uri":"/p/12"}"#,
            r#"{"ts":"2026-01-01T00:00:02Z","stream":"b","severity":"warning","status":2,"msg":"say \"hi\"","uri":"/p/xy"}"#,
        ],
    );
    for (filter, expected) in [
        (r#"msg~"a>=b""#, 1),
        (r#"msg="a>=b | c=~d""#, 1),
        (r#"msg~"say \"hi\"""#, 1),
        (r#"uri=~"^/p/\d+$""#, 1),
        (r#"uri=~"^/p/\\d+$""#, 1),
        ("severity=error", 1),
        ("severity=WARN", 1),
        ("severity=warning", 1),
        ("severity=eror", 0),
        ("severity=~\"^(error|warn)$\"", 2),
        ("severity~err", 1),
        ("stream=~\"a|b\"", 2),
        ("ts=2026-01-01T00:00:02Z", 1),
        ("ts>=2026-01-01T01:00:02+01:00", 1),
        ("ts>=1767225602", 1),
    ] {
        assert_eq!(db.count(filter), expected, "{filter}");
    }
    for invalid in [
        "=x",
        "status>abc",
        "status>nan",
        "!status=1",
        "status!1",
        "status!>1",
        "(status=1",
        "(status=1))",
        "()",
        "NOT",
        "OR status=1",
        "status=1 OR",
        "status=1 AND",
        "status=1 AND OR status=2",
    ] {
        assert!(parse_query(invalid).is_err(), "{invalid}");
    }
    for deep in ["(".repeat(1_000_000), "NOT ".repeat(1_000_000)] {
        assert!(parse_query(&format!("{deep}a=1")).is_err());
    }
    assert!(db.rows("* | limit 0").is_empty());
}

#[test]
fn negation_disjunction_and_grouping() {
    let db = TestDb::with(
        "bool",
        &[
            r#"{"ts":"2026-01-01T00:00:01Z","stream":"a","severity":"error","ip":"10.0.0.1","status":200,"msg":"up or down","uri":"/a"}"#,
            r#"{"ts":"2026-01-01T00:00:02Z","stream":"a","severity":"info","ip":"192.168.0.1","status":404,"msg":"timeout 7","uri":"/(b)"}"#,
            r#"{"ts":"2026-01-01T00:00:03Z","stream":"b","severity":"warn","status":500,"msg":"NOT here"}"#,
            r#"{"ts":"2026-01-01T00:00:04Z","stream":"b","msg":"no status"}"#,
        ],
    );
    for (filter, expected) in [
        ("status!=200", 3), // includes the row without a status
        ("status!=200 status>0", 2),
        ("NOT status>=404", 2),
        ("msg!~timeout", 3),
        (r#"msg!=~"\d$""#, 3),
        (r#"msg!="no status""#, 3),
        ("stream!=a", 2),
        ("severity!=warning", 3),
        ("ts!=2026-01-01T00:00:01Z", 3),
        ("ip not in 10.0.0.0/8", 3),
        ("ip NOT IN 10.0.0.0/8 status>0", 2),
        ("msg not contains o", 1),
        ("msg not contains timeout stream=a", 1),
        ("NOT NOT status=200", 1),
        ("status=200 OR status=500", 2),
        ("stream=a status=200 or stream=b status=500", 2),
        ("stream=b (status=200 OR status=500)", 1),
        ("NOT (status=200 OR status=500)", 2),
        ("(stream=a AND NOT (status=200))", 1),
        ("status=200 OR *", 4),
        (r#"msg~"or" "#, 1),
        (r#"msg~"NOT""#, 1),
        ("uri=~^/(a)$", 1),
        ("(uri=~^/(a)$)", 1),
        ("uri=/(b)", 1),
        ("(uri=/(b) OR status=500)", 2),
    ] {
        assert_eq!(db.count(filter), expected, "{filter}");
    }
}

#[test]
fn timestamps_and_envelope_aliases() {
    let ns = |s: &str| parse_rfc3339_ns(s).unwrap();
    let base = ns("2026-01-01T00:00:00Z");
    for s in [
        "2026-01-01T02:00:00+02:00",
        "2025-12-31T19:30:00-0430",
        "2026-01-01T02:00:00.000+02",
        "2026-01-01T00:00:00",
        "2026-01-01 00:00:00.0000000009Z",
    ] {
        assert_eq!(ns(s), base, "{s}");
    }
    for s in [
        "2026-02-30T00:00:00Z",
        "2026-01-01T00:00:00.Z",
        "2026-01-01T00:00:00+2",
        "2026-01-01T00:00:00Zjunk",
        "+026-01-01T00:00:00Z",
    ] {
        assert_eq!(parse_rfc3339_ns(s), None, "{s}");
    }
    for unit in [1, 1_000, 1_000_000, 1_000_000_000] {
        assert_eq!(epoch_to_ns(1_767_225_600 * unit), base);
    }

    let db = TestDb::with(
        "aliases",
        &[
            r#"{"@timestamp":"2026-01-01T00:00:00Z","message":"a"}"#,
            r#"{"level":"error","ts":1767225600.25,"msg":"caddy"}"#,
            r#"{"ts":"2026-01-01T01:00:00.5+01:00","msg":"esc\n"}"#,
            r#"10.0.0.1 - - [31/Dec/2025:17:00:00 -0700] "GET /x HTTP/1.1" 200 12"#,
        ],
    );
    assert_eq!(
        db.count("ts>=2026-01-01T00:00:00Z ts<2026-01-01T00:00:01Z"),
        4
    );
    assert_eq!(db.count("severity=error"), 1);

    // No usable timestamp: ingestion time, not 1970. `time` here is a duration.
    let db = TestDb::with("notime", &[r#"{"time":0.034,"msg":"x"}"#, r#"{"ts":"?"}"#]);
    assert_eq!(db.count("ts>=2026-01-01T00:00:00Z"), 2);
    assert_eq!(db.count("time>0.03"), 1);
}

#[test]
fn malformed_lines_do_not_abort_ingestion() {
    let db = TestDb::new("malformed");
    db.ingest(
        b"plain\n{\"trunc\":\nbad \xff byte\n{\"msg\":\"ok\"}\r\n\n",
        &IngestConfig::default(),
    );
    assert_eq!(db.count("*"), 4);
    assert_eq!(db.count("msg~trunc"), 1);
    assert_eq!(db.count("msg~byte"), 1);
}

#[test]
fn null_message_is_not_an_empty_message() {
    let db = TestDb::with("null", &[r#"{"msg":""}"#, r#"{"k":1}"#, r#"{"msg":"x"}"#]);
    let with_msg = |rows: Vec<Value>| rows.iter().filter(|r| r.get("msg").is_some()).count();
    assert_eq!(with_msg(db.rows("*")), 2);
}

#[test]
fn oversized_blocks_are_split_and_stay_readable() {
    // 200 rows x 1 MiB exceed the 128 MiB chunk limit within a single 65,536-row block.
    let db = TestDb::new("bigrows");
    let mut data = Vec::new();
    for i in 0..200 {
        data.extend_from_slice(format!("{{\"id\":{i},\"blob\":\"").as_bytes());
        data.resize(data.len() + (1 << 20), b'a' + (i % 26) as u8);
        data.extend_from_slice(b"\"}\n");
    }
    db.ingest(&data, &IngestConfig::default());
    assert_eq!(db.count("blob~zzz"), 7);
}

#[test]
fn time_ordered_rows() {
    let db = TestDb::new("order");
    let cfg = IngestConfig {
        max_segment_rows: 50,
        block_rows: 16,
        ..IngestConfig::default()
    };
    // Interleaved streams, and time not monotonic across segments.
    let data: String = (0..200i64)
        .map(|i| {
            let ts = format_rfc3339_ns(epoch_to_ns(1_767_225_600 + (i * 73) % 200));
            format!(
                "{{\"ts\":\"{ts}\",\"stream\":\"s{}\",\"n\":{}}}\n",
                i % 3,
                (i * 73) % 200
            )
        })
        .collect();
    db.ingest(data.as_bytes(), &cfg);
    let get = |row_order, limit| -> Vec<i64> {
        let plan = QueryPlan {
            filters: vec![],
            stage: OutputStage::Rows { limit },
        };
        let opts = QueryOptions {
            row_order,
            ..QueryOptions::default()
        };
        let db = Database::open(&db.0).unwrap();
        match db.execute_plan(&plan, opts).unwrap().0 {
            QueryOutput::Rows { rows } => rows.iter().map(|r| r["n"].as_i64().unwrap()).collect(),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(
        get(RowOrder::NewestFirst, 7),
        [199, 198, 197, 196, 195, 194, 193]
    );
    assert_eq!(get(RowOrder::OldestFirst, 7), [0, 1, 2, 3, 4, 5, 6]);
    assert_eq!(get(RowOrder::NewestFirst, 1000).len(), 200);
}

const HOUR_NS: i64 = 3_600_000_000_000;

fn compact(
    db: &TestDb,
    target_rows: usize,
    cfg: &IngestConfig,
) -> Result<CompactReport, SegmentError> {
    compact_segments(&db.0, target_rows, HOUR_NS, cfg)
}

fn small_cfg(max_columns: usize) -> IngestConfig {
    IngestConfig {
        max_segment_rows: 10,
        max_columns,
        ..IngestConfig::default()
    }
}

#[test]
fn compaction_converges_and_preserves_rows() {
    let db = TestDb::new("compact");
    let line = |i: usize| {
        let extra: String = (0..12).map(|k| format!(",\"k{k}\":\"v{i}\"")).collect();
        format!("{{\"ts\":{},\"n\":{i}{extra}}}\n", 1_767_225_600 + i)
    };
    let cfg = small_cfg(8);
    let data: String = (0..45).map(line).collect();
    db.ingest(data.as_bytes(), &cfg);
    let sorted = |mut v: Vec<Value>| {
        v.sort_by_key(|r| r["n"].as_i64());
        v
    };
    let before = sorted(db.rows("* | limit 100"));

    let rep = compact(&db, 20, &cfg).unwrap();
    assert_eq!((rep.segments_before, rep.segments_after), (5, 3));
    // The fifth segment has no neighbour it fits with.
    assert_eq!(rep.rows_compacted, 40);
    // Overflow columns survive unchanged instead of nesting into each other.
    assert_eq!(sorted(db.rows("* | limit 100")), before);

    // Full segments are not rewritten again.
    let names = db.names();
    let rep = compact(&db, 20, &cfg).unwrap();
    assert_eq!((rep.segments_after, rep.rows_compacted), (3, 0));
    assert_eq!(db.names(), names);
}

#[test]
fn segments_are_limited_by_memory_too() {
    let db = TestDb::new("membytes");
    let cfg = IngestConfig {
        max_segment_bytes: 1 << 20,
        ..IngestConfig::default()
    };
    let data: String = (0..64)
        .map(|i| {
            let ts = 1_767_225_600 + i;
            format!(
                "{{\"ts\":{ts},\"n\":{i},\"msg\":\"{}\"}}\n",
                "x".repeat(100_000)
            )
        })
        .collect();
    db.ingest(data.as_bytes(), &cfg);
    assert_eq!((db.names().len(), db.count("*")), (6, 64));
    // They are as large as they should be: merging them would take more memory than allowed.
    assert_eq!(compact(&db, 1000, &cfg).unwrap().rows_compacted, 0);
    let cfg = IngestConfig::default();
    assert_eq!(compact(&db, 1000, &cfg).unwrap().segments_after, 1);
    assert_eq!(db.count("*"), 64);
}

#[test]
fn oversized_line_is_an_error_after_the_rows_before_it() {
    let db = TestDb::new("oversizedline");
    // Invalid UTF-8 takes three times the space once replaced.
    let mut data = b"{\"n\":1}\n".to_vec();
    data.resize(data.len() + log0_core::MAX_ROW_BYTES / 2, 0xff);
    data.extend(b"\n{\"n\":2}\n");
    let res = log0_core::ingest_ndjson_reader(&mut &data[..], &db.0, &IngestConfig::default());
    assert!(res.unwrap_err().to_string().contains("over the limit"));
    assert_eq!(db.count("*"), 1);
}

#[test]
fn failed_compaction_leaves_every_row_in_place() {
    let db = TestDb::new("compactfail");
    let cfg = small_cfg(256);
    let data: String = (0..60)
        .map(|i| format!("{{\"ts\":{},\"n\":{i}}}\n", 1_767_225_600 + i))
        .collect();
    db.ingest(data.as_bytes(), &cfg);
    // The second pair cannot be read. The other two are merged.
    let segments = db.names();
    corrupt(&db.0.join(&segments[2]).join("data.l0b"));
    assert!(compact(&db, 20, &cfg).is_err());
    let after = db.names();
    assert!(!after.iter().any(|n| n.starts_with("tmp_")), "{after:?}");
    let kept: Vec<_> = after.iter().filter(|n| segments.contains(n)).collect();
    assert_eq!(kept, [&segments[2], &segments[3]]);
    assert_eq!(Database::open(&db.0).unwrap().segments.len(), 4);
    let total: usize = Database::open(&db.0)
        .unwrap()
        .segments
        .iter()
        .map(|s| s.manifest.rows)
        .sum();
    assert_eq!(total, 60);
}

/// Stops a compaction at each step after its commit, as a crash would.
#[test]
fn interrupted_compaction_never_duplicates_or_loses_rows() {
    for deleted in 0..=2 {
        let db = TestDb::new("compactcrash");
        let cfg = small_cfg(256);
        let data: String = (0..20).map(|i| format!("{{\"n\":{i}}}\n")).collect();
        db.ingest(data.as_bytes(), &cfg);
        assert_eq!(db.names().len(), 2);
        let backup = TestDb::new("compactcrash-backup");
        copy_dir(&db.0, &backup.0);
        compact(&db, 20, &cfg).unwrap();
        // Bring back what the crash would have left: sources not yet deleted, and the marker.
        let old = backup.names();
        let merged = db.names().into_iter().find(|n| n.starts_with("seg_"));
        for name in &old[deleted..] {
            copy_dir(&backup.0.join(name), &db.0.join(name));
        }
        let marker = db.0.join(merged.unwrap()).join("replaces.json");
        std::fs::write(&marker, serde_json::to_vec(&old).unwrap()).unwrap();
        assert_eq!(db.count("*"), 20, "{deleted} deleted");

        // New segments survive the recovery.
        db.ingest(b"{\"n\":100}\n", &cfg);
        assert_eq!(db.count("*"), 21, "{deleted} deleted");
        drop(MaintenanceLock::acquire(&db.0).unwrap());
        assert_eq!(db.count("*"), 21, "{deleted} deleted");
        assert!(!marker.exists());
        assert!(!db.0.join(&old[1]).exists());
        assert_eq!(db.count("n=100"), 1);
    }
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap().map(Result::unwrap) {
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// Retention drops whole segments, so compaction must not mix old and new rows.
#[test]
fn compaction_respects_the_time_span() {
    let db = TestDb::new("span");
    let cfg = small_cfg(256);
    for minutes in [0, 10, 200, 215, 400] {
        let line = format!("{{\"ts\":{}}}\n", 1_767_225_600 + minutes * 60);
        db.ingest(line.as_bytes(), &cfg);
    }
    let rep = compact(&db, 20, &cfg).unwrap();
    assert_eq!((rep.segments_after, rep.rows_compacted), (3, 4));

    // Segments that are already wide absorb what falls inside them.
    let db = TestDb::new("widespan");
    let line = |h: i64| format!("{{\"ts\":{}}}\n", 1_767_225_600 + h * 3600);
    for data in [
        line(0) + &line(100),
        line(30),
        line(1) + &line(99),
        line(150),
    ] {
        db.ingest(data.as_bytes(), &cfg);
    }
    let rep = compact(&db, 20, &cfg).unwrap();
    assert_eq!((rep.segments_after, rep.rows_compacted), (2, 5));
}

/// Several processes may write, compact, and read the same database at once.
#[test]
fn concurrent_writers_compactions_and_readers() {
    let db = TestDb::new("concurrent");
    std::fs::create_dir_all(&db.0).unwrap();
    let cfg = small_cfg(256);
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        let writers: Vec<_> = (0..3)
            .map(|w| {
                let (db, cfg) = (&db, &cfg);
                scope.spawn(move || {
                    for i in 0..30 {
                        db.ingest(format!("{{\"w\":{w},\"n\":{i}}}\n").as_bytes(), cfg);
                    }
                })
            })
            .collect();
        for _ in 0..2 {
            scope.spawn(|| {
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    compact(&db, 20, &cfg).unwrap();
                }
            });
        }
        scope.spawn(|| {
            let mut seen = 0;
            let mut open = Database::default();
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                open = open.refreshed(&db.0).unwrap();
                let rows = open.segments.iter().map(|s| s.manifest.rows).sum::<usize>();
                assert!((seen..=90).contains(&rows), "{seen} -> {rows}");
                seen = rows;
            }
        });
        for w in writers {
            w.join().unwrap();
        }
        done.store(true, std::sync::atomic::Ordering::Relaxed);
    });
    assert_eq!(db.count("*"), 90);
    for w in 0..3 {
        assert_eq!(db.count(&format!("w={w}")), 30);
    }
    assert!(!db.names().iter().any(|n| n.starts_with("tmp_")));
}

fn corrupt(path: &Path) {
    let mut data = std::fs::read(path).unwrap();
    data.iter_mut().for_each(|b| *b ^= 0xff);
    std::fs::write(path, data).unwrap();
}

/// Differential test: template pruning must agree with a plain scan of the original strings.
#[test]
fn substring_and_regex_queries_match_a_naive_scan() {
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut rnd = move |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n as u64) as usize
    };
    let words = [
        "a", "ab", "after", "1", "12", "x9", "9x", "seconds", "é1", "", "b", "9",
    ];
    let segs = ["api", "v1", "v2", "12", "345", "ab12", "a", "x", "1", "é٣"];
    let mut msgs = Vec::new();
    let mut uris = Vec::new();
    for _ in 0..400 {
        let m: Vec<&str> = (0..1 + rnd(5)).map(|_| words[rnd(words.len())]).collect();
        msgs.push(m.join(" "));
        let u: String = (0..1 + rnd(4))
            .map(|_| format!("{}{}", ["/", "/", "?", "="][rnd(4)], segs[rnd(segs.len())]))
            .collect();
        uris.push(format!("/{}", u.trim_start_matches('/')));
    }
    let data: String = msgs
        .iter()
        .zip(&uris)
        .map(|(m, u)| format!("{}\n", serde_json::json!({"msg": m, "uri": u})))
        .collect();
    let db = TestDb::new("diff");
    // Small segments give each template table tight, varied parameter bounds.
    db.ingest(data.as_bytes(), &small_cfg(256));

    let database = Database::open(&db.0).unwrap();
    let count = |filter: &str| match database
        .execute_query(&format!("{filter} | count"), QueryOptions::default())
        .unwrap()
        .0
    {
        QueryOutput::Count { count } => count as usize,
        other => panic!("{other:?}"),
    };

    for _ in 0..1500 {
        // A random slice of a real message, so that most needles do occur.
        let chars: Vec<char> = msgs[rnd(msgs.len())].chars().collect();
        let from = rnd(chars.len() + 1);
        let to = from + rnd(chars.len() - from + 1);
        let needle: String = chars[from..to].iter().collect();
        let expected = msgs.iter().filter(|m| m.contains(&needle)).count();
        assert_eq!(count(&format!("msg~\"{needle}\"")), expected, "{needle:?}");
    }

    let atoms = [
        "/",
        "/api",
        "/a",
        "v[12]",
        "v",
        "[0-9]+",
        r"\d+",
        "[a-z0-9]+",
        "1",
        "12",
        "x",
        "/12",
        "(a|/api)",
        "|",
        ".*",
        "é",
        r"\b",
        "(?i:API)",
    ];
    let quantifiers = ["", "", "", "", "*", "?", "{0,2}"];
    for _ in 0..3000 {
        let mut re = String::from(["", "^", "^", "^/"][rnd(4)]);
        for _ in 0..1 + rnd(4) {
            let atom = atoms[rnd(atoms.len())];
            re.push_str(atom);
            if atom != "|" && !atom.ends_with(['+', '*']) {
                re.push_str(quantifiers[rnd(quantifiers.len())]);
            }
        }
        re.push_str(["", "$", "[0-9]+$", r"\d+$", "/[0-9]+$"][rnd(5)]);
        let Ok(compiled) = regex::bytes::Regex::new(&re) else {
            continue;
        };
        let expected = uris
            .iter()
            .filter(|u| compiled.is_match(u.as_bytes()))
            .count();
        assert_eq!(count(&format!("uri=~\"{re}\"")), expected, "{re}");
    }
}

/// A field whose name is taken by the envelope must not replace another field.
#[test]
fn renamed_fields_do_not_hide_others() {
    let db = TestDb::new("renamed");
    let line = br#"{"ts":"soon","ts_field":"real","ts_field_field":3,"stream":5,"extra_kv":"x"}"#;
    db.ingest(line, &IngestConfig::default());
    let row = db.rows("* | limit 1").remove(0);
    for (name, value) in [
        ("ts_field", Value::from("real")),
        ("ts_field_field", 3.into()),
        ("ts_field_field_field", "soon".into()),
        ("stream_field", 5.into()),
        ("extra_kv_field", "x".into()),
    ] {
        assert_eq!(row[name], value, "{name}");
    }
}

#[test]
fn unreadable_segments_do_not_stop_the_others() {
    let db = TestDb::new("unreadable");
    for i in 0..5 {
        let line = format!("{{\"ts\":{},\"n\":{i}}}\n", 1_767_225_600 + i);
        db.ingest(line.as_bytes(), &IngestConfig::default());
    }
    let names = db.names();
    let manifests: Vec<_> = names
        .iter()
        .map(|n| db.0.join(n).join("manifest.json"))
        .collect();
    std::fs::write(&manifests[0], "{").unwrap();
    std::fs::remove_file(manifests[1].with_file_name("data.l0b")).unwrap();
    std::fs::write(manifests[2].with_file_name("index.l0i"), "").unwrap();
    let start = std::time::Instant::now();
    let open = Database::open(&db.0).unwrap();
    assert!(start.elapsed().as_secs() < 5);
    assert_eq!(open.unreadable.len() + open.segments.len(), 5);
    assert!(open.unreadable.len() >= 2, "{:?}", open.unreadable);
    let readable = open.segments.len();
    let rep = compact_segments(&db.0, 1000, i64::MAX, &IngestConfig::default()).unwrap();
    assert_eq!((rep.segments_before, rep.segments_after), (readable, 1));
    assert!(manifests[0].exists() && manifests[1].exists());
    assert_eq!(
        log0_core::prune_before(&db.0, 1).unwrap().segments_removed,
        0
    );
}

/// Whether 7 is stored as an integer or as a float depends on the other rows of its segment.
#[test]
fn numeric_equality_does_not_depend_on_the_column_type() {
    let db = TestDb::new("numeq");
    db.ingest(b"{\"n\":7}\n{\"n\":8}\n", &IngestConfig::default());
    db.ingest(b"{\"n\":7}\n{\"n\":1.5}\n", &IngestConfig::default());
    for (q, count) in [
        ("n=7", 2),
        ("n=7.0", 2),
        ("n!=7.0", 2),
        ("n=7.5", 0),
        ("n=1.5", 1),
        ("n=seven", 0),
    ] {
        assert_eq!(db.count(q), count, "{q}");
    }
}

#[test]
fn only_known_statistics_are_accepted() {
    assert!(log0_core::parse_query("* | stats count()").is_ok());
    assert!(log0_core::parse_query("* | stats").is_err());
    assert!(log0_core::parse_query("* | stats avg(latency)").is_err());
}

/// Counting a range within a time window has a fast path.
#[test]
fn ip_ranges_of_both_families() {
    let rows: Vec<String> = (0..3000)
        .map(|i| {
            let n = i % 1000;
            let ip = match i % 3 {
                0 => format!("10.0.{}.{}", n / 250, n % 250),
                1 => format!("2001:db8::{:x}", n + 1),
                _ => format!("2001:db9::{:x}", n + 1),
            };
            let ts = format!("2026-01-01T00:{:02}:{:02}Z", i / 60, i % 60);
            format!(r#"{{"ts":"{ts}","client_ip":"{ip}"}}"#)
        })
        .collect();
    let rows: Vec<&str> = rows.iter().map(String::as_str).collect();
    let db = TestDb::with("ip-ranges", &rows);
    for (range, expected) in [
        ("10.0.0.0/8", 1000),
        ("0.0.0.0/0", 1000),
        ("::/0", 2000),
        ("2001:db8::/31", 2000),
        ("2001:db8::/32", 1000),
        ("2001:DB9::/32", 1000),
        ("2001:dba::/32", 0),
        ("::ffff:0:0/96", 0),
    ] {
        assert_eq!(db.count(&format!("client_ip in {range}")), expected);
        let window = "ts>=2026-01-01T00:00:00Z ts<2026-01-01T00:25:00Z";
        let filter = format!("{window} client_ip in {range}");
        assert_eq!(db.count(&filter), expected / 2, "{filter}");
    }
    for invalid in [
        "2001:db8::/129",
        "10.0.0.0/33",
        "10.0.0.0/",
        "10.0/8",
        "::1/x",
    ] {
        let query = format!("client_ip in {invalid} | count");
        let result = Database::open(&db.0)
            .unwrap()
            .execute_query(&query, QueryOptions::default());
        assert!(result.is_err(), "{invalid}");
    }
}
