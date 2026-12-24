// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};

use log0_core::wal::{self, Recovery};
use log0_core::{
    CellValue, Database, IngestConfig, ParsedRow, QueryOptions, QueryOutput, Wal, WalSync,
    compact_segments, write_segment,
};

struct TestDb(PathBuf);

impl TestDb {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("log0-wal-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn logs(&self) -> Vec<PathBuf> {
        let entries = std::fs::read_dir(self.0.join("wal")).unwrap();
        entries.map(|e| e.unwrap().path()).collect()
    }

    fn recover(&self) -> Recovery {
        wal::recover(&self.0, &IngestConfig::default()).unwrap()
    }

    fn rows(&self) -> Vec<serde_json::Value> {
        rows(&self.0, "* | limit 1000")
    }
}

impl Drop for TestDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn rows(db: &Path, q: &str) -> Vec<serde_json::Value> {
    let db = Database::open(db).unwrap();
    match db.execute_query(q, QueryOptions::default()).unwrap().0 {
        QueryOutput::Rows { rows } => rows,
        other => panic!("{other:?}"),
    }
}

fn row(n: i64) -> ParsedRow {
    let field = |k: &str, v| (k.to_string(), v);
    ParsedRow {
        ts_ns: 1_767_225_600_000_000_000 + n,
        stream: format!("s{}", n % 2),
        severity: 5,
        fields: vec![
            field("n", CellValue::Int64(n)),
            field("f", CellValue::Float64(n as f64 + 0.5)),
            field("ok", CellValue::Bool(n % 2 == 0)),
            field("msg", CellValue::Str(format!("héllo {n}\n"))),
            field("none", CellValue::Null),
        ],
    }
}

/// Logs one frame of two rows per item, as a process that crashes afterwards.
fn log_and_crash(db: &TestDb, frames: std::ops::Range<i64>) {
    let mut log = Wal::new(&db.0, WalSync::Always).unwrap();
    for i in frames {
        let frame = wal::encode_frame(&[row(i * 2), row(i * 2 + 1)]);
        log.append([frame.as_slice()].into_iter()).unwrap();
    }
}

#[test]
fn logged_rows_are_recovered_once_with_their_types() {
    let db = TestDb::new("recover");
    assert_eq!(db.recover(), Recovery::default());
    log_and_crash(&db, 0..3);
    assert_eq!(db.recover().rows, 6);
    assert!(db.logs().is_empty());
    assert_eq!(db.recover(), Recovery::default());

    let rows = db.rows();
    assert_eq!(rows.len(), 6);
    let expected = serde_json::json!({
        "ts": "2026-01-01T00:00:00.000000003Z", "stream": "s1", "severity": "error",
        "n": 3, "f": 3.5, "ok": false, "msg": "héllo 3\n",
    });
    assert!(rows.contains(&expected), "{rows:?}");
}

/// A crash can cut the last write anywhere. Everything before it was acknowledged.
#[test]
fn incomplete_last_write_is_dropped() {
    let db = TestDb::new("torn");
    log_and_crash(&db, 0..3);
    let path = db.logs().remove(0);
    let full = std::fs::read(&path).unwrap();
    let last_frame = wal::encode_frame(&[row(4), row(5)]).len();
    let segment_dirs = |db: &TestDb| {
        let dirs = std::fs::read_dir(&db.0).unwrap().map(|e| e.unwrap().path());
        dirs.filter(|p| p.join("manifest.json").exists())
            .collect::<Vec<_>>()
    };
    for len in 0..full.len() {
        std::fs::write(&path, &full[..len]).unwrap();
        let rec = db.recover();
        assert!(rec.damaged.is_empty(), "{len}");
        if len >= full.len() - last_frame {
            assert_eq!(rec.rows, 4, "{len}");
            assert_eq!(rec.incomplete_bytes, len + last_frame - full.len());
        }
        segment_dirs(&db)
            .iter()
            .for_each(|d| std::fs::remove_dir_all(d).unwrap());
    }
    // Some file systems leave zeros instead of a shorter file.
    let mut zeros = full.clone();
    zeros.extend([0; 5000]);
    std::fs::write(&path, &zeros).unwrap();
    assert_eq!((db.recover().rows, db.rows().len()), (6, 6));
}

/// Damage in the middle affects acknowledged rows: the rest is recovered, and the file is kept.
#[test]
fn damaged_file_is_kept_aside() {
    let db = TestDb::new("damaged");
    log_and_crash(&db, 0..3);
    let path = db.logs().remove(0);
    let mut data = std::fs::read(&path).unwrap();
    data[8 + 8 + 10] ^= 0xff;
    std::fs::write(&path, &data).unwrap();
    let rec = db.recover();
    assert_eq!((rec.rows, rec.damaged.len()), (4, 1));
    assert_eq!(std::fs::read(&rec.damaged[0]).unwrap(), data);
    assert_eq!(db.recover(), Recovery::default());

    std::fs::write(path.with_file_name("x.wal"), b"something else entirely").unwrap();
    let rec = db.recover();
    assert_eq!((rec.rows, rec.damaged.len()), (0, 1));
}

/// A crash between writing a segment and deleting its log must not store rows twice, even if
/// the segment was compacted in between.
#[test]
fn rows_already_in_a_segment_are_not_replayed() {
    for compacted in [false, true] {
        let db = TestDb::new("exactlyonce");
        let cfg = IngestConfig::default();
        let mut log = Wal::new(&db.0, WalSync::Always).unwrap();
        for i in 0..2 {
            let mut builder = cfg.new_builder();
            let row = row(i);
            log.append([wal::encode_frame(&[row]).as_slice()].into_iter())
                .unwrap();
            let row = self::row(i);
            builder.push_row(row.ts_ns, &row.stream, row.severity, row.fields);
            builder.wal_ids = vec![log.current_id().unwrap().to_string()];
            write_segment(&db.0, &builder).unwrap();
            if i == 0 {
                log.rotate().unwrap();
            }
        }
        drop(log);
        assert_eq!(db.logs().len(), 1);
        if compacted {
            let rep = compact_segments(&db.0, 1000, i64::MAX, &cfg).unwrap();
            assert_eq!(rep.segments_after, 1);
            // Only the id that can still be replayed is worth remembering.
            let open = Database::open(&db.0).unwrap();
            assert_eq!(open.segments[0].manifest.wal_ids.len(), 1);
        }
        assert_eq!(db.recover(), Recovery::default());
        assert!(db.logs().is_empty());
        assert_eq!(db.rows().len(), 2);
    }
}
