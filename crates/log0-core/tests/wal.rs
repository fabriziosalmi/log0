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

/// Written by `log0 serve` 1.1.0, killed after two requests.
#[test]
fn log_of_version_1_1_0_is_recovered() {
    let db = TestDb::new("v110");
    let path = db.0.join("wal/1798191063969799146_31708_0.wal");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, include_bytes!("data/v1.1.0.wal")).unwrap();
    let rec = db.recover();
    assert_eq!(
        (rec.rows, rec.damaged.len(), rec.incomplete_bytes),
        (3, 0, 0)
    );
    assert!(db.logs().is_empty());
    let expected = serde_json::json!({
        "ts": "2026-01-01T00:00:00.000000000Z", "stream": "a", "severity": "error",
        "msg": "héllo", "n": 1, "f": 1.5, "ok": true,
    });
    let rows = db.rows();
    assert_eq!(rows.len(), 3);
    assert!(rows.contains(&expected), "{rows:?}");
}

/// Large batches are compressed in several blocks, but stay one write: all or nothing.
#[test]
fn large_batch_is_recovered_entirely_or_not_at_all() {
    let db = TestDb::new("large");
    let batch: Vec<ParsedRow> = (0..5000).map(row).collect();
    let mut log = Wal::new(&db.0, WalSync::Always).unwrap();
    let frames = [wal::encode_frame(&[row(5000)]), wal::encode_frame(&batch)];
    log.append(frames.iter().map(Vec::as_slice)).unwrap();
    drop(log);
    let path = db.logs().remove(0);
    let full = std::fs::read(&path).unwrap();

    std::fs::write(&path, &full[..full.len() - 1]).unwrap();
    let rec = db.recover();
    assert_eq!((rec.rows, rec.damaged.len()), (1, 0));

    // In a new file, because the segment above tells that the rows of this one are stored.
    let other = path.with_file_name("1_1_1.wal");
    let mut data = full.clone();
    let middle = full.len() / 2;
    data[middle] ^= 1;
    std::fs::write(&other, &data).unwrap();
    let rec = db.recover();
    assert_eq!((rec.rows, rec.damaged.len()), (1, 1));

    std::fs::write(path.with_file_name("1_1_2.wal"), &full).unwrap();
    assert_eq!(db.recover().rows, 5001);
    let mut found: Vec<i64> = rows(&db.0, "n<5000 | limit 10000")
        .iter()
        .map(|r| r["n"].as_i64().unwrap())
        .collect();
    found.sort_unstable();
    assert_eq!(found, (0..5000).collect::<Vec<_>>());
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
    data[8 + 12 + 10] ^= 0xff;
    std::fs::write(&path, &data).unwrap();
    let rec = db.recover();
    assert_eq!((rec.rows, rec.damaged.len()), (4, 1));
    assert_eq!(std::fs::read(&rec.damaged[0]).unwrap(), data);
    assert_eq!(db.recover(), Recovery::default());

    std::fs::write(path.with_file_name("x.wal"), b"something else entirely").unwrap();
    let rec = db.recover();
    assert_eq!((rec.rows, rec.damaged.len()), (0, 1));

    // Where the frames after a damaged length start is unknown, but they are not lost silently.
    for offset in 0..12 {
        for bit in 0..8 {
            let db = TestDb::new("damagedheader");
            log_and_crash(&db, 0..3);
            let path = db.logs().remove(0);
            let mut data = std::fs::read(&path).unwrap();
            data[8 + offset] ^= 1 << bit;
            std::fs::write(&path, &data).unwrap();
            let rec = db.recover();
            assert_eq!((rec.rows, rec.damaged.len()), (0, 1), "{offset} {bit}");
        }
    }
}

/// A crash right after storing the rows of a damaged file must not make the file disappear.
#[test]
fn damaged_file_is_kept_aside_after_a_second_crash() {
    let db = TestDb::new("damagedtwice");
    log_and_crash(&db, 0..3);
    let path = db.logs().remove(0);
    let mut data = std::fs::read(&path).unwrap();
    data[8 + 12 + 10] ^= 0xff;
    std::fs::write(&path, &data).unwrap();
    let kept = db.recover().damaged.remove(0);
    std::fs::rename(&kept, &path).unwrap();
    let rec = db.recover();
    assert_eq!((rec.rows, rec.damaged.len()), (0, 1));
    assert_eq!(db.rows().len(), 4);
}

/// A row that fits in no segment must not make the database impossible to open.
#[test]
fn oversized_logged_row_is_set_aside() {
    let db = TestDb::new("oversized");
    let mut log = Wal::new(&db.0, WalSync::Always).unwrap();
    let mut huge = row(1);
    let text = "x".repeat(log0_core::MAX_ROW_BYTES);
    huge.fields.push(("big".into(), CellValue::Str(text)));
    let frame = wal::encode_frame(&[row(0), huge, row(2)]);
    log.append([frame.as_slice()].into_iter()).unwrap();
    drop(log);
    let rec = db.recover();
    assert_eq!((rec.rows, rec.damaged.len()), (2, 1));
    assert_eq!(db.recover(), Recovery::default());
}

/// The server died after writing a segment and before deleting its log. If the segment then
/// expires, its rows must not come back.
#[test]
fn pruned_rows_are_not_replayed() {
    let db = TestDb::new("pruned");
    let mut log = Wal::new(&db.0, WalSync::Always).unwrap();
    log.append([wal::encode_frame(&[row(0)]).as_slice()].into_iter())
        .unwrap();
    let mut builder = IngestConfig::default().new_builder();
    let row = row(0);
    builder.push_row(row.ts_ns, &row.stream, row.severity, row.fields);
    builder.wal_ids = vec![log.current_id().unwrap().to_string()];
    write_segment(&db.0, &builder).unwrap();
    let rep = log0_core::prune_before(&db.0, row.ts_ns + 1).unwrap();
    assert_eq!(rep.rows_removed, 1);
    // Also fine if the server is still alive.
    log.rotate().unwrap();
    assert_eq!(db.recover(), Recovery::default());
    assert!(db.rows().is_empty());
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
