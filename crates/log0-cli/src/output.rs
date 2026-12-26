// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! What `log0 query` and `log0 inspect` print.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::io::{self, BufWriter, ErrorKind, Write};

use clap::ValueEnum;
use log0_core::{InspectReport, QueryOutput};
use serde_json::Value;

#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum OutputFormat {
    Table,
    Ndjson,
    Csv,
}

/// Runs `write` on a buffered stdout. A reader that has seen enough, such as `head`, is not an
/// error.
pub fn to_stdout(write: impl FnOnce(&mut dyn Write) -> io::Result<()>) -> io::Result<()> {
    let mut out = BufWriter::new(io::stdout().lock());
    match write(&mut out).and_then(|()| out.flush()) {
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(()),
        result => result,
    }
}

pub fn write_query(
    out: &mut dyn Write,
    output: &QueryOutput,
    format: OutputFormat,
) -> io::Result<()> {
    match (format, output) {
        (_, QueryOutput::Series { .. }) => unreachable!("not in the query language"),
        (OutputFormat::Csv, QueryOutput::Rows { rows }) => write_csv_rows(out, rows),
        (_, QueryOutput::Rows { rows }) => rows.iter().try_for_each(|r| writeln!(out, "{r}")),
        (OutputFormat::Ndjson, other) => writeln!(out, "{}", serde_json::to_string(other)?),
        (OutputFormat::Csv, QueryOutput::Count { count }) => writeln!(out, "count\n{count}"),
        (OutputFormat::Csv, QueryOutput::TopK { entries }) => {
            writeln!(out, "key,count")?;
            entries
                .iter()
                .try_for_each(|(k, c)| writeln!(out, "{},{c}", csv_field(k)))
        }
        (OutputFormat::Csv, QueryOutput::Histogram { buckets, .. }) => {
            writeln!(out, "bucket,count")?;
            buckets
                .iter()
                .try_for_each(|(b, c)| writeln!(out, "{b},{c}"))
        }
        (OutputFormat::Table, QueryOutput::Count { count }) => writeln!(out, "count: {count}"),
        (OutputFormat::Table, QueryOutput::TopK { entries }) => {
            writeln!(out, "{:<40} {:>10}", "key", "count")?;
            writeln!(out, "{}", "-".repeat(51))?;
            entries
                .iter()
                .try_for_each(|(k, c)| writeln!(out, "{k:<40} {c:>10}"))
        }
        (OutputFormat::Table, QueryOutput::Histogram { total, buckets }) => {
            writeln!(out, "total: {total} ({} non-empty buckets)", buckets.len())?;
            for (b, c) in buckets.iter().take(20) {
                writeln!(out, "  {b}  {c}")?;
            }
            if buckets.len() > 20 {
                writeln!(out, "  ... ({} more buckets)", buckets.len() - 20)?;
            }
            Ok(())
        }
    }
}

/// One column per field that any of the rows has: the envelope, then the others by name.
fn write_csv_rows(out: &mut dyn Write, rows: &[Value]) -> io::Result<()> {
    const ENVELOPE: [&str; 3] = ["ts", "stream", "severity"];
    let others: BTreeSet<&str> = rows
        .iter()
        .filter_map(Value::as_object)
        .flat_map(|row| row.keys().map(String::as_str))
        .filter(|name| !ENVELOPE.contains(name))
        .collect();
    let columns: Vec<&str> = ENVELOPE.into_iter().chain(others).collect();
    write_csv_record(out, columns.iter().map(|name| csv_field(name)))?;
    for row in rows {
        let cells = columns.iter().map(|name| match row.get(name) {
            None | Some(Value::Null) => Cow::Borrowed(""),
            Some(Value::String(s)) => csv_field(s),
            Some(other) => csv_field(&other.to_string()).into_owned().into(),
        });
        write_csv_record(out, cells)?;
    }
    Ok(())
}

fn write_csv_record<'a>(
    out: &mut dyn Write,
    cells: impl Iterator<Item = Cow<'a, str>>,
) -> io::Result<()> {
    for (i, cell) in cells.enumerate() {
        if i > 0 {
            out.write_all(b",")?;
        }
        out.write_all(cell.as_bytes())?;
    }
    out.write_all(b"\n")
}

/// Quotes a CSV field when needed (RFC 4180).
fn csv_field(s: &str) -> Cow<'_, str> {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\"")).into()
    } else {
        s.into()
    }
}

pub fn write_inspect(out: &mut dyn Write, report: &InspectReport) -> io::Result<()> {
    writeln!(
        out,
        "log0 db: {} segments | {} rows | {:.2} MiB ({:.2} B/row)",
        report.total_segments,
        report.total_rows,
        (report.total_disk_bytes as f64) / (1024.0 * 1024.0),
        report.bytes_per_row
    )?;
    for s in &report.segments {
        writeln!(
            out,
            "  {} | rows={} | blks={} | {:.2} MiB ({:.2} B/row) | streams={} | templates={} | {} .. {}",
            s.name,
            s.rows,
            s.blocks,
            (s.disk_bytes as f64) / (1024.0 * 1024.0),
            s.bytes_per_row,
            s.streams,
            s.templates,
            s.min_ts,
            s.max_ts
        )?;
    }
    report
        .unreadable
        .iter()
        .try_for_each(|e| writeln!(out, "  UNREADABLE {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn csv(output: &QueryOutput) -> String {
        let mut out = Vec::new();
        write_query(&mut out, output, OutputFormat::Csv).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn csv_of_rows_with_different_fields() {
        let rows = vec![
            json!({"ts": "t1", "stream": "s", "severity": "info", "msg": "a, \"b\"\nc", "n": 1}),
            json!({"ts": "t2", "stream": "", "severity": "warn", "a,b": null, "ok": true}),
        ];
        assert_eq!(
            csv(&QueryOutput::Rows { rows }),
            "ts,stream,severity,\"a,b\",msg,n,ok\n\
             t1,s,info,,\"a, \"\"b\"\"\nc\",1,\n\
             t2,,warn,,,,true\n"
        );
        let none = QueryOutput::Rows { rows: Vec::new() };
        assert_eq!(csv(&none), "ts,stream,severity\n");
    }

    #[test]
    fn csv_of_topk_quotes_keys() {
        let entries = vec![("a,b".to_string(), 2), ("c".to_string(), 1)];
        assert_eq!(
            csv(&QueryOutput::TopK { entries }),
            "key,count\n\"a,b\",2\nc,1\n"
        );
    }
}
