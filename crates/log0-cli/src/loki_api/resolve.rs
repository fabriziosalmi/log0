// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! Maps the labels of LogQL queries to the fields that this node stores.

use std::collections::BTreeSet;

use log0_core::segment::EXTRA_KV;
use log0_core::{CmpOp, Database, GroupLabel, LINE_FIELD, Predicate, SegmentManifest};
use regex::Regex;

use super::STREAM_LABELS;
use super::logql::{Filter, Number, Text};

/// Holds the value of a label named `stream`, such as `stdout`, if the name of the stream comes
/// from another label.
pub const STREAM_FIELD: &str = "stream_field";

/// Labels stored under different names. The first field that a row has gives the value.
const ALIASES: [(&str, &[&str]); 6] = [
    ("detected_level", &["severity"]),
    ("severity", &["severity"]),
    ("level", &["level", "severity"]),
    ("stream", &[STREAM_FIELD, "stream"]),
    // Extracted from a line, whose text is stored as `msg`.
    ("msg", &["msg_extracted", "msg"]),
    ("ts", &["ts_extracted", "ts_field", "ts"]),
];

/// Every row has them.
fn always_set(field: &str) -> bool {
    matches!(field, "ts" | "stream" | "severity")
}

/// The name of a field as a label, as Loki names it: `http.method` is `http_method`.
pub fn label_name(field: &str) -> String {
    let alias = ALIASES
        .iter()
        .find(|(_, fields)| fields.len() > 1 && fields[..fields.len() - 1].contains(&field));
    if let Some((label, _)) = alias {
        return label.to_string();
    }
    let valid = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut name = field.replace(|c| !valid(c), "_");
    if name.starts_with(|c: char| c.is_ascii_digit()) {
        name.insert(0, '_');
    }
    name
}

/// The fields stored in a database.
pub struct Fields {
    names: BTreeSet<String>,
    /// Some segments have fields that are not listed in `names`.
    has_unlisted: bool,
}

impl Fields {
    pub fn of(db: &Database) -> Self {
        let mut names = BTreeSet::new();
        let mut has_unlisted = false;
        for SegmentManifest {
            columns,
            overflow_fields,
            overflow_fields_complete,
            ..
        } in db.segments.iter().map(|seg| &seg.manifest)
        {
            let columns = columns.iter().map(|c| &c.name);
            names.extend(columns.chain(overflow_fields).cloned());
            has_unlisted |= !overflow_fields_complete && names.contains(EXTRA_KV);
            names.remove(EXTRA_KV);
        }
        Self {
            names,
            has_unlisted,
        }
    }

    /// Labels of the segments with rows in the time range.
    pub fn label_names(&self, db: &Database, time: &[Predicate]) -> BTreeSet<String> {
        let in_range = |min: i64, max: i64| {
            time.iter().all(|p| match p {
                Predicate::TsCmp { op, ts_ns } => match op {
                    CmpOp::Eq => min <= *ts_ns && *ts_ns <= max,
                    CmpOp::Gt => max > *ts_ns,
                    CmpOp::Gte => max >= *ts_ns,
                    CmpOp::Lt => min < *ts_ns,
                    CmpOp::Lte => min <= *ts_ns,
                },
                _ => true,
            })
        };
        let mut labels = BTreeSet::from(STREAM_LABELS.map(str::to_string));
        for seg in &db.segments {
            let manifest = &seg.manifest;
            for block in &manifest.blocks {
                if in_range(block.min_ts_ns, block.max_ts_ns) {
                    let present = manifest.columns.iter().zip(&block.col_chunks);
                    for (column, _) in present.filter(|(_, chunk)| chunk.is_some()) {
                        if column.name == EXTRA_KV {
                            let names = manifest.overflow_fields.iter();
                            labels.extend(names.map(|name| label_name(name)));
                        } else {
                            labels.insert(label_name(&column.name));
                        }
                    }
                }
            }
        }
        labels
    }

    /// Fields that can hold the value of a label, in order of preference.
    fn of_label(&self, label: &str) -> Vec<String> {
        let mut fields: Vec<String> = match ALIASES.iter().find(|(name, _)| *name == label) {
            Some((_, fields)) => fields.iter().map(|f| f.to_string()).collect(),
            None => {
                let others = self.names.iter().filter(|n| label_name(n) == label);
                let others = others.filter(|n| *n != label).cloned();
                std::iter::once(label.to_string()).chain(others).collect()
            }
        };
        if !self.has_unlisted {
            fields.retain(|f| always_set(f) || self.names.contains(f));
        }
        if fields.is_empty() {
            fields.push(label.to_string());
        }
        fields
    }

    pub fn group_label(&self, label: &str) -> GroupLabel {
        GroupLabel {
            name: label.to_string(),
            fields: self.of_label(label),
        }
    }

    /// Applies `test` to the first field that a row has. `if_missing` is the result for rows
    /// that have none.
    fn first_present(
        &self,
        label: &str,
        if_missing: bool,
        test: impl Fn(String) -> Predicate,
    ) -> Predicate {
        let mut any = Vec::new();
        let mut absent: Vec<Predicate> = Vec::new();
        let mut covered = false;
        for field in self.of_label(label) {
            covered = always_set(&field);
            let mut all = absent.clone();
            all.push(test(field.clone()));
            any.push(all_of(all));
            if covered {
                break;
            }
            absent.push(Predicate::Not(Box::new(Predicate::Exists { field })));
        }
        if if_missing && !covered {
            any.push(all_of(absent));
        }
        if any.len() == 1 {
            any.remove(0)
        } else {
            Predicate::Or(any)
        }
    }

    /// `None` if every row matches.
    pub fn predicate(&self, filter: &Filter) -> Option<Predicate> {
        let predicate = self.translate(filter);
        (predicate != all_of(Vec::new())).then_some(predicate)
    }

    fn translate(&self, filter: &Filter) -> Predicate {
        let each = |filters: &[Filter]| filters.iter().map(|f| self.translate(f)).collect();
        let text = |test: &Text, field: String| match test.clone() {
            Text::Eq(value) => Predicate::Eq { field, value },
            Text::Contains(substring) => Predicate::Contains { field, substring },
            Text::Regex(pattern) => Predicate::Regex { field, pattern },
        };
        match filter {
            Filter::Native(p) => p.clone(),
            Filter::Not(f) => Predicate::Not(Box::new(self.translate(f))),
            Filter::And(all) => Predicate::And(each(all)),
            Filter::Or(any) => Predicate::Or(each(any)),
            Filter::Line(Text::Contains(s)) if s.is_empty() => all_of(Vec::new()),
            Filter::Line(test) => text(test, LINE_FIELD.to_string()),
            Filter::Label(_, Text::Regex(re)) if re == "^(?s:.*)$" => all_of(Vec::new()),
            Filter::Label(label, test) => {
                let matches_empty = match test {
                    Text::Eq(s) | Text::Contains(s) => s.is_empty(),
                    Text::Regex(re) => Regex::new(re).is_ok_and(|re| re.is_match("")),
                };
                self.first_present(label, matches_empty, |field| text(test, field))
            }
            Filter::Number(label, op, value) => {
                self.first_present(label, false, |field| match *value {
                    Number::Int(value) => Predicate::NumCmp {
                        field,
                        op: op.clone(),
                        value,
                    },
                    Number::Float(value) => Predicate::FloatCmp {
                        field,
                        op: op.clone(),
                        value,
                    },
                })
            }
            Filter::Cidr(label, cidr) => self.first_present(label, false, |field| {
                let cidr = cidr.clone();
                Predicate::Cidr { field, cidr }
            }),
        }
    }
}

fn all_of(mut all: Vec<Predicate>) -> Predicate {
    if all.len() == 1 {
        all.remove(0)
    } else {
        Predicate::And(all)
    }
}
