// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! Arithmetic and aggregation over the time series counted by the engine.

use std::collections::BTreeMap;

use super::logql::{AggOp, BinOp, Expr, Grouping};

pub type Labels = BTreeMap<String, String>;

/// One time series, with a value for some of the evaluated points.
#[derive(Clone, Debug, PartialEq)]
pub struct Line {
    pub labels: Labels,
    pub values: Vec<Option<f64>>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Evaluated {
    Scalar(f64),
    Vector(Vec<Line>),
}

/// `ranges` holds the result of each range the expression refers to.
pub fn eval(expr: &Expr, ranges: &[Vec<Line>], points: usize) -> Result<Evaluated, String> {
    Ok(match expr {
        Expr::Number(n) => Evaluated::Scalar(*n),
        Expr::Vector(n) => Evaluated::Vector(vec![Line {
            labels: Labels::new(),
            values: vec![Some(*n); points],
        }]),
        Expr::Range(i) => Evaluated::Vector(ranges[*i].clone()),
        Expr::Aggregate {
            op,
            grouping,
            inner,
        } => match eval(inner, ranges, points)? {
            Evaluated::Scalar(_) => return Err("cannot aggregate a number".into()),
            Evaluated::Vector(lines) => Evaluated::Vector(aggregate(*op, grouping, lines, points)),
        },
        Expr::Binary {
            op,
            as_bool,
            left,
            right,
        } => {
            let left = eval(left, ranges, points)?;
            let right = eval(right, ranges, points)?;
            binary(*op, *as_bool, left, right)?
        }
    })
}

fn group_labels(grouping: &Grouping, labels: &Labels) -> Labels {
    let kept = |name: &String| match grouping {
        Grouping::By(names) => names.contains(name),
        Grouping::Without(names) => !names.contains(name),
    };
    let pairs = labels.iter().filter(|(name, _)| kept(name));
    pairs.map(|(k, v)| (k.clone(), v.clone())).collect()
}

fn aggregate(op: AggOp, grouping: &Grouping, lines: Vec<Line>, points: usize) -> Vec<Line> {
    let mut groups: BTreeMap<Labels, Vec<Line>> = BTreeMap::new();
    for line in lines {
        let group = groups.entry(group_labels(grouping, &line.labels));
        group.or_default().push(line);
    }
    if let AggOp::TopK(k) | AggOp::BottomK(k) = op {
        let largest = matches!(op, AggOp::TopK(_));
        let groups = groups.into_values();
        return groups
            .flat_map(|lines| extremes(k, largest, lines, points))
            .collect();
    }
    let reduce = |values: &mut dyn Iterator<Item = f64>| -> Option<f64> {
        let first = values.next()?;
        let mut n = 1.0;
        let folded = values.fold(first, |acc, v| {
            n += 1.0;
            match op {
                AggOp::Min => acc.min(v),
                AggOp::Max => acc.max(v),
                _ => acc + v,
            }
        });
        Some(match op {
            AggOp::Avg => folded / n,
            AggOp::Count => n,
            _ => folded,
        })
    };
    groups
        .into_iter()
        .map(|(labels, lines)| Line {
            labels,
            values: (0..points)
                .map(|p| reduce(&mut lines.iter().filter_map(|l| l.values[p])))
                .collect(),
        })
        .collect()
}

/// Keeps, at each point, the values of the `k` lines with the largest or smallest ones.
fn extremes(k: usize, largest: bool, mut lines: Vec<Line>, points: usize) -> Vec<Line> {
    for p in 0..points {
        let mut ranked: Vec<(usize, f64)> = lines
            .iter()
            .enumerate()
            .filter_map(|(i, l)| Some((i, l.values[p]?)))
            .collect();
        // Stable, so ties go to the first in label order.
        ranked.sort_by(|a, b| {
            let order = a.1.total_cmp(&b.1);
            if largest { order.reverse() } else { order }
        });
        for &(i, _) in ranked.iter().skip(k) {
            lines[i].values[p] = None;
        }
    }
    lines.retain(|l| l.values.iter().any(Option::is_some));
    lines
}

fn binary(
    op: BinOp,
    as_bool: bool,
    left: Evaluated,
    right: Evaluated,
) -> Result<Evaluated, String> {
    let filters = !as_bool
        && matches!(
            op,
            BinOp::Eq | BinOp::Ne | BinOp::Gt | BinOp::Gte | BinOp::Lt | BinOp::Lte
        );
    // `kept` is the value that a comparison lets through.
    let apply = |a: f64, b: f64, kept: f64| {
        let holds = |result: bool| match (filters, result) {
            (true, true) => Some(kept),
            (true, false) => None,
            (false, result) => Some(f64::from(u8::from(result))),
        };
        match op {
            BinOp::Add => Some(a + b),
            BinOp::Sub => Some(a - b),
            BinOp::Mul => Some(a * b),
            BinOp::Div => Some(a / b),
            BinOp::Mod => Some(a % b),
            BinOp::Pow => Some(a.powf(b)),
            BinOp::Eq => holds(a == b),
            BinOp::Ne => holds(a != b),
            BinOp::Gt => holds(a > b),
            BinOp::Gte => holds(a >= b),
            BinOp::Lt => holds(a < b),
            BinOp::Lte => holds(a <= b),
        }
    };
    let map = |mut lines: Vec<Line>, f: &dyn Fn(f64) -> Option<f64>| {
        for value in lines.iter_mut().flat_map(|l| &mut l.values) {
            *value = value.and_then(f);
        }
        Evaluated::Vector(lines)
    };
    Ok(match (left, right) {
        (Evaluated::Scalar(_), Evaluated::Scalar(_)) if filters => {
            return Err("comparisons between numbers must use bool".into());
        }
        (Evaluated::Scalar(a), Evaluated::Scalar(b)) => {
            Evaluated::Scalar(apply(a, b, a).unwrap_or(f64::NAN))
        }
        (Evaluated::Vector(lines), Evaluated::Scalar(b)) => map(lines, &|a| apply(a, b, a)),
        (Evaluated::Scalar(a), Evaluated::Vector(lines)) => map(lines, &|b| apply(a, b, b)),
        (Evaluated::Vector(left), Evaluated::Vector(right)) => {
            // Series with the same labels are combined.
            let mut right: BTreeMap<Labels, Vec<Option<f64>>> =
                right.into_iter().map(|l| (l.labels, l.values)).collect();
            let pairs = left.into_iter().filter_map(|mut line| {
                let other = right.remove(&line.labels)?;
                for (a, b) in line.values.iter_mut().zip(other) {
                    *a = a.zip(b).and_then(|(a, b)| apply(a, b, a));
                }
                Some(line)
            });
            Evaluated::Vector(pairs.collect())
        }
    })
}

#[cfg(test)]
mod tests {
    use super::super::logql::{LogQl, parse};
    use super::*;

    fn line(host: &str, values: &[Option<f64>]) -> Line {
        Line {
            labels: [("host", host), ("dc", "x")]
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .into(),
            values: values.to_vec(),
        }
    }

    type Values = Vec<Option<f64>>;

    /// Evaluates `query`, in which every range gives the same three series.
    fn run(query: &str) -> Result<Vec<(String, Values)>, String> {
        let Ok(LogQl::Metric(m)) = parse(&query.replace('R', r#"count_over_time({a="b"}[1m])"#))
        else {
            panic!("{query}")
        };
        let lines = vec![
            line("a", &[Some(1.0), Some(6.0)]),
            line("b", &[Some(2.0), None]),
            line("c", &[Some(3.0), Some(4.0)]),
        ];
        let ranges = vec![lines; m.ranges.len()];
        Ok(match eval(&m.expr, &ranges, 2)? {
            Evaluated::Scalar(n) => vec![("scalar".into(), vec![Some(n)])],
            Evaluated::Vector(lines) => lines
                .into_iter()
                .map(|l| {
                    (
                        l.labels.into_values().collect::<Vec<_>>().join(","),
                        l.values,
                    )
                })
                .collect(),
        })
    }

    #[test]
    fn aggregations_and_arithmetic() {
        type Expected<'a> = &'a [(&'a str, &'a [Option<f64>])];
        let cases: [(&str, Expected); 16] = [
            ("sum(R)", &[("", &[Some(6.0), Some(10.0)])]),
            ("min by (dc) (R)", &[("x", &[Some(1.0), Some(4.0)])]),
            ("max without (host) (R)", &[("x", &[Some(3.0), Some(6.0)])]),
            ("avg(R)", &[("", &[Some(2.0), Some(5.0)])]),
            ("count(R)", &[("", &[Some(3.0), Some(2.0)])]),
            (
                "topk(1, R)",
                &[("x,a", &[None, Some(6.0)]), ("x,c", &[Some(3.0), None])],
            ),
            (
                "bottomk(1, R)",
                &[("x,a", &[Some(1.0), None]), ("x,c", &[None, Some(4.0)])],
            ),
            (
                "topk by (host) (1, max by (host) (R)) > 5",
                &[
                    ("a", &[None, Some(6.0)]),
                    ("b", &[None, None]),
                    ("c", &[None, None]),
                ],
            ),
            ("sum(R) - sum(R) / 2", &[("", &[Some(3.0), Some(5.0)])]),
            ("10 - sum(R)", &[("", &[Some(4.0), Some(0.0)])]),
            ("7 < sum(R)", &[("", &[None, Some(10.0)])]),
            ("sum(R) >= bool 7", &[("", &[Some(0.0), Some(1.0)])]),
            ("sum(R) + sum by (host) (R)", &[]),
            ("vector(1)+vector(1)", &[("", &[Some(2.0), Some(2.0)])]),
            (
                "2 ^ 3 ^ 2 - 5 % 3 + vector(0)",
                &[("", &[Some(510.0), Some(510.0)])],
            ),
            ("(vector(3) - 1) * 2", &[("", &[Some(4.0), Some(4.0)])]),
        ];
        for (query, expected) in cases {
            let got = run(query).unwrap();
            let expected: Vec<_> = expected
                .iter()
                .map(|(labels, values)| (labels.to_string(), values.to_vec()))
                .collect();
            assert_eq!(got, expected, "{query}");
        }
        assert!(run("vector(0) + (1 > 2)").is_err());
    }
}
