// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

//! Syslog messages in the formats of RFC 5424 and RFC 3164.

use log0_core::time::parse_rfc3339_ns;
use log0_core::types::severity_to_u8;
use log0_core::{CellValue, ParsedRow};

/// What the header of a message tells, as far as it is there.
#[derive(Debug, Default, PartialEq)]
struct Header<'a> {
    ts_ns: Option<i64>,
    host: Option<&'a str>,
    app: Option<&'a str>,
    pid: Option<&'a str>,
}

/// `msg` is the whole message after the priority, whatever its format.
pub fn parse_line(raw: &str, received_ns: i64) -> ParsedRow {
    let mut severity = severity_to_u8("info");
    let mut rest = raw.trim();
    if let Some(after_lt) = rest.strip_prefix('<')
        && let Some((pri_s, after_gt)) = after_lt.split_once('>')
        && pri_s.bytes().all(|b| b.is_ascii_digit())
        && let Some(pri) = pri_s.parse::<u8>().ok().filter(|&pri| pri < 192)
    {
        severity = match pri & 0x07 {
            0..=2 => severity_to_u8("fatal"),
            3 => severity_to_u8("error"),
            4 => severity_to_u8("warn"),
            5..=6 => severity_to_u8("info"),
            _ => severity_to_u8("debug"),
        };
        rest = after_gt.trim();
    }
    let header = rfc5424(rest).or_else(|| rfc3164(rest)).unwrap_or_default();
    let mut fields = vec![("msg".to_string(), CellValue::Str(rest.to_string()))];
    for (name, value) in [
        ("host", header.host),
        ("app", header.app),
        ("pid", header.pid),
    ] {
        if let Some(value) = value {
            fields.push((name.to_string(), CellValue::Str(value.to_string())));
        }
    }
    ParsedRow {
        ts_ns: header.ts_ns.unwrap_or(received_ns),
        stream: "syslog/udp".to_string(),
        severity,
        fields,
    }
}

/// `1 <time> <host> <app> <pid> <message id> ...`, where `-` stands for nothing.
fn rfc5424(s: &str) -> Option<Header<'_>> {
    let mut parts = s.strip_prefix("1 ")?.split(' ');
    let time = parts.next()?;
    let ts_ns = parse_rfc3339_ns(time);
    if ts_ns.is_none() && time != "-" {
        return None;
    }
    let mut part = || parts.next().filter(|s| !s.is_empty());
    let (host, app, pid, _message_id) = (part()?, part()?, part()?, part()?);
    let given = |s| Some(s).filter(|&s| s != "-");
    Some(Header {
        ts_ns,
        host: given(host),
        app: given(app),
        pid: given(pid),
    })
}

/// `<time> [<host>] <app>[<pid>]: ...`. The time is `Oct 11 22:14:15`, which has neither year nor
/// time zone and is not used, or RFC 3339 as rsyslog can send.
fn rfc3164(s: &str) -> Option<Header<'_>> {
    let (ts_ns, rest) = match s.split_once(' ') {
        Some((time, rest)) if parse_rfc3339_ns(time).is_some() => (parse_rfc3339_ns(time), rest),
        _ => {
            let (time, rest) = s.split_at_checked(16)?;
            is_bsd_time(time.as_bytes()).then_some((None, rest))?
        }
    };
    let first = rest.split(' ').next()?;
    let (host, tag) = match parse_tag(first) {
        // Local senders leave the host out.
        Some(tag) => (None, Some(tag)),
        None => {
            let next = rest[first.len()..].trim_start().split(' ').next();
            (
                Some(first).filter(|s| !s.is_empty()),
                next.and_then(parse_tag),
            )
        }
    };
    let (app, pid) = tag.unzip();
    Some(Header {
        ts_ns,
        host,
        app,
        pid: pid.flatten(),
    })
}

/// `Oct 11 22:14:15 `, with a space in place of the first digit of days below 10.
fn is_bsd_time(b: &[u8]) -> bool {
    const PATTERN: &[u8; 16] = b"Aaa _0 00:00:00 ";
    b.len() == PATTERN.len()
        && b.iter().zip(PATTERN).all(|(c, p)| match p {
            b'A' => c.is_ascii_uppercase(),
            b'a' => c.is_ascii_lowercase(),
            b'_' => c.is_ascii_digit() || *c == b' ',
            b'0' => c.is_ascii_digit(),
            _ => c == p,
        })
}

/// `app:`, or `app[pid]:`.
fn parse_tag(word: &str) -> Option<(&str, Option<&str>)> {
    let tag = word.strip_suffix(':')?;
    let (app, pid) = match tag.strip_suffix(']').and_then(|t| t.split_once('[')) {
        Some((app, pid)) => (app, Some(pid).filter(|p| !p.is_empty())),
        None => (tag, None),
    };
    (!app.is_empty()).then_some((app, pid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers() {
        const TS: i64 = 1_760_220_855_003_000_000;
        // Time, host, app, and pid.
        type Expected = (Option<i64>, &'static str, &'static str, &'static str);
        let cases: [(&str, Expected); 15] = [
            (
                r#"1 2025-10-11T22:14:15.003Z web1 su 77 ID47 [x@1 a="b"] hi"#,
                (Some(TS), "web1", "su", "77"),
            ),
            ("1 - - - - - -", (None, "", "", "")),
            ("1 - fe80::1 cron - - - hi", (None, "fe80::1", "cron", "")),
            (
                "Oct 11 22:14:15 web2 sshd[812]: hi",
                (None, "web2", "sshd", "812"),
            ),
            (
                "Jan  1 00:00:04 fw01 kernel: hi",
                (None, "fw01", "kernel", ""),
            ),
            ("Jan  1 00:00:04 kernel: hi", (None, "", "kernel", "")),
            ("Jan  1 00:00:04 fw01 no tag here", (None, "fw01", "", "")),
            (
                "2025-10-12T00:14:15.003+02:00 web3 app[9]: hi",
                (Some(TS), "web3", "app", "9"),
            ),
            ("Jan  1 00:00:04 ", (None, "", "", "")),
            // Not a header.
            ("1 apple a day keeps", (None, "", "", "")),
            ("1 - host", (None, "", "", "")),
            ("just: a message", (None, "", "", "")),
            ("Oct 11 22:14:1é web2 x: y", (None, "", "", "")),
            ("Jan  1 00:00:04 h []: x", (None, "h", "", "")),
            ("", (None, "", "", "")),
        ];
        for (line, (ts, host, app, pid)) in cases {
            let row = parse_line(&format!("<34>{line}"), 5);
            assert_eq!(row.ts_ns, ts.unwrap_or(5), "{line}");
            assert_eq!(row.severity, 6, "{line}");
            let get = |name: &str| {
                let mut found = row.fields.iter().filter(|(k, _)| k == name);
                found
                    .next()
                    .map_or(String::new(), |(_, v)| v.to_lossless_string())
            };
            assert_eq!(get("msg"), line.trim());
            assert_eq!(
                (get("host"), get("app"), get("pid")),
                (host.into(), app.into(), pid.into()),
                "{line}"
            );
        }
    }
}
