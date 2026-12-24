// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

/// Takes a Go string literal, `"..."` with escapes or a raw `` `...` ``, off the front of `s`. Loki
/// label sets and LogQL use them.
pub fn take_go_string(s: &str) -> Result<(String, &str), String> {
    let s = s.trim_start();
    if let Some(raw) = s.strip_prefix('`') {
        let (lit, rest) = raw.split_once('`').ok_or("unterminated string")?;
        return Ok((lit.to_string(), rest));
    }
    let body = s
        .strip_prefix('"')
        .ok_or_else(|| format!("expected a string at: {s}"))?;
    let bytes = body.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        i += 1;
        match b {
            b'"' => return Ok((String::from_utf8_lossy(&out).into_owned(), &body[i..])),
            b'\\' => {
                let escape = *bytes.get(i).ok_or("unterminated string")?;
                i += 1;
                let hex_digits = match escape {
                    b'x' => 2,
                    b'u' => 4,
                    b'U' => 8,
                    _ => 0,
                };
                if hex_digits > 0 {
                    let code = body
                        .get(i..i + hex_digits)
                        .and_then(|h| u32::from_str_radix(h, 16).ok())
                        .ok_or("invalid escape in string")?;
                    i += hex_digits;
                    if escape == b'x' {
                        // A byte, possibly one of several that make up a character.
                        out.push(code as u8);
                    } else {
                        let c = char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER);
                        out.extend(c.encode_utf8(&mut [0; 4]).as_bytes());
                    }
                    continue;
                }
                out.push(match escape {
                    b'a' => 7,
                    b'b' => 8,
                    b'f' => 12,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'v' => 11,
                    other => other,
                });
            }
            b => out.push(b),
        }
    }
    Err("unterminated string".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals() {
        let take = |s| take_go_string(s).unwrap();
        assert_eq!(take(r#" "a\"b\\" rest"#), ("a\"b\\".to_string(), " rest"));
        assert_eq!(take(r#""\u00e8\xc3\xa9\n\U0001F600è""#).0, "èé\n😀è");
        assert_eq!(take(r"`a\d+`|"), (r"a\d+".to_string(), "|"));
        for bad in ["x", r#""a"#, r#""a\"#, r#""\u12"#, r#""\uè12""#, "`a"] {
            assert!(take_go_string(bad).is_err(), "{bad}");
        }
    }
}
