// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::encoding::{CodecError, get_varint_u64, put_varint_u64};

/// Reserved template ID 0 means raw fallback (not templated; full string stored in params).
pub const RAW_FALLBACK_TID: u16 = 0;
pub const MAX_TEMPLATES_PER_SEGMENT: usize = 2048;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TemplateEntry {
    pub pattern: String,
    pub param_count: u8,
    /// Maximum length of any parameter observed for this template in the segment.
    pub max_param_len: u16,
    /// Maximum contiguous ASCII alphabetic run in any parameter for this template.
    /// Used for mathematically sound pruning of alphabetic substring predicates.
    pub max_param_alpha_run: u16,
    /// True iff `param_count > 0` and every observed parameter in this segment
    /// consists solely of 1+ ASCII digits (`[0-9]+`).
    #[serde(default)]
    pub all_params_digits: bool,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum TemplateMatch {
    DefiniteMatch,
    DefiniteNoMatch,
    CandidateNeedsParams,
}

/// Checks if a whitespace-delimited token looks like a variable parameter (contains any ASCII digit).
#[inline]
fn is_variable_token(tok: &str) -> bool {
    tok.bytes().any(|b| b.is_ascii_digit())
}

#[inline]
pub fn longest_alpha_run(s: &str) -> usize {
    let mut best = 0usize;
    let mut cur = 0usize;
    for b in s.bytes() {
        if b.is_ascii_alphabetic() {
            cur += 1;
            if cur > best {
                best = cur;
            }
        } else {
            cur = 0;
        }
    }
    best
}

/// Patterns are kept in the manifest, so long texts that share nothing must not become one.
fn max_pattern_len(params: &[&str]) -> usize {
    if params.is_empty() { 256 } else { 4096 }
}

/// Extracts a lossless template pattern and variable parameters from a log message
/// or a URL/URI path.
/// Returns `None` if the string contains literal `{}`, newlines, > 16 parameters, or too much text
/// (in which case it falls back cleanly to `RAW_FALLBACK_TID`).
pub fn extract_template(msg: &str) -> Option<(String, Vec<&str>)> {
    if msg.is_empty() || msg.contains("{}") || msg.contains('\n') {
        return None;
    }

    // Path / URI mode: starts with '/' and contains no spaces
    if msg.starts_with('/') && !msg.contains(' ') {
        return extract_path_template(msg);
    }

    let mut pattern = String::with_capacity(msg.len());
    let mut params = Vec::with_capacity(4);

    let bytes = msg.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b' ' {
            pattern.push(' ');
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i] != b' ' {
            i += 1;
        }
        let tok = &msg[start..i];
        if is_variable_token(tok) {
            if params.len() >= 16 {
                return None;
            }
            pattern.push_str("{}");
            params.push(tok);
        } else {
            pattern.push_str(tok);
        }
    }

    if pattern.len() > max_pattern_len(&params) {
        return None;
    }
    Some((pattern, params))
}

/// Lossless template extractor for HTTP/CDN paths and URIs (splits on `/`, `?`, `&`, `=`).
/// Parameterizes segments that are purely ASCII digits or contain digits with length >= 4
/// (keeping short API version segments like `v1`, `v2` static in the template).
fn extract_path_template(uri: &str) -> Option<(String, Vec<&str>)> {
    let mut pattern = String::with_capacity(uri.len());
    let mut params = Vec::with_capacity(4);
    let bytes = uri.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if matches!(bytes[i], b'/' | b'?' | b'&' | b'=') {
            pattern.push(bytes[i] as char);
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && !matches!(bytes[i], b'/' | b'?' | b'&' | b'=') {
            i += 1;
        }
        let seg = &uri[start..i];
        let all_digits = !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit());
        let has_digit_long = seg.len() >= 4 && seg.bytes().any(|b| b.is_ascii_digit());
        if all_digits || has_digit_long {
            if params.len() >= 16 {
                return None;
            }
            pattern.push_str("{}");
            params.push(seg);
        } else {
            pattern.push_str(seg);
        }
    }
    if pattern.len() > max_pattern_len(&params) {
        return None;
    }
    Some((pattern, params))
}

/// Reconstructs the exact original string from a template pattern and parameter list.
pub fn reconstruct_template(pattern: &str, params: &[&str]) -> String {
    let mut out =
        String::with_capacity(pattern.len() + params.iter().map(|p| p.len()).sum::<usize>());
    let mut parts = pattern.split("{}");
    if let Some(first) = parts.next() {
        out.push_str(first);
    }
    for (part, param) in parts.zip(params.iter()) {
        out.push_str(param);
        out.push_str(part);
    }
    out
}

/// Segment-level template table builder with hard cardinality cap.
pub struct TemplateTableBuilder {
    map: HashMap<String, u16>,
    entries: Vec<TemplateEntry>,
}

impl TemplateTableBuilder {
    pub fn new() -> Self {
        // Index 0 is reserved for RAW_FALLBACK_TID
        let entries = vec![TemplateEntry {
            pattern: String::new(),
            param_count: 1,
            max_param_len: u16::MAX,
            max_param_alpha_run: u16::MAX,
            all_params_digits: false,
        }];
        Self {
            map: HashMap::with_capacity(64),
            entries,
        }
    }

    /// Interns a message, returning `(template_id, params_to_store)`.
    /// If `template_id == RAW_FALLBACK_TID`, `params_to_store` contains `[msg]`.
    pub fn intern<'a>(&mut self, msg: &'a str) -> (u16, Vec<&'a str>) {
        if let Some((pattern, params)) = extract_template(msg) {
            let tid = if let Some(&existing) = self.map.get(&pattern) {
                existing
            } else if self.entries.len() < MAX_TEMPLATES_PER_SEGMENT {
                let id = self.entries.len() as u16;
                self.map.insert(pattern.clone(), id);
                self.entries.push(TemplateEntry {
                    pattern,
                    param_count: params.len() as u8,
                    max_param_len: 0,
                    max_param_alpha_run: 0,
                    all_params_digits: !params.is_empty(),
                });
                id
            } else {
                return (RAW_FALLBACK_TID, vec![msg]);
            };

            let entry = &mut self.entries[tid as usize];
            for p in &params {
                let plen = p.len().min(u16::MAX as usize) as u16;
                if plen > entry.max_param_len {
                    entry.max_param_len = plen;
                }
                let arun = longest_alpha_run(p).min(u16::MAX as usize) as u16;
                if arun > entry.max_param_alpha_run {
                    entry.max_param_alpha_run = arun;
                }
                if entry.all_params_digits
                    && (p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
                {
                    entry.all_params_digits = false;
                }
            }
            (tid, params)
        } else {
            (RAW_FALLBACK_TID, vec![msg])
        }
    }

    pub fn finish(self) -> Vec<TemplateEntry> {
        self.entries
    }
}

impl Default for TemplateTableBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Classifies whether a template entry definitely matches, definitely does NOT match,
/// or requires parameter inspection for `msg.contains(needle)`.
/// Guaranteed zero false negatives.
pub fn classify_template_substring(entry: &TemplateEntry, tid: u16, needle: &str) -> TemplateMatch {
    // Includes null rows, which do not even match an empty needle.
    if tid == RAW_FALLBACK_TID {
        return TemplateMatch::CandidateNeedsParams;
    }
    if needle.is_empty() {
        return TemplateMatch::DefiniteMatch;
    }
    // 1. If any static literal segment between `{}` already contains `needle`, it is a 100% match.
    for static_part in entry.pattern.split("{}") {
        if static_part.contains(needle) {
            return TemplateMatch::DefiniteMatch;
        }
    }
    // 2. If there are no parameters at all, and static part did not match -> definite no-match.
    if entry.param_count == 0 {
        return TemplateMatch::DefiniteNoMatch;
    }
    // 3. Search for any way to lay `needle` over `lit0 {} lit1 {} ... litN`, where each `{}` may be
    //    any string satisfying the observed parameter bounds.
    if needle_can_span_params(entry, needle.as_bytes()) {
        TemplateMatch::CandidateNeedsParams
    } else {
        TemplateMatch::DefiniteNoMatch
    }
}

/// Longest prefix of `s` that could be a substring of some parameter of `entry`.
fn param_span(entry: &TemplateEntry, s: &[u8]) -> usize {
    // u16::MAX means the observed maximum was saturated, i.e. unbounded.
    let bound = |v: u16| {
        if v == u16::MAX {
            usize::MAX
        } else {
            v as usize
        }
    };
    let max_len = bound(entry.max_param_len);
    let max_alpha = bound(entry.max_param_alpha_run);
    let mut alpha = 0usize;
    for (i, &b) in s.iter().enumerate() {
        alpha = if b.is_ascii_alphabetic() {
            alpha + 1
        } else {
            0
        };
        // Parameters are tokens split on spaces, so they never contain one.
        if i >= max_len
            || alpha > max_alpha
            || b == b' '
            || (entry.all_params_digits && !b.is_ascii_digit())
        {
            return i;
        }
    }
    s.len()
}

fn needle_can_span_params(entry: &TemplateEntry, needle: &[u8]) -> bool {
    let n = needle.len();
    let first_span = param_span(entry, needle);
    if first_span >= n {
        return true;
    }
    let mut literals = entry.pattern.split("{}").map(str::as_bytes);
    // `at_param[j]`: `needle[..j]` is consumed exactly where the next parameter starts.
    let mut at_param = vec![false; n];
    let start_in_literal = |lit: &[u8], at_param: &mut [bool]| {
        for j in 1..n.min(lit.len() + 1) {
            at_param[j] |= lit.ends_with(&needle[..j]);
        }
    };
    start_in_literal(literals.next().unwrap_or_default(), &mut at_param);

    for lit in literals {
        // `after_param[k]`: `needle[..k]` is consumed exactly where the parameter ends.
        let mut after_param = vec![false; n];
        after_param[1..=first_span].fill(true);
        for j in 1..n {
            if at_param[j] {
                let span = param_span(entry, &needle[j..]);
                if j + span >= n {
                    return true;
                }
                after_param[j + 1..=j + span].fill(true);
            }
        }
        at_param.fill(false);
        for k in 1..n {
            if after_param[k] {
                let rest = &needle[k..];
                if lit.starts_with(rest) {
                    return true;
                }
                if rest.starts_with(lit) {
                    at_param[k + lit.len()] = true;
                }
            }
        }
        start_in_literal(lit, &mut at_param);
    }
    false
}

/// Properties of a regex that allow templates to be decided without decompressing parameters.
/// Derived from the parsed regex, so repetition, alternation, and flags are handled soundly.
#[derive(Debug, Default)]
pub struct RegexShape {
    /// Literal bytes every match starts with, when the regex is anchored at the start.
    pub literal_prefix: Option<Vec<u8>>,
    /// Every match ends, at the end of the input, with a digit.
    ends_with_digits: bool,
    /// For `<X><non-digit>[0-9]+$`: the regex `<X><non-digit>$`.
    before_digits: Option<regex::bytes::Regex>,
}

impl RegexShape {
    pub fn analyze(pattern: &str) -> Self {
        use regex_syntax::hir::{Class, Hir, HirKind, Look};

        let mut shape = Self::default();
        let Ok(hir) = regex_syntax::ParserBuilder::new()
            .utf8(false)
            .build()
            .parse(pattern)
        else {
            return shape;
        };
        let HirKind::Concat(parts) = hir.kind() else {
            return shape;
        };
        if let [first, second, ..] = parts.as_slice()
            && matches!(first.kind(), HirKind::Look(Look::Start))
            && let HirKind::Literal(lit) = second.kind()
        {
            shape.literal_prefix = Some(lit.0.to_vec());
        }
        if let [head @ .., digits, end] = parts.as_slice()
            && matches!(end.kind(), HirKind::Look(Look::End))
            && let HirKind::Repetition(rep) = digits.kind()
            && rep.min >= 1
            && let HirKind::Class(class) = rep.sub.kind()
        {
            let ranges: Vec<(u32, u32)> = match class {
                Class::Unicode(c) => c
                    .iter()
                    .map(|r| (r.start() as u32, r.end() as u32))
                    .collect(),
                Class::Bytes(c) => c
                    .iter()
                    .map(|r| (u32::from(r.start()), u32::from(r.end())))
                    .collect(),
            };
            const DIGITS: (u32, u32) = (b'0' as u32, b'9' as u32);
            // `\d` also matches non-ASCII digits: only its ASCII part has to be `[0-9]`.
            shape.ends_with_digits = ranges.iter().all(|&r| r == DIGITS || r.0 > 0x7f);
            if ranges == [DIGITS]
                && rep.min == 1
                && rep.max.is_none()
                && let Some(HirKind::Literal(lit)) = head.last().map(Hir::kind)
                && lit
                    .0
                    .last()
                    .is_some_and(|b| b.is_ascii() && !b.is_ascii_digit())
            {
                let mut base = head.to_vec();
                base.push(end.clone());
                shape.before_digits = regex::bytes::Regex::new(&Hir::concat(base).to_string()).ok();
            }
        }
        shape
    }
}

/// Soundly classifies a template entry against a regex.
/// Guaranteed zero false negatives.
pub fn classify_template_regex(
    entry: &TemplateEntry,
    tid: u16,
    re: &regex::bytes::Regex,
    shape: &RegexShape,
) -> TemplateMatch {
    if tid == RAW_FALLBACK_TID {
        return TemplateMatch::CandidateNeedsParams;
    }
    if entry.param_count == 0 {
        return if re.is_match(entry.pattern.as_bytes()) {
            TemplateMatch::DefiniteMatch
        } else {
            TemplateMatch::DefiniteNoMatch
        };
    }

    let ends_with_non_digit = |s: &str| {
        s.bytes()
            .last()
            .is_some_and(|b| b.is_ascii() && !b.is_ascii_digit())
    };
    let tpl_prefix = entry.pattern.split("{}").next().unwrap_or("");
    let tpl_suffix = entry.pattern.rsplit("{}").next().unwrap_or("");
    if let Some(req_pfx) = &shape.literal_prefix {
        // Anchored prefix check: compare up to the shorter of the two
        let cmp_len = tpl_prefix.len().min(req_pfx.len());
        if tpl_prefix.as_bytes()[..cmp_len] != req_pfx[..cmp_len] {
            return TemplateMatch::DefiniteNoMatch;
        }
    }
    if shape.ends_with_digits && ends_with_non_digit(tpl_suffix) {
        return TemplateMatch::DefiniteNoMatch;
    }

    // Exact proof for `<prefix>{}` with all-digit parameters: the trailing `[0-9]+` can only
    // cover the parameter, so the rest of the regex must match the static prefix.
    if entry.param_count == 1
        && entry.all_params_digits
        && tpl_suffix.is_empty()
        && ends_with_non_digit(tpl_prefix)
        && let Some(base) = &shape.before_digits
    {
        return if base.is_match(tpl_prefix.as_bytes()) {
            TemplateMatch::DefiniteMatch
        } else {
            TemplateMatch::DefiniteNoMatch
        };
    }

    TemplateMatch::CandidateNeedsParams
}

/// Encodes `template_id` array (`u16` per row) compactly (u8 if max tid < 256, else u16).
pub fn encode_template_ids(tids: &[u16]) -> Vec<u8> {
    let max_tid = tids.iter().copied().max().unwrap_or(0);
    if max_tid < 256 {
        let mut out = Vec::with_capacity(1 + tids.len());
        out.push(1); // width = 1 byte
        for &t in tids {
            out.push(t as u8);
        }
        out
    } else {
        let mut out = Vec::with_capacity(1 + tids.len() * 2);
        out.push(2); // width = 2 bytes
        for &t in tids {
            out.extend_from_slice(&t.to_le_bytes());
        }
        out
    }
}

pub fn decode_template_ids(buf: &[u8], count: usize) -> Result<Vec<u16>, CodecError> {
    if buf.is_empty() {
        return Err(CodecError::Corrupt("empty template_ids"));
    }
    let width = buf[0];
    let body = &buf[1..];
    match width {
        1 => {
            if body.len() < count {
                return Err(CodecError::Corrupt("template_ids u8 EOF"));
            }
            Ok(body[..count].iter().map(|&b| b as u16).collect())
        }
        2 => {
            let need = count
                .checked_mul(2)
                .ok_or(CodecError::Corrupt("template_ids u16 overflow"))?;
            if body.len() < need {
                return Err(CodecError::Corrupt("template_ids u16 EOF"));
            }
            let mut out = Vec::with_capacity(count);
            for chunk in body[..need].as_chunks::<2>().0 {
                out.push(u16::from_le_bytes([chunk[0], chunk[1]]));
            }
            Ok(out)
        }
        _ => Err(CodecError::Corrupt("invalid template_ids width")),
    }
}

/// Encodes per-row parameters (varint count + varint len + utf8 bytes per param).
pub fn encode_template_params(row_params: &[Vec<&str>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(row_params.len() * 16);
    for params in row_params {
        put_varint_u64(params.len() as u64, &mut out);
        for p in params {
            let b = p.as_bytes();
            put_varint_u64(b.len() as u64, &mut out);
            out.extend_from_slice(b);
        }
    }
    out
}

/// Validated parameters chunk, read row by row without allocating a string per parameter.
pub struct TemplateParams {
    buf: Vec<u8>,
    /// Offset of each row's parameter count.
    starts: Vec<u32>,
}

impl TemplateParams {
    pub fn new(buf: Vec<u8>, count: usize) -> Result<Self, CodecError> {
        let mut starts = Vec::with_capacity(count);
        let mut pos = 0;
        for _ in 0..count {
            // Chunks are capped at 128 MiB, so offsets fit.
            starts.push(pos as u32);
            for _ in 0..get_varint_u64(&buf, &mut pos)? {
                let len = get_varint_u64(&buf, &mut pos)? as usize;
                let bytes = buf
                    .get(pos..pos.saturating_add(len))
                    .ok_or(CodecError::Corrupt("template param EOF"))?;
                std::str::from_utf8(bytes)
                    .map_err(|_| CodecError::Corrupt("template param utf8"))?;
                pos += len;
            }
        }
        Ok(Self { buf, starts })
    }

    /// Rebuilds the text of `row` into `out`. Returns false when the row is null.
    pub fn render(&self, row: usize, tid: u16, pattern: &str, out: &mut Vec<u8>) -> bool {
        out.clear();
        let mut pos = self.starts[row] as usize;
        // Every read below was bounds-checked by `new`.
        let mut next = || get_varint_u64(&self.buf, &mut pos).unwrap_or(0) as usize;
        let n = next();
        if tid == RAW_FALLBACK_TID {
            if n == 0 {
                return false;
            }
            let len = next();
            out.extend_from_slice(&self.buf[pos..pos + len]);
            return true;
        }
        let mut literals = pattern.split("{}");
        out.extend_from_slice(literals.next().unwrap_or_default().as_bytes());
        for lit in literals.take(n) {
            let len = get_varint_u64(&self.buf, &mut pos).unwrap_or(0) as usize;
            out.extend_from_slice(&self.buf[pos..pos + len]);
            pos += len;
            out.extend_from_slice(lit.as_bytes());
        }
        true
    }

    /// Encoded parameters of `row`. Rows with the same template and bytes have the same text.
    pub fn encoded(&self, row: usize) -> &[u8] {
        let end = self
            .starts
            .get(row + 1)
            .map_or(self.buf.len(), |&e| e as usize);
        &self.buf[self.starts[row] as usize..end]
    }

    pub fn is_null(&self, row: usize) -> bool {
        self.buf[self.starts[row] as usize] == 0
    }
}

pub fn decode_template_params(buf: &[u8], count: usize) -> Result<Vec<Vec<String>>, CodecError> {
    let mut pos = 0;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let n = get_varint_u64(buf, &mut pos)? as usize;
        if n > buf.len().saturating_sub(pos) {
            return Err(CodecError::Corrupt("template param count exceeds buffer"));
        }
        let mut row = Vec::with_capacity(n);
        for _ in 0..n {
            let len = get_varint_u64(buf, &mut pos)? as usize;
            if len > buf.len().saturating_sub(pos) {
                return Err(CodecError::Corrupt("template param EOF"));
            }
            let s = std::str::from_utf8(&buf[pos..pos + len])
                .map_err(|_| CodecError::Corrupt("template param utf8"))?;
            pos += len;
            row.push(s.to_string());
        }
        out.push(row);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_round_trip_and_pruning_soundness() {
        let samples = [
            "upstream timed out after 900ms waiting for backend 10.0.1.11:8080",
            "storage engine deadlock detected during session retry #3 on 10.0.2.21:8443",
            "waf rule 942110 blocked client 198.51.100.77",
            "request routed to upstream 10.0.1.12:8080 in 12ms",
        ];
        let mut tb = TemplateTableBuilder::new();
        let mut stored = Vec::new();
        for s in samples {
            let (tid, params) = tb.intern(s);
            assert_ne!(tid, RAW_FALLBACK_TID);
            stored.push((s, tid, params));
        }
        let table = tb.finish();
        for (orig, tid, params) in &stored {
            let rec = reconstruct_template(&table[*tid as usize].pattern, params);
            assert_eq!(&rec, orig);
        }

        // Verify Q4 ("upstream timed out") matches ONLY template 1 and prunes all others
        assert_eq!(
            classify_template_substring(&table[1], 1, "upstream timed out"),
            TemplateMatch::DefiniteMatch
        );
        assert_eq!(
            classify_template_substring(&table[2], 2, "upstream timed out"),
            TemplateMatch::DefiniteNoMatch
        );
        assert_eq!(
            classify_template_substring(&table[3], 3, "upstream timed out"),
            TemplateMatch::DefiniteNoMatch
        );
        assert_eq!(
            classify_template_substring(&table[4], 4, "upstream timed out"),
            TemplateMatch::DefiniteNoMatch
        );
    }
}
