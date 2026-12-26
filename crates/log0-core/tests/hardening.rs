// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use log0_core::encoding::*;
use log0_core::ql::parse_query;
use log0_core::skip_index::SplitBlockBloom;
use log0_core::template::{
    MAX_TEMPLATES_PER_SEGMENT, RAW_FALLBACK_TID, TemplateMatch, TemplateTableBuilder,
    classify_template_substring, decode_template_ids, decode_template_params, reconstruct_template,
};
use log0_core::types::IpRange;
use log0_core::{CellValue, CompressionCodec, IngestConfig, SegmentReader, ingest_ndjson_reader};
use rustc_hash::FxHashMap;

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next() >> 32) as u8).collect()
    }
}

#[test]
fn fuzz_binary_decoders_never_panic_on_malformed_input() {
    let mut rng = Lcg(0xDEAD_BEEF_CAFE_BABE);
    let ip_v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    let ip_v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let ranges = ["10.24.0.0/16", "2001:db8::/32"].map(|s| IpRange::parse(s).unwrap());

    for i in 0..2_000 {
        let len = (rng.next() % 128) as usize;
        let count = ((rng.next() % 64) + 1) as usize;
        let buf = if i == 0 { Vec::new() } else { rng.bytes(len) };

        let _ = decode_ts_dod(&buf, count);
        let _ = decode_rle_u32(&buf, count);
        let _ = decode_rle_u8(&buf, count);
        let _ = decode_i64_col(&buf, count);
        let _ = decode_f64_col(&buf, count);
        let _ = decode_bool_col(&buf, count);
        let _ = decode_ip_col(&buf, count);
        let _ = decode_dict_ip_col(&buf, count);
        let _ = count_dict_ip_eq(&buf, count, ip_v4);
        for range in ranges {
            let _ = count_dict_ip_cidr_with_ts(&buf, &buf, count, 0, i64::MAX, range);
        }
        let _ = for_each_dict_ip_count(&buf, count, |_, _| {});
        let _ = decode_uuid_or_str_col(&buf, count);
        let _ = decode_dict_str_col(&buf, count);
        let _ = decode_raw_str_col(&buf, count);
        let _ = decode_template_ids(&buf, count);
        let _ = decode_template_params(&buf, count);
        let _ = count_uuid_or_str_eq(&buf, count, "needle-1");
        let _ = count_ip_eq(&buf, count, ip_v4);
        let _ = count_ip_eq(&buf, count, ip_v6);
        for range in ranges {
            let _ = count_ip_cidr_with_ts(&buf, &buf, count, 0, i64::MAX, range);
        }
        let _ = count_i64_pair_range(&buf, &buf, count, 500, 500);
        let mut m4 = FxHashMap::default();
        let mut m6 = FxHashMap::default();
        let _ = agg_ip_counts_fx(&buf, count, &mut m4, &mut m6);
        let _ = SplitBlockBloom::from_bytes(&buf);
    }
}

#[test]
fn fuzz_query_parser_never_panics() {
    let mut rng = Lcg(0x1234_5678_9ABC_DEF0);
    let alphabet = b"abc0123456789 |=\"~><!@#$%^&*()[]{}/\\:\n\t";
    let edge_cases = [
        "",
        "*",
        "|||",
        "a=\"unterminated",
        "msg~\"a|b|c\" | count | | topk",
        "ts>=not-a-ts | count",
        "client_ip in not/a/cidr | count",
        "latency_ms>99999999999999999999999999999 | count",
        "* | topk 0 client_ip",
        "* | histogram -5m",
        "* | limit abc",
        "unicode=\"città 🚀\" | count",
    ];
    for s in edge_cases {
        let _ = parse_query(s);
    }
    for _ in 0..2_000 {
        let len = (rng.next() % 96) as usize;
        let s: String = (0..len)
            .map(|_| alphabet[(rng.next() as usize) % alphabet.len()] as char)
            .collect();
        let _ = parse_query(&s);
    }
}

#[test]
fn property_encoders_lossless_round_trip_edge_cases() {
    // Timestamps including negative, zero, extreme deltas
    let ts = vec![
        i64::MIN / 4,
        -1_000_000,
        0,
        1,
        1,
        1_767_225_600_000_000_000,
        i64::MAX / 4,
    ];
    assert_eq!(decode_ts_dod(&encode_ts_dod(&ts), ts.len()).unwrap(), ts);

    // Int64 with nulls and extremes
    let ints = vec![
        Some(i64::MIN),
        None,
        Some(-1),
        Some(0),
        Some(1),
        Some(i64::MAX),
        None,
    ];
    assert_eq!(
        decode_i64_col(&encode_i64_col(&ints), ints.len()).unwrap(),
        ints
    );

    // Mixed IPv4 / IPv6 with nulls
    let ips = vec![
        Some(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))),
        None,
        Some(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255))),
        Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))),
        Some(IpAddr::V4(Ipv4Addr::new(10, 24, 5, 9))),
    ];
    let enc_ip = encode_ip_col(&ips);
    assert_eq!(decode_ip_col(&enc_ip, ips.len()).unwrap(), ips);
    assert_eq!(count_ip_eq(&enc_ip, ips.len(), ips[3].unwrap()).unwrap(), 1);
    assert_eq!(count_ip_eq(&enc_ip, ips.len(), ips[4].unwrap()).unwrap(), 1);

    // UuidOrStr mixing canonical UUIDs, uppercase (must fallback lossless!), and arbitrary strings
    let uuids = vec![
        Some("550e8400-e29b-41d4-a716-446655440000"),
        None,
        Some("550E8400-E29B-41D4-A716-446655440000"), // uppercase: must round-trip exact!
        Some("needle-custom-id"),
        Some(""),
    ];
    let enc_u = encode_uuid_or_str_col(&uuids);
    let dec_u = decode_uuid_or_str_col(&enc_u, uuids.len()).unwrap();
    let exp_u: Vec<Option<String>> = uuids.iter().map(|o| o.map(str::to_string)).collect();
    assert_eq!(dec_u, exp_u);
    assert_eq!(
        count_uuid_or_str_eq(&enc_u, uuids.len(), "550e8400-e29b-41d4-a716-446655440000").unwrap(),
        1
    );
    assert_eq!(
        count_uuid_or_str_eq(&enc_u, uuids.len(), "550E8400-E29B-41D4-A716-446655440000").unwrap(),
        1
    );
    assert_eq!(
        count_uuid_or_str_eq(&enc_u, uuids.len(), "needle-custom-id").unwrap(),
        1
    );
}

#[test]
fn property_template_pruning_zero_false_negatives_and_cap_enforcement() {
    let mut tb = TemplateTableBuilder::new();
    let mut rows = Vec::new();
    // Push > MAX_TEMPLATES_PER_SEGMENT distinct templates + literal `{}` + newlines
    for i in 0..(MAX_TEMPLATES_PER_SEGMENT + 50) {
        let msg = format!("word_{i}_alpha beta 12345ms host_10.0.0.1");
        let (tid, params) = tb.intern(&msg);
        rows.push((
            msg.clone(),
            tid,
            params.into_iter().map(str::to_string).collect::<Vec<_>>(),
        ));
    }
    for special in [
        "literal {} braces in msg 42",
        "multi\nline\nstack trace",
        "/api/v1/orders/12345",
        "upstream timed out after 900ms waiting for backend 10.0.1.11:8080",
    ] {
        let (tid, params) = tb.intern(special);
        rows.push((
            special.to_string(),
            tid,
            params.into_iter().map(str::to_string).collect(),
        ));
    }

    let table = tb.finish();
    assert!(table.len() <= MAX_TEMPLATES_PER_SEGMENT);

    // 1. 100% bit-exact reconstruction
    for (orig, tid, params) in &rows {
        let rec = if *tid == RAW_FALLBACK_TID {
            params[0].clone()
        } else {
            let refs: Vec<&str> = params.iter().map(String::as_str).collect();
            reconstruct_template(&table[*tid as usize].pattern, &refs)
        };
        assert_eq!(&rec, orig);
    }

    // 2. Zero false negatives across diverse needles
    let needles = [
        "alpha",
        "12345ms",
        "beta",
        "upstream",
        "timed out",
        "orders",
        "{}",
        "stack",
    ];
    for (orig, tid, _) in &rows {
        for &needle in &needles {
            let cls = classify_template_substring(&table[*tid as usize], *tid, needle);
            if orig.contains(needle) {
                assert_ne!(
                    cls,
                    TemplateMatch::DefiniteNoMatch,
                    "FALSE NEGATIVE: msg={orig:?}, needle={needle:?}, tid={tid}"
                );
            }
        }
    }
}

#[test]
fn property_column_cap_overflows_to_extra_kv() {
    let tmp = std::env::temp_dir().join(format!("log0-colcap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);

    // Build a JSON line with 20 dynamic keys while max_columns = 8
    let mut map = serde_json::Map::new();
    map.insert("ts".into(), serde_json::Value::from("2026-01-01T00:00:00Z"));
    map.insert("stream".into(), serde_json::Value::from("test/cap"));
    map.insert("severity".into(), serde_json::Value::from("info"));
    for i in 0..20 {
        map.insert(format!("k{i:02}"), serde_json::Value::from(format!("v{i}")));
    }
    let ndjson = format!("{}\n", serde_json::Value::Object(map));
    let mut cursor = std::io::Cursor::new(ndjson.as_bytes());
    let cfg = IngestConfig {
        max_segment_rows: 100,
        max_segment_bytes: usize::MAX,
        block_rows: 64,
        codec: CompressionCodec::Zstd,
        zstd_level: 3,
        max_columns: 8,
    };
    let stats = ingest_ndjson_reader(&mut cursor, &tmp, &cfg).unwrap();
    let reader = SegmentReader::open(&stats.segment_dirs[0]).unwrap();
    // 8 capped columns + 1 extra_kv overflow column
    assert_eq!(reader.manifest.columns.len(), 9);
    let blk = reader.read_block(0).unwrap();
    let extra = blk.columns.iter().find(|(n, _)| n == "extra_kv").unwrap();
    assert!(matches!(&extra.1[0], CellValue::Str(s) if s.contains("k19")));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn regression_security_audit_confirmed_panics_and_overflows() {
    use log0_core::parse_query;
    use log0_core::time::parse_rfc3339_ns;

    // Confirmed panic #1: non-ASCII UTF-8 char boundary at byte 19 + out-of-range dates
    assert_eq!(parse_rfc3339_ns("2024-01-01T00:00:0é"), None);
    assert_eq!(parse_rfc3339_ns("9999-99-99T99:99:99Z"), None);
    assert_eq!(parse_rfc3339_ns("0000-00-00T00:00:00Z"), None);
    assert!(parse_rfc3339_ns("2026-01-01T00:00:00Z").is_some());

    // Confirmed panic #2: histogram 0s division-by-zero and duration overflow
    assert!(parse_query("* | histogram 0s").is_err());
    assert!(parse_query("* | histogram -5m").is_err());
    assert!(parse_query("* | histogram 4611686018427387904m").is_err());

    // Finding #15: topk overflow / zero bound
    assert!(parse_query("* | topk 0 client_ip").is_err());
    assert!(parse_query("* | topk 9999999999999999999 client_ip").is_err());
}

/// Integers of every length, including the longest ones, next to each other in any order.
#[test]
fn integer_columns_round_trip_and_filter_like_a_naive_scan() {
    let mut rng = Lcg(7);
    for case in 0..400 {
        let count = (rng.next() >> 40) as usize % 200 + 1;
        let max_bits = [1, 6, 7, 13, 14, 20, 35, 49, 56, 57, 64][case % 11];
        let nulls = case % 3 == 1;
        let mut column = || -> Vec<Option<i64>> {
            let mut value = || {
                let bits = (rng.next() >> 33) % max_bits + 1;
                let null = nulls && (rng.next() >> 40).is_multiple_of(4);
                let v = (rng.next() ^ (rng.next() >> 32)) >> (64 - bits);
                (!null).then_some((v >> 1) as i64 ^ -((v & 1) as i64))
            };
            (0..count).map(|_| value()).collect()
        };
        let (a, b) = (column(), column());
        let (raw_a, raw_b) = (encode_i64_col(&a), encode_i64_col(&b));
        assert_eq!(decode_i64_col(&raw_a, count).unwrap(), a);

        let ts: Vec<i64> = a.iter().map(|v| v.unwrap_or(i64::MIN)).collect();
        let raw_ts = encode_ts_dod(&ts);
        for n in [count, count / 2, count.min(1), 0] {
            assert_eq!(decode_ts_dod(&raw_ts, n).unwrap(), ts[..n]);
        }
        for cut in 0..raw_a.len() {
            assert!(decode_i64_col(&raw_a[..cut], count).is_err());
        }

        let pick = |col: &[Option<i64>]| col[count / 2].unwrap_or(0);
        for (min_a, min_b) in [(pick(&a), pick(&b)), (i64::MIN, 0), (0, i64::MIN)] {
            let rows = a.iter().zip(&b);
            let expected = rows
                .filter(|(a, b)| a.is_some_and(|a| a >= min_a) && b.is_some_and(|b| b > min_b))
                .count() as u64;
            let got = count_i64_pair_range(&raw_a, &raw_b, count, min_a, min_b).unwrap();
            assert_eq!(got, expected);
        }
    }
}

/// Segments of older versions can hold addresses without a dictionary.
#[test]
fn ip_ranges_agree_across_encodings() {
    let mut rng = Lcg(7);
    let ips: Vec<Option<IpAddr>> = (0..500)
        .map(|_| match rng.next() >> 40 & 3 {
            0 => None,
            1 => Some(Ipv4Addr::new(10, (rng.next() >> 62) as u8, 0, 1).into()),
            _ => {
                let host = (rng.next() >> 62) as u16;
                Some(Ipv6Addr::new(0x2001, 0xdb8 + host, 0, 0, 0, 0, 0, 1).into())
            }
        })
        .collect();
    let ts: Vec<i64> = (0..500).collect();
    let ts_buf = encode_ts_dod(&ts);
    let (plain, dict) = (encode_ip_col(&ips), encode_dict_ip_col(&ips));
    for range in [
        "10.0.0.0/15",
        "10.2.0.1",
        "0.0.0.0/0",
        "2001:db8::/31",
        "2001:db9::1",
        "::/0",
    ] {
        let range = IpRange::parse(range).unwrap();
        let expected = ips[100..400]
            .iter()
            .flatten()
            .filter(|&&ip| range.contains(ip));
        let expected = expected.count() as u64;
        assert!(expected > 0);
        let count = count_ip_cidr_with_ts(&ts_buf, &plain, 500, 100, 400, range);
        assert_eq!(count.unwrap(), expected);
        let count = count_dict_ip_cidr_with_ts(&ts_buf, &dict, 500, 100, 400, range);
        assert_eq!(count.unwrap(), expected);
    }
}
