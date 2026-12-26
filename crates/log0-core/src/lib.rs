// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

mod column;
pub mod encoding;
mod exec;
pub mod fast_json;
pub mod http;
pub mod ingest;
pub mod lifecycle;
pub mod ql;
pub mod query;
pub mod s3;
pub mod segment;
pub mod skip_index;
pub mod store;
pub mod template;
pub mod time;
pub mod types;
pub mod wal;

pub use exec::{Estimate, LINE_FIELD, LINE_FIELDS, row_line};
pub use fast_json::{MAX_ROW_BYTES, ParsedRow};
pub use http::Endpoint;
pub use ingest::{IngestConfig, IngestStats, Ingestor, ingest_ndjson, ingest_ndjson_reader};
pub use lifecycle::{
    CompactReport, DEFAULT_MAX_SPAN_NS, InspectReport, PruneReport, SegmentInfo, compact_segments,
    count_compactable, inspect_database, prune_before,
};
pub use ql::{
    CmpOp, GroupLabel, MAX_QUERY_BYTES, OutputStage, Predicate, QueryOutput, QueryPlan, Series,
    SeriesSpec, parse_query, split_pipeline,
};
pub use query::{Database, QueryOptions, QueryStats, RowOrder};
pub use s3::{ArchiveReport, RemoteSegmentPointer, archive_segments_to_s3};
pub use segment::{
    DecodedBlock, SegmentBuilder, SegmentError, SegmentManifest, SegmentReader, free_name,
};
pub use store::{MaintenanceLock, Trash, empty_trash, lock_for_serving, write_segment};
pub use types::{CellValue, ColumnType, CompressionCodec};
pub use wal::{Wal, WalSync};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, OpenOptions};
    use std::io::{Seek, SeekFrom, Write};

    #[test]
    fn round_trip_and_crc_corruption_break_test() {
        let tmp = std::env::temp_dir().join(format!("log0-core-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let ndjson_path = tmp.join("sample.ndjson");
        let rows = [
            r#"{"ts":"2026-01-01T00:00:01.000000001Z","stream":"edge/caddy","severity":"info","request_id":"550e8400-e29b-41d4-a716-446655440000","client_ip":"198.51.100.77","status":200,"latency_ms":12,"cache_hit":true,"retry_count":1,"msg":"ok"}"#,
            r#"{"ts":"2026-01-01T00:00:02.000000002Z","stream":"edge/caddy","severity":"error","request_id":"needle-0001","client_ip":"2001:db8:1:2::3:4","status":504,"latency_ms":900,"cache_hit":false,"retry_count":"2","msg":"upstream timed out"}"#,
            r#"{"ts":"2026-01-01T00:00:00.500000000Z","stream":"app/api","severity":"warn","request_id":"550e8400-e29b-41d4-a716-446655440001","client_ip":"10.24.1.5","status":403,"latency_ms":5,"msg":"waf blocked"}"#,
        ];
        fs::write(&ndjson_path, rows.join("\n") + "\n").unwrap();

        let seg_root = tmp.join("segs");
        let cfg = IngestConfig {
            max_segment_rows: 100,
            max_segment_bytes: usize::MAX,
            block_rows: 2,
            codec: CompressionCodec::Zstd,
            zstd_level: 3,
            max_columns: 256,
        };
        let stats = ingest_ndjson(&ndjson_path, &seg_root, &cfg).unwrap();
        assert_eq!(stats.rows_ingested, 3);
        assert_eq!(stats.segments_written, 1);

        let reader = SegmentReader::open(&stats.segment_dirs[0]).unwrap();
        assert_eq!(reader.manifest.rows, 3);
        assert_eq!(reader.manifest.blocks.len(), 2);

        // Verify inferred native types
        let col_type = |name: &str| {
            reader
                .manifest
                .columns
                .iter()
                .find(|c| c.name == name)
                .unwrap()
                .col_type
        };
        assert!(matches!(
            col_type("client_ip"),
            ColumnType::IpAddr | ColumnType::DictIpAddr
        ));
        assert_eq!(col_type("request_id"), ColumnType::UuidOrStr);
        assert_eq!(col_type("status"), ColumnType::Int64);
        assert_eq!(col_type("cache_hit"), ColumnType::Bool);
        // retry_count drifted int -> string, must coerce cleanly to string without error
        assert!(matches!(
            col_type("retry_count"),
            ColumnType::DictString | ColumnType::RawString
        ));

        // Decode all blocks and verify every row survived with exact values
        let mut decoded_req_ids = Vec::new();
        let mut decoded_ips = Vec::new();
        for b in 0..reader.manifest.blocks.len() {
            let blk = reader.read_block(b).unwrap();
            let req_col = &blk
                .columns
                .iter()
                .find(|(n, _)| n == "request_id")
                .unwrap()
                .1;
            let ip_col = &blk
                .columns
                .iter()
                .find(|(n, _)| n == "client_ip")
                .unwrap()
                .1;
            for v in req_col {
                decoded_req_ids.push(v.to_lossless_string());
            }
            for v in ip_col {
                decoded_ips.push(v.to_lossless_string());
            }
        }
        decoded_req_ids.sort();
        decoded_ips.sort();
        assert_eq!(
            decoded_req_ids,
            vec![
                "550e8400-e29b-41d4-a716-446655440000",
                "550e8400-e29b-41d4-a716-446655440001",
                "needle-0001",
            ]
        );
        assert_eq!(
            decoded_ips,
            vec!["10.24.1.5", "198.51.100.77", "2001:db8:1:2::3:4"]
        );

        // Break-test: flip 1 bit in data.l0b -> reader MUST fail with checksum/compression error
        let data_file = stats.segment_dirs[0].join("data.l0b");
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&data_file)
            .unwrap();
        let mut byte = [0u8; 1];
        use std::io::Read;
        f.seek(SeekFrom::Start(4)).unwrap();
        f.read_exact(&mut byte).unwrap();
        byte[0] ^= 0xff;
        f.seek(SeekFrom::Start(4)).unwrap();
        f.write_all(&byte).unwrap();
        drop(f);

        assert!(
            reader.read_block(0).is_err(),
            "corrupted data.l0b must be rejected by CRC32/decompressor"
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
