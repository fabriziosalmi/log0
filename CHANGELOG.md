# Changelog

All notable changes to `log0` are documented in this file.

## [1.0.0] - 2026-12-09

Initial public release of `log0`: a single-node, NVMe-first, log-shaped data search engine written in Rust.

### Storage and Query Engine (`log0-core`)
- Immutable `l0seg` v2 columnar segments (`data.l0b`, `index.l0i`, atomic `manifest.json` with `sync_all()` fsync) sorted by `(stream_id, ts)` in 65,536-row micro-blocks with per-chunk CRC32 verification.
- Zero-DDL segment-local adaptive typing: `IpAddr`, `DictIpAddr` (per-block binary IP dictionary), `UuidOrStr`, `Int64`, `Float64`, `Bool`, `DictString`, `RawString`, `TemplatedMsg`, and a 256-column `extra_kv` overflow cap.
- Lossless structural template compression on `msg` and `uri` with sound substring and regex pre-filtering.
- Pre-decompression pruning via micro-block zone maps (`ts`, numeric, IPv4, `stream_ids_present`) and 256-bit Split-block Bloom filters.
- Zero-copy `mmap` reads, thread-local Zstd `Decompressor`, zero-allocation column scanners, `FxHashMap` parallel `try_fold`/`try_reduce` aggregations, and zero-`BTreeMap` parallel parsing (auto-detecting NDJSON, Apache/Nginx/Caddy CLF, and plain text).
- Crash-safe atomic segment compaction (`log0 compact` and background auto-compaction in `log0 serve`), instant segment TTL pruning (`log0 prune`), and S3 cold tiering (`log0 archive` with pure-Rust SigV4 and transparent HTTP `Range` chunk reads verified against Garage S3).
- Hardening test suite: binary decoder and query parser fuzzing, lossless edge-case property tests, and pruning break-tests.

### CLI, Live Daemon, Integrations, and Distribution (`log0-cli`)
- Single-binary CLI (`log0`): `ingest`, `query` (`table`, `ndjson`, `csv`, `--explain`), `inspect`, `compact`, `prune`, `archive`, `serve`, and `mcp`.
- Live daemon (`log0 serve`): `/insert/ndjson`, `/_bulk` (Elasticsearch/OpenSearch shim), OpenObserve-compatible `/api/{org}/{stream}/_json`, `/_multi`, `/api/{org}/_bulk`, `/api/{org}/v1/logs`, `/loki/api/v1/push`, `/v1/logs` (OTLP/HTTP JSON), Syslog UDP, transparent `gzip`/`zstd` HTTP decoding, Grafana Loki Query API (`/loki/api/v1/labels`, `/label/{name}/values`, `/query_range`), `/query`, `/metrics` (Prometheus), `/health`, `/internal/flush`, `/internal/compact`, and stateless multi-node fan-out (`--peers`).
- Edge-to-central OpenObserve export (`log0 export`): streams full or filtered local DBs to OpenObserve `POST /api/{org}/{stream}/_multi` with `zstd` compression and Basic Auth from environment variables (verified live against `public.ecr.aws/zinclabs/openobserve:latest`).
- Native stdio MCP server (`log0 mcp`) exposing `log0_inspect`, `log0_templates`, and `log0_query` over JSON-RPC 2.0.
- Drop-in adoption assets: one-command Grafana + `log0` Docker Compose stack (`examples/grafana-stack/`), shipper recipes (`examples/shippers/` for Vector, Fluent Bit, OTel Collector, Caddy, rsyslog), distroless non-root `Dockerfile`, hardened `systemd` unit, minimal Helm chart, Homebrew formula, and multi-platform release workflow.
