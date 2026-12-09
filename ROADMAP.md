# log0 Roadmap

Single-node, NVMe-first, log-shaped data search engine written in Rust.

## 1. Scope and Constraints

- **Deployment model**: Single-node NVMe / local-first engine (CLI first, lightweight daemon second). Designed to operate deterministically within strict memory ceilings (2-4 GB RSS cap on a 16 GB RAM host, targeting Apple Silicon NEON and x86_64 AVX2).
- **Target workloads**: Dual-class log corpora handled by one unified storage engine:
  1. **Infra / Security / CDN / WAF access logs** (Nginx, Caddy, Cloudflare, DNS, firewall: high cardinality on IP/FQDN/URI/request_id, highly repetitive structure).
  2. **Semi-structured Application JSON logs** (microservices, Kubernetes, continuous schema drift, `trace_id`, free-text messages, stack traces).
- **Benchmark baselines**: Every phase is measured head-to-head against four real systems on identical datasets and hardware:
  - **OpenSearch**
  - **VictoriaLogs**
  - **ClickHouse**
  - **ripgrep** (raw files and `.zst` compressed files)
- **Explicit non-goals (v1)**:
  - No point updates or point deletes (append-only, immutable segments, retention by segment drop).
  - No BM25/TF-IDF relevance scoring or fuzzy natural-language search.
  - No distributed consensus, replication, or cluster shuffle protocol.
  - No full SQL dialect; queries use a minimal pipe language (`filter | stats | topk | histogram | limit`).

## 2. Core Architecture Principles

1. **Physical layout (`(stream_id, ts)` ordering)**:
   - Data is written to immutable segments (target 1M-4M rows), partitioned into micro-blocks (32k-64k rows) sorted by `(stream_id, ts)`.
   - Contiguous streams maximize compression ratios and allow immediate block-level pruning by time and stream.
2. **Three-layer log-shaped storage model (`l0seg`)**:
   - **Fixed envelope**: `ts` (`i64` nanoseconds, delta-of-delta + bitpacking), `stream_id` (`u32`), `severity` (`u8`, RLE).
   - **Segment-local adaptive typed columns**: Schema is inferred per segment with zero DDL and zero cross-segment migration on schema drift. Native types: `IPv4` (`u32`), `IPv6` (`u128`), `i64`, `f64`, `bool`, `dict<string>` (low/medium cardinality), `raw<string>` (high cardinality).
   - **Structural template layer for `_msg`**: Streaming template extraction (Drain-inspired) separates static log templates (`template_id`) from typed variable parameters. Anomalous lines (unique stack traces, malformed payloads) fall back cleanly to `raw_msg`.
3. **Pre-decompression pruning**:
   - Micro-block **Zone maps** (`min`, `max`, null count) for `ts`, numeric, and IP columns.
   - Cache-line-friendly **Split-block Bloom / Ribbon filters** per micro-block on high-cardinality fields (`ip`, `trace_id`, `request_id`, rare tokens).
   - Goal: keep all pruning metadata compact enough to stay resident in RAM/page cache and skip >= 99% of blocks before decompressing payloads.
4. **Vectorized, zero-GC, late-materialization execution**:
   - Predicates evaluate directly on encoded columns (dictionary IDs, bitpacked integers, native IP CIDR bitmasks, `template_id` bitsets).
   - Only surviving row positions are decompressed and materialized.
   - SIMD kernels (NEON/AVX2, `memchr`, vectorized DFA) accelerate substring and regex scans on surviving blocks.

## 3. Verification and Measurement Rules

- **Prediction before measurement**: Every benchmark run starts with a written hypothesis (expected throughput, disk ratio, RSS, and p50/p99 latency) before collecting numbers.
- **Cold and warm runs**: Query latency is always recorded in both cold-cache (OS page cache cleared) and warm-cache states (`p50`, `p95`, `p99`).
- **Exactness oracle**: Every query result from `log0` must match reference outputs from ClickHouse / ripgrep row-for-row and count-for-count.
- **Break-tests**: Every optimization (template pruning, zone maps, Bloom/Ribbon filters, SIMD kernels) must pass a break-test where disabling the optimization produces identical query results while measurably increasing blocks read or latency.

---

## 4. Phased Roadmap

### Phase 0: Benchmark Harness and Ground Truth

Establish the reproducible benchmark suite and measure all four baselines before writing engine storage code.

- **Deliverables**:
  - Deterministic dataset generator producing two realistic corpora:
    - `infra-waf`: access/WAF logs with realistic Zipfian IP/URI distributions, status codes, latencies, user agents, and unique `request_id`s.
    - `app-json`: microservice JSON logs with periodic schema drift (new/dropped fields, type changes), `trace_id`, structured metadata, templated messages, and occasional multi-line stack traces.
  - Standard dataset tiers: `smoke` (1M rows), `dev` (10M rows), `scale` (50M-100M rows).
  - Canonical 10-query benchmark suite:
    - `Q1`: Needle lookup by unique `trace_id` / `request_id` across full time range.
    - `Q2`: Exact IPv4/IPv6 match across full time range.
    - `Q3`: IP CIDR subnet match (`ip in 10.24.0.0/16`) within a 24h window.
    - `Q4`: Static log message phrase match (`"upstream timed out"`).
    - `Q5`: Rare arbitrary substring match (`*deadlock*retry*`).
    - `Q6`: Regex match on URI or message (`^/api/v[12]/orders/[0-9]+$`).
    - `Q7`: Numeric range filter (`latency_ms > 500 AND status >= 500`).
    - `Q8`: High-cardinality `topk(20)` aggregation (`GROUP BY client_ip`).
    - `Q9`: Time-bucket histogram (`count() BY 5m` with stream + severity filter).
    - `Q10`: Multi-field boolean predicate combining stream, time, native numeric, and message filter.
  - Automated harness running and recording ingest rate (MB/s, rows/s), on-disk size (bytes/row), peak RSS, and cold/warm query latencies (`p50`, `p95`, `p99`) for OpenSearch, VictoriaLogs, ClickHouse, and ripgrep (raw + `.zst`).
- **Exit criteria**:
  - Reproducible baseline matrix committed for `dev` (10M rows per corpus) on a 16 GB RAM host.
  - Automated correctness oracle verified across all 10 queries.

### Phase 1: Core Storage Format (`l0seg` v1) and Ingestion Pipeline

Build the immutable columnar segment format and bounded-memory ingestion path.

- **Deliverables**:
  - On-disk `l0seg` v1 specification: atomic segment directory/file layout (`manifest`, `meta`, `columns`, `index`, `templates`) with per-block integrity checksums (xxHash3 / CRC32C).
  - Envelope encoders: `ts` (delta-of-delta + bitpacking), `stream_id` (dictionary + RLE/bitpack), `severity` (RLE).
  - Streaming parsers for NDJSON and common infra access log formats (Nginx/Caddy/Cloudflare JSON/CLF) with zero-copy slicing where possible.
  - Segment-local adaptive type inference and promotion (`IPv4`, `IPv6`, `i64`, `f64`, `bool`, `dict<string>`, `raw<string>`), handling mixed-type schema drift cleanly (fallback to `raw<string>` per column within a segment).
  - Configurable block compression (LZ4 for hot/low-CPU blocks, Zstd for high-ratio blocks) with explicit memory arena cap during ingest.
  - Segment reader with full-scan decoding for bit-exact round-trip verification.
- **Exit criteria**:
  - Ingest 10M rows of both `infra-waf` and `app-json` staying strictly under 2 GB RSS.
  - 100% bit-exact round-trip verification across all rows and fields.
  - Measured ingest MB/s and on-disk bytes/row logged against Phase 0 baselines.

### Phase 2: Structural Template Compression (`_msg` Layer)

Eliminate redundant static text storage and scanning on free-text messages.

- **Deliverables**:
  - Streaming Drain-inspired template extractor scoped per `(segment, stream_id)` with strict cardinality cap (e.g. max 2,048 templates per stream/segment) to prevent template explosion on noisy inputs.
  - Extraction of variable tokens into typed parameter columns (`IPv4`, `i64`, `f64`, `dict<string>`, `raw<string>`) plus compact `template_id` column.
  - Automatic `raw_msg` fallback column for stack traces, unparseable blobs, or overflow lines.
  - Template-level pre-filter: match static phrase predicates against the small template dictionary first, producing a `template_id` bitset before touching row blocks.
- **Exit criteria**:
  - Measurable reduction in `_msg` storage footprint on both corpora vs Phase 1.
  - Break-test verified: disabling template pre-filtering yields identical `Q4` results while reading significantly more bytes.

### Phase 3: Multi-Level Skip Indexes and Pre-Decompression Pruning

Avoid decompressing irrelevant micro-blocks on high-cardinality and range queries.

- **Deliverables**:
  - Micro-block Zone maps (`min`, `max`, null bitmap summary) for `ts`, `i64`, `f64`, `IPv4`, and `IPv6`.
  - Per-block Split-block Bloom filters and/or Ribbon filters for high-cardinality columns (`ip`, `trace_id`, `request_id`, `uri` tokens, `raw_msg` tokens) with tunable target false-positive rate (default <= 1%).
  - Compact segment-level metadata footer and in-memory index cache designed to stay under 100 MB per 100M rows.
  - Pruning planner that evaluates time, stream, zone maps, templates, and Bloom/Ribbon filters in cheapest-first order before issuing any data block read.
- **Exit criteria**:
  - >= 99% micro-block skip rate on `Q1` (UUID), `Q2` (single IP), `Q3` (CIDR), and `Q7` (numeric range) on 10M-row corpora.
  - Break-tests prove zero false negatives against the full-scan oracle across all 10 queries.

### Phase 4: Vectorized Query Engine, SIMD, and Late Materialization

Push per-core scan and aggregation throughput close to hardware limits.

- **Deliverables**:
  - Minimal pipe query language parser and logical/physical planner (`filter | stats | topk | histogram | sort | limit`).
  - Encoded-column predicate pushdown:
    - Dictionary ID lookup and bitset matching without string allocation.
    - Bitpacked integer/timestamp range filtering.
    - Native `u32`/`u128` CIDR bitmask evaluation for IPv4/IPv6.
  - Late materialization pipeline: maintain compact selection vectors (`u16` block row indices) and decode output columns only for surviving rows.
  - SIMD-accelerated scanning (NEON on Apple Silicon, AVX2 on x86_64) via `memchr` and vectorized substring/regex engines for `Q5` and `Q6` on blocks surviving pruning.
  - Vectorized, bounded-memory `GROUP BY`, `topk`, and time-histogram aggregators (explicit memory cap with spill or two-phase merge).
  - Multi-threaded segment/block execution using a bounded work-stealing pool.
- **Exit criteria**:
  - All 10 queries (`Q1`-`Q10`) pass 100% exactness check against the Phase 0 oracle.
  - Full cold and warm benchmark report comparing `log0` against OpenSearch, VictoriaLogs, ClickHouse, and ripgrep.

### Phase 5: CLI (`log0`), Compaction, and Segment Lifecycle

Turn the core engine into a reliable local-first tool with crash safety and lifecycle management.

- **Deliverables**:
  - `log0` CLI subcommands:
    - `log0 ingest`: read from stdin, files, globs, `.gz`/`.zst` streams with backpressure and memory cap.
    - `log0 query`: execute queries with table, NDJSON, or CSV output and `--explain` (blocks scanned vs pruned, bytes read, timings).
    - `log0 inspect`: print segment inventory, column types, compression ratios, template stats, and skip-index sizes.
    - `log0 compact`: merge small segments into target-size segments (1M-4M rows), rebuilding tight Ribbon filters and merged dictionaries.
    - `log0 prune`: instant segment-level TTL retention deletion.
  - Crash-safe manifest commits (atomic rename + fsync) and write-ahead log (WAL) for unsealed ingest buffers.
- **Exit criteria**:
  - `kill -9` crash-recovery tests during ingest and compaction produce zero corrupt segments and zero silent data loss on committed batches.
  - `--explain` reports exact block pruning and I/O byte counters verified against OS I/O stats.

### Phase 6: Live Ingestion Daemon and Ecosystem Adapters

Enable continuous ingestion and drop-in replacement for single-node Loki/OpenSearch setups.

- **Deliverables**:
  - `log0 serve`: single-binary daemon with bounded ingest ring buffer and configurable flush visibility interval (default 1-5 seconds).
  - Ingestion protocols:
    - HTTP NDJSON batch ingest
    - OTLP/HTTP logs
    - Syslog (UDP/TCP)
    - Loki-compatible push endpoint (`/loki/api/v1/push`) for Vector, Alloy, Promtail, and Fluent Bit compatibility
  - HTTP query API with streaming responses and basic Prometheus `/metrics` endpoint (ingest rate, segments, RSS, query p99, block skip ratio).
- **Exit criteria**:
  - Sustained mixed workload test (continuous live ingest + concurrent `Q1`-`Q10` queries) on a 16 GB RAM host maintaining stable p99 latency and RSS below the configured ceiling.

### Phase 7: Scale Validation (100M+ Rows), Fuzzing, and Release Readiness

Validate behavior at production single-node scale and harden against adversarial inputs.

- **Deliverables**:
  - Scale benchmarks at 50M and 100M rows (cold and warm) against all four baselines.
  - Continuous fuzzing (`cargo-fuzz`) for log parsers, template extractor, query parser, and `l0seg` binary decoder.
  - Property-based tests for all column encoders, skip filters, and CIDR/range predicates.
  - Hard memory-limit stress tests (`cgroup` / `ulimit` at 2 GB and 4 GB RSS).
  - Complete operator documentation derived strictly from verified code and measured benchmark artifacts.
- **Exit criteria**:
  - Zero crashes or panics under fuzzing and malformed input suites.
  - Published reproducible benchmark report with raw logs and scripts.

---

## 5. Initial Hypothesis Targets (To Validate Against Phase 0)

These are engineering targets to test, not measured claims. Every target will be revised or confirmed against Phase 0 ground truth.

| Metric | Target Direction vs Baselines |
| :--- | :--- |
| Peak RSS (10M-100M rows, single node) | <= 2-4 GB hard ceiling (10x-30x lower than OpenSearch; competitive with or lower than VictoriaLogs) |
| On-disk footprint | <= 1.0x of VictoriaLogs; 5x-15x smaller than OpenSearch; competitive with Zstd-compressed ClickHouse |
| Ingest throughput (single node) | >= 200-500 MB/s raw input across cores without GC stalls |
| `Q1` / `Q2` / `Q3` (needle UUID, IP, CIDR) | Sub-100ms warm, sub-500ms cold via >= 99% micro-block pruning |
| `Q4` (static phrase) | Sub-50ms warm via template dictionary pre-filtering |
| `Q5` / `Q6` (rare substring / regex) | Beat OpenSearch/VictoriaLogs on pruned blocks; stay within 1.5x of `ripgrep` per-core scan rate on unpruned blocks |
| `Q7` / `Q8` / `Q9` (numeric range, top-k, histogram) | Beat VictoriaLogs on native typed columns; stay competitive with ClickHouse on single-node NVMe |

## 6. Key Technical Risks and Mitigations

| Risk | Failure Mode | Mitigation |
| :--- | :--- | :--- |
| Template explosion | Noisy or high-entropy messages generate thousands of useless templates, hurting CPU and RAM | Hard per-segment template cap (e.g. 2,048) with automatic fallback to `raw_msg` |
| Skip-index false positives | Undersized Bloom filters fail to prune blocks on 100M+ rows, causing full scans | Dynamic filter sizing per block based on actual distinct count; prefer Ribbon filters on immutable compacted segments |
| Schema-drift column explosion | High-cardinality dynamic JSON keys (e.g. user IDs as JSON keys) create thousands of sparse columns | Per-segment column count cap; overflow low-frequency dynamic keys into a single structured `extra_kv` column |
| Cold-cache random I/O | Too many tiny file reads per query destroy NVMe latency | Pack column chunks and skip metadata contiguously per segment; batch reads with `preadv` / prefetching |
| High-cardinality `GROUP BY` OOM | `topk` over millions of distinct IPs or URIs exceeds the 2-4 GB RSS cap | Bounded hash tables with streaming heavy-hitter sketches (SpaceSaving / Misra-Gries) or disk spill for exact mode |
