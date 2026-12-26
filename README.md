# log0

**Fast, tiny, zero-config log search in a single small binary (~5 MB download).**

`log0` stores and searches hundreds of millions of log lines on one machine without a cluster, without schemas, and without gigabytes of RAM. It compresses 42 GB of raw JSON logs down to **3.5 GB on disk**, indexes files at over **600,000 lines per second** on an Apple M4, and answers searches in **milliseconds** while staying under **500 MB of memory**.

It drops straight into your existing tools: **Grafana**, **OpenObserve**, **Vector**, **Fluent Bit**, **OpenTelemetry**, **Caddy**, **Nginx**, **Syslog**, **S3 / Garage**, and **AI agents via MCP**.

![Ingestion speed, disk space, and response time of log0 1.2.0, VictoriaLogs, ClickHouse, and OpenSearch](bench/log0-1.2.0-comparison.svg)

---

## Why log0?

Most teams end up stuck between two bad choices for logs:

1. **Heavy search clusters** (Elasticsearch, OpenSearch) that eat gigabytes of RAM, need schema tuning, and turn small servers into full-time maintenance work.
2. **Raw files and `grep` / `ripgrep`** that are simple to store, but painfully slow when you need to search 40 GB of compressed `.zst` logs during an outage.

`log0` is built to give you the simplicity of local files with the speed of a dedicated search engine:

- **One binary, zero dependencies**: copy `log0` onto a Linux or macOS machine and run it. No JVM, no ZooKeeper, no coordinator nodes.
- **No schema setup**: send JSON, Nginx/Apache/Caddy access logs, Syslog, or plain text. `log0` detects formats and field types automatically, even when your log schema changes over time.
- **Keep your existing stack**: run `log0` alongside your current logging setup (shadow shipping, incident-response archive search, or directly under Grafana).
- **Scale when you actually need to**: fan out queries across multiple independent `log0` nodes with `--peers`, or offload old data to S3 / Garage with `log0 archive` while keeping fast local indexes.

---

## Try It in 60 Seconds

### Option 1: Full UI with Grafana (1 command)

```bash
cd examples/grafana-stack
docker compose up -d --build
```

Open `http://127.0.0.1:3000`. Grafana comes pre-configured with `log0` as a Loki datasource and a live log dashboard. See [examples/grafana-stack/README.md](examples/grafana-stack/README.md) for sample `curl` commands.

### Option 2: Search Existing Log Files (faster than `zgrep` / `ripgrep`)

```bash
# 1. Index a plain, .zst, or .gz log file once (~600k lines/sec)
log0 ingest --db ./ir-db /var/log/caddy/access.log.zst

# 2. Search in milliseconds (50x - 1000x faster than rg / rg -z)
log0 query --db ./ir-db 'msg~"upstream timed out" | count' --explain
log0 query --db ./ir-db 'status>=500 | topk 20 client_ip' --explain
log0 query --db ./ir-db 'severity=error | histogram 5m'
```

### Option 3: Live Server (HTTP, Grafana, Elastic `/_bulk`, OTLP, Syslog)

```bash
# Local loopback (no auth)
log0 serve --db ./my-logs --listen 127.0.0.1:9420 --syslog-udp 127.0.0.1:5514

# Network-exposed with optional constant-time Bearer auth (protects all routes except /health)
LOG0_AUTH_TOKEN="your-secret-token" log0 serve --db ./my-logs --listen 0.0.0.0:9420
```

> Security note: for internet-facing or untrusted networks, always enable `--auth-token` (`LOG0_AUTH_TOKEN`) and terminate TLS via a reverse proxy (Caddy/Nginx) or private mesh (Tailscale/WireGuard). As a client, `log0` speaks HTTPS to S3, OpenObserve, and `--peers`, and trusts the certificate authorities of the system. For a private one, set `SSL_CERT_FILE`. With `http://`, tokens and logs travel in the clear: use it only on networks you trust.

Send logs via any standard protocol (compressed with `gzip`, `zstd`, `deflate`, or `snappy` if you like):

| Protocol | Endpoint | Works With |
| :--- | :--- | :--- |
| NDJSON / CLF / Plain text | `POST /insert/ndjson` | `curl`, Vector, Fluent Bit |
| Elasticsearch / OpenSearch Bulk | `POST /_bulk`, `POST /{index}/_bulk`, `POST /api/{org}/_bulk` | Filebeat, Logstash, Vector, Fluent Bit |
| OpenObserve JSON / Multi / OTLP | `POST /api/{org}/{stream}/_json`, `/_multi`, `/api/{org}/v1/logs` | OpenObserve shippers, Alert Webhooks |
| Loki push (protobuf or JSON) | `POST /loki/api/v1/push` | Promtail, Alloy, Vector, Fluent Bit |
| Loki queries | `/loki/api/v1/query_range`, `/query`, `/labels`, `/label/{name}/values`, `/series` | Grafana, `logcli` |
| OpenTelemetry Logs | `POST /v1/logs` (OTLP/HTTP, protobuf or JSON) | OTel Collector and SDKs |
| Syslog | UDP `:5514` | `rsyslog`, firewalls, routers |
| Prometheus Metrics | `GET /metrics` | Prometheus, VictoriaMetrics |
| AI Agents (MCP) | `log0 mcp --db ./my-logs` | Claude, Cursor, Antigravity |

Ready-to-copy configs for **Vector**, **Fluent Bit**, **Promtail**, **Alloy**, **Filebeat**, **Logstash**, **OTel Collector**, **Caddy**, and **rsyslog** (including shadow/mirror setups) are in [examples/shippers/](examples/shippers/). With `--auth-token`, clients that cannot send a bearer token send it as the password of a user with any name.

### Query Language

```text
status>=500 stream=edge/caddy                      # terms are ANDed
severity=error OR (status=404 uri=~"^/api/")       # OR, parentheses, regular expressions
msg~"timed out" NOT client_ip in 10.0.0.0/8        # phrases, IPv4 and IPv6 ranges, negation
status!=200 ts>=2026-01-01T00:00:00Z | topk 10 uri # then: count, topk, histogram 5m, limit 50
```

A query has at most one stage after the filter. `log0 query --format csv` or `ndjson` gives output for other programs.

A negated term matches exactly the rows that the term does not, including those without the field.

Grafana and `logcli` use LogQL. `log0` supports stream selectors, line filters, label filters, `| json` and `| logfmt` (fields are extracted when rows arrive), `count_over_time`, `rate`, aggregations, and arithmetic. It answers with an error to what it does not support, such as `| line_format`, `| unwrap`, or live tailing. Every field can be used as a label.

---

## Durability and Retention

- **Nothing acknowledged is lost**: `log0 serve` answers an ingestion request once its rows are on disk in a write-ahead log. After a crash or power failure, the next start recovers them, exactly once. If it cannot store rows, for example on a full disk, it answers `503` and shippers retry. Syslog over UDP has no acknowledgements, so it can still lose messages.
- **Trade durability for speed** with `--wal-sync os` (safe if the process crashes, not on power failure) or `--wal-sync off`. With the default, `always`, shippers that send one request at a time gain the most from larger batches.
- **Delete old data** with `log0 serve --retention 30d`, or once with `log0 prune --db ./my-logs --older-than 30d`. Objects archived to S3 are deleted too, five minutes later while `serve` is running, so that queries in progress can finish. Whole segments are dropped, so some rows stay a little longer.
- **One `serve` per directory**, but `log0 ingest`, `compact`, `prune`, `archive`, and `query` can run next to it. New rows become visible to queries, also in `serve`, within `--flush-secs`.
- **Limits.** One request may take up to 512 MiB of memory once parsed, or it gets a 413, and one row up to 16 MiB. Requests wait when those in progress reach the total. Requests of more than about 16 MiB are processed one at a time. Normal shippers stay far below this, but many of the largest requests at once brought `serve` to 3.3 GB in tests, so the systemd unit and the Helm chart allow 4 GB.
- **A damaged segment does not stop the rest.** Queries skip it with a warning, and `log0_segments_unreadable` in `/metrics` counts it.

To follow a file without a shipper, use `tail -F app.log | log0 ingest --db ./my-logs -`.

---

## Install

### Prebuilt Binaries

Download the latest release tarball and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/fabriziosalmi/log0/releases) for:
- Linux `x86_64` (`x86_64-unknown-linux-gnu`)
- Linux `arm64` (`aarch64-unknown-linux-gnu`)
- macOS Apple Silicon (`aarch64-apple-darwin`)

### Docker (Distroless, Non-Root, ~60 MB)

```bash
docker run --rm -p 127.0.0.1:9420:9420 -p 127.0.0.1:5514:5514/udp \
  -v log0-data:/data ghcr.io/fabriziosalmi/log0:1.2.0
```

This is reachable from the same machine only. To open it to the network, remove `127.0.0.1:` and set a token with `-e LOG0_AUTH_TOKEN=...`.

The image holds the binaries of the release, for `amd64` and `arm64`. To build it from source, use `docker build -t log0:local .`

### Build from Source

Requires Rust 1.89+ (Edition 2024):

```bash
cargo build --release -p log0-cli
./target/release/log0 --help
```

### Production Deployment Assets

- **systemd (hardened)**: [deploy/systemd/log0.service](deploy/systemd/log0.service)
- **Kubernetes / Helm**: [deploy/helm/log0/](deploy/helm/log0/)
- **Homebrew formula**: [deploy/homebrew/log0.rb](deploy/homebrew/log0.rb)
- **OpenObserve bidirectional stack**: [examples/openobserve-stack/](examples/openobserve-stack/) (`log0 serve` OpenObserve-compatible ingestion + `log0 export` with `zstd` to OpenObserve `/_multi`)

---

## Scaling Out (Without a Complex Cluster)

### Multi-Node Queries (`--peers`)

Run independent `log0` nodes close to your servers and query them together from any node:

```bash
log0 serve --db ./node1 --listen 0.0.0.0:9420 --peers node2:9420,node3:9420
```

Queries, from Grafana too, fan out in parallel and merge deterministically (`count`, `topk`, `histogram`, and chronological `rows`). If a peer is unreachable, responses explicitly flag `"partial": true` and list `failed_peers` (or return HTTP `502` with `--peer-strict`).

### S3 Cold Tiering (`log0 archive`)

Offload immutable segment payloads to any S3-compatible store (verified against **Garage S3**) while keeping tiny local indexes (`manifest.json` + `index.l0i`):

```bash
LOG0_S3_ACCESS_KEY_ID=... LOG0_S3_SECRET_ACCESS_KEY=... \
  log0 archive --db ./my-logs --s3-endpoint http://127.0.0.1:3900 --s3-bucket log0-cold --s3-region garage
```

For AWS, use `--s3-endpoint https://s3.eu-west-1.amazonaws.com --s3-region eu-west-1`. The usual `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and `AWS_SESSION_TOKEN` work too.

Copies of an archived database share its S3 objects: pruning or compacting one copy deletes objects that the others still need.

In end-to-end tests against Garage S3 (1M rows), `log0 archive` freed **93.6% of local NVMe space** while answering `Q1`-`Q10` with **10/10 exactness** and cutting S3 egress by up to **99.7%** (reading only `98 KiB` for phrase queries via HTTP `Range` requests).

---

## Benchmarks

### log0 1.2.0 Against Other Engines (1,000,000 Rows, 4-Core Linux VM)

Each engine ran alone in Docker with the same limits, and was used over HTTP by the same client. Every answer was checked. Method and all queries: [bench/RESULTS_1.2.0.md](bench/RESULTS_1.2.0.md).

| | log0 1.2.0 | VictoriaLogs 1.56.0 | ClickHouse 26.12.6 | OpenSearch 3.10.1 |
| :--- | :---: | :---: | :---: | :---: |
| Ingest (rows/s) | **404k** | 178k | 264k | 25k |
| On disk (bytes/row) | **38.8** | 61.7 | 73.6 | 275.0 |
| Peak memory (MiB) | 586 | **366** | 393 | 2136 |
| Mean of Q1-Q10 | **2.3 ms** | 18.6 ms | 9.0 ms | 5.0 ms |

By default, `log0` and OpenSearch sync each request to disk before they confirm it. ClickHouse and VictoriaLogs do not.

The results below are from version 1.0.0, before the write-ahead log, on Apple M4 machines. They are measured on deterministic corpora (`SplitMix64`, seed `42`) and verified **10/10 exact** against a streaming reference oracle (`log0-bench oracle`).

### Version 1.0.0: 1,000,000 Rows (Apple M4 Pro, HTTP Loopback)

Corpus: `infra-waf-smoke` (`432.9 MiB` raw NDJSON). Full tables, 3-epoch schema-drift `app-json` results, and pruning break-tests in [bench/RESULTS_SMOKE.md](bench/RESULTS_SMOKE.md).

| Metric / Query (warm p50) | `log0` (in-proc / HTTP) | VictoriaLogs | ClickHouse | OpenSearch | `ripgrep` (raw) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Ingest (rows/s) | **640k / 582k** | 249.5k | 371.9k | 28.2k | N/A |
| On-disk (B/row) | **38.7** (11.7x) | 61.5 | 79.9 | 237.7 | 453.9 |
| Q1 (needle UUID) | **0.19 / 0.42 ms** | 4.55 ms | 6.76 ms | 1.98 ms | 48.4 ms |
| Q4 (static phrase) | **0.38 / 0.61 ms** | 29.50 ms | 8.29 ms | 2.55 ms | 46.3 ms |
| Q6 (URI regex) | **0.56 / 0.71 ms** | 32.44 ms | 8.40 ms | 3.48 ms | 43.8 ms |
| Q8 (`topk(20)` IP) | **1.54 / 3.63 ms** | 42.73 ms | 13.26 ms | 4.21 ms | N/A |
| Q10 (multi-field bool) | **0.74 / 0.98 ms** | 7.11 ms | 3.24 ms | 5.94 ms | N/A |

### Version 1.0.0: Single-Node Scale, 50M and 100M Rows on 16 GB RAM (Apple M4)

Streamed directly via OS pipe. Full tables and Linux `POSIX_FADV_DONTNEED` cold-cache CLI results (`Q1`-`Q10` all `3.7 - 9.8 ms`) in [bench/RESULTS_SCALE.md](bench/RESULTS_SCALE.md).

| Metric | 50,000,000 Rows | 100,000,000 Rows |
| :--- | :---: | :---: |
| Raw NDJSON stream | 21.14 GiB | 42.27 GiB |
| On-disk `l0seg` v2 | **1.77 GiB** (`38.07 B/row`, 11.92x) | **3.54 GiB** (`37.97 B/row`, 11.95x) |
| Sustained ingest | **593k - 629k rows/s** | **620.5k rows/s** (268.6 MiB/s) |
| Peak memory footprint | **515.1 MiB** (`0 swaps`) | **499.2 MiB** (`0 swaps`) |
| Q1 (needle UUID, p50) | **0.20 ms** (99.87% pruned) | **0.18 ms** (99.87% pruned) |
| Q4 (static phrase, p50) | **10.24 ms** (4.8 MiB read) | **20.80 ms** (9.6 MiB read) |
| Q8 (`topk(20)` IP, p50) | **45.19 ms** | **87.26 ms** |

---

## How It Works (Under the Hood)

- **Immutable columnar segments (`l0seg` v2)**: rows are sorted by `(stream_id, ts)` into 65,536-row micro-blocks, compressed per column with Zstd/LZ4, and verified with hardware-accelerated CRC32 on every read.
- **Adaptive column encoding**: IPs are stored as native binary or per-block dictionaries (`DictIpAddr`), UUIDs as 16-byte raw values, and repeated log messages/URIs as lossless structural templates (`TemplatedMsg`).
- **Pre-decompression pruning**: zone maps, 256-bit Split-block Bloom filters, and sound template pre-filters skip up to 99.9% of blocks before decompressing a single byte.
- **Zero-allocation execution**: `mmap` reads, thread-local Zstd decompressors, and parallel `rayon` `try_fold`/`try_reduce` aggregations.

---

## Verification, Contributing, and License

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --release --workspace
```

- Contributing guidelines: [CONTRIBUTING.md](CONTRIBUTING.md)
- Security policy: [SECURITY.md](SECURITY.md)
- Code of Conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- License: [Apache-2.0](LICENSE)
