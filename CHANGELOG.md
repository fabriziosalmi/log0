# Changelog

All notable changes to `log0` are documented in this file.

## [Unreleased]

## [1.3.0] - 2026-12-26

Databases of versions 1.0.0 to 1.2.0 work as they are. Logs that are already stored do not get the new fields.

Queries with pipe stages that were ignored now fail: see "Fixed" before you upgrade dashboards and scripts.

### Added
- HTTPS to S3, OpenObserve, and `--peers`, for example `--s3-endpoint https://s3.eu-west-1.amazonaws.com`. `log0` trusts the certificate authorities of the system, or those in `SSL_CERT_FILE`. The download grows from about 3 to 5 MB. `log0 serve` itself still needs a reverse proxy for HTTPS.
- Temporary S3 credentials, with `AWS_SESSION_TOKEN` or `LOG0_S3_SESSION_TOKEN`.
- IPv6 ranges, in the query language (`client_ip in 2001:db8::/32`) and in LogQL (`ip("2001:db8::/32")`). A single address works too, with or without a prefix length. IPv4 ranges do not match IPv6 addresses such as `::ffff:10.0.0.1`.
- Syslog messages have the fields `host`, `app`, and `pid`, in both common formats (RFC 5424 and RFC 3164), and the time that the sender states if it is complete. `msg` is still the whole message.
- Access logs have the fields `user`, `referer`, and `user_agent`.

### Fixed
- Access log lines of requests that are not HTTP, empty, or with a quote in the URI were stored as plain text, without a status and with the time of ingestion. Those are often the requests of scanners.
- Responses of S3 and peers that end early are an error, also if they are chunked.
- S3 endpoints and peers can be IPv6 addresses, as in `http://[::1]:3900`.
- `log0 query` printed only the first 20 buckets of a histogram.
- Pipe stages and arguments that a query cannot use are an error. They were ignored, which gave the answer to another question: `* | topk 5 uri | limit 2` returned rows, and `* | count by uri` the total. `log0 export --query` ignored every stage, and exported all matching rows.
- `log0 serve --help` printed the value of `LOG0_AUTH_TOKEN`.
- `log0 query --format csv` printed rows as JSON. They are now CSV, with a column for each field.
- `log0 query ... | head` ended with a panic.
- `--max-segment-rows 0` and similar options wrote a segment for each row. They are now rejected, like levels of zstd outside 1-22.
- Error messages are plain text instead of Rust structures, and name the file, database, or address that they are about.
- `LICENSE` is the official text of Apache-2.0, which GitHub and license scanners recognize. It was abridged in places. `NOTICE` is now in the release archives, and both files are in the images.

### Changed
- Requests to S3 use open connections again. Each used to open its own. With a simulated round trip of 20 ms, a query with 18 requests takes 134 ms instead of 389 over HTTPS, and 133 instead of 257 over HTTP.
- `/insert/ndjson` and `/internal/flush` send their JSON as `application/json`, and a 401 has a `WWW-Authenticate` header.
- `/metrics` has a description of each metric.
- The example Compose stacks are reachable from the same machine only.
- The Helm chart meets the "restricted" Pod Security Standard, and does not mount a service account token.
- Every option has a description in `--help`.

## [1.2.0] - 2026-12-25

Databases of versions 1.0.0 and 1.1.0 work as they are, and so does the write-ahead log that a crash of 1.1.0 leaves behind. The opposite does not hold: if you go back to 1.1.0, stop the server cleanly first. Otherwise 1.1.0 sets the new log aside as damaged, without deleting it.

### Changed
- Ingestion over HTTP is about three times as fast: 366-441k rows/s instead of 128-142k in the comparison of `bench/run_baselines.py`, on 4 cores with an fsync per request. Segments are written in the background while the next one fills, so requests no longer wait up to a second for them. The write-ahead log is compressed by several threads, and the memory allocator is mimalloc.
- `serve` uses about 20% more memory at its peak during ingestion (590 MiB instead of 490 in the same comparison), because two buffers can be in memory. Buffers over 256 MiB are still written one at a time.
- Queries are faster, above all `topk` on text (`* | topk 10 uri` over a million rows: 44 ms instead of 157), `topk client_ip` with a filter (5 ms instead of 17), and filters on integers (25-35% less time).

## [1.1.0] - 2026-12-24

Databases of version 1.0.0 work as they are. See "Changed" before you upgrade.

### Added
- Metric queries in the Loki API: `count_over_time` and `rate` with `offset`, `sum`, `min`, `max`, `avg`, `count`, `topk`, and `bottomk` with `by` or `without`, arithmetic, and comparisons. Grafana graphs, the log volume in Explore, and the connection test of the data source work.
- LogQL: `!=`, `!~`, `|= "a" or "b"`, numeric and `ip()` label filters, `and`, `or`, and parentheses. Unsupported stages are still rejected with an error that names them.
- Loki API: `/query`, `/series`, `/index/stats`, `POST` requests, values of every label (only `stream` and `severity` had them), within the time range and query asked for, and fields as structured metadata.
- Loki API queries include the data of `--peers`. Peers that fail are reported in `warnings`, or with a 502 with `--peer-strict`.
- A "Logs by severity" graph in the example Grafana dashboard.
- Protobuf in the Loki push API (with Snappy) and in OTLP/HTTP, which are the defaults of Promtail, Alloy, Vector, and every OpenTelemetry SDK. Only JSON was accepted.
- Elasticsearch clients: `GET /`, `/{index}/_bulk`, and one entry per document in `_bulk` responses. Filebeat and Logstash need them to ship at all. Documents without a `stream` get the name of their index.
- `Basic` and `ApiKey` credentials, whose password is compared with `--auth-token`, for clients that cannot send a bearer token.
- Request bodies in `deflate` and `snappy`, and HTTP/2 without TLS.
- Lines in JSON or logfmt pushed through the Loki API have their fields extracted, as `| json` and `| logfmt` do in Loki, so they can be queried.
- OTLP: `span_id`, `event_name`, resource and scope attributes, and nested values as plain JSON.
- `log0 serve --retention 30d` drops segments once all their rows are older than the given age. `log0 prune --older-than 30d` does it once.
- Write-ahead log in `serve`: an ingestion request is acknowledged once its rows survive a crash, and they are recovered at the next start, exactly once. `--wal-sync always|os|off` trades durability for speed. Concurrent requests share an fsync.
- `log0 ingest -` stores rows every `--flush-secs` (default 5), and on Ctrl-C or SIGTERM, so it can follow a live stream (`tail -F app.log | log0 ingest --db logs -`).
- Metrics `log0_wal_errors_total`, `log0_rejected_rows_total`, `log0_buffered_rows`, and `log0_segments_unreadable`.
- Query language: `!=`, `!~`, `!=~`, `NOT`, `OR`, parentheses, `not in`, and `not contains`. A negated term is the exact complement, so rows without the field match it.
- Container images for `amd64` and `arm64` at `ghcr.io/fabriziosalmi/log0`, which the Helm chart already referred to.
- `extraEnv` in the Helm chart, and `/etc/log0/environment` for the systemd unit, for example for `LOG0_AUTH_TOKEN`.

### Fixed: segments lost, duplicated, or hidden
- A crash or an error during compaction could leave rows both in the merged segment and in its sources, or in neither. A merged segment now replaces its sources in one atomic step.
- `log0 serve`, `log0 ingest`, and `log0 compact` can share a database directory: maintenance is serialized by a file lock, segment names are never reused, and `serve` picks up changes made by other processes within `--flush-secs`.
- Segments are fsynced, with their directories, before they become visible. A failed flush in `serve` keeps its rows and is retried instead of dropping them.
- `prune` left the S3 objects of archived segments behind forever. It now deletes them, and tries again later if S3 is unreachable.
- Databases archived to the same bucket and prefix could overwrite each other's objects. Object keys now include a hash of the content.
- S3 prefixes with spaces or special characters failed to authenticate, and connections to an unreachable S3 host could hang for minutes.
- Temporary directories left by a crash are cleaned up.
- Compaction no longer merges segments far apart in time (more than a day), which made `prune` keep old rows.
- One unreadable segment no longer stops `serve`, compaction, or `prune`. Queries skip it with a warning. `log0 export` to OpenObserve refuses to run instead of exporting a part.
- S3 objects of removed segments were deleted under running queries. They are now kept for five minutes while the database is served.
- A crash during an upload to S3, or the compaction of a half-archived segment, left its object behind.

### Changed
- Labels in the Loki API follow the rules of LogQL: a missing label is the empty string, names have underscores in place of other characters (`http.method` is `http_method`), and line filters apply to the line shown, whichever field it comes from. A `limit` above 5000 is an error instead of being lowered silently.
- Rows from the Loki API, OTLP, and `_bulk` that do not state a severity get one inferred from the line, as plain text always did.
- A request with an unknown `Content-Encoding` is rejected instead of being stored as garbage.
- Invalid UTF-8 in NDJSON and `_bulk` requests is replaced instead of failing the whole request.
- `serve` answers 503, which shippers retry, when it cannot store rows (for example on a full disk). It used to answer 200 and drop them.
- `serve` refuses to start on a database directory that another `serve` is using.
- Memory is bounded: a request that would take over 512 MiB once parsed gets a 413, requests wait when those in progress reach the total, bodies must arrive within 60 seconds, rows are limited to 16 MiB, and segments are also closed by size. A small compressed request could exhaust the memory of the machine.
- Large requests are processed one at a time, so that the memory needed does not grow with the number of CPUs. The systemd unit and the Helm chart allow 4 GB instead of 2.
- Fields extracted from a line pushed through the Loki API are limited to 1024.
- Queries are limited to 64 KiB, and rows returned over HTTP to 1,000,000. LogQL is limited to 64 operators, 16 ranges, and 32 grouping labels. A long chain of operators could crash the server.
- Unknown escapes in LogQL strings are an error, as in Loki.
- `| stats` accepts only `count()`. Anything else returned the row count.
- Queries outside the Q1-Q10 fast paths read only the columns they need, prune with zone maps, Bloom filters, and templates, run in parallel, and build rows only for the final `limit`. On the 1M-row corpora, on 4 cores, typical ad-hoc filters went from about 1.1 s to 1-60 ms.
- `--explain`, `/query`, and MCP report the chunks and bytes actually read by those queries.
- Queries in `serve` run on snapshots: they no longer block, and are not blocked by, flushes and compactions. Compaction runs in the background.
- Segment directories are named `seg_<nanoseconds>_<pid>_<n>` instead of `seg_NNNNNN`. Existing ones keep working.
- The minimum supported Rust version is 1.89.
- `log0 export` streams its rows instead of holding all of them in memory.

### Fixed: queries returning wrong results
- Fields beyond the 256-column limit of a segment could not be filtered or aggregated. They are now also returned as normal fields rather than inside `extra_kv`.
- Fields named `ts`, `stream`, or `severity` that cannot fill the envelope (for example a Loki label called `stream`) were returned in place of the envelope value that queries match. They are now named `ts_field`, `stream_field`, and `severity_field`.
- `field=7` and `field=7.0` match the same rows whether the segment stored the field as integer or float.
- `ts` values that are not a time, and `stream` or `severity` values that are not strings, were dropped. They are kept as `ts_field`, `stream_field`, and `severity_field`.
- Rows without `msg` matched `msg~""` in some queries, and large integers were rounded in segments that also held fractional values of the same field.
- Template pruning dropped matching rows when a `msg~` phrase spanned a variable token (`msg~"after 9 seconds"`) and for some `uri=~` regexes. Pruning is now checked by a differential test against a naive scan.
- Fast paths assumed column types: `trace_id=`, `client_ip=`, `topk client_ip`, and `latency_ms>X status>=Y` failed or returned 0 when the inferred type differed (repeated IDs, `-` as IP, fractional latencies).
- Numeric comparisons now work on float columns and on columns whose type drifted to text, and accept fractional literals (`duration>0.5`).
- Operators inside quoted values (`msg~"a>=b"`) and backslashes in regexes (`uri=~"/\d+$"`) are read literally.
- `severity` matching is case-insensitive and accepts aliases; `severity` and `stream` work with `~` and `=~`.
- `!=` no longer silently matches nothing (see "Added"). `limit 0` returns no rows. `topk` no longer counts rows without the field.

### Fixed: ingestion
- Timestamps with a UTC offset, `@timestamp`/`_timestamp`/`timestamp`/`time`, numeric epochs in s/ms/us/ns (including Caddy's fractional `ts`), and CLF dates are honored. Rows without a usable timestamp get the ingestion time instead of 1970.
- A malformed JSON line or invalid UTF-8 no longer aborts `log0 ingest`; truncated JSON is kept as plain text.
- Segments with very large rows could exceed the 128 MiB chunk limit and become unreadable; blocks are now split by size.
- OpenObserve endpoints dropped numeric levels, unknown severities, `stream`, `ts`, and one of `log` and `message`, and ignored `timestamp` and `time`.
- The severity of a row is also read from ECS `log.level` and from the level of a JSON line. Unknown severities are kept as `severity_field`.
- Renamed fields could replace a field that already had the new name.
- OTLP lost NaN and infinite attributes, and Loki entries without a time were stored in 1970.
- Integers beyond 64 bits are preserved, also in nested objects, and a missing `msg` is no longer returned as an empty string.
- `/_bulk` accepts any spacing in action lines and handles `delete`; Loki push accepts structured metadata; OTLP keeps non-string bodies and double/array attributes, and honors `severityNumber` and `observedTimeUnixNano`.

### Fixed: server and lifecycle
- Background compaction rewrote the whole database at every interval once it held 8 or more full segments. Only local segments below the target size are merged now.
- `log0 serve --syslog-udp` never exited on SIGTERM and lost its buffered rows when killed.
- A failed compaction left duplicated rows behind. Merged segments are now published only when all are complete.
- Loki `query_range` returns the newest rows (or oldest with `direction=forward`) instead of arbitrary ones, supports `=~` and `|~`, and answers 400 to LogQL it cannot honor instead of ignoring it.
- `archive --keep-local` keeps the most recent segments by time, also after compaction.
- Federated queries without an explicit `limit` respect the default limit. Flush and auto-compaction failures are counted in `/metrics`.
- `export` keeps native value types without `--query`, and CSV output quotes fields.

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

[Unreleased]: https://github.com/fabriziosalmi/log0/compare/v1.3.0...HEAD
[1.3.0]: https://github.com/fabriziosalmi/log0/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/fabriziosalmi/log0/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/fabriziosalmi/log0/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/fabriziosalmi/log0/releases/tag/v1.0.0
