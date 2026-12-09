# Shipper Drop-in Recipes

Ready-to-copy configurations for shipping logs to `log0 serve` without replacing your existing observability pipeline:

- `vector.toml`: gzip-compressed NDJSON shipping to `/insert/ndjson` with shadow/mirror fan-out example.
- `fluent-bit.conf`: `json_lines` + `gzip` HTTP output to `/insert/ndjson`.
- `otel-collector.yaml`: OTLP/HTTP JSON exporter to `/v1/logs` with `gzip`.
- `Caddyfile`: structured JSON access logging ready for `log0 ingest` or shipper tailing.
- `rsyslog-log0.conf`: non-blocking UDP forwarding to `log0 serve --syslog-udp :5514`.
