# Shipper Drop-in Recipes

Ready-to-copy configurations for shipping logs to `log0 serve` without replacing your existing observability pipeline:

- `vector.toml`: gzip-compressed NDJSON shipping to `/insert/ndjson` with shadow/mirror fan-out example.
- `fluent-bit.conf`: `json_lines` + `gzip` HTTP output to `/insert/ndjson`.
- `otel-collector.yaml`: OTLP/HTTP exporter to `/v1/logs`.
- `promtail.yaml`, `alloy.config`: Loki push API.
- `filebeat.yml`, `logstash.conf`: Elasticsearch output to `/_bulk`.
- `Caddyfile`: structured JSON access logging ready for `log0 ingest` or shipper tailing.
- `rsyslog-log0.conf`: non-blocking UDP forwarding to `log0 serve --syslog-udp :5514`.

With `log0 serve --auth-token`, send the token as a bearer token. Clients that only support a user and password (Filebeat, Logstash) send it as the password, with any user name.

The outputs used here have been tested with Promtail, Alloy, Vector, Fluent Bit 3.2, Filebeat and Logstash 8.17, and the OpenTelemetry Collector. The `opentelemetry` output of Fluent Bit 3.2 needs `http2 off`: over HTTP/2 it corrupts bodies larger than 16 KB.
