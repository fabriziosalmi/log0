#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
# SPDX-License-Identifier: Apache-2.0
"""
Phase 6 end-to-end verification:
1. Integration test for all 4 ingestion protocols (NDJSON, Loki push, OTLP/HTTP, Syslog UDP) + /query + /metrics.
2. 100% apples-to-apples HTTP loopback benchmark on 1M-row infra-waf-smoke vs Q1-Q10 oracle.
"""

import json
import math
import shutil
import socket
import subprocess
import time
import urllib.request
from pathlib import Path


def http_req(url, method="GET", data=None, headers=None, timeout=120):
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.read()


def wait_health(base_url, timeout_s=15):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            st, _ = http_req(f"{base_url}/health", timeout=2)
            if st == 200:
                return
        except Exception:
            pass
        time.sleep(0.1)
    raise RuntimeError("log0 serve did not become healthy")


def pct(vals, p):
    s = sorted(vals)
    return round(s[min(len(s) - 1, max(0, math.ceil((p / 100.0) * len(s)) - 1))], 2)


def ns_to_rfc3339(ts_ns):
    secs = ts_ns // 1_000_000_000
    nanos = ts_ns % 1_000_000_000
    tm = time.gmtime(secs)
    return time.strftime("%Y-%m-%dT%H:%M:%S", tm) + f".{nanos:09d}Z"


def test_all_protocols(bin_path: Path):
    db_dir = Path("bench-data/serve-proto-test")
    shutil.rmtree(db_dir, ignore_errors=True)
    port = 19421
    udp_port = 15514
    base = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [str(bin_path), "serve", "--db", str(db_dir), "--listen", f"127.0.0.1:{port}", "--syslog-udp", f"127.0.0.1:{udp_port}", "--flush-secs", "10"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        wait_health(base)

        # 1. NDJSON
        ndjson = b'{"ts":"2026-01-01T00:00:01Z","stream":"ndjson/svc","severity":"info","msg":"hello ndjson"}\n'
        st, _ = http_req(f"{base}/insert/ndjson", "POST", ndjson)
        assert st == 200

        # 2. Loki push
        loki = json.dumps({
            "streams": [{
                "stream": {"service": "loki-svc", "level": "warn"},
                "values": [["1767225602000000000", "hello loki push"]]
            }]
        }).encode()
        st, _ = http_req(f"{base}/loki/api/v1/push", "POST", loki, {"Content-Type": "application/json"})
        assert st == 204

        # 3. OTLP/HTTP JSON logs
        otlp = json.dumps({
            "resourceLogs": [{
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "otlp-svc"}}]},
                "scopeLogs": [{
                    "logRecords": [{
                        "timeUnixNano": "1767225603000000000",
                        "severityText": "ERROR",
                        "body": {"stringValue": "hello otlp log"},
                        "traceId": "abc123",
                        "attributes": [{"key": "status", "value": {"intValue": 502}}]
                    }]
                }]
            }]
        }).encode()
        st, _ = http_req(f"{base}/v1/logs", "POST", otlp, {"Content-Type": "application/json"})
        assert st == 200

        # 4. Syslog UDP
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.sendto(b"<131>Jan  1 00:00:04 fw01 kernel: hello syslog udp\n", ("127.0.0.1", udp_port))
        sock.close()
        time.sleep(0.2)

        # Force flush and verify all 4 records are queryable
        st, raw = http_req(f"{base}/internal/flush", "POST", b"")
        assert st == 200
        assert json.loads(raw)["flushed_rows"] == 4, f"expected 4 flushed rows, got {raw}"

        _, q_raw = http_req(f"{base}/query", "POST", b"* | count")
        assert json.loads(q_raw)["output"]["count"] == 4

        for needle in ["hello ndjson", "hello loki push", "hello otlp log", "hello syslog udp"]:
            _, qr = http_req(f"{base}/query", "POST", f'msg~"{needle}" | count'.encode())
            assert json.loads(qr)["output"]["count"] == 1, f"missing {needle}"

        _, m_raw = http_req(f"{base}/metrics")
        metrics_txt = m_raw.decode()
        assert "log0_ingested_rows_total 4" in metrics_txt
        assert "log0_segments_active 1" in metrics_txt
        print("PROTOCOLS PASS | NDJSON + Loki push + OTLP/HTTP + Syslog UDP + /query + /metrics verified (4/4 rows)")
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        shutil.rmtree(db_dir, ignore_errors=True)


def bench_http_loopback(bin_path: Path):
    manifest = json.loads(Path("bench-data/infra-waf-smoke.manifest.json").read_text())
    oracle = json.loads(Path("bench-data/infra-waf-smoke.oracle.json").read_text())
    data_path = Path("bench-data") / manifest["data_file"]
    db_dir = Path("bench-data/serve-http-bench")
    shutil.rmtree(db_dir, ignore_errors=True)

    port = 19422
    base = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [str(bin_path), "serve", "--db", str(db_dir), "--listen", f"127.0.0.1:{port}", "--flush-secs", "30"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        wait_health(base)
        t0 = time.perf_counter()
        with open(data_path, "rb") as f:
            while True:
                chunk = f.read(8 * 1024 * 1024)
                if not chunk:
                    break
                rem = f.readline()
                if rem:
                    chunk += rem
                http_req(f"{base}/insert/ndjson", "POST", chunk)
        http_req(f"{base}/internal/flush", "POST", b"")
        ingest_s = time.perf_counter() - t0

        disk_bytes = sum(p.stat().st_size for p in db_dir.rglob("*") if p.is_file())
        # Measure RSS of running daemon via ps
        rss_kb = int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(proc.pid)]).decode().strip())
        rss_mib = rss_kb / 1024.0

        qp = manifest["query_params"]
        q3_s = ns_to_rfc3339(qp["q3_window_start_ns"])
        q3_e = ns_to_rfc3339(qp["q3_window_end_ns"])
        q10_s = ns_to_rfc3339(qp["q10_window_start_ns"])
        q10_e = ns_to_rfc3339(qp["q10_window_end_ns"])

        queries = [
            ("Q1", f'{qp["q1_needle_field"]}="{qp["q1_needle_value"]}" | count', oracle["q1_needle_count"]),
            ("Q2", f'client_ip="{qp["q2_exact_ip"]}" | count', oracle["q2_exact_ip_count"]),
            ("Q3", f'ts>={q3_s} ts<{q3_e} client_ip in {qp["q3_cidr"]} | count', oracle["q3_cidr_24h_count"]),
            ("Q4", f'msg~"{qp["q4_static_phrase"]}" | count', oracle["q4_static_phrase_count"]),
            ("Q5", f'msg~"{qp["q5_substring_a"]}" msg~"{qp["q5_substring_b"]}" | count', oracle["q5_rare_substring_count"]),
            ("Q6", f'uri=~"{qp["q6_uri_regex"]}" | count', oracle["q6_uri_regex_count"]),
            ("Q7", f'latency_ms>{qp["q7_min_latency_ms"]} status>={qp["q7_min_status"]} | count', oracle["q7_numeric_range_count"]),
            ("Q8", '* | topk 20 client_ip', oracle["q8_topk_client_ip"][0]["count"]),
            ("Q9", f'stream="{qp["q9_stream"]}" severity="{qp["q9_severity"]}" | histogram 5m', oracle["q9_time_histogram"]["total_matched_rows"]),
            ("Q10", f'stream="{qp["q10_stream"]}" ts>={q10_s} ts<{q10_e} latency_ms>{qp["q10_min_latency_ms"]} msg~"{qp["q10_msg_substring"]}" | count', oracle["q10_multi_field_count"]),
        ]

        print(
            f"log0 serve HTTP ingest | rows={manifest['rows']} | {ingest_s:.3f}s | "
            f"{manifest['rows']/ingest_s:.1f} rows/s | {(manifest['bytes']/(1024**2))/ingest_s:.2f} MiB/s | "
            f"disk={disk_bytes/(1024**2):.2f} MiB ({disk_bytes/manifest['rows']:.2f} B/row) | RSS={rss_mib:.1f} MiB"
        )

        for name, q_str, exp in queries:
            def run_one():
                _, raw = http_req(f"{base}/query", "POST", q_str.encode())
                out = json.loads(raw)["output"]
                if out["type"] == "count":
                    return out["count"]
                if out["type"] == "top_k":
                    return out["entries"][0][1]
                if out["type"] == "histogram":
                    return out["total"]
                raise RuntimeError(f"unexpected output {out}")

            run_one()  # warmup
            times = []
            got = None
            for _ in range(5):
                ts = time.perf_counter()
                got = run_one()
                times.append((time.perf_counter() - ts) * 1000.0)
            assert got == exp, f"{name} mismatch: expected {exp}, got {got}"
            print(f"{name:<3} HTTP PASS | got={got:<7} | p50={pct(times, 50):6.2f} ms | p99={pct(times, 99):6.2f} ms")
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        shutil.rmtree(db_dir, ignore_errors=True)


if __name__ == "__main__":
    bin_path = Path("target/release/log0")
    test_all_protocols(bin_path)
    bench_http_loopback(bin_path)
