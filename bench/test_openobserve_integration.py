#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
# SPDX-License-Identifier: Apache-2.0
"""Live bidirectional integration test: log0 <-> real OpenObserve (public.ecr.aws/zinclabs/openobserve:latest)."""

import base64
import gzip
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path


def http_req(
    url: str,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
):
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def wait_ok(url: str, timeout_s: float = 30.0):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            st, _ = http_req(url)
            if st == 200:
                return
        except Exception:
            pass
        time.sleep(0.3)
    raise RuntimeError(f"endpoint {url} did not return 200 in {timeout_s}s")


def main():
    root = Path(__file__).resolve().parent.parent
    log0_bin = root / "target/release/log0"
    work = Path(tempfile.mkdtemp(prefix="log0-openobserve-test-"))
    cname = f"log0-oo-test-{os.getpid()}"
    serve_proc: subprocess.Popen | None = None

    oo_user = "test@example.com"
    oo_pass = f"Log0#{secrets.token_hex(6)}Aa1"
    oo_auth = "Basic " + base64.b64encode(f"{oo_user}:{oo_pass}".encode()).decode()

    try:
        # 1. Start real OpenObserve container
        subprocess.run(
            [
                "docker", "run", "-d", "--name", cname,
                "-p", "127.0.0.1:15080:5080",
                "-e", "ZO_DATA_DIR=/data",
                "-e", f"ZO_ROOT_USER_EMAIL={oo_user}",
                "-e", f"ZO_ROOT_USER_PASSWORD={oo_pass}",
                "-e", "ZO_SSRF_ALLOW_LOOPBACK=true",
                "public.ecr.aws/zinclabs/openobserve:latest",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        wait_ok("http://127.0.0.1:15080/healthz", timeout_s=45.0)
        print("OPENOBSERVE READY: public.ecr.aws/zinclabs/openobserve:latest (:15080)")

        # 2. Start log0 serve
        db_dir = work / "db"
        serve_proc = subprocess.Popen(
            [
                str(log0_bin), "serve",
                "--db", str(db_dir),
                "--listen", "127.0.0.1:19540",
                "--compact-interval-secs", "0",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        wait_ok("http://127.0.0.1:19540/health", timeout_s=10.0)

        now_us = int(time.time() * 1_000_000)

        # 3A. Test OpenObserve -> log0: POST /api/{org}/{stream}/_json (gzip)
        json_arr = json.dumps([
            {"_timestamp": now_us - 5000, "severity": "info", "status": 200, "log": "oo json ok 1"},
            {"_timestamp": now_us - 4000, "severity": "error", "status": 504, "log": "oo upstream timeout"},
            {"_timestamp": now_us - 3000, "severity": "error", "status": 502, "log": "oo bad gateway"},
        ]).encode()
        st, raw = http_req(
            "http://127.0.0.1:19540/api/default/waf/_json",
            "POST",
            gzip.compress(json_arr),
            {"Content-Type": "application/json", "Content-Encoding": "gzip"},
        )
        assert st == 200, f"_json failed: {st} {raw}"
        jresp = json.loads(raw)
        assert jresp["code"] == 200 and jresp["status"][0]["successful"] == 3, f"bad _json resp: {jresp}"
        print("  INGEST /api/default/waf/_json (gzip): PASS (3 rows)")

        # 3B. Test OpenObserve -> log0: POST /api/{org}/{stream}/_multi
        multi_ndjson = (
            json.dumps({"_timestamp": now_us - 2000, "severity": "warn", "status": 429, "log": "rate limited"}) + "\n" +
            json.dumps({"_timestamp": now_us - 1000, "severity": "error", "status": 500, "log": "panic recovered"}) + "\n"
        ).encode()
        st, raw = http_req(
            "http://127.0.0.1:19540/api/default/waf/_multi",
            "POST",
            multi_ndjson,
            {"Content-Type": "application/x-ndjson"},
        )
        assert st == 200, f"_multi failed: {st} {raw}"
        mresp = json.loads(raw)
        assert mresp["code"] == 200 and mresp["status"][0]["successful"] == 2, f"bad _multi resp: {mresp}"
        print("  INGEST /api/default/waf/_multi: PASS (2 rows)")

        # 3C. Test OpenObserve -> log0: POST /api/{org}/_bulk + /api/{org}/v1/logs
        bulk_body = (
            '{"index":{"_index":"waf"}}\n'
            + json.dumps({"ts": now_us * 1000, "stream": "default/bulk", "severity": "info", "msg": "bulk row"})
            + "\n"
        ).encode()
        st, raw = http_req("http://127.0.0.1:19540/api/default/_bulk", "POST", bulk_body)
        assert st == 200, f"/api/default/_bulk failed: {st} {raw}"

        otlp_body = json.dumps({
            "resourceLogs": [{
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "oo-otlp"}}]},
                "scopeLogs": [{
                    "logRecords": [{
                        "timeUnixNano": str(now_us * 1000),
                        "severityText": "ERROR",
                        "body": {"stringValue": "otlp error from openobserve"},
                    }]
                }]
            }]
        }).encode()
        st, raw = http_req(
            "http://127.0.0.1:19540/api/default/v1/logs",
            "POST",
            otlp_body,
            {"Content-Type": "application/json"},
        )
        assert st == 200, f"/api/default/v1/logs failed: {st} {raw}"
        print("  INGEST /api/default/_bulk & /api/default/v1/logs: PASS (2 rows)")

        # Flush & verify total count in log0
        st, _ = http_req("http://127.0.0.1:19540/internal/flush", "POST", b"")
        assert st == 200
        st, raw = http_req("http://127.0.0.1:19540/query", "POST", b"* | count")
        assert st == 200
        total_in_log0 = json.loads(raw)["output"]["count"]
        assert total_in_log0 == 7, f"expected 7 rows in log0, got {total_in_log0}"
        print(f"  LOG0 LOCAL VERIFY: PASS (total={total_in_log0} rows)")

        # 4. Test log0 export -> real OpenObserve (full DB + filtered error stream, zstd + Basic Auth)
        env = os.environ.copy()
        env["OPENOBSERVE_USER"] = oo_user
        env["OPENOBSERVE_PASSWORD"] = oo_pass

        exp_all = subprocess.check_output(
            [
                str(log0_bin), "export",
                "--db", str(db_dir),
                "--openobserve-url", "http://127.0.0.1:15080",
                "--org", "default",
                "--stream", "log0_edge",
            ],
            env=env,
            text=True,
        ).strip()
        print(f"  EXPORT ALL -> OPENOBSERVE: {exp_all}")

        exp_err = subprocess.check_output(
            [
                str(log0_bin), "export",
                "--db", str(db_dir),
                "--openobserve-url", "http://127.0.0.1:15080",
                "--org", "default",
                "--stream", "log0_errors",
                "--query", "severity=error",
            ],
            env=env,
            text=True,
        ).strip()
        print(f"  EXPORT FILTERED (severity=error) -> OPENOBSERVE: {exp_err}")

        # 5. Query OpenObserve's own SQL _search API to prove rows are indexed and searchable in OpenObserve!
        time.sleep(1.5)
        end_us = int(time.time() * 1_000_000) + 60_000_000
        start_us = now_us - 60_000_000

        def oo_search(sql: str):
            payload = json.dumps({
                "query": {"sql": sql, "start_time": start_us, "end_time": end_us, "from": 0, "size": 50},
                "search_type": "ui",
                "timeout": 0,
            }).encode()
            st_s, raw_s = http_req(
                "http://127.0.0.1:15080/api/default/_search",
                "POST",
                payload,
                {"Content-Type": "application/json", "Authorization": oo_auth},
            )
            assert st_s == 200, f"OpenObserve _search failed: {st_s} {raw_s}"
            return json.loads(raw_s)

        res_all = oo_search('SELECT * FROM "log0_edge"')
        hits_all = res_all.get("hits", [])
        assert len(hits_all) == 7, f"expected 7 hits in OpenObserve log0_edge, got {len(hits_all)}: {res_all}"

        res_err = oo_search('SELECT * FROM "log0_errors"')
        hits_err = res_err.get("hits", [])
        assert len(hits_err) == 4, f"expected 4 error hits in OpenObserve log0_errors, got {len(hits_err)}: {res_err}"

        print(f"  OPENOBSERVE SQL _search VERIFY: PASS (log0_edge={len(hits_all)} hits, log0_errors={len(hits_err)} hits)")
        print("ALL BIDIRECTIONAL OPENOBSERVE <-> LOG0 LIVE TESTS PASSED")
    finally:
        if serve_proc and serve_proc.poll() is None:
            serve_proc.terminate()
            try:
                serve_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                serve_proc.kill()
        subprocess.run(["docker", "rm", "-f", cname], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
