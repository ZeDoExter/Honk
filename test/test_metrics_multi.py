#!/usr/bin/env python3
"""End-to-end 4-worker observability test: shared-memory Prometheus /metrics,
K8s /healthz + /readyz probes, OTLP JSON spans, W3C traceparent, and drain (Release + ASan)."""

import http.client
import json as pyjson
import os
import re
import signal
import socket
import subprocess
import sys
import time


def wait_port(port, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open")


def req(port, method, path, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    c.request(method, path, headers=headers or {})
    r = c.getresponse()
    body = r.read().decode("utf-8", errors="replace")
    rh = {k.lower(): v for k, v in r.getheaders()}
    c.close()
    return r.status, rh, body


def parse_metric(text, pattern):
    m = re.search(pattern, text, re.MULTILINE)
    assert m, f"metric pattern not found: {pattern}\n---\n{text}"
    return int(m.group(1))


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "./test/test_metrics_multi"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 18510
    label = sys.argv[3] if len(sys.argv) > 3 else "Release"
    print(f"=== Running Multi-Worker Observability Suite [{label}] ({binary} :{port}) ===")

    err_path = f"/tmp/honk_metrics_multi_{label}_stderr.txt"
    env = dict(os.environ)
    env["HONK_WORKERS"] = "4"
    env["HONK_DRAIN_MS"] = "500"

    with open(err_path, "wb") as err_fh:
        proc = subprocess.Popen(
            [binary, str(port)],
            stdout=subprocess.PIPE,
            stderr=err_fh,
            env=env,
        )
        try:
            startup_line = proc.stdout.readline().decode("utf-8", errors="replace")
            assert "listening on port" in startup_line, startup_line
            wait_port(port)

            # 1. K8s liveness & readiness probes
            st, _, body = req(port, "GET", "/healthz")
            assert st == 200 and pyjson.loads(body) == {"status": "ok"}, (st, body)

            st, _, body = req(port, "GET", "/readyz")
            assert st == 200 and pyjson.loads(body) == {"status": "ready"}, (st, body)

            st, _, body = req(port, "GET", "/readyz-fail")
            assert st == 503 and pyjson.loads(body) == {"status": "unhealthy"}, (st, body)

            st, _, body = req(port, "GET", "/readyz-dep")
            assert st == 200 and pyjson.loads(body) == {"status": "ready"}, (st, body)

            st, _, body = req(port, "GET", "/readyz-dep?down=1")
            assert st == 503 and pyjson.loads(body) == {"status": "unhealthy"}, (st, body)

            # 2. W3C traceparent propagation + OTLP/HTTP JSON span + NDJSON span_log
            incoming_tid = "4bf92f3577b34da6a3ce929d0e0e4736"
            incoming_tp = f"00-{incoming_tid}-00f067aa0ba902b7-01"
            st, rh, body = req(port, "GET", "/otlp", headers={"traceparent": incoming_tp})
            assert st == 200, (st, body)
            assert "traceparent" in rh, rh
            tp_parts = rh["traceparent"].split("-")
            assert len(tp_parts) == 4 and tp_parts[1] == incoming_tid and tp_parts[2] != "00f067aa0ba902b7", rh["traceparent"]

            otlp = pyjson.loads(body)
            rs = otlp["resourceSpans"][0]
            assert rs["resource"]["attributes"][0]["value"]["stringValue"] == "orders-svc"
            sp = rs["scopeSpans"][0]["spans"][0]
            assert sp["traceId"] == incoming_tid
            assert sp["spanId"] == "00f067aa0ba902b7"
            assert sp["parentSpanId"] == "1111222233334444"
            assert sp["name"] == "GET /otlp"
            assert sp["attributes"][0]["value"]["intValue"] == "200"
            assert sp["status"]["code"] == 1

            st, _, body = req(port, "GET", "/span-log", headers={"traceparent": incoming_tp})
            assert st == 200 and body == "logged", (st, body)

            # 3. Send 120 requests across fresh connections (hits multiple workers via SO_REUSEPORT)
            seen_workers = set()
            for _ in range(120):
                st, _, body = req(port, "GET", "/ping")
                assert st == 200, (st, body)
                data = pyjson.loads(body)
                seen_workers.add(data["worker"])
                assert len(data["trace_id"]) == 32
            assert len(seen_workers) >= 2, f"expected traffic across multiple workers, got {seen_workers}"

            # 4. Scrape /metrics 10 times across fresh connections: every scrape must see
            #    aggregated cluster-wide counters >= 120, monotonically non-decreasing, and honk_workers 4.
            prev_2xx = 0
            prev_count = 0
            for scrape_i in range(10):
                st, rh, body = req(port, "GET", "/metrics")
                assert st == 200 and "text/plain; version=0.0.4" in rh.get("content-type", ""), (st, rh)
                workers_val = parse_metric(body, r"^honk_workers\s+(\d+)$")
                assert workers_val == 4, f"scrape {scrape_i}: expected honk_workers 4, got {workers_val}"
                active_val = parse_metric(body, r"^honk_active_connections\s+(\d+)$")
                assert active_val >= 1, f"scrape {scrape_i}: expected active_connections >= 1, got {active_val}"
                c2xx = parse_metric(body, r'^honk_requests_total\{status_class="2xx"\}\s+(\d+)$')
                dcount = parse_metric(body, r"^honk_request_duration_seconds_count\s+(\d+)$")
                binf = parse_metric(body, r'^honk_request_duration_seconds_bucket\{le="\+Inf"\}\s+(\d+)$')
                assert c2xx >= 120 and c2xx >= prev_2xx, (scrape_i, prev_2xx, c2xx)
                assert dcount >= 120 and dcount >= prev_count, (scrape_i, prev_count, dcount)
                assert binf == dcount, (binf, dcount)
                prev_2xx = c2xx
                prev_count = dcount

            # 5. Trigger draining via pipelined POST /__drain + GET /readyz on one connection:
            #    Request 1 sets draining=1, Request 2 in the same turn sees draining -> 503 {"status":"draining"},
            #    and the 4-worker cluster exits 0 cleanly.
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
                s.sendall(
                    b"POST /__drain HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n"
                    b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                )
                raw = b""
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
            raw_str = raw.decode("utf-8", errors="replace")
            assert "HTTP/1.1 200 OK" in raw_str and "draining" in raw_str, raw_str
            assert "HTTP/1.1 503 Service Unavailable" in raw_str and '{"status":"draining"}' in raw_str, raw_str

            rc = proc.wait(timeout=10)
            assert rc == 0, f"expected clean exit 0 after drain, got {rc}"

            # Verify NDJSON span_log output on stdout
            rest_stdout = proc.stdout.read().decode("utf-8", errors="replace")
            span_lines = [ln for ln in rest_stdout.splitlines() if '"orders-svc"' in ln]
            assert len(span_lines) == 1, rest_stdout
            sp_log = pyjson.loads(span_lines[0])
            assert sp_log["trace_id"] == incoming_tid
            assert sp_log["parent_span_id"] == "00f067aa0ba902b7"
            assert sp_log["name"] == "GET /span-log"
            assert sp_log["status"] == 200
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    stderr = open(err_path, "rb").read().decode("utf-8", errors="replace")
    for tok in ("AddressSanitizer", "UndefinedBehaviorSanitizer", "LeakSanitizer"):
        assert tok not in stderr, f"sanitizer token in stderr:\n{stderr}"

    print(f"  [PASS] /healthz, /readyz (healthy/unhealthy/draining), OTLP JSON, span_log, 4-worker /metrics x10")
    print(f"=== MULTI-WORKER OBSERVABILITY SUITE PASSED [{label}] ===\n")


if __name__ == "__main__":
    main()
