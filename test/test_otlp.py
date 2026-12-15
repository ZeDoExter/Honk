#!/usr/bin/env python3
"""OTLP/HTTP JSON exporter test: batching, sampling and collector POSTs.

Usage: python3 test/test_otlp.py <test_otlp_bin> [label]
"""

import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Collector(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    bodies = []

    def do_POST(self):
        n = int(self.headers.get("content-length", "0"))
        body = self.rfile.read(n)
        Collector.bodies.append((self.path, self.headers.get("content-type", ""), body))
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "./test/test_otlp"
    label = sys.argv[2] if len(sys.argv) > 2 else "Release"
    print(f"=== Running OTLP Exporter Suite [{label}] ({binary}) ===")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Collector)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        r = subprocess.run([binary, str(port)], capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, (r.stdout, r.stderr)
        for tok in ("AddressSanitizer", "UndefinedBehaviorSanitizer", "LeakSanitizer"):
            assert tok not in r.stderr, r.stderr
        assert len(Collector.bodies) == 2, Collector.bodies
        for path, ctype, _ in Collector.bodies:
            assert path == "/v1/traces", path
            assert ctype.startswith("application/json"), ctype

        first = json.loads(Collector.bodies[0][2])
        second = json.loads(Collector.bodies[1][2])
        rs = first["resourceSpans"][0]
        assert rs["resource"]["attributes"][0]["value"]["stringValue"] == "checkout"
        spans1 = rs["scopeSpans"][0]["spans"]
        assert len(spans1) == 3, spans1
        assert all(s["name"] == "GET /work" for s in spans1)
        assert all(s["traceId"] == "4bf92f3577b34da6a3ce929d0e0e4736" for s in spans1)
        assert int(spans1[0]["startTimeUnixNano"]) == 1000 * 1000000
        assert spans1[0]["status"]["code"] == 1

        spans2 = second["resourceSpans"][0]["scopeSpans"][0]["spans"]
        assert len(spans2) == 1, spans2
        assert spans2[0]["parentSpanId"] == "00f067aa0ba902b7"
        assert spans2[0]["status"]["code"] == 2
        print("  [PASS] 2 batches exported, 1-in-2 sampling, OTLP JSON structure")
    finally:
        srv.shutdown()
        srv.server_close()
    print(f"=== OTLP EXPORTER SUITE PASSED [{label}] ===\n")


if __name__ == "__main__":
    main()
