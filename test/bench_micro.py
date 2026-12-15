#!/usr/bin/env python3
"""Microservice client benchmark harness.

Runs a threaded upstream (the usual mock microservice) and the Goose benchmark
binary against it, then renders cold-vs-pooled and sequential-vs-batch fan-out.

Usage: python3 test/bench_micro.py ./test/dist/bench_micro
"""

import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


class Upstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/slow":
            ms = int(parse_qs(u.query).get("ms", ["20"])[0])
            time.sleep(ms / 1000.0)
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "./test/bench_micro"
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        r = subprocess.run(
            [binary, str(port)], capture_output=True, text=True, timeout=120
        )
        if r.returncode != 0:
            print(r.stdout)
            print(r.stderr, file=sys.stderr)
            raise SystemExit(r.returncode)
    finally:
        srv.shutdown()
        srv.server_close()

    rows = {}
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[0] == "RESULT":
            rows[parts[1]] = (int(parts[2]), int(parts[3]))

    def per_op(name):
        n, ms = rows[name]
        return ms / n if n else 0.0, n * 1000.0 / ms if ms else 0.0

    cold_ms, cold_ops = per_op("cold")
    pool_ms, pool_ops = per_op("pool")
    seq_ms, seq_ops = per_op("fanout_seq")
    bat_ms, bat_ops = per_op("fanout_batch")

    print(f"upstream: threaded HTTP/1.1 on 127.0.0.1:{port} (WSL2, indicative)\n")
    print("| scenario | requests/iterations | ms/op | ops/s | speedup |")
    print("|---|---:|---:|---:|---:|")
    print(f"| cold connection-per-request | {rows['cold'][0]} | {cold_ms:.2f} | {cold_ops:.0f} | 1.00x |")
    print(f"| keep-alive HttpPool | {rows['pool'][0]} | {pool_ms:.2f} | {pool_ops:.0f} | {pool_ops / cold_ops:.1f}x |")
    print(f"| sequential fan-out (4 x 20 ms) | {rows['fanout_seq'][0]} | {seq_ms:.2f} | {seq_ops:.1f} | 1.00x |")
    print(f"| concurrent HttpBatch (4 x 20 ms) | {rows['fanout_batch'][0]} | {bat_ms:.2f} | {bat_ops:.1f} | {seq_ms / bat_ms:.1f}x |")
    print("\nms/op = wall-clock per operation; fan-out speedup = sequential / batch.")


if __name__ == "__main__":
    main()
