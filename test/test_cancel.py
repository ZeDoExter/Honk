#!/usr/bin/env python3
"""End-to-end kernel-level request deadline & client-disconnect cancellation tests."""

import json
import os
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse


def read_http_req(conn):
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            return None
        buf.extend(chunk)
    head_end = buf.index(b"\r\n\r\n")
    head = bytes(buf[:head_end]).decode("latin1")
    lines = head.split("\r\n")
    method, target, _ = lines[0].split(" ", 2)
    return method, target


class SlowUpstream:
    def __init__(self):
        self.stop_event = threading.Event()

    def handle(self, conn):
        try:
            conn.settimeout(5.0)
            req = read_http_req(conn)
            if req is None:
                return
            _, target = req
            parsed = urllib.parse.urlparse(target)
            qs = urllib.parse.parse_qs(parsed.query)
            if parsed.path == "/slow":
                ms = int(qs.get("ms", ["3000"])[0])
                self.stop_event.wait(ms / 1000.0)
                if self.stop_event.is_set():
                    return
                body = f"slow-{qs.get('id', ['0'])[0]}".encode()
                conn.sendall(
                    f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                    + body
                )
            elif parsed.path == "/always-503":
                body = b"busy"
                conn.sendall(
                    f"HTTP/1.1 503 Service Unavailable\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                    + body
                )
            else:
                conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_req(port, method, path, timeout=5.0):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.sendall(f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode())
    f = s.makefile("rb")
    status_line = f.readline().decode("latin1")
    assert status_line.startswith("HTTP/1.1 "), f"bad status line: {status_line!r}"
    code = int(status_line.split(" ")[1])
    hdrs = {}
    while True:
        line = f.readline()
        assert line, "EOF in headers"
        if line in (b"\r\n", b"\n"):
            break
        k, v = line.split(b":", 1)
        hdrs[k.strip().lower()] = v.strip()
    clen = int(hdrs.get(b"content-length", b"0") or 0)
    body = b""
    while len(body) < clen:
        chunk = f.read(clen - len(body))
        assert chunk, "EOF in body"
        body += chunk
    s.close()
    return code, hdrs, body


def wait_for_port(port, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            code, _, body = http_req(port, "GET", "/health", timeout=0.5)
            if code == 200 and body == b"ok":
                return
        except OSError:
            time.sleep(0.02)
    raise RuntimeError(f"Server on port {port} did not become ready")


def main():
    if len(sys.argv) < 2:
        print("usage: test_cancel.py <test_cancel_bin> [mode]", file=sys.stderr)
        sys.exit(2)
    bin_path = sys.argv[1]
    mode = sys.argv[2] if len(sys.argv) > 2 else "Release"

    upstream_app = SlowUpstream()

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            upstream_app.handle(self.request)

    upstream = ThreadedTCPServer(("127.0.0.1", 0), Handler)
    up_port = upstream.server_address[1]
    up_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    up_thread.start()

    srv_port = free_port()
    err_fd, err_path = tempfile.mkstemp(prefix="honk-cancel-err-", suffix=".log")
    os.close(err_fd)
    err_fh = open(err_path, "wb")
    proc = subprocess.Popen(
        [bin_path, str(srv_port), f"http://127.0.0.1:{up_port}"],
        stdout=subprocess.DEVNULL,
        stderr=err_fh,
    )

    try:
        wait_for_port(srv_port)

        # Test 1: Slow upstream (3s) + app.deadline(150) -> <400ms, 504 Gateway Timeout
        t0 = time.monotonic()
        code, hdrs, body = http_req(srv_port, "GET", "/slow-deadline")
        wall_ms = (time.monotonic() - t0) * 1000.0
        assert code == 504, f"expected 504, got {code} body={body!r}"
        assert body == b"Gateway Timeout", f"unexpected 504 body: {body!r}"
        assert wall_ms < 400.0, f"Test 1 too slow: {wall_ms:.1f}ms"
        _, _, last_raw = http_req(srv_port, "GET", "/last_elapsed")
        last = json.loads(last_raw)
        assert last["rem_ok"] and not last["ok"] and last["cancelled"], last
        assert last["elapsed_ms"] < 400, last
        print(f"  [PASS] Test 1: deadline aborts slow upstream in {wall_ms:.1f}ms -> 504")

        # Test 1b: json_errors() mode on 504
        t0 = time.monotonic()
        code, hdrs, body = http_req(srv_port, "GET", "/json/slow-deadline")
        wall_ms = (time.monotonic() - t0) * 1000.0
        assert code == 504 and hdrs.get(b"content-type") == b"application/json", (code, hdrs)
        assert json.loads(body) == {"error": "gateway timeout"}, body
        assert wall_ms < 400.0, f"Test 1b too slow: {wall_ms:.1f}ms"
        print(f"  [PASS] Test 1b: json_errors 504 in {wall_ms:.1f}ms")

        # Test 2: Slow upstream (3s), client disconnects after 120ms -> handler aborts <350ms
        s = socket.create_connection(("127.0.0.1", srv_port), timeout=5.0)
        s.sendall(b"GET /slow-disconnect HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        time.sleep(0.12)
        s.close()
        # Allow worker a brief moment to finish unwinding if needed, then query /last_elapsed
        time.sleep(0.05)
        code, _, last_raw = http_req(srv_port, "GET", "/last_elapsed")
        assert code == 200
        last = json.loads(last_raw)
        assert not last["ok"], f"expected aborted upstream, got {last}"
        assert last["cancelled"] and last["disc"], f"expected cancelled & disc true, got {last}"
        assert last["elapsed_ms"] < 350, f"Test 2 handler took too long: {last['elapsed_ms']}ms"
        print(f"  [PASS] Test 2: client disconnect aborts slow upstream in {last['elapsed_ms']}ms")

        # Test 3: HttpBatch 3-way slow fan-out (3s each) + app.deadline(180) -> <400ms, 504
        t0 = time.monotonic()
        code, _, body = http_req(srv_port, "GET", "/batch-deadline")
        wall_ms = (time.monotonic() - t0) * 1000.0
        assert code == 504, f"expected 504 for batch deadline, got {code} body={body!r}"
        assert wall_ms < 400.0, f"Test 3 too slow: {wall_ms:.1f}ms"
        _, _, last_raw = http_req(srv_port, "GET", "/last_elapsed")
        last = json.loads(last_raw)
        assert not last["ok"] and last["cancelled"] and last["elapsed_ms"] < 400, last
        print(f"  [PASS] Test 3: HttpBatch 3-way fan-out aborts on deadline in {wall_ms:.1f}ms -> 504")

        # Test 4a: RetryCfg backoff (5 x 1000ms) interrupted in <300ms on deadline
        t0 = time.monotonic()
        code, _, body = http_req(srv_port, "GET", "/retry-deadline")
        wall_ms = (time.monotonic() - t0) * 1000.0
        assert code == 504, f"expected 504 for retry deadline, got {code} body={body!r}"
        assert wall_ms < 300.0, f"Test 4a too slow: {wall_ms:.1f}ms"
        _, _, last_raw = http_req(srv_port, "GET", "/last_elapsed")
        last = json.loads(last_raw)
        assert not last["ok"] and last["cancelled"] and last["elapsed_ms"] < 300, last
        print(f"  [PASS] Test 4a: RetryCfg backoff interrupted on deadline in {wall_ms:.1f}ms -> 504")

        # Test 4b: RetryCfg backoff (5 x 1000ms) interrupted in <300ms on client disconnect
        s2 = socket.create_connection(("127.0.0.1", srv_port), timeout=5.0)
        s2.sendall(b"GET /retry-disconnect HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        time.sleep(0.12)
        s2.close()
        time.sleep(0.05)
        code, _, last_raw = http_req(srv_port, "GET", "/last_elapsed")
        assert code == 200
        last = json.loads(last_raw)
        assert not last["ok"] and last["cancelled"] and last["disc"], last
        assert last["elapsed_ms"] < 300, f"Test 4b took too long: {last['elapsed_ms']}ms"
        print(f"  [PASS] Test 4b: RetryCfg backoff interrupted on client disconnect in {last['elapsed_ms']}ms")

        # Graceful shutdown for LSan
        code, _, _ = http_req(srv_port, "POST", "/__shutdown")
        assert code == 200
        rc = proc.wait(timeout=5.0)
        assert rc == 0, f"server exited with {rc}"

        err_fh.close()
        with open(err_path, "rb") as fh:
            err = fh.read()
        for marker in (b"AddressSanitizer", b"runtime error:", b"LeakSanitizer", b"SUMMARY:"):
            assert marker not in err, f"[{mode}] sanitizer hit:\n{err.decode('utf-8', 'replace')}"

        print(f"ALL CANCEL/DEADLINE TESTS PASSED ({mode})")
    finally:
        upstream_app.stop_event.set()
        upstream.shutdown()
        upstream.server_close()
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2.0)
        try:
            err_fh.close()
        except Exception:
            pass
        try:
            os.remove(err_path)
        except OSError:
            pass


if __name__ == "__main__":
    main()
