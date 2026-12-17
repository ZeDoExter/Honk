#!/usr/bin/env python3
"""Unit + live event-loop on_tick() test runner for honk_util."""

import json
import os
import socket
import subprocess
import sys
import time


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


def wait_port_open(port, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.02)
    raise RuntimeError(f"Server on port {port} did not open TCP socket")


def run_tick_suite(bin_path, subcmd, env=None):
    port = free_port()
    proc = subprocess.Popen(
        [bin_path, subcmd, str(port)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    try:
        # Wait for the listening socket WITHOUT sending HTTP requests, then sleep
        # ~160ms with 0 HTTP requests sent so on_tick() fires multiple times.
        wait_port_open(port)
        time.sleep(0.16)

        # First HTTP request: check /metrics BEFORE any prior HTTP requests completed,
        # verifying ticks did NOT pollute /metrics!
        code, _, mbody = http_req(port, "GET", "/metrics")
        assert code == 200, f"/metrics status {code}"
        mtext = mbody.decode("utf-8")
        assert 'honk_requests_total{status_class="2xx"} 0' in mtext, f"metrics polluted: {mtext}"
        assert 'honk_requests_total{status_class="4xx"} 0' in mtext, f"metrics polluted: {mtext}"

        code, _, tbody = http_req(port, "GET", "/ticks")
        assert code == 200, f"/ticks status {code}"
        t1 = json.loads(tbody.decode("utf-8"))["ticks"]
        assert t1 >= 4, f"expected >= 4 ticks after 160ms at 20ms interval, got {t1}"

        # Sleep again with 0 HTTP requests and confirm counter keeps incrementing.
        time.sleep(0.12)
        code, _, tbody2 = http_req(port, "GET", "/ticks")
        assert code == 200
        t2 = json.loads(tbody2.decode("utf-8"))["ticks"]
        assert t2 >= t1 + 3, f"expected ticks to keep advancing ({t1} -> {t2})"

        code, _, _ = http_req(port, "POST", "/__shutdown")
        assert code == 200
        rc = proc.wait(timeout=5.0)
        out, err = proc.communicate(timeout=2.0)
        assert rc == 0, f"{subcmd} exited {rc}:\nstdout={out.decode(errors='replace')}\nstderr={err.decode(errors='replace')}"
        return t1, t2
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def main():
    if len(sys.argv) < 2:
        print("usage: test_util.py <test_util_bin> [mode]", file=sys.stderr)
        sys.exit(2)
    bin_path = sys.argv[1]
    mode = sys.argv[2] if len(sys.argv) > 2 else "Release"

    # 1. Pure unit test run
    r = subprocess.run([bin_path, "unit"], capture_output=True, text=True, timeout=15)
    assert r.returncode == 0, f"unit failed ({r.returncode}):\n{r.stdout}\n{r.stderr}"
    assert "test_util unit OK" in r.stdout

    # 2. Live on_tick() via honk::set_tick_ms(20) with 0 HTTP requests
    t1, t2 = run_tick_suite(bin_path, "serve")

    # 3. Live on_tick() via $HONK_TICK_MS=20 with 0 HTTP requests
    env = dict(os.environ)
    env["HONK_TICK_MS"] = "20"
    e1, e2 = run_tick_suite(bin_path, "serve-env", env=env)

    print(f"test_util ({mode}) PASS: unit OK, set_tick_ms ticks={t1}->{t2}, HONK_TICK_MS ticks={e1}->{e2}")


if __name__ == "__main__":
    main()
