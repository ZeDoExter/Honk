#!/usr/bin/env python3
"""End-to-end smoke suite for examples/auth_ssr (honk_html + Argon2id + signed cookies + CSRF + SQLite + /metrics)."""

import http.client
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse


def wait_port(port, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def req(port, method, path, body="", headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    hdrs = dict(headers or {})
    if body and "Content-Type" not in hdrs:
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
    c.request(method, path, body=body.encode() if isinstance(body, str) else body, headers=hdrs)
    r = c.getresponse()
    data = r.read().decode("utf-8", errors="replace")
    rh = {k.lower(): v for k, v in r.getheaders()}
    c.close()
    return r.status, rh, data


def extract_cookie(rh, name):
    sc = rh.get("set-cookie", "")
    for part in sc.split(";"):
        p = part.strip()
        if p.startswith(name + "="):
            return p
    return ""


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "./examples/auth_ssr/app"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 18498
    label = sys.argv[3] if len(sys.argv) > 3 else "Release"
    print(f"=== Running Auth+SSR Starter Suite [{label}] ({binary} :{port}) ===")

    tmp = tempfile.mkdtemp(prefix="honk_auth_ssr_")
    db_path = os.path.join(tmp, "auth.db")
    proc = subprocess.Popen(
        [binary, str(port), db_path, "test-session-secret-0123456789ab"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        assert wait_port(port), "auth_ssr did not start in time"

        # 1. Health + W3C traceparent header
        st, rh, body = req(port, "GET", "/health")
        assert st == 200 and body == "ok" and "traceparent" in rh, (st, rh, body)

        # 2. Unauthenticated /dashboard redirects to /login
        st, rh, _ = req(port, "GET", "/dashboard")
        assert st == 302 and rh.get("location") == "/login", (st, rh)

        # 3. Cross-origin CSRF POST rejected with 403
        form = urllib.parse.urlencode({"email": "ada<x>@example.com", "password": "correct-horse-battery"})
        st, _, _ = req(port, "POST", "/register", form, headers={"Origin": "https://evil.example"})
        assert st == 403, f"expected CSRF 403, got {st}"

        # 4. Same-origin registration with XSS chars in email -> signed cookie + escaped SSR HTML
        st, rh, _ = req(port, "POST", "/register", form, headers={"Origin": f"http://127.0.0.1:{port}"})
        assert st == 302 and rh.get("location") == "/dashboard", (st, rh)
        sid = extract_cookie(rh, "sid")
        assert sid and "HttpOnly" in rh.get("set-cookie", ""), rh

        st, rh, body = req(port, "GET", "/dashboard", headers={"Cookie": sid})
        assert st == 200 and "<strong>ada&lt;x&gt;@example.com</strong>" in body, body
        assert rh.get("x-frame-options") == "DENY", rh

        # 5. Duplicate registration -> 409
        st, _, _ = req(port, "POST", "/register", form)
        assert st == 409, st

        # 6. Tampered cookie -> redirected to /login
        st, rh, _ = req(port, "GET", "/dashboard", headers={"Cookie": sid[:-2] + "XX"})
        assert st == 302 and rh.get("location") == "/login", (st, rh)

        # 7. Wrong password -> 401; right password -> 302 + signed cookie
        bad = urllib.parse.urlencode({"email": "ada<x>@example.com", "password": "wrong-password"})
        st, _, _ = req(port, "POST", "/login", bad)
        assert st == 401, st
        st, rh, _ = req(port, "POST", "/login", form)
        assert st == 302 and extract_cookie(rh, "sid"), (st, rh)

        # 8. Logout clears cookie
        st, rh, _ = req(port, "POST", "/logout", headers={"Cookie": sid})
        assert st == 302 and "Max-Age=0" in rh.get("set-cookie", ""), (st, rh)

        # 9. Prometheus /metrics reports recorded requests + latency histogram
        st, rh, body = req(port, "GET", "/metrics")
        assert st == 200 and "text/plain; version=0.0.4" in rh.get("content-type", ""), (st, rh)
        assert 'auth_ssr_requests_total{status_class="2xx"}' in body, body
        assert 'auth_ssr_requests_total{status_class="4xx"}' in body, body
        assert 'auth_ssr_request_duration_seconds_bucket{le="+Inf"}' in body, body
        print("  ALL AUTH+SSR STARTER CHECKS PASSED")
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            out, err = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, err = proc.communicate()
        shutil.rmtree(tmp, ignore_errors=True)
    for tok in ("AddressSanitizer", "UndefinedBehaviorSanitizer", "LeakSanitizer"):
        assert tok not in err, f"sanitizer token in stderr: {err}"
    print(f"=== AUTH+SSR STARTER SUITE PASSED [{label}] ===\n")


if __name__ == "__main__":
    main()
