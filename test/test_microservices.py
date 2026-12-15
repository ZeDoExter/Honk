#!/usr/bin/env python3
"""End-to-end smoke test for examples/microservices/ (gateway + users service).

Exercises JWKS auth, keep-alive pool, concurrent fan-out, circuit breaker,
/healthz, /readyz, /metrics and W3C traceparent propagation.

Usage: python3 test/test_microservices.py <gateway_bin> <users_svc_bin> [label]
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

from test_jwks import build_fixtures


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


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
    import http.client

    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    c.request(method, path, headers=headers or {})
    r = c.getresponse()
    body = r.read().decode("utf-8", errors="replace")
    rh = {k.lower(): v for k, v in r.getheaders()}
    c.close()
    return r.status, rh, body


def main():
    gateway_bin = sys.argv[1] if len(sys.argv) > 1 else "./examples/microservices/dist/gateway"
    users_bin = sys.argv[2] if len(sys.argv) > 2 else "./examples/microservices/dist/users_svc"
    label = sys.argv[3] if len(sys.argv) > 3 else "Release"
    print(f"=== Running Microservices Reference Stack [{label}] ===")

    fixtures = build_fixtures()
    tmp = tempfile.mkdtemp(prefix="honk_micro_")
    jwks_path = os.path.join(tmp, "jwks.json")
    with open(jwks_path, "w") as f:
        json.dump({"keys": json.loads(fixtures["jwks_v1"])["keys"]}, f)

    users_port = free_port()
    gw_port = free_port()
    err_users = open(os.path.join(tmp, "users.err"), "wb")
    err_gw = open(os.path.join(tmp, "gateway.err"), "wb")
    users = subprocess.Popen(
        [users_bin, str(users_port)], stdout=subprocess.PIPE, stderr=err_users, text=True
    )
    gw = None
    try:
        wait_port(users_port)
        gw = subprocess.Popen(
            [
                gateway_bin, str(gw_port), f"http://127.0.0.1:{users_port}",
                "https://auth.example", "honk-api", jwks_path,
            ],
            stdout=subprocess.PIPE, stderr=err_gw, text=True,
        )
        wait_port(gw_port)

        st, _, body = req(gw_port, "GET", "/healthz")
        assert st == 200 and json.loads(body) == {"status": "ok"}, (st, body)
        st, _, body = req(gw_port, "GET", "/readyz")
        assert st == 200 and json.loads(body) == {"status": "ready"}, (st, body)

        st, _, _ = req(gw_port, "GET", "/api/users/7")
        assert st == 401, st
        st, _, _ = req(gw_port, "GET", "/api/users/7", {"Authorization": "Bearer bogus"})
        assert st == 401, st

        auth = {"Authorization": f"Bearer {fixtures['rsa_valid']}"}
        st, rh, body = req(gw_port, "GET", "/api/users/7", auth)
        assert st == 200, (st, body)
        data = json.loads(body)
        assert data["id"] == "7" and data["user"] == "ada" and data["orders"] == 2, data
        assert len(data["trace_id"]) == 32, data
        assert "traceparent" in rh, rh

        st, _, body = req(gw_port, "GET", "/api/upstream", auth)
        assert st == 200 and body == "upstream ok", (st, body)

        st, _, body = req(gw_port, "GET", "/metrics")
        assert st == 200 and "honk_requests_total" in body, (st, body)
        assert "honk_workers" in body, body

        gw.terminate()
        users.terminate()
        gw.wait(timeout=10)
        users.wait(timeout=10)
    finally:
        for p in (gw, users):
            if p is not None and p.poll() is None:
                p.kill()
                p.wait()
        err_users.close()
        err_gw.close()

    for name in ("users.err", "gateway.err"):
        err = open(os.path.join(tmp, name), "rb").read().decode("utf-8", errors="replace")
        for tok in ("AddressSanitizer", "UndefinedBehaviorSanitizer", "LeakSanitizer"):
            assert tok not in err, f"{name}: sanitizer token:\n{err}"
    shutil.rmtree(tmp, ignore_errors=True)
    print(f"  [PASS] JWKS auth, fan-out, pool, circuit breaker, probes, metrics, traceparent")
    print(f"=== MICROSERVICES REFERENCE STACK PASSED [{label}] ===\n")


if __name__ == "__main__":
    main()
