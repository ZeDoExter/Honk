#!/usr/bin/env python3
"""End-to-end tests for proc/ (unit suite + HTTP client-disconnect/deadline SIGKILL + zero-zombie checks)."""

import json
import os
import socket
import subprocess
import sys
import tempfile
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


def check_no_san_errors(err_bytes, mode):
    for marker in (b"AddressSanitizer", b"runtime error:", b"LeakSanitizer", b"SUMMARY:"):
        assert marker not in err_bytes, f"[{mode}] sanitizer hit:\n{err_bytes.decode('utf-8', 'replace')}"


def check_no_zombie_children(parent_pid):
    """Scan /proc for any child processes of parent_pid (live or Z zombie)."""
    zombies = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/stat", "r") as f:
                st = f.read()
            rparen = st.rfind(")")
            after = st[rparen + 2 :].split()
            state = after[0]
            ppid = int(after[1])
            if ppid == parent_pid:
                zombies.append((int(entry), state))
        except OSError:
            continue
    assert not zombies, f"leftover child/zombie processes of {parent_pid}: {zombies}"


def main():
    if len(sys.argv) < 2:
        print("usage: test_proc.py <test_proc_bin> [mode]", file=sys.stderr)
        sys.exit(2)
    bin_path = sys.argv[1]
    mode = sys.argv[2] if len(sys.argv) > 2 else "Release"

    print(f"=== Running unit suite ({mode}) ===")
    u = subprocess.run([bin_path, "unit"], capture_output=True)
    sys.stdout.write(u.stdout.decode("utf-8", "replace"))
    if u.returncode != 0:
        sys.stderr.write(u.stderr.decode("utf-8", "replace"))
        raise AssertionError(f"unit suite failed with exit {u.returncode}")
    check_no_san_errors(u.stderr, f"{mode}-unit")
    assert b"ALL PROC UNIT TESTS PASSED" in u.stdout

    print(f"=== Running HTTP cancel/disconnect suite ({mode}) ===")
    srv_port = free_port()
    tmp_dir = tempfile.mkdtemp(prefix="honk-proc-py-")
    pidfile = os.path.join(tmp_dir, "child.pid")
    err_path = os.path.join(tmp_dir, "srv.err")
    err_fh = open(err_path, "wb")
    proc = subprocess.Popen(
        [bin_path, "serve", str(srv_port)],
        stdout=subprocess.DEVNULL,
        stderr=err_fh,
    )

    try:
        wait_for_port(srv_port)

        # Test A: client closes TCP socket after 120ms -> child is SIGKILLed & reaped in <350ms
        s = socket.create_connection(("127.0.0.1", srv_port), timeout=5.0)
        s.sendall(
            f"GET /slow-disconnect?pidfile={pidfile} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{srv_port}\r\nConnection: close\r\n\r\n".encode()
        )
        # Wait up to 120ms (pidfile should appear quickly while sleep is running)
        time.sleep(0.12)
        s.close()
        time.sleep(0.08)

        code, _, raw = http_req(srv_port, "GET", "/last")
        assert code == 200
        last = json.loads(raw)
        assert not last["ok"], last
        assert last["cancelled"] and not last["timed_out"], last
        assert last["term_sig"] == 9, last
        assert last["elapsed_ms"] < 350, f"disconnect abort too slow: {last}"

        if os.path.exists(pidfile):
            with open(pidfile) as pf:
                cpid = int(pf.read().strip())
            try:
                os.kill(cpid, 0)
                raise AssertionError(f"child pid {cpid} still alive after client disconnect!")
            except ProcessLookupError:
                pass
        check_no_zombie_children(proc.pid)
        print(f"  [PASS] HTTP client disconnect SIGKILLed & reaped child in {last['elapsed_ms']}ms")

        # Test B: app.deadline(120) aborts slow child -> 504 Gateway Timeout in <350ms
        t0 = time.monotonic()
        code, _, body = http_req(srv_port, "GET", "/slow-deadline")
        wall_ms = (time.monotonic() - t0) * 1000.0
        assert code == 504, f"expected 504, got {code} body={body!r}"
        assert wall_ms < 350.0, f"deadline abort too slow: {wall_ms:.1f}ms"
        _, _, raw = http_req(srv_port, "GET", "/last")
        last = json.loads(raw)
        assert not last["ok"] and last["cancelled"] and last["term_sig"] == 9, last
        assert last["elapsed_ms"] < 350, last
        check_no_zombie_children(proc.pid)
        print(f"  [PASS] HTTP deadline(120) SIGKILLed & reaped child in {last['elapsed_ms']}ms -> 504")

        # Graceful shutdown for LSan
        code, _, _ = http_req(srv_port, "POST", "/__shutdown")
        assert code == 200
        rc = proc.wait(timeout=5.0)
        assert rc == 0, f"server exited with {rc}"

        err_fh.close()
        with open(err_path, "rb") as fh:
            check_no_san_errors(fh.read(), f"{mode}-serve")
        print(f"ALL PROC TESTS PASSED ({mode})")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2.0)
        try:
            err_fh.close()
        except Exception:
            pass
        for p in (pidfile, err_path):
            try:
                if os.path.exists(p):
                    os.remove(p)
            except OSError:
                pass
        try:
            os.rmdir(tmp_dir)
        except OSError:
            pass


if __name__ == "__main__":
    main()
