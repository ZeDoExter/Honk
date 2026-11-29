#!/usr/bin/env python3
"""Regression suite for ./honk CLI: goose_bin validation, new, build, and fast dev Ctrl-C."""

import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HONK_PY = os.path.join(ROOT, "honk.py")


def wait_port(port, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def pick_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_rejects_non_compiler_goose_on_path():
    """Fresh clone (no goose_repo/) with an unrelated `goose` binary on PATH
    (e.g. Block's AI CLI returning `1.59.0`) must be rejected cleanly by
    goose_bin(), doctor, and dev — never executing `goose build` on the wrong CLI."""
    tmp = tempfile.mkdtemp(prefix="honk_cli_fake_")
    try:
        fake_bin = os.path.join(tmp, "bin")
        fake_root = os.path.join(tmp, "honk_root")
        os.makedirs(fake_bin)
        os.makedirs(fake_root)
        fake_goose = os.path.join(fake_bin, "goose")
        with open(fake_goose, "w") as f:
            f.write("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo ' 1.59.0'; exit 0; fi\n")
            f.write("echo 'error: unrecognized subcommand build' >&2; exit 2\n")
        os.chmod(fake_goose, 0o755)

        app_dir = os.path.join(tmp, "app")
        os.makedirs(app_dir)
        with open(os.path.join(app_dir, "main.goose"), "w") as f:
            f.write("fn main() {}\n")

        env = dict(os.environ)
        env["HONK_ROOT"] = fake_root
        env["PATH"] = fake_bin + os.pathsep + env.get("PATH", "")

        t0 = time.monotonic()
        r = subprocess.run([sys.executable, HONK_PY, "dev", app_dir],
                           capture_output=True, text=True, env=env, timeout=5)
        dt = time.monotonic() - t0
        assert r.returncode != 0, f"dev should fail without Goose compiler: {r.stdout} {r.stderr}"
        assert "setup" in (r.stdout + r.stderr).lower(), r.stderr
        assert "unrecognized subcommand" not in (r.stdout + r.stderr), r.stderr
        assert dt < 2.0, f"dev took too long to fail fast: {dt:.2f}s"

        rd = subprocess.run([sys.executable, HONK_PY, "doctor"],
                            capture_output=True, text=True, env=env, timeout=5)
        assert rd.returncode != 0 and "non-compiler" in rd.stdout, rd.stdout
        print("  [PASS] test_rejects_non_compiler_goose_on_path")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_watch_mtimes_prunes_ignored_dirs():
    sys.path.insert(0, ROOT)
    import honk
    tmp = tempfile.mkdtemp(prefix="honk_watch_")
    try:
        os.makedirs(os.path.join(tmp, ".git"))
        os.makedirs(os.path.join(tmp, "node_modules"))
        os.makedirs(os.path.join(tmp, "dist"))
        with open(os.path.join(tmp, "main.goose"), "w") as f:
            f.write("fn main() {}\n")
        with open(os.path.join(tmp, ".git", "ignored.goose"), "w") as f:
            f.write("ignored\n")
        with open(os.path.join(tmp, "node_modules", "ignored.goose"), "w") as f:
            f.write("ignored\n")
        with open(os.path.join(tmp, "dist", "ignored.goose"), "w") as f:
            f.write("ignored\n")
        m = honk.watch_mtimes([tmp])
        assert list(m.keys()) == [os.path.join(tmp, "main.goose")], m
        print("  [PASS] test_watch_mtimes_prunes_ignored_dirs")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_new_build_and_dev_ctrl_c():
    tmp = tempfile.mkdtemp(prefix="honk_cli_app_")
    try:
        app_dir = os.path.join(tmp, "my-api")
        r = subprocess.run([sys.executable, HONK_PY, "new", app_dir],
                           capture_output=True, text=True, cwd=ROOT, timeout=10)
        assert r.returncode == 0, r.stdout + r.stderr
        assert os.path.isfile(os.path.join(app_dir, "main.goose"))

        # Dev server: starts, serves HTTP 200, and exits cleanly in <2s on SIGINT
        port = pick_free_port()
        proc = subprocess.Popen(
            [sys.executable, HONK_PY, "dev", app_dir, str(port)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=ROOT,
        )
        try:
            assert wait_port(port, timeout=20.0), "dev server did not bind in time"
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
                s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                resp = s.recv(4096)
            assert b"200 OK" in resp and b"Hello from my-api" in resp, resp

            t0 = time.monotonic()
            proc.send_signal(signal.SIGINT)
            rc = proc.wait(timeout=3.0)
            dt = time.monotonic() - t0
            assert rc == 0, f"dev SIGINT exit={rc}"
            assert dt < 2.0, f"dev stop hung ({dt:.2f}s)"
            assert not os.path.exists(os.path.join(app_dir, ".honk-dev-main")), "leftover dev binary"
            print(f"  [PASS] test_new_build_and_dev_ctrl_c (stopped in {dt * 1000:.0f} ms)")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    print("=== Running ./honk CLI Regression Suite ===")
    test_rejects_non_compiler_goose_on_path()
    test_watch_mtimes_prunes_ignored_dirs()
    test_new_build_and_dev_ctrl_c()
    print("=== ALL CLI REGRESSION TESTS PASSED ===\n")


if __name__ == "__main__":
    main()
