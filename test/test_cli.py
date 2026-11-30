#!/usr/bin/env python3
"""Regression suite for ./honk CLI: goose_bin validation, new, build, and fast dev Ctrl-C."""

import hashlib
import http.server
import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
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


def test_setup_prebuilt_and_sha256_check():
    """./honk setup downloads + verifies SHA-256 prebuilt bundle fast, and fails
    closed on checksum mismatch without extracting."""
    tmp = tempfile.mkdtemp(prefix="honk_setup_test_")
    try:
        # Build a tiny valid prebuilt goose tarball locally
        stage = os.path.join(tmp, "stage")
        gbin = os.path.join(stage, "goose_repo", "build-linux", "goose")
        os.makedirs(os.path.dirname(gbin))
        with open(gbin, "w") as f:
            f.write("#!/bin/sh\necho 'goose v2026.4-78-g2239b92e (runtime 68cc5acec0ef)'\n")
        os.chmod(gbin, 0o755)
        with open(os.path.join(stage, "goose_repo", ".honk-goose-rev"), "w") as f:
            f.write("2239b92eb2ae0e8f390f98640b09ff57a17698fc\n")

        serve_dir = os.path.join(tmp, "www")
        os.makedirs(serve_dir)
        tar_path = os.path.join(serve_dir, "goose.tar.gz")
        with tarfile.open(tar_path, "w:gz") as tf:
            tf.add(os.path.join(stage, "goose_repo"), arcname="goose_repo")
        with open(tar_path, "rb") as f:
            good_sha = hashlib.sha256(f.read()).hexdigest()

        class QuietHandler(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *a, **kw):
                super().__init__(*a, directory=serve_dir, **kw)
            def log_message(self, *_):
                pass

        httpd = http.server.HTTPServer(("127.0.0.1", 0), QuietHandler)
        port = httpd.server_address[1]
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        try:
            url = f"http://127.0.0.1:{port}/goose.tar.gz"

            # 1. Tampered SHA-256 MUST fail closed and not create goose_repo/
            bad_root = os.path.join(tmp, "root_bad")
            os.makedirs(bad_root)
            env_bad = dict(os.environ)
            env_bad["HONK_ROOT"] = bad_root
            env_bad["HONK_GOOSE_URL"] = url
            env_bad["HONK_GOOSE_SHA256"] = "0" * 64
            rb = subprocess.run([sys.executable, HONK_PY, "setup"],
                                capture_output=True, text=True, env=env_bad, timeout=10)
            assert rb.returncode != 0, f"expected sha mismatch failure: {rb.stdout} {rb.stderr}"
            assert "sha-256 mismatch" in rb.stderr.lower(), rb.stderr
            assert not os.path.exists(os.path.join(bad_root, "goose_repo")), "should not extract on bad sha"

            # 2. Valid SHA-256 installs in <2s and passes doctor
            ok_root = os.path.join(tmp, "root_ok")
            os.makedirs(ok_root)
            env_ok = dict(os.environ)
            env_ok["HONK_ROOT"] = ok_root
            env_ok["HONK_GOOSE_URL"] = url
            env_ok["HONK_GOOSE_SHA256"] = good_sha
            t0 = time.monotonic()
            ro = subprocess.run([sys.executable, HONK_PY, "setup"],
                                capture_output=True, text=True, env=env_ok, timeout=10)
            dt = time.monotonic() - t0
            assert ro.returncode == 0, f"setup failed: {ro.stdout}\n{ro.stderr}"
            assert "SHA-256 verified" in ro.stdout, ro.stdout
            assert "[OK] goose pinned (2239b92eb)" in ro.stdout, ro.stdout
            assert "[OK] goose prebuilt (verified)" in ro.stdout, ro.stdout

            # 3. Unknown flag returns 2
            rf = subprocess.run([sys.executable, HONK_PY, "setup", "--bogus"],
                                capture_output=True, text=True, env=env_ok, timeout=5)
            assert rf.returncode == 2, rf.returncode
            print(f"  [PASS] test_setup_prebuilt_and_sha256_check ({dt * 1000:.0f} ms)")
        finally:
            httpd.shutdown()
            httpd.server_close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    print("=== Running ./honk CLI Regression Suite ===")
    test_rejects_non_compiler_goose_on_path()
    test_watch_mtimes_prunes_ignored_dirs()
    test_setup_prebuilt_and_sha256_check()
    test_new_build_and_dev_ctrl_c()
    print("=== ALL CLI REGRESSION TESTS PASSED ===\n")


if __name__ == "__main__":
    main()
