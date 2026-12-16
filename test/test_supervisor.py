#!/usr/bin/env python3
"""End-to-end dedicated supervisor suite (Release + ASan+UBSan+LSan):
1. Dedicated non-serving supervisor (supervisor PID never serves /pid; 3 distinct workers).
2. Crash respawn (SIGKILL + /crash -> <1s replacement, honk_worker_restarts_total increments).
3. SIGHUP zero-downtime rolling reload under concurrent load (0 failures, all 3 PIDs rotate).
4. SIGUSR2 zero-downtime binary upgrade under concurrent load (0 failures, v2 takes over, old exits 0).
5. SIGTERM graceful shutdown (exit 0, zero zombies) + unix: socket fd inheritance + direct listen_supervised.
"""

import http.client
import json as pyjson
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time


def wait_port(port, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.03)
    raise RuntimeError(f"port {port} did not open")


def req(port, method, path):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    c.request(method, path, headers={"Connection": "close"})
    r = c.getresponse()
    body = r.read().decode("utf-8", errors="replace")
    c.close()
    return r.status, body


def unix_req(sock_path, path):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5.0)
    s.connect(sock_path)
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode())
    raw = b""
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        raw += chunk
    s.close()
    head, _, body = raw.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0].decode("latin1")
    code = int(status_line.split(" ")[1])
    return code, body.decode("utf-8", errors="replace")


def parse_metric(text, pattern):
    m = re.search(pattern, text, re.MULTILINE)
    assert m, f"metric pattern not found: {pattern}\n---\n{text}"
    return int(m.group(1))


def collect_workers(port, sup_pid, expected_n=3, max_iters=80):
    pids = {}
    for _ in range(max_iters):
        st, body = req(port, "GET", "/pid")
        assert st == 200, (st, body)
        d = pyjson.loads(body)
        assert d["pid"] != sup_pid, f"supervisor PID {sup_pid} served /pid!"
        pids[d["worker_id"]] = d
        if len(pids) == expected_n:
            return pids
        time.sleep(0.01)
    raise AssertionError(f"only saw {len(pids)}/{expected_n} worker_ids: {pids}")


def run_load_during(port, stop_evt, errors, ok_count_box, version_seen):
    while not stop_evt.is_set():
        try:
            st, body = req(port, "GET", "/pid")
            if st != 200:
                errors.append(f"HTTP {st}: {body}")
            else:
                d = pyjson.loads(body)
                version_seen.add(d["version"])
                ok_count_box[0] += 1
        except Exception as e:
            errors.append(f"exc: {e}")


def assert_no_zombies(pids):
    for p in pids:
        try:
            with open(f"/proc/{p}/stat", "r") as f:
                st_line = f.read()
            # State char is after last ')'
            state = st_line[st_line.rfind(")") + 2]
            assert state != "Z", f"zombie process left behind: pid {p}"
        except FileNotFoundError:
            pass


def test_unix_upgrade(binary, label):
    with tempfile.TemporaryDirectory(prefix="honk_sup_unix_") as tmp:
        sock_path = os.path.join(tmp, "sup.sock")
        v2_wrapper = os.path.join(tmp, "v2_exec.sh")
        with open(v2_wrapper, "w") as f:
            f.write(f"#!/bin/sh\nexport TEST_VERSION=v2\nexec \"{os.path.abspath(binary)}\" \"$@\"\n")
        os.chmod(v2_wrapper, 0o755)

        env = dict(os.environ)
        env["HONK_SUPERVISE"] = "1"
        env["HONK_WORKERS"] = "2"
        env["HONK_BIND"] = f"unix:{sock_path}"
        env["HONK_EXEC_BIN"] = v2_wrapper
        env["TEST_VERSION"] = "v1"
        env["HONK_DRAIN_MS"] = "300"

        err_path = f"/tmp/honk_sup_unix_{label}_stderr.txt"
        with open(err_path, "wb") as err_fh:
            proc = subprocess.Popen([binary, "0"], stdout=subprocess.PIPE, stderr=err_fh, env=env)
            new_sup_pid = None
            try:
                proc.stdout.readline()
                deadline = time.monotonic() + 5.0
                while not os.path.exists(sock_path):
                    assert time.monotonic() < deadline, "unix socket not created"
                    time.sleep(0.02)

                st, body = unix_req(sock_path, "/pid")
                assert st == 200
                d1 = pyjson.loads(body)
                assert d1["version"] == "v1" and d1["ppid"] == proc.pid, d1

                proc.send_signal(signal.SIGUSR2)
                rc = proc.wait(timeout=10)
                assert rc == 0, f"old unix supervisor exit {rc}"

                assert os.path.exists(sock_path), "unix socket unlinked during SIGUSR2 upgrade!"
                st, body = unix_req(sock_path, "/pid")
                assert st == 200
                d2 = pyjson.loads(body)
                assert d2["version"] == "v2" and d2["ppid"] != proc.pid, d2
                new_sup_pid = d2["ppid"]

                os.kill(new_sup_pid, signal.SIGTERM)
                for _ in range(100):
                    try:
                        os.kill(new_sup_pid, 0)
                        time.sleep(0.05)
                    except ProcessLookupError:
                        break
                assert not os.path.exists(sock_path), "unix socket should be unlinked on final shutdown"
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                elif new_sup_pid is None:
                    try:
                        st, body = req(port, "GET", "/pid")
                        if st == 200:
                            cand = pyjson.loads(body).get("ppid")
                            if cand and cand != proc.pid:
                                new_sup_pid = cand
                    except Exception:
                        pass
                if new_sup_pid:
                    try:
                        os.kill(new_sup_pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

        stderr = open(err_path, "rb").read().decode("utf-8", errors="replace")
        for tok in ("AddressSanitizer", "UndefinedBehaviorSanitizer", "LeakSanitizer"):
            assert tok not in stderr, f"unix sanitizer hit:\n{stderr}"
    print(f"  [PASS] unix: socket fd inheritance across SIGUSR2 upgrade [{label}]")


def test_direct_listen_supervised(binary, port, label):
    env = dict(os.environ)
    env.pop("HONK_SUPERVISE", None)
    env.pop("HONK_WORKERS", None)
    env["HONK_DRAIN_MS"] = "200"
    err_path = f"/tmp/honk_sup_direct_{label}_stderr.txt"
    with open(err_path, "wb") as err_fh:
        proc = subprocess.Popen([binary, str(port), "supervised"], stdout=subprocess.PIPE, stderr=err_fh, env=env)
        try:
            proc.stdout.readline()
            wait_port(port)
            workers = collect_workers(port, proc.pid, expected_n=3)
            assert len({w["pid"] for w in workers.values()}) == 3
            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=10)
            assert rc == 0, f"direct supervised SIGTERM exit {rc}"
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    stderr = open(err_path, "rb").read().decode("utf-8", errors="replace")
    for tok in ("AddressSanitizer", "UndefinedBehaviorSanitizer", "LeakSanitizer"):
        assert tok not in stderr, f"direct supervised sanitizer hit:\n{stderr}"
    print(f"  [PASS] honk::listen_supervised(port, 3) [{label}]")


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "./test/test_supervisor"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 18530
    label = sys.argv[3] if len(sys.argv) > 3 else "Release"
    print(f"=== Running Supervisor Suite [{label}] ({binary} :{port}) ===")

    with tempfile.TemporaryDirectory(prefix="honk_sup_v2_") as tmp:
        v2_wrapper = os.path.join(tmp, "test_supervisor_v2.sh")
        with open(v2_wrapper, "w") as f:
            f.write(f"#!/bin/sh\nexport TEST_VERSION=v2\nexec \"{os.path.abspath(binary)}\" \"$@\"\n")
        os.chmod(v2_wrapper, 0o755)

        env = dict(os.environ)
        env["HONK_SUPERVISE"] = "1"
        env["HONK_WORKERS"] = "3"
        env["HONK_DRAIN_MS"] = "300"
        env["TEST_VERSION"] = "v1"
        env["HONK_EXEC_BIN"] = v2_wrapper

        err_path = f"/tmp/honk_supervisor_{label}_stderr.txt"
        new_sup_pid = None

        with open(err_path, "wb") as err_fh:
            proc = subprocess.Popen(
                [binary, str(port)],
                stdout=subprocess.PIPE,
                stderr=err_fh,
                env=env,
            )
            try:
                startup = proc.stdout.readline().decode("utf-8", errors="replace")
                assert "listening on port" in startup, startup
                wait_port(port)

                # Test 1: 3 distinct worker PIDs serve traffic; supervisor PID never serves /pid
                w1 = collect_workers(port, proc.pid, expected_n=3)
                pids1 = {w["pid"] for w in w1.values()}
                assert len(pids1) == 3, w1
                assert proc.pid not in pids1
                for info in w1.values():
                    assert info["ppid"] == proc.pid, info
                    assert info["version"] == "v1", info
                st, body = req(port, "GET", "/healthz")
                assert st == 200 and pyjson.loads(body) == {"status": "ok"}, (st, body)
                print("  [PASS] Test 1: 3 distinct supervised workers, supervisor non-serving")

                # Test 2: Crash respawn (SIGKILL worker + /crash _exit(42)) < 1s + restarts metric
                victim_pid = w1[0]["pid"]
                t0 = time.monotonic()
                os.kill(victim_pid, signal.SIGKILL)

                # Wait for slot 0 replacement within < 1s
                replaced_pid = None
                while time.monotonic() - t0 < 1.5:
                    try:
                        st, body = req(port, "GET", "/pid")
                        if st == 200:
                            d = pyjson.loads(body)
                            if d["worker_id"] == 0 and d["pid"] != victim_pid:
                                replaced_pid = d["pid"]
                                break
                    except OSError:
                        pass
                    time.sleep(0.02)
                elapsed_kill = time.monotonic() - t0
                assert replaced_pid is not None and elapsed_kill < 1.0, f"SIGKILL respawn took {elapsed_kill:.3f}s"

                # Trigger /crash (_exit(42)) on a worker
                try:
                    req(port, "POST", "/crash")
                except Exception:
                    pass
                time.sleep(0.25)

                w2 = collect_workers(port, proc.pid, expected_n=3)
                pids2 = {w["pid"] for w in w2.values()}
                assert len(pids2) == 3, w2
                assert victim_pid not in pids2
                assert_no_zombies([victim_pid])

                st, mbody = req(port, "GET", "/metrics")
                assert st == 200
                restarts = parse_metric(mbody, r"^honk_worker_restarts_total\s+(\d+)$")
                assert restarts >= 2, f"expected >= 2 restarts, got {restarts}\n{mbody}"
                print(f"  [PASS] Test 2: Crash respawn (SIGKILL in {elapsed_kill*1000:.0f}ms + /crash), restarts={restarts}")

                # Test 3: SIGHUP zero-downtime rolling reload under continuous concurrent HTTP load
                stop_evt = threading.Event()
                errors = []
                ok_cnt = [0]
                vers_seen = set()
                threads = [
                    threading.Thread(target=run_load_during, args=(port, stop_evt, errors, ok_cnt, vers_seen))
                    for _ in range(4)
                ]
                for t in threads:
                    t.start()
                time.sleep(0.05)
                proc.send_signal(signal.SIGHUP)
                # Let rolling reload finish and serve plenty of requests
                deadline = time.monotonic() + 5.0
                while ok_cnt[0] < 150 and time.monotonic() < deadline:
                    time.sleep(0.02)
                time.sleep(0.3)
                stop_evt.set()
                for t in threads:
                    t.join(timeout=5.0)
                assert not errors, f"SIGHUP load had failures: {errors[:5]}"
                assert ok_cnt[0] >= 100, f"expected >= 100 reqs, got {ok_cnt[0]}"

                w3 = collect_workers(port, proc.pid, expected_n=3)
                pids3 = {w["pid"] for w in w3.values()}
                assert len(pids3) == 3 and pids3.isdisjoint(pids2), f"expected all 3 PIDs rotated: {pids2} -> {pids3}"
                assert_no_zombies(pids2)
                print(f"  [PASS] Test 3: SIGHUP rolling reload ({ok_cnt[0]} concurrent reqs, 0 failures, 3/3 rotated)")

                # Test 4: SIGUSR2 zero-downtime binary upgrade under continuous concurrent HTTP load
                stop_evt2 = threading.Event()
                errors2 = []
                ok_cnt2 = [0]
                vers_seen2 = set()
                threads2 = [
                    threading.Thread(target=run_load_during, args=(port, stop_evt2, errors2, ok_cnt2, vers_seen2))
                    for _ in range(4)
                ]
                for t in threads2:
                    t.start()
                time.sleep(0.05)
                proc.send_signal(signal.SIGUSR2)

                # Old supervisor must exit 0 after new v2 supervisor takes over
                rc_old = proc.wait(timeout=10)
                assert rc_old == 0, f"old supervisor exited with {rc_old}"

                # Keep load running briefly against v2 workers
                deadline2 = time.monotonic() + 5.0
                while (ok_cnt2[0] < 150 or "v2" not in vers_seen2) and time.monotonic() < deadline2:
                    time.sleep(0.02)
                stop_evt2.set()
                for t in threads2:
                    t.join(timeout=5.0)
                assert not errors2, f"SIGUSR2 load had failures: {errors2[:5]}"
                assert ok_cnt2[0] >= 100, f"expected >= 100 reqs, got {ok_cnt2[0]}"
                assert "v2" in vers_seen2, f"expected v2 responses, saw {vers_seen2}"

                w4 = collect_workers(port, proc.pid, expected_n=3)
                pids4 = {w["pid"] for w in w4.values()}
                assert len(pids4) == 3 and pids4.isdisjoint(pids3), (pids3, pids4)
                sup_pids_v2 = {w["ppid"] for w in w4.values()}
                assert len(sup_pids_v2) == 1
                new_sup_pid = next(iter(sup_pids_v2))
                assert new_sup_pid != proc.pid and new_sup_pid > 1
                for info in w4.values():
                    assert info["version"] == "v2", info
                assert_no_zombies(pids3)
                print(f"  [PASS] Test 4: SIGUSR2 upgrade ({ok_cnt2[0]} concurrent reqs, 0 failures, new sup={new_sup_pid})")

                # Test 5: SIGTERM graceful shutdown on new supervisor -> clean exit, zero zombies
                os.kill(new_sup_pid, signal.SIGTERM)
                deadline_down = time.monotonic() + 10.0
                alive = True
                while time.monotonic() < deadline_down:
                    try:
                        os.kill(new_sup_pid, 0)
                        time.sleep(0.05)
                    except ProcessLookupError:
                        alive = False
                        break
                assert not alive, f"new supervisor {new_sup_pid} did not exit on SIGTERM"
                assert_no_zombies(list(pids4) + [new_sup_pid])
                print("  [PASS] Test 5: SIGTERM graceful shutdown (clean exit, zero zombies)")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                elif new_sup_pid is None:
                    try:
                        st, body = req(port, "GET", "/pid")
                        if st == 200:
                            cand = pyjson.loads(body).get("ppid")
                            if cand and cand != proc.pid:
                                new_sup_pid = cand
                    except Exception:
                        pass
                if new_sup_pid:
                    try:
                        os.kill(new_sup_pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

        stderr = open(err_path, "rb").read().decode("utf-8", errors="replace")
        for tok in ("AddressSanitizer", "UndefinedBehaviorSanitizer", "LeakSanitizer"):
            assert tok not in stderr, f"sanitizer token in stderr:\n{stderr}"

    test_unix_upgrade(binary, label)
    test_direct_listen_supervised(binary, port + 1, label)
    print(f"=== SUPERVISOR SUITE PASSED [{label}] ===\n")


if __name__ == "__main__":
    main()
