#!/usr/bin/env python3
"""End-to-end async SSE & chunked HTTP/1.1 streaming suite (Release + ASan)."""

import json as pyjson
import os
import signal
import socket
import subprocess
import sys
import time


def wait_port(port, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.03)
    raise RuntimeError(f"port {port} did not open")


def http_req(port, method, path, body=b""):
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
        req = (
            f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
        ).encode() + body
        s.sendall(req)
        resp = bytearray()
        while True:
            c = s.recv(65536)
            if not c:
                break
            resp.extend(c)
    hdr, b = bytes(resp).split(b"\r\n\r\n", 1)
    status_line = hdr.split(b"\r\n", 1)[0]
    code = int(status_line.split(b" ")[1])
    return code, hdr, b


def open_chunked(port, path, rcvbuf=None, timeout=5.0):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    if rcvbuf is not None:
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        except OSError:
            pass
    req = f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode()
    s.sendall(req)
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        c = s.recv(4096)
        assert c, f"EOF before headers on {path}"
        buf.extend(c)
    idx = buf.index(b"\r\n\r\n")
    hdr = bytes(buf[:idx])
    rest = bytearray(buf[idx + 4 :])
    assert hdr.startswith(b"HTTP/1.1 200 OK"), hdr
    assert b"transfer-encoding: chunked" in hdr.lower(), hdr
    return s, hdr, rest


def read_chunk(sock, buf: bytearray, timeout=3.0):
    """Read one HTTP/1.1 chunk from sock/buf. Returns payload bytes, or None on clean 0-chunk EOF."""
    sock.settimeout(timeout)
    while True:
        crlf = buf.find(b"\r\n")
        if crlf >= 0:
            sz_line = bytes(buf[:crlf]).split(b";", 1)[0].strip()
            sz = int(sz_line, 16)
            if sz == 0:
                while len(buf) < crlf + 4:
                    c = sock.recv(4096)
                    if not c:
                        raise EOFError("truncated terminal chunk")
                    buf.extend(c)
                assert buf[crlf + 2 : crlf + 4] == b"\r\n", bytes(buf[: crlf + 4])
                del buf[: crlf + 4]
                return None
            total = crlf + 2 + sz + 2
            while len(buf) < total:
                c = sock.recv(max(4096, total - len(buf)))
                if not c:
                    raise EOFError("EOF inside chunk")
                buf.extend(c)
            payload = bytes(buf[crlf + 2 : crlf + 2 + sz])
            assert buf[crlf + 2 + sz : total] == b"\r\n", "missing chunk CRLF"
            del buf[:total]
            return payload
        c = sock.recv(4096)
        if not c:
            raise EOFError("EOF waiting for chunk header")
        buf.extend(c)


def check_stderr_clean(err_path, label):
    stderr = open(err_path, "rb").read().decode("utf-8", errors="replace")
    for tok in ("AddressSanitizer", "UndefinedBehaviorSanitizer", "LeakSanitizer", "runtime error:"):
        assert tok not in stderr, f"[{label}] sanitizer hit in stderr:\n{stderr}"


def run_single_worker_tests(binary, port, label):
    env = dict(os.environ, HONK_WORKERS="1")
    err_path = f"/tmp/honk_astream_{label}_w1_stderr.txt"
    with open(err_path, "wb") as err_fh:
        proc = subprocess.Popen([binary, str(port)], stdout=subprocess.PIPE, stderr=err_fh, env=env)
        conns = []
        try:
            proc.stdout.readline()
            wait_port(port)

            # Sync backwards-compatibility sanity + direct-sse + direct-stream
            code, _, body = http_req(port, "GET", "/sync-sse")
            assert code == 200 and b"data: sync-ok\n\n" in body, (code, body)
            code, _, body = http_req(port, "GET", "/sync-stream")
            assert code == 200 and b"sync-chunk" in body, (code, body)
            code, _, body = http_req(port, "GET", "/direct-sse")
            assert code == 200 and b"data: hello-direct\n\n" in body and b"id: 42\nevent: ping\ndata: direct-ev\n\n" in body, body
            code, _, body = http_req(port, "GET", "/direct-stream")
            assert code == 200 and b"part1;" in body and b"part2" in body, body

            # Test 1: Single-worker non-blocking proof
            # Open 10 concurrent SSE connections on /events/room1
            sse_clients = []
            for _ in range(10):
                s, hdr, buf = open_chunked(port, "/events/room1")
                assert b"text/event-stream" in hdr.lower(), hdr
                sse_clients.append((s, buf))
                conns.append(s)

            # While all 10 stay open, fire 50 GET /ping requests (must all succeed fast!)
            t0 = time.monotonic()
            with socket.create_connection(("127.0.0.1", port), timeout=3.0) as ping_sock:
                for _ in range(50):
                    ping_sock.sendall(b"GET /ping HTTP/1.1\r\nHost: x\r\n\r\n")
                    pbuf = bytearray()
                    while b"\r\n\r\n" not in pbuf:
                        c = ping_sock.recv(4096)
                        assert c, "ping EOF"
                        pbuf.extend(c)
                    hend = pbuf.index(b"\r\n\r\n")
                    assert pbuf.startswith(b"HTTP/1.1 200 OK"), pbuf[:40]
                    while len(pbuf) < hend + 4 + 4:
                        pbuf.extend(ping_sock.recv(4096))
                    assert bytes(pbuf[hend + 4 : hend + 8]) == b"pong"
            dt = time.monotonic() - t0
            assert dt < 2.0, f"50 pings took too long with 10 open SSE: {dt:.2f}s"

            # Publish event -> all 10 receive id: + event: + data:
            code, _, pbody = http_req(port, "POST", "/pub/room1?id=evt-1&event=msg", b"hello-room1")
            assert code == 200 and pyjson.loads(pbody)["sent"] == 10, (code, pbody)
            want = b"id: evt-1\nevent: msg\ndata: hello-room1\n\n"
            for s, buf in sse_clients:
                chunk = read_chunk(s, buf, timeout=2.0)
                assert chunk == want, f"got {chunk!r}, want {want!r}"
            print(f"  [PASS] Test 1 ({label}): 10 concurrent SSE + 50 pings ({dt*1000:.1f}ms) + fan-out")

            # Test 5a: Disconnect cleanup
            code, _, sbody = http_req(port, "GET", "/subs/room1")
            assert pyjson.loads(sbody)["count"] == 10, sbody
            for s, _ in sse_clients:
                s.close()
            conns.clear()
            sse_clients.clear()

            deadline = time.monotonic() + 2.0
            cnt = -1
            while time.monotonic() < deadline:
                _, _, sbody = http_req(port, "GET", "/subs/room1")
                cnt = pyjson.loads(sbody)["count"]
                if cnt == 0:
                    break
                time.sleep(0.02)
            assert cnt == 0, f"expected stream_subscribers('room1') == 0 after close, got {cnt}"
            print(f"  [PASS] Test 5a ({label}): disconnect cleanup -> subscribers=0")

            # Test 3: Async chunked stream_open + stream_publish + stream_close_channel
            sc, shdr, sbuf = open_chunked(port, "/stream/jobs")
            conns.append(sc)
            assert b"text/plain" in shdr.lower(), shdr
            for idx in range(3):
                payload = f"job-chunk-{idx}".encode()
                code, _, pb = http_req(port, "POST", "/stream-pub/jobs", payload)
                assert code == 200 and pyjson.loads(pb)["sent"] == 1
                got = read_chunk(sc, sbuf, timeout=2.0)
                assert got == payload, (got, payload)
            code, _, _ = http_req(port, "POST", "/stream-close/jobs")
            assert code == 200
            eof_chunk = read_chunk(sc, sbuf, timeout=2.0)
            assert eof_chunk is None, f"expected clean chunked EOF, got {eof_chunk!r}"
            assert sc.recv(1024) == b""
            sc.close()
            conns.clear()
            print(f"  [PASS] Test 3 ({label}): async chunked stream_open + 3 chunks + clean EOF")

            # Test 4: Automatic SSE keepalive
            ks, _, kbuf = open_chunked(port, "/events/hb?ka=150")
            conns.append(ks)
            ka_chunk = read_chunk(ks, kbuf, timeout=2.0)
            assert ka_chunk == b": keepalive\n\n", f"expected keepalive, got {ka_chunk!r}"
            ks.close()
            conns.clear()
            print(f"  [PASS] Test 4 ({label}): automatic SSE keepalive (: keepalive\\n\\n)")

            # Also verify clean SIGTERM shutdown sends 0\r\n\r\n to active stream
            ss_end, _, ss_buf = open_chunked(port, "/events/shutdown_room?ka=15000")
            conns.append(ss_end)
            proc.send_signal(signal.SIGTERM)
            eof_sd = read_chunk(ss_end, ss_buf, timeout=3.0)
            assert eof_sd is None, f"expected 0\\r\\n\\r\\n on SIGTERM, got {eof_sd!r}"
            ss_end.close()
            conns.clear()
            rc = proc.wait(timeout=10)
            assert rc == 0, f"SIGTERM exit {rc}"
        finally:
            for s in conns:
                try:
                    s.close()
                except OSError:
                    pass
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    check_stderr_clean(err_path, f"{label}-w1")


def run_multi_worker_test(binary, port, label):
    # Test 2: Cross-worker fan-out (HONK_WORKERS=3, 6 SSE clients across workers)
    env = dict(os.environ, HONK_WORKERS="3")
    err_path = f"/tmp/honk_astream_{label}_w3_stderr.txt"
    with open(err_path, "wb") as err_fh:
        proc = subprocess.Popen([binary, str(port)], stdout=subprocess.PIPE, stderr=err_fh, env=env)
        conns = []
        try:
            proc.stdout.readline()
            wait_port(port)

            clients = []
            workers_seen = set()
            for _ in range(30):
                s, _, buf = open_chunked(port, "/events/global?welcome=1")
                wchunk = read_chunk(s, buf, timeout=2.0)
                assert wchunk.startswith(b"id: 0\nevent: welcome\ndata: worker="), wchunk
                wid = int(wchunk.split(b"worker=")[1].strip())
                workers_seen.add(wid)
                clients.append((s, buf))
                conns.append(s)
                if len(clients) >= 6 and len(workers_seen) >= 2:
                    break
            assert len(clients) >= 6 and len(workers_seen) >= 2, (len(clients), workers_seen)

            code, _, _ = http_req(port, "POST", "/pub/global?id=g1&event=update", b"cross-worker-msg")
            assert code == 200
            want = b"id: g1\nevent: update\ndata: cross-worker-msg\n\n"
            for s, buf in clients:
                got = read_chunk(s, buf, timeout=2.0)
                assert got == want, (got, want)
            print(f"  [PASS] Test 2 ({label}): 3-worker fan-out to {len(clients)} clients (workers={sorted(workers_seen)})")

            for s, _ in clients:
                s.close()
            conns.clear()

            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=10)
            assert rc == 0, f"SIGTERM exit {rc}"
        finally:
            for s in conns:
                try:
                    s.close()
                except OSError:
                    pass
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    check_stderr_clean(err_path, f"{label}-w3")


def run_backpressure_test(binary, port, label):
    # Test 5b: Slow-consumer backpressure ($HONK_MAX_PENDING_TX=4096)
    env = dict(os.environ, HONK_WORKERS="1", HONK_MAX_PENDING_TX="4096")
    err_path = f"/tmp/honk_astream_{label}_bp_stderr.txt"
    with open(err_path, "wb") as err_fh:
        proc = subprocess.Popen([binary, str(port)], stdout=subprocess.PIPE, stderr=err_fh, env=env)
        conns = []
        try:
            proc.stdout.readline()
            wait_port(port)

            slow_s, _, _ = open_chunked(port, "/events/bp?shrink=1", rcvbuf=4096)
            conns.append(slow_s)
            fast_s, _, fast_buf = open_chunked(port, "/events/bp")
            conns.append(fast_s)

            _, _, sb = http_req(port, "GET", "/subs/bp")
            assert pyjson.loads(sb)["count"] == 2, sb

            # Publish 16 KiB chunks until slow consumer's pending_tx exceeds 4096 bytes and drops.
            # (Kernel SO_SNDBUF=16384 + SO_RCVBUF=4096 can buffer ~32-40 KiB before EAGAIN kicks in,
            # so send 16 KiB bursts while fast client drains cleanly.)
            payload_16k = b"X" * 16384
            dropped = False
            sent_batches = 0
            for i in range(8):
                code, _, _ = http_req(port, "POST", f"/pub/bp?id={i}&event=bulk", payload_16k)
                assert code == 200
                sent_batches += 1
                got = read_chunk(fast_s, fast_buf, timeout=2.0)
                assert got == f"id: {i}\nevent: bulk\ndata: ".encode() + payload_16k + b"\n\n"
                _, _, sb2 = http_req(port, "GET", "/subs/bp")
                if pyjson.loads(sb2)["count"] == 1:
                    dropped = True
                    break
            assert dropped, "slow consumer was not dropped by HONK_MAX_PENDING_TX=4096 backpressure"

            # Verify fast client still receives subsequent publishes cleanly
            code, _, pb = http_req(port, "POST", "/pub/bp?id=final&event=ok", b"still-alive")
            assert code == 200 and pyjson.loads(pb)["sent"] == 1, pb
            got_final = read_chunk(fast_s, fast_buf, timeout=2.0)
            assert got_final == b"id: final\nevent: ok\ndata: still-alive\n\n"

            slow_s.close()
            fast_s.close()
            conns.clear()

            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=10)
            assert rc == 0, f"SIGTERM exit {rc}"
            print(f"  [PASS] Test 5b ({label}): slow consumer dropped after {sent_batches}x16KiB, fast client intact")
        finally:
            for s in conns:
                try:
                    s.close()
                except OSError:
                    pass
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    check_stderr_clean(err_path, f"{label}-bp")


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "./test/test_async_stream"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 18492
    label = sys.argv[3] if len(sys.argv) > 3 else "Release"
    print(f"=== Running Async Stream Suite [{label}] ({binary}) ===")
    run_single_worker_tests(binary, port, label)
    run_multi_worker_test(binary, port + 1, label)
    run_backpressure_test(binary, port + 2, label)
    print(f"=== ALL ASYNC STREAM TESTS PASSED [{label}] ===\n")


if __name__ == "__main__":
    main()
