#!/usr/bin/env python3
"""End-to-end 2-worker cross-process WebSocket Pub/Sub test (Release + ASan)."""

import base64
import json as pyjson
import os
import signal
import socket
import struct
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
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open")


def make_ws_client_frame(opcode, payload: bytes):
    mask = b"\x12\x34\x56\x78"
    n = len(payload)
    hdr = bytearray([0x80 | opcode])
    if n <= 125:
        hdr.append(0x80 | n)
    elif n <= 65535:
        hdr.append(0x80 | 126)
        hdr.extend(struct.pack("!H", n))
    else:
        hdr.append(0x80 | 127)
        hdr.extend(struct.pack("!Q", n))
    masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    return bytes(hdr) + mask + masked


def read_ws_frame(sock, timeout=2.0):
    sock.settimeout(timeout)
    def rx(n):
        buf = bytearray()
        while len(buf) < n:
            c = sock.recv(n - len(buf))
            if not c:
                raise EOFError("ws closed")
            buf.extend(c)
        return bytes(buf)
    h = rx(2)
    op = h[0] & 0x0F
    plen = h[1] & 0x7F
    if plen == 126:
        plen = struct.unpack("!H", rx(2))[0]
    elif plen == 127:
        plen = struct.unpack("!Q", rx(8))[0]
    data = rx(plen)
    return op, data


def ws_connect(port, path):
    s = socket.create_connection(("127.0.0.1", port), timeout=5.0)
    key = base64.b64encode(os.urandom(16)).decode()
    req = (
        f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
        f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    ).encode()
    s.sendall(req)
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        c = s.recv(4096)
        assert c, "handshake EOF"
        buf.extend(c)
    assert buf.startswith(b"HTTP/1.1 101"), buf[:64]
    return s


def http_post(port, path, body: bytes):
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
        req = (
            f"POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n"
        ).encode() + body
        s.sendall(req)
        resp = b""
        while True:
            c = s.recv(4096)
            if not c:
                break
            resp += c
    assert resp.startswith(b"HTTP/1.1 200"), resp[:80]


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "./test/app_ws_pubsub"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 18490
    label = sys.argv[3] if len(sys.argv) > 3 else "Release"
    print(f"=== Running Cross-Worker WS Pub/Sub Suite [{label}] ({binary}) ===")

    err_path = f"/tmp/honk_wspub_{label}_stderr.txt"
    with open(err_path, "wb") as err_fh:
        proc = subprocess.Popen([binary, str(port)], stdout=subprocess.PIPE, stderr=err_fh)
        conns = []
        try:
            proc.stdout.readline()
            wait_port(port)

            # Open WS clients until we have at least one explicitly on worker 0 and one on worker 1.
            by_worker = {}
            for _ in range(40):
                s = ws_connect(port, "/ws/lobby")
                s.sendall(make_ws_client_frame(1, b"join"))
                op, data = read_ws_frame(s)
                assert op == 1
                info = pyjson.loads(data)
                wid = info["worker"]
                if wid not in by_worker:
                    by_worker[wid] = s
                    conns.append(s)
                else:
                    s.close()
                if 0 in by_worker and 1 in by_worker:
                    break
            assert 0 in by_worker and 1 in by_worker, f"needed both workers, got {list(by_worker.keys())}"
            c0, c1 = by_worker[0], by_worker[1]

            # 1. broadcast_others from Worker 0 -> IDLE Client on Worker 1 receives it; Worker 0 sender does NOT
            c0.sendall(make_ws_client_frame(1, b"say:cross-from-w0"))
            op1, m1 = read_ws_frame(c1, timeout=2.0)
            assert op1 == 1 and m1 == b"cross-from-w0", (op1, m1)
            try:
                got = read_ws_frame(c0, timeout=0.15)
                raise AssertionError(f"sender should not receive broadcast_others, got {got}")
            except socket.timeout:
                pass

            # 2. broadcast from Worker 1 -> BOTH Worker 0 and Worker 1 receive it
            c1.sendall(make_ws_client_frame(1, b"all:cross-from-w1"))
            op0, m0 = read_ws_frame(c0, timeout=2.0)
            op1b, m1b = read_ws_frame(c1, timeout=2.0)
            assert op0 == 1 and m0 == b"cross-from-w1", (op0, m0)
            assert op1b == 1 and m1b == b"cross-from-w1", (op1b, m1b)

            # 3. HTTP POST /push/lobby -> BOTH Worker 0 and Worker 1 WS clients receive it
            http_post(port, "/push/lobby", b"http-to-ws-push")
            op0p, m0p = read_ws_frame(c0, timeout=2.0)
            op1p, m1p = read_ws_frame(c1, timeout=2.0)
            assert op0p == 1 and m0p == b"http-to-ws-push", (op0p, m0p)
            assert op1p == 1 and m1p == b"http-to-ws-push", (op1p, m1p)

            # 4. leave: Worker 1 leaves room -> no longer receives broadcasts
            c1.sendall(make_ws_client_frame(1, b"leave"))
            opl, ml = read_ws_frame(c1, timeout=2.0)
            assert opl == 1 and ml == b"left"
            c0.sendall(make_ws_client_frame(1, b"say:after-leave"))
            try:
                got = read_ws_frame(c1, timeout=0.15)
                raise AssertionError(f"left client should not receive broadcast, got {got}")
            except socket.timeout:
                pass

            for s in conns:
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

    stderr = open(err_path, "rb").read().decode("utf-8", errors="replace")
    for tok in ("AddressSanitizer", "UndefinedBehaviorSanitizer", "LeakSanitizer"):
        assert tok not in stderr, f"sanitizer token in stderr:\n{stderr}"
    print(f"  [PASS] cross-worker WS pub/sub (W0 <-> W1 + HTTP push + leave + SIGTERM exit 0)")
    print(f"=== CROSS-WORKER WS PUB/SUB PASSED [{label}] ===\n")


if __name__ == "__main__":
    main()
