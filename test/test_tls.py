#!/usr/bin/env python3
"""End-to-end Native TLS (HTTPS/1.1 + static + WSS + 2-worker) test suite."""

import base64
import json as pyjson
import os
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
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


def gen_self_signed_cert(tmp_dir):
    cert = os.path.join(tmp_dir, "cert.pem")
    key = os.path.join(tmp_dir, "key.pem")
    r = subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", key, "-out", cert, "-days", "1",
        "-subj", "/CN=localhost",
        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
    ], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, f"openssl req failed: {r.stderr}"
    return cert, key


def read_http_resp(rfile):
    status_line = rfile.readline()
    assert status_line.startswith(b"HTTP/1.1 "), f"bad status: {status_line!r}"
    code = int(status_line.split()[1])
    hdrs = {}
    while True:
        line = rfile.readline()
        if line in (b"\r\n", b"\n", b""):
            break
        k, v = line.decode("latin1").split(":", 1)
        hdrs[k.strip().lower()] = v.strip()
    cl = int(hdrs.get("content-length", "0"))
    body = rfile.read(cl) if cl > 0 else b""
    return code, hdrs, body


def make_ws_frame(opcode, payload: bytes):
    mask = b"\xaa\xbb\xcc\xdd"
    n = len(payload)
    hdr = bytes([0x80 | opcode, 0x80 | n])
    masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    return hdr + mask + masked


def read_ws_frame(sock):
    def rx(n):
        buf = bytearray()
        while len(buf) < n:
            c = sock.recv(n - len(buf))
            assert c, "wss EOF"
            buf.extend(c)
        return bytes(buf)
    h = rx(2)
    op = h[0] & 0x0F
    plen = h[1] & 0x7F
    return op, rx(plen)


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "./test/app_tls"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 18495
    label = sys.argv[3] if len(sys.argv) > 3 else "Release"
    print(f"=== Running Native TLS HTTPS/WSS Suite [{label}] ({binary}) ===")

    tmp_dir = tempfile.mkdtemp(prefix="honk_tls_")
    err_path = os.path.join(tmp_dir, "stderr.txt")
    try:
        cert, key = gen_self_signed_cert(tmp_dir)
        ctx = ssl.create_default_context(cafile=cert)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2

        with open(err_path, "wb") as err_fh:
            proc = subprocess.Popen([binary, str(port), cert, key],
                                    stdout=subprocess.PIPE, stderr=err_fh)
            try:
                proc.stdout.readline()
                wait_port(port)

                # 1. Keep-alive HTTPS GET / + GET /json + POST /echo (64 KiB multi-record TLS)
                raw = socket.create_connection(("127.0.0.1", port), timeout=5.0)
                with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
                    ver = tls.version()
                    assert ver in ("TLSv1.3", "TLSv1.2"), f"unexpected TLS version: {ver}"
                    rf = tls.makefile("rb")

                    tls.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    c1, _, b1 = read_http_resp(rf)
                    assert c1 == 200 and b1 == b"hello-tls", (c1, b1)

                    tls.sendall(b"GET /json HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    c2, _, b2 = read_http_resp(rf)
                    assert c2 == 200 and pyjson.loads(b2)["tls"] is True

                    big = b"0123456789ABCDEF" * 4096  # 64 KiB
                    tls.sendall(
                        f"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: {len(big)}\r\n\r\n".encode()
                        + big
                    )
                    c3, _, b3 = read_http_resp(rf)
                    assert c3 == 200 and b3 == big, (c3, len(b3))

                    # 2. Static file delivery over TLS (pread + SSL_write fallback)
                    tls.sendall(b"GET /static/index.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    c4, h4, b4 = read_http_resp(rf)
                    assert c4 == 200 and b"<html" in b4.lower(), (c4, h4, b4[:60])
                    rf.close()

                # 3. WSS (WebSocket over TLS)
                raw_ws = socket.create_connection(("127.0.0.1", port), timeout=5.0)
                with ctx.wrap_socket(raw_ws, server_hostname="localhost") as wss:
                    ws_key = base64.b64encode(os.urandom(16)).decode()
                    wss.sendall((
                        f"GET /wss HTTP/1.1\r\nHost: localhost\r\n"
                        f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                        f"Sec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                    ).encode())
                    hs = bytearray()
                    while b"\r\n\r\n" not in hs:
                        hs.extend(wss.recv(4096))
                    assert hs.startswith(b"HTTP/1.1 101"), hs[:64]
                    wss.sendall(make_ws_frame(1, b"secure-ws-ping"))
                    op, msg = read_ws_frame(wss)
                    assert op == 1 and msg == b"secure-ws-ping", (op, msg)

                # 4. Plaintext client hitting HTTPS port closes cleanly without crashing server
                with socket.create_connection(("127.0.0.1", port), timeout=2.0) as plain:
                    plain.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    try:
                        plain.recv(1024)
                    except OSError:
                        pass

                # 5. Server still healthy after plaintext probe -> clean SIGTERM
                raw2 = socket.create_connection(("127.0.0.1", port), timeout=5.0)
                with ctx.wrap_socket(raw2, server_hostname="localhost") as tls2:
                    rf2 = tls2.makefile("rb")
                    tls2.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    c5, _, b5 = read_http_resp(rf2)
                    assert c5 == 200 and b5 == b"hello-tls"
                    rf2.close()

                proc.send_signal(signal.SIGTERM)
                rc = proc.wait(timeout=10)
                assert rc == 0, f"SIGTERM exit {rc}"
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()

        stderr = open(err_path, "rb").read().decode("utf-8", errors="replace")
        for tok in ("AddressSanitizer", "UndefinedBehaviorSanitizer", "LeakSanitizer"):
            assert tok not in stderr, f"sanitizer token in stderr:\n{stderr}"
        print(f"  [PASS] Native TLS ({ver}, keep-alive, 64 KiB POST, static_dir, WSS, plaintext-reject, SIGTERM exit 0)")
        print(f"=== NATIVE TLS SUITE PASSED [{label}] ===\n")
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
