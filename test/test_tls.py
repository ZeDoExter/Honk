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


def gen_mtls_certs(tmp_dir):
    def gen_ca_and_client(prefix, cn):
        ca_cert = os.path.join(tmp_dir, f"{prefix}_ca.pem")
        ca_key = os.path.join(tmp_dir, f"{prefix}_ca_key.pem")
        r = subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", ca_key, "-out", ca_cert, "-days", "1",
            "-subj", f"/CN={prefix}-ca",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ], capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, f"openssl ca failed: {r.stderr}"

        cli_csr = os.path.join(tmp_dir, f"{prefix}_cli.csr")
        cli_key = os.path.join(tmp_dir, f"{prefix}_cli_key.pem")
        cli_cert = os.path.join(tmp_dir, f"{prefix}_cli.pem")
        r2 = subprocess.run([
            "openssl", "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", cli_key, "-out", cli_csr,
            "-subj", f"/CN={cn}/O=HonkTest",
        ], capture_output=True, text=True, timeout=30)
        assert r2.returncode == 0, f"openssl csr failed: {r2.stderr}"

        r3 = subprocess.run([
            "openssl", "x509", "-req", "-in", cli_csr,
            "-CA", ca_cert, "-CAkey", ca_key, "-CAcreateserial",
            "-out", cli_cert, "-days", "1",
        ], capture_output=True, text=True, timeout=30)
        assert r3.returncode == 0, f"openssl x509 sign failed: {r3.stderr}"
        return ca_cert, cli_cert, cli_key

    ca_cert, cli_cert, cli_key = gen_ca_and_client("client", "client-alice")
    _, rogue_cert, rogue_key = gen_ca_and_client("rogue", "rogue-mallory")
    return ca_cert, cli_cert, cli_key, rogue_cert, rogue_key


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


def h2_frame(ftype, flags, sid, payload=b""):
    n = len(payload)
    return bytes([
        (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff,
        ftype, flags,
        (sid >> 24) & 0x7f, (sid >> 16) & 0xff, (sid >> 8) & 0xff, sid & 0xff,
    ]) + payload


def h2_read_frame(sock):
    def rx(n):
        buf = bytearray()
        while len(buf) < n:
            c = sock.recv(n - len(buf))
            assert c, "h2 EOF"
            buf.extend(c)
        return bytes(buf)
    h = rx(9)
    n = (h[0] << 16) | (h[1] << 8) | h[2]
    ftype, flags = h[3], h[4]
    sid = struct.unpack("!I", h[5:9])[0] & 0x7fffffff
    return ftype, flags, sid, rx(n) if n > 0 else b""


def run_h2_tests(port, cert):
    # A. Real `curl --http2` (nghttp2): GET /, GET /json, 80 KiB POST /echo, static_dir, multi-URL single conn
    if shutil.which("curl"):
        r = subprocess.run([
            "curl", "-sS", "--http2", "--cacert", cert, "-D", "-",
            f"https://localhost:{port}/",
        ], capture_output=True, text=True, timeout=15)
        assert r.returncode == 0, f"curl h2 GET / failed: {r.stderr}"
        assert r.stdout.startswith("HTTP/2 200") and r.stdout.endswith("hello-tls"), r.stdout[:120]

        # 80 KiB POST exceeds default 65535 flow-control window in BOTH directions!
        big = ("0123456789ABCDEF" * 5120).encode()  # 80 KiB
        r2 = subprocess.run([
            "curl", "-sS", "--http2", "--cacert", cert, "-X", "POST",
            "--data-binary", "@-", f"https://localhost:{port}/echo",
        ], input=big, capture_output=True, timeout=15)
        assert r2.returncode == 0 and r2.stdout == big, f"curl h2 80KiB POST failed: rc={r2.returncode} len={len(r2.stdout)} err={r2.stderr}"

        # Static file + multiplexed parallel requests (-Z) on HTTP/2
        r3 = subprocess.run([
            "curl", "-sS", "--http2", "-Z", "--cacert", cert,
            "-w", "\n%{http_version}:%{http_code}\n",
            f"https://localhost:{port}/",
            f"https://localhost:{port}/json",
            f"https://localhost:{port}/static/index.html",
        ], capture_output=True, text=True, timeout=15)
        assert r3.returncode == 0, f"curl h2 -Z failed: {r3.stderr}"
        assert r3.stdout.count("2:200") == 3, r3.stdout
        assert "hello-tls" in r3.stdout and '"tls":true' in r3.stdout and "<html" in r3.stdout.lower(), r3.stdout

    # B. Raw RFC 9113 multiplexed burst + PING ACK + HPACK Huffman + dynamic indexing
    h2ctx = ssl.create_default_context(cafile=cert)
    h2ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    h2ctx.set_alpn_protocols(["h2", "http/1.1"])
    raw = socket.create_connection(("127.0.0.1", port), timeout=5.0)
    with h2ctx.wrap_socket(raw, server_hostname="localhost") as s:
        assert s.selected_alpn_protocol() == "h2", f"expected ALPN h2, got {s.selected_alpn_protocol()}"
        # Stream 1: GET / (indexed :method=GET 0x82, :path=/ 0x84, :scheme=https 0x87, :authority=localhost)
        h1 = bytes([0x82, 0x84, 0x87, 0x41, 9]) + b"localhost"
        # Stream 3: GET /json (reuses dynamic index 62 for :authority=localhost! + literal :path=/json)
        h3 = bytes([0x82, 0x87, 0xbe, 0x04, 5]) + b"/json"
        # Stream 5: POST /echo (0x83 :method=POST, :scheme=https 0x87, dyn 62 :authority, :path=/echo)
        h5 = bytes([0x83, 0x87, 0xbe, 0x04, 5]) + b"/echo"

        burst = (
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
            + h2_frame(0x04, 0x00, 0, b"")              # client SETTINGS
            + h2_frame(0x06, 0x00, 0, b"honkping")      # PING
            + h2_frame(0x01, 0x05, 1, h1)               # Stream 1 HEADERS (END_STREAM|END_HEADERS)
            + h2_frame(0x01, 0x05, 3, h3)               # Stream 3 HEADERS (END_STREAM|END_HEADERS)
            + h2_frame(0x01, 0x04, 5, h5)               # Stream 5 HEADERS (END_HEADERS)
            + h2_frame(0x00, 0x01, 5, b"h2-mux-body")   # Stream 5 DATA (END_STREAM)
        )
        s.sendall(burst)

        got_settings = False
        got_settings_ack = False
        got_ping_ack = False
        bodies = {1: bytearray(), 3: bytearray(), 5: bytearray()}
        done = set()
        deadline = time.monotonic() + 5.0
        while len(done) < 3 or not (got_settings and got_settings_ack and got_ping_ack):
            assert time.monotonic() < deadline, f"h2 timeout: done={done} s={got_settings} sa={got_settings_ack} p={got_ping_ack}"
            ft, fl, sid, pay = h2_read_frame(s)
            if ft == 0x04:
                if fl & 0x01:
                    got_settings_ack = True
                else:
                    got_settings = True
                    s.sendall(h2_frame(0x04, 0x01, 0, b""))  # ACK server SETTINGS
            elif ft == 0x06 and (fl & 0x01):
                assert pay == b"honkping", pay
                got_ping_ack = True
            elif ft == 0x01 and sid in bodies:
                assert pay and pay[0] == 0x88, f"expected :status 200 (0x88) on stream {sid}, got {pay[:4]!r}"
                if fl & 0x01:
                    done.add(sid)
            elif ft == 0x00 and sid in bodies:
                bodies[sid].extend(pay)
                if fl & 0x01:
                    done.add(sid)

        assert bytes(bodies[1]) == b"hello-tls", bodies[1]
        assert pyjson.loads(bytes(bodies[3]))["tls"] is True, bodies[3]
        assert bytes(bodies[5]) == b"h2-mux-body", bodies[5]
        s.sendall(h2_frame(0x07, 0x00, 0, struct.pack("!II", 0, 0)))  # clean GOAWAY

    # B2. Pre-END_STREAM WINDOW_UPDATE on open upload stream (curl 8.18+ behavior):
    #     client advertises 64 KiB INITIAL_WINDOW_SIZE, enlarges stream 1 window before
    #     sending final DATA(END_STREAM), then expects full 80 KiB echo with no extra WU.
    raw_wu = socket.create_connection(("127.0.0.1", port), timeout=5.0)
    with h2ctx.wrap_socket(raw_wu, server_hostname="localhost") as sw:
        sw.settimeout(5.0)
        assert sw.selected_alpn_protocol() == "h2"
        payload80 = b"W" * 81920
        h_post = bytes([0x83, 0x87, 0x41, 9]) + b"localhost" + bytes([0x04, 5]) + b"/echo"
        sw.sendall(
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
            + h2_frame(0x04, 0x00, 0, struct.pack("!HI", 4, 65536))          # INITIAL_WINDOW_SIZE=65536
            + h2_frame(0x08, 0x00, 0, struct.pack("!I", 1048576))           # conn window += 1 MiB
            + h2_frame(0x01, 0x04, 1, h_post)                               # POST /echo (END_HEADERS only)
            + h2_frame(0x08, 0x00, 1, struct.pack("!I", 1048576))           # stream 1 WU BEFORE END_STREAM!
            + h2_frame(0x00, 0x00, 1, payload80[:16384])
            + h2_frame(0x00, 0x00, 1, payload80[16384:32768])
            + h2_frame(0x00, 0x00, 1, payload80[32768:49152])
            + h2_frame(0x00, 0x00, 1, payload80[49152:65535])
        )
        win0 = win1 = 0
        while win0 < 16385 or win1 < 16385:
            ft, fl, sid, pay = h2_read_frame(sw)
            if ft == 0x04 and not (fl & 0x01):
                sw.sendall(h2_frame(0x04, 0x01, 0))
            elif ft == 0x08:
                inc = struct.unpack("!I", pay)[0] & 0x7fffffff
                if sid == 0:
                    win0 += inc
                elif sid == 1:
                    win1 += inc
        sw.sendall(
            h2_frame(0x00, 0x00, 1, payload80[65535:81919])
            + h2_frame(0x00, 0x01, 1, payload80[81919:])
        )
        echo_body = bytearray()
        while True:
            ft, fl, sid, pay = h2_read_frame(sw)
            if ft == 0x00 and sid == 1:
                echo_body.extend(pay)
                if fl & 0x01:
                    break
        assert bytes(echo_body) == payload80, f"pre-END_STREAM WU echo len={len(echo_body)}"
        sw.sendall(h2_frame(0x07, 0x00, 0, struct.pack("!II", 0, 0)))

    # C. Malformed HTTP/2 preface fails closed with GOAWAY(PROTOCOL_ERROR)
    raw_bad = socket.create_connection(("127.0.0.1", port), timeout=5.0)
    with h2ctx.wrap_socket(raw_bad, server_hostname="localhost") as sb:
        assert sb.selected_alpn_protocol() == "h2"
        sb.sendall(b"NOT_A_VALID_HTTP2_PREFACE_12345")
        got_goaway = False
        for _ in range(4):
            try:
                ft, _, _, pay = h2_read_frame(sb)
            except (AssertionError, OSError, ssl.SSLError):
                break
            if ft == 0x07:
                err_code = struct.unpack("!I", pay[4:8])[0]
                assert err_code == 1, f"expected PROTOCOL_ERROR(1), got {err_code}"
                got_goaway = True
                break
        assert got_goaway, "expected GOAWAY on invalid h2 preface"


def run_mtls_tests(binary, port, cert, key, tmp_dir, label):
    ca_cert, cli_cert, cli_key, rogue_cert, rogue_key = gen_mtls_certs(tmp_dir)

    def try_mtls_get(p, client_cert=None, client_key=None, alpn=None):
        cctx = ssl.create_default_context(cafile=cert)
        cctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if alpn:
            cctx.set_alpn_protocols(alpn)
        if client_cert and client_key:
            cctx.load_cert_chain(certfile=client_cert, keyfile=client_key)
        raw = socket.create_connection(("127.0.0.1", p), timeout=5.0)
        with cctx.wrap_socket(raw, server_hostname="localhost") as s:
            if alpn == ["h2"]:
                assert s.selected_alpn_protocol() == "h2"
                h = bytes([0x82, 0x87, 0x41, 9]) + b"localhost" + bytes([0x04, 5]) + b"/mtls"
                s.sendall(
                    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                    + h2_frame(0x04, 0x00, 0, b"")
                    + h2_frame(0x01, 0x05, 1, h)
                )
                body = bytearray()
                while True:
                    ft, fl, sid, pay = h2_read_frame(s)
                    if ft == 0x04 and not (fl & 0x01):
                        s.sendall(h2_frame(0x04, 0x01, 0, b""))
                    elif ft == 0x01 and sid == 1:
                        assert pay and pay[0] == 0x88, pay[:4]
                        if fl & 0x01:
                            break
                    elif ft == 0x00 and sid == 1:
                        body.extend(pay)
                        if fl & 0x01:
                            break
                s.sendall(h2_frame(0x07, 0x00, 0, struct.pack("!II", 0, 0)))
                return 200, pyjson.loads(bytes(body))
            rf = s.makefile("rb")
            s.sendall(b"GET /mtls HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            code, _, body = read_http_resp(rf)
            rf.close()
            return code, pyjson.loads(body)

    # 1. Required mTLS (require_client_cert = true)
    req_port = port + 1
    err_req = os.path.join(tmp_dir, "stderr_mtls_req.txt")
    with open(err_req, "wb") as err_fh:
        proc = subprocess.Popen([binary, str(req_port), cert, key, ca_cert],
                                stdout=subprocess.PIPE, stderr=err_fh)
        try:
            proc.stdout.readline()
            wait_port(req_port)

            code, info = try_mtls_get(req_port, cli_cert, cli_key)
            assert code == 200 and info["verified"] is True, info
            assert info["cn"] == "client-alice", info
            assert "CN=client-alice" in info["subject"], info

            code_h2, info_h2 = try_mtls_get(req_port, cli_cert, cli_key, alpn=["h2"])
            assert code_h2 == 200 and info_h2["verified"] is True and info_h2["cn"] == "client-alice", info_h2

            # Missing client cert must be rejected
            rejected = False
            try:
                try_mtls_get(req_port)
            except (ssl.SSLError, OSError, AssertionError):
                rejected = True
            assert rejected, "required mTLS accepted connection with missing client cert"

            # Untrusted client cert must be rejected
            rejected_rogue = False
            try:
                try_mtls_get(req_port, rogue_cert, rogue_key)
            except (ssl.SSLError, OSError, AssertionError):
                rejected_rogue = True
            assert rejected_rogue, "required mTLS accepted untrusted client cert"

            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=10)
            assert rc == 0, f"mTLS required SIGTERM exit {rc}"
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    stderr1 = open(err_req, "rb").read().decode("utf-8", errors="replace")
    for tok in ("AddressSanitizer", "UndefinedBehaviorSanitizer", "LeakSanitizer"):
        assert tok not in stderr1, f"sanitizer token in required mTLS stderr:\n{stderr1}"

    # 2. Optional mTLS (require_client_cert = false)
    opt_port = port + 2
    err_opt = os.path.join(tmp_dir, "stderr_mtls_opt.txt")
    with open(err_opt, "wb") as err_fh:
        proc = subprocess.Popen([binary, str(opt_port), cert, key, ca_cert, "optional"],
                                stdout=subprocess.PIPE, stderr=err_fh)
        try:
            proc.stdout.readline()
            wait_port(opt_port)

            code, info = try_mtls_get(opt_port, cli_cert, cli_key)
            assert code == 200 and info["verified"] is True and info["cn"] == "client-alice", info

            code_anon, info_anon = try_mtls_get(opt_port)
            assert code_anon == 200 and info_anon["verified"] is False, info_anon
            assert info_anon["cn"] == "" and info_anon["subject"] == "", info_anon

            rejected_rogue = False
            try:
                try_mtls_get(opt_port, rogue_cert, rogue_key)
            except (ssl.SSLError, OSError, AssertionError):
                rejected_rogue = True
            assert rejected_rogue, "optional mTLS accepted untrusted client cert"

            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=10)
            assert rc == 0, f"mTLS optional SIGTERM exit {rc}"
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    stderr2 = open(err_opt, "rb").read().decode("utf-8", errors="replace")
    for tok in ("AddressSanitizer", "UndefinedBehaviorSanitizer", "LeakSanitizer"):
        assert tok not in stderr2, f"sanitizer token in optional mTLS stderr:\n{stderr2}"
    print(f"  [PASS] Server mTLS [{label}] (required + optional, valid CN/subject, missing/untrusted rejected, H1+H2)")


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

                # 5. Native HTTP/2 (ALPN h2: curl/nghttp2 80 KiB + multiplexed burst + PING + GOAWAY)
                run_h2_tests(port, cert)

                # 6. Server still healthy after H2 & plaintext probe -> clean SIGTERM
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
        print(f"  [PASS] Native TLS + HTTP/2 ({ver}, ALPN h2 + http/1.1, curl/nghttp2 80 KiB + mux, static_dir, WSS, GOAWAY, SIGTERM exit 0)")

        # 7. Server-side mTLS (required + optional modes, valid/missing/untrusted certs)
        run_mtls_tests(binary, port, cert, key, tmp_dir, label)

        print(f"=== NATIVE TLS + HTTP/2 SUITE PASSED [{label}] ===\n")
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
