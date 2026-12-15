#!/usr/bin/env python3
"""End-to-end Unary gRPC + HTTP/2 Trailers + cleartext h2c (with HTTP/1.1 fallback) suite."""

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
import urllib.parse

HPACK_STATIC = [
    ("", ""),
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
]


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


def hpack_dec_int(buf, pos, prefix_bits):
    mask = (1 << prefix_bits) - 1
    v = buf[pos] & mask
    pos += 1
    if v < mask:
        return v, pos
    m = 0
    while True:
        b = buf[pos]
        pos += 1
        v += (b & 0x7f) << m
        m += 7
        if not (b & 0x80):
            return v, pos


def hpack_dec_str(buf, pos):
    assert (buf[pos] & 0x80) == 0, "unexpected huffman in server response"
    slen, pos = hpack_dec_int(buf, pos, 7)
    s = buf[pos:pos + slen].decode("latin1")
    return s, pos + slen


def hpack_decode_block(block):
    pos = 0
    hdrs = {}
    while pos < len(block):
        b = block[pos]
        if b & 0x80:
            idx, pos = hpack_dec_int(block, pos, 7)
            k, v = HPACK_STATIC[idx]
            hdrs[k] = v
        elif (b & 0xe0) == 0x20:
            _, pos = hpack_dec_int(block, pos, 5)
        else:
            pbits = 6 if (b & 0x40) else 4
            idx, pos = hpack_dec_int(block, pos, pbits)
            if idx > 0:
                k = HPACK_STATIC[idx][0]
            else:
                k, pos = hpack_dec_str(block, pos)
            v, pos = hpack_dec_str(block, pos)
            hdrs[k] = v
    return hdrs


def hpack_enc_lit(name: str, val: str) -> bytes:
    nb = name.encode("latin1")
    vb = val.encode("latin1")
    return b"\x00" + bytes([len(nb)]) + nb + bytes([len(vb)]) + vb


def grpc_frame(payload: bytes) -> bytes:
    return struct.pack("!BI", 0, len(payload)) + payload


def grpc_unframe(data: bytes) -> bytes:
    assert len(data) >= 5, f"short grpc frame: {len(data)}"
    comp, length = struct.unpack("!BI", data[:5])
    assert comp == 0, f"unexpected compression flag: {comp}"
    assert len(data) == 5 + length, f"grpc len mismatch: {len(data)} vs {5 + length}"
    return data[5:]


def pb_write_varint(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7f
        v >>= 7
        if v == 0:
            out.append(b)
            return bytes(out)
        out.append(b | 0x80)


def pb_read_varint(buf: bytes, pos: int):
    res = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        res |= (b & 0x7f) << shift
        if not (b & 0x80):
            return res, pos
        shift += 7
    raise ValueError("truncated varint")


def pb_encode_echo_req(name: str, count: int) -> bytes:
    nb = name.encode("utf-8")
    out = b"\x0a" + pb_write_varint(len(nb)) + nb
    if count != 0:
        out += b"\x10" + pb_write_varint(count)
    return out


def pb_decode_echo_resp(buf: bytes):
    pos = 0
    msg = ""
    count = 0
    while pos < len(buf):
        tag, pos = pb_read_varint(buf, pos)
        fnum = tag >> 3
        wtype = tag & 7
        if fnum == 1 and wtype == 2:
            ln, pos = pb_read_varint(buf, pos)
            msg = buf[pos:pos + ln].decode("utf-8")
            pos += ln
        elif fnum == 2 and wtype == 0:
            count, pos = pb_read_varint(buf, pos)
        else:
            raise ValueError(f"unexpected field {fnum} wire {wtype}")
    return msg, count


def build_grpc_req_frames(sid: int, path: str, body: bytes, scheme: str) -> bytes:
    hb = (
        bytes([0x83])  # :method = POST
        + bytes([0x87 if scheme == "https" else 0x86])  # :scheme
        + bytes([0x41, 9]) + b"localhost"  # :authority
        + hpack_enc_lit(":path", path)
        + hpack_enc_lit("content-type", "application/grpc")
        + hpack_enc_lit("te", "trailers")
    )
    out = bytearray(h2_frame(0x01, 0x04, sid, hb))
    if len(body) == 0:
        out.extend(h2_frame(0x00, 0x01, sid, b""))
    else:
        off = 0
        while off < len(body):
            chunk = body[off:off + 16384]
            off += len(chunk)
            fl = 0x01 if off == len(body) else 0x00
            out.extend(h2_frame(0x00, fl, sid, chunk))
    return bytes(out)


def run_grpc_over_h2(sock, scheme: str):
    # Open connection with preface + SETTINGS + generous connection window for 80 KiB Big RPC
    sock.sendall(
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
        + h2_frame(0x04, 0x00, 0, struct.pack("!HI", 4, 262144))
        + h2_frame(0x08, 0x00, 0, struct.pack("!I", 1048576))
    )

    def collect_streams(sids):
        init_hdrs = {}
        data_bufs = {sid: bytearray() for sid in sids}
        trailers = {}
        done = set()
        deadline = time.monotonic() + 5.0
        while len(done) < len(sids):
            assert time.monotonic() < deadline, f"grpc h2 timeout: done={done}"
            ft, fl, sid, pay = h2_read_frame(sock)
            if ft == 0x04 and not (fl & 0x01):
                sock.sendall(h2_frame(0x04, 0x01, 0, b""))
            elif ft == 0x01 and sid in data_bufs:
                decoded = hpack_decode_block(pay)
                if sid not in init_hdrs:
                    init_hdrs[sid] = decoded
                    assert (fl & 0x01) == 0, f"expected trailing HEADERS, got END_STREAM on initial HEADERS for sid={sid}"
                    assert not any(k.startswith("x-honk-trailer-") for k in decoded), f"internal trailer header leaked: {decoded}"
                else:
                    assert (fl & 0x05) == 0x05, f"expected END_STREAM|END_HEADERS on trailers, got flags={fl:#x}"
                    trailers[sid] = decoded
                    done.add(sid)
            elif ft == 0x00 and sid in data_bufs:
                assert (fl & 0x01) == 0, f"DATA frame must not have END_STREAM before trailers (sid={sid})"
                data_bufs[sid].extend(pay)
                if len(pay) > 0:
                    sock.sendall(
                        h2_frame(0x08, 0x00, 0, struct.pack("!I", len(pay)))
                        + h2_frame(0x08, 0x00, sid, struct.pack("!I", len(pay)))
                    )
        return init_hdrs, {k: bytes(v) for k, v in data_bufs.items()}, trailers

    # 1. Multiplexed burst: Stream 1 OK, Stream 3 NOT_FOUND (0-byte trailers-only), Stream 5 percent-encoded INVALID_ARGUMENT
    sock.sendall(
        build_grpc_req_frames(1, "/echo.EchoService/Echo", grpc_frame(pb_encode_echo_req("world", 41)), scheme)
        + build_grpc_req_frames(3, "/echo.EchoService/Echo", grpc_frame(pb_encode_echo_req("missing", 0)), scheme)
        + build_grpc_req_frames(5, "/echo.EchoService/Echo", grpc_frame(pb_encode_echo_req("bad%", 0)), scheme)
    )
    ih, db, tr = collect_streams([1, 3, 5])

    assert ih[1][":status"] == "200" and ih[1]["content-type"] == "application/grpc", ih[1]
    msg1, cnt1 = pb_decode_echo_resp(grpc_unframe(db[1]))
    assert msg1 == "hello world" and cnt1 == 42, (msg1, cnt1)
    assert tr[1]["grpc-status"] == "0", tr[1]

    assert ih[3][":status"] == "200" and ih[3]["content-type"] == "application/grpc", ih[3]
    assert db[3] == b"", f"expected 0 DATA bytes on error, got {len(db[3])}"
    assert tr[3]["grpc-status"] == "5" and tr[3]["grpc-message"] == "item 42 not found", tr[3]

    assert ih[5][":status"] == "200" and db[5] == b"", (ih[5], db[5])
    assert tr[5]["grpc-status"] == "3", tr[5]
    assert tr[5]["grpc-message"] == "100%25 bad%0Ainput", tr[5]
    assert urllib.parse.unquote(tr[5]["grpc-message"]) == "100% bad\ninput", tr[5]

    # 2. Large (>64 KiB) gRPC payload roundtrip verifying trailers follow deferred DATA frames
    big_pb = pb_encode_echo_req("X" * 80000, 7)
    sock.sendall(build_grpc_req_frames(7, "/echo.EchoService/Big", grpc_frame(big_pb), scheme))
    ih2, db2, tr2 = collect_streams([7])
    assert ih2[7][":status"] == "200" and ih2[7]["content-type"] == "application/grpc", ih2[7]
    assert grpc_unframe(db2[7]) == big_pb
    assert tr2[7]["grpc-status"] == "0", tr2[7]

    # 3. Normal HTTP GET /healthz over H2 still works alongside gRPC
    h_health = bytes([0x82]) + bytes([0x87 if scheme == "https" else 0x86]) + bytes([0x41, 9]) + b"localhost" + hpack_enc_lit(":path", "/healthz")
    sock.sendall(h2_frame(0x01, 0x05, 9, h_health))
    hbody = bytearray()
    while True:
        ft, fl, sid, pay = h2_read_frame(sock)
        if ft == 0x01 and sid == 9:
            assert hpack_decode_block(pay)[":status"] == "200"
            if fl & 0x01:
                break
        elif ft == 0x00 and sid == 9:
            hbody.extend(pay)
            if fl & 0x01:
                break
    assert bytes(hbody) == b"ok", hbody

    sock.sendall(h2_frame(0x07, 0x00, 0, struct.pack("!II", 0, 0)))


def test_h2c_split_preface_and_http1_fallback(port):
    # A. Split-write h2c prior-knowledge preface ("PRI " then delay then rest)
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
        s.sendall(b"PRI ")
        time.sleep(0.02)
        s.sendall(
            b"* HTTP/2.0\r\n\r\nSM\r\n\r\n"
            + h2_frame(0x04, 0x00, 0, b"")
            + build_grpc_req_frames(1, "/echo.EchoService/Echo", grpc_frame(pb_encode_echo_req("split", 9)), "http")
        )
        got_tr = False
        got_data = bytearray()
        while not got_tr:
            ft, fl, sid, pay = h2_read_frame(s)
            if ft == 0x04 and not (fl & 0x01):
                s.sendall(h2_frame(0x04, 0x01, 0, b""))
            elif ft == 0x00 and sid == 1:
                got_data.extend(pay)
            elif ft == 0x01 and sid == 1 and (fl & 0x01):
                assert hpack_decode_block(pay)["grpc-status"] == "0"
                got_tr = True
        assert pb_decode_echo_resp(grpc_unframe(bytes(got_data))) == ("hello split", 10)
        s.sendall(h2_frame(0x07, 0x00, 0, struct.pack("!II", 0, 0)))

    # B. Plain HTTP/1.1 GET /healthz on the SAME h2c port
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as h1:
        h1.sendall(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        resp = bytearray()
        while True:
            c = h1.recv(4096)
            if not c:
                break
            resp.extend(c)
        assert resp.startswith(b"HTTP/1.1 200 OK\r\n") and resp.endswith(b"\r\n\r\nok"), resp

    # C. curl --http2-prior-knowledge if installed
    if shutil.which("curl"):
        r = subprocess.run([
            "curl", "-sS", "--http2-prior-knowledge", "-D", "-",
            f"http://127.0.0.1:{port}/healthz",
        ], capture_output=True, text=True, timeout=10)
        assert r.returncode == 0, f"curl h2c failed: {r.stderr}"
        assert r.stdout.startswith("HTTP/2 200") and r.stdout.endswith("ok"), r.stdout[:120]


def check_no_sanitizers(err_path):
    stderr = open(err_path, "rb").read().decode("utf-8", errors="replace")
    for tok in ("AddressSanitizer", "UndefinedBehaviorSanitizer", "LeakSanitizer"):
        assert tok not in stderr, f"sanitizer token in stderr:\n{stderr}"


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "./test/app_grpc"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 18510
    label = sys.argv[3] if len(sys.argv) > 3 else "Release"
    print(f"=== Running Unary gRPC + HTTP/2 Trailers + h2c Suite [{label}] ({binary}) ===")

    tmp_dir = tempfile.mkdtemp(prefix="honk_grpc_")
    try:
        cert, key = gen_self_signed_cert(tmp_dir)
        ctx = ssl.create_default_context(cafile=cert)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_alpn_protocols(["h2"])

        # 1. TLS h2 gRPC server
        err_tls = os.path.join(tmp_dir, "stderr_tls.txt")
        with open(err_tls, "wb") as err_fh:
            proc = subprocess.Popen([binary, "tls", str(port), cert, key],
                                    stdout=subprocess.PIPE, stderr=err_fh)
            try:
                proc.stdout.readline()
                wait_port(port)
                raw = socket.create_connection(("127.0.0.1", port), timeout=5.0)
                with ctx.wrap_socket(raw, server_hostname="localhost") as s:
                    assert s.selected_alpn_protocol() == "h2"
                    run_grpc_over_h2(s, "https")
                proc.send_signal(signal.SIGTERM)
                rc = proc.wait(timeout=10)
                assert rc == 0, f"gRPC TLS SIGTERM exit {rc}"
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
        check_no_sanitizers(err_tls)

        # 2. Cleartext h2c gRPC server + HTTP/1.1 fallback on same port
        h2c_port = port + 1
        err_h2c = os.path.join(tmp_dir, "stderr_h2c.txt")
        with open(err_h2c, "wb") as err_fh:
            proc = subprocess.Popen([binary, "h2c", str(h2c_port)],
                                    stdout=subprocess.PIPE, stderr=err_fh)
            try:
                proc.stdout.readline()
                wait_port(h2c_port)
                with socket.create_connection(("127.0.0.1", h2c_port), timeout=5.0) as s:
                    run_grpc_over_h2(s, "http")
                test_h2c_split_preface_and_http1_fallback(h2c_port)
                proc.send_signal(signal.SIGTERM)
                rc = proc.wait(timeout=10)
                assert rc == 0, f"gRPC h2c SIGTERM exit {rc}"
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
        check_no_sanitizers(err_h2c)

        print(f"  [PASS] gRPC TLS h2 + cleartext h2c + HTTP/1.1 fallback + trailers + 80KiB flow-control [{label}]")
        print(f"=== GRPC + H2C SUITE PASSED [{label}] ===\n")
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
