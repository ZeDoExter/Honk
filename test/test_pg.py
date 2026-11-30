#!/usr/bin/env python3
"""End-to-end PostgreSQL Wire v3.0 + RFC 7677 SCRAM-SHA-256 test harness."""

import base64
import hashlib
import hmac
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading


def gen_self_signed(tmp_dir):
    cert = os.path.join(tmp_dir, "pg_cert.pem")
    key = os.path.join(tmp_dir, "pg_key.pem")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", key, "-out", cert, "-days", "1", "-nodes",
            "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


def recv_exact(conn, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def send_msg(conn, tag: bytes, body: bytes):
    conn.sendall(tag + struct.pack("!I", len(body) + 4) + body)


def send_error(conn, msg: str):
    body = b"SERROR\x00C42P01\x00M" + msg.encode() + b"\x00\x00"
    send_msg(conn, b"E", body)


def parse_scram_attrs(raw: bytes):
    out = {}
    for seg in raw.decode().split(","):
        if "=" in seg:
            k, v = seg.split("=", 1)
            out[k] = v
    return out


class MiniPostgres:
    def __init__(self):
        self.stop_flag = False

    def do_scram(self, conn, expected_pw: bytes) -> bool:
        # Offer SCRAM-SHA-256
        send_msg(conn, b"R", struct.pack("!I", 10) + b"SCRAM-SHA-256\x00\x00")
        hdr = recv_exact(conn, 5)
        if not hdr or hdr[0:1] != b"p":
            return False
        mlen = struct.unpack("!I", hdr[1:5])[0] - 4
        body = recv_exact(conn, mlen)
        mech_end = body.index(b"\x00")
        assert body[:mech_end] == b"SCRAM-SHA-256"
        cf_len = struct.unpack("!I", body[mech_end + 1 : mech_end + 5])[0]
        cf_msg = body[mech_end + 5 : mech_end + 5 + cf_len]
        assert cf_msg.startswith(b"n,,")
        cf_bare = cf_msg[3:]
        attrs = parse_scram_attrs(cf_bare)
        cnonce = attrs["r"]

        salt = b"pg-scram-salt-16"
        iters = 4096
        snonce = cnonce + "srvnonce987654"
        sf_msg = f"r={snonce},s={base64.b64encode(salt).decode()},i={iters}".encode()
        send_msg(conn, b"R", struct.pack("!I", 11) + sf_msg)

        hdr2 = recv_exact(conn, 5)
        if not hdr2 or hdr2[0:1] != b"p":
            return False
        mlen2 = struct.unpack("!I", hdr2[1:5])[0] - 4
        cf_final = recv_exact(conn, mlen2)
        p_idx = cf_final.index(b",p=")
        cf_nop = cf_final[:p_idx]
        got_proof = base64.b64decode(cf_final[p_idx + 3 :])

        salted = hashlib.pbkdf2_hmac("sha256", expected_pw, salt, iters, 32)
        client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
        stored_key = hashlib.sha256(client_key).digest()
        server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()

        auth_msg = cf_bare + b"," + sf_msg + b"," + cf_nop
        client_sig = hmac.new(stored_key, auth_msg, hashlib.sha256).digest()
        want_proof = bytes(a ^ b for a, b in zip(client_key, client_sig))
        if not hmac.compare_digest(got_proof, want_proof):
            send_error(conn, "password authentication failed")
            return False

        srv_sig = hmac.new(server_key, auth_msg, hashlib.sha256).digest()
        send_msg(conn, b"R", struct.pack("!I", 12) + b"v=" + base64.b64encode(srv_sig))
        send_msg(conn, b"R", struct.pack("!I", 0))
        return True

    def handle(self, conn, tls_ctx=None):
        try:
            # Optional SSLRequest (len=8, code=80877103) followed by StartupMessage
            lb = recv_exact(conn, 4)
            if not lb:
                return
            slen = struct.unpack("!I", lb)[0]
            sbody = recv_exact(conn, slen - 4)
            proto = struct.unpack("!I", sbody[:4])[0]
            if slen == 8 and proto == 80877103:
                if tls_ctx is None:
                    conn.sendall(b"N")
                    return
                conn.sendall(b"S")
                conn = tls_ctx.wrap_socket(conn, server_side=True)
                lb = recv_exact(conn, 4)
                if not lb:
                    return
                slen = struct.unpack("!I", lb)[0]
                sbody = recv_exact(conn, slen - 4)
                proto = struct.unpack("!I", sbody[:4])[0]
            assert proto == 196608
            kvs = sbody[4:].split(b"\x00")
            params = {kvs[i].decode(): kvs[i + 1].decode() for i in range(0, len(kvs) - 2, 2) if kvs[i]}
            user = params.get("user", "")

            if user == "clearuser":
                send_msg(conn, b"R", struct.pack("!I", 3))
                hdr = recv_exact(conn, 5)
                assert hdr and hdr[0:1] == b"p"
                pw = recv_exact(conn, struct.unpack("!I", hdr[1:5])[0] - 4).rstrip(b"\x00")
                if pw != b"clear-pw":
                    send_error(conn, "bad cleartext password")
                    return
                send_msg(conn, b"R", struct.pack("!I", 0))
            else:
                if not self.do_scram(conn, b"s3cr3t-pg!"):
                    return

            send_msg(conn, b"S", b"server_version\x0016.2\x00")
            send_msg(conn, b"Z", b"I")

            cur_sql = ""
            cur_params = []
            tx_log = []
            while not self.stop_flag:
                hdr = recv_exact(conn, 5)
                if not hdr:
                    break
                tag = hdr[0:1]
                mlen = struct.unpack("!I", hdr[1:5])[0] - 4
                body = recv_exact(conn, mlen) if mlen > 0 else b""
                if tag == b"X":
                    break
                elif tag == b"P":
                    stmt_end = body.index(b"\x00")
                    sql_end = body.index(b"\x00", stmt_end + 1)
                    cur_sql = body[stmt_end + 1 : sql_end].decode()
                    send_msg(conn, b"1", b"")
                elif tag == b"B":
                    # Skip portal\0, stmt\0, fmt_codes
                    pos = body.index(b"\x00") + 1
                    pos = body.index(b"\x00", pos) + 1
                    nfmt = struct.unpack("!H", body[pos : pos + 2])[0]
                    pos += 2 + 2 * nfmt
                    npar = struct.unpack("!H", body[pos : pos + 2])[0]
                    pos += 2
                    cur_params = []
                    for _ in range(npar):
                        plen = struct.unpack("!i", body[pos : pos + 4])[0]
                        pos += 4
                        if plen < 0:
                            cur_params.append(None)
                        else:
                            cur_params.append(body[pos : pos + plen].decode())
                            pos += plen
                    send_msg(conn, b"2", b"")
                elif tag == b"D":
                    if cur_sql == "SELECT '__txlog__'":
                        rd = bytearray(struct.pack("!H", 1))
                        rd.extend(b"log\x00" + struct.pack("!IHihih", 0, 0, 25, -1, -1, 0))
                        send_msg(conn, b"T", bytes(rd))
                    elif "__fail__" not in cur_sql and cur_sql.startswith("SELECT * FROM items"):
                        cols = [
                            ("id", 23),
                            ("title", 25),
                            ("done", 16),
                            ("score", 701),
                            ("meta", 3802),
                            ("note", 25),
                        ]
                        rd = bytearray(struct.pack("!H", len(cols)))
                        for cname, oid in cols:
                            rd.extend(cname.encode() + b"\x00")
                            rd.extend(struct.pack("!IHihih", 0, 0, oid, -1, -1, 0))
                        send_msg(conn, b"T", bytes(rd))
                    else:
                        send_msg(conn, b"n", b"")
                elif tag == b"E":
                    if "__drop_mid__" in cur_sql:
                        return
                    elif "__fail__" in cur_sql:
                        send_error(conn, 'relation "__fail__" does not exist')
                    elif cur_sql.startswith("INSERT INTO items"):
                        assert cur_params == ['hello "world"', "42", "true", None], cur_params
                        send_msg(conn, b"C", b"INSERT 0 1\x00")
                    elif cur_sql == "SELECT * FROM items":
                        rows = [
                            [b"1", b"Ada", b"t", b"9.5", b'{"k":1}', None],
                            [b"2", b'Bob "B"', b"f", b"0.25", b"[1,2]", b"ok"],
                        ]
                        for row in rows:
                            dr = bytearray(struct.pack("!H", len(row)))
                            for cell in row:
                                if cell is None:
                                    dr.extend(struct.pack("!i", -1))
                                else:
                                    dr.extend(struct.pack("!i", len(cell)) + cell)
                            send_msg(conn, b"D", bytes(dr))
                        send_msg(conn, b"C", b"SELECT 2\x00")
                    elif cur_sql == "SELECT * FROM items WHERE id=$1":
                        if cur_params == ["1"]:
                            row = [b"1", b"Ada", b"t", b"9.5", b'{"k":1}', None]
                            dr = bytearray(struct.pack("!H", len(row)))
                            for cell in row:
                                if cell is None:
                                    dr.extend(struct.pack("!i", -1))
                                else:
                                    dr.extend(struct.pack("!i", len(cell)) + cell)
                            send_msg(conn, b"D", bytes(dr))
                            send_msg(conn, b"C", b"SELECT 1\x00")
                        else:
                            send_msg(conn, b"C", b"SELECT 0\x00")
                    elif cur_sql == "BEGIN":
                        tx_log.append("B")
                        send_msg(conn, b"C", b"BEGIN\x00")
                    elif cur_sql == "COMMIT":
                        tx_log.append("C")
                        send_msg(conn, b"C", b"COMMIT\x00")
                    elif cur_sql == "ROLLBACK":
                        tx_log.append("R")
                        send_msg(conn, b"C", b"ROLLBACK\x00")
                    elif cur_sql == "SELECT '__txlog__'":
                        rd = bytearray(struct.pack("!H", 1))
                        rd.extend(b"log\x00" + struct.pack("!IHihih", 0, 0, 25, -1, -1, 0))
                        val = "".join(tx_log).encode()
                        dr = struct.pack("!Hi", 1, len(val)) + val
                        send_msg(conn, b"D", dr)
                        send_msg(conn, b"C", b"SELECT 1\x00")
                    else:
                        send_msg(conn, b"C", b"OK\x00")
                elif tag == b"S":
                    send_msg(conn, b"Z", b"I")
                    if "__drop__" in cur_sql:
                        return
        except (OSError, EOFError, ssl.SSLError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


def serve_loop(sock, pg, tls_ctx=None):
    sock.settimeout(0.2)
    while not pg.stop_flag:
        try:
            conn, _ = sock.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        threading.Thread(target=pg.handle, args=(conn, tls_ctx), daemon=True).start()


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "./test/test_pg"
    label = sys.argv[2] if len(sys.argv) > 2 else "Release"
    print(f"=== Running Postgres Wire v3 + SCRAM-SHA-256 + TLS Suite [{label}] ({binary}) ===")

    pg = MiniPostgres()
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind(("127.0.0.1", 0))
    port = tcp.getsockname()[1]
    tcp.listen(16)

    tls_tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tls_tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tls_tcp.bind(("127.0.0.1", 0))
    tls_port = tls_tcp.getsockname()[1]
    tls_tcp.listen(16)

    tmp_dir = tempfile.mkdtemp(prefix="honk_pg_")
    cert_pem, key_pem = gen_self_signed(tmp_dir)
    tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    tls_ctx.load_cert_chain(cert_pem, key_pem)

    unix_path = os.path.join(tmp_dir, "pg.sock")
    usock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    usock.bind(unix_path)
    usock.listen(16)

    t1 = threading.Thread(target=serve_loop, args=(tcp, pg, None), daemon=True)
    t2 = threading.Thread(target=serve_loop, args=(usock, pg, None), daemon=True)
    t3 = threading.Thread(target=serve_loop, args=(tls_tcp, pg, tls_ctx), daemon=True)
    t1.start()
    t2.start()
    t3.start()

    try:
        r = subprocess.run(
            [binary, str(port), unix_path, str(tls_port), cert_pem],
            capture_output=True, text=True, timeout=30,
        )
        if r.returncode != 0:
            print(r.stdout)
            print(r.stderr, file=sys.stderr)
            raise SystemExit(r.returncode)
        for tok in ("AddressSanitizer", "UndefinedBehaviorSanitizer", "LeakSanitizer"):
            assert tok not in r.stderr, f"sanitizer token in stderr: {r.stderr}"
        print(f"  {r.stdout.strip()}")
    finally:
        pg.stop_flag = True
        tcp.close()
        tls_tcp.close()
        usock.close()
        t1.join(timeout=2)
        t2.join(timeout=2)
        t3.join(timeout=2)
        shutil.rmtree(tmp_dir, ignore_errors=True)
    print(f"=== POSTGRES WIRE V3 + TLS SUITE PASSED [{label}] ===\n")


if __name__ == "__main__":
    main()
