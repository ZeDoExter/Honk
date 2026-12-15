#!/usr/bin/env python3
"""End-to-end NATS client test harness (TCP, TLS, auth, headers, queue groups, req-reply, JetStream)."""

import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time


def gen_self_signed(tmp_dir):
    cert = os.path.join(tmp_dir, "nats_cert.pem")
    key = os.path.join(tmp_dir, "nats_key.pem")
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


def read_line_crlf(rfile):
    line = rfile.readline()
    if not line:
        return None
    if line.endswith(b"\r\n"):
        return line[:-2]
    if line.endswith(b"\n"):
        return line[:-1]
    return line


def nats_match(pattern, subject):
    if pattern == subject:
        return True
    ptoks = pattern.split(".")
    stoks = subject.split(".")
    for i, p in enumerate(ptoks):
        if p == ">":
            return i < len(stoks)
        if i >= len(stoks):
            return False
        if p != "*" and p != stoks[i]:
            return False
    return len(ptoks) == len(stoks)


class MiniNatsServer:
    def __init__(self, auth_mode="none", tls_ctx=None):
        self.auth_mode = auth_mode  # "none", "userpass", "token"
        self.tls_ctx = tls_ctx
        self.lock = threading.Lock()
        self.subs = []  # list of {"conn": sock, "send_lock": Lock, "subject": str, "queue": str, "sid": str, "rem": int|None}
        self.rr_idx = {}  # (pattern, queue) -> int
        self.stop_flag = False
        self.sent_ping = False

    def _send_frame(self, conn, send_lock, data):
        with send_lock:
            conn.sendall(data)

    def _deliver(self, subject, reply_to, hdr_bytes, payload_bytes):
        with self.lock:
            direct = []
            groups = {}
            for sub in self.subs:
                if not nats_match(sub["subject"], subject):
                    continue
                if sub["queue"]:
                    groups.setdefault((sub["subject"], sub["queue"]), []).append(sub)
                else:
                    direct.append(sub)

            chosen = list(direct)
            for gk, members in groups.items():
                idx = self.rr_idx.get(gk, 0) % len(members)
                self.rr_idx[gk] = idx + 1
                chosen.append(members[idx])

            deliveries = []
            to_remove = []
            for sub in chosen:
                deliveries.append((sub["conn"], sub["send_lock"], sub["sid"]))
                if sub["rem"] is not None:
                    sub["rem"] -= 1
                    if sub["rem"] <= 0:
                        to_remove.append(sub)
            for sub in to_remove:
                if sub in self.subs:
                    self.subs.remove(sub)

        for conn, send_lock, sid in deliveries:
            try:
                if hdr_bytes is not None:
                    total = len(hdr_bytes) + len(payload_bytes)
                    if reply_to:
                        hdr = f"HMSG {subject} {sid} {reply_to} {len(hdr_bytes)} {total}\r\n".encode()
                    else:
                        hdr = f"HMSG {subject} {sid} {len(hdr_bytes)} {total}\r\n".encode()
                    self._send_frame(conn, send_lock, hdr + hdr_bytes + payload_bytes + b"\r\n")
                else:
                    if reply_to:
                        hdr = f"MSG {subject} {sid} {reply_to} {len(payload_bytes)}\r\n".encode()
                    else:
                        hdr = f"MSG {subject} {sid} {len(payload_bytes)}\r\n".encode()
                    self._send_frame(conn, send_lock, hdr + payload_bytes + b"\r\n")
            except OSError:
                pass

    def handle(self, conn):
        rfile = None
        send_lock = threading.Lock()
        try:
            info = {
                "server_id": "HONK_MINI_NATS",
                "version": "2.10.0",
                "proto": 1,
                "max_payload": 1048576,
                "headers": True,
                "tls_required": self.tls_ctx is not None,
            }
            if self.auth_mode != "none":
                info["auth_required"] = True
            conn.sendall(b"INFO " + json.dumps(info).encode() + b"\r\n")

            if self.tls_ctx is not None:
                conn = self.tls_ctx.wrap_socket(conn, server_side=True)

            rfile = conn.makefile("rb")
            authed = self.auth_mode == "none"

            while not self.stop_flag:
                line_b = read_line_crlf(rfile)
                if line_b is None:
                    break
                line = line_b.decode("utf-8", errors="replace")
                if not line:
                    continue

                if line.startswith("CONNECT "):
                    cfg = json.loads(line[8:])
                    assert cfg.get("verbose") is False
                    assert cfg.get("pedantic") is False
                    assert cfg.get("headers") is True
                    if self.auth_mode == "userpass":
                        if cfg.get("user") == "alice" and cfg.get("pass") in ("s3cr3t",):
                            authed = True
                        else:
                            self._send_frame(conn, send_lock, b"-ERR 'Authorization Violation'\r\n")
                            return
                    elif self.auth_mode == "token":
                        if cfg.get("auth_token") == "tok_secret_99":
                            authed = True
                        else:
                            self._send_frame(conn, send_lock, b"-ERR 'Authorization Violation'\r\n")
                            return
                    continue

                if not authed:
                    self._send_frame(conn, send_lock, b"-ERR 'Authorization Violation'\r\n")
                    return

                if line == "PING":
                    self._send_frame(conn, send_lock, b"PONG\r\n")
                elif line == "PONG":
                    pass
                elif line.startswith("SUB "):
                    toks = line[4:].split()
                    if len(toks) == 2:
                        subj, qg, sid = toks[0], "", toks[1]
                    elif len(toks) == 3:
                        subj, qg, sid = toks[0], toks[1], toks[2]
                    else:
                        continue
                    with self.lock:
                        self.subs.append({
                            "conn": conn, "send_lock": send_lock,
                            "subject": subj, "queue": qg, "sid": sid, "rem": None,
                        })
                elif line.startswith("UNSUB "):
                    toks = line[6:].split()
                    sid = toks[0]
                    max_m = int(toks[1]) if len(toks) >= 2 else None
                    with self.lock:
                        if max_m is None:
                            self.subs = [s for s in self.subs if not (s["conn"] is conn and s["sid"] == sid)]
                        else:
                            for s in self.subs:
                                if s["conn"] is conn and s["sid"] == sid:
                                    s["rem"] = max_m
                elif line.startswith("PUB ") or line.startswith("HPUB "):
                    is_h = line.startswith("HPUB ")
                    toks = line[5:].split() if is_h else line[4:].split()
                    if is_h:
                        if len(toks) == 3:
                            subj, reply_to, hlen, tlen = toks[0], "", int(toks[1]), int(toks[2])
                        else:
                            subj, reply_to, hlen, tlen = toks[0], toks[1], int(toks[2]), int(toks[3])
                        raw = rfile.read(tlen)
                        crlf = rfile.read(2)
                        assert len(raw) == tlen and crlf == b"\r\n"
                        hdr_bytes = raw[:hlen]
                        payload_bytes = raw[hlen:]
                    else:
                        if len(toks) == 2:
                            subj, reply_to, tlen = toks[0], "", int(toks[1])
                        else:
                            subj, reply_to, tlen = toks[0], toks[1], int(toks[2])
                        hdr_bytes = None
                        payload_bytes = rfile.read(tlen)
                        crlf = rfile.read(2)
                        assert len(payload_bytes) == tlen and crlf == b"\r\n"

                    if subj == "__drop_mid__":
                        return

                    # Exercise client auto-PING->PONG on first normal publish
                    if subj == "orders.created" and not self.sent_ping:
                        self.sent_ping = True
                        with self.lock:
                            targets = [s["conn"] for s in self.subs if nats_match(s["subject"], subj)]
                            locks = [s["send_lock"] for s in self.subs if nats_match(s["subject"], subj)]
                        for tc, tl in zip(targets, locks):
                            self._send_frame(tc, tl, b"PING\r\n")

                    # Built-in responders for request-reply & JetStream ack tests
                    if subj == "svc.echo" and reply_to:
                        assert reply_to.startswith("_INBOX.") and len(reply_to) == 39
                        self._deliver(reply_to, "", None, b"echo:" + payload_bytes)
                    elif subj == "svc.trace_echo" and reply_to and hdr_bytes is not None:
                        tp_val = b""
                        for hl in hdr_bytes.split(b"\r\n"):
                            if hl.lower().startswith(b"traceparent:"):
                                tp_val = hl.split(b":", 1)[1].strip()
                        self._deliver(reply_to, "", None, tp_val)
                    elif subj == "orders.js" and reply_to:
                        ack = b'{"stream":"ORDERS","seq":1,"duplicate":false}'
                        self._deliver(reply_to, "", None, ack)
                    elif subj == "orders.js.err" and reply_to:
                        ack = b'{"error":{"code":404,"description":"stream not found"}}'
                        self._deliver(reply_to, "", None, ack)
                    else:
                        self._deliver(subj, reply_to, hdr_bytes, payload_bytes)
                else:
                    self._send_frame(conn, send_lock, b"-ERR 'Unknown Protocol Operation'\r\n")
        except (OSError, EOFError, ssl.SSLError, ValueError):
            pass
        finally:
            with self.lock:
                self.subs = [s for s in self.subs if s["conn"] is not conn]
            if rfile is not None:
                try:
                    rfile.close()
                except OSError:
                    pass
            try:
                conn.close()
            except OSError:
                pass


def serve_loop(sock, srv):
    sock.settimeout(0.2)
    while not srv.stop_flag:
        try:
            conn, _ = sock.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        threading.Thread(target=srv.handle, args=(conn,), daemon=True).start()


def make_listener():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(16)
    return s, s.getsockname()[1]


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "./test/dist/test_nats"
    label = sys.argv[2] if len(sys.argv) > 2 else "Release"
    print(f"=== Running NATS TCP + TLS Suite [{label}] ({binary}) ===")

    tmp_dir = tempfile.mkdtemp(prefix="honk_nats_")
    cert_pem, key_pem = gen_self_signed(tmp_dir)
    tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    tls_ctx.load_cert_chain(cert_pem, key_pem)

    s_plain, p_plain = make_listener()
    s_auth, p_auth = make_listener()
    s_tok, p_tok = make_listener()
    s_tls, p_tls = make_listener()

    srv_plain = MiniNatsServer("none", None)
    srv_auth = MiniNatsServer("userpass", None)
    srv_tok = MiniNatsServer("token", None)
    srv_tls = MiniNatsServer("userpass", tls_ctx)

    threads = [
        threading.Thread(target=serve_loop, args=(s_plain, srv_plain), daemon=True),
        threading.Thread(target=serve_loop, args=(s_auth, srv_auth), daemon=True),
        threading.Thread(target=serve_loop, args=(s_tok, srv_tok), daemon=True),
        threading.Thread(target=serve_loop, args=(s_tls, srv_tls), daemon=True),
    ]
    for t in threads:
        t.start()

    try:
        r = subprocess.run(
            [binary, str(p_plain), str(p_auth), str(p_tok), str(p_tls), cert_pem],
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
        for srv in (srv_plain, srv_auth, srv_tok, srv_tls):
            srv.stop_flag = True
        for s in (s_plain, s_auth, s_tok, s_tls):
            s.close()
        for t in threads:
            t.join(timeout=2)
        shutil.rmtree(tmp_dir, ignore_errors=True)
    print(f"=== NATS TCP + TLS SUITE PASSED [{label}] ===\n")


if __name__ == "__main__":
    main()
