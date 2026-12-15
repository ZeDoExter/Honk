#!/usr/bin/env python3
"""End-to-end outbound HTTP/1.1 + HTTPS client test harness (TCP, TLS 1.2/1.3, chunked, redirects, Unix)."""

import os
import select
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse


def gen_self_signed(tmp_dir, prefix, cn, san):
    cert = os.path.join(tmp_dir, f"{prefix}_cert.pem")
    key = os.path.join(tmp_dir, f"{prefix}_key.pem")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", key, "-out", cert, "-days", "1", "-nodes",
            "-subj", f"/CN={cn}",
            "-addext", f"subjectAltName={san}",
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


def gen_client_cert(tmp_dir, prefix, ca_cert, ca_key, cn):
    csr = os.path.join(tmp_dir, f"{prefix}.csr")
    cert = os.path.join(tmp_dir, f"{prefix}_cert.pem")
    key = os.path.join(tmp_dir, f"{prefix}_key.pem")
    ext = os.path.join(tmp_dir, f"{prefix}_ext.cnf")
    with open(ext, "w") as f:
        f.write("extendedKeyUsage=clientAuth\n")
    subprocess.run(
        [
            "openssl", "req", "-new", "-newkey", "rsa:2048",
            "-keyout", key, "-out", csr, "-nodes", "-subj", f"/CN={cn}",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", csr,
            "-CA", ca_cert, "-CAkey", ca_key, "-CAcreateserial",
            "-out", cert, "-days", "1", "-extfile", ext,
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


def read_http_req(conn):
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            return None
        buf.extend(chunk)
    head_end = buf.index(b"\r\n\r\n")
    head = bytes(buf[:head_end]).decode("latin1")
    rest = bytes(buf[head_end + 4 :])
    lines = head.split("\r\n")
    method, target, _ = lines[0].split(" ", 2)
    hdrs = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    cl = int(hdrs.get("content-length", "0"))
    body = bytearray(rest)
    while len(body) < cl:
        chunk = conn.recv(cl - len(body))
        if not chunk:
            break
        body.extend(chunk)
    return method, target, hdrs, bytes(body[:cl])


class MiniHttpServer:
    def __init__(self, port2, tls_port):
        self.port2 = port2
        self.tls_port = tls_port
        self.stop_flag = False
        self.lock = threading.Lock()
        self.counters = {}
        self.ka_accepts = 0
        self.ka_reqs = 0

    def next_count(self, key):
        with self.lock:
            n = self.counters.get(key, 0) + 1
            self.counters[key] = n
            return n

    def get_count(self, key):
        with self.lock:
            return self.counters.get(key, 0)

    def handle_ka(self, conn):
        with self.lock:
            self.ka_accepts += 1
        drop_next = False
        try:
            conn.settimeout(5.0)
            while not self.stop_flag:
                req = read_http_req(conn)
                if req is None:
                    break
                if drop_next:
                    # Simulate server closing idle keep-alive socket right as client writes next request
                    break
                method, target, hdrs, _ = req
                if target == "/ka-ping":
                    with self.lock:
                        self.ka_reqs += 1
                        acc = self.ka_accepts
                        reqs = self.ka_reqs
                    b = f"accepts={acc}|reqs={reqs}".encode()
                    conn.sendall(
                        f"HTTP/1.1 200 OK\r\nContent-Length: {len(b)}\r\nConnection: keep-alive\r\n\r\n".encode()
                        + b
                    )
                elif target == "/ka-chunked":
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n"
                        b"d\r\nka-chunked-ok\r\n0\r\n\r\n"
                    )
                elif target == "/ka-close":
                    b = b"ka-closed"
                    conn.sendall(
                        f"HTTP/1.1 200 OK\r\nContent-Length: {len(b)}\r\nConnection: close\r\n\r\n".encode()
                        + b
                    )
                    break
                elif target == "/ka-drop-after":
                    b = b"drop-after"
                    conn.sendall(
                        f"HTTP/1.1 200 OK\r\nContent-Length: {len(b)}\r\nConnection: keep-alive\r\n\r\n".encode()
                        + b
                    )
                    break
                elif target == "/ka-stale-on-req":
                    b = b"armed"
                    conn.sendall(
                        f"HTTP/1.1 200 OK\r\nContent-Length: {len(b)}\r\nConnection: keep-alive\r\n\r\n".encode()
                        + b
                    )
                    drop_next = True
                else:
                    conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n")
                if hdrs.get("connection", "").lower() == "close":
                    break
        except (OSError, ValueError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def handle(self, conn, tls_ctx=None):
        try:
            if tls_ctx is not None:
                conn = tls_ctx.wrap_socket(conn, server_side=True)
            req = read_http_req(conn)
            if req is None:
                return
            method, target, hdrs, body = req
            if target.startswith("/hello"):
                q = target.split("?", 1)[1] if "?" in target else ""
                b = f"hello {q}".encode()
                xc = hdrs.get("x-client", "")
                conn.sendall(
                    f"HTTP/1.1 200 OK\r\nX-Echo-Client: {xc}\r\nContent-Length: {len(b)}\r\nConnection: close\r\n\r\n".encode()
                    + b
                )
            elif target == "/echo":
                ct = hdrs.get("content-type", "")
                b = f"{method}|{ct}|".encode() + body
                code = "201 Created" if method == "POST" else "200 OK"
                conn.sendall(
                    f"HTTP/1.1 {code}\r\nContent-Length: {len(b)}\r\nConnection: close\r\n\r\n".encode()
                    + b
                )
            elif target == "/head":
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\nConnection: close\r\n\r\n")
            elif target == "/204":
                conn.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            elif target == "/chunked":
                wire = (
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                    b"7;ext=1\r\nHello, \r\n"
                    b"e\r\nchunked world!\r\n"
                    b"0\r\nX-Trailer: ok\r\n\r\n"
                )
                for i in range(0, len(wire), 5):
                    conn.sendall(wire[i : i + 5])
                    time.sleep(0.003)
            elif target == "/eof":
                conn.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\neof-body-ok")
            elif target == "/redir-302":
                conn.sendall(b"HTTP/1.1 302 Found\r\nLocation: /echo\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            elif target == "/redir-307":
                conn.sendall(b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /echo\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            elif target == "/redir-cross":
                loc = f"http://127.0.0.1:{self.port2}/inspect-auth"
                conn.sendall(f"HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
            elif target == "/inspect-auth":
                a = hdrs.get("authorization", "")
                c = hdrs.get("cookie", "")
                k = hdrs.get("x-keep", "")
                b = f"auth={a}|cookie={c}|keep={k}".encode()
                conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(b)}\r\nConnection: close\r\n\r\n".encode() + b)
            elif target == "/loop":
                conn.sendall(b"HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            elif target == "/redir-https":
                loc = f"https://127.0.0.1:{self.tls_port}/inspect-auth"
                conn.sendall(f"HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
            elif target == "/unix-ok":
                b = b"unix-http-ok"
                conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(b)}\r\nConnection: close\r\n\r\n".encode() + b)
            elif target.startswith("/slow-chunked?"):
                qs = dict(p.split("=", 1) for p in target.split("?", 1)[1].split("&") if "=" in p)
                time.sleep(int(qs.get("ms", "150")) / 1000.0)
                b = f"chunked-slow-{qs.get('id', '0')}".encode()
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                    + f"{len(b):x}\r\n".encode() + b + b"\r\n0\r\n\r\n"
                )
            elif target.startswith("/slow?"):
                qs = dict(p.split("=", 1) for p in target.split("?", 1)[1].split("&") if "=" in p)
                time.sleep(int(qs.get("ms", "150")) / 1000.0)
                b = f"slow-{qs.get('id', '0')}".encode()
                conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(b)}\r\nConnection: close\r\n\r\n".encode() + b)
            elif target.startswith("/flaky-503?"):
                qs = dict(p.split("=", 1) for p in target.split("?", 1)[1].split("&") if "=" in p)
                n = self.next_count("503_" + qs.get("key", ""))
                if n <= 2:
                    conn.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail")
                else:
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nok-503")
            elif target.startswith("/flaky-429?"):
                qs = dict(p.split("=", 1) for p in target.split("?", 1)[1].split("&") if "=" in p)
                n = self.next_count("429_" + qs.get("key", ""))
                ra = qs.get("ra", "1")
                if n == 1:
                    conn.sendall(
                        f"HTTP/1.1 429 Too Many Requests\r\nRetry-After: {ra}\r\nContent-Length: 4\r\nConnection: close\r\n\r\nwait".encode()
                    )
                else:
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nok-429")
            elif target.startswith("/flaky-post?"):
                qs = dict(p.split("=", 1) for p in target.split("?", 1)[1].split("&") if "=" in p)
                n = self.next_count("post_" + qs.get("key", ""))
                if n == 1:
                    conn.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 9\r\nConnection: close\r\n\r\nfail-post")
                else:
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nok-post")
            elif target.startswith("/flaky-count?"):
                qs = dict(p.split("=", 1) for p in target.split("?", 1)[1].split("&") if "=" in p)
                c = self.get_count("post_" + qs.get("key", ""))
                b = str(c).encode()
                conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(b)}\r\nConnection: close\r\n\r\n".encode() + b)
            elif target == "/trace-echo":
                tp = hdrs.get("traceparent", "")
                rid = hdrs.get("x-request-id", "")
                b = f"tp={tp}|rid={rid}".encode()
                conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(b)}\r\nConnection: close\r\n\r\n".encode() + b)
            elif target == "/mtls-ok":
                b = b"mtls-verified"
                conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(b)}\r\nConnection: close\r\n\r\n".encode() + b)
            else:
                conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            if tls_ctx is not None:
                try:
                    conn.unwrap()
                except (OSError, ssl.SSLError):
                    pass
        except (OSError, ValueError, ssl.SSLError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


def serve_loop(sock, srv, tls_ctx=None, keep_alive=False):
    sock.settimeout(0.2)
    while not srv.stop_flag:
        try:
            conn, _ = sock.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        target = srv.handle_ka if keep_alive else srv.handle
        args = (conn,) if keep_alive else (conn, tls_ctx)
        threading.Thread(target=target, args=args, daemon=True).start()


def make_listen_tcp():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(16)
    return s, s.getsockname()[1]


class ProxyServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class ProxyHandler(socketserver.BaseRequestHandler):
    """Minimal forward proxy: absolute-form HTTP + CONNECT tunneling."""

    def handle(self):
        sock = self.request
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                return
            data += chunk
        head, rest = data.split(b"\r\n\r\n", 1)
        lines = head.split(b"\r\n")
        try:
            method, target, _ver = lines[0].split(b" ", 2)
        except ValueError:
            return
        upstream = None
        try:
            if method == b"CONNECT":
                host, _, port = target.decode().rpartition(":")
                upstream = socket.create_connection((host.strip("[]"), int(port)), timeout=5)
                sock.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            else:
                u = urllib.parse.urlsplit(target.decode())
                upstream = socket.create_connection((u.hostname, u.port or 80), timeout=5)
                path = u.path or "/"
                if u.query:
                    path += "?" + u.query
                rebuilt = f"{method.decode()} {path} HTTP/1.1\r\n".encode()
                for line in lines[1:]:
                    rebuilt += line + b"\r\n"
                rebuilt += b"\r\n"
                upstream.sendall(rebuilt + rest)
            self._pump(sock, upstream)
        finally:
            if upstream is not None:
                upstream.close()

    @staticmethod
    def _pump(a, b):
        while True:
            r, _, _ = select.select([a, b], [], [], 10)
            if not r:
                return
            for s in r:
                d = s.recv(65536)
                if not d:
                    return
                try:
                    (b if s is a else a).sendall(d)
                except OSError:
                    return


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "./test/test_http"
    label = sys.argv[2] if len(sys.argv) > 2 else "Release"
    print(f"=== Running Outbound HTTP/1.1 + HTTPS Suite [{label}] ({binary}) ===")

    tmp_dir = tempfile.mkdtemp(prefix="honk_http_")
    ca_good, key_good = gen_self_signed(tmp_dir, "good", "localhost", "DNS:localhost,IP:127.0.0.1")
    ca_wrong, key_wrong = gen_self_signed(tmp_dir, "wrong", "wrong.example.test", "DNS:wrong.example.test")
    client_ca_cert, client_ca_key = gen_self_signed(tmp_dir, "client_ca", "honk-client-ca", "DNS:client-ca")
    client_good_cert, client_good_key = gen_client_cert(tmp_dir, "client_good", client_ca_cert, client_ca_key, "honk-client")
    client_bad_cert, client_bad_key = gen_self_signed(tmp_dir, "client_bad", "untrusted-client", "DNS:untrusted")

    ctx_good = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx_good.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx_good.load_cert_chain(ca_good, key_good)

    ctx_wrong = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx_wrong.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx_wrong.load_cert_chain(ca_wrong, key_wrong)

    ctx_mtls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx_mtls.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx_mtls.load_cert_chain(ca_good, key_good)
    ctx_mtls.load_verify_locations(cafile=client_ca_cert)
    ctx_mtls.verify_mode = ssl.CERT_REQUIRED

    s1, port1 = make_listen_tcp()
    s2, port2 = make_listen_tcp()
    s_tls, tls_port = make_listen_tcp()
    s_tls_wrong, tls_wrong_port = make_listen_tcp()
    s_ka, ka_port = make_listen_tcp()
    s_mtls, mtls_port = make_listen_tcp()
    proxy = ProxyServer(("127.0.0.1", 0), ProxyHandler)
    proxy_port = proxy.server_address[1]
    threading.Thread(target=proxy.serve_forever, daemon=True).start()

    unix_path = os.path.join(tmp_dir, "http.sock")
    su = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    su.bind(unix_path)
    su.listen(16)

    srv = MiniHttpServer(port2, tls_port)
    threads = [
        threading.Thread(target=serve_loop, args=(s1, srv, None), daemon=True),
        threading.Thread(target=serve_loop, args=(s2, srv, None), daemon=True),
        threading.Thread(target=serve_loop, args=(su, srv, None), daemon=True),
        threading.Thread(target=serve_loop, args=(s_tls, srv, ctx_good), daemon=True),
        threading.Thread(target=serve_loop, args=(s_tls_wrong, srv, ctx_wrong), daemon=True),
        threading.Thread(target=serve_loop, args=(s_ka, srv, None, True), daemon=True),
        threading.Thread(target=serve_loop, args=(s_mtls, srv, ctx_mtls), daemon=True),
    ]
    for t in threads:
        t.start()

    try:
        r = subprocess.run(
            [binary, str(port1), str(port2), unix_path,
             str(tls_port), str(tls_wrong_port), ca_good, ca_wrong,
             str(ka_port), str(mtls_port),
             client_good_cert, client_good_key,
             client_bad_cert, client_bad_key, str(proxy_port)],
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
        srv.stop_flag = True
        for sock in (s1, s2, su, s_tls, s_tls_wrong, s_ka, s_mtls):
            sock.close()
        for t in threads:
            t.join(timeout=2)
        shutil.rmtree(tmp_dir, ignore_errors=True)
    print(f"=== OUTBOUND HTTP/1.1 + HTTPS SUITE PASSED [{label}] ===\n")


if __name__ == "__main__":
    main()
