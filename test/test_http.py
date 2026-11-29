#!/usr/bin/env python3
"""End-to-end outbound HTTP/1.1 client test harness (TCP, chunked, redirects, Unix socket)."""

import os
import socket
import subprocess
import sys
import tempfile
import threading
import time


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
    def __init__(self, port2):
        self.port2 = port2
        self.stop_flag = False

    def handle(self, conn):
        try:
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
                conn.sendall(b"HTTP/1.1 302 Found\r\nLocation: https://example.com/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            elif target == "/unix-ok":
                b = b"unix-http-ok"
                conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(b)}\r\nConnection: close\r\n\r\n".encode() + b)
            else:
                conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        except (OSError, ValueError):
            pass
        finally:
            conn.close()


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


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "./test/test_http"
    label = sys.argv[2] if len(sys.argv) > 2 else "Release"
    print(f"=== Running Outbound HTTP/1.1 Suite [{label}] ({binary}) ===")

    s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s2.bind(("127.0.0.1", 0))
    port2 = s2.getsockname()[1]
    s2.listen(16)

    s1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s1.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s1.bind(("127.0.0.1", 0))
    port1 = s1.getsockname()[1]
    s1.listen(16)

    tmp_dir = tempfile.mkdtemp(prefix="honk_http_")
    unix_path = os.path.join(tmp_dir, "http.sock")
    su = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    su.bind(unix_path)
    su.listen(16)

    srv = MiniHttpServer(port2)
    threads = [
        threading.Thread(target=serve_loop, args=(sock, srv), daemon=True)
        for sock in (s1, s2, su)
    ]
    for t in threads:
        t.start()

    try:
        r = subprocess.run([binary, str(port1), str(port2), unix_path],
                           capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            print(r.stdout)
            print(r.stderr, file=sys.stderr)
            raise SystemExit(r.returncode)
        for tok in ("AddressSanitizer", "UndefinedBehaviorSanitizer", "LeakSanitizer"):
            assert tok not in r.stderr, f"sanitizer token in stderr: {r.stderr}"
        print(f"  {r.stdout.strip()}")
    finally:
        srv.stop_flag = True
        for sock in (s1, s2, su):
            sock.close()
        for t in threads:
            t.join(timeout=2)
        try:
            os.unlink(unix_path)
            os.rmdir(tmp_dir)
        except OSError:
            pass
    print(f"=== OUTBOUND HTTP/1.1 SUITE PASSED [{label}] ===\n")


if __name__ == "__main__":
    main()
