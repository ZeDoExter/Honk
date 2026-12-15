#!/usr/bin/env python3
"""End-to-end RESP2 Redis test harness (TCP + Unix socket, split-chunk, Pub/Sub)."""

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
    cert = os.path.join(tmp_dir, "redis_cert.pem")
    key = os.path.join(tmp_dir, "redis_key.pem")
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


def read_resp_cmd(rfile):
    line = rfile.readline()
    if not line:
        return None
    assert line.startswith(b"*") and line.endswith(b"\r\n"), f"bad array hdr: {line!r}"
    argc = int(line[1:-2])
    args = []
    for _ in range(argc):
        lh = rfile.readline()
        assert lh.startswith(b"$") and lh.endswith(b"\r\n"), f"bad bulk hdr: {lh!r}"
        n = int(lh[1:-2])
        data = rfile.read(n)
        crlf = rfile.read(2)
        assert len(data) == n and crlf == b"\r\n"
        args.append(data)
    return args


def enc_bulk(b):
    if b is None:
        return b"$-1\r\n"
    return f"${len(b)}\r\n".encode() + b + b"\r\n"


class MiniRedis:
    def __init__(self):
        self.lock = threading.Lock()
        self.kv = {}
        self.ttls = {}
        self.hashes = {}
        self.lists = {}
        self.subs = {}     # channel -> list[socket]
        self.streams = {}  # stream -> list[(id_bytes, field_bytes, val_bytes)]
        self.groups = {}   # (stream, group) -> {"cursor": int, "pending": dict[id_bytes, (consumer, field, val)]}
        self.rate = {}     # key -> (count, expire_ms) for the distributed fixed-window limiter
        self.stream_seq = 0
        self.stop_flag = False

    def handle(self, conn, tls_ctx=None):
        rfile = None
        authed = 0
        cur_db = 0
        try:
            if tls_ctx is not None:
                conn = tls_ctx.wrap_socket(conn, server_side=True)
            rfile = conn.makefile("rb")
            while not self.stop_flag:
                cmd = read_resp_cmd(rfile)
                if cmd is None:
                    break
                op = cmd[0].upper()
                if op == b"PING":
                    conn.sendall(b"+PONG\r\n")
                elif op == b"AUTH":
                    pw = cmd[-1]
                    if pw == b"s3cr3t":
                        authed = 1
                        conn.sendall(b"+OK\r\n")
                    else:
                        conn.sendall(b"-WRONGPASS bad\r\n")
                elif op == b"SELECT":
                    cur_db = int(cmd[1])
                    conn.sendall(b"+OK\r\n")
                elif op == b"GET":
                    k = cmd[1]
                    if k == b"__drop_mid__":
                        return
                    elif k == b"__state__":
                        conn.sendall(enc_bulk(f"auth={authed}|db={cur_db}".encode()))
                    elif k == b"__split__":
                        payload = enc_bulk(b"trickled-response-ok")
                        for i in range(0, len(payload), 3):
                            conn.sendall(payload[i:i + 3])
                            time.sleep(0.005)
                    elif k == b"__err__":
                        conn.sendall(b"-ERR simulated failure\r\n")
                    else:
                        with self.lock:
                            conn.sendall(enc_bulk(self.kv.get(k)))
                elif op == b"SET":
                    k, v = cmd[1], cmd[2]
                    opts = [x.upper() for x in cmd[3:]]
                    nx = b"NX" in opts
                    ex = None
                    if b"EX" in opts:
                        idx = opts.index(b"EX")
                        ex = int(cmd[3 + idx + 1])
                    elif b"PX" in opts:
                        idx = opts.index(b"PX")
                        ex = max(1, (int(cmd[3 + idx + 1]) + 999) // 1000)
                    with self.lock:
                        if nx and k in self.kv:
                            conn.sendall(b"$-1\r\n")
                        else:
                            self.kv[k] = v
                            if ex is not None:
                                self.ttls[k] = ex
                            conn.sendall(b"+OK\r\n")
                elif op == b"DEL":
                    with self.lock:
                        n = 1 if cmd[1] in self.kv else 0
                        self.kv.pop(cmd[1], None)
                        self.ttls.pop(cmd[1], None)
                    conn.sendall(f":{n}\r\n".encode())
                elif op == b"EXISTS":
                    with self.lock:
                        n = 1 if cmd[1] in self.kv else 0
                    conn.sendall(f":{n}\r\n".encode())
                elif op == b"EXPIRE":
                    with self.lock:
                        if cmd[1] in self.kv:
                            self.ttls[cmd[1]] = int(cmd[2])
                            conn.sendall(b":1\r\n")
                        else:
                            conn.sendall(b":0\r\n")
                elif op == b"TTL":
                    with self.lock:
                        v = self.ttls.get(cmd[1], -2)
                    conn.sendall(f":{v}\r\n".encode())
                elif op in (b"INCR", b"INCRBY"):
                    delta = 1 if op == b"INCR" else int(cmd[2])
                    with self.lock:
                        cur = int(self.kv.get(cmd[1], b"0")) + delta
                        self.kv[cmd[1]] = str(cur).encode()
                    conn.sendall(f":{cur}\r\n".encode())
                elif op == b"HSET":
                    with self.lock:
                        h = self.hashes.setdefault(cmd[1], {})
                        is_new = 0 if cmd[2] in h else 1
                        h[cmd[2]] = cmd[3]
                    conn.sendall(f":{is_new}\r\n".encode())
                elif op == b"HGET":
                    with self.lock:
                        v = self.hashes.get(cmd[1], {}).get(cmd[2])
                    conn.sendall(enc_bulk(v))
                elif op == b"LPUSH":
                    with self.lock:
                        lst = self.lists.setdefault(cmd[1], [])
                        lst.insert(0, cmd[2])
                        n = len(lst)
                    conn.sendall(f":{n}\r\n".encode())
                elif op == b"RPUSH":
                    with self.lock:
                        lst = self.lists.setdefault(cmd[1], [])
                        lst.append(cmd[2])
                        n = len(lst)
                    conn.sendall(f":{n}\r\n".encode())
                elif op == b"LPOP":
                    with self.lock:
                        lst = self.lists.get(cmd[1], [])
                        v = lst.pop(0) if lst else None
                    conn.sendall(enc_bulk(v))
                elif op == b"SUBSCRIBE":
                    ch = cmd[1]
                    with self.lock:
                        self.subs.setdefault(ch, []).append(conn)
                    conn.sendall(b"*3\r\n" + enc_bulk(b"subscribe") + enc_bulk(ch) + b":1\r\n")
                elif op == b"UNSUBSCRIBE":
                    ch = cmd[1]
                    with self.lock:
                        if ch in self.subs and conn in self.subs[ch]:
                            self.subs[ch].remove(conn)
                    conn.sendall(b"*3\r\n" + enc_bulk(b"unsubscribe") + enc_bulk(ch) + b":0\r\n")
                elif op == b"PUBLISH":
                    ch, msg = cmd[1], cmd[2]
                    frame = b"*3\r\n" + enc_bulk(b"message") + enc_bulk(ch) + enc_bulk(msg)
                    with self.lock:
                        targets = list(self.subs.get(ch, []))
                    for t in targets:
                        t.sendall(frame)
                    conn.sendall(f":{len(targets)}\r\n".encode())
                elif op == b"XADD":
                    stream = cmd[1]
                    idx = 2
                    maxlen = None
                    if idx < len(cmd) and cmd[idx].upper() == b"MAXLEN":
                        idx += 1
                        if idx < len(cmd) and cmd[idx] == b"~":
                            idx += 1
                        maxlen = int(cmd[idx])
                        idx += 1
                    assert cmd[idx] == b"*", f"expected * id in XADD: {cmd!r}"
                    field, val = cmd[idx + 1], cmd[idx + 2]
                    with self.lock:
                        self.stream_seq += 1
                        eid = f"1700000000000-{self.stream_seq}".encode()
                        entries = self.streams.setdefault(stream, [])
                        entries.append((eid, field, val))
                        if maxlen is not None and maxlen >= 0 and len(entries) > maxlen:
                            del entries[: len(entries) - maxlen]
                    conn.sendall(enc_bulk(eid))
                elif op == b"XLEN":
                    with self.lock:
                        n = len(self.streams.get(cmd[1], []))
                    conn.sendall(f":{n}\r\n".encode())
                elif op == b"XGROUP" and len(cmd) >= 5 and cmd[1].upper() == b"CREATE":
                    stream, group, start_id = cmd[2], cmd[3], cmd[4]
                    mkstream = any(x.upper() == b"MKSTREAM" for x in cmd[5:])
                    with self.lock:
                        if (stream, group) in self.groups:
                            conn.sendall(b"-BUSYGROUP Consumer Group name already exists\r\n")
                        else:
                            if mkstream:
                                self.streams.setdefault(stream, [])
                            entries = self.streams.get(stream, [])
                            cursor = len(entries) if start_id == b"$" else 0
                            self.groups[(stream, group)] = {"cursor": cursor, "pending": {}}
                            conn.sendall(b"+OK\r\n")
                elif op == b"XREADGROUP":
                    assert cmd[1].upper() == b"GROUP"
                    group, consumer = cmd[2], cmd[3]
                    block_ms = 0
                    i = 4
                    while i < len(cmd) and cmd[i].upper() != b"STREAMS":
                        if cmd[i].upper() == b"BLOCK":
                            block_ms = int(cmd[i + 1])
                            i += 2
                        elif cmd[i].upper() == b"COUNT":
                            i += 2
                        else:
                            i += 1
                    stream, read_id = cmd[i + 1], cmd[i + 2]
                    deadline = time.monotonic() + (block_ms / 1000.0 if block_ms > 0 else 0.0)
                    found = None
                    empty_pending = False
                    err_msg = None
                    while True:
                        with self.lock:
                            g = self.groups.get((stream, group))
                            if g is None:
                                err_msg = b"-NOGROUP No such key or consumer group\r\n"
                                break
                            entries = self.streams.get(stream, [])
                            if read_id == b">":
                                cur = g["cursor"]
                                if cur < len(entries):
                                    eid, fld, val = entries[cur]
                                    g["cursor"] = cur + 1
                                    g["pending"][eid] = (consumer, fld, val)
                                    found = (eid, fld, val)
                                    break
                            else:
                                for eid, (pc, fld, val) in g["pending"].items():
                                    if pc == consumer:
                                        found = (eid, fld, val)
                                        break
                                if found is not None:
                                    break
                                empty_pending = True
                                break
                        if block_ms <= 0 or time.monotonic() >= deadline:
                            break
                        time.sleep(0.01)
                    if err_msg is not None:
                        conn.sendall(err_msg)
                    elif found is not None:
                        eid, fld, val = found
                        entry_frame = b"*2\r\n" + enc_bulk(eid) + b"*2\r\n" + enc_bulk(fld) + enc_bulk(val)
                        stream_frame = b"*2\r\n" + enc_bulk(stream) + b"*1\r\n" + entry_frame
                        conn.sendall(b"*1\r\n" + stream_frame)
                    elif empty_pending:
                        stream_frame = b"*2\r\n" + enc_bulk(stream) + b"*0\r\n"
                        conn.sendall(b"*1\r\n" + stream_frame)
                    else:
                        conn.sendall(b"*-1\r\n")
                elif op == b"XACK":
                    stream, group, eid = cmd[1], cmd[2], cmd[3]
                    with self.lock:
                        g = self.groups.get((stream, group))
                        acked = 1 if (g is not None and g["pending"].pop(eid, None) is not None) else 0
                    conn.sendall(f":{acked}\r\n".encode())
                elif op == b"EVAL":
                    script = cmd[1]
                    numkeys = int(cmd[2])
                    assert numkeys == 1 and len(cmd) >= 5
                    key = cmd[3]
                    lock_script = b"if redis.call('get',KEYS[1])==ARGV[1] then return redis.call('del',KEYS[1]) else return 0 end"
                    rate_script = b"local n=redis.call('INCR',KEYS[1]) if n==1 then redis.call('PEXPIRE',KEYS[1],ARGV[2]) end local t=redis.call('PTTL',KEYS[1]) if n>tonumber(ARGV[1]) then return -t end return tonumber(ARGV[1])-n"
                    if script == lock_script:
                        token = cmd[4]
                        with self.lock:
                            if self.kv.get(key) == token:
                                self.kv.pop(key, None)
                                self.ttls.pop(key, None)
                                conn.sendall(b":1\r\n")
                            else:
                                conn.sendall(b":0\r\n")
                    elif script == rate_script:
                        max_reqs, window_ms = int(cmd[4]), int(cmd[5])
                        now = int(time.monotonic() * 1000)
                        with self.lock:
                            cnt, exp = self.rate.get(key, (0, 0))
                            if exp <= now:
                                cnt, exp = 0, now + window_ms
                            cnt += 1
                            self.rate[key] = (cnt, exp)
                            ttl = exp - now
                        conn.sendall(f":{-ttl}\r\n".encode() if cnt > max_reqs else f":{max_reqs - cnt}\r\n".encode())
                    else:
                        assert False, f"unexpected EVAL script: {script!r}"
                else:
                    conn.sendall(b"-ERR unknown command\r\n")
        except (OSError, EOFError, ssl.SSLError):
            pass
        finally:
            if rfile is not None:
                try:
                    rfile.close()
                except OSError:
                    pass
            try:
                conn.close()
            except OSError:
                pass


def serve_loop(sock, redis, tls_ctx=None):
    sock.settimeout(0.2)
    while not redis.stop_flag:
        try:
            conn, _ = sock.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        threading.Thread(target=redis.handle, args=(conn, tls_ctx), daemon=True).start()


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "./test/test_redis"
    label = sys.argv[2] if len(sys.argv) > 2 else "Release"
    print(f"=== Running Redis RESP2 + TLS Suite [{label}] ({binary}) ===")

    redis = MiniRedis()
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

    tmp_dir = tempfile.mkdtemp(prefix="honk_redis_")
    cert_pem, key_pem = gen_self_signed(tmp_dir)
    tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    tls_ctx.load_cert_chain(cert_pem, key_pem)

    unix_path = os.path.join(tmp_dir, "redis.sock")
    usock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    usock.bind(unix_path)
    usock.listen(16)

    t1 = threading.Thread(target=serve_loop, args=(tcp, redis, None), daemon=True)
    t2 = threading.Thread(target=serve_loop, args=(usock, redis, None), daemon=True)
    t3 = threading.Thread(target=serve_loop, args=(tls_tcp, redis, tls_ctx), daemon=True)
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
        redis.stop_flag = True
        tcp.close()
        tls_tcp.close()
        usock.close()
        t1.join(timeout=2)
        t2.join(timeout=2)
        t3.join(timeout=2)
        shutil.rmtree(tmp_dir, ignore_errors=True)
    print(f"=== REDIS RESP2 + TLS SUITE PASSED [{label}] ===\n")


if __name__ == "__main__":
    main()
