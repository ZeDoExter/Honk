// honk_redis.goose -- opt-in zero-external-dep Redis client (RESP2 over TCP/Unix).
//
// Declared beside honk_redis.build so apps need no .build file of their own:
//   import honk from "../..";
//   import honk_redis from "../../redis";
//
// Links zero external libraries (uses POSIX libc sockets in honk_sock_shim.c);
// apps that do not import honk_redis compile 0 bytes of this module.
//
// Multi-worker rule (same as honk_sqlite): open one `Redis` connection per
// worker AFTER `honk::workers()` / `honk::workers_env()`, never share an fd
// across forked processes.

namespace honk_redis;

import std;

extern fn hsock_connect_tcp(host: const u8[:], port: i32, timeout_ms: i32) -> i32;
extern fn hsock_connect_unix(path: const u8[:], timeout_ms: i32) -> i32;
extern fn hsock_send_all(fd: i32, data: const u8[:], timeout_ms: i32) -> i64;
extern fn hsock_recv_some(fd: i32, out: u8[>..]&, max_bytes: i64, timeout_ms: i32) -> i64;
extern fn hsock_close(fd: i32) -> i32;
extern fn hsock_is_alive(fd: i32) -> i32;
extern fn hsock_tls_upgrade(fd: i32, host: const u8[:], ca_file: const u8[:], verify_mode: i32, timeout_ms: i32) -> i64;
extern fn hsock_tls_send_all(handle: i64, data: const u8[:], timeout_ms: i32) -> i64;
extern fn hsock_tls_recv_some(handle: i64, out: u8[>..]&, max_bytes: i64, timeout_ms: i32) -> i64;
extern fn hsock_tls_close(handle: i64) -> i32;

const REDIS_MAX_BULK: i64 = 16777216; // 16 MiB cap on a single bulk reply
const REDIS_MAX_ARRAY: i64 = 65536;   // cap on array element count

// Reply kind tags returned by low-level `resp_read`.
const RESP_ERR_IO: i64 = -1;
const RESP_TIMEOUT: i64 = -2;
const RESP_SIMPLE: i64 = 1; // +OK
const RESP_ERROR: i64 = 2;  // -ERR ...
const RESP_INT: i64 = 3;    // :123
const RESP_BULK: i64 = 4;   // $len\r\n...
const RESP_NIL: i64 = 5;    // $-1 or *-1
const RESP_ARRAY: i64 = 6;  // *n

// Value-owned Redis connection with an inline read-ahead buffer so pipelined
// or split-packet RESP replies never lose bytes between calls.
struct Redis {
    fd: i32,
    tls: i64,
    timeout_ms: i32,
    port: i32,
    use_tls: bool,
    verify_tls: bool,
    has_auth: bool,
    selected_db: i64, // -1 = default DB 0
    rx: u8[4096],
    rx_pos: i64,
    rx_len: i64,
    host_buf: u8[256],
    host_len: i64,
    ca_buf: u8[256],
    ca_len: i64,
    auth_user_buf: u8[64],
    auth_user_len: i64,
    auth_pw_buf: u8[128],
    auth_pw_len: i64,
}

fn rd_copy_cfg(dst: u8[:], src: const u8[:]) -> i64 {
    let n = if src.len > dst.len { dst.len } else { src.len };
    for i in n { dst[i] = src[i]; }
    return n;
}

fn rd_empty(timeout_ms: i32, port: i32, use_tls: bool, verify_tls: bool) -> Redis {
    return Redis {
        fd: -1, tls: 0, timeout_ms: timeout_ms, port: port,
        use_tls: use_tls, verify_tls: verify_tls, has_auth: false, selected_db: -1,
        rx: [0; 4096], rx_pos: 0, rx_len: 0,
        host_buf: [0; 256], host_len: 0,
        ca_buf: [0; 256], ca_len: 0,
        auth_user_buf: [0; 64], auth_user_len: 0,
        auth_pw_buf: [0; 128], auth_pw_len: 0,
    };
}

fn redis_close(r: Redis&) {
    if r.tls != 0 {
        hsock_tls_close(r.tls);
        r.tls = 0;
    }
    if r.fd >= 0 {
        hsock_close(r.fd);
        r.fd = -1;
    }
    r.rx_pos = 0;
    r.rx_len = 0;
}

fn rd_dial_raw(r: Redis&) -> bool {
    redis_close(r);
    let h = r.host_buf[..r.host_len];
    if h.len == 0 { return false; }
    if r.use_tls {
        if h.len > 5 && h[..5] == "unix:" { return false; }
        r.fd = hsock_connect_tcp(h, r.port, r.timeout_ms);
        if r.fd < 0 { return false; }
        let vmode: i32 = if r.verify_tls { 1 } else { 0 };
        r.tls = hsock_tls_upgrade(r.fd, h, r.ca_buf[..r.ca_len], vmode, r.timeout_ms);
        if r.tls == 0 {
            hsock_close(r.fd);
            r.fd = -1;
            return false;
        }
        return true;
    }
    if h.len > 5 && h[..5] == "unix:" {
        r.fd = hsock_connect_unix(h[5..], r.timeout_ms);
    } else {
        r.fd = hsock_connect_tcp(h, r.port, r.timeout_ms);
    }
    return r.fd >= 0;
}

// Connect to Redis over TLS 1.2/1.3 (accepts `"upstash.io"` or `"rediss://upstash.io"`).
// `verify == true` (default) enforces strict CA + hostname/IP SAN verification.
fn redis_connect_tls(host: const u8[:], port: i32 = 6379, ca_file: const u8[:] = "",
                     timeout_ms: i32 = 3000, verify: bool = true) -> Redis, bool {
    var r = rd_empty(timeout_ms, port, true, verify);
    let h = if host.len > 9 && host[..9] == "rediss://" { host[9..] } else { host };
    r.host_len = rd_copy_cfg(r.host_buf[..], h);
    r.ca_len = rd_copy_cfg(r.ca_buf[..], ca_file);
    let ok = rd_dial_raw(r);
    return r, ok;
}

fn rd_hex_nibble(ch: u8) -> i32 {
    if ch >= '0' && ch <= '9' { return ch - '0'; }
    if ch >= 'a' && ch <= 'f' { return ch - 'a' + 10; }
    if ch >= 'A' && ch <= 'F' { return ch - 'A' + 10; }
    return -1;
}

fn rd_pct_decode(s: const u8[:], out: u8[>..]&) -> const u8[:] {
    let start = out.len;
    var i: i64 = 0;
    while i < s.len {
        if s[i] == '%' && i + 2 < s.len {
            let hi = rd_hex_nibble(s[i + 1]);
            let lo = rd_hex_nibble(s[i + 2]);
            if hi >= 0 && lo >= 0 {
                out.push(((hi << 4) | lo) as! u8);
                i = i + 3;
                continue;
            }
        }
        out.push(s[i]);
        i++;
    }
    return out[start..];
}

// Connect to Redis using a standard URI (`redis://` or `rediss://`):
//   `rediss://default:secret@my-redis.upstash.io:6379/0`
// Automatically runs `AUTH` (or ACL `AUTH user pass`) and `SELECT db` when present,
// and stores them so `redis_reconnect()` replays them cleanly.
fn redis_connect_url(url: const u8[:], timeout_ms: i32 = 3000,
                     ca_file: const u8[:] = "") -> Redis, bool {
    var empty = rd_empty(timeout_ms, 6379, false, false);
    var use_tls = false;
    var pos: i64 = 0;
    if url.len > 9 && url[..9] == "rediss://" {
        use_tls = true;
        pos = 9;
    } else if url.len > 8 && url[..8] == "redis://" {
        pos = 8;
    } else {
        return empty, false;
    }

    // Strip optional `?query` and `#fragment`.
    var end = url.len;
    var k = pos;
    while k < url.len {
        if url[k] == '?' || url[k] == '#' { end = k; break; }
        k++;
    }
    var slash = end;
    k = pos;
    while k < end {
        if url[k] == '/' { slash = k; break; }
        k++;
    }
    let authority = url[pos..slash];
    let db_str = if slash + 1 <= end { url[slash + 1 .. end] } else { "" };

    var at: i64 = -1;
    k = 0;
    while k < authority.len {
        if authority[k] == '@' { at = k; }
        k++;
    }
    var raw_user = url[..0];
    var raw_pw = url[..0];
    var has_pw = false;
    let hostport = if at >= 0 { authority[at + 1 ..] } else { authority };
    if at >= 0 {
        let userinfo = authority[..at];
        var ucol: i64 = -1;
        for ch, idx in userinfo {
            if ch == ':' { ucol = idx; break; }
        }
        if ucol >= 0 {
            raw_user = userinfo[..ucol];
            raw_pw = userinfo[ucol + 1 ..];
            has_pw = raw_pw.len > 0;
        } else if userinfo.len > 0 {
            raw_pw = userinfo;
            has_pw = true;
        }
    }

    var host = url[..0];
    var port: i32 = 6379;
    if hostport.len == 0 { return empty, false; }
    if hostport[0] == '[' {
        var rb: i64 = 1;
        while rb < hostport.len && hostport[rb] != ']' { rb++; }
        if rb >= hostport.len || rb <= 1 { return empty, false; }
        host = hostport[1..rb];
        if rb + 1 < hostport.len {
            if hostport[rb + 1] != ':' { return empty, false; }
            let pv, pok = parse_int(hostport[rb + 2 ..]);
            if !pok || pv < 1 || pv > 65535 { return empty, false; }
            port = pv as! i32;
        }
    } else {
        var col: i64 = -1;
        for ch, idx in hostport {
            if ch == ':' { col = idx; break; }
        }
        if col >= 0 {
            host = hostport[..col];
            if col + 1 < hostport.len {
                let pv, pok = parse_int(hostport[col + 1 ..]);
                if !pok || pv < 1 || pv > 65535 { return empty, false; }
                port = pv as! i32;
            }
        } else {
            host = hostport;
        }
    }
    if host.len == 0 { return empty, false; }

    var db_num: i64 = -1;
    if db_str.len > 0 {
        let dv, dok = parse_int(db_str);
        if !dok || dv < 0 { return empty, false; }
        db_num = dv;
    }

    var r = rd_empty(timeout_ms, port, use_tls, use_tls);
    r.host_len = rd_copy_cfg(r.host_buf[..], host);
    r.ca_len = rd_copy_cfg(r.ca_buf[..], ca_file);
    if !rd_dial_raw(r) { return r, false; }

    var dec: u8[>..] = [];
    if has_pw {
        let u_off = dec.len;
        let us = rd_pct_decode(raw_user, dec);
        let u_len = us.len;
        let p_off = dec.len;
        let ps = rd_pct_decode(raw_pw, dec);
        let p_len = ps.len;
        let aok = if u_len > 0 {
            auth_user(r, dec[u_off .. u_off + u_len], dec[p_off .. p_off + p_len])
        } else {
            auth(r, dec[p_off .. p_off + p_len])
        };
        if !aok { redis_close(r); return r, false; }
    }
    if db_num >= 0 {
        if !select_db(r, db_num) { redis_close(r); return r, false; }
    }
    return r, true;
}

// Connect to Redis over TCP (`"127.0.0.1"`, 6379), TLS (`"rediss://host"`, 6379),
// or Unix socket (`"unix:/var/run/redis/redis.sock"`, 0).
fn redis_connect(host: const u8[:], port: i32 = 6379, timeout_ms: i32 = 3000,
                 ca_file: const u8[:] = "") -> Redis, bool {
    if host.len > 9 && host[..9] == "rediss://" {
        return redis_connect_tls(host[9..], port, ca_file, timeout_ms, true);
    }
    var r = rd_empty(timeout_ms, port, false, false);
    r.host_len = rd_copy_cfg(r.host_buf[..], host);
    r.ca_len = rd_copy_cfg(r.ca_buf[..], ca_file);
    let ok = rd_dial_raw(r);
    return r, ok;
}

// --- buffered socket reader (16 KiB recv chunks stashed in r.rx) ---

fn rx_fill(r: Redis&, timeout_ms: i32) -> i64 {
    if r.fd < 0 { return RESP_ERR_IO; }
    r.rx_pos = 0;
    r.rx_len = 0;
    var tmp: u8[>..] = [];
    let n = if r.tls != 0 {
        hsock_tls_recv_some(r.tls, tmp, 4096, timeout_ms)
    } else {
        hsock_recv_some(r.fd, tmp, 4096, timeout_ms)
    };
    if n <= 0 { return if n == -2 { RESP_TIMEOUT } else { RESP_ERR_IO }; }
    for i in n { r.rx[i] = tmp[i]; }
    r.rx_len = n;
    return n;
}

// Read one CRLF-terminated line (excluding `\r\n`) into `out`.
// Returns `(line_slice, status)` where status is `1` ok, `-2` timeout, `-1` err.
fn rx_read_line(r: Redis&, out: u8[>..]&, timeout_ms: i32) -> const u8[:], i64 {
    let start = out.len;
    var prev_cr = false;
    while out.len - start <= 65536 {
        if r.rx_pos >= r.rx_len {
            let rc = rx_fill(r, timeout_ms);
            if rc <= 0 { return "", rc; }
        }
        while r.rx_pos < r.rx_len {
            let ch = r.rx[r.rx_pos];
            r.rx_pos++;
            if prev_cr && ch == '\n' {
                return out[start .. out.len - 1], 1;
            }
            out.push(ch);
            prev_cr = ch == '\r';
        }
    }
    return "", RESP_ERR_IO;
}

// Read exactly `n` raw bytes into `out`. Returns `1` ok, `-2` timeout, `-1` err.
fn rx_read_exact(r: Redis&, n: i64, out: u8[>..]&, timeout_ms: i32) -> i64 {
    var rem = n;
    while rem > 0 {
        let avail = r.rx_len - r.rx_pos;
        if avail <= 0 {
            let rc = rx_fill(r, timeout_ms);
            if rc <= 0 { return rc; }
            continue;
        }
        let take = if rem < avail { rem } else { avail };
        out.append(r.rx[r.rx_pos .. r.rx_pos + take]);
        r.rx_pos = r.rx_pos + take;
        rem = rem - take;
    }
    return 1;
}

fn parse_resp_i64(s: const u8[:]) -> i64, bool {
    if s.len == 0 || s.len > 20 { return 0, false; }
    var neg = false;
    var i: i64 = 0;
    if s[0] == '-' {
        neg = true;
        i = 1;
        if s.len == 1 { return 0, false; }
    }
    var v: i64 = 0;
    while i < s.len {
        let ch = s[i];
        if ch < '0' || ch > '9' { return 0, false; }
        v = v * 10 + (ch - '0');
        i++;
    }
    return if neg { -v } else { v }, true;
}

// --- RESP2 request encoder ---

inline fn resp_start(buf: u8[>..]&, argc: i64) {
    buf.push('*');
    format(buf, argc);
    buf.append("\r\n");
}

inline fn resp_arg(buf: u8[>..]&, arg: const u8[:]) {
    buf.push('$');
    format(buf, arg.len);
    buf.append("\r\n");
    buf.append(arg);
    buf.append("\r\n");
}

inline fn resp_arg_int(buf: u8[>..]&, val: i64) {
    var tmp: u8[>..] = [];
    format(tmp, val);
    resp_arg(buf, tmp[..]);
}

// --- RESP2 reply reader ---

struct RespReply {
    kind: i64,     // RESP_*
    int_val: i64,  // RESP_INT value or RESP_ARRAY element count
    off: i64,      // byte offset into caller's `out` buffer
    len: i64,      // byte length in caller's `out` buffer
}

// Read one RESP2 value header/body (for `RESP_ARRAY`, returns count in `int_val`
// and leaves the caller to read `int_val` child elements).
fn resp_read_one(r: Redis&, out: u8[>..]&, timeout_ms: i32) -> RespReply {
    var bad = RespReply { kind: RESP_ERR_IO, int_val: 0, off: 0, len: 0 };
    var line_buf: u8[>..] = [];
    let line, rc = rx_read_line(r, line_buf, timeout_ms);
    if rc <= 0 {
        bad.kind = rc;
        return bad;
    }
    if line.len == 0 { return bad; }
    let tag = line[0];
    let body = line[1..];

    if tag == '+' {
        let off = out.len;
        out.append(body);
        return RespReply { kind: RESP_SIMPLE, int_val: 0, off: off, len: body.len };
    } else if tag == '-' {
        let off = out.len;
        out.append(body);
        return RespReply { kind: RESP_ERROR, int_val: 0, off: off, len: body.len };
    } else if tag == ':' {
        let v, ok = parse_resp_i64(body);
        if !ok { return bad; }
        return RespReply { kind: RESP_INT, int_val: v, off: 0, len: 0 };
    } else if tag == '$' {
        let n, ok = parse_resp_i64(body);
        if !ok { return bad; }
        if n == -1 { return RespReply { kind: RESP_NIL, int_val: 0, off: 0, len: 0 }; }
        if n < 0 || n > REDIS_MAX_BULK { return bad; }
        let off = out.len;
        let er = rx_read_exact(r, n, out, timeout_ms);
        if er <= 0 { bad.kind = er; return bad; }
        var crlf: u8[>..] = [];
        let cr = rx_read_exact(r, 2, crlf, timeout_ms);
        if cr <= 0 || crlf.len != 2 || crlf[0] != '\r' || crlf[1] != '\n' {
            bad.kind = if cr <= 0 { cr } else { RESP_ERR_IO };
            return bad;
        }
        return RespReply { kind: RESP_BULK, int_val: n, off: off, len: n };
    } else if tag == '*' {
        let n, ok = parse_resp_i64(body);
        if !ok { return bad; }
        if n == -1 { return RespReply { kind: RESP_NIL, int_val: 0, off: 0, len: 0 }; }
        if n < 0 || n > REDIS_MAX_ARRAY { return bad; }
        return RespReply { kind: RESP_ARRAY, int_val: n, off: 0, len: 0 };
    }
    return bad;
}

// Skip one complete RESP2 value (including nested arrays, capped at 65536 elements).
fn resp_skip(r: Redis&, timeout_ms: i32) -> bool {
    var rem: i64 = 1;
    var steps: i64 = 0;
    while rem > 0 {
        if steps >= REDIS_MAX_ARRAY { return false; }
        steps++;
        var scratch: u8[>..] = [];
        let rep = resp_read_one(r, scratch, timeout_ms);
        if rep.kind <= 0 { return false; }
        rem--;
        if rep.kind == RESP_ARRAY {
            if rep.int_val > REDIS_MAX_ARRAY - rem { return false; }
            rem = rem + rep.int_val;
        }
    }
    return true;
}

fn raw_cmd_direct_to(r: Redis&, wire: const u8[:], out: u8[>..]&, read_timeout_ms: i32) -> RespReply {
    if r.fd < 0 {
        return RespReply { kind: RESP_ERR_IO, int_val: 0, off: 0, len: 0 };
    }
    let sent = if r.tls != 0 {
        hsock_tls_send_all(r.tls, wire, r.timeout_ms)
    } else {
        hsock_send_all(r.fd, wire, r.timeout_ms)
    };
    if sent != wire.len {
        redis_close(r);
        return RespReply { kind: RESP_ERR_IO, int_val: 0, off: 0, len: 0 };
    }
    let rep = resp_read_one(r, out, read_timeout_ms);
    if rep.kind == RESP_ERR_IO {
        redis_close(r);
    }
    return rep;
}

fn raw_cmd_direct(r: Redis&, wire: const u8[:], out: u8[>..]&) -> RespReply {
    return raw_cmd_direct_to(r, wire, out, r.timeout_ms);
}

// Reconnect using stored host/port/TLS config and replay AUTH + SELECT if previously set.
fn redis_reconnect(r: Redis&) -> bool {
    if !rd_dial_raw(r) { return false; }
    if r.has_auth {
        var w: u8[>..] = [];
        if r.auth_user_len > 0 {
            resp_start(w, 3);
            resp_arg(w, "AUTH");
            resp_arg(w, r.auth_user_buf[..r.auth_user_len]);
            resp_arg(w, r.auth_pw_buf[..r.auth_pw_len]);
        } else {
            resp_start(w, 2);
            resp_arg(w, "AUTH");
            resp_arg(w, r.auth_pw_buf[..r.auth_pw_len]);
        }
        var out: u8[>..] = [];
        let rep = raw_cmd_direct(r, w[..], out);
        if rep.kind != RESP_SIMPLE || out[rep.off .. rep.off + rep.len] != "OK" {
            redis_close(r);
            return false;
        }
    }
    if r.selected_db >= 0 {
        var w: u8[>..] = [];
        resp_start(w, 2);
        resp_arg(w, "SELECT");
        resp_arg_int(w, r.selected_db);
        var out: u8[>..] = [];
        let rep = raw_cmd_direct(r, w[..], out);
        if rep.kind != RESP_SIMPLE || out[rep.off .. rep.off + rep.len] != "OK" {
            redis_close(r);
            return false;
        }
    }
    return true;
}

// Fast-path liveness check (`poll(0)` + `MSG_PEEK`); reconnects once if socket was dropped.
fn redis_ensure_connected(r: Redis&) -> bool {
    if r.fd >= 0 && (r.rx_pos < r.rx_len || hsock_is_alive(r.fd) == 1) { return true; }
    return redis_reconnect(r);
}

// Send a pre-encoded RESP2 command buffer and read one reply into `out`.
// Reconnects once ONLY before sending if the idle socket was already dropped.
fn raw_cmd(r: Redis&, wire: const u8[:], out: u8[>..]&) -> RespReply {
    if !redis_ensure_connected(r) {
        return RespReply { kind: RESP_ERR_IO, int_val: 0, off: 0, len: 0 };
    }
    return raw_cmd_direct(r, wire, out);
}

// --- ergonomic high-level commands ---

fn ping(r: Redis&) -> bool {
    var w: u8[>..] = [];
    resp_start(w, 1);
    resp_arg(w, "PING");
    var out: u8[>..] = [];
    let rep = raw_cmd(r, w[..], out);
    return (rep.kind == RESP_SIMPLE || rep.kind == RESP_BULK)
        && out[rep.off .. rep.off + rep.len] == "PONG";
}

fn auth(r: Redis&, password: const u8[:]) -> bool {
    var w: u8[>..] = [];
    resp_start(w, 2);
    resp_arg(w, "AUTH");
    resp_arg(w, password);
    var out: u8[>..] = [];
    let rep = raw_cmd(r, w[..], out);
    let ok = rep.kind == RESP_SIMPLE && out[rep.off .. rep.off + rep.len] == "OK";
    if ok {
        r.has_auth = true;
        r.auth_user_len = 0;
        r.auth_pw_len = rd_copy_cfg(r.auth_pw_buf[..], password);
    }
    return ok;
}

fn auth_user(r: Redis&, username: const u8[:], password: const u8[:]) -> bool {
    var w: u8[>..] = [];
    resp_start(w, 3);
    resp_arg(w, "AUTH");
    resp_arg(w, username);
    resp_arg(w, password);
    var out: u8[>..] = [];
    let rep = raw_cmd(r, w[..], out);
    let ok = rep.kind == RESP_SIMPLE && out[rep.off .. rep.off + rep.len] == "OK";
    if ok {
        r.has_auth = true;
        r.auth_user_len = rd_copy_cfg(r.auth_user_buf[..], username);
        r.auth_pw_len = rd_copy_cfg(r.auth_pw_buf[..], password);
    }
    return ok;
}

fn select_db(r: Redis&, db: i64) -> bool {
    var w: u8[>..] = [];
    resp_start(w, 2);
    resp_arg(w, "SELECT");
    resp_arg_int(w, db);
    var out: u8[>..] = [];
    let rep = raw_cmd(r, w[..], out);
    let ok = rep.kind == RESP_SIMPLE && out[rep.off .. rep.off + rep.len] == "OK";
    if ok { r.selected_db = db; }
    return ok;
}

// `GET key` -> `(value_slice_in_out, found)`. Nil or error returns `("", false)`.
fn get(r: Redis&, key: const u8[:], out: u8[>..]&) -> const u8[:], bool {
    var w: u8[>..] = [];
    resp_start(w, 2);
    resp_arg(w, "GET");
    resp_arg(w, key);
    let rep = raw_cmd(r, w[..], out);
    if rep.kind == RESP_BULK || rep.kind == RESP_SIMPLE {
        return out[rep.off .. rep.off + rep.len], true;
    }
    return "", false;
}

// `SET key val [EX ex_sec]`. Returns true on `+OK`.
fn set(r: Redis&, key: const u8[:], val: const u8[:], ex_sec: i64 = 0) -> bool {
    var w: u8[>..] = [];
    if ex_sec > 0 {
        resp_start(w, 5);
        resp_arg(w, "SET");
        resp_arg(w, key);
        resp_arg(w, val);
        resp_arg(w, "EX");
        resp_arg_int(w, ex_sec);
    } else {
        resp_start(w, 3);
        resp_arg(w, "SET");
        resp_arg(w, key);
        resp_arg(w, val);
    }
    var out: u8[>..] = [];
    let rep = raw_cmd(r, w[..], out);
    return rep.kind == RESP_SIMPLE && out[rep.off .. rep.off + rep.len] == "OK";
}

// `SET key val NX [EX ex_sec]` (atomic lock/idempotency). True if set, false if existed/err.
fn set_nx(r: Redis&, key: const u8[:], val: const u8[:], ex_sec: i64 = 0) -> bool {
    var w: u8[>..] = [];
    if ex_sec > 0 {
        resp_start(w, 6);
        resp_arg(w, "SET");
        resp_arg(w, key);
        resp_arg(w, val);
        resp_arg(w, "NX");
        resp_arg(w, "EX");
        resp_arg_int(w, ex_sec);
    } else {
        resp_start(w, 4);
        resp_arg(w, "SET");
        resp_arg(w, key);
        resp_arg(w, val);
        resp_arg(w, "NX");
    }
    var out: u8[>..] = [];
    let rep = raw_cmd(r, w[..], out);
    return rep.kind == RESP_SIMPLE && out[rep.off .. rep.off + rep.len] == "OK";
}

fn del(r: Redis&, key: const u8[:]) -> i64, bool {
    var w: u8[>..] = [];
    resp_start(w, 2);
    resp_arg(w, "DEL");
    resp_arg(w, key);
    var out: u8[>..] = [];
    let rep = raw_cmd(r, w[..], out);
    if rep.kind == RESP_INT { return rep.int_val, true; }
    return 0, false;
}

fn exists(r: Redis&, key: const u8[:]) -> bool {
    var w: u8[>..] = [];
    resp_start(w, 2);
    resp_arg(w, "EXISTS");
    resp_arg(w, key);
    var out: u8[>..] = [];
    let rep = raw_cmd(r, w[..], out);
    return rep.kind == RESP_INT && rep.int_val > 0;
}

fn expire(r: Redis&, key: const u8[:], sec: i64) -> bool {
    var w: u8[>..] = [];
    resp_start(w, 3);
    resp_arg(w, "EXPIRE");
    resp_arg(w, key);
    resp_arg_int(w, sec);
    var out: u8[>..] = [];
    let rep = raw_cmd(r, w[..], out);
    return rep.kind == RESP_INT && rep.int_val == 1;
}

fn ttl(r: Redis&, key: const u8[:]) -> i64, bool {
    var w: u8[>..] = [];
    resp_start(w, 2);
    resp_arg(w, "TTL");
    resp_arg(w, key);
    var out: u8[>..] = [];
    let rep = raw_cmd(r, w[..], out);
    if rep.kind == RESP_INT { return rep.int_val, true; }
    return -2, false;
}

fn incr(r: Redis&, key: const u8[:]) -> i64, bool {
    var w: u8[>..] = [];
    resp_start(w, 2);
    resp_arg(w, "INCR");
    resp_arg(w, key);
    var out: u8[>..] = [];
    let rep = raw_cmd(r, w[..], out);
    if rep.kind == RESP_INT { return rep.int_val, true; }
    return 0, false;
}

fn incr_by(r: Redis&, key: const u8[:], delta: i64) -> i64, bool {
    var w: u8[>..] = [];
    resp_start(w, 3);
    resp_arg(w, "INCRBY");
    resp_arg(w, key);
    resp_arg_int(w, delta);
    var out: u8[>..] = [];
    let rep = raw_cmd(r, w[..], out);
    if rep.kind == RESP_INT { return rep.int_val, true; }
    return 0, false;
}

fn hset(r: Redis&, key: const u8[:], field: const u8[:], val: const u8[:]) -> bool {
    var w: u8[>..] = [];
    resp_start(w, 4);
    resp_arg(w, "HSET");
    resp_arg(w, key);
    resp_arg(w, field);
    resp_arg(w, val);
    var out: u8[>..] = [];
    let rep = raw_cmd(r, w[..], out);
    return rep.kind == RESP_INT;
}

fn hget(r: Redis&, key: const u8[:], field: const u8[:], out: u8[>..]&) -> const u8[:], bool {
    var w: u8[>..] = [];
    resp_start(w, 3);
    resp_arg(w, "HGET");
    resp_arg(w, key);
    resp_arg(w, field);
    let rep = raw_cmd(r, w[..], out);
    if rep.kind == RESP_BULK { return out[rep.off .. rep.off + rep.len], true; }
    return "", false;
}

fn lpush(r: Redis&, key: const u8[:], val: const u8[:]) -> i64, bool {
    var w: u8[>..] = [];
    resp_start(w, 3);
    resp_arg(w, "LPUSH");
    resp_arg(w, key);
    resp_arg(w, val);
    var out: u8[>..] = [];
    let rep = raw_cmd(r, w[..], out);
    if rep.kind == RESP_INT { return rep.int_val, true; }
    return 0, false;
}

fn rpush(r: Redis&, key: const u8[:], val: const u8[:]) -> i64, bool {
    var w: u8[>..] = [];
    resp_start(w, 3);
    resp_arg(w, "RPUSH");
    resp_arg(w, key);
    resp_arg(w, val);
    var out: u8[>..] = [];
    let rep = raw_cmd(r, w[..], out);
    if rep.kind == RESP_INT { return rep.int_val, true; }
    return 0, false;
}

fn lpop(r: Redis&, key: const u8[:], out: u8[>..]&) -> const u8[:], bool {
    var w: u8[>..] = [];
    resp_start(w, 2);
    resp_arg(w, "LPOP");
    resp_arg(w, key);
    let rep = raw_cmd(r, w[..], out);
    if rep.kind == RESP_BULK { return out[rep.off .. rep.off + rep.len], true; }
    return "", false;
}

// --- Pub/Sub (cross-worker / cross-node messaging) ---

fn publish(r: Redis&, channel: const u8[:], msg: const u8[:]) -> i64, bool {
    var w: u8[>..] = [];
    resp_start(w, 3);
    resp_arg(w, "PUBLISH");
    resp_arg(w, channel);
    resp_arg(w, msg);
    var out: u8[>..] = [];
    let rep = raw_cmd(r, w[..], out);
    if rep.kind == RESP_INT { return rep.int_val, true; }
    return 0, false;
}

// Subscribe and wait for the `["subscribe", channel, count]` ack frame.
fn subscribe(r: Redis&, channel: const u8[:]) -> bool {
    var w: u8[>..] = [];
    resp_start(w, 2);
    resp_arg(w, "SUBSCRIBE");
    resp_arg(w, channel);
    var scratch: u8[>..] = [];
    let rep = raw_cmd(r, w[..], scratch);
    if rep.kind != RESP_ARRAY || rep.int_val != 3 { return false; }
    let k = resp_read_one(r, scratch, r.timeout_ms);
    let ch = resp_read_one(r, scratch, r.timeout_ms);
    let cnt = resp_read_one(r, scratch, r.timeout_ms);
    if k.kind != RESP_BULK || ch.kind != RESP_BULK || cnt.kind != RESP_INT { return false; }
    return scratch[k.off .. k.off + k.len] == "subscribe";
}

fn unsubscribe(r: Redis&, channel: const u8[:]) -> bool {
    var w: u8[>..] = [];
    resp_start(w, 2);
    resp_arg(w, "UNSUBSCRIBE");
    resp_arg(w, channel);
    var scratch: u8[>..] = [];
    let rep = raw_cmd(r, w[..], scratch);
    if rep.kind != RESP_ARRAY || rep.int_val != 3 { return false; }
    let k = resp_read_one(r, scratch, r.timeout_ms);
    let ch = resp_read_one(r, scratch, r.timeout_ms);
    let cnt = resp_read_one(r, scratch, r.timeout_ms);
    if k.kind != RESP_BULK || ch.kind != RESP_BULK || cnt.kind != RESP_INT { return false; }
    return scratch[k.off .. k.off + k.len] == "unsubscribe";
}

// Wait up to `timeout_ms` for a published `["message", channel, payload]` frame.
// Appends channel to `ch_out` and payload to `msg_out`.
// Returns `(channel, payload, status)`: `1` = message, `0` = timeout, `-1` = error/EOF.
fn next_message(r: Redis&, ch_out: u8[>..]&, msg_out: u8[>..]&, timeout_ms: i32 = 1000) -> const u8[:], const u8[:], i64 {
    var kbuf: u8[>..] = [];
    let arr = resp_read_one(r, kbuf, timeout_ms);
    if arr.kind == RESP_TIMEOUT { return "", "", 0; }
    if arr.kind != RESP_ARRAY || arr.int_val < 3 { return "", "", -1; }
    let kind_r = resp_read_one(r, kbuf, r.timeout_ms);
    if kind_r.kind != RESP_BULK { return "", "", -1; }
    let ch_r = resp_read_one(r, ch_out, r.timeout_ms);
    if ch_r.kind != RESP_BULK { return "", "", -1; }
    let msg_r = resp_read_one(r, msg_out, r.timeout_ms);
    if msg_r.kind != RESP_BULK { return "", "", -1; }
    var extra: i64 = 3;
    while extra < arr.int_val {
        if !resp_skip(r, r.timeout_ms) { return "", "", -1; }
        extra++;
    }
    if kbuf[kind_r.off .. kind_r.off + kind_r.len] != "message" {
        return "", "", 0;
    }
    return ch_out[ch_r.off .. ch_r.off + ch_r.len], msg_out[msg_r.off .. msg_r.off + msg_r.len], 1;
}

// --- Redis Streams (`XADD` / `XLEN` / `XGROUP CREATE` / `XREADGROUP` / `XACK`) ---

// Append an entry (`field`, `val`) to `stream`, optionally capped with `MAXLEN ~ maxlen`.
// Appends the generated entry ID to `id_out` and returns `(id_slice, ok)`.
fn xadd(r: Redis&, stream: const u8[:], field: const u8[:], val: const u8[:],
        id_out: u8[>..]&, maxlen: i64 = 0) -> const u8[:], bool {
    var w: u8[>..] = [];
    if maxlen > 0 {
        resp_start(w, 8);
        resp_arg(w, "XADD");
        resp_arg(w, stream);
        resp_arg(w, "MAXLEN");
        resp_arg(w, "~");
        resp_arg_int(w, maxlen);
        resp_arg(w, "*");
        resp_arg(w, field);
        resp_arg(w, val);
    } else {
        resp_start(w, 5);
        resp_arg(w, "XADD");
        resp_arg(w, stream);
        resp_arg(w, "*");
        resp_arg(w, field);
        resp_arg(w, val);
    }
    let rep = raw_cmd(r, w[..], id_out);
    if rep.kind == RESP_BULK || rep.kind == RESP_SIMPLE {
        return id_out[rep.off .. rep.off + rep.len], true;
    }
    return "", false;
}

fn xlen(r: Redis&, stream: const u8[:]) -> i64, bool {
    var w: u8[>..] = [];
    resp_start(w, 2);
    resp_arg(w, "XLEN");
    resp_arg(w, stream);
    var out: u8[>..] = [];
    let rep = raw_cmd(r, w[..], out);
    if rep.kind == RESP_INT { return rep.int_val, true; }
    return 0, false;
}

// Create a consumer group on `stream`. Treats `BUSYGROUP` (already exists) as success.
fn xgroup_create(r: Redis&, stream: const u8[:], group: const u8[:],
                 start_id: const u8[:] = "$", mkstream: bool = true) -> bool {
    var w: u8[>..] = [];
    if mkstream {
        resp_start(w, 6);
        resp_arg(w, "XGROUP");
        resp_arg(w, "CREATE");
        resp_arg(w, stream);
        resp_arg(w, group);
        resp_arg(w, start_id);
        resp_arg(w, "MKSTREAM");
    } else {
        resp_start(w, 5);
        resp_arg(w, "XGROUP");
        resp_arg(w, "CREATE");
        resp_arg(w, stream);
        resp_arg(w, group);
        resp_arg(w, start_id);
    }
    var out: u8[>..] = [];
    let rep = raw_cmd(r, w[..], out);
    if rep.kind == RESP_SIMPLE && out[rep.off .. rep.off + rep.len] == "OK" {
        return true;
    }
    if rep.kind == RESP_ERROR {
        let msg = out[rep.off .. rep.off + rep.len];
        if msg.len >= 9 && msg[..9] == "BUSYGROUP" { return true; }
    }
    return false;
}

fn rd_skip_n(r: Redis&, count: i64, timeout_ms: i32) -> bool {
    var i: i64 = 0;
    while i < count {
        if !resp_skip(r, timeout_ms) { return false; }
        i++;
    }
    return true;
}

// Read one entry from `stream` via consumer group `group` / `consumer`.
// Returns `(id, field, val, status)` where `1` = received, `0` = empty/timeout, `-1` = error.
fn xreadgroup(r: Redis&, group: const u8[:], consumer: const u8[:], stream: const u8[:],
              id_out: u8[>..]&, field_out: u8[>..]&, val_out: u8[>..]&,
              block_ms: i64 = 0, read_id: const u8[:] = ">") -> const u8[:], const u8[:], const u8[:], i64 {
    var w: u8[>..] = [];
    if block_ms > 0 {
        resp_start(w, 11);
        resp_arg(w, "XREADGROUP");
        resp_arg(w, "GROUP");
        resp_arg(w, group);
        resp_arg(w, consumer);
        resp_arg(w, "COUNT");
        resp_arg(w, "1");
        resp_arg(w, "BLOCK");
        resp_arg_int(w, block_ms);
        resp_arg(w, "STREAMS");
        resp_arg(w, stream);
        resp_arg(w, read_id);
    } else {
        resp_start(w, 9);
        resp_arg(w, "XREADGROUP");
        resp_arg(w, "GROUP");
        resp_arg(w, group);
        resp_arg(w, consumer);
        resp_arg(w, "COUNT");
        resp_arg(w, "1");
        resp_arg(w, "STREAMS");
        resp_arg(w, stream);
        resp_arg(w, read_id);
    }
    if !redis_ensure_connected(r) { return "", "", "", -1; }
    var read_to: i32 = r.timeout_ms;
    if block_ms > 0 && read_to > 0 {
        let want_to = block_ms + 1000;
        if want_to > (read_to as! i64) {
            read_to = if want_to > 2147483647 { 2147483647 } else { want_to as! i32 };
        }
    }
    var scratch: u8[>..] = [];
    let streams_arr = raw_cmd_direct_to(r, w[..], scratch, read_to);
    if streams_arr.kind == RESP_NIL { return "", "", "", 0; }
    if streams_arr.kind == RESP_TIMEOUT { return "", "", "", 0; }
    if streams_arr.kind != RESP_ARRAY { return "", "", "", -1; }
    if streams_arr.int_val == 0 { return "", "", "", 0; }

    // First stream tuple: [stream_name, entries_array]
    let s_arr = resp_read_one(r, scratch, r.timeout_ms);
    if s_arr.kind != RESP_ARRAY || s_arr.int_val < 2 { return "", "", "", -1; }
    if !resp_skip(r, r.timeout_ms) { return "", "", "", -1; } // stream name
    let entries_arr = resp_read_one(r, scratch, r.timeout_ms);
    if entries_arr.kind == RESP_NIL || (entries_arr.kind == RESP_ARRAY && entries_arr.int_val == 0) {
        if !rd_skip_n(r, s_arr.int_val - 2, r.timeout_ms) { return "", "", "", -1; }
        if !rd_skip_n(r, streams_arr.int_val - 1, r.timeout_ms) { return "", "", "", -1; }
        return "", "", "", 0;
    }
    if entries_arr.kind != RESP_ARRAY { return "", "", "", -1; }

    // First entry tuple: [entry_id, [field, val, ...]]
    let e_arr = resp_read_one(r, scratch, r.timeout_ms);
    if e_arr.kind != RESP_ARRAY || e_arr.int_val < 2 { return "", "", "", -1; }
    let id_r = resp_read_one(r, id_out, r.timeout_ms);
    if id_r.kind != RESP_BULK { return "", "", "", -1; }
    let f_arr = resp_read_one(r, scratch, r.timeout_ms);
    if f_arr.kind == RESP_NIL || (f_arr.kind == RESP_ARRAY && f_arr.int_val < 2) {
        let f_rem = if f_arr.kind == RESP_ARRAY { f_arr.int_val } else { 0 };
        if !rd_skip_n(r, f_rem, r.timeout_ms) { return "", "", "", -1; }
        if !rd_skip_n(r, e_arr.int_val - 2, r.timeout_ms) { return "", "", "", -1; }
        if !rd_skip_n(r, entries_arr.int_val - 1, r.timeout_ms) { return "", "", "", -1; }
        if !rd_skip_n(r, s_arr.int_val - 2, r.timeout_ms) { return "", "", "", -1; }
        if !rd_skip_n(r, streams_arr.int_val - 1, r.timeout_ms) { return "", "", "", -1; }
        return "", "", "", 0;
    }
    if f_arr.kind != RESP_ARRAY { return "", "", "", -1; }
    let fld_r = resp_read_one(r, field_out, r.timeout_ms);
    if fld_r.kind != RESP_BULK { return "", "", "", -1; }
    let val_r = resp_read_one(r, val_out, r.timeout_ms);
    if val_r.kind != RESP_BULK { return "", "", "", -1; }

    // Drain any trailing fields/entries/streams to keep the RESP2 stream aligned.
    if !rd_skip_n(r, f_arr.int_val - 2, r.timeout_ms) { return "", "", "", -1; }
    if !rd_skip_n(r, e_arr.int_val - 2, r.timeout_ms) { return "", "", "", -1; }
    if !rd_skip_n(r, entries_arr.int_val - 1, r.timeout_ms) { return "", "", "", -1; }
    if !rd_skip_n(r, s_arr.int_val - 2, r.timeout_ms) { return "", "", "", -1; }
    if !rd_skip_n(r, streams_arr.int_val - 1, r.timeout_ms) { return "", "", "", -1; }

    return id_out[id_r.off .. id_r.off + id_r.len],
           field_out[fld_r.off .. fld_r.off + fld_r.len],
           val_out[val_r.off .. val_r.off + val_r.len],
           1;
}

fn xack(r: Redis&, stream: const u8[:], group: const u8[:], entry_id: const u8[:]) -> i64, bool {
    var w: u8[>..] = [];
    resp_start(w, 4);
    resp_arg(w, "XACK");
    resp_arg(w, stream);
    resp_arg(w, group);
    resp_arg(w, entry_id);
    var out: u8[>..] = [];
    let rep = raw_cmd(r, w[..], out);
    if rep.kind == RESP_INT { return rep.int_val, true; }
    return 0, false;
}

// --- Safe Distributed Locks (SET NX PX + atomic Lua compare-and-delete) ---

// Acquire a distributed lock with unique owner `token` and millisecond TTL (`PX ttl_ms`).
fn lock_acquire(r: Redis&, key: const u8[:], token: const u8[:], ttl_ms: i64) -> bool {
    if ttl_ms <= 0 || key.len == 0 || token.len == 0 { return false; }
    var w: u8[>..] = [];
    resp_start(w, 6);
    resp_arg(w, "SET");
    resp_arg(w, key);
    resp_arg(w, token);
    resp_arg(w, "NX");
    resp_arg(w, "PX");
    resp_arg_int(w, ttl_ms);
    var out: u8[>..] = [];
    let rep = raw_cmd(r, w[..], out);
    return rep.kind == RESP_SIMPLE && out[rep.off .. rep.off + rep.len] == "OK";
}

// Atomically release the lock only if its stored value still equals `token`.
fn lock_release(r: Redis&, key: const u8[:], token: const u8[:]) -> bool {
    if key.len == 0 || token.len == 0 { return false; }
    var w: u8[>..] = [];
    resp_start(w, 5);
    resp_arg(w, "EVAL");
    resp_arg(w, "if redis.call('get',KEYS[1])==ARGV[1] then return redis.call('del',KEYS[1]) else return 0 end");
    resp_arg(w, "1");
    resp_arg(w, key);
    resp_arg(w, token);
    var out: u8[>..] = [];
    let rep = raw_cmd(r, w[..], out);
    return rep.kind == RESP_INT && rep.int_val == 1;
}

// Distributed fixed-window rate limit (atomic INCR + PEXPIRE via Lua, so every
// worker shares one counter). Returns the remaining quota (>= 0), or a negative
// retry-after in milliseconds when the limit is exceeded.
fn rate_allow_redis(r: Redis&, key: const u8[:], max_reqs: i64, window_ms: i64) -> i64 {
    if key.len == 0 || max_reqs < 1 || window_ms < 1 { return -1; }
    var w: u8[>..] = [];
    resp_start(w, 6);
    resp_arg(w, "EVAL");
    resp_arg(w, "local n=redis.call('INCR',KEYS[1]) if n==1 then redis.call('PEXPIRE',KEYS[1],ARGV[2]) end local t=redis.call('PTTL',KEYS[1]) if n>tonumber(ARGV[1]) then return -t end return tonumber(ARGV[1])-n");
    resp_arg(w, "1");
    resp_arg(w, key);
    resp_arg_int(w, max_reqs);
    resp_arg_int(w, window_ms);
    var out: u8[>..] = [];
    let rep = raw_cmd(r, w[..], out);
    if rep.kind == RESP_INT { return rep.int_val; }
    return -1;
}

// --- Per-worker Redis connection pool (4 slots, lazy dial + auto-reconnect) ---
//
// A worker serves one request at a time: the pool provides connection reuse
// and recovery, not extra concurrency (scale with HONK_WORKERS).

const REDIS_POOL_SLOTS: i64 = 4;

struct RedisPool {
    conns: Redis[4],
    used: bool[4],
    port: i32,
    timeout_ms: i32,
    selected_db: i64,
    host_buf: u8[256], host_len: i64,
    ca_buf: u8[256], ca_len: i64,
    user_buf: u8[64], user_len: i64,
    pw_buf: u8[128], pw_len: i64,
}

fn redis_pool_new(host: const u8[:], port: i32 = 6379, timeout_ms: i32 = 3000,
                  ca_file: const u8[:] = "", password: const u8[:] = "",
                  user: const u8[:] = "", db: i64 = -1) -> RedisPool, bool {
    var p = RedisPool {
        conns: [rd_empty(timeout_ms, port, false, false); 4],
        used: [false; 4],
        port: port,
        timeout_ms: timeout_ms,
        selected_db: db,
        host_buf: [0; 256], host_len: 0,
        ca_buf: [0; 256], ca_len: 0,
        user_buf: [0; 64], user_len: 0,
        pw_buf: [0; 128], pw_len: 0,
    };
    if host.len == 0 || host.len >= 256 || ca_file.len >= 256
    || password.len >= 128 || user.len >= 64 {
        return p, false;
    }
    p.host_len = rd_copy_cfg(p.host_buf[..], host);
    p.ca_len = rd_copy_cfg(p.ca_buf[..], ca_file);
    p.user_len = rd_copy_cfg(p.user_buf[..], user);
    p.pw_len = rd_copy_cfg(p.pw_buf[..], password);
    return p, true;
}

fn redis_pool_dial(p: RedisPool&, i: i64) -> bool {
    var conn, ok = redis_connect(p.host_buf[..p.host_len], p.port, p.timeout_ms, p.ca_buf[..p.ca_len]);
    if !ok { return false; }
    if p.pw_len > 0 {
        let aok = if p.user_len > 0 {
            auth_user(conn, p.user_buf[..p.user_len], p.pw_buf[..p.pw_len])
        } else {
            auth(conn, p.pw_buf[..p.pw_len])
        };
        if !aok {
            redis_close(conn);
            return false;
        }
    }
    if p.selected_db >= 0 && !select_db(conn, p.selected_db) {
        redis_close(conn);
        return false;
    }
    p.conns[i] = conn;
    return true;
}

// Claim a free slot (dialing/reconnecting as needed). Returns the slot index or -1.
fn redis_pool_checkout(p: RedisPool&) -> i64 {
    for i in REDIS_POOL_SLOTS {
        if p.used[i] { continue; }
        if p.conns[i].fd < 0 {
            if !redis_pool_dial(p, i) { return -1; }
        } else if !redis_ensure_connected(p.conns[i]) {
            redis_close(p.conns[i]);
            if !redis_pool_dial(p, i) { return -1; }
        }
        p.used[i] = true;
        return i;
    }
    return -1;
}

fn redis_pool_release(p: RedisPool&, i: i64) {
    if i >= 0 && i < REDIS_POOL_SLOTS { p.used[i] = false; }
}

fn redis_pool_close(p: RedisPool&) {
    for i in REDIS_POOL_SLOTS {
        if p.conns[i].fd >= 0 || p.conns[i].tls != 0 { redis_close(p.conns[i]); }
        p.used[i] = false;
    }
}

// Run a raw RESP command on a pinned slot (MULTI/EXEC/WATCH flows).
fn redis_pool_cmd(p: RedisPool&, i: i64, wire: const u8[:], out: u8[>..]&) -> RespReply {
    if i < 0 || i >= REDIS_POOL_SLOTS || !p.used[i] {
        return RespReply { kind: RESP_ERR_IO, int_val: 0, off: 0, len: 0 };
    }
    return raw_cmd(p.conns[i], wire, out);
}

fn redis_pool_get(p: RedisPool&, key: const u8[:], out: u8[>..]&) -> const u8[:], bool {
    let i = redis_pool_checkout(p);
    if i < 0 { return "", false; }
    let v, ok = get(p.conns[i], key, out);
    redis_pool_release(p, i);
    return v, ok;
}

fn redis_pool_set(p: RedisPool&, key: const u8[:], val: const u8[:], ex_sec: i64 = 0) -> bool {
    let i = redis_pool_checkout(p);
    if i < 0 { return false; }
    let ok = set(p.conns[i], key, val, ex_sec);
    redis_pool_release(p, i);
    return ok;
}

fn redis_pool_del(p: RedisPool&, key: const u8[:]) -> i64, bool {
    let i = redis_pool_checkout(p);
    if i < 0 { return 0, false; }
    let n, ok = del(p.conns[i], key);
    redis_pool_release(p, i);
    return n, ok;
}

fn redis_pool_incr(p: RedisPool&, key: const u8[:]) -> i64, bool {
    let i = redis_pool_checkout(p);
    if i < 0 { return 0, false; }
    let v, ok = incr(p.conns[i], key);
    redis_pool_release(p, i);
    return v, ok;
}

fn redis_pool_publish(p: RedisPool&, channel: const u8[:], msg: const u8[:]) -> i64, bool {
    let i = redis_pool_checkout(p);
    if i < 0 { return 0, false; }
    let v, ok = publish(p.conns[i], channel, msg);
    redis_pool_release(p, i);
    return v, ok;
}

// Distributed fixed-window limiter over the pool.
fn redis_pool_rate_allow(p: RedisPool&, key: const u8[:], max_reqs: i64, window_ms: i64) -> i64 {
    let i = redis_pool_checkout(p);
    if i < 0 { return -1; }
    let v = rate_allow_redis(p.conns[i], key, max_reqs, window_ms);
    redis_pool_release(p, i);
    return v;
}

// --- Shared sessions & token revocation (Redis-backed, visible to every worker) ---
//
// With a pool, pin a slot and reuse the same helpers:
//   let i = redis_pool_checkout(pool);
//   session_save(pool.conns[i], key, data, 3600);
//   redis_pool_release(pool, i);

// Store session data under `key` with a TTL in seconds.
fn session_save(r: Redis&, key: const u8[:], data: const u8[:], ttl_sec: i64) -> bool {
    return set(r, key, data, ttl_sec);
}

// Load a session into `out` (false when missing or expired).
fn session_load(r: Redis&, key: const u8[:], out: u8[>..]&) -> bool {
    let v, ok = get(r, key, out);
    return ok && v.len > 0;
}

// Refresh a session's TTL on access (sliding expiry).
fn session_touch(r: Redis&, key: const u8[:], ttl_sec: i64) -> bool {
    return expire(r, key, ttl_sec);
}

// Delete a session (logout) or any revocation marker.
fn session_revoke(r: Redis&, key: const u8[:]) -> bool {
    let n, ok = del(r, key);
    return ok && n > 0;
}

fn session_exists(r: Redis&, key: const u8[:]) -> bool {
    return exists(r, key);
}

// Revoke a JWT by `jti` until its natural expiry (keep `ttl_sec` >= token exp).
fn jwt_revoke(r: Redis&, jti: const u8[:], ttl_sec: i64) -> bool {
    var key: u8[>..] = [];
    key.append("jwt:revoked:");
    key.append(jti);
    return set(r, key[..], "1", ttl_sec);
}

fn jwt_revoked(r: Redis&, jti: const u8[:]) -> bool {
    var key: u8[>..] = [];
    key.append("jwt:revoked:");
    key.append(jti);
    return exists(r, key[..]);
}
