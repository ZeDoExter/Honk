// honk_pg.goose -- opt-in zero-external-dep PostgreSQL client (Wire v3.0 + SCRAM-SHA-256).
//
// Declared beside honk_pg.build so apps need no .build file of their own:
//   import honk from "../..";
//   import honk_pg from "../../postgres";
//
// Zero libpq dependency (uses POSIX libc sockets in honk_sock_shim.c + pure-Goose
// SCRAM-SHA-256 via honk_auth/honk_pw); apps that do not import honk_pg compile
// 0 bytes of this module.
//
// Multi-worker rule (same as sqlite/ and redis/): open one `Pg` connection per
// worker AFTER `honk::workers()` / `honk::workers_env()`.

namespace honk_pg;

import std;
import os;
import json;
import honk from "..";
import honk.src.honk_auth.honk_auth;
import honk.src.honk_pw.honk_pw;

extern fn hsock_connect_tcp(host: const u8[:], port: i32, timeout_ms: i32) -> i32;
extern fn hsock_connect_unix(path: const u8[:], timeout_ms: i32) -> i32;
extern fn hsock_send_all(fd: i32, data: const u8[:], timeout_ms: i32) -> i64;
extern fn hsock_recv_some(fd: i32, out: u8[>..]&, max_bytes: i64, timeout_ms: i32) -> i64;
extern fn hsock_close(fd: i32) -> i32;
extern fn hsock_is_alive(fd: i32) -> i32;
extern fn hsock_tls_upgrade(fd: i32, host: const u8[:], ca_file: const u8[:], verify_mode: i32, timeout_ms: i32) -> i64;
extern fn hsock_tls_err() -> i32;
extern fn hsock_tls_send_all(handle: i64, data: const u8[:], timeout_ms: i32) -> i64;
extern fn hsock_tls_recv_some(handle: i64, out: u8[>..]&, max_bytes: i64, timeout_ms: i32) -> i64;
extern fn hsock_tls_close(handle: i64) -> i32;

const PG_MAX_MSG: i64 = 16777216; // 16 MiB cap on a single backend message
const PG_MAX_COLS: i64 = 128;

// Common PostgreSQL type OIDs for typed JSON serialization.
const OID_BOOL: i32 = 16;
const OID_INT8: i32 = 20;
const OID_INT2: i32 = 21;
const OID_INT4: i32 = 23;
const OID_JSON: i32 = 114;
const OID_FLOAT4: i32 = 700;
const OID_FLOAT8: i32 = 701;
const OID_JSONB: i32 = 3802;

struct Pg {
    fd: i32,
    tls: i64,
    timeout_ms: i32,
    port: i32,
    ssl_mode: i32, // 0=disable, 1=require, 2=verify-full
    rx: u8[4096],
    rx_pos: i64,
    rx_len: i64,
    err_buf: u8[256],
    err_len: i64,
    host_buf: u8[256],
    host_len: i64,
    user_buf: u8[128],
    user_len: i64,
    pw_buf: u8[128],
    pw_len: i64,
    db_buf: u8[128],
    db_len: i64,
    ca_buf: u8[256],
    ca_len: i64,
}

fn pg_copy_cfg(dst: u8[:], src: const u8[:]) -> i64 {
    let n = if src.len > dst.len { dst.len } else { src.len };
    for i in n { dst[i] = src[i]; }
    return n;
}

fn pg_set_err(pg: Pg&, msg: const u8[:]) {
    let n = if msg.len > 256 { 256 } else { msg.len };
    for i in n { pg.err_buf[i] = msg[i]; }
    pg.err_len = n;
}

fn pg_last_error(pg: Pg&) -> const u8[:] {
    return pg.err_buf[..pg.err_len];
}

// --- big-endian framing helpers ---

inline fn push_be16(out: u8[>..]&, v: u32) {
    out.push(((v >> 8) & 0xff) as! u8);
    out.push((v & 0xff) as! u8);
}

inline fn push_be32(out: u8[>..]&, v: u32) {
    out.push(((v >> 24) & 0xff) as! u8);
    out.push(((v >> 16) & 0xff) as! u8);
    out.push(((v >> 8) & 0xff) as! u8);
    out.push((v & 0xff) as! u8);
}

inline fn patch_be32(buf: u8[:], off: i64, v: u32) {
    buf[off]     = ((v >> 24) & 0xff) as! u8;
    buf[off + 1] = ((v >> 16) & 0xff) as! u8;
    buf[off + 2] = ((v >> 8) & 0xff) as! u8;
    buf[off + 3] = (v & 0xff) as! u8;
}

inline fn read_be16(b: const u8[:], off: i64) -> i32 {
    let v: u32 = ((b[off] as! u32) << 8) | b[off + 1];
    return v as! i32;
}

inline fn read_be32(b: const u8[:], off: i64) -> i32 {
    let v: u32 = ((b[off] as! u32) << 24)
               | ((b[off + 1] as! u32) << 16)
               | ((b[off + 2] as! u32) << 8)
               | b[off + 3];
    return v as! i32;
}

// --- buffered socket reader ---

fn pg_rx_fill(pg: Pg&) -> bool {
    if pg.fd < 0 { return false; }
    pg.rx_pos = 0;
    pg.rx_len = 0;
    var tmp: u8[>..] = [];
    let n = if pg.tls != 0 {
        hsock_tls_recv_some(pg.tls, tmp, 4096, pg.timeout_ms)
    } else {
        hsock_recv_some(pg.fd, tmp, 4096, pg.timeout_ms)
    };
    if n <= 0 { return false; }
    for i in n { pg.rx[i] = tmp[i]; }
    pg.rx_len = n;
    return true;
}

fn pg_read_exact(pg: Pg&, n: i64, out: u8[>..]&) -> bool {
    var rem = n;
    while rem > 0 {
        let avail = pg.rx_len - pg.rx_pos;
        if avail <= 0 {
            if !pg_rx_fill(pg) { return false; }
            continue;
        }
        let take = if rem < avail { rem } else { avail };
        out.append(pg.rx[pg.rx_pos .. pg.rx_pos + take]);
        pg.rx_pos = pg.rx_pos + take;
        rem = rem - take;
    }
    return true;
}

// Read one backend message: 1-byte type tag + 4-byte BE length (incl. itself) + body.
// Appends body to `out`; returns `(tag, body_off, body_len, ok)`.
fn pg_read_msg(pg: Pg&, out: u8[>..]&) -> u8, i64, i64, bool {
    var hdr: u8[>..] = [];
    if !pg_read_exact(pg, 5, hdr) { return 0, 0, 0, false; }
    let tag = hdr[0];
    let total = read_be32(hdr[..], 1) as! i64;
    if total < 4 || total > PG_MAX_MSG { return 0, 0, 0, false; }
    let body_len = total - 4;
    let off = out.len;
    if body_len > 0 && !pg_read_exact(pg, body_len, out) { return 0, 0, 0, false; }
    return tag, off, body_len, true;
}

fn pg_send_raw(pg: Pg&, data: const u8[:]) -> bool {
    let n = if pg.tls != 0 {
        hsock_tls_send_all(pg.tls, data, pg.timeout_ms)
    } else {
        hsock_send_all(pg.fd, data, pg.timeout_ms)
    };
    return n == data.len;
}

fn pg_send_msg(pg: Pg&, tag: u8, body: const u8[:]) -> bool {
    var frame: u8[>..] = [];
    if tag != 0 { frame.push(tag); }
    push_be32(frame, (body.len + 4) as! u32);
    frame.append(body);
    return pg_send_raw(pg, frame[..]);
}

fn pg_extract_err(pg: Pg&, body: const u8[:]) {
    var i: i64 = 0;
    while i < body.len && body[i] != 0 {
        let code = body[i];
        i++;
        let start = i;
        while i < body.len && body[i] != 0 { i++; }
        if code == 'M' {
            pg_set_err(pg, body[start..i]);
            return;
        }
        if i < body.len { i++; }
    }
    pg_set_err(pg, "postgres error");
}

// --- RFC 7677 SCRAM-SHA-256 authentication ---

fn scram_find_attr(msg: const u8[:], key: u8) -> const u8[:], bool {
    var i: i64 = 0;
    while i < msg.len {
        let start = i;
        while i < msg.len && msg[i] != ',' { i++; }
        let seg = msg[start..i];
        if seg.len >= 2 && seg[0] == key && seg[1] == '=' {
            return seg[2..], true;
        }
        if i < msg.len { i++; }
    }
    return "", false;
}

// Standard Base64 with '=' padding (RFC 4648 — required by SCRAM-SHA-256).
fn pg_b64_encode_pad(src: const u8[:], out: u8[>..]&) -> const u8[:] {
    let start = out.len;
    honk::pw_b64_encode(src, out);
    let rem = src.len % 3;
    if rem == 1 { out.append("=="); }
    else if rem == 2 { out.push('='); }
    return out[start..];
}

fn pg_b64_decode_pad(src: const u8[:], out: u8[>..]&) -> const u8[:], bool {
    var hi = src.len;
    var npad: i64 = 0;
    while hi > 0 && src[hi - 1] == '=' && npad < 2 {
        hi--;
        npad++;
    }
    return honk::pw_b64_decode(src[..hi], out);
}

fn pg_scram_sha256(pg: Pg&, password: const u8[:]) -> bool {
    // Generate 18 random bytes -> 24-char Base64 client nonce.
    var raw_nonce: u8[18] = [0; 18];
    if !random_bytes(raw_nonce[..]) { pg_set_err(pg, "random_bytes failed"); return false; }
    var cnonce_buf: u8[>..] = [];
    let cnonce = pg_b64_encode_pad(raw_nonce[..], cnonce_buf);

    // client-first-message-bare: `n=,r=<cnonce>`
    var cf_bare: u8[>..] = [];
    cf_bare.append("n=,r=");
    cf_bare.append(cnonce);
    var cf_msg: u8[>..] = [];
    cf_msg.append("n,,");
    cf_msg.append(cf_bare[..]);

    // SASLInitialResponse ('p'): "SCRAM-SHA-256\0" + BE32(len) + client-first-message
    var init_body: u8[>..] = [];
    init_body.append("SCRAM-SHA-256");
    init_body.push(0);
    push_be32(init_body, cf_msg.len as! u32);
    init_body.append(cf_msg[..]);
    if !pg_send_msg(pg, 'p', init_body[..]) { pg_set_err(pg, "scram send init failed"); return false; }

    // Expect AuthenticationSASLContinue (tag 'R', auth_code == 11).
    var sbuf: u8[>..] = [];
    let tag1, off1, len1, ok1 = pg_read_msg(pg, sbuf);
    if !ok1 { pg_set_err(pg, "scram read continue failed"); return false; }
    if tag1 == 'E' { pg_extract_err(pg, sbuf[off1 .. off1 + len1]); return false; }
    if tag1 != 'R' || len1 < 4 || read_be32(sbuf[off1 .. off1 + len1], 0) != 11 {
        pg_set_err(pg, "scram expected SASLContinue");
        return false;
    }
    let sf_msg = sbuf[off1 + 4 .. off1 + len1];

    // Parse r=<full_nonce>, s=<b64_salt>, i=<iters>.
    let snonce, ok_r = scram_find_attr(sf_msg, 'r');
    let salt_b64, ok_s = scram_find_attr(sf_msg, 's');
    let iter_s, ok_i = scram_find_attr(sf_msg, 'i');
    if !ok_r || !ok_s || !ok_i { pg_set_err(pg, "scram malformed server-first"); return false; }
    if snonce.len <= cnonce.len || snonce[..cnonce.len] != cnonce {
        pg_set_err(pg, "scram nonce mismatch");
        return false;
    }
    let iters, ok_it = parse_int(iter_s);
    if !ok_it || iters < 1 || iters > 5000000 { pg_set_err(pg, "scram bad iteration count"); return false; }

    var salt_raw: u8[>..] = [];
    let salt, ok_sd = pg_b64_decode_pad(salt_b64, salt_raw);
    if !ok_sd || salt.len == 0 { pg_set_err(pg, "scram bad salt"); return false; }

    // RFC 7677 key derivation.
    var salted: u8[>..] = [];
    if !honk::pbkdf2_sha256_raw(password, salt, iters, 32, salted) {
        pg_set_err(pg, "scram pbkdf2 failed");
        return false;
    }
    let client_key = honk::hmac_sha256(salted[..], "Client Key");
    let stored_key = honk::sha256(client_key[..]);
    let server_key = honk::hmac_sha256(salted[..], "Server Key");

    // client-final-message-without-proof: `c=biws,r=<snonce>` ("biws" = base64("n,,")).
    var cf_nop: u8[>..] = [];
    cf_nop.append("c=biws,r=");
    cf_nop.append(snonce);

    // AuthMessage = client-first-bare + "," + server-first + "," + client-final-without-proof.
    var auth_msg: u8[>..] = [];
    auth_msg.append(cf_bare[..]);
    auth_msg.push(',');
    auth_msg.append(sf_msg);
    auth_msg.push(',');
    auth_msg.append(cf_nop[..]);

    let client_sig = honk::hmac_sha256(stored_key[..], auth_msg[..]);
    var proof: u8[32] = [0; 32];
    for i in 32 { proof[i] = client_key[i] ^ client_sig[i]; }
    let expect_srv_sig = honk::hmac_sha256(server_key[..], auth_msg[..]);

    var cf_final: u8[>..] = [];
    cf_final.append(cf_nop[..]);
    cf_final.append(",p=");
    pg_b64_encode_pad(proof[..], cf_final);
    if !pg_send_msg(pg, 'p', cf_final[..]) { pg_set_err(pg, "scram send final failed"); return false; }

    // Expect AuthenticationSASLFinal (tag 'R', auth_code == 12) + verify `v=<ServerSignature>`.
    var fbuf: u8[>..] = [];
    let tag2, off2, len2, ok2 = pg_read_msg(pg, fbuf);
    if !ok2 { pg_set_err(pg, "scram read final failed"); return false; }
    if tag2 == 'E' { pg_extract_err(pg, fbuf[off2 .. off2 + len2]); return false; }
    if tag2 != 'R' || len2 < 4 || read_be32(fbuf[off2 .. off2 + len2], 0) != 12 {
        pg_set_err(pg, "scram expected SASLFinal");
        return false;
    }
    let srv_v_b64, ok_v = scram_find_attr(fbuf[off2 + 4 .. off2 + len2], 'v');
    if !ok_v { pg_set_err(pg, "scram missing server signature"); return false; }
    var srv_v_buf: u8[>..] = [];
    let srv_v, ok_vd = pg_b64_decode_pad(srv_v_b64, srv_v_buf);
    if !ok_vd || !honk::ct_eq(srv_v, expect_srv_sig[..]) {
        pg_set_err(pg, "scram server signature mismatch");
        return false;
    }
    return true;
}

// --- Connection lifecycle ---

// Drop underlying TLS/fd immediately without sending Terminate (used on broken pipe).
fn pg_drop_conn(pg: Pg&) {
    if pg.tls != 0 {
        hsock_tls_close(pg.tls);
        pg.tls = 0;
    }
    if pg.fd >= 0 {
        hsock_close(pg.fd);
        pg.fd = -1;
    }
    pg.rx_pos = 0;
    pg.rx_len = 0;
}

// Open/reopen connection using stored credentials in `pg`.
fn pg_dial_into(pg: Pg&) -> bool {
    pg_drop_conn(pg);
    let host = pg.host_buf[..pg.host_len];
    let user = pg.user_buf[..pg.user_len];
    let password = pg.pw_buf[..pg.pw_len];
    let database = pg.db_buf[..pg.db_len];
    let ca_file = pg.ca_buf[..pg.ca_len];
    let use_tls = pg.ssl_mode != 0;
    let verify_mode: i32 = if pg.ssl_mode == 2 { 1 } else { 0 };

    let is_unix = host.len > 5 && host[..5] == "unix:";
    if is_unix {
        if use_tls {
            pg_set_err(pg, "tls not supported on unix sockets");
            return false;
        }
        pg.fd = hsock_connect_unix(host[5..], pg.timeout_ms);
    } else {
        pg.fd = hsock_connect_tcp(host, pg.port, pg.timeout_ms);
    }
    if pg.fd < 0 { pg_set_err(pg, "connect failed"); return false; }

    if use_tls {
        // PostgreSQL SSLRequest: len=8 (BE32) + code=80877103 (0x04d2162f).
        var sreq: u8[>..] = [];
        push_be32(sreq, 8);
        push_be32(sreq, 80877103);
        if !pg_send_raw(pg, sreq[..]) {
            pg_set_err(pg, "sslrequest send failed");
            pg_drop_conn(pg);
            return false;
        }
        var srep: u8[>..] = [];
        if !pg_read_exact(pg, 1, srep) {
            pg_set_err(pg, "sslrequest read failed");
            pg_drop_conn(pg);
            return false;
        }
        if srep[0] != 'S' {
            pg_set_err(pg, if srep[0] == 'N' { "server does not support tls" } else { "unexpected sslrequest response" });
            pg_drop_conn(pg);
            return false;
        }
        pg.tls = hsock_tls_upgrade(pg.fd, host, ca_file, verify_mode, pg.timeout_ms);
        if pg.tls == 0 {
            let te = hsock_tls_err();
            if te == 1 { pg_set_err(pg, "tls unavailable (libssl.so.3 not found)"); }
            else if te == 2 { pg_set_err(pg, "tls ca load failed"); }
            else if te == 4 { pg_set_err(pg, "tls certificate verification failed"); }
            else { pg_set_err(pg, "tls handshake failed"); }
            pg_drop_conn(pg);
            return false;
        }
    }

    // StartupMessage (no tag byte): len + 0x00030000 + "user\0...\0database\0...\0\0"
    var su: u8[>..] = [];
    push_be32(su, 196608); // protocol 3.0 (3 << 16)
    su.append("user"); su.push(0); su.append(user); su.push(0);
    su.append("database"); su.push(0); su.append(database); su.push(0);
    su.push(0);
    if !pg_send_msg(pg, 0, su[..]) {
        pg_set_err(pg, "startup send failed");
        pg_drop_conn(pg);
        return false;
    }

    // Startup handshake loop until ReadyForQuery ('Z').
    var m: u8[>..] = [];
    while true {
        let tag, off, mlen, ok = pg_read_msg(pg, m);
        if !ok { pg_set_err(pg, "startup read failed"); pg_drop_conn(pg); return false; }
        let body = m[off .. off + mlen];
        if tag == 'E' {
            pg_extract_err(pg, body);
            pg_drop_conn(pg);
            return false;
        } else if tag == 'R' {
            if mlen < 4 { pg_set_err(pg, "short auth msg"); pg_drop_conn(pg); return false; }
            let acode = read_be32(body, 0);
            if acode == 0 {
                // AuthenticationOk
            } else if acode == 3 {
                // AuthenticationCleartextPassword
                var pw_body: u8[>..] = [];
                pw_body.append(password);
                pw_body.push(0);
                if !pg_send_msg(pg, 'p', pw_body[..]) {
                    pg_set_err(pg, "password send failed");
                    pg_drop_conn(pg);
                    return false;
                }
            } else if acode == 10 {
                // AuthenticationSASL: check "SCRAM-SHA-256" is offered.
                var has_scram = false;
                var i: i64 = 4;
                while i < mlen && body[i] != 0 {
                    let s = i;
                    while i < mlen && body[i] != 0 { i++; }
                    if body[s..i] == "SCRAM-SHA-256" { has_scram = true; }
                    if i < mlen { i++; }
                }
                if !has_scram {
                    pg_set_err(pg, "server did not offer SCRAM-SHA-256");
                    pg_drop_conn(pg);
                    return false;
                }
                if !pg_scram_sha256(pg, password) {
                    pg_drop_conn(pg);
                    return false;
                }
            } else {
                pg_set_err(pg, "unsupported postgres auth method");
                pg_drop_conn(pg);
                return false;
            }
        } else if tag == 'Z' {
            return true;
        }
        // Ignore 'S' (ParameterStatus), 'K' (BackendKeyData), 'N' (NoticeResponse).
    }
    return false;
}

// Connect to PostgreSQL over TCP (`"127.0.0.1"`, 5432) or Unix socket
// (`"unix:/var/run/postgresql/.s.PGSQL.5432"`, 0). Authenticates via Trust,
// CleartextPassword, or SCRAM-SHA-256.
//
// `sslmode`: `"disable"` (default, plain TCP), `"require"` (TLS 1.2/1.3 via
// SSLRequest without CA verify), or `"verify-full"` (TLS 1.2/1.3 + strict CA
// and hostname/IP SAN verification; `ca_file == ""` uses OS default CA store).
fn pg_connect(host: const u8[:], port: i32, user: const u8[:], password: const u8[:],
              database: const u8[:], timeout_ms: i32 = 5000,
              sslmode: const u8[:] = "disable", ca_file: const u8[:] = "") -> Pg, bool {
    var pg = Pg {
        fd: -1, tls: 0, timeout_ms: timeout_ms, port: port, ssl_mode: 0,
        rx: [0; 4096], rx_pos: 0, rx_len: 0,
        err_buf: [0; 256], err_len: 0,
        host_buf: [0; 256], host_len: 0,
        user_buf: [0; 128], user_len: 0,
        pw_buf: [0; 128], pw_len: 0,
        db_buf: [0; 128], db_len: 0,
        ca_buf: [0; 256], ca_len: 0,
    };
    if sslmode == "disable" {
        pg.ssl_mode = 0;
    } else if sslmode == "require" {
        pg.ssl_mode = 1;
    } else if sslmode == "verify-full" {
        pg.ssl_mode = 2;
    } else {
        pg_set_err(pg, "invalid sslmode (use disable, require, or verify-full)");
        return pg, false;
    }
    pg.host_len = pg_copy_cfg(pg.host_buf[..], host);
    pg.user_len = pg_copy_cfg(pg.user_buf[..], user);
    pg.pw_len   = pg_copy_cfg(pg.pw_buf[..], password);
    pg.db_len   = pg_copy_cfg(pg.db_buf[..], database);
    pg.ca_len   = pg_copy_cfg(pg.ca_buf[..], ca_file);

    let ok = pg_dial_into(pg);
    return pg, ok;
}

// Shorthand for cloud PostgreSQL (Supabase, Neon, RDS): `sslmode="verify-full"`.
inline fn pg_connect_tls(host: const u8[:], port: i32, user: const u8[:], password: const u8[:],
                         database: const u8[:], ca_file: const u8[:] = "",
                         timeout_ms: i32 = 5000) -> Pg, bool {
    return pg_connect(host, port, user, password, database, timeout_ms, "verify-full", ca_file);
}

fn pg_hex_nibble(ch: u8) -> i32 {
    if ch >= '0' && ch <= '9' { return ch - '0'; }
    if ch >= 'a' && ch <= 'f' { return ch - 'a' + 10; }
    if ch >= 'A' && ch <= 'F' { return ch - 'A' + 10; }
    return -1;
}

fn pg_pct_decode(s: const u8[:], out: u8[>..]&) -> const u8[:] {
    let start = out.len;
    var i: i64 = 0;
    while i < s.len {
        if s[i] == '%' && i + 2 < s.len {
            let hi = pg_hex_nibble(s[i + 1]);
            let lo = pg_hex_nibble(s[i + 2]);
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

// Connect using a standard PostgreSQL URI (`postgres://` or `postgresql://`):
//   `postgresql://user:pass@host:5432/dbname?sslmode=verify-full`
// Percent-decodes user/password/database, supports IPv6 `[::1]`, honors
// `?sslmode=` (`disable`/`require`/`verify-full`/`verify-ca`/`prefer`) and
// `?sslrootcert=` (unless `ca_file` is explicitly passed).
fn pg_connect_url(url: const u8[:], timeout_ms: i32 = 5000, ca_file: const u8[:] = "") -> Pg, bool {
    var err_pg = Pg {
        fd: -1, tls: 0, timeout_ms: timeout_ms, port: 5432, ssl_mode: 0,
        rx: [0; 4096], rx_pos: 0, rx_len: 0,
        err_buf: [0; 256], err_len: 0,
        host_buf: [0; 256], host_len: 0,
        user_buf: [0; 128], user_len: 0,
        pw_buf: [0; 128], pw_len: 0,
        db_buf: [0; 128], db_len: 0,
        ca_buf: [0; 256], ca_len: 0,
    };
    var pos: i64 = 0;
    if url.len > 13 && url[..13] == "postgresql://" {
        pos = 13;
    } else if url.len > 11 && url[..11] == "postgres://" {
        pos = 11;
    } else {
        pg_set_err(err_pg, "url must start with postgres:// or postgresql://");
        return err_pg, false;
    }

    // Split optional `?query` and `#fragment`.
    var end = url.len;
    var q_start: i64 = -1;
    var k = pos;
    while k < url.len {
        if url[k] == '#' { end = k; break; }
        if url[k] == '?' && q_start < 0 { q_start = k; }
        k++;
    }
    let auth_path_end = if q_start >= 0 { q_start } else { end };

    // Split authority vs `/database`.
    var slash: i64 = auth_path_end;
    k = pos;
    while k < auth_path_end {
        if url[k] == '/' { slash = k; break; }
        k++;
    }
    let authority = url[pos..slash];
    let raw_db = if slash + 1 <= auth_path_end { url[slash + 1 .. auth_path_end] } else { "" };

    // Split optional `user[:pass]@host[:port]` on LAST '@' inside authority.
    var at: i64 = -1;
    k = 0;
    while k < authority.len {
        if authority[k] == '@' { at = k; }
        k++;
    }
    var raw_user = url[..0];
    var raw_pw = url[..0];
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
        } else {
            raw_user = userinfo;
        }
    }

    // Parse host[:port] (supporting bracketed IPv6 `[::1]:5432`).
    var host = url[..0];
    var port: i32 = 5432;
    if hostport.len == 0 {
        pg_set_err(err_pg, "empty host in postgres url");
        return err_pg, false;
    }
    if hostport[0] == '[' {
        var rb: i64 = 1;
        while rb < hostport.len && hostport[rb] != ']' { rb++; }
        if rb >= hostport.len || rb <= 1 {
            pg_set_err(err_pg, "invalid ipv6 host in postgres url");
            return err_pg, false;
        }
        host = hostport[1..rb];
        if rb + 1 < hostport.len {
            if hostport[rb + 1] != ':' { pg_set_err(err_pg, "invalid port in postgres url"); return err_pg, false; }
            let pv, pok = parse_int(hostport[rb + 2 ..]);
            if !pok || pv < 1 || pv > 65535 { pg_set_err(err_pg, "invalid port in postgres url"); return err_pg, false; }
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
                if !pok || pv < 1 || pv > 65535 { pg_set_err(err_pg, "invalid port in postgres url"); return err_pg, false; }
                port = pv as! i32;
            }
        } else {
            host = hostport;
        }
    }
    if host.len == 0 {
        pg_set_err(err_pg, "empty host in postgres url");
        return err_pg, false;
    }

    var dec: u8[>..] = [];
    let u_off = dec.len;
    let user_s = pg_pct_decode(raw_user, dec);
    let u_len = user_s.len;
    let p_off = dec.len;
    let pw_s = pg_pct_decode(raw_pw, dec);
    let p_len = pw_s.len;
    let d_off = dec.len;
    let db_s = pg_pct_decode(raw_db, dec);
    let d_len = db_s.len;

    // Parse query parameters (`sslmode`, `sslrootcert`).
    var sslmode: const u8[:] = "disable";
    var ca_off: i64 = 0;
    var ca_len: i64 = 0;
    if q_start >= 0 && q_start + 1 < end {
        let qs = url[q_start + 1 .. end];
        var qi: i64 = 0;
        while qi < qs.len {
            let ps = qi;
            while qi < qs.len && qs[qi] != '&' { qi++; }
            let pair = qs[ps..qi];
            if qi < qs.len { qi++; }
            var eq: i64 = -1;
            for ch, idx in pair {
                if ch == '=' { eq = idx; break; }
            }
            if eq > 0 {
                let qk = pair[..eq];
                let qv = pair[eq + 1 ..];
                if qk == "sslmode" {
                    if qv == "disable" { sslmode = "disable"; }
                    else if qv == "require" || qv == "prefer" { sslmode = "require"; }
                    else if qv == "verify-full" || qv == "verify-ca" { sslmode = "verify-full"; }
                    else {
                        pg_set_err(err_pg, "invalid sslmode in postgres url");
                        return err_pg, false;
                    }
                } else if qk == "sslrootcert" && ca_file.len == 0 {
                    ca_off = dec.len;
                    let cs = pg_pct_decode(qv, dec);
                    ca_len = cs.len;
                }
            }
        }
    }

    let eff_ca = if ca_file.len > 0 { ca_file } else if ca_len > 0 { dec[ca_off .. ca_off + ca_len] } else { "" };
    let eff_db = if d_len > 0 { dec[d_off .. d_off + d_len] } else { dec[u_off .. u_off + u_len] };
    return pg_connect(host, port, dec[u_off .. u_off + u_len], dec[p_off .. p_off + p_len], eff_db, timeout_ms, sslmode, eff_ca);
}

// Transaction helpers: explicit begin/commit/rollback + scoped `pg_tx() { tx => ... }`.
fn pg_begin(pg: Pg&) -> bool { return pg_exec(pg, "BEGIN"); }
fn pg_commit(pg: Pg&) -> bool { return pg_exec(pg, "COMMIT"); }
fn pg_rollback(pg: Pg&) -> bool { return pg_exec(pg, "ROLLBACK"); }

struct PgTx {
    ok: bool,
}

inline fn rollback(tx: PgTx&) {
    tx.ok = false;
}

inline fn pg_tx_run<F>(tx: PgTx&) {
    F(tx);
}

// Run block `F(tx)` inside `BEGIN` ... `COMMIT`. Calling `tx.rollback()` (or
// setting `tx.ok = false`) automatically issues `ROLLBACK` and returns `false`.
inline fn pg_tx<F>(pg: Pg&) -> bool {
    if !pg_begin(pg) { return false; }
    var tx = PgTx { ok: true };
    pg_tx_run(tx) { t => F(t); };
    if tx.ok {
        return pg_commit(pg);
    }
    let _ = pg_rollback(pg);
    return false;
}

// Force a clean reconnect using the stored connection parameters.
fn pg_reconnect(pg: Pg&) -> bool {
    pg.err_len = 0;
    return pg_dial_into(pg);
}

// Fast-path liveness check (`poll(0)` + `MSG_PEEK`); reconnects once if socket was dropped.
fn pg_ensure_connected(pg: Pg&) -> bool {
    if pg.fd >= 0 && hsock_is_alive(pg.fd) == 1 { return true; }
    return pg_reconnect(pg);
}

// Lightweight round-trip health check (`Sync` -> `ReadyForQuery`), ideal for K8s `/health/ready`.
fn pg_ping(pg: Pg&) -> bool {
    if pg.fd < 0 { return false; }
    var empty: u8[1] = [0; 1];
    if !pg_send_msg(pg, 'S', empty[..0]) {
        pg_drop_conn(pg);
        return false;
    }
    var m: u8[>..] = [];
    while true {
        let tag, off, mlen, ok = pg_read_msg(pg, m);
        if !ok { pg_drop_conn(pg); return false; }
        if tag == 'E' {
            pg_extract_err(pg, m[off .. off + mlen]);
            return false;
        } else if tag == 'Z' {
            return true;
        }
    }
    return false;
}

fn pg_close(pg: Pg&) {
    if pg.fd >= 0 {
        // Best-effort Terminate ('X') message before closing.
        var empty: u8[1] = [0; 1];
        pg_send_msg(pg, 'X', empty[..0]);
    }
    pg_drop_conn(pg);
}

// --- Extended Query Protocol (parameterized $1, $2, ... — zero SQL injection) ---

fn pg_append_extended_req(wire: u8[>..]&, sql: const u8[:],
                          pbuf: const u8[:], poffs: const i64[:], plens: const i64[:],
                          want_describe: bool) {
    let nparams = plens.len;

    // 1. Parse ('P'): stmt="" + sql\0 + int16(0) param OIDs (let server infer types)
    wire.push('P');
    let p_len_off = wire.len;
    push_be32(wire, 0);
    wire.push(0); // unnamed prepared statement
    wire.append(sql);
    wire.push(0);
    push_be16(wire, 0);
    patch_be32(wire[..], p_len_off, (wire.len - p_len_off) as! u32);

    // 2. Bind ('B'): portal="" + stmt="" + 0 format codes + nparams text params + 0 result formats (all text)
    wire.push('B');
    let b_len_off = wire.len;
    push_be32(wire, 0);
    wire.push(0); // unnamed portal
    wire.push(0); // unnamed stmt
    push_be16(wire, 0); // all params text
    push_be16(wire, nparams as! u32);
    for i in nparams {
        let l = plens[i];
        if l < 0 {
            push_be32(wire, 0xffffffff); // SQL NULL
        } else {
            push_be32(wire, l as! u32);
            wire.append(pbuf[poffs[i] .. poffs[i] + l]);
        }
    }
    push_be16(wire, 0); // all result columns text
    patch_be32(wire[..], b_len_off, (wire.len - b_len_off) as! u32);

    // 3. Describe ('D') portal "" (needed to learn column names & OIDs for JSON).
    if want_describe {
        wire.push('D');
        push_be32(wire, 6);
        wire.push('P');
        wire.push(0);
    }

    // 4. Execute ('E'): portal="" + max_rows=0 (unlimited).
    wire.push('E');
    push_be32(wire, 9);
    wire.push(0);
    push_be32(wire, 0);

    // 5. Sync ('S').
    wire.push('S');
    push_be32(wire, 4);
}

fn pg_emit_typed_val(out: u8[>..]&, oid: i32, raw: const u8[:]) {
    if oid == OID_BOOL {
        if raw.len > 0 && (raw[0] == 't' || raw[0] == 'T' || raw[0] == '1') {
            out.append("true");
        } else {
            out.append("false");
        }
    } else if oid == OID_INT2 || oid == OID_INT4 || oid == OID_INT8
           || oid == OID_FLOAT4 || oid == OID_FLOAT8
           || oid == OID_JSON || oid == OID_JSONB {
        out.append(raw);
    } else {
        json::format_string(out, raw);
    }
}

// Parameter collector for parameterized PostgreSQL queries (`$1`, `$2`, ...).
struct PgParams {
    buf: u8[>..]&,
    offs: i64[32],
    lens: i64[32],
    n: i64,
}

inline fn pg_params(buf: u8[>..]&) -> PgParams {
    return PgParams { buf: buf, offs: [0; 32], lens: [0; 32], n: 0 };
}

inline fn add(p: PgParams&, val: const u8[:]) {
    if p.n >= 32 { return; }
    p.offs[p.n] = p.buf.len;
    p.lens[p.n] = val.len;
    p.buf.append(val);
    p.n++;
}

inline fn add(p: PgParams&, val: i64) {
    if p.n >= 32 { return; }
    let start = p.buf.len;
    format(p.buf, val);
    p.offs[p.n] = start;
    p.lens[p.n] = p.buf.len - start;
    p.n++;
}

inline fn add(p: PgParams&, val: bool) {
    p.add(if val { "true" } else { "false" });
}

inline fn add_null(p: PgParams&) {
    if p.n >= 32 { return; }
    p.offs[p.n] = 0;
    p.lens[p.n] = -1;
    p.n++;
}

// Execute a parameterized SQL statement (DDL/DML; discards rows). Returns true on success.
// Reconnects once ONLY before sending if the idle socket was already dropped (never retries mid-flight).
fn pg_exec_params(pg: Pg&, sql: const u8[:], p: PgParams&) -> bool {
    pg.err_len = 0;
    if !pg_ensure_connected(pg) { return false; }
    var wire: u8[>..] = [];
    pg_append_extended_req(wire, sql, p.buf[..], p.offs[..p.n], p.lens[..p.n], false);
    if !pg_send_raw(pg, wire[..]) {
        pg_drop_conn(pg);
        pg_set_err(pg, "send query failed");
        return false;
    }
    var ok_all = true;
    var m: u8[>..] = [];
    while true {
        let tag, off, mlen, ok = pg_read_msg(pg, m);
        if !ok { pg_drop_conn(pg); pg_set_err(pg, "read query reply failed"); return false; }
        if tag == 'E' {
            pg_extract_err(pg, m[off .. off + mlen]);
            ok_all = false;
        } else if tag == 'Z' {
            return ok_all;
        }
    }
    return false;
}

fn pg_exec(pg: Pg&, sql: const u8[:]) -> bool {
    var b: u8[>..] = [];
    var p = pg_params(b);
    return pg_exec_params(pg, sql, p);
}

// Stream parameterized query results directly as JSON into `out` (`[...]` or single
// object `{...}` when `single == true`). Returns `(json_slice, row_count, ok)`.
fn pg_query_json_core(pg: Pg&, sql: const u8[:], p: PgParams&, out: u8[>..]&, single: bool) -> const u8[:], i64, bool {
    pg.err_len = 0;
    if !pg_ensure_connected(pg) { return "", 0, false; }
    var wire: u8[>..] = [];
    pg_append_extended_req(wire, sql, p.buf[..], p.offs[..p.n], p.lens[..p.n], true);
    if !pg_send_raw(pg, wire[..]) {
        pg_drop_conn(pg);
        pg_set_err(pg, "send query failed");
        return "", 0, false;
    }

    var col_names: u8[>..] = [];
    var col_offs: i64[128] = [0; 128];
    var col_lens: i64[128] = [0; 128];
    var col_oids: i32[128] = [0; 128];
    var ncols: i64 = 0;

    let start = out.len;
    if !single { out.push('['); }
    var nrows: i64 = 0;
    var ok_all = true;
    var m: u8[>..] = [];

    while true {
        let tag, off, mlen, ok = pg_read_msg(pg, m);
        if !ok { pg_drop_conn(pg); pg_set_err(pg, "read query reply failed"); return "", 0, false; }
        let body = m[off .. off + mlen];
        if tag == 'E' {
            pg_extract_err(pg, body);
            ok_all = false;
        } else if tag == 'T' && mlen >= 2 {
            // RowDescription: int16 ncols + per-col (name\0, table_oid(4), attr_num(2), type_oid(4), type_size(2), type_mod(4), fmt(2))
            let nc = read_be16(body, 0) as! i64;
            if nc < 0 || nc > PG_MAX_COLS { pg_set_err(pg, "too many columns"); ok_all = false; }
            else {
                ncols = nc;
                var pos: i64 = 2;
                for c in ncols {
                    let ns = pos;
                    while pos < mlen && body[pos] != 0 { pos++; }
                    col_offs[c] = col_names.len;
                    col_lens[c] = pos - ns;
                    col_names.append(body[ns..pos]);
                    if pos < mlen { pos++; }
                    if pos + 18 > mlen { ok_all = false; break; }
                    col_oids[c] = read_be32(body, pos + 6);
                    pos = pos + 18;
                }
            }
        } else if tag == 'D' && mlen >= 2 && ok_all {
            if !single || nrows == 0 {
                if !single && nrows > 0 { out.push(','); }
                out.push('{');
                let fc = read_be16(body, 0) as! i64;
                var pos: i64 = 2;
                let lim = if fc < ncols { fc } else { ncols };
                for c in lim {
                    if c > 0 { out.push(','); }
                    json::format_key(out, col_names[col_offs[c] .. col_offs[c] + col_lens[c]]);
                    if pos + 4 > mlen { ok_all = false; break; }
                    let flen = read_be32(body, pos) as! i64;
                    pos = pos + 4;
                    if flen < 0 {
                        out.append("null");
                    } else {
                        if pos + flen > mlen { ok_all = false; break; }
                        pg_emit_typed_val(out, col_oids[c], body[pos .. pos + flen]);
                        pos = pos + flen;
                    }
                }
                out.push('}');
            }
            nrows++;
        } else if tag == 'Z' {
            if !ok_all { return "", 0, false; }
            if !single { out.push(']'); }
            return out[start..], nrows, true;
        }
    }
    return "", 0, false;
}

fn pg_query_json(pg: Pg&, sql: const u8[:], out: u8[>..]&) -> const u8[:], bool {
    var b: u8[>..] = [];
    var p = pg_params(b);
    let s, _, ok = pg_query_json_core(pg, sql, p, out, false);
    return s, ok;
}

fn pg_query_json_params(pg: Pg&, sql: const u8[:], p: PgParams&, out: u8[>..]&) -> const u8[:], bool {
    let s, _, ok = pg_query_json_core(pg, sql, p, out, false);
    return s, ok;
}

fn pg_query_one_json(pg: Pg&, sql: const u8[:], p: PgParams&, out: u8[>..]&) -> const u8[:], bool {
    let s, n, ok = pg_query_json_core(pg, sql, p, out, true);
    if !ok || n == 0 { return "", false; }
    return s, true;
}

// --- Honk Ctx& response helpers (mirror sqlite/'s app.sql_json) ---

fn pg_json(app: honk::Ctx&, pg: Pg&, sql: const u8[:]) {
    let body, ok = pg_query_json(pg, sql, app.res);
    if !ok { app.json_error(500, pg_last_error(pg)); }
    else { app.json_raw(200, body); }
}

fn pg_json_params(app: honk::Ctx&, pg: Pg&, sql: const u8[:], p: PgParams&) {
    let body, ok = pg_query_json_params(pg, sql, p, app.res);
    if !ok { app.json_error(500, pg_last_error(pg)); }
    else { app.json_raw(200, body); }
}

fn pg_json_one(app: honk::Ctx&, pg: Pg&, sql: const u8[:], p: PgParams&) {
    let body, n, ok = pg_query_json_core(pg, sql, p, app.res, true);
    if !ok { app.json_error(500, pg_last_error(pg)); }
    else if n == 0 { app.json_error(404, "not found"); }
    else { app.json_raw(200, body); }
}

// --- Per-worker PostgreSQL connection pool (4 slots, lazy dial + auto-reconnect) ---
//
// A Honk worker handles one request at a time, so the pool's value is
// connection reuse and fast recovery (a broken slot re-dials on checkout),
// not extra concurrency: scale DB concurrency with HONK_WORKERS or an
// external pooler (PgBouncer).

const PG_POOL_SLOTS: i64 = 4;

fn pg_empty() -> Pg {
    return Pg {
        fd: -1, tls: 0, timeout_ms: 0, port: 0, ssl_mode: 0,
        rx: [0; 4096], rx_pos: 0, rx_len: 0,
        err_buf: [0; 256], err_len: 0,
        host_buf: [0; 256], host_len: 0,
        user_buf: [0; 128], user_len: 0,
        pw_buf: [0; 128], pw_len: 0,
        db_buf: [0; 128], db_len: 0,
        ca_buf: [0; 256], ca_len: 0,
    };
}

struct PgPool {
    conns: Pg[4],
    used: bool[4],
    port: i32,
    timeout_ms: i32,
    ssl_mode: i32, // 0=disable, 1=require, 2=verify-full
    host_buf: u8[256], host_len: i64,
    user_buf: u8[128], user_len: i64,
    pw_buf: u8[128], pw_len: i64,
    db_buf: u8[128], db_len: i64,
    ca_buf: u8[256], ca_len: i64,
}

fn pg_pool_new(host: const u8[:], port: i32, user: const u8[:], password: const u8[:],
               database: const u8[:], timeout_ms: i32 = 5000,
               sslmode: const u8[:] = "disable", ca_file: const u8[:] = "") -> PgPool, bool {
    var p = PgPool {
        conns: [pg_empty(); 4],
        used: [false; 4],
        port: port,
        timeout_ms: timeout_ms,
        ssl_mode: 0,
        host_buf: [0; 256], host_len: 0,
        user_buf: [0; 128], user_len: 0,
        pw_buf: [0; 128], pw_len: 0,
        db_buf: [0; 128], db_len: 0,
        ca_buf: [0; 256], ca_len: 0,
    };
    if sslmode == "disable" {
        p.ssl_mode = 0;
    } else if sslmode == "require" {
        p.ssl_mode = 1;
    } else if sslmode == "verify-full" {
        p.ssl_mode = 2;
    } else {
        return p, false;
    }
    p.host_len = pg_copy_cfg(p.host_buf[..], host);
    p.user_len = pg_copy_cfg(p.user_buf[..], user);
    p.pw_len = pg_copy_cfg(p.pw_buf[..], password);
    p.db_len = pg_copy_cfg(p.db_buf[..], database);
    p.ca_len = pg_copy_cfg(p.ca_buf[..], ca_file);
    return p, true;
}

fn pg_pool_dial(p: PgPool&, i: i64) -> bool {
    let ssl = if p.ssl_mode == 1 {
        "require"
    } else if p.ssl_mode == 2 {
        "verify-full"
    } else {
        "disable"
    };
    let conn, ok = pg_connect(
        p.host_buf[..p.host_len], p.port,
        p.user_buf[..p.user_len], p.pw_buf[..p.pw_len], p.db_buf[..p.db_len],
        p.timeout_ms, ssl, p.ca_buf[..p.ca_len],
    );
    if !ok { return false; }
    p.conns[i] = conn;
    return true;
}

// Claim a free slot (dialing/reconnecting as needed). Returns the slot index or -1.
fn pg_pool_checkout(p: PgPool&) -> i64 {
    for i in PG_POOL_SLOTS {
        if p.used[i] { continue; }
        if p.conns[i].fd < 0 {
            if !pg_pool_dial(p, i) { return -1; }
        } else if !pg_ensure_connected(p.conns[i]) {
            pg_close(p.conns[i]);
            if !pg_pool_dial(p, i) { return -1; }
        }
        p.used[i] = true;
        return i;
    }
    return -1;
}

fn pg_pool_release(p: PgPool&, i: i64) {
    if i >= 0 && i < PG_POOL_SLOTS { p.used[i] = false; }
}

fn pg_pool_close(p: PgPool&) {
    for i in PG_POOL_SLOTS {
        if p.conns[i].fd >= 0 { pg_close(p.conns[i]); }
        p.used[i] = false;
    }
}

fn pg_pool_exec(p: PgPool&, sql: const u8[:]) -> bool {
    let i = pg_pool_checkout(p);
    if i < 0 { return false; }
    let ok = pg_exec(p.conns[i], sql);
    pg_pool_release(p, i);
    return ok;
}

fn pg_pool_query_json(p: PgPool&, sql: const u8[:], out: u8[>..]&) -> const u8[:], bool {
    let i = pg_pool_checkout(p);
    if i < 0 { return "", false; }
    let body, ok = pg_query_json(p.conns[i], sql, out);
    pg_pool_release(p, i);
    return body, ok;
}

fn pg_pool_query_json_params(p: PgPool&, sql: const u8[:], params: PgParams&,
                             out: u8[>..]&) -> const u8[:], bool {
    let i = pg_pool_checkout(p);
    if i < 0 { return "", false; }
    let body, ok = pg_query_json_params(p.conns[i], sql, params, out);
    pg_pool_release(p, i);
    return body, ok;
}

fn pg_pool_json(app: honk::Ctx&, p: PgPool&, sql: const u8[:]) {
    let i = pg_pool_checkout(p);
    if i < 0 { app.json_error(503, "db pool exhausted"); return; }
    pg_json(app, p.conns[i], sql);
    pg_pool_release(p, i);
}

fn pg_pool_json_params(app: honk::Ctx&, p: PgPool&, sql: const u8[:], params: PgParams&) {
    let i = pg_pool_checkout(p);
    if i < 0 { app.json_error(503, "db pool exhausted"); return; }
    pg_json_params(app, p.conns[i], sql, params);
    pg_pool_release(p, i);
}
