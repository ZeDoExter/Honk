// honk_nats.goose -- opt-in zero-external-dep NATS client (TCP & TLS).
//
// Declared beside honk_nats.build so apps need no .build file of their own:
//   import honk from "../..";
//   import honk_nats from "../../nats";
//
// Links zero external libraries (reuses POSIX libc sockets + runtime dlopen
// TLS 1.2/1.3 in src/shim/honk_sock_shim.c); apps that do not import honk_nats
// compile 0 bytes of this module.
//
// Multi-worker rule (same as sqlite/ and redis/): open one `Nats` connection
// per worker AFTER `honk::workers()` / `honk::workers_env()`.

namespace honk_nats;

import std;
import os;
import json;

extern fn hsock_connect_tcp(host: const u8[:], port: i32, timeout_ms: i32) -> i32;
extern fn hsock_send_all(fd: i32, data: const u8[:], timeout_ms: i32) -> i64;
extern fn hsock_recv_some(fd: i32, out: u8[>..]&, max_bytes: i64, timeout_ms: i32) -> i64;
extern fn hsock_close(fd: i32) -> i32;
extern fn hsock_is_alive(fd: i32) -> i32;
extern fn hsock_now_ms() -> i64;
extern fn hsock_tls_upgrade(fd: i32, host: const u8[:], ca_file: const u8[:], verify_mode: i32, timeout_ms: i32) -> i64;
extern fn hsock_tls_err() -> i32;
extern fn hsock_tls_send_all(handle: i64, data: const u8[:], timeout_ms: i32) -> i64;
extern fn hsock_tls_recv_some(handle: i64, out: u8[>..]&, max_bytes: i64, timeout_ms: i32) -> i64;
extern fn hsock_tls_close(handle: i64) -> i32;

const NATS_MAX_LINE: i64 = 65536;       // 64 KiB cap on a control line
const NATS_MAX_HDRS: i64 = 65536;       // 64 KiB cap on HPUB/HMSG header block
const NATS_MAX_PAYLOAD: i64 = 16777216; // 16 MiB hard cap on payload

// Internal low-level read statuses.
const NATS_RX_OK: i64 = 1;
const NATS_RX_ERR: i64 = -1;
const NATS_RX_TIMEOUT: i64 = -2;

// Value-owned NATS connection with an inline read-ahead buffer so split-packet
// frames and interleaved PINGs are handled without losing bytes.
struct Nats {
    fd: i32,
    tls: i64,
    timeout_ms: i32,
    port: i32,
    use_tls: bool,
    verify_tls: bool,
    tls_required: bool,
    headers_supported: bool,
    max_payload: i64,
    proto: i64,
    req_sid: i64,
    rx: u8[4096],
    rx_pos: i64,
    rx_len: i64,
    host_buf: u8[256],
    host_len: i64,
    ca_buf: u8[256],
    ca_len: i64,
    user_buf: u8[128],
    user_len: i64,
    pass_buf: u8[128],
    pass_len: i64,
    token_buf: u8[256],
    token_len: i64,
    server_id_buf: u8[128],
    server_id_len: i64,
}

// Offsets/lengths into caller-provided `subj_out`, `reply_out`, `hdrs_out`, `payload_out`.
struct NatsMsg {
    sid: i64,
    has_headers: bool,
    subj_off: i64,
    subj_len: i64,
    reply_off: i64,
    reply_len: i64,
    hdrs_off: i64,
    hdrs_len: i64,
    payload_off: i64,
    payload_len: i64,
}

fn nats_msg_empty() -> NatsMsg {
    return NatsMsg {
        sid: 0, has_headers: false,
        subj_off: 0, subj_len: 0,
        reply_off: 0, reply_len: 0,
        hdrs_off: 0, hdrs_len: 0,
        payload_off: 0, payload_len: 0,
    };
}

fn subject(m: NatsMsg&, subj_out: const u8[:]) -> const u8[:] {
    if m.subj_len <= 0 || m.subj_off + m.subj_len > subj_out.len { return ""; }
    return subj_out[m.subj_off .. m.subj_off + m.subj_len];
}

fn reply(m: NatsMsg&, reply_out: const u8[:]) -> const u8[:] {
    if m.reply_len <= 0 || m.reply_off + m.reply_len > reply_out.len { return ""; }
    return reply_out[m.reply_off .. m.reply_off + m.reply_len];
}

fn headers(m: NatsMsg&, hdrs_out: const u8[:]) -> const u8[:] {
    if m.hdrs_len <= 0 || m.hdrs_off + m.hdrs_len > hdrs_out.len { return ""; }
    return hdrs_out[m.hdrs_off .. m.hdrs_off + m.hdrs_len];
}

fn payload(m: NatsMsg&, payload_out: const u8[:]) -> const u8[:] {
    if m.payload_len <= 0 || m.payload_off + m.payload_len > payload_out.len { return ""; }
    return payload_out[m.payload_off .. m.payload_off + m.payload_len];
}

fn nats_ascii_eq_ci(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in a.len {
        var ca = a[i];
        var cb = b[i];
        if ca >= 'A' && ca <= 'Z' { ca = ca + 32; }
        if cb >= 'A' && cb <= 'Z' { cb = cb + 32; }
        if ca != cb { return false; }
    }
    return true;
}

// Parse optional NATS/1.0 status code (e.g. 503 or 404) from the first line of `hdrs_out`.
fn status_code(m: NatsMsg&, hdrs_out: const u8[:]) -> i64 {
    if !m.has_headers || m.hdrs_len <= 0 || m.hdrs_off + m.hdrs_len > hdrs_out.len { return 0; }
    let hdrs = hdrs_out[m.hdrs_off .. m.hdrs_off + m.hdrs_len];
    var le: i64 = 0;
    while le < hdrs.len && hdrs[le] != '\n' { le++; }
    if le > 0 && hdrs[le - 1] == '\r' { le--; }
    let line = hdrs[..le];
    if line.len < 12 || line[..9] != "NATS/1.0 " { return 0; }
    var pos: i64 = 9;
    while pos < line.len && line[pos] == ' ' { pos++; }
    var end = pos;
    while end < line.len && line[end] >= '0' && line[end] <= '9' { end++; }
    if end == pos { return 0; }
    let v, ok = parse_int(line[pos..end]);
    return if ok { v } else { 0 };
}

// Case-insensitive header lookup inside a received `HMSG` header block (`NATS/1.0\r\nK: V\r\n`).
fn header(m: NatsMsg&, hdrs_out: const u8[:], name: const u8[:]) -> const u8[:], bool {
    if !m.has_headers || m.hdrs_len <= 0 || m.hdrs_off + m.hdrs_len > hdrs_out.len {
        return "", false;
    }
    let hdrs = hdrs_out[m.hdrs_off .. m.hdrs_off + m.hdrs_len];
    var i: i64 = 0;
    // Skip leading `NATS/1.0...` status/version line if present.
    if hdrs.len >= 8 && hdrs[..8] == "NATS/1.0" {
        while i < hdrs.len && hdrs[i] != '\n' { i++; }
        if i < hdrs.len { i++; }
    }
    while i < hdrs.len {
        let ls = i;
        while i < hdrs.len && hdrs[i] != '\n' { i++; }
        var le = i;
        if le > ls && hdrs[le - 1] == '\r' { le--; }
        if i < hdrs.len { i++; }
        if le == ls { continue; }
        var colon: i64 = -1;
        var k = ls;
        while k < le {
            if hdrs[k] == ':' { colon = k; break; }
            k++;
        }
        if colon > ls && nats_ascii_eq_ci(hdrs[ls..colon], name) {
            var vs = colon + 1;
            while vs < le && (hdrs[vs] == ' ' || hdrs[vs] == '\t') { vs++; }
            var ve = le;
            while ve > vs && (hdrs[ve - 1] == ' ' || hdrs[ve - 1] == '\t') { ve--; }
            return hdrs[vs..ve], true;
        }
    }
    return "", false;
}

// --- helpers ---

fn nats_copy_cfg(dst: u8[:], src: const u8[:]) -> i64 {
    let n = if src.len > dst.len { dst.len } else { src.len };
    for i in n { dst[i] = src[i]; }
    return n;
}

fn nats_empty(timeout_ms: i32, port: i32, use_tls: bool, verify_tls: bool) -> Nats {
    return Nats {
        fd: -1, tls: 0, timeout_ms: timeout_ms, port: port,
        use_tls: use_tls, verify_tls: verify_tls,
        tls_required: false, headers_supported: true,
        max_payload: 1048576, proto: 1, req_sid: 1000000,
        rx: [0; 4096], rx_pos: 0, rx_len: 0,
        host_buf: [0; 256], host_len: 0,
        ca_buf: [0; 256], ca_len: 0,
        user_buf: [0; 128], user_len: 0,
        pass_buf: [0; 128], pass_len: 0,
        token_buf: [0; 256], token_len: 0,
        server_id_buf: [0; 128], server_id_len: 0,
    };
}

fn nats_has_ctl(s: const u8[:]) -> bool {
    for ch in s {
        if ch == '\r' || ch == '\n' || ch == 0 { return true; }
    }
    return false;
}

// Validate NATS protocol tokens (subjects, reply_to, queue groups): no spaces/tabs/CR/LF/NUL.
fn nats_valid_token(s: const u8[:], allow_empty: bool) -> bool {
    if s.len == 0 { return allow_empty; }
    for ch in s {
        if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == 0 {
            return false;
        }
    }
    return true;
}

fn nats_json_str(out: u8[>..]&, s: const u8[:]) {
    out.push('"');
    let hx = "0123456789abcdef";
    for ch in s {
        if ch == '"' { out.append("\\\""); }
        else if ch == '\\' { out.append("\\\\"); }
        else if ch == '\n' { out.append("\\n"); }
        else if ch == '\r' { out.append("\\r"); }
        else if ch == '\t' { out.append("\\t"); }
        else if ch < 0x20 {
            out.append("\\u00");
            out.push(hx[((ch >> 4) & 15) as! i64]);
            out.push(hx[(ch & 15) as! i64]);
        } else {
            out.push(ch);
        }
    }
    out.push('"');
}

// --- low-level socket I/O ---

fn nats_close(n: Nats&) {
    if n.tls != 0 {
        hsock_tls_close(n.tls);
        n.tls = 0;
    }
    if n.fd >= 0 {
        hsock_close(n.fd);
        n.fd = -1;
    }
    n.rx_pos = 0;
    n.rx_len = 0;
}

fn nats_send_wire(n: Nats&, wire: const u8[:]) -> bool {
    if n.fd < 0 { return false; }
    let sent = if n.tls != 0 {
        hsock_tls_send_all(n.tls, wire, n.timeout_ms)
    } else {
        hsock_send_all(n.fd, wire, n.timeout_ms)
    };
    if sent != wire.len {
        nats_close(n);
        return false;
    }
    return true;
}

fn nats_rx_fill(n: Nats&, timeout_ms: i32) -> i64 {
    if n.fd < 0 { return NATS_RX_ERR; }
    n.rx_pos = 0;
    n.rx_len = 0;
    var tmp: u8[>..] = [];
    let got = if n.tls != 0 {
        hsock_tls_recv_some(n.tls, tmp, 4096, timeout_ms)
    } else {
        hsock_recv_some(n.fd, tmp, 4096, timeout_ms)
    };
    if got <= 0 { return if got == -2 { NATS_RX_TIMEOUT } else { NATS_RX_ERR }; }
    for i in got { n.rx[i] = tmp[i]; }
    n.rx_len = got;
    return got;
}

// Read one CRLF-terminated line (excluding `\r\n`) into `out`.
// Returns `(line_slice, status)` where status is `1` ok, `-2` timeout, `-1` err.
fn nats_read_line(n: Nats&, out: u8[>..]&, timeout_ms: i32) -> const u8[:], i64 {
    let start = out.len;
    var prev_cr = false;
    while out.len - start <= NATS_MAX_LINE {
        if n.rx_pos >= n.rx_len {
            let rc = nats_rx_fill(n, timeout_ms);
            if rc <= 0 { return "", rc; }
        }
        while n.rx_pos < n.rx_len {
            let ch = n.rx[n.rx_pos];
            n.rx_pos++;
            if prev_cr && ch == '\n' {
                return out[start .. out.len - 1], NATS_RX_OK;
            }
            out.push(ch);
            prev_cr = ch == '\r';
        }
    }
    return "", NATS_RX_ERR;
}

fn nats_read_exact(n: Nats&, count: i64, out: u8[>..]&, timeout_ms: i32) -> i64 {
    var rem = count;
    while rem > 0 {
        let avail = n.rx_len - n.rx_pos;
        if avail <= 0 {
            let rc = nats_rx_fill(n, timeout_ms);
            if rc <= 0 { return rc; }
            continue;
        }
        let take = if rem < avail { rem } else { avail };
        out.append(n.rx[n.rx_pos .. n.rx_pos + take]);
        n.rx_pos = n.rx_pos + take;
        rem = rem - take;
    }
    return NATS_RX_OK;
}

fn nats_read_crlf(n: Nats&, timeout_ms: i32) -> i64 {
    var crlf: u8[>..] = [];
    let rc = nats_read_exact(n, 2, crlf, timeout_ms);
    if rc <= 0 { return rc; }
    if crlf.len != 2 || crlf[0] != '\r' || crlf[1] != '\n' { return NATS_RX_ERR; }
    return NATS_RX_OK;
}

// --- INFO / CONNECT handshake ---

fn nats_parse_info(n: Nats&, body: const u8[:]) -> bool {
    var r = json::reader(body);
    var sid_sc: u8[>..] = [];
    r.each_member() { key =>
        if key == "max_payload" {
            let mp = r.read_int();
            if mp > 0 {
                n.max_payload = if mp > NATS_MAX_PAYLOAD { NATS_MAX_PAYLOAD } else { mp };
            }
        } else if key == "headers" {
            n.headers_supported = r.read_bool();
        } else if key == "tls_required" {
            n.tls_required = r.read_bool();
        } else if key == "proto" {
            n.proto = r.read_int();
        } else if key == "server_id" {
            let sid = r.read_string(sid_sc);
            n.server_id_len = nats_copy_cfg(n.server_id_buf[..], sid);
        } else {
            r.skip();
        }
    };
    return r.finish();
}

fn nats_build_connect(n: Nats&, out: u8[>..]&) {
    let want_tls = n.use_tls || n.tls_required;
    out.append("CONNECT {\"verbose\":false,\"pedantic\":false,\"tls_required\":");
    out.append(if want_tls { "true" } else { "false" });
    out.append(",\"name\":\"honk-nats\",\"lang\":\"goose\",\"version\":\"1.0.0\",\"protocol\":1,\"headers\":true,\"no_responders\":true");
    if n.token_len > 0 {
        out.append(",\"auth_token\":");
        nats_json_str(out, n.token_buf[..n.token_len]);
    }
    if n.user_len > 0 || n.pass_len > 0 {
        out.append(",\"user\":");
        nats_json_str(out, n.user_buf[..n.user_len]);
        out.append(",\"pass\":");
        nats_json_str(out, n.pass_buf[..n.pass_len]);
    }
    out.append("}\r\n");
}

fn nats_dial_and_handshake(n: Nats&) -> bool {
    nats_close(n);
    let h = n.host_buf[..n.host_len];
    if h.len == 0 || nats_has_ctl(h) { return false; }

    n.fd = hsock_connect_tcp(h, n.port, n.timeout_ms);
    if n.fd < 0 { return false; }

    // 1. Server sends `INFO {...}\r\n` immediately on TCP accept.
    var lbuf: u8[>..] = [];
    let info_line, irc = nats_read_line(n, lbuf, n.timeout_ms);
    if irc != NATS_RX_OK || info_line.len < 6 || info_line[..5] != "INFO " {
        nats_close(n);
        return false;
    }
    if !nats_parse_info(n, info_line[5..]) {
        nats_close(n);
        return false;
    }

    // 2. Upgrade to TLS if `tls://` was requested OR server requires TLS.
    if n.use_tls || n.tls_required {
        // Reject buffered plaintext trailing INFO before TLS handshake (anti-injection).
        if n.rx_pos < n.rx_len {
            nats_close(n);
            return false;
        }
        let vmode: i32 = if n.use_tls && !n.verify_tls { 0 } else { 1 };
        n.tls = hsock_tls_upgrade(n.fd, h, n.ca_buf[..n.ca_len], vmode, n.timeout_ms);
        if n.tls == 0 {
            nats_close(n);
            return false;
        }
    }

    // 3. Send CONNECT + PING and wait for PONG (catches auth errors / protocol mismatches).
    var wire: u8[>..] = [];
    nats_build_connect(n, wire);
    wire.append("PING\r\n");
    if !nats_send_wire(n, wire[..]) { return false; }

    let deadline_ns = (hsock_now_ms() * 1000000) + (n.timeout_ms as! i64) * 1000000;
    loop {
        let now_ns = (hsock_now_ms() * 1000000);
        let rem_ms = if n.timeout_ms > 0 {
            let left = (deadline_ns - now_ns + 999999) / 1000000;
            if left <= 0 { nats_close(n); return false; }
            left as! i32
        } else { n.timeout_ms };

        var rbuf: u8[>..] = [];
        let line, rc = nats_read_line(n, rbuf, rem_ms);
        if rc != NATS_RX_OK {
            nats_close(n);
            return false;
        }
        if line == "PONG" { return true; }
        if line == "PING" {
            if !nats_send_wire(n, "PONG\r\n") { return false; }
            continue;
        }
        if line == "+OK" { continue; }
        if line.len >= 5 && line[..5] == "INFO " {
            let _ = nats_parse_info(n, line[5..]);
            continue;
        }
        // Any `-ERR ...` or unexpected control frame fails handshake cleanly.
        nats_close(n);
        return false;
    }
}

// --- Public connection APIs ---

fn nats_connect(host: const u8[:], port: i32 = 4222, timeout_ms: i32 = 3000,
                ca_file: const u8[:] = "", user: const u8[:] = "",
                pass: const u8[:] = "", token: const u8[:] = "",
                verify: bool = true) -> Nats, bool {
    var use_tls = false;
    var h = host;
    if h.len > 6 && h[..6] == "tls://" {
        use_tls = true;
        h = h[6..];
    } else if h.len > 7 && h[..7] == "nats://" {
        h = h[7..];
    }
    var n = nats_empty(timeout_ms, port, use_tls, verify);
    if h.len == 0 || h.len > 256 || nats_has_ctl(h) || nats_has_ctl(user) || nats_has_ctl(pass) || nats_has_ctl(token) {
        return n, false;
    }
    n.host_len = nats_copy_cfg(n.host_buf[..], h);
    n.ca_len = nats_copy_cfg(n.ca_buf[..], ca_file);
    n.user_len = nats_copy_cfg(n.user_buf[..], user);
    n.pass_len = nats_copy_cfg(n.pass_buf[..], pass);
    n.token_len = nats_copy_cfg(n.token_buf[..], token);
    let ok = nats_dial_and_handshake(n);
    return n, ok;
}

fn nats_connect_tls(host: const u8[:], port: i32 = 4222, ca_file: const u8[:] = "",
                    timeout_ms: i32 = 3000, verify: bool = true,
                    user: const u8[:] = "", pass: const u8[:] = "",
                    token: const u8[:] = "") -> Nats, bool {
    var h = host;
    if h.len > 6 && h[..6] == "tls://" { h = h[6..]; }
    else if h.len > 7 && h[..7] == "nats://" { h = h[7..]; }
    var n = nats_empty(timeout_ms, port, true, verify);
    if h.len == 0 || h.len > 256 || nats_has_ctl(h) || nats_has_ctl(user) || nats_has_ctl(pass) || nats_has_ctl(token) {
        return n, false;
    }
    n.host_len = nats_copy_cfg(n.host_buf[..], h);
    n.ca_len = nats_copy_cfg(n.ca_buf[..], ca_file);
    n.user_len = nats_copy_cfg(n.user_buf[..], user);
    n.pass_len = nats_copy_cfg(n.pass_buf[..], pass);
    n.token_len = nats_copy_cfg(n.token_buf[..], token);
    let ok = nats_dial_and_handshake(n);
    return n, ok;
}

fn nats_hex_nibble(ch: u8) -> i32 {
    if ch >= '0' && ch <= '9' { return ch - '0'; }
    if ch >= 'a' && ch <= 'f' { return ch - 'a' + 10; }
    if ch >= 'A' && ch <= 'F' { return ch - 'A' + 10; }
    return -1;
}

fn nats_pct_decode(s: const u8[:], out: u8[>..]&) -> const u8[:] {
    let start = out.len;
    var i: i64 = 0;
    while i < s.len {
        if s[i] == '%' && i + 2 < s.len {
            let hi = nats_hex_nibble(s[i + 1]);
            let lo = nats_hex_nibble(s[i + 2]);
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

// Connect via NATS URI:
//   `nats://[user:pass@]host[:port]`
//   `nats://[token@]host[:port]`
//   `tls://[user:pass@]host[:port]`
fn nats_connect_url(url: const u8[:], timeout_ms: i32 = 3000,
                    ca_file: const u8[:] = "", verify: bool = true) -> Nats, bool {
    var empty = nats_empty(timeout_ms, 4222, false, verify);
    if nats_has_ctl(url) { return empty, false; }

    var use_tls = false;
    var pos: i64 = 0;
    if url.len > 6 && url[..6] == "tls://" {
        use_tls = true;
        pos = 6;
    } else if url.len > 7 && url[..7] == "nats://" {
        pos = 7;
    } else {
        return empty, false;
    }

    var end = url.len;
    var k = pos;
    while k < url.len {
        if url[k] == '?' || url[k] == '#' || url[k] == '/' { end = k; break; }
        k++;
    }
    let authority = url[pos..end];
    if authority.len == 0 { return empty, false; }

    var at: i64 = -1;
    k = 0;
    while k < authority.len {
        if authority[k] == '@' { at = k; }
        k++;
    }
    let hostport = if at >= 0 { authority[at + 1 ..] } else { authority };
    var raw_user = url[..0];
    var raw_pass = url[..0];
    var raw_tok = url[..0];
    var has_userpass = false;
    var has_tok = false;
    if at >= 0 {
        let userinfo = authority[..at];
        var ucol: i64 = -1;
        for ch, idx in userinfo {
            if ch == ':' { ucol = idx; break; }
        }
        if ucol >= 0 {
            raw_user = userinfo[..ucol];
            raw_pass = userinfo[ucol + 1 ..];
            has_userpass = true;
        } else if userinfo.len > 0 {
            raw_tok = userinfo;
            has_tok = true;
        }
    }

    var host = url[..0];
    var port: i32 = 4222;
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
    if host.len == 0 || host.len > 256 { return empty, false; }

    var dec: u8[>..] = [];
    var u_off: i64 = 0; var u_len: i64 = 0;
    var p_off: i64 = 0; var p_len: i64 = 0;
    var t_off: i64 = 0; var t_len: i64 = 0;
    if has_userpass {
        u_off = dec.len;
        u_len = nats_pct_decode(raw_user, dec).len;
        p_off = dec.len;
        p_len = nats_pct_decode(raw_pass, dec).len;
    } else if has_tok {
        t_off = dec.len;
        t_len = nats_pct_decode(raw_tok, dec).len;
    }

    var n = nats_empty(timeout_ms, port, use_tls, verify);
    n.host_len = nats_copy_cfg(n.host_buf[..], host);
    n.ca_len = nats_copy_cfg(n.ca_buf[..], ca_file);
    if has_userpass {
        let us = dec[u_off .. u_off + u_len];
        let ps = dec[p_off .. p_off + p_len];
        if nats_has_ctl(us) || nats_has_ctl(ps) { return empty, false; }
        n.user_len = nats_copy_cfg(n.user_buf[..], us);
        n.pass_len = nats_copy_cfg(n.pass_buf[..], ps);
    } else if has_tok {
        let ts = dec[t_off .. t_off + t_len];
        if nats_has_ctl(ts) { return empty, false; }
        n.token_len = nats_copy_cfg(n.token_buf[..], ts);
    }
    let ok = nats_dial_and_handshake(n);
    return n, ok;
}

// Fast-path liveness check (`poll(0)` + `MSG_PEEK`); reconnects once if socket was dropped.
fn nats_ensure_connected(n: Nats&) -> bool {
    if n.fd >= 0 && (n.rx_pos < n.rx_len || hsock_is_alive(n.fd) == 1) { return true; }
    return nats_dial_and_handshake(n);
}

// --- Publish / Subscribe / Unsubscribe ---

fn nats_pub(n: Nats&, subject: const u8[:], payload: const u8[:],
            reply_to: const u8[:] = "") -> bool {
    if !nats_valid_token(subject, false) || !nats_valid_token(reply_to, true) {
        return false;
    }
    if payload.len > n.max_payload || payload.len > NATS_MAX_PAYLOAD { return false; }
    if !nats_ensure_connected(n) { return false; }

    var w: u8[>..] = [];
    w.append("PUB ");
    w.append(subject);
    w.push(' ');
    if reply_to.len > 0 {
        w.append(reply_to);
        w.push(' ');
    }
    format(w, payload.len);
    w.append("\r\n");
    w.append(payload);
    w.append("\r\n");
    return nats_send_wire(n, w[..]);
}

// Normalize and validate `headers_raw` into a NATS/1.0 header block (`NATS/1.0\r\n...\r\n\r\n`).
// Rejects NUL bytes, bare CR, empty lines (header smuggling), and header lines missing `:`.
fn nats_build_headers(headers_raw: const u8[:], out: u8[>..]&) -> bool {
    var body = headers_raw;
    var had_prefix = false;
    if body.len >= 10 && body[..10] == "NATS/1.0\r\n" {
        body = body[10..];
        had_prefix = true;
    } else if body.len >= 9 && body[..9] == "NATS/1.0\n" {
        body = body[9..];
        had_prefix = true;
    }
    if had_prefix {
        if body.len >= 2 && body[body.len - 2 ..] == "\r\n" {
            body = body[..body.len - 2];
        } else if body.len >= 1 && body[body.len - 1] == '\n' {
            body = body[..body.len - 1];
        }
    }

    let start = out.len;
    out.append("NATS/1.0\r\n");
    var i: i64 = 0;
    while i < body.len {
        let ls = i;
        var colon: i64 = -1;
        while i < body.len && body[i] != '\n' {
            let ch = body[i];
            if ch == 0 { return false; }
            if ch == '\r' && (i + 1 >= body.len || body[i + 1] != '\n') { return false; }
            if ch == ':' && colon < 0 { colon = i; }
            i++;
        }
        var le = i;
        if le > ls && body[le - 1] == '\r' { le--; }
        if i < body.len { i++; }

        // Empty line inside header block would smuggle payload/commands.
        if le == ls || colon <= ls { return false; }
        for k in ls..colon {
            let kc = body[k];
            if kc <= ' ' || kc >= 0x7f { return false; }
        }
        out.append(body[ls..le]);
        out.append("\r\n");
    }
    out.append("\r\n");
    return (out.len - start) <= NATS_MAX_HDRS;
}

// Publish a message with NATS 2.2+ headers (`HPUB`, e.g. W3C `traceparent`).
fn nats_hpub(n: Nats&, subject: const u8[:], headers_raw: const u8[:],
             payload: const u8[:], reply_to: const u8[:] = "") -> bool {
    if !nats_valid_token(subject, false) || !nats_valid_token(reply_to, true) {
        return false;
    }
    var hdr_block: u8[>..] = [];
    if !nats_build_headers(headers_raw, hdr_block) { return false; }
    let total = hdr_block.len + payload.len;
    if total > n.max_payload || total > NATS_MAX_PAYLOAD { return false; }
    if !nats_ensure_connected(n) { return false; }

    var w: u8[>..] = [];
    w.append("HPUB ");
    w.append(subject);
    w.push(' ');
    if reply_to.len > 0 {
        w.append(reply_to);
        w.push(' ');
    }
    format(w, hdr_block.len);
    w.push(' ');
    format(w, total);
    w.append("\r\n");
    w.append(hdr_block[..]);
    w.append(payload);
    w.append("\r\n");
    return nats_send_wire(n, w[..]);
}

fn nats_sub(n: Nats&, subject: const u8[:], sid: i64,
            queue_group: const u8[:] = "") -> bool {
    if sid < 0 || !nats_valid_token(subject, false) || !nats_valid_token(queue_group, true) {
        return false;
    }
    if !nats_ensure_connected(n) { return false; }

    var w: u8[>..] = [];
    w.append("SUB ");
    w.append(subject);
    w.push(' ');
    if queue_group.len > 0 {
        w.append(queue_group);
        w.push(' ');
    }
    format(w, sid);
    w.append("\r\n");
    return nats_send_wire(n, w[..]);
}

fn nats_unsub(n: Nats&, sid: i64, max_msgs: i64 = 0) -> bool {
    if sid < 0 || max_msgs < 0 { return false; }
    if !nats_ensure_connected(n) { return false; }

    var w: u8[>..] = [];
    w.append("UNSUB ");
    format(w, sid);
    if max_msgs > 0 {
        w.push(' ');
        format(w, max_msgs);
    }
    w.append("\r\n");
    return nats_send_wire(n, w[..]);
}

// --- Incoming message reader (`MSG` and `HMSG`, auto-answering `PING` with `PONG`) ---

fn nats_split_token(line: const u8[:], pos: i64&) -> const u8[:], bool {
    while pos < line.len && (line[pos] == ' ' || line[pos] == '\t') { pos++; }
    if pos >= line.len { return "", false; }
    let start = pos;
    while pos < line.len && line[pos] != ' ' && line[pos] != '\t' { pos++; }
    return line[start..pos], true;
}

// Wait up to `timeout_ms` for the next `MSG` or `HMSG`.
// Auto-answers server `PING` with `PONG`.
// Returns `(NatsMsg, status)` where `1` = message, `0` = timeout, `-1` = error/EOF.
fn nats_next(n: Nats&, subj_out: u8[>..]&, reply_out: u8[>..]&,
             hdrs_out: u8[>..]&, payload_out: u8[>..]&,
             timeout_ms: i32 = 1000) -> NatsMsg, i64 {
    var empty = nats_msg_empty();
    if n.fd < 0 { return empty, -1; }

    let has_dl = timeout_ms > 0;
    let deadline_ns = if has_dl { (hsock_now_ms() * 1000000) + (timeout_ms as! i64) * 1000000 } else { 0 };

    loop {
        var rem_ms = timeout_ms;
        if has_dl {
            let left = (deadline_ns - (hsock_now_ms() * 1000000) + 999999) / 1000000;
            if left <= 0 { return empty, 0; }
            rem_ms = left as! i32;
        }

        var lbuf: u8[>..] = [];
        let line, rc = nats_read_line(n, lbuf, rem_ms);
        if rc == NATS_RX_TIMEOUT { return empty, 0; }
        if rc != NATS_RX_OK { nats_close(n); return empty, -1; }

        if line == "PING" {
            if !nats_send_wire(n, "PONG\r\n") { return empty, -1; }
            continue;
        }
        if line == "PONG" || line == "+OK" || line.len == 0 {
            continue;
        }
        if line.len >= 5 && line[..5] == "INFO " {
            let _ = nats_parse_info(n, line[5..]);
            continue;
        }
        if line.len >= 4 && line[..4] == "-ERR" {
            return empty, -1;
        }

        let is_hmsg = line.len >= 5 && line[..5] == "HMSG ";
        let is_msg = !is_hmsg && line.len >= 4 && line[..4] == "MSG ";
        if !is_hmsg && !is_msg {
            nats_close(n);
            return empty, -1;
        }

        var pos: i64 = if is_hmsg { 5 } else { 4 };
        let subj, ok_s = nats_split_token(line, pos);
        let sid_tok, ok_sid = nats_split_token(line, pos);
        if !ok_s || !ok_sid {
            nats_close(n);
            return empty, -1;
        }
        let sid, ok_sid_n = parse_int(sid_tok);
        if !ok_sid_n || sid < 0 { nats_close(n); return empty, -1; }

        let t3, ok_t3 = nats_split_token(line, pos);
        let t4, ok_t4 = nats_split_token(line, pos);
        let t5, ok_t5 = nats_split_token(line, pos);
        let t6, ok_t6 = nats_split_token(line, pos);
        if ok_t6 { nats_close(n); return empty, -1; }

        var reply_to = line[..0];
        var hdr_bytes: i64 = 0;
        var total_bytes: i64 = 0;

        if is_hmsg {
            // HMSG <subj> <sid> [reply] <hdr_len> <total_len>
            if ok_t5 {
                reply_to = t3;
                let hl, hok = parse_int(t4);
                let tl, tok = parse_int(t5);
                if !hok || !tok { nats_close(n); return empty, -1; }
                hdr_bytes = hl;
                total_bytes = tl;
            } else if ok_t4 {
                let hl, hok = parse_int(t3);
                let tl, tok = parse_int(t4);
                if !hok || !tok { nats_close(n); return empty, -1; }
                hdr_bytes = hl;
                total_bytes = tl;
            } else {
                nats_close(n);
                return empty, -1;
            }
        } else {
            // MSG <subj> <sid> [reply] <nbytes>
            if ok_t4 {
                reply_to = t3;
                let nb, nok = parse_int(t4);
                if !nok { nats_close(n); return empty, -1; }
                total_bytes = nb;
            } else if ok_t3 {
                let nb, nok = parse_int(t3);
                if !nok { nats_close(n); return empty, -1; }
                total_bytes = nb;
            } else {
                nats_close(n);
                return empty, -1;
            }
        }
        if hdr_bytes < 0 || total_bytes < hdr_bytes || total_bytes > n.max_payload
        || total_bytes > NATS_MAX_PAYLOAD {
            nats_close(n);
            return empty, -1;
        }

        let subj_start = subj_out.len;
        subj_out.append(subj);
        let reply_start = reply_out.len;
        if reply_to.len > 0 { reply_out.append(reply_to); }
        let hdrs_start = hdrs_out.len;
        if hdr_bytes > 0 && nats_read_exact(n, hdr_bytes, hdrs_out, rem_ms) <= 0 {
            nats_close(n);
            return empty, -1;
        }
        let pay_start = payload_out.len;
        let pay_len = total_bytes - hdr_bytes;
        if pay_len > 0 && nats_read_exact(n, pay_len, payload_out, rem_ms) <= 0 {
            nats_close(n);
            return empty, -1;
        }
        if nats_read_crlf(n, rem_ms) != NATS_RX_OK {
            nats_close(n);
            return empty, -1;
        }

        var msg = nats_msg_empty();
        msg.sid = sid;
        msg.has_headers = is_hmsg;
        msg.subj_off = subj_start;
        msg.subj_len = subj.len;
        msg.reply_off = reply_start;
        msg.reply_len = reply_to.len;
        msg.hdrs_off = hdrs_start;
        msg.hdrs_len = hdr_bytes;
        msg.payload_off = pay_start;
        msg.payload_len = pay_len;
        return msg, 1;
    }
}

// --- Request-Reply (`_INBOX.<32 hex>`) and JetStream acknowledged publish ---

fn nats_contains(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 { return true; }
    if hay.len < needle.len { return false; }
    var i: i64 = 0;
    while i + needle.len <= hay.len {
        var eq = true;
        for k in needle.len {
            if hay[i + k] != needle[k] { eq = false; break; }
        }
        if eq { return true; }
        i++;
    }
    return false;
}

// Build a unique `_INBOX.<32 lowercase hex>` reply subject (CSPRNG-backed).
fn nats_make_inbox(out: u8[>..]&) -> const u8[:] {
    let start = out.len;
    out.append("_INBOX.");
    var raw: u8[16] = [0; 16];
    if !random_bytes(raw[..]) {
        var v: u64 = (hsock_now_ms() as! u64) ^ 0x9e3779b97f4a7c15;
        for i in 16 {
            v = v * 6364136223846793005 + 1442695040888963407;
            raw[i] = ((v >> 56) & 0xff) as! u8;
        }
    }
    let hx = "0123456789abcdef";
    for i in 16 {
        out.push(hx[((raw[i] >> 4) & 15) as! i64]);
        out.push(hx[(raw[i] & 15) as! i64]);
    }
    return out[start..];
}

// Request-Reply: subscribe to a fresh inbox, publish (PUB or HPUB when
// `headers_raw` is non-empty), wait for the reply, then unsubscribe.
fn nats_request(n: Nats&, subject: const u8[:], payload: const u8[:], out: u8[>..]&,
                timeout_ms: i32 = 2000, headers_raw: const u8[:] = "") -> const u8[:], bool {
    var inbox_buf: u8[64] = [0; 64];
    var inbox_b: u8[>..] = [];
    let inbox = nats_make_inbox(inbox_b);
    let sid: i64 = 800000 + (inbox_b[7] as! i64) * 256 + (inbox_b[8] as! i64);

    if !nats_sub(n, inbox, sid) { return "", false; }
    let sent = if headers_raw.len > 0 {
        nats_hpub(n, subject, headers_raw, payload, inbox)
    } else {
        nats_pub(n, subject, payload, inbox)
    };
    if !sent {
        nats_unsub(n, sid);
        return "", false;
    }

    let start = out.len;
    var got = false;
    let deadline_ms = hsock_now_ms() + (timeout_ms as! i64);
    while true {
        let left = deadline_ms - hsock_now_ms();
        if left <= 0 { break; }

        var sj: u8[>..] = [];
        var rp: u8[>..] = [];
        var hd: u8[>..] = [];
        var pl: u8[>..] = [];
        let m, st = nats_next(n, sj, rp, hd, pl, left as! i32);
        if st <= 0 { break; }
        if m.subject(sj[..]) == inbox {
            out.append(m.payload(pl[..]));
            got = true;
            break;
        }
    }
    nats_unsub(n, sid);
    if !got { return "", false; }
    return out[start..], true;
}

// JetStream publish: request-reply on `subject`; succeeds only when the ack
// JSON contains no `"error"` object. The ack body is copied into `ack_out`.
fn nats_js_pub(n: Nats&, subject: const u8[:], payload: const u8[:],
               ack_out: u8[>..]&, timeout_ms: i32 = 2000) -> const u8[:], bool {
    var ack_buf: u8[>..] = [];
    let ack, ok = nats_request(n, subject, payload, ack_buf, timeout_ms);
    if !ok || nats_contains(ack, "\"error\"") { return "", false; }
    let start = ack_out.len;
    ack_out.append(ack);
    return ack_out[start..], true;
}
