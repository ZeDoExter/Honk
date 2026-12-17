// honk_http.goose -- opt-in zero-external-dep outbound HTTP/1.1 + HTTPS client (TCP & Unix).
//
// Declared beside honk_http.build so apps need no .build file of their own:
//   import honk from "../..";
//   import honk_http from "../../http";
//
// Reuses src/shim/honk_sock_shim.c (POSIX libc sockets + lazy runtime
// dlopen("libssl.so.3") for TLS 1.2/1.3, 0 compile-time -dev libs, 0 bytes
// compiled into binaries that do not import honk_http).
//
// Supports http:// and https:// (strict CA + hostname/IP verification, optional
// custom CA PEM path), Content-Length, Transfer-Encoding: chunked, EOF bodies,
// 204/304/HEAD zero-body rules, redirects (with cross-origin auth stripping),
// and Unix-socket HTTP (`http_unix`).

namespace honk_http;

import std;
import os;

extern fn hsock_connect_tcp(host: const u8[:], port: i32, timeout_ms: i32) -> i32;
extern fn hsock_connect_unix(path: const u8[:], timeout_ms: i32) -> i32;
extern fn hsock_send_all(fd: i32, data: const u8[:], timeout_ms: i32) -> i64;
extern fn hsock_recv_some(fd: i32, out: u8[>..]&, max_bytes: i64, timeout_ms: i32) -> i64;
extern fn hsock_close(fd: i32) -> i32;
extern fn hsock_is_alive(fd: i32) -> i32;
extern fn hsock_now_ms() -> i64;
extern fn hsock_sleep_ms(ms: i32) -> i32;
extern fn hsock_tls_upgrade(fd: i32, host: const u8[:], ca_file: const u8[:], verify_mode: i32, timeout_ms: i32) -> i64;
extern fn hsock_tls_upgrade_mtls(fd: i32, host: const u8[:], ca_file: const u8[:],
                                 client_cert: const u8[:], client_key: const u8[:],
                                 verify_mode: i32, timeout_ms: i32) -> i64;
extern fn hsock_tls_err() -> i32;
extern fn hsock_tls_is_alive(handle: i64) -> i32;
extern fn hsock_tls_send_all(handle: i64, data: const u8[:], timeout_ms: i32) -> i64;
extern fn hsock_tls_recv_some(handle: i64, out: u8[>..]&, max_bytes: i64, timeout_ms: i32) -> i64;
extern fn hsock_tls_close(handle: i64) -> i32;
extern fn hsock_batch_run(spec: const u8[:], out: u8[>..]&, meta_out: u8[:], timeout_ms: i32) -> i32;

const HTTP_MAX_HDR: i64 = 65536;     // 64 KiB cap on response header block
const HTTP_MAX_BODY: i64 = 16777216; // 16 MiB cap on response body

struct HttpResp {
    status: i64,
    hdr_off: i64,
    hdr_len: i64,
    body_off: i64,
    body_len: i64,
    err_buf: u8[128],
    err_len: i64,
}

fn resp_empty() -> HttpResp {
    return HttpResp {
        status: 0, hdr_off: 0, hdr_len: 0, body_off: 0, body_len: 0,
        err_buf: [0; 128], err_len: 0,
    };
}

fn resp_err(msg: const u8[:]) -> HttpResp {
    var r = resp_empty();
    let n = if msg.len > 128 { 128 } else { msg.len };
    for i in n { r.err_buf[i] = msg[i]; }
    r.err_len = n;
    return r;
}

fn error(r: HttpResp&) -> const u8[:] {
    return r.err_buf[..r.err_len];
}

fn body(r: HttpResp&, buf: const u8[:]) -> const u8[:] {
    if r.body_len <= 0 || r.body_off + r.body_len > buf.len { return ""; }
    return buf[r.body_off .. r.body_off + r.body_len];
}

// --- string / header helpers ---

fn ascii_eq_ci(a: const u8[:], b: const u8[:]) -> bool {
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

fn has_ctl_or_crlf(s: const u8[:]) -> bool {
    for ch in s {
        if ch == '\r' || ch == '\n' || ch == 0 { return true; }
    }
    return false;
}

// Lookup a response header (case-insensitive) inside the raw header block stored in `buf`.
fn header(r: HttpResp&, buf: const u8[:], name: const u8[:]) -> const u8[:], bool {
    if r.hdr_len <= 0 || r.hdr_off + r.hdr_len > buf.len { return "", false; }
    let hdrs = buf[r.hdr_off .. r.hdr_off + r.hdr_len];
    var i: i64 = 0;
    while i < hdrs.len {
        let ls = i;
        while i < hdrs.len && hdrs[i] != '\n' { i++; }
        var le = i;
        if le > ls && hdrs[le - 1] == '\r' { le--; }
        if i < hdrs.len { i++; }
        // Split line on first ':'
        var colon: i64 = -1;
        var k = ls;
        while k < le {
            if hdrs[k] == ':' { colon = k; break; }
            k++;
        }
        if colon > ls && ascii_eq_ci(hdrs[ls..colon], name) {
            var vs = colon + 1;
            while vs < le && (hdrs[vs] == ' ' || hdrs[vs] == '\t') { vs++; }
            var ve = le;
            while ve > vs && (hdrs[ve - 1] == ' ' || hdrs[ve - 1] == '\t') { ve--; }
            return hdrs[vs..ve], true;
        }
    }
    return "", false;
}

// Validate caller-supplied `extra_hdrs` (`"Key: Val\r\n..."`): no NUL, no bare CR/LF
// smuggling, and no empty line that would prematurely terminate the header block.
fn validate_extra_hdrs(extra: const u8[:]) -> bool {
    if extra.len == 0 { return true; }
    var i: i64 = 0;
    while i < extra.len {
        let ls = i;
        var found_colon = false;
        while i < extra.len && extra[i] != '\n' {
            let ch = extra[i];
            if ch == 0 { return false; }
            if ch == ':' && i > ls { found_colon = true; }
            if ch == '\r' && (i + 1 >= extra.len || extra[i + 1] != '\n') { return false; }
            i++;
        }
        var le = i;
        if le > ls && extra[le - 1] == '\r' { le--; }
        if le == ls || !found_colon { return false; }
        if i < extra.len { i++; }
    }
    return true;
}

// Copy `extra_hdrs` excluding sensitive auth/cookie headers (used on cross-host redirects).
fn filter_cross_host_hdrs(extra: const u8[:], out: u8[>..]&) {
    var i: i64 = 0;
    while i < extra.len {
        let ls = i;
        while i < extra.len && extra[i] != '\n' { i++; }
        var le = i;
        if le > ls && extra[le - 1] == '\r' { le--; }
        if i < extra.len { i++; }
        var colon: i64 = -1;
        var k = ls;
        while k < le {
            if extra[k] == ':' { colon = k; break; }
            k++;
        }
        if colon > ls {
            let name = extra[ls..colon];
            if !ascii_eq_ci(name, "Authorization")
            && !ascii_eq_ci(name, "Proxy-Authorization")
            && !ascii_eq_ci(name, "Cookie") {
                out.append(extra[ls..le]);
                out.append("\r\n");
            }
        }
    }
}

// --- URL parser (`http://` or `https://` + `host[:port][/path[?query]]`) ---

struct ParsedUrl {
    is_tls: bool,
    host_off: i64,
    host_len: i64,
    port: i32,
    has_explicit_port: bool,
    bracket_v6: bool,
    path_off: i64,
    path_len: i64,
}

fn parse_http_url(url: const u8[:]) -> ParsedUrl, const u8[:], bool {
    var empty = ParsedUrl {
        is_tls: false, host_off: 0, host_len: 0, port: 80, has_explicit_port: false,
        bracket_v6: false, path_off: 0, path_len: 0,
    };
    if has_ctl_or_crlf(url) { return empty, "invalid control char in url", false; }
    var is_tls = false;
    var pos: i64 = 0;
    var port: i32 = 80;
    if url.len >= 9 && ascii_eq_ci(url[..8], "https://") {
        is_tls = true;
        pos = 8;
        port = 443;
    } else if url.len >= 8 && ascii_eq_ci(url[..7], "http://") {
        pos = 7;
        port = 80;
    } else {
        return empty, "url must start with http:// or https://", false;
    }

    var host_off = pos;
    var host_len: i64 = 0;
    var bracket_v6 = false;

    if pos < url.len && url[pos] == '[' {
        bracket_v6 = true;
        pos++;
        host_off = pos;
        while pos < url.len && url[pos] != ']' { pos++; }
        if pos >= url.len || pos == host_off { return empty, "invalid ipv6 host", false; }
        host_len = pos - host_off;
        pos++; // skip ']'
    } else {
        while pos < url.len && url[pos] != ':' && url[pos] != '/' && url[pos] != '?' && url[pos] != '#' {
            pos++;
        }
        host_len = pos - host_off;
        if host_len == 0 { return empty, "empty host", false; }
    }

    var has_port = false;
    if pos < url.len && url[pos] == ':' {
        pos++;
        let ps = pos;
        while pos < url.len && url[pos] != '/' && url[pos] != '?' && url[pos] != '#' { pos++; }
        let pv, pok = parse_int(url[ps..pos]);
        if !pok || pv < 1 || pv > 65535 { return empty, "invalid port", false; }
        port = pv as! i32;
        has_port = true;
    }

    // Strip any `#fragment` (never sent over HTTP wire).
    var path_end = url.len;
    var k = pos;
    while k < url.len {
        if url[k] == '#' { path_end = k; break; }
        k++;
    }
    let path_off = pos;
    let path_len = path_end - pos;
    return ParsedUrl {
        is_tls: is_tls, host_off: host_off, host_len: host_len, port: port,
        has_explicit_port: has_port, bracket_v6: bracket_v6,
        path_off: path_off, path_len: path_len,
    }, "", true;
}

// --- buffered socket reader ---

struct SockBuf {
    fd: i32,
    tls: i64,
    timeout_ms: i32,
    rx: u8[4096],
    pos: i64,
    len: i64,
}

fn sb_fill(sb: SockBuf&) -> i64 {
    sb.pos = 0;
    sb.len = 0;
    var tmp: u8[>..] = [];
    let n = if sb.tls != 0 {
        hsock_tls_recv_some(sb.tls, tmp, 4096, sb.timeout_ms)
    } else {
        hsock_recv_some(sb.fd, tmp, 4096, sb.timeout_ms)
    };
    if n <= 0 { return n; }
    for i in n { sb.rx[i] = tmp[i]; }
    sb.len = n;
    return n;
}

// Read one CRLF-terminated line (excluding `\r\n`) into `out`.
fn sb_read_line(sb: SockBuf&, out: u8[>..]&, max_len: i64) -> const u8[:], bool {
    let start = out.len;
    var prev_cr = false;
    while out.len - start <= max_len {
        if sb.pos >= sb.len {
            if sb_fill(sb) <= 0 { return "", false; }
        }
        while sb.pos < sb.len {
            let ch = sb.rx[sb.pos];
            sb.pos++;
            if prev_cr && ch == '\n' {
                return out[start .. out.len - 1], true;
            }
            out.push(ch);
            prev_cr = ch == '\r';
        }
    }
    return "", false;
}

fn sb_read_exact(sb: SockBuf&, n: i64, out: u8[>..]&) -> bool {
    var rem = n;
    while rem > 0 {
        let avail = sb.len - sb.pos;
        if avail <= 0 {
            if sb_fill(sb) <= 0 { return false; }
            continue;
        }
        let take = if rem < avail { rem } else { avail };
        out.append(sb.rx[sb.pos .. sb.pos + take]);
        sb.pos = sb.pos + take;
        rem = rem - take;
    }
    return true;
}

fn parse_hex_size(s: const u8[:]) -> i64, bool {
    // Strip optional `;chunk-ext` and trailing spaces.
    var hi = s.len;
    for i in s.len {
        if s[i] == ';' || s[i] == ' ' || s[i] == '\t' { hi = i; break; }
    }
    if hi == 0 || hi > 12 { return 0, false; }
    var v: i64 = 0;
    for i in hi {
        let ch = s[i];
        var d: i64 = -1;
        if ch >= '0' && ch <= '9' { d = ch - '0'; }
        else if ch >= 'a' && ch <= 'f' { d = ch - 'a' + 10; }
        else if ch >= 'A' && ch <= 'F' { d = ch - 'A' + 10; }
        else { return 0, false; }
        v = (v << 4) | d;
    }
    return v, true;
}

fn has_header_token(val: const u8[:], tok: const u8[:]) -> bool {
    var i: i64 = 0;
    while i < val.len {
        while i < val.len && (val[i] == ' ' || val[i] == '\t' || val[i] == ',') { i++; }
        let s = i;
        while i < val.len && val[i] != ',' { i++; }
        var e = i;
        while e > s && (val[e - 1] == ' ' || val[e - 1] == '\t') { e--; }
        if ascii_eq_ci(val[s..e], tok) { return true; }
    }
    return false;
}

fn has_chunked_token(val: const u8[:]) -> bool {
    return has_header_token(val, "chunked");
}

fn host_has_colon(h: const u8[:]) -> bool {
    for i in h.len {
        if h[i] == 0x3a { return true; }
    }
    return false;
}

fn target_has_scheme(t: const u8[:]) -> bool {
    if t.len >= 7 && t[0] == 'h' && t[1] == 't' && t[2] == 't' && t[3] == 'p'
    && t[4] == ':' && t[5] == '/' && t[6] == '/' {
        return true;
    }
    if t.len >= 8 && t[0] == 'h' && t[1] == 't' && t[2] == 't' && t[3] == 'p'
    && t[4] == 's' && t[5] == ':' && t[6] == '/' && t[7] == '/' {
        return true;
    }
    return false;
}

fn build_wire_request(method: const u8[:], target: const u8[:], host_hdr: const u8[:],
                      req_body: const u8[:], ctype: const u8[:], extra_hdrs: const u8[:],
                      keep_alive: bool, req: u8[>..]&) {
    req.append(method);
    req.push(' ');
    if target.len == 0 {
        req.push('/');
    } else if target[0] != '/' && !target_has_scheme(target) {
        req.push('/');
        req.append(target);
    } else {
        req.append(target);
    }
    req.append(" HTTP/1.1\r\nHost: ");
    req.append(host_hdr);
    if keep_alive {
        req.append("\r\nConnection: keep-alive\r\n");
    } else {
        req.append("\r\nConnection: close\r\n");
    }
    if ctype.len > 0 {
        req.append("Content-Type: ");
        req.append(ctype);
        req.append("\r\n");
    }
    if req_body.len > 0 || method == "POST" || method == "PUT" || method == "PATCH" {
        req.append("Content-Length: ");
        format(req, req_body.len);
        req.append("\r\n");
    }
    if extra_hdrs.len > 0 {
        req.append(extra_hdrs);
        if extra_hdrs[extra_hdrs.len - 1] != '\n' { req.append("\r\n"); }
    }
    req.append("\r\n");
    if req_body.len > 0 { req.append(req_body); }
}

// --- single HTTP/1.1 exchange over an already-connected fd ---

fn http_exchange_ex(fd: i32, tls: i64, method: const u8[:], target: const u8[:], host_hdr: const u8[:],
                    req_body: const u8[:], ctype: const u8[:], extra_hdrs: const u8[:],
                    out: u8[>..]&, timeout_ms: i32, keep_alive: bool) -> HttpResp, bool, bool, bool {
    var req: u8[>..] = [];
    build_wire_request(method, target, host_hdr, req_body, ctype, extra_hdrs, keep_alive, req);

    let sent = if tls != 0 {
        hsock_tls_send_all(tls, req[..], timeout_ms)
    } else {
        hsock_send_all(fd, req[..], timeout_ms)
    };
    if sent != req.len {
        return resp_err("send request failed"), false, false, true;
    }

    var sb = SockBuf { fd: fd, tls: tls, timeout_ms: timeout_ms, rx: [0; 4096], pos: 0, len: 0 };

    // Read status line: `HTTP/1.x NNN ...`
    // Detect immediate stale-EOF/reset before any response bytes arrive.
    let first_n = sb_fill(sb);
    if first_n <= 0 {
        let is_stale = first_n == 0 || first_n == -1;
        return resp_err("invalid status line"), false, false, is_stale;
    }
    var sl_buf: u8[>..] = [];
    let sl, sl_ok = sb_read_line(sb, sl_buf, 4096);
    if !sl_ok || sl.len < 12 || sl[..7] != "HTTP/1." || sl[8] != ' ' {
        return resp_err("invalid status line"), false, false, false;
    }
    let is_http10 = sl[7] == '0';
    let code, cok = parse_int(sl[9..12]);
    if !cok || code < 100 || code > 599 {
        return resp_err("invalid status code"), false, false, false;
    }

    // Read headers until empty line, storing normalized `Name: Value\r\n` lines in `out`.
    let hdr_off = out.len;
    var hdr_total: i64 = 0;
    while true {
        var lb: u8[>..] = [];
        let line, lok = sb_read_line(sb, lb, 8192);
        if !lok { return resp_err("incomplete response headers"), false, false, false; }
        if line.len == 0 { break; }
        hdr_total = hdr_total + line.len + 2;
        if hdr_total > HTTP_MAX_HDR { return resp_err("response headers too large"), false, false, false; }
        out.append(line);
        out.append("\r\n");
    }
    let hdr_len = out.len - hdr_off;

    var resp = resp_empty();
    resp.status = code;
    resp.hdr_off = hdr_off;
    resp.hdr_len = hdr_len;

    let conn_v, has_conn = resp.header(out[..], "Connection");
    var server_close = is_http10;
    if has_conn {
        if has_header_token(conn_v, "close") {
            server_close = true;
        } else if is_http10 && has_header_token(conn_v, "keep-alive") {
            server_close = false;
        }
    }

    // RFC 9112 §6.3: HEAD, 1xx, 204, 304 never carry a body.
    if method == "HEAD" || (code >= 100 && code < 200) || code == 204 || code == 304 {
        let can_keep = keep_alive && !server_close && (sb.pos == sb.len);
        return resp, true, can_keep, false;
    }

    let te_v, has_te = resp.header(out[..], "Transfer-Encoding");
    let cl_v, has_cl = resp.header(out[..], "Content-Length");
    if has_te && has_cl {
        return resp_err("conflicting Transfer-Encoding and Content-Length"), false, false, false;
    }

    var bounded = false;
    let body_off = out.len;
    if has_te {
        if !has_chunked_token(te_v) {
            return resp_err("unsupported Transfer-Encoding"), false, false, false;
        }
        bounded = true;
        var total_body: i64 = 0;
        while true {
            var cb: u8[>..] = [];
            let cline, clok = sb_read_line(sb, cb, 1024);
            if !clok { return resp_err("truncated chunk header"), false, false, false; }
            let csz, hok = parse_hex_size(cline);
            if !hok || csz < 0 || total_body + csz > HTTP_MAX_BODY {
                return resp_err("invalid or oversized chunk"), false, false, false;
            }
            if csz == 0 {
                // Consume optional trailers until empty line.
                var tr_bytes: i64 = 0;
                while tr_bytes <= 16384 {
                    var tb: u8[>..] = [];
                    let tline, tok = sb_read_line(sb, tb, 4096);
                    if !tok { return resp_err("truncated chunk trailer"), false, false, false; }
                    if tline.len == 0 { break; }
                    tr_bytes = tr_bytes + tline.len + 2;
                }
                break;
            }
            if !sb_read_exact(sb, csz, out) { return resp_err("truncated chunk data"), false, false, false; }
            var crlf: u8[>..] = [];
            if !sb_read_exact(sb, 2, crlf) || crlf[0] != '\r' || crlf[1] != '\n' {
                return resp_err("missing chunk CRLF"), false, false, false;
            }
            total_body = total_body + csz;
        }
    } else if has_cl {
        bounded = true;
        let clen, cl_ok = parse_int(cl_v);
        if !cl_ok || clen < 0 || clen > HTTP_MAX_BODY {
            return resp_err("invalid or oversized Content-Length"), false, false, false;
        }
        if clen > 0 && !sb_read_exact(sb, clen, out) {
            return resp_err("truncated response body"), false, false, false;
        }
    } else {
        // EOF-delimited body (`Connection: close`).
        var total_body: i64 = 0;
        if sb.len > sb.pos {
            let avail = sb.len - sb.pos;
            if avail > HTTP_MAX_BODY { return resp_err("response body too large"), false, false, false; }
            out.append(sb.rx[sb.pos .. sb.len]);
            total_body = avail;
            sb.pos = sb.len;
        }
        while true {
            let n = sb_fill(sb);
            if n == 0 { break; }
            if n < 0 { return resp_err("read body failed"), false, false, false; }
            if total_body + n > HTTP_MAX_BODY { return resp_err("response body too large"), false, false, false; }
            out.append(sb.rx[..n]);
            total_body = total_body + n;
            sb.pos = n;
        }
    }

    resp.body_off = body_off;
    resp.body_len = out.len - body_off;
    let can_keep = keep_alive && bounded && !server_close && (sb.pos == sb.len);
    return resp, true, can_keep, false;
}

fn http_exchange_fd(fd: i32, tls: i64, method: const u8[:], target: const u8[:], host_hdr: const u8[:],
                    req_body: const u8[:], ctype: const u8[:], extra_hdrs: const u8[:],
                    out: u8[>..]&, timeout_ms: i32) -> HttpResp, bool {
    let resp, ok, _, _ = http_exchange_ex(
        fd, tls, method, target, host_hdr, req_body, ctype, extra_hdrs, out, timeout_ms, false,
    );
    return resp, ok;
}

// --- shared dial, redirect, and trace helpers ---

fn build_host_hdr(pu: ParsedUrl&, host: const u8[:], host_hdr: u8[>..]&) {
    if pu.bracket_v6 { host_hdr.push('['); }
    host_hdr.append(host);
    if pu.bracket_v6 { host_hdr.push(']'); }
    if pu.has_explicit_port {
        host_hdr.push(':');
        format(host_hdr, pu.port as! i64);
    }
}

fn http_dial(is_tls: bool, host: const u8[:], port: i32, ca_file: const u8[:],
             client_cert: const u8[:], client_key: const u8[:],
             timeout_ms: i32) -> i32, i64, HttpResp, bool {
    let fd = hsock_connect_tcp(host, port, timeout_ms);
    if fd < 0 { return -1, 0, resp_err("connect failed"), false; }
    var tls: i64 = 0;
    if is_tls {
        tls = if client_cert.len > 0 || client_key.len > 0 {
            hsock_tls_upgrade_mtls(fd, host, ca_file, client_cert, client_key, 1, timeout_ms)
        } else {
            hsock_tls_upgrade(fd, host, ca_file, 1, timeout_ms)
        };
        if tls == 0 {
            let te = hsock_tls_err();
            hsock_close(fd);
            if te == 1 { return -1, 0, resp_err("tls unavailable (libssl.so.3 not found)"), false; }
            if te == 2 { return -1, 0, resp_err("tls ca load failed"), false; }
            if te == 4 { return -1, 0, resp_err("tls certificate verification failed"), false; }
            if te == 5 { return -1, 0, resp_err("tls client cert/key load failed"), false; }
            return -1, 0, resp_err("tls handshake failed"), false;
        }
    }
    return fd, tls, resp_empty(), true;
}

fn http_close_conn(fd: i32, tls: i64) {
    if tls != 0 { hsock_tls_close(tls); }
    if fd >= 0 { hsock_close(fd); }
}

// Open a CONNECT tunnel through a plain HTTP proxy. Returns the raw fd.
fn http_proxy_tunnel(proxy_host: const u8[:], proxy_port: i32,
                     target_host: const u8[:], target_port: i32,
                     timeout_ms: i32) -> i32, HttpResp, bool {
    let fd = hsock_connect_tcp(proxy_host, proxy_port, timeout_ms);
    if fd < 0 { return -1, resp_err("proxy connect failed"), false; }

    var creq: u8[>..] = [];
    creq.append("CONNECT ");
    if host_has_colon(target_host) {
        creq.push('[');
        creq.append(target_host);
        creq.push(']');
    } else {
        creq.append(target_host);
    }
    creq.push(':');
    format(creq, target_port as! i64);
    creq.append(" HTTP/1.1\r\nHost: ");
    if host_has_colon(target_host) {
        creq.push('[');
        creq.append(target_host);
        creq.push(']');
    } else {
        creq.append(target_host);
    }
    creq.push(':');
    format(creq, target_port as! i64);
    creq.append("\r\n\r\n");

    if hsock_send_all(fd, creq[..], timeout_ms) < 0 {
        hsock_close(fd);
        return -1, resp_err("proxy CONNECT send failed"), false;
    }

    var head: u8[>..] = [];
    while head.len < 512 {
        let n = hsock_recv_some(fd, head, 1, timeout_ms);
        if n <= 0 {
            hsock_close(fd);
            return -1, resp_err("proxy CONNECT failed"), false;
        }
        if head.len >= 4
        && head[head.len - 4] == '\r' && head[head.len - 3] == '\n'
        && head[head.len - 2] == '\r' && head[head.len - 1] == '\n' {
            break;
        }
    }
    // "HTTP/1.1 200 ...": byte 9 is the first status digit.
    if head.len < 12 || head[9] != '2' {
        hsock_close(fd);
        return -1, resp_err("proxy CONNECT rejected"), false;
    }
    return fd, resp_empty(), true;
}

fn resolve_redirect(loc: const u8[:], pu: ParsedUrl&, host: const u8[:], host_hdr: const u8[:],
                    next_url: u8[>..]&) -> bool, const u8[:], bool {
    if loc[0] == '/' {
        if pu.is_tls { next_url.append("https://"); } else { next_url.append("http://"); }
        next_url.append(host_hdr);
        next_url.append(loc);
        return true, "", true;
    }
    let npu, nerr, npok = parse_http_url(loc);
    if !npok { return false, nerr, false; }
    next_url.append(loc);
    let nhost = loc[npu.host_off .. npu.host_off + npu.host_len];
    let same_origin = npu.is_tls == pu.is_tls && ascii_eq_ci(nhost, host) && npu.port == pu.port;
    return same_origin, "", true;
}

// Format W3C `traceparent` and `X-Request-Id` outbound headers into `out`.
fn http_trace_hdr(traceparent: const u8[:], req_id: const u8[:], out: u8[>..]&) -> const u8[:] {
    let start = out.len;
    if traceparent.len > 0 && !has_ctl_or_crlf(traceparent) {
        out.append("traceparent: ");
        out.append(traceparent);
        out.append("\r\n");
    }
    if req_id.len > 0 && !has_ctl_or_crlf(req_id) {
        out.append("X-Request-Id: ");
        out.append(req_id);
        out.append("\r\n");
    }
    return out[start..];
}

// --- public request API ---

// Perform an HTTP/1.1 or HTTPS request over TCP with optional redirect following
// (`301/302/303/307/308`). Strips `Authorization` / `Cookie` on cross-origin
// (host, port, or scheme) redirects. `https://` enforces TLS 1.2+ with strict
// CA + hostname/IP verification (`ca_file == ""` uses OS default CA store),
// and optional PEM `client_cert` + `client_key` for mTLS.
fn http_request(method: const u8[:], url: const u8[:], req_body: const u8[:], ctype: const u8[:],
                out: u8[>..]&, extra_hdrs: const u8[:] = "", timeout_ms: i32 = 5000,
                max_redirects: i64 = 5, ca_file: const u8[:] = "",
                client_cert: const u8[:] = "", client_key: const u8[:] = "",
                proxy_url: const u8[:] = "") -> HttpResp, bool {
    if method.len == 0 || has_ctl_or_crlf(method) { return resp_err("invalid method"), false; }
    if has_ctl_or_crlf(ctype) { return resp_err("invalid content-type"), false; }
    if has_ctl_or_crlf(ca_file) { return resp_err("invalid ca_file"), false; }
    if has_ctl_or_crlf(client_cert) || has_ctl_or_crlf(client_key) {
        return resp_err("invalid client cert/key path"), false;
    }
    if !validate_extra_hdrs(extra_hdrs) { return resp_err("invalid extra headers"), false; }
    let ppu, pperr, ppok = parse_http_url(proxy_url);
    let use_proxy = proxy_url.len > 0;
    if use_proxy && (!ppok || ppu.is_tls) {
        return resp_err("invalid proxy url (http:// only)"), false;
    }

    var cur_url: u8[>..] = [];
    cur_url.append(url);
    var cur_method: u8[>..] = [];
    cur_method.append(method);
    var cur_hdrs: u8[>..] = [];
    cur_hdrs.append(extra_hdrs);
    var cur_ctype: u8[>..] = [];
    cur_ctype.append(ctype);
    var cur_cert: u8[>..] = [];
    cur_cert.append(client_cert);
    var cur_key: u8[>..] = [];
    cur_key.append(client_key);
    var send_body = true;

    var hops: i64 = 0;
    while true {
        let pu, perr, pok = parse_http_url(cur_url[..]);
        if !pok { return resp_err(perr), false; }
        let host = cur_url[pu.host_off .. pu.host_off + pu.host_len];
        let target = cur_url[pu.path_off .. pu.path_off + pu.path_len];

        var host_hdr: u8[>..] = [];
        build_host_hdr(pu, host, host_hdr);

        var fd: i32 = -1;
        var tls: i64 = 0;
        if use_proxy {
            let phost = proxy_url[ppu.host_off .. ppu.host_off + ppu.host_len];
            if pu.is_tls {
                let pfd, pderr, pdok = http_proxy_tunnel(
                    phost, ppu.port, host, pu.port, timeout_ms,
                );
                if !pdok { return pderr, false; }
                tls = hsock_tls_upgrade(pfd, host, ca_file, 1, timeout_ms);
                if tls == 0 {
                    let te = hsock_tls_err();
                    hsock_close(pfd);
                    if te == 1 { return resp_err("tls unavailable (libssl.so.3 not found)"), false; }
                    if te == 2 { return resp_err("tls ca load failed"), false; }
                    if te == 4 { return resp_err("tls certificate verification failed"), false; }
                    if te == 5 { return resp_err("tls client cert/key load failed"), false; }
                    return resp_err("tls handshake failed"), false;
                }
                fd = pfd;
            } else {
                fd = hsock_connect_tcp(phost, ppu.port, timeout_ms);
                if fd < 0 { return resp_err("proxy connect failed"), false; }
            }
        } else {
            let dfd, dtls, derr, dok = http_dial(
                pu.is_tls, host, pu.port, ca_file, cur_cert[..], cur_key[..], timeout_ms,
            );
            if !dok { return derr, false; }
            fd = dfd;
            tls = dtls;
        }

        // Plain HTTP through a proxy uses absolute-form request targets.
        let wire_target = if use_proxy && !pu.is_tls { cur_url[..] } else { target };
        let body_to_send = if send_body { req_body } else { "" };
        let resp, rok = http_exchange_fd(
            fd, tls, cur_method[..], wire_target, host_hdr[..],
            body_to_send, cur_ctype[..], cur_hdrs[..], out, timeout_ms,
        );
        http_close_conn(fd, tls);
        if !rok { return resp, false; }

        let is_redir = resp.status == 301 || resp.status == 302 || resp.status == 303
                    || resp.status == 307 || resp.status == 308;
        if !is_redir || max_redirects <= 0 {
            return resp, true;
        }
        let loc, has_loc = resp.header(out[..], "Location");
        if !has_loc || loc.len == 0 { return resp, true; }
        if hops >= max_redirects { return resp_err("too many redirects"), false; }
        if has_ctl_or_crlf(loc) { return resp_err("invalid redirect location"), false; }

        var next_url: u8[>..] = [];
        let same_origin, rerr, rpok = resolve_redirect(loc, pu, host, host_hdr[..], next_url);
        if !rpok { return resp_err(rerr), false; }

        if !same_origin {
            if cur_hdrs.len > 0 {
                var filtered: u8[>..] = [];
                filter_cross_host_hdrs(cur_hdrs[..], filtered);
                var tmp_h: u8[>..] = [];
                for k in filtered.len { tmp_h.push(filtered[k]); }
                cur_hdrs = [];
                cur_hdrs.append(tmp_h[..]);
            }
            cur_cert = [];
            cur_key = [];
        }

        if resp.status == 303 || ((resp.status == 301 || resp.status == 302) && cur_method[..] == "POST") {
            cur_method = [];
            cur_method.append("GET");
            cur_ctype = [];
            send_body = false;
        }

        cur_url = [];
        cur_url.append(next_url[..]);
        hops++;
    }
    return resp_err("unreachable"), false;
}

inline fn http_mtls_req(method: const u8[:], url: const u8[:], req_body: const u8[:],
                         ctype: const u8[:], out: u8[>..]&, ca_file: const u8[:],
                         client_cert: const u8[:], client_key: const u8[:],
                         extra_hdrs: const u8[:] = "", timeout_ms: i32 = 5000,
                         max_redirects: i64 = 5) -> HttpResp, bool {
    return http_request(method, url, req_body, ctype, out, extra_hdrs, timeout_ms,
                        max_redirects, ca_file, client_cert, client_key);
}

// Perform an HTTP/1.1 request over a Unix domain socket (e.g. Docker / sidecar).
fn http_unix(sock_path: const u8[:], method: const u8[:], target: const u8[:],
             req_body: const u8[:], ctype: const u8[:], out: u8[>..]&,
             extra_hdrs: const u8[:] = "", timeout_ms: i32 = 5000) -> HttpResp, bool {
    if method.len == 0 || has_ctl_or_crlf(method) { return resp_err("invalid method"), false; }
    if has_ctl_or_crlf(target) || has_ctl_or_crlf(ctype) { return resp_err("invalid target/ctype"), false; }
    if !validate_extra_hdrs(extra_hdrs) { return resp_err("invalid extra headers"), false; }
    let fd = hsock_connect_unix(sock_path, timeout_ms);
    if fd < 0 { return resp_err("unix connect failed"), false; }
    let resp, ok = http_exchange_fd(fd, 0, method, target, "localhost", req_body, ctype, extra_hdrs, out, timeout_ms);
    hsock_close(fd);
    return resp, ok;
}

// --- convenience shorthands ---

inline fn http_get(url: const u8[:], out: u8[>..]&, extra_hdrs: const u8[:] = "",
                   timeout_ms: i32 = 5000, ca_file: const u8[:] = "") -> HttpResp, bool {
    return http_request("GET", url, "", "", out, extra_hdrs, timeout_ms, 5, ca_file);
}

inline fn http_head(url: const u8[:], out: u8[>..]&, extra_hdrs: const u8[:] = "",
                    timeout_ms: i32 = 5000, ca_file: const u8[:] = "") -> HttpResp, bool {
    return http_request("HEAD", url, "", "", out, extra_hdrs, timeout_ms, 5, ca_file);
}

inline fn http_post(url: const u8[:], req_body: const u8[:], ctype: const u8[:],
                    out: u8[>..]&, extra_hdrs: const u8[:] = "", timeout_ms: i32 = 5000,
                    ca_file: const u8[:] = "") -> HttpResp, bool {
    return http_request("POST", url, req_body, ctype, out, extra_hdrs, timeout_ms, 5, ca_file);
}

inline fn http_post_json(url: const u8[:], json_body: const u8[:], out: u8[>..]&,
                         extra_hdrs: const u8[:] = "", timeout_ms: i32 = 5000,
                         ca_file: const u8[:] = "") -> HttpResp, bool {
    return http_request("POST", url, json_body, "application/json", out, extra_hdrs, timeout_ms, 5, ca_file);
}

inline fn http_put(url: const u8[:], req_body: const u8[:], ctype: const u8[:],
                   out: u8[>..]&, extra_hdrs: const u8[:] = "", timeout_ms: i32 = 5000,
                   ca_file: const u8[:] = "") -> HttpResp, bool {
    return http_request("PUT", url, req_body, ctype, out, extra_hdrs, timeout_ms, 5, ca_file);
}

inline fn http_patch(url: const u8[:], req_body: const u8[:], ctype: const u8[:],
                     out: u8[>..]&, extra_hdrs: const u8[:] = "", timeout_ms: i32 = 5000,
                     ca_file: const u8[:] = "") -> HttpResp, bool {
    return http_request("PATCH", url, req_body, ctype, out, extra_hdrs, timeout_ms, 5, ca_file);
}

inline fn http_delete(url: const u8[:], out: u8[>..]&, extra_hdrs: const u8[:] = "",
                      timeout_ms: i32 = 5000, ca_file: const u8[:] = "") -> HttpResp, bool {
    return http_request("DELETE", url, "", "", out, extra_hdrs, timeout_ms, 5, ca_file);
}

// --- HTTP/1.1 + HTTPS Keep-Alive Connection Pool (per-worker, fixed-slot) ---

const HTTP_POOL_SLOTS: i64 = 32;

struct HttpPoolSlot {
    used: bool,
    is_tls: bool,
    port: i32,
    fd: i32,
    tls: i64,
    last_used_ms: i64,
    tls_cfg_hash: u64,
    host_buf: u8[256],
    host_len: i64,
}

struct HttpPool {
    idle_ttl_ms: i64,
    slots: HttpPoolSlot[32],
}

fn http_pool_new(idle_ttl_ms: i64 = 30000) -> HttpPool {
    return HttpPool {
        idle_ttl_ms: idle_ttl_ms,
        slots: [HttpPoolSlot {
            used: false, is_tls: false, port: 0, fd: -1, tls: 0,
            last_used_ms: 0, tls_cfg_hash: 0, host_buf: [0; 256], host_len: 0,
        }; 32],
    };
}

fn pool_slot_close(s: HttpPoolSlot&) {
    if s.used || s.tls != 0 || s.fd >= 0 {
        http_close_conn(s.fd, s.tls);
    }
    s.used = false;
    s.is_tls = false;
    s.port = 0;
    s.fd = -1;
    s.tls = 0;
    s.last_used_ms = 0;
    s.tls_cfg_hash = 0;
    s.host_len = 0;
}

fn http_pool_close(p: HttpPool&) {
    for i in HTTP_POOL_SLOTS {
        pool_slot_close(p.slots[i]);
    }
}

fn pool_tls_hash(ca_file: const u8[:], client_cert: const u8[:], client_key: const u8[:]) -> u64 {
    var h: u64 = 14695981039346656037;
    for ch in ca_file { h = (h ^ ch) * 1099511628211; }
    h = (h ^ 0xff) * 1099511628211;
    for ch in client_cert { h = (h ^ ch) * 1099511628211; }
    h = (h ^ 0xff) * 1099511628211;
    for ch in client_key { h = (h ^ ch) * 1099511628211; }
    return h;
}

fn pool_sweep_expired(p: HttpPool&, now_ms: i64) {
    if p.idle_ttl_ms <= 0 { return; }
    for i in HTTP_POOL_SLOTS {
        if p.slots[i].used && (now_ms - p.slots[i].last_used_ms) >= p.idle_ttl_ms {
            pool_slot_close(p.slots[i]);
        }
    }
}

fn pool_acquire(p: HttpPool&, is_tls: bool, host: const u8[:], port: i32, tls_hash: u64) -> i32, i64, bool {
    let now = hsock_now_ms();
    pool_sweep_expired(p, now);
    for i in HTTP_POOL_SLOTS {
        if p.slots[i].used && p.slots[i].is_tls == is_tls && p.slots[i].port == port
        && p.slots[i].tls_cfg_hash == tls_hash && p.slots[i].host_len == host.len
        && p.slots[i].host_buf[..p.slots[i].host_len] == host {
            let alive = if is_tls {
                hsock_tls_is_alive(p.slots[i].tls) == 1
            } else {
                hsock_is_alive(p.slots[i].fd) == 1
            };
            if !alive {
                pool_slot_close(p.slots[i]);
                continue;
            }
            let fd = p.slots[i].fd;
            let tls = p.slots[i].tls;
            p.slots[i].used = false;
            p.slots[i].fd = -1;
            p.slots[i].tls = 0;
            p.slots[i].host_len = 0;
            return fd, tls, true;
        }
    }
    return -1, 0, false;
}

fn pool_release(p: HttpPool&, is_tls: bool, host: const u8[:], port: i32,
                tls_hash: u64, fd: i32, tls: i64) {
    if fd < 0 || host.len <= 0 || host.len > 256 {
        http_close_conn(fd, tls);
        return;
    }
    let now = hsock_now_ms();
    pool_sweep_expired(p, now);
    var target: i64 = -1;
    var lru_idx: i64 = 0;
    var lru_ts: i64 = p.slots[0].last_used_ms;
    for i in HTTP_POOL_SLOTS {
        if !p.slots[i].used {
            target = i;
            break;
        }
        if p.slots[i].last_used_ms < lru_ts {
            lru_ts = p.slots[i].last_used_ms;
            lru_idx = i;
        }
    }
    if target < 0 {
        pool_slot_close(p.slots[lru_idx]);
        target = lru_idx;
    }
    p.slots[target].used = true;
    p.slots[target].is_tls = is_tls;
    p.slots[target].port = port;
    p.slots[target].fd = fd;
    p.slots[target].tls = tls;
    p.slots[target].last_used_ms = now;
    p.slots[target].tls_cfg_hash = tls_hash;
    for k in host.len { p.slots[target].host_buf[k] = host[k]; }
    p.slots[target].host_len = host.len;
}

fn pool_req(p: HttpPool&, method: const u8[:], url: const u8[:], req_body: const u8[:],
            ctype: const u8[:], out: u8[>..]&, extra_hdrs: const u8[:] = "",
            timeout_ms: i32 = 5000, max_redirects: i64 = 5, ca_file: const u8[:] = "",
            client_cert: const u8[:] = "", client_key: const u8[:] = "") -> HttpResp, bool {
    if method.len == 0 || has_ctl_or_crlf(method) { return resp_err("invalid method"), false; }
    if has_ctl_or_crlf(ctype) { return resp_err("invalid content-type"), false; }
    if has_ctl_or_crlf(ca_file) { return resp_err("invalid ca_file"), false; }
    if has_ctl_or_crlf(client_cert) || has_ctl_or_crlf(client_key) {
        return resp_err("invalid client cert/key path"), false;
    }
    if !validate_extra_hdrs(extra_hdrs) { return resp_err("invalid extra headers"), false; }

    var cur_url: u8[>..] = [];
    cur_url.append(url);
    var cur_method: u8[>..] = [];
    cur_method.append(method);
    var cur_hdrs: u8[>..] = [];
    cur_hdrs.append(extra_hdrs);
    var cur_ctype: u8[>..] = [];
    cur_ctype.append(ctype);
    var cur_cert: u8[>..] = [];
    cur_cert.append(client_cert);
    var cur_key: u8[>..] = [];
    cur_key.append(client_key);
    var send_body = true;

    var hops: i64 = 0;
    while true {
        let pu, perr, pok = parse_http_url(cur_url[..]);
        if !pok { return resp_err(perr), false; }
        let host = cur_url[pu.host_off .. pu.host_off + pu.host_len];
        let target = cur_url[pu.path_off .. pu.path_off + pu.path_len];

        var host_hdr: u8[>..] = [];
        build_host_hdr(pu, host, host_hdr);

        let tls_hash = if pu.is_tls {
            pool_tls_hash(ca_file, cur_cert[..], cur_key[..])
        } else {
            0 as! u64
        };
        var fd, tls, reused = pool_acquire(p, pu.is_tls, host, pu.port, tls_hash);
        if !reused {
            let dfd, dtls, derr, dok = http_dial(
                pu.is_tls, host, pu.port, ca_file, cur_cert[..], cur_key[..], timeout_ms,
            );
            if !dok { return derr, false; }
            fd = dfd;
            tls = dtls;
        }

        let body_to_send = if send_body { req_body } else { "" };
        var resp, rok, can_keep, stale_eof = http_exchange_ex(
            fd, tls, cur_method[..], target, host_hdr[..],
            body_to_send, cur_ctype[..], cur_hdrs[..], out, timeout_ms, true,
        );
        if !rok && reused && stale_eof {
            http_close_conn(fd, tls);
            let dfd, dtls, derr, dok = http_dial(
                pu.is_tls, host, pu.port, ca_file, cur_cert[..], cur_key[..], timeout_ms,
            );
            if !dok { return derr, false; }
            fd = dfd;
            tls = dtls;
            let r2, ok2, ck2, _ = http_exchange_ex(
                fd, tls, cur_method[..], target, host_hdr[..],
                body_to_send, cur_ctype[..], cur_hdrs[..], out, timeout_ms, true,
            );
            resp = r2;
            rok = ok2;
            can_keep = ck2;
        }

        if rok && can_keep {
            pool_release(p, pu.is_tls, host, pu.port, tls_hash, fd, tls);
        } else {
            http_close_conn(fd, tls);
        }
        if !rok { return resp, false; }

        let is_redir = resp.status == 301 || resp.status == 302 || resp.status == 303
                    || resp.status == 307 || resp.status == 308;
        if !is_redir || max_redirects <= 0 {
            return resp, true;
        }
        let loc, has_loc = resp.header(out[..], "Location");
        if !has_loc || loc.len == 0 { return resp, true; }
        if hops >= max_redirects { return resp_err("too many redirects"), false; }
        if has_ctl_or_crlf(loc) { return resp_err("invalid redirect location"), false; }

        var next_url: u8[>..] = [];
        let same_origin, rerr, rpok = resolve_redirect(loc, pu, host, host_hdr[..], next_url);
        if !rpok { return resp_err(rerr), false; }

        if !same_origin {
            if cur_hdrs.len > 0 {
                var filtered: u8[>..] = [];
                filter_cross_host_hdrs(cur_hdrs[..], filtered);
                var tmp_h: u8[>..] = [];
                for k in filtered.len { tmp_h.push(filtered[k]); }
                cur_hdrs = [];
                cur_hdrs.append(tmp_h[..]);
            }
            cur_cert = [];
            cur_key = [];
        }

        if resp.status == 303 || ((resp.status == 301 || resp.status == 302) && cur_method[..] == "POST") {
            cur_method = [];
            cur_method.append("GET");
            cur_ctype = [];
            send_body = false;
        }

        cur_url = [];
        cur_url.append(next_url[..]);
        hops++;
    }
    return resp_err("unreachable"), false;
}

inline fn pool_get(p: HttpPool&, url: const u8[:], out: u8[>..]&, extra_hdrs: const u8[:] = "",
                   timeout_ms: i32 = 5000, ca_file: const u8[:] = "",
                   client_cert: const u8[:] = "", client_key: const u8[:] = "") -> HttpResp, bool {
    return pool_req(p, "GET", url, "", "", out, extra_hdrs, timeout_ms, 5, ca_file, client_cert, client_key);
}

inline fn pool_post_json(p: HttpPool&, url: const u8[:], json_body: const u8[:], out: u8[>..]&,
                         extra_hdrs: const u8[:] = "", timeout_ms: i32 = 5000, ca_file: const u8[:] = "",
                         client_cert: const u8[:] = "", client_key: const u8[:] = "") -> HttpResp, bool {
    return pool_req(p, "POST", url, json_body, "application/json", out, extra_hdrs, timeout_ms, 5, ca_file, client_cert, client_key);
}

inline fn pool_put(p: HttpPool&, url: const u8[:], req_body: const u8[:], ctype: const u8[:],
                   out: u8[>..]&, extra_hdrs: const u8[:] = "", timeout_ms: i32 = 5000, ca_file: const u8[:] = "",
                   client_cert: const u8[:] = "", client_key: const u8[:] = "") -> HttpResp, bool {
    return pool_req(p, "PUT", url, req_body, ctype, out, extra_hdrs, timeout_ms, 5, ca_file, client_cert, client_key);
}

inline fn pool_patch(p: HttpPool&, url: const u8[:], req_body: const u8[:], ctype: const u8[:],
                     out: u8[>..]&, extra_hdrs: const u8[:] = "", timeout_ms: i32 = 5000, ca_file: const u8[:] = "",
                     client_cert: const u8[:] = "", client_key: const u8[:] = "") -> HttpResp, bool {
    return pool_req(p, "PATCH", url, req_body, ctype, out, extra_hdrs, timeout_ms, 5, ca_file, client_cert, client_key);
}

inline fn pool_delete(p: HttpPool&, url: const u8[:], out: u8[>..]&, extra_hdrs: const u8[:] = "",
                      timeout_ms: i32 = 5000, ca_file: const u8[:] = "",
                      client_cert: const u8[:] = "", client_key: const u8[:] = "") -> HttpResp, bool {
    return pool_req(p, "DELETE", url, "", "", out, extra_hdrs, timeout_ms, 5, ca_file, client_cert, client_key);
}

// --- Non-blocking Concurrent Multi-Request Fan-Out (`HttpBatch`) ---

const HTTP_BATCH_MAX: i64 = 16;
const HTTP_BATCH_CFG_CAP: i64 = 8192;
const HTTP_BATCH_WIRE_CAP: i64 = 65536;
const HTTP_BATCH_META_STRIDE: i64 = 176;

struct HttpBatch {
    count: i64,
    overflow: bool,
    is_tls: bool[16],
    is_head: bool[16],
    has_pre_err: bool[16],
    port: i32[16],
    host_off: i64[16],
    host_len: i64[16],
    ca_off: i64[16],
    ca_len: i64[16],
    cert_off: i64[16],
    cert_len: i64[16],
    key_off: i64[16],
    key_len: i64[16],
    wire_off: i64[16],
    wire_len: i64[16],
    cfg_buf: u8[8192],
    cfg_len: i64,
    wire_buf: u8[65536],
    wire_total: i64,
    resps: HttpResp[16],
}

fn http_batch_new() -> HttpBatch {
    return HttpBatch {
        count: 0,
        overflow: false,
        is_tls: [false; 16],
        is_head: [false; 16],
        has_pre_err: [false; 16],
        port: [0; 16],
        host_off: [0; 16],
        host_len: [0; 16],
        ca_off: [0; 16],
        ca_len: [0; 16],
        cert_off: [0; 16],
        cert_len: [0; 16],
        key_off: [0; 16],
        key_len: [0; 16],
        wire_off: [0; 16],
        wire_len: [0; 16],
        cfg_buf: [0; 8192],
        cfg_len: 0,
        wire_buf: [0; 65536],
        wire_total: 0,
        resps: [HttpResp {
            status: 0, hdr_off: 0, hdr_len: 0, body_off: 0, body_len: 0,
            err_buf: [0; 128], err_len: 0,
        }; 16],
    };
}

fn batch_set_pre_err(b: HttpBatch&, idx: i64, msg: const u8[:]) {
    b.has_pre_err[idx] = true;
    b.resps[idx] = resp_err(msg);
    let rem = HTTP_BATCH_WIRE_CAP - b.wire_total;
    let n = if msg.len > rem { rem } else { msg.len };
    b.wire_off[idx] = b.wire_total;
    b.wire_len[idx] = n;
    for i in n { b.wire_buf[b.wire_total + i] = msg[i]; }
    b.wire_total = b.wire_total + n;
}

fn batch_push_cfg(b: HttpBatch&, s: const u8[:]) -> i64, i64, bool {
    if s.len == 0 { return 0, 0, true; }
    if b.cfg_len + s.len > HTTP_BATCH_CFG_CAP { return 0, 0, false; }
    let off = b.cfg_len;
    for i in s.len { b.cfg_buf[off + i] = s[i]; }
    b.cfg_len = b.cfg_len + s.len;
    return off, s.len, true;
}

fn add(b: HttpBatch&, method: const u8[:], url: const u8[:], req_body: const u8[:],
       ctype: const u8[:], extra_hdrs: const u8[:] = "", ca_file: const u8[:] = "",
       client_cert: const u8[:] = "", client_key: const u8[:] = "") {
    if b.count >= HTTP_BATCH_MAX {
        b.overflow = true;
        return;
    }
    let idx = b.count;
    b.count++;

    if method.len == 0 || has_ctl_or_crlf(method) { batch_set_pre_err(b, idx, "invalid method"); return; }
    if has_ctl_or_crlf(ctype) { batch_set_pre_err(b, idx, "invalid content-type"); return; }
    if has_ctl_or_crlf(ca_file) { batch_set_pre_err(b, idx, "invalid ca_file"); return; }
    if has_ctl_or_crlf(client_cert) || has_ctl_or_crlf(client_key) {
        batch_set_pre_err(b, idx, "invalid client cert/key path");
        return;
    }
    if !validate_extra_hdrs(extra_hdrs) { batch_set_pre_err(b, idx, "invalid extra headers"); return; }

    let pu, perr, pok = parse_http_url(url);
    if !pok { batch_set_pre_err(b, idx, perr); return; }

    let host = url[pu.host_off .. pu.host_off + pu.host_len];
    let target = url[pu.path_off .. pu.path_off + pu.path_len];
    var host_hdr: u8[>..] = [];
    build_host_hdr(pu, host, host_hdr);

    var req: u8[>..] = [];
    build_wire_request(method, target, host_hdr[..], req_body, ctype, extra_hdrs, false, req);
    if b.wire_total + req.len > HTTP_BATCH_WIRE_CAP {
        batch_set_pre_err(b, idx, "batch wire buffer full");
        return;
    }

    let hoff, hlen, hok = batch_push_cfg(b, host);
    let coff, clen, cok = batch_push_cfg(b, ca_file);
    let xoff, xlen, xok = batch_push_cfg(b, client_cert);
    let koff, klen, kok = batch_push_cfg(b, client_key);
    if !hok || !cok || !xok || !kok {
        batch_set_pre_err(b, idx, "batch config buffer full");
        return;
    }

    b.is_tls[idx] = pu.is_tls;
    b.is_head[idx] = method == "HEAD";
    b.has_pre_err[idx] = false;
    b.port[idx] = pu.port;
    b.host_off[idx] = hoff; b.host_len[idx] = hlen;
    b.ca_off[idx] = coff; b.ca_len[idx] = clen;
    b.cert_off[idx] = xoff; b.cert_len[idx] = xlen;
    b.key_off[idx] = koff; b.key_len[idx] = klen;

    b.wire_off[idx] = b.wire_total;
    b.wire_len[idx] = req.len;
    for i in req.len { b.wire_buf[b.wire_total + i] = req[i]; }
    b.wire_total = b.wire_total + req.len;
}

fn push_u16_le(out: u8[>..]&, v: i64) {
    out.push((v & 0xff) as! u8);
    out.push(((v >> 8) & 0xff) as! u8);
}

fn push_u32_le(out: u8[>..]&, v: i64) {
    out.push((v & 0xff) as! u8);
    out.push(((v >> 8) & 0xff) as! u8);
    out.push(((v >> 16) & 0xff) as! u8);
    out.push(((v >> 24) & 0xff) as! u8);
}

fn read_i64_le(buf: const u8[:], off: i64) -> i64 {
    var v: u64 = 0;
    for i in 8 {
        v = v | ((buf[off + i] as! u64) << ((i * 8) as! u64));
    }
    return v as! i64;
}

fn run(b: HttpBatch&, out: u8[>..]&, timeout_ms: i32 = 5000) -> bool {
    if b.overflow { return false; }
    if b.count == 0 { return true; }

    var spec: u8[>..] = [];
    spec.push(b.count as! u8);
    for i in b.count {
        var flags: u8 = 0;
        if b.is_tls[i] { flags = flags | 1; }
        if b.is_head[i] { flags = flags | 2; }
        if b.has_pre_err[i] { flags = flags | 4; }
        spec.push(flags);
        push_u16_le(spec, b.port[i]);

        push_u16_le(spec, b.host_len[i]);
        if b.host_len[i] > 0 { spec.append(b.cfg_buf[b.host_off[i] .. b.host_off[i] + b.host_len[i]]); }

        push_u16_le(spec, b.ca_len[i]);
        if b.ca_len[i] > 0 { spec.append(b.cfg_buf[b.ca_off[i] .. b.ca_off[i] + b.ca_len[i]]); }

        push_u16_le(spec, b.cert_len[i]);
        if b.cert_len[i] > 0 { spec.append(b.cfg_buf[b.cert_off[i] .. b.cert_off[i] + b.cert_len[i]]); }

        push_u16_le(spec, b.key_len[i]);
        if b.key_len[i] > 0 { spec.append(b.cfg_buf[b.key_off[i] .. b.key_off[i] + b.key_len[i]]); }

        push_u32_le(spec, b.wire_len[i]);
        if b.wire_len[i] > 0 { spec.append(b.wire_buf[b.wire_off[i] .. b.wire_off[i] + b.wire_len[i]]); }
    }

    var meta: u8[2816] = [0; 2816];
    let rc = hsock_batch_run(spec[..], out, meta[..], timeout_ms);
    for i in b.count {
        let m = i * HTTP_BATCH_META_STRIDE;
        var r = resp_empty();
        if meta[m + 40] == 1 {
            r.status = read_i64_le(meta[..], m + 0);
            r.hdr_off = read_i64_le(meta[..], m + 8);
            r.hdr_len = read_i64_le(meta[..], m + 16);
            r.body_off = read_i64_le(meta[..], m + 24);
            r.body_len = read_i64_le(meta[..], m + 32);
        } else {
            let elen = meta[m + 41] as! i64;
            let n = if elen > 128 { 128 } else { elen };
            for k in n { r.err_buf[k] = meta[m + 48 + k]; }
            r.err_len = n;
        }
        b.resps[i] = r;
    }
    return rc == 1;
}

fn resp(b: HttpBatch&, idx: i64) -> HttpResp {
    if idx < 0 || idx >= b.count { return resp_err("invalid batch index"); }
    return b.resps[idx];
}

// --- Retry Policy with Exponential Backoff, Retry-After, and Deadline Budget ---

struct RetryCfg {
    max_attempts: i64,
    base_backoff_ms: i32,
    max_backoff_ms: i32,
    retry_on_429: bool,
    retry_on_5xx: bool,
    retry_non_idempotent: bool,
}

inline fn retry_cfg_default() -> RetryCfg {
    return RetryCfg {
        max_attempts: 3,
        base_backoff_ms: 50,
        max_backoff_ms: 2000,
        retry_on_429: true,
        retry_on_5xx: true,
        retry_non_idempotent: false,
    };
}

fn is_idempotent_method(method: const u8[:]) -> bool {
    return ascii_eq_ci(method, "GET") || ascii_eq_ci(method, "HEAD")
        || ascii_eq_ci(method, "PUT") || ascii_eq_ci(method, "DELETE")
        || ascii_eq_ci(method, "OPTIONS") || ascii_eq_ci(method, "TRACE");
}

fn is_permanent_client_err(msg: const u8[:]) -> bool {
    if msg.len >= 7 && msg[..7] == "invalid" { return true; }
    if msg == "url must start with http:// or https://" { return true; }
    if msg == "empty host" || msg == "too many redirects" { return true; }
    if msg == "tls certificate verification failed" || msg == "tls ca load failed"
    || msg == "tls client cert/key load failed" || msg == "tls unavailable (libssl.so.3 not found)" {
        return true;
    }
    return false;
}

fn compute_retry_wait_ms(cfg: RetryCfg&, attempt: i64, resp: HttpResp&, ok: bool, buf: const u8[:]) -> i64 {
    if ok {
        let ra_v, has_ra = resp.header(buf, "Retry-After");
        if has_ra {
            let secs, ra_ok = parse_int(ra_v);
            if ra_ok && secs >= 0 {
                return secs * 1000;
            }
        }
    }
    var w: i64 = if cfg.base_backoff_ms > 0 { cfg.base_backoff_ms } else { 0 };
    let max_b: i64 = if cfg.max_backoff_ms > 0 { cfg.max_backoff_ms } else { w };
    var k: i64 = 0;
    while k < attempt && w < max_b {
        w = w * 2;
        k++;
    }
    if max_b > 0 && w > max_b { w = max_b; }
    return w;
}

fn should_retry_resp(cfg: RetryCfg&, resp: HttpResp&, ok: bool) -> bool {
    if !ok { return !is_permanent_client_err(resp.error()); }
    if resp.status == 429 && cfg.retry_on_429 { return true; }
    if resp.status >= 500 && resp.status <= 599 && cfg.retry_on_5xx { return true; }
    return false;
}

fn http_req_retry(method: const u8[:], url: const u8[:], req_body: const u8[:], ctype: const u8[:],
                  out: u8[>..]&, cfg: RetryCfg, extra_hdrs: const u8[:] = "",
                  timeout_ms: i32 = 5000, max_redirects: i64 = 5, ca_file: const u8[:] = "",
                  client_cert: const u8[:] = "", client_key: const u8[:] = "") -> HttpResp, bool {
    let allow_retry = is_idempotent_method(method) || cfg.retry_non_idempotent;
    let attempts = if !allow_retry || cfg.max_attempts < 1 { 1 } else { cfg.max_attempts };
    let deadline_ms = if timeout_ms > 0 { hsock_now_ms() + timeout_ms } else { 0 };

    var last_resp = resp_empty();
    var last_ok = false;
    for attempt in attempts {
        var req_to = timeout_ms;
        if timeout_ms > 0 {
            let rem = deadline_ms - hsock_now_ms();
            if rem <= 0 {
                if attempt == 0 { return resp_err("retry deadline exceeded"), false; }
                return last_resp, last_ok;
            }
            req_to = rem as! i32;
        }

        let r, ok = http_request(
            method, url, req_body, ctype, out, extra_hdrs, req_to,
            max_redirects, ca_file, client_cert, client_key,
        );
        last_resp = r;
        last_ok = ok;
        if !should_retry_resp(cfg, last_resp, last_ok) || attempt + 1 >= attempts {
            return last_resp, last_ok;
        }
        let wait_ms = compute_retry_wait_ms(cfg, attempt, last_resp, last_ok, out[..]);
        if timeout_ms > 0 {
            let rem = deadline_ms - hsock_now_ms();
            if rem <= 0 || wait_ms >= rem {
                return last_resp, last_ok;
            }
        }
        if wait_ms > 0 { hsock_sleep_ms(wait_ms as! i32); }
    }
    return last_resp, last_ok;
}

fn pool_req_retry(p: HttpPool&, method: const u8[:], url: const u8[:], req_body: const u8[:], ctype: const u8[:],
                  out: u8[>..]&, cfg: RetryCfg, extra_hdrs: const u8[:] = "",
                  timeout_ms: i32 = 5000, max_redirects: i64 = 5, ca_file: const u8[:] = "",
                  client_cert: const u8[:] = "", client_key: const u8[:] = "") -> HttpResp, bool {
    let allow_retry = is_idempotent_method(method) || cfg.retry_non_idempotent;
    let attempts = if !allow_retry || cfg.max_attempts < 1 { 1 } else { cfg.max_attempts };
    let deadline_ms = if timeout_ms > 0 { hsock_now_ms() + timeout_ms } else { 0 };

    var last_resp = resp_empty();
    var last_ok = false;
    for attempt in attempts {
        var req_to = timeout_ms;
        if timeout_ms > 0 {
            let rem = deadline_ms - hsock_now_ms();
            if rem <= 0 {
                if attempt == 0 { return resp_err("retry deadline exceeded"), false; }
                return last_resp, last_ok;
            }
            req_to = rem as! i32;
        }

        let r, ok = pool_req(
            p, method, url, req_body, ctype, out, extra_hdrs, req_to,
            max_redirects, ca_file, client_cert, client_key,
        );
        last_resp = r;
        last_ok = ok;
        if !should_retry_resp(cfg, last_resp, last_ok) || attempt + 1 >= attempts {
            return last_resp, last_ok;
        }
        let wait_ms = compute_retry_wait_ms(cfg, attempt, last_resp, last_ok, out[..]);
        if timeout_ms > 0 {
            let rem = deadline_ms - hsock_now_ms();
            if rem <= 0 || wait_ms >= rem {
                return last_resp, last_ok;
            }
        }
        if wait_ms > 0 { hsock_sleep_ms(wait_ms as! i32); }
    }
    return last_resp, last_ok;
}

// --- Circuit Breaker (Closed -> Open -> HalfOpen -> Closed) ---

const CB_CLOSED: i64 = 0;
const CB_OPEN: i64 = 1;
const CB_HALF_OPEN: i64 = 2;

struct CircuitBreaker {
    state: i64,
    fail_count: i64,
    fail_threshold: i64,
    reset_timeout_ms: i64,
    opened_at_ms: i64,
    half_open_in_flight: bool,
}

fn cb_new(fail_threshold: i64 = 5, reset_timeout_ms: i64 = 10000) -> CircuitBreaker {
    let thresh = if fail_threshold < 1 { 1 } else { fail_threshold };
    let rto = if reset_timeout_ms < 0 { 0 } else { reset_timeout_ms };
    return CircuitBreaker {
        state: CB_CLOSED,
        fail_count: 0,
        fail_threshold: thresh,
        reset_timeout_ms: rto,
        opened_at_ms: 0,
        half_open_in_flight: false,
    };
}

fn cb_refresh_state(cb: CircuitBreaker&) {
    if cb.state == CB_OPEN && (hsock_now_ms() - cb.opened_at_ms) >= cb.reset_timeout_ms {
        cb.state = CB_HALF_OPEN;
        cb.half_open_in_flight = false;
    }
}

fn cb_state(cb: CircuitBreaker&) -> i64 {
    cb_refresh_state(cb);
    return cb.state;
}

fn cb_allow(cb: CircuitBreaker&) -> bool {
    cb_refresh_state(cb);
    if cb.state == CB_CLOSED { return true; }
    if cb.state == CB_OPEN { return false; }
    if cb.half_open_in_flight { return false; }
    cb.half_open_in_flight = true;
    return true;
}

fn cb_record_ok(cb: CircuitBreaker&) {
    cb.state = CB_CLOSED;
    cb.fail_count = 0;
    cb.half_open_in_flight = false;
}

fn cb_record_fail(cb: CircuitBreaker&) {
    if cb.state == CB_HALF_OPEN {
        cb.state = CB_OPEN;
        cb.opened_at_ms = hsock_now_ms();
        cb.half_open_in_flight = false;
        return;
    }
    if cb.state == CB_CLOSED {
        cb.fail_count++;
        if cb.fail_count >= cb.fail_threshold {
            cb.state = CB_OPEN;
            cb.opened_at_ms = hsock_now_ms();
        }
    }
}

// --- Outbound Multipart Form-Data Builder (RFC 7578) ---

struct Multipart {
    buf: u8[>..]&,
    start: i64,
    boundary: u8[48],
    boundary_len: i64,
    finished: bool,
    body_len: i64,
}

fn mp_append_sanitized(out: u8[>..]&, s: const u8[:]) {
    for ch in s {
        if ch == '"' || ch == '\r' || ch == '\n' || ch == 0 {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
}

fn mp_append_clean_ctype(out: u8[>..]&, ctype: const u8[:]) {
    if ctype.len == 0 {
        out.append("application/octet-stream");
        return;
    }
    for ch in ctype {
        if ch == '\r' || ch == '\n' || ch == 0 {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
}

fn multipart_new(buf: u8[>..]&) -> Multipart {
    var raw: u8[16] = [0; 16];
    if !random_bytes(raw[..]) {
        var v: u64 = (hsock_now_ms() as! u64) ^ 0x9e3779b97f4a7c15;
        for i in 16 {
            v = v * 6364136223846793005 + 1442695040888963407;
            raw[i] = ((v >> 56) & 0xff) as! u8;
        }
    }
    var b: u8[48] = [0; 48];
    let pfx = "----HonkBoundary";
    for i in pfx.len { b[i] = pfx[i]; }
    let hx = "0123456789abcdef";
    var pos = pfx.len;
    for i in 16 {
        let byte = raw[i];
        b[pos] = hx[((byte >> 4) & 15) as! i64];
        b[pos + 1] = hx[(byte & 15) as! i64];
        pos += 2;
    }
    return Multipart {
        buf: buf,
        start: buf.len,
        boundary: b,
        boundary_len: pos,
        finished: false,
        body_len: 0,
    };
}

fn mp_field(mp: Multipart&, name: const u8[:], val: const u8[:]) {
    if mp.finished { return; }
    mp.buf.append("--");
    mp.buf.append(mp.boundary[..mp.boundary_len]);
    mp.buf.append("\r\nContent-Disposition: form-data; name=\"");
    mp_append_sanitized(mp.buf, name);
    mp.buf.append("\"\r\n\r\n");
    mp.buf.append(val);
    mp.buf.append("\r\n");
}

fn mp_file(mp: Multipart&, name: const u8[:], filename: const u8[:], ctype: const u8[:], data: const u8[:]) {
    if mp.finished { return; }
    mp.buf.append("--");
    mp.buf.append(mp.boundary[..mp.boundary_len]);
    mp.buf.append("\r\nContent-Disposition: form-data; name=\"");
    mp_append_sanitized(mp.buf, name);
    mp.buf.append("\"; filename=\"");
    mp_append_sanitized(mp.buf, filename);
    mp.buf.append("\"\r\nContent-Type: ");
    mp_append_clean_ctype(mp.buf, ctype);
    mp.buf.append("\r\n\r\n");
    mp.buf.append(data);
    mp.buf.append("\r\n");
}

fn mp_finish(mp: Multipart&, ctype_out: u8[>..]&) -> const u8[:], const u8[:] {
    if !mp.finished {
        mp.buf.append("--");
        mp.buf.append(mp.boundary[..mp.boundary_len]);
        mp.buf.append("--\r\n");
        mp.finished = true;
        mp.body_len = mp.buf.len - mp.start;
    }
    let cstart = ctype_out.len;
    ctype_out.append("multipart/form-data; boundary=");
    ctype_out.append(mp.boundary[..mp.boundary_len]);
    return mp.buf[mp.start .. mp.start + mp.body_len], ctype_out[cstart..];
}

fn http_post_multipart(url: const u8[:], mp: Multipart&, out: u8[>..]&,
                       extra_hdrs: const u8[:] = "", timeout_ms: i32 = 10000,
                       ca_file: const u8[:] = "") -> HttpResp, bool {
    var ctype_buf: u8[>..] = [];
    let body_slice, ctype_slice = mp_finish(mp, ctype_buf);
    return http_request("POST", url, body_slice, ctype_slice, out, extra_hdrs, timeout_ms, 5, ca_file);
}

fn pool_post_multipart(p: HttpPool&, url: const u8[:], mp: Multipart&, out: u8[>..]&,
                       extra_hdrs: const u8[:] = "", timeout_ms: i32 = 10000,
                       ca_file: const u8[:] = "", client_cert: const u8[:] = "",
                       client_key: const u8[:] = "") -> HttpResp, bool {
    var ctype_buf: u8[>..] = [];
    let body_slice, ctype_slice = mp_finish(mp, ctype_buf);
    return pool_req(p, "POST", url, body_slice, ctype_slice, out, extra_hdrs, timeout_ms, 5, ca_file, client_cert, client_key);
}
