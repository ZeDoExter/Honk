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

extern fn hsock_connect_tcp(host: const u8[:], port: i32, timeout_ms: i32) -> i32;
extern fn hsock_connect_unix(path: const u8[:], timeout_ms: i32) -> i32;
extern fn hsock_send_all(fd: i32, data: const u8[:], timeout_ms: i32) -> i64;
extern fn hsock_recv_some(fd: i32, out: u8[>..]&, max_bytes: i64, timeout_ms: i32) -> i64;
extern fn hsock_close(fd: i32) -> i32;
extern fn hsock_tls_upgrade(fd: i32, host: const u8[:], ca_file: const u8[:], verify_mode: i32, timeout_ms: i32) -> i64;
extern fn hsock_tls_err() -> i32;
extern fn hsock_tls_send_all(handle: i64, data: const u8[:], timeout_ms: i32) -> i64;
extern fn hsock_tls_recv_some(handle: i64, out: u8[>..]&, max_bytes: i64, timeout_ms: i32) -> i64;
extern fn hsock_tls_close(handle: i64) -> i32;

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

fn has_chunked_token(val: const u8[:]) -> bool {
    var i: i64 = 0;
    while i < val.len {
        while i < val.len && (val[i] == ' ' || val[i] == '\t' || val[i] == ',') { i++; }
        let s = i;
        while i < val.len && val[i] != ',' { i++; }
        var e = i;
        while e > s && (val[e - 1] == ' ' || val[e - 1] == '\t') { e--; }
        if ascii_eq_ci(val[s..e], "chunked") { return true; }
    }
    return false;
}

// --- single HTTP/1.1 exchange over an already-connected fd ---

fn http_exchange_fd(fd: i32, tls: i64, method: const u8[:], target: const u8[:], host_hdr: const u8[:],
                    req_body: const u8[:], ctype: const u8[:], extra_hdrs: const u8[:],
                    out: u8[>..]&, timeout_ms: i32) -> HttpResp, bool {
    var req: u8[>..] = [];
    req.append(method);
    req.push(' ');
    if target.len == 0 {
        req.push('/');
    } else if target[0] != '/' {
        req.push('/');
        req.append(target);
    } else {
        req.append(target);
    }
    req.append(" HTTP/1.1\r\nHost: ");
    req.append(host_hdr);
    req.append("\r\nConnection: close\r\n");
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

    let sent = if tls != 0 {
        hsock_tls_send_all(tls, req[..], timeout_ms)
    } else {
        hsock_send_all(fd, req[..], timeout_ms)
    };
    if sent != req.len {
        return resp_err("send request failed"), false;
    }

    var sb = SockBuf { fd: fd, tls: tls, timeout_ms: timeout_ms, rx: [0; 4096], pos: 0, len: 0 };

    // Read status line: `HTTP/1.x NNN ...`
    var sl_buf: u8[>..] = [];
    let sl, sl_ok = sb_read_line(sb, sl_buf, 4096);
    if !sl_ok || sl.len < 12 || sl[..7] != "HTTP/1." || sl[8] != ' ' {
        return resp_err("invalid status line"), false;
    }
    let code, cok = parse_int(sl[9..12]);
    if !cok || code < 100 || code > 599 {
        return resp_err("invalid status code"), false;
    }

    // Read headers until empty line, storing normalized `Name: Value\r\n` lines in `out`.
    let hdr_off = out.len;
    var hdr_total: i64 = 0;
    while true {
        var lb: u8[>..] = [];
        let line, lok = sb_read_line(sb, lb, 8192);
        if !lok { return resp_err("incomplete response headers"), false; }
        if line.len == 0 { break; }
        hdr_total = hdr_total + line.len + 2;
        if hdr_total > HTTP_MAX_HDR { return resp_err("response headers too large"), false; }
        out.append(line);
        out.append("\r\n");
    }
    let hdr_len = out.len - hdr_off;

    var resp = resp_empty();
    resp.status = code;
    resp.hdr_off = hdr_off;
    resp.hdr_len = hdr_len;

    // RFC 9112 §6.3: HEAD, 1xx, 204, 304 never carry a body.
    if method == "HEAD" || (code >= 100 && code < 200) || code == 204 || code == 304 {
        return resp, true;
    }

    let te_v, has_te = resp.header(out[..], "Transfer-Encoding");
    let cl_v, has_cl = resp.header(out[..], "Content-Length");
    if has_te && has_cl {
        return resp_err("conflicting Transfer-Encoding and Content-Length"), false;
    }

    let body_off = out.len;
    if has_te {
        if !has_chunked_token(te_v) {
            return resp_err("unsupported Transfer-Encoding"), false;
        }
        var total_body: i64 = 0;
        while true {
            var cb: u8[>..] = [];
            let cline, clok = sb_read_line(sb, cb, 1024);
            if !clok { return resp_err("truncated chunk header"), false; }
            let csz, hok = parse_hex_size(cline);
            if !hok || csz < 0 || total_body + csz > HTTP_MAX_BODY {
                return resp_err("invalid or oversized chunk"), false;
            }
            if csz == 0 {
                // Consume optional trailers until empty line.
                var tr_bytes: i64 = 0;
                while tr_bytes <= 16384 {
                    var tb: u8[>..] = [];
                    let tline, tok = sb_read_line(sb, tb, 4096);
                    if !tok { return resp_err("truncated chunk trailer"), false; }
                    if tline.len == 0 { break; }
                    tr_bytes = tr_bytes + tline.len + 2;
                }
                break;
            }
            if !sb_read_exact(sb, csz, out) { return resp_err("truncated chunk data"), false; }
            var crlf: u8[>..] = [];
            if !sb_read_exact(sb, 2, crlf) || crlf[0] != '\r' || crlf[1] != '\n' {
                return resp_err("missing chunk CRLF"), false;
            }
            total_body = total_body + csz;
        }
    } else if has_cl {
        let clen, cl_ok = parse_int(cl_v);
        if !cl_ok || clen < 0 || clen > HTTP_MAX_BODY {
            return resp_err("invalid or oversized Content-Length"), false;
        }
        if clen > 0 && !sb_read_exact(sb, clen, out) {
            return resp_err("truncated response body"), false;
        }
    } else {
        // EOF-delimited body (`Connection: close`).
        var total_body: i64 = 0;
        if sb.len > sb.pos {
            let avail = sb.len - sb.pos;
            if avail > HTTP_MAX_BODY { return resp_err("response body too large"), false; }
            out.append(sb.rx[sb.pos .. sb.len]);
            total_body = avail;
            sb.pos = sb.len;
        }
        while true {
            let n = sb_fill(sb);
            if n == 0 { break; }
            if n < 0 { return resp_err("read body failed"), false; }
            if total_body + n > HTTP_MAX_BODY { return resp_err("response body too large"), false; }
            out.append(sb.rx[..n]);
            total_body = total_body + n;
            sb.pos = n;
        }
    }

    resp.body_off = body_off;
    resp.body_len = out.len - body_off;
    return resp, true;
}

// --- public request API ---

// Perform an HTTP/1.1 or HTTPS request over TCP with optional redirect following
// (`301/302/303/307/308`). Strips `Authorization` / `Cookie` on cross-origin
// (host, port, or scheme) redirects. `https://` enforces TLS 1.2+ with strict
// CA + hostname/IP verification (`ca_file == ""` uses OS default CA store).
fn http_request(method: const u8[:], url: const u8[:], req_body: const u8[:], ctype: const u8[:],
                out: u8[>..]&, extra_hdrs: const u8[:] = "", timeout_ms: i32 = 5000,
                max_redirects: i64 = 5, ca_file: const u8[:] = "") -> HttpResp, bool {
    if method.len == 0 || has_ctl_or_crlf(method) { return resp_err("invalid method"), false; }
    if has_ctl_or_crlf(ctype) { return resp_err("invalid content-type"), false; }
    if has_ctl_or_crlf(ca_file) { return resp_err("invalid ca_file"), false; }
    if !validate_extra_hdrs(extra_hdrs) { return resp_err("invalid extra headers"), false; }

    var cur_url: u8[>..] = [];
    cur_url.append(url);
    var cur_method: u8[>..] = [];
    cur_method.append(method);
    var cur_hdrs: u8[>..] = [];
    cur_hdrs.append(extra_hdrs);
    var cur_ctype: u8[>..] = [];
    cur_ctype.append(ctype);
    var send_body = true;

    var hops: i64 = 0;
    while true {
        let pu, perr, pok = parse_http_url(cur_url[..]);
        if !pok { return resp_err(perr), false; }
        let host = cur_url[pu.host_off .. pu.host_off + pu.host_len];
        let target = cur_url[pu.path_off .. pu.path_off + pu.path_len];

        var host_hdr: u8[>..] = [];
        if pu.bracket_v6 { host_hdr.push('['); }
        host_hdr.append(host);
        if pu.bracket_v6 { host_hdr.push(']'); }
        if pu.has_explicit_port {
            host_hdr.push(':');
            format(host_hdr, pu.port as! i64);
        }

        let fd = hsock_connect_tcp(host, pu.port, timeout_ms);
        if fd < 0 { return resp_err("connect failed"), false; }

        var tls: i64 = 0;
        if pu.is_tls {
            tls = hsock_tls_upgrade(fd, host, ca_file, 1, timeout_ms);
            if tls == 0 {
                let te = hsock_tls_err();
                hsock_close(fd);
                if te == 1 { return resp_err("tls unavailable (libssl.so.3 not found)"), false; }
                if te == 2 { return resp_err("tls ca load failed"), false; }
                if te == 4 { return resp_err("tls certificate verification failed"), false; }
                return resp_err("tls handshake failed"), false;
            }
        }

        let saved_out_len = out.len;
        let body_to_send = if send_body { req_body } else { "" };
        let resp, rok = http_exchange_fd(
            fd, tls, cur_method[..], target, host_hdr[..],
            body_to_send, cur_ctype[..], cur_hdrs[..], out, timeout_ms,
        );
        if tls != 0 { hsock_tls_close(tls); }
        hsock_close(fd);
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

        // Resolve relative vs absolute Location into `next_url`.
        var next_url: u8[>..] = [];
        var same_origin = false;
        if loc[0] == '/' {
            if pu.is_tls { next_url.append("https://"); } else { next_url.append("http://"); }
            next_url.append(host_hdr[..]);
            next_url.append(loc);
            same_origin = true;
        } else {
            let npu, nerr, npok = parse_http_url(loc);
            if !npok { return resp_err(nerr), false; }
            next_url.append(loc);
            let nhost = loc[npu.host_off .. npu.host_off + npu.host_len];
            same_origin = npu.is_tls == pu.is_tls && ascii_eq_ci(nhost, host) && npu.port == pu.port;
        }

        if !same_origin && cur_hdrs.len > 0 {
            var filtered: u8[>..] = [];
            filter_cross_host_hdrs(cur_hdrs[..], filtered);
            var nh: u8[>..] = [];
            nh.append(filtered[..]);
            // Replace cur_hdrs contents in-place by rebuilding.
            var k: i64 = 0;
            var tmp_h: u8[>..] = [];
            while k < nh.len { tmp_h.push(nh[k]); k++; }
            // Keep filtered headers in a fresh slice copied via cur_hdrs reset trick:
            // reuse cur_hdrs only up to filtered len via separate loop var below.
            cur_hdrs = [];
            cur_hdrs.append(tmp_h[..]);
        }

        if resp.status == 303 || ((resp.status == 301 || resp.status == 302) && cur_method[..] == "POST") {
            cur_method = [];
            cur_method.append("GET");
            cur_ctype = [];
            send_body = false;
        }

        cur_url = [];
        cur_url.append(next_url[..]);
        // Discard redirect response bytes? Goose builders don't truncate mid-scope;
        // final HttpResp offsets point cleanly at the final response appended to `out`.
        let _ = saved_out_len;
        hops++;
    }
    return resp_err("unreachable"), false;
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
