// honk_grpc.goose -- opt-in zero-alloc Unary gRPC + Protobuf wire helpers over HTTP/2.
//
// Usage:
//   import honk from "..";
//   import honk_tls from "../tls";
//   import honk_grpc from "../grpc";
//
// Pairs with honk_tls (TLS ALPN `h2` or cleartext `h2c` prior-knowledge) and
// honk_h2.c RFC 9113 response trailers (`X-Honk-Trailer-Grpc-Status`,
// `X-Honk-Trailer-Grpc-Message`).

namespace honk_grpc;

import std;
import honk from "..";

const GRPC_OK: i64 = 0;
const GRPC_CANCELLED: i64 = 1;
const GRPC_UNKNOWN: i64 = 2;
const GRPC_INVALID_ARGUMENT: i64 = 3;
const GRPC_DEADLINE_EXCEEDED: i64 = 4;
const GRPC_NOT_FOUND: i64 = 5;
const GRPC_PERMISSION_DENIED: i64 = 7;
const GRPC_INTERNAL: i64 = 13;
const GRPC_UNAVAILABLE: i64 = 14;
const GRPC_UNAUTHENTICATED: i64 = 16;

const PB_WIRE_VARINT: i64 = 0;
const PB_WIRE_I64: i64 = 1;
const PB_WIRE_LEN: i64 = 2;
const PB_WIRE_I32: i64 = 5;

inline fn grpc_eq_ci(a: u8, b: u8) -> bool {
    if a == b { return true; }
    return ascii::is_alpha(a) && (a | 32) == (b | 32);
}

inline fn is_grpc_content_type(ct: const u8[:]) -> bool {
    let want = "application/grpc";
    if ct.len < want.len { return false; }
    for i in want.len {
        if !grpc_eq_ci(ct[i], want[i]) { return false; }
    }
    if ct.len == want.len { return true; }
    let nx = ct[want.len];
    return nx == '+' || nx == ';' || nx == ' ' || nx == '\t';
}

// Decode a 5-byte gRPC length-prefixed frame: [u8 compressed][be32 len][payload].
fn grpc_decode_frame(body: const u8[:]) -> const u8[:], bool, bool {
    if body.len < 5 {
        return body[..0], false, false;
    }
    let comp = body[0];
    if comp != 0 && comp != 1 {
        return body[..0], false, false;
    }
    let mlen: i64 = ((body[1] as! i64) << 24)
                  | ((body[2] as! i64) << 16)
                  | ((body[3] as! i64) << 8)
                  | (body[4] as! i64);
    if mlen < 0 || 5 + mlen != body.len {
        return body[..0], false, false;
    }
    return body[5 .. 5 + mlen], comp != 0, true;
}

// Stage a successful unary gRPC response ([0][be32 len][payload] + trailer grpc-status: 0).
fn grpc_ok(app: honk::Ctx&, payload_bytes: const u8[:]) {
    let start = app.res.len;
    let n = payload_bytes.len;
    app.res.push(0);
    app.res.push(((n >> 24) & 0xff) as! u8);
    app.res.push(((n >> 16) & 0xff) as! u8);
    app.res.push(((n >> 8) & 0xff) as! u8);
    app.res.push((n & 0xff) as! u8);
    app.res.append(payload_bytes);
    app.status = 200;
    app.ctype = "application/grpc";
    app.resp_body = app.res[start..];
    app.set_header("X-Honk-Trailer-Grpc-Status", "0");
    app.responded = true;
}

// Stage a gRPC error response (Trailers-Only or 0-byte body + grpc-status & percent-encoded grpc-message).
fn grpc_err(app: honk::Ctx&, code: i64, message: const u8[:]) {
    let sstart = app.tmp.len;
    format(app.tmp, code);
    let status_val = app.tmp[sstart..];

    let hex = "0123456789ABCDEF";
    let mstart = app.tmp.len;
    for b in message {
        if b >= 0x20 && b <= 0x7e && b != '%' {
            app.tmp.push(b);
        } else {
            app.tmp.push('%');
            app.tmp.push(hex[(b >> 4) & 0x0f]);
            app.tmp.push(hex[b & 0x0f]);
        }
    }
    let msg_val = app.tmp[mstart..];

    app.status = 200;
    app.ctype = "application/grpc";
    app.resp_body = "";
    app.set_header("X-Honk-Trailer-Grpc-Status", status_val);
    if msg_val.len > 0 {
        app.set_header("X-Honk-Trailer-Grpc-Message", msg_val);
    }
    app.responded = true;
}

// Unary gRPC route matcher: matches POST <service_method_path> with Content-Type: application/grpc*,
// decodes the 5-byte gRPC frame, and passes the raw Protobuf request bytes to F(req_bytes).
inline fn grpc<F>(app: honk::Ctx&, service_method_path: const u8[:]) {
    if app.handled { return; }
    if app.path != service_method_path { return; }
    app.path_matched = true;
    if app.method != "POST" { return; }
    let ct, ct_ok = app.header("Content-Type");
    if !ct_ok || !is_grpc_content_type(ct) { return; }

    let req_bytes, compressed, ok = grpc_decode_frame(app.body);
    if !ok {
        grpc_err(app, GRPC_INVALID_ARGUMENT, "invalid gRPC frame");
        app.handled = true;
        return;
    }
    if compressed {
        grpc_err(app, GRPC_INVALID_ARGUMENT, "compressed gRPC frames not supported");
        app.handled = true;
        return;
    }
    F(req_bytes);
    app.handled = true;
}

// --- Zero-alloc Protobuf Wire Helpers ---

fn pb_write_varint(out: u8[>..]&, val: u64) {
    var v = val;
    loop {
        let b = (v & 0x7f) as! u8;
        v = v >> 7;
        if v == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}

inline fn pb_write_tag(out: u8[>..]&, field_num: i64, wire_type: i64) {
    let key = ((field_num as! u64) << 3) | ((wire_type & 7) as! u64);
    pb_write_varint(out, key);
}

inline fn pb_write_bytes(out: u8[>..]&, field_num: i64, data: const u8[:]) {
    pb_write_tag(out, field_num, PB_WIRE_LEN);
    pb_write_varint(out, data.len as! u64);
    out.append(data);
}

inline fn pb_write_str(out: u8[>..]&, field_num: i64, s: const u8[:]) {
    pb_write_bytes(out, field_num, s);
}

fn pb_read_varint(buf: const u8[:], pos: i64&) -> u64, bool {
    var p = pos;
    if p < 0 { return 0, false; }
    var res: u64 = 0;
    var shift: u64 = 0;
    while p < buf.len && shift < 64 {
        let b = buf[p];
        p++;
        if shift == 63 && b > 1 { return 0, false; }
        res = res | (((b & 0x7f) as! u64) << shift);
        if (b & 0x80) == 0 {
            pos = p;
            return res, true;
        }
        shift += 7;
    }
    return 0, false;
}

fn pb_read_tag(buf: const u8[:], pos: i64&) -> i64, i64, bool {
    let v, ok = pb_read_varint(buf, pos);
    if !ok || v == 0 { return 0, 0, false; }
    let field_num = (v >> 3) as! i64;
    let wire_type = (v & 7) as! i64;
    if field_num <= 0 { return 0, 0, false; }
    return field_num, wire_type, true;
}

fn pb_read_bytes(buf: const u8[:], pos: i64&) -> const u8[:], bool {
    let n_u, ok = pb_read_varint(buf, pos);
    if !ok || pos < 0 || pos > buf.len {
        return buf[..0], false;
    }
    let rem = (buf.len - pos) as! u64;
    if n_u > rem {
        return buf[..0], false;
    }
    let n = n_u as! i64;
    let s = buf[pos .. pos + n];
    pos += n;
    return s, true;
}

fn pb_skip_field(buf: const u8[:], pos: i64&, wire_type: i64) -> bool {
    if wire_type == PB_WIRE_VARINT {
        let _, ok = pb_read_varint(buf, pos);
        return ok;
    }
    if wire_type == PB_WIRE_I64 {
        if pos < 0 || pos + 8 > buf.len { return false; }
        pos += 8;
        return true;
    }
    if wire_type == PB_WIRE_LEN {
        let _, ok = pb_read_bytes(buf, pos);
        return ok;
    }
    if wire_type == PB_WIRE_I32 {
        if pos < 0 || pos + 4 > buf.len { return false; }
        pos += 4;
        return true;
    }
    return false;
}
