// honk_util.goose -- pure-Goose web backend stdlib utilities (`honk::` namespace).
//
// Opt-in submodule (`import honk.src.honk_util.honk_util;`): 100% pure Goose,
// zero C dependencies beyond honk_net/stdlib, and zero bytes compiled into
// binaries that do not import it.
//
// Features:
//  - RFC 9562 UUID v4 (CSPRNG) and monotonic UUID v7 (Unix ms + CSPRNG) + is_uuid
//  - RFC 3339 timestamps (format_rfc3339, format_rfc3339_ms, parse_rfc3339 with leap/TZ)
//  - Lowercase hex_encode / case-insensitive hex_decode
//  - Webhook HMAC-SHA256 verification (GitHub sha256= & Stripe t=,v1= with replay tolerance)
//  - Magic-byte + UTF-8 MIME sniffer (detect_mime)
//  - RFC 3986 url_encode, url_decode_pct, and QueryBuilder

namespace honk;

import std;
import os;
import src.honk_net.honk_net;
import src.honk_auth.honk_auth;

// --- Hex encode / decode ---

inline fn util_hex_val(c: u8) -> i64 {
    if c >= '0' && c <= '9' { return c - '0'; }
    if c >= 'a' && c <= 'f' { return (c - 'a') as! i64 + 10; }
    if c >= 'A' && c <= 'F' { return (c - 'A') as! i64 + 10; }
    return -1;
}

// Lowercase hex-encode `src` into `out`. Returns slice of encoded chars.
fn hex_encode(src: const u8[:], out: u8[>..]&) -> const u8[:] {
    let hx = "0123456789abcdef";
    let start = out.len;
    for b in src {
        out.push(hx[((b >> 4) & 15) as! i64]);
        out.push(hx[(b & 15) as! i64]);
    }
    return out[start..];
}

// Case-insensitive hex-decode `hex_str` into `out`. Leaves `out` unchanged on error.
fn hex_decode(hex_str: const u8[:], out: u8[>..]&) -> const u8[:], bool {
    if (hex_str.len & 1) != 0 { return "", false; }
    var k: i64 = 0;
    while k < hex_str.len {
        if util_hex_val(hex_str[k]) < 0 { return "", false; }
        k++;
    }
    let start = out.len;
    var i: i64 = 0;
    while i < hex_str.len {
        let hi = util_hex_val(hex_str[i]);
        let lo = util_hex_val(hex_str[i + 1]);
        out.push(((hi << 4) | lo) as! u8);
        i += 2;
    }
    return out[start..], true;
}

// --- RFC 9562 UUID v4 / v7 ---

var g_uuid_v7_last_ms: i64 = 0;
var g_uuid_v7_seq: i64 = 0;

fn util_fill_random(buf: u8[:]) {
    if random_bytes(buf) { return; }
    var v: u64 = (honk_now_ns() as! u64) ^ ((honk_worker_id() as! u64) << 48) ^ 0x9e3779b97f4a7c15;
    for i in buf.len {
        v = v * 6364136223846793005 + 1442695040888963407;
        buf[i] = ((v >> 56) & 0xff) as! u8;
    }
}

fn util_format_uuid(b: const u8[:], out: u8[>..]&) -> const u8[:] {
    let hx = "0123456789abcdef";
    let start = out.len;
    for i in 16 {
        if i == 4 || i == 6 || i == 8 || i == 10 {
            out.push('-');
        }
        let v = b[i];
        out.push(hx[((v >> 4) & 15) as! i64]);
        out.push(hx[(v & 15) as! i64]);
    }
    return out[start..];
}

// Generate an RFC 9562 UUID v4 (36-char lowercase hyphenated) into `out`.
fn uuid_v4(out: u8[>..]&) -> const u8[:] {
    var b: u8[16] = [0; 16];
    util_fill_random(b[..]);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    return util_format_uuid(b[..], out);
}

// Generate a monotonic RFC 9562 UUID v7 (48-bit Unix ms + 12-bit rand_a + CSPRNG) into `out`.
fn uuid_v7(out: u8[>..]&) -> const u8[:] {
    var b: u8[16] = [0; 16];
    util_fill_random(b[6..16]);

    let raw_ms = time_ns() / 1000000;
    let now_ms = if raw_ms > 0 { raw_ms } else { 0 };
    if now_ms > g_uuid_v7_last_ms {
        g_uuid_v7_last_ms = now_ms;
        g_uuid_v7_seq = (((b[6] & 0x07) as! i64) << 8) | b[7];
    } else {
        g_uuid_v7_seq = g_uuid_v7_seq + 1;
        if g_uuid_v7_seq > 4095 {
            g_uuid_v7_last_ms = g_uuid_v7_last_ms + 1;
            g_uuid_v7_seq = (((b[6] & 0x07) as! i64) << 8) | b[7];
        }
    }

    let ms = g_uuid_v7_last_ms as! u64;
    b[0] = ((ms >> 40) & 0xff) as! u8;
    b[1] = ((ms >> 32) & 0xff) as! u8;
    b[2] = ((ms >> 24) & 0xff) as! u8;
    b[3] = ((ms >> 16) & 0xff) as! u8;
    b[4] = ((ms >> 8) & 0xff) as! u8;
    b[5] = (ms & 0xff) as! u8;
    b[6] = (0x70 | ((g_uuid_v7_seq >> 8) & 0x0f)) as! u8;
    b[7] = (g_uuid_v7_seq & 0xff) as! u8;
    b[8] = (b[8] & 0x3f) | 0x80;
    return util_format_uuid(b[..], out);
}

// Validate canonical 36-char hyphenated UUID syntax (8-4-4-4-12 hex).
fn is_uuid(s: const u8[:]) -> bool {
    if s.len != 36 { return false; }
    for i in 36 {
        if i == 8 || i == 13 || i == 18 || i == 23 {
            if s[i] != '-' { return false; }
        } else {
            if util_hex_val(s[i]) < 0 { return false; }
        }
    }
    return true;
}

// --- RFC 3339 timestamps (Howard Hinnant civil-from-days / days-from-civil) ---

inline fn util_floor_div(a: i64, b: i64) -> i64 {
    return (a - (a % b)) / b;
}

inline fn util_push_2d(out: u8[>..]&, v: i64) {
    out.push(('0' + ((v / 10) % 10)) as! u8);
    out.push(('0' + (v % 10)) as! u8);
}

inline fn util_push_3d(out: u8[>..]&, v: i64) {
    out.push(('0' + ((v / 100) % 10)) as! u8);
    out.push(('0' + ((v / 10) % 10)) as! u8);
    out.push(('0' + (v % 10)) as! u8);
}

inline fn util_push_4d(out: u8[>..]&, v: i64) {
    out.push(('0' + ((v / 1000) % 10)) as! u8);
    out.push(('0' + ((v / 100) % 10)) as! u8);
    out.push(('0' + ((v / 10) % 10)) as! u8);
    out.push(('0' + (v % 10)) as! u8);
}

fn util_append_rfc3339_body(unix_sec: i64, out: u8[>..]&) {
    let days = util_floor_div(unix_sec, 86400);
    let secs = unix_sec - days * 86400;
    let hh = secs / 3600;
    let mm = (secs % 3600) / 60;
    let ss = secs % 60;

    let z = days + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    var y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    var m = mp + 3;
    if mp >= 10 {
        m = mp - 9;
        y++;
    }

    if y >= 0 && y <= 9999 {
        util_push_4d(out, y);
    } else {
        format(out, y);
    }
    out.push('-');
    util_push_2d(out, m);
    out.push('-');
    util_push_2d(out, d);
    out.push('T');
    util_push_2d(out, hh);
    out.push(':');
    util_push_2d(out, mm);
    out.push(':');
    util_push_2d(out, ss);
}

// Format Unix seconds as UTC RFC 3339 ("YYYY-MM-DDTHH:MM:SSZ").
fn format_rfc3339(unix_sec: i64, out: u8[>..]&) -> const u8[:] {
    let start = out.len;
    util_append_rfc3339_body(unix_sec, out);
    out.push('Z');
    return out[start..];
}

// Format Unix milliseconds as UTC RFC 3339 ("YYYY-MM-DDTHH:MM:SS.sssZ").
fn format_rfc3339_ms(unix_ms: i64, out: u8[>..]&) -> const u8[:] {
    let start = out.len;
    let unix_sec = util_floor_div(unix_ms, 1000);
    let ms = unix_ms - unix_sec * 1000;
    util_append_rfc3339_body(unix_sec, out);
    out.push('.');
    util_push_3d(out, ms);
    out.push('Z');
    return out[start..];
}

inline fn util_parse_digits(s: const u8[:], pos: i64, n: i64) -> i64, bool {
    if pos + n > s.len { return 0, false; }
    var acc: i64 = 0;
    for i in n {
        let ch = s[pos + i];
        if ch < '0' || ch > '9' { return 0, false; }
        acc = acc * 10 + (ch - '0');
    }
    return acc, true;
}

inline fn util_is_leap_year(y: i64) -> bool {
    return (y % 4 == 0) && ((y % 100 != 0) || (y % 400 == 0));
}

fn util_days_in_month(y: i64, m: i64) -> i64 {
    if m == 2 { return if util_is_leap_year(y) { 29 } else { 28 }; }
    if m == 4 || m == 6 || m == 9 || m == 11 { return 30; }
    return 31;
}

// Parse RFC 3339 timestamp (supports Z, +HH:MM, -HH:MM, fractional seconds, leap validation).
fn parse_rfc3339(s: const u8[:]) -> i64, bool {
    if s.len < 20 { return 0, false; }
    if s[4] != '-' || s[7] != '-' || (s[10] != 'T' && s[10] != 't') || s[13] != ':' || s[16] != ':' {
        return 0, false;
    }
    let year, yok = util_parse_digits(s, 0, 4);
    let mon, mok = util_parse_digits(s, 5, 2);
    let day, dok = util_parse_digits(s, 8, 2);
    let hh, hok = util_parse_digits(s, 11, 2);
    let mm, miok = util_parse_digits(s, 14, 2);
    let ss, sok = util_parse_digits(s, 17, 2);
    if !yok || !mok || !dok || !hok || !miok || !sok { return 0, false; }
    if mon < 1 || mon > 12 { return 0, false; }
    if day < 1 || day > util_days_in_month(year, mon) { return 0, false; }
    if hh < 0 || hh > 23 || mm < 0 || mm > 59 || ss < 0 || ss > 59 { return 0, false; }

    var pos: i64 = 19;
    if pos < s.len && s[pos] == '.' {
        pos++;
        var frac_digits: i64 = 0;
        while pos < s.len && s[pos] >= '0' && s[pos] <= '9' {
            pos++;
            frac_digits++;
        }
        if frac_digits == 0 { return 0, false; }
    }
    if pos >= s.len { return 0, false; }

    var tz_sec: i64 = 0;
    if s[pos] == 'Z' || s[pos] == 'z' {
        if pos + 1 != s.len { return 0, false; }
    } else if s[pos] == '+' || s[pos] == '-' {
        if pos + 6 != s.len || s[pos + 3] != ':' { return 0, false; }
        let th, thok = util_parse_digits(s, pos + 1, 2);
        let tm, tmok = util_parse_digits(s, pos + 4, 2);
        if !thok || !tmok || th > 23 || tm > 59 { return 0, false; }
        let sign: i64 = if s[pos] == '-' { -1 } else { 1 };
        tz_sec = sign * (th * 3600 + tm * 60);
    } else {
        return 0, false;
    }

    var y = year;
    if mon <= 2 { y--; }
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = mon + (if mon > 2 { -3 } else { 9 });
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;

    return days * 86400 + hh * 3600 + mm * 60 + ss - tz_sec, true;
}

// --- Webhook HMAC-SHA256 verification ---

// Verify `<64hex>` or `sha256=<64hex>` signature in constant time (case-insensitive hex).
fn verify_webhook_sha256(secret: const u8[:], payload: const u8[:], sig_hdr: const u8[:]) -> bool {
    var hex_part = sig_hdr;
    if sig_hdr.len == 71 {
        if sig_hdr[..7] != "sha256=" { return false; }
        hex_part = sig_hdr[7..];
    } else if sig_hdr.len != 64 {
        return false;
    }
    var got_mac: u8[>..] = [];
    let _, ok = hex_decode(hex_part, got_mac);
    if !ok || got_mac.len != 32 { return false; }
    let want_mac = hmac_sha256(secret, payload);
    return ct_eq(want_mac[..], got_mac[..]);
}

// Verify Stripe `Stripe-Signature` (`t=<ts>,v1=<hex>`) with replay tolerance and constant-time MAC check.
fn verify_stripe_sig(secret: const u8[:], payload: const u8[:], sig_hdr: const u8[:],
                     tolerance_sec: i64 = 300, now_sec: i64 = 0) -> bool {
    if tolerance_sec < 0 || sig_hdr.len == 0 { return false; }

    var has_t = false;
    var ts: i64 = 0;
    var ts_start: i64 = 0;
    var ts_end: i64 = 0;

    var pos: i64 = 0;
    while pos < sig_hdr.len {
        var end = sig_hdr.len;
        var k = pos;
        while k < sig_hdr.len {
            if sig_hdr[k] == ',' { end = k; break; }
            k++;
        }
        var s = pos;
        var e = end;
        while s < e && (sig_hdr[s] == ' ' || sig_hdr[s] == '\t') { s++; }
        while e > s && (sig_hdr[e - 1] == ' ' || sig_hdr[e - 1] == '\t') { e--; }
        if s + 2 <= e && sig_hdr[s] == 't' && sig_hdr[s + 1] == '=' {
            if has_t { return false; }
            let tval = sig_hdr[s + 2 .. e];
            if tval.len == 0 { return false; }
            let parsed, tok = util_parse_digits(tval, 0, tval.len);
            if !tok { return false; }
            has_t = true;
            ts = parsed;
            ts_start = s + 2;
            ts_end = e;
        }
        pos = end + 1;
    }
    if !has_t { return false; }

    let cur_now = if now_sec <= 0 { honk_unix_sec() } else { now_sec };
    let diff = if cur_now >= ts { cur_now - ts } else { ts - cur_now };
    if diff > tolerance_sec { return false; }

    var signed: u8[>..] = [];
    signed.append(sig_hdr[ts_start..ts_end]);
    signed.push('.');
    signed.append(payload);
    let want_mac = hmac_sha256(secret, signed[..]);

    var verified = false;
    pos = 0;
    while pos < sig_hdr.len {
        var end = sig_hdr.len;
        var k = pos;
        while k < sig_hdr.len {
            if sig_hdr[k] == ',' { end = k; break; }
            k++;
        }
        var s = pos;
        var e = end;
        while s < e && (sig_hdr[s] == ' ' || sig_hdr[s] == '\t') { s++; }
        while e > s && (sig_hdr[e - 1] == ' ' || sig_hdr[e - 1] == '\t') { e--; }
        if s + 3 <= e && sig_hdr[s] == 'v' && sig_hdr[s + 1] == '1' && sig_hdr[s + 2] == '=' {
            let v1_hex = sig_hdr[s + 3 .. e];
            if v1_hex.len == 64 {
                var got_mac: u8[>..] = [];
                let _, ok = hex_decode(v1_hex, got_mac);
                if ok && got_mac.len == 32 && ct_eq(want_mac[..], got_mac[..]) {
                    verified = true;
                }
            }
        }
        pos = end + 1;
    }
    return verified;
}

// --- Magic-byte & UTF-8 MIME sniffer ---

inline fn util_is_utf8_text(data: const u8[:]) -> bool {
    if data.len == 0 { return false; }
    var i: i64 = 0;
    while i < data.len {
        let b0 = data[i];
        if b0 < 0x80 {
            if b0 < 0x20 && b0 != '\t' && b0 != '\n' && b0 != '\r' { return false; }
            if b0 == 0x7f { return false; }
            i++;
        } else if b0 >= 0xc2 && b0 <= 0xdf {
            if i + 1 >= data.len { return false; }
            let b1 = data[i + 1];
            if (b1 & 0xc0) != 0x80 { return false; }
            i += 2;
        } else if b0 >= 0xe0 && b0 <= 0xef {
            if i + 2 >= data.len { return false; }
            let b1 = data[i + 1];
            let b2 = data[i + 2];
            if (b1 & 0xc0) != 0x80 || (b2 & 0xc0) != 0x80 { return false; }
            if b0 == 0xe0 && b1 < 0xa0 { return false; }
            if b0 == 0xed && b1 > 0x9f { return false; }
            i += 3;
        } else if b0 >= 0xf0 && b0 <= 0xf4 {
            if i + 3 >= data.len { return false; }
            let b1 = data[i + 1];
            let b2 = data[i + 2];
            let b3 = data[i + 3];
            if (b1 & 0xc0) != 0x80 || (b2 & 0xc0) != 0x80 || (b3 & 0xc0) != 0x80 { return false; }
            if b0 == 0xf0 && b1 < 0x90 { return false; }
            if b0 == 0xf4 && b1 > 0x8f { return false; }
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

inline fn util_is_avif_brand(b: const u8[:]) -> bool {
    return b == "avif" || b == "avis";
}

inline fn util_is_mp4_brand(b: const u8[:]) -> bool {
    return b == "isom" || b == "iso2" || b == "mp41" || b == "mp42"
        || b == "avc1" || b == "M4V " || b == "M4A " || b == "dash";
}

// Sniff MIME type from magic bytes, falling back to UTF-8 text vs application/octet-stream.
fn detect_mime(data: const u8[:]) -> const u8[:] {
    if data.len >= 12 && data[0..4] == "RIFF" {
        if data[8..12] == "WEBP" { return "image/webp"; }
        if data[8..12] == "WAVE" { return "audio/wav"; }
    }
    if data.len >= 8 && data[0] == 0x89 && data[1] == 'P' && data[2] == 'N' && data[3] == 'G'
       && data[4] == 0x0d && data[5] == 0x0a && data[6] == 0x1a && data[7] == 0x0a {
        return "image/png";
    }
    if data.len >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff {
        return "image/jpeg";
    }
    if data.len >= 6 && (data[0..6] == "GIF87a" || data[0..6] == "GIF89a") {
        return "image/gif";
    }
    if data.len >= 5 && data[0..5] == "%PDF-" {
        return "application/pdf";
    }
    if data.len >= 4 && data[0] == 0x50 && data[1] == 0x4b
       && ((data[2] == 0x03 && data[3] == 0x04)
           || (data[2] == 0x05 && data[3] == 0x06)
           || (data[2] == 0x07 && data[3] == 0x08)) {
        return "application/zip";
    }
    if data.len >= 3 && data[0] == 0x1f && data[1] == 0x8b && data[2] == 0x08 {
        return "application/gzip";
    }
    if data.len >= 12 && data[4..8] == "ftyp" {
        let major = data[8..12];
        if util_is_avif_brand(major) { return "image/avif"; }
        var is_mp4 = util_is_mp4_brand(major);
        let box_sz = ((data[0] as! i64) << 24) | ((data[1] as! i64) << 16)
                   | ((data[2] as! i64) << 8) | data[3];
        let lim = if box_sz >= 16 && box_sz < data.len { box_sz } else { data.len };
        var off: i64 = 16;
        while off + 4 <= lim {
            let cb = data[off .. off + 4];
            if util_is_avif_brand(cb) { return "image/avif"; }
            if util_is_mp4_brand(cb) { is_mp4 = true; }
            off += 4;
        }
        if is_mp4 { return "video/mp4"; }
    }
    if data.len >= 4 && data[0..4] == "OggS" {
        return "audio/ogg";
    }
    if data.len >= 4 && data[0] == 0x00 && data[1] == 'a' && data[2] == 's' && data[3] == 'm' {
        return "application/wasm";
    }
    if (data.len >= 3 && data[0..3] == "ID3")
       || (data.len >= 3 && data[0] == 0xff && (data[1] & 0xe6) == 0xe2
           && (data[1] & 0x18) != 0x08 && (data[2] & 0xf0) != 0xf0 && (data[2] & 0x0c) != 0x0c) {
        return "audio/mpeg";
    }
    if util_is_utf8_text(data) {
        return "text/plain; charset=utf-8";
    }
    return "application/octet-stream";
}

// --- RFC 3986 URL encoding / percent-decoding / QueryBuilder ---

inline fn util_is_unreserved(c: u8) -> bool {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
        || c == '-' || c == '.' || c == '_' || c == '~';
}

// Percent-encode all bytes except RFC 3986 unreserved (`A-Za-z0-9-._~`) into `out`.
fn url_encode(s: const u8[:], out: u8[>..]&) -> const u8[:] {
    let hx = "0123456789ABCDEF";
    let start = out.len;
    for ch in s {
        if util_is_unreserved(ch) {
            out.push(ch);
        } else {
            out.push('%');
            out.push(hx[((ch >> 4) & 15) as! i64]);
            out.push(hx[(ch & 15) as! i64]);
        }
    }
    return out[start..];
}

// Percent-decode `%XX` sequences into `out` (`+` stays literal). Leaves `out` unchanged on error.
fn url_decode_pct(s: const u8[:], out: u8[>..]&) -> const u8[:], bool {
    var k: i64 = 0;
    while k < s.len {
        if s[k] == '%' {
            if k + 2 >= s.len || util_hex_val(s[k + 1]) < 0 || util_hex_val(s[k + 2]) < 0 {
                return "", false;
            }
            k += 3;
        } else {
            k++;
        }
    }
    let start = out.len;
    var i: i64 = 0;
    while i < s.len {
        if s[i] == '%' {
            let hi = util_hex_val(s[i + 1]);
            let lo = util_hex_val(s[i + 2]);
            out.push(((hi << 4) | lo) as! u8);
            i += 3;
        } else {
            out.push(s[i]);
            i++;
        }
    }
    return out[start..], true;
}

struct QueryBuilder {
    out: u8[>..]&,
    start: i64,
    has_q: bool,
    first: bool,
}

// Start building a URL + query string (or raw query string when `base == ""`) into `out`.
fn query_begin(out: u8[>..]&, base: const u8[:] = "") -> QueryBuilder {
    let start = out.len;
    if base.len == 0 {
        return QueryBuilder { out: out, start: start, has_q: true, first: true };
    }
    out.append(base);
    var has_q = false;
    for ch in base {
        if ch == '?' { has_q = true; break; }
    }
    let first = if !has_q {
        true
    } else {
        base[base.len - 1] == '?' || base[base.len - 1] == '&'
    };
    return QueryBuilder { out: out, start: start, has_q: has_q, first: first };
}

inline fn qb_sep(qb: QueryBuilder&) {
    if !qb.has_q {
        qb.out.push('?');
        qb.has_q = true;
        qb.first = true;
    }
    if !qb.first {
        qb.out.push('&');
    }
    qb.first = false;
}

fn add(qb: QueryBuilder&, k: const u8[:], v: const u8[:]) {
    qb_sep(qb);
    url_encode(k, qb.out);
    qb.out.push('=');
    url_encode(v, qb.out);
}

fn add_int(qb: QueryBuilder&, k: const u8[:], n: i64) {
    qb_sep(qb);
    url_encode(k, qb.out);
    qb.out.push('=');
    format(qb.out, n);
}

inline fn finish(qb: QueryBuilder&) -> const u8[:] {
    return qb.out[qb.start..];
}
