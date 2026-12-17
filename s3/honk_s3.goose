// honk_s3.goose -- opt-in zero-dependency S3 / R2 / MinIO client (`honk_s3::`).
//
// 100% pure Goose over `honk_http` + `honk_auth` (AWS Signature Version 4:
// `AWS4-HMAC-SHA256`, header-signed PUT/GET/HEAD/DELETE + `UNSIGNED-PAYLOAD`
// query-string presigned GET/PUT URLs). Zero compile-time -dev libraries.
//
// Usage:
//   import honk from "..";
//   import honk_http from "../http";
//   import honk_s3 from "../s3";

namespace honk_s3;

import std;
import honk from "..";
import honk.src.honk_auth.honk_auth;
import honk_http from "../http";

struct S3Config {
    endpoint_buf: u8[256],
    endpoint_len: i64,
    region_buf: u8[64],
    region_len: i64,
    bucket_buf: u8[128],
    bucket_len: i64,
    access_buf: u8[128],
    access_len: i64,
    secret_buf: u8[256],
    secret_len: i64,
    ca_buf: u8[256],
    ca_len: i64,
    path_style: bool,
}

fn s3_has_ctl(s: const u8[:]) -> bool {
    for ch in s {
        if ch == '\r' || ch == '\n' || ch == 0 { return true; }
    }
    return false;
}

fn s3_copy_buf(dst: u8[:], src: const u8[:]) -> i64, bool {
    if src.len > dst.len { return 0, false; }
    for i in src.len { dst[i] = src[i]; }
    return src.len, true;
}

fn s3_trim_slashes_right(s: const u8[:]) -> const u8[:] {
    var n = s.len;
    while n > 0 && s[n - 1] == '/' { n--; }
    return s[..n];
}

fn s3_trim_ows(s: const u8[:]) -> const u8[:] {
    var a: i64 = 0;
    var b = s.len;
    while a < b && (s[a] == ' ' || s[a] == '\t') { a++; }
    while b > a && (s[b - 1] == ' ' || s[b - 1] == '\t') { b--; }
    return s[a..b];
}

fn s3_empty_cfg() -> S3Config {
    return S3Config {
        endpoint_buf: [0; 256],
        endpoint_len: 0,
        region_buf: [0; 64],
        region_len: 0,
        bucket_buf: [0; 128],
        bucket_len: 0,
        access_buf: [0; 128],
        access_len: 0,
        secret_buf: [0; 256],
        secret_len: 0,
        ca_buf: [0; 256],
        ca_len: 0,
        path_style: false,
    };
}

// Construct an S3 / R2 / MinIO client configuration.
fn s3_cfg(endpoint: const u8[:], region: const u8[:], bucket: const u8[:],
          access_key: const u8[:], secret_key: const u8[:],
          path_style: bool = false, ca_file: const u8[:] = "") -> S3Config {
    var c = s3_empty_cfg();
    c.path_style = path_style;
    let ep = s3_trim_slashes_right(endpoint);
    let reg = if region.len > 0 { region } else { "us-east-1" };
    if s3_has_ctl(ep) || s3_has_ctl(reg) || s3_has_ctl(bucket)
    || s3_has_ctl(access_key) || s3_has_ctl(secret_key) || s3_has_ctl(ca_file) {
        return c;
    }
    let e_len, e_ok = s3_copy_buf(c.endpoint_buf[..], ep);
    let r_len, r_ok = s3_copy_buf(c.region_buf[..], reg);
    let b_len, b_ok = s3_copy_buf(c.bucket_buf[..], bucket);
    let a_len, a_ok = s3_copy_buf(c.access_buf[..], access_key);
    let s_len, s_ok = s3_copy_buf(c.secret_buf[..], secret_key);
    let c_len, c_ok = s3_copy_buf(c.ca_buf[..], ca_file);
    if !e_ok || !r_ok || !b_ok || !a_ok || !s_ok || !c_ok {
        return s3_empty_cfg();
    }
    c.endpoint_len = e_len;
    c.region_len = r_len;
    c.bucket_len = b_len;
    c.access_len = a_len;
    c.secret_len = s_len;
    c.ca_len = c_len;
    return c;
}

fn s3_first_env(names1: const u8[:], names2: const u8[:], names3: const u8[:],
                out: u8[>..]&) -> const u8[:] {
    let v1, ok1 = honk::env(names1, out);
    if ok1 && v1.len > 0 { return v1; }
    if names2.len > 0 {
        let v2, ok2 = honk::env(names2, out);
        if ok2 && v2.len > 0 { return v2; }
    }
    if names3.len > 0 {
        let v3, ok3 = honk::env(names3, out);
        if ok3 && v3.len > 0 { return v3; }
    }
    return "";
}

fn s3_ascii_eq_ci(a: const u8[:], b: const u8[:]) -> bool {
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

fn s3_cfg_valid(cfg: S3Config&) -> bool {
    return cfg.endpoint_len > 0 && cfg.region_len > 0
        && cfg.bucket_len > 0 && cfg.access_len > 0 && cfg.secret_len > 0;
}

// Load S3Config from environment variables (`S3_ENDPOINT`/`AWS_ENDPOINT_URL`,
// `S3_REGION`/`AWS_REGION`/`AWS_DEFAULT_REGION`, `S3_BUCKET`/`AWS_BUCKET`,
// `S3_ACCESS_KEY`/`AWS_ACCESS_KEY_ID`, `S3_SECRET_KEY`/`AWS_SECRET_ACCESS_KEY`,
// `S3_PATH_STYLE`, `S3_CA_FILE`/`AWS_CA_BUNDLE`).
fn s3_cfg_env() -> S3Config, bool {
    var scratch: u8[>..] = [];
    let ep = s3_first_env("S3_ENDPOINT", "AWS_ENDPOINT_URL_S3", "AWS_ENDPOINT_URL", scratch);
    let reg_raw = s3_first_env("S3_REGION", "AWS_REGION", "AWS_DEFAULT_REGION", scratch);
    let reg = if reg_raw.len > 0 { reg_raw } else { "us-east-1" };
    let bucket = s3_first_env("S3_BUCKET", "AWS_BUCKET", "", scratch);
    let ak = s3_first_env("S3_ACCESS_KEY", "AWS_ACCESS_KEY_ID", "", scratch);
    let sk = s3_first_env("S3_SECRET_KEY", "AWS_SECRET_ACCESS_KEY", "", scratch);
    let ca = s3_first_env("S3_CA_FILE", "AWS_CA_BUNDLE", "", scratch);
    let ps_raw = s3_first_env("S3_PATH_STYLE", "", "", scratch);
    let path_style = ps_raw == "1" || s3_ascii_eq_ci(ps_raw, "true") || s3_ascii_eq_ci(ps_raw, "yes");

    let cfg = s3_cfg(ep, reg, bucket, ak, sk, path_style, ca);
    if !s3_cfg_valid(cfg) { return s3_empty_cfg(), false; }
    return cfg, true;
}

// --- SigV4 Encoding, UTC Time & Crypto Helpers ---

fn s3_hex_lower(src: const u8[:], out: u8[>..]&) -> const u8[:] {
    let start = out.len;
    let hx = "0123456789abcdef";
    for b in src {
        out.push(hx[((b >> 4) & 15) as! i64]);
        out.push(hx[(b & 15) as! i64]);
    }
    return out[start..];
}

// AWS SigV4 UriEncode: unreserved `[A-Za-z0-9\-_.~]` kept verbatim; `'/'` kept if
// `!encode_slash`; all other bytes percent-encoded with UPPERCASE hex.
fn s3_uri_encode(src: const u8[:], encode_slash: bool, out: u8[>..]&) -> const u8[:] {
    let start = out.len;
    let hx = "0123456789ABCDEF";
    for ch in src {
        let is_unres = (ch >= 'A' && ch <= 'Z')
                    || (ch >= 'a' && ch <= 'z')
                    || (ch >= '0' && ch <= '9')
                    || ch == '-' || ch == '_' || ch == '.' || ch == '~';
        if is_unres || (!encode_slash && ch == '/') {
            out.push(ch);
        } else {
            out.push('%');
            out.push(hx[((ch >> 4) & 15) as! i64]);
            out.push(hx[(ch & 15) as! i64]);
        }
    }
    return out[start..];
}

fn s3_push_dec2(out: u8[>..]&, v: i64) {
    out.push(('0' + (v / 10) % 10) as! u8);
    out.push(('0' + (v % 10)) as! u8);
}

fn s3_push_dec4(out: u8[>..]&, v: i64) {
    out.push(('0' + (v / 1000) % 10) as! u8);
    out.push(('0' + (v / 100) % 10) as! u8);
    out.push(('0' + (v / 10) % 10) as! u8);
    out.push(('0' + (v % 10)) as! u8);
}

// Format Unix seconds into UTC `YYYYMMDD` (8 bytes) and `YYYYMMDDTHHMMSSZ` (16 bytes).
fn s3_format_utc(unix_sec: i64, out: u8[>..]&) -> const u8[:], const u8[:] {
    let sec_day = ((unix_sec % 86400) + 86400) % 86400;
    let days = (unix_sec - sec_day) / 86400;
    let hour = sec_day / 3600;
    let minute = (sec_day % 3600) / 60;
    let second = sec_day % 60;

    // Howard Hinnant civil-from-days algorithm (exact Gregorian calendar).
    let z = days + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    var y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + (if mp < 10 { 3 } else { -9 });
    if m <= 2 { y = y + 1; }

    let d_start = out.len;
    s3_push_dec4(out, y);
    s3_push_dec2(out, m);
    s3_push_dec2(out, d);

    let t_start = out.len;
    out.append(out[d_start .. d_start + 8]);
    out.push('T');
    s3_push_dec2(out, hour);
    s3_push_dec2(out, minute);
    s3_push_dec2(out, second);
    out.push('Z');
    return out[d_start .. d_start + 8], out[t_start .. t_start + 16];
}

// 4-step AWS4 signing key derivation:
// HMAC(HMAC(HMAC(HMAC("AWS4" + secret, date), region), "s3"), "aws4_request").
fn s3_signing_key(secret_key: const u8[:], date8: const u8[:], region: const u8[:]) -> u8[32] {
    var k_secret: u8[>..] = [];
    k_secret.append("AWS4");
    k_secret.append(secret_key);
    let k_date = honk::hmac_sha256(k_secret[..], date8);
    let k_region = honk::hmac_sha256(k_date[..], region);
    let k_service = honk::hmac_sha256(k_region[..], "s3");
    return honk::hmac_sha256(k_service[..], "aws4_request");
}

struct S3QueryItem {
    k_off: i64,
    k_len: i64,
    v_off: i64,
    v_len: i64,
}

fn s3_cmp_bytes(a: const u8[:], b: const u8[:]) -> i64 {
    let n = if a.len < b.len { a.len } else { b.len };
    for i in n {
        if a[i] < b[i] { return -1; }
        if a[i] > b[i] { return 1; }
    }
    if a.len < b.len { return -1; }
    if a.len > b.len { return 1; }
    return 0;
}

// Build sorted SigV4 canonical query string (`k1=v1&k2=v2...`) from encoded/raw pairs.
fn s3_append_sorted_query(keys: const u8[:][], vals: const u8[:][], count: i64, out: u8[>..]&) -> const u8[:] {
    let start = out.len;
    var enc: u8[>..] = [];
    var items: S3QueryItem[16] = [S3QueryItem { k_off: 0, k_len: 0, v_off: 0, v_len: 0 }; 16];
    let n = if count > 16 { 16 } else { count };
    for i in n {
        let ko = enc.len;
        let ks = s3_uri_encode(keys[i], true, enc);
        let vo = enc.len;
        let vs = s3_uri_encode(vals[i], true, enc);
        items[i] = S3QueryItem { k_off: ko, k_len: ks.len, v_off: vo, v_len: vs.len };
    }
    // Insertion sort by (encoded_key, encoded_val).
    var i: i64 = 1;
    while i < n {
        let cur = items[i];
        let ck = enc[cur.k_off .. cur.k_off + cur.k_len];
        let cv = enc[cur.v_off .. cur.v_off + cur.v_len];
        var j = i - 1;
        while j >= 0 {
            let pk = enc[items[j].k_off .. items[j].k_off + items[j].k_len];
            let c = s3_cmp_bytes(pk, ck);
            var move = c > 0;
            if c == 0 {
                let pv = enc[items[j].v_off .. items[j].v_off + items[j].v_len];
                move = s3_cmp_bytes(pv, cv) > 0;
            }
            if !move { break; }
            items[j + 1] = items[j];
            j--;
        }
        items[j + 1] = cur;
        i++;
    }
    for idx in n {
        if idx > 0 { out.push('&'); }
        let it = items[idx];
        out.append(enc[it.k_off .. it.k_off + it.k_len]);
        out.push('=');
        out.append(enc[it.v_off .. it.v_off + it.v_len]);
    }
    return out[start..];
}

struct S3Target {
    scheme_off: i64,
    scheme_len: i64,
    host_off: i64,
    host_len: i64,
    uri_off: i64,
    uri_len: i64,
}

// Resolve scheme (`http://` or `https://`), `Host` header value, and URI-encoded
// CanonicalURI into `buf`, respecting `cfg.path_style`.
fn s3_resolve_target(cfg: S3Config&, key: const u8[:], buf: u8[>..]&) -> S3Target, bool {
    let empty = S3Target {
        scheme_off: 0, scheme_len: 0, host_off: 0, host_len: 0, uri_off: 0, uri_len: 0,
    };
    if !s3_cfg_valid(cfg) || s3_has_ctl(key) { return empty, false; }

    let ep = cfg.endpoint_buf[..cfg.endpoint_len];
    let bucket = cfg.bucket_buf[..cfg.bucket_len];

    var pos: i64 = 0;
    let scheme_off = buf.len;
    if ep.len >= 9 && s3_ascii_eq_ci(ep[..8], "https://") {
        buf.append("https://");
        pos = 8;
    } else if ep.len >= 8 && s3_ascii_eq_ci(ep[..7], "http://") {
        buf.append("http://");
        pos = 7;
    } else {
        return empty, false;
    }
    let scheme_len = buf.len - scheme_off;

    var slash = ep.len;
    var k = pos;
    while k < ep.len {
        if ep[k] == '/' { slash = k; break; }
        k++;
    }
    let authority = ep[pos..slash];
    if authority.len == 0 { return empty, false; }
    let ep_base = s3_trim_slashes_right(ep[slash..]);

    let host_off = buf.len;
    if cfg.path_style {
        buf.append(authority);
    } else {
        buf.append(bucket);
        buf.push('.');
        buf.append(authority);
    }
    let host_len = buf.len - host_off;

    // Strip leading '/' from key so CanonicalURI does not double-slash.
    var ks: i64 = 0;
    while ks < key.len && key[ks] == '/' { ks++; }
    let clean_key = key[ks..];

    let uri_off = buf.len;
    if ep_base.len > 0 { buf.append(ep_base); }
    if cfg.path_style {
        buf.push('/');
        s3_uri_encode(bucket, true, buf);
    }
    buf.push('/');
    s3_uri_encode(clean_key, false, buf);
    let uri_len = buf.len - uri_off;

    return S3Target {
        scheme_off: scheme_off, scheme_len: scheme_len,
        host_off: host_off, host_len: host_len,
        uri_off: uri_off, uri_len: uri_len,
    }, true;
}

// Compute SigV4 signature hex from CanonicalRequest and append to `sig_out`.
fn s3_compute_sig(cfg: S3Config&, date8: const u8[:], amz_date: const u8[:],
                  canon_req: const u8[:], sig_out: u8[>..]&) -> const u8[:] {
    let region = cfg.region_buf[..cfg.region_len];
    let secret = cfg.secret_buf[..cfg.secret_len];

    let cr_hash = honk::sha256(canon_req);
    var sts: u8[>..] = [];
    sts.append("AWS4-HMAC-SHA256\n");
    sts.append(amz_date);
    sts.push('\n');
    sts.append(date8);
    sts.push('/');
    sts.append(region);
    sts.append("/s3/aws4_request\n");
    s3_hex_lower(cr_hash[..], sts);

    let k_sign = s3_signing_key(secret, date8, region);
    let mac = honk::hmac_sha256(k_sign[..], sts[..]);
    return s3_hex_lower(mac[..], sig_out);
}

// Build URL and signed headers (`extra_hdrs`) for a header-signed S3 request.
fn s3_prepare_signed(cfg: S3Config&, method: const u8[:], key: const u8[:],
                     payload: const u8[:], ctype: const u8[:], cache_ctl: const u8[:],
                     url_out: u8[>..]&, hdrs_out: u8[>..]&) -> bool {
    if s3_has_ctl(ctype) || s3_has_ctl(cache_ctl) { return false; }
    var tbuf: u8[>..] = [];
    let tgt, tok = s3_resolve_target(cfg, key, tbuf);
    if !tok { return false; }

    let scheme = tbuf[tgt.scheme_off .. tgt.scheme_off + tgt.scheme_len];
    let host_hdr = tbuf[tgt.host_off .. tgt.host_off + tgt.host_len];
    let canon_uri = tbuf[tgt.uri_off .. tgt.uri_off + tgt.uri_len];

    url_out.append(scheme);
    url_out.append(host_hdr);
    url_out.append(canon_uri);

    let now = honk_unix_sec();
    var tdbuf: u8[>..] = [];
    let date8, amz_date = s3_format_utc(now, tdbuf);

    let p_hash = honk::sha256(payload);
    var ph_buf: u8[>..] = [];
    let payload_hex = s3_hex_lower(p_hash[..], ph_buf);

    let clean_ct = s3_trim_ows(ctype);
    let clean_cc = s3_trim_ows(cache_ctl);

    // Canonical headers sorted strictly by lowercase header name:
    // cache-control < content-type < host < x-amz-content-sha256 < x-amz-date
    var canon: u8[>..] = [];
    var signed_hdrs: u8[>..] = [];
    canon.append(method);
    canon.push('\n');
    canon.append(canon_uri);
    canon.append("\n\n"); // empty CanonicalQueryString + '\n'

    if clean_cc.len > 0 {
        canon.append("cache-control:");
        canon.append(clean_cc);
        canon.push('\n');
        signed_hdrs.append("cache-control;");
    }
    if clean_ct.len > 0 {
        canon.append("content-type:");
        canon.append(clean_ct);
        canon.push('\n');
        signed_hdrs.append("content-type;");
    }
    canon.append("host:");
    canon.append(host_hdr);
    canon.append("\nx-amz-content-sha256:");
    canon.append(payload_hex);
    canon.append("\nx-amz-date:");
    canon.append(amz_date);
    canon.append("\n\n");
    signed_hdrs.append("host;x-amz-content-sha256;x-amz-date");

    canon.append(signed_hdrs[..]);
    canon.push('\n');
    canon.append(payload_hex);

    var sig_buf: u8[>..] = [];
    let sig_hex = s3_compute_sig(cfg, date8, amz_date, canon[..], sig_buf);

    if clean_cc.len > 0 {
        hdrs_out.append("Cache-Control: ");
        hdrs_out.append(clean_cc);
        hdrs_out.append("\r\n");
    }
    hdrs_out.append("x-amz-date: ");
    hdrs_out.append(amz_date);
    hdrs_out.append("\r\nx-amz-content-sha256: ");
    hdrs_out.append(payload_hex);
    hdrs_out.append("\r\nAuthorization: AWS4-HMAC-SHA256 Credential=");
    hdrs_out.append(cfg.access_buf[..cfg.access_len]);
    hdrs_out.push('/');
    hdrs_out.append(date8);
    hdrs_out.push('/');
    hdrs_out.append(cfg.region_buf[..cfg.region_len]);
    hdrs_out.append("/s3/aws4_request, SignedHeaders=");
    hdrs_out.append(signed_hdrs[..]);
    hdrs_out.append(", Signature=");
    hdrs_out.append(sig_hex);
    hdrs_out.append("\r\n");
    return true;
}

// --- Public S3 Object Operations ---

// Upload an object via SigV4-signed PUT.
fn s3_put(cfg: S3Config&, key: const u8[:], data: const u8[:],
          ctype: const u8[:] = "application/octet-stream",
          cache_ctl: const u8[:] = "", timeout_ms: i32 = 10000) -> bool {
    var url: u8[>..] = [];
    var hdrs: u8[>..] = [];
    let clean_ct = s3_trim_ows(ctype);
    if !s3_prepare_signed(cfg, "PUT", key, data, clean_ct, cache_ctl, url, hdrs) {
        return false;
    }
    var rx: u8[>..] = [];
    let ca = cfg.ca_buf[..cfg.ca_len];
    let resp, ok = honk_http::http_request(
        "PUT", url[..], data, clean_ct, rx, hdrs[..], timeout_ms, 5, ca,
    );
    return ok && resp.status >= 200 && resp.status < 300;
}

// Upload an object via SigV4-signed PUT reusing an `HttpPool`.
fn s3_put_pool(pool: honk_http::HttpPool&, cfg: S3Config&, key: const u8[:], data: const u8[:],
               ctype: const u8[:] = "application/octet-stream",
               cache_ctl: const u8[:] = "", timeout_ms: i32 = 10000) -> bool {
    var url: u8[>..] = [];
    var hdrs: u8[>..] = [];
    let clean_ct = s3_trim_ows(ctype);
    if !s3_prepare_signed(cfg, "PUT", key, data, clean_ct, cache_ctl, url, hdrs) {
        return false;
    }
    var rx: u8[>..] = [];
    let ca = cfg.ca_buf[..cfg.ca_len];
    let resp, ok = honk_http::pool_req(
        pool, "PUT", url[..], data, clean_ct, rx, hdrs[..], timeout_ms, 5, ca,
    );
    return ok && resp.status >= 200 && resp.status < 300;
}

// Download an object via SigV4-signed GET into `out`.
fn s3_get(cfg: S3Config&, key: const u8[:], out: u8[>..]&,
          timeout_ms: i32 = 10000) -> const u8[:], bool {
    var url: u8[>..] = [];
    var hdrs: u8[>..] = [];
    if !s3_prepare_signed(cfg, "GET", key, "", "", "", url, hdrs) {
        return "", false;
    }
    var rx: u8[>..] = [];
    let ca = cfg.ca_buf[..cfg.ca_len];
    let resp, ok = honk_http::http_request(
        "GET", url[..], "", "", rx, hdrs[..], timeout_ms, 5, ca,
    );
    if !ok || resp.status < 200 || resp.status >= 300 {
        return "", false;
    }
    let start = out.len;
    out.append(resp.body(rx[..]));
    return out[start..], true;
}

// Download an object via SigV4-signed GET into `out` reusing an `HttpPool`.
fn s3_get_pool(pool: honk_http::HttpPool&, cfg: S3Config&, key: const u8[:], out: u8[>..]&,
               timeout_ms: i32 = 10000) -> const u8[:], bool {
    var url: u8[>..] = [];
    var hdrs: u8[>..] = [];
    if !s3_prepare_signed(cfg, "GET", key, "", "", "", url, hdrs) {
        return "", false;
    }
    var rx: u8[>..] = [];
    let ca = cfg.ca_buf[..cfg.ca_len];
    let resp, ok = honk_http::pool_req(
        pool, "GET", url[..], "", "", rx, hdrs[..], timeout_ms, 5, ca,
    );
    if !ok || resp.status < 200 || resp.status >= 300 {
        return "", false;
    }
    let start = out.len;
    out.append(resp.body(rx[..]));
    return out[start..], true;
}

// Check object existence and byte size via SigV4-signed HEAD.
fn s3_head(cfg: S3Config&, key: const u8[:], timeout_ms: i32 = 5000) -> i64, bool {
    var url: u8[>..] = [];
    var hdrs: u8[>..] = [];
    if !s3_prepare_signed(cfg, "HEAD", key, "", "", "", url, hdrs) {
        return 0, false;
    }
    var rx: u8[>..] = [];
    let ca = cfg.ca_buf[..cfg.ca_len];
    let resp, ok = honk_http::http_request(
        "HEAD", url[..], "", "", rx, hdrs[..], timeout_ms, 5, ca,
    );
    if !ok || resp.status < 200 || resp.status >= 300 {
        return 0, false;
    }
    let cl_v, has_cl = resp.header(rx[..], "Content-Length");
    if has_cl {
        let sz, pok = parse_int(cl_v);
        if pok && sz >= 0 { return sz, true; }
    }
    return 0, true;
}

// Delete an object via SigV4-signed DELETE.
fn s3_delete(cfg: S3Config&, key: const u8[:], timeout_ms: i32 = 5000) -> bool {
    var url: u8[>..] = [];
    var hdrs: u8[>..] = [];
    if !s3_prepare_signed(cfg, "DELETE", key, "", "", "", url, hdrs) {
        return false;
    }
    var rx: u8[>..] = [];
    let ca = cfg.ca_buf[..cfg.ca_len];
    let resp, ok = honk_http::http_request(
        "DELETE", url[..], "", "", rx, hdrs[..], timeout_ms, 5, ca,
    );
    return ok && resp.status >= 200 && resp.status < 300;
}

// --- Query-String Presigned URLs (`UNSIGNED-PAYLOAD`) ---

fn s3_presign_impl(cfg: S3Config&, method: const u8[:], key: const u8[:],
                   expires_sec: i64, out: u8[>..]&, now_sec: i64) -> const u8[:] {
    var tbuf: u8[>..] = [];
    let tgt, tok = s3_resolve_target(cfg, key, tbuf);
    if !tok { return ""; }

    let scheme = tbuf[tgt.scheme_off .. tgt.scheme_off + tgt.scheme_len];
    let host_hdr = tbuf[tgt.host_off .. tgt.host_off + tgt.host_len];
    let canon_uri = tbuf[tgt.uri_off .. tgt.uri_off + tgt.uri_len];

    let ts = if now_sec > 0 { now_sec } else { honk_unix_sec() };
    var tdbuf: u8[>..] = [];
    let date8, amz_date = s3_format_utc(ts, tdbuf);

    let exp = if expires_sec < 1 { 1 } else if expires_sec > 604800 { 604800 } else { expires_sec };
    var exp_buf: u8[>..] = [];
    format(exp_buf, exp);

    var cred: u8[>..] = [];
    cred.append(cfg.access_buf[..cfg.access_len]);
    cred.push('/');
    cred.append(date8);
    cred.push('/');
    cred.append(cfg.region_buf[..cfg.region_len]);
    cred.append("/s3/aws4_request");

    let q_keys: const u8[:][5] = [
        "X-Amz-Algorithm",
        "X-Amz-Credential",
        "X-Amz-Date",
        "X-Amz-Expires",
        "X-Amz-SignedHeaders",
    ];
    let q_vals: const u8[:][5] = [
        "AWS4-HMAC-SHA256",
        cred[..],
        amz_date,
        exp_buf[..],
        "host",
    ];
    var qbuf: u8[>..] = [];
    let canon_query = s3_append_sorted_query(q_keys[..], q_vals[..], 5, qbuf);

    var canon: u8[>..] = [];
    canon.append(method);
    canon.push('\n');
    canon.append(canon_uri);
    canon.push('\n');
    canon.append(canon_query);
    canon.append("\nhost:");
    canon.append(host_hdr);
    canon.append("\n\nhost\nUNSIGNED-PAYLOAD");

    var sig_buf: u8[>..] = [];
    let sig_hex = s3_compute_sig(cfg, date8, amz_date, canon[..], sig_buf);

    let start = out.len;
    out.append(scheme);
    out.append(host_hdr);
    out.append(canon_uri);
    out.push('?');
    out.append(canon_query);
    out.append("&X-Amz-Signature=");
    out.append(sig_hex);
    return out[start..];
}

// Generate an AWS SigV4 presigned GET URL (`UNSIGNED-PAYLOAD`).
fn s3_presign_get(cfg: S3Config&, key: const u8[:], expires_sec: i64,
                  out: u8[>..]&, now_sec: i64 = 0) -> const u8[:] {
    return s3_presign_impl(cfg, "GET", key, expires_sec, out, now_sec);
}

// Generate an AWS SigV4 presigned PUT URL (`UNSIGNED-PAYLOAD`).
fn s3_presign_put(cfg: S3Config&, key: const u8[:], expires_sec: i64,
                  out: u8[>..]&, now_sec: i64 = 0) -> const u8[:] {
    return s3_presign_impl(cfg, "PUT", key, expires_sec, out, now_sec);
}
