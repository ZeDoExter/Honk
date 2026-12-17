// test/test_util.goose -- unit + live on_tick() tests for honk_util & event-loop ticker.
// Usage:
//   ./test_util [unit]
//   ./test_util serve <port>       (uses honk::set_tick_ms(20))
//   ./test_util serve-env <port>   (uses $HONK_TICK_MS)

import std;
import os;
import honk from "..";
import honk.src.honk_util.honk_util;
import honk.src.honk_auth.honk_auth;
import honk.src.honk_metrics.honk_metrics;
import honk.src.honk_net.honk_net;

fn str_lt(a: const u8[:], b: const u8[:]) -> bool {
    let n = if a.len < b.len { a.len } else { b.len };
    for i in n {
        if a[i] != b[i] { return a[i] < b[i]; }
    }
    return a.len < b.len;
}

fn to_upper_hex(src: const u8[:], out: u8[>..]&) -> const u8[:] {
    let hx = "0123456789ABCDEF";
    let start = out.len;
    for b in src {
        out.push(hx[((b >> 4) & 15) as! i64]);
        out.push(hx[(b & 15) as! i64]);
    }
    return out[start..];
}

fn test_uuids() {
    var buf: u8[>..] = [];
    let u4a = honk::uuid_v4(buf);
    assert(u4a.len == 36);
    assert(honk::is_uuid(u4a));
    assert(u4a[8] == '-' && u4a[13] == '-' && u4a[18] == '-' && u4a[23] == '-');
    assert(u4a[14] == '4');
    assert(u4a[19] == '8' || u4a[19] == '9' || u4a[19] == 'a' || u4a[19] == 'b');

    let u4b = honk::uuid_v4(buf);
    assert(honk::is_uuid(u4b));
    assert(u4a != u4b);

    assert(honk::is_uuid("550E8400-E29B-41D4-A716-446655440000"));
    assert(!honk::is_uuid("550e8400-e29b-41d4-a716-44665544000"));
    assert(!honk::is_uuid("550e8400-e29b-41d4-a716-4466554400000"));
    assert(!honk::is_uuid("550e8400_e29b-41d4-a716-446655440000"));
    assert(!honk::is_uuid("550e8400-e29b-41d4-a716-44665544000g"));

    // UUID v7 format, version/variant bits, timestamp prefix, and strict monotonic ordering
    var prev_buf: u8[>..] = [];
    var cur_buf: u8[>..] = [];
    let before_ms = time_ns() / 1000000;
    let first_v7 = honk::uuid_v7(prev_buf);
    assert(first_v7.len == 36 && honk::is_uuid(first_v7));
    assert(first_v7[14] == '7');
    assert(first_v7[19] == '8' || first_v7[19] == '9' || first_v7[19] == 'a' || first_v7[19] == 'b');

    // Decode 48-bit ms timestamp from first 12 hex digits
    var ts_hex: u8[>..] = [];
    ts_hex.append(first_v7[0..8]);
    ts_hex.append(first_v7[9..13]);
    var ts_bytes: u8[>..] = [];
    let tb, tok = honk::hex_decode(ts_hex[..], ts_bytes);
    assert(tok && tb.len == 6);
    var v7_ms: i64 = 0;
    for b in tb { v7_ms = (v7_ms << 8) | b; }
    assert(v7_ms >= before_ms - 5 && v7_ms <= before_ms + 5000);

    for _ in 64 {
        cur_buf = [];
        let cur = honk::uuid_v7(cur_buf);
        assert(honk::is_uuid(cur));
        assert(cur[14] == '7');
        assert(cur[19] == '8' || cur[19] == '9' || cur[19] == 'a' || cur[19] == 'b');
        assert(str_lt(prev_buf[..], cur));
        prev_buf = [];
        prev_buf.append(cur);
    }
}

fn test_rfc3339() {
    var buf: u8[>..] = [];
    assert(honk::format_rfc3339(0, buf) == "1970-01-01T00:00:00Z");

    var buf2: u8[>..] = [];
    assert(honk::format_rfc3339(-1, buf2) == "1969-12-31T23:59:59Z");

    var buf3: u8[>..] = [];
    assert(honk::format_rfc3339_ms(1709208000123, buf3) == "2024-02-29T12:00:00.123Z");

    var buf4: u8[>..] = [];
    assert(honk::format_rfc3339_ms(-1, buf4) == "1969-12-31T23:59:59.999Z");

    let t0, ok0 = honk::parse_rfc3339("1970-01-01T00:00:00Z");
    assert(ok0 && t0 == 0);

    let t_leap, ok_leap = honk::parse_rfc3339("2024-02-29T12:00:00Z");
    assert(ok_leap && t_leap == 1709208000);

    let t_frac, ok_frac = honk::parse_rfc3339("2024-02-29T12:00:00.987654z");
    assert(ok_frac && t_frac == 1709208000);

    let t_2000, ok_2000 = honk::parse_rfc3339("2000-02-29t00:00:00Z");
    assert(ok_2000);

    let _, bad_2023 = honk::parse_rfc3339("2023-02-29T00:00:00Z");
    assert(!bad_2023);

    let _, bad_1900 = honk::parse_rfc3339("1900-02-29T00:00:00Z");
    assert(!bad_1900);

    let t_bkk, ok_bkk = honk::parse_rfc3339("2024-02-29T19:00:00+07:00");
    assert(ok_bkk && t_bkk == t_leap);

    let t_neg, ok_neg = honk::parse_rfc3339("2024-02-29T06:30:00-05:30");
    assert(ok_neg && t_neg == t_leap);

    let _, bad_mon = honk::parse_rfc3339("2024-13-01T00:00:00Z");
    assert(!bad_mon);
    let _, bad_day = honk::parse_rfc3339("2024-04-31T00:00:00Z");
    assert(!bad_day);
    let _, bad_hr = honk::parse_rfc3339("2024-01-01T24:00:00Z");
    assert(!bad_hr);
    let _, bad_frac = honk::parse_rfc3339("2024-01-01T00:00:00.Z");
    assert(!bad_frac);
    let _, bad_tz = honk::parse_rfc3339("2024-01-01T00:00:00+24:00");
    assert(!bad_tz);
    let _, bad_tail = honk::parse_rfc3339("2024-01-01T00:00:00Z!");
    assert(!bad_tail);
}

fn test_hex_and_webhooks() {
    var hbuf: u8[>..] = [];
    let raw: u8[4] = [0x00, 0x0f, 0xa5, 0xff];
    assert(honk::hex_encode(raw[..], hbuf) == "000fa5ff");

    var dbuf: u8[>..] = [];
    let dec, dok = honk::hex_decode("000FA5ff", dbuf);
    assert(dok && dec == raw[..]);

    let _, bad_odd = honk::hex_decode("abc", dbuf);
    assert(!bad_odd && dbuf.len == 4);
    let _, bad_ch = honk::hex_decode("00zz", dbuf);
    assert(!bad_ch && dbuf.len == 4);

    // GitHub / generic SHA-256 webhook verification
    let secret = "whsec_test_secret";
    let payload = "{\"event\":\"invoice.paid\",\"amount\":4200}";
    let mac = honk::hmac_sha256(secret, payload);
    var mac_hex_buf: u8[>..] = [];
    let mac_hex = honk::hex_encode(mac[..], mac_hex_buf);

    var gh_hdr: u8[>..] = [];
    gh_hdr.append("sha256=");
    gh_hdr.append(mac_hex);

    var gh_upper: u8[>..] = [];
    gh_upper.append("sha256=");
    to_upper_hex(mac[..], gh_upper);

    assert(honk::verify_webhook_sha256(secret, payload, mac_hex));
    assert(honk::verify_webhook_sha256(secret, payload, gh_hdr[..]));
    assert(honk::verify_webhook_sha256(secret, payload, gh_upper[..]));
    assert(!honk::verify_webhook_sha256(secret, "{\"event\":\"tampered\"}", gh_hdr[..]));
    assert(!honk::verify_webhook_sha256("wrong", payload, gh_hdr[..]));
    assert(!honk::verify_webhook_sha256(secret, payload, "sha1=0000"));
    assert(!honk::verify_webhook_sha256(secret, payload, "sha256=deadbeef"));

    // Stripe webhook verification
    let ts: i64 = 1700000000;
    var signed: u8[>..] = [];
    signed.append("1700000000.");
    signed.append(payload);
    let smac = honk::hmac_sha256(secret, signed[..]);
    var smac_buf: u8[>..] = [];
    let shex = honk::hex_encode(smac[..], smac_buf);

    var stripe_hdr: u8[>..] = [];
    stripe_hdr.append("t=1700000000,v1=");
    stripe_hdr.append(shex);

    assert(honk::verify_stripe_sig(secret, payload, stripe_hdr[..], 300, ts + 120));
    assert(honk::verify_stripe_sig(secret, payload, stripe_hdr[..], 300, ts - 299));
    assert(!honk::verify_stripe_sig(secret, payload, stripe_hdr[..], 300, ts + 301));
    assert(!honk::verify_stripe_sig(secret, payload, stripe_hdr[..], 300, ts - 301));
    assert(!honk::verify_stripe_sig(secret, "{\"tampered\":true}", stripe_hdr[..], 300, ts));

    // Multiple v1 signatures (rotation) + v0
    var stripe_rot: u8[>..] = [];
    stripe_rot.append("t=1700000000, v0=0000000000000000000000000000000000000000000000000000000000000000, v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff, v1=");
    stripe_rot.append(shex);
    assert(honk::verify_stripe_sig(secret, payload, stripe_rot[..], 300, ts));
    assert(!honk::verify_stripe_sig(secret, payload, "t=1700000000", 300, ts));
    var no_t: u8[>..] = [];
    no_t.append("v1=");
    no_t.append(shex);
    assert(!honk::verify_stripe_sig(secret, payload, no_t[..], 300, ts));
}

fn test_mime() {
    let webp: u8[12] = ['R', 'I', 'F', 'F', 0x24, 0, 0, 0, 'W', 'E', 'B', 'P'];
    assert(honk::detect_mime(webp[..]) == "image/webp");

    let png: u8[8] = [0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a];
    assert(honk::detect_mime(png[..]) == "image/png");

    let jpeg: u8[4] = [0xff, 0xd8, 0xff, 0xe0];
    assert(honk::detect_mime(jpeg[..]) == "image/jpeg");

    assert(honk::detect_mime("GIF89a\x01\x00") == "image/gif");
    assert(honk::detect_mime("GIF87a\x01\x00") == "image/gif");

    let avif1: u8[20] = [0, 0, 0, 20, 'f', 't', 'y', 'p', 'a', 'v', 'i', 'f', 0, 0, 0, 0, 'a', 'v', 'i', 'f'];
    assert(honk::detect_mime(avif1[..]) == "image/avif");

    let avif2: u8[20] = [0, 0, 0, 20, 'f', 't', 'y', 'p', 'm', 'i', 'f', '1', 0, 0, 0, 0, 'a', 'v', 'i', 'f'];
    assert(honk::detect_mime(avif2[..]) == "image/avif");

    assert(honk::detect_mime("%PDF-1.7\n") == "application/pdf");

    let zip: u8[4] = [0x50, 0x4b, 0x03, 0x04];
    assert(honk::detect_mime(zip[..]) == "application/zip");

    let gzip: u8[4] = [0x1f, 0x8b, 0x08, 0x00];
    assert(honk::detect_mime(gzip[..]) == "application/gzip");

    let mp4: u8[20] = [0, 0, 0, 20, 'f', 't', 'y', 'p', 'i', 's', 'o', 'm', 0, 0, 2, 0, 'm', 'p', '4', '1'];
    assert(honk::detect_mime(mp4[..]) == "video/mp4");

    assert(honk::detect_mime("ID3\x03\x00\x00") == "audio/mpeg");
    let mp3_frame: u8[4] = [0xff, 0xfb, 0x90, 0x00];
    assert(honk::detect_mime(mp3_frame[..]) == "audio/mpeg");

    let wav: u8[12] = ['R', 'I', 'F', 'F', 0x24, 0, 0, 0, 'W', 'A', 'V', 'E'];
    assert(honk::detect_mime(wav[..]) == "audio/wav");

    assert(honk::detect_mime("OggS\x00\x02") == "audio/ogg");

    let wasm: u8[8] = [0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00];
    assert(honk::detect_mime(wasm[..]) == "application/wasm");

    assert(honk::detect_mime("Hello, Honk!\n\t") == "text/plain; charset=utf-8");
    assert(honk::detect_mime("สวัสดีภาษาไทย") == "text/plain; charset=utf-8");

    let bin: u8[4] = [0x01, 0x02, 0x03, 0x00];
    assert(honk::detect_mime(bin[..]) == "application/octet-stream");
    let bad_utf8: u8[3] = [0xff, 0xfe, 0xfd];
    assert(honk::detect_mime(bad_utf8[..]) == "application/octet-stream");
    assert(honk::detect_mime("") == "application/octet-stream");
}

fn test_url_and_query() {
    var enc: u8[>..] = [];
    assert(honk::url_encode("AZaz09-._~", enc) == "AZaz09-._~");

    var enc2: u8[>..] = [];
    assert(honk::url_encode("a b/c?d=e&f+g#h", enc2) == "a%20b%2Fc%3Fd%3De%26f%2Bg%23h");

    var enc_th: u8[>..] = [];
    assert(honk::url_encode("กข", enc_th) == "%E0%B8%81%E0%B8%82");

    var dec: u8[>..] = [];
    let d1, ok1 = honk::url_decode_pct("a%20b+c%E0%B8%81", dec);
    assert(ok1 && d1 == "a b+cก");

    let _, bad1 = honk::url_decode_pct("abc%2", dec);
    assert(!bad1);
    let _, bad2 = honk::url_decode_pct("abc%ZZ", dec);
    assert(!bad2);

    var q1: u8[>..] = [];
    var qb1 = honk::query_begin(q1, "/search");
    qb1.add("q", "สวัสดี world");
    qb1.add_int("page", 2);
    assert(qb1.finish() == "/search?q=%E0%B8%AA%E0%B8%A7%E0%B8%B1%E0%B8%AA%E0%B8%94%E0%B8%B5%20world&page=2");

    var q2: u8[>..] = [];
    var qb2 = honk::query_begin(q2, "/items?active=1");
    qb2.add_int("limit", 50);
    assert(qb2.finish() == "/items?active=1&limit=50");

    var q3: u8[>..] = [];
    var qb3 = honk::query_begin(q3);
    qb3.add("k", "v=1");
    qb3.add_int("n", -7);
    assert(qb3.finish() == "k=v%3D1&n=-7");

    var q4: u8[>..] = [];
    var qb4 = honk::query_begin(q4, "/plain");
    assert(qb4.finish() == "/plain");
}

fn run_unit_tests() {
    test_uuids();
    test_rfc3339();
    test_hex_and_webhooks();
    test_mime();
    test_url_and_query();
}

fn run_server(port: i32, use_env_tick: bool) {
    if !use_env_tick {
        honk::set_tick_ms(20);
    }
    var ticks: i64 = 0;
    var m = honk::metrics_new();
    print("test_util listening on port ", port);
    flush_stdout();

    honk::listen(port) { app =>
        m.metrics_begin(app);

        app.on_tick() {
            ticks++;
        };

        app.get("/health", "ok");
        app.get("/ticks") {
            app.json() { j => j.set("ticks", ticks); };
        };
        app.get("/metrics") {
            app.metrics_endpoint(m);
        };
        app.post("/__shutdown") {
            honk_request_stop();
            app.ok("stopping");
        };

        app.after() {
            m.metrics_record(app);
        };
    };
}

fn main() {
    let a = args();
    if a.len <= 1 || a[1] == "unit" {
        run_unit_tests();
        print("test_util unit OK");
        flush_stdout();
        return;
    }
    if a[1] == "serve" || a[1] == "serve-env" {
        assert(a.len >= 3);
        let p, ok = parse_int(a[2]);
        assert(ok && p >= 1 && p <= 65535);
        run_unit_tests();
        run_server(p as! i32, a[1] == "serve-env");
        return;
    }
    abort("usage: test_util [unit | serve <port> | serve-env <port>]");
}
