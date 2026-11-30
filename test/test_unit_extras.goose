// test/test_unit_extras.goose -- standalone in-memory unit suite for opt-in
// modules (`honk_html`, `honk_pw`). Kept separate from `test_unit_app.goose`
// so ASan+UBSan builds stay fast and `test_unit_app` never bloats.

import std;
import os;
import honk from "..";
import honk.src.honk_test.honk_test;
import honk.src.honk_html.honk_html;
import honk.src.honk_pw.honk_pw;
import honk.src.honk_metrics.honk_metrics;

fn hex_encode(bytes: const u8[:], out: u8[>..]&) -> const u8[:] {
    let hx = "0123456789abcdef";
    let s = out.len;
    for b in bytes {
        out.push(hx[((b >> 4) & 15) as! i64]);
        out.push(hx[(b & 15) as! i64]);
    }
    return out[s..];
}

fn has_sub(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 { return true; }
    if needle.len > hay.len { return false; }
    var i: i64 = 0;
    while i + needle.len <= hay.len {
        if hay[i..i + needle.len] == needle { return true; }
        i++;
    }
    return false;
}

fn html_badge(h: honk::Html&, label: const u8[:], count: i64) {
    h.tag("span") {
        h.attr("class", "badge");
        h.text(label);
        h.text(": ");
        h.text(count);
    };
}

fn html_routes(app: honk::Ctx&) {
    app.get("/html/frag") {
        let w, ok_w = app.query("name");
        let u, ok_u = app.query("url");
        let who = if ok_w { w } else { "world" };
        let link = if ok_u { u } else { "/home" };
        app.html() { h =>
            h.tag("div") {
                h.attr("class", "card");
                h.attr("data-n", 7);
                h.tag("h1", who);
                h.tag("a") {
                    h.attr_url("href", link);
                    h.text("go");
                };
            };
        };
    };

    app.get("/html/custom") {
        app.html(422) { h =>
            h.tag("p", "bad <input>");
        };
    };

    app.get("/html/raw-compat") {
        app.html(200, "<p>raw</p>");
    };
}

fn pw_routes(app: honk::Ctx&) {
    app.post("/pw/hash") {
        app.require_str("pw") { pw =>
            let h, ok = app.pw_hash_opts(pw, honk::PwOpts { alg: honk::PW_ARGON2ID, m_kib: 64, t_cost: 1, parallelism: 1, .. });
            if !ok { app.json_error(500, "hash failed"); }
            else { app.ok(h); }
        };
    };
}

fn verify_html_builder(t: honk::Tester&) {
    // 1. Standalone escape_html (empty, clean fast-path, all 5 metachars, UTF-8)
    var esc: u8[>..] = [];
    honk::escape_html(esc, "");
    assert(esc[..] == "");
    honk::escape_html(esc, "hello world");
    assert(esc[..] == "hello world");
    var esc2: u8[>..] = [];
    honk::escape_html(esc2, "a&b<c>d\"e'f");
    assert(esc2[..] == "a&amp;b&lt;c&gt;d&quot;e&#39;f");
    var esc3: u8[>..] = [];
    honk::escape_html(esc3, "café <3");
    assert(esc3[..] == "café &lt;3");

    // 2. Standalone is_safe_url allowlist + control-char bypasses
    assert(honk::is_safe_url(""));
    assert(honk::is_safe_url("/"));
    assert(honk::is_safe_url("/users/42"));
    assert(honk::is_safe_url("/path/with:colon"));
    assert(honk::is_safe_url("./rel:x"));
    assert(honk::is_safe_url("../up"));
    assert(honk::is_safe_url("?q=a:b"));
    assert(honk::is_safe_url("#sec:1"));
    assert(honk::is_safe_url("page.html"));
    assert(honk::is_safe_url("http://example.com"));
    assert(honk::is_safe_url("HTTPS://EXAMPLE.COM/x?a=1&b=2"));
    assert(honk::is_safe_url("mailto:a@b.com"));
    assert(honk::is_safe_url("tel:+15551234"));
    assert(honk::is_safe_url("  https://ok.test  "));

    assert(!honk::is_safe_url("javascript:alert(1)"));
    assert(!honk::is_safe_url("  \t\n JaVaScRiPt:alert(1)"));
    assert(!honk::is_safe_url("java\tscript:alert(1)"));
    assert(!honk::is_safe_url("java\nscript:alert(1)"));
    assert(!honk::is_safe_url("java\rscript:alert(1)"));
    assert(!honk::is_safe_url("data:text/html,<script>alert(1)</script>"));
    assert(!honk::is_safe_url("vbscript:msgbox(1)"));
    assert(!honk::is_safe_url(":empty-scheme"));
    assert(!honk::is_safe_url("file:///etc/passwd"));
    assert(!honk::is_safe_url("http\t://evil.test"));

    // 3. Full render_html: doctype, tags, void, attrs, flags, overloads, raw, component
    var doc: u8[>..] = [];
    honk::render_html(doc) { h =>
        h.doctype();
        h.tag("div") {
            h.attr("id", "a\"b");
            h.attr("data-n", -42);
            h.flag("hidden");
            h.flag("open", true);
            h.flag("disabled", false);
            h.tag("h1", "Hi <Ada>");
            h.tag("p") {
                h.text(10);
                h.text("/");
                h.text(2.5);
                h.text("/");
                h.text(true);
            };
            h.tag("a") {
                h.attr_url("href", "  https://x.test/?a=1&b=\"2\"  ");
                h.text("safe");
            };
            h.tag("a") {
                h.attr_url("href", "JavaScript:alert(1)");
                h.text("bad");
            };
            h.void("br");
            h.void("input") {
                h.attr("type", "text");
                h.flag("required");
            };
            h.tag("em") {};
            h.raw("<b>raw</b>");
            html_badge(h, "n", 3);
        };
    };
    assert(doc[..] == "<!DOCTYPE html><div id=\"a&quot;b\" data-n=\"-42\" hidden open><h1>Hi &lt;Ada&gt;</h1><p>10/2.5/true</p><a href=\"https://x.test/?a=1&amp;b=&quot;2&quot;\">safe</a><a href=\"#\">bad</a><br><input type=\"text\" required><em></em><b>raw</b><span class=\"badge\">n: 3</span></div>");

    // 4. HTML comment breakout neutralization (HTML5 §13.1.6)
    var cm: u8[>..] = [];
    honk::render_html(cm) { h =>
        h.comment("hi");
        h.comment("");
        h.comment(">");
        h.comment("->");
        h.comment("-->");
        h.comment("--!>");
        h.comment("a--b");
        h.comment("end-");
        h.comment("-");
    };
    assert(cm[..] == "<!--hi--><!----><!-- >--><!-- ->--><!-- - ->--><!-- - -!>--><!--a- -b--><!--end- --><!-- - -->");

    // 5. app.html() / app.html(status) via honk::tester() + raw app.html compat
    t.get("/html/frag?name=Ada&url=/ok") { app => html_routes(app); };
    assert(t.status == 200 && t.ctype() == "text/html; charset=utf-8");
    assert(t.body() == "<div class=\"card\" data-n=\"7\"><h1>Ada</h1><a href=\"/ok\">go</a></div>");

    t.get("/html/frag?name=<x>&url=javascript:1") { app => html_routes(app); };
    assert(t.status == 200 && t.body() == "<div class=\"card\" data-n=\"7\"><h1>&lt;x&gt;</h1><a href=\"#\">go</a></div>");

    t.get("/html/custom") { app => html_routes(app); };
    assert(t.status == 422 && t.ctype() == "text/html; charset=utf-8" && t.body() == "<p>bad &lt;input&gt;</p>");

    t.get("/html/raw-compat") { app => html_routes(app); };
    assert(t.status == 200 && t.ctype() == "text/html" && t.body() == "<p>raw</p>");
}

fn verify_password_hashing(t: honk::Tester&) {
    var hx: u8[>..] = [];

    // 1. BLAKE2b (RFC 7693)
    var b2_empty: u8[>..] = [];
    honk::blake2b("", 64, b2_empty);
    assert(hex_encode(b2_empty[..], hx) == "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce");
    var b2_abc: u8[>..] = [];
    honk::blake2b("abc", 64, b2_abc);
    assert(hex_encode(b2_abc[..], hx) == "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923");

    // 2. Argon2id v1.3 official test vector (RFC 9106 §5.3)
    var a2_pw: u8[32] = [0x01; 32];
    var a2_salt: u8[16] = [0x02; 16];
    var a2_sec: u8[8] = [0x03; 8];
    var a2_ad: u8[12] = [0x04; 12];
    var a2_out: u8[>..] = [];
    assert(honk::argon2id_raw(a2_pw[..], a2_salt[..], 32, 3, 4, 32, a2_out, a2_sec[..], a2_ad[..]));
    assert(hex_encode(a2_out[..], hx) == "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");

    // 3. PBKDF2-HMAC-SHA256 official vectors (RFC 6070 / RFC 7914)
    var pb1: u8[>..] = [];
    assert(honk::pbkdf2_sha256_raw("password", "salt", 1, 32, pb1));
    assert(hex_encode(pb1[..], hx) == "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b");
    var pb2: u8[>..] = [];
    assert(honk::pbkdf2_sha256_raw("password", "salt", 2, 32, pb2));
    assert(hex_encode(pb2[..], hx) == "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43");
    var pb4096: u8[>..] = [];
    assert(honk::pbkdf2_sha256_raw("password", "salt", 4096, 32, pb4096));
    assert(hex_encode(pb4096[..], hx) == "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a");

    // 4. scrypt official vectors (RFC 7914 §12)
    var sc1: u8[>..] = [];
    assert(honk::scrypt_raw("", "", 4, 1, 1, 64, sc1));
    assert(hex_encode(sc1[..], hx) == "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906");
    var sc2: u8[>..] = [];
    assert(honk::scrypt_raw("password", "NaCl", 10, 8, 16, 64, sc2));
    assert(hex_encode(sc2[..], hx) == "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640");

    // 5. High-level PHC API: default Argon2id (OWASP m=19456, t=2, p=1) + random salt uniqueness
    var phc1: u8[>..] = [];
    let h1, ok1 = honk::pw_hash("correct-horse-battery-staple", phc1);
    assert(ok1 && has_sub(h1, "$argon2id$v=19$m=19456,t=2,p=1$"));
    assert(honk::pw_verify("correct-horse-battery-staple", h1));
    assert(!honk::pw_verify("wrong-password", h1));
    assert(!honk::pw_needs_rehash(h1));
    assert(honk::pw_needs_rehash(h1, honk::PwOpts { alg: honk::PW_ARGON2ID, m_kib: 65536, t_cost: 3, .. }));

    // Fast custom Argon2id uniqueness check (two hashes of same pw must differ via CSPRNG salt)
    var phc_a: u8[>..] = [];
    var phc_b: u8[>..] = [];
    let fast_a2 = honk::PwOpts { alg: honk::PW_ARGON2ID, m_kib: 64, t_cost: 1, parallelism: 1, .. };
    let ha, oka = honk::pw_hash_opts("same-pw", fast_a2, phc_a);
    let hb, okb = honk::pw_hash_opts("same-pw", fast_a2, phc_b);
    assert(oka && okb && ha != hb);
    assert(honk::pw_verify("same-pw", ha) && honk::pw_verify("same-pw", hb));
    assert(honk::pw_needs_rehash(ha));

    // 6. Selectable options: scrypt & PBKDF2-SHA256 auto-verified + flagged for upgrade to default
    var phc_sc: u8[>..] = [];
    let hs, oks = honk::pw_hash_opts("s3cr3t!", honk::PwOpts { alg: honk::PW_SCRYPT, scrypt_ln: 10, scrypt_r: 8, parallelism: 1, .. }, phc_sc);
    assert(oks && has_sub(hs, "$scrypt$ln=10,r=8,p=1$"));
    assert(honk::pw_verify("s3cr3t!", hs) && !honk::pw_verify("nope", hs));
    assert(honk::pw_needs_rehash(hs));

    var phc_pb: u8[>..] = [];
    let hp, okp = honk::pw_hash_opts("p4ss!", honk::PwOpts { alg: honk::PW_PBKDF2_SHA256, iterations: 1000, .. }, phc_pb);
    assert(okp && has_sub(hp, "$pbkdf2-sha256$i=1000$"));
    assert(honk::pw_verify("p4ss!", hp) && !honk::pw_verify("nope", hp));
    assert(honk::pw_needs_rehash(hp));
    assert(!honk::pw_needs_rehash(hp, honk::PwOpts { alg: honk::PW_PBKDF2_SHA256, iterations: 1000, .. }));

    // 7. DoS caps & malformed PHC fail closed immediately
    assert(!honk::pw_verify("pw", ""));
    assert(!honk::pw_verify("pw", "$argon2id$v=19$m=999999999,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
    assert(!honk::pw_verify("pw", "$argon2id$v=16$m=64,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
    assert(!honk::pw_verify("pw", "$scrypt$ln=30,r=8,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
    assert(!honk::pw_verify("pw", "$pbkdf2-sha256$i=99999999$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
    assert(!honk::pw_verify("pw", "$bcrypt$i=10$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
    assert(!honk::pw_verify("pw", "$argon2id$v=19$m=64,t=1,p=1$AA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
    assert(!honk::pw_verify("pw", "$argon2id$v=19$m=64,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA$extra"));

    // 8. Ctx& convenience helper via honk::tester()
    t.post_json("/pw/hash", "{\"pw\":\"hunter2\"}") { app => pw_routes(app); };
    assert(t.status == 200 && honk::pw_verify("hunter2", t.body()) && !honk::pw_verify("hunter3", t.body()));
}

fn verify_metrics_and_trace(t: honk::Tester&) {
    // 1. W3C traceparent parser: valid, uppercase reject, version ff reject, all-zero reject
    let tid, pid, fl, ok = honk::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
    assert(ok && tid == "4bf92f3577b34da6a3ce929d0e0e4736" && pid == "00f067aa0ba902b7" && fl == 1);

    let _, _, _, bad_ver = honk::parse_traceparent("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
    assert(!bad_ver);
    let _, _, _, bad_up = honk::parse_traceparent("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01");
    assert(!bad_up);
    let _, _, _, bad_zt = honk::parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01");
    assert(!bad_zt);
    let _, _, _, bad_zp = honk::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01");
    assert(!bad_zp);
    let _, _, _, bad_len = honk::parse_traceparent("00-short-01");
    assert(!bad_len);

    // 2. app.trace_id() + app.propagate_trace() (incoming preserved + fresh generated)
    t.req("GET", "/trace", "traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n", "") { app =>
        let child = app.propagate_trace();
        app.ok(app.trace_id());
        let _ = child;
    };
    assert(t.status == 200 && t.body() == "4bf92f3577b34da6a3ce929d0e0e4736");
    let tp_out, has_tp = t.header("traceparent");
    assert(has_tp);
    let otid, opid, ofl, ook = honk::parse_traceparent(tp_out);
    assert(ook && otid == "4bf92f3577b34da6a3ce929d0e0e4736" && opid != "00f067aa0ba902b7" && ofl == 1);

    // Absent traceparent generates valid non-zero 32-hex trace_id
    t.get("/trace-gen") { app =>
        let child = app.propagate_trace();
        app.ok(child);
    };
    let gtid, gpid, gfl, gok = honk::parse_traceparent(t.body());
    assert(t.status == 200 && gok && gtid.len == 32 && gpid.len == 16 && gfl == 1);

    // 3. Prometheus 0.0.4 counters, cumulative histogram buckets, sum, count, and /metrics endpoint
    var m = honk::metrics_new();
    m.metrics_record_raw(200, 400000);       // 0.4ms -> bucket <= 0.0005
    m.metrics_record_raw(201, 2000000);      // 2ms   -> bucket <= 0.005
    m.metrics_record_raw(302, 15000000);     // 15ms  -> bucket <= 0.025
    m.metrics_record_raw(404, 150000000);    // 150ms -> bucket <= 0.25
    m.metrics_record_raw(503, 6000000000);   // 6s    -> bucket +Inf

    t.get("/metrics") { app =>
        app.metrics_endpoint(m, "orders");
    };
    assert(t.status == 200 && t.ctype() == "text/plain; version=0.0.4; charset=utf-8");
    let body = t.body();
    assert(has_sub(body, "orders_requests_total{status_class=\"2xx\"} 2\n"));
    assert(has_sub(body, "orders_requests_total{status_class=\"3xx\"} 1\n"));
    assert(has_sub(body, "orders_requests_total{status_class=\"4xx\"} 1\n"));
    assert(has_sub(body, "orders_requests_total{status_class=\"5xx\"} 1\n"));
    assert(has_sub(body, "orders_request_duration_seconds_bucket{le=\"0.0005\"} 1\n"));
    assert(has_sub(body, "orders_request_duration_seconds_bucket{le=\"0.001\"} 1\n"));
    assert(has_sub(body, "orders_request_duration_seconds_bucket{le=\"0.005\"} 2\n"));
    assert(has_sub(body, "orders_request_duration_seconds_bucket{le=\"0.025\"} 3\n"));
    assert(has_sub(body, "orders_request_duration_seconds_bucket{le=\"0.25\"} 4\n"));
    assert(has_sub(body, "orders_request_duration_seconds_bucket{le=\"5\"} 4\n"));
    assert(has_sub(body, "orders_request_duration_seconds_bucket{le=\"+Inf\"} 5\n"));
    assert(has_sub(body, "orders_request_duration_seconds_sum 6.167400000\n"));
    assert(has_sub(body, "orders_request_duration_seconds_count 5\n"));
    assert(has_sub(body, "orders_active_connections 0\n"));

    // 4. Live route hook: metrics_begin + app.after() { m.metrics_record(app); }
    var m2 = honk::metrics_new();
    t.get("/work") { app =>
        m2.metrics_begin(app);
        app.get("/work", "done");
        app.after() { m2.metrics_record(app); };
    };
    assert(t.status == 200 && m2.req_2xx == 1 && m2.dur_count == 1);
}

fn verify_env_and_dotenv() {
    var eb: u8[>..] = [];
    let _, missing = honk::env("HONK_TEST_UNSET_XYZ", eb);
    assert(!missing);
    assert(honk::env_or("HONK_TEST_UNSET_XYZ", "fallback", eb) == "fallback");
    assert(honk::env_int_or("HONK_TEST_UNSET_XYZ", 8080) == 8080);

    assert(honk::env_set("HONK_TEST_PORT", "9090"));
    let pv, pok = honk::env("HONK_TEST_PORT", eb);
    assert(pok && pv == "9090" && honk::env_int_or("HONK_TEST_PORT", 8080) == 9090);

    // Non-overwrite preserves existing env var
    assert(honk::env_set("HONK_TEST_PORT", "1111", false));
    assert(honk::env_int_or("HONK_TEST_PORT", 0) == 9090);

    // Missing .env returns (0, false) cleanly
    let n0, ok0 = honk::load_dotenv("/nonexistent/honk-missing.env");
    assert(!ok0 && n0 == 0);

    // Write temp .env and test comments, export, quotes, escapes, inline comment, and overwrite=false
    let p = "/tmp/honk_test_dotenv.env";
    assert(write_file(p, "# comment\nHONK_TEST_PORT=3000\nexport HONK_TEST_A=hello # trailing\nHONK_TEST_B='single # kept'\nHONK_TEST_C=\"line1\\nline2\"\nHONK_TEST_EMPTY=\n"));
    let n1, ok1 = honk::load_dotenv(p, false);
    assert(ok1 && n1 >= 5);
    // Existing HONK_TEST_PORT must NOT be overwritten when overwrite=false
    assert(honk::env_int_or("HONK_TEST_PORT", 0) == 9090);
    assert(honk::env_or("HONK_TEST_A", "", eb) == "hello");
    assert(honk::env_or("HONK_TEST_B", "", eb) == "single # kept");
    assert(honk::env_or("HONK_TEST_C", "", eb) == "line1\nline2");
    let ev, eok = honk::env("HONK_TEST_EMPTY", eb);
    assert(eok && ev == "");

    // overwrite=true updates existing key
    let _, ok2 = honk::load_dotenv(p, true);
    assert(ok2 && honk::env_int_or("HONK_TEST_PORT", 0) == 3000);
}

fn main() {
    var t = honk::tester();
    verify_html_builder(t);
    verify_password_hashing(t);
    verify_metrics_and_trace(t);
    verify_env_and_dotenv();
    print("ALL HONK_HTML + HONK_PW + HONK_METRICS + ENV UNIT TESTS PASSED");
}
