// test/test_http.goose -- exercises opt-in `http/` outbound HTTP/1.1 client.
// Usage: ./test_http <port1> <port2> <unix_sock_path>

import std;
import os;
import honk_http from "../http";

fn build_url(port: const u8[:], path: const u8[:], out: u8[>..]&) -> const u8[:] {
    let s = out.len;
    out.append("http://127.0.0.1:");
    out.append(port);
    out.append(path);
    return out[s..];
}

fn main() {
    let a = args();
    assert(a.len >= 4);
    let p1 = a[1];
    let p2 = a[2];
    let unix_path = a[3];

    var ubuf: u8[>..] = [];
    var out: u8[>..] = [];

    // 1. GET with Content-Length + custom request/response headers
    let r1, ok1 = honk_http::http_get(build_url(p1, "/hello?x=1#frag", ubuf), out, "X-Client: honk\r\n");
    let xh, xok = r1.header(out[..], "x-echo-client");
    assert(ok1 && r1.status == 200 && r1.body(out[..]) == "hello x=1" && xok && xh == "honk");

    // 2. POST JSON, PUT, PATCH, DELETE, HEAD, 204
    let r2, ok2 = honk_http::http_post_json(build_url(p1, "/echo", ubuf), "{\"n\":7}", out);
    assert(ok2 && r2.status == 201 && r2.body(out[..]) == "POST|application/json|{\"n\":7}");

    let r3, ok3 = honk_http::http_put(build_url(p1, "/echo", ubuf), "up", "text/plain", out);
    assert(ok3 && r3.status == 200 && r3.body(out[..]) == "PUT|text/plain|up");

    let r4, ok4 = honk_http::http_patch(build_url(p1, "/echo", ubuf), "pt", "text/plain", out);
    assert(ok4 && r4.status == 200 && r4.body(out[..]) == "PATCH|text/plain|pt");

    let r5, ok5 = honk_http::http_delete(build_url(p1, "/echo", ubuf), out);
    assert(ok5 && r5.status == 200 && r5.body(out[..]) == "DELETE||");

    let r6, ok6 = honk_http::http_head(build_url(p1, "/head", ubuf), out);
    let hcl, hcl_ok = r6.header(out[..], "Content-Length");
    assert(ok6 && r6.status == 200 && hcl_ok && hcl == "999" && r6.body(out[..]) == "");

    let r7, ok7 = honk_http::http_get(build_url(p1, "/204", ubuf), out);
    assert(ok7 && r7.status == 204 && r7.body(out[..]) == "");

    // 3. Transfer-Encoding: chunked (multi-chunk + hex + chunk-ext + split trickle)
    let r8, ok8 = honk_http::http_get(build_url(p1, "/chunked", ubuf), out);
    assert(ok8 && r8.status == 200 && r8.body(out[..]) == "Hello, chunked world!");

    // 4. EOF-delimited body (no Content-Length)
    let r9, ok9 = honk_http::http_get(build_url(p1, "/eof", ubuf), out);
    assert(ok9 && r9.status == 200 && r9.body(out[..]) == "eof-body-ok");

    // 5. Redirects: relative 302 (POST -> GET), 307 (preserves POST+body), cross-host auth stripping, loop cap
    let r10, ok10 = honk_http::http_post(build_url(p1, "/redir-302", ubuf), "dropme", "text/plain", out);
    assert(ok10 && r10.status == 200 && r10.body(out[..]) == "GET||");

    let r11, ok11 = honk_http::http_post(build_url(p1, "/redir-307", ubuf), "keepme", "text/plain", out);
    assert(ok11 && r11.status == 201 && r11.body(out[..]) == "POST|text/plain|keepme");

    // Cross-port redirect from p1 -> p2 MUST strip Authorization & Cookie headers!
    let r12, ok12 = honk_http::http_get(
        build_url(p1, "/redir-cross", ubuf), out,
        "Authorization: Bearer topsecret\r\nCookie: s=1\r\nX-Keep: yes\r\n",
    );
    assert(ok12 && r12.status == 200 && r12.body(out[..]) == "auth=|cookie=|keep=yes");

    // Redirect loop fails closed past max_redirects
    var rloop, okloop = honk_http::http_request("GET", build_url(p1, "/loop", ubuf), "", "", out, "", 2000, 3);
    assert(!okloop && rloop.error() == "too many redirects");

    // Redirect to https:// fails closed (never silently downgraded)
    var rhttps_r, ok_hr = honk_http::http_get(build_url(p1, "/redir-https", ubuf), out);
    assert(!ok_hr && rhttps_r.error() == "https not supported (plain http only)");

    // 6. Security: reject direct https:// and CRLF header/URL smuggling
    var r_tls, ok_tls = honk_http::http_get("https://example.com/", out);
    assert(!ok_tls && r_tls.error() == "https not supported (plain http only)");

    var r_crlf, ok_crlf = honk_http::http_get("http://127.0.0.1/\r\nEvil: 1", out);
    assert(!ok_crlf);

    var r_hdr, ok_hdr = honk_http::http_get(build_url(p1, "/hello", ubuf), out, "X-Bad: 1\r\n\r\nSMUGGLE");
    assert(!ok_hdr);

    // 7. Unix domain socket HTTP (`http_unix`)
    let ru, oku = honk_http::http_unix(unix_path, "GET", "/unix-ok", "", "", out);
    assert(oku && ru.status == 200 && ru.body(out[..]) == "unix-http-ok");

    print("ALL OUTBOUND HTTP/1.1 CLIENT TESTS PASSED");
}
