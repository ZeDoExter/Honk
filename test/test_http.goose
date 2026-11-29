// test/test_http.goose -- exercises opt-in `http/` outbound HTTP/1.1 + HTTPS client.
// Usage: ./test_http <port1> <port2> <unix_sock_path> <tls_port> <tls_wrong_port> <ca_good> <ca_wrong>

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

fn build_tls_url(host: const u8[:], port: const u8[:], path: const u8[:], out: u8[>..]&) -> const u8[:] {
    let s = out.len;
    out.append("https://");
    out.append(host);
    out.push(':');
    out.append(port);
    out.append(path);
    return out[s..];
}

fn main() {
    let a = args();
    assert(a.len >= 8);
    let p1 = a[1];
    let p2 = a[2];
    let unix_path = a[3];
    let ptls = a[4];
    let ptls_wrong = a[5];
    let ca_good = a[6];
    let ca_wrong = a[7];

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

    // 6. Outbound HTTPS (TLS 1.2/1.3): IP SAN, DNS SNI SAN, POST JSON, chunked, EOF, redirects
    let rt1, okt1 = honk_http::http_get(
        build_tls_url("127.0.0.1", ptls, "/hello?x=tls", ubuf), out,
        "X-Client: honk-tls\r\n", 5000, ca_good,
    );
    let txh, txok = rt1.header(out[..], "x-echo-client");
    assert(okt1 && rt1.status == 200 && rt1.body(out[..]) == "hello x=tls" && txok && txh == "honk-tls");

    // DNS hostname + SNI verification (`localhost` SAN)
    let rt2, okt2 = honk_http::http_get(
        build_tls_url("localhost", ptls, "/hello?x=sni", ubuf), out,
        "", 5000, ca_good,
    );
    assert(okt2 && rt2.status == 200 && rt2.body(out[..]) == "hello x=sni");

    // HTTPS POST JSON + chunked + EOF + relative redirect (stays on https://)
    let rt3, okt3 = honk_http::http_post_json(
        build_tls_url("127.0.0.1", ptls, "/echo", ubuf), "{\"tls\":true}", out, "", 5000, ca_good,
    );
    assert(okt3 && rt3.status == 201 && rt3.body(out[..]) == "POST|application/json|{\"tls\":true}");

    let rt4, okt4 = honk_http::http_get(
        build_tls_url("127.0.0.1", ptls, "/chunked", ubuf), out, "", 5000, ca_good,
    );
    assert(okt4 && rt4.status == 200 && rt4.body(out[..]) == "Hello, chunked world!");

    let rt5, okt5 = honk_http::http_get(
        build_tls_url("127.0.0.1", ptls, "/eof", ubuf), out, "", 5000, ca_good,
    );
    assert(okt5 && rt5.status == 200 && rt5.body(out[..]) == "eof-body-ok");

    let rt6, okt6 = honk_http::http_post(
        build_tls_url("127.0.0.1", ptls, "/redir-302", ubuf), "dropme", "text/plain", out, "", 5000, ca_good,
    );
    assert(okt6 && rt6.status == 200 && rt6.body(out[..]) == "GET||");

    // Cross-scheme http:// -> https:// redirect succeeds AND strips Authorization/Cookie!
    let rt7, okt7 = honk_http::http_get(
        build_url(p1, "/redir-https", ubuf), out,
        "Authorization: Bearer secret\r\nCookie: c=1\r\nX-Keep: yes\r\n", 5000, ca_good,
    );
    assert(okt7 && rt7.status == 200 && rt7.body(out[..]) == "auth=|cookie=|keep=yes");

    // 7. TLS fail-closed security gates: untrusted cert, wrong hostname/SAN, bad CA path
    var rt_untrust, ok_untrust = honk_http::http_get(
        build_tls_url("127.0.0.1", ptls, "/hello", ubuf), out,
    );
    assert(!ok_untrust && rt_untrust.error() == "tls certificate verification failed");

    var rt_badhost, ok_badhost = honk_http::http_get(
        build_tls_url("127.0.0.1", ptls_wrong, "/hello", ubuf), out, "", 5000, ca_wrong,
    );
    assert(!ok_badhost && rt_badhost.error() == "tls certificate verification failed");

    var rt_badca, ok_badca = honk_http::http_get(
        build_tls_url("127.0.0.1", ptls, "/hello", ubuf), out, "", 5000, "/nonexistent/honk-ca.pem",
    );
    assert(!ok_badca && rt_badca.error() == "tls ca load failed");

    // 8. Security: reject unsupported schemes & CRLF header/URL smuggling
    var r_ftp, ok_ftp = honk_http::http_get("ftp://example.com/", out);
    assert(!ok_ftp);

    var r_crlf, ok_crlf = honk_http::http_get("http://127.0.0.1/\r\nEvil: 1", out);
    assert(!ok_crlf);

    var r_hdr, ok_hdr = honk_http::http_get(build_url(p1, "/hello", ubuf), out, "X-Bad: 1\r\n\r\nSMUGGLE");
    assert(!ok_hdr);

    // 9. Unix domain socket HTTP (`http_unix`)
    let ru, oku = honk_http::http_unix(unix_path, "GET", "/unix-ok", "", "", out);
    assert(oku && ru.status == 200 && ru.body(out[..]) == "unix-http-ok");

    print("ALL OUTBOUND HTTP/1.1 + HTTPS CLIENT TESTS PASSED");
}
