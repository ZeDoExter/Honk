// test/test_http.goose -- exercises opt-in `http/` outbound HTTP/1.1 + HTTPS client.
// Usage: ./test_http <port1> <port2> <unix_sock_path> <tls_port> <tls_wrong_port>
//                      <ca_good> <ca_wrong> <ka_port> <mtls_port>
//                      <client_cert> <client_key> <bad_client_cert> <bad_client_key>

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
    assert(a.len >= 15);
    let p1 = a[1];
    let p2 = a[2];
    let unix_path = a[3];
    let ptls = a[4];
    let ptls_wrong = a[5];
    let ca_good = a[6];
    let ca_wrong = a[7];
    let pka = a[8];
    let pmtls = a[9];
    let ccert = a[10];
    let ckey = a[11];
    let bcert = a[12];
    let bkey = a[13];
    let pproxy = a[14];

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

    // 10. Keep-alive pool: 5 sequential requests reuse ONE accepted TCP connection.
    var pool = honk_http::http_pool_new();
    for i in 5 {
        let rk, okk = honk_http::pool_get(pool, build_url(pka, "/ka-ping", ubuf), out);
        assert(okk && rk.status == 200);
        if i == 4 {
            assert(rk.body(out[..]) == "accepts=1|reqs=5");
        }
    }

    // Stale pooled socket: the peer closes right after replying; the next call
    // must detect it (liveness check or stale-EOF redial) and succeed on a new fd.
    let rst, okst = honk_http::pool_get(pool, build_url(pka, "/ka-stale-on-req", ubuf), out);
    assert(okst && rst.body(out[..]) == "armed");
    let rka, okka = honk_http::pool_get(pool, build_url(pka, "/ka-ping", ubuf), out);
    assert(okka && rka.body(out[..]) == "accepts=2|reqs=6");
    honk_http::http_pool_close(pool);

    // 11. Concurrent fan-out: 3 x 150 ms upstreams finish in ~150 ms, not 450 ms.
    var batch = honk_http::http_batch_new();
    honk_http::add(batch, "GET", build_url(p1, "/slow?ms=150&id=1", ubuf), "", "");
    honk_http::add(batch, "GET", build_url(p1, "/slow?ms=150&id=2", ubuf), "", "");
    honk_http::add(batch, "GET", build_url(p1, "/slow?ms=150&id=3", ubuf), "", "");
    let t0 = honk_http::hsock_now_ms();
    assert(honk_http::run(batch, out));
    let elapsed = honk_http::hsock_now_ms() - t0;
    assert(elapsed < 320);
    let br0 = honk_http::resp(batch, 0);
    let br1 = honk_http::resp(batch, 1);
    let br2 = honk_http::resp(batch, 2);
    assert(br0.body(out[..]) == "slow-1");
    assert(br1.body(out[..]) == "slow-2");
    assert(br2.body(out[..]) == "slow-3");

    // The same batch engine handles HTTPS slots.
    var batch_tls = honk_http::http_batch_new();
    honk_http::add(batch_tls, "GET", build_tls_url("127.0.0.1", ptls, "/hello?x=batch", ubuf), "", "", "", ca_good);
    assert(honk_http::run(batch_tls, out));
    let btr = honk_http::resp(batch_tls, 0);
    assert(btr.status == 200);
    assert(btr.body(out[..]) == "hello x=batch");

    // 12. Retry with exponential backoff + Retry-After; idempotency gate.
    var rcfg = honk_http::retry_cfg_default();
    rcfg.max_attempts = 3;
    rcfg.base_backoff_ms = 10;
    rcfg.max_backoff_ms = 20;

    let r503, ok503 = honk_http::http_req_retry(
        "GET", build_url(p1, "/flaky-503?key=retry-a", ubuf), "", "", out, rcfg,
    );
    assert(ok503 && r503.status == 200 && r503.body(out[..]) == "ok-503");

    let r429, ok429 = honk_http::http_req_retry(
        "GET", build_url(p1, "/flaky-429?key=retry-b&ra=0", ubuf), "", "", out, rcfg,
    );
    assert(ok429 && r429.status == 200 && r429.body(out[..]) == "ok-429");

    // POST is not retried by default ...
    let rp1, okp1 = honk_http::http_req_retry(
        "POST", build_url(p1, "/flaky-post?key=post-a", ubuf), "x", "text/plain", out, rcfg,
    );
    assert(okp1 && rp1.status == 503);
    // ... unless explicitly allowed.
    var rcfg2 = rcfg;
    rcfg2.retry_non_idempotent = true;
    let rp2, okp2 = honk_http::http_req_retry(
        "POST", build_url(p1, "/flaky-post?key=post-b", ubuf), "x", "text/plain", out, rcfg2,
    );
    assert(okp2 && rp2.status == 200 && rp2.body(out[..]) == "ok-post");

    // Pooled retry variant.
    var pool2 = honk_http::http_pool_new();
    let rpr, okpr = honk_http::pool_req_retry(
        pool2, "GET", build_url(p1, "/flaky-503?key=pool-a", ubuf), "", "", out, rcfg,
    );
    assert(okpr && rpr.status == 200);
    honk_http::http_pool_close(pool2);

    // 13. Circuit breaker: Closed -> Open -> HalfOpen (single probe) -> Closed.
    var cb = honk_http::cb_new(2, 0);
    assert(honk_http::cb_allow(cb));
    honk_http::cb_record_fail(cb);
    assert(honk_http::cb_allow(cb));
    honk_http::cb_record_fail(cb);          // threshold reached -> Open
    assert(honk_http::cb_allow(cb));         // reset timeout 0 -> HalfOpen probe admitted
    assert(!honk_http::cb_allow(cb));        // only one probe in flight
    honk_http::cb_record_fail(cb);           // probe failed -> Open again
    assert(honk_http::cb_allow(cb));
    honk_http::cb_record_ok(cb);
    assert(honk_http::cb_state(cb) == honk_http::CB_CLOSED);
    assert(honk_http::cb_allow(cb));

    // 14. Outbound mTLS: trusted client cert succeeds; untrusted/missing cert fails closed.
    let rmt, okmt = honk_http::http_mtls_req(
        "GET", build_tls_url("127.0.0.1", pmtls, "/mtls-ok", ubuf), "", "", out, ca_good, ccert, ckey,
    );
    assert(okmt && rmt.status == 200 && rmt.body(out[..]) == "mtls-verified");

    var rmt_bad, okmt_bad = honk_http::http_mtls_req(
        "GET", build_tls_url("127.0.0.1", pmtls, "/mtls-ok", ubuf), "", "", out, ca_good, bcert, bkey,
    );
    assert(!okmt_bad);

    var rmt_none, okmt_none = honk_http::http_get(
        build_tls_url("127.0.0.1", pmtls, "/mtls-ok", ubuf), out, "", 5000, ca_good,
    );
    assert(!okmt_none);

    // 15. Trace/request-id propagation helper.
    var hbuf: u8[>..] = [];
    let th = honk_http::http_trace_hdr(
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "rid-abc", hbuf,
    );
    let rtr, oktr = honk_http::http_get(build_url(p1, "/trace-echo", ubuf), out, th);
    assert(oktr && rtr.body(out[..]) ==
        "tp=00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01|rid=rid-abc");

    // 16. Forward proxy: absolute-form HTTP and CONNECT tunnel for HTTPS.
    var pbuf: u8[>..] = [];
    let proxy_url = build_url(pproxy, "/", pbuf);
    let rpx1, okpx1 = honk_http::http_request(
        "GET", build_url(p1, "/hello?x=proxy", ubuf), "", "", out, "", 5000, 5,
        "", "", "", proxy_url,
    );
    assert(okpx1 && rpx1.status == 200 && rpx1.body(out[..]) == "hello x=proxy");

    let rpx2, okpx2 = honk_http::http_request(
        "GET", build_tls_url("127.0.0.1", ptls, "/hello?x=pxy", ubuf), "", "", out, "", 5000, 5,
        ca_good, "", "", proxy_url,
    );
    assert(okpx2 && rpx2.status == 200 && rpx2.body(out[..]) == "hello x=pxy");

    // Only plain http:// proxies are supported; https:// is rejected.
    let rpx3, okpx3 = honk_http::http_request(
        "GET", build_url(p1, "/hello", ubuf), "", "", out, "", 5000, 5,
        "", "", "", "https://127.0.0.1:1",
    );
    assert(!okpx3);

    // Unreachable proxy fails cleanly instead of hanging.
    let rpx4, okpx4 = honk_http::http_request(
        "GET", build_url(p1, "/hello", ubuf), "", "", out, "", 1000, 5,
        "", "", "", "http://127.0.0.1:1",
    );
    assert(!okpx4);

    print("ALL OUTBOUND HTTP/1.1 + HTTPS CLIENT TESTS PASSED");
}
