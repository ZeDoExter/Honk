// test/test_s3.goose -- exercises outbound Multipart builder (`honk_http`) and
// AWS SigV4 S3/R2/MinIO client (`honk_s3`).
// Usage: ./test_s3 <s3_port>

import std;
import os;
import honk from "..";
import honk_http from "../http";
import honk_s3 from "../s3";

fn make_webp_sample(out: u8[>..]&) -> const u8[:] {
    let start = out.len;
    out.append("RIFF");
    out.push(0x2a); out.push(0x00); out.push(0x00); out.push(0x00);
    out.append("WEBPVP8 ");
    // Include NUL, high bytes, CR/LF, and binary data to prove binary integrity.
    for i in 256 {
        out.push((i & 0xff) as! u8);
    }
    return out[start..];
}

fn contains_bytes(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 { return true; }
    if hay.len < needle.len { return false; }
    var i: i64 = 0;
    while i + needle.len <= hay.len {
        if hay[i .. i + needle.len] == needle { return true; }
        i++;
    }
    return false;
}

fn main() {
    let a = args();
    assert(a.len >= 2);
    let port = a[1];

    var ep_buf: u8[>..] = [];
    ep_buf.append("http://127.0.0.1:");
    ep_buf.append(port);
    let endpoint = ep_buf[..];

    let region = "us-east-1";
    let bucket = "honk-media";
    let ak = "AKIAHONKTEST123456";
    let sk = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYHONKSECRET";

    // 1. s3_cfg + s3_cfg_env
    let cfg = honk_s3::s3_cfg(endpoint, region, bucket, ak, sk, true);
    let env_cfg, env_ok = honk_s3::s3_cfg_env();
    assert(env_ok);
    assert(env_cfg.path_style);

    var raw_buf: u8[>..] = [];
    let webp = make_webp_sample(raw_buf);

    // 2. s3_put with binary WebP payload + nested key containing space + Cache-Control
    let key1 = "uploads/2026/cat photo.webp";
    assert(honk_s3::s3_put(cfg, key1, webp, "image/webp", "public, max-age=31536000"));

    // 3. s3_head: existing -> (exact size, true); missing -> (0, false)
    let sz1, ex1 = honk_s3::s3_head(cfg, key1);
    assert(ex1 && sz1 == webp.len);
    let sz_miss, ex_miss = honk_s3::s3_head(cfg, "uploads/2026/missing.webp");
    assert(!ex_miss && sz_miss == 0);

    // 4. s3_get: byte-identical binary payload
    var get_buf: u8[>..] = [];
    let got1, gok1 = honk_s3::s3_get(cfg, key1, get_buf);
    assert(gok1 && got1 == webp && get_buf[..] == webp);

    // 5. UTF-8 + special characters in key (via s3_cfg_env)
    let utf8_key = "docs/2026/cat+dog (v1) แมว.txt";
    let utf8_body = "hello-utf8-sigv4-payload";
    assert(honk_s3::s3_put(env_cfg, utf8_key, utf8_body, "text/plain; charset=utf-8"));
    var get_utf8: u8[>..] = [];
    let got_u, gok_u = honk_s3::s3_get(env_cfg, utf8_key, get_utf8);
    assert(gok_u && got_u == utf8_body);

    // 6. Wrong secret key -> 403 SignatureDoesNotMatch -> fails closed
    let bad_cfg = honk_s3::s3_cfg(endpoint, region, bucket, ak, "WRONG_SECRET_KEY", true);
    assert(!honk_s3::s3_put(bad_cfg, "uploads/2026/reject.bin", "nope"));
    var bad_get: u8[>..] = [];
    let _, bad_gok = honk_s3::s3_get(bad_cfg, key1, bad_get);
    assert(!bad_gok);

    // 7. Pooled S3 PUT + GET reusing keep-alive connections
    var s3_pool = honk_http::http_pool_new();
    let pool_key = "uploads/2026/pooled.bin";
    let pool_data = "pooled-s3-binary-0123456789";
    assert(honk_s3::s3_put_pool(s3_pool, cfg, pool_key, pool_data, "application/octet-stream"));
    var pget_buf: u8[>..] = [];
    let pgot, pgok = honk_s3::s3_get_pool(s3_pool, cfg, pool_key, pget_buf);
    assert(pgok && pgot == pool_data);
    honk_http::http_pool_close(s3_pool);

    // 8. Presigned PUT + presigned GET (UNSIGNED-PAYLOAD query-string SigV4)
    let pkey = "presigned/2026/avatar photo.webp";
    var pu_buf: u8[>..] = [];
    let put_url = honk_s3::s3_presign_put(cfg, pkey, 300, pu_buf);
    assert(contains_bytes(put_url, "X-Amz-Algorithm=AWS4-HMAC-SHA256"));
    assert(contains_bytes(put_url, "X-Amz-SignedHeaders=host"));
    assert(contains_bytes(put_url, "X-Amz-Signature="));

    var resp_buf: u8[>..] = [];
    let pr_put, pok_put = honk_http::http_put(put_url, webp, "image/webp", resp_buf);
    assert(pok_put && pr_put.status == 200);

    var pg_buf: u8[>..] = [];
    let get_url = honk_s3::s3_presign_get(cfg, pkey, 300, pg_buf);
    let pr_get, pok_get = honk_http::http_get(get_url, resp_buf);
    assert(pok_get && pr_get.status == 200 && pr_get.body(resp_buf[..]) == webp);

    // Tampered presigned URL fails with 403 SignatureDoesNotMatch
    var bad_url: u8[>..] = [];
    bad_url.append(get_url);
    bad_url[bad_url.len - 1] = if bad_url[bad_url.len - 1] == '0' { '1' } else { '0' };
    let pr_tamper, pok_tamper = honk_http::http_get(bad_url[..], resp_buf);
    assert(pok_tamper && pr_tamper.status == 403);

    // Expired presigned URL fails with 403
    var exp_buf: u8[>..] = [];
    let exp_url = honk_s3::s3_presign_get(cfg, pkey, 60, exp_buf, 1000);
    let pr_exp, pok_exp = honk_http::http_get(exp_url, resp_buf);
    assert(pok_exp && pr_exp.status == 403);

    // Virtual-hosted presign URL (deterministic timestamp verified by Python harness)
    let vhost_cfg = honk_s3::s3_cfg(
        "https://s3.us-east-1.amazonaws.com", region, bucket, ak, sk, false,
    );
    var vh_buf: u8[>..] = [];
    let vh_url = honk_s3::s3_presign_get(vhost_cfg, "uploads/2026/cat photo.webp", 900, vh_buf, 1700000000);
    assert(contains_bytes(vh_url, "https://honk-media.s3.us-east-1.amazonaws.com/uploads/2026/cat%20photo.webp?"));
    print("VHOST_PRESIGN=", vh_url);

    // 9. s3_delete + verify removed
    assert(honk_s3::s3_delete(cfg, key1));
    let _, ex_after = honk_s3::s3_head(cfg, key1);
    assert(!ex_after);
    var del_get: u8[>..] = [];
    let _, gok_after = honk_s3::s3_get(cfg, key1, del_get);
    assert(!gok_after);

    // 10. Outbound Multipart Form-Data: CSPRNG boundary uniqueness, sanitization,
    //     http_post_multipart, and pool_post_multipart
    var mb1: u8[>..] = [];
    var mp1 = honk_http::multipart_new(mb1);
    var mb2: u8[>..] = [];
    var mp2 = honk_http::multipart_new(mb2);
    assert(mp1.boundary[..mp1.boundary_len] != mp2.boundary[..mp2.boundary_len]);

    mp1.mp_field("title", "Honk Multipart");
    mp1.mp_field("bad\"field\r\nname", "safe-val");
    mp1.mp_file("avatar", "cat\"evil\r\n.webp", "image/webp", webp);

    // Also test mp_finish directly for body + content_type formatting
    var ct_check: u8[>..] = [];
    let fin_body, fin_ct = mp1.mp_finish(ct_check);
    assert(contains_bytes(fin_ct, "multipart/form-data; boundary=----HonkBoundary"));
    assert(contains_bytes(fin_body, "name=\"bad_field__name\""));
    assert(contains_bytes(fin_body, "filename=\"cat_evil__.webp\""));

    var mp_url: u8[>..] = [];
    mp_url.append(endpoint);
    mp_url.append("/multipart");
    var mp_resp_buf: u8[>..] = [];
    let rm1, okm1 = honk_http::http_post_multipart(mp_url[..], mp1, mp_resp_buf);
    assert(okm1 && rm1.status == 200 && rm1.body(mp_resp_buf[..]) == "parts=3");

    // Pooled multipart POST (2 requests over 1 keep-alive connection)
    var mp_pool = honk_http::http_pool_new();
    var mp_purl: u8[>..] = [];
    mp_purl.append(endpoint);
    mp_purl.append("/multipart-pool");
    for i in 2 {
        var mbp: u8[>..] = [];
        var mpp = honk_http::multipart_new(mbp);
        mpp.mp_field("idx", if i == 0 { "first" } else { "second" });
        mpp.mp_file("blob", "pic.webp", "image/webp", webp);
        let rmp, okmp = honk_http::pool_post_multipart(mp_pool, mp_purl[..], mpp, mp_resp_buf);
        assert(okmp && rmp.status == 200);
        if i == 1 {
            assert(rmp.body(mp_resp_buf[..]) == "parts=2|reqs=2");
        }
    }
    honk_http::http_pool_close(mp_pool);

    print("ALL S3 + MULTIPART TESTS PASSED");
}
