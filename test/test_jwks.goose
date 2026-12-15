// test/test_jwks.goose -- unit + HTTP guard tests for opt-in `jwks/` package.
// Usage:
//   ./test_jwks verify <fixtures.json>
//   ./test_jwks serve <port> <fixtures.json>

import std;
import os;
import json;
import honk from "..";
import honk.src.honk_test.honk_test;
import honk_jwks from "../jwks";

fn get_str(root: json::Node?, key: const u8[:]) -> const u8[:] {
    let v, ok = json::as_string(json::member(root, key));
    assert(ok);
    return v;
}

fn run_verify_tests(fixtures_path: const u8[:]) {
    var raw: u8[>..] = [];
    assert(read_file(fixtures_path, raw));

    var doc: json::Node[>..] = [];
    var dstr: u8[>..] = [];
    let root, _err = json::parse(raw[..], doc, dstr);
    assert(root);

    let jwks_v1 = get_str(root, "jwks_v1");
    let jwks_v2 = get_str(root, "jwks_v2");
    let jwks_nokid = get_str(root, "jwks_nokid");
    let rsa_pem = get_str(root, "rsa_pem");
    let ec_pem = get_str(root, "ec_pem");
    let ed_pem = get_str(root, "ed_pem");

    let rsa_valid = get_str(root, "rsa_valid");
    let rsa_nokid = get_str(root, "rsa_nokid");
    let ec_valid = get_str(root, "ec_valid");
    let ec_highbit_valid = get_str(root, "ec_highbit_valid");
    let ec_leadzero_valid = get_str(root, "ec_leadzero_valid");
    let ed_valid = get_str(root, "ed_valid");

    let rsa_tampered_pay = get_str(root, "rsa_tampered_pay");
    let rsa_tampered_sig = get_str(root, "rsa_tampered_sig");
    let ec_tampered = get_str(root, "ec_tampered");
    let ed_tampered = get_str(root, "ed_tampered");

    let rsa_expired = get_str(root, "rsa_expired");
    let rsa_expired_leeway = get_str(root, "rsa_expired_leeway");
    let rsa_future_nbf = get_str(root, "rsa_future_nbf");
    let rsa_nbf_leeway = get_str(root, "rsa_nbf_leeway");

    let rsa_wrong_iss = get_str(root, "rsa_wrong_iss");
    let rsa_aud_str_ok = get_str(root, "rsa_aud_str_ok");
    let rsa_aud_str_bad = get_str(root, "rsa_aud_str_bad");
    let ec_aud_arr_ok = get_str(root, "ec_aud_arr_ok");
    let ec_aud_arr_bad = get_str(root, "ec_aud_arr_bad");

    let alg_none = get_str(root, "alg_none");
    let alg_hs256_rsa_pem = get_str(root, "alg_hs256_rsa_pem");
    let alg_hs256_ec_pem = get_str(root, "alg_hs256_ec_pem");
    let wrong_kid = get_str(root, "wrong_kid");
    let rsa_v2_valid = get_str(root, "rsa_v2_valid");

    // 1. JwksStore initialization, staleness, and loading (ignoring oct/enc keys)
    var store = honk_jwks::jwks_new(300);
    assert(honk_jwks::jwks_is_stale(store));
    let n1, ok1 = honk_jwks::jwks_load_json(store, jwks_v1);
    assert(ok1 && n1 == 3); // rsa-1, ec-1, ed-1 (oct & enc skipped)
    assert(!honk_jwks::jwks_is_stale(store));

    var zero_ttl_store = honk_jwks::jwks_new(0);
    let _nz, okz = honk_jwks::jwks_load_json(zero_ttl_store, jwks_v1);
    assert(okz && honk_jwks::jwks_is_stale(zero_ttl_store));

    // Bad JWKS JSON must fail cleanly without corrupting valid store
    let nbad, okbad = honk_jwks::jwks_load_json(store, "{\"not_keys\":[]}");
    assert(!okbad && nbad == 0 && store.count == 3);

    var claims: u8[>..] = [];

    // 2. Valid RS256, ES256 (including high-bit & leading-zero r/s), and EdDSA via JWKS
    let c_rsa, vok_rsa = honk_jwks::jwks_verify(store, rsa_valid, claims, "https://auth.example", "honk-api", 0);
    assert(vok_rsa && c_rsa.len > 0);

    let c_ec, vok_ec = honk_jwks::jwks_verify(store, ec_valid, claims, "https://auth.example", "honk-api", 0);
    assert(vok_ec && c_ec.len > 0);

    let _chb, vok_hb = honk_jwks::jwks_verify(store, ec_highbit_valid, claims, "https://auth.example", "honk-api", 0);
    assert(vok_hb);

    let _clz, vok_lz = honk_jwks::jwks_verify(store, ec_leadzero_valid, claims, "https://auth.example", "honk-api", 0);
    assert(vok_lz);

    let c_ed, vok_ed = honk_jwks::jwks_verify(store, ed_valid, claims, "https://auth.example", "honk-api", 0);
    assert(vok_ed && c_ed.len > 0);

    // 3. No-kid JWKS + token without kid
    var nokid_store = honk_jwks::jwks_new(300);
    let nnk, oknk = honk_jwks::jwks_load_json(nokid_store, jwks_nokid);
    assert(oknk && nnk == 1);
    let _cnk, vok_nk = honk_jwks::jwks_verify(nokid_store, rsa_nokid, claims, "https://auth.example", "honk-api", 0);
    assert(vok_nk);

    // 4. Tampered tokens rejected
    let _t1, ok_t1 = honk_jwks::jwks_verify(store, rsa_tampered_pay, claims);
    assert(!ok_t1);
    let _t2, ok_t2 = honk_jwks::jwks_verify(store, rsa_tampered_sig, claims);
    assert(!ok_t2);
    let _t3, ok_t3 = honk_jwks::jwks_verify(store, ec_tampered, claims);
    assert(!ok_t3);
    let _t4, ok_t4 = honk_jwks::jwks_verify(store, ed_tampered, claims);
    assert(!ok_t4);

    // 5. exp / nbf / leeway checks
    let _e1, ok_e1 = honk_jwks::jwks_verify(store, rsa_expired, claims);
    assert(!ok_e1);
    let _e2, ok_e2 = honk_jwks::jwks_verify(store, rsa_expired_leeway, claims, "", "", 0);
    assert(!ok_e2);
    let _e3, ok_e3 = honk_jwks::jwks_verify(store, rsa_expired_leeway, claims, "", "", 10);
    assert(ok_e3);

    let _n1, ok_n1 = honk_jwks::jwks_verify(store, rsa_future_nbf, claims);
    assert(!ok_n1);
    let _n2, ok_n2 = honk_jwks::jwks_verify(store, rsa_nbf_leeway, claims, "", "", 0);
    assert(!ok_n2);
    let _n3, ok_n3 = honk_jwks::jwks_verify(store, rsa_nbf_leeway, claims, "", "", 10);
    assert(ok_n3);

    // 6. iss & aud (string and array) validation
    let _wi, ok_wi = honk_jwks::jwks_verify(store, rsa_wrong_iss, claims, "https://auth.example", "honk-api", 0);
    assert(!ok_wi);
    let _as1, ok_as1 = honk_jwks::jwks_verify(store, rsa_aud_str_ok, claims, "https://auth.example", "honk-api", 0);
    assert(ok_as1);
    let _as2, ok_as2 = honk_jwks::jwks_verify(store, rsa_aud_str_bad, claims, "https://auth.example", "honk-api", 0);
    assert(!ok_as2);
    let _aa1, ok_aa1 = honk_jwks::jwks_verify(store, ec_aud_arr_ok, claims, "https://auth.example", "honk-api", 0);
    assert(ok_aa1);
    let _aa2, ok_aa2 = honk_jwks::jwks_verify(store, ec_aud_arr_bad, claims, "https://auth.example", "honk-api", 0);
    assert(!ok_aa2);

    // 7. Algorithm-confusion & unknown kid rejection
    let _an, ok_an = honk_jwks::jwks_verify(store, alg_none, claims);
    assert(!ok_an);
    let _ah1, ok_ah1 = honk_jwks::jwks_verify(store, alg_hs256_rsa_pem, claims);
    assert(!ok_ah1);
    let _wk, ok_wk = honk_jwks::jwks_verify(store, wrong_kid, claims);
    assert(!ok_wk);

    // 8. PEM verification (RS256, ES256, EdDSA + alg-confusion + wrong allowed_alg)
    let _p1, pok1 = honk_jwks::jwt_verify_pem(rsa_valid, rsa_pem, "RS256", claims, "https://auth.example", "honk-api", 0);
    assert(pok1);
    let _p2, pok2 = honk_jwks::jwt_verify_pem(ec_valid, ec_pem, "ES256", claims, "https://auth.example", "honk-api", 0);
    assert(pok2);
    let _p3, pok3 = honk_jwks::jwt_verify_pem(ed_valid, ed_pem, "EdDSA", claims, "https://auth.example", "honk-api", 0);
    assert(pok3);

    let _pn, pokn = honk_jwks::jwt_verify_pem(alg_none, rsa_pem, "none", claims);
    assert(!pokn);
    let _ph1, pokh1 = honk_jwks::jwt_verify_pem(alg_hs256_rsa_pem, rsa_pem, "HS256", claims);
    assert(!pokh1);
    let _ph2, pokh2 = honk_jwks::jwt_verify_pem(alg_hs256_rsa_pem, rsa_pem, "RS256", claims);
    assert(!pokh2);
    let _ph3, pokh3 = honk_jwks::jwt_verify_pem(alg_hs256_ec_pem, ec_pem, "ES256", claims);
    assert(!pokh3);
    let _pmis, pokmis = honk_jwks::jwt_verify_pem(ec_valid, ec_pem, "RS256", claims);
    assert(!pokmis);

    // 9. Key rotation: rsa_v2_valid fails before rotation, passes after loading jwks_v2,
    //    and old rsa-1 key is evicted.
    let _r0, ok_r0 = honk_jwks::jwks_verify(store, rsa_v2_valid, claims, "https://auth.example", "honk-api", 0);
    assert(!ok_r0);
    let n2, ok2 = honk_jwks::jwks_load_json(store, jwks_v2);
    assert(ok2 && n2 == 2);
    let _r1, ok_r1 = honk_jwks::jwks_verify(store, rsa_v2_valid, claims, "https://auth.example", "honk-api", 0);
    assert(ok_r1);
    let _r_old, ok_r_old = honk_jwks::jwks_verify(store, rsa_valid, claims, "https://auth.example", "honk-api", 0);
    assert(!ok_r_old);
    let _r_ec, ok_r_ec = honk_jwks::jwks_verify(store, ec_valid, claims, "https://auth.example", "honk-api", 0);
    assert(ok_r_ec);

    // 10. In-memory tester() guard verification (jwt_jwks & jwt_pem)
    var t = honk::tester();
    var auth_hdr: u8[>..] = [];
    auth_hdr.append("Authorization: Bearer ");
    auth_hdr.append(rsa_v2_valid);
    auth_hdr.append("\r\n");
    t.get_headers("/api/me", auth_hdr[..]) { app =>
        app.group("/api") {
            honk_jwks::jwt_jwks(app, store, "https://auth.example", "honk-api", 0) { c =>
                app.get("/me") {
                    app.json() { j =>
                        j.set("user", app.user);
                        j.set("authed", app.authed);
                        j.set("has_claims", c.len > 0);
                    };
                };
            };
        };
    };
    assert(t.status == 200);

    var pem_hdr: u8[>..] = [];
    pem_hdr.append("Authorization: Bearer ");
    pem_hdr.append(ed_valid);
    pem_hdr.append("\r\n");
    t.get_headers("/pem/me", pem_hdr[..]) { app =>
        honk_jwks::jwt_pem(app, ed_pem, "EdDSA", "https://auth.example", "honk-api", 0) { _c =>
            app.get("/pem/me") { app.ok(app.user); };
        };
    };
    assert(t.status == 200 && t.body() == "ed-user");

    t.get_headers("/api/me", "Authorization: Bearer bad.tok.here\r\n") { app =>
        app.json_errors();
        honk_jwks::jwt_jwks(app, store, "https://auth.example", "honk-api", 0) { _c =>
            app.get("/api/me") { app.ok("nope"); };
        };
    };
    assert(t.status == 401);

    print("test_jwks verify: ALL UNIT CHECKS PASSED");
}

fn run_server(port: i32, fixtures_path: const u8[:]) {
    var raw: u8[>..] = [];
    assert(read_file(fixtures_path, raw));

    var doc: json::Node[>..] = [];
    var dstr: u8[>..] = [];
    let root, _err = json::parse(raw[..], doc, dstr);
    assert(root);

    let jwks_v1 = get_str(root, "jwks_v1");
    let jwks_v2 = get_str(root, "jwks_v2");
    let rsa_pem = get_str(root, "rsa_pem");
    let ec_pem = get_str(root, "ec_pem");
    let ed_pem = get_str(root, "ed_pem");

    var store = honk_jwks::jwks_new(300);
    let n1, ok1 = honk_jwks::jwks_load_json(store, jwks_v1);
    assert(ok1 && n1 == 3);

    print("test_jwks server listening on ", port);
    flush_stdout();

    honk::listen(port) { app =>
        app.get("/health", "ok");

        app.post("/rotate") {
            let n2, ok2 = honk_jwks::jwks_load_json(store, jwks_v2);
            assert(ok2 && n2 == 2);
            app.json() { j => j.set("rotated", true); j.set("keys", n2); };
        };

        app.group("/api") {
            honk_jwks::jwt_jwks(app, store, "https://auth.example", "honk-api", 30) { claims =>
                app.get("/me") {
                    let sub, sok = honk_jwks::jwks_claim_str(app, claims, "sub");
                    app.json() { j =>
                        j.set("user", app.user);
                        j.set("authed", app.authed);
                        j.set("sub", if sok { sub } else { "" });
                    };
                };
            };
        };

        app.group("/json-err") {
            app.json_errors();
            honk_jwks::jwt_jwks(app, store, "https://auth.example", "honk-api", 0) { _claims =>
                app.get("/me") { app.ok(app.user); };
            };
        };

        app.group("/pem-rsa") {
            honk_jwks::jwt_pem(app, rsa_pem, "RS256", "https://auth.example", "honk-api", 0) { _claims =>
                app.get("/me") {
                    app.json() { j =>
                        j.set("user", app.user);
                        j.set("authed", app.authed);
                    };
                };
            };
        };

        app.group("/pem-ec") {
            honk_jwks::jwt_pem(app, ec_pem, "ES256", "https://auth.example", "honk-api", 0) { _claims =>
                app.get("/me") { app.ok(app.user); };
            };
        };

        app.group("/pem-ed") {
            honk_jwks::jwt_pem(app, ed_pem, "EdDSA", "https://auth.example", "honk-api", 0) { _claims =>
                app.get("/me") { app.ok(app.user); };
            };
        };
    };
}

fn main() {
    let a = args();
    assert(a.len >= 3);
    if a[1] == "verify" {
        run_verify_tests(a[2]);
    } else if a[1] == "serve" {
        assert(a.len >= 4);
        let p, ok = parse_int(a[2]);
        assert(ok);
        run_server(p as! i32, a[3]);
    } else {
        abort("unknown mode");
    }
}
