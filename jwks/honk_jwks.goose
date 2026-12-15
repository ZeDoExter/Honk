// honk_jwks.goose -- opt-in zero-compile-dep asymmetric JWT (RS256, ES256, EdDSA)
// and JWKS verification + scoped route/group guards (`honk_jwks::`).
//
// Declared beside honk_jwks.build so apps need no .build file of their own:
//   import honk from "..";
//   import honk_jwks from "../jwks";
//
// Uses src/shim/honk_crypto_shim.c (lazy runtime dlopen("libcrypto.so.3") + dlsym,
// 0 compile-time -dev libs, 0 bytes linked into binaries that do not import it).
// Fixed-slot 32-key in-memory JWKS cache (zero heap allocations).

namespace honk_jwks;

import std;
import json;
import honk from "..";

extern fn hcrypto_verify_pem(alg_id: i32, pem_pub: const u8[:], msg: const u8[:], sig: const u8[:]) -> i32;
extern fn hcrypto_verify_jwk_rsa(n_bytes: const u8[:], e_bytes: const u8[:], msg: const u8[:], sig: const u8[:]) -> i32;
extern fn hcrypto_verify_jwk_ec256(x_bytes: const u8[:], y_bytes: const u8[:], msg: const u8[:], sig_rs64: const u8[:]) -> i32;
extern fn hcrypto_verify_jwk_ed25519(x_bytes: const u8[:], msg: const u8[:], sig64: const u8[:]) -> i32;

const JWKS_MAX_KEYS: i64 = 32;
const ALG_RS256: i32 = 1;
const ALG_ES256: i32 = 2;
const ALG_EDDSA: i32 = 3;

struct JwksKey {
    active: bool,
    kid: u8[128],
    kid_len: i64,
    kty: u8[16],
    kty_len: i64,
    alg: u8[16],
    alg_len: i64,
    key_a: u8[520],     // RSA modulus n, or EC/OKP coordinate x
    key_a_len: i64,
    key_b: u8[64],      // RSA exponent e, or EC coordinate y
    key_b_len: i64,
}

struct JwksStore {
    keys: JwksKey[32],
    count: i64,
    loaded_at_sec: i64,
    ttl_sec: i64,
}

fn empty_key() -> JwksKey {
    return JwksKey {
        active: false,
        kid: [0; 128],
        kid_len: 0,
        kty: [0; 16],
        kty_len: 0,
        alg: [0; 16],
        alg_len: 0,
        key_a: [0; 520],
        key_a_len: 0,
        key_b: [0; 64],
        key_b_len: 0,
    };
}

// Create an empty JWKS cache with the given refresh TTL in seconds (default 300s).
fn jwks_new(ttl_sec: i64 = 300) -> JwksStore {
    return JwksStore {
        keys: [empty_key(); 32],
        count: 0,
        loaded_at_sec: 0,
        ttl_sec: ttl_sec,
    };
}

// True if the store has never been loaded or its cached age >= ttl_sec.
fn jwks_is_stale(store: JwksStore&) -> bool {
    if store.loaded_at_sec <= 0 { return true; }
    if store.ttl_sec <= 0 { return true; }
    let now = honk_unix_sec();
    return (now - store.loaded_at_sec) >= store.ttl_sec;
}

inline fn b64url_val(c: u8) -> i32 {
    if c >= 'A' && c <= 'Z' { return c - 'A'; }
    if c >= 'a' && c <= 'z' { return (c - 'a') + 26; }
    if c >= '0' && c <= '9' { return (c - '0') + 52; }
    if c == '-' { return 62; }
    if c == '_' { return 63; }
    return -1;
}

// RFC 4648 §5 Base64URL decode (accepts unpadded or '='-padded input).
fn b64url_decode(src: const u8[:], out: u8[>..]&) -> const u8[:], bool {
    var slen = src.len;
    while slen > 0 && src[slen - 1] == '=' { slen--; }
    if slen % 4 == 1 { return "", false; }
    let start = out.len;
    var i: i64 = 0;
    while i + 4 <= slen {
        let a = b64url_val(src[i]);
        let b = b64url_val(src[i + 1]);
        let c = b64url_val(src[i + 2]);
        let d = b64url_val(src[i + 3]);
        if a < 0 || b < 0 || c < 0 || d < 0 { return "", false; }
        let v = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((v >> 16) & 0xff) as! u8);
        out.push(((v >> 8) & 0xff) as! u8);
        out.push((v & 0xff) as! u8);
        i += 4;
    }
    let rem = slen - i;
    if rem == 2 {
        let a = b64url_val(src[i]);
        let b = b64url_val(src[i + 1]);
        if a < 0 || b < 0 { return "", false; }
        let v = (a << 18) | (b << 12);
        out.push(((v >> 16) & 0xff) as! u8);
    } else if rem == 3 {
        let a = b64url_val(src[i]);
        let b = b64url_val(src[i + 1]);
        let c = b64url_val(src[i + 2]);
        if a < 0 || b < 0 || c < 0 { return "", false; }
        let v = (a << 18) | (b << 12) | (c << 6);
        out.push(((v >> 16) & 0xff) as! u8);
        out.push(((v >> 8) & 0xff) as! u8);
    }
    return out[start..], true;
}

fn alg_to_id(alg: const u8[:]) -> i32 {
    if alg == "RS256" { return ALG_RS256; }
    if alg == "ES256" { return ALG_ES256; }
    if alg == "EdDSA" { return ALG_EDDSA; }
    return 0;
}

fn copy_fixed_128(dst: u8[128]&, src: const u8[:]) -> i64 {
    for i in src.len { dst[i] = src[i]; }
    return src.len;
}

fn copy_fixed_16(dst: u8[16]&, src: const u8[:]) -> i64 {
    for i in src.len { dst[i] = src[i]; }
    return src.len;
}

fn copy_fixed_520(dst: u8[520]&, src: const u8[:]) -> i64 {
    for i in src.len { dst[i] = src[i]; }
    return src.len;
}

fn copy_fixed_64(dst: u8[64]&, src: const u8[:]) -> i64 {
    for i in src.len { dst[i] = src[i]; }
    return src.len;
}

// Parse a JWKS JSON document (`{"keys":[...]}`) into `store` (up to 32 keys).
// Skips unsupported key types/algorithms (including symmetric `"oct"` / `HS*` / `none`)
// without failing the entire set. Returns `(loaded_count, true)` on valid JWKS JSON.
fn jwks_load_json(store: JwksStore&, jwks_json: const u8[:]) -> i64, bool {
    var doc: json::Node[>..] = [];
    var dstr: u8[>..] = [];
    let root, _err = json::parse(jwks_json, doc, dstr);
    if !root { return 0, false; }

    let keys_node = json::member(root, "keys");
    if !keys_node { return 0, false; }
    var is_arr = false;
    match keys_node.val {
        Arr => { is_arr = true; },
        _ => {},
    }
    if !is_arr { return 0, false; }

    var loaded: i64 = 0;
    var tmp: u8[>..] = [];
    var kslots: JwksKey[32] = [empty_key(); 32];

    var el = keys_node.first;
    while el {
        if loaded >= JWKS_MAX_KEYS { break; }
        var is_obj = false;
        match el.val {
            Obj => { is_obj = true; },
            _ => {},
        }
        if is_obj {
            let kty, kty_ok = json::as_string(json::member(el, "kty"));
            let use_node = json::member(el, "use");
            var use_ok = true;
            if use_node {
                let u, uok = json::as_string(use_node);
                if !uok || u != "sig" { use_ok = false; }
            }

            let kid_node = json::member(el, "kid");
            var kid_buf: u8[128] = [0; 128];
            var kid_len: i64 = 0;
            var kid_valid = true;
            if kid_node {
                let ks, kok = json::as_string(kid_node);
                if !kok || ks.len > 128 { kid_valid = false; }
                else {
                    for i in ks.len { kid_buf[i] = ks[i]; }
                    kid_len = ks.len;
                }
            }

            let alg_node = json::member(el, "alg");
            var alg_buf: u8[16] = [0; 16];
            var alg_len: i64 = 0;
            var alg_valid = true;
            if alg_node {
                let as_s, aok = json::as_string(alg_node);
                if !aok || alg_to_id(as_s) == 0 || as_s.len > 16 {
                    alg_valid = false;
                } else {
                    for i in as_s.len { alg_buf[i] = as_s[i]; }
                    alg_len = as_s.len;
                }
            }
            let alg = alg_buf[..alg_len];

            if kty_ok && use_ok && kid_valid && alg_valid {
                if kty == "RSA" && (alg.len == 0 || alg == "RS256") {
                    let n_b64, nok = json::as_string(json::member(el, "n"));
                    let e_b64, eok = json::as_string(json::member(el, "e"));
                    if nok && eok {
                        // Copy n out of `tmp` before the next decode appends to it
                        // (a builder slice must never outlive another append).
                        var n_tmp: u8[520] = [0; 520];
                        let n_dec, ndok = b64url_decode(n_b64, tmp);
                        if ndok && n_dec.len >= 64 && n_dec.len <= 520 {
                            for i in n_dec.len { n_tmp[i] = n_dec[i]; }
                        }
                        let n_len = if ndok { n_dec.len } else { 0 };
                        let e_dec, edok = b64url_decode(e_b64, tmp);
                        if ndok && edok && n_len >= 64 && n_len <= 520 && e_dec.len >= 1 && e_dec.len <= 64 {
                            kslots[loaded].active = true;
                            kslots[loaded].kid_len = copy_fixed_128(kslots[loaded].kid, kid_buf[..kid_len]);
                            kslots[loaded].kty_len = copy_fixed_16(kslots[loaded].kty, kty);
                            kslots[loaded].alg_len = copy_fixed_16(kslots[loaded].alg, alg);
                            kslots[loaded].key_a_len = copy_fixed_520(kslots[loaded].key_a, n_tmp[..n_len]);
                            kslots[loaded].key_b_len = copy_fixed_64(kslots[loaded].key_b, e_dec);
                            loaded++;
                        }
                    }
                } else if kty == "EC" && (alg.len == 0 || alg == "ES256") {
                    let crv, cok = json::as_string(json::member(el, "crv"));
                    let x_b64, xok = json::as_string(json::member(el, "x"));
                    let y_b64, yok = json::as_string(json::member(el, "y"));
                    if cok && crv == "P-256" && xok && yok {
                        // Copy x before decoding y into the same builder.
                        var x_tmp: u8[32] = [0; 32];
                        let x_dec, xdok = b64url_decode(x_b64, tmp);
                        if xdok && x_dec.len == 32 {
                            for i in 32 { x_tmp[i] = x_dec[i]; }
                        }
                        let x_len = if xdok { x_dec.len } else { 0 };
                        let y_dec, ydok = b64url_decode(y_b64, tmp);
                        if xdok && ydok && x_len == 32 && y_dec.len == 32 {
                            kslots[loaded].active = true;
                            kslots[loaded].kid_len = copy_fixed_128(kslots[loaded].kid, kid_buf[..kid_len]);
                            kslots[loaded].kty_len = copy_fixed_16(kslots[loaded].kty, kty);
                            kslots[loaded].alg_len = copy_fixed_16(kslots[loaded].alg, alg);
                            kslots[loaded].key_a_len = copy_fixed_520(kslots[loaded].key_a, x_tmp[..]);
                            kslots[loaded].key_b_len = copy_fixed_64(kslots[loaded].key_b, y_dec);
                            loaded++;
                        }
                    }
                } else if kty == "OKP" && (alg.len == 0 || alg == "EdDSA") {
                    let crv, cok = json::as_string(json::member(el, "crv"));
                    let x_b64, xok = json::as_string(json::member(el, "x"));
                    if cok && crv == "Ed25519" && xok {
                        let x_dec, xdok = b64url_decode(x_b64, tmp);
                        if xdok && x_dec.len == 32 {
                            kslots[loaded].active = true;
                            kslots[loaded].kid_len = copy_fixed_128(kslots[loaded].kid, kid_buf[..kid_len]);
                            kslots[loaded].kty_len = copy_fixed_16(kslots[loaded].kty, kty);
                            kslots[loaded].alg_len = copy_fixed_16(kslots[loaded].alg, alg);
                            kslots[loaded].key_a_len = copy_fixed_520(kslots[loaded].key_a, x_dec);
                            kslots[loaded].key_b_len = 0;
                            loaded++;
                        }
                    }
                }
            }
        }
        el .= el.next;
    }

    for i in JWKS_MAX_KEYS {
        store.keys[i] = kslots[i];
    }
    store.count = loaded;
    store.loaded_at_sec = honk_unix_sec();
    return loaded, true;
}

fn split_jwt(token: const u8[:]) -> i64, i64, bool {
    var d1: i64 = -1;
    var d2: i64 = -1;
    for ch, i in token {
        if ch == '.' {
            if d1 < 0 { d1 = i; }
            else if d2 < 0 { d2 = i; }
            else { return -1, -1, false; }
        }
    }
    if d1 <= 0 || d2 <= d1 + 1 || d2 + 1 >= token.len { return -1, -1, false; }
    return d1, d2, true;
}

fn validate_claims(claims_json: const u8[:], expected_iss: const u8[:],
                   expected_aud: const u8[:], leeway_sec: i64) -> bool {
    var pdoc: json::Node[>..] = [];
    var pdstr: u8[>..] = [];
    let proot, _pe = json::parse(claims_json, pdoc, pdstr);
    if !proot { return false; }

    var is_obj = false;
    match proot.val {
        Obj => { is_obj = true; },
        _ => {},
    }
    if !is_obj { return false; }

    let now = honk_unix_sec();
    let exp_node = json::member(proot, "exp");
    if exp_node {
        let exp, eok = json::as_i64(exp_node);
        if !eok || exp + leeway_sec <= now { return false; }
    }
    let nbf_node = json::member(proot, "nbf");
    if nbf_node {
        let nbf, nok = json::as_i64(nbf_node);
        if !nok || nbf - leeway_sec > now { return false; }
    }

    if expected_iss.len > 0 {
        let iss, iok = json::as_string(json::member(proot, "iss"));
        if !iok || iss != expected_iss { return false; }
    }

    if expected_aud.len > 0 {
        let aud_node = json::member(proot, "aud");
        if !aud_node { return false; }
        let aud_str, asok = json::as_string(aud_node);
        if asok {
            if aud_str != expected_aud { return false; }
        } else {
            var is_arr = false;
            match aud_node.val {
                Arr => { is_arr = true; },
                _ => {},
            }
            if !is_arr { return false; }
            var aud_found = false;
            var el = aud_node.first;
            while el {
                let s, sok = json::as_string(el);
                if sok && s == expected_aud {
                    aud_found = true;
                    break;
                }
                el .= el.next;
            }
            if !aud_found { return false; }
        }
    }
    return true;
}

fn verify_slot_sig(slot: JwksKey&, alg_id: i32, tok_alg: const u8[:],
                   signing_input: const u8[:], sig_bytes: const u8[:]) -> bool {
    if !slot.active { return false; }
    if slot.alg_len > 0 && slot.alg[..slot.alg_len] != tok_alg {
        return false;
    }
    let kty = slot.kty[..slot.kty_len];
    if alg_id == ALG_RS256 && kty == "RSA" {
        return hcrypto_verify_jwk_rsa(
            slot.key_a[..slot.key_a_len],
            slot.key_b[..slot.key_b_len],
            signing_input,
            sig_bytes
        ) == 1;
    }
    if alg_id == ALG_ES256 && kty == "EC" {
        return hcrypto_verify_jwk_ec256(
            slot.key_a[..slot.key_a_len],
            slot.key_b[..slot.key_b_len],
            signing_input,
            sig_bytes
        ) == 1;
    }
    if alg_id == ALG_EDDSA && kty == "OKP" {
        return hcrypto_verify_jwk_ed25519(
            slot.key_a[..slot.key_a_len],
            signing_input,
            sig_bytes
        ) == 1;
    }
    return false;
}

// Verify an asymmetric JWT (RS256, ES256, EdDSA) against a JwksStore cache.
// Rejects `alg: "none"`, symmetric `HS*` algs (alg-confusion), unknown `kid`,
// invalid signatures, expired `exp`, future `nbf`, and mismatched `iss`/`aud`.
// Decodes payload JSON into `out_claims` and returns a slice into `out_claims`.
fn jwks_verify(store: JwksStore&, token: const u8[:], out_claims: u8[>..]&,
               expected_iss: const u8[:] = "", expected_aud: const u8[:] = "",
               leeway_sec: i64 = 0) -> const u8[:], bool {
    if store.count <= 0 { return "", false; }
    let d1, d2, sok = split_jwt(token);
    if !sok { return "", false; }

    let hdr_b64 = token[..d1];
    let pay_b64 = token[d1 + 1 .. d2];
    let sig_b64 = token[d2 + 1 ..];
    let signing_input = token[..d2];

    var hdr_buf: u8[>..] = [];
    let hdr_json, hok = b64url_decode(hdr_b64, hdr_buf);
    if !hok { return "", false; }

    var hdoc: json::Node[>..] = [];
    var hdstr: u8[>..] = [];
    let hroot, _he = json::parse(hdr_json, hdoc, hdstr);
    if !hroot { return "", false; }

    let alg, aok = json::as_string(json::member(hroot, "alg"));
    if !aok { return "", false; }
    let alg_id = alg_to_id(alg);
    if alg_id == 0 { return "", false; }

    let kid_node = json::member(hroot, "kid");
    var tok_kid_buf: u8[128] = [0; 128];
    var tok_kid_len: i64 = 0;
    var has_kid = false;
    if kid_node {
        let ks, kok = json::as_string(kid_node);
        if !kok || ks.len > 128 { return "", false; }
        if ks.len > 0 {
            for i in ks.len { tok_kid_buf[i] = ks[i]; }
            tok_kid_len = ks.len;
            has_kid = true;
        }
    }

    var sig_buf: u8[>..] = [];
    let sig_bytes, sigok = b64url_decode(sig_b64, sig_buf);
    if !sigok || sig_bytes.len == 0 { return "", false; }

    var verified = false;
    for i in store.count {
        if has_kid {
            if store.keys[i].kid_len != tok_kid_len { continue; }
            if store.keys[i].kid[..store.keys[i].kid_len] != tok_kid_buf[..tok_kid_len] { continue; }
        }
        if verify_slot_sig(store.keys[i], alg_id, alg, signing_input, sig_bytes) {
            verified = true;
            break;
        }
    }
    if !verified { return "", false; }

    let claims_json, pok = b64url_decode(pay_b64, out_claims);
    if !pok { return "", false; }
    if !validate_claims(claims_json, expected_iss, expected_aud, leeway_sec) {
        return "", false;
    }
    return claims_json, true;
}

// Verify an asymmetric JWT (RS256, ES256, EdDSA) against a static PEM public key.
// `allowed_alg` MUST be `"RS256"`, `"ES256"`, or `"EdDSA"` and must match the
// token's `alg` header (prevents `alg: "none"` and `HS256` alg-confusion attacks).
fn jwt_verify_pem(token: const u8[:], pem_pub: const u8[:], allowed_alg: const u8[:],
                  out_claims: u8[>..]&, expected_iss: const u8[:] = "",
                  expected_aud: const u8[:] = "", leeway_sec: i64 = 0) -> const u8[:], bool {
    let want_id = alg_to_id(allowed_alg);
    if want_id == 0 { return "", false; }

    let d1, d2, sok = split_jwt(token);
    if !sok { return "", false; }

    let hdr_b64 = token[..d1];
    let pay_b64 = token[d1 + 1 .. d2];
    let sig_b64 = token[d2 + 1 ..];
    let signing_input = token[..d2];

    var hdr_buf: u8[>..] = [];
    let hdr_json, hok = b64url_decode(hdr_b64, hdr_buf);
    if !hok { return "", false; }

    var hdoc: json::Node[>..] = [];
    var hdstr: u8[>..] = [];
    let hroot, _he = json::parse(hdr_json, hdoc, hdstr);
    if !hroot { return "", false; }

    let alg, aok = json::as_string(json::member(hroot, "alg"));
    if !aok || alg != allowed_alg { return "", false; }

    var sig_buf: u8[>..] = [];
    let sig_bytes, sigok = b64url_decode(sig_b64, sig_buf);
    if !sigok || sig_bytes.len == 0 { return "", false; }

    if hcrypto_verify_pem(want_id, pem_pub, signing_input, sig_bytes) != 1 {
        return "", false;
    }

    let claims_json, pok = b64url_decode(pay_b64, out_claims);
    if !pok { return "", false; }
    if !validate_claims(claims_json, expected_iss, expected_aud, leeway_sec) {
        return "", false;
    }
    return claims_json, true;
}

// Read a string claim from a verified JWT payload JSON slice (zero-DOM).
fn jwks_claim_str(app: honk::Ctx&, payload_json: const u8[:], key: const u8[:]) -> const u8[:], bool {
    var r = json::reader(payload_json);
    var found = false;
    var val_len: i64 = 0;
    let start = app.tmp.len;
    json::each_member(r) { k =>
        if k == key && !found {
            let s = json::read_string(r, app.tmp);
            if app.tmp.len == start {
                app.tmp.append(s);
            }
            val_len = s.len;
            found = true;
        } else {
            json::skip(r);
        }
    };
    if !json::finish(r) || !found { return "", false; }
    return app.tmp[start .. start + val_len], true;
}

// Read an integer claim from a verified JWT payload JSON slice (zero-DOM).
fn jwks_claim_int(_app: honk::Ctx&, payload_json: const u8[:], key: const u8[:]) -> i64, bool {
    var r = json::reader(payload_json);
    var found = false;
    var out_v: i64 = 0;
    json::each_member(r) { k =>
        if k == key && !found {
            out_v = json::read_int(r);
            found = true;
        } else {
            json::skip(r);
        }
    };
    if !json::finish(r) || !found { return 0, false; }
    return out_v, true;
}

// Scoped JWKS JWT route/group guard: verifies `Authorization: Bearer <jwt>`,
// populates `app.user` (from `"sub"`, if present) + `app.authed = true`, and runs
// `F(claims_json)` — else stages `401` and marks `app.handled = true`.
inline fn jwt_jwks<F>(app: honk::Ctx&, store: JwksStore&, expected_iss: const u8[:] = "",
                      expected_aud: const u8[:] = "", leeway_sec: i64 = 0) {
    if app.handled { return; }
    let tok, bok = app.bearer_token();
    if !bok {
        if app.json_err_mode { app.json_error(401, "unauthorized"); }
        else { app.text(401, "Unauthorized"); }
        app.handled = true;
    } else {
        // Separate builder: `jwks_claim_str` appends to app.tmp below.
        var claims_buf: u8[>..] = [];
        let claims, vok = jwks_verify(store, tok, claims_buf, expected_iss, expected_aud, leeway_sec);
        if !vok {
            if app.json_err_mode { app.json_error(401, "invalid or expired token"); }
            else { app.text(401, "Unauthorized"); }
            app.handled = true;
        } else {
            let sub, sok = jwks_claim_str(app, claims, "sub");
            if sok { app.user = sub; }
            app.authed = true;
            F(claims);
        }
    }
}

// Scoped PEM JWT route/group guard: verifies `Authorization: Bearer <jwt>` against
// a static PEM public key and pinned `allowed_alg` (`"RS256"`, `"ES256"`, or `"EdDSA"`).
inline fn jwt_pem<F>(app: honk::Ctx&, pem_pub: const u8[:], allowed_alg: const u8[:],
                     expected_iss: const u8[:] = "", expected_aud: const u8[:] = "",
                     leeway_sec: i64 = 0) {
    if app.handled { return; }
    let tok, bok = app.bearer_token();
    if !bok {
        if app.json_err_mode { app.json_error(401, "unauthorized"); }
        else { app.text(401, "Unauthorized"); }
        app.handled = true;
    } else {
        // Separate builder: `jwks_claim_str` appends to app.tmp below.
        var claims_buf: u8[>..] = [];
        let claims, vok = jwt_verify_pem(tok, pem_pub, allowed_alg, claims_buf,
                                         expected_iss, expected_aud, leeway_sec);
        if !vok {
            if app.json_err_mode { app.json_error(401, "invalid or expired token"); }
            else { app.text(401, "Unauthorized"); }
            app.handled = true;
        } else {
            let sub, sok = jwks_claim_str(app, claims, "sub");
            if sok { app.user = sub; }
            app.authed = true;
            F(claims);
        }
    }
}
