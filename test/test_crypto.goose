// test/test_crypto.goose -- unit & cross-verification tests for opt-in `crypto/` package.
// Usage:
//   ./test_crypto                              (runs built-in unit suite)
//   ./test_crypto unit                         (runs built-in unit suite)
//   ./test_crypto cross <in.json> <out.json>   (cross-checks Python cryptography fixtures)

import std;
import os;
import json;
import honk from "..";
import honk_crypto from "../crypto";

fn hex_encode(bytes: const u8[:], out: u8[>..]&) -> const u8[:] {
    let hx = "0123456789abcdef";
    let s = out.len;
    for b in bytes {
        out.push(hx[((b >> 4) & 15) as! i64]);
        out.push(hx[(b & 15) as! i64]);
    }
    return out[s..];
}

fn hex_nibble(c: u8) -> i32 {
    if c >= '0' && c <= '9' { return (c - '0') as! i32; }
    if c >= 'a' && c <= 'f' { return ((c - 'a') + 10) as! i32; }
    if c >= 'A' && c <= 'F' { return ((c - 'A') + 10) as! i32; }
    return -1;
}

fn hex_decode(hx: const u8[:], out: u8[>..]&) -> const u8[:], bool {
    if (hx.len % 2) != 0 { return "", false; }
    let s = out.len;
    var i: i64 = 0;
    while i < hx.len {
        let hi = hex_nibble(hx[i]);
        let lo = hex_nibble(hx[i + 1]);
        if hi < 0 || lo < 0 { return "", false; }
        out.push(((hi << 4) | lo) as! u8);
        i += 2;
    }
    return out[s..], true;
}

inline fn stack_top_probe() -> i64 {
    var probe: u8[>..] = [];
    return honk_debug_stack_top(probe);
}

fn test_hkdf_vectors() {
    var buf: u8[>..] = [];
    var hexbuf: u8[>..] = [];

    // RFC 5869 Appendix A.1 (Test Case 1)
    var ikm1: u8[22] = [0x0b; 22];
    var salt1_b: u8[>..] = [];
    let salt1, s1ok = hex_decode("000102030405060708090a0b0c", salt1_b);
    assert(s1ok);
    var info1_b: u8[>..] = [];
    let info1, i1ok = hex_decode("f0f1f2f3f4f5f6f7f8f9", info1_b);
    assert(i1ok);
    buf.append("HDR:");
    let okm1, ok1 = honk_crypto::hkdf_sha256(ikm1[..], salt1, info1, 42, buf);
    assert(ok1 && okm1.len == 42);
    assert(buf[..4] == "HDR:");
    assert(hex_encode(okm1, hexbuf) == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");

    // RFC 5869 Appendix A.2 (Test Case 2: longer inputs & outputs)
    var ikm2: u8[80] = [0; 80];
    for i in 80 { ikm2[i] = i as! u8; }
    var salt2: u8[80] = [0; 80];
    for i in 80 { salt2[i] = (0x60 + i) as! u8; }
    var info2: u8[80] = [0; 80];
    for i in 80 { info2[i] = (0xb0 + i) as! u8; }
    var out2: u8[>..] = [];
    let okm2, ok2 = honk_crypto::hkdf_sha256(ikm2[..], salt2[..], info2[..], 82, out2);
    assert(ok2 && okm2.len == 82);
    assert(hex_encode(okm2, hexbuf) == "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87");

    // RFC 5869 Appendix A.3 (Test Case 3: zero-length salt & info)
    var out3: u8[>..] = [];
    let okm3, ok3 = honk_crypto::hkdf_sha256(ikm1[..], "", "", 42, out3);
    assert(ok3 && okm3.len == 42);
    assert(hex_encode(okm3, hexbuf) == "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8");

    // Boundary lengths (0, max 255*32=8160, invalid -1, invalid 8161) + prefix preservation
    var bnd: u8[>..] = [];
    bnd.append("PRE:");
    let z, zok = honk_crypto::hkdf_sha256(ikm1[..], "", "", 0, bnd);
    assert(zok && z.len == 0 && bnd[..] == "PRE:");
    let bad_neg, bnok = honk_crypto::hkdf_sha256(ikm1[..], "", "", -1, bnd);
    assert(!bnok && bad_neg.len == 0 && bnd[..] == "PRE:");
    let bad_over, book = honk_crypto::hkdf_sha256(ikm1[..], "", "", 8161, bnd);
    assert(!book && bad_over.len == 0 && bnd[..] == "PRE:");
    var maxbuf: u8[>..] = [];
    let maxokm, maxok = honk_crypto::hkdf_sha256(ikm1[..], "", "", 8160, maxbuf);
    assert(maxok && maxokm.len == 8160);
}

fn test_aes_gcm_unit() {
    var key: u8[32] = [0; 32];
    for i in 32 { key[i] = i as! u8; }

    var nonce_b: u8[>..] = [];
    let nonce, nok = hex_decode("cafebabefacedbaddecaf888", nonce_b);
    assert(nok && nonce.len == 12);

    // 1. Deterministic KAT + open + prefix preservation
    var sbuf: u8[>..] = [];
    var hexbuf: u8[>..] = [];
    sbuf.append("HDR:");
    let sealed, sok = honk_crypto::aes256_gcm_seal_nonce(
        key[..], nonce, "Hello, Honk AES-256-GCM!", "auth-header-v1", sbuf
    );
    assert(sok && sbuf[..4] == "HDR:");
    assert(hex_encode(sealed, hexbuf) == "cafebabefacedbaddecaf888c2c6cc4ac5566f53296536fd3a58da123f15f67c985a27559ded484b218c287f6eec5663448b5605");

    var obuf: u8[>..] = [];
    obuf.append("PREFIX:");
    let pt, ook = honk_crypto::aes256_gcm_open(key[..], sealed, "auth-header-v1", obuf);
    assert(ook && pt == "Hello, Honk AES-256-GCM!");
    assert(obuf[..7] == "PREFIX:" && obuf[7..] == "Hello, Honk AES-256-GCM!");

    // 2. Empty plaintext & empty AAD
    var ebuf: u8[>..] = [];
    let esealed, esok = honk_crypto::aes256_gcm_seal_nonce(key[..], nonce, "", "", ebuf);
    assert(esok && esealed.len == 28);
    assert(hex_encode(esealed, hexbuf) == "cafebabefacedbaddecaf8885b0a77e3716cc7e86cf71b26dee7d5a4");
    var eout: u8[>..] = [];
    eout.append("KEEP");
    let ept, eook = honk_crypto::aes256_gcm_open(key[..], esealed, "", eout);
    assert(eook && ept.len == 0 && eout[..] == "KEEP");

    // 3. CSPRNG nonce uniqueness & roundtrip
    var r1: u8[>..] = [];
    var r2: u8[>..] = [];
    let c1, c1ok = honk_crypto::aes256_gcm_seal(key[..], "secret-msg", "aad", r1);
    let c2, c2ok = honk_crypto::aes256_gcm_seal(key[..], "secret-msg", "aad", r2);
    assert(c1ok && c2ok && c1.len == 12 + 10 + 16 && c2.len == c1.len);
    assert(c1[..12] != c2[..12]);
    var r_open: u8[>..] = [];
    let p1, p1ok = honk_crypto::aes256_gcm_open(key[..], c1, "aad", r_open);
    assert(p1ok && p1 == "secret-msg");
    let p2, p2ok = honk_crypto::aes256_gcm_open(key[..], c2, "aad", r_open);
    assert(p2ok && p2 == "secret-msg");

    // 4. Tamper detection (nonce, ciphertext, tag, wrong AAD, wrong key, bad lengths)
    // Every failure MUST return ("", false) AND preserve pre-existing bytes in `out`!
    var tamper: u8[>..] = [];
    tamper.append(sealed);
    var fail_out: u8[>..] = [];
    fail_out.append("PREFIX:");

    // Tamper nonce
    tamper[0] = tamper[0] ^ 0x01;
    let t1, ok_t1 = honk_crypto::aes256_gcm_open(key[..], tamper[..], "auth-header-v1", fail_out);
    assert(!ok_t1 && t1.len == 0 && fail_out[..] == "PREFIX:");
    tamper[0] = tamper[0] ^ 0x01;

    // Tamper ciphertext
    tamper[12] = tamper[12] ^ 0x80;
    let t2, ok_t2 = honk_crypto::aes256_gcm_open(key[..], tamper[..], "auth-header-v1", fail_out);
    assert(!ok_t2 && t2.len == 0 && fail_out[..] == "PREFIX:");
    tamper[12] = tamper[12] ^ 0x80;

    // Tamper tag
    tamper[tamper.len - 1] = tamper[tamper.len - 1] ^ 0x01;
    let t3, ok_t3 = honk_crypto::aes256_gcm_open(key[..], tamper[..], "auth-header-v1", fail_out);
    assert(!ok_t3 && t3.len == 0 && fail_out[..] == "PREFIX:");
    tamper[tamper.len - 1] = tamper[tamper.len - 1] ^ 0x01;

    // Wrong AAD
    let t4, ok_t4 = honk_crypto::aes256_gcm_open(key[..], tamper[..], "wrong-aad", fail_out);
    assert(!ok_t4 && t4.len == 0 && fail_out[..] == "PREFIX:");

    // Wrong key
    var bad_key: u8[32] = [0; 32];
    for i in 32 { bad_key[i] = key[i]; }
    bad_key[31] = bad_key[31] ^ 0x01;
    let t5, ok_t5 = honk_crypto::aes256_gcm_open(bad_key[..], tamper[..], "auth-header-v1", fail_out);
    assert(!ok_t5 && t5.len == 0 && fail_out[..] == "PREFIX:");

    // Truncated sealed & bad key/nonce lengths
    let t6, ok_t6 = honk_crypto::aes256_gcm_open(key[..], tamper[..27], "auth-header-v1", fail_out);
    assert(!ok_t6 && t6.len == 0 && fail_out[..] == "PREFIX:");
    let t7, ok_t7 = honk_crypto::aes256_gcm_open(key[..31], tamper[..], "auth-header-v1", fail_out);
    assert(!ok_t7 && t7.len == 0 && fail_out[..] == "PREFIX:");
    let t8, ok_t8 = honk_crypto::aes256_gcm_seal_nonce(key[..], nonce[..11], "hi", "", fail_out);
    assert(!ok_t8 && t8.len == 0 && fail_out[..] == "PREFIX:");

    // 5. 100 KiB payload roundtrip + mid-ciphertext tamper + prefix preservation
    var big_pt: u8[>..] = [];
    for i in 102400 {
        big_pt.push(((i * 37 + 13) & 0xff) as! u8);
    }
    var big_sealed_buf: u8[>..] = [];
    let big_sealed, bsok = honk_crypto::aes256_gcm_seal(key[..], big_pt[..], "big-aad", big_sealed_buf);
    assert(bsok && big_sealed.len == 102400 + 28);
    var big_out: u8[>..] = [];
    big_out.append("BIG_PRE:");
    let big_dec, bdok = honk_crypto::aes256_gcm_open(key[..], big_sealed, "big-aad", big_out);
    assert(bdok && big_dec.len == 102400 && big_dec == big_pt[..]);
    assert(big_out[..8] == "BIG_PRE:");

    big_sealed_buf[50000] = big_sealed_buf[50000] ^ 0x40;
    var big_fail: u8[>..] = [];
    big_fail.append("SAFE:");
    let bf, bfok = honk_crypto::aes256_gcm_open(key[..], big_sealed_buf[..], "big-aad", big_fail);
    assert(!bfok && bf.len == 0 && big_fail[..] == "SAFE:");

    // 6. Base64URL roundtrip (normal, empty, 100 KiB, tamper, invalid base64, prefix preservation)
    var b64_buf: u8[>..] = [];
    b64_buf.append("TOK:");
    let tok, tok_ok = honk_crypto::aes256_gcm_seal_b64url(key[..], "b64-secret-payload", "ctx-v1", b64_buf);
    assert(tok_ok && tok.len > 0 && b64_buf[..4] == "TOK:");

    var b64_out: u8[>..] = [];
    b64_out.append("OUT:");
    let dec, dec_ok = honk_crypto::aes256_gcm_open_b64url(key[..], tok, "ctx-v1", b64_out);
    assert(dec_ok && dec == "b64-secret-payload" && b64_out[..4] == "OUT:");

    // Empty payload b64url roundtrip
    var eb64: u8[>..] = [];
    let etok, etok_ok = honk_crypto::aes256_gcm_seal_b64url(key[..], "", "empty-aad", eb64);
    assert(etok_ok && etok.len > 0);
    var eb64_out: u8[>..] = [];
    let edec, edec_ok = honk_crypto::aes256_gcm_open_b64url(key[..], etok, "empty-aad", eb64_out);
    assert(edec_ok && edec.len == 0);

    // 100 KiB b64url roundtrip
    var big_b64: u8[>..] = [];
    let big_tok, btok_ok = honk_crypto::aes256_gcm_seal_b64url(key[..], big_pt[..], "big", big_b64);
    assert(btok_ok && big_tok.len > 130000);
    var big_b64_out: u8[>..] = [];
    let big_b64_dec, bbok = honk_crypto::aes256_gcm_open_b64url(key[..], big_tok, "big", big_b64_out);
    assert(bbok && big_b64_dec == big_pt[..]);

    // Base64URL failure cases preserve prefix
    var b64_fail: u8[>..] = [];
    b64_fail.append("KEEP_ME");
    let bf1, bok1 = honk_crypto::aes256_gcm_open_b64url(key[..], tok, "wrong-aad", b64_fail);
    assert(!bok1 && bf1.len == 0 && b64_fail[..] == "KEEP_ME");
    let bf2, bok2 = honk_crypto::aes256_gcm_open_b64url(key[..], "not!valid*b64", "ctx-v1", b64_fail);
    assert(!bok2 && bf2.len == 0 && b64_fail[..] == "KEEP_ME");
    let bf3, bok3 = honk_crypto::aes256_gcm_open_b64url(key[..], "AAAA", "ctx-v1", b64_fail);
    assert(!bok3 && bf3.len == 0 && b64_fail[..] == "KEEP_ME");
}

fn test_stack_discipline() {
    let baseline = stack_top_probe();
    var key: u8[32] = [0x42; 32];
    for _ in 500 {
        var sb: u8[>..] = [];
        let sealed, sok = honk_crypto::aes256_gcm_seal(key[..], "loop-payload", "aad", sb);
        assert(sok);
        var ob: u8[>..] = [];
        let pt, ook = honk_crypto::aes256_gcm_open(key[..], sealed, "aad", ob);
        assert(ook && pt == "loop-payload");
        // Deliberately trigger tag-failure path too
        sb[15] = sb[15] ^ 1;
        var fb: u8[>..] = [];
        fb.append("X");
        let _bad, bok = honk_crypto::aes256_gcm_open(key[..], sb[..], "aad", fb);
        assert(!bok && fb[..] == "X");
        var hb: u8[>..] = [];
        let _okm, hok = honk_crypto::hkdf_sha256(key[..], "salt", "info", 64, hb);
        assert(hok);
    }
    assert(stack_top_probe() == baseline);
}

fn get_str(root: json::Node?, key: const u8[:]) -> const u8[:] {
    let v, ok = json::as_string(json::member(root, key));
    assert(ok);
    return v;
}

fn get_int(root: json::Node?, key: const u8[:]) -> i64 {
    let v, ok = json::as_i64(json::member(root, key));
    assert(ok);
    return v;
}

fn run_cross_tests(in_path: const u8[:], out_path: const u8[:]) {
    var raw: u8[>..] = [];
    assert(read_file(in_path, raw));

    var doc: json::Node[>..] = [];
    var dstr: u8[>..] = [];
    let root, _err = json::parse(raw[..], doc, dstr);
    assert(root);

    var key_b: u8[>..] = [];
    let key, kok = hex_decode(get_str(root, "key_hex"), key_b);
    assert(kok && key.len == 32);

    var aad_b: u8[>..] = [];
    let aad, aok = hex_decode(get_str(root, "aad_hex"), aad_b);
    assert(aok);

    // Verify Python AESGCM sealed cases (empty, short, big_100k)
    var s1_b: u8[>..] = [];
    let s1, s1ok = hex_decode(get_str(root, "py_empty_hex"), s1_b);
    assert(s1ok);
    var o1: u8[>..] = [];
    o1.append("PRE:");
    let d1, d1ok = honk_crypto::aes256_gcm_open(key, s1, "", o1);
    assert(d1ok && d1.len == 0 && o1[..] == "PRE:");

    var s2_b: u8[>..] = [];
    let s2, s2ok = hex_decode(get_str(root, "py_msg_hex"), s2_b);
    assert(s2ok);
    var want2_b: u8[>..] = [];
    let want2, w2ok = hex_decode(get_str(root, "py_msg_pt_hex"), want2_b);
    assert(w2ok);
    var o2: u8[>..] = [];
    let d2, d2ok = honk_crypto::aes256_gcm_open(key, s2, aad, o2);
    assert(d2ok && d2 == want2);

    // Tampered copy from Python must fail & preserve prefix
    var s2_tamper_b: u8[>..] = [];
    let s2_t, s2tok = hex_decode(get_str(root, "py_tampered_hex"), s2_tamper_b);
    assert(s2tok);
    var ot: u8[>..] = [];
    ot.append("KEEP:");
    let dt, dtok = honk_crypto::aes256_gcm_open(key, s2_t, aad, ot);
    assert(!dtok && dt.len == 0 && ot[..] == "KEEP:");

    // Python 100 KiB sealed blob
    var s3_b: u8[>..] = [];
    let s3, s3ok = hex_decode(get_str(root, "py_big_hex"), s3_b);
    assert(s3ok);
    var want3_b: u8[>..] = [];
    let want3, w3ok = hex_decode(get_str(root, "py_big_pt_hex"), want3_b);
    assert(w3ok);
    var o3: u8[>..] = [];
    let d3, d3ok = honk_crypto::aes256_gcm_open(key, s3, aad, o3);
    assert(d3ok && d3 == want3);

    // Python Base64URL sealed blob
    var o4: u8[>..] = [];
    let d4, d4ok = honk_crypto::aes256_gcm_open_b64url(key, get_str(root, "py_msg_b64url"), aad, o4);
    assert(d4ok && d4 == want2);

    // Cross-verify HKDF-SHA256 against Python cryptography HKDF
    var hikm_b: u8[>..] = [];
    let hikm, hiok = hex_decode(get_str(root, "hkdf_ikm_hex"), hikm_b);
    assert(hiok);
    var hsalt_b: u8[>..] = [];
    let hsalt, hsok = hex_decode(get_str(root, "hkdf_salt_hex"), hsalt_b);
    assert(hsok);
    var hinfo_b: u8[>..] = [];
    let hinfo, hfok = hex_decode(get_str(root, "hkdf_info_hex"), hinfo_b);
    assert(hfok);
    let hlen = get_int(root, "hkdf_len");
    var hk_out: u8[>..] = [];
    let hokm, hok = honk_crypto::hkdf_sha256(hikm, hsalt, hinfo, hlen, hk_out);
    assert(hok);
    var hhex: u8[>..] = [];
    assert(hex_encode(hokm, hhex) == get_str(root, "hkdf_okm_hex"));

    // Now seal payloads from Goose for Python AESGCM to decrypt & verify
    var gs_pt_b: u8[>..] = [];
    let gs_pt, gpok = hex_decode(get_str(root, "gs_pt_hex"), gs_pt_b);
    assert(gpok);
    var gs_big_b: u8[>..] = [];
    let gs_big, gbok = hex_decode(get_str(root, "gs_big_pt_hex"), gs_big_b);
    assert(gbok);

    var gs_sealed_b: u8[>..] = [];
    let gs_sealed, gsok = honk_crypto::aes256_gcm_seal(key, gs_pt, aad, gs_sealed_b);
    assert(gsok);
    var gs_sealed_hex_b: u8[>..] = [];
    let gs_sealed_hex = hex_encode(gs_sealed, gs_sealed_hex_b);

    var gs_empty_b: u8[>..] = [];
    let gs_empty, geok = honk_crypto::aes256_gcm_seal(key, "", "", gs_empty_b);
    assert(geok);
    var gs_empty_hex_b: u8[>..] = [];
    let gs_empty_hex = hex_encode(gs_empty, gs_empty_hex_b);

    var gs_big_sealed_b: u8[>..] = [];
    let gs_big_sealed, gbsok = honk_crypto::aes256_gcm_seal(key, gs_big, aad, gs_big_sealed_b);
    assert(gbsok);
    var gs_big_hex_b: u8[>..] = [];
    let gs_big_hex = hex_encode(gs_big_sealed, gs_big_hex_b);

    var gs_tok_b: u8[>..] = [];
    let gs_tok, gtok = honk_crypto::aes256_gcm_seal_b64url(key, gs_pt, aad, gs_tok_b);
    assert(gtok);

    var jbuf: u8[>..] = [];
    var jw = honk::JWriter { out: jbuf, first: true };
    honk::json_run(jw) { j =>
        j.set("gs_sealed_hex", gs_sealed_hex);
        j.set("gs_empty_hex", gs_empty_hex);
        j.set("gs_big_hex", gs_big_hex);
        j.set("gs_b64url", gs_tok);
    };
    assert(write_file(out_path, jbuf[..]));
    print("test_crypto cross: ALL PYTHON CROSS-VERIFICATION CHECKS PASSED");
}

fn run_unit_tests() {
    test_hkdf_vectors();
    test_aes_gcm_unit();
    test_stack_discipline();
    print("test_crypto unit: ALL UNIT CHECKS PASSED");
}

fn main() {
    let a = args();
    if a.len <= 1 || a[1] == "unit" {
        run_unit_tests();
    } else if a[1] == "cross" {
        assert(a.len >= 4);
        run_unit_tests();
        run_cross_tests(a[2], a[3]);
    } else {
        abort("unknown mode");
    }
}
