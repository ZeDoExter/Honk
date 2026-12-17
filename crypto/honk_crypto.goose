// honk_crypto.goose -- opt-in AES-256-GCM AEAD & RFC 5869 HKDF-SHA256 (`honk_crypto::`).
//
// Declared beside honk_crypto.build so apps need no .build file of their own:
//   import honk from "..";
//   import honk_crypto from "../crypto";
//
// Uses src/shim/honk_crypto_shim.c (lazy runtime dlopen("libcrypto.so.3") + dlsym,
// 0 compile-time -dev libs, 0 bytes linked into binaries that do not import it)
// and honk::hmac_sha256 / honk::b64url_* for pure-Goose HKDF and base64url framing.

namespace honk_crypto;

import std;
import os;
import honk from "..";
import honk.src.honk_auth.honk_auth;

extern fn hcrypto_aes256_gcm_seal(key32: const u8[:], nonce12: const u8[:],
                                  plaintext: const u8[:], aad: const u8[:],
                                  out: u8[>..]&) -> i32;
extern fn hcrypto_aes256_gcm_open(key32: const u8[:], sealed: const u8[:],
                                  aad: const u8[:], out: u8[>..]&) -> i32;

// Seal plaintext with AES-256-GCM using a caller-supplied 12-byte nonce
// (deterministic variant for RFC / KAT test vectors).
// Appends [nonce12][ciphertext][tag16] to `out` and returns `(slice, true)` on success.
fn aes256_gcm_seal_nonce(key32: const u8[:], nonce12: const u8[:],
                         plaintext: const u8[:], aad: const u8[:],
                         out: u8[>..]&) -> const u8[:], bool {
    if key32.len != 32 || nonce12.len != 12 { return "", false; }
    let start = out.len;
    if hcrypto_aes256_gcm_seal(key32, nonce12, plaintext, aad, out) != 1 {
        return "", false;
    }
    return out[start..], true;
}

// Seal plaintext with AES-256-GCM using a fresh 12-byte OS CSPRNG nonce.
// Appends [nonce12][ciphertext][tag16] to `out` and returns `(slice, true)` on success.
fn aes256_gcm_seal(key32: const u8[:], plaintext: const u8[:],
                   aad: const u8[:], out: u8[>..]&) -> const u8[:], bool {
    if key32.len != 32 { return "", false; }
    var nonce: u8[12] = [0; 12];
    if !random_bytes(nonce[..]) { return "", false; }
    return aes256_gcm_seal_nonce(key32, nonce[..], plaintext, aad, out);
}

// Open and authenticate [nonce12][ciphertext][tag16] with AES-256-GCM.
// On tag failure or malformed input, returns `("", false)` and leaves `out` untouched.
fn aes256_gcm_open(key32: const u8[:], sealed: const u8[:],
                   aad: const u8[:], out: u8[>..]&) -> const u8[:], bool {
    if key32.len != 32 || sealed.len < 28 { return "", false; }
    let start = out.len;
    if hcrypto_aes256_gcm_open(key32, sealed, aad, out) != 1 {
        return "", false;
    }
    return out[start..], true;
}

// Seal plaintext with AES-256-GCM and encode [nonce12][ciphertext][tag16] as unpadded Base64URL.
fn aes256_gcm_seal_b64url(key32: const u8[:], plaintext: const u8[:],
                          aad: const u8[:], out: u8[>..]&) -> const u8[:], bool {
    if key32.len != 32 { return "", false; }
    var raw: u8[>..] = [];
    let sealed, ok = aes256_gcm_seal(key32, plaintext, aad, raw);
    if !ok { return "", false; }
    return honk::b64url_encode(sealed, out), true;
}

// Decode Base64URL token and open/authenticate AES-256-GCM [nonce12][ciphertext][tag16].
// On invalid Base64URL or tag failure, returns `("", false)` and leaves `out` untouched.
fn aes256_gcm_open_b64url(key32: const u8[:], token: const u8[:],
                          aad: const u8[:], out: u8[>..]&) -> const u8[:], bool {
    if key32.len != 32 || token.len == 0 { return "", false; }
    var raw: u8[>..] = [];
    let sealed, dok = honk::b64url_decode(token, raw);
    if !dok { return "", false; }
    return aes256_gcm_open(key32, sealed, aad, out);
}

fn hkdf_expand_block(prk: const u8[:], prev: const u8[:], info: const u8[:], ctr: u8) -> u8[32] {
    var msg: u8[>..] = [];
    msg.append(prev);
    msg.append(info);
    msg.push(ctr);
    return honk::hmac_sha256(prk, msg[..]);
}

// RFC 5869 HKDF-SHA256 (Extract + Expand) using honk::hmac_sha256.
// `out_len` must be in 0..8160 (255 * 32). Appends `out_len` bytes to `out` on success.
fn hkdf_sha256(ikm: const u8[:], salt: const u8[:], info: const u8[:],
               out_len: i64, out: u8[>..]&) -> const u8[:], bool {
    if out_len < 0 || out_len > 255 * 32 { return "", false; }
    let start = out.len;
    if out_len == 0 { return out[start..], true; }

    var zero_salt: u8[32] = [0; 32];
    let use_salt = if salt.len == 0 { zero_salt[..] } else { salt };
    let prk = honk::hmac_sha256(use_salt, ikm);

    let n = (out_len + 31) / 32;
    var prev: u8[32] = [0; 32];
    var prev_len: i64 = 0;
    var rem = out_len;
    var i: i64 = 1;
    while i <= n {
        let blk = hkdf_expand_block(prk[..], prev[..prev_len], info, i as! u8);
        for k in 32 { prev[k] = blk[k]; }
        prev_len = 32;
        let take = if rem < 32 { rem } else { 32 };
        out.append(blk[..take]);
        rem -= take;
        i++;
    }
    return out[start..], true;
}
