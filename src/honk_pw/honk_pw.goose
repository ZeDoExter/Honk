// honk_pw.goose -- opt-in Pure-Goose password hashing (`honk::` namespace).
//
// Opt-in submodule (`import honk.src.honk_pw.honk_pw;`): 100% pure Goose,
// zero C dependencies, OS CSPRNG salt (`os::random_bytes`), PHC string format,
// constant-time verification (`ct_eq`), and zero bytes unless imported.
//
// Algorithms (selectable via `PwOpts.alg` or `pw_hash_alg`; default Argon2id):
//   - `PW_ARGON2ID` (default, OWASP #1): RFC 9106 v1.3 (m=19456 KiB, t=2, p=1)
//     `$argon2id$v=19$m=19456,t=2,p=1$<b64salt>$<b64tag>`
//   - `PW_SCRYPT`: RFC 7914 memory-hard (N=32768 [ln=15], r=8, p=1)
//     `$scrypt$ln=15,r=8,p=1$<b64salt>$<b64tag>`
//   - `PW_PBKDF2_SHA256`: RFC 8018 FIPS / zero-RAM (600,000 iterations)
//     `$pbkdf2-sha256$i=600000$<b64salt>$<b64tag>`
//
// `pw_verify(password, encoded)` auto-detects the algorithm from the PHC
// prefix, enforces DoS parameter caps, and compares tags in constant time.

namespace honk;

import std;
import os;
import src.honk_ctx.honk_ctx;
import src.honk_auth.honk_auth;

const PW_ARGON2ID: i64 = 0;
const PW_SCRYPT: i64 = 1;
const PW_PBKDF2_SHA256: i64 = 2;

const PW_DEFAULT_A2_M_KIB: i64 = 19456;
const PW_DEFAULT_A2_T: i64 = 2;
const PW_DEFAULT_A2_P: i64 = 1;
const PW_DEFAULT_SCRYPT_LN: i64 = 15;
const PW_DEFAULT_SCRYPT_R: i64 = 8;
const PW_DEFAULT_SCRYPT_P: i64 = 1;
const PW_DEFAULT_PBKDF2_ITERS: i64 = 600000;

struct PwOpts {
    alg: i64,
    m_kib: i64,
    t_cost: i64,
    parallelism: i64,
    scrypt_ln: i64,
    scrypt_r: i64,
    iterations: i64,
}

// --- little-endian & bit helpers ---

inline fn pw_rotr64(x: u64, n: u64) -> u64 {
    return (x >> n) | (x << (64 - n));
}

inline fn pw_rotl32(x: u32, n: u32) -> u32 {
    return (x << n) | (x >> (32 - n));
}

inline fn load_le32(b: const u8[:], off: i64) -> u32 {
    return b[off]
         | ((b[off + 1] as! u32) << 8)
         | ((b[off + 2] as! u32) << 16)
         | ((b[off + 3] as! u32) << 24);
}

inline fn store_le32(out: u8[:], off: i64, v: u32) {
    out[off]     = (v & 0xff) as! u8;
    out[off + 1] = ((v >> 8) & 0xff) as! u8;
    out[off + 2] = ((v >> 16) & 0xff) as! u8;
    out[off + 3] = ((v >> 24) & 0xff) as! u8;
}

inline fn push_le32(out: u8[>..]&, v: u32) {
    out.push((v & 0xff) as! u8);
    out.push(((v >> 8) & 0xff) as! u8);
    out.push(((v >> 16) & 0xff) as! u8);
    out.push(((v >> 24) & 0xff) as! u8);
}

inline fn load_le64(b: const u8[:], off: i64) -> u64 {
    return b[off]
         | ((b[off + 1] as! u64) << 8)
         | ((b[off + 2] as! u64) << 16)
         | ((b[off + 3] as! u64) << 24)
         | ((b[off + 4] as! u64) << 32)
         | ((b[off + 5] as! u64) << 40)
         | ((b[off + 6] as! u64) << 48)
         | ((b[off + 7] as! u64) << 56);
}

inline fn store_le64(out: u8[:], off: i64, v: u64) {
    out[off]     = (v & 0xff) as! u8;
    out[off + 1] = ((v >> 8) & 0xff) as! u8;
    out[off + 2] = ((v >> 16) & 0xff) as! u8;
    out[off + 3] = ((v >> 24) & 0xff) as! u8;
    out[off + 4] = ((v >> 32) & 0xff) as! u8;
    out[off + 5] = ((v >> 40) & 0xff) as! u8;
    out[off + 6] = ((v >> 48) & 0xff) as! u8;
    out[off + 7] = ((v >> 56) & 0xff) as! u8;
}

// --- PHC Base64 (RFC 4648 standard alphabet A-Za-z0-9+/, NO '=' padding) ---

fn pw_b64_encode(src: const u8[:], out: u8[>..]&) -> const u8[:] {
    let tab = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let start = out.len;
    var i: i64 = 0;
    while i + 3 <= src.len {
        let v: u32 = ((src[i] as! u32) << 16) | ((src[i + 1] as! u32) << 8) | src[i + 2];
        out.push(tab[((v >> 18) & 63) as! i64]);
        out.push(tab[((v >> 12) & 63) as! i64]);
        out.push(tab[((v >> 6) & 63) as! i64]);
        out.push(tab[(v & 63) as! i64]);
        i = i + 3;
    }
    let rem = src.len - i;
    if rem == 1 {
        let v: u32 = (src[i] as! u32) << 16;
        out.push(tab[((v >> 18) & 63) as! i64]);
        out.push(tab[((v >> 12) & 63) as! i64]);
    } else if rem == 2 {
        let v: u32 = ((src[i] as! u32) << 16) | ((src[i + 1] as! u32) << 8);
        out.push(tab[((v >> 18) & 63) as! i64]);
        out.push(tab[((v >> 12) & 63) as! i64]);
        out.push(tab[((v >> 6) & 63) as! i64]);
    }
    return out[start..];
}

inline fn pw_b64_val(ch: u8) -> i32 {
    if ch >= 'A' && ch <= 'Z' { return ch - 'A'; }
    if ch >= 'a' && ch <= 'z' { return ch - 'a' + 26; }
    if ch >= '0' && ch <= '9' { return ch - '0' + 52; }
    if ch == '+' { return 62; }
    if ch == '/' { return 63; }
    return -1;
}

fn pw_b64_decode(src: const u8[:], out: u8[>..]&) -> const u8[:], bool {
    let rem = src.len % 4;
    if rem == 1 { return "", false; }
    let start = out.len;
    var i: i64 = 0;
    while i + 4 <= src.len {
        let a = pw_b64_val(src[i]);
        let b = pw_b64_val(src[i + 1]);
        let c = pw_b64_val(src[i + 2]);
        let d = pw_b64_val(src[i + 3]);
        if a < 0 || b < 0 || c < 0 || d < 0 { return "", false; }
        let v: u32 = ((a as! u32) << 18) | ((b as! u32) << 12) | ((c as! u32) << 6) | (d as! u32);
        out.push(((v >> 16) & 0xff) as! u8);
        out.push(((v >> 8) & 0xff) as! u8);
        out.push((v & 0xff) as! u8);
        i = i + 4;
    }
    if rem == 2 {
        let a = pw_b64_val(src[i]);
        let b = pw_b64_val(src[i + 1]);
        if a < 0 || b < 0 || (b & 15) != 0 { return "", false; }
        let v: u32 = ((a as! u32) << 18) | ((b as! u32) << 12);
        out.push(((v >> 16) & 0xff) as! u8);
    } else if rem == 3 {
        let a = pw_b64_val(src[i]);
        let b = pw_b64_val(src[i + 1]);
        let c = pw_b64_val(src[i + 2]);
        if a < 0 || b < 0 || c < 0 || (c & 3) != 0 { return "", false; }
        let v: u32 = ((a as! u32) << 18) | ((b as! u32) << 12) | ((c as! u32) << 6);
        out.push(((v >> 16) & 0xff) as! u8);
        out.push(((v >> 8) & 0xff) as! u8);
    }
    return out[start..], true;
}

// =========================================================================
// 1. BLAKE2b (RFC 7693) — unkeyed, 1..=64 byte digest
// =========================================================================

inline fn b2b_g(v: u64[16]&, a: i64, b: i64, c: i64, d: i64, x: u64, y: u64) {
    v[a] = v[a] + v[b] + x;
    v[d] = pw_rotr64(v[d] ^ v[a], 32);
    v[c] = v[c] + v[d];
    v[b] = pw_rotr64(v[b] ^ v[c], 24);
    v[a] = v[a] + v[b] + y;
    v[d] = pw_rotr64(v[d] ^ v[a], 16);
    v[c] = v[c] + v[d];
    v[b] = pw_rotr64(v[b] ^ v[c], 63);
}

fn b2b_compress(h: u64[8]&, blk: const u8[:], t_lo: u64, t_hi: u64, is_last: bool) {
    let iv: u64[8] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ];
    let sigma: i64[160] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
        11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4,
        7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8,
        9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13,
        2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9,
        12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11,
        13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10,
        6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5,
        10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0,
    ];

    var m: u64[16] = [0; 16];
    for i in 16 { m[i] = load_le64(blk, i * 8); }

    var v: u64[16] = [0; 16];
    for i in 8 {
        v[i] = h[i];
        v[i + 8] = iv[i];
    }
    v[12] = v[12] ^ t_lo;
    v[13] = v[13] ^ t_hi;
    if is_last { v[14] = v[14] ^ 0xffffffffffffffff; }

    for r in 12 {
        let s = (r % 10) * 16;
        b2b_g(v, 0, 4, 8, 12, m[sigma[s + 0]], m[sigma[s + 1]]);
        b2b_g(v, 1, 5, 9, 13, m[sigma[s + 2]], m[sigma[s + 3]]);
        b2b_g(v, 2, 6, 10, 14, m[sigma[s + 4]], m[sigma[s + 5]]);
        b2b_g(v, 3, 7, 11, 15, m[sigma[s + 6]], m[sigma[s + 7]]);
        b2b_g(v, 0, 5, 10, 15, m[sigma[s + 8]], m[sigma[s + 9]]);
        b2b_g(v, 1, 6, 11, 12, m[sigma[s + 10]], m[sigma[s + 11]]);
        b2b_g(v, 2, 7, 8, 13, m[sigma[s + 12]], m[sigma[s + 13]]);
        b2b_g(v, 3, 4, 9, 14, m[sigma[s + 14]], m[sigma[s + 15]]);
    }

    for i in 8 {
        h[i] = h[i] ^ v[i] ^ v[i + 8];
    }
}

// Compute unkeyed BLAKE2b (`1 <= out_len <= 64`) and append `out_len` bytes to `out`.
fn blake2b(msg: const u8[:], out_len: i64, out: u8[>..]&) {
    assert(out_len >= 1 && out_len <= 64);
    var h: u64[8] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ];
    h[0] = h[0] ^ 0x01010000 ^ (out_len as! u64);

    var off: i64 = 0;
    var t_lo: u64 = 0;
    while msg.len - off > 128 {
        t_lo = t_lo + 128;
        b2b_compress(h, msg[off .. off + 128], t_lo, 0, false);
        off = off + 128;
    }

    var last: u8[128] = [0; 128];
    let rem = msg.len - off;
    for i in rem { last[i] = msg[off + i]; }
    t_lo = t_lo + (rem as! u64);
    b2b_compress(h, last[..], t_lo, 0, true);

    var digest: u8[64] = [0; 64];
    for i in 8 { store_le64(digest[..], i * 8, h[i]); }
    out.append(digest[..out_len]);
}

// =========================================================================
// 2. Argon2id v1.3 (RFC 9106)
// =========================================================================

// Variable-length hash H'(x, tau) per RFC 9106 §3.3.
fn a2_hprime(x: const u8[:], tau: i64, out: u8[>..]&) {
    var inbuf: u8[>..] = [];
    push_le32(inbuf, tau as! u32);
    inbuf.append(x);
    if tau <= 64 {
        blake2b(inbuf[..], tau, out);
        return;
    }
    let r = ((tau + 31) / 32) - 2;
    var vprev: u8[>..] = [];
    blake2b(inbuf[..], 64, vprev);
    out.append(vprev[..32]);
    var step: i64 = 2;
    while step <= r {
        var vnext: u8[>..] = [];
        blake2b(vprev[..], 64, vnext);
        out.append(vnext[..32]);
        for k in 64 { vprev[k] = vnext[k]; }
        step++;
    }
    let last_len = tau - 32 * r;
    blake2b(vprev[..], last_len, out);
}

inline fn a2_blamka(x: u64, y: u64) -> u64 {
    let xy: u64 = (x & 0xffffffff) * (y & 0xffffffff);
    return x + y + (xy << 1);
}

inline fn a2_gb(v: u64[128]&, a: i64, b: i64, c: i64, d: i64) {
    v[a] = a2_blamka(v[a], v[b]);
    v[d] = pw_rotr64(v[d] ^ v[a], 32);
    v[c] = a2_blamka(v[c], v[d]);
    v[b] = pw_rotr64(v[b] ^ v[c], 24);
    v[a] = a2_blamka(v[a], v[b]);
    v[d] = pw_rotr64(v[d] ^ v[a], 16);
    v[c] = a2_blamka(v[c], v[d]);
    v[b] = pw_rotr64(v[b] ^ v[c], 63);
}

// 16-word BlaMka permutation P over indices (k0..k15) inside `v`.
// Non-inline keeps ASan+UBSan compile times fast while Release `-O2` stays fast.
fn a2_round(v: u64[128]&,
                   k0: i64, k1: i64, k2: i64, k3: i64,
                   k4: i64, k5: i64, k6: i64, k7: i64,
                   k8: i64, k9: i64, k10: i64, k11: i64,
                   k12: i64, k13: i64, k14: i64, k15: i64) {
    a2_gb(v, k0, k4, k8, k12);
    a2_gb(v, k1, k5, k9, k13);
    a2_gb(v, k2, k6, k10, k14);
    a2_gb(v, k3, k7, k11, k15);
    a2_gb(v, k0, k5, k10, k15);
    a2_gb(v, k1, k6, k11, k12);
    a2_gb(v, k2, k7, k8, k13);
    a2_gb(v, k3, k4, k9, k14);
}

fn a2_permute(z: u64[128]&) {
    // Columnwise on 8 rows of 16 words.
    for row in 8 {
        let o = row * 16;
        a2_round(z,
            o + 0, o + 1, o + 2, o + 3, o + 4, o + 5, o + 6, o + 7,
            o + 8, o + 9, o + 10, o + 11, o + 12, o + 13, o + 14, o + 15);
    }
    // Rowwise on 8 groups of 2 columns (stride 16).
    for col in 8 {
        let c = col * 2;
        a2_round(z,
            c + 0, c + 1, c + 16, c + 17, c + 32, c + 33, c + 48, c + 49,
            c + 64, c + 65, c + 80, c + 81, c + 96, c + 97, c + 112, c + 113);
    }
}

// Argon2 compression G(X, Y) -> dst (when `xor_into` is true, dst ^= G(X, Y)).
fn a2_compress_blocks(mem: u64[:], prev_base: i64, ref_base: i64, dst_base: i64, xor_into: bool) {
    var r: u64[128] = [0; 128];
    var z: u64[128] = [0; 128];
    for i in 128 {
        let v = mem[prev_base + i] ^ mem[ref_base + i];
        r[i] = v;
        z[i] = v;
    }
    a2_permute(z);
    if xor_into {
        for i in 128 { mem[dst_base + i] = mem[dst_base + i] ^ z[i] ^ r[i]; }
    } else {
        for i in 128 { mem[dst_base + i] = z[i] ^ r[i]; }
    }
}

// Compute G(0, x) -> out (used for Argon2id data-independent address blocks).
fn a2_compress_zero(x: u64[128]&, out: u64[128]&) {
    var z: u64[128] = [0; 128];
    for i in 128 { z[i] = x[i]; }
    a2_permute(z);
    for i in 128 { out[i] = z[i] ^ x[i]; }
}

// Raw Argon2id v1.3 KDF (RFC 9106). Appends `tag_len` bytes to `out`.
// Supports optional `secret` and `ad` for full RFC 9106 §5.3 compliance.
fn argon2id_raw(pw: const u8[:], salt: const u8[:], m_kib: i64, t_cost: i64, p: i64,
                tag_len: i64, out: u8[>..]&, secret: const u8[:] = "", ad: const u8[:] = "") -> bool {
    if p < 1 || p > 16 || t_cost < 1 || m_kib < 8 * p || tag_len < 4 || tag_len > 64 {
        return false;
    }
    let seg_len = m_kib / (4 * p);
    let q = seg_len * 4;
    let m_prime = q * p;

    // H_0 = BLAKE2b-64(p || tag_len || m_kib || t || 0x13 || 2 || len+pw || len+salt || len+secret || len+ad)
    var h0_in: u8[>..] = [];
    push_le32(h0_in, p as! u32);
    push_le32(h0_in, tag_len as! u32);
    push_le32(h0_in, m_kib as! u32);
    push_le32(h0_in, t_cost as! u32);
    push_le32(h0_in, 0x13); // v1.3
    push_le32(h0_in, 2);    // Argon2id
    push_le32(h0_in, pw.len as! u32);
    h0_in.append(pw);
    push_le32(h0_in, salt.len as! u32);
    h0_in.append(salt);
    push_le32(h0_in, secret.len as! u32);
    h0_in.append(secret);
    push_le32(h0_in, ad.len as! u32);
    h0_in.append(ad);

    var h0: u8[>..] = [];
    blake2b(h0_in[..], 64, h0);

    // Allocate flat lane memory on the Goose data stack (`m_prime * 128` u64 words).
    let total_words = m_prime * 128;
    var mem: u64[>..] = [];
    for _ in total_words { mem.push(0); }

    // Seed blocks B[lane][0] and B[lane][1] via H'(H_0 || LE32(0/1) || LE32(lane), 1024).
    for lane in p {
        for blk_idx in 2 {
            var seed: u8[>..] = [];
            seed.append(h0[..]);
            push_le32(seed, blk_idx as! u32);
            push_le32(seed, lane as! u32);
            var raw_blk: u8[>..] = [];
            a2_hprime(seed[..], 1024, raw_blk);
            let base = (lane * q + blk_idx) * 128;
            for w in 128 {
                mem[base + w] = load_le64(raw_blk[..], w * 8);
            }
        }
    }

    var inp: u64[128] = [0; 128];
    var tmp_addr: u64[128] = [0; 128];
    var addr: u64[128] = [0; 128];

    // Main passes (RFC 9106 §3.4).
    for pass in t_cost {
        for slice in 4 {
            let data_indep = (pass == 0) && (slice < 2);
            for lane in p {
                if data_indep {
                    for w in 128 { inp[w] = 0; }
                    inp[0] = pass as! u64;
                    inp[1] = lane as! u64;
                    inp[2] = slice as! u64;
                    inp[3] = m_prime as! u64;
                    inp[4] = t_cost as! u64;
                    inp[5] = 2; // Argon2id
                }
                let start_idx = if pass == 0 && slice == 0 { 2 } else { 0 };
                var idx = start_idx;
                if data_indep && start_idx == 2 {
                    // Generate first address block for counter = 1 (positions 0..127).
                    inp[6] = 1;
                    a2_compress_zero(inp, tmp_addr);
                    a2_compress_zero(tmp_addr, addr);
                }
                while idx < seg_len {
                    if data_indep && (idx % 128 == 0) {
                        inp[6] = ((idx / 128) + 1) as! u64;
                        a2_compress_zero(inp, tmp_addr);
                        a2_compress_zero(tmp_addr, addr);
                    }
                    let curr_off = slice * seg_len + idx;
                    let prev_off = if curr_off == 0 { q - 1 } else { curr_off - 1 };
                    let prev_base = (lane * q + prev_off) * 128;
                    let dst_base = (lane * q + curr_off) * 128;

                    let prand = if data_indep { addr[idx % 128] } else { mem[prev_base] };
                    let j1: u64 = prand & 0xffffffff;
                    let j2: u64 = prand >> 32;

                    let ref_lane = if pass == 0 && slice == 0 { lane } else { (j2 as! i64) % p };
                    var area: i64 = 0;
                    if pass == 0 {
                        if slice == 0 {
                            area = idx - 1;
                        } else if ref_lane == lane {
                            area = slice * seg_len + idx - 1;
                        } else {
                            area = slice * seg_len + (if idx == 0 { -1 } else { 0 });
                        }
                    } else {
                        if ref_lane == lane {
                            area = q - seg_len + idx - 1;
                        } else {
                            area = q - seg_len + (if idx == 0 { -1 } else { 0 });
                        }
                    }

                    let x: u64 = (j1 * j1) >> 32;
                    let y: u64 = ((area as! u64) * x) >> 32;
                    let z: u64 = (area as! u64) - 1 - y;
                    let start_pos = if pass != 0 && slice != 3 { (slice + 1) * seg_len } else { 0 };
                    let ref_off = (start_pos + (z as! i64)) % q;
                    let ref_base = (ref_lane * q + ref_off) * 128;

                    a2_compress_blocks(mem[..], prev_base, ref_base, dst_base, pass > 0);
                    idx++;
                }
            }
        }
    }

    // Finalize: XOR last block of every lane, serialize LE, run H'(C, tag_len).
    var final_blk: u64[128] = [0; 128];
    for lane in p {
        let base = (lane * q + (q - 1)) * 128;
        for w in 128 { final_blk[w] = final_blk[w] ^ mem[base + w]; }
    }
    var final_bytes: u8[1024] = [0; 1024];
    for w in 128 { store_le64(final_bytes[..], w * 8, final_blk[w]); }
    a2_hprime(final_bytes[..], tag_len, out);
    return true;
}

// =========================================================================
// 3. PBKDF2-HMAC-SHA256 (RFC 8018) with SHA-256 midstate optimization
// =========================================================================

// Single 64-byte SHA-256 compression step (shared by PBKDF2 fast path).
fn sha256_block(st: u32[8]&, blk: const u8[:]) {
    let k: u32[64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    var w: u32[64] = [0; 64];
    for i in 16 {
        let o = i * 4;
        w[i] = ((blk[o] as! u32) << 24)
             | ((blk[o + 1] as! u32) << 16)
             | ((blk[o + 2] as! u32) << 8)
             | blk[o + 3];
    }
    var i: i64 = 16;
    while i < 64 {
        let s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        let s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        i++;
    }
    var a = st[0]; var b = st[1]; var c = st[2]; var d = st[3];
    var e = st[4]; var f = st[5]; var g = st[6]; var h = st[7];
    for j in 64 {
        let s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        let ch = (e & f) ^ ((~e) & g);
        let t1 = h + s1 + ch + k[j] + w[j];
        let s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    st[0] = st[0] + a; st[1] = st[1] + b; st[2] = st[2] + c; st[3] = st[3] + d;
    st[4] = st[4] + e; st[5] = st[5] + f; st[6] = st[6] + g; st[7] = st[7] + h;
}

// Fast HMAC-SHA256 over a 32-byte message using precomputed ipad/opad midstates.
inline fn hmac_sha256_32(ist: u32[8]&, ost: u32[8]&, msg32: u8[32]&, out32: u8[32]&) {
    var blk: u8[64] = [0; 64];
    for i in 32 { blk[i] = msg32[i]; }
    blk[32] = 0x80;
    // Total length = 64 (key block) + 32 (msg) = 96 bytes = 768 bits = 0x0300.
    blk[62] = 0x03;
    blk[63] = 0x00;

    var s: u32[8] = [ist[0], ist[1], ist[2], ist[3], ist[4], ist[5], ist[6], ist[7]];
    sha256_block(s, blk[..]);

    for i in 8 {
        let o = i * 4;
        blk[o]     = ((s[i] >> 24) & 0xff) as! u8;
        blk[o + 1] = ((s[i] >> 16) & 0xff) as! u8;
        blk[o + 2] = ((s[i] >> 8) & 0xff) as! u8;
        blk[o + 3] = (s[i] & 0xff) as! u8;
    }
    var os: u32[8] = [ost[0], ost[1], ost[2], ost[3], ost[4], ost[5], ost[6], ost[7]];
    sha256_block(os, blk[..]);
    for i in 8 {
        let o = i * 4;
        out32[o]     = ((os[i] >> 24) & 0xff) as! u8;
        out32[o + 1] = ((os[i] >> 16) & 0xff) as! u8;
        out32[o + 2] = ((os[i] >> 8) & 0xff) as! u8;
        out32[o + 3] = (os[i] & 0xff) as! u8;
    }
}

// Raw PBKDF2-HMAC-SHA256 (RFC 8018). Appends `dk_len` bytes to `out`.
fn pbkdf2_sha256_raw(pw: const u8[:], salt: const u8[:], iterations: i64, dk_len: i64, out: u8[>..]&) -> bool {
    if iterations < 1 || dk_len < 1 { return false; }

    // Precompute ipad/opad SHA-256 midstates once per password (~2x faster).
    var kblk: u8[64] = [0; 64];
    if pw.len > 64 {
        let kh = sha256(pw);
        for i in 32 { kblk[i] = kh[i]; }
    } else {
        for i in pw.len { kblk[i] = pw[i]; }
    }
    var ipad: u8[64] = [0; 64];
    var opad: u8[64] = [0; 64];
    for i in 64 {
        ipad[i] = kblk[i] ^ 0x36;
        opad[i] = kblk[i] ^ 0x5c;
    }
    var ist: u32[8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    var ost: u32[8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    sha256_block(ist, ipad[..]);
    sha256_block(ost, opad[..]);

    let nblocks = (dk_len + 31) / 32;
    var rem = dk_len;
    var salt_blk: u8[>..] = [];
    salt_blk.append(salt);
    for _ in 4 { salt_blk.push(0); }

    var bidx: i64 = 1;
    while bidx <= nblocks {
        let off = salt.len;
        salt_blk[off]     = ((bidx >> 24) & 0xff) as! u8;
        salt_blk[off + 1] = ((bidx >> 16) & 0xff) as! u8;
        salt_blk[off + 2] = ((bidx >> 8) & 0xff) as! u8;
        salt_blk[off + 3] = (bidx & 0xff) as! u8;

        var u = hmac_sha256(pw, salt_blk[..]);
        var t: u8[32] = [0; 32];
        for k in 32 { t[k] = u[k]; }

        var nxt: u8[32] = [0; 32];
        var it: i64 = 1;
        while it < iterations {
            hmac_sha256_32(ist, ost, u, nxt);
            for k in 32 {
                u[k] = nxt[k];
                t[k] = t[k] ^ nxt[k];
            }
            it++;
        }

        let take = if rem < 32 { rem } else { 32 };
        out.append(t[..take]);
        rem = rem - take;
        bidx++;
    }
    return true;
}

// =========================================================================
// 4. scrypt (RFC 7914)
// =========================================================================

fn salsa20_8(b: u32[16]&) {
    var x: u32[16] = [0; 16];
    for i in 16 { x[i] = b[i]; }
    for _ in 4 {
        // Odd round (columns).
        x[4]  = x[4]  ^ pw_rotl32(x[0]  + x[12], 7);
        x[8]  = x[8]  ^ pw_rotl32(x[4]  + x[0],  9);
        x[12] = x[12] ^ pw_rotl32(x[8]  + x[4],  13);
        x[0]  = x[0]  ^ pw_rotl32(x[12] + x[8],  18);

        x[9]  = x[9]  ^ pw_rotl32(x[5]  + x[1],  7);
        x[13] = x[13] ^ pw_rotl32(x[9]  + x[5],  9);
        x[1]  = x[1]  ^ pw_rotl32(x[13] + x[9],  13);
        x[5]  = x[5]  ^ pw_rotl32(x[1]  + x[13], 18);

        x[14] = x[14] ^ pw_rotl32(x[10] + x[6],  7);
        x[2]  = x[2]  ^ pw_rotl32(x[14] + x[10], 9);
        x[6]  = x[6]  ^ pw_rotl32(x[2]  + x[14], 13);
        x[10] = x[10] ^ pw_rotl32(x[6]  + x[2],  18);

        x[3]  = x[3]  ^ pw_rotl32(x[15] + x[11], 7);
        x[7]  = x[7]  ^ pw_rotl32(x[3]  + x[15], 9);
        x[11] = x[11] ^ pw_rotl32(x[7]  + x[3],  13);
        x[15] = x[15] ^ pw_rotl32(x[11] + x[7],  18);

        // Even round (rows).
        x[1]  = x[1]  ^ pw_rotl32(x[0]  + x[3],  7);
        x[2]  = x[2]  ^ pw_rotl32(x[1]  + x[0],  9);
        x[3]  = x[3]  ^ pw_rotl32(x[2]  + x[1],  13);
        x[0]  = x[0]  ^ pw_rotl32(x[3]  + x[2],  18);

        x[6]  = x[6]  ^ pw_rotl32(x[5]  + x[4],  7);
        x[7]  = x[7]  ^ pw_rotl32(x[6]  + x[5],  9);
        x[4]  = x[4]  ^ pw_rotl32(x[7]  + x[6],  13);
        x[5]  = x[5]  ^ pw_rotl32(x[4]  + x[7],  18);

        x[11] = x[11] ^ pw_rotl32(x[10] + x[9],  7);
        x[8]  = x[8]  ^ pw_rotl32(x[11] + x[10], 9);
        x[9]  = x[9]  ^ pw_rotl32(x[8]  + x[11], 13);
        x[10] = x[10] ^ pw_rotl32(x[9]  + x[8],  18);

        x[12] = x[12] ^ pw_rotl32(x[15] + x[14], 7);
        x[13] = x[13] ^ pw_rotl32(x[12] + x[15], 9);
        x[14] = x[14] ^ pw_rotl32(x[13] + x[12], 13);
        x[15] = x[15] ^ pw_rotl32(x[14] + x[13], 18);
    }
    for i in 16 { b[i] = b[i] + x[i]; }
}

// scryptBlockMix (RFC 7914 §4): transforms 32*r u32 words in `x` using `y` scratch.
fn scrypt_block_mix(x: u32[:], y: u32[:], r: i64) {
    let words = 32 * r;
    var t: u32[16] = [0; 16];
    for k in 16 { t[k] = x[words - 16 + k]; }

    for i in 2 * r {
        let src = i * 16;
        for k in 16 { t[k] = t[k] ^ x[src + k]; }
        salsa20_8(t);
        let dst = if (i & 1) == 0 { (i / 2) * 16 } else { (r + i / 2) * 16 };
        for k in 16 { y[dst + k] = t[k]; }
    }
    for k in words { x[k] = y[k]; }
}

// Raw scrypt KDF (RFC 7914). `ln` is log2(N), so N = 1 << ln. Appends `dk_len` bytes to `out`.
fn scrypt_raw(pw: const u8[:], salt: const u8[:], ln: i64, r: i64, p: i64, dk_len: i64, out: u8[>..]&) -> bool {
    if ln < 1 || ln > 20 || r < 1 || r > 64 || p < 1 || p > 16 || dk_len < 1 {
        return false;
    }
    let n: i64 = (1 as! i64) << ln;
    let block_bytes = 128 * r;
    // Cap ROMix table at 512 MiB (overflow-safe).
    if n > 536870912 / block_bytes { return false; }

    var b: u8[>..] = [];
    if !pbkdf2_sha256_raw(pw, salt, 1, p * block_bytes, b) { return false; }

    let words = 32 * r;
    var x: u32[>..] = [];
    var y: u32[>..] = [];
    var v: u32[>..] = [];
    for _ in words { x.push(0); y.push(0); }
    for _ in n * words { v.push(0); }

    let n_mask = (n - 1) as! u64;
    for lane in p {
        let boff = lane * block_bytes;
        for w in words { x[w] = load_le32(b[..], boff + w * 4); }

        for i in n {
            let vbase = i * words;
            for w in words { v[vbase + w] = x[w]; }
            scrypt_block_mix(x[..], y[..], r);
        }
        for _ in n {
            let j_lo = x[words - 16] as! u64;
            let j_hi = x[words - 15] as! u64;
            let j = (((j_hi << 32) | j_lo) & n_mask) as! i64;
            let vbase = j * words;
            for w in words { x[w] = x[w] ^ v[vbase + w]; }
            scrypt_block_mix(x[..], y[..], r);
        }
        for w in words { store_le32(b[..], boff + w * 4, x[w]); }
    }

    return pbkdf2_sha256_raw(pw, b[..], 1, dk_len, out);
}

// =========================================================================
// 5. High-level PHC API: pw_hash*, pw_verify, pw_needs_rehash
// =========================================================================

fn pw_norm_opts(opts: PwOpts) -> PwOpts {
    var o = opts;
    if o.m_kib <= 0 { o.m_kib = PW_DEFAULT_A2_M_KIB; }
    if o.t_cost <= 0 { o.t_cost = PW_DEFAULT_A2_T; }
    if o.parallelism <= 0 { o.parallelism = PW_DEFAULT_A2_P; }
    if o.scrypt_ln <= 0 { o.scrypt_ln = PW_DEFAULT_SCRYPT_LN; }
    if o.scrypt_r <= 0 { o.scrypt_r = PW_DEFAULT_SCRYPT_R; }
    if o.iterations <= 0 { o.iterations = PW_DEFAULT_PBKDF2_ITERS; }
    return o;
}

// Hash `password` with explicit `PwOpts` and fresh 16-byte OS CSPRNG salt,
// appending the PHC string to `out`. Returns `(phc_slice, ok)`.
fn pw_hash_opts(password: const u8[:], opts: PwOpts, out: u8[>..]&) -> const u8[:], bool {
    let o = pw_norm_opts(opts);
    var salt: u8[16] = [0; 16];
    if !random_bytes(salt[..]) { return "", false; }

    var tag: u8[>..] = [];
    let start = out.len;

    if o.alg == PW_ARGON2ID {
        if o.m_kib < 8 * o.parallelism || o.m_kib > 524288 || o.t_cost > 64 || o.parallelism > 16 {
            return "", false;
        }
        if !argon2id_raw(password, salt[..], o.m_kib, o.t_cost, o.parallelism, 32, tag) {
            return "", false;
        }
        out.append("$argon2id$v=19$m=");
        format(out, o.m_kib);
        out.append(",t=");
        format(out, o.t_cost);
        out.append(",p=");
        format(out, o.parallelism);
        out.push('$');
        pw_b64_encode(salt[..], out);
        out.push('$');
        pw_b64_encode(tag[..], out);
        return out[start..], true;
    } else if o.alg == PW_SCRYPT {
        if o.scrypt_ln < 1 || o.scrypt_ln > 20 || o.scrypt_r < 1 || o.scrypt_r > 64 || o.parallelism > 16 {
            return "", false;
        }
        if !scrypt_raw(password, salt[..], o.scrypt_ln, o.scrypt_r, o.parallelism, 32, tag) {
            return "", false;
        }
        out.append("$scrypt$ln=");
        format(out, o.scrypt_ln);
        out.append(",r=");
        format(out, o.scrypt_r);
        out.append(",p=");
        format(out, o.parallelism);
        out.push('$');
        pw_b64_encode(salt[..], out);
        out.push('$');
        pw_b64_encode(tag[..], out);
        return out[start..], true;
    } else if o.alg == PW_PBKDF2_SHA256 {
        if o.iterations < 1 || o.iterations > 5000000 { return "", false; }
        if !pbkdf2_sha256_raw(password, salt[..], o.iterations, 32, tag) {
            return "", false;
        }
        out.append("$pbkdf2-sha256$i=");
        format(out, o.iterations);
        out.push('$');
        pw_b64_encode(salt[..], out);
        out.push('$');
        pw_b64_encode(tag[..], out);
        return out[start..], true;
    }
    return "", false;
}

// Hash `password` with default Argon2id OWASP parameters (m=19456 KiB, t=2, p=1).
inline fn pw_hash(password: const u8[:], out: u8[>..]&) -> const u8[:], bool {
    return pw_hash_opts(password, PwOpts { alg: PW_ARGON2ID, .. }, out);
}

// Hash `password` choosing algorithm (`PW_ARGON2ID`, `PW_SCRYPT`, `PW_PBKDF2_SHA256`)
// with OWASP defaults for that algorithm.
inline fn pw_hash_alg(password: const u8[:], alg: i64, out: u8[>..]&) -> const u8[:], bool {
    return pw_hash_opts(password, PwOpts { alg: alg, .. }, out);
}

// Context convenience helpers (write PHC string into `app.tmp`).
inline fn pw_hash(app: Ctx&, password: const u8[:]) -> const u8[:], bool {
    return pw_hash_opts(password, PwOpts { alg: PW_ARGON2ID, .. }, app.tmp);
}

inline fn pw_hash_alg(app: Ctx&, password: const u8[:], alg: i64) -> const u8[:], bool {
    return pw_hash_opts(password, PwOpts { alg: alg, .. }, app.tmp);
}

inline fn pw_hash_opts(app: Ctx&, password: const u8[:], opts: PwOpts) -> const u8[:], bool {
    return pw_hash_opts(password, opts, app.tmp);
}

// --- PHC string parser ---

fn pw_next_part(s: const u8[:], pos: i64&) -> const u8[:], bool {
    if pos >= s.len || s[pos] != '$' { return "", false; }
    pos++;
    let start = pos;
    while pos < s.len && s[pos] != '$' { pos++; }
    if pos == start { return "", false; }
    return s[start..pos], true;
}

fn pw_parse_pos_int(s: const u8[:]) -> i64, bool {
    if s.len == 0 || s.len > 12 { return 0, false; }
    var v: i64 = 0;
    for ch in s {
        if ch < '0' || ch > '9' { return 0, false; }
        v = v * 10 + (ch - '0');
    }
    return v, true;
}

fn pw_parse_kv_int(seg: const u8[:], key: const u8[:]) -> i64, bool {
    if seg.len <= key.len + 1 { return 0, false; }
    if seg[..key.len] != key || seg[key.len] != '=' { return 0, false; }
    return pw_parse_pos_int(seg[key.len + 1 ..]);
}

struct PhcMeta {
    alg: i64,
    p1: i64, // argon2: m_kib | scrypt: ln | pbkdf2: iterations
    p2: i64, // argon2: t     | scrypt: r
    p3: i64, // argon2: p     | scrypt: p
    salt_off: i64,
    salt_len: i64,
    tag_off: i64,
    tag_len: i64,
}

fn pw_parse_phc(encoded: const u8[:]) -> PhcMeta, bool {
    var empty = PhcMeta { alg: -1, p1: 0, p2: 0, p3: 0, salt_off: 0, salt_len: 0, tag_off: 0, tag_len: 0 };
    var pos: i64 = 0;
    let id, ok_id = pw_next_part(encoded, pos);
    if !ok_id { return empty, false; }

    var meta = empty;
    if id == "argon2id" {
        let ver, ok_v = pw_next_part(encoded, pos);
        if !ok_v || ver != "v=19" { return empty, false; }
        let params, ok_p = pw_next_part(encoded, pos);
        if !ok_p { return empty, false; }
        // Parse `m=<int>,t=<int>,p=<int>`.
        var c1: i64 = -1;
        var c2: i64 = -1;
        for i in params.len {
            if params[i] == ',' {
                if c1 < 0 { c1 = i; }
                else if c2 < 0 { c2 = i; }
                else { return empty, false; }
            }
        }
        if c1 < 0 || c2 < 0 { return empty, false; }
        let m, ok_m = pw_parse_kv_int(params[..c1], "m");
        let t, ok_t = pw_parse_kv_int(params[c1 + 1 .. c2], "t");
        let p, ok_pa = pw_parse_kv_int(params[c2 + 1 ..], "p");
        if !ok_m || !ok_t || !ok_pa { return empty, false; }
        if p < 1 || p > 16 || t < 1 || t > 64 || m < 8 * p || m > 524288 { return empty, false; }
        meta.alg = PW_ARGON2ID;
        meta.p1 = m;
        meta.p2 = t;
        meta.p3 = p;
    } else if id == "scrypt" {
        let params, ok_p = pw_next_part(encoded, pos);
        if !ok_p { return empty, false; }
        var c1: i64 = -1;
        var c2: i64 = -1;
        for i in params.len {
            if params[i] == ',' {
                if c1 < 0 { c1 = i; }
                else if c2 < 0 { c2 = i; }
                else { return empty, false; }
            }
        }
        if c1 < 0 || c2 < 0 { return empty, false; }
        let ln, ok_ln = pw_parse_kv_int(params[..c1], "ln");
        let r, ok_r = pw_parse_kv_int(params[c1 + 1 .. c2], "r");
        let p, ok_pa = pw_parse_kv_int(params[c2 + 1 ..], "p");
        if !ok_ln || !ok_r || !ok_pa { return empty, false; }
        if ln < 1 || ln > 20 || r < 1 || r > 64 || p < 1 || p > 16 { return empty, false; }
        let n: i64 = (1 as! i64) << ln;
        if n > 536870912 / (128 * r) { return empty, false; }
        meta.alg = PW_SCRYPT;
        meta.p1 = ln;
        meta.p2 = r;
        meta.p3 = p;
    } else if id == "pbkdf2-sha256" {
        let params, ok_p = pw_next_part(encoded, pos);
        if !ok_p { return empty, false; }
        let iters, ok_i = pw_parse_kv_int(params, "i");
        if !ok_i || iters < 1 || iters > 5000000 { return empty, false; }
        meta.alg = PW_PBKDF2_SHA256;
        meta.p1 = iters;
    } else {
        return empty, false;
    }

    let salt_start = pos + 1;
    let salt_b64, ok_s = pw_next_part(encoded, pos);
    if !ok_s { return empty, false; }
    let tag_start = pos + 1;
    let tag_b64, ok_h = pw_next_part(encoded, pos);
    if !ok_h || pos != encoded.len { return empty, false; }

    meta.salt_off = salt_start;
    meta.salt_len = salt_b64.len;
    meta.tag_off = tag_start;
    meta.tag_len = tag_b64.len;
    return meta, true;
}

// Verify `password` against any PHC string produced by `pw_hash*` (or compatible
// Argon2id / scrypt / PBKDF2-SHA256 libraries) in constant time.
fn pw_verify(password: const u8[:], encoded: const u8[:]) -> bool {
    let meta, ok_m = pw_parse_phc(encoded);
    if !ok_m { return false; }

    var salt_buf: u8[>..] = [];
    let salt, ok_s = pw_b64_decode(encoded[meta.salt_off .. meta.salt_off + meta.salt_len], salt_buf);
    if !ok_s || salt.len < 8 || salt.len > 64 { return false; }

    var want_buf: u8[>..] = [];
    let want, ok_w = pw_b64_decode(encoded[meta.tag_off .. meta.tag_off + meta.tag_len], want_buf);
    if !ok_w || want.len < 16 || want.len > 64 { return false; }

    var got: u8[>..] = [];
    var ok_kdf = false;
    if meta.alg == PW_ARGON2ID {
        ok_kdf = argon2id_raw(password, salt, meta.p1, meta.p2, meta.p3, want.len, got);
    } else if meta.alg == PW_SCRYPT {
        ok_kdf = scrypt_raw(password, salt, meta.p1, meta.p2, meta.p3, want.len, got);
    } else if meta.alg == PW_PBKDF2_SHA256 {
        ok_kdf = pbkdf2_sha256_raw(password, salt, meta.p1, want.len, got);
    }
    if !ok_kdf || got.len != want.len { return false; }
    return ct_eq(got[..], want);
}

// True when `encoded` is invalid, uses a different algorithm, or has weaker
// cost parameters than `opts` (call after a successful `pw_verify` to migrate).
fn pw_needs_rehash(encoded: const u8[:], opts: PwOpts) -> bool {
    let o = pw_norm_opts(opts);
    let meta, ok = pw_parse_phc(encoded);
    if !ok || meta.alg != o.alg { return true; }
    if o.alg == PW_ARGON2ID {
        return meta.p1 < o.m_kib || meta.p2 < o.t_cost || meta.p3 != o.parallelism;
    } else if o.alg == PW_SCRYPT {
        return meta.p1 < o.scrypt_ln || meta.p2 < o.scrypt_r || meta.p3 != o.parallelism;
    } else if o.alg == PW_PBKDF2_SHA256 {
        return meta.p1 < o.iterations;
    }
    return true;
}

inline fn pw_needs_rehash(encoded: const u8[:]) -> bool {
    return pw_needs_rehash(encoded, PwOpts { alg: PW_ARGON2ID, .. });
}
