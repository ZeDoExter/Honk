/* honk_crypto_shim.c -- opt-in asymmetric JWT signature verification (RS256, ES256, EdDSA).
 *
 * Zero compile-time libssl-dev / libcrypto-dev dependency and zero linkage for
 * apps that never import `jwks/`. Loads OpenSSL 3.x (fallback 1.1) via lazy
 * runtime dlopen("libcrypto.so.3") + dlsym().
 *
 * All temporary DER buffers live on the C stack (zero heap allocations in
 * Honk code), and every OpenSSL object (BIO, EVP_PKEY, EVP_MD_CTX) is freed
 * on every path so ASan+UBSan+LSan stays completely clean.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#pragma pack(push, 1)
typedef struct {
    uint8_t *data;
    int64_t len;
} sl_u8_crypto;
#pragma pack(pop)

#define HCRYPTO_ALG_RS256 1
#define HCRYPTO_ALG_ES256 2
#define HCRYPTO_ALG_EDDSA 3

/* Frozen OpenSSL NIDs (<openssl/obj_mac.h>). */
#define HCRYPTO_NID_RSA_ENCRYPTION 6
#define HCRYPTO_NID_EC_PUBLIC_KEY  408
#define HCRYPTO_NID_ED25519        1087

typedef int (*hcrypto_pw_cb_t)(char *buf, int size, int rwflag, void *u);
typedef void *(*fn_d2i_pubkey_t)(void **a, const unsigned char **pp, long length);
typedef void *(*fn_bio_new_mem_buf_t)(const void *buf, int len);
typedef int (*fn_bio_free_t)(void *a);
typedef void *(*fn_pem_read_bio_pubkey_t)(void *bp, void **x, hcrypto_pw_cb_t cb, void *u);
typedef void (*fn_evp_pkey_free_t)(void *pkey);
typedef void *(*fn_evp_md_ctx_new_t)(void);
typedef void (*fn_evp_md_ctx_free_t)(void *ctx);
typedef const void *(*fn_evp_sha256_t)(void);
typedef int (*fn_evp_digest_verify_init_t)(void *ctx, void **pctx, const void *type,
                                           void *e, void *pkey);
typedef int (*fn_evp_digest_verify_t)(void *ctx, const unsigned char *sigret, size_t siglen,
                                      const unsigned char *tbs, size_t tbslen);
typedef int (*fn_evp_pkey_base_id_t)(const void *pkey);

static pthread_mutex_t g_crypto_mu = PTHREAD_MUTEX_INITIALIZER;

static struct {
    int loaded;
    int failed;
    void *dl;
    fn_d2i_pubkey_t d2i_PUBKEY;
    fn_bio_new_mem_buf_t BIO_new_mem_buf;
    fn_bio_free_t BIO_free;
    fn_pem_read_bio_pubkey_t PEM_read_bio_PUBKEY;
    fn_evp_pkey_free_t EVP_PKEY_free;
    fn_evp_md_ctx_new_t EVP_MD_CTX_new;
    fn_evp_md_ctx_free_t EVP_MD_CTX_free;
    fn_evp_sha256_t EVP_sha256;
    fn_evp_digest_verify_init_t EVP_DigestVerifyInit;
    fn_evp_digest_verify_t EVP_DigestVerify;
    fn_evp_pkey_base_id_t EVP_PKEY_base_id_fn;
} g_crypto;

static int no_pw_cb(char *buf, int size, int rwflag, void *u) {
    (void)buf;
    (void)size;
    (void)rwflag;
    (void)u;
    return 0;
}

static int load_libcrypto(void) {
    if (__atomic_load_n(&g_crypto.loaded, __ATOMIC_ACQUIRE)) {
        return g_crypto.failed ? -1 : 0;
    }
    pthread_mutex_lock(&g_crypto_mu);
    if (g_crypto.loaded) {
        int rc = g_crypto.failed ? -1 : 0;
        pthread_mutex_unlock(&g_crypto_mu);
        return rc;
    }

    const char *names[] = { "libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.so", NULL };
    void *h = NULL;
    for (int i = 0; names[i]; i++) {
        h = dlopen(names[i], RTLD_LAZY | RTLD_LOCAL);
        if (h) break;
    }
    if (!h) {
        g_crypto.failed = 1;
        __atomic_store_n(&g_crypto.loaded, 1, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&g_crypto_mu);
        return -1;
    }

#define LOAD_REQ(field, sym)                                     \
    do {                                                         \
        *(void **)(&g_crypto.field) = dlsym(h, sym);             \
        if (!g_crypto.field) {                                   \
            dlclose(h);                                          \
            memset(&g_crypto, 0, sizeof(g_crypto));              \
            g_crypto.failed = 1;                                 \
            __atomic_store_n(&g_crypto.loaded, 1, __ATOMIC_RELEASE); \
            pthread_mutex_unlock(&g_crypto_mu);                  \
            return -1;                                           \
        }                                                        \
    } while (0)

    LOAD_REQ(d2i_PUBKEY, "d2i_PUBKEY");
    LOAD_REQ(BIO_new_mem_buf, "BIO_new_mem_buf");
    LOAD_REQ(BIO_free, "BIO_free");
    LOAD_REQ(PEM_read_bio_PUBKEY, "PEM_read_bio_PUBKEY");
    LOAD_REQ(EVP_PKEY_free, "EVP_PKEY_free");
    LOAD_REQ(EVP_MD_CTX_new, "EVP_MD_CTX_new");
    LOAD_REQ(EVP_MD_CTX_free, "EVP_MD_CTX_free");
    LOAD_REQ(EVP_sha256, "EVP_sha256");
    LOAD_REQ(EVP_DigestVerifyInit, "EVP_DigestVerifyInit");
    LOAD_REQ(EVP_DigestVerify, "EVP_DigestVerify");

#undef LOAD_REQ

    /* Optional key-type check: EVP_PKEY_get_base_id in OpenSSL 3.x, EVP_PKEY_base_id in 1.1. */
    *(void **)(&g_crypto.EVP_PKEY_base_id_fn) = dlsym(h, "EVP_PKEY_get_base_id");
    if (!g_crypto.EVP_PKEY_base_id_fn) {
        *(void **)(&g_crypto.EVP_PKEY_base_id_fn) = dlsym(h, "EVP_PKEY_base_id");
    }

    g_crypto.dl = h;
    g_crypto.failed = 0;
    __atomic_store_n(&g_crypto.loaded, 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_crypto_mu);
    return 0;
}

/* Encode one 32-byte big-endian unsigned integer into minimal ASN.1 DER INTEGER.
 * Strips leading zeros and adds a 0x00 sign byte when the MSB is set.
 * Returns 1 on success, 0 if the 32-byte integer is zero (invalid ECDSA r/s). */
static int der_encode_u256_int(const uint8_t *in32, uint8_t *out, size_t *out_len) {
    size_t off = 0;
    while (off < 32 && in32[off] == 0) {
        off++;
    }
    if (off == 32) {
        return 0;
    }
    size_t raw_len = 32 - off;
    size_t pad = (in32[off] & 0x80u) ? 1u : 0u;
    out[0] = 0x02;
    out[1] = (uint8_t)(raw_len + pad);
    size_t pos = 2;
    if (pad) {
        out[pos++] = 0x00;
    }
    memcpy(out + pos, in32 + off, raw_len);
    *out_len = pos + raw_len;
    return 1;
}

/* Convert 64-byte raw JWS ES256 signature (r || s) into ASN.1 DER SEQUENCE { INTEGER r, INTEGER s }.
 * `der_out` must hold at least 72 bytes. */
static int es256_rs64_to_der(const uint8_t *rs64, uint8_t *der_out, size_t *der_len) {
    uint8_t r_tlv[35];
    uint8_t s_tlv[35];
    size_t r_len = 0;
    size_t s_len = 0;
    if (!der_encode_u256_int(rs64, r_tlv, &r_len)) return 0;
    if (!der_encode_u256_int(rs64 + 32, s_tlv, &s_len)) return 0;
    der_out[0] = 0x30;
    der_out[1] = (uint8_t)(r_len + s_len);
    memcpy(der_out + 2, r_tlv, r_len);
    memcpy(der_out + 2 + r_len, s_tlv, s_len);
    *der_len = 2 + r_len + s_len;
    return 1;
}

static size_t der_write_len(uint8_t *dst, size_t len) {
    if (len < 128) {
        dst[0] = (uint8_t)len;
        return 1;
    }
    if (len < 256) {
        dst[0] = 0x81;
        dst[1] = (uint8_t)len;
        return 2;
    }
    dst[0] = 0x82;
    dst[1] = (uint8_t)((len >> 8) & 0xffu);
    dst[2] = (uint8_t)(len & 0xffu);
    return 3;
}

/* Encode an unsigned big-endian byte string as minimal DER INTEGER.
 * Strips leading zeros; prepends 0x00 if MSB is set. Returns written length or 0 on error. */
static size_t der_write_uint(uint8_t *dst, size_t cap, const uint8_t *src, size_t src_len) {
    size_t off = 0;
    while (off < src_len && src[off] == 0) {
        off++;
    }
    if (off == src_len) {
        return 0;
    }
    size_t raw_len = src_len - off;
    size_t pad = (src[off] & 0x80u) ? 1u : 0u;
    size_t val_len = raw_len + pad;
    size_t len_bytes = (val_len < 128) ? 1u : (val_len < 256 ? 2u : 3u);
    if (1u + len_bytes + val_len > cap) {
        return 0;
    }
    size_t pos = 0;
    dst[pos++] = 0x02;
    pos += der_write_len(dst + pos, val_len);
    if (pad) {
        dst[pos++] = 0x00;
    }
    memcpy(dst + pos, src + off, raw_len);
    return pos + raw_len;
}

static int verify_with_pkey(int32_t alg_id, void *pkey, sl_u8_crypto msg,
                            const uint8_t *sig_ptr, size_t sig_len) {
    if (!pkey || msg.len < 0) return 0;
    if (g_crypto.EVP_PKEY_base_id_fn) {
        int base_id = g_crypto.EVP_PKEY_base_id_fn(pkey);
        if (alg_id == HCRYPTO_ALG_RS256 && base_id != HCRYPTO_NID_RSA_ENCRYPTION) return 0;
        if (alg_id == HCRYPTO_ALG_ES256 && base_id != HCRYPTO_NID_EC_PUBLIC_KEY) return 0;
        if (alg_id == HCRYPTO_ALG_EDDSA && base_id != HCRYPTO_NID_ED25519) return 0;
    }

    const void *md = NULL;
    if (alg_id == HCRYPTO_ALG_RS256 || alg_id == HCRYPTO_ALG_ES256) {
        md = g_crypto.EVP_sha256();
        if (!md) return 0;
    } else if (alg_id != HCRYPTO_ALG_EDDSA) {
        return 0;
    }

    void *ctx = g_crypto.EVP_MD_CTX_new();
    if (!ctx) return 0;

    int ok = 0;
    const unsigned char *tbs = msg.data ? (const unsigned char *)msg.data : (const unsigned char *)"";
    if (g_crypto.EVP_DigestVerifyInit(ctx, NULL, md, NULL, pkey) == 1) {
        if (g_crypto.EVP_DigestVerify(ctx, sig_ptr, sig_len, tbs, (size_t)msg.len) == 1) {
            ok = 1;
        }
    }
    g_crypto.EVP_MD_CTX_free(ctx);
    return ok;
}

/* Verify JWT signature against a PEM SubjectPublicKeyInfo public key.
 * alg_id: 1 = RS256, 2 = ES256 (64-byte r||s), 3 = EdDSA (Ed25519 64-byte sig).
 * Returns 1 if valid, 0 otherwise. */
int32_t hcrypto_verify_pem(int32_t alg_id, sl_u8_crypto pem_pub, sl_u8_crypto msg, sl_u8_crypto sig) {
    if (load_libcrypto() != 0) return 0;
    if (!pem_pub.data || pem_pub.len <= 0 || pem_pub.len > 65536) return 0;
    if (!sig.data || sig.len <= 0 || sig.len > 2048 || msg.len < 0) return 0;

    uint8_t der_sig[72];
    const uint8_t *sig_ptr = sig.data;
    size_t sig_len = (size_t)sig.len;

    if (alg_id == HCRYPTO_ALG_ES256) {
        if (sig.len != 64) return 0;
        if (!es256_rs64_to_der(sig.data, der_sig, &sig_len)) return 0;
        sig_ptr = der_sig;
    } else if (alg_id == HCRYPTO_ALG_EDDSA) {
        if (sig.len != 64) return 0;
    } else if (alg_id != HCRYPTO_ALG_RS256) {
        return 0;
    }

    void *bio = g_crypto.BIO_new_mem_buf(pem_pub.data, (int)pem_pub.len);
    if (!bio) return 0;

    void *pkey = g_crypto.PEM_read_bio_PUBKEY(bio, NULL, no_pw_cb, NULL);
    g_crypto.BIO_free(bio);
    if (!pkey) return 0;

    int ok = verify_with_pkey(alg_id, pkey, msg, sig_ptr, sig_len);
    g_crypto.EVP_PKEY_free(pkey);
    return ok ? 1 : 0;
}

/* Verify RS256 signature against raw JWK RSA parameters (n_bytes, e_bytes).
 * Encodes DER SubjectPublicKeyInfo (rsaEncryption + RSAPublicKey SEQUENCE) on stack. */
int32_t hcrypto_verify_jwk_rsa(sl_u8_crypto n_bytes, sl_u8_crypto e_bytes,
                               sl_u8_crypto msg, sl_u8_crypto sig) {
    if (load_libcrypto() != 0) return 0;
    if (!n_bytes.data || n_bytes.len <= 0 || n_bytes.len > 1024) return 0;
    if (!e_bytes.data || e_bytes.len <= 0 || e_bytes.len > 64) return 0;
    if (!sig.data || sig.len <= 0 || sig.len > 1024 || msg.len < 0) return 0;

    uint8_t rsa_ints[1120];
    size_t n_len = der_write_uint(rsa_ints, sizeof(rsa_ints), n_bytes.data, (size_t)n_bytes.len);
    if (n_len == 0) return 0;
    size_t e_len = der_write_uint(rsa_ints + n_len, sizeof(rsa_ints) - n_len,
                                  e_bytes.data, (size_t)e_bytes.len);
    if (e_len == 0) return 0;
    size_t ints_len = n_len + e_len;

    uint8_t rsa_pub[1136];
    size_t rp_pos = 0;
    rsa_pub[rp_pos++] = 0x30;
    rp_pos += der_write_len(rsa_pub + rp_pos, ints_len);
    memcpy(rsa_pub + rp_pos, rsa_ints, ints_len);
    size_t rsa_pub_len = rp_pos + ints_len;

    /* BIT STRING wraps 0x00 unused-bits + RSAPublicKey */
    size_t bs_inner_len = 1u + rsa_pub_len;
    size_t bs_hdr_len = 1u + (bs_inner_len < 128 ? 1u : (bs_inner_len < 256 ? 2u : 3u));
    size_t bs_total_len = bs_hdr_len + bs_inner_len;

    /* rsaEncryption AlgorithmIdentifier: OID 1.2.840.113549.1.1.1 + NULL */
    static const uint8_t rsa_alg_id[15] = {
        0x30, 0x0d,
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
        0x05, 0x00
    };

    size_t spki_inner_len = sizeof(rsa_alg_id) + bs_total_len;
    uint8_t spki[1200];
    size_t pos = 0;
    spki[pos++] = 0x30;
    pos += der_write_len(spki + pos, spki_inner_len);
    memcpy(spki + pos, rsa_alg_id, sizeof(rsa_alg_id));
    pos += sizeof(rsa_alg_id);
    spki[pos++] = 0x03;
    pos += der_write_len(spki + pos, bs_inner_len);
    spki[pos++] = 0x00;
    memcpy(spki + pos, rsa_pub, rsa_pub_len);
    pos += rsa_pub_len;

    const unsigned char *p = spki;
    void *pkey = g_crypto.d2i_PUBKEY(NULL, &p, (long)pos);
    if (!pkey || p != spki + pos) {
        if (pkey) g_crypto.EVP_PKEY_free(pkey);
        return 0;
    }

    int ok = verify_with_pkey(HCRYPTO_ALG_RS256, pkey, msg, sig.data, (size_t)sig.len);
    g_crypto.EVP_PKEY_free(pkey);
    return ok ? 1 : 0;
}

/* Verify ES256 signature (64-byte raw r||s) against JWK P-256 coordinates (x, y: 32 bytes each). */
int32_t hcrypto_verify_jwk_ec256(sl_u8_crypto x_bytes, sl_u8_crypto y_bytes,
                                 sl_u8_crypto msg, sl_u8_crypto sig_rs64) {
    if (load_libcrypto() != 0) return 0;
    if (!x_bytes.data || x_bytes.len != 32) return 0;
    if (!y_bytes.data || y_bytes.len != 32) return 0;
    if (!sig_rs64.data || sig_rs64.len != 64 || msg.len < 0) return 0;

    uint8_t der_sig[72];
    size_t der_len = 0;
    if (!es256_rs64_to_der(sig_rs64.data, der_sig, &der_len)) return 0;

    /* SPKI: SEQUENCE(0x59) { SEQ(0x13) { OID id-ecPublicKey, OID prime256v1 }, BIT STRING(0x42) { 0x00, 0x04 || x || y } } */
    static const uint8_t ec256_spki_hdr[27] = {
        0x30, 0x59,
        0x30, 0x13,
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        0x03, 0x42, 0x00, 0x04
    };

    uint8_t spki[91];
    memcpy(spki, ec256_spki_hdr, sizeof(ec256_spki_hdr));
    memcpy(spki + 27, x_bytes.data, 32);
    memcpy(spki + 59, y_bytes.data, 32);

    const unsigned char *p = spki;
    void *pkey = g_crypto.d2i_PUBKEY(NULL, &p, (long)sizeof(spki));
    if (!pkey || p != spki + sizeof(spki)) {
        if (pkey) g_crypto.EVP_PKEY_free(pkey);
        return 0;
    }

    int ok = verify_with_pkey(HCRYPTO_ALG_ES256, pkey, msg, der_sig, der_len);
    g_crypto.EVP_PKEY_free(pkey);
    return ok ? 1 : 0;
}

/* Verify EdDSA (Ed25519) 64-byte signature against JWK OKP Ed25519 public key (x: 32 bytes). */
int32_t hcrypto_verify_jwk_ed25519(sl_u8_crypto x_bytes, sl_u8_crypto msg, sl_u8_crypto sig64) {
    if (load_libcrypto() != 0) return 0;
    if (!x_bytes.data || x_bytes.len != 32) return 0;
    if (!sig64.data || sig64.len != 64 || msg.len < 0) return 0;

    static const uint8_t ed25519_spki_hdr[12] = {
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
    };

    uint8_t spki[44];
    memcpy(spki, ed25519_spki_hdr, sizeof(ed25519_spki_hdr));
    memcpy(spki + 12, x_bytes.data, 32);

    const unsigned char *p = spki;
    void *pkey = g_crypto.d2i_PUBKEY(NULL, &p, (long)sizeof(spki));
    if (!pkey || p != spki + sizeof(spki)) {
        if (pkey) g_crypto.EVP_PKEY_free(pkey);
        return 0;
    }

    int ok = verify_with_pkey(HCRYPTO_ALG_EDDSA, pkey, msg, sig64.data, 64);
    g_crypto.EVP_PKEY_free(pkey);
    return ok ? 1 : 0;
}
