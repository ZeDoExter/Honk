/* honk_tls_shim.c -- opt-in Native TLS (HTTPS/1.1 & WSS) via runtime dlopen(libssl.so.3).
 *
 * Zero compile-time libssl-dev dependency and zero linkage for apps that never
 * import `tls/`. Loads OpenSSL 3.x (fallback 1.1) via dlopen() at init time,
 * enforces TLS 1.2+ minimum, enables non-blocking partial/moving writes, and
 * registers transport hooks into honk_shim.c via honk_register_tls_hooks().
 *
 * Multi-worker rule: call honk_tls_init() AFTER fork() (listen_tls* does this
 * automatically) so each worker owns an isolated SSL_CTX and DRBG state.
 */

#include "honk_h2.h"
#include "honk_rref.h"

#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>

#pragma pack(push, 1)
typedef struct {
    uint8_t *data;
    int64_t len;
} sl_u8_tls;
#pragma pack(pop)

typedef struct {
    int (*on_accept)(int fd);
    ssize_t (*on_recv)(int fd, void *buf, size_t len);
    ssize_t (*on_send)(int fd, const void *buf, size_t len);
    void (*on_close)(int fd);
    void (*on_shutdown)(void);
} honk_tls_hooks_t;

extern void honk_register_tls_hooks(const honk_tls_hooks_t *hooks);
extern void honk_tls_arm_epollout(int32_t fd);

/* Frozen OpenSSL 1.1 / 3.x public ABI constants (<openssl/ssl.h>). */
#define HTLS_FILETYPE_PEM                   1
#define HTLS_ERROR_WANT_READ                2
#define HTLS_ERROR_WANT_WRITE               3
#define HTLS_ERROR_ZERO_RETURN              6
#define HTLS_CTRL_MODE                      33
#define HTLS_CTRL_SET_MIN_PROTO_VERSION     123
#define HTLS_MODE_ENABLE_PARTIAL_WRITE      0x00000001L
#define HTLS_MODE_ACCEPT_MOVING_WRITE_BUF   0x00000002L
#define HTLS_TLS1_2_VERSION                 0x0303
#define HTLS_TLSEXT_ERR_OK                  0
#define HTLS_TLSEXT_ERR_NOACK               3
#define HTLS_SSL_VERIFY_NONE                0x00
#define HTLS_SSL_VERIFY_PEER                0x01
#define HTLS_SSL_VERIFY_FAIL_IF_NO_PEER_CERT 0x02
#define HTLS_X509_V_OK                      0L
#define HTLS_NID_COMMON_NAME                13
#define HTLS_MAX_FD                         65536
#define H2C_PREFACE_LEN                     24

static const uint8_t H2C_PREFACE[H2C_PREFACE_LEN] =
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

typedef int (*htls_alpn_cb_t)(void *ssl, const unsigned char **out, unsigned char *outlen,
                              const unsigned char *in, unsigned int inlen, void *arg);
typedef const void *(*fn_tls_method_t)(void);
typedef void *(*fn_ctx_new_t)(const void *);
typedef void (*fn_ctx_free_t)(void *);
typedef long (*fn_ctx_ctrl_t)(void *, int, long, void *);
typedef void (*fn_ctx_alpn_cb_t)(void *, htls_alpn_cb_t, void *);
typedef int (*fn_ctx_cert_t)(void *, const char *);
typedef int (*fn_ctx_key_t)(void *, const char *, int);
typedef int (*fn_ctx_check_t)(const void *);
typedef void *(*fn_ssl_new_t)(void *);
typedef void (*fn_ssl_free_t)(void *);
typedef int (*fn_ssl_set_fd_t)(void *, int);
typedef void (*fn_ssl_set_accept_t)(void *);
typedef void (*fn_ssl_get_alpn_t)(const void *, const unsigned char **, unsigned int *);
typedef int (*fn_ssl_read_t)(void *, void *, int);
typedef int (*fn_ssl_write_t)(void *, const void *, int);
typedef int (*fn_ssl_shutdown_t)(void *);
typedef int (*fn_ssl_get_error_t)(const void *, int);
typedef int (*fn_ctx_load_vfy_t)(void *, const char *, const char *);
typedef void (*fn_ctx_set_vfy_t)(void *, int, void *);
typedef void *(*fn_ssl_get_peer_cert_t)(const void *);
typedef long (*fn_ssl_get_vfy_res_t)(const void *);
typedef void (*fn_x509_free_t)(void *);
typedef void *(*fn_x509_subj_t)(const void *);
typedef char *(*fn_x509_oneline_t)(const void *, char *, int);
typedef int (*fn_x509_nid_text_t)(void *, int, char *, int);

static struct {
    void *dl;
    fn_tls_method_t TLS_server_method;
    fn_ctx_new_t SSL_CTX_new;
    fn_ctx_free_t SSL_CTX_free;
    fn_ctx_ctrl_t SSL_CTX_ctrl;
    fn_ctx_alpn_cb_t SSL_CTX_set_alpn_select_cb;
    fn_ctx_cert_t SSL_CTX_use_certificate_chain_file;
    fn_ctx_key_t SSL_CTX_use_PrivateKey_file;
    fn_ctx_check_t SSL_CTX_check_private_key;
    fn_ctx_load_vfy_t SSL_CTX_load_verify_locations;
    fn_ctx_set_vfy_t SSL_CTX_set_verify;
    fn_ssl_new_t SSL_new;
    fn_ssl_free_t SSL_free;
    fn_ssl_set_fd_t SSL_set_fd;
    fn_ssl_set_accept_t SSL_set_accept_state;
    fn_ssl_get_alpn_t SSL_get0_alpn_selected;
    fn_ssl_read_t SSL_read;
    fn_ssl_write_t SSL_write;
    fn_ssl_shutdown_t SSL_shutdown;
    fn_ssl_get_error_t SSL_get_error;
    fn_ssl_get_peer_cert_t SSL_get_peer_cert;
    fn_ssl_get_vfy_res_t SSL_get_verify_result;
    fn_x509_free_t X509_free;
    fn_x509_subj_t X509_get_subject_name;
    fn_x509_oneline_t X509_NAME_oneline;
    fn_x509_nid_text_t X509_NAME_get_text_by_NID;
} g_ssl;

static __thread void *tls_ctx = NULL;
static __thread void **tls_ssl_by_fd = NULL;
static __thread uint8_t *tls_proto_by_fd = NULL; /* 0=detect, 1=h1, 2=h2 */
static __thread honk_h2_conn_t **tls_h2_by_fd = NULL;
static __thread uint8_t (*h2c_det_buf)[H2C_PREFACE_LEN] = NULL;
static __thread uint8_t *h2c_det_len = NULL;

static int load_libssl(void) {
    if (g_ssl.dl) return 0;
    const char *names[] = { "libssl.so.3", "libssl.so.1.1", "libssl.so", NULL };
    void *h = NULL;
    for (int i = 0; names[i]; i++) {
        h = dlopen(names[i], RTLD_LAZY | RTLD_LOCAL);
        if (h) break;
    }
    if (!h) {
        fprintf(stderr, "honk_tls: cannot load libssl.so.3/1.1 (%s)\n", dlerror());
        return -1;
    }
#define LOAD_SYM(field, sym)                                               \
    do {                                                                   \
        *(void **)(&g_ssl.field) = dlsym(h, sym);                          \
        if (!g_ssl.field) {                                                \
            fprintf(stderr, "honk_tls: missing symbol %s\n", sym);         \
            dlclose(h);                                                    \
            memset(&g_ssl, 0, sizeof(g_ssl));                              \
            return -1;                                                     \
        }                                                                  \
    } while (0)

    LOAD_SYM(TLS_server_method, "TLS_server_method");
    LOAD_SYM(SSL_CTX_new, "SSL_CTX_new");
    LOAD_SYM(SSL_CTX_free, "SSL_CTX_free");
    LOAD_SYM(SSL_CTX_ctrl, "SSL_CTX_ctrl");
    LOAD_SYM(SSL_CTX_set_alpn_select_cb, "SSL_CTX_set_alpn_select_cb");
    LOAD_SYM(SSL_CTX_use_certificate_chain_file, "SSL_CTX_use_certificate_chain_file");
    LOAD_SYM(SSL_CTX_use_PrivateKey_file, "SSL_CTX_use_PrivateKey_file");
    LOAD_SYM(SSL_CTX_check_private_key, "SSL_CTX_check_private_key");
    LOAD_SYM(SSL_CTX_load_verify_locations, "SSL_CTX_load_verify_locations");
    LOAD_SYM(SSL_CTX_set_verify, "SSL_CTX_set_verify");
    LOAD_SYM(SSL_new, "SSL_new");
    LOAD_SYM(SSL_free, "SSL_free");
    LOAD_SYM(SSL_set_fd, "SSL_set_fd");
    LOAD_SYM(SSL_set_accept_state, "SSL_set_accept_state");
    LOAD_SYM(SSL_get0_alpn_selected, "SSL_get0_alpn_selected");
    LOAD_SYM(SSL_read, "SSL_read");
    LOAD_SYM(SSL_write, "SSL_write");
    LOAD_SYM(SSL_shutdown, "SSL_shutdown");
    LOAD_SYM(SSL_get_error, "SSL_get_error");
    *(void **)(&g_ssl.SSL_get_peer_cert) = dlsym(h, "SSL_get1_peer_certificate");
    if (!g_ssl.SSL_get_peer_cert) {
        *(void **)(&g_ssl.SSL_get_peer_cert) = dlsym(h, "SSL_get_peer_certificate");
    }
    if (!g_ssl.SSL_get_peer_cert) {
        fprintf(stderr, "honk_tls: missing symbol SSL_get1_peer_certificate/SSL_get_peer_certificate\n");
        dlclose(h);
        memset(&g_ssl, 0, sizeof(g_ssl));
        return -1;
    }
    LOAD_SYM(SSL_get_verify_result, "SSL_get_verify_result");
    LOAD_SYM(X509_free, "X509_free");
    LOAD_SYM(X509_get_subject_name, "X509_get_subject_name");
    LOAD_SYM(X509_NAME_oneline, "X509_NAME_oneline");
    LOAD_SYM(X509_NAME_get_text_by_NID, "X509_NAME_get_text_by_NID");
#undef LOAD_SYM
    g_ssl.dl = h;
    return 0;
}

/* ALPN selection: prefer "h2" when offered, else "http/1.1" (WSS + HTTP/1.1). */
static int htls_alpn_select_cb(void *ssl, const unsigned char **out, unsigned char *outlen,
                               const unsigned char *in, unsigned int inlen, void *arg) {
    (void)ssl;
    (void)arg;
    const unsigned char *h1_match = NULL;
    unsigned int i = 0;
    while (i < inlen) {
        unsigned char plen = in[i++];
        if (plen == 0 || i + plen > inlen) break;
        const unsigned char *p = in + i;
        if (plen == 2 && p[0] == 'h' && p[1] == '2') {
            *out = p;
            *outlen = 2;
            return HTLS_TLSEXT_ERR_OK;
        }
        if (plen == 8 && memcmp(p, "http/1.1", 8) == 0) {
            h1_match = p;
        }
        i += plen;
    }
    if (h1_match) {
        *out = h1_match;
        *outlen = 8;
        return HTLS_TLSEXT_ERR_OK;
    }
    return HTLS_TLSEXT_ERR_NOACK;
}

static ssize_t htls_raw_read(void *ssl, int fd, void *buf, size_t len) {
    int ilen = len > (size_t)65536 ? 65536 : (int)len;
    int rc = g_ssl.SSL_read(ssl, buf, ilen);
    if (rc > 0) return (ssize_t)rc;
    int err = g_ssl.SSL_get_error(ssl, rc);
    if (err == HTLS_ERROR_WANT_READ) {
        errno = EAGAIN;
        return -1;
    }
    if (err == HTLS_ERROR_WANT_WRITE) {
        honk_tls_arm_epollout((int32_t)fd);
        errno = EAGAIN;
        return -1;
    }
    if (err == HTLS_ERROR_ZERO_RETURN) return 0;
    errno = EIO;
    return -1;
}

static ssize_t htls_raw_write(void *ssl, int fd, const void *buf, size_t len) {
    (void)fd;
    int ilen = len > (size_t)65536 ? 65536 : (int)len;
    int rc = g_ssl.SSL_write(ssl, buf, ilen);
    if (rc > 0) return (ssize_t)rc;
    int err = g_ssl.SSL_get_error(ssl, rc);
    if (err == HTLS_ERROR_WANT_WRITE || err == HTLS_ERROR_WANT_READ) {
        errno = EAGAIN;
        return -1;
    }
    errno = EIO;
    return -1;
}

static int htls_on_accept(int fd) {
    if (!tls_ctx || !tls_ssl_by_fd || fd < 0 || fd >= HTLS_MAX_FD) return -1;
    void *ssl = g_ssl.SSL_new(tls_ctx);
    if (!ssl) return -1;
    if (g_ssl.SSL_set_fd(ssl, fd) != 1) {
        g_ssl.SSL_free(ssl);
        return -1;
    }
    g_ssl.SSL_set_accept_state(ssl);
    tls_ssl_by_fd[fd] = ssl;
    tls_proto_by_fd[fd] = 0;
    tls_h2_by_fd[fd] = NULL;
    return 0;
}

static ssize_t htls_on_recv(int fd, void *buf, size_t len) {
    if (!tls_ssl_by_fd || fd < 0 || fd >= HTLS_MAX_FD || !tls_ssl_by_fd[fd]) {
        errno = EBADF;
        return -1;
    }
    void *ssl = tls_ssl_by_fd[fd];
    if (tls_proto_by_fd[fd] == 2 && tls_h2_by_fd[fd]) {
        return honk_h2_on_recv(tls_h2_by_fd[fd], buf, len);
    }
    ssize_t rc = htls_raw_read(ssl, fd, buf, len);
    if (rc > 0 && tls_proto_by_fd[fd] == 0) {
        const unsigned char *alpn = NULL;
        unsigned int alen = 0;
        g_ssl.SSL_get0_alpn_selected(ssl, &alpn, &alen);
        if (alpn && alen == 2 && alpn[0] == 'h' && alpn[1] == '2') {
            honk_h2_conn_t *h2 = honk_h2_new(ssl, fd, htls_raw_read, htls_raw_write);
            if (!h2) { errno = ENOMEM; return -1; }
            tls_h2_by_fd[fd] = h2;
            tls_proto_by_fd[fd] = 2;
            if (honk_h2_feed(h2, (const uint8_t *)buf, (size_t)rc) < 0) {
                errno = ENOMEM;
                return -1;
            }
            return honk_h2_on_recv(h2, buf, len);
        }
        tls_proto_by_fd[fd] = 1;
    }
    return rc;
}

static ssize_t htls_on_send(int fd, const void *buf, size_t len) {
    if (!tls_ssl_by_fd || fd < 0 || fd >= HTLS_MAX_FD || !tls_ssl_by_fd[fd]) {
        errno = EBADF;
        return -1;
    }
    if (tls_proto_by_fd[fd] == 2 && tls_h2_by_fd[fd]) {
        return honk_h2_on_send(tls_h2_by_fd[fd], buf, len);
    }
    return htls_raw_write(tls_ssl_by_fd[fd], fd, buf, len);
}

static void htls_on_close(int fd) {
    if (!tls_ssl_by_fd || fd < 0 || fd >= HTLS_MAX_FD) return;
    if (tls_h2_by_fd && tls_h2_by_fd[fd]) {
        honk_h2_free(tls_h2_by_fd[fd]);
        tls_h2_by_fd[fd] = NULL;
    }
    if (tls_proto_by_fd) tls_proto_by_fd[fd] = 0;
    if (!tls_ssl_by_fd[fd]) return;
    void *ssl = tls_ssl_by_fd[fd];
    tls_ssl_by_fd[fd] = NULL;
    g_ssl.SSL_shutdown(ssl);
    g_ssl.SSL_free(ssl);
}

static void htls_on_shutdown(void) {
    if (tls_h2_by_fd) {
        for (int fd = 0; fd < HTLS_MAX_FD; fd++) {
            if (tls_h2_by_fd[fd]) {
                honk_h2_free(tls_h2_by_fd[fd]);
                tls_h2_by_fd[fd] = NULL;
            }
        }
        free(tls_h2_by_fd);
        tls_h2_by_fd = NULL;
    }
    if (tls_proto_by_fd) {
        free(tls_proto_by_fd);
        tls_proto_by_fd = NULL;
    }
    if (h2c_det_buf) {
        free(h2c_det_buf);
        h2c_det_buf = NULL;
    }
    if (h2c_det_len) {
        free(h2c_det_len);
        h2c_det_len = NULL;
    }
    if (tls_ssl_by_fd) {
        for (int fd = 0; fd < HTLS_MAX_FD; fd++) {
            if (tls_ssl_by_fd[fd]) {
                g_ssl.SSL_free(tls_ssl_by_fd[fd]);
                tls_ssl_by_fd[fd] = NULL;
            }
        }
        free(tls_ssl_by_fd);
        tls_ssl_by_fd = NULL;
    }
    if (tls_ctx) {
        g_ssl.SSL_CTX_free(tls_ctx);
        tls_ctx = NULL;
    }
}

static const honk_tls_hooks_t g_htls_hooks = {
    htls_on_accept,
    htls_on_recv,
    htls_on_send,
    htls_on_close,
    htls_on_shutdown,
};

static int htls_copy_cpath(sl_u8_tls path, char *out, size_t cap) {
    if (!path.data || path.len <= 0 || (size_t)path.len >= cap) return -1;
    if (memchr(path.data, 0, (size_t)path.len) != NULL) return -1;
    memcpy(out, path.data, (size_t)path.len);
    out[path.len] = '\0';
    return 0;
}

static void *htls_create_ctx(sl_u8_tls cert_path, sl_u8_tls key_path) {
    char cbuf[4096], kbuf[4096];
    if (htls_copy_cpath(cert_path, cbuf, sizeof(cbuf)) != 0 ||
        htls_copy_cpath(key_path, kbuf, sizeof(kbuf)) != 0) {
        return NULL;
    }
    if (load_libssl() != 0) return NULL;

    const void *meth = g_ssl.TLS_server_method();
    if (!meth) return NULL;
    void *ctx = g_ssl.SSL_CTX_new(meth);
    if (!ctx) return NULL;

    /* Enforce TLS 1.2+ minimum; allow partial & moving non-blocking writes; negotiate ALPN h2 / http/1.1. */
    g_ssl.SSL_CTX_ctrl(ctx, HTLS_CTRL_SET_MIN_PROTO_VERSION, HTLS_TLS1_2_VERSION, NULL);
    g_ssl.SSL_CTX_ctrl(ctx, HTLS_CTRL_MODE,
                       HTLS_MODE_ENABLE_PARTIAL_WRITE | HTLS_MODE_ACCEPT_MOVING_WRITE_BUF, NULL);
    g_ssl.SSL_CTX_set_alpn_select_cb(ctx, htls_alpn_select_cb, NULL);

    if (g_ssl.SSL_CTX_use_certificate_chain_file(ctx, cbuf) != 1 ||
        g_ssl.SSL_CTX_use_PrivateKey_file(ctx, kbuf, HTLS_FILETYPE_PEM) != 1 ||
        g_ssl.SSL_CTX_check_private_key(ctx) != 1) {
        g_ssl.SSL_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

static int htls_install_ctx(void *ctx) {
    if (!tls_ssl_by_fd) tls_ssl_by_fd = (void **)calloc(HTLS_MAX_FD, sizeof(void *));
    if (!tls_proto_by_fd) tls_proto_by_fd = (uint8_t *)calloc(HTLS_MAX_FD, sizeof(uint8_t));
    if (!tls_h2_by_fd) tls_h2_by_fd = (honk_h2_conn_t **)calloc(HTLS_MAX_FD, sizeof(honk_h2_conn_t *));
    if (!tls_ssl_by_fd || !tls_proto_by_fd || !tls_h2_by_fd) {
        htls_on_shutdown();
        g_ssl.SSL_CTX_free(ctx);
        return -1;
    }
    if (tls_ctx) g_ssl.SSL_CTX_free(tls_ctx);
    tls_ctx = ctx;
    honk_register_tls_hooks(&g_htls_hooks);
    return 0;
}

/* Initialize per-worker OpenSSL server context (TLS 1.2+ min) from PEM cert
 * chain and private key files, and attach TLS hooks into honk_shim.c.
 * Returns 0 on success, -1 on failure. */
int32_t honk_tls_init(sl_u8_tls cert_path, sl_u8_tls key_path) {
    void *ctx = htls_create_ctx(cert_path, key_path);
    if (!ctx) return -1;
    return htls_install_ctx(ctx);
}

/* Initialize per-worker OpenSSL mTLS server context with client CA verification.
 * require_client_cert != 0 enforces SSL_VERIFY_FAIL_IF_NO_PEER_CERT. */
int32_t honk_tls_init_mtls(sl_u8_tls cert_path, sl_u8_tls key_path,
                           sl_u8_tls client_ca_path, int32_t require_client_cert) {
    char cabuf[4096];
    if (htls_copy_cpath(client_ca_path, cabuf, sizeof(cabuf)) != 0) return -1;
    void *ctx = htls_create_ctx(cert_path, key_path);
    if (!ctx) return -1;

    if (g_ssl.SSL_CTX_load_verify_locations(ctx, cabuf, NULL) != 1) {
        g_ssl.SSL_CTX_free(ctx);
        return -1;
    }
    int mode = HTLS_SSL_VERIFY_PEER | (require_client_cert ? HTLS_SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0);
    g_ssl.SSL_CTX_set_verify(ctx, mode, NULL);
    return htls_install_ctx(ctx);
}

int32_t honk_tls_peer_verified(int32_t fd) {
    if (!tls_ssl_by_fd || fd < 0 || fd >= HTLS_MAX_FD || !tls_ssl_by_fd[fd]) return 0;
    void *ssl = tls_ssl_by_fd[fd];
    if (!g_ssl.SSL_get_peer_cert || !g_ssl.X509_free || !g_ssl.SSL_get_verify_result) return 0;
    void *cert = g_ssl.SSL_get_peer_cert(ssl);
    if (!cert) return 0;
    long vr = g_ssl.SSL_get_verify_result(ssl);
    g_ssl.X509_free(cert);
    return (vr == HTLS_X509_V_OK) ? 1 : 0;
}

int64_t honk_tls_peer_cn(int32_t fd, gs_rref out) {
    if (!tls_ssl_by_fd || fd < 0 || fd >= HTLS_MAX_FD || !tls_ssl_by_fd[fd]) return 0;
    void *ssl = tls_ssl_by_fd[fd];
    if (!g_ssl.SSL_get_peer_cert || !g_ssl.X509_free ||
        !g_ssl.X509_get_subject_name || !g_ssl.X509_NAME_get_text_by_NID) return 0;
    if (g_ssl.SSL_get_verify_result(ssl) != HTLS_X509_V_OK) return 0;
    void *cert = g_ssl.SSL_get_peer_cert(ssl);
    if (!cert) return 0;
    int64_t ret = 0;
    void *subj = g_ssl.X509_get_subject_name(cert);
    if (subj) {
        char buf[512];
        int n = g_ssl.X509_NAME_get_text_by_NID(subj, HTLS_NID_COMMON_NAME, buf, (int)sizeof(buf));
        if (n > 0) {
            if (n >= (int)sizeof(buf)) n = (int)sizeof(buf) - 1;
            honk_rref_append(out, buf, (int64_t)n);
            ret = (int64_t)n;
        }
    }
    g_ssl.X509_free(cert);
    return ret;
}

int64_t honk_tls_peer_subject(int32_t fd, gs_rref out) {
    if (!tls_ssl_by_fd || fd < 0 || fd >= HTLS_MAX_FD || !tls_ssl_by_fd[fd]) return 0;
    void *ssl = tls_ssl_by_fd[fd];
    if (!g_ssl.SSL_get_peer_cert || !g_ssl.X509_free ||
        !g_ssl.X509_get_subject_name || !g_ssl.X509_NAME_oneline) return 0;
    if (g_ssl.SSL_get_verify_result(ssl) != HTLS_X509_V_OK) return 0;
    void *cert = g_ssl.SSL_get_peer_cert(ssl);
    if (!cert) return 0;
    int64_t ret = 0;
    void *subj = g_ssl.X509_get_subject_name(cert);
    if (subj) {
        char buf[1024];
        if (g_ssl.X509_NAME_oneline(subj, buf, (int)sizeof(buf))) {
            size_t n = strlen(buf);
            if (n > 0) {
                honk_rref_append(out, buf, (int64_t)n);
                ret = (int64_t)n;
            }
        }
    }
    g_ssl.X509_free(cert);
    return ret;
}

/* --- Cleartext HTTP/2 (h2c prior-knowledge) with seamless HTTP/1.1 fallback --- */

static ssize_t h2c_raw_read(void *ssl, int fd, void *buf, size_t len) {
    (void)ssl;
    ssize_t n;
    do {
        n = recv(fd, buf, len, 0);
    } while (n < 0 && errno == EINTR);
    if (n < 0 && errno == EWOULDBLOCK) errno = EAGAIN;
    return n;
}

static ssize_t h2c_raw_write(void *ssl, int fd, const void *buf, size_t len) {
    (void)ssl;
    ssize_t n;
    do {
        n = send(fd, buf, len, MSG_NOSIGNAL);
    } while (n < 0 && errno == EINTR);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        honk_tls_arm_epollout((int32_t)fd);
        errno = EAGAIN;
    }
    return n;
}

static int h2c_on_accept(int fd) {
    if (!tls_proto_by_fd || !tls_h2_by_fd || fd < 0 || fd >= HTLS_MAX_FD) return -1;
    tls_proto_by_fd[fd] = 0;
    tls_h2_by_fd[fd] = NULL;
    if (h2c_det_len) h2c_det_len[fd] = 0;
    return 0;
}

static ssize_t h2c_on_recv(int fd, void *buf, size_t len) {
    if (!tls_proto_by_fd || fd < 0 || fd >= HTLS_MAX_FD) {
        errno = EBADF;
        return -1;
    }
    if (tls_proto_by_fd[fd] == 2 && tls_h2_by_fd[fd]) {
        return honk_h2_on_recv(tls_h2_by_fd[fd], buf, len);
    }
    if (tls_proto_by_fd[fd] == 1) {
        return h2c_raw_read(NULL, fd, buf, len);
    }
    /* Proto == 0: detect 24-byte HTTP/2 connection preface or fall back to HTTP/1.1. */
    while (h2c_det_len[fd] < H2C_PREFACE_LEN) {
        size_t prev = (size_t)h2c_det_len[fd];
        if (len <= prev) {
            errno = EINVAL;
            return -1;
        }
        ssize_t n = h2c_raw_read(NULL, fd, (uint8_t *)buf + prev, len - prev);
        if (n == 0) {
            if (prev > 0) {
                memcpy(buf, h2c_det_buf[fd], prev);
                h2c_det_len[fd] = 0;
                tls_proto_by_fd[fd] = 1;
                return (ssize_t)prev;
            }
            return 0;
        }
        if (n < 0) {
            return -1;
        }
        if (prev > 0) {
            memcpy(buf, h2c_det_buf[fd], prev);
        }
        size_t total = prev + (size_t)n;
        size_t cmp_n = total < H2C_PREFACE_LEN ? total : H2C_PREFACE_LEN;
        if (memcmp(buf, H2C_PREFACE, cmp_n) != 0) {
            h2c_det_len[fd] = 0;
            tls_proto_by_fd[fd] = 1;
            return (ssize_t)total;
        }
        if (total < H2C_PREFACE_LEN) {
            memcpy(h2c_det_buf[fd], buf, total);
            h2c_det_len[fd] = (uint8_t)total;
            continue;
        }
        h2c_det_len[fd] = 0;
        honk_h2_conn_t *h2 = honk_h2_new(NULL, fd, h2c_raw_read, h2c_raw_write);
        if (!h2) {
            errno = ENOMEM;
            return -1;
        }
        tls_h2_by_fd[fd] = h2;
        tls_proto_by_fd[fd] = 2;
        if (honk_h2_feed(h2, (const uint8_t *)buf, total) < 0) {
            errno = ENOMEM;
            return -1;
        }
        return honk_h2_on_recv(h2, buf, len);
    }
    errno = EAGAIN;
    return -1;
}

static ssize_t h2c_on_send(int fd, const void *buf, size_t len) {
    if (!tls_proto_by_fd || fd < 0 || fd >= HTLS_MAX_FD) {
        errno = EBADF;
        return -1;
    }
    if (tls_proto_by_fd[fd] == 2 && tls_h2_by_fd[fd]) {
        return honk_h2_on_send(tls_h2_by_fd[fd], buf, len);
    }
    return h2c_raw_write(NULL, fd, buf, len);
}

static void h2c_on_close(int fd) {
    if (fd < 0 || fd >= HTLS_MAX_FD) return;
    if (tls_h2_by_fd && tls_h2_by_fd[fd]) {
        honk_h2_free(tls_h2_by_fd[fd]);
        tls_h2_by_fd[fd] = NULL;
    }
    if (tls_proto_by_fd) tls_proto_by_fd[fd] = 0;
    if (h2c_det_len) h2c_det_len[fd] = 0;
}

static const honk_tls_hooks_t g_h2c_hooks = {
    h2c_on_accept,
    h2c_on_recv,
    h2c_on_send,
    h2c_on_close,
    htls_on_shutdown,
};

/* Initialize per-worker cleartext h2c prior-knowledge hooks (with HTTP/1.1 fallback).
 * Returns 0 on success, -1 on failure. */
int32_t honk_h2c_init(void) {
    if (!tls_proto_by_fd) tls_proto_by_fd = (uint8_t *)calloc(HTLS_MAX_FD, sizeof(uint8_t));
    if (!tls_h2_by_fd) tls_h2_by_fd = (honk_h2_conn_t **)calloc(HTLS_MAX_FD, sizeof(honk_h2_conn_t *));
    if (!h2c_det_buf) h2c_det_buf = (uint8_t (*)[H2C_PREFACE_LEN])calloc(HTLS_MAX_FD, H2C_PREFACE_LEN);
    if (!h2c_det_len) h2c_det_len = (uint8_t *)calloc(HTLS_MAX_FD, sizeof(uint8_t));
    if (!tls_proto_by_fd || !tls_h2_by_fd || !h2c_det_buf || !h2c_det_len) {
        htls_on_shutdown();
        return -1;
    }
    honk_register_tls_hooks(&g_h2c_hooks);
    return 0;
}
