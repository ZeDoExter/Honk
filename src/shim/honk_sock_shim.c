/* honk_sock_shim.c -- minimal non-blocking-with-timeout POSIX client socket + TLS shim.
 *
 * Pure POSIX libc for plain TCP/Unix (zero external -l libraries, zero heap
 * allocs) plus lazy runtime dlopen("libssl.so.3") (fallback 1.1) for client
 * TLS 1.2/1.3 (zero compile-time libssl-dev dependency). Shared by opt-in
 * client packages (redis/, postgres/, http/) so binaries that do not import a
 * client package link 0 bytes of this TU.
 *
 * Stack discipline: appends received bytes into caller-owned Goose builders
 * strictly through honk_rref_append() in honk_rref.h.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "honk_rref.h"

#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#pragma pack(push, 1)
typedef struct {
    uint8_t *data;
    int64_t len;
} sl_u8_sock;
#pragma pack(pop)

static int64_t hsock_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

static int hsock_wait(int fd, short events, int timeout_ms) {
    int64_t deadline = timeout_ms > 0 ? hsock_now_ms() + timeout_ms : 0;
    for (;;) {
        int rem = timeout_ms;
        if (timeout_ms > 0) {
            int64_t left = deadline - hsock_now_ms();
            if (left <= 0) return 0;
            rem = (int)left;
        }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, rem);
        if (rc < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (rc == 0) return 0;
        if (pfd.revents & POLLNVAL) return -1;
        return 1;
    }
}

static int hsock_finish_connect(int fd, int timeout_ms) {
    int wr = hsock_wait(fd, POLLOUT, timeout_ms);
    if (wr <= 0) return -1;
    int err = 0;
    socklen_t elen = sizeof(err);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 || err != 0) {
        return -1;
    }
    return 0;
}

/* Connect TCP (IPv4/IPv6/hostname) with connect timeout_ms. Returns fd >= 0 or -1. */
int32_t hsock_connect_tcp(sl_u8_sock host, int32_t port, int32_t timeout_ms) {
    if (!host.data || host.len <= 0 || host.len >= 256 || port < 1 || port > 65535) {
        return -1;
    }
    char hbuf[256];
    memcpy(hbuf, host.data, (size_t)host.len);
    hbuf[host.len] = '\0';
    char pbuf[16];
    snprintf(pbuf, sizeof(pbuf), "%d", (int)port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    if (getaddrinfo(hbuf, pbuf, &hints, &res) != 0 || !res) return -1;

    int fd = -1;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        int cfd = socket(ai->ai_family, ai->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, ai->ai_protocol);
        if (cfd < 0) continue;
        int one = 1;
        setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        int rc = connect(cfd, ai->ai_addr, ai->ai_addrlen);
        if (rc == 0 || (rc < 0 && errno == EINPROGRESS && hsock_finish_connect(cfd, timeout_ms) == 0)) {
            fd = cfd;
            break;
        }
        close(cfd);
    }
    freeaddrinfo(res);
    return (int32_t)fd;
}

/* Connect Unix domain stream socket with timeout_ms. Returns fd >= 0 or -1. */
int32_t hsock_connect_unix(sl_u8_sock path, int32_t timeout_ms) {
    struct sockaddr_un sa;
    if (!path.data || path.len <= 0 || (size_t)path.len >= sizeof(sa.sun_path)) {
        return -1;
    }
    int cfd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (cfd < 0) return -1;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, path.data, (size_t)path.len);
    sa.sun_path[path.len] = '\0';

    int rc = connect(cfd, (struct sockaddr *)&sa, sizeof(sa));
    if (rc == 0 || (rc < 0 && errno == EINPROGRESS && hsock_finish_connect(cfd, timeout_ms) == 0)) {
        return (int32_t)cfd;
    }
    close(cfd);
    return -1;
}

/* Send all bytes in `data` within `timeout_ms`. Returns bytes sent or -1. */
int64_t hsock_send_all(int32_t fd, sl_u8_sock data, int32_t timeout_ms) {
    if (fd < 0 || (!data.data && data.len > 0) || data.len < 0) return -1;
    if (data.len == 0) return 0;
    int64_t deadline = timeout_ms > 0 ? hsock_now_ms() + timeout_ms : 0;
    int64_t sent = 0;
    while (sent < data.len) {
        ssize_t n = send(fd, data.data + sent, (size_t)(data.len - sent), MSG_NOSIGNAL);
        if (n > 0) {
            sent += (int64_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            int rem = timeout_ms;
            if (timeout_ms > 0) {
                int64_t left = deadline - hsock_now_ms();
                if (left <= 0) return -1;
                rem = (int)left;
            }
            if (hsock_wait(fd, POLLOUT, rem) <= 0) return -1;
            continue;
        }
        return -1;
    }
    return sent;
}

/* Receive up to `max_bytes` (capped to 16 KiB per call) into Goose builder `out`.
 * Returns >0 bytes appended, 0 on clean EOF, -2 on timeout, -1 on error. */
int64_t hsock_recv_some(int32_t fd, gs_rref out, int64_t max_bytes, int32_t timeout_ms) {
    if (fd < 0 || max_bytes <= 0) return -1;
    int wr = hsock_wait(fd, POLLIN, timeout_ms);
    if (wr == 0) return -2;
    if (wr < 0) return -1;

    uint8_t buf[16384];
    size_t want = (size_t)max_bytes;
    if (want > sizeof(buf)) want = sizeof(buf);
    for (;;) {
        ssize_t n = recv(fd, buf, want, 0);
        if (n > 0) {
            honk_rref_append(out, buf, (int64_t)n);
            return (int64_t)n;
        }
        if (n == 0) return 0;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return -2;
        return -1;
    }
}

int32_t hsock_close(int32_t fd) {
    if (fd < 0) return 0;
    return close(fd) == 0 ? 0 : -1;
}

/* Non-blocking idle socket liveness check (0 ms poll + MSG_PEEK).
 * Returns 1 if socket appears open, 0 if peer closed/reset or fd invalid. */
int32_t hsock_is_alive(int32_t fd) {
    if (fd < 0) return 0;
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN | POLLERR | POLLHUP;
    pfd.revents = 0;
    int rc = poll(&pfd, 1, 0);
    if (rc < 0) return errno == EINTR ? 1 : 0;
    if (rc == 0) return 1;
    if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) return 0;
    if (pfd.revents & POLLIN) {
        uint8_t b = 0;
        ssize_t n = recv(fd, &b, 1, MSG_PEEK | MSG_DONTWAIT);
        if (n == 0) return 0;
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return 0;
    }
    return 1;
}

/* --- Shared Client TLS 1.2/1.3 (runtime dlopen(libssl.so.3), zero -dev headers) --- */

/* Frozen OpenSSL 1.1 / 3.x public ABI constants (<openssl/ssl.h>, <openssl/x509_vfy.h>). */
#define HSOCK_SSL_VERIFY_NONE               0
#define HSOCK_SSL_VERIFY_PEER               1
#define HSOCK_SSL_ERROR_WANT_READ           2
#define HSOCK_SSL_ERROR_WANT_WRITE          3
#define HSOCK_SSL_ERROR_SYSCALL             5
#define HSOCK_SSL_ERROR_ZERO_RETURN         6
#define HSOCK_SSL_CTRL_MODE                 33
#define HSOCK_SSL_CTRL_SET_TLSEXT_HOSTNAME  55
#define HSOCK_TLSEXT_NAMETYPE_HOST_NAME     0
#define HSOCK_SSL_CTRL_SET_MIN_PROTO_VER    123
#define HSOCK_SSL_MODE_ENABLE_PARTIAL_WRITE 0x00000001L
#define HSOCK_SSL_MODE_ACCEPT_MOVING_BUF    0x00000002L
#define HSOCK_TLS1_2_VERSION                0x0303
#define HSOCK_X509_V_OK                     0L

typedef const void *(*hcs_method_t)(void);
typedef void *(*hcs_ctx_new_t)(const void *);
typedef void (*hcs_ctx_free_t)(void *);
typedef long (*hcs_ctrl_t)(void *, int, long, void *);
typedef int (*hcs_ctx_def_paths_t)(void *);
typedef int (*hcs_ctx_load_vfy_t)(void *, const char *, const char *);
typedef void (*hcs_ctx_set_vfy_t)(void *, int, void *);
typedef void *(*hcs_ssl_new_t)(void *);
typedef void (*hcs_ssl_free_t)(void *);
typedef int (*hcs_ssl_set_fd_t)(void *, int);
typedef void (*hcs_ssl_set_conn_t)(void *);
typedef void *(*hcs_ssl_get0_param_t)(void *);
typedef int (*hcs_ssl_connect_t)(void *);
typedef int (*hcs_ssl_read_t)(void *, void *, int);
typedef int (*hcs_ssl_write_t)(void *, const void *, int);
typedef int (*hcs_ssl_shutdown_t)(void *);
typedef int (*hcs_ssl_get_err_t)(const void *, int);
typedef long (*hcs_ssl_get_vfy_t)(const void *);
typedef int (*hcs_vfy_host_t)(void *, const char *, size_t);
typedef int (*hcs_vfy_ip_t)(void *, const char *);

static struct {
    void *dl;
    hcs_method_t TLS_client_method;
    hcs_ctx_new_t SSL_CTX_new;
    hcs_ctx_free_t SSL_CTX_free;
    hcs_ctrl_t SSL_CTX_ctrl;
    hcs_ctx_def_paths_t SSL_CTX_set_default_verify_paths;
    hcs_ctx_load_vfy_t SSL_CTX_load_verify_locations;
    hcs_ctx_set_vfy_t SSL_CTX_set_verify;
    hcs_ssl_new_t SSL_new;
    hcs_ssl_free_t SSL_free;
    hcs_ssl_set_fd_t SSL_set_fd;
    hcs_ssl_set_conn_t SSL_set_connect_state;
    hcs_ctrl_t SSL_ctrl;
    hcs_ssl_get0_param_t SSL_get0_param;
    hcs_ssl_connect_t SSL_connect;
    hcs_ssl_read_t SSL_read;
    hcs_ssl_write_t SSL_write;
    hcs_ssl_shutdown_t SSL_shutdown;
    hcs_ssl_get_err_t SSL_get_error;
    hcs_ssl_get_vfy_t SSL_get_verify_result;
    hcs_vfy_host_t X509_VERIFY_PARAM_set1_host;
    hcs_vfy_ip_t X509_VERIFY_PARAM_set1_ip_asc;
} g_cs;

static __thread int32_t tls_last_err = 0;

typedef struct {
    void *ctx;
    void *ssl;
    int fd;
} hsock_tls_t;

static int hsock_load_libssl(void) {
    if (g_cs.dl) return 0;
    const char *names[] = { "libssl.so.3", "libssl.so.1.1", "libssl.so", NULL };
    void *h = NULL;
    for (int i = 0; names[i]; i++) {
        h = dlopen(names[i], RTLD_LAZY | RTLD_LOCAL);
        if (h) break;
    }
    if (!h) return -1;
#define LOAD_CS(field, sym)                                    \
    do {                                                       \
        *(void **)(&g_cs.field) = dlsym(h, sym);               \
        if (!g_cs.field) {                                     \
            dlclose(h);                                        \
            memset(&g_cs, 0, sizeof(g_cs));                    \
            return -1;                                         \
        }                                                      \
    } while (0)

    LOAD_CS(TLS_client_method, "TLS_client_method");
    LOAD_CS(SSL_CTX_new, "SSL_CTX_new");
    LOAD_CS(SSL_CTX_free, "SSL_CTX_free");
    LOAD_CS(SSL_CTX_ctrl, "SSL_CTX_ctrl");
    LOAD_CS(SSL_CTX_set_default_verify_paths, "SSL_CTX_set_default_verify_paths");
    LOAD_CS(SSL_CTX_load_verify_locations, "SSL_CTX_load_verify_locations");
    LOAD_CS(SSL_CTX_set_verify, "SSL_CTX_set_verify");
    LOAD_CS(SSL_new, "SSL_new");
    LOAD_CS(SSL_free, "SSL_free");
    LOAD_CS(SSL_set_fd, "SSL_set_fd");
    LOAD_CS(SSL_set_connect_state, "SSL_set_connect_state");
    LOAD_CS(SSL_ctrl, "SSL_ctrl");
    LOAD_CS(SSL_get0_param, "SSL_get0_param");
    LOAD_CS(SSL_connect, "SSL_connect");
    LOAD_CS(SSL_read, "SSL_read");
    LOAD_CS(SSL_write, "SSL_write");
    LOAD_CS(SSL_shutdown, "SSL_shutdown");
    LOAD_CS(SSL_get_error, "SSL_get_error");
    LOAD_CS(SSL_get_verify_result, "SSL_get_verify_result");
    LOAD_CS(X509_VERIFY_PARAM_set1_host, "X509_VERIFY_PARAM_set1_host");
    LOAD_CS(X509_VERIFY_PARAM_set1_ip_asc, "X509_VERIFY_PARAM_set1_ip_asc");
#undef LOAD_CS
    g_cs.dl = h;
    return 0;
}

/* Last client TLS upgrade error code: 0=ok, 1=libssl missing, 2=CA load failed,
 * 3=handshake/timeout failed, 4=certificate/hostname verification failed. */
int32_t hsock_tls_err(void) {
    return tls_last_err;
}

/* Upgrade an already-connected non-blocking TCP `fd` to TLS 1.2/1.3.
 * verify_mode: 1 = strict CA + hostname/IP verification (fail-closed),
 *              0 = encrypt without CA verify (e.g. libpq sslmode=require).
 * Returns non-zero opaque handle on success, or 0 on failure (see hsock_tls_err). */
int64_t hsock_tls_upgrade(int32_t fd, sl_u8_sock host, sl_u8_sock ca_file,
                          int32_t verify_mode, int32_t timeout_ms) {
    tls_last_err = 0;
    if (fd < 0 || host.len < 0 || host.len >= 256 || ca_file.len < 0 || ca_file.len >= 4096) {
        tls_last_err = 3;
        return 0;
    }
    if (verify_mode != 0 && (!host.data || host.len == 0)) {
        tls_last_err = 4;
        return 0;
    }
    if (hsock_load_libssl() != 0) {
        tls_last_err = 1;
        return 0;
    }

    char hbuf[256];
    if (host.len > 0) {
        if (!host.data || memchr(host.data, 0, (size_t)host.len) != NULL) {
            tls_last_err = 4;
            return 0;
        }
        memcpy(hbuf, host.data, (size_t)host.len);
    }
    hbuf[host.len] = '\0';

    const void *meth = g_cs.TLS_client_method();
    if (!meth) { tls_last_err = 1; return 0; }
    void *ctx = g_cs.SSL_CTX_new(meth);
    if (!ctx) { tls_last_err = 1; return 0; }

    g_cs.SSL_CTX_ctrl(ctx, HSOCK_SSL_CTRL_SET_MIN_PROTO_VER, HSOCK_TLS1_2_VERSION, NULL);
    g_cs.SSL_CTX_ctrl(ctx, HSOCK_SSL_CTRL_MODE,
                      HSOCK_SSL_MODE_ENABLE_PARTIAL_WRITE | HSOCK_SSL_MODE_ACCEPT_MOVING_BUF, NULL);

    if (verify_mode != 0) {
        g_cs.SSL_CTX_set_verify(ctx, HSOCK_SSL_VERIFY_PEER, NULL);
        if (ca_file.len > 0) {
            if (!ca_file.data || memchr(ca_file.data, 0, (size_t)ca_file.len) != NULL) {
                tls_last_err = 2;
                g_cs.SSL_CTX_free(ctx);
                return 0;
            }
            char cabuf[4096];
            memcpy(cabuf, ca_file.data, (size_t)ca_file.len);
            cabuf[ca_file.len] = '\0';
            if (g_cs.SSL_CTX_load_verify_locations(ctx, cabuf, NULL) != 1) {
                tls_last_err = 2;
                g_cs.SSL_CTX_free(ctx);
                return 0;
            }
        } else if (g_cs.SSL_CTX_set_default_verify_paths(ctx) != 1) {
            tls_last_err = 2;
            g_cs.SSL_CTX_free(ctx);
            return 0;
        }
    } else {
        g_cs.SSL_CTX_set_verify(ctx, HSOCK_SSL_VERIFY_NONE, NULL);
    }

    void *ssl = g_cs.SSL_new(ctx);
    if (!ssl) {
        tls_last_err = 3;
        g_cs.SSL_CTX_free(ctx);
        return 0;
    }
    if (g_cs.SSL_set_fd(ssl, fd) != 1) {
        tls_last_err = 3;
        goto fail;
    }
    g_cs.SSL_set_connect_state(ssl);

    struct in_addr a4;
    struct in6_addr a6;
    int is_ip = (host.len > 0) &&
                (inet_pton(AF_INET, hbuf, &a4) == 1 || inet_pton(AF_INET6, hbuf, &a6) == 1);
    /* RFC 6066 §3: SNI HostName is for DNS names only, never IP literals. */
    if (!is_ip && host.len > 0) {
        g_cs.SSL_ctrl(ssl, HSOCK_SSL_CTRL_SET_TLSEXT_HOSTNAME,
                      HSOCK_TLSEXT_NAMETYPE_HOST_NAME, hbuf);
    }
    if (verify_mode != 0) {
        void *param = g_cs.SSL_get0_param(ssl);
        if (!param) { tls_last_err = 4; goto fail; }
        int ok = is_ip
            ? g_cs.X509_VERIFY_PARAM_set1_ip_asc(param, hbuf)
            : g_cs.X509_VERIFY_PARAM_set1_host(param, hbuf, (size_t)host.len);
        if (ok != 1) { tls_last_err = 4; goto fail; }
    }

    int64_t deadline = timeout_ms > 0 ? hsock_now_ms() + timeout_ms : 0;
    for (;;) {
        int rc = g_cs.SSL_connect(ssl);
        if (rc == 1) break;
        int err = g_cs.SSL_get_error(ssl, rc);
        if (err == HSOCK_SSL_ERROR_WANT_READ || err == HSOCK_SSL_ERROR_WANT_WRITE) {
            int rem = timeout_ms;
            if (timeout_ms > 0) {
                int64_t left = deadline - hsock_now_ms();
                if (left <= 0) { tls_last_err = 3; goto fail; }
                rem = (int)left;
            }
            short ev = (err == HSOCK_SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT;
            if (hsock_wait(fd, ev, rem) <= 0) { tls_last_err = 3; goto fail; }
            continue;
        }
        tls_last_err = (verify_mode != 0 && g_cs.SSL_get_verify_result(ssl) != HSOCK_X509_V_OK) ? 4 : 3;
        goto fail;
    }

    if (verify_mode != 0 && g_cs.SSL_get_verify_result(ssl) != HSOCK_X509_V_OK) {
        tls_last_err = 4;
        goto fail;
    }

    hsock_tls_t *h = (hsock_tls_t *)malloc(sizeof(hsock_tls_t));
    if (!h) { tls_last_err = 3; goto fail; }
    h->ctx = ctx;
    h->ssl = ssl;
    h->fd = fd;
    return (int64_t)(uintptr_t)h;

fail:
    g_cs.SSL_free(ssl);
    g_cs.SSL_CTX_free(ctx);
    return 0;
}

int64_t hsock_tls_send_all(int64_t handle, sl_u8_sock data, int32_t timeout_ms) {
    if (handle == 0 || (!data.data && data.len > 0) || data.len < 0) return -1;
    if (data.len == 0) return 0;
    hsock_tls_t *h = (hsock_tls_t *)(uintptr_t)handle;
    int64_t deadline = timeout_ms > 0 ? hsock_now_ms() + timeout_ms : 0;
    int64_t sent = 0;
    while (sent < data.len) {
        int64_t left_bytes = data.len - sent;
        int chunk = left_bytes > 65536 ? 65536 : (int)left_bytes;
        int rc = g_cs.SSL_write(h->ssl, data.data + sent, chunk);
        if (rc > 0) {
            sent += (int64_t)rc;
            continue;
        }
        int err = g_cs.SSL_get_error(h->ssl, rc);
        if (err == HSOCK_SSL_ERROR_WANT_WRITE || err == HSOCK_SSL_ERROR_WANT_READ) {
            int rem = timeout_ms;
            if (timeout_ms > 0) {
                int64_t left = deadline - hsock_now_ms();
                if (left <= 0) return -1;
                rem = (int)left;
            }
            short ev = (err == HSOCK_SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT;
            if (hsock_wait(h->fd, ev, rem) <= 0) return -1;
            continue;
        }
        return -1;
    }
    return sent;
}

int64_t hsock_tls_recv_some(int64_t handle, gs_rref out, int64_t max_bytes, int32_t timeout_ms) {
    if (handle == 0 || max_bytes <= 0) return -1;
    hsock_tls_t *h = (hsock_tls_t *)(uintptr_t)handle;
    int64_t deadline = timeout_ms > 0 ? hsock_now_ms() + timeout_ms : 0;
    uint8_t buf[16384];
    int want = max_bytes > (int64_t)sizeof(buf) ? (int)sizeof(buf) : (int)max_bytes;
    for (;;) {
        errno = 0;
        int rc = g_cs.SSL_read(h->ssl, buf, want);
        if (rc > 0) {
            honk_rref_append(out, buf, (int64_t)rc);
            return (int64_t)rc;
        }
        int err = g_cs.SSL_get_error(h->ssl, rc);
        if (err == HSOCK_SSL_ERROR_WANT_READ || err == HSOCK_SSL_ERROR_WANT_WRITE) {
            int rem = timeout_ms;
            if (timeout_ms > 0) {
                int64_t left = deadline - hsock_now_ms();
                if (left <= 0) return -2;
                rem = (int)left;
            }
            short ev = (err == HSOCK_SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT;
            int wr = hsock_wait(h->fd, ev, rem);
            if (wr == 0) return -2;
            if (wr < 0) return -1;
            continue;
        }
        if (err == HSOCK_SSL_ERROR_ZERO_RETURN) return 0;
        if (err == HSOCK_SSL_ERROR_SYSCALL && rc == 0 && errno == 0) return 0;
        return -1;
    }
}

int32_t hsock_tls_close(int64_t handle) {
    if (handle == 0) return 0;
    hsock_tls_t *h = (hsock_tls_t *)(uintptr_t)handle;
    g_cs.SSL_shutdown(h->ssl);
    g_cs.SSL_free(h->ssl);
    g_cs.SSL_CTX_free(h->ctx);
    free(h);
    return 0;
}
