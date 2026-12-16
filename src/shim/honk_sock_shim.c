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

int64_t hsock_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

/* Weak-linked server request cancel context (0/NULL in standalone client binaries
 * that do not link honk_shim.c). Optional per-thread override via hsock_set_cancel_ctx. */
extern int64_t honk_req_deadline_ms(void) __attribute__((weak));
extern int32_t honk_req_client_fd(void) __attribute__((weak));
extern int32_t honk_req_cancelled(void) __attribute__((weak));
extern int32_t honk_should_stop(void) __attribute__((weak));

static __thread int64_t t_hsock_deadline_ms = 0;
static __thread int32_t t_hsock_client_fd = -1;

void hsock_set_cancel_ctx(int64_t deadline_ms, int32_t client_fd) {
    t_hsock_deadline_ms = deadline_ms > 0 ? deadline_ms : 0;
    t_hsock_client_fd = client_fd >= 0 ? client_fd : -1;
}

static int64_t hsock_active_deadline_ms(void) {
    int64_t d = t_hsock_deadline_ms;
    if (honk_req_deadline_ms) {
        int64_t rd = honk_req_deadline_ms();
        if (rd > 0 && (d <= 0 || rd < d)) d = rd;
    }
    return d;
}

static int32_t hsock_active_client_fd(void) {
    if (t_hsock_client_fd >= 0) return t_hsock_client_fd;
    if (honk_req_client_fd) return honk_req_client_fd();
    return -1;
}

static int hsock_is_cancelled(void) {
    if (honk_should_stop && honk_should_stop()) return 1;
    if (honk_req_cancelled && honk_req_cancelled()) return 1;
    if (t_hsock_deadline_ms > 0 && hsock_now_ms() >= t_hsock_deadline_ms) return 1;
    if (t_hsock_client_fd >= 0) {
        struct pollfd pfd;
        pfd.fd = t_hsock_client_fd;
        pfd.events = POLLIN | POLLRDHUP | POLLHUP | POLLERR;
        pfd.revents = 0;
        int rc;
        do {
            rc = poll(&pfd, 1, 0);
        } while (rc < 0 && errno == EINTR);
        if (rc > 0) {
            if (pfd.revents & (POLLRDHUP | POLLHUP | POLLERR | POLLNVAL)) return 1;
            if (pfd.revents & POLLIN) {
                uint8_t b = 0;
                ssize_t n = recv(t_hsock_client_fd, &b, 1, MSG_PEEK | MSG_DONTWAIT);
                if (n == 0) return 1;
                if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return 1;
            }
        }
    }
    return 0;
}

static int64_t hsock_effective_deadline(int timeout_ms) {
    int64_t d = timeout_ms > 0 ? hsock_now_ms() + (int64_t)timeout_ms : 0;
    int64_t rd = hsock_active_deadline_ms();
    if (rd > 0 && (d <= 0 || rd < d)) d = rd;
    return d;
}

int32_t hsock_sleep_ms(int32_t ms) {
    if (hsock_is_cancelled()) return -1;
    if (ms <= 0) return 0;
    int64_t deadline = hsock_effective_deadline(ms);
    int32_t cfd = hsock_active_client_fd();
    for (;;) {
        if (hsock_is_cancelled()) return -1;
        int64_t left = deadline - hsock_now_ms();
        if (left <= 0) {
            int64_t rd = hsock_active_deadline_ms();
            return (hsock_is_cancelled() || (rd > 0 && rd == deadline)) ? -1 : 0;
        }
        int rem = left > 2000000000LL ? 2000000000 : (int)left;
        int rc;
        if (cfd >= 0) {
            struct pollfd pfd;
            pfd.fd = cfd;
            pfd.events = POLLRDHUP | POLLHUP | POLLERR;
            pfd.revents = 0;
            rc = poll(&pfd, 1, rem);
            if (rc > 0 && (pfd.revents & (POLLRDHUP | POLLHUP | POLLERR | POLLNVAL))) {
                return -1;
            }
        } else {
            rc = poll(NULL, 0, rem);
        }
        if (rc < 0) {
            if (errno == EINTR) {
                if (hsock_is_cancelled()) return -1;
                continue;
            }
            return -1;
        }
        if (rc == 0) {
            if (hsock_now_ms() < deadline) continue;
            int64_t rd = hsock_active_deadline_ms();
            if (hsock_is_cancelled() || (rd > 0 && rd == deadline)) return -1;
            return 0;
        }
    }
}

static int hsock_wait(int fd, short events, int timeout_ms) {
    if (hsock_is_cancelled()) return -3;
    int64_t deadline = hsock_effective_deadline(timeout_ms);
    int32_t cfd = hsock_active_client_fd();
    for (;;) {
        if (hsock_is_cancelled()) return -3;
        int rem = -1;
        if (deadline > 0) {
            int64_t left = deadline - hsock_now_ms();
            if (left <= 0) {
                int64_t rd = hsock_active_deadline_ms();
                return (hsock_is_cancelled() || (rd > 0 && rd == deadline)) ? -3 : 0;
            }
            rem = left > 2000000000LL ? 2000000000 : (int)left;
        }
        struct pollfd pfds[2];
        nfds_t nfds = 1;
        pfds[0].fd = fd;
        pfds[0].events = events;
        pfds[0].revents = 0;
        if (cfd >= 0 && cfd != fd) {
            pfds[1].fd = cfd;
            pfds[1].events = POLLRDHUP | POLLHUP | POLLERR;
            pfds[1].revents = 0;
            nfds = 2;
        }
        int rc = poll(pfds, nfds, rem);
        if (rc < 0) {
            if (errno == EINTR) {
                if (hsock_is_cancelled()) return -3;
                continue;
            }
            return -1;
        }
        if (rc == 0) {
            if (deadline > 0 && hsock_now_ms() < deadline) continue;
            int64_t rd = hsock_active_deadline_ms();
            if (hsock_is_cancelled() || (rd > 0 && rd == deadline)) return -3;
            return 0;
        }
        if (nfds == 2 && (pfds[1].revents & (POLLRDHUP | POLLHUP | POLLERR | POLLNVAL))) {
            return -3;
        }
        if (pfds[0].revents & POLLNVAL) return -1;
        if (pfds[0].revents != 0) return 1;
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

/* Small per-thread DNS result cache. getaddrinfo() has no timeout parameter,
 * so at least hot upstream hosts are resolved once per TTL instead of once
 * per request. */
#define HSOCK_DNS_ENTRIES 8
#define HSOCK_DNS_ADDRS    8
#define HSOCK_DNS_TTL_MS   60000

typedef struct {
    int used;
    char host[256];
    int64_t expires_ms;
    int32_t n;
    struct sockaddr_storage addr[HSOCK_DNS_ADDRS];
    socklen_t addrlen[HSOCK_DNS_ADDRS];
} hsock_dns_entry;

static __thread hsock_dns_entry t_dns[HSOCK_DNS_ENTRIES];

static hsock_dns_entry *hsock_dns_lookup(const char *hbuf) {
    int64_t now = hsock_now_ms();
    for (int i = 0; i < HSOCK_DNS_ENTRIES; i++) {
        hsock_dns_entry *e = &t_dns[i];
        if (e->used && e->expires_ms > now && strcmp(e->host, hbuf) == 0) return e;
    }
    return NULL;
}

static void hsock_dns_store(const char *hbuf, struct addrinfo *res) {
    size_t hl = strlen(hbuf);
    if (hl == 0 || hl >= sizeof(t_dns[0].host)) return;
    int64_t now = hsock_now_ms();
    hsock_dns_entry *slot = NULL;
    for (int i = 0; i < HSOCK_DNS_ENTRIES; i++) {
        hsock_dns_entry *e = &t_dns[i];
        if (!e->used || e->expires_ms <= now) { slot = e; break; }
    }
    if (!slot) {
        /* Evict the entry closest to expiry. */
        slot = &t_dns[0];
        for (int i = 1; i < HSOCK_DNS_ENTRIES; i++) {
            if (t_dns[i].expires_ms < slot->expires_ms) slot = &t_dns[i];
        }
    }
    memcpy(slot->host, hbuf, hl + 1);
    slot->expires_ms = now + HSOCK_DNS_TTL_MS;
    slot->n = 0;
    for (struct addrinfo *ai = res; ai && slot->n < HSOCK_DNS_ADDRS; ai = ai->ai_next) {
        if ((ai->ai_family != AF_INET && ai->ai_family != AF_INET6) ||
            ai->ai_addrlen > sizeof(struct sockaddr_storage)) {
            continue;
        }
        memcpy(&slot->addr[slot->n], ai->ai_addr, ai->ai_addrlen);
        /* Port is filled in per connect, so one entry serves every port. */
        if (ai->ai_family == AF_INET) {
            ((struct sockaddr_in *)&slot->addr[slot->n])->sin_port = 0;
        } else {
            ((struct sockaddr_in6 *)&slot->addr[slot->n])->sin6_port = 0;
        }
        slot->addrlen[slot->n] = (socklen_t)ai->ai_addrlen;
        slot->n++;
    }
    slot->used = slot->n > 0;
}

static int32_t hsock_try_connect(int family, const struct sockaddr *sa, socklen_t salen,
                                int32_t port, int timeout_ms) {
    if (hsock_is_cancelled()) return -1;
    int cfd = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (cfd < 0) return -1;
    int one = 1;
    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    /* Cached addresses carry no port (same address serves every port). */
    struct sockaddr_storage ss;
    if (salen > sizeof(ss)) { close(cfd); return -1; }
    memcpy(&ss, sa, salen);
    if (family == AF_INET) {
        ((struct sockaddr_in *)&ss)->sin_port = htons((uint16_t)port);
    } else if (family == AF_INET6) {
        ((struct sockaddr_in6 *)&ss)->sin6_port = htons((uint16_t)port);
    }
    int rc = connect(cfd, (struct sockaddr *)&ss, salen);
    if (rc == 0 || (rc < 0 && errno == EINPROGRESS && hsock_finish_connect(cfd, timeout_ms) == 0)) {
        return (int32_t)cfd;
    }
    close(cfd);
    return -1;
}

/* Connect TCP (IPv4/IPv6/hostname) with connect timeout_ms. Returns fd >= 0 or -1. */
int32_t hsock_connect_tcp(sl_u8_sock host, int32_t port, int32_t timeout_ms) {
    if (hsock_is_cancelled()) return -1;
    if (!host.data || host.len <= 0 || host.len >= 256 || port < 1 || port > 65535) {
        return -1;
    }
    char hbuf[256];
    memcpy(hbuf, host.data, (size_t)host.len);
    hbuf[host.len] = '\0';

    hsock_dns_entry *e = hsock_dns_lookup(hbuf);
    if (e) {
        for (int32_t i = 0; i < e->n; i++) {
            int32_t fd = hsock_try_connect(e->addr[i].ss_family, (struct sockaddr *)&e->addr[i],
                                           e->addrlen[i], port, timeout_ms);
            if (fd >= 0) return fd;
        }
        return -1;
    }

    char pbuf[16];
    snprintf(pbuf, sizeof(pbuf), "%d", (int)port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    if (getaddrinfo(hbuf, pbuf, &hints, &res) != 0 || !res) return -1;

    int32_t fd = -1;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        fd = hsock_try_connect(ai->ai_family, ai->ai_addr, (socklen_t)ai->ai_addrlen, port, timeout_ms);
        if (fd >= 0) break;
    }
    hsock_dns_store(hbuf, res);
    freeaddrinfo(res);
    return fd;
}

/* Connect Unix domain stream socket with timeout_ms. Returns fd >= 0 or -1. */
int32_t hsock_connect_unix(sl_u8_sock path, int32_t timeout_ms) {
    if (hsock_is_cancelled()) return -1;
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
    if (hsock_is_cancelled()) return -1;
    if (data.len == 0) return 0;
    int64_t deadline = hsock_effective_deadline(timeout_ms);
    int64_t sent = 0;
    while (sent < data.len) {
        if (hsock_is_cancelled()) return -1;
        ssize_t n = send(fd, data.data + sent, (size_t)(data.len - sent), MSG_NOSIGNAL);
        if (n > 0) {
            sent += (int64_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            if (hsock_is_cancelled()) return -1;
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            int rem = -1;
            if (deadline > 0) {
                int64_t left = deadline - hsock_now_ms();
                if (left <= 0) return -1;
                rem = left > 2000000000LL ? 2000000000 : (int)left;
            }
            if (hsock_wait(fd, POLLOUT, rem) <= 0) return -1;
            continue;
        }
        return -1;
    }
    return sent;
}

/* Receive up to `max_bytes` (capped to 16 KiB per call) into Goose builder `out`.
 * Returns >0 bytes appended, 0 on clean EOF, -2 on timeout, -1 on error/cancel. */
int64_t hsock_recv_some(int32_t fd, gs_rref out, int64_t max_bytes, int32_t timeout_ms) {
    if (fd < 0 || max_bytes <= 0) return -1;
    if (hsock_is_cancelled()) return -1;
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
        if (errno == EINTR) {
            if (hsock_is_cancelled()) return -1;
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) return hsock_is_cancelled() ? -1 : -2;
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
#define HSOCK_SSL_FILETYPE_PEM              1

typedef const void *(*hcs_method_t)(void);
typedef void *(*hcs_ctx_new_t)(const void *);
typedef void (*hcs_ctx_free_t)(void *);
typedef long (*hcs_ctrl_t)(void *, int, long, void *);
typedef int (*hcs_ctx_def_paths_t)(void *);
typedef int (*hcs_ctx_load_vfy_t)(void *, const char *, const char *);
typedef void (*hcs_ctx_set_vfy_t)(void *, int, void *);
typedef int (*hcs_ctx_cert_t)(void *, const char *);
typedef int (*hcs_ctx_key_t)(void *, const char *, int);
typedef int (*hcs_ctx_check_t)(const void *);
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
typedef int (*hcs_ssl_pending_t)(const void *);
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
    hcs_ctx_cert_t SSL_CTX_use_certificate_chain_file;
    hcs_ctx_key_t SSL_CTX_use_PrivateKey_file;
    hcs_ctx_check_t SSL_CTX_check_private_key;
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
    hcs_ssl_pending_t SSL_pending;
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
    LOAD_CS(SSL_CTX_use_certificate_chain_file, "SSL_CTX_use_certificate_chain_file");
    LOAD_CS(SSL_CTX_use_PrivateKey_file, "SSL_CTX_use_PrivateKey_file");
    LOAD_CS(SSL_CTX_check_private_key, "SSL_CTX_check_private_key");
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
    LOAD_CS(SSL_pending, "SSL_pending");
    LOAD_CS(X509_VERIFY_PARAM_set1_host, "X509_VERIFY_PARAM_set1_host");
    LOAD_CS(X509_VERIFY_PARAM_set1_ip_asc, "X509_VERIFY_PARAM_set1_ip_asc");
#undef LOAD_CS
    g_cs.dl = h;
    return 0;
}

/* Last client TLS upgrade error code: 0=ok, 1=libssl missing, 2=CA load failed,
 * 3=handshake/timeout failed, 4=certificate/hostname verification failed,
 * 5=client cert/key load failed. */
int32_t hsock_tls_err(void) {
    return tls_last_err;
}

static int hsock_tls_prepare(int32_t fd, sl_u8_sock host, sl_u8_sock ca_file,
                             sl_u8_sock client_cert, sl_u8_sock client_key,
                             int32_t verify_mode, void **out_ctx, void **out_ssl) {
    tls_last_err = 0;
    *out_ctx = NULL;
    *out_ssl = NULL;
    if (fd < 0 || host.len < 0 || host.len >= 256 || ca_file.len < 0 || ca_file.len >= 4096 ||
        client_cert.len < 0 || client_cert.len >= 4096 || client_key.len < 0 || client_key.len >= 4096) {
        tls_last_err = 3;
        return -1;
    }
    if ((client_cert.len > 0) != (client_key.len > 0)) {
        tls_last_err = 5;
        return -1;
    }
    if (verify_mode != 0 && (!host.data || host.len == 0)) {
        tls_last_err = 4;
        return -1;
    }
    if (hsock_load_libssl() != 0) {
        tls_last_err = 1;
        return -1;
    }

    char hbuf[256];
    if (host.len > 0) {
        if (!host.data || memchr(host.data, 0, (size_t)host.len) != NULL) {
            tls_last_err = 4;
            return -1;
        }
        memcpy(hbuf, host.data, (size_t)host.len);
    }
    hbuf[host.len] = '\0';

    const void *meth = g_cs.TLS_client_method();
    if (!meth) { tls_last_err = 1; return -1; }
    void *ctx = g_cs.SSL_CTX_new(meth);
    if (!ctx) { tls_last_err = 1; return -1; }

    g_cs.SSL_CTX_ctrl(ctx, HSOCK_SSL_CTRL_SET_MIN_PROTO_VER, HSOCK_TLS1_2_VERSION, NULL);
    g_cs.SSL_CTX_ctrl(ctx, HSOCK_SSL_CTRL_MODE,
                      HSOCK_SSL_MODE_ENABLE_PARTIAL_WRITE | HSOCK_SSL_MODE_ACCEPT_MOVING_BUF, NULL);

    if (verify_mode != 0) {
        g_cs.SSL_CTX_set_verify(ctx, HSOCK_SSL_VERIFY_PEER, NULL);
        if (ca_file.len > 0) {
            if (!ca_file.data || memchr(ca_file.data, 0, (size_t)ca_file.len) != NULL) {
                tls_last_err = 2;
                g_cs.SSL_CTX_free(ctx);
                return -1;
            }
            char cabuf[4096];
            memcpy(cabuf, ca_file.data, (size_t)ca_file.len);
            cabuf[ca_file.len] = '\0';
            if (g_cs.SSL_CTX_load_verify_locations(ctx, cabuf, NULL) != 1) {
                tls_last_err = 2;
                g_cs.SSL_CTX_free(ctx);
                return -1;
            }
        } else if (g_cs.SSL_CTX_set_default_verify_paths(ctx) != 1) {
            tls_last_err = 2;
            g_cs.SSL_CTX_free(ctx);
            return -1;
        }
    } else {
        g_cs.SSL_CTX_set_verify(ctx, HSOCK_SSL_VERIFY_NONE, NULL);
    }

    if (client_cert.len > 0) {
        if (!client_cert.data || !client_key.data ||
            memchr(client_cert.data, 0, (size_t)client_cert.len) != NULL ||
            memchr(client_key.data, 0, (size_t)client_key.len) != NULL) {
            tls_last_err = 5;
            g_cs.SSL_CTX_free(ctx);
            return -1;
        }
        char cbuf[4096], kbuf[4096];
        memcpy(cbuf, client_cert.data, (size_t)client_cert.len);
        cbuf[client_cert.len] = '\0';
        memcpy(kbuf, client_key.data, (size_t)client_key.len);
        kbuf[client_key.len] = '\0';
        if (g_cs.SSL_CTX_use_certificate_chain_file(ctx, cbuf) != 1 ||
            g_cs.SSL_CTX_use_PrivateKey_file(ctx, kbuf, HSOCK_SSL_FILETYPE_PEM) != 1 ||
            g_cs.SSL_CTX_check_private_key(ctx) != 1) {
            tls_last_err = 5;
            g_cs.SSL_CTX_free(ctx);
            return -1;
        }
    }

    void *ssl = g_cs.SSL_new(ctx);
    if (!ssl) {
        tls_last_err = 3;
        g_cs.SSL_CTX_free(ctx);
        return -1;
    }
    if (g_cs.SSL_set_fd(ssl, fd) != 1) {
        tls_last_err = 3;
        g_cs.SSL_free(ssl);
        g_cs.SSL_CTX_free(ctx);
        return -1;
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
        if (!param) {
            tls_last_err = 4;
            g_cs.SSL_free(ssl);
            g_cs.SSL_CTX_free(ctx);
            return -1;
        }
        int ok = is_ip
            ? g_cs.X509_VERIFY_PARAM_set1_ip_asc(param, hbuf)
            : g_cs.X509_VERIFY_PARAM_set1_host(param, hbuf, (size_t)host.len);
        if (ok != 1) {
            tls_last_err = 4;
            g_cs.SSL_free(ssl);
            g_cs.SSL_CTX_free(ctx);
            return -1;
        }
    }

    *out_ctx = ctx;
    *out_ssl = ssl;
    return 0;
}

static int64_t hsock_tls_upgrade_core(int32_t fd, sl_u8_sock host, sl_u8_sock ca_file,
                                      sl_u8_sock client_cert, sl_u8_sock client_key,
                                      int32_t verify_mode, int32_t timeout_ms) {
    if (hsock_is_cancelled()) { tls_last_err = 3; return 0; }
    void *ctx = NULL;
    void *ssl = NULL;
    if (hsock_tls_prepare(fd, host, ca_file, client_cert, client_key, verify_mode, &ctx, &ssl) != 0) {
        return 0;
    }

    int64_t deadline = hsock_effective_deadline(timeout_ms);
    for (;;) {
        if (hsock_is_cancelled()) { tls_last_err = 3; goto fail; }
        int rc = g_cs.SSL_connect(ssl);
        if (rc == 1) break;
        int err = g_cs.SSL_get_error(ssl, rc);
        if (err == HSOCK_SSL_ERROR_WANT_READ || err == HSOCK_SSL_ERROR_WANT_WRITE) {
            int rem = -1;
            if (deadline > 0) {
                int64_t left = deadline - hsock_now_ms();
                if (left <= 0) { tls_last_err = 3; goto fail; }
                rem = left > 2000000000LL ? 2000000000 : (int)left;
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

/* Upgrade an already-connected non-blocking TCP `fd` to TLS 1.2/1.3.
 * verify_mode: 1 = strict CA + hostname/IP verification (fail-closed),
 *              0 = encrypt without CA verify (e.g. libpq sslmode=require).
 * Returns non-zero opaque handle on success, or 0 on failure (see hsock_tls_err). */
int64_t hsock_tls_upgrade(int32_t fd, sl_u8_sock host, sl_u8_sock ca_file,
                          int32_t verify_mode, int32_t timeout_ms) {
    sl_u8_sock empty = { NULL, 0 };
    return hsock_tls_upgrade_core(fd, host, ca_file, empty, empty, verify_mode, timeout_ms);
}

/* Upgrade an already-connected non-blocking TCP `fd` to TLS 1.2/1.3 with optional
 * PEM client certificate chain and private key (mTLS). */
int64_t hsock_tls_upgrade_mtls(int32_t fd, sl_u8_sock host, sl_u8_sock ca_file,
                               sl_u8_sock client_cert, sl_u8_sock client_key,
                               int32_t verify_mode, int32_t timeout_ms) {
    return hsock_tls_upgrade_core(fd, host, ca_file, client_cert, client_key, verify_mode, timeout_ms);
}

int32_t hsock_tls_is_alive(int64_t handle) {
    if (handle == 0 || !g_cs.dl) return 0;
    hsock_tls_t *h = (hsock_tls_t *)(uintptr_t)handle;
    if (!h->ssl || h->fd < 0) return 0;
    if (g_cs.SSL_pending && g_cs.SSL_pending(h->ssl) > 0) {
        struct pollfd pfd;
        pfd.fd = h->fd;
        pfd.events = POLLERR | POLLHUP;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, 0);
        if (rc > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) return 0;
        return 1;
    }
    return hsock_is_alive(h->fd);
}

int64_t hsock_tls_send_all(int64_t handle, sl_u8_sock data, int32_t timeout_ms) {
    if (handle == 0 || (!data.data && data.len > 0) || data.len < 0) return -1;
    if (hsock_is_cancelled()) return -1;
    if (data.len == 0) return 0;
    hsock_tls_t *h = (hsock_tls_t *)(uintptr_t)handle;
    int64_t deadline = hsock_effective_deadline(timeout_ms);
    int64_t sent = 0;
    while (sent < data.len) {
        if (hsock_is_cancelled()) return -1;
        int64_t left_bytes = data.len - sent;
        int chunk = left_bytes > 65536 ? 65536 : (int)left_bytes;
        int rc = g_cs.SSL_write(h->ssl, data.data + sent, chunk);
        if (rc > 0) {
            sent += (int64_t)rc;
            continue;
        }
        int err = g_cs.SSL_get_error(h->ssl, rc);
        if (err == HSOCK_SSL_ERROR_WANT_WRITE || err == HSOCK_SSL_ERROR_WANT_READ) {
            int rem = -1;
            if (deadline > 0) {
                int64_t left = deadline - hsock_now_ms();
                if (left <= 0) return -1;
                rem = left > 2000000000LL ? 2000000000 : (int)left;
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
    if (hsock_is_cancelled()) return -1;
    hsock_tls_t *h = (hsock_tls_t *)(uintptr_t)handle;
    int64_t deadline = hsock_effective_deadline(timeout_ms);
    uint8_t buf[16384];
    int want = max_bytes > (int64_t)sizeof(buf) ? (int)sizeof(buf) : (int)max_bytes;
    for (;;) {
        if (hsock_is_cancelled()) return -1;
        errno = 0;
        int rc = g_cs.SSL_read(h->ssl, buf, want);
        if (rc > 0) {
            honk_rref_append(out, buf, (int64_t)rc);
            return (int64_t)rc;
        }
        int err = g_cs.SSL_get_error(h->ssl, rc);
        if (err == HSOCK_SSL_ERROR_WANT_READ || err == HSOCK_SSL_ERROR_WANT_WRITE) {
            int rem = -1;
            if (deadline > 0) {
                int64_t left = deadline - hsock_now_ms();
                if (left <= 0) return hsock_is_cancelled() ? -1 : -2;
                rem = left > 2000000000LL ? 2000000000 : (int)left;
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

/* --- Non-blocking poll()-multiplexed HTTP/1.1 + HTTPS Batch Engine --- */

#define HSOCK_BATCH_MAX         16
#define HSOCK_BATCH_META_STRIDE 176
#define HSOCK_HTTP_MAX_HDR      65536
#define HSOCK_HTTP_MAX_BODY     16777216

enum {
    HB_CONN = 0,
    HB_TLS_HS = 1,
    HB_WRITE = 2,
    HB_READ_HDR = 3,
    HB_READ_CL = 4,
    HB_READ_CHUNKED = 5,
    HB_READ_EOF = 6,
    HB_DONE = 7,
    HB_ERR = 8
};

enum {
    HB_CHK_SIZE = 0,
    HB_CHK_DATA = 1,
    HB_CHK_CRLF = 2,
    HB_CHK_TRAILER = 3
};

typedef struct {
    int state;
    short events;
    int fd;
    void *ctx;
    void *ssl;
    int tls_handshaked;
    int is_tls;
    int is_head;
    int32_t port;
    sl_u8_sock host;
    sl_u8_sock ca;
    sl_u8_sock cert;
    sl_u8_sock key;
    const uint8_t *wire;
    size_t wire_len;
    size_t wire_sent;
    uint8_t *rx;
    size_t rx_len;
    size_t rx_cap;
    uint8_t *hdr;
    size_t hdr_len;
    size_t hdr_cap;
    uint8_t *body;
    size_t body_len;
    size_t body_cap;
    size_t clen;
    int chk_state;
    size_t chk_rem;
    size_t tr_bytes;
    int64_t status;
    char err_msg[128];
    uint8_t err_len;
} hsock_batch_slot_t;

static uint16_t hb_read_u16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t hb_read_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void hb_write_i64(uint8_t *p, int64_t v) {
    memcpy(p, &v, sizeof(v));
}

static void hb_set_err(hsock_batch_slot_t *s, const char *msg) {
    size_t n = strlen(msg);
    if (n > 128) n = 128;
    memcpy(s->err_msg, msg, n);
    s->err_len = (uint8_t)n;
    s->status = 0;
    s->state = HB_ERR;
    s->events = 0;
}

static void hb_set_err_slice(hsock_batch_slot_t *s, const uint8_t *msg, size_t len) {
    size_t n = len > 128 ? 128 : len;
    if (n > 0 && msg) memcpy(s->err_msg, msg, n);
    s->err_len = (uint8_t)n;
    s->status = 0;
    s->state = HB_ERR;
    s->events = 0;
}

static int hb_buf_append(uint8_t **buf, size_t *len, size_t *cap,
                         const void *src, size_t n, size_t max_cap) {
    if (n == 0) return 0;
    if (*len > max_cap || n > max_cap - *len) return -1;
    size_t need = *len + n;
    if (need > *cap) {
        size_t ncap = *cap ? *cap : 4096;
        while (ncap < need) {
            if (ncap > max_cap / 2) { ncap = max_cap; break; }
            ncap *= 2;
        }
        if (ncap < need) ncap = need;
        uint8_t *nb = (uint8_t *)realloc(*buf, ncap);
        if (!nb) return -1;
        *buf = nb;
        *cap = ncap;
    }
    memcpy(*buf + *len, src, n);
    *len += n;
    return 0;
}

static void hb_consume_rx(hsock_batch_slot_t *s, size_t n) {
    if (n >= s->rx_len) {
        s->rx_len = 0;
        return;
    }
    memmove(s->rx, s->rx + n, s->rx_len - n);
    s->rx_len -= n;
}

static int hb_ascii_eq_ci(const uint8_t *a, size_t alen, const char *b) {
    size_t blen = strlen(b);
    if (alen != blen) return 0;
    for (size_t i = 0; i < alen; i++) {
        uint8_t ca = a[i];
        uint8_t cb = (uint8_t)b[i];
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return 0;
    }
    return 1;
}

static int hb_parse_dec(const uint8_t *p, size_t len, int64_t *out) {
    if (len == 0) return 0;
    int64_t v = 0;
    for (size_t i = 0; i < len; i++) {
        if (p[i] < '0' || p[i] > '9') return 0;
        if (v > (INT64_MAX - 9) / 10) return 0;
        v = v * 10 + (int64_t)(p[i] - '0');
    }
    *out = v;
    return 1;
}

static int hb_parse_hex(const uint8_t *p, size_t len, int64_t *out) {
    size_t hi = len;
    for (size_t i = 0; i < len; i++) {
        if (p[i] == ';' || p[i] == ' ' || p[i] == '\t') { hi = i; break; }
    }
    if (hi == 0 || hi > 12) return 0;
    int64_t v = 0;
    for (size_t i = 0; i < hi; i++) {
        uint8_t ch = p[i];
        int64_t d = -1;
        if (ch >= '0' && ch <= '9') d = ch - '0';
        else if (ch >= 'a' && ch <= 'f') d = ch - 'a' + 10;
        else if (ch >= 'A' && ch <= 'F') d = ch - 'A' + 10;
        else return 0;
        v = (v << 4) | d;
    }
    *out = v;
    return 1;
}

static int hb_has_chunked_token(const uint8_t *val, size_t len) {
    size_t i = 0;
    while (i < len) {
        while (i < len && (val[i] == ' ' || val[i] == '\t' || val[i] == ',')) i++;
        size_t s = i;
        while (i < len && val[i] != ',') i++;
        size_t e = i;
        while (e > s && (val[e - 1] == ' ' || val[e - 1] == '\t')) e--;
        if (hb_ascii_eq_ci(val + s, e - s, "chunked")) return 1;
    }
    return 0;
}

static ssize_t hb_find_crlf(const uint8_t *p, size_t len) {
    if (len < 2) return -1;
    for (size_t i = 0; i + 1 < len; i++) {
        if (p[i] == '\r' && p[i + 1] == '\n') return (ssize_t)i;
    }
    return -1;
}

static ssize_t hb_find_hdr_end(const uint8_t *p, size_t len) {
    if (len < 4) return -1;
    for (size_t i = 0; i + 3 < len; i++) {
        if (p[i] == '\r' && p[i + 1] == '\n' && p[i + 2] == '\r' && p[i + 3] == '\n') {
            return (ssize_t)i;
        }
    }
    return -1;
}

static void hb_process_body_rx(hsock_batch_slot_t *s) {
    if (s->state == HB_READ_CL) {
        size_t rem = s->clen - s->body_len;
        size_t take = s->rx_len < rem ? s->rx_len : rem;
        if (take > 0) {
            if (hb_buf_append(&s->body, &s->body_len, &s->body_cap,
                              s->rx, take, HSOCK_HTTP_MAX_BODY) != 0) {
                hb_set_err(s, "response body too large");
                return;
            }
            hb_consume_rx(s, take);
        }
        if (s->body_len >= s->clen) {
            s->state = HB_DONE;
            s->events = 0;
        }
    } else if (s->state == HB_READ_CHUNKED) {
        for (;;) {
            if (s->chk_state == HB_CHK_SIZE) {
                ssize_t pos = hb_find_crlf(s->rx, s->rx_len);
                if (pos < 0) {
                    if (s->rx_len > 1024) hb_set_err(s, "truncated chunk header");
                    return;
                }
                int64_t csz = 0;
                if (!hb_parse_hex(s->rx, (size_t)pos, &csz) || csz < 0 ||
                    s->body_len + (size_t)csz > HSOCK_HTTP_MAX_BODY) {
                    hb_set_err(s, "invalid or oversized chunk");
                    return;
                }
                hb_consume_rx(s, (size_t)pos + 2);
                if (csz == 0) {
                    s->chk_state = HB_CHK_TRAILER;
                    s->tr_bytes = 0;
                } else {
                    s->chk_rem = (size_t)csz;
                    s->chk_state = HB_CHK_DATA;
                }
            } else if (s->chk_state == HB_CHK_DATA) {
                if (s->rx_len == 0) return;
                size_t take = s->rx_len < s->chk_rem ? s->rx_len : s->chk_rem;
                if (hb_buf_append(&s->body, &s->body_len, &s->body_cap,
                                  s->rx, take, HSOCK_HTTP_MAX_BODY) != 0) {
                    hb_set_err(s, "response body too large");
                    return;
                }
                hb_consume_rx(s, take);
                s->chk_rem -= take;
                if (s->chk_rem == 0) s->chk_state = HB_CHK_CRLF;
            } else if (s->chk_state == HB_CHK_CRLF) {
                if (s->rx_len < 2) return;
                if (s->rx[0] != '\r' || s->rx[1] != '\n') {
                    hb_set_err(s, "missing chunk CRLF");
                    return;
                }
                hb_consume_rx(s, 2);
                s->chk_state = HB_CHK_SIZE;
            } else { /* HB_CHK_TRAILER */
                ssize_t pos = hb_find_crlf(s->rx, s->rx_len);
                if (pos < 0) {
                    if (s->rx_len > 4096) hb_set_err(s, "truncated chunk trailer");
                    return;
                }
                if (pos == 0) {
                    hb_consume_rx(s, 2);
                    s->state = HB_DONE;
                    s->events = 0;
                    return;
                }
                s->tr_bytes += (size_t)pos + 2;
                hb_consume_rx(s, (size_t)pos + 2);
                if (s->tr_bytes > 16384) {
                    s->state = HB_DONE;
                    s->events = 0;
                    return;
                }
            }
        }
    } else if (s->state == HB_READ_EOF) {
        if (s->rx_len > 0) {
            if (hb_buf_append(&s->body, &s->body_len, &s->body_cap,
                              s->rx, s->rx_len, HSOCK_HTTP_MAX_BODY) != 0) {
                hb_set_err(s, "response body too large");
                return;
            }
            s->rx_len = 0;
        }
    }
}

static void hb_process_rx(hsock_batch_slot_t *s) {
    if (s->state == HB_READ_HDR) {
        ssize_t hdr_end = hb_find_hdr_end(s->rx, s->rx_len);
        if (hdr_end < 0) {
            if (s->rx_len > HSOCK_HTTP_MAX_HDR + 4096) {
                hb_set_err(s, "response headers too large");
            }
            return;
        }
        size_t block_len = (size_t)hdr_end + 2;
        ssize_t sl_end = hb_find_crlf(s->rx, block_len);
        if (sl_end < 0) {
            hb_set_err(s, "invalid status line");
            return;
        }
        size_t sl_len = (size_t)sl_end;
        if (sl_len < 12 || memcmp(s->rx, "HTTP/1.", 7) != 0 || s->rx[8] != ' ') {
            hb_set_err(s, "invalid status line");
            return;
        }
        int64_t code = 0;
        if (!hb_parse_dec(s->rx + 9, 3, &code) || code < 100 || code > 599) {
            hb_set_err(s, "invalid status code");
            return;
        }
        s->status = code;

        int has_cl = 0, cl_ok = 0, has_te = 0, te_chunked = 0;
        int64_t clen = 0;
        size_t pos = sl_len + 2;
        while (pos < block_len) {
            ssize_t rel = hb_find_crlf(s->rx + pos, block_len - pos);
            size_t line_len = rel >= 0 ? (size_t)rel : (block_len - pos);
            if (line_len > 8192) {
                hb_set_err(s, "incomplete response headers");
                return;
            }
            if (line_len > 0) {
                if (s->hdr_len + line_len + 2 > HSOCK_HTTP_MAX_HDR) {
                    hb_set_err(s, "response headers too large");
                    return;
                }
                if (hb_buf_append(&s->hdr, &s->hdr_len, &s->hdr_cap,
                                  s->rx + pos, line_len, HSOCK_HTTP_MAX_HDR) != 0 ||
                    hb_buf_append(&s->hdr, &s->hdr_len, &s->hdr_cap,
                                  "\r\n", 2, HSOCK_HTTP_MAX_HDR) != 0) {
                    hb_set_err(s, "response headers too large");
                    return;
                }
                const uint8_t *line = s->rx + pos;
                size_t colon = 0;
                int found_colon = 0;
                for (size_t k = 0; k < line_len; k++) {
                    if (line[k] == ':') { colon = k; found_colon = 1; break; }
                }
                if (found_colon && colon > 0) {
                    size_t vs = colon + 1;
                    while (vs < line_len && (line[vs] == ' ' || line[vs] == '\t')) vs++;
                    size_t ve = line_len;
                    while (ve > vs && (line[ve - 1] == ' ' || line[ve - 1] == '\t')) ve--;
                    if (hb_ascii_eq_ci(line, colon, "Content-Length")) {
                        has_cl = 1;
                        cl_ok = hb_parse_dec(line + vs, ve - vs, &clen);
                    } else if (hb_ascii_eq_ci(line, colon, "Transfer-Encoding")) {
                        has_te = 1;
                        if (hb_has_chunked_token(line + vs, ve - vs)) te_chunked = 1;
                    }
                }
            }
            pos += line_len + 2;
        }

        hb_consume_rx(s, (size_t)hdr_end + 4);

        if (s->is_head || (code >= 100 && code < 200) || code == 204 || code == 304) {
            s->state = HB_DONE;
            s->events = 0;
            return;
        }
        if (has_te && has_cl) {
            hb_set_err(s, "conflicting Transfer-Encoding and Content-Length");
            return;
        }
        if (has_te) {
            if (!te_chunked) {
                hb_set_err(s, "unsupported Transfer-Encoding");
                return;
            }
            s->state = HB_READ_CHUNKED;
            s->chk_state = HB_CHK_SIZE;
        } else if (has_cl) {
            if (!cl_ok || clen < 0 || clen > HSOCK_HTTP_MAX_BODY) {
                hb_set_err(s, "invalid or oversized Content-Length");
                return;
            }
            s->clen = (size_t)clen;
            if (s->clen == 0) {
                s->state = HB_DONE;
                s->events = 0;
                return;
            }
            s->state = HB_READ_CL;
        } else {
            s->state = HB_READ_EOF;
        }
    }
    hb_process_body_rx(s);
}

static void hb_handle_eof(hsock_batch_slot_t *s) {
    hb_process_rx(s);
    if (s->state == HB_DONE || s->state == HB_ERR) return;
    if (s->state == HB_READ_EOF) {
        s->state = HB_DONE;
        s->events = 0;
    } else if (s->state == HB_READ_HDR) {
        hb_set_err(s, "incomplete response headers");
    } else if (s->state == HB_READ_CL) {
        hb_set_err(s, "truncated response body");
    } else if (s->state == HB_READ_CHUNKED) {
        hb_set_err(s, "truncated chunk header");
    }
}

static void hb_set_tls_prepare_err(hsock_batch_slot_t *s) {
    int32_t te = hsock_tls_err();
    if (te == 1) hb_set_err(s, "tls unavailable (libssl.so.3 not found)");
    else if (te == 2) hb_set_err(s, "tls ca load failed");
    else if (te == 4) hb_set_err(s, "tls certificate verification failed");
    else if (te == 5) hb_set_err(s, "tls client cert/key load failed");
    else hb_set_err(s, "tls handshake failed");
}

static void hb_drive_slot(hsock_batch_slot_t *s) {
    if (s->state == HB_CONN) {
        int err = 0;
        socklen_t elen = sizeof(err);
        if (getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 || err != 0) {
            hb_set_err(s, "connect failed");
            return;
        }
        if (s->is_tls) {
            if (hsock_tls_prepare(s->fd, s->host, s->ca, s->cert, s->key, 1, &s->ctx, &s->ssl) != 0) {
                hb_set_tls_prepare_err(s);
                return;
            }
            s->state = HB_TLS_HS;
        } else {
            s->state = HB_WRITE;
        }
    }

    if (s->state == HB_TLS_HS) {
        int rc = g_cs.SSL_connect(s->ssl);
        if (rc == 1) {
            if (g_cs.SSL_get_verify_result(s->ssl) != HSOCK_X509_V_OK) {
                hb_set_err(s, "tls certificate verification failed");
                return;
            }
            s->tls_handshaked = 1;
            s->state = HB_WRITE;
        } else {
            int err = g_cs.SSL_get_error(s->ssl, rc);
            if (err == HSOCK_SSL_ERROR_WANT_READ) { s->events = POLLIN; return; }
            if (err == HSOCK_SSL_ERROR_WANT_WRITE) { s->events = POLLOUT; return; }
            if (g_cs.SSL_get_verify_result(s->ssl) != HSOCK_X509_V_OK) {
                hb_set_err(s, "tls certificate verification failed");
            } else {
                hb_set_err(s, "tls handshake failed");
            }
            return;
        }
    }

    if (s->state == HB_WRITE) {
        while (s->wire_sent < s->wire_len) {
            if (s->is_tls) {
                size_t left = s->wire_len - s->wire_sent;
                int chunk = left > 65536 ? 65536 : (int)left;
                int rc = g_cs.SSL_write(s->ssl, s->wire + s->wire_sent, chunk);
                if (rc > 0) {
                    s->wire_sent += (size_t)rc;
                    continue;
                }
                int err = g_cs.SSL_get_error(s->ssl, rc);
                if (err == HSOCK_SSL_ERROR_WANT_WRITE) { s->events = POLLOUT; return; }
                if (err == HSOCK_SSL_ERROR_WANT_READ) { s->events = POLLIN; return; }
                hb_set_err(s, "send request failed");
                return;
            } else {
                ssize_t n = send(s->fd, s->wire + s->wire_sent, s->wire_len - s->wire_sent, MSG_NOSIGNAL);
                if (n > 0) {
                    s->wire_sent += (size_t)n;
                    continue;
                }
                if (n < 0 && errno == EINTR) continue;
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    s->events = POLLOUT;
                    return;
                }
                hb_set_err(s, "send request failed");
                return;
            }
        }
        s->state = HB_READ_HDR;
        s->events = POLLIN;
    }

    if (s->state == HB_READ_HDR || s->state == HB_READ_CL ||
        s->state == HB_READ_CHUNKED || s->state == HB_READ_EOF) {
        uint8_t tmp[16384];
        for (;;) {
            if (s->is_tls) {
                errno = 0;
                int rc = g_cs.SSL_read(s->ssl, tmp, (int)sizeof(tmp));
                if (rc > 0) {
                    if (hb_buf_append(&s->rx, &s->rx_len, &s->rx_cap,
                                      tmp, (size_t)rc, HSOCK_HTTP_MAX_BODY + HSOCK_HTTP_MAX_HDR + 8192) != 0) {
                        hb_set_err(s, "response too large");
                        return;
                    }
                    hb_process_rx(s);
                    if (s->state == HB_DONE || s->state == HB_ERR) return;
                    continue;
                }
                int err = g_cs.SSL_get_error(s->ssl, rc);
                if (err == HSOCK_SSL_ERROR_WANT_READ) { s->events = POLLIN; return; }
                if (err == HSOCK_SSL_ERROR_WANT_WRITE) { s->events = POLLOUT; return; }
                if (err == HSOCK_SSL_ERROR_ZERO_RETURN ||
                    (err == HSOCK_SSL_ERROR_SYSCALL && rc == 0 && errno == 0)) {
                    hb_handle_eof(s);
                    return;
                }
                hb_set_err(s, s->state == HB_READ_HDR ? "incomplete response headers" : "read body failed");
                return;
            } else {
                ssize_t n = recv(s->fd, tmp, sizeof(tmp), 0);
                if (n > 0) {
                    if (hb_buf_append(&s->rx, &s->rx_len, &s->rx_cap,
                                      tmp, (size_t)n, HSOCK_HTTP_MAX_BODY + HSOCK_HTTP_MAX_HDR + 8192) != 0) {
                        hb_set_err(s, "response too large");
                        return;
                    }
                    hb_process_rx(s);
                    if (s->state == HB_DONE || s->state == HB_ERR) return;
                    continue;
                }
                if (n == 0) {
                    hb_handle_eof(s);
                    return;
                }
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    s->events = POLLIN;
                    return;
                }
                hb_set_err(s, s->state == HB_READ_HDR ? "incomplete response headers" : "read body failed");
                return;
            }
        }
    }
}

static void hb_start_connect(hsock_batch_slot_t *s) {
    if (!s->host.data || s->host.len <= 0 || s->host.len >= 256 || s->port < 1 || s->port > 65535) {
        hb_set_err(s, "invalid host or port");
        return;
    }
    char hbuf[256];
    if (memchr(s->host.data, 0, (size_t)s->host.len) != NULL) {
        hb_set_err(s, "invalid host");
        return;
    }
    memcpy(hbuf, s->host.data, (size_t)s->host.len);
    hbuf[s->host.len] = '\0';
    char pbuf[16];
    snprintf(pbuf, sizeof(pbuf), "%d", (int)s->port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    if (getaddrinfo(hbuf, pbuf, &hints, &res) != 0 || !res) {
        hb_set_err(s, "connect failed");
        return;
    }

    int fd = -1;
    int immediate = 0;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        int cfd = socket(ai->ai_family, ai->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, ai->ai_protocol);
        if (cfd < 0) continue;
        int one = 1;
        setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        int rc = connect(cfd, ai->ai_addr, ai->ai_addrlen);
        if (rc == 0) {
            fd = cfd;
            immediate = 1;
            break;
        }
        if (rc < 0 && errno == EINPROGRESS) {
            fd = cfd;
            immediate = 0;
            break;
        }
        close(cfd);
    }
    freeaddrinfo(res);
    if (fd < 0) {
        hb_set_err(s, "connect failed");
        return;
    }
    s->fd = fd;
    if (immediate) {
        if (s->is_tls) {
            if (hsock_tls_prepare(s->fd, s->host, s->ca, s->cert, s->key, 1, &s->ctx, &s->ssl) != 0) {
                hb_set_tls_prepare_err(s);
                return;
            }
            s->state = HB_TLS_HS;
        } else {
            s->state = HB_WRITE;
        }
        hb_drive_slot(s);
    } else {
        s->state = HB_CONN;
        s->events = POLLOUT;
    }
}

/* Execute up to HSOCK_BATCH_MAX concurrent HTTP/1.1 + HTTPS requests in one poll() loop.
 * Returns 1 if all requests completed cleanly, 0 if any failed or timed out, -1 on bad args. */
int32_t hsock_batch_run(sl_u8_sock spec, gs_rref out, sl_u8_sock meta_out, int32_t timeout_ms) {
    if (!spec.data || spec.len < 1) return -1;
    int count = (int)spec.data[0];
    if (count == 0) return 1;
    if (count > HSOCK_BATCH_MAX) return -1;
    if (!meta_out.data || meta_out.len < (int64_t)count * HSOCK_BATCH_META_STRIDE) return -1;
    memset(meta_out.data, 0, (size_t)count * HSOCK_BATCH_META_STRIDE);

    hsock_batch_slot_t slots[HSOCK_BATCH_MAX];
    memset(slots, 0, sizeof(slots));
    for (int i = 0; i < count; i++) {
        slots[i].fd = -1;
    }

    size_t pos = 1;
    for (int i = 0; i < count; i++) {
        hsock_batch_slot_t *s = &slots[i];
        if (pos + 15 > (size_t)spec.len) goto bad_spec;
        uint8_t flags = spec.data[pos++];
        s->is_tls = (flags & 1) != 0;
        s->is_head = (flags & 2) != 0;
        int has_pre_err = (flags & 4) != 0;
        s->port = (int32_t)hb_read_u16(spec.data + pos); pos += 2;

        uint16_t hlen = hb_read_u16(spec.data + pos); pos += 2;
        if (pos + hlen > (size_t)spec.len) goto bad_spec;
        s->host.data = (uint8_t *)(spec.data + pos); s->host.len = hlen; pos += hlen;

        if (pos + 2 > (size_t)spec.len) goto bad_spec;
        uint16_t calen = hb_read_u16(spec.data + pos); pos += 2;
        if (pos + calen > (size_t)spec.len) goto bad_spec;
        s->ca.data = calen ? (uint8_t *)(spec.data + pos) : NULL; s->ca.len = calen; pos += calen;

        if (pos + 2 > (size_t)spec.len) goto bad_spec;
        uint16_t clen = hb_read_u16(spec.data + pos); pos += 2;
        if (pos + clen > (size_t)spec.len) goto bad_spec;
        s->cert.data = clen ? (uint8_t *)(spec.data + pos) : NULL; s->cert.len = clen; pos += clen;

        if (pos + 2 > (size_t)spec.len) goto bad_spec;
        uint16_t klen = hb_read_u16(spec.data + pos); pos += 2;
        if (pos + klen > (size_t)spec.len) goto bad_spec;
        s->key.data = klen ? (uint8_t *)(spec.data + pos) : NULL; s->key.len = klen; pos += klen;

        if (pos + 4 > (size_t)spec.len) goto bad_spec;
        uint32_t wlen = hb_read_u32(spec.data + pos); pos += 4;
        if (pos + wlen > (size_t)spec.len) goto bad_spec;
        s->wire = spec.data + pos; s->wire_len = wlen; pos += wlen;

        if (has_pre_err) {
            hb_set_err_slice(s, s->wire, s->wire_len);
        } else if (hsock_is_cancelled()) {
            hb_set_err(s, "request cancelled");
        } else {
            hb_start_connect(s);
        }
    }

    int64_t deadline = hsock_effective_deadline(timeout_ms);
    int64_t req_dl = hsock_active_deadline_ms();
    int32_t cfd = hsock_active_client_fd();
    for (;;) {
        struct pollfd pfds[HSOCK_BATCH_MAX + 1];
        int slot_idx[HSOCK_BATCH_MAX];
        nfds_t slot_nfds = 0;
        for (int i = 0; i < count; i++) {
            if (slots[i].state != HB_DONE && slots[i].state != HB_ERR && slots[i].fd >= 0) {
                pfds[slot_nfds].fd = slots[i].fd;
                pfds[slot_nfds].events = slots[i].events;
                pfds[slot_nfds].revents = 0;
                slot_idx[slot_nfds] = i;
                slot_nfds++;
            }
        }
        if (slot_nfds == 0) break;

        if (hsock_is_cancelled()) {
            for (nfds_t j = 0; j < slot_nfds; j++) {
                hb_set_err(&slots[slot_idx[j]], "request cancelled");
            }
            break;
        }

        int rem = -1;
        if (deadline > 0) {
            int64_t left = deadline - hsock_now_ms();
            if (left <= 0) {
                const char *msg = (req_dl > 0 && req_dl == deadline) ? "request cancelled" : "batch timeout";
                for (nfds_t j = 0; j < slot_nfds; j++) {
                    hb_set_err(&slots[slot_idx[j]], msg);
                }
                break;
            }
            rem = left > 2000000000LL ? 2000000000 : (int)left;
        }

        nfds_t total_nfds = slot_nfds;
        int cfd_pfd_idx = -1;
        if (cfd >= 0) {
            cfd_pfd_idx = (int)total_nfds;
            pfds[total_nfds].fd = cfd;
            pfds[total_nfds].events = POLLRDHUP | POLLHUP | POLLERR;
            pfds[total_nfds].revents = 0;
            total_nfds++;
        }

        int rc = poll(pfds, total_nfds, rem);
        if (rc < 0) {
            if (errno == EINTR) {
                if (hsock_is_cancelled()) {
                    for (nfds_t j = 0; j < slot_nfds; j++) {
                        hb_set_err(&slots[slot_idx[j]], "request cancelled");
                    }
                    break;
                }
                continue;
            }
            for (nfds_t j = 0; j < slot_nfds; j++) {
                hb_set_err(&slots[slot_idx[j]], "batch poll failed");
            }
            break;
        }
        if (rc == 0) {
            if (deadline > 0 && hsock_now_ms() < deadline) continue;
            const char *msg = (hsock_is_cancelled() || (req_dl > 0 && req_dl == deadline))
                ? "request cancelled" : "batch timeout";
            for (nfds_t j = 0; j < slot_nfds; j++) {
                hb_set_err(&slots[slot_idx[j]], msg);
            }
            break;
        }
        if (cfd_pfd_idx >= 0 && (pfds[cfd_pfd_idx].revents & (POLLRDHUP | POLLHUP | POLLERR | POLLNVAL))) {
            for (nfds_t j = 0; j < slot_nfds; j++) {
                hb_set_err(&slots[slot_idx[j]], "request cancelled");
            }
            break;
        }
        for (nfds_t j = 0; j < slot_nfds; j++) {
            if (pfds[j].revents == 0) continue;
            hsock_batch_slot_t *s = &slots[slot_idx[j]];
            if (pfds[j].revents & POLLNVAL) {
                hb_set_err(s, "socket closed");
                continue;
            }
            hb_drive_slot(s);
        }
    }

    int32_t all_ok = 1;
    for (int i = 0; i < count; i++) {
        hsock_batch_slot_t *s = &slots[i];
        uint8_t *m = meta_out.data + (size_t)i * HSOCK_BATCH_META_STRIDE;
        if (s->state == HB_DONE) {
            int64_t hdr_off = honk_rref_len(out);
            if (s->hdr_len > 0) honk_rref_append(out, s->hdr, (int64_t)s->hdr_len);
            int64_t body_off = honk_rref_len(out);
            if (s->body_len > 0) honk_rref_append(out, s->body, (int64_t)s->body_len);
            hb_write_i64(m + 0, s->status);
            hb_write_i64(m + 8, hdr_off);
            hb_write_i64(m + 16, (int64_t)s->hdr_len);
            hb_write_i64(m + 24, body_off);
            hb_write_i64(m + 32, (int64_t)s->body_len);
            m[40] = 1;
            m[41] = 0;
        } else {
            all_ok = 0;
            m[40] = 0;
            m[41] = s->err_len;
            if (s->err_len > 0) memcpy(m + 48, s->err_msg, s->err_len);
        }
    }

    for (int i = 0; i < count; i++) {
        hsock_batch_slot_t *s = &slots[i];
        if (s->ssl) {
            if (s->tls_handshaked) g_cs.SSL_shutdown(s->ssl);
            g_cs.SSL_free(s->ssl);
        }
        if (s->ctx) g_cs.SSL_CTX_free(s->ctx);
        if (s->fd >= 0) close(s->fd);
        free(s->rx);
        free(s->hdr);
        free(s->body);
    }
    return all_ok;

bad_spec:
    for (int i = 0; i < count; i++) {
        hsock_batch_slot_t *s = &slots[i];
        if (s->ssl) g_cs.SSL_free(s->ssl);
        if (s->ctx) g_cs.SSL_CTX_free(s->ctx);
        if (s->fd >= 0) close(s->fd);
        free(s->rx);
        free(s->hdr);
        free(s->body);
    }
    return -1;
}
