/* honk_sock_shim.c -- minimal non-blocking-with-timeout POSIX client socket shim.
 *
 * Pure POSIX libc (zero external -l libraries, zero mutable globals, zero heap
 * allocations). Shared by opt-in client packages (redis/, postgres/, http/) so
 * binaries that do not import a client package link 0 bytes of this TU.
 *
 * Stack discipline: appends received bytes into caller-owned Goose builders
 * strictly through honk_rref_append() in honk_rref.h.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "honk_rref.h"

#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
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
