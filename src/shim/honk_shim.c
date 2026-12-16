/* honk_shim.c -- C epoll + picohttpparser shim for Honk.
 *
 * Enforces:
 *  - Amendment A / D-003: Design (iii) direct-to-Goose-data-stack recv() fast
 *    path + lazy per-connection partial_rx and pending_tx buffers in C.
 *  - Amendment B / D-004: Zero mutable shared globals; all worker state is
 *    thread-local (__thread).
 *  - Amendment C: split recv(), pipelined requests, partial send() (EAGAIN +
 *    EPOLLOUT), max header size (431), max body size (413), chunked request
 *    decoding + unsupported TE (501), malformed (400), idle & slowloris
 *    timeouts, clean peer close/reset, Content-Length bodies, dynamic
 *    Content-Length, 1 Hz per-worker Date cache.
 *  - Requirement E: All gs_rref / stk->top access isolated in honk_rref.h;
 *    every code path restores/preserves stack top baseline.
 *  - Requirement F: 4096 active connection cap per worker (clean reject above
 *    cap), explicit rx and pending-tx caps, lazy buffer allocation freed on
 *    drain and on close.
 */

#define _GNU_SOURCE
#include "honk_rref.h"
#include "picohttpparser.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <limits.h>
#include <stddef.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
/* Forward declarations: these are called before their definitions below;
 * GCC 14+ turns implicit declarations into hard errors. */
int32_t honk_should_stop(void);
int32_t honk_supervise_workers(int32_t n);
#define HONK_MAX_EVENTS       256
#define HONK_MAX_CONNS        4096
#define HONK_MAX_FD           16384
#define HONK_RECV_CHUNK       65536
#define HONK_MAX_WORKERS      64
#define HONK_DRAIN_MS         2000

#define HONK_MAX_HEADER_SIZE    8192
#define HONK_MAX_BODY_SIZE      1048576
#define HONK_MAX_CHUNK_OVERHEAD 16384
#define HONK_MAX_PENDING_TX     1048576
#define HONK_MAX_BODY_CEIL      (64 * 1024 * 1024)
#define HONK_MAX_PENDING_CEIL   (64 * 1024 * 1024)

/* Runtime-tunable per-connection limits ($HONK_MAX_BODY_SIZE / $HONK_MAX_PENDING_TX,
 * or honk::set_max_body_size()/set_max_pending_tx()). Defaults keep the historical
 * 1 MiB caps; buffers are realloc'd on demand up to the configured value. */
static _Atomic int64_t g_max_body_size = HONK_MAX_BODY_SIZE;
static _Atomic int64_t g_max_pending_tx = HONK_MAX_PENDING_TX;

static int64_t max_body_size(void) {
    return atomic_load_explicit(&g_max_body_size, memory_order_relaxed);
}
static int64_t max_pending_tx(void) {
    return atomic_load_explicit(&g_max_pending_tx, memory_order_relaxed);
}
static int64_t max_partial_rx(void) {
    return HONK_MAX_HEADER_SIZE + max_body_size() + HONK_MAX_CHUNK_OVERHEAD;
}
#define HONK_WS_MAX_MSG         1048576

#pragma pack(push, 1)
typedef struct {
    uint8_t *data;
    int64_t len;
} sl_u8_shim;

typedef struct {
    int32_t method_off_g;
    int32_t method_end_g;
    int32_t path_off_g;
    int32_t path_end_g;
    int32_t body_off_g;
    int32_t body_end_g;
    int32_t consumed_g;
    int32_t keep_alive_g;
} RawReq_g;
#pragma pack(pop)

typedef struct {
    int fd;
    uint8_t active;
    uint8_t close_after_tx;
    uint8_t stream_mode;     /* 0=HTTP, 1=async chunked stream, 2=async SSE */
    uint8_t stream_closing;  /* 1 = 0\r\n\r\n queued, close fd on pending_tx drain */
    char peer_ip_str[46];   /* "127.0.0.1", "::1", "2001:db8::1", or "unix"; "" = unknown */
    uint32_t epoll_events;
    uint8_t *partial_rx;
    size_t partial_rx_len;
    size_t partial_rx_cap;
    uint8_t *pending_tx;
    size_t pending_tx_off;
    size_t pending_tx_len;
    size_t pending_tx_cap;
    int64_t last_active_ms;
    int64_t rx_start_ms;
    int32_t stream_keepalive_ms;
    int32_t _stream_pad;
    int64_t stream_last_tx_ms;
    /* Static files (sendfile): at most one active sendfile per conn.
     * file_remain > 0 means file_fd is open and owned by this slot. */
    int sendfile_fd;
    int _file_pad;
    int64_t sendfile_off;
    int64_t sendfile_remain;
    /* Non-blocking WebSockets: Goose slot index (-1 = plain HTTP) plus lazy
     * message/aux buffers (NULL when idle; freed exactly once on close). */
    int32_t ws_slot;
    int32_t _ws_pad;
    uint8_t *ws_msg;
    size_t ws_msg_len;
    size_t ws_msg_cap;
    uint8_t *ws_aux;
    size_t ws_aux_len;
} honk_conn_t;

typedef struct {
    uint64_t key;
    int64_t reset_ms;
    int32_t count;
    int32_t _pad;
} honk_rl_slot_t;

#define HONK_RL_SLOTS 2048

/* Per-worker thread-local state (Amendment B: zero mutable shared globals) */
static __thread int tls_listen_fd = -1;
static __thread int tls_epfd = -1;
static __thread time_t tls_last_sec = 0;
static __thread char tls_date_str[32] = "Thu, 01 Jan 1970 00:00:00 GMT";
static __thread honk_conn_t *tls_conns = NULL;
static __thread honk_rl_slot_t *tls_rl_table = NULL;
static __thread struct epoll_event tls_events[HONK_MAX_EVENTS];

static __thread int32_t tls_active_conns = 0;
static __thread int32_t tls_max_fd_seen = 0;
static __thread int64_t tls_accepted_total = 0;
static __thread int64_t tls_rejected_conns = 0;
static __thread int64_t tls_timed_out_conns = 0;
static __thread int64_t tls_tx_queued_count = 0;

static __thread int32_t tls_idle_timeout_ms = 30000;
static __thread int32_t tls_header_timeout_ms = 10000;
static __thread int64_t tls_now_ms = 0;
static __thread int64_t tls_last_sweep_ms = 0;
static __thread int32_t tls_worker_id = 0;
static __thread int32_t tls_should_stop = 0;
static __thread int tls_counted_ready = 0;
static __thread int32_t tls_term_draining = 0;
static __thread int64_t tls_term_deadline_ms = 0;

/* Process-wide async-signal-safe stop flags & pre-epoll fork supervision. */
static volatile sig_atomic_t g_sigint_count = 0;
static volatile sig_atomic_t g_sigterm_flag = 0;
static atomic_int g_sig_installed = 0;
static atomic_int g_open_dbs = 0;

static int32_t g_fork_initialized = 0;
static int32_t g_is_fork_parent = 0;
static int32_t g_num_children = 0;
static pid_t g_parent_pid = 0;
static pid_t g_child_pids[HONK_MAX_WORKERS];
static int g_ready_pipe_fd = -1;
static int g_inherited_listen_fd = -1;
static int g_sup_ctl_tx = -1;

/* Cross-worker shared-memory atomic metrics and K8s drain state (mmap MAP_SHARED
 * allocated pre-fork, or lazily for single/threaded mode; unmapped on shutdown). */
typedef struct {
    _Atomic int64_t req_2xx;
    _Atomic int64_t req_3xx;
    _Atomic int64_t req_4xx;
    _Atomic int64_t req_5xx;
    _Atomic int64_t req_other;
    _Atomic int64_t dur_count;
    _Atomic int64_t dur_sum_ns;
    _Atomic int64_t buckets[13];
    _Atomic int64_t active_conns;
    _Atomic int64_t accepted_total;
    _Atomic int64_t rejected_conns;
    _Atomic int64_t timed_out_conns;
    _Atomic int64_t workers_count;
    _Atomic int64_t worker_restarts;
    _Atomic int64_t workers_ready;
    _Atomic int32_t draining;
    _Atomic int32_t drain_ms;
} honk_shm_t;

static _Atomic(honk_shm_t *) g_shm_ptr = NULL;
static size_t g_shm_size = 0;
static pthread_mutex_t g_shm_mtx = PTHREAD_MUTEX_INITIALIZER;
static atomic_int g_active_workers = 0;
static atomic_int g_drain_ms_set = 0;
static atomic_int g_drain_ms_val = HONK_DRAIN_MS;

static honk_shm_t *honk_shm_ensure(void) {
    honk_shm_t *shm = atomic_load_explicit(&g_shm_ptr, memory_order_acquire);
    if (shm) return shm;
    pthread_mutex_lock(&g_shm_mtx);
    shm = atomic_load_explicit(&g_shm_ptr, memory_order_relaxed);
    if (!shm) {
        long psz = sysconf(_SC_PAGESIZE);
        size_t sz = (psz > 0 && (size_t)psz >= sizeof(honk_shm_t)) ? (size_t)psz : 4096;
        void *p = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (p != MAP_FAILED) {
            shm = (honk_shm_t *)p;
            int32_t dms = atomic_load_explicit(&g_drain_ms_set, memory_order_acquire)
                ? (int32_t)atomic_load_explicit(&g_drain_ms_val, memory_order_acquire)
                : -1;
            atomic_init(&shm->drain_ms, dms);
            g_shm_size = sz;
            atomic_store_explicit(&g_shm_ptr, shm, memory_order_release);
        }
    }
    pthread_mutex_unlock(&g_shm_mtx);
    return shm;
}

static void honk_shm_unmap(void) {
    pthread_mutex_lock(&g_shm_mtx);
    honk_shm_t *shm = atomic_exchange_explicit(&g_shm_ptr, NULL, memory_order_acq_rel);
    size_t sz = g_shm_size;
    g_shm_size = 0;
    pthread_mutex_unlock(&g_shm_mtx);
    if (shm && sz > 0) {
        munmap(shm, sz);
    }
}

static int32_t resolve_drain_ms(void) {
    honk_shm_t *shm = atomic_load_explicit(&g_shm_ptr, memory_order_acquire);
    if (shm) {
        int32_t s = atomic_load_explicit(&shm->drain_ms, memory_order_acquire);
        if (s >= 0) return s;
    }
    if (atomic_load_explicit(&g_drain_ms_set, memory_order_acquire)) {
        return (int32_t)atomic_load_explicit(&g_drain_ms_val, memory_order_acquire);
    }
    const char *env = getenv("HONK_DRAIN_MS");
    if (env && env[0] != '\0') {
        char *end = NULL;
        long v = strtol(env, &end, 10);
        if (end && *end == '\0' && v >= 0 && v <= 3600000) {
            return (int32_t)v;
        }
    }
    return HONK_DRAIN_MS;
}

void honk_set_drain_ms(int32_t ms) {
    if (ms < 0) ms = 0;
    atomic_store_explicit(&g_drain_ms_val, (int)ms, memory_order_release);
    atomic_store_explicit(&g_drain_ms_set, 1, memory_order_release);
    honk_shm_t *shm = atomic_load_explicit(&g_shm_ptr, memory_order_acquire);
    if (shm) {
        atomic_store_explicit(&shm->drain_ms, ms, memory_order_release);
    }
}

int32_t honk_is_draining(void) {
    if (tls_should_stop || g_sigint_count > 0 || g_sigterm_flag != 0) return 1;
    honk_shm_t *shm = atomic_load_explicit(&g_shm_ptr, memory_order_acquire);
    if (shm && atomic_load_explicit(&shm->draining, memory_order_acquire) != 0) return 1;
    return 0;
}
/* Explicit bind spec from honk_set_bind ("", $HONK_BIND fallback, or "::"). */
static char g_bind_spec[256] = {0};
/* Pre-fork Unix listener: bound once in the parent, accept4()ed by all. */
static char g_unix_path[108] = {0};
static int g_unix_listen_fd = -1;
static pid_t g_unix_owner_pid = 0;
static pthread_mutex_t g_unix_bind_mtx = PTHREAD_MUTEX_INITIALIZER;

/* Cross-worker WebSocket pub/sub: lazy per-worker room subscription table
 * (NULL when unused -> 0 idle RAM) + pre-fork AF_UNIX SOCK_DGRAM mailbox bus
 * (created only when workers > 1). */
#define HONK_WS_ROOM_MAX    128
#define HONK_WS_BUS_MAX_MSG 65000

typedef struct {
    int32_t fd;
    uint16_t room_len;
    char room[HONK_WS_ROOM_MAX];
} honk_ws_sub_t;

static __thread honk_ws_sub_t *tls_ws_subs = NULL;
static __thread int32_t tls_ws_subs_len = 0;
static __thread int32_t tls_ws_subs_cap = 0;

typedef struct {
    int32_t fd;
    uint16_t channel_len;
    char channel[HONK_WS_ROOM_MAX];
} honk_stream_sub_t;

static __thread honk_stream_sub_t *tls_stream_subs = NULL;
static __thread int32_t tls_stream_subs_len = 0;
static __thread int32_t tls_stream_subs_cap = 0;

static __thread int tls_bus_rx = -1;
static __thread int tls_bus_tx[HONK_MAX_WORKERS];
static __thread int32_t tls_bus_n = 0;

/* Opt-in TLS transport hooks (NULL for plain HTTP -> 0 OpenSSL linkage/cost). */
typedef struct {
    int (*on_accept)(int fd);
    ssize_t (*on_recv)(int fd, void *buf, size_t len);
    ssize_t (*on_send)(int fd, const void *buf, size_t len);
    void (*on_close)(int fd);
    void (*on_shutdown)(void);
} honk_tls_hooks_t;

static __thread const honk_tls_hooks_t *tls_io_hooks = NULL;

void honk_register_tls_hooks(const honk_tls_hooks_t *hooks) {
    tls_io_hooks = hooks;
}

static void mod_conn_epoll(honk_conn_t *c, uint32_t events);

void honk_tls_arm_epollout(int32_t fd) {
    if (fd >= 0 && fd < HONK_MAX_FD && tls_conns && tls_conns[fd].active) {
        mod_conn_epoll(&tls_conns[fd], EPOLLIN | EPOLLOUT | EPOLLRDHUP);
    }
}

int32_t honk_send(int32_t fd, sl_u8_shim data);

static void ws_sub_remove_fd(int32_t fd) {
    int32_t i = 0;
    while (i < tls_ws_subs_len) {
        if (tls_ws_subs[i].fd == fd) {
            tls_ws_subs[i] = tls_ws_subs[tls_ws_subs_len - 1];
            tls_ws_subs_len--;
        } else {
            i++;
        }
    }
}

static void stream_sub_remove_fd(int32_t fd) {
    int32_t i = 0;
    while (i < tls_stream_subs_len) {
        if (tls_stream_subs[i].fd == fd) {
            tls_stream_subs[i] = tls_stream_subs[tls_stream_subs_len - 1];
            tls_stream_subs_len--;
        } else {
            i++;
        }
    }
}

static int32_t stream_fanout_local(const char *channel, uint16_t channel_len,
                                   const uint8_t *payload, size_t plen);
static void stream_close_local(const char *channel, uint16_t channel_len);

/* Build one unmasked RFC 6455 server frame and send to all local subscribers
 * in `room` (excluding `exclude_fd` when >= 0). Returns local delivery count. */
static int32_t ws_fanout_local(const char *room, uint16_t room_len,
                               const uint8_t *payload, size_t plen,
                               uint8_t opcode, int32_t exclude_fd) {
    if (!tls_ws_subs || tls_ws_subs_len <= 0 || !tls_conns) return 0;

    /* Snapshot matching fds first so a failing honk_send() -> close_conn_fd()
     * cannot mutate tls_ws_subs while we iterate. */
    int32_t targets[HONK_MAX_CONNS];
    int32_t ntargets = 0;
    for (int32_t i = 0; i < tls_ws_subs_len; i++) {
        honk_ws_sub_t *s = &tls_ws_subs[i];
        if (s->fd == exclude_fd) continue;
        if (s->room_len == room_len && memcmp(s->room, room, room_len) == 0) {
            if (ntargets < HONK_MAX_CONNS) targets[ntargets++] = s->fd;
        }
    }
    if (ntargets == 0) return 0;

    uint8_t hdr[10];
    size_t hlen = 2;
    hdr[0] = (uint8_t)(0x80u | (opcode & 0x0fu));
    if (plen <= 125) {
        hdr[1] = (uint8_t)plen;
    } else if (plen <= 65535) {
        hdr[1] = 126;
        hdr[2] = (uint8_t)((plen >> 8) & 0xffu);
        hdr[3] = (uint8_t)(plen & 0xffu);
        hlen = 4;
    } else {
        hdr[1] = 127;
        uint64_t ulen = (uint64_t)plen;
        for (int b = 0; b < 8; b++) {
            hdr[2 + b] = (uint8_t)((ulen >> ((7 - b) * 8)) & 0xffu);
        }
        hlen = 10;
    }

    uint8_t stack_buf[4096];
    uint8_t *frame = stack_buf;
    size_t total = hlen + plen;
    if (total > sizeof(stack_buf)) {
        frame = (uint8_t *)malloc(total);
        if (!frame) return 0;
    }
    memcpy(frame, hdr, hlen);
    if (plen > 0) memcpy(frame + hlen, payload, plen);

    sl_u8_shim slice;
    slice.data = frame;
    slice.len = (int64_t)total;

    int32_t delivered = 0;
    for (int32_t i = 0; i < ntargets; i++) {
        int32_t tfd = targets[i];
        if (tfd >= 0 && tfd < HONK_MAX_FD && tls_conns[tfd].active && tls_conns[tfd].ws_slot >= 0) {
            if (honk_send(tfd, slice) >= 0) delivered++;
        }
    }
    if (frame != stack_buf) free(frame);
    return delivered;
}

static void ws_bus_drain(void) {
    if (tls_bus_rx < 0) return;
    uint8_t pkt[HONK_WS_BUS_MAX_MSG];
    for (;;) {
        ssize_t n = recv(tls_bus_rx, pkt, sizeof(pkt), 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        if (n < 3) continue;
        uint16_t rlen = (uint16_t)(((uint16_t)pkt[0] << 8) | (uint16_t)pkt[1]);
        uint8_t opcode = pkt[2];
        if (rlen == 0 || rlen > HONK_WS_ROOM_MAX || (ssize_t)(3 + rlen) > n) continue;
        if (opcode == 0xFE) {
            stream_fanout_local((const char *)(pkt + 3), rlen,
                                pkt + 3 + rlen, (size_t)(n - 3 - rlen));
        } else if (opcode == 0xFD) {
            stream_close_local((const char *)(pkt + 3), rlen);
        } else {
            ws_fanout_local((const char *)(pkt + 3), rlen,
                            pkt + 3 + rlen, (size_t)(n - 3 - rlen), opcode, -1);
        }
    }
}

int32_t honk_ws_join(int32_t fd, sl_u8_shim room) {
    if (fd < 0 || fd >= HONK_MAX_FD || !tls_conns || !tls_conns[fd].active || tls_conns[fd].ws_slot < 0) {
        return 0;
    }
    if (!room.data || room.len <= 0 || room.len > HONK_WS_ROOM_MAX) return 0;
    uint16_t rlen = (uint16_t)room.len;
    for (int32_t i = 0; i < tls_ws_subs_len; i++) {
        if (tls_ws_subs[i].fd == fd && tls_ws_subs[i].room_len == rlen &&
            memcmp(tls_ws_subs[i].room, room.data, rlen) == 0) {
            return 1; /* already joined */
        }
    }
    if (tls_ws_subs_len >= tls_ws_subs_cap) {
        int32_t ncap = tls_ws_subs_cap ? tls_ws_subs_cap * 2 : 64;
        if (ncap > 16384) return 0;
        honk_ws_sub_t *nb = (honk_ws_sub_t *)realloc(tls_ws_subs, (size_t)ncap * sizeof(honk_ws_sub_t));
        if (!nb) return 0;
        tls_ws_subs = nb;
        tls_ws_subs_cap = ncap;
    }
    honk_ws_sub_t *s = &tls_ws_subs[tls_ws_subs_len++];
    s->fd = fd;
    s->room_len = rlen;
    memcpy(s->room, room.data, rlen);
    return 1;
}

void honk_ws_leave(int32_t fd, sl_u8_shim room) {
    if (!tls_ws_subs || tls_ws_subs_len <= 0 || !room.data || room.len <= 0 || room.len > HONK_WS_ROOM_MAX) {
        return;
    }
    uint16_t rlen = (uint16_t)room.len;
    for (int32_t i = 0; i < tls_ws_subs_len; i++) {
        if (tls_ws_subs[i].fd == fd && tls_ws_subs[i].room_len == rlen &&
            memcmp(tls_ws_subs[i].room, room.data, rlen) == 0) {
            tls_ws_subs[i] = tls_ws_subs[tls_ws_subs_len - 1];
            tls_ws_subs_len--;
            return;
        }
    }
}

/* Broadcast payload (opcode 1 text or 2 binary) to `room` locally and across all
 * forked peer workers via non-blocking AF_UNIX SOCK_DGRAM mailboxes. */
int32_t honk_ws_broadcast(sl_u8_shim room, sl_u8_shim payload, int32_t opcode, int32_t exclude_fd) {
    if (!room.data || room.len <= 0 || room.len > HONK_WS_ROOM_MAX) return 0;
    if (payload.len < 0 || (!payload.data && payload.len > 0)) return 0;
    uint16_t rlen = (uint16_t)room.len;
    uint8_t op = (uint8_t)(opcode == 2 ? 2 : 1);

    int32_t sent_local = ws_fanout_local((const char *)room.data, rlen,
                                         payload.data, (size_t)payload.len, op, exclude_fd);

    if (tls_bus_n > 1 && (size_t)(3 + rlen) + (size_t)payload.len <= HONK_WS_BUS_MAX_MSG) {
        size_t dlen = (size_t)(3 + rlen) + (size_t)payload.len;
        uint8_t stack_pkt[4096];
        uint8_t *pkt = stack_pkt;
        if (dlen > sizeof(stack_pkt)) {
            pkt = (uint8_t *)malloc(dlen);
            if (!pkt) return sent_local;
        }
        pkt[0] = (uint8_t)((rlen >> 8) & 0xffu);
        pkt[1] = (uint8_t)(rlen & 0xffu);
        pkt[2] = op;
        memcpy(pkt + 3, room.data, rlen);
        if (payload.len > 0) memcpy(pkt + 3 + rlen, payload.data, (size_t)payload.len);
        for (int32_t w = 0; w < tls_bus_n; w++) {
            int tx = tls_bus_tx[w];
            if (tx >= 0) {
                ssize_t rc = send(tx, pkt, dlen, MSG_NOSIGNAL);
                (void)rc;
            }
        }
        if (pkt != stack_pkt) free(pkt);
    }
    return sent_local;
}

static void honk_sig_handler(int sig) {
    if (sig == SIGINT) {
        if (g_sigint_count < 2) g_sigint_count++;
    } else {
        g_sigterm_flag = 1;
    }
    if (g_parent_pid == 0) {
        honk_shm_t *shm = atomic_load_explicit(&g_shm_ptr, memory_order_acquire);
        if (shm) atomic_store_explicit(&shm->draining, 1, memory_order_relaxed);
    }
}

static void install_signal_handlers(void) {
    int expected = 0;
    if (!atomic_compare_exchange_strong(&g_sig_installed, &expected, 1)) {
        return;
    }
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = honk_sig_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* no SA_RESTART: wake epoll_wait with EINTR immediately */
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
}

void honk_note_db_open(int32_t delta) {
    atomic_fetch_add(&g_open_dbs, (int)delta);
}

static int64_t monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

int64_t honk_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

/* Per-request deadline & client-disconnect cancel context: the App DSL arms
 * it around each request from $HONK_REQUEST_TIMEOUT_MS and ctx.fd, or the app
 * calls honk::deadline(ms) / app.deadline(ms). Outbound shims in honk_sock_shim.c
 * weak-link these symbols to interrupt blocking poll()/connect()/sleep() at
 * the kernel level on deadline expiry, client disconnect, or SIGTERM. */
static __thread int64_t t_deadline_ms = 0;
static __thread int32_t t_request_timeout_ms = -1;
static __thread int32_t t_active_client_fd = -1;

void honk_set_request_timeout_ms(int32_t ms) {
    t_request_timeout_ms = ms;
}

void honk_deadline_begin(void) {
    if (t_request_timeout_ms > 0) {
        t_deadline_ms = honk_now_ns() / 1000000 + t_request_timeout_ms;
    }
}

void honk_deadline_begin_fd(int32_t fd) {
    t_active_client_fd = (fd >= 0 ? fd : -1);
    if (t_request_timeout_ms > 0) {
        t_deadline_ms = honk_now_ns() / 1000000 + t_request_timeout_ms;
    } else {
        t_deadline_ms = 0;
    }
}

void honk_deadline_end(void) {
    t_deadline_ms = 0;
    t_active_client_fd = -1;
}

void honk_deadline_set(int32_t ms) {
    t_deadline_ms = ms > 0 ? honk_now_ns() / 1000000 + ms : 0;
}

int64_t honk_deadline_remaining(int32_t fallback) {
    if (t_deadline_ms <= 0) return fallback;
    int64_t left = t_deadline_ms - honk_now_ns() / 1000000;
    if (left <= 0) return 0;
    return left < (int64_t)fallback ? left : (int64_t)fallback;
}

int32_t honk_deadline_exceeded(void) {
    return t_deadline_ms > 0 && honk_now_ns() / 1000000 >= t_deadline_ms;
}

int64_t honk_req_deadline_ms(void) {
    return t_deadline_ms > 0 ? t_deadline_ms : 0;
}

int32_t honk_req_client_fd(void) {
    return t_active_client_fd;
}

int32_t honk_client_disconnected(int32_t fd) {
    if (fd < 0) return 0;
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN | POLLRDHUP | POLLHUP | POLLERR;
    pfd.revents = 0;
    int rc;
    do {
        rc = poll(&pfd, 1, 0);
    } while (rc < 0 && errno == EINTR);
    if (rc <= 0) return 0;
    if (pfd.revents & (POLLRDHUP | POLLHUP | POLLERR | POLLNVAL)) return 1;
    if ((pfd.revents & POLLIN) && !tls_io_hooks) {
        uint8_t b = 0;
        ssize_t n = recv(fd, &b, 1, MSG_PEEK | MSG_DONTWAIT);
        if (n == 0) return 1;
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return 1;
    }
    return 0;
}

int32_t honk_req_cancelled(void) {
    if (honk_deadline_exceeded() || honk_should_stop()) return 1;
    if (t_active_client_fd >= 0 && honk_client_disconnected(t_active_client_fd)) return 1;
    return 0;
}

int64_t honk_unix_sec(void) {
    return (int64_t)time(NULL);
}
/* Single-shot log line to stdout (NDJSON access logs): one write() per call
 * in the common case so forked workers sharing stdout never interleave. */
void honk_log_line(sl_u8_shim data) {
    if (data.len <= 0) return;
    size_t off = 0;
    while (off < (size_t)data.len) {
        ssize_t n = write(STDOUT_FILENO, data.data + off, (size_t)data.len - off);
        if (n > 0) { off += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        return;
    }
}

static void update_tls_clock_and_date(void) {
    tls_now_ms = monotonic_ms();
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    if (ts.tv_sec != tls_last_sec) {
        tls_last_sec = ts.tv_sec;
        struct tm tm_val;
        gmtime_r(&tls_last_sec, &tm_val);
        strftime(tls_date_str, sizeof(tls_date_str), "%a, %d %b %Y %H:%M:%S GMT", &tm_val);
    }
}

static void close_conn_fd(int fd) {
    if (fd < 0 || fd >= HONK_MAX_FD || !tls_conns) return;
    honk_conn_t *c = &tls_conns[fd];
    if (!c->active) return;

    if (tls_epfd >= 0) {
        epoll_ctl(tls_epfd, EPOLL_CTL_DEL, fd, NULL);
    }
    if (tls_io_hooks && tls_io_hooks->on_close) {
        tls_io_hooks->on_close(fd);
    }
    close(fd);

    if (c->partial_rx) {
        free(c->partial_rx);
        c->partial_rx = NULL;
    }
    c->partial_rx_len = 0;
    c->partial_rx_cap = 0;

    if (c->pending_tx) {
        free(c->pending_tx);
        c->pending_tx = NULL;
    }
    c->pending_tx_off = 0;
    c->pending_tx_len = 0;
    c->pending_tx_cap = 0;

    /* Deterministic sendfile fd cleanup: every open is closed exactly once,
     * on completion (fast path / resume), error, timeout, or shutdown. */
    if (c->sendfile_remain > 0 && c->sendfile_fd >= 0) {
        close(c->sendfile_fd);
    }
    c->sendfile_fd = -1;
    c->sendfile_off = 0;
    c->sendfile_remain = 0;

    c->active = 0;
    c->close_after_tx = 0;
    c->stream_mode = 0;
    c->stream_closing = 0;
    c->stream_keepalive_ms = 0;
    c->stream_last_tx_ms = 0;
    c->fd = -1;
    c->epoll_events = 0;
    c->last_active_ms = 0;
    c->rx_start_ms = 0;
    if (c->ws_msg) {
        free(c->ws_msg);
        c->ws_msg = NULL;
    }
    c->ws_msg_len = 0;
    c->ws_msg_cap = 0;
    if (c->ws_aux) {
        free(c->ws_aux);
        c->ws_aux = NULL;
    }
    c->ws_aux_len = 0;
    c->ws_slot = -1;
    if (tls_ws_subs_len > 0) ws_sub_remove_fd(fd);
    if (tls_stream_subs_len > 0) stream_sub_remove_fd(fd);
    tls_active_conns--;
    honk_shm_t *shm = atomic_load_explicit(&g_shm_ptr, memory_order_acquire);
    if (shm) atomic_fetch_add_explicit(&shm->active_conns, -1, memory_order_relaxed);
}

static void mod_conn_epoll(honk_conn_t *c, uint32_t events) {
    if (!c->active || c->epoll_events == events) return;
    struct epoll_event ev;
    ev.events = events;
    ev.data.fd = c->fd;
    if (epoll_ctl(tls_epfd, EPOLL_CTL_MOD, c->fd, &ev) == 0) {
        c->epoll_events = events;
    }
}

/* Push file bytes via sendfile() until done or EAGAIN. fd is the socket.
 * Returns 1 if more remains (EPOLLOUT armed), 0 if complete (file_fd closed
 * here), -1 if the connection was closed on fatal error. */
static int sendfile_push(honk_conn_t *c) {
    while (c->sendfile_remain > 0) {
        if (tls_io_hooks) {
            /* Under TLS, kernel sendfile() cannot encrypt: pread + TLS send. */
            uint8_t fbuf[32768];
            size_t want = (size_t)c->sendfile_remain;
            if (want > sizeof(fbuf)) want = sizeof(fbuf);
            ssize_t nr = pread(c->sendfile_fd, fbuf, want, (off_t)c->sendfile_off);
            if (nr <= 0) {
                if (nr < 0 && errno == EINTR) continue;
                close_conn_fd(c->fd);
                return -1;
            }
            ssize_t nw = tls_io_hooks->on_send(c->fd, fbuf, (size_t)nr);
            if (nw > 0) {
                c->sendfile_off += (int64_t)nw;
                c->sendfile_remain -= (int64_t)nw;
                c->last_active_ms = tls_now_ms;
                continue;
            }
            if (nw < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                mod_conn_epoll(c, EPOLLIN | EPOLLOUT | EPOLLRDHUP);
                return 1;
            }
            close_conn_fd(c->fd);
            return -1;
        }
        off_t off = (off_t)c->sendfile_off;
        /* Cap single calls at 1 MiB so one huge file cannot monopolize a turn. */
        size_t chunk = (size_t)c->sendfile_remain;
        if (chunk > (size_t)1048576) chunk = (size_t)1048576;
        ssize_t n = sendfile(c->fd, c->sendfile_fd, &off, chunk);
        if (n > 0) {
            c->sendfile_off += (int64_t)n;
            c->sendfile_remain -= (int64_t)n;
            c->last_active_ms = tls_now_ms;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            mod_conn_epoll(c, EPOLLIN | EPOLLOUT | EPOLLRDHUP);
            return 1;
        }
        /* n == 0 (truncated?) or fatal error: close everything cleanly. */
        close_conn_fd(c->fd);
        return -1;
    }
    close(c->sendfile_fd);
    c->sendfile_fd = -1;
    c->sendfile_off = 0;
    c->sendfile_remain = 0;
    return 0;
}

/* Attempt to drain pending_tx on EPOLLOUT or after queuing, then resume any
 * active sendfile (headers always precede file bytes on the wire).
 * Returns 0 if connection remains open, -1 if connection was closed. */
static int flush_pending_tx(int fd) {
    if (fd < 0 || fd >= HONK_MAX_FD || !tls_conns) return -1;
    honk_conn_t *c = &tls_conns[fd];
    if (!c->active) return -1;

    while (c->pending_tx && c->pending_tx_off < c->pending_tx_len) {
        size_t rem = c->pending_tx_len - c->pending_tx_off;
        ssize_t n = tls_io_hooks
            ? tls_io_hooks->on_send(fd, c->pending_tx + c->pending_tx_off, rem)
            : send(fd, c->pending_tx + c->pending_tx_off, rem, MSG_NOSIGNAL);
        if (n > 0) {
            c->pending_tx_off += (size_t)n;
            c->last_active_ms = tls_now_ms;
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            if (errno == EINTR) continue;
            mod_conn_epoll(c, EPOLLIN | EPOLLOUT | EPOLLRDHUP);
            return 0;
        }
        close_conn_fd(fd);
        return -1;
    }

    if (c->pending_tx) {
        free(c->pending_tx);
        c->pending_tx = NULL;
        c->pending_tx_off = 0;
        c->pending_tx_len = 0;
        c->pending_tx_cap = 0;
    }

    /* Headers fully flushed: resume file bytes, if any. */
    if (c->sendfile_remain > 0) {
        int r = sendfile_push(c);
        if (r != 0) return r;   /* 1 = armed for EPOLLOUT, -1 = closed */
    }

    if (c->close_after_tx || c->stream_closing) {
        close_conn_fd(fd);
        return -1;
    }

    mod_conn_epoll(c, EPOLLIN | EPOLLRDHUP);
    return 0;
}

int32_t honk_stream_push(int32_t fd, sl_u8_shim data);
void honk_stream_close(int32_t fd);

static void sweep_timeouts(void) {
    if (!tls_conns || tls_active_conns <= 0) return;
    for (int fd = 0; fd <= tls_max_fd_seen; fd++) {
        honk_conn_t *c = &tls_conns[fd];
        if (!c->active) continue;

        if (c->stream_mode != 0) {
            if (!c->stream_closing && c->stream_mode == 2 && c->stream_keepalive_ms > 0) {
                if (tls_now_ms - c->stream_last_tx_ms >= (int64_t)c->stream_keepalive_ms) {
                    static const char ka[] = ": keepalive\n\n";
                    sl_u8_shim ka_sl;
                    ka_sl.data = (uint8_t *)ka;
                    ka_sl.len = (int64_t)(sizeof(ka) - 1);
                    honk_stream_push(fd, ka_sl);
                }
                if (c->active) continue;
            }
            if (!c->active) continue;
            if (tls_idle_timeout_ms > 0 &&
                (tls_now_ms - c->last_active_ms >= (int64_t)tls_idle_timeout_ms)) {
                tls_timed_out_conns++;
                honk_shm_t *shm = atomic_load_explicit(&g_shm_ptr, memory_order_acquire);
                if (shm) atomic_fetch_add_explicit(&shm->timed_out_conns, 1, memory_order_relaxed);
                close_conn_fd(fd);
            }
            continue;
        }

        int timed_out = 0;
        if (tls_idle_timeout_ms > 0 &&
            (tls_now_ms - c->last_active_ms >= (int64_t)tls_idle_timeout_ms)) {
            timed_out = 1;
        } else if (tls_header_timeout_ms > 0 && c->rx_start_ms > 0 &&
                   (tls_now_ms - c->rx_start_ms >= (int64_t)tls_header_timeout_ms)) {
            timed_out = 1;
        }

        if (timed_out) {
            tls_timed_out_conns++;
            honk_shm_t *shm = atomic_load_explicit(&g_shm_ptr, memory_order_acquire);
            if (shm) atomic_fetch_add_explicit(&shm->timed_out_conns, 1, memory_order_relaxed);
            close_conn_fd(fd);
        }
    }
}

void honk_set_timeouts(int32_t idle_timeout_ms, int32_t header_timeout_ms) {
    tls_idle_timeout_ms = idle_timeout_ms;
    tls_header_timeout_ms = header_timeout_ms;
}

/* Raise/lower the default 1 MiB per-request caps (clamped to 1 KiB..64 MiB). */
void honk_set_max_body_size(int64_t n) {
    if (n < 1024) n = 1024;
    if (n > HONK_MAX_BODY_CEIL) n = HONK_MAX_BODY_CEIL;
    atomic_store_explicit(&g_max_body_size, n, memory_order_relaxed);
}

void honk_set_max_pending_tx(int64_t n) {
    if (n < 4096) n = 4096;
    if (n > HONK_MAX_PENDING_CEIL) n = HONK_MAX_PENDING_CEIL;
    atomic_store_explicit(&g_max_pending_tx, n, memory_order_relaxed);
}

int64_t honk_get_max_body_size(void) {
    return max_body_size();
}

int64_t honk_get_max_pending_tx(void) {
    return max_pending_tx();
}

static const char *honk_resolve_bind(void) {
    if (g_bind_spec[0] != '\0') return g_bind_spec;
    const char *env = getenv("HONK_BIND");
    if (env && env[0] != '\0') return env;
    return "::";
}

void honk_set_bind(sl_u8_shim spec) {
    size_t n = (size_t)spec.len < sizeof(g_bind_spec) - 1
        ? (size_t)spec.len : sizeof(g_bind_spec) - 1;
    memcpy(g_bind_spec, spec.data, n);
    g_bind_spec[n] = '\0';
}

/* Bind+listen a Unix socket path (stale S_ISSOCK files unlinked, regular
 * files never touched; 0660 perms). Idempotent for the same live path. */
static int honk_unix_bind_inner(const char *path) {
    if (!path || !path[0]) return -1;
    size_t plen = strlen(path);
    if (plen >= sizeof(((struct sockaddr_un *)0)->sun_path)) return -1;
    if (g_unix_listen_fd >= 0 && strcmp(g_unix_path, path) == 0) return 0;
    const char *inh = getenv("HONK_INHERIT_UNIX_FD");
    if (inh && inh[0] != '\0') {
        char *end = NULL;
        long ifd = strtol(inh, &end, 10);
        if (end && *end == '\0' && ifd >= 0 && ifd <= INT_MAX) {
            struct stat ist;
            if (fstat((int)ifd, &ist) == 0 && S_ISSOCK(ist.st_mode)) {
                int fl = fcntl((int)ifd, F_GETFD);
                if (fl >= 0) fcntl((int)ifd, F_SETFD, fl | FD_CLOEXEC);
                if (g_unix_listen_fd >= 0 && g_unix_listen_fd != (int)ifd) {
                    close(g_unix_listen_fd);
                }
                g_unix_listen_fd = (int)ifd;
                snprintf(g_unix_path, sizeof(g_unix_path), "%s", path);
                g_unix_owner_pid = getpid();
                unsetenv("HONK_INHERIT_UNIX_FD");
                return 0;
            }
        }
        unsetenv("HONK_INHERIT_UNIX_FD");
    }
    struct stat st;
    if (lstat(path, &st) == 0) {
        if (!S_ISSOCK(st.st_mode)) return -1;
        unlink(path);
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, plen + 1);
    socklen_t alen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + plen + 1);
    if (bind(fd, (struct sockaddr *)&addr, alen) < 0) {
        close(fd);
        return -1;
    }
    /* NOTE: fchmod() on the fd is a no-op for socket files on Linux; the
     * path-based chmod() below is what actually sets 0660. */
    if (chmod(path, 0660) < 0 || listen(fd, 4096) < 0) {
        close(fd);
        unlink(path);
        return -1;
    }
    if (g_unix_listen_fd >= 0) close(g_unix_listen_fd);
    g_unix_listen_fd = fd;
    snprintf(g_unix_path, sizeof(g_unix_path), "%s", path);
    g_unix_owner_pid = getpid();
    return 0;
}

int32_t honk_unix_listen(sl_u8_shim path) {
    char buf[108];
    if (path.len <= 0 || path.len >= (int64_t)sizeof(buf)) return -1;
    memcpy(buf, path.data, (size_t)path.len);
    buf[path.len] = '\0';
    return (int32_t)honk_unix_bind_inner(buf);
}

/* Create a bound+listening TCP fd for a spec: "0.0.0.0"/"127.0.0.1" (v4),
 * "::"/"::1"/v6-literal (v6, dual-stack unless "v6only:" prefixed).
 * Wildcard "::" falls back to v4 on kernels without AF_INET6. */
static int make_tcp_listener(const char *spec, int port) {
    int v6only = 0;
    if (strncmp(spec, "v6only:", 7) == 0) {
        v6only = 1;
        spec += 7;
    }
    int is_v6 = (strchr(spec, ':') != NULL);
    if (!is_v6) {
        struct in_addr a4;
        if (inet_pton(AF_INET, spec, &a4) != 1) return -1;
        int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        if (fd < 0) return -1;
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr = a4;
        addr.sin_port = htons((uint16_t)port);
        if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
            listen(fd, 4096) < 0) {
            close(fd);
            return -1;
        }
        return fd;
    }
    struct in6_addr a6;
    if (inet_pton(AF_INET6, spec, &a6) != 1) return -1;
    int fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        if ((errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT) &&
            IN6_IS_ADDR_UNSPECIFIED(&a6)) {
            return make_tcp_listener("0.0.0.0", port);
        }
        return -1;
    }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    int off = v6only ? 1 : 0;
    if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off)) < 0) {
        close(fd);
        return -1;
    }
    struct sockaddr_in6 addr6;
    memset(&addr6, 0, sizeof(addr6));
    addr6.sin6_family = AF_INET6;
    addr6.sin6_addr = a6;
    addr6.sin6_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&addr6, sizeof(addr6)) < 0 ||
        listen(fd, 4096) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int32_t honk_worker_init(int32_t port) {
    install_signal_handlers();
    tls_should_stop = 0;
    tls_term_draining = 0;
    tls_term_deadline_ms = 0;
    /* Multi-worker apps configure limits through the environment (each fork inherits it). */
    const char *mb_env = getenv("HONK_MAX_BODY_SIZE");
    if (mb_env && mb_env[0]) honk_set_max_body_size(strtoll(mb_env, NULL, 10));
    const char *mt_env = getenv("HONK_MAX_PENDING_TX");
    if (mt_env && mt_env[0]) honk_set_max_pending_tx(strtoll(mt_env, NULL, 10));
    const char *rt_env = getenv("HONK_REQUEST_TIMEOUT_MS");
    if (rt_env && rt_env[0]) honk_set_request_timeout_ms((int32_t)strtol(rt_env, NULL, 10));
    honk_shm_t *shm = honk_shm_ensure();
    if (!tls_conns) {
        /* calloc zeroes all slots lazily without faulting untouched pages */
        tls_conns = (honk_conn_t *)calloc(HONK_MAX_FD, sizeof(honk_conn_t));
        if (!tls_conns) return -1;
    }

    /* Bind spec: explicit honk_set_bind, else $HONK_BIND, else dual-stack "::".
     * Unix sockets reuse the pre-fork listener shared by all workers. */
    const char *spec = honk_resolve_bind();
    int fd = -1;
    if (strncmp(spec, "unix:", 5) == 0) {
        if (g_inherited_listen_fd >= 0) {
            close(g_inherited_listen_fd);
            g_inherited_listen_fd = -1;
        }
        if (g_sup_ctl_tx >= 0) {
            close(g_sup_ctl_tx);
            g_sup_ctl_tx = -1;
        }
        if (g_unix_listen_fd < 0) {
            if (g_num_children > 0 || g_parent_pid != 0) {
                fprintf(stderr, "honk: unix bind requires honk_set_bind() before fork; "
                                "use honk::listen_at*() or set $HONK_BIND\n");
                fflush(stderr);
                return -1;
            }
            pthread_mutex_lock(&g_unix_bind_mtx);
            int brc = 0;
            if (g_unix_listen_fd < 0) brc = honk_unix_bind_inner(spec + 5);
            pthread_mutex_unlock(&g_unix_bind_mtx);
            if (brc < 0) return -1;
        }
        fd = g_unix_listen_fd;
    } else {
        if (g_inherited_listen_fd >= 0) {
            fd = g_inherited_listen_fd;
            g_inherited_listen_fd = -1;
        } else {
            fd = make_tcp_listener(spec, (int)port);
            if (fd < 0) {
                if (g_sup_ctl_tx >= 0) {
                    close(g_sup_ctl_tx);
                    g_sup_ctl_tx = -1;
                }
                return -1;
            }
            if (g_sup_ctl_tx >= 0) {
                int32_t slot_msg = tls_worker_id;
                struct iovec iov = { .iov_base = &slot_msg, .iov_len = sizeof(slot_msg) };
                union {
                    char buf[CMSG_SPACE(sizeof(int))];
                    struct cmsghdr align;
                } ctrl;
                memset(&ctrl, 0, sizeof(ctrl));
                struct msghdr msg;
                memset(&msg, 0, sizeof(msg));
                msg.msg_iov = &iov;
                msg.msg_iovlen = 1;
                msg.msg_control = ctrl.buf;
                msg.msg_controllen = sizeof(ctrl.buf);
                struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
                cmsg->cmsg_level = SOL_SOCKET;
                cmsg->cmsg_type = SCM_RIGHTS;
                cmsg->cmsg_len = CMSG_LEN(sizeof(int));
                memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));
                ssize_t sr;
                do { sr = sendmsg(g_sup_ctl_tx, &msg, MSG_NOSIGNAL); } while (sr < 0 && errno == EINTR);
            }
        }
        if (g_sup_ctl_tx >= 0) {
            close(g_sup_ctl_tx);
            g_sup_ctl_tx = -1;
        }
    }

    int epfd = epoll_create1(0);
    if (epfd < 0) {
        close(fd);
        return -1;
    }

    struct epoll_event ev;
    ev.events = EPOLLIN;
    ev.data.fd = fd;
    epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev);

    if (tls_bus_rx >= 0) {
        struct epoll_event bev;
        bev.events = EPOLLIN;
        bev.data.fd = tls_bus_rx;
        epoll_ctl(epfd, EPOLL_CTL_ADD, tls_bus_rx, &bev);
    }

    tls_listen_fd = fd;
    tls_epfd = epfd;
    tls_active_conns = 0;
    tls_max_fd_seen = 0;
    tls_accepted_total = 0;
    tls_rejected_conns = 0;
    tls_timed_out_conns = 0;
    update_tls_clock_and_date();
    tls_last_sweep_ms = tls_now_ms;
    atomic_fetch_add_explicit(&g_active_workers, 1, memory_order_acq_rel);
    if (shm) {
        if (!g_fork_initialized) {
            atomic_fetch_add_explicit(&shm->workers_count, 1, memory_order_acq_rel);
        }
        if (!tls_counted_ready) {
            atomic_fetch_add_explicit(&shm->workers_ready, 1, memory_order_acq_rel);
            tls_counted_ready = 1;
        }
    }
    if (g_ready_pipe_fd >= 0) {
        uint8_t b = 1;
        ssize_t wr;
        do { wr = write(g_ready_pipe_fd, &b, 1); } while (wr < 0 && errno == EINTR);
        close(g_ready_pipe_fd);
        g_ready_pipe_fd = -1;
    }
    return 0;
}

static void honk_sd_notify(const char *state);

void honk_worker_shutdown(void) {
    honk_sd_notify("STOPPING=1\n");
    honk_shm_t *shm_start = atomic_load_explicit(&g_shm_ptr, memory_order_acquire);
    if (shm_start && g_parent_pid == 0) {
        atomic_store_explicit(&shm_start->draining, 1, memory_order_release);
    }
    if (g_is_fork_parent && g_num_children > 0) {
        for (int32_t i = 0; i < g_num_children; i++) {
            if (g_child_pids[i] > 0) {
                kill(g_child_pids[i], SIGTERM);
            }
        }
    }
    /* Unix-socket owner unlinks the path; children inherit the fd and skip.
     * Accepted connections survive (fd-based); only new connects stop. */
    if (g_unix_path[0] != '\0' && getpid() == g_unix_owner_pid) {
        unlink(g_unix_path);
        g_unix_path[0] = '\0';
    }
    if (tls_listen_fd >= 0) {
        if (tls_epfd >= 0) {
            epoll_ctl(tls_epfd, EPOLL_CTL_DEL, tls_listen_fd, NULL);
        }
        if (tls_listen_fd == g_unix_listen_fd) g_unix_listen_fd = -1;
        close(tls_listen_fd);
        tls_listen_fd = -1;
    }
    if (tls_conns) {
        int draining = 0;
        update_tls_clock_and_date();
        for (int fd = 0; fd <= tls_max_fd_seen; fd++) {
            honk_conn_t *c = &tls_conns[fd];
            if (!c->active) continue;
            if (c->stream_mode != 0 && !c->stream_closing) {
                c->stream_closing = 1;
                if (tls_stream_subs_len > 0) stream_sub_remove_fd(fd);
                if (g_sigint_count < 2) {
                    static const char eof_chunk[] = "0\r\n\r\n";
                    sl_u8_shim esl;
                    esl.data = (uint8_t *)eof_chunk;
                    esl.len = 5;
                    if (honk_send(fd, esl) < 0 || !c->active) {
                        continue;
                    }
                }
            }
            int has_tx = (c->pending_tx && c->pending_tx_off < c->pending_tx_len) ||
                         c->sendfile_remain > 0;
            if (has_tx && g_sigint_count < 2 && tls_epfd >= 0) {
                c->close_after_tx = 1;
                mod_conn_epoll(c, EPOLLOUT | EPOLLRDHUP);
                flush_pending_tx(fd);
                if (c->active) draining++;
            } else {
                close_conn_fd(fd);
            }
        }
        int32_t drain_ms = resolve_drain_ms();
        if (draining > 0 && drain_ms > 0 && tls_epfd >= 0 && g_sigint_count < 2) {
            int64_t deadline_ms = monotonic_ms() + (int64_t)drain_ms;
            while (tls_active_conns > 0 && g_sigint_count < 2) {
                int64_t rem = deadline_ms - monotonic_ms();
                if (rem <= 0) break;
                int wait_ms = (int)(rem > 50 ? 50 : rem);
                int n = epoll_wait(tls_epfd, tls_events, HONK_MAX_EVENTS, wait_ms);
                update_tls_clock_and_date();
                if (n < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                for (int i = 0; i < n; i++) {
                    int fd = tls_events[i].data.fd;
                    uint32_t ev = tls_events[i].events;
                    if (fd < 0 || fd >= HONK_MAX_FD || !tls_conns[fd].active) continue;
                    if ((ev & EPOLLERR) || ((ev & (EPOLLHUP | EPOLLRDHUP)) && !(ev & EPOLLOUT))) {
                        close_conn_fd(fd);
                    } else {
                        flush_pending_tx(fd);
                    }
                }
            }
        }
        for (int fd = 0; fd <= tls_max_fd_seen; fd++) {
            if (tls_conns[fd].active) {
                close_conn_fd(fd);
            }
        }
        free(tls_conns);
        tls_conns = NULL;
    }
    if (tls_bus_rx >= 0) {
        if (tls_epfd >= 0) epoll_ctl(tls_epfd, EPOLL_CTL_DEL, tls_bus_rx, NULL);
        close(tls_bus_rx);
        tls_bus_rx = -1;
    }
    for (int32_t w = 0; w < tls_bus_n; w++) {
        if (tls_bus_tx[w] >= 0) {
            close(tls_bus_tx[w]);
            tls_bus_tx[w] = -1;
        }
    }
    tls_bus_n = 0;
    if (tls_ws_subs) {
        free(tls_ws_subs);
        tls_ws_subs = NULL;
    }
    tls_ws_subs_len = 0;
    tls_ws_subs_cap = 0;
    if (tls_stream_subs) {
        free(tls_stream_subs);
        tls_stream_subs = NULL;
    }
    tls_stream_subs_len = 0;
    tls_stream_subs_cap = 0;
    if (tls_epfd >= 0) {
        close(tls_epfd);
        tls_epfd = -1;
    }
    if (tls_rl_table) {
        free(tls_rl_table);
        tls_rl_table = NULL;
    }
    if (tls_io_hooks && tls_io_hooks->on_shutdown) {
        tls_io_hooks->on_shutdown();
    }
    tls_io_hooks = NULL;
    if (shm_start) {
        if (!g_fork_initialized) {
            atomic_fetch_add_explicit(&shm_start->workers_count, -1, memory_order_acq_rel);
        }
        if (tls_counted_ready) {
            atomic_fetch_add_explicit(&shm_start->workers_ready, -1, memory_order_acq_rel);
            tls_counted_ready = 0;
        }
    }
    int prev_workers = atomic_fetch_add_explicit(&g_active_workers, -1, memory_order_acq_rel);
    if (prev_workers <= 1) {
        if (prev_workers < 1) atomic_store_explicit(&g_active_workers, 0, memory_order_release);
        if (!g_is_fork_parent) {
            honk_shm_unmap();
        }
    }
}

/* --- systemd sd_notify (zero dependency: raw AF_UNIX SOCK_DGRAM) --- */
static __thread int t_sd_ready = 0;
static __thread int64_t t_sd_last_wd_ms = 0;

static void honk_sd_notify(const char *state) {
    const char *sock = getenv("NOTIFY_SOCKET");
    if (!sock || !sock[0]) return;
    size_t len = strlen(sock);
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    socklen_t alen;
    if (sock[0] == '@') {
        /* Abstract namespace: leading NUL, address length excludes the terminator. */
        if (len + 1 > sizeof(sa.sun_path)) return;
        sa.sun_path[0] = '\0';
        memcpy(sa.sun_path + 1, sock + 1, len - 1);
        alen = (socklen_t)(sizeof(sa) - sizeof(sa.sun_path) + len);
    } else {
        if (len >= sizeof(sa.sun_path)) return;
        memcpy(sa.sun_path, sock, len + 1);
        alen = (socklen_t)(sizeof(sa) - sizeof(sa.sun_path) + len + 1);
    }
    int nfd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (nfd < 0) return;
    (void)sendto(nfd, state, strlen(state), MSG_NOSIGNAL, (struct sockaddr *)&sa, alen);
    close(nfd);
}

static void honk_sd_ready(void) {
    if (t_sd_ready) return;
    honk_sd_notify("READY=1\n");
    t_sd_ready = 1;
}

static void honk_sd_watchdog(void) {
    const char *wd = getenv("WATCHDOG_USEC");
    if (!wd || !wd[0]) return;
    long long usec = strtoll(wd, NULL, 10);
    if (usec <= 0) return;
    int64_t now = honk_now_ns() / 1000000;
    int64_t interval = usec / 2000; /* ping at half the watchdog interval */
    if (interval < 1) interval = 1;
    if (t_sd_last_wd_ms == 0 || now - t_sd_last_wd_ms >= interval) {
        honk_sd_notify("WATCHDOG=1\n");
        t_sd_last_wd_ms = now;
    }
}

static void accept_pending_conns(void) {
    if (tls_listen_fd < 0) return;
    for (;;) {
        struct sockaddr_storage caddr;
        socklen_t clen = sizeof(caddr);
        int cfd = accept4(tls_listen_fd, (struct sockaddr *)&caddr, &clen, SOCK_NONBLOCK);
        if (cfd < 0) break;

        /* Requirement F: cleanly reject connections exceeding 4096 cap */
        if (tls_active_conns >= HONK_MAX_CONNS || cfd >= HONK_MAX_FD) {
            close(cfd);
            tls_rejected_conns++;
            honk_shm_t *shm = atomic_load_explicit(&g_shm_ptr, memory_order_acquire);
            if (shm) atomic_fetch_add_explicit(&shm->rejected_conns, 1, memory_order_relaxed);
            continue;
        }

        int one = 1;
        setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

        if (tls_io_hooks && tls_io_hooks->on_accept(cfd) < 0) {
            close(cfd);
            continue;
        }

        honk_conn_t *c = &tls_conns[cfd];
        c->fd = cfd;
        c->active = 1;
        c->close_after_tx = 0;
        c->stream_mode = 0;
        c->stream_closing = 0;
        c->stream_keepalive_ms = 0;
        c->stream_last_tx_ms = 0;
        c->peer_ip_str[0] = '\0';
        if (caddr.ss_family == AF_INET) {
            struct sockaddr_in *a4 = (struct sockaddr_in *)&caddr;
            inet_ntop(AF_INET, &a4->sin_addr, c->peer_ip_str, sizeof(c->peer_ip_str));
        } else if (caddr.ss_family == AF_INET6) {
            struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&caddr;
            if (IN6_IS_ADDR_V4MAPPED(&a6->sin6_addr)) {
                /* Backward compat: plain dotted IPv4, never ::ffff:a.b.c.d. */
                inet_ntop(AF_INET, a6->sin6_addr.s6_addr + 12,
                          c->peer_ip_str, sizeof(c->peer_ip_str));
            } else {
                inet_ntop(AF_INET6, &a6->sin6_addr,
                          c->peer_ip_str, sizeof(c->peer_ip_str));
            }
        } else if (caddr.ss_family == AF_UNIX) {
            memcpy(c->peer_ip_str, "unix", 5);
        }
        c->epoll_events = EPOLLIN | EPOLLRDHUP;
        c->partial_rx = NULL;
        c->partial_rx_len = 0;
        c->partial_rx_cap = 0;
        c->pending_tx = NULL;
        c->pending_tx_off = 0;
        c->pending_tx_len = 0;
        c->pending_tx_cap = 0;
        c->sendfile_fd = -1;
        c->sendfile_off = 0;
        c->sendfile_remain = 0;
        c->ws_slot = -1;
        c->ws_msg = NULL;
        c->ws_msg_len = 0;
        c->ws_msg_cap = 0;
        c->ws_aux = NULL;
        c->ws_aux_len = 0;
        c->last_active_ms = tls_now_ms;
        c->rx_start_ms = 0;

        tls_active_conns++;
        tls_accepted_total++;
        {
            honk_shm_t *shm = atomic_load_explicit(&g_shm_ptr, memory_order_acquire);
            if (shm) {
                atomic_fetch_add_explicit(&shm->active_conns, 1, memory_order_relaxed);
                atomic_fetch_add_explicit(&shm->accepted_total, 1, memory_order_relaxed);
            }
        }
        if (cfd > tls_max_fd_seen) tls_max_fd_seen = cfd;

        struct epoll_event cev;
        cev.events = c->epoll_events;
        cev.data.fd = cfd;
        epoll_ctl(tls_epfd, EPOLL_CTL_ADD, cfd, &cev);
    }
}

static void close_active_streams_on_drain(void) {
    if (!tls_conns || tls_active_conns <= 0) return;
    for (int fd = 0; fd <= tls_max_fd_seen; fd++) {
        honk_conn_t *c = &tls_conns[fd];
        if (c->active && c->stream_mode != 0 && !c->stream_closing) {
            honk_stream_close(fd);
        }
    }
}

static void begin_sigterm_drain(void) {
    if (tls_term_draining || g_sigterm_flag == 0 || tls_should_stop || g_sigint_count > 0) return;
    tls_term_draining = 1;
    int32_t dms = resolve_drain_ms();
    tls_term_deadline_ms = monotonic_ms() + (dms > 0 ? (int64_t)dms : 0);
    if (tls_listen_fd >= 0) {
        if (tls_epfd >= 0) {
            epoll_ctl(tls_epfd, EPOLL_CTL_DEL, tls_listen_fd, NULL);
        }
        if (tls_listen_fd == g_unix_listen_fd) g_unix_listen_fd = -1;
        close(tls_listen_fd);
        tls_listen_fd = -1;
    }
    close_active_streams_on_drain();
}

int32_t honk_wait(int32_t *out_fds, uint8_t *out_date29, int32_t timeout_ms) {
    honk_sd_ready();
    honk_sd_watchdog();
    if (g_sigterm_flag != 0 && !tls_term_draining && !tls_should_stop && g_sigint_count == 0) {
        begin_sigterm_drain();
    }
    if (tls_term_draining) {
        close_active_streams_on_drain();
        int64_t rem = tls_term_deadline_ms - monotonic_ms();
        if (tls_active_conns <= 0 || rem <= 0) {
            update_tls_clock_and_date();
            memcpy(out_date29, tls_date_str, 29);
            return 0;
        }
        if (timeout_ms > (int32_t)rem) timeout_ms = (int32_t)rem;
        if (timeout_ms > 20) timeout_ms = 20;
    }
    int nfds = epoll_wait(tls_epfd, tls_events, HONK_MAX_EVENTS, (int)timeout_ms);
    if (g_sigterm_flag != 0 && !tls_term_draining && !tls_should_stop && g_sigint_count == 0) {
        begin_sigterm_drain();
        if (nfds <= 0 && tls_active_conns > 0 && monotonic_ms() < tls_term_deadline_ms) {
            nfds = epoll_wait(tls_epfd, tls_events, HONK_MAX_EVENTS, 10);
        }
    }
    update_tls_clock_and_date();
    memcpy(out_date29, tls_date_str, 29);

    if (nfds < 0) {
        if (errno == EINTR) {
            nfds = 0;
        } else {
            return -1;
        }
    }

    int32_t ready_count = 0;
    for (int i = 0; i < nfds; i++) {
        int fd = tls_events[i].data.fd;
        uint32_t ev = tls_events[i].events;

        if (tls_bus_rx >= 0 && fd == tls_bus_rx) {
            ws_bus_drain();
            continue;
        }

        if (fd == tls_listen_fd) {
            accept_pending_conns();
            continue;
        }

        if (fd < 0 || fd >= HONK_MAX_FD || !tls_conns[fd].active) continue;

        if (ev & EPOLLERR) {
            close_conn_fd(fd);
            continue;
        }

        int had_tx = (tls_conns[fd].pending_tx &&
                      tls_conns[fd].pending_tx_off < tls_conns[fd].pending_tx_len) ||
                     tls_conns[fd].sendfile_remain > 0;
        if (ev & EPOLLOUT) {
            if (flush_pending_tx(fd) < 0) continue;
        }

        if (tls_conns[fd].stream_mode != 0) {
            if (ev & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) {
                uint8_t probe[256];
                int closed = 0;
                for (int k = 0; k < 16; k++) {
                    ssize_t rn = tls_io_hooks
                        ? tls_io_hooks->on_recv(fd, probe, sizeof(probe))
                        : recv(fd, probe, sizeof(probe), 0);
                    if (rn > 0) continue;
                    if (rn == 0) {
                        closed = 1;
                        break;
                    }
                    if (errno == EINTR) continue;
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        if (ev & EPOLLHUP) closed = 1;
                        break;
                    }
                    closed = 1;
                    break;
                }
                if (closed) {
                    close_conn_fd(fd);
                }
            }
            continue;
        }

        if ((ev & EPOLLIN) || (tls_io_hooks && (ev & EPOLLOUT) && !had_tx)) {
            out_fds[ready_count++] = (int32_t)fd;
        } else if (ev & (EPOLLHUP | EPOLLRDHUP)) {
            close_conn_fd(fd);
        }
    }

    /* Periodic timeout sweep (every 50 ms or when epoll_wait times out) */
    if (nfds == 0 || (tls_now_ms - tls_last_sweep_ms >= 50)) {
        tls_last_sweep_ms = tls_now_ms;
        sweep_timeouts();
    }

    return ready_count;
}

/* Read available bytes from fd into Goose's scoped rx_buf: u8[>..]& via honk_rref.h.
 * Returns:
 *   > 0 : total bytes in rx_buf (stashed partial_rx + newly received bytes)
 *     0 : EAGAIN / EWOULDBLOCK (no new bytes; rx_buf is reset to empty)
 *    -1 : EOF or error (connection closed; rx_buf is reset to empty)
 */
int32_t honk_conn_read(int32_t fd, gs_rref rx_buf) {
    honk_rref_reset(rx_buf);
    if (fd < 0 || fd >= HONK_MAX_FD || !tls_conns || !tls_conns[fd].active) {
        return -1;
    }

    honk_conn_t *c = &tls_conns[fd];
    if (c->partial_rx_len > 0) {
        honk_rref_append(rx_buf, c->partial_rx, (int64_t)c->partial_rx_len);
    }

    int64_t total_new = 0;
    for (;;) {
        ssize_t n = tls_io_hooks
            ? tls_io_hooks->on_recv(fd, honk_rref_write_ptr(rx_buf), HONK_RECV_CHUNK)
            : recv(fd, honk_rref_write_ptr(rx_buf), HONK_RECV_CHUNK, 0);
        if (n > 0) {
            honk_rref_commit(rx_buf, (int64_t)n);
            total_new += (int64_t)n;
            /* Fast path: for plain TCP, n < HONK_RECV_CHUNK means socket drained;
             * under TLS, keep draining until WANT_READ so buffered records flush. */
            if ((!tls_io_hooks && n < HONK_RECV_CHUNK) ||
                honk_rref_len(rx_buf) >= (max_partial_rx() + HONK_RECV_CHUNK)) {
                break;
            }
            continue;
        }
        if (n == 0) {
            if (total_new > 0) {
                break;
            }
            honk_rref_reset(rx_buf);
            close_conn_fd(fd);
            return -1;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (total_new == 0) {
                /* No new bytes read: roll back any prepended partial_rx so stk->top == hdr->base */
                honk_rref_reset(rx_buf);
                return 0;
            }
            break;
        }
        /* Fatal recv error (ECONNRESET, etc.): reset stack top and close */
        honk_rref_reset(rx_buf);
        close_conn_fd(fd);
        return -1;
    }

    /* New bytes arrived: free stashed partial_rx if one existed */
    if (c->partial_rx) {
        free(c->partial_rx);
        c->partial_rx = NULL;
        c->partial_rx_len = 0;
        c->partial_rx_cap = 0;
    }
    c->last_active_ms = tls_now_ms;
    return (int32_t)honk_rref_len(rx_buf);
}
/* Claim fd for non-blocking WebSockets: Goose owns slot SI (its fixed pool),
 * the C conn records it as source of truth (stale Goose slots revalidate). */
void honk_ws_upgrade(int32_t fd, int32_t slot) {
    if (fd < 0 || fd >= HONK_MAX_FD || !tls_conns || !tls_conns[fd].active) return;
    if (slot < 0) return;
    tls_conns[fd].ws_slot = slot;
}

/* Goose slot index for fd, or -1 when the conn is plain HTTP/dead.
 * Doubles as the upgraded check for the serve loop branch. */
int32_t honk_conn_ws_slot(int32_t fd) {
    if (fd < 0 || fd >= HONK_MAX_FD || !tls_conns || !tls_conns[fd].active) return -1;
    return tls_conns[fd].ws_slot;
}

/* Raw non-blocking read for upgraded connections. Prepends any stashed
 * partial_rx, then appends available bytes to the turn's rx_buf. Returns
 * bytes in rx_buf (>0), 0 on EAGAIN (fd stays open, stash kept), or -1 on
 * EOF/error (connection closed). Caps one turn at 1 MiB (level-triggered
 * epoll re-fires for the rest). */
int32_t honk_ws_poll(int32_t fd, gs_rref rx_buf) {
    honk_rref_reset(rx_buf);
    if (fd < 0 || fd >= HONK_MAX_FD || !tls_conns || !tls_conns[fd].active) {
        return -1;
    }
    honk_conn_t *c = &tls_conns[fd];
    if (c->partial_rx_len > 0) {
        honk_rref_append(rx_buf, c->partial_rx, (int64_t)c->partial_rx_len);
    }
    int64_t total_new = 0;
    for (;;) {
        ssize_t n = tls_io_hooks
            ? tls_io_hooks->on_recv(fd, honk_rref_write_ptr(rx_buf), HONK_RECV_CHUNK)
            : recv(fd, honk_rref_write_ptr(rx_buf), HONK_RECV_CHUNK, 0);
        if (n > 0) {
            honk_rref_commit(rx_buf, (int64_t)n);
            total_new += (int64_t)n;
            if ((!tls_io_hooks && n < HONK_RECV_CHUNK) || honk_rref_len(rx_buf) >= 1048576) break;
            continue;
        }
        if (n == 0) {
            if (total_new > 0) break;
            honk_rref_reset(rx_buf);
            close_conn_fd(fd);
            return -1;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (total_new == 0) {
                honk_rref_reset(rx_buf);
                return 0;
            }
            break;
        }
        honk_rref_reset(rx_buf);
        close_conn_fd(fd);
        return -1;
    }
    if (c->partial_rx) {
        free(c->partial_rx);
        c->partial_rx = NULL;
        c->partial_rx_len = 0;
        c->partial_rx_cap = 0;
    }
    c->last_active_ms = tls_now_ms;
    return (int32_t)honk_rref_len(rx_buf);
}

/* End a WS turn: stash rx_buf[consumed..] in partial_rx for the next turn
 * and reset the stack top. Unlike honk_conn_finish, never arms the header
 * (slowloris) timeout: partial WS frames may legally gap longer than 10s;
 * the 30s idle timeout and the 1 MiB stash cap still bound abuse. */
void honk_ws_finish(int32_t fd, gs_rref rx_buf, int32_t consumed) {
    int64_t total_len = honk_rref_len(rx_buf);
    uint8_t *base = honk_rref_data(rx_buf);
    if (fd < 0 || fd >= HONK_MAX_FD || !tls_conns || !tls_conns[fd].active) {
        honk_rref_reset(rx_buf);
        return;
    }
    honk_conn_t *c = &tls_conns[fd];
    int64_t rem = total_len - (int64_t)consumed;
    if (rem > 0) {
        if (rem > max_partial_rx()) {
            honk_rref_reset(rx_buf);
            close_conn_fd(fd);
            return;
        }
        if ((size_t)rem > c->partial_rx_cap) {
            size_t new_cap = c->partial_rx_cap ? c->partial_rx_cap : 1024;
            while (new_cap < (size_t)rem) new_cap *= 2;
            if (new_cap > (size_t)max_partial_rx()) new_cap = (size_t)max_partial_rx();
            uint8_t *nb = (uint8_t *)realloc(c->partial_rx, new_cap);
            if (!nb) {
                honk_rref_reset(rx_buf);
                close_conn_fd(fd);
                return;
            }
            c->partial_rx = nb;
            c->partial_rx_cap = new_cap;
        }
        memcpy(c->partial_rx, base + consumed, (size_t)rem);
        c->partial_rx_len = (size_t)rem;
    } else if (c->partial_rx) {
        free(c->partial_rx);
        c->partial_rx = NULL;
        c->partial_rx_len = 0;
        c->partial_rx_cap = 0;
    }
    honk_rref_reset(rx_buf);
}

/* Append frame payload to the assembling message (lazy realloc, 1 MiB cap).
 * Returns the new total, -1 when closed, -2 over cap (caller sends 1009). */
int32_t honk_ws_msg_append(int32_t fd, sl_u8_shim bytes) {
    if (fd < 0 || fd >= HONK_MAX_FD || !tls_conns || !tls_conns[fd].active) return -1;
    honk_conn_t *c = &tls_conns[fd];
    if ((size_t)bytes.len > HONK_WS_MAX_MSG - c->ws_msg_len) return -2;
    size_t need = c->ws_msg_len + (size_t)bytes.len;
    if (need > c->ws_msg_cap) {
        size_t cap = c->ws_msg_cap ? c->ws_msg_cap : 1024;
        while (cap < need) cap *= 2;
        if (cap > HONK_WS_MAX_MSG) cap = HONK_WS_MAX_MSG;
        uint8_t *nb = (uint8_t *)realloc(c->ws_msg, cap);
        if (!nb) return -1;
        c->ws_msg = nb;
        c->ws_msg_cap = cap;
    }
    memcpy(c->ws_msg + c->ws_msg_len, bytes.data, (size_t)bytes.len);
    c->ws_msg_len = need;
    return (int32_t)need;
}

/* Move the assembled message into the turn buffer and reset (keeps the
 * allocation for reuse; freed on close). Returns bytes moved, -1 if closed. */
int64_t honk_ws_msg_take(int32_t fd, gs_rref out) {
    if (fd < 0 || fd >= HONK_MAX_FD || !tls_conns || !tls_conns[fd].active) return -1;
    honk_conn_t *c = &tls_conns[fd];
    if (c->ws_msg_len > 0) {
        honk_rref_append(out, c->ws_msg, (int64_t)c->ws_msg_len);
    }
    int64_t n = (int64_t)c->ws_msg_len;
    c->ws_msg_len = 0;
    return n;
}

/* Store the immutable handshake blob (path bytes ++ user bytes, exact-size).
 * Returns 0, or -1 when closed. */
int32_t honk_ws_aux_set(int32_t fd, sl_u8_shim blob) {
    if (fd < 0 || fd >= HONK_MAX_FD || !tls_conns || !tls_conns[fd].active) return -1;
    honk_conn_t *c = &tls_conns[fd];
    if (c->ws_aux) {
        free(c->ws_aux);
        c->ws_aux = NULL;
        c->ws_aux_len = 0;
    }
    if (blob.len <= 0) return 0;
    uint8_t *nb = (uint8_t *)malloc((size_t)blob.len);
    if (!nb) return -1;
    memcpy(nb, blob.data, (size_t)blob.len);
    c->ws_aux = nb;
    c->ws_aux_len = (size_t)blob.len;
    return 0;
}

/* Copy the handshake blob into the turn buffer. Returns bytes, -1 if closed. */
int64_t honk_ws_aux_get(int32_t fd, gs_rref out) {
    if (fd < 0 || fd >= HONK_MAX_FD || !tls_conns || !tls_conns[fd].active) return -1;
    honk_conn_t *c = &tls_conns[fd];
    if (c->ws_aux_len > 0) {
        honk_rref_append(out, c->ws_aux, (int64_t)c->ws_aux_len);
    }
    return (int64_t)c->ws_aux_len;
}

/* --- Non-blocking event-driven SSE & chunked HTTP/1.1 streaming --- */

void honk_stream_upgrade(int32_t fd, int32_t mode, int32_t keepalive_ms) {
    if (fd < 0 || fd >= HONK_MAX_FD || !tls_conns || !tls_conns[fd].active) return;
    honk_conn_t *c = &tls_conns[fd];
    if (c->ws_slot >= 0) return;
    c->stream_mode = (uint8_t)(mode == 2 ? 2 : (mode == 1 ? 1 : 0));
    c->stream_closing = 0;
    c->stream_keepalive_ms = keepalive_ms > 0 ? keepalive_ms : 0;
    c->stream_last_tx_ms = tls_now_ms;
    c->last_active_ms = tls_now_ms;
}

int32_t honk_conn_stream_mode(int32_t fd) {
    if (fd < 0 || fd >= HONK_MAX_FD || !tls_conns || !tls_conns[fd].active) return 0;
    return (int32_t)tls_conns[fd].stream_mode;
}

int32_t honk_stream_join(int32_t fd, sl_u8_shim channel) {
    if (fd < 0 || fd >= HONK_MAX_FD || !tls_conns || !tls_conns[fd].active ||
        tls_conns[fd].stream_mode == 0 || tls_conns[fd].stream_closing) {
        return 0;
    }
    if (!channel.data || channel.len <= 0 || channel.len > HONK_WS_ROOM_MAX) return 0;
    uint16_t clen = (uint16_t)channel.len;
    for (int32_t i = 0; i < tls_stream_subs_len; i++) {
        if (tls_stream_subs[i].fd == fd && tls_stream_subs[i].channel_len == clen &&
            memcmp(tls_stream_subs[i].channel, channel.data, clen) == 0) {
            return 1;
        }
    }
    if (tls_stream_subs_len >= tls_stream_subs_cap) {
        int32_t ncap = tls_stream_subs_cap ? tls_stream_subs_cap * 2 : 64;
        if (ncap > 16384) return 0;
        honk_stream_sub_t *nb = (honk_stream_sub_t *)realloc(
            tls_stream_subs, (size_t)ncap * sizeof(honk_stream_sub_t));
        if (!nb) return 0;
        tls_stream_subs = nb;
        tls_stream_subs_cap = ncap;
    }
    honk_stream_sub_t *s = &tls_stream_subs[tls_stream_subs_len++];
    s->fd = fd;
    s->channel_len = clen;
    memcpy(s->channel, channel.data, clen);
    return 1;
}

void honk_stream_leave(int32_t fd, sl_u8_shim channel) {
    if (!tls_stream_subs || tls_stream_subs_len <= 0 || !channel.data ||
        channel.len <= 0 || channel.len > HONK_WS_ROOM_MAX) {
        return;
    }
    uint16_t clen = (uint16_t)channel.len;
    for (int32_t i = 0; i < tls_stream_subs_len; i++) {
        if (tls_stream_subs[i].fd == fd && tls_stream_subs[i].channel_len == clen &&
            memcmp(tls_stream_subs[i].channel, channel.data, clen) == 0) {
            tls_stream_subs[i] = tls_stream_subs[tls_stream_subs_len - 1];
            tls_stream_subs_len--;
            return;
        }
    }
}

int32_t honk_stream_subscribers(sl_u8_shim channel) {
    if (!tls_stream_subs || tls_stream_subs_len <= 0 || !tls_conns ||
        !channel.data || channel.len <= 0 || channel.len > HONK_WS_ROOM_MAX) {
        return 0;
    }
    uint16_t clen = (uint16_t)channel.len;
    int32_t cnt = 0;
    for (int32_t i = 0; i < tls_stream_subs_len; i++) {
        honk_stream_sub_t *s = &tls_stream_subs[i];
        if (s->channel_len == clen && memcmp(s->channel, channel.data, clen) == 0 &&
            s->fd >= 0 && s->fd < HONK_MAX_FD && tls_conns[s->fd].active &&
            tls_conns[s->fd].stream_mode != 0 && !tls_conns[s->fd].stream_closing) {
            cnt++;
        }
    }
    return cnt;
}

int32_t honk_stream_push(int32_t fd, sl_u8_shim data) {
    if (fd < 0 || fd >= HONK_MAX_FD || !tls_conns || !tls_conns[fd].active) return -1;
    honk_conn_t *c = &tls_conns[fd];
    if (c->stream_mode == 0 || c->stream_closing) return -1;
    if (data.len < 0 || (!data.data && data.len > 0)) return -1;
    if (data.len == 0) return 0;

    char hdr[32];
    int hlen = snprintf(hdr, sizeof(hdr), "%zx\r\n", (size_t)data.len);
    if (hlen <= 0) return -1;

    size_t total = (size_t)hlen + (size_t)data.len + 2;
    uint8_t stack_buf[4096];
    uint8_t *chunk = stack_buf;
    if (total > sizeof(stack_buf)) {
        chunk = (uint8_t *)malloc(total);
        if (!chunk) return -1;
    }
    memcpy(chunk, hdr, (size_t)hlen);
    memcpy(chunk + hlen, data.data, (size_t)data.len);
    chunk[hlen + data.len] = '\r';
    chunk[hlen + data.len + 1] = '\n';

    sl_u8_shim slice;
    slice.data = chunk;
    slice.len = (int64_t)total;
    int32_t rc = honk_send(fd, slice);
    if (chunk != stack_buf) free(chunk);
    if (rc >= 0 && tls_conns[fd].active) {
        c->stream_last_tx_ms = tls_now_ms;
        c->last_active_ms = tls_now_ms;
    }
    return rc;
}

void honk_stream_close(int32_t fd) {
    if (fd < 0 || fd >= HONK_MAX_FD || !tls_conns || !tls_conns[fd].active) return;
    honk_conn_t *c = &tls_conns[fd];
    if (c->stream_mode == 0 || c->stream_closing) return;
    c->stream_closing = 1;
    c->close_after_tx = 1;
    if (tls_stream_subs_len > 0) stream_sub_remove_fd(fd);
    static const char eof_chunk[] = "0\r\n\r\n";
    sl_u8_shim slice;
    slice.data = (uint8_t *)eof_chunk;
    slice.len = 5;
    if (honk_send(fd, slice) < 0 || !c->active) return;
    if (c->pending_tx_len == 0 || c->pending_tx_off >= c->pending_tx_len) {
        close_conn_fd(fd);
    }
}

static int32_t stream_fanout_local(const char *channel, uint16_t channel_len,
                                   const uint8_t *payload, size_t plen) {
    if (!tls_stream_subs || tls_stream_subs_len <= 0 || !tls_conns) return 0;
    int32_t targets[HONK_MAX_CONNS];
    int32_t ntargets = 0;
    for (int32_t i = 0; i < tls_stream_subs_len; i++) {
        honk_stream_sub_t *s = &tls_stream_subs[i];
        if (s->channel_len == channel_len && memcmp(s->channel, channel, channel_len) == 0) {
            if (ntargets < HONK_MAX_CONNS) targets[ntargets++] = s->fd;
        }
    }
    if (ntargets == 0) return 0;
    sl_u8_shim pslice;
    pslice.data = (uint8_t *)payload;
    pslice.len = (int64_t)plen;
    int32_t delivered = 0;
    for (int32_t i = 0; i < ntargets; i++) {
        if (honk_stream_push(targets[i], pslice) >= 0) {
            delivered++;
        }
    }
    return delivered;
}

static void stream_close_local(const char *channel, uint16_t channel_len) {
    if (!tls_stream_subs || tls_stream_subs_len <= 0 || !tls_conns) return;
    int32_t targets[HONK_MAX_CONNS];
    int32_t ntargets = 0;
    for (int32_t i = 0; i < tls_stream_subs_len; i++) {
        honk_stream_sub_t *s = &tls_stream_subs[i];
        if (s->channel_len == channel_len && memcmp(s->channel, channel, channel_len) == 0) {
            if (ntargets < HONK_MAX_CONNS) targets[ntargets++] = s->fd;
        }
    }
    for (int32_t i = 0; i < ntargets; i++) {
        honk_stream_close(targets[i]);
    }
}

static void stream_bus_send(const uint8_t *ch, uint16_t clen, uint8_t opcode,
                            const uint8_t *payload, size_t plen) {
    if (tls_bus_n <= 1) return;
    if ((size_t)(3 + clen) + plen > HONK_WS_BUS_MAX_MSG) return;
    size_t dlen = (size_t)(3 + clen) + plen;
    uint8_t stack_pkt[4096];
    uint8_t *pkt = stack_pkt;
    if (dlen > sizeof(stack_pkt)) {
        pkt = (uint8_t *)malloc(dlen);
        if (!pkt) return;
    }
    pkt[0] = (uint8_t)((clen >> 8) & 0xffu);
    pkt[1] = (uint8_t)(clen & 0xffu);
    pkt[2] = opcode;
    memcpy(pkt + 3, ch, clen);
    if (plen > 0) memcpy(pkt + 3 + clen, payload, plen);
    for (int32_t w = 0; w < tls_bus_n; w++) {
        int tx = tls_bus_tx[w];
        if (tx >= 0) {
            ssize_t rc = send(tx, pkt, dlen, MSG_NOSIGNAL);
            (void)rc;
        }
    }
    if (pkt != stack_pkt) free(pkt);
}

int32_t honk_stream_publish(sl_u8_shim channel, sl_u8_shim payload) {
    if (!channel.data || channel.len <= 0 || channel.len > HONK_WS_ROOM_MAX) return 0;
    if (payload.len < 0 || (!payload.data && payload.len > 0)) return 0;
    uint16_t clen = (uint16_t)channel.len;
    int32_t sent_local = stream_fanout_local((const char *)channel.data, clen,
                                             payload.data, (size_t)payload.len);
    stream_bus_send(channel.data, clen, 0xFE, payload.data, (size_t)payload.len);
    return sent_local;
}

void honk_stream_close_channel(sl_u8_shim channel) {
    if (!channel.data || channel.len <= 0 || channel.len > HONK_WS_ROOM_MAX) return;
    uint16_t clen = (uint16_t)channel.len;
    stream_close_local((const char *)channel.data, clen);
    stream_bus_send(channel.data, clen, 0xFD, NULL, 0);
}

static int parse_strict_content_length(const char *val, size_t len, size_t *out_cl) {
    size_t i = 0;
    while (i < len && (val[i] == ' ' || val[i] == '\t')) i++;
    if (i == len) return -1;

    uint64_t acc = 0;
    int digits = 0;
    while (i < len && val[i] >= '0' && val[i] <= '9') {
        digits++;
        uint64_t d = (uint64_t)(val[i] - '0');
        if (acc > (UINT64_MAX - d) / 10) return -1;
        acc = acc * 10 + d;
        i++;
    }
    while (i < len && (val[i] == ' ' || val[i] == '\t')) i++;
    if (digits == 0 || i != len) return -1;

    *out_cl = (size_t)acc;
    return 0;
}

static int header_contains_token_ci(const char *val, size_t len, const char *tok, size_t tok_len) {
    if (len < tok_len) return 0;
    for (size_t i = 0; i + tok_len <= len; i++) {
        if (strncasecmp(val + i, tok, tok_len) == 0) return 1;
    }
    return 0;
}

static int is_exact_token_ci(const char *val, size_t len, const char *tok, size_t tok_len) {
    size_t s = 0;
    while (s < len && (val[s] == ' ' || val[s] == '\t')) s++;
    while (len > s && (val[len - 1] == ' ' || val[len - 1] == '\t')) len--;
    return (len - s == tok_len) && (strncasecmp(val + s, tok, tok_len) == 0);
}

/* Two-pass RFC 9112 §7.1 chunked body decoder:
 *  - Pass 1 scans framing without mutating `base`, so incomplete (-2) split
 *    recvs preserve raw wire bytes in partial_rx and pipelined bytes past the
 *    terminal chunk are never touched.
 *  - Pass 2 compacts chunk payloads in-place into base[0..*out_decoded_len]. */
static int decode_chunked_body(uint8_t *base, size_t avail,
                               size_t *out_decoded_len, size_t *out_wire_len) {
    size_t pos = 0;
    size_t decoded_total = 0;

    for (;;) {
        if (pos - decoded_total > HONK_MAX_CHUNK_OVERHEAD) return -400;
        if (pos == avail) return -2;

        uint64_t chunk_sz = 0;
        int hex_digits = 0;
        while (pos < avail) {
            uint8_t ch = base[pos];
            int hv = -1;
            if (ch >= '0' && ch <= '9') hv = ch - '0';
            else if (ch >= 'a' && ch <= 'f') hv = (ch - 'a') + 10;
            else if (ch >= 'A' && ch <= 'F') hv = (ch - 'A') + 10;
            if (hv < 0) break;
            if (hex_digits >= 16) return -400;
            chunk_sz = (chunk_sz << 4) | (uint64_t)hv;
            hex_digits++;
            pos++;
            if ((int64_t)chunk_sz > max_body_size() ||
                decoded_total + (size_t)chunk_sz > (size_t)max_body_size()) {
                return -413;
            }
        }
        if (pos == avail) return -2;
        if (hex_digits == 0) return -400;

        uint8_t sep = base[pos];
        if (sep != '\r' && sep != ';' && sep != ' ' && sep != '\t') {
            return -400;
        }
        while (pos < avail && base[pos] != '\r') {
            if (base[pos] == '\n') return -400;
            pos++;
            if (pos - decoded_total > HONK_MAX_CHUNK_OVERHEAD) return -400;
        }
        if (pos + 1 >= avail) return -2;
        if (base[pos + 1] != '\n') return -400;
        pos += 2;

        if (chunk_sz == 0) {
            /* Consume optional trailer lines up to the terminating CRLF. */
            for (;;) {
                if (pos - decoded_total > HONK_MAX_CHUNK_OVERHEAD) return -400;
                if (pos + 1 >= avail) {
                    if (pos < avail && base[pos] == '\n') return -400;
                    return -2;
                }
                if (base[pos] == '\r' && base[pos + 1] == '\n') {
                    pos += 2;
                    goto scan_complete;
                }
                if (base[pos] == '\r' || base[pos] == '\n') return -400;
                while (pos < avail && base[pos] != '\r') {
                    if (base[pos] == '\n') return -400;
                    pos++;
                    if (pos - decoded_total > HONK_MAX_CHUNK_OVERHEAD) return -400;
                }
                if (pos + 1 >= avail) return -2;
                if (base[pos + 1] != '\n') return -400;
                pos += 2;
            }
        }

        size_t csz = (size_t)chunk_sz;
        if (avail - pos < csz + 2) {
            if (avail - pos > csz && base[pos + csz] != '\r') return -400;
            return -2;
        }
        if (base[pos + csz] != '\r' || base[pos + csz + 1] != '\n') {
            return -400;
        }
        decoded_total += csz;
        pos += csz + 2;
    }

scan_complete:;
    size_t wire_end = pos;
    size_t src = 0;
    size_t dst = 0;
    while (src < wire_end) {
        size_t csz = 0;
        while (src < wire_end) {
            uint8_t ch = base[src];
            size_t hv;
            if (ch >= '0' && ch <= '9') hv = (size_t)(ch - '0');
            else if (ch >= 'a' && ch <= 'f') hv = (size_t)(ch - 'a') + 10;
            else if (ch >= 'A' && ch <= 'F') hv = (size_t)(ch - 'A') + 10;
            else break;
            csz = (csz << 4) | hv;
            src++;
        }
        while (base[src] != '\r') src++;
        src += 2;
        if (csz == 0) break;
        if (dst != src) {
            memmove(base + dst, base + src, csz);
        }
        dst += csz;
        src += csz + 2;
    }
    *out_decoded_len = dst;
    *out_wire_len = wire_end;
    return 0;
}

/* Parse one HTTP request at the start of `buf` via picohttpparser.
 * Returns:
 *   > 0   : total wire bytes consumed (headers + Content-Length or chunked body)
 *   -2    : incomplete request (headers <= 8192 and body <= 1048576, need more bytes)
 *   -400  : malformed request or CL+TE smuggling attempt (400 Bad Request)
 *   -413  : body > HONK_MAX_BODY_SIZE (413 Payload Too Large)
 *   -431  : header size > HONK_MAX_HEADER_SIZE (431 Request Header Fields Too Large)
 *   -501  : unsupported Transfer-Encoding (501 Not Implemented)
 */
int32_t honk_parse_req(sl_u8_shim buf, RawReq_g *out) {
    if (buf.len <= 0) return -2;
    const char *method = NULL, *path = NULL;
    size_t method_len = 0, path_len = 0;
    int minor_version = 1;
    struct phr_header headers[64];
    size_t num_headers = 64;

    /* Only let picohttpparser scan up to HONK_MAX_HEADER_SIZE + 1 bytes for the header boundary */
    size_t scan_len = (size_t)buf.len;
    if (scan_len > HONK_MAX_HEADER_SIZE + 1) {
        scan_len = HONK_MAX_HEADER_SIZE + 1;
    }

    int pret = phr_parse_request((const char *)buf.data, scan_len,
                                 &method, &method_len,
                                 &path, &path_len,
                                 &minor_version,
                                 headers, &num_headers, 0);
    if (pret == -2) {
        if (buf.len > HONK_MAX_HEADER_SIZE) {
            return -431;
        }
        if (scan_len >= 4 && memmem(buf.data, scan_len, "\r\n\r\n", 4) != NULL) {
            return -400;
        }
        return -2;
    }
    if (pret < 0) {
        /* If num_headers == 64 caused -1 and buf is huge, check 431 vs 400 */
        if (buf.len > HONK_MAX_HEADER_SIZE) {
            return -431;
        }
        return -400;
    }
    if (pret > HONK_MAX_HEADER_SIZE) {
        return -431;
    }

    int keep_alive = (minor_version >= 1) ? 1 : 0;
    size_t content_len = 0;
    int has_content_len = 0;
    int has_te = 0;
    int is_chunked = 0;

    for (size_t h = 0; h < num_headers; h++) {
        if (headers[h].name == NULL) continue; /* multiline continuation */
        if (headers[h].name_len == 17 &&
            strncasecmp(headers[h].name, "Transfer-Encoding", 17) == 0) {
            if (has_te) return -400;
            has_te = 1;
            if (is_exact_token_ci(headers[h].value, headers[h].value_len, "chunked", 7)) {
                is_chunked = 1;
            } else {
                return -501;
            }
        } else if (headers[h].name_len == 14 &&
                   strncasecmp(headers[h].name, "Content-Length", 14) == 0) {
            size_t parsed_cl = 0;
            if (parse_strict_content_length(headers[h].value, headers[h].value_len, &parsed_cl) < 0) {
                return -400;
            }
            if (has_content_len && parsed_cl != content_len) {
                return -400;
            }
            has_content_len = 1;
            content_len = parsed_cl;
            if (content_len > max_body_size()) {
                return -413;
            }
        } else if (headers[h].name_len == 10 &&
                   strncasecmp(headers[h].name, "Connection", 10) == 0) {
            if (header_contains_token_ci(headers[h].value, headers[h].value_len, "close", 5)) {
                keep_alive = 0;
            } else if (header_contains_token_ci(headers[h].value, headers[h].value_len, "keep-alive", 10)) {
                keep_alive = 1;
            }
        }
    }

    /* RFC 9112 §6.1: reject requests carrying both Transfer-Encoding and Content-Length. */
    if (has_te && has_content_len) {
        return -400;
    }

    const char *base = (const char *)buf.data;
    int32_t m_off = (int32_t)(method - base);
    int32_t p_off = (int32_t)(path - base);

    if (is_chunked) {
        size_t decoded_len = 0;
        size_t wire_len = 0;
        int cret = decode_chunked_body(buf.data + pret, (size_t)buf.len - (size_t)pret,
                                       &decoded_len, &wire_len);
        if (cret < 0) return (int32_t)cret;
        size_t total_wire = (size_t)pret + wire_len;
        out->method_off_g = m_off;
        out->method_end_g = m_off + (int32_t)method_len;
        out->path_off_g = p_off;
        out->path_end_g = p_off + (int32_t)path_len;
        out->body_off_g = (int32_t)pret;
        out->body_end_g = (int32_t)((size_t)pret + decoded_len);
        out->consumed_g = (int32_t)total_wire;
        out->keep_alive_g = keep_alive;
        return (int32_t)total_wire;
    }

    size_t total_req = (size_t)pret + content_len;
    if (total_req > (size_t)buf.len) {
        return -2;
    }

    out->method_off_g = m_off;
    out->method_end_g = m_off + (int32_t)method_len;
    out->path_off_g = p_off;
    out->path_end_g = p_off + (int32_t)path_len;
    out->body_off_g = (int32_t)pret;
    out->body_end_g = (int32_t)total_req;
    out->consumed_g = (int32_t)total_req;
    out->keep_alive_g = keep_alive;
    return (int32_t)total_req;
}

static int queue_pending_tx(honk_conn_t *c, const uint8_t *bytes, size_t len) {
    if (len == 0) return 0;
    size_t unread = c->pending_tx_len - c->pending_tx_off;
    if (unread + len > (size_t)max_pending_tx()) {
        /* Peer is not reading responses and exceeded pending-tx cap */
        close_conn_fd(c->fd);
        return -1;
    }

    /* Compact existing unread bytes if offset > 0 */
    if (c->pending_tx_off > 0 && unread > 0) {
        memmove(c->pending_tx, c->pending_tx + c->pending_tx_off, unread);
        c->pending_tx_off = 0;
        c->pending_tx_len = unread;
    } else if (unread == 0) {
        c->pending_tx_off = 0;
        c->pending_tx_len = 0;
    }

    size_t needed = unread + len;
    if (needed > c->pending_tx_cap) {
        size_t new_cap = c->pending_tx_cap ? c->pending_tx_cap : 4096;
        while (new_cap < needed) new_cap *= 2;
        if (new_cap > (size_t)max_pending_tx()) new_cap = (size_t)max_pending_tx();
        uint8_t *nb = (uint8_t *)realloc(c->pending_tx, new_cap);
        if (!nb) {
            close_conn_fd(c->fd);
            return -1;
        }
        c->pending_tx = nb;
        c->pending_tx_cap = new_cap;
    }

    memcpy(c->pending_tx + c->pending_tx_len, bytes, len);
    c->pending_tx_len += len;
    tls_tx_queued_count++;
    mod_conn_epoll(c, EPOLLIN | EPOLLOUT | EPOLLRDHUP);
    return 0;
}

/* Send response bytes on fd, queueing any unsent tail on EAGAIN and arming EPOLLOUT.
 * Returns:
 *   >= 0 : bytes accepted (sent immediately or queued for EPOLLOUT)
 *   -1   : error or cap exceeded (connection closed)
 */
int32_t honk_send(int32_t fd, sl_u8_shim data) {
    if (data.len <= 0) return 0;
    if (fd < 0 || fd >= HONK_MAX_FD || !tls_conns || !tls_conns[fd].active) return -1;

    honk_conn_t *c = &tls_conns[fd];

    /* If pending_tx already exists, preserve TCP byte order by appending and flushing */
    if (c->pending_tx && c->pending_tx_off < c->pending_tx_len) {
        if (queue_pending_tx(c, data.data, (size_t)data.len) < 0) return -1;
        if (flush_pending_tx(fd) < 0) return -1;
        return (int32_t)data.len;
    }

    size_t total = (size_t)data.len;
    size_t sent_off = 0;
    while (sent_off < total) {
        ssize_t n = tls_io_hooks
            ? tls_io_hooks->on_send(fd, data.data + sent_off, total - sent_off)
            : send(fd, data.data + sent_off, total - sent_off, MSG_NOSIGNAL);
        if (n > 0) {
            sent_off += (size_t)n;
            c->last_active_ms = tls_now_ms;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (queue_pending_tx(c, data.data + sent_off, total - sent_off) < 0) {
                return -1;
            }
            return (int32_t)data.len;
        }
        close_conn_fd(fd);
        return -1;
    }
    return (int32_t)data.len;
}

/* Static files: secure open + size + zero-copy send.
 *
 * honk_file_open(root, rel): opens root/rel read-only. rel must already be
 * validated by the caller (relative, decoded, no NUL/backslash/.. segments);
 * the checks below re-enforce that across FFI so a future caller cannot
 * regress into traversal. O_NOFOLLOW rejects symlinks; fstat requires a
 * regular file. Returns the fd (>= 0, owned by the caller) or -1.
 */
int32_t honk_file_open(sl_u8_shim root, sl_u8_shim rel) {
    if (root.len <= 0 || rel.len <= 0) return -1;
    if (root.len + rel.len + 2 > 4096) return -1;
    /* Defensive re-checks (Goose validates first; never trust across FFI). */
    for (int64_t i = 0; i < rel.len; i++) {
        if (rel.data[i] == '\0' || rel.data[i] == '\\') return -1;
    }
    if (rel.data[0] == '/') return -1;
    /* Reject `..` as a full segment (standalone, leading, middle, trailing). */
    for (int64_t i = 0; i < rel.len; i++) {
        if (rel.data[i] == '.' && i + 1 < rel.len && rel.data[i + 1] == '.' &&
            (i == 0 || rel.data[i - 1] == '/') &&
            (i + 2 >= rel.len || rel.data[i + 2] == '/')) {
            return -1;
        }
    }
    char path[4096];
    memcpy(path, root.data, (size_t)root.len);
    path[root.len] = '/';
    memcpy(path + root.len + 1, rel.data, (size_t)rel.len);
    path[root.len + 1 + rel.len] = '\0';
    /* O_NONBLOCK: opening a FIFO for read would block forever (DoS); fstat
     * below rejects anything that is not a regular file anyway. */
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    return (int32_t)fd;
}

/* Size of an open regular file, or -1. */
int64_t honk_file_size(int32_t file_fd) {
    if (file_fd < 0) return -1;
    struct stat st;
    if (fstat(file_fd, &st) < 0 || !S_ISREG(st.st_mode)) return -1;
    return (int64_t)st.st_size;
}

int64_t honk_file_mtime(int32_t file_fd) {
    if (file_fd < 0) return 0;
    struct stat st;
    if (fstat(file_fd, &st) < 0) return 0;
    return (int64_t)st.st_mtime;
}

/* Append the stored peer IP string (`"127.0.0.1"`, `"::1"`, `"2001:db8::1"`,
 * or `"unix"`; defaults to 127.0.0.1 for in-memory tests). */
int64_t honk_conn_ip(int32_t fd, gs_rref out) {
    const char *ip = "127.0.0.1";
    if (fd >= 0 && fd < HONK_MAX_FD && tls_conns && tls_conns[fd].active &&
        tls_conns[fd].peer_ip_str[0] != '\0') {
        ip = tls_conns[fd].peer_ip_str;
    }
    size_t n = strlen(ip);
    if (n > 0) honk_rref_append(out, ip, (int64_t)n);
    return (int64_t)n;
}

/* Lazy thread-local fixed-window rate limiter:
 * Returns remaining quota (>= 0) when allowed, or -retry_after_sec (< 0) when exceeded. */
int32_t honk_rate_allow(int64_t key_hash, int32_t max_reqs, int32_t window_ms) {
    if (max_reqs <= 0 || window_ms <= 0) return 0;
    if (!tls_rl_table) {
        tls_rl_table = (honk_rl_slot_t *)calloc(HONK_RL_SLOTS, sizeof(honk_rl_slot_t));
        if (!tls_rl_table) return 0;
    }
    int64_t now = monotonic_ms();
    uint64_t ukey = ((uint64_t)key_hash) | 1ULL;
    honk_rl_slot_t *s = &tls_rl_table[(uint32_t)(ukey ^ (ukey >> 32)) & (HONK_RL_SLOTS - 1)];
    if (s->key != ukey || now >= s->reset_ms) {
        s->key = ukey;
        s->reset_ms = now + (int64_t)window_ms;
        s->count = 1;
        return max_reqs - 1;
    }
    if (s->count < max_reqs) {
        s->count++;
        return max_reqs - s->count;
    }
    int64_t rem_ms = s->reset_ms - now;
    int32_t retry_s = (int32_t)((rem_ms + 999) / 1000);
    if (retry_s < 1) retry_s = 1;
    return -retry_s;
}

void honk_rate_reset(void) {
    if (tls_rl_table) {
        free(tls_rl_table);
        tls_rl_table = NULL;
    }
}

void honk_file_close(int32_t file_fd) {
    if (file_fd >= 0) close(file_fd);
}

void honk_buf_reset(gs_rref buf) {
    honk_rref_reset(buf);
}

/* Queue file bytes [offset, offset + count) behind any pending headers and
 * push via sendfile(). The turn MUST have flushed earlier tx_buf bytes first
 * (headers precede file bytes). At most one active transfer per connection:
 * a second file while one is in flight closes the connection cleanly
 * (documented). Returns 0 (accepted: sent or resumed via EPOLLOUT), -1 (closed).
 * Ownership: once accepted with remain > 0 the conn owns file_fd; it is
 * closed exactly once (on completion, error, timeout, or shutdown).
 */
int32_t honk_sendfile_data(int32_t fd, int32_t file_fd, int64_t offset, int64_t count) {
    if (count <= 0 || offset < 0 || file_fd < 0) {
        if (file_fd >= 0) close(file_fd);
        return 0;
    }
    if (fd < 0 || fd >= HONK_MAX_FD || !tls_conns || !tls_conns[fd].active) {
        close(file_fd);
        return -1;
    }
    honk_conn_t *c = &tls_conns[fd];
    if (c->sendfile_remain > 0) {
        /* Pipelined second file under backpressure: close cleanly. */
        close(file_fd);
        close_conn_fd(fd);
        return -1;
    }
    c->sendfile_fd = file_fd;
    c->sendfile_off = offset;
    c->sendfile_remain = count;
    /* Headers (pending_tx) always flush first; then file bytes. */
    if (flush_pending_tx(fd) < 0) return -1;
    return 0;
}

/* Complete the turn for fd: stash any unparsed tail in c->partial_rx (lazily allocated),
 * handle connection close, and ALWAYS reset rx_buf.stk->top back to rx_buf.hdr->base. */
void honk_conn_finish(int32_t fd, gs_rref rx_buf, int32_t consumed, int32_t close_conn) {
    int64_t total_len = honk_rref_len(rx_buf);
    uint8_t *base = honk_rref_data(rx_buf);

    if (fd < 0 || fd >= HONK_MAX_FD || !tls_conns || !tls_conns[fd].active) {
        honk_rref_reset(rx_buf);
        return;
    }

    honk_conn_t *c = &tls_conns[fd];
    if (close_conn) {
        honk_rref_reset(rx_buf);
        if ((c->pending_tx && c->pending_tx_off < c->pending_tx_len) ||
            c->sendfile_remain > 0) {
            c->close_after_tx = 1;
        } else {
            close_conn_fd(fd);
        }
        return;
    }

    int64_t rem = total_len - (int64_t)consumed;
    if (rem > 0) {
        if (rem > max_partial_rx()) {
            honk_rref_reset(rx_buf);
            close_conn_fd(fd);
            return;
        }
        if ((size_t)rem > c->partial_rx_cap) {
            size_t new_cap = c->partial_rx_cap ? c->partial_rx_cap : 1024;
            while (new_cap < (size_t)rem) new_cap *= 2;
            if (new_cap > (size_t)max_partial_rx()) new_cap = (size_t)max_partial_rx();
            uint8_t *nb = (uint8_t *)realloc(c->partial_rx, new_cap);
            if (!nb) {
                honk_rref_reset(rx_buf);
                close_conn_fd(fd);
                return;
            }
            c->partial_rx = nb;
            c->partial_rx_cap = new_cap;
        }
        memcpy(c->partial_rx, base + consumed, (size_t)rem);
        c->partial_rx_len = (size_t)rem;
        if (consumed > 0 || c->rx_start_ms == 0) {
            c->rx_start_ms = tls_now_ms;
        }
    } else {
        if (c->partial_rx) {
            free(c->partial_rx);
            c->partial_rx = NULL;
        }
        c->partial_rx_len = 0;
        c->partial_rx_cap = 0;
        c->rx_start_ms = 0;
    }

    honk_rref_reset(rx_buf);
}

void honk_close(int32_t fd) {
    close_conn_fd(fd);
}

void honk_request_stop(void) {
    tls_should_stop = 1;
    honk_shm_t *shm = atomic_load_explicit(&g_shm_ptr, memory_order_acquire);
    if (shm) atomic_store_explicit(&shm->draining, 1, memory_order_release);
    if (g_is_fork_parent && g_num_children > 0) {
        for (int32_t i = 0; i < g_num_children; i++) {
            if (g_child_pids[i] > 0) kill(g_child_pids[i], SIGTERM);
        }
    } else if (g_parent_pid > 0) {
        kill(g_parent_pid, SIGTERM);
    }
}

int32_t honk_should_stop(void) {
    if (tls_should_stop || g_sigint_count > 0) return 1;
    if (g_sigterm_flag != 0) {
        if (tls_term_draining && tls_active_conns > 0 && monotonic_ms() < tls_term_deadline_ms) {
            return 0;
        }
        return 1;
    }
    return 0;
}

static int32_t detect_cpu_count(void) {
    cpu_set_t mask;
    CPU_ZERO(&mask);
    if (sched_getaffinity(0, sizeof(mask), &mask) == 0) {
        int n = CPU_COUNT(&mask);
        if (n > HONK_MAX_WORKERS) n = HONK_MAX_WORKERS;
        if (n >= 1) return (int32_t)n;
    }
    long sc = sysconf(_SC_NPROCESSORS_ONLN);
    if (sc > HONK_MAX_WORKERS) sc = HONK_MAX_WORKERS;
    return sc >= 1 ? (int32_t)sc : 1;
}

int32_t honk_fork_workers(int32_t n) {
    install_signal_handlers();
    if (g_fork_initialized) {
        return g_is_fork_parent ? (g_num_children + 1) : 1;
    }
    if (n == 0) {
        n = detect_cpu_count();
    }
    if (n < 1 || n > HONK_MAX_WORKERS) {
        fprintf(stderr, "honk: worker count %d out of range (expected 0=auto or 1..%d)\n",
                (int)n, HONK_MAX_WORKERS);
        fflush(stderr);
        _exit(1);
    }
    if (n > 1 && atomic_load(&g_open_dbs) > 0) {
        fprintf(stderr, "honk: cannot fork %d workers with an open SQLite handle; "
                        "call honk::workers() / honk::workers_env() before db_open()\n",
                (int)n);
        fflush(stderr);
        _exit(1);
    }
    /* Unix sockets: bind once here so every forked worker accept4()s on the
     * single shared listen fd (per-worker bind would hit EADDRINUSE). */
    const char *bspec = honk_resolve_bind();
    if (strncmp(bspec, "unix:", 5) == 0 && honk_unix_bind_inner(bspec + 5) < 0) {
        fprintf(stderr, "honk: cannot bind unix socket '%s'\n", bspec + 5);
        fflush(stderr);
        _exit(1);
    }
    g_fork_initialized = 1;
    tls_worker_id = 0;
    {
        honk_shm_t *shm = honk_shm_ensure();
        if (shm) atomic_store_explicit(&shm->workers_count, (int64_t)n, memory_order_release);
    }
    if (n == 1) {
        return 1;
    }
    fflush(NULL);
    /* Create one AF_UNIX SOCK_DGRAM mailbox per worker for cross-worker WS pub/sub. */
    int bus_pair[HONK_MAX_WORKERS][2];
    int bus_ok = 1;
    for (int32_t w = 0; w < n; w++) {
        bus_pair[w][0] = -1;
        bus_pair[w][1] = -1;
    }
    for (int32_t w = 0; w < n; w++) {
        if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, bus_pair[w]) < 0) {
            bus_ok = 0;
            break;
        }
        int bsz = 262144;
        setsockopt(bus_pair[w][0], SOL_SOCKET, SO_RCVBUF, &bsz, sizeof(bsz));
        setsockopt(bus_pair[w][1], SOL_SOCKET, SO_SNDBUF, &bsz, sizeof(bsz));
    }
    if (!bus_ok) {
        for (int32_t w = 0; w < n; w++) {
            if (bus_pair[w][0] >= 0) close(bus_pair[w][0]);
            if (bus_pair[w][1] >= 0) close(bus_pair[w][1]);
            bus_pair[w][0] = bus_pair[w][1] = -1;
        }
    }
    pid_t parent_pid = getpid();
    g_is_fork_parent = 1;
    g_num_children = 0;
    for (int32_t i = 1; i < n; i++) {
        pid_t pid = fork();
        if (pid < 0) {
            for (int32_t k = 0; k < g_num_children; k++) {
                if (g_child_pids[k] > 0) kill(g_child_pids[k], SIGTERM);
            }
            fprintf(stderr, "honk: fork() failed\n");
            fflush(stderr);
            _exit(1);
        }
        if (pid == 0) {
            g_is_fork_parent = 0;
            g_num_children = 0;
            g_parent_pid = parent_pid;
            tls_worker_id = i;
            if (bus_ok) {
                tls_bus_rx = bus_pair[i][0];
                tls_bus_n = n;
                for (int32_t w = 0; w < n; w++) {
                    if (w != i) {
                        close(bus_pair[w][0]);
                        tls_bus_tx[w] = bus_pair[w][1];
                    } else {
                        close(bus_pair[w][1]);
                        tls_bus_tx[w] = -1;
                    }
                }
            }
            return n;
        }
        g_child_pids[g_num_children++] = pid;
    }
    if (bus_ok) {
        tls_bus_rx = bus_pair[0][0];
        tls_bus_n = n;
        for (int32_t w = 0; w < n; w++) {
            if (w != 0) {
                close(bus_pair[w][0]);
                tls_bus_tx[w] = bus_pair[w][1];
            } else {
                close(bus_pair[w][1]);
                tls_bus_tx[w] = -1;
            }
        }
    }
    return n;
}

int32_t honk_fork_env(void) {
    if (g_fork_initialized) {
        return g_is_fork_parent ? (g_num_children + 1) : 1;
    }
    const char *sup = getenv("HONK_SUPERVISE");
    int use_sup = (sup && strcmp(sup, "1") == 0);
    const char *env = getenv("HONK_WORKERS");
    int32_t n = 1;
    if (env && env[0] != '\0') {
        if (strcmp(env, "auto") == 0 || strcmp(env, "0") == 0) {
            n = 0;
        } else {
            char *end = NULL;
            long v = strtol(env, &end, 10);
            if (!end || *end != '\0' || v < 1 || v > HONK_MAX_WORKERS) {
                fprintf(stderr, "honk: invalid HONK_WORKERS='%s' (expected 1..%d or 'auto')\n",
                        env, HONK_MAX_WORKERS);
                fflush(stderr);
                _exit(1);
            }
            n = (int32_t)v;
        }
    }
    if (use_sup) {
        return honk_supervise_workers(n);
    }
    return honk_fork_workers(n);
}

void honk_fork_join(void) {
    if (!g_is_fork_parent || g_num_children <= 0) {
        return;
    }
    int fail_code = 0;
    for (int32_t i = 0; i < g_num_children; i++) {
        pid_t pid = g_child_pids[i];
        if (pid <= 0) continue;
        int status = 0;
        while (waitpid(pid, &status, 0) < 0) {
            if (errno == EINTR) continue;
            break;
        }
        g_child_pids[i] = 0;
        if (WIFEXITED(status) && WEXITSTATUS(status) != 0) {
            fail_code = WEXITSTATUS(status);
        } else if (WIFSIGNALED(status)) {
            int sig = WTERMSIG(status);
            if (sig != SIGTERM && sig != SIGINT) {
                fail_code = 128 + sig;
            }
        }
    }
    g_num_children = 0;
    g_is_fork_parent = 0;
    if (atomic_load_explicit(&g_active_workers, memory_order_acquire) <= 0) {
        honk_shm_unmap();
    }
    if (fail_code != 0) {
        fprintf(stderr, "honk: worker child exited with failure (%d)\n", fail_code);
        _exit(fail_code);
    }
}

int32_t honk_pin_thread_cpu(int32_t worker_id, int32_t cpu_id) {
    tls_worker_id = worker_id;
    if (cpu_id < 0) return 0;
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET((size_t)cpu_id, &cpuset);
    return pthread_setaffinity_np(pthread_self(), sizeof(cpu_set_t), &cpuset);
}

int32_t honk_worker_id(void) {
    return tls_worker_id;
}

/* Telemetry & stack-discipline inspection helpers for tests */
int64_t honk_debug_stack_top(gs_rref r) {
    return honk_rref_top_addr(r);
}

int64_t honk_debug_stack_base(gs_rref r) {
    return honk_rref_base_addr(r);
}

int32_t honk_active_conns(void) {
    return tls_active_conns;
}

int64_t honk_accepted_total(void) {
    return tls_accepted_total;
}

int64_t honk_rejected_conns(void) {
    return tls_rejected_conns;
}

int64_t honk_timed_out_conns(void) {
    return tls_timed_out_conns;
}

int64_t honk_tx_queued_count(void) {
    return tls_tx_queued_count;
}

void honk_shrink_sndbuf(int32_t fd) {
    int sndbuf = 16384;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
}

/* Test hooks for test/test_stack_discipline.goose (100k+ iterations per path) */
int32_t honk_test_register_fd(int32_t cfd, int32_t with_partial_rx, int32_t force_expired) {
    if (cfd < 0 || cfd >= HONK_MAX_FD || !tls_conns) return -1;
    honk_conn_t *c = &tls_conns[cfd];
    if (!c->active) {
        c->fd = cfd;
        c->active = 1;
        c->close_after_tx = 0;
        c->stream_mode = 0;
        c->stream_closing = 0;
        c->stream_keepalive_ms = 0;
        c->stream_last_tx_ms = 0;
        c->epoll_events = 0;
        c->partial_rx = NULL;
        c->partial_rx_len = 0;
        c->partial_rx_cap = 0;
        c->pending_tx = NULL;
        c->pending_tx_off = 0;
        c->pending_tx_len = 0;
        c->pending_tx_cap = 0;
        c->sendfile_fd = -1;
        c->sendfile_off = 0;
        c->sendfile_remain = 0;
        c->ws_slot = -1;
        c->ws_msg = NULL;
        c->ws_msg_len = 0;
        c->ws_msg_cap = 0;
        c->ws_aux = NULL;
        c->ws_aux_len = 0;
        c->last_active_ms = tls_now_ms;
        c->rx_start_ms = 0;
        tls_active_conns++;
        {
            honk_shm_t *shm = atomic_load_explicit(&g_shm_ptr, memory_order_acquire);
            if (shm) atomic_fetch_add_explicit(&shm->active_conns, 1, memory_order_relaxed);
        }
        if (cfd > tls_max_fd_seen) tls_max_fd_seen = cfd;
    }
    if (with_partial_rx == 1) {
        const char *p = "GET /partial HTTP/1.1\r\nHost: loc";
        size_t plen = 32;
        if (c->partial_rx_cap < plen) {
            uint8_t *nb = (uint8_t *)realloc(c->partial_rx, 64);
            if (!nb) return -1;
            c->partial_rx = nb;
            c->partial_rx_cap = 64;
        }
        memcpy(c->partial_rx, p, plen);
        c->partial_rx_len = plen;
        c->rx_start_ms = tls_now_ms;
    } else if (with_partial_rx == 0) {
        if (c->partial_rx) {
            free(c->partial_rx);
            c->partial_rx = NULL;
        }
        c->partial_rx_len = 0;
        c->partial_rx_cap = 0;
        c->rx_start_ms = 0;
    }
    if (force_expired) {
        c->last_active_ms = tls_now_ms - (int64_t)tls_idle_timeout_ms - 1000;
        if (c->rx_start_ms > 0) {
            c->rx_start_ms = tls_now_ms - (int64_t)tls_header_timeout_ms - 1000;
        }
    }
    return 0;
}

void honk_test_sweep_now(void) {
    sweep_timeouts();
}

/* Read environment variable `name` into Goose builder `out`.
 * Returns byte length (>= 0) when present, or -1 when unset/invalid. */
int64_t honk_env_get(sl_u8_shim name, gs_rref out) {
    if (!name.data || name.len <= 0 || name.len >= 256) return -1;
    if (memchr(name.data, 0, (size_t)name.len) || memchr(name.data, '=', (size_t)name.len)) {
        return -1;
    }
    char nbuf[256];
    memcpy(nbuf, name.data, (size_t)name.len);
    nbuf[name.len] = '\0';
    const char *v = getenv(nbuf);
    if (!v) return -1;
    int64_t vlen = (int64_t)strlen(v);
    if (vlen > 0) honk_rref_append(out, v, vlen);
    return vlen;
}

/* Set environment variable `name` to `val` (POSIX setenv). Returns 0 or -1. */
int32_t honk_env_set(sl_u8_shim name, sl_u8_shim val, int32_t overwrite) {
    if (!name.data || name.len <= 0 || name.len >= 256) return -1;
    if (val.len < 0 || val.len >= 16384 || (!val.data && val.len > 0)) return -1;
    if (memchr(name.data, 0, (size_t)name.len) || memchr(name.data, '=', (size_t)name.len)) {
        return -1;
    }
    if (val.len > 0 && memchr(val.data, 0, (size_t)val.len)) return -1;
    char nbuf[256];
    memcpy(nbuf, name.data, (size_t)name.len);
    nbuf[name.len] = '\0';
    char vbuf[16384];
    if (val.len > 0) memcpy(vbuf, val.data, (size_t)val.len);
    vbuf[val.len] = '\0';
    return setenv(nbuf, vbuf, overwrite ? 1 : 0) == 0 ? 0 : -1;
}

/* Cross-worker shared-memory metrics accessors (exported to Goose). */
void honk_shm_metrics_record(int64_t status, int64_t dur_ns) {
    honk_shm_t *shm = honk_shm_ensure();
    if (!shm) return;
    if (status >= 200 && status < 300) {
        atomic_fetch_add_explicit(&shm->req_2xx, 1, memory_order_relaxed);
    } else if (status >= 300 && status < 400) {
        atomic_fetch_add_explicit(&shm->req_3xx, 1, memory_order_relaxed);
    } else if (status >= 400 && status < 500) {
        atomic_fetch_add_explicit(&shm->req_4xx, 1, memory_order_relaxed);
    } else if (status >= 500 && status < 600) {
        atomic_fetch_add_explicit(&shm->req_5xx, 1, memory_order_relaxed);
    } else {
        atomic_fetch_add_explicit(&shm->req_other, 1, memory_order_relaxed);
    }
    int64_t d = dur_ns > 0 ? dur_ns : 0;
    atomic_fetch_add_explicit(&shm->dur_count, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&shm->dur_sum_ns, d, memory_order_relaxed);
    int idx = 12;
    if (d <= 500000LL) idx = 0;
    else if (d <= 1000000LL) idx = 1;
    else if (d <= 5000000LL) idx = 2;
    else if (d <= 10000000LL) idx = 3;
    else if (d <= 25000000LL) idx = 4;
    else if (d <= 50000000LL) idx = 5;
    else if (d <= 100000000LL) idx = 6;
    else if (d <= 250000000LL) idx = 7;
    else if (d <= 500000000LL) idx = 8;
    else if (d <= 1000000000LL) idx = 9;
    else if (d <= 2500000000LL) idx = 10;
    else if (d <= 5000000000LL) idx = 11;
    atomic_fetch_add_explicit(&shm->buckets[idx], 1, memory_order_relaxed);
}

int64_t honk_shm_req_class(int64_t cls) {
    honk_shm_t *shm = atomic_load_explicit(&g_shm_ptr, memory_order_acquire);
    if (!shm) return 0;
    if (cls == 2) return atomic_load_explicit(&shm->req_2xx, memory_order_relaxed);
    if (cls == 3) return atomic_load_explicit(&shm->req_3xx, memory_order_relaxed);
    if (cls == 4) return atomic_load_explicit(&shm->req_4xx, memory_order_relaxed);
    if (cls == 5) return atomic_load_explicit(&shm->req_5xx, memory_order_relaxed);
    return atomic_load_explicit(&shm->req_other, memory_order_relaxed);
}

int64_t honk_shm_dur_count(void) {
    honk_shm_t *shm = atomic_load_explicit(&g_shm_ptr, memory_order_acquire);
    return shm ? atomic_load_explicit(&shm->dur_count, memory_order_relaxed) : 0;
}

int64_t honk_shm_dur_sum_ns(void) {
    honk_shm_t *shm = atomic_load_explicit(&g_shm_ptr, memory_order_acquire);
    return shm ? atomic_load_explicit(&shm->dur_sum_ns, memory_order_relaxed) : 0;
}

int64_t honk_shm_bucket(int64_t idx) {
    if (idx < 0 || idx >= 13) return 0;
    honk_shm_t *shm = atomic_load_explicit(&g_shm_ptr, memory_order_acquire);
    return shm ? atomic_load_explicit(&shm->buckets[idx], memory_order_relaxed) : 0;
}

int64_t honk_shm_active_conns(void) {
    honk_shm_t *shm = atomic_load_explicit(&g_shm_ptr, memory_order_acquire);
    return shm ? atomic_load_explicit(&shm->active_conns, memory_order_relaxed) : (int64_t)tls_active_conns;
}

int64_t honk_shm_workers_count(void) {
    honk_shm_t *shm = atomic_load_explicit(&g_shm_ptr, memory_order_acquire);
    if (!shm) return 1;
    int64_t w = atomic_load_explicit(&shm->workers_count, memory_order_acquire);
    return w > 0 ? w : 1;
}

int64_t honk_shm_worker_restarts(void) {
    honk_shm_t *shm = atomic_load_explicit(&g_shm_ptr, memory_order_acquire);
    return shm ? atomic_load_explicit(&shm->worker_restarts, memory_order_relaxed) : 0;
}

void honk_shm_metrics_reset(void) {
    honk_shm_t *shm = atomic_load_explicit(&g_shm_ptr, memory_order_acquire);
    if (!shm) return;
    atomic_store_explicit(&shm->req_2xx, 0, memory_order_relaxed);
    atomic_store_explicit(&shm->req_3xx, 0, memory_order_relaxed);
    atomic_store_explicit(&shm->req_4xx, 0, memory_order_relaxed);
    atomic_store_explicit(&shm->req_5xx, 0, memory_order_relaxed);
    atomic_store_explicit(&shm->req_other, 0, memory_order_relaxed);
    atomic_store_explicit(&shm->dur_count, 0, memory_order_relaxed);
    atomic_store_explicit(&shm->dur_sum_ns, 0, memory_order_relaxed);
    for (int i = 0; i < 13; i++) {
        atomic_store_explicit(&shm->buckets[i], 0, memory_order_relaxed);
    }
    atomic_store_explicit(&shm->accepted_total, 0, memory_order_relaxed);
    atomic_store_explicit(&shm->rejected_conns, 0, memory_order_relaxed);
    atomic_store_explicit(&shm->timed_out_conns, 0, memory_order_relaxed);
    atomic_store_explicit(&shm->worker_restarts, 0, memory_order_relaxed);
    atomic_store_explicit(&shm->draining, 0, memory_order_release);
}

/* Internal non-static hooks for src/shim/honk_supervisor.c. */
int32_t honk_sup_is_fork_init(void) {
    if (!g_fork_initialized) return 0;
    return g_is_fork_parent ? (g_num_children + 1) : 1;
}

void honk_sup_set_fork_init(int32_t val) {
    g_fork_initialized = val;
}

int32_t honk_sup_open_dbs(void) {
    return (int32_t)atomic_load(&g_open_dbs);
}

int32_t honk_sup_detect_cpus(void) {
    return detect_cpu_count();
}

int32_t honk_sup_prepare_unix(void) {
    const char *bspec = honk_resolve_bind();
    if (strncmp(bspec, "unix:", 5) == 0) {
        return honk_unix_bind_inner(bspec + 5) < 0 ? -1 : 0;
    }
    return 0;
}

int32_t honk_sup_get_unix_fd(void) {
    return g_unix_listen_fd;
}

void honk_sup_close_unix(int32_t unlink_path) {
    if (unlink_path && g_unix_path[0] != '\0' && getpid() == g_unix_owner_pid) {
        unlink(g_unix_path);
        g_unix_path[0] = '\0';
    }
    if (g_unix_listen_fd >= 0) {
        close(g_unix_listen_fd);
        g_unix_listen_fd = -1;
    }
}

int32_t honk_sup_shm_init(int32_t n) {
    honk_shm_t *shm = honk_shm_ensure();
    if (!shm) return -1;
    atomic_store_explicit(&shm->workers_count, (int64_t)n, memory_order_release);
    atomic_store_explicit(&shm->workers_ready, 0, memory_order_release);
    return 0;
}

int64_t honk_sup_shm_workers_ready(void) {
    honk_shm_t *shm = atomic_load_explicit(&g_shm_ptr, memory_order_acquire);
    return shm ? atomic_load_explicit(&shm->workers_ready, memory_order_acquire) : 0;
}

void honk_sup_shm_inc_restarts(void) {
    honk_shm_t *shm = atomic_load_explicit(&g_shm_ptr, memory_order_acquire);
    if (shm) atomic_fetch_add_explicit(&shm->worker_restarts, 1, memory_order_relaxed);
}

void honk_sup_shm_set_draining(void) {
    honk_shm_t *shm = atomic_load_explicit(&g_shm_ptr, memory_order_acquire);
    if (shm) atomic_store_explicit(&shm->draining, 1, memory_order_release);
}

int32_t honk_sup_resolve_drain_ms(void) {
    return resolve_drain_ms();
}

void honk_sup_shm_unmap(void) {
    honk_shm_unmap();
}

void honk_sup_set_worker_env(int32_t worker_id, pid_t parent_pid, int rx_fd,
                              const int *tx_fds, int32_t n_workers, int ready_fd,
                              int inherited_listen_fd, int ctl_tx_fd) {
    g_fork_initialized = 1;
    g_is_fork_parent = 0;
    g_num_children = 0;
    g_parent_pid = parent_pid;
    tls_worker_id = worker_id;
    tls_bus_rx = rx_fd;
    tls_bus_n = n_workers;
    for (int32_t w = 0; w < n_workers && w < HONK_MAX_WORKERS; w++) {
        tls_bus_tx[w] = tx_fds[w];
    }
    g_ready_pipe_fd = ready_fd;
    g_inherited_listen_fd = inherited_listen_fd;
    g_sup_ctl_tx = ctl_tx_fd;
}

void honk_sup_install_worker_signals(void) {
    install_signal_handlers();
}
