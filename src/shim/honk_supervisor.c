/* honk_supervisor.c -- Dedicated non-serving supervisor process for Honk.
 *
 * Triggered by honk::supervise(n) / honk::listen_supervised() or $HONK_SUPERVISE=1.
 * The supervisor NEVER opens epoll, NEVER binds TCP SO_REUSEPORT listeners,
 * NEVER opens DB handles, and NEVER returns to main()'s honk::serve() loop.
 *
 * Features:
 *  - Crash respawn with exponential backoff (50ms -> 100ms -> ... -> 5000ms,
 *    reset when worker uptime >= 10s) and cluster-wide shm->worker_restarts.
 *  - SIGHUP zero-downtime rolling worker reload (per-slot new worker ready
 *    before retiring old worker via draining_pids[]).
 *  - SIGUSR2 zero-downtime binary re-exec upgrade ($HONK_EXEC_BIN or
 *    /proc/self/exe, $HONK_UPGRADE_OLD_PID handoff, $HONK_INHERIT_UNIX_FD).
 *  - SIGTERM / SIGINT graceful shutdown with bounded drain + clean exit(0).
 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define HONK_SUP_MAX_WORKERS  64
#define HONK_SUP_MAX_DRAINING 256
#define HONK_SUP_BACKOFF_MIN  50
#define HONK_SUP_BACKOFF_MAX  5000
#define HONK_SUP_UPTIME_RESET 10000
#define HONK_SUP_RELOAD_WAIT  2000
#define HONK_SUP_UPGRADE_WAIT 3000

/* Internal hooks provided by src/shim/honk_shim.c */
int32_t honk_sup_is_fork_init(void);
void honk_sup_set_fork_init(int32_t val);
int32_t honk_sup_open_dbs(void);
int32_t honk_sup_detect_cpus(void);
int32_t honk_sup_prepare_unix(void);
int32_t honk_sup_get_unix_fd(void);
void honk_sup_close_unix(int32_t unlink_path);
int32_t honk_sup_shm_init(int32_t n);
int64_t honk_sup_shm_workers_ready(void);
void honk_sup_shm_inc_restarts(void);
void honk_sup_shm_set_draining(void);
int32_t honk_sup_resolve_drain_ms(void);
void honk_sup_shm_unmap(void);
void honk_sup_set_worker_env(int32_t worker_id, pid_t parent_pid, int rx_fd,
                              const int *tx_fds, int32_t n_workers, int ready_fd,
                              int inherited_listen_fd, int ctl_tx_fd);
void honk_sup_install_worker_signals(void);

typedef struct {
    char *buf;
    char **argv;
} sup_cmdline_t;

typedef struct {
    pid_t pid;
    int64_t started_ms;
    int64_t next_respawn_ms;
    int32_t backoff_ms;
} sup_slot_t;

typedef struct {
    int32_t n;
    pid_t sup_pid;
    int sfd;
    int ctl_pair[2];
    int slot_listen_fd[HONK_SUP_MAX_WORKERS];
    sigset_t sup_mask;
    int bus_pair[HONK_SUP_MAX_WORKERS][2];
    sup_slot_t slots[HONK_SUP_MAX_WORKERS];
    pid_t draining_pids[HONK_SUP_MAX_DRAINING];
    int32_t n_draining;
    pid_t upgrade_pid;
    int upgrade_in_progress;
    int shutting_down;
    int force_kill_now;
    int pending_usr2;
    sup_cmdline_t cmdline;
} sup_state_t;

static int64_t sup_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
}

static sup_cmdline_t capture_proc_cmdline(void) {
    sup_cmdline_t res = { NULL, NULL };
    int fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        size_t cap = 4096;
        size_t len = 0;
        char *buf = (char *)malloc(cap);
        if (buf) {
            for (;;) {
                if (len == cap) {
                    if (cap >= 1048576) break;
                    char *nb = (char *)realloc(buf, cap * 2);
                    if (!nb) break;
                    buf = nb;
                    cap *= 2;
                }
                ssize_t r = read(fd, buf + len, cap - len);
                if (r > 0) {
                    len += (size_t)r;
                } else if (r < 0 && errno == EINTR) {
                    continue;
                } else {
                    break;
                }
            }
        }
        close(fd);
        if (buf && len > 0) {
            if (buf[len - 1] != '\0') {
                char *nb = (char *)realloc(buf, len + 1);
                if (nb) {
                    buf = nb;
                    buf[len++] = '\0';
                } else {
                    buf[len - 1] = '\0';
                }
            }
            size_t argc = 0;
            for (size_t i = 0; i < len; i++) {
                if (buf[i] == '\0') argc++;
            }
            char **argv = (char **)calloc(argc + 1, sizeof(char *));
            if (argv) {
                size_t idx = 0;
                size_t pos = 0;
                while (pos < len && idx < argc) {
                    argv[idx++] = buf + pos;
                    pos += strlen(buf + pos) + 1;
                }
                argv[idx] = NULL;
                res.buf = buf;
                res.argv = argv;
                return res;
            }
        }
        free(buf);
    }
    res.buf = strdup("/proc/self/exe");
    res.argv = (char **)calloc(2, sizeof(char *));
    if (res.argv) res.argv[0] = res.buf;
    return res;
}

static void free_proc_cmdline(sup_cmdline_t *c) {
    if (c->argv) {
        free(c->argv);
        c->argv = NULL;
    }
    if (c->buf) {
        free(c->buf);
        c->buf = NULL;
    }
}

static void add_draining_pid(sup_state_t *sup, pid_t pid) {
    if (pid <= 0) return;
    if (sup->n_draining < HONK_SUP_MAX_DRAINING) {
        sup->draining_pids[sup->n_draining++] = pid;
    }
}

static int remove_draining_pid(sup_state_t *sup, pid_t pid) {
    for (int32_t i = 0; i < sup->n_draining; i++) {
        if (sup->draining_pids[i] == pid) {
            sup->draining_pids[i] = sup->draining_pids[--sup->n_draining];
            return 1;
        }
    }
    return 0;
}

static void reap_children(sup_state_t *sup) {
    int st = 0;
    pid_t pid;
    int64_t now = sup_now_ms();
    while ((pid = waitpid(-1, &st, WNOHANG)) > 0) {
        if (remove_draining_pid(sup, pid)) {
            continue;
        }
        if (sup->upgrade_pid > 0 && pid == sup->upgrade_pid) {
            sup->upgrade_pid = 0;
            sup->upgrade_in_progress = 0;
            continue;
        }
        for (int32_t i = 0; i < sup->n; i++) {
            if (sup->slots[i].pid == pid) {
                sup->slots[i].pid = 0;
                if (!sup->shutting_down) {
                    honk_sup_shm_inc_restarts();
                    int64_t uptime = now - sup->slots[i].started_ms;
                    if (uptime >= HONK_SUP_UPTIME_RESET || sup->slots[i].backoff_ms <= 0) {
                        sup->slots[i].backoff_ms = HONK_SUP_BACKOFF_MIN;
                    } else {
                        sup->slots[i].backoff_ms *= 2;
                        if (sup->slots[i].backoff_ms > HONK_SUP_BACKOFF_MAX) {
                            sup->slots[i].backoff_ms = HONK_SUP_BACKOFF_MAX;
                        }
                    }
                    sup->slots[i].next_respawn_ms = now + (int64_t)sup->slots[i].backoff_ms;
                }
                break;
            }
        }
    }
}

/* Spawn one worker in slot `slot_idx`.
 * Returns:
 *   0  in the worker child (caller must return sup->n to Goose main())
 *   >0 child PID in supervisor
 *   -1 fork error in supervisor
 */
static void drain_ctl_fds(sup_state_t *sup) {
    if (sup->ctl_pair[0] < 0) return;
    for (;;) {
        int32_t slot_id = -1;
        struct iovec iov = { .iov_base = &slot_id, .iov_len = sizeof(slot_id) };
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

        ssize_t n = recvmsg(sup->ctl_pair[0], &msg, MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        int received_fd = -1;
        for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
            if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS &&
                cmsg->cmsg_len == CMSG_LEN(sizeof(int))) {
                memcpy(&received_fd, CMSG_DATA(cmsg), sizeof(int));
                break;
            }
        }
        if (received_fd >= 0) {
            int fl = fcntl(received_fd, F_GETFD);
            if (fl >= 0) fcntl(received_fd, F_SETFD, fl | FD_CLOEXEC);
            if (slot_id >= 0 && slot_id < sup->n) {
                if (sup->slot_listen_fd[slot_id] >= 0 && sup->slot_listen_fd[slot_id] != received_fd) {
                    close(sup->slot_listen_fd[slot_id]);
                }
                sup->slot_listen_fd[slot_id] = received_fd;
            } else {
                close(received_fd);
            }
        }
    }
}

static void adopt_inherited_listen_fds(sup_state_t *sup) {
    const char *env = getenv("HONK_INHERIT_LISTEN_FDS");
    if (!env || env[0] == '\0') return;
    const char *p = env;
    int32_t idx = 0;
    while (*p != '\0') {
        char *end = NULL;
        long v = strtol(p, &end, 10);
        if (end == p) break;
        if (v >= 0 && v <= INT_MAX) {
            struct stat st;
            if (fstat((int)v, &st) == 0 && S_ISSOCK(st.st_mode)) {
                int fl = fcntl((int)v, F_GETFD);
                if (fl >= 0) fcntl((int)v, F_SETFD, fl | FD_CLOEXEC);
                if (idx < sup->n) {
                    sup->slot_listen_fd[idx] = (int)v;
                } else {
                    close((int)v);
                }
            }
        }
        idx++;
        if (*end == ',') {
            p = end + 1;
        } else {
            break;
        }
    }
    unsetenv("HONK_INHERIT_LISTEN_FDS");
}

static pid_t spawn_worker(sup_state_t *sup, int32_t slot_idx, int ready_read_fd, int ready_write_fd) {
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) {
        return -1;
    }
    if (pid == 0) {
        if (sup->sfd >= 0) {
            close(sup->sfd);
            sup->sfd = -1;
        }
        if (sup->ctl_pair[0] >= 0) {
            close(sup->ctl_pair[0]);
            sup->ctl_pair[0] = -1;
        }
        if (ready_read_fd >= 0) {
            close(ready_read_fd);
        }

        int inh_fd = sup->slot_listen_fd[slot_idx];
        for (int32_t w = 0; w < sup->n; w++) {
            if (w != slot_idx && sup->slot_listen_fd[w] >= 0) {
                close(sup->slot_listen_fd[w]);
                sup->slot_listen_fd[w] = -1;
            }
        }

        int rx_fd = sup->bus_pair[slot_idx][0];
        int tx_fds[HONK_SUP_MAX_WORKERS];
        for (int32_t w = 0; w < sup->n; w++) {
            if (w != slot_idx) {
                if (sup->bus_pair[w][0] >= 0) close(sup->bus_pair[w][0]);
                tx_fds[w] = sup->bus_pair[w][1];
            } else {
                if (sup->bus_pair[w][1] >= 0) close(sup->bus_pair[w][1]);
                tx_fds[w] = -1;
            }
        }
        honk_sup_set_worker_env(slot_idx, sup->sup_pid, rx_fd, tx_fds, sup->n,
                                ready_write_fd, inh_fd, sup->ctl_pair[1]);

        signal(SIGCHLD, SIG_DFL);
        signal(SIGHUP, SIG_DFL);
        signal(SIGUSR2, SIG_DFL);
        sigprocmask(SIG_UNBLOCK, &sup->sup_mask, NULL);
        honk_sup_install_worker_signals();

        free_proc_cmdline(&sup->cmdline);
        return 0;
    }

    sup->slots[slot_idx].pid = pid;
    sup->slots[slot_idx].started_ms = sup_now_ms();
    sup->slots[slot_idx].next_respawn_ms = 0;
    return pid;
}

/* Wait for replacement worker `new_pid` readiness via ready pipe.
 * Returns:
 *   1  ready signal received (or timeout with live child)
 *   0  child died before becoming ready
 *  -2  shutdown signal received during wait
 */
static int wait_worker_ready(sup_state_t *sup, pid_t new_pid, int rfd) {
    int64_t deadline = sup_now_ms() + HONK_SUP_RELOAD_WAIT;
    for (;;) {
        int64_t rem = deadline - sup_now_ms();
        if (rem <= 0) {
            return 1;
        }
        struct pollfd pfds[3];
        pfds[0].fd = rfd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = sup->sfd;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        pfds[2].fd = sup->ctl_pair[0];
        pfds[2].events = POLLIN;
        pfds[2].revents = 0;

        int wms = (int)(rem > 50 ? 50 : rem);
        int pr = poll(pfds, sup->ctl_pair[0] >= 0 ? 3 : 2, wms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return 1;
        }
        if (sup->ctl_pair[0] >= 0 && (pfds[2].revents & POLLIN)) {
            drain_ctl_fds(sup);
        }
        if (pfds[1].revents & POLLIN) {
            struct signalfd_siginfo si;
            while (read(sup->sfd, &si, sizeof(si)) == (ssize_t)sizeof(si)) {
                if (si.ssi_signo == SIGTERM || si.ssi_signo == SIGINT) {
                    sup->shutting_down = 1;
                    return -2;
                } else if (si.ssi_signo == SIGCHLD) {
                    int st = 0;
                    if (waitpid(new_pid, &st, WNOHANG) == new_pid) {
                        return 0;
                    }
                    reap_children(sup);
                } else if (si.ssi_signo == SIGUSR2) {
                    sup->pending_usr2 = 1;
                }
            }
        }
        if (pfds[0].revents & POLLIN) {
            uint8_t b = 0;
            ssize_t nr = read(rfd, &b, 1);
            if (nr > 0) return 1;
            if (nr == 0) {
                int st = 0;
                while (waitpid(new_pid, &st, 0) < 0 && errno == EINTR) {}
                return 0;
            }
        } else if (pfds[0].revents & (POLLHUP | POLLERR)) {
            int st = 0;
            while (waitpid(new_pid, &st, 0) < 0 && errno == EINTR) {}
            return 0;
        }
    }
}

static void start_binary_upgrade(sup_state_t *sup) {
    if (sup->shutting_down || sup->upgrade_in_progress) return;
    if (sup->upgrade_pid > 0) {
        int st = 0;
        if (waitpid(sup->upgrade_pid, &st, WNOHANG) == sup->upgrade_pid) {
            sup->upgrade_pid = 0;
        } else {
            return;
        }
    }
    drain_ctl_fds(sup);
    sup->upgrade_in_progress = 1;
    fflush(NULL);
    pid_t cpid = fork();
    if (cpid < 0) {
        sup->upgrade_in_progress = 0;
        return;
    }
    if (cpid == 0) {
        char pidbuf[32];
        snprintf(pidbuf, sizeof(pidbuf), "%ld", (long)sup->sup_pid);
        setenv("HONK_UPGRADE_OLD_PID", pidbuf, 1);

        int ufd = honk_sup_get_unix_fd();
        if (ufd >= 0) {
            int fl = fcntl(ufd, F_GETFD);
            if (fl >= 0) fcntl(ufd, F_SETFD, fl & ~FD_CLOEXEC);
            char fdbuf[32];
            snprintf(fdbuf, sizeof(fdbuf), "%d", ufd);
            setenv("HONK_INHERIT_UNIX_FD", fdbuf, 1);
        } else {
            char lbuf[1024];
            size_t pos = 0;
            int has_any = 0;
            for (int32_t i = 0; i < sup->n; i++) {
                int lfd = sup->slot_listen_fd[i];
                if (lfd >= 0) {
                    int fl = fcntl(lfd, F_GETFD);
                    if (fl >= 0) fcntl(lfd, F_SETFD, fl & ~FD_CLOEXEC);
                    has_any = 1;
                }
                int w = snprintf(lbuf + pos, sizeof(lbuf) - pos, "%s%d", i == 0 ? "" : ",", lfd);
                if (w > 0 && pos + (size_t)w < sizeof(lbuf)) pos += (size_t)w;
            }
            if (has_any) {
                setenv("HONK_INHERIT_LISTEN_FDS", lbuf, 1);
            }
        }

        const char *exec_bin = getenv("HONK_EXEC_BIN");
        const char *exec_path = (exec_bin && exec_bin[0] != '\0') ? exec_bin : "/proc/self/exe";
        execv(exec_path, sup->cmdline.argv);
        _exit(127);
    }
    sup->upgrade_pid = cpid;
}

/* Returns:
 *   0  if this process became a worker child (caller returns sup->n)
 *   1  in supervisor after rolling reload finished (or aborted into shutdown)
 */
static int handle_rolling_reload(sup_state_t *sup) {
    reap_children(sup);
    drain_ctl_fds(sup);
    for (int32_t i = 0; i < sup->n; i++) {
        if (sup->shutting_down) return 1;
        pid_t old_pid = sup->slots[i].pid;
        sup->slots[i].next_respawn_ms = 0;
        sup->slots[i].backoff_ms = 0;

        int rpipe[2] = { -1, -1 };
        if (pipe2(rpipe, O_CLOEXEC) < 0) {
            rpipe[0] = rpipe[1] = -1;
        }

        pid_t new_pid = spawn_worker(sup, i, rpipe[0], rpipe[1]);
        if (new_pid == 0) {
            return 0; /* Worker child */
        }
        if (rpipe[1] >= 0) {
            close(rpipe[1]);
            rpipe[1] = -1;
        }
        if (new_pid < 0) {
            if (rpipe[0] >= 0) close(rpipe[0]);
            sup->slots[i].pid = old_pid;
            continue;
        }

        int wr = 1;
        if (rpipe[0] >= 0) {
            wr = wait_worker_ready(sup, new_pid, rpipe[0]);
            close(rpipe[0]);
            rpipe[0] = -1;
        }

        if (wr == -2) {
            /* Shutdown arrived during reload: track both PIDs so graceful shutdown kills/reaps both */
            if (old_pid > 0) add_draining_pid(sup, old_pid);
            return 1;
        }
        if (wr == 0) {
            /* Replacement worker failed before ready: keep old_pid if alive */
            sup->slots[i].pid = old_pid;
            if (old_pid <= 0) {
                sup->slots[i].backoff_ms = HONK_SUP_BACKOFF_MIN;
                sup->slots[i].next_respawn_ms = sup_now_ms() + HONK_SUP_BACKOFF_MIN;
            }
            continue;
        }

        if (old_pid > 0) {
            kill(old_pid, SIGTERM);
            add_draining_pid(sup, old_pid);
        }
    }
    return 1;
}

static int count_live_workers(const sup_state_t *sup) {
    int cnt = sup->n_draining;
    for (int32_t i = 0; i < sup->n; i++) {
        if (sup->slots[i].pid > 0) cnt++;
    }
    return cnt;
}

static void graceful_shutdown(sup_state_t *sup) {
    sup->shutting_down = 1;
    honk_sup_shm_set_draining();

    for (int32_t i = 0; i < sup->n; i++) {
        sup->slots[i].next_respawn_ms = 0;
        if (sup->slots[i].pid > 0) {
            kill(sup->slots[i].pid, SIGTERM);
        }
    }
    for (int32_t j = 0; j < sup->n_draining; j++) {
        if (sup->draining_pids[j] > 0) {
            kill(sup->draining_pids[j], SIGTERM);
        }
    }

    int32_t drain_ms = honk_sup_resolve_drain_ms();
    int64_t deadline = sup_now_ms() + (int64_t)drain_ms + 2000LL;

    while (count_live_workers(sup) > 0 && !sup->force_kill_now) {
        reap_children(sup);
        if (count_live_workers(sup) == 0) break;
        int64_t rem = deadline - sup_now_ms();
        if (rem <= 0) break;

        struct pollfd pfd = { .fd = sup->sfd, .events = POLLIN, .revents = 0 };
        int wms = (int)(rem > 50 ? 50 : rem);
        int pr = poll(&pfd, 1, wms);
        if (pr > 0 && (pfd.revents & POLLIN)) {
            struct signalfd_siginfo si;
            while (read(sup->sfd, &si, sizeof(si)) == (ssize_t)sizeof(si)) {
                if (si.ssi_signo == SIGINT) {
                    sup->force_kill_now = 1;
                } else if (si.ssi_signo == SIGCHLD) {
                    reap_children(sup);
                }
            }
        }
    }

    /* Force-kill any stragglers and reap synchronously so zero zombies remain. */
    for (int32_t i = 0; i < sup->n; i++) {
        pid_t p = sup->slots[i].pid;
        if (p > 0) {
            kill(p, SIGKILL);
            int st = 0;
            while (waitpid(p, &st, 0) < 0 && errno == EINTR) {}
            sup->slots[i].pid = 0;
        }
    }
    for (int32_t j = 0; j < sup->n_draining; j++) {
        pid_t p = sup->draining_pids[j];
        if (p > 0) {
            kill(p, SIGKILL);
            int st = 0;
            while (waitpid(p, &st, 0) < 0 && errno == EINTR) {}
        }
    }
    sup->n_draining = 0;

    if (sup->sfd >= 0) {
        close(sup->sfd);
        sup->sfd = -1;
    }
    if (sup->ctl_pair[0] >= 0) {
        close(sup->ctl_pair[0]);
        sup->ctl_pair[0] = -1;
    }
    if (sup->ctl_pair[1] >= 0) {
        close(sup->ctl_pair[1]);
        sup->ctl_pair[1] = -1;
    }
    for (int32_t w = 0; w < sup->n; w++) {
        if (sup->slot_listen_fd[w] >= 0) {
            close(sup->slot_listen_fd[w]);
            sup->slot_listen_fd[w] = -1;
        }
        if (sup->bus_pair[w][0] >= 0) {
            close(sup->bus_pair[w][0]);
            sup->bus_pair[w][0] = -1;
        }
        if (sup->bus_pair[w][1] >= 0) {
            close(sup->bus_pair[w][1]);
            sup->bus_pair[w][1] = -1;
        }
    }
    /* If upgrading, keep the Unix socket file alive for the new supervisor. */
    honk_sup_close_unix(!sup->upgrade_in_progress);
    honk_sup_shm_unmap();
    free_proc_cmdline(&sup->cmdline);
    exit(0);
}

int32_t honk_supervise_workers(int32_t n) {
    int32_t already = honk_sup_is_fork_init();
    if (already > 0) {
        return already;
    }
    if (n == 0) {
        n = honk_sup_detect_cpus();
    }
    if (n < 1 || n > HONK_SUP_MAX_WORKERS) {
        fprintf(stderr, "honk: supervised worker count %d out of range (expected 0=auto or 1..%d)\n",
                (int)n, HONK_SUP_MAX_WORKERS);
        fflush(stderr);
        _exit(1);
    }
    if (honk_sup_open_dbs() > 0) {
        fprintf(stderr, "honk: cannot supervise %d workers with an open SQLite handle; "
                        "call honk::supervise() before db_open()\n",
                (int)n);
        fflush(stderr);
        _exit(1);
    }
    if (honk_sup_prepare_unix() < 0) {
        fprintf(stderr, "honk: cannot bind unix socket for supervisor\n");
        fflush(stderr);
        _exit(1);
    }
    if (honk_sup_shm_init(n) < 0) {
        fprintf(stderr, "honk: cannot allocate shared memory for supervisor\n");
        fflush(stderr);
        _exit(1);
    }
    honk_sup_set_fork_init(1);

    sup_state_t sup;
    memset(&sup, 0, sizeof(sup));
    sup.n = n;
    sup.sup_pid = getpid();
    sup.sfd = -1;
    sup.ctl_pair[0] = -1;
    sup.ctl_pair[1] = -1;
    for (int32_t w = 0; w < HONK_SUP_MAX_WORKERS; w++) {
        sup.bus_pair[w][0] = -1;
        sup.bus_pair[w][1] = -1;
        sup.slot_listen_fd[w] = -1;
    }

    sup.cmdline = capture_proc_cmdline();
    adopt_inherited_listen_fds(&sup);

    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sup.ctl_pair) < 0) {
        sup.ctl_pair[0] = sup.ctl_pair[1] = -1;
    }

    /* Read and clear HONK_UPGRADE_OLD_PID before spawning workers so workers do not inherit it. */
    pid_t upgrade_old_pid = 0;
    {
        const char *old_env = getenv("HONK_UPGRADE_OLD_PID");
        if (old_env && old_env[0] != '\0') {
            char *end = NULL;
            long v = strtol(old_env, &end, 10);
            if (end && *end == '\0' && v > 1 && v != (long)sup.sup_pid) {
                upgrade_old_pid = (pid_t)v;
            }
            unsetenv("HONK_UPGRADE_OLD_PID");
        }
    }

    for (int32_t w = 0; w < n; w++) {
        if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sup.bus_pair[w]) < 0) {
            for (int32_t k = 0; k < w; k++) {
                close(sup.bus_pair[k][0]);
                close(sup.bus_pair[k][1]);
                sup.bus_pair[k][0] = sup.bus_pair[k][1] = -1;
            }
            fprintf(stderr, "honk: supervisor bus socketpair() failed\n");
            fflush(stderr);
            free_proc_cmdline(&sup.cmdline);
            honk_sup_shm_unmap();
            _exit(1);
        }
        int bsz = 262144;
        setsockopt(sup.bus_pair[w][0], SOL_SOCKET, SO_RCVBUF, &bsz, sizeof(bsz));
        setsockopt(sup.bus_pair[w][1], SOL_SOCKET, SO_SNDBUF, &bsz, sizeof(bsz));
    }

    signal(SIGPIPE, SIG_IGN);
    sigemptyset(&sup.sup_mask);
    sigaddset(&sup.sup_mask, SIGCHLD);
    sigaddset(&sup.sup_mask, SIGTERM);
    sigaddset(&sup.sup_mask, SIGINT);
    sigaddset(&sup.sup_mask, SIGHUP);
    sigaddset(&sup.sup_mask, SIGUSR2);
    sigprocmask(SIG_BLOCK, &sup.sup_mask, NULL);

    sup.sfd = signalfd(-1, &sup.sup_mask, SFD_NONBLOCK | SFD_CLOEXEC);
    if (sup.sfd < 0) {
        fprintf(stderr, "honk: signalfd() failed\n");
        fflush(stderr);
        free_proc_cmdline(&sup.cmdline);
        honk_sup_shm_unmap();
        _exit(1);
    }

    /* Fork initial n workers. */
    for (int32_t i = 0; i < n; i++) {
        pid_t pid = spawn_worker(&sup, i, -1, -1);
        if (pid == 0) {
            return n; /* Worker child enters honk_worker_init() + honk::serve() */
        }
        if (pid < 0) {
            graceful_shutdown(&sup);
        }
    }

    /* If upgraded via SIGUSR2, wait until all new workers are listening (up to 3s),
     * then terminate old supervisor. */
    if (upgrade_old_pid > 0) {
        int64_t dl = sup_now_ms() + HONK_SUP_UPGRADE_WAIT;
        while (honk_sup_shm_workers_ready() < (int64_t)n) {
            int64_t rem = dl - sup_now_ms();
            if (rem <= 0) break;
            struct pollfd pfds[2];
            pfds[0].fd = sup.sfd;
            pfds[0].events = POLLIN;
            pfds[0].revents = 0;
            pfds[1].fd = sup.ctl_pair[0];
            pfds[1].events = POLLIN;
            pfds[1].revents = 0;
            int wms = (int)(rem > 10 ? 10 : rem);
            int pr = poll(pfds, sup.ctl_pair[0] >= 0 ? 2 : 1, wms);
            if (pr > 0) {
                if (sup.ctl_pair[0] >= 0 && (pfds[1].revents & POLLIN)) {
                    drain_ctl_fds(&sup);
                }
                if (pfds[0].revents & POLLIN) {
                    struct signalfd_siginfo si;
                    while (read(sup.sfd, &si, sizeof(si)) == (ssize_t)sizeof(si)) {
                        if (si.ssi_signo == SIGTERM || si.ssi_signo == SIGINT) {
                            graceful_shutdown(&sup);
                        } else if (si.ssi_signo == SIGCHLD) {
                            reap_children(&sup);
                        } else if (si.ssi_signo == SIGUSR2) {
                            sup.pending_usr2 = 1;
                        }
                    }
                }
            }
        }
        drain_ctl_fds(&sup);
        kill(upgrade_old_pid, SIGTERM);
    }

    /* Supervisor event loop (never returns). */
    for (;;) {
        drain_ctl_fds(&sup);
        if (sup.shutting_down) {
            graceful_shutdown(&sup);
        }
        if (sup.pending_usr2) {
            sup.pending_usr2 = 0;
            start_binary_upgrade(&sup);
        }

        int64_t now = sup_now_ms();
        int timeout_ms = 50;
        for (int32_t i = 0; i < sup.n; i++) {
            if (sup.slots[i].pid == 0 && sup.slots[i].next_respawn_ms > 0) {
                if (now >= sup.slots[i].next_respawn_ms) {
                    sup.slots[i].next_respawn_ms = 0;
                    pid_t rpid = spawn_worker(&sup, i, -1, -1);
                    if (rpid == 0) {
                        return n; /* Respawned worker child */
                    }
                    if (rpid < 0) {
                        sup.slots[i].backoff_ms = HONK_SUP_BACKOFF_MAX;
                        sup.slots[i].next_respawn_ms = now + HONK_SUP_BACKOFF_MAX;
                    }
                } else {
                    int64_t rem = sup.slots[i].next_respawn_ms - now;
                    if (rem < (int64_t)timeout_ms) {
                        timeout_ms = (int)(rem > 1 ? rem : 1);
                    }
                }
            }
        }

        struct pollfd pfds[2];
        pfds[0].fd = sup.sfd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = sup.ctl_pair[0];
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        int pr = poll(pfds, sup.ctl_pair[0] >= 0 ? 2 : 1, timeout_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            graceful_shutdown(&sup);
        }
        if (pr > 0) {
            if (sup.ctl_pair[0] >= 0 && (pfds[1].revents & POLLIN)) {
                drain_ctl_fds(&sup);
            }
            if (pfds[0].revents & POLLIN) {
                struct signalfd_siginfo si;
                int need_reload = 0;
                int need_upgrade = 0;
                while (read(sup.sfd, &si, sizeof(si)) == (ssize_t)sizeof(si)) {
                    uint32_t sig = si.ssi_signo;
                    if (sig == SIGTERM || sig == SIGINT) {
                        graceful_shutdown(&sup);
                    } else if (sig == SIGCHLD) {
                        reap_children(&sup);
                    } else if (sig == SIGHUP) {
                        need_reload = 1;
                    } else if (sig == SIGUSR2) {
                        need_upgrade = 1;
                    }
                }
                if (need_reload) {
                    if (handle_rolling_reload(&sup) == 0) {
                        return n; /* Reloaded worker child */
                    }
                    if (sup.shutting_down) {
                        graceful_shutdown(&sup);
                    }
                }
                if (need_upgrade) {
                    start_binary_upgrade(&sup);
                }
            }
        }
    }
}
