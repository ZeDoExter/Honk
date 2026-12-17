/* honk_proc_shim.c -- Zero-shell argv[] subprocess runner + OS filesystem ops.
 *
 * Security & correctness guarantees:
 *  - No shell (/bin/sh) invocation: builds char *argv[65] from NUL-separated
 *    buffers and invokes execvp(argv[0], argv) directly.
 *  - Async-signal-safe child setup: all heap allocations happen before fork();
 *    child resets SIGINT/SIGTERM/SIGPIPE/SIGCHLD to SIG_DFL, unblocks signal
 *    mask, clears O_NONBLOCK on 0/1/2, closes all fds >= 3 via SYS_close_range
 *    (with /proc/self/fd getdents64 fallback), and _exit(127) on exec failure.
 *  - Non-blocking poll() loop pumps stdin/stdout/stderr simultaneously (zero
 *    64 KiB pipe deadlock), enforces max_out cap, and weak-links Honk's
 *    honk_req_client_fd() / honk_req_deadline_ms() / honk_should_stop() so
 *    client disconnect or request deadline immediately SIGKILLs and reaps
 *    the child (zero zombies).
 *  - Symlink-safe remove_all via openat(..., O_NOFOLLOW | O_DIRECTORY) +
 *    fdopendir + fstatat(..., AT_SYMLINK_NOFOLLOW) + unlinkat.
 *  - Stack discipline: all Goose builder writes go through honk_rref.h.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "honk_rref.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define HPROC_MAX_ARGS     64
#define HPROC_IO_BUF       16384
#define HPROC_MAX_PATH     4096
#define HPROC_MAX_RM_DEPTH 512

#pragma pack(push, 1)
typedef struct {
    uint8_t *data;
    int64_t len;
} sl_u8_proc;

typedef struct {
    int64_t *data;
    int64_t len;
} sl_i64_proc;
#pragma pack(pop)

/* Weak-linked Honk server cancel/deadline context (NULL in standalone binaries). */
extern int64_t honk_req_deadline_ms(void) __attribute__((weak));
extern int32_t honk_req_client_fd(void) __attribute__((weak));
extern int32_t honk_req_cancelled(void) __attribute__((weak));
extern int32_t honk_should_stop(void) __attribute__((weak));

static pthread_once_t g_hproc_sigpipe_once = PTHREAD_ONCE_INIT;
static void hproc_ignore_sigpipe(void) {
    signal(SIGPIPE, SIG_IGN);
}

static int64_t hproc_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

static int hproc_has_nul(const uint8_t *data, int64_t len) {
    if (len <= 0) return 0;
    if (!data) return 1;
    return memchr(data, 0, (size_t)len) != NULL;
}

static char *hproc_dup_cstr(sl_u8_proc s, int64_t max_len) {
    if (s.len < 0 || s.len > max_len) return NULL;
    if (s.len > 0 && hproc_has_nul(s.data, s.len)) return NULL;
    char *out = (char *)malloc((size_t)s.len + 1);
    if (!out) return NULL;
    if (s.len > 0) memcpy(out, s.data, (size_t)s.len);
    out[s.len] = '\0';
    return out;
}

static int hproc_build_argv(int32_t argc, sl_u8_proc args_buf,
                            char **argv_out, char **buf_out) {
    if (argc <= 0 || argc > HPROC_MAX_ARGS) return -1;
    if (!args_buf.data || args_buf.len <= 0 || args_buf.len > (int64_t)(1 << 20)) return -1;
    char *copy = (char *)malloc((size_t)args_buf.len);
    if (!copy) return -1;
    memcpy(copy, args_buf.data, (size_t)args_buf.len);

    int64_t pos = 0;
    for (int32_t i = 0; i < argc; i++) {
        if (pos >= args_buf.len) {
            free(copy);
            return -1;
        }
        argv_out[i] = copy + pos;
        void *nul = memchr(copy + pos, 0, (size_t)(args_buf.len - pos));
        if (!nul) {
            free(copy);
            return -1;
        }
        pos = ((char *)nul - copy) + 1;
    }
    if (pos != args_buf.len || argv_out[0][0] == '\0') {
        free(copy);
        return -1;
    }
    argv_out[argc] = NULL;
    *buf_out = copy;
    return 0;
}

/* Async-signal-safe child setup: reset signals, unmask, chdir, dup2 stdio,
 * clear O_NONBLOCK on 0/1/2, close all fds >= 3, execvp, _exit(127). */
static void hproc_child_exec(char **argv, const char *cwd,
                             int in_r, int out_w, int err_w) {
    sigset_t empty;
    sigemptyset(&empty);
    sigprocmask(SIG_SETMASK, &empty, NULL);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_DFL;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGPIPE, &sa, NULL);
    sigaction(SIGCHLD, &sa, NULL);

    if (cwd && cwd[0] != '\0') {
        if (chdir(cwd) != 0) _exit(127);
    }

    /* Relocate any target fd < 3 so dup2(0/1/2) never clobbers another target. */
    if (in_r < 3) {
        int nfd = fcntl(in_r, F_DUPFD_CLOEXEC, 3);
        if (nfd < 0) _exit(127);
        close(in_r);
        in_r = nfd;
    }
    if (out_w < 3) {
        int nfd = fcntl(out_w, F_DUPFD_CLOEXEC, 3);
        if (nfd < 0) _exit(127);
        close(out_w);
        out_w = nfd;
    }
    if (err_w < 3) {
        int nfd = fcntl(err_w, F_DUPFD_CLOEXEC, 3);
        if (nfd < 0) _exit(127);
        close(err_w);
        err_w = nfd;
    }

    if (dup2(in_r, 0) < 0) _exit(127);
    if (dup2(out_w, 1) < 0) _exit(127);
    if (dup2(err_w, 2) < 0) _exit(127);

    for (int fd = 0; fd < 3; fd++) {
        fcntl(fd, F_SETFD, 0);
        int fl = fcntl(fd, F_GETFL, 0);
        if (fl >= 0 && (fl & O_NONBLOCK)) {
            fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
        }
    }

#ifdef SYS_close_range
    if (syscall(SYS_close_range, 3U, ~0U, 0U) == 0) goto fds_closed;
#endif
    {
        int dfd = open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd >= 0) {
            struct hproc_dirent64 {
                uint64_t d_ino;
                int64_t d_off;
                unsigned short d_reclen;
                unsigned char d_type;
                char d_name[];
            };
            char dbuf[4096];
            for (;;) {
                long nread = syscall(SYS_getdents64, dfd, dbuf, sizeof(dbuf));
                if (nread <= 0) break;
                long bpos = 0;
                while (bpos < nread) {
                    struct hproc_dirent64 *d = (struct hproc_dirent64 *)(dbuf + bpos);
                    const char *s = d->d_name;
                    if (*s >= '0' && *s <= '9') {
                        int f = 0;
                        while (*s >= '0' && *s <= '9') {
                            f = f * 10 + (*s - '0');
                            s++;
                        }
                        if (*s == '\0' && f >= 3 && f != dfd) {
                            close(f);
                        }
                    }
                    bpos += d->d_reclen;
                }
            }
            close(dfd);
            goto fds_closed;
        }
    }
    {
        long maxfd = sysconf(_SC_OPEN_MAX);
        if (maxfd < 0 || maxfd > 65536) maxfd = 4096;
        for (int f = 3; f < (int)maxfd; f++) close(f);
    }

fds_closed:
    execvp(argv[0], argv);
    _exit(127);
}

static int hproc_is_cancelled(int32_t cfd) {
    if (honk_should_stop && honk_should_stop()) return 1;
    if (honk_req_cancelled && honk_req_cancelled()) return 1;
    if (honk_req_deadline_ms) {
        int64_t rd = honk_req_deadline_ms();
        if (rd > 0 && hproc_now_ms() >= rd) return 1;
    }
    if (cfd >= 0) {
        struct pollfd pfd;
        pfd.fd = cfd;
        pfd.events = POLLRDHUP | POLLHUP | POLLERR;
        pfd.revents = 0;
        int rc;
        do {
            rc = poll(&pfd, 1, 0);
        } while (rc < 0 && errno == EINTR);
        if (rc > 0 && (pfd.revents & (POLLRDHUP | POLLHUP | POLLERR | POLLNVAL))) {
            return 1;
        }
    }
    return 0;
}

static int64_t hproc_min_deadline(int64_t a, int64_t b) {
    if (a <= 0) return b;
    if (b <= 0) return a;
    return a < b ? a : b;
}

static int hproc_reap_blocking(pid_t pid, int *st_out) {
    int st = 0;
    pid_t rc;
    do {
        rc = waitpid(pid, &st, 0);
    } while (rc < 0 && errno == EINTR);
    if (rc == pid) {
        *st_out = st;
        return 0;
    }
    return -1;
}

/* Wait for child exit after stdout/stderr pipes reached EOF, while still
 * honoring deadline/client-disconnect cancellation. */
static void hproc_wait_after_eof(pid_t pid, int64_t eff_deadline, int64_t req_deadline,
                                 int32_t cfd, int *st_out,
                                 int *timed_out, int *cancelled) {
    int st = 0;
    pid_t wr;
    do {
        wr = waitpid(pid, &st, WNOHANG);
    } while (wr < 0 && errno == EINTR);
    if (wr == pid) {
        *st_out = st;
        return;
    }

    int pidfd = -1;
#ifdef SYS_pidfd_open
    pidfd = (int)syscall(SYS_pidfd_open, pid, 0U);
#endif
    for (;;) {
        if (hproc_is_cancelled(cfd)) {
            *cancelled = 1;
            break;
        }
        int rem = -1;
        if (eff_deadline > 0) {
            int64_t left = eff_deadline - hproc_now_ms();
            if (left <= 0) {
                if (req_deadline > 0 && hproc_now_ms() >= req_deadline) *cancelled = 1;
                else *timed_out = 1;
                break;
            }
            rem = left > 2000000000LL ? 2000000000 : (int)left;
        }
        if (pidfd >= 0) {
            struct pollfd pfds[2];
            nfds_t nfds = 1;
            pfds[0].fd = pidfd;
            pfds[0].events = POLLIN;
            pfds[0].revents = 0;
            if (cfd >= 0) {
                pfds[1].fd = cfd;
                pfds[1].events = POLLRDHUP | POLLHUP | POLLERR;
                pfds[1].revents = 0;
                nfds = 2;
            }
            int rc = poll(pfds, nfds, rem);
            if (rc < 0) {
                if (errno == EINTR) continue;
                *cancelled = 1;
                break;
            }
            if (nfds == 2 && (pfds[1].revents & (POLLRDHUP | POLLHUP | POLLERR | POLLNVAL))) {
                *cancelled = 1;
                break;
            }
            if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) {
                if (hproc_reap_blocking(pid, &st) == 0) {
                    *st_out = st;
                }
                close(pidfd);
                return;
            }
        } else {
            int step = (rem < 0 || rem > 5) ? 5 : rem;
            if (cfd >= 0) {
                struct pollfd pfd;
                pfd.fd = cfd;
                pfd.events = POLLRDHUP | POLLHUP | POLLERR;
                pfd.revents = 0;
                int rc = poll(&pfd, 1, step);
                if (rc > 0 && (pfd.revents & (POLLRDHUP | POLLHUP | POLLERR | POLLNVAL))) {
                    *cancelled = 1;
                    break;
                }
            } else {
                poll(NULL, 0, step);
            }
            do {
                wr = waitpid(pid, &st, WNOHANG);
            } while (wr < 0 && errno == EINTR);
            if (wr == pid) {
                *st_out = st;
                return;
            }
        }
    }
    if (pidfd >= 0) close(pidfd);
    kill(pid, SIGKILL);
    hproc_reap_blocking(pid, &st);
    *st_out = st;
}

static void hproc_fill_meta(sl_i64_proc meta_out, int32_t exit_code, int32_t term_sig,
                            int timed_out, int cancelled, int overflow, int ok) {
    if (meta_out.data && meta_out.len >= 6) {
        meta_out.data[0] = (int64_t)exit_code;
        meta_out.data[1] = (int64_t)term_sig;
        meta_out.data[2] = timed_out ? 1 : 0;
        meta_out.data[3] = cancelled ? 1 : 0;
        meta_out.data[4] = overflow ? 1 : 0;
        meta_out.data[5] = ok ? 1 : 0;
    }
}

/* Safe no-shell subprocess runner with non-blocking stdin/stdout/stderr poll loop.
 * meta_out[0..5] = { exit_code, term_sig, timed_out, cancelled, overflow, ok }.
 * Returns 0 on ok, -1 on failure. */
int32_t hproc_pipe(int32_t argc, sl_u8_proc args_buf, sl_u8_proc stdin_data,
                   gs_rref stdout_out, gs_rref stderr_out,
                   int32_t timeout_ms, int64_t max_out, sl_u8_proc cwd,
                   sl_i64_proc meta_out) {
    pthread_once(&g_hproc_sigpipe_once, hproc_ignore_sigpipe);
    hproc_fill_meta(meta_out, -1, 0, 0, 0, 0, 0);

    if (max_out < 0 || stdin_data.len < 0) return -1;
    if (stdin_data.len > 0 && !stdin_data.data) return -1;
    if (stdout_out.hdr == stderr_out.hdr) return -1;

    int32_t cfd = (honk_req_client_fd) ? honk_req_client_fd() : -1;
    if (hproc_is_cancelled(cfd)) {
        hproc_fill_meta(meta_out, -1, 0, 0, 1, 0, 0);
        return -1;
    }

    char *argv[HPROC_MAX_ARGS + 1];
    char *args_copy = NULL;
    if (hproc_build_argv(argc, args_buf, argv, &args_copy) != 0) {
        return -1;
    }

    char *cwd_c = NULL;
    if (cwd.len > 0) {
        cwd_c = hproc_dup_cstr(cwd, HPROC_MAX_PATH - 1);
        if (!cwd_c) {
            free(args_copy);
            return -1;
        }
    }

    int in_p[2] = {-1, -1};
    int out_p[2] = {-1, -1};
    int err_p[2] = {-1, -1};
    if (pipe2(in_p, O_NONBLOCK | O_CLOEXEC) != 0 ||
        pipe2(out_p, O_NONBLOCK | O_CLOEXEC) != 0 ||
        pipe2(err_p, O_NONBLOCK | O_CLOEXEC) != 0) {
        if (in_p[0] >= 0) close(in_p[0]);
        if (in_p[1] >= 0) close(in_p[1]);
        if (out_p[0] >= 0) close(out_p[0]);
        if (out_p[1] >= 0) close(out_p[1]);
        if (err_p[0] >= 0) close(err_p[0]);
        if (err_p[1] >= 0) close(err_p[1]);
        free(args_copy);
        free(cwd_c);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(in_p[0]); close(in_p[1]);
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        free(args_copy);
        free(cwd_c);
        return -1;
    }

    if (pid == 0) {
        close(in_p[1]);
        close(out_p[0]);
        close(err_p[0]);
        hproc_child_exec(argv, cwd_c, in_p[0], out_p[1], err_p[1]);
    }

    /* Parent */
    free(args_copy);
    free(cwd_c);
    close(in_p[0]);
    close(out_p[1]);
    close(err_p[1]);

    int stdin_fd = in_p[1];
    int stdout_fd = out_p[0];
    int stderr_fd = err_p[0];
    size_t stdin_off = 0;
    if (stdin_data.len == 0) {
        close(stdin_fd);
        stdin_fd = -1;
    }

    int64_t out_bytes = 0;
    int64_t err_bytes = 0;
    int timed_out = 0;
    int cancelled = 0;
    int overflow = 0;

    int64_t op_deadline = (timeout_ms > 0) ? hproc_now_ms() + (int64_t)timeout_ms : 0;
    int64_t req_deadline = (honk_req_deadline_ms) ? honk_req_deadline_ms() : 0;
    int64_t eff_deadline = hproc_min_deadline(op_deadline, req_deadline);

    char iobuf[HPROC_IO_BUF];

    while (stdin_fd >= 0 || stdout_fd >= 0 || stderr_fd >= 0) {
        if (hproc_is_cancelled(cfd)) {
            cancelled = 1;
            break;
        }
        int rem = -1;
        if (eff_deadline > 0) {
            int64_t left = eff_deadline - hproc_now_ms();
            if (left <= 0) {
                if (req_deadline > 0 && hproc_now_ms() >= req_deadline) cancelled = 1;
                else timed_out = 1;
                break;
            }
            rem = left > 2000000000LL ? 2000000000 : (int)left;
        }

        struct pollfd pfds[4];
        int kinds[4]; /* 0=in, 1=out, 2=err, 3=cfd */
        nfds_t nfds = 0;
        if (stdin_fd >= 0) {
            pfds[nfds].fd = stdin_fd;
            pfds[nfds].events = POLLOUT;
            pfds[nfds].revents = 0;
            kinds[nfds++] = 0;
        }
        if (stdout_fd >= 0) {
            pfds[nfds].fd = stdout_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            kinds[nfds++] = 1;
        }
        if (stderr_fd >= 0) {
            pfds[nfds].fd = stderr_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            kinds[nfds++] = 2;
        }
        if (cfd >= 0) {
            pfds[nfds].fd = cfd;
            pfds[nfds].events = POLLRDHUP | POLLHUP | POLLERR;
            pfds[nfds].revents = 0;
            kinds[nfds++] = 3;
        }

        int rc = poll(pfds, nfds, rem);
        if (rc < 0) {
            if (errno == EINTR) continue;
            cancelled = 1;
            break;
        }
        if (rc == 0) {
            continue;
        }

        int cfd_dead = 0;
        for (nfds_t i = 0; i < nfds; i++) {
            if (kinds[i] == 3 &&
                (pfds[i].revents & (POLLRDHUP | POLLHUP | POLLERR | POLLNVAL))) {
                cfd_dead = 1;
                break;
            }
        }
        if (cfd_dead) {
            cancelled = 1;
            break;
        }

        for (nfds_t i = 0; i < nfds; i++) {
            short rev = pfds[i].revents;
            if (rev == 0) continue;

            if (kinds[i] == 0 && stdin_fd >= 0) {
                while (stdin_off < (size_t)stdin_data.len) {
                    size_t want = (size_t)stdin_data.len - stdin_off;
                    ssize_t w = write(stdin_fd, stdin_data.data + stdin_off, want);
                    if (w > 0) {
                        stdin_off += (size_t)w;
                        continue;
                    }
                    if (w < 0 && errno == EINTR) continue;
                    if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                    /* EPIPE or closed read end: close write pipe cleanly. */
                    close(stdin_fd);
                    stdin_fd = -1;
                    break;
                }
                if (stdin_fd >= 0 && stdin_off >= (size_t)stdin_data.len) {
                    close(stdin_fd);
                    stdin_fd = -1;
                }
            } else if (kinds[i] == 1 && stdout_fd >= 0) {
                for (;;) {
                    ssize_t r = read(stdout_fd, iobuf, sizeof(iobuf));
                    if (r > 0) {
                        if (out_bytes + (int64_t)r > max_out) {
                            int64_t fit = max_out - out_bytes;
                            if (fit > 0) {
                                honk_rref_append(stdout_out, iobuf, fit);
                                out_bytes += fit;
                            }
                            overflow = 1;
                            break;
                        }
                        honk_rref_append(stdout_out, iobuf, (int64_t)r);
                        out_bytes += (int64_t)r;
                        continue;
                    }
                    if (r == 0) {
                        close(stdout_fd);
                        stdout_fd = -1;
                        break;
                    }
                    if (errno == EINTR) continue;
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    close(stdout_fd);
                    stdout_fd = -1;
                    break;
                }
                if (overflow) break;
            } else if (kinds[i] == 2 && stderr_fd >= 0) {
                for (;;) {
                    ssize_t r = read(stderr_fd, iobuf, sizeof(iobuf));
                    if (r > 0) {
                        if (err_bytes + (int64_t)r > max_out) {
                            int64_t fit = max_out - err_bytes;
                            if (fit > 0) {
                                honk_rref_append(stderr_out, iobuf, fit);
                                err_bytes += fit;
                            }
                            overflow = 1;
                            break;
                        }
                        honk_rref_append(stderr_out, iobuf, (int64_t)r);
                        err_bytes += (int64_t)r;
                        continue;
                    }
                    if (r == 0) {
                        close(stderr_fd);
                        stderr_fd = -1;
                        break;
                    }
                    if (errno == EINTR) continue;
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    close(stderr_fd);
                    stderr_fd = -1;
                    break;
                }
                if (overflow) break;
            }
        }
        if (overflow) break;
    }

    if (stdin_fd >= 0) close(stdin_fd);
    if (stdout_fd >= 0) close(stdout_fd);
    if (stderr_fd >= 0) close(stderr_fd);

    int st = 0;
    if (timed_out || cancelled || overflow) {
        kill(pid, SIGKILL);
        hproc_reap_blocking(pid, &st);
    } else {
        hproc_wait_after_eof(pid, eff_deadline, req_deadline, cfd, &st, &timed_out, &cancelled);
    }

    int32_t exit_code = WIFEXITED(st) ? (int32_t)WEXITSTATUS(st) : -1;
    int32_t term_sig = WIFSIGNALED(st) ? (int32_t)WTERMSIG(st) : 0;
    int ok = (!timed_out && !cancelled && !overflow && WIFEXITED(st) && exit_code == 0) ? 1 : 0;

    hproc_fill_meta(meta_out, exit_code, term_sig, timed_out, cancelled, overflow, ok);
    return ok ? 0 : -1;
}

/* Spawn background child with stdin/stdout/stderr -> /dev/null.
 * Returns pid > 0 on success, -1 on error. */
int32_t hproc_spawn(int32_t argc, sl_u8_proc args_buf, sl_u8_proc cwd) {
    char *argv[HPROC_MAX_ARGS + 1];
    char *args_copy = NULL;
    if (hproc_build_argv(argc, args_buf, argv, &args_copy) != 0) {
        return -1;
    }

    char *cwd_c = NULL;
    if (cwd.len > 0) {
        cwd_c = hproc_dup_cstr(cwd, HPROC_MAX_PATH - 1);
        if (!cwd_c) {
            free(args_copy);
            return -1;
        }
    }

    int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (devnull < 0) {
        free(args_copy);
        free(cwd_c);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(devnull);
        free(args_copy);
        free(cwd_c);
        return -1;
    }
    if (pid == 0) {
        hproc_child_exec(argv, cwd_c, devnull, devnull, devnull);
    }

    close(devnull);
    free(args_copy);
    free(cwd_c);
    return (int32_t)pid;
}

/* Non-blocking poll on child pid.
 * meta_out[0] = done (1/0), meta_out[1] = exit_code (-1 if signaled/error). */
int32_t hproc_poll(int32_t pid, sl_i64_proc meta_out) {
    int done = 1;
    int64_t code = -1;
    if (pid > 0) {
        int st = 0;
        pid_t rc;
        do {
            rc = waitpid((pid_t)pid, &st, WNOHANG);
        } while (rc < 0 && errno == EINTR);
        if (rc == 0) {
            done = 0;
            code = 0;
        } else if (rc == (pid_t)pid) {
            done = 1;
            code = WIFEXITED(st) ? (int64_t)WEXITSTATUS(st) : -1;
        }
    }
    if (meta_out.data && meta_out.len >= 2) {
        meta_out.data[0] = done;
        meta_out.data[1] = code;
    }
    return done;
}

int32_t hproc_kill(int32_t pid, int32_t sig) {
    if (pid <= 0 || sig < 0) return 0;
    return kill((pid_t)pid, (int)sig) == 0 ? 1 : 0;
}

/* Wait up to timeout_ms for child pid (timeout_ms < 0 waits indefinitely).
 * meta_out[0] = exit_code, meta_out[1] = ok (1 iff exited normally with 0). */
int32_t hproc_wait(int32_t pid, int32_t timeout_ms, sl_i64_proc meta_out) {
    int64_t code = -1;
    int ok = 0;
    if (pid <= 0) goto out;

    int st = 0;
    pid_t wr;
    do {
        wr = waitpid((pid_t)pid, &st, WNOHANG);
    } while (wr < 0 && errno == EINTR);

    if (wr == (pid_t)pid) {
        code = WIFEXITED(st) ? (int64_t)WEXITSTATUS(st) : -1;
        ok = (WIFEXITED(st) && code == 0) ? 1 : 0;
        goto out;
    }
    if (wr < 0 || timeout_ms == 0) goto out;

    int64_t deadline = (timeout_ms > 0) ? hproc_now_ms() + (int64_t)timeout_ms : 0;
    int pidfd = -1;
#ifdef SYS_pidfd_open
    pidfd = (int)syscall(SYS_pidfd_open, (pid_t)pid, 0U);
#endif
    for (;;) {
        int rem = -1;
        if (deadline > 0) {
            int64_t left = deadline - hproc_now_ms();
            if (left <= 0) break;
            rem = left > 2000000000LL ? 2000000000 : (int)left;
        }
        if (pidfd >= 0) {
            struct pollfd pfd;
            pfd.fd = pidfd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            int rc = poll(&pfd, 1, rem);
            if (rc < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (rc == 0) continue;
            if (pfd.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) {
                if (hproc_reap_blocking((pid_t)pid, &st) == 0) {
                    code = WIFEXITED(st) ? (int64_t)WEXITSTATUS(st) : -1;
                    ok = (WIFEXITED(st) && code == 0) ? 1 : 0;
                }
                break;
            }
        } else {
            int step = (rem < 0 || rem > 5) ? 5 : rem;
            poll(NULL, 0, step);
            do {
                wr = waitpid((pid_t)pid, &st, WNOHANG);
            } while (wr < 0 && errno == EINTR);
            if (wr == (pid_t)pid) {
                code = WIFEXITED(st) ? (int64_t)WEXITSTATUS(st) : -1;
                ok = (WIFEXITED(st) && code == 0) ? 1 : 0;
                break;
            }
            if (wr < 0) break;
        }
    }
    if (pidfd >= 0) close(pidfd);

out:
    if (meta_out.data && meta_out.len >= 2) {
        meta_out.data[0] = code;
        meta_out.data[1] = ok;
    }
    return ok;
}

/* --- OS Filesystem Operations --- */

static int hproc_valid_affix(sl_u8_proc s) {
    if (s.len < 0 || s.len > 255) return 0;
    if (s.len > 0 && !s.data) return 0;
    for (int64_t i = 0; i < s.len; i++) {
        if (s.data[i] == '\0' || s.data[i] == '/') return 0;
    }
    return 1;
}

int64_t hproc_temp_file(sl_u8_proc dir, sl_u8_proc prefix, sl_u8_proc suffix,
                        gs_rref path_out) {
    if (dir.len < 0 || dir.len > HPROC_MAX_PATH - 64) return -1;
    if (dir.len > 0 && hproc_has_nul(dir.data, dir.len)) return -1;
    if (!hproc_valid_affix(prefix) || !hproc_valid_affix(suffix)) return -1;

    char d_buf[HPROC_MAX_PATH];
    int64_t dlen = 0;
    if (dir.len == 0) {
        memcpy(d_buf, "/tmp", 4);
        dlen = 4;
    } else {
        memcpy(d_buf, dir.data, (size_t)dir.len);
        dlen = dir.len;
        while (dlen > 1 && d_buf[dlen - 1] == '/') dlen--;
    }

    int need_slash = !(dlen == 1 && d_buf[0] == '/');
    int64_t total = dlen + need_slash + prefix.len + 6 + suffix.len;
    if (total >= HPROC_MAX_PATH) return -1;

    char tmpl[HPROC_MAX_PATH];
    int64_t off = 0;
    memcpy(tmpl + off, d_buf, (size_t)dlen); off += dlen;
    if (need_slash) tmpl[off++] = '/';
    if (prefix.len > 0) { memcpy(tmpl + off, prefix.data, (size_t)prefix.len); off += prefix.len; }
    memcpy(tmpl + off, "XXXXXX", 6); off += 6;
    if (suffix.len > 0) { memcpy(tmpl + off, suffix.data, (size_t)suffix.len); off += suffix.len; }
    tmpl[off] = '\0';

    int fd = mkstemps(tmpl, (int)suffix.len);
    if (fd < 0) return -1;
    (void)fchmod(fd, 0600);
    close(fd);

    honk_rref_append(path_out, tmpl, total);
    return total;
}

int64_t hproc_temp_dir(sl_u8_proc dir, sl_u8_proc prefix, gs_rref path_out) {
    if (dir.len < 0 || dir.len > HPROC_MAX_PATH - 64) return -1;
    if (dir.len > 0 && hproc_has_nul(dir.data, dir.len)) return -1;
    if (!hproc_valid_affix(prefix)) return -1;

    char d_buf[HPROC_MAX_PATH];
    int64_t dlen = 0;
    if (dir.len == 0) {
        memcpy(d_buf, "/tmp", 4);
        dlen = 4;
    } else {
        memcpy(d_buf, dir.data, (size_t)dir.len);
        dlen = dir.len;
        while (dlen > 1 && d_buf[dlen - 1] == '/') dlen--;
    }

    int need_slash = !(dlen == 1 && d_buf[0] == '/');
    int64_t total = dlen + need_slash + prefix.len + 6;
    if (total >= HPROC_MAX_PATH) return -1;

    char tmpl[HPROC_MAX_PATH];
    int64_t off = 0;
    memcpy(tmpl + off, d_buf, (size_t)dlen); off += dlen;
    if (need_slash) tmpl[off++] = '/';
    if (prefix.len > 0) { memcpy(tmpl + off, prefix.data, (size_t)prefix.len); off += prefix.len; }
    memcpy(tmpl + off, "XXXXXX", 6); off += 6;
    tmpl[off] = '\0';

    if (!mkdtemp(tmpl)) return -1;
    honk_rref_append(path_out, tmpl, total);
    return total;
}

int32_t hproc_mkdir_all(sl_u8_proc path, int32_t mode) {
    if (path.len <= 0 || path.len >= HPROC_MAX_PATH) return 0;
    if (hproc_has_nul(path.data, path.len)) return 0;

    char buf[HPROC_MAX_PATH];
    memcpy(buf, path.data, (size_t)path.len);
    int64_t len = path.len;
    while (len > 1 && buf[len - 1] == '/') len--;
    buf[len] = '\0';
    if (len == 1 && buf[0] == '/') return 1;

    for (char *p = buf + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(buf, (mode_t)mode) != 0) {
                if (errno != EEXIST) return 0;
                struct stat st;
                if (stat(buf, &st) != 0 || !S_ISDIR(st.st_mode)) return 0;
            }
            *p = '/';
        }
    }
    if (mkdir(buf, (mode_t)mode) != 0) {
        if (errno != EEXIST) return 0;
        struct stat st;
        if (stat(buf, &st) != 0 || !S_ISDIR(st.st_mode)) return 0;
    }
    return 1;
}

static int hproc_remove_dir_fd(int dirfd, int depth) {
    if (depth >= HPROC_MAX_RM_DEPTH) {
        close(dirfd);
        return 0;
    }
    DIR *d = fdopendir(dirfd);
    if (!d) {
        close(dirfd);
        return 0;
    }
    int ok = 1;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        struct stat st;
        if (fstatat(dirfd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno == ENOENT) continue;
            ok = 0;
            break;
        }
        if (S_ISDIR(st.st_mode)) {
            int subfd = openat(dirfd, ent->d_name,
                               O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC);
            if (subfd < 0) {
                if (errno == ENOENT) continue;
                ok = 0;
                break;
            }
            if (!hproc_remove_dir_fd(subfd, depth + 1)) {
                ok = 0;
                break;
            }
            if (unlinkat(dirfd, ent->d_name, AT_REMOVEDIR) != 0 && errno != ENOENT) {
                ok = 0;
                break;
            }
        } else {
            /* Symlinks (even to directories) and files are unlinked, never traversed. */
            if (unlinkat(dirfd, ent->d_name, 0) != 0 && errno != ENOENT) {
                ok = 0;
                break;
            }
        }
    }
    closedir(d);
    return ok;
}

int32_t hproc_remove_all(sl_u8_proc path) {
    if (path.len <= 0 || path.len >= HPROC_MAX_PATH) return 0;
    char *p = hproc_dup_cstr(path, HPROC_MAX_PATH - 1);
    if (!p) return 0;
    if (strcmp(p, "/") == 0) {
        free(p);
        return 0;
    }

    struct stat st;
    if (lstat(p, &st) != 0) {
        int ret = (errno == ENOENT) ? 1 : 0;
        free(p);
        return ret;
    }
    if (!S_ISDIR(st.st_mode)) {
        int ret = (unlink(p) == 0 || errno == ENOENT) ? 1 : 0;
        free(p);
        return ret;
    }

    int dfd = open(p, O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) {
        int ret = (errno == ENOENT) ? 1 : 0;
        free(p);
        return ret;
    }
    int ok = hproc_remove_dir_fd(dfd, 0);
    if (ok && rmdir(p) != 0 && errno != ENOENT) {
        ok = 0;
    }
    free(p);
    return ok ? 1 : 0;
}

int32_t hproc_file_stat(sl_u8_proc path, sl_i64_proc meta_out) {
    if (meta_out.data && meta_out.len >= 6) {
        for (int i = 0; i < 6; i++) meta_out.data[i] = 0;
    }
    if (path.len <= 0 || path.len >= HPROC_MAX_PATH) return 0;
    char *p = hproc_dup_cstr(path, HPROC_MAX_PATH - 1);
    if (!p) return 0;
    struct stat st;
    int rc = lstat(p, &st);
    free(p);
    if (rc != 0) return 0;
    if (meta_out.data && meta_out.len >= 6) {
        meta_out.data[0] = (int64_t)st.st_size;
        meta_out.data[1] = (int64_t)st.st_mtime;
        meta_out.data[2] = (int64_t)(st.st_mode & 07777);
        meta_out.data[3] = S_ISREG(st.st_mode) ? 1 : 0;
        meta_out.data[4] = S_ISDIR(st.st_mode) ? 1 : 0;
        meta_out.data[5] = S_ISLNK(st.st_mode) ? 1 : 0;
    }
    return 1;
}

int32_t hproc_chmod_file(sl_u8_proc path, int32_t mode) {
    if (path.len <= 0 || path.len >= HPROC_MAX_PATH) return 0;
    char *p = hproc_dup_cstr(path, HPROC_MAX_PATH - 1);
    if (!p) return 0;
    int rc = chmod(p, (mode_t)mode);
    free(p);
    return rc == 0 ? 1 : 0;
}
