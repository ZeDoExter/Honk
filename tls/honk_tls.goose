// honk_tls.goose -- opt-in Native TLS (HTTPS/2 + HTTPS/1.1 & WSS) via runtime libssl.so.3.
//
// Declared beside honk_tls.build so apps need no .build file of their own:
//   import honk from "../..";
//   import honk_tls from "../../tls";
//
// Zero compile-time libssl-dev / libnghttp2-dev dependency (loads libssl.so.3 at
// runtime via dlopen) and 0 bytes compiled into binaries that do not import
// honk_tls. Forks workers BEFORE initializing OpenSSL so every worker owns an
// isolated SSL_CTX and DRBG state. Negotiates ALPN `h2` (RFC 9113 + HPACK
// multiplexed HTTP/2) with automatic `http/1.1` fallback (keep-alive, static_dir,
// SSE, and WSS WebSockets + cross-worker WS pub/sub).

namespace honk_tls;

import std;
import honk from "..";

extern fn honk_tls_init(cert_path: const u8[:], key_path: const u8[:]) -> i32;

// Low-level per-worker TLS initializer (call AFTER fork / workers(), BEFORE serve()).
fn tls_init(cert_path: const u8[:], key_path: const u8[:]) -> bool {
    return honk_tls_init(cert_path, key_path) == 0;
}

// HTTPS/1.1 server on `port` (1 worker or $HONK_WORKERS, TLS 1.2+ minimum).
fn listen_tls<F>(port: i32, cert_path: const u8[:], key_path: const u8[:]) {
    honk::workers_env();
    guard honk_tls_init(cert_path, key_path) == 0 else { abort("honk_tls_init failed"); }
    honk_set_timeouts(30000, 10000);
    guard honk_worker_init(port) == 0 else { abort("honk_worker_init failed"); }
    honk::serve() { fd, date =>
        honk::request_app(fd, date) { app => F(app); };
    };
    honk_fork_join();
}

// Multi-worker HTTPS/1.1 server (`n = 0` for auto CPU count, `1..64`).
fn listen_tls_workers<F>(port: i32, n: i32, cert_path: const u8[:], key_path: const u8[:]) {
    honk::workers(n);
    guard honk_tls_init(cert_path, key_path) == 0 else { abort("honk_tls_init failed"); }
    honk_set_timeouts(30000, 10000);
    guard honk_worker_init(port) == 0 else { abort("honk_worker_init failed"); }
    honk::serve() { fd, date =>
        honk::request_app(fd, date) { app => F(app); };
    };
    honk_fork_join();
}

// Explicit-bind HTTPS/1.1 server (e.g. `"127.0.0.1"`, `"::"`, `"v6only:::"`).
fn listen_tls_at<F>(bind_spec: const u8[:], port: i32, cert_path: const u8[:], key_path: const u8[:]) {
    honk_set_bind(bind_spec);
    honk::workers_env();
    guard honk_tls_init(cert_path, key_path) == 0 else { abort("honk_tls_init failed"); }
    honk_set_timeouts(30000, 10000);
    guard honk_worker_init(port) == 0 else { abort("honk_worker_init failed"); }
    honk::serve() { fd, date =>
        honk::request_app(fd, date) { app => F(app); };
    };
    honk_fork_join();
}
