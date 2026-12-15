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
extern fn honk_tls_init_mtls(cert_path: const u8[:], key_path: const u8[:], client_ca_path: const u8[:], require_client_cert: i32) -> i32;
extern fn honk_tls_peer_verified(fd: i32) -> i32;
extern fn honk_tls_peer_cn(fd: i32, out: u8[>..]&) -> i64;
extern fn honk_tls_peer_subject(fd: i32, out: u8[>..]&) -> i64;
extern fn honk_h2c_init() -> i32;

// Low-level per-worker TLS initializer (call AFTER fork / workers(), BEFORE serve()).
fn tls_init(cert_path: const u8[:], key_path: const u8[:]) -> bool {
    return honk_tls_init(cert_path, key_path) == 0;
}

// Low-level per-worker mTLS initializer (call AFTER fork / workers(), BEFORE serve()).
fn tls_init_mtls(cert_path: const u8[:], key_path: const u8[:], client_ca_path: const u8[:], require_client_cert: bool = true) -> bool {
    return honk_tls_init_mtls(cert_path, key_path, client_ca_path, if require_client_cert { 1 } else { 0 }) == 0;
}

// Low-level per-worker cleartext h2c initializer (call AFTER fork / workers(), BEFORE serve()).
fn h2c_init() -> bool {
    return honk_h2c_init() == 0;
}

// True when the current connection presented a client certificate that verified against client_ca_path.
inline fn peer_verified(app: honk::Ctx&) -> bool {
    return honk_tls_peer_verified(app.fd) != 0;
}

// Verified peer certificate Common Name (CN), or "" when absent/unverified.
inline fn peer_cn(app: honk::Ctx&) -> const u8[:] {
    let start = app.tmp.len;
    let n = honk_tls_peer_cn(app.fd, app.tmp);
    if n <= 0 { return app.tmp[start..start]; }
    return app.tmp[start..];
}

// Verified peer certificate full Subject DN, or "" when absent/unverified.
inline fn peer_subject(app: honk::Ctx&) -> const u8[:] {
    let start = app.tmp.len;
    let n = honk_tls_peer_subject(app.fd, app.tmp);
    if n <= 0 { return app.tmp[start..start]; }
    return app.tmp[start..];
}

// HTTPS server on `port` (1 worker or $HONK_WORKERS, TLS 1.2+ minimum).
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

// Multi-worker HTTPS server (`n = 0` for auto CPU count, `1..64`).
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

// Explicit-bind HTTPS server (e.g. `"127.0.0.1"`, `"::"`, `"v6only:::"`).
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

// mTLS HTTPS server on `port` (1 worker or $HONK_WORKERS).
fn listen_mtls<F>(port: i32, cert_path: const u8[:], key_path: const u8[:], client_ca_path: const u8[:], require_client_cert: bool = true) {
    honk::workers_env();
    guard honk_tls_init_mtls(cert_path, key_path, client_ca_path, if require_client_cert { 1 } else { 0 }) == 0 else { abort("honk_tls_init_mtls failed"); }
    honk_set_timeouts(30000, 10000);
    guard honk_worker_init(port) == 0 else { abort("honk_worker_init failed"); }
    honk::serve() { fd, date =>
        honk::request_app(fd, date) { app => F(app); };
    };
    honk_fork_join();
}

// Multi-worker mTLS HTTPS server (`n = 0` for auto CPU count, `1..64`).
fn listen_mtls_workers<F>(port: i32, n: i32, cert_path: const u8[:], key_path: const u8[:], client_ca_path: const u8[:], require_client_cert: bool = true) {
    honk::workers(n);
    guard honk_tls_init_mtls(cert_path, key_path, client_ca_path, if require_client_cert { 1 } else { 0 }) == 0 else { abort("honk_tls_init_mtls failed"); }
    honk_set_timeouts(30000, 10000);
    guard honk_worker_init(port) == 0 else { abort("honk_worker_init failed"); }
    honk::serve() { fd, date =>
        honk::request_app(fd, date) { app => F(app); };
    };
    honk_fork_join();
}

// Explicit-bind mTLS HTTPS server.
fn listen_mtls_at<F>(bind_spec: const u8[:], port: i32, cert_path: const u8[:], key_path: const u8[:], client_ca_path: const u8[:], require_client_cert: bool = true) {
    honk_set_bind(bind_spec);
    honk::workers_env();
    guard honk_tls_init_mtls(cert_path, key_path, client_ca_path, if require_client_cert { 1 } else { 0 }) == 0 else { abort("honk_tls_init_mtls failed"); }
    honk_set_timeouts(30000, 10000);
    guard honk_worker_init(port) == 0 else { abort("honk_worker_init failed"); }
    honk::serve() { fd, date =>
        honk::request_app(fd, date) { app => F(app); };
    };
    honk_fork_join();
}

// Cleartext HTTP/2 (h2c prior-knowledge) server with automatic HTTP/1.1 fallback.
fn listen_h2c<F>(port: i32) {
    honk::workers_env();
    guard honk_h2c_init() == 0 else { abort("honk_h2c_init failed"); }
    honk_set_timeouts(30000, 10000);
    guard honk_worker_init(port) == 0 else { abort("honk_worker_init failed"); }
    honk::serve() { fd, date =>
        honk::request_app(fd, date) { app => F(app); };
    };
    honk_fork_join();
}

// Multi-worker cleartext h2c server (`n = 0` for auto CPU count, `1..64`).
fn listen_h2c_workers<F>(port: i32, n: i32) {
    honk::workers(n);
    guard honk_h2c_init() == 0 else { abort("honk_h2c_init failed"); }
    honk_set_timeouts(30000, 10000);
    guard honk_worker_init(port) == 0 else { abort("honk_worker_init failed"); }
    honk::serve() { fd, date =>
        honk::request_app(fd, date) { app => F(app); };
    };
    honk_fork_join();
}

// Explicit-bind cleartext h2c server.
fn listen_h2c_at<F>(bind_spec: const u8[:], port: i32) {
    honk_set_bind(bind_spec);
    honk::workers_env();
    guard honk_h2c_init() == 0 else { abort("honk_h2c_init failed"); }
    honk_set_timeouts(30000, 10000);
    guard honk_worker_init(port) == 0 else { abort("honk_worker_init failed"); }
    honk::serve() { fd, date =>
        honk::request_app(fd, date) { app => F(app); };
    };
    honk_fork_join();
}
