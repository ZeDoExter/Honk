// honk_app.goose -- Honk concise route, lifecycle, JSON & validation API (`honk::`).
//
//   honk::listen(18080) { app =>
//       app.get("/health", "ok");
//       app.get("/users/:name") { app.ok(app.param("name")); };
//       app.get("/files/*") { app.ok(app.tail); };
//   };
//
// Unified pattern routing, nestable `app.group("/api")`, one-line `cors()` /
// `bearer()` / `server_timing()` / `json_errors()`, nested `JWriter` + `JArray`
// streaming, and field-named `require_*` validators. Every helper is `inline fn`
// so unused features compile away completely (zero binary bloat).

namespace honk;

import std;
import os;
import json;
import src.honk_net.honk_net;
import src.honk_ctx.honk_ctx;
import src.honk_serve.honk_serve;

// CLI port helper: parses argv[1] when in 1..65535, else default_port.
fn arg_port(default_port: i32) -> i32 {
    let a = args();
    if a.len > 1 {
        let v, ok = parse_int(a[1]);
        if ok && v >= 1 && v <= 65535 { return v as! i32; }
    }
    return default_port;
}

// Read process environment variable `name` into `out`. Returns `(val, found)`.
inline fn env(name: const u8[:], out: u8[>..]&) -> const u8[:], bool {
    let s = out.len;
    let n = honk_env_get(name, out);
    if n < 0 { return "", false; }
    return out[s .. s + n], true;
}

// Read process environment variable `name`, or return `default_val` when unset/empty.
inline fn env_or(name: const u8[:], default_val: const u8[:], out: u8[>..]&) -> const u8[:] {
    let v, ok = env(name, out);
    if ok && v.len > 0 { return v; }
    return default_val;
}

// Read integer environment variable `name`, or `default_val` when unset/invalid.
inline fn env_int_or(name: const u8[:], default_val: i64) -> i64 {
    var tmp: u8[>..] = [];
    let v, ok = env(name, tmp);
    if !ok || v.len == 0 { return default_val; }
    let n, nok = parse_int(v);
    return if nok { n } else { default_val };
}

// Set process environment variable `name` = `val` (POSIX setenv).
inline fn env_set(name: const u8[:], val: const u8[:], overwrite: bool = true) -> bool {
    return honk_env_set(name, val, if overwrite { 1 } else { 0 }) == 0;
}

// Parse a `.env` file into process environment variables (default `overwrite = false`
// so real environment variables always take precedence). Supports `#` comments,
// optional `export `, single/double quotes, and `\n`/`\r`/`\t`/`\"`/`\\` escapes.
// Returns `(loaded_count, file_opened)`.
fn load_dotenv(path: const u8[:] = ".env", overwrite: bool = false) -> i64, bool {
    var raw: u8[>..] = [];
    if !read_file(path, raw) { return 0, false; }
    let ow: i32 = if overwrite { 1 } else { 0 };
    var loaded: i64 = 0;
    var i: i64 = 0;
    while i < raw.len {
        let ls = i;
        while i < raw.len && raw[i] != '\n' { i++; }
        var le = i;
        if le > ls && raw[le - 1] == '\r' { le--; }
        if i < raw.len { i++; }

        var p = ls;
        while p < le && (raw[p] == ' ' || raw[p] == '\t') { p++; }
        if p >= le || raw[p] == '#' { continue; }
        if p + 7 <= le && raw[p .. p + 7] == "export " {
            p = p + 7;
            while p < le && (raw[p] == ' ' || raw[p] == '\t') { p++; }
        }
        var eq: i64 = -1;
        var k = p;
        while k < le {
            if raw[k] == '=' { eq = k; break; }
            k++;
        }
        if eq <= p { continue; }
        var ke = eq;
        while ke > p && (raw[ke - 1] == ' ' || raw[ke - 1] == '\t') { ke--; }
        let key = raw[p..ke];
        if key.len == 0 { continue; }

        var vs = eq + 1;
        while vs < le && (raw[vs] == ' ' || raw[vs] == '\t') { vs++; }
        var vbuf: u8[>..] = [];
        if vs < le && raw[vs] == '\'' {
            vs++;
            var ve = vs;
            while ve < le && raw[ve] != '\'' { ve++; }
            vbuf.append(raw[vs..ve]);
        } else if vs < le && raw[vs] == '"' {
            vs++;
            while vs < le && raw[vs] != '"' {
                if raw[vs] == '\\' && vs + 1 < le {
                    let nx = raw[vs + 1];
                    if nx == 'n' { vbuf.push('\n'); vs = vs + 2; continue; }
                    if nx == 'r' { vbuf.push('\r'); vs = vs + 2; continue; }
                    if nx == 't' { vbuf.push('\t'); vs = vs + 2; continue; }
                    if nx == '"' || nx == '\\' { vbuf.push(nx); vs = vs + 2; continue; }
                }
                vbuf.push(raw[vs]);
                vs++;
            }
        } else {
            var ve = le;
            // Strip inline ` # comment` on unquoted values.
            var c = vs;
            while c < ve {
                if raw[c] == '#' && c > vs && (raw[c - 1] == ' ' || raw[c - 1] == '\t') {
                    ve = c;
                    break;
                }
                c++;
            }
            while ve > vs && (raw[ve - 1] == ' ' || raw[ve - 1] == '\t') { ve--; }
            vbuf.append(raw[vs..ve]);
        }

        if honk_env_set(key, vbuf[..], ow) == 0 { loaded++; }
    }
    return loaded, true;
}

// Finalize unstaged 504/405/404 responses (respects json_errors() mode).
inline fn resolve_unhandled(ctx: Ctx&) {
    if !ctx.responded && !ctx.sent && honk_deadline_exceeded() != 0 {
        if ctx.json_err_mode {
            ctx.json_error(504, "gateway timeout");
        } else {
            ctx.text(504, "Gateway Timeout");
        }
        return;
    }
    if !ctx.handled && ctx.path_matched && !ctx.responded {
        if ctx.json_err_mode {
            ctx.json_error(405, "method not allowed");
        } else {
            ctx.text(405, "Method Not Allowed");
        }
    } else if !ctx.responded {
        if ctx.json_err_mode {
            ctx.json_error(404, "not found");
        } else {
            ctx.text(404, "Not Found");
        }
    }
}

// Append `Server-Timing: honk;dur=<ms>.<us>` when `app.server_timing()` was enabled.
inline fn emit_server_timing(ctx: Ctx&) {
    if ctx.t0_ns <= 0 { return; }
    let dt_ns = honk_now_ns() - ctx.t0_ns;
    let us = if dt_ns > 0 { dt_ns / 1000 } else { 0 };
    let ms = us / 1000;
    let frac = us % 1000;
    let start = ctx.tmp.len;
    ctx.tmp.append("honk;dur=");
    format(ctx.tmp, ms);
    ctx.tmp.push('.');
    if frac < 100 { ctx.tmp.push('0'); }
    if frac < 10 { ctx.tmp.push('0'); }
    format(ctx.tmp, frac);
    ctx.set_header("Server-Timing", ctx.tmp[start..]);
    ctx.t0_ns = 0;
}

// Arm/read the per-request deadline & client-disconnect cancel context
// (0 ms clears deadline). Outbound I/O in honk_sock_shim.c enforces it at the
// kernel level; handlers can also poll `app.cancelled()` / `honk::cancelled()`.
inline fn deadline(ms: i32) {
    honk_deadline_set(ms);
}

inline fn remaining_ms(fallback: i32) -> i64 {
    return honk_deadline_remaining(fallback);
}

inline fn deadline_exceeded() -> bool {
    return honk_deadline_exceeded() != 0;
}

inline fn cancelled() -> bool {
    return honk_req_cancelled() != 0;
}

inline fn client_disconnected() -> bool {
    let fd = honk_req_client_fd();
    return fd >= 0 && honk_client_disconnected(fd) != 0;
}

inline fn deadline(app: Ctx&, ms: i32) {
    honk_deadline_set(ms);
}

inline fn cancelled(app: Ctx&) -> bool {
    return honk_req_cancelled() != 0;
}

inline fn remaining_ms(app: Ctx&, fallback: i32) -> i64 {
    return honk_deadline_remaining(fallback);
}

inline fn deadline_exceeded(app: Ctx&) -> bool {
    return honk_deadline_exceeded() != 0;
}

// One request through the App DSL: runs F, resolves 504/405/404, emits Server-Timing.
inline fn app_run<F>(ctx: Ctx&) {
    if ctx.fd == -2 && ctx.method == "TICK" {
        honk_deadline_begin_fd(-1);
        F(ctx);
        honk_deadline_end();
        return;
    }
    honk_deadline_begin_fd(ctx.fd);
    F(ctx);
    resolve_unhandled(ctx);
    emit_server_timing(ctx);
    honk_deadline_end();
}

// Per-request App scope over a turn: use inside multi-worker `thread_fn`s.
inline fn request_app<F>(fd: i32, date: const u8[:]) {
    request(fd, date) { ctx =>
        app_run(ctx) { c => F(c); };
    };
}

// Pre-fork `n` SO_REUSEPORT worker processes (0 = auto CPU count, 1..64).
fn workers(n: i32) -> i32 {
    return honk_fork_workers(n);
}

// Pre-fork worker processes from $HONK_WORKERS (defaults to 1 when unset).
fn workers_env() -> i32 {
    return honk_fork_env();
}

// Pre-fork `n` supervised SO_REUSEPORT worker processes (0 = auto CPU count, 1..64).
// The supervisor runs its event loop and exits cleanly without returning.
fn supervise(n: i32 = 0) -> i32 {
    return honk_supervise_workers(n);
}

// Server on `main`: 1 worker by default, or N SO_REUSEPORT workers via
// $HONK_WORKERS (or a prior honk::workers() call). Binds $HONK_BIND when set,
// else dual-stack `::` (see `listen_at` for spec forms).
fn listen<F>(port: i32) {
    honk_fork_env();
    honk_set_timeouts(30000, 10000);
    guard honk_worker_init(port) == 0 else { abort("honk_worker_init failed"); }
    serve() { fd, date =>
        request_app(fd, date) { app => F(app); };
    };
    honk_fork_join();
}
// listen() on an explicit bind spec: "0.0.0.0", "127.0.0.1", "::", "::1",
// any IPv4/IPv6 literal, "v6only:::" for v6-only, or "unix:/path/to.sock"
// (pre-bound pre-fork, shared accept4, owner-only unlink on shutdown).
fn listen_at<F>(bind_spec: const u8[:], port: i32) {
    honk_set_bind(bind_spec);
    honk_fork_env();
    honk_set_timeouts(30000, 10000);
    guard honk_worker_init(port) == 0 else { abort("honk_worker_init failed"); }
    serve() { fd, date =>
        request_app(fd, date) { app => F(app); };
    };
    honk_fork_join();
}
// Explicit multi-worker `listen_at` (binds before fork, so Unix pre-bind works).
fn listen_at_workers<F>(bind_spec: const u8[:], port: i32, n: i32) {
    honk_set_bind(bind_spec);
    honk_fork_workers(n);
    honk_set_timeouts(30000, 10000);
    guard honk_worker_init(port) == 0 else { abort("honk_worker_init failed"); }
    serve() { fd, date =>
        request_app(fd, date) { app => F(app); };
    };
    honk_fork_join();
}

// Explicit multi-worker variant of listen() (n = 0 for auto CPU count, 1..64).
fn listen_workers<F>(port: i32, n: i32) {
    honk_fork_workers(n);
    honk_set_timeouts(30000, 10000);
    guard honk_worker_init(port) == 0 else { abort("honk_worker_init failed"); }
    serve() { fd, date =>
        request_app(fd, date) { app => F(app); };
    };
    honk_fork_join();
}

// Supervised multi-worker variant of listen() (n = 0 for auto CPU count, 1..64).
fn listen_supervised<F>(port: i32, n: i32 = 0) {
    honk_supervise_workers(n);
    honk_set_timeouts(30000, 10000);
    guard honk_worker_init(port) == 0 else { abort("honk_worker_init failed"); }
    serve() { fd, date =>
        request_app(fd, date) { app => F(app); };
    };
    honk_fork_join();
}

// listen() with full Config (timeouts, worker id, CPU pin).
fn listen_cfg<F>(cfg: Config&) {
    listen_cfg_or_abort(cfg);
    serve() { fd, date =>
        request_app(fd, date) { app => F(app); };
    };
    honk_fork_join();
}

// --- lifecycle, groups, and one-line guards ---

// Switch default 404 / 405 / 401 guard responses to application/json {"error":...}.
inline fn json_errors(app: Ctx&) {
    app.json_err_mode = true;
}

// Measure request duration and attach `Server-Timing: honk;dur=<ms>`.
inline fn server_timing(app: Ctx&) {
    if app.t0_ns == 0 {
        app.t0_ns = honk_now_ns();
    }
}
// Request ID: echoes incoming `X-Request-Id` only when syntactically safe
// (1..128 chars of `[A-Za-z0-9._:-]`), else generates `w<worker>-<ns>`.
inline fn request_id(app: Ctx&) -> const u8[:] {
    let rid, ok = app.header("X-Request-Id");
    if ok && rid.len >= 1 && rid.len <= 128 {
        var clean = true;
        for ch in rid {
            let okc = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')
                   || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_'
                   || ch == ':' || ch == '-';
            if !okc { clean = false; break; }
        }
        if clean { return rid; }
    }
    let start = app.tmp.len;
    app.tmp.push('w');
    format(app.tmp, honk_worker_id() as! i64);
    app.tmp.push('-');
    format(app.tmp, honk_now_ns());
    return app.tmp[start..];
}

// Single-line JSON access log over one atomic write() so forked workers
// never interleave lines. Path/rid are JSON-escaped (no log injection).
// Call via `app.after() { app.access_log(); };` so `app.status` is final.
inline fn access_log(app: Ctx&) {
    var line: u8[>..] = [];
    line.push('{');
    json::format_key(line, "ts");
    json::format_int(line, honk_unix_sec());
    line.push(',');
    json::format_key(line, "m");
    json::format_string(line, app.method);
    line.push(',');
    json::format_key(line, "p");
    json::format_string(line, app.path);
    line.push(',');
    json::format_key(line, "s");
    json::format_int(line, app.status);
    line.push(',');
    json::format_key(line, "ip");
    json::format_string(line, app.client_ip());
    line.push(',');
    json::format_key(line, "rid");
    json::format_string(line, app.request_id());
    line.append("}\n");
    honk_log_line(line);
}

// Post-route hook: finalizes 404/405 first so `app.status` reflects the final code.
inline fn after<F>(app: Ctx&) {
    if app.fd == -2 && app.method == "TICK" { return; }
    resolve_unhandled(app);
    F();
}

// Fixed-window rate limiter keyed by `key` (e.g. IP or token). Stages `429` +
// `Retry-After` and marks `app.handled = true` when `max_reqs` per `window_sec` is exceeded.
inline fn rate_limit_key(app: Ctx&, key: const u8[:], max_reqs: i32, window_sec: i32) {
    if app.handled { return; }
    var h: u64 = 14695981039346656037;
    for b in key {
        h = (h ^ b) * 1099511628211;
    }
    let rem = honk_rate_allow(h as! i64, max_reqs, window_sec * 1000);
    if rem < 0 {
        let rstart = app.tmp.len;
        format(app.tmp, (0 - rem) as! i64);
        app.set_header("Retry-After", app.tmp[rstart..]);
        if app.json_err_mode {
            app.json_error(429, "too many requests");
        } else {
            app.text(429, "Too Many Requests");
        }
        app.handled = true;
    } else {
        let qstart = app.tmp.len;
        format(app.tmp, rem as! i64);
        app.set_header("X-RateLimit-Remaining", app.tmp[qstart..]);
    }
}

// Per-client-IP rate limiter keyed by the SOCKET peer IP (unspoofable).
// Behind a reverse proxy, key explicitly instead:
// `app.rate_limit_key(app.real_ip_trusted(nets), max, win)`.
inline fn rate_limit(app: Ctx&, max_reqs: i32, window_sec: i32) {
    if app.handled { return; }
    let ip = app.client_ip();
    app.rate_limit_key(ip, max_reqs, window_sec);
}

// One-line CORS (`*` allow-all + automatic `204` `OPTIONS` preflight).
inline fn cors(app: Ctx&) {
    if app.handled { return; }
    if app.method == "OPTIONS" {
        app.cors_preflight();
        app.handled = true;
    } else {
        app.cors_allow_all();
    }
}

// Fixed-origin variant of `app.cors("https://app.example")`.
inline fn cors(app: Ctx&, origin: const u8[:]) {
    if app.handled { return; }
    app.cors_with_origin(origin);
    if app.method == "OPTIONS" {
        app.no_content();
        app.handled = true;
    }
}
// Configurable CORS: comma-separated origin allowlist (or "*"), exact-match
// echo + `Vary: Origin` in allowlist mode (always, even on mismatch, so
// reverse-proxy caches cannot poison). `credentials` is silently ignored
// with "*" (forbidden combination). Automatic `204` on `OPTIONS`.
inline fn cors_cfg(app: Ctx&, allow: const u8[:],
                   methods: const u8[:] = "GET, POST, PUT, DELETE, PATCH, OPTIONS",
                   headers: const u8[:] = "Content-Type, Authorization",
                   max_age: i64 = 0, credentials: bool = false) {
    if app.handled { return; }
    if allow == "*" {
        app.set_header("Access-Control-Allow-Origin", "*");
        app.set_header("Access-Control-Allow-Methods", methods);
        app.set_header("Access-Control-Allow-Headers", headers);
        if max_age > 0 {
            let mstart = app.tmp.len;
            format(app.tmp, max_age);
            app.set_header("Access-Control-Max-Age", app.tmp[mstart..]);
        }
        if app.method == "OPTIONS" {
            app.no_content();
            app.handled = true;
        }
        return;
    }
    app.set_header("Vary", "Origin");
    let origin, ook = app.header("Origin");
    if ook {
        let matched, mok = cors_match_origin(origin, allow);
        if mok {
            app.set_header("Access-Control-Allow-Origin", matched);
            app.set_header("Access-Control-Allow-Methods", methods);
            app.set_header("Access-Control-Allow-Headers", headers);
            if credentials {
                app.set_header("Access-Control-Allow-Credentials", "true");
            }
            if max_age > 0 {
                let astart = app.tmp.len;
                format(app.tmp, max_age);
                app.set_header("Access-Control-Max-Age", app.tmp[astart..]);
            }
        }
    }
    if app.method == "OPTIONS" {
        app.no_content();
        app.handled = true;
    }
}

// One-line Bearer auth guard: runs `F(token)` on valid Bearer header, else
// stages `401` and marks `app.handled = true` so downstream routes/405 skip it.
inline fn bearer<F>(app: Ctx&) {
    if app.handled { return; }
    // Message turns carry no headers: auth was established at handshake.
    if app.ws_msg {
        F(app.user);
        return;
    }
    let tok, ok = app.bearer_token();
    if !ok {
        if app.json_err_mode {
            app.json_error(401, "unauthorized");
        } else {
            app.text(401, "Unauthorized");
        }
        app.handled = true;
    } else {
        app.user = tok;
        app.authed = true;
        F(tok);
    }
}

// Nestable zero-alloc route prefix group: `app.group("/api/v1") { ... }`.
// Skips the entire block in one branch when `app.path` does not start with `prefix`.
inline fn group<F>(app: Ctx&, prefix: const u8[:]) {
    if app.handled { return; }
    var plen = prefix.len;
    while plen > 1 && prefix[plen - 1] == '/' { plen--; }
    let p = prefix[..plen];
    if p.len == 0 || p[0] != '/' { return; }
    if p == "/" {
        F();
        return;
    }
    let saved = app.path;
    if saved.len < p.len || saved[..p.len] != p { return; }
    if saved.len > p.len && saved[p.len] != '/' { return; }
    // Both branches slice `saved` (same borrow root `rx_buf`): saved[..1] == "/".
    app.path = if saved.len == p.len { saved[..1] } else { saved[p.len..] };
    F();
    app.path = saved;
}

// --- unified zero-copy route pattern matcher ---

inline fn has_route_meta(pat: const u8[:]) -> bool {
    for b in pat {
        if b == ':' || b == '*' { return true; }
    }
    return false;
}

fn match_route_dyn(app: Ctx&, pat: const u8[:]) -> bool {
    let path = app.path;
    if pat.len == 0 || pat[0] != '/' || path.len == 0 || path[0] != '/' {
        return false;
    }
    var pvals: const u8[:][8] = [path[..0]; 8];
    var pnames: const u8[:][8] = [pat[..0]; 8];
    var np: i64 = 0;

    var pi: i64 = 1;
    var xi: i64 = 1;
    while pi <= pat.len {
        var pend = pat.len;
        var k = pi;
        while k < pat.len {
            if pat[k] == '/' { pend = k; break; }
            k++;
        }
        let pseg = pat[pi..pend];

        if pseg == "*" && pend == pat.len {
            if xi >= path.len { return false; }
            let rem = path[xi..];
            if np < 8 {
                pvals[np] = rem;
                pnames[np] = pseg;
                np++;
            }
            for idx in np {
                app.params[idx] = pvals[idx];
                app.param_names[idx] = pnames[idx];
            }
            app.n_params = np;
            app.tail = rem;
            return true;
        }

        if xi > path.len { return false; }
        var xend = path.len;
        var m = xi;
        while m < path.len {
            if path[m] == '/' { xend = m; break; }
            m++;
        }
        let xseg = path[xi..xend];

        if pseg.len > 1 && pseg[0] == ':' {
            if xseg.len == 0 { return false; }
            if np < 8 {
                pvals[np] = xseg;
                pnames[np] = pseg[1..];
                np++;
            }
        } else if pseg != xseg {
            return false;
        }

        let pat_done = pend == pat.len;
        let path_done = xend == path.len;
        if pat_done && path_done {
            for idx in np {
                app.params[idx] = pvals[idx];
                app.param_names[idx] = pnames[idx];
            }
            app.n_params = np;
            app.tail = path[..0];
            return true;
        }
        if pat_done != path_done { return false; }
        pi = pend + 1;
        xi = xend + 1;
    }
    return false;
}

inline fn match_route(app: Ctx&, route: const u8[:]) -> bool {
    if !has_route_meta(route) {
        return app.path == route;
    }
    return match_route_dyn(app, route);
}

// --- static literal routes (default 200 OK) ---

inline fn get_text(app: Ctx&, route: const u8[:], body: const u8[:]) {
    if app.handled { return; }
    let ok = match_route(app, route);
    if ok { app.path_matched = true; }
    if (app.method == "GET" || app.head_only) && ok {
        app.text(200, body);
        app.handled = true;
    }
}

inline fn get_json_raw(app: Ctx&, route: const u8[:], body: const u8[:]) {
    if app.handled { return; }
    let ok = match_route(app, route);
    if ok { app.path_matched = true; }
    if (app.method == "GET" || app.head_only) && ok {
        app.json_raw(200, body);
        app.handled = true;
    }
}

// --- unified pattern routes (static, `:param` + suffixes, `/*` wildcard) ---

inline fn get<F>(app: Ctx&, route: const u8[:]) {
    if app.handled { return; }
    let ok = match_route(app, route);
    if ok { app.path_matched = true; }
    if (app.method == "GET" || app.head_only) && ok {
        F();
        app.handled = true;
    }
}

inline fn get(app: Ctx&, route: const u8[:], body: const u8[:]) {
    app.get_text(route, body);
}

// Kubernetes liveness probe: `app.healthz()` -> 200 {"status":"ok"}.
inline fn healthz(app: Ctx&, path: const u8[:] = "/healthz") {
    app.get_json_raw(path, "{\"status\":\"ok\"}");
}

// Kubernetes readiness probe with dependency check closure:
// `app.readyz() { db_ok }` or `app.readyz("/readyz") { ... }`.
inline fn readyz<F>(app: Ctx&, path: const u8[:] = "/readyz") {
    if app.handled { return; }
    let ok = match_route(app, path);
    if ok { app.path_matched = true; }
    if (app.method == "GET" || app.head_only) && ok {
        if honk_should_stop() != 0 || honk_is_draining() != 0 {
            app.json_raw(503, "{\"status\":\"draining\"}");
        } else if !F() {
            app.json_raw(503, "{\"status\":\"unhealthy\"}");
        } else {
            app.json_raw(200, "{\"status\":\"ready\"}");
        }
        app.handled = true;
    }
}

// Non-closure readiness probe: `app.readyz()` or `app.readyz("/readyz")`.
inline fn readyz(app: Ctx&, path: const u8[:] = "/readyz") {
    if app.handled { return; }
    let ok = match_route(app, path);
    if ok { app.path_matched = true; }
    if (app.method == "GET" || app.head_only) && ok {
        if honk_should_stop() != 0 || honk_is_draining() != 0 {
            app.json_raw(503, "{\"status\":\"draining\"}");
        } else {
            app.json_raw(200, "{\"status\":\"ready\"}");
        }
        app.handled = true;
    }
}

// Configure K8s graceful drain window in milliseconds (default 2000ms or $HONK_DRAIN_MS).
inline fn set_drain_ms(ms: i32) {
    honk_set_drain_ms(ms);
}

inline fn post<F>(app: Ctx&, route: const u8[:]) {
    if app.handled { return; }
    let ok = match_route(app, route);
    if ok { app.path_matched = true; }
    if app.method == "POST" && ok {
        F();
        app.handled = true;
    }
}

inline fn put<F>(app: Ctx&, route: const u8[:]) {
    if app.handled { return; }
    let ok = match_route(app, route);
    if ok { app.path_matched = true; }
    if app.method == "PUT" && ok {
        F();
        app.handled = true;
    }
}

inline fn patch<F>(app: Ctx&, route: const u8[:]) {
    if app.handled { return; }
    let ok = match_route(app, route);
    if ok { app.path_matched = true; }
    if app.method == "PATCH" && ok {
        F();
        app.handled = true;
    }
}

inline fn delete<F>(app: Ctx&, route: const u8[:]) {
    if app.handled { return; }
    let ok = match_route(app, route);
    if ok { app.path_matched = true; }
    if app.method == "DELETE" && ok {
        F();
        app.handled = true;
    }
}

inline fn options<F>(app: Ctx&, route: const u8[:]) {
    if app.handled { return; }
    let ok = match_route(app, route);
    if ok { app.path_matched = true; }
    if app.method == "OPTIONS" && ok {
        F();
        app.handled = true;
    }
}

inline fn all<F>(app: Ctx&, route: const u8[:]) {
    if app.handled { return; }
    if match_route(app, route) {
        app.path_matched = true;
        F();
        app.handled = true;
    }
}

// --- typed i64 param routes (auto-400 on non-int; suffixes OK) ---

inline fn get_int<F>(app: Ctx&, route: const u8[:]) {
    if app.handled { return; }
    let ok = match_route(app, route);
    if ok { app.path_matched = true; }
    if (app.method == "GET" || app.head_only) && ok {
        let v, vok = app.param_int(0);
        if !vok {
            app.json_error(400, "path parameter must be an integer");
        } else {
            F(v);
        }
        app.handled = true;
    }
}

inline fn post_int<F>(app: Ctx&, route: const u8[:]) {
    if app.handled { return; }
    let ok = match_route(app, route);
    if ok { app.path_matched = true; }
    if app.method == "POST" && ok {
        let v, vok = app.param_int(0);
        if !vok {
            app.json_error(400, "path parameter must be an integer");
        } else {
            F(v);
        }
        app.handled = true;
    }
}

inline fn put_int<F>(app: Ctx&, route: const u8[:]) {
    if app.handled { return; }
    let ok = match_route(app, route);
    if ok { app.path_matched = true; }
    if app.method == "PUT" && ok {
        let v, vok = app.param_int(0);
        if !vok {
            app.json_error(400, "path parameter must be an integer");
        } else {
            F(v);
        }
        app.handled = true;
    }
}

inline fn patch_int<F>(app: Ctx&, route: const u8[:]) {
    if app.handled { return; }
    let ok = match_route(app, route);
    if ok { app.path_matched = true; }
    if app.method == "PATCH" && ok {
        let v, vok = app.param_int(0);
        if !vok {
            app.json_error(400, "path parameter must be an integer");
        } else {
            F(v);
        }
        app.handled = true;
    }
}

inline fn delete_int<F>(app: Ctx&, route: const u8[:]) {
    if app.handled { return; }
    let ok = match_route(app, route);
    if ok { app.path_matched = true; }
    if app.method == "DELETE" && ok {
        let v, vok = app.param_int(0);
        if !vok {
            app.json_error(400, "path parameter must be an integer");
        } else {
            F(v);
        }
        app.handled = true;
    }
}

// --- param-passing compatibility aliases ---

inline fn get_param<F>(app: Ctx&, route: const u8[:]) {
    if app.handled { return; }
    let ok = match_route(app, route);
    if ok { app.path_matched = true; }
    if (app.method == "GET" || app.head_only) && ok {
        F(app.param_str(0));
        app.handled = true;
    }
}

inline fn get2<F>(app: Ctx&, route: const u8[:]) {
    if app.handled { return; }
    let ok = match_route(app, route);
    if ok { app.path_matched = true; }
    if (app.method == "GET" || app.head_only) && ok {
        F(app.param_str(0), app.param_str(1));
        app.handled = true;
    }
}

inline fn get_wild<F>(app: Ctx&, route: const u8[:]) {
    if app.handled { return; }
    let ok = match_route(app, route);
    if ok { app.path_matched = true; }
    if (app.method == "GET" || app.head_only) && ok {
        F(app.tail);
        app.handled = true;
    }
}

inline fn patch_wild<F>(app: Ctx&, prefix: const u8[:]) {
    if app.handled { return; }
    let rest, ok = app.rest(prefix);
    if ok { app.path_matched = true; }
    if app.method == "PATCH" && ok {
        app.tail = rest;
        F(rest);
        app.handled = true;
    }
}

// --- short responses (default 200 OK) ---

inline fn ok(app: Ctx&, body: const u8[:]) {
    app.text(200, body);
}

inline fn ok_json(app: Ctx&) {
    app.json_raw(200, "{\"ok\":true}");
}

// --- streaming JSON writer & array writer over ctx.res (nested, zero-copy) ---

struct JWriter { out: u8[>..]&, first: bool }
struct JArray { out: u8[>..]&, first: bool }

inline fn str(j: JWriter&, key: const u8[:], val: const u8[:]) {
    if !j.first { j.out.push(','); }
    j.first = false;
    json::format_key(j.out, key);
    json::format_string(j.out, val);
}

inline fn int(j: JWriter&, key: const u8[:], val: i64) {
    if !j.first { j.out.push(','); }
    j.first = false;
    json::format_key(j.out, key);
    json::format_int(j.out, val);
}

inline fn num(j: JWriter&, key: const u8[:], val: f64) {
    if !j.first { j.out.push(','); }
    j.first = false;
    json::format_key(j.out, key);
    json::format_number(j.out, val);
}

inline fn jbool(j: JWriter&, key: const u8[:], val: bool) {
    if !j.first { j.out.push(','); }
    j.first = false;
    json::format_key(j.out, key);
    json::format_bool(j.out, val);
}

inline fn jnull(j: JWriter&, key: const u8[:]) {
    if !j.first { j.out.push(','); }
    j.first = false;
    json::format_key(j.out, key);
    j.out.append("null");
}

inline fn raw(j: JWriter&, key: const u8[:], fragment: const u8[:]) {
    if !j.first { j.out.push(','); }
    j.first = false;
    json::format_key(j.out, key);
    j.out.append(fragment);
}

// Type-overloaded `j.set(key, val)` for str / i64 / f64 / bool.
inline fn set(j: JWriter&, key: const u8[:], val: const u8[:]) { j.str(key, val); }
inline fn set(j: JWriter&, key: const u8[:], val: i64) { j.int(key, val); }
inline fn set(j: JWriter&, key: const u8[:], val: f64) { j.num(key, val); }
inline fn set(j: JWriter&, key: const u8[:], val: bool) { j.jbool(key, val); }

inline fn json_run<F>(w: JWriter&) {
    w.out.push('{');
    F(w);
    w.out.push('}');
}

inline fn jarr_run<F>(a: JArray&) {
    a.out.push('[');
    F(a);
    a.out.push(']');
}

// Nested object field: `j.obj("user") { u => u.set("name", "Ada"); };`
inline fn obj<F>(j: JWriter&, key: const u8[:]) {
    if !j.first { j.out.push(','); }
    j.first = false;
    json::format_key(j.out, key);
    var child = JWriter { out: j.out, first: true };
    json_run(child) { c => F(c); };
}

// Nested array field: `j.arr("tags") { a => a.add("goose"); a.add("honk"); };`
inline fn arr<F>(j: JWriter&, key: const u8[:]) {
    if !j.first { j.out.push(','); }
    j.first = false;
    json::format_key(j.out, key);
    var child = JArray { out: j.out, first: true };
    jarr_run(child) { c => F(c); };
}

// Type-overloaded `a.add(val)` on `JArray&` + nested `a.obj` / `a.arr`.
inline fn add(a: JArray&, val: const u8[:]) {
    if !a.first { a.out.push(','); }
    a.first = false;
    json::format_string(a.out, val);
}

inline fn add(a: JArray&, val: i64) {
    if !a.first { a.out.push(','); }
    a.first = false;
    json::format_int(a.out, val);
}

inline fn add(a: JArray&, val: f64) {
    if !a.first { a.out.push(','); }
    a.first = false;
    json::format_number(a.out, val);
}

inline fn add(a: JArray&, val: bool) {
    if !a.first { a.out.push(','); }
    a.first = false;
    json::format_bool(a.out, val);
}

inline fn jnull(a: JArray&) {
    if !a.first { a.out.push(','); }
    a.first = false;
    a.out.append("null");
}

inline fn raw(a: JArray&, fragment: const u8[:]) {
    if !a.first { a.out.push(','); }
    a.first = false;
    a.out.append(fragment);
}

inline fn obj<F>(a: JArray&) {
    if !a.first { a.out.push(','); }
    a.first = false;
    var child = JWriter { out: a.out, first: true };
    json_run(child) { c => F(c); };
}

inline fn arr<F>(a: JArray&) {
    if !a.first { a.out.push(','); }
    a.first = false;
    var child = JArray { out: a.out, first: true };
    jarr_run(child) { c => F(c); };
}

inline fn json<F>(app: Ctx&) {
    var w = JWriter { out: app.res, first: true };
    let start = app.res.len;
    json_run(w) { j => F(j); };
    app.json_raw(200, app.res[start..]);
}

inline fn created_json<F>(app: Ctx&) {
    var w = JWriter { out: app.res, first: true };
    let start = app.res.len;
    json_run(w) { j => F(j); };
    app.json_raw(201, app.res[start..]);
}

// Top-level `200 application/json` array response: `app.json_list() { a => ... };`
inline fn json_list<F>(app: Ctx&) {
    var a = JArray { out: app.res, first: true };
    let start = app.res.len;
    jarr_run(a) { arr_w => F(arr_w); };
    app.json_raw(200, app.res[start..]);
}

// --- request-body field extractors & named-field validators ---

inline fn body_root(app: Ctx&) -> json::Node?, bool {
    if !app.dom_ready {
        app.dom_ready = true;
        let r, _e = json::parse(app.body, app.dom, app.dstr);
        if r {
            app.dom_root .= r;
            app.dom_ok = true;
        }
    }
    if !app.dom_ok { return null, false; }
    return app.dom_root, true;
}

inline fn body_str(app: Ctx&, key: const u8[:]) -> const u8[:], bool {
    let root, ok = body_root(app);
    if !ok { return "", false; }
    return json::as_string(json::member(root, key));
}

inline fn body_int(app: Ctx&, key: const u8[:]) -> i64, bool {
    let root, ok = body_root(app);
    if !ok { return 0, false; }
    return json::as_i64(json::member(root, key));
}

inline fn body_bool(app: Ctx&, key: const u8[:]) -> bool, bool {
    let root, ok = body_root(app);
    if !ok { return false, false; }
    return json::as_bool(json::member(root, key));
}

inline fn field_error(app: Ctx&, prefix: const u8[:], key: const u8[:]) {
    let start = app.tmp.len;
    app.tmp.append(prefix);
    app.tmp.append(key);
    app.json_error(400, app.tmp[start..]);
}

// Required non-empty string field -> `F(val)`, else `400 {"error":"invalid or missing field: <key>"}`.
inline fn require_str<F>(app: Ctx&, key: const u8[:]) {
    let v, ok = app.body_str(key);
    if !ok || v.len == 0 {
        field_error(app, "invalid or missing field: ", key);
    } else {
        F(v);
    }
}

// Required string field with byte-length bounds `min_len..=max_len`.
inline fn require_str_len<F>(app: Ctx&, key: const u8[:], min_len: i64, max_len: i64) {
    let v, ok = app.body_str(key);
    if !ok || v.len < min_len || v.len > max_len {
        field_error(app, "invalid length for field: ", key);
    } else {
        F(v);
    }
}

// Required integer field -> `F(val)`, else `400 {"error":"invalid or missing field: <key>"}`.
inline fn require_int<F>(app: Ctx&, key: const u8[:]) {
    let v, ok = app.body_int(key);
    if !ok {
        field_error(app, "invalid or missing field: ", key);
    } else {
        F(v);
    }
}

// Required integer field clamped to `min_v..=max_v`.
inline fn require_int_range<F>(app: Ctx&, key: const u8[:], min_v: i64, max_v: i64) {
    let v, ok = app.body_int(key);
    if !ok {
        field_error(app, "invalid or missing field: ", key);
    } else if v < min_v || v > max_v {
        field_error(app, "out of range: ", key);
    } else {
        F(v);
    }
}

// Required boolean field -> `F(val)`, else `400 {"error":"invalid or missing field: <key>"}`.
inline fn require_bool<F>(app: Ctx&, key: const u8[:]) {
    let v, ok = app.body_bool(key);
    if !ok {
        field_error(app, "invalid or missing field: ", key);
    } else {
        F(v);
    }
}
inline fn body_f64(app: Ctx&, key: const u8[:]) -> f64, bool {
    let root, ok = body_root(app);
    if !ok { return 0.0, false; }
    return json::as_f64(json::member(root, key));
}

// Required float field -> `F(val)`, else `400 {"error":"invalid or missing field: <key>"}`.
inline fn require_float<F>(app: Ctx&, key: const u8[:]) {
    let v, ok = app.body_f64(key);
    if !ok {
        field_error(app, "invalid or missing field: ", key);
    } else {
        F(v);
    }
}

// Required float field clamped to `min_v..=max_v`.
inline fn require_float_range<F>(app: Ctx&, key: const u8[:], min_v: f64, max_v: f64) {
    let v, ok = app.body_f64(key);
    if !ok {
        field_error(app, "invalid or missing field: ", key);
    } else if v < min_v || v > max_v {
        field_error(app, "out of range: ", key);
    } else {
        F(v);
    }
}

// Required non-empty form field (`urlencoded` or `multipart`) -> `F(val)`, else `400`.
inline fn require_form<F>(app: Ctx&, key: const u8[:]) {
    let v, ok = app.form(key);
    if !ok || v.len == 0 {
        field_error(app, "invalid or missing field: ", key);
    } else {
        F(v);
    }
}

// --- chunked HTTP/1.1 streaming (`app.stream`) & Server-Sent Events (`app.sse`) ---

struct Stream {
    fd: i32,
    head_only: bool,
    closed: bool,
    buf: u8[>..]&,
}

struct Sse {
    fd: i32,
    head_only: bool,
    closed: bool,
    buf: u8[>..]&,
}

inline fn write_hex_len(out: u8[>..]&, n: i64) {
    let hx = "0123456789abcdef";
    var digits: u8[16] = [0; 16];
    var d: i64 = 0;
    var v = n;
    while v > 0 && d < 16 {
        digits[d] = hx[(v & 15) as! i64];
        v = v >> 4;
        d++;
    }
    if d == 0 {
        out.push('0');
        return;
    }
    var i = d;
    while i > 0 {
        i--;
        out.push(digits[i]);
    }
}

fn stream_begin(app: Ctx&, ctype: const u8[:]) -> bool {
    app.ctype = ctype;
    if app.status == 0 { app.status = 200; }
    emit_server_timing(app);
    if app.fd < 0 {
        app.set_header("Transfer-Encoding", "chunked");
        app.responded = true;
        return true;
    }
    var hdr: u8[>..] = [];
    hdr.append("HTTP/1.1 ");
    format(hdr, app.status);
    hdr.push(' ');
    hdr.append(status_text(app.status));
    hdr.append("\r\nContent-Type: ");
    hdr.append(app.ctype);
    hdr.append("\r\nDate: ");
    hdr.append(app.date);
    let n_ex = if app.n_extra <= 16 { app.n_extra } else { 16 };
    for i in n_ex {
        hdr.append("\r\n");
        hdr.append(app.extras[i].name);
        hdr.append(": ");
        hdr.append(app.extras[i].val);
    }
    if !app.keep_alive {
        hdr.append("\r\nConnection: close");
    }
    hdr.append("\r\nTransfer-Encoding: chunked\r\n\r\n");
    app.responded = true;
    app.sent = true;
    return honk_send(app.fd, hdr) >= 0;
}

fn stream_finish(app: Ctx&, closed: bool, bstart: i64) {
    if app.fd < 0 {
        app.resp_body = app.res[bstart..];
        return;
    }
    if !app.head_only && !closed {
        honk_send(app.fd, "0\r\n\r\n");
    }
}

// Flush one HTTP/1.1 chunk (`<hex>\r\n<data>\r\n`) immediately; resets stack top on return.
fn write(s: Stream&, data: const u8[:]) {
    if data.len == 0 || s.head_only || s.closed { return; }
    if s.fd < 0 {
        s.buf.append(data);
        return;
    }
    var chunk: u8[>..] = [];
    write_hex_len(chunk, data.len);
    chunk.append("\r\n");
    chunk.append(data);
    chunk.append("\r\n");
    if honk_send(s.fd, chunk) < 0 {
        s.closed = true;
    }
}

inline fn stream_run<F>(s: Stream&) {
    F(s);
}

// Stream an HTTP/1.1 `Transfer-Encoding: chunked` response (`app.stream("text/plain") { s => ... }`).
inline fn stream<F>(app: Ctx&, ctype: const u8[:]) {
    let ok = stream_begin(app, ctype);
    let bstart = app.res.len;
    var s = Stream { fd: app.fd, head_only: app.head_only, closed: !ok, buf: app.res };
    stream_run(s) { st => F(st); };
    stream_finish(app, s.closed, bstart);
}

inline fn stream<F>(app: Ctx&) {
    app.stream("text/plain") { s => F(s); };
}

inline fn append_sse_clean_line(out: u8[>..]&, val: const u8[:]) {
    for ch in val {
        if ch != '\r' && ch != '\n' { out.push(ch); }
    }
}

inline fn append_sse_data_lines(out: u8[>..]&, data: const u8[:]) {
    var start: i64 = 0;
    var i: i64 = 0;
    while i <= data.len {
        if i == data.len || data[i] == '\n' {
            var end = i;
            if end > start && data[end - 1] == '\r' { end--; }
            out.append("data: ");
            out.append(data[start..end]);
            out.push('\n');
            start = i + 1;
        }
        i++;
    }
    out.push('\n');
}

fn sse_flush_frame(ev: Sse&, payload: const u8[:]) {
    if payload.len == 0 || ev.head_only || ev.closed { return; }
    if ev.fd < 0 {
        ev.buf.append(payload);
        return;
    }
    var chunk: u8[>..] = [];
    write_hex_len(chunk, payload.len);
    chunk.append("\r\n");
    chunk.append(payload);
    chunk.append("\r\n");
    if honk_send(ev.fd, chunk) < 0 {
        ev.closed = true;
    }
}

// Emit an unnamed SSE event (`data: <line>\n\n`; multi-line safe).
fn send(ev: Sse&, data: const u8[:]) {
    if ev.head_only || ev.closed { return; }
    var frame: u8[>..] = [];
    append_sse_data_lines(frame, data);
    sse_flush_frame(ev, frame);
}

// Emit a named SSE event (`event: <name>\ndata: <line>\n\n`).
fn event(ev: Sse&, name: const u8[:], data: const u8[:]) {
    if ev.head_only || ev.closed { return; }
    var frame: u8[>..] = [];
    if name.len > 0 {
        frame.append("event: ");
        append_sse_clean_line(frame, name);
        frame.push('\n');
    }
    append_sse_data_lines(frame, data);
    sse_flush_frame(ev, frame);
}

// Emit an SSE event carrying `id:` (`Last-Event-ID` resumption) + optional `event:`.
fn id_event(ev: Sse&, id: const u8[:], name: const u8[:], data: const u8[:]) {
    if ev.head_only || ev.closed { return; }
    var frame: u8[>..] = [];
    frame.append("id: ");
    append_sse_clean_line(frame, id);
    frame.push('\n');
    if name.len > 0 {
        frame.append("event: ");
        append_sse_clean_line(frame, name);
        frame.push('\n');
    }
    append_sse_data_lines(frame, data);
    sse_flush_frame(ev, frame);
}

// Emit an SSE heartbeat comment (`: <text>\n\n`).
fn comment(ev: Sse&, text: const u8[:]) {
    if ev.head_only || ev.closed { return; }
    var frame: u8[>..] = [];
    frame.append(": ");
    append_sse_clean_line(frame, text);
    frame.append("\n\n");
    sse_flush_frame(ev, frame);
}

// Emit an SSE reconnection interval (`retry: <ms>\n\n`).
fn retry(ev: Sse&, ms: i64) {
    if ev.head_only || ev.closed { return; }
    var frame: u8[>..] = [];
    frame.append("retry: ");
    format(frame, ms);
    frame.append("\n\n");
    sse_flush_frame(ev, frame);
}

inline fn sse_run<F>(ev: Sse&) {
    F(ev);
}

// Stream `text/event-stream` (`Cache-Control: no-cache`, `X-Accel-Buffering: no`, chunked).
inline fn sse<F>(app: Ctx&) {
    app.set_header("Cache-Control", "no-cache");
    app.set_header("X-Accel-Buffering", "no");
    let ok = stream_begin(app, "text/event-stream");
    let bstart = app.res.len;
    var ev = Sse { fd: app.fd, head_only: app.head_only, closed: !ok, buf: app.res };
    sse_run(ev) { e => F(e); };
    stream_finish(app, ev.closed, bstart);
}

// --- non-blocking event-driven SSE & chunked HTTP/1.1 streaming ---

inline fn format_sse_frame(out: u8[>..]&, id: const u8[:], event: const u8[:], data: const u8[:]) {
    if id.len > 0 {
        out.append("id: ");
        append_sse_clean_line(out, id);
        out.push('\n');
    }
    if event.len > 0 {
        out.append("event: ");
        append_sse_clean_line(out, event);
        out.push('\n');
    }
    append_sse_data_lines(out, data);
}

// Upgrade the current connection to non-blocking SSE and optionally subscribe to `channel`.
// Returns the upgraded fd (>= 0) on success, or -1 on error / HEAD / in-memory tester.
inline fn sse_subscribe(app: Ctx&, channel: const u8[:], keepalive_ms: i32 = 15000) -> i32 {
    app.set_header("Cache-Control", "no-cache");
    app.set_header("X-Accel-Buffering", "no");
    let ok = stream_begin(app, "text/event-stream");
    if !ok || app.fd < 0 || app.head_only { return -1; }
    honk_stream_upgrade(app.fd, 2, keepalive_ms);
    if channel.len > 0 {
        if honk_stream_join(app.fd, channel) == 0 {
            honk_stream_close(app.fd);
            return -1;
        }
    }
    return app.fd;
}

// Upgrade the current connection to non-blocking chunked HTTP/1.1 streaming and optionally join `channel`.
// Returns the upgraded fd (>= 0) on success, or -1 on error / HEAD / in-memory tester.
inline fn stream_open(app: Ctx&, ctype: const u8[:] = "application/octet-stream", channel: const u8[:] = "") -> i32 {
    let ok = stream_begin(app, ctype);
    if !ok || app.fd < 0 || app.head_only { return -1; }
    honk_stream_upgrade(app.fd, 1, 0);
    if channel.len > 0 {
        if honk_stream_join(app.fd, channel) == 0 {
            honk_stream_close(app.fd);
            return -1;
        }
    }
    return app.fd;
}

// Push an unnamed SSE event (`data: <line>\n\n`) to a single upgraded fd.
inline fn sse_send(fd: i32, data: const u8[:]) -> bool {
    if fd < 0 { return false; }
    var frame: u8[>..] = [];
    append_sse_data_lines(frame, data);
    return honk_stream_push(fd, frame) >= 0;
}

// Push an SSE event with optional `id:` and `event:` fields to a single upgraded fd.
inline fn sse_send_event(fd: i32, id: const u8[:], event: const u8[:], data: const u8[:]) -> bool {
    if fd < 0 { return false; }
    var frame: u8[>..] = [];
    format_sse_frame(frame, id, event, data);
    return honk_stream_push(fd, frame) >= 0;
}

// Publish an unnamed SSE event to all subscribers of `channel` across all workers.
inline fn sse_publish(channel: const u8[:], data: const u8[:]) -> i32 {
    var frame: u8[>..] = [];
    append_sse_data_lines(frame, data);
    return honk_stream_publish(channel, frame);
}

// Publish an SSE event with optional `id:` and `event:` fields across all workers.
inline fn sse_publish_event(channel: const u8[:], id: const u8[:], event: const u8[:], data: const u8[:]) -> i32 {
    var frame: u8[>..] = [];
    format_sse_frame(frame, id, event, data);
    return honk_stream_publish(channel, frame);
}

// Push one raw HTTP/1.1 chunk (`<hex>\r\n<data>\r\n`) to an upgraded stream fd.
inline fn stream_push(fd: i32, data: const u8[:]) -> bool {
    if fd < 0 { return false; }
    return honk_stream_push(fd, data) >= 0;
}

// Publish one raw HTTP/1.1 chunk to all subscribers of `channel` across all workers.
inline fn stream_publish(channel: const u8[:], data: const u8[:]) -> i32 {
    return honk_stream_publish(channel, data);
}

// Gracefully end an upgraded stream/SSE connection (`0\r\n\r\n` + close after tx drain).
inline fn stream_close(fd: i32) {
    if fd >= 0 { honk_stream_close(fd); }
}

// Gracefully end all upgraded stream/SSE connections in `channel` across all workers.
inline fn stream_close_channel(channel: const u8[:]) {
    honk_stream_close_channel(channel);
}

// Return count of active local subscribers in `channel`.
inline fn stream_subscribers(channel: const u8[:]) -> i32 {
    return honk_stream_subscribers(channel);
}

// --- periodic event-loop tick ---

// Configure periodic `app.on_tick()` interval in milliseconds (0 disables;
// overrides $HONK_TICK_MS). Call before `honk::listen(...)`.
inline fn set_tick_ms(ms: i64) {
    g_tick_ms = if ms > 0 { ms } else { 0 };
}

// Run `F()` on each periodic event-loop tick (synthetic TICK turn, no HTTP/metrics).
inline fn on_tick<F>(app: Ctx&) {
    if app.fd == -2 && app.method == "TICK" {
        F();
    }
}
