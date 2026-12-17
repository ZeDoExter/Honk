# Honk API Reference

All application-facing modules and functions. Honk ships `honk.goose` +
`honk.build` at the repository root (with opt-in C-backed packages in `sqlite/`
and `gzip/`, and opt-in pure-Goose submodules under `src/honk_*/`):

```goose
import honk from "ZeDoExter/Honk@v1.5.0";   // or relative "../Honk"
import honk.src.honk_auth.honk_auth;        // opt-in: JWT (HS256) + signed cookies
import honk.src.honk_pw.honk_pw;            // opt-in: Argon2id / scrypt / PBKDF2 password hashing
import honk.src.honk_ws.honk_ws;            // opt-in: RFC 6455 WebSockets
import honk.src.honk_openapi.honk_openapi;  // opt-in: OpenAPI 3.1.0 + Docs UI
import honk.src.honk_html.honk_html;        // opt-in: XSS-safe streaming HTML builder
import honk.src.honk_metrics.honk_metrics;  // opt-in: Prometheus /metrics + W3C traceparent
import honk.src.honk_util.honk_util;        // opt-in: UUID v4/v7, RFC3339, webhook HMAC, MIME, QueryBuilder
import honk_sqlite from "../Honk/sqlite";   // opt-in: SQLite (-lsqlite3)
import honk_gzip from "../Honk/gzip";       // opt-in: dynamic gzip (-lz)
import honk_redis from "../Honk/redis";     // opt-in: Redis RESP2 (TCP/TLS/Unix, 0 ext libs)
import honk_pg from "../Honk/postgres";     // opt-in: PostgreSQL Wire v3 + SCRAM + TLS (0 ext libs)
import honk_http from "../Honk/http";       // opt-in: outbound HTTP/1.1 + HTTPS + Multipart (0 ext libs)
import honk_s3 from "../Honk/s3";           // opt-in: S3 / R2 / MinIO SigV4 client (0 ext libs)
import honk_proc from "../Honk/proc";       // opt-in: zero-shell subprocess runner + OS fs (0 ext libs)
import honk_crypto from "../Honk/crypto";   // opt-in: AES-256-GCM AEAD + HKDF-SHA256 (runtime libcrypto)
import honk_tls from "../Honk/tls";         // opt-in: Native TLS 1.2/1.3 HTTPS & WSS (runtime libssl)
import honk.src.honk_test.honk_test;        // opt-in: in-memory unit tester
```

Core types and server runners live in `namespace honk`; unused `inline fn`
helpers compile away completely so minimal binaries stay `~150 KiB`.

## Server runner & lifecycle (`honk::`)

| Signature | Notes |
|---|---|
| `honk::listen(port: i32) { app => … };` | 1 worker by default, or `$HONK_WORKERS` (`1..64` / `"auto"`) `SO_REUSEPORT` processes; auto `404`/`405`; drains up to `2s` on `SIGINT`/`SIGTERM` |
| `honk::listen_at(bind, port) { app => … };` | Explicit bind: `"0.0.0.0"`, `"127.0.0.1"`, `"::"`, `"::1"`, v6 literal, `"v6only:::"`, or `"unix:/path.sock"` (`$HONK_BIND` or `"::"` when using `listen`) |
| `honk::listen_at_workers(bind, port, n) { app => … };` | Explicit-bind + explicit workers (binds before fork, required for shared unix accept) |
| `honk::listen_workers(port: i32, n: i32) { app => … };` | Explicit multi-worker `listen` (`0` = `sched_getaffinity` CPU count, `1..64`) |
| `honk::listen_supervised(port: i32, n: i32 = 0) { app => … };` | Supervised multi-worker `listen` (dedicated non-serving supervisor: crash respawn, `SIGHUP` reload, `SIGUSR2` upgrade) |
| `honk::workers(n: i32) -> i32` / `honk::workers_env() -> i32` | Pre-`db_open()` worker fork (`0` = auto, `1..64`, or `$HONK_WORKERS`; respects `$HONK_SUPERVISE=1`) |
| `honk::supervise(n: i32 = 0) -> i32` | Pre-`db_open()` dedicated worker supervisor (`0` = auto, `1..64`; `SIGHUP` rolling reload, `SIGUSR2` binary upgrade) |
| `app.deadline(ms: i32)` / `honk::deadline(ms: i32)` | Arm/override per-request deadline (`0` clears; default `$HONK_REQUEST_TIMEOUT_MS`); auto-`504` on expiry if unstaged |
| `app.remaining_ms(fallback: i32) -> i64` / `honk::remaining_ms(fallback)` | Clamped remaining budget in ms (or `fallback` when no deadline is armed) |
| `app.deadline_exceeded()` / `app.cancelled()` / `honk::client_disconnected()` | Check deadline expiry, client TCP FIN/RST disconnect, or `SIGTERM` stop (also enforced at kernel `poll`/`connect` level) |
| `honk::arg_port(default_port: i32) -> i32` | Reads `argv[1]` when in `1..65535`, else `default_port` |
| `honk::env(name, out) -> val, bool` / `env_or(name, def, out)` / `env_int_or(name, def)` / `env_set(name, val, overwrite = true)` | Read/write process environment variables (`getenv`/`setenv`) |
| `honk::load_dotenv(path = ".env", overwrite = false) -> count, bool` | Parse `.env` (`#` comments, `export `, `'...'`/`"..."` quotes, `\n`/`\r`/`\t` escapes; existing process env vars take precedence by default) |
| `app.group(prefix) { … };` | Nestable zero-alloc route prefix group (`"/api/v1"`); skips block in one branch when prefix misses |
| `app.cors()` / `app.cors(origin)` | One-line CORS headers + automatic `204` `OPTIONS` preflight (`handled = true`) |
| `app.cors_cfg(allow, methods?, headers?, max_age?, creds?)` | Origin allowlist (or `"*"`) with exact-match echo, always-on `Vary: Origin`, `credentials` refused with `"*"`, `Max-Age`, auto-`204` `OPTIONS` |
| `app.bearer() { tok => … };` | Scoped Bearer auth guard; runs block on valid token, else stages `401` (`handled = true`) |
| `app.rate_limit(max_reqs, window_sec)` / `app.rate_limit_key(key, max, win)` | Socket-IP-keyed fixed-window limiter (unspoofable); sets `X-RateLimit-Remaining` or `429` + `Retry-After` (behind a proxy, key by `real_ip_trusted`) |
| `honk::parse_cidrs("127.0.0.1,10.0.0.0/8,::1,fc00::/7")` / `app.real_ip_trusted(nets)` | Trusted-proxy allowlist, max 16 (parsed once) + spoof-resistant client IP via right-to-left `X-Forwarded-For` walk over unified 128-bit v4/v6 addrs, fail-closed to socket peer |
| `app.client_ip()` / `app.real_ip()` | Socket peer (`"127.0.0.1"` / `"::1"` / `"unix"` for Unix sockets) / legacy proxy-aware IP (no allowlist) |
| `app.json_errors()` | Emits `application/json` `{"error":...}` for default `404` / `405` / `401` / `429` responses |
| `app.server_timing()` | Attaches `Server-Timing: honk;dur=<ms>.<us>` measured via `CLOCK_MONOTONIC` |
| `app.request_id()` / `app.after() { app.access_log(); };` | Validated `X-Request-Id` echo or generated `w<worker>-<ns>` / single-write NDJSON access log (`ts/m/p/s/ip/rid`, JSON-escaped) |
| `app.after() { … };` | Resolves pending `404`/`405` first so `app.status` reflects the final status code |
| `honk::listen_cfg(cfg)` / `honk::request_app(fd, date)` / `honk::app_run(ctx)` | Configurable / `thread_fn` entry points |
| `honk::listen_or_abort` / `listen_cfg_or_abort` / `serve` / `request` / `honk_request_stop` / `honk_should_stop` | Low-level runner primitives |

## Unified pattern routes (`honk::Ctx&` as `app`, first-match-wins)

| Signature | Notes |
|---|---|
| `app.get(route, body)` / `app.get_text(route, body)` | Static `200 text/plain` response |
| `app.get_json_raw(route, body)` | Static `200 application/json` pre-serialized literal |
| `app.get(route) { … };` | `GET` / `HEAD` unified pattern block (`static`, `:param` + suffixes, `/*`) |
| `app.post` / `.put` / `.patch` / `.delete` / `.options` / `.all(route) { … };` | Unified pattern blocks for each HTTP method (`all` matches any method) |
| `app.param(name) -> val` / `app.param(i: i64) -> val` | Zero-copy `:param` lookup by name (`app.param("id")`) or index (`app.param(0)`), up to 8 params per route |
| `app.param_dec(name) -> val, bool` | Percent-decoded named `:param` (`+` stays literal) |
| `app.tail` | Zero-copy wildcard remainder matched by trailing `/*` |
| `app.get_int` / `.post_int` / `.put_int` / `.patch_int` / `.delete_int(route) { id => … };` | Strict `i64` first `:param` (suffixes like `/todos/:id/toggle` allowed; auto-`400` JSON on bad int) |
| `app.static_dir(prefix, root)` | Mount `root` directory via `sendfile` + `index.html` |
| `app.get_param` / `app.get2` / `app.get_wild` / `app.patch_wild` | Param-passing compatibility aliases |

## Streaming JSON (`JWriter` & `JArray`) & body validators

| Signature | Notes |
|---|---|
| `app.ok(body)` / `app.ok_json()` | `200 text/plain` / `200 {"ok":true}` |
| `app.json() { j => … };` / `app.created_json() { j => … };` | `200` / `201` streaming JSON object `{…}` |
| `app.json_list() { a => … };` | `200` streaming JSON array `[…]` |
| `j.set(key, val)` | Overloaded for `const u8[:]`, `i64`, `f64`, and `bool` |
| `j.obj(key) { child => … };` / `j.arr(key) { arr => … };` | Nested JSON object / array field on `JWriter` |
| `j.str` / `.int` / `.num` / `.jbool` / `.jnull(key)` / `.raw(key, frag)` | Explicit-type / `null` / raw fragment writers on `JWriter` |
| `a.add(val)` | Overloaded for `const u8[:]`, `i64`, `f64`, and `bool` on `JArray` |
| `a.obj() { j => … };` / `a.arr() { inner => … };` / `a.jnull()` / `a.raw(frag)` | Nested object / array / `null` / raw element on `JArray` |
| `app.body_str(key)` / `body_int(key)` / `body_bool(key)` / `body_f64(key)` | Memoized JSON DOM field readers (`val, bool`) |
| `app.require_str(key) { val => … };` | Non-empty string or `400 {"error":"invalid or missing field: <key>"}` |
| `app.require_str_len(key, min, max) { val => … };` | Bounded-length string or `400 {"error":"invalid length for field: <key>"}` |
| `app.require_int(key) { val => … };` | Integer field or `400 {"error":"invalid or missing field: <key>"}` |
| `app.require_int_range(key, min, max) { val => … };` | Bounded integer or `400 {"error":"out of range: <key>"}` |
| `app.require_bool(key) { val => … };` | Boolean field or `400 {"error":"invalid or missing field: <key>"}` |
| `app.require_float(key) { val => … };` | Float field or `400 {"error":"invalid or missing field: <key>"}` |
| `app.require_float_range(key, min, max) { val => … };` | Bounded float or `400 {"error":"out of range: <key>"}` |
| `app.form(key)` / `form_or(key, def)` / `form_int(key)` | Decoded `x-www-form-urlencoded` (or `multipart/form-data` text) field |
| `app.require_form(key) { val => … };` | Non-empty form field or `400 {"error":"invalid or missing field: <key>"}` |
| `app.multipart_file(key) -> Part, bool` / `multipart_part(key)` | Zero-copy RFC 7578 `Part { name, filename, ctype, data, has_file }` (`filename` stripped to basename) |
| `app.each_part() { part => … } -> bool` | Iterate all parts in a `multipart/form-data` request; `false` if malformed |
| `app.stream(ctype = "text/plain") { s => s.write(chunk); };` | Synchronous HTTP/1.1 `Transfer-Encoding: chunked` streaming response (`s.closed` tracks peer disconnect) |
| `app.sse() { ev => … };` | Synchronous `text/event-stream` (`ev.send`, `ev.event`, `ev.id_event`, `ev.comment`, `ev.retry`) |
| `app.sse_subscribe(channel, keepalive_ms = 15000) -> i32` | Non-blocking event-driven SSE upgrade; joins `channel` (`""` for unicast), returns fd `>= 0` (or `-1`) and frees the worker loop |
| `app.stream_open(ctype = "application/octet-stream", channel = "") -> i32` | Non-blocking event-driven chunked HTTP/1.1 upgrade; joins `channel`, returns fd `>= 0` (or `-1`) |
| `honk::sse_send(fd, data)` / `honk::sse_send_event(fd, id, event, data)` | Push an SSE frame to a single upgraded `fd` (`false` on disconnect/backpressure drop) |
| `honk::sse_publish(channel, data)` / `honk::sse_publish_event(channel, id, event, data)` | Fan out an SSE frame to all subscribers of `channel` across all workers (`SOCK_DGRAM` bus) |
| `honk::stream_push(fd, data)` / `honk::stream_publish(channel, data)` | Push one raw HTTP/1.1 chunk (`<hex>\r\n<data>\r\n`) to one `fd` or all subscribers of `channel` across workers |
| `honk::stream_close(fd)` / `honk::stream_close_channel(channel)` / `honk::stream_subscribers(channel)` | Send `0\r\n\r\n` + close after tx drain (one `fd` or whole `channel` across workers) / local subscriber count |

## In-memory unit tester (`import honk.src.honk_test.honk_test;`)

| Signature | Notes |
|---|---|
| `honk::tester() -> Tester` | Value-owned test harness (zero sockets, reusable across thousands of requests) |
| `t.get(target) { app => … };` / `t.get_headers(target, hdrs) { app => … };` / `t.delete(target) { app => … };` | Synthetic `GET` / `DELETE` |
| `t.post_json` / `put_json` / `patch_json(target, json_body) { app => … };` / `t.post_form(target, form_body) { app => … };` | Synthetic JSON / URL-encoded form requests |
| `t.req(method, target, hdrs, body) { app => … };` | Arbitrary synthetic HTTP/1.1 request |
| `t.status`, `t.body() -> slice`, `t.ctype() -> slice`, `t.header(name) -> val, bool` | Inspect emitted status, `Content-Type`, body, and response headers |

## Request views & low-level response staging (`honk::Ctx&`)

`ctx.header(name)`, `ctx.query(key)`, `ctx.query_str_or(key, def)`,
`ctx.query_int_or(key, def)`, `ctx.query_decoded(key)`, `ctx.param_str(i)`,
`ctx.param_int(i)`, `ctx.param_decoded(i)`, `ctx.rest(prefix)`,
`honk::has_dotdot(s)`, `honk::match_1param(path, prefix)`,
`honk::parse_i64_strict(s)`, `ctx.bearer_token()`, `ctx.cookie(name)`,
`ctx.text/html/bytes/json_raw(status, s)`, `ctx.json_error(code, msg)`,
`ctx.no_content()`, `ctx.redirect(loc, code = 302)`, `ctx.set_header(name, val)`,
`ctx.set_cookie(name, val, opts = "")`, `ctx.cors_allow_all/cors_with_origin/cors_preflight`,
`honk::status_text(code)`, `ctx.emit(out, date)`.

## Auth: JWT (`HS256`) & Signed Cookies (`import honk.src.honk_auth.honk_auth;`)

| Signature | Notes |
|---|---|
| `app.jwt_issue(secret, sub, ttl_sec) -> token` | Emits signed `{"sub":...,"iat":...,"exp":...}` HS256 JWT into `app.tmp` |
| `app.jwt(secret) { claims => … };` | Verifies `Bearer <jwt>` (constant-time MAC + `alg=="HS256"` + `exp`/`nbf`), sets `app.user`, or stages `401` |
| `app.jwt_claim_str(claims, key)` / `app.jwt_claim_int(claims, key)` | Extract typed claim from verified payload JSON |
| `honk::jwt_sign(payload_json, secret, out)` / `honk::jwt_verify(tok, secret, scratch)` | Low-level HS256 sign & verify |
| `app.set_signed_cookie(name, val, secret, opts = ...)` | HMAC-SHA256 cookie (`name=val.<sig>`, binds `name` against swap attacks) |
| `app.signed_cookie(name, secret) -> val, bool` | Constant-time verified cookie lookup |
| `app.delete_cookie(name, path = "/")` | Expires cookie (`Max-Age=0; HttpOnly`, in `honk_ctx`) |
| `honk::sha256(msg)` / `hmac_sha256(key, msg)` / `b64url_encode` / `b64url_decode` / `ct_eq` | Pure-Goose RFC 6234 / 2104 / 4648 primitives |

## Static files (`honk_static`) & SQLite (`sqlite/honk_sqlite`)

- **Static**: `app.static_dir(prefix, root)`, `app.static_dir_cached(prefix, root, cache_ctl)` (kernel `sendfile` + automatic `ETag` / `304 Not Modified` + `Last-Modified` + media MIME rows), `app.static_file(route, root, rel, cache_ctl = "")` (single file), `app.embed(route, data, mime = "", cache_ctl = "")` (serves compile-time `embed_file(...)` bytes with FNV-1a `ETag` / `304`), single-range `Range` → `206` / `416` + `If-Range` + `If-Modified-Since` on all three, precompressed `.br`/`.gz` sidecars (`Accept-Encoding` + `Vary`, `-br`/`-gz` ETags), `try_serve_file`, `serve_rel`, `mime_for_rel`, `http_date`, `parse_imf_date`, `parse_range`.
- **SQLite**: `db_connect(path, schema = "")`, `app.sql_json(db, sql)` (`BOOLEAN`/`BOOL` columns auto-emit `true`/`false`), `app.sql_json_one(db, sql, id)`, `app.sql_json_one_text(db, sql, val)`, `app.sql_json_text(db, sql, val)` (bound list query), `order_dir(s)` (allowlisted `"DESC"`/`"ASC"`), `like_escape(s, out)` (LIKE wildcard escape for `ESCAPE '\'` patterns), `insert_text(db, sql, text)`, `run_int(db, sql, id)`, `db_open/db_enable_wal/db_exec/db_close/db_shutdown`, `db_prepare/stmt_finalize/stmt_step/stmt_reset`, `bind_int/float/text/text_static/null`, `col_int/float/is_null/text/name`, `db_last_id/db_changes`.

## Dynamic gzip (`gzip/honk_gzip`, opt-in `-lz`)

- **Gzip**: `app.json_gz(status, body, threshold = 1024)`, `app.text_gz(status, body, threshold = 1024)`, `app.html_gz(status, body, threshold = 1024)` (compress via system zlib level 6 when `body.len >= threshold` and the client sent `Accept-Encoding: gzip` — `q=0` honored, `Content-Encoding` + `Vary` staged; otherwise identity with one copy into the response buffer), `wants_gzip(app)`. Bodies always materialize into `app.res` (sound for handler-local buffers); `0` bytes + no `-lz` unless imported.

## WebSockets (`import honk.src.honk_ws.honk_ws;`) & OpenAPI (`import honk.src.honk_openapi.honk_openapi;`)

- **WebSockets (`RFC 6455`, non-blocking + cross-worker pub/sub)**: `app.ws(route) { msg, ws => … };` (one callback per message; `101` + `426`/`400`/`503` handshake), `ws.send(text)`, `ws.send_bytes(data)`, `ws.send_json() { j => … };`, `ws.ping(payload = "")`, `ws.close(code = 1000)`, `ws.opcode`, `ws.join(room)` / `ws.leave(room)` / `ws.broadcast(room, text)` / `ws.broadcast_others(room, text)` / `ws.broadcast_bytes(room, data)` / `honk::ws_broadcast(room, text)` / `honk::ws_broadcast_bytes(room, data)` (fans out locally and across all forked `HONK_WORKERS` via non-blocking `AF_UNIX SOCK_DGRAM` mailboxes, auto-unsubscribed on close), `honk::sha1(msg)`, `honk::b64_encode(src, out)`, `honk::ws_accept_key(key, out)`.
- **OpenAPI `3.1.0` & Docs UI**: `app.openapi(route, title, version) { spec => … };` (`spec.desc`, `spec.server`, `spec.bearer_auth`, `spec.op`, `spec.op_int`, `spec.op_body`, `spec.op_auth`, `spec.op_raw` — auto `:param` → `{param}` conversion and same-path operation merging), `app.docs(route, spec_url, title = "API Reference", cdn_url = "…")` (self-hostable Scalar CDN URL).

## Streaming HTML builder (`import honk.src.honk_html.honk_html;`)

| Signature | Notes |
|---|---|
| `app.html() { h => … };` / `app.html(status) { h => … };` | Stream `text/html; charset=utf-8` straight into `app.res` (fragments by default; raw `app.html(status, s)` stays `"text/html"`) |
| `honk::render_html(out) { h => … };` | Render into any caller `u8[>..]&` (pairs with `honk_gzip::html_gz(app, 200, buf[..])`) |
| `h.doctype()` | Emit `<!DOCTYPE html>` |
| `h.tag(name) { … };` / `h.tag(name, text)` | Auto-closing open-tag state (`>` emitted on first child or block exit) + 1-line escaped leaf |
| `h.void(name) { … };` / `h.void(name)` | Void elements (`<input …>`, `<br>`), no closing tag |
| `h.attr(name, val)` / `h.flag(name[, cond])` | Escaped string or `i64` attribute / boolean attribute (asserts open tag) |
| `h.attr_url(name, url)` | Allowlists relative paths + `http`/`https`/`mailto`/`tel` (rejects `javascript:`/`data:`/control chars → `"#"`) then escapes |
| `h.text(val)` / `h.raw(s)` / `h.comment(s)` | Escaped `const u8[:]`/`i64`/`f64`/`bool`, unescaped hatch, HTML5-safe `--` comment neutralization |
| `honk::escape_html(out, s)` / `honk::is_safe_url(url)` | Standalone chunked HTML escaper (`& < > " '`) and URL scheme check |

## Password hashing (`import honk.src.honk_pw.honk_pw;`)

| Signature | Notes |
|---|---|
| `honk::pw_hash(pw, out) -> phc, bool` / `app.pw_hash(pw)` | Default **Argon2id v1.3** (RFC 9106, OWASP `m=19456` KiB, `t=2`, `p=1`), fresh 16-byte OS CSPRNG salt (`random_bytes`), PHC string |
| `honk::pw_hash_alg(pw, alg, out)` / `app.pw_hash_alg(pw, alg)` | Select algorithm: `PW_ARGON2ID` (default), `PW_SCRYPT` (`ln=15,r=8,p=1`), `PW_PBKDF2_SHA256` (`i=600000`) |
| `honk::pw_hash_opts(pw, opts, out)` / `app.pw_hash_opts(pw, opts)` | Custom `PwOpts { alg, m_kib, t_cost, parallelism, scrypt_ln, scrypt_r, iterations }` (`0` = OWASP default) |
| `honk::pw_verify(pw, encoded) -> bool` | Auto-detects `$argon2id$` / `$scrypt$` / `$pbkdf2-sha256$`, enforces DoS caps, verifies in constant time (`ct_eq`) |
| `honk::pw_needs_rehash(encoded[, opts]) -> bool` | True if hash uses an older algorithm or weaker params than target `opts` (default Argon2id) |
| `honk::blake2b` / `argon2id_raw` / `scrypt_raw` / `pbkdf2_sha256_raw` | Pure-Goose RFC 7693 / 9106 / 7914 / 8018 primitives |

## Redis (`redis/honk_redis`, RESP2 over TCP/TLS/Unix, zero compile-time `-dev` libs)

| Signature | Notes |
|---|---|
| `honk_redis::redis_connect(host, port = 6379, timeout_ms = 3000, ca_file = "") -> Redis, bool` | TCP, TLS (`"rediss://host"` with strict CA + hostname/IP SAN verify), or `"unix:/path.sock"` (open 1 per worker after `honk::workers()`) |
| `honk_redis::redis_connect_tls(host, port = 6379, ca_file = "", timeout_ms = 3000, verify = true) -> Redis, bool` | Explicit TLS 1.2/1.3 connect (accepts `"host"` or `"rediss://host"`, optional custom CA PEM) |
| `honk_redis::redis_connect_url(url, timeout_ms = 3000, ca_file = "") -> Redis, bool` | URI connect (`redis://` or `rediss://[[user]:pass@]host[:port][/db]`), auto-`AUTH` + `SELECT` (replayed on reconnect) |
| `r.ping()`, `r.auth(pw)`, `r.auth_user(u, pw)`, `r.select_db(db)`, `r.redis_close()` | Connection lifecycle + Redis 6+ ACL auth (remembered across reconnects) |
| `r.redis_reconnect()`, `r.redis_ensure_connected()` | Clean reconnect replaying `AUTH` + `SELECT`; fast-path `poll(0)` liveness check (pre-send recovery, never silently retries mid-flight writes) |
| `r.get(k, out)`, `r.set(k, v, ex_sec = 0)`, `r.set_nx(k, v, ex_sec = 0)`, `r.del(k)`, `r.exists(k)`, `r.expire(k, s)`, `r.ttl(k)` | Binary-safe KV, TTL, atomic `SET NX` locks |
| `r.incr(k)`, `r.incr_by(k, d)`, `r.hset(k, f, v)`, `r.hget(k, f, out)`, `r.lpush`/`rpush`/`lpop` | Counters, hashes, lists |
| `r.publish(ch, msg)`, `r.subscribe(ch)`, `r.unsubscribe(ch)`, `r.next_message(ch_out, msg_out, timeout_ms = 1000)` | Pub/Sub (`1` msg, `0` timeout, `-1` err) |
| `r.raw_cmd(wire, out)` / `resp_start` / `resp_arg` / `resp_arg_int` | Escape hatch for any Redis command |

## PostgreSQL (`postgres/honk_pg`, Wire v3.0 + SCRAM-SHA-256 + TLS, zero `libpq`)

| Signature | Notes |
|---|---|
| `honk_pg::pg_connect(host, port, user, pw, db, timeout_ms = 5000, sslmode = "disable", ca_file = "") -> Pg, bool` | TCP or `"unix:/path.sock"`; `sslmode`: `"disable"` / `"require"` / `"verify-full"` (`SSLRequest` + TLS 1.2/1.3); Trust, Cleartext, RFC 7677 `SCRAM-SHA-256` |
| `honk_pg::pg_connect_tls(host, port, user, pw, db, ca_file = "", timeout_ms = 5000) -> Pg, bool` | Cloud DB shorthand (`sslmode="verify-full"`, OS CA store or custom `ca_file`, strict hostname/IP SAN) |
| `honk_pg::pg_connect_url(url, timeout_ms = 5000, ca_file = "") -> Pg, bool` | Standard `postgres://` / `postgresql://` URI parser (`%XX` decode, IPv6, `?sslmode=`, `?sslrootcert=`) |
| `pg.pg_tx() { tx => ... } -> bool` / `pg.pg_begin()` / `pg.pg_commit()` / `pg.pg_rollback()` | Scoped SQL transaction (`BEGIN`..`COMMIT`, auto-`ROLLBACK` when `tx.rollback()` is called) |
| `pg.pg_ping()`, `pg.pg_reconnect()`, `pg.pg_ensure_connected()` | Round-trip `Sync`->`ReadyForQuery` readiness probe + safe pre-send reconnect (never silently retries mid-flight writes) |
| `pg.pg_close()` / `pg.pg_last_error()` | Sends clean `'X'` Terminate + closes fd / last backend error message |
| `honk_pg::pg_params(buf)` + `p.add(str \| i64 \| bool)` / `p.add_null()` | Parameter collector (`$1..$32`, zero SQL injection) |
| `pg.pg_exec(sql)` / `pg.pg_exec_params(sql, p)` | Parameterized DDL/DML via Extended Query Protocol (`Parse`/`Bind`/`Execute`/`Sync`) |
| `pg.pg_query_json(sql, out)` / `pg.pg_query_json_params(sql, p, out)` / `pg.pg_query_one_json(sql, p, out)` | Typed OID JSON streaming (`bool`, `int2/4/8`, `float4/8`, `json/jsonb`, `NULL`, escaped text) |
| `app.pg_json(pg, sql)` / `app.pg_json_params(pg, sql, p)` / `app.pg_json_one(pg, sql, p)` | Direct `200`/`404`/`500` JSON staging on `honk::Ctx&` |

## Outbound HTTP/1.1 + HTTPS client (`http/honk_http`, TCP/TLS/Unix, zero compile-time `-dev` libs)

| Signature | Notes |
|---|---|
| `honk_http::http_get(url, out, extra_hdrs = "", timeout_ms = 5000, ca_file = "") -> HttpResp, bool` | `GET` over `http://` or `https://` (TLS 1.2/1.3 via runtime `libssl.so.3`, strict CA + hostname/IP SAN verification), `Content-Length`, `Transfer-Encoding: chunked`, EOF bodies, redirects (`max_redirects = 5`) |
| `http_post` / `http_post_json` / `http_put` / `http_patch` / `http_delete` / `http_head` | Standard HTTP/1.1 + HTTPS methods (`POST` JSON sets `application/json`; `HEAD`/`204`/`304` zero-body; optional trailing `ca_file`) |
| `http_request(method, url, body, ctype, out, extra_hdrs?, timeout_ms?, max_redirects?, ca_file?)` | Full control; strips `Authorization`/`Cookie` on cross-origin (host, port, or scheme) redirects; fails closed on untrusted/mismatched TLS certs and CRLF smuggling |
| `http_unix(sock_path, method, target, body, ctype, out, extra_hdrs?, timeout_ms?)` | HTTP/1.1 over Unix domain socket (Docker daemon / local sidecar proxies) |
| `resp.status`, `resp.body(out)`, `resp.header(out, name) -> val, bool`, `resp.error()` | Inspect status, body slice, case-insensitive headers, and error message |

## Native TLS & HTTP/2 (`tls/honk_tls`, ALPN `h2` + HTTPS/1.1 + WSS via runtime `libssl.so.3`)

| Signature | Notes |
|---|---|
| `honk_tls::listen_tls(port, cert_pem, key_pem) { app => … };` | Native TLS 1.2/1.3 server with ALPN `h2` (RFC 9113 HTTP/2 + HPACK multiplexing) and `http/1.1` + WSS fallback; 1 worker or `$HONK_WORKERS`; forks before OpenSSL init |
| `honk_tls::listen_tls_workers(port, n, cert_pem, key_pem) { app => … };` | Explicit multi-worker HTTP/2 + HTTPS/1.1 + WSS (`0` = auto CPUs, `1..64`) |
| `honk_tls::listen_tls_at(bind_spec, port, cert_pem, key_pem) { app => … };` | Explicit bind (`"127.0.0.1"`, `"::"`, `"v6only:::"`) + HTTP/2 / HTTPS/1.1 |
| `honk_tls::tls_init(cert_pem, key_pem) -> bool` | Low-level per-worker TLS + ALPN `h2` hook attach (call after `fork()` / `workers()`, before `serve()`) |

## Observability — Prometheus `/metrics` & W3C `traceparent` (`import honk.src.honk_metrics.honk_metrics;`)

| Signature | Notes |
|---|---|
| `honk::metrics_new() -> Metrics` | Zero-alloc per-worker request status counters + 13-bucket latency histogram |
| `m.metrics_begin(app)` / `m.metrics_record(app)` | Start monotonic timer and record finalized status + latency inside `app.after() { ... }` |
| `m.metrics_render(out, prefix = "honk")` / `app.metrics_endpoint(m, prefix = "honk")` | Stream Prometheus text `0.0.4` (`_requests_total`, `_request_duration_seconds`, `_active_connections`) directly into `app.res` |
| `honk::parse_traceparent(hdr) -> trace_id, parent_id, flags, ok` | Strict W3C Trace Context Level 1 parser (rejects version `ff`, uppercase, all-zero IDs) |
| `app.trace_id()` / `app.traceparent_next(out)` / `app.propagate_trace()` | Extract or CSPRNG-generate W3C `trace-id`, build child `traceparent` for outbound microservice calls, or attach response header |

## HTTP client resilience (`http/honk_http`)

| API | Purpose |
|---|---|
| `http_pool_new(idle_ttl_ms)` / `http_pool_close(pool)` | 32-slot per-worker keep-alive pool (stale sockets auto-redial) |
| `pool_get` / `pool_post_json` / `pool_put` / `pool_patch` / `pool_delete` | Pooled request helpers (optional `ca_file`, `client_cert`, `client_key`) |
| `http_batch_new()` / `add(batch, method, url, body, ctype[, extra, ca, cert, key])` / `run(batch, out[, timeout_ms])` / `resp(batch, i)` | `poll()`-multiplexed fan-out, up to 16 concurrent HTTP/HTTPS requests |
| `retry_cfg_default()` / `http_req_retry(...)` / `pool_req_retry(...)` | Exponential backoff, `Retry-After`, idempotency gate, deadline budget |
| `cb_new(fail_threshold, reset_ms)` / `cb_allow` / `cb_record_ok` / `cb_record_fail` / `cb_state` | Closed -> Open -> HalfOpen circuit breaker |
| `http_mtls_req(...)` | Request with PEM client certificate + private key |
| `http_trace_hdr(traceparent, request_id, out)` | Build `traceparent` + `X-Request-Id` request headers |

## Asymmetric JWT / JWKS (`jwks/honk_jwks`)

| API | Purpose |
|---|---|
| `jwks_new(ttl_sec)` / `jwks_load_json(store, jwks_json)` / `jwks_is_stale(store)` | Fixed-slot 32-key JWKS cache (RS256 / ES256 / EdDSA) |
| `jwks_verify(store, token, out_claims[, iss, aud, leeway])` | Verify against cached JWKS (rejects `none` / `HS*` confusion) |
| `jwt_verify_pem(token, pem_pub, allowed_alg, out_claims[, iss, aud, leeway])` | Verify against a static PEM key with a pinned algorithm |
| `jwks_claim_str(app, claims, key)` / `jwks_claim_int(app, claims, key)` | Zero-DOM claim reads |
| `jwt_jwks(app, store[, iss, aud, leeway]) { claims => ... }` / `jwt_pem(app, pem, alg, ...) { ... }` | Scoped route/group guards |

## Native TLS mTLS, h2c, & gRPC (`tls/`, `grpc/honk_grpc`)

| API | Purpose |
|---|---|
| `listen_mtls` / `listen_mtls_workers` / `listen_mtls_at` | HTTPS server requiring (or optionally requesting) a client certificate |
| `peer_verified(app)` / `peer_cn(app)` / `peer_subject(app)` | Verified client certificate identity |
| `listen_h2c` / `listen_h2c_workers` / `listen_h2c_at` | Cleartext HTTP/2 prior-knowledge with HTTP/1.1 fallback |
| `grpc(app, path) { req => ... }` / `grpc_ok(app, payload)` / `grpc_err(app, code, msg)` | Unary gRPC over h2/h2c (trailers via `X-Honk-Trailer-*`) |
| `pb_write_varint` / `pb_write_tag` / `pb_write_bytes` / `pb_write_str` / `pb_read_varint` / `pb_read_tag` / `pb_read_bytes` / `pb_skip_field` | Protobuf wire helpers |

## Redis Streams & locks (`redis/honk_redis`), NATS (`nats/honk_nats`)

| API | Purpose |
|---|---|
| `xadd` / `xlen` / `xgroup_create` / `xreadgroup` / `xack` | Redis Streams producer/consumer groups |
| `lock_acquire(r, key, token, ttl_ms)` / `lock_release(r, key, token)` | `SET NX PX` + atomic Lua compare-and-delete |
| `nats_connect` / `nats_connect_url` / `nats_connect_tls` / `nats_ensure_connected` / `nats_close` | NATS TCP/TLS client |
| `nats_pub` / `nats_hpub` / `nats_sub` / `nats_unsub` / `nats_next` | Publish, header publish, subscribe (queue groups), receive |
| `nats_request(n, subject, payload, out[, timeout, headers])` / `nats_js_pub(n, subject, payload, ack_out[, timeout])` | Request-reply over `_INBOX` and JetStream acknowledged publish |

## Multi-worker metrics, probes, & spans (`honk_metrics`, `honk_app`)

| API | Purpose |
|---|---|
| `/metrics` counters | Aggregated across workers through shared memory; adds `honk_workers` and `honk_worker_restarts_total` |
| `app.healthz([path])` | Liveness probe: always `200 {"status":"ok"}` |
| `app.readyz([path])` / `app.readyz([path]) { dependency_ok }` | Readiness: `503` while draining or when the dependency check fails |
| `honk::set_drain_ms(ms)` / `$HONK_DRAIN_MS` | Graceful drain window (`SIGTERM` / supervisor reload / upgrade) |
| `$HONK_SUPERVISE` / `$HONK_EXEC_BIN` / `$HONK_REQUEST_TIMEOUT_MS` | `1` enables dedicated supervisor on `listen()`/`workers_env()`; binary path for `SIGUSR2` upgrade; default request timeout in ms |
| `honk::otel_otlp_span_json(out, service, name, trace_id, span_id[, parent], status, start_ns, end_ns)` | OTLP/HTTP `resourceSpans` JSON |
| `app.span_log(service, route)` | One-line NDJSON span via `honk_log_line` |

## Utilities & Periodic Event-Loop Tick (`import honk.src.honk_util.honk_util;`, `honk_app`)

| Signature | Notes |
|---|---|
| `honk::set_tick_ms(ms)` / `$HONK_TICK_MS` | Configure periodic `on_tick` interval in ms (`0` disables); call before `listen()` |
| `app.on_tick() { … };` | Synthetic `TICK` turn (`fd == -2`); runs inside worker `epoll` loop without socket I/O or `/metrics` pollution |
| `honk::uuid_v4(out)` / `uuid_v7(out)` / `is_uuid(s)` | CSPRNG RFC 4122 UUID v4, monotonic millisecond RFC 9562 UUID v7, lowercase/uppercase validator |
| `honk::hex_encode(src, out)` / `hex_decode(hex_str, out)` | Lowercase hex encode & strict even-length hex decode (`-> slice, bool`) |
| `honk::format_rfc3339(unix_sec, out)` / `format_rfc3339_ms(unix_ms, out)` / `parse_rfc3339(s)` | Leap-year & Howard Hinnant civil-date UTC timestamps (`Z` and `±HH:MM` offsets) |
| `honk::verify_webhook_sha256(secret, payload, sig_hdr)` | Constant-time (`ct_eq`) HMAC-SHA256 verification for `<64hex>` or `sha256=<64hex>` |
| `honk::verify_stripe_sig(secret, payload, sig_hdr, tolerance_sec = 300, now_sec = 0)` | Stripe `t=<ts>,v1=<hex>` signature + replay-window check (`ct_eq`, supports multiple `v1=` keys) |
| `honk::detect_mime(data) -> const u8[:]` | Magic-byte MIME sniffer (`image/webp`, `image/png`, `image/jpeg`, `image/gif`, `image/avif`, `application/pdf`, `application/zip`, `application/gzip`, `video/mp4`, `audio/mpeg`, `audio/wav`, `audio/ogg`, `application/wasm`, `text/plain; charset=utf-8`, `application/octet-stream`) |
| `honk::url_encode(s, out)` / `url_decode_pct(s, out)` | RFC 3986 percent-encoding (`[A-Za-z0-9-_.~]`) & strict `%XX` decode (`+` stays literal) |
| `honk::query_begin(out, base = "")` / `qb.add(k, v)` / `qb.add_int(k, n)` / `qb.finish()` | Zero-copy query string builder into caller `u8[>..]&` |

## Outbound Multipart Form-Data (`http/honk_http`)

| Signature | Notes |
|---|---|
| `honk_http::multipart_new(buf) -> Multipart` | Start RFC 7578 `multipart/form-data` body with OS CSPRNG boundary |
| `mp.mp_field(name, val)` / `mp.mp_file(name, filename, ctype, data)` | Append form field or file part (`"` / CR / LF / NUL sanitized in header params) |
| `mp.mp_finish(ctype_out) -> body, ctype` | Finalize `--<boundary>--` and return `(body_slice, "multipart/form-data; boundary=...")` |
| `honk_http::http_post_multipart(url, mp, out, extra_hdrs = "", timeout_ms = 10000, ca_file = "")` | Finalize and `POST` multipart form over HTTP/1.1 or HTTPS |
| `honk_http::pool_post_multipart(pool, url, mp, out, ...)` | Pooled multipart `POST` reusing `HttpPool` (supports custom CA & client mTLS) |

## S3 / R2 / MinIO Object Storage (`s3/honk_s3`, zero compile-time `-dev` libs)

| Signature | Notes |
|---|---|
| `honk_s3::s3_cfg(endpoint, region, bucket, access_key, secret_key, path_style = false, ca_file = "")` | Construct AWS SigV4 (`AWS4-HMAC-SHA256`) client config (rejects CRLF/NUL) |
| `honk_s3::s3_cfg_env() -> S3Config, bool` | Load from `S3_ENDPOINT`/`AWS_ENDPOINT_URL`, `S3_REGION`/`AWS_REGION`, `S3_BUCKET`, `S3_ACCESS_KEY`/`AWS_ACCESS_KEY_ID`, `S3_SECRET_KEY`/`AWS_SECRET_ACCESS_KEY`, `S3_PATH_STYLE`, `S3_CA_FILE` |
| `honk_s3::s3_put(cfg, key, data, ctype = "application/octet-stream", cache_ctl = "", timeout_ms = 10000) -> bool` | Header-signed `PUT` (virtual-hosted or `path_style`, UTF-8 key SigV4 URI encoding) |
| `honk_s3::s3_put_pool(pool, cfg, key, data, ...)` / `s3_get_pool(pool, cfg, key, out, ...)` | Pooled `PUT` / `GET` reusing `honk_http::HttpPool` |
| `honk_s3::s3_get(cfg, key, out, timeout_ms = 10000) -> slice, bool` | Header-signed `GET` appending object bytes to `out` |
| `honk_s3::s3_head(cfg, key, timeout_ms = 5000) -> size, bool` / `s3_delete(cfg, key, timeout_ms = 5000) -> bool` | Existence/size `HEAD` and object `DELETE` |
| `honk_s3::s3_presign_get(cfg, key, expires_sec, out, now_sec = 0)` / `s3_presign_put(...)` | Query-string SigV4 (`UNSIGNED-PAYLOAD`, clamped `1..604800` s) presigned URLs |

## Subprocess Runner & OS Filesystem (`proc/honk_proc`, zero external libs)

| Signature | Notes |
|---|---|
| `honk_proc::args_new()` / `a.add(arg) -> bool` | Zero-shell `argv` builder (max 64 args, 32 KiB, rejects embedded NUL) |
| `honk_proc::proc_cmd2` / `proc_cmd3` / `proc_cmd4` | Shorthand `ProcArgs` builders (and 1-call `proc_run` overloads writing `stdout_out`) |
| `honk_proc::proc_pipe(args, stdin_data, stdout_out, stderr_out, timeout_ms = 30000, max_out = 16777216, cwd = "") -> ProcResult` | `fork` + `execvp` (no `/bin/sh`, `pipe2(..., O_NONBLOCK \| O_CLOEXEC)`, `SYS_close_range` with `/proc/self/fd` fallback); streams `stdin`, captures capped `stdout`/`stderr`, `kill(pid, SIGKILL)` + `waitpid` reap on timeout, `app.cancelled()`, or `SIGTERM` (`ProcResult { exit_code, term_sig, timed_out, cancelled, overflow, ok }`) |
| `honk_proc::proc_run(args, stdout_out, timeout_ms = 30000) -> exit_code, bool` | Convenience wrapper over `proc_pipe` with empty `stdin` |
| `honk_proc::proc_spawn(args, cwd = "") -> pid` / `proc_poll(pid)` / `proc_kill(pid, sig = 15)` / `proc_wait(pid, timeout_ms = 5000)` | Non-blocking background child spawn, `WNOHANG` poll, signal, and timed wait/reap |
| `honk_proc::temp_file(dir, prefix, suffix, path_out)` / `temp_dir(dir, prefix, path_out)` | `mkstemps`/`mkdtemp` (`0600`/`0700`); appends created path into `path_out` |
| `honk_proc::mkdir_all(path, mode = 493)` / `remove_all(path)` / `file_stat(path)` / `chmod_file(path, mode)` | Recursive `mkdir -p`, `nftw`-free `rm -rf` (does not follow symlinks), `lstat` -> `FileStat`, `chmod` |

## AEAD Encryption & Key Derivation (`crypto/honk_crypto`, runtime `libcrypto.so.3`)

| Signature | Notes |
|---|---|
| `honk_crypto::aes256_gcm_seal(key32, plaintext, aad, out) -> slice, bool` | AES-256-GCM with fresh 12-byte CSPRNG nonce (`[nonce12][ciphertext][tag16]`) |
| `honk_crypto::aes256_gcm_seal_nonce(key32, nonce12, plaintext, aad, out) -> slice, bool` | Deterministic 12-byte-nonce AES-256-GCM (for RFC / KAT vectors) |
| `honk_crypto::aes256_gcm_open(key32, sealed, aad, out) -> slice, bool` | Tag-before-output authenticated decryption; wipes temp buffer and preserves `out` on failure |
| `honk_crypto::aes256_gcm_seal_b64url` / `aes256_gcm_open_b64url` | Unpadded Base64URL-wrapped AES-256-GCM tokens |
| `honk_crypto::hkdf_sha256(ikm, salt, info, out_len, out) -> slice, bool` | Pure-Goose RFC 5869 HKDF-SHA256 Extract + Expand (`0..8160` bytes) |
