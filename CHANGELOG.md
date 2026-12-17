# Changelog

## v1.5.0 — Subprocess Runner, S3/R2 SigV4, Outbound Multipart, AEAD Crypto & Core Utilities

- **Zero-shell subprocess runner & OS filesystem (`proc/`, `src/shim/honk_proc_shim.c`)**: opt-in `fork`/`execvp` runner (`proc_pipe`, `proc_run`, `proc_cmd2`/`3`/`4`, `proc_spawn`/`proc_poll`/`proc_kill`/`proc_wait`) with `pipe2(..., O_NONBLOCK | O_CLOEXEC)`, `SYS_close_range` (with `/proc/self/fd` fallback), capped stdout/stderr, and instant `kill(pid, SIGKILL)` + `waitpid` reap on timeout, `app.cancelled()`, HTTP client disconnect, or `SIGTERM`; plus `temp_file`, `temp_dir`, `mkdir_all`, `remove_all`, `file_stat`, and `chmod_file` (zero external libraries).
- **S3 / R2 / MinIO SigV4 client (`s3/`) & outbound `Multipart` (`http/`)**: pure-Goose `AWS4-HMAC-SHA256` client (`s3_cfg`, `s3_cfg_env`, `s3_put`/`s3_put_pool`, `s3_get`/`s3_get_pool`, `s3_head`, `s3_delete`, `s3_presign_get`, `s3_presign_put`) supporting virtual-hosted and path-style buckets; plus RFC 7578 outbound `Multipart` builder (`multipart_new`, `mp_field`, `mp_file`, `mp_finish`, `http_post_multipart`, `pool_post_multipart`) with OS CSPRNG boundaries and header sanitization.
- **AES-256-GCM AEAD & HKDF-SHA256 (`crypto/`, `src/shim/honk_crypto_shim.c`)**: runtime `dlopen(libcrypto)` authenticated encryption (`aes256_gcm_seal`, `aes256_gcm_seal_nonce`, `aes256_gcm_open`, `*_b64url`) verifying the GCM tag before exposing plaintext and wiping temp buffers on cleanup, plus pure-Goose RFC 5869 `hkdf_sha256` (`0..8160` bytes) with zero `-lcrypto` link bloat.
- **Standard utilities & periodic `on_tick()` (`src/honk_util/`, `honk_app`, `honk_serve`)**: opt-in `honk_util` (`uuid_v4`, monotonic `uuid_v7`, `is_uuid`, `hex_encode`/`hex_decode`, leap-year-correct `format_rfc3339`/`format_rfc3339_ms`/`parse_rfc3339`, constant-time `verify_webhook_sha256` & `verify_stripe_sig`, magic-byte `detect_mime`, `url_encode`/`url_decode_pct`, `QueryBuilder`) and synthetic worker event-loop `app.on_tick()` (`$HONK_TICK_MS` / `honk::set_tick_ms`) with zero socket I/O or `/metrics` pollution.
- **CLI & toolchain**: wired `test_proc`, `test_util`, `test_s3`, and `test_crypto` (Release + ASan+UBSan+LSan) into `./honk test`, updated `uses_proc`/`uses_sock` shim detection in `honk.py`, excluded `proc`/`s3`/`crypto` in root `honk.build`, and bumped `ZeDoExter/Honk@v1.5.0`.

## v1.4.0 — Enterprise Microservice Runtime, Supervision, JWKS, gRPC & Messaging

- **Resilient outbound HTTP (`http/`)**: added fixed-slot keep-alive `HttpPool` (auto-redial on stale sockets), `poll()`-multiplexed concurrent `HttpBatch` fan-out (up to 16 parallel requests), `RetryCfg` (`Retry-After` + backoff), `CircuitBreaker`, forward proxy (`http_proxy` + HTTPS `CONNECT`), per-thread DNS cache (`HSOCK_DNS_ENTRIES`), and outbound client mTLS (`hsock_tls_upgrade_mtls`).
- **Kernel-interruptible deadlines & client-disconnect cancellation**: added `$HONK_REQUEST_TIMEOUT_MS`, `app.deadline(ms)`, `app.cancelled()`, 2-fd `poll()` watching `active_client_fd` (`POLLRDHUP|POLLHUP|POLLERR`) across weak-linked `honk_sock_shim.c` (`http/`, `HttpBatch`, `RetryCfg`, `postgres/`, `redis/`, `nats/`), and automatic `504 Gateway Timeout` on overrun.
- **Dedicated worker supervisor & zero-downtime upgrades (`src/shim/honk_supervisor.c`)**: added `$HONK_SUPERVISE=1` / `honk::supervise` / `honk::listen_supervised` (`signalfd` + `poll`), crash respawn with exponential backoff (`honk_worker_restarts_total`), `SIGHUP` rolling reload, `SIGUSR2` zero-downtime binary re-exec via `SCM_RIGHTS` / `HONK_INHERIT_LISTEN_FDS` `SO_REUSEPORT` fd preservation + Unix socket inheritance, and zero-dependency systemd `sd_notify` (`READY`/`WATCHDOG`/`STOPPING`).
- **Non-blocking event-driven SSE & chunked streaming**: added per-connection `epoll` stream state machine, `EPOLLOUT` queue + `$HONK_MAX_PENDING_TX` backpressure, automatic SSE keepalive heartbeats, instant disconnect cleanup, `0\r\n\r\n` shutdown drain, and cross-worker `AF_UNIX` bus pub/sub (`app.sse_subscribe`, `app.stream_open`, `sse_publish`, `stream_publish`).
- **Cluster observability & OTLP (`honk_metrics`, `otlp/`)**: pre-fork `mmap(MAP_SHARED)` atomic cross-worker `/metrics` (`honk_workers`, aggregated requests/latency/active conns/restarts), `/healthz`, drain-aware `/readyz` (`$HONK_DRAIN_MS`), `app.span_log`, and zero-alloc batched + sampled `otlp/` (`/v1/traces`) exporter.
- **Asymmetric JWT/JWKS (`jwks/`), server mTLS, `h2c` & Unary gRPC (`tls/`, `grpc/`)**: runtime `dlopen(libcrypto)` `RS256`/`ES256`/`EdDSA` PEM & `JwksStore` verification (`app.jwt_jwks`, `app.jwt_pem`); server mTLS (`listen_mtls*`, `peer_cn`/`peer_subject`); RFC 9113 HTTP/2 trailers + `h2c` prior-knowledge (`listen_h2c*`); unary `grpc/` package + zero-alloc Protobuf varint/bytes helpers.
- **Connection pools, Redis Streams/locks/sessions & NATS (`postgres/`, `redis/`, `nats/`)**: 4-slot per-worker `PgPool` and `RedisPool` (lazy dial + auto-reconnect), Redis distributed rate limiter, shared sessions & JWT revocation, Redis Streams (`xadd`/`xgroup_create`/`xreadgroup`/`xack`) + atomic Lua distributed locks, and zero-dep `nats/` client (`PUB`/`HPUB` headers, queue groups, request-reply, JetStream `nats_js_pub`).
- **Reference stack & toolchain**: added `examples/microservices/` (`gateway` + `users_svc`, non-root Alpine `Dockerfile`, K8s manifests), runtime-configurable `$HONK_MAX_BODY_SIZE` / `$HONK_MAX_PENDING_TX`, and re-pinned Goose toolchain to `v2026.6`.

## v1.3.1 — HTTP/2 Pre-`END_STREAM` Flow-Control Fix

- **HTTP/2 stream `WINDOW_UPDATE` fix (`src/shim/honk_h2.c`)**: preserve
  per-stream `WINDOW_UPDATE` increments received while a request stream is still
  uploading (before `END_STREAM`), fixing 80 KiB+ POST stalls with `curl 8.18+`
  / `nghttp2 1.68+` (`SETTINGS_INITIAL_WINDOW_SIZE=65536`); added `int64_t`
  RFC 9113 §6.9.2 window-overflow checks, deferred-body `END_STREAM` ordering
  guard, and a raw RFC 9113 regression test in `test/test_tls.py`.

## v1.3.0 — Opt-in Native HTTP/2 (`h2` ALPN over `tls/`)

- **Native HTTP/2 server (`src/shim/honk_h2.{h,c}` + `src/shim/honk_tls_shim.c`)**:
  strictly opt-in behind `tls/` (`0` bytes in plain-HTTP binaries —
  `examples/quickstart/app` unchanged at `184.1 KiB`; zero `libnghttp2-dev` or
  `libssl-dev` install required).
  - Negotiates ALPN `h2` with seamless `http/1.1` fallback (keeping HTTP/1.1
    keep-alive and `wss://` WebSockets zero-overhead).
  - Full RFC 9113 binary framing (`SETTINGS`, `PING`, `WINDOW_UPDATE`,
    `HEADERS`, `CONTINUATION`, `DATA`, `PRIORITY`, `RST_STREAM`, `GOAWAY`,
    `PADDED`) and RFC 7541 HPACK (all 61 static entries, dynamic table FIFO
    eviction + size updates, canonical Appendix B Huffman decoder).
  - Works transparently with all existing Honk routes (`app.get/post/json/html`,
    `static_dir`, auth, gzip, metrics) with bidirectional flow control across
    128 concurrent streams per connection.
  - Verified against real `curl --http2` (`nghttp2`) — 80 KiB POST across
    multiple flow-control windows, `-Z` multiplexed streams, `static_dir`, plus
    raw RFC 9113 multiplexed burst, `PING ACK`, and `GOAWAY(PROTOCOL_ERROR)` in
    both Release and ASan+UBSan+LSan (`0` findings).

## v1.2.2 — Env + Cloud DB DX (`honk::env`, `.env` loader, URI Connect, `pg_tx`)

- **Environment & `.env` loader (`src/honk_app/honk_app.goose` + `src/shim/honk_shim.c`)**:
  added `honk::env(name, out)`, `honk::env_or(name, default, out)`,
  `honk::env_int_or(name, default)`, `honk::env_set(name, val, overwrite)`, and
  `honk::load_dotenv(path = ".env", overwrite = false)` (supports `#` comments,
  `export `, single/double quotes, `\n`/`\r`/`\t` escapes; existing process env
  vars take precedence by default).
- **PostgreSQL URI connect & transactions (`postgres/honk_pg.goose`)**:
  added `honk_pg::pg_connect_url(url)` (`postgres://` / `postgresql://` with
  `%XX` decoding, IPv6, `?sslmode=`, `?sslrootcert=`) plus `pg.pg_begin()`,
  `pg.pg_commit()`, `pg.pg_rollback()`, and scoped `pg.pg_tx() { tx => ... }`
  (auto-`ROLLBACK` on `tx.rollback()`). Verified end-to-end against live Neon
  Cloud PostgreSQL (`DATABASE_URL` pooled + unpooled).
- **Redis URI connect (`redis/honk_redis.goose`)**:
  added `honk_redis::redis_connect_url(url)` (`redis://` / `rediss://` with
  `%XX` credential decoding, automatic `AUTH` / ACL `AUTH user pass`, and
  `/db` selection replayed across reconnects).

- **Docker (`Dockerfile`, `examples/auth_ssr/Dockerfile`)**: switched runtime
  stage from `debian:13-slim` (~30 MB) to static musl C builds on `FROM scratch`
  (zero OS/shell/deps): `honk:quickstart` dropped from **`30 MB` -> `167 KB`**
  (180× smaller) and `honk:auth-ssr` (with statically-linked SQLite3 + Argon2id)
  dropped from **`30.1 MB` -> `1.82 MB`** (16.5× smaller).

## v1.2.1 — Fullstack Production Starter (`examples/auth_ssr/`)

- **Production SSR + Auth starter (`examples/auth_ssr/app.goose` + `Dockerfile`)**:
  single-file `222 KiB` Release binary combining `honk_html` (XSS-safe SSR),
  `honk_pw` (Argon2id v1.3), `honk_auth` (HMAC-SHA256 signed `HttpOnly;
  SameSite=Lax` cookies), Origin/CSRF guard on `POST`, `honk_sqlite` (WAL +
  prepared statements), and `honk_metrics` (Prometheus `/metrics` + W3C
  `traceparent`), with a slim multi-stage `Dockerfile` using `./honk setup`.
- **CI gate (`test/test_auth_ssr.py` + `honk.py`)**: end-to-end smoke test
  covering registration, XSS escaping, Argon2id login, signed-cookie tamper
  rejection, cross-origin CSRF `403`, logout, `/metrics`, `traceparent`, and
  clean `SIGTERM` drain (verified in Release + ASan+UBSan+LSan).

## v1.2.0 — Microservice Observability (Prometheus `/metrics` & W3C `traceparent`)

- **Opt-in pure-Goose `src/honk_metrics/honk_metrics.goose`**: `0` C deps, `0`
  per-request heap allocations, `0` bytes compiled unless imported
  (`examples/quickstart/app` unchanged at `184.0 KiB`).
  - **Prometheus text exposition `0.0.4`**: `honk::metrics_new()`,
    `m.metrics_begin(app)`, `m.metrics_record(app)`, `m.metrics_render(out, prefix)`,
    and `app.metrics_endpoint(m, prefix)` expose per-status-class request
    counters (`2xx`/`3xx`/`4xx`/`5xx`), 13-bucket latency histogram
    (`0.5ms..5s` + `+Inf`) using existing `CLOCK_MONOTONIC` `honk_now_ns`, and
    `active_connections` gauge (`honk_active_conns`).
  - **W3C Trace Context (`traceparent` Level 1)**: strict zero-copy
    `honk::parse_traceparent(hdr)` (rejects version `ff`, uppercase, all-zero
    IDs), `app.trace_id()`, `app.traceparent_next(out)`, and
    `app.propagate_trace()` with OS CSPRNG trace/span ID generation.

## v1.1.4 — Resilient `postgres/` & `redis/` (Auto-Reconnect & `pg_ping`)

- **Liveness check (`src/shim/honk_sock_shim.c`)**: added non-blocking
  `hsock_is_alive(fd)` (`0 ms` `poll` + `MSG_PEEK | MSG_DONTWAIT`) to detect
  dropped idle connections before sending fresh commands.
- **PostgreSQL (`postgres/honk_pg.goose`)**: added `pg.pg_ping()` (lightweight
  `Sync` -> `ReadyForQuery` probe for Kubernetes `/health/ready`),
  `pg.pg_reconnect()`, and `pg.pg_ensure_connected()`. Queries automatically
  reconnect once *before* sending if the idle socket was already dropped, drop
  broken handles cleanly on mid-flight I/O errors (never silently retrying
  non-idempotent writes), and leak zero fds/OpenSSL objects under LSan.
- **Redis (`redis/honk_redis.goose`)**: added `r.redis_reconnect()` and
  `r.redis_ensure_connected()` with automatic replay of stored `AUTH` and
  `SELECT` state over both TCP and TLS (`rediss://`).

## v1.1.3 — Fast `./honk setup` (~2s Prebuilt Goose + SHA-256 Verification)

- **Fast onboarding (`honk.py`)**: `./honk setup` on Linux `x86_64` now
  downloads the pinned `goose-linux-x86_64-2239b92eb.tar.gz` bundle (`2.7 MiB`)
  from GitHub Releases, verifies its SHA-256 checksum (fail-closed on mismatch),
  safely extracts it, and smoke-tests `goose --version` — cutting fresh-clone
  setup from 3–5 minutes down to **~2 seconds**.
- **Automatic fallback & source flag**: automatically falls back to `git clone`
  + `cmake` on non-`x86_64` hosts, offline networks, or incompatible glibc, or
  explicitly via `./honk setup --from-source`.
- **CLI regression tests (`test/test_cli.py`)**: added localhost HTTP tests for
  valid prebuilt install + `doctor` verification and fail-closed SHA-256
  mismatch rejection.
- **CI (`.github/workflows/ci.yml`)**: ignores `goose-*` toolchain asset tags.

## v1.1.2 — Cloud DB TLS (`postgres/` `SSLRequest` + `redis/` TLS)

- **PostgreSQL TLS (`postgres/honk_pg.goose`)**: sends standard `SSLRequest`
  (`80877103`), upgrades to TLS 1.2/1.3 on `'S'`, and runs `StartupMessage`,
  `SCRAM-SHA-256`, and Extended Queries inside the encrypted tunnel. Supports
  `sslmode` (`"disable"`, `"require"`, `"verify-full"`), optional custom
  `ca_file`, and `pg_connect_tls(...)` shorthand (`verify-full` default) for
  managed cloud Postgres (Supabase, Neon, AWS RDS).
- **Redis TLS (`redis/honk_redis.goose`)**: supports `"rediss://host"` in
  `redis_connect(...)` and explicit `redis_connect_tls(host, port, ca_file,
  timeout_ms, verify)` with strict CA + hostname/IP SAN verification for
  managed cloud Redis (Upstash, ElastiCache, Redis Cloud).
- Reuses `v1.1.1`'s lazy `dlopen("libssl.so.3")` client TLS shim (`0` bytes
  linked into non-client binaries, `0` ASan/UBSan/LSan findings).

## v1.1.1 — Shared Client TLS + Outbound HTTPS (`http/`)

- **Shared Client TLS 1.2/1.3 (`src/shim/honk_sock_shim.c`)**: lazy runtime
  `dlopen("libssl.so.3")` (fallback `1.1`) with zero compile-time `libssl-dev`
  dependency and `0` bytes linked into non-client binaries (`examples/quickstart/app`
  remains `184 KiB`). Enforces TLS 1.2+ minimum, RFC 6066 DNS-only SNI, OS CA
  trust store or optional custom CA PEM, strict hostname/IP SAN verification
  (`X509_VERIFY_PARAM_set1_host` / `set1_ip_asc`), strict TLS `close_notify`,
  and non-blocking deadline timeouts (`0` ASan/UBSan/LSan findings).
- **Outbound `https://` (`http/honk_http.goose`)**: `http_get`/`post`/`post_json`/
  `put`/`patch`/`delete`/`head`/`http_request` now support `https://` with
  optional trailing `ca_file` parameter (backward-compatible), preserving
  scheme on relative redirects and stripping `Authorization`/`Cookie` across
  host, port, or scheme changes.

## v1.1.0 — Full Backend Expansion (HTML, Passwords, Redis/Postgres/HTTP, WS Pub/Sub, Native TLS)

- **Opt-in Native TLS 1.2/1.3 (`tls/`, HTTPS/1.1 & WSS)**:
  `honk_tls::listen_tls`, `listen_tls_workers`, `listen_tls_at`, and `tls_init`
  load system `libssl.so.3` (fallback `1.1`) at runtime via `dlopen` (zero
  compile-time `libssl-dev` dependency, `0` bytes in plain-HTTP binaries).
  Supports keep-alive, multi-record TLS bodies, `static_dir` (`pread` +
  `SSL_write`), `wss://` WebSockets, and fork-safe multi-worker `SSL_CTX`
  isolation (verified TLSv1.3 in Release + ASan+UBSan+LSan).
- **Zero-dep cross-worker WebSocket Pub/Sub (`honk_ws` + `honk_shim.c`)**:
  `ws.join(room)`, `ws.leave(room)`, `ws.broadcast(room, text)`,
  `ws.broadcast_others(room, text)`, `ws.broadcast_bytes(room, data)`, and
  `honk::ws_broadcast(room, text)` (callable from HTTP routes too) fan out
  across all forked `HONK_WORKERS` processes via pre-fork non-blocking
  `AF_UNIX SOCK_DGRAM` mailboxes woken by `epoll_wait` (`0` idle RAM when
  unused, auto-unsubscribed on disconnect, verified across Worker 0 ↔ Worker 1
  in Release + ASan+UBSan+LSan).
- **Opt-in zero-external-lib outbound HTTP/1.1 client (`http/`)**: TCP and
  Unix-socket HTTP/1.1 (`http_get`, `http_post`, `http_post_json`, `http_put`,
  `http_patch`, `http_delete`, `http_head`, `http_request`, `http_unix`) over
  `honk_sock_shim.c` with `Content-Length`, `Transfer-Encoding: chunked`,
  EOF-delimited bodies, redirect following with cross-host `Authorization`/
  `Cookie` stripping, CRLF smuggling checks, and fail-closed `https://` guard
  (`0` bytes unless imported).
- **CLI fixes & repo slimming**:
  - `honk.py` now validates `goose --version` (`goose v... (runtime ...)`) so
    unrelated `goose` binaries on `$PATH` (such as Block's AI CLI or DB
    migrators) are never invoked instead of `./honk setup`.
  - Fixed `./honk dev` hanging on `Ctrl-C`: fails fast if Goose isn't built,
    prunes `.git`/`node_modules`/`dist`/`build`/`goose_repo` in `watch_mtimes`,
    and terminates child process groups cleanly with a short timeout + instant
    second-`Ctrl-C` kill. Covered by new `test/test_cli.py` gate in `./honk test`.
  - Slimmed repository clones by removing 69 non-essential files (`bench/`,
    `src/spike/`, `docs/history/`, legacy manual test scripts; preserved in git
    history at `v1.0.1`).
- **Opt-in zero-external-lib Redis (`redis/`) & PostgreSQL (`postgres/`) clients**:
  backed by a minimal POSIX libc socket shim (`src/shim/honk_sock_shim.c`, `0`
  extra `-l` libs, `0` bytes unless imported). `redis/` implements buffered
  RESP2 over TCP/Unix (`GET`/`SET`/`EX`/`NX`, `AUTH`/ACL, `INCR`, hashes, lists,
  `PUBLISH`/`SUBSCRIBE`/`next_message`, `raw_cmd`). `postgres/` implements
  PostgreSQL Wire v3.0 over TCP/Unix with RFC 7677 `SCRAM-SHA-256` auth,
  parameterized Extended Query Protocol (`$1..$32`), and OID-aware JSON
  streaming (`app.pg_json`, `pg_json_params`, `pg_json_one`).
- **Opt-in pure-Goose password hashing (`src/honk_pw/honk_pw.goose`)**:
  selectable KDF via `PwOpts` / `pw_hash_alg` — **Argon2id v1.3** (RFC 9106,
  default OWASP `m=19456` KiB, `t=2`, `p=1`), **scrypt** (RFC 7914,
  `ln=15, r=8, p=1`), and **PBKDF2-HMAC-SHA256** (RFC 8018, `i=600000`) — with
  OS CSPRNG salts, standard PHC strings, DoS-capped auto-detecting constant-time
  `pw_verify`, and `pw_needs_rehash` migration support (`0` C deps, `0` bytes
  unless imported).
- **Opt-in XSS-safe streaming HTML builder (`src/honk_html/honk_html.goose`)**:
  pure-Goose `Html` writer (`app.html() { h => … }`, `app.html(status) { … }`
  emitting `text/html; charset=utf-8`, `honk::render_html(out) { … }`),
  auto-closing open-tag state (`h.tag`, `h.void`, `h.attr`, `h.flag`, `h.text`,
  `h.raw`, `h.doctype`, HTML5-safe `h.comment`), chunked `escape_html()`, and
  allowlist `h.attr_url()` / `is_safe_url()` blocking `javascript:`/`data:` and
  control-char scheme bypasses (`0` bytes unless imported).
- **Opt-in dynamic gzip (`gzip/`)**: `app.json_gz`, `app.text_gz`, `app.html_gz`
  and `wants_gzip(app)` backed by system zlib (`-lz` linked only when imported),
  honoring `threshold`, `Accept-Encoding` token match, `q=0` refusal, and `Vary`.
- **SQLite**: `like_escape(s, out)` (safe `LIKE ... ESCAPE '\'` wildcard
  escaping) and `app.sql_json_text(db, sql, val)` (bound list query).
- **Build**: `./honk` automatically routes C compiles through `ccache` when
  available.

## v1.0.1 — WS Memory Fix, Unix Bind Order, Fresh Benchmarks

- Fixed `+10 MB` RSS regression from v1.0.0's 2 KiB-per-slot WS pool
  (thread-spawn copies): slots are back to ~48B with frame tails stashed in
  the existing `partial_rx` — idle RSS `2.1 MB` again, verified flat.
- Fixed Unix-socket `EADDRINUSE` race when `workers(n)` forked before the
  bind spec was set: new `honk::listen_at_workers()` orders bind-then-fork,
  wrong order aborts loudly, and the suite proves both workers share accept.
- Refreshed 10-framework shootout on current `master`: `95%` of bare C on
  plaintext, `1.8–3.0×` the nearest rival on dynamic workloads (see README).
- New `examples/chat/` dogfood app (rooms + JWT + SQLite + rate limits).

## v1.0.0 — First Stable (Non-Blocking WebSockets)

**Breaking (pre-1.0 API):** `app.ws(route)` is now a per-message callback
(`{ msg, ws => … }`); blocking `ws.each_msg` / `ws.recv_into` / `ws.set_timeout`
and C `honk_ws_{recv_exact,send_all,unmask}` are removed. Read `app.param()`
INSIDE the callback (values captured outside dangle across turns).

- Non-blocking WS turns: upgraded conns multiplex on the worker epoll loop
  (core frame pump + Goose-global slots + C lazy message/aux buffers, 1024
  upgrades/worker with 503 past it, fd-reuse revalidation); HTTP flows while
  sockets idle; 1 MiB messages, masking/`Ping`/`Pong`/fragment/`1002`/`1007`/
  `1009` semantics preserved; handshake replays pipelined tail (no more drop).
- `stream()`/`sse()` stay blocking by design (server-push has no event source;
  size `HONK_WORKERS`, see GUIDE).
- SQLite: `order_dir()` allowlist helper + documented no-injection rule.
- Toolchain: pin enforcement + `.build-info` fingerprints + green from-scratch
  CI (incl. GCC 14+ forward-declaration fix).
- Scope: Linux x86_64 + WSL2, Goose pinned `2239b92eb`, HTTP/1.1, semver API.

## v0.10.0 — Dual-Stack IPv6, Bind Control & Unix Domain Sockets

### Networking
- Dual-stack listener: `AF_INET6 ::` with `IPV6_V6ONLY=0` by default
  (graceful `AF_INET` fallback on kernels without v6); v4-mapped peers
  report plain dotted-quad `client_ip` (backward compatible, never
  `::ffff:a.b.c.d`); native v6 via `inet_ntop`.
- Unified 128-bit CIDR matcher (pure Goose, `hi`/`lo` u64): v4 maps to
  `::ffff:0:0/96`, `::` compression + embedded-v4 + `[…]` brackets +
  `/0`..`/128` (shift-safe, no `>> 64` UB); same
  `parse_cidrs("127.0.0.1,10.0.0.0/8,::1,fc00::/7")` signature, now 16 entries.
- Bind control: `honk::listen_at("127.0.0.1" | "::1" | "v6only:::" | …, port)`
  and `$HONK_BIND` env (all runners, default `"::"`).
- Unix sockets: `honk::listen_at("unix:/path.sock", 0)` — pre-fork single
  bind shared by all `HONK_WORKERS` (no `EADDRINUSE`), stale `S_ISSOCK`
  cleanup only (regular files never unlinked), `0660` perms, `client_ip`
  `"unix"`, owner-only `unlink` on shutdown.
- Audit: nothing parses `Host` for ports (path-based routing); XFF walks
  accept bracketed (`[::1]`, `[::1]:8080`) and unbracketed v6 hops.

### CLI
- `./honk dev` watches `.c`/`.h`/`.sql`/`.build` alongside `.goose`
  (rebuild on code, restart-only on data) plus repeatable `--watch <dir>`.

## v0.9.0 — Static & Media Delivery Complete

### Byte ranges & conditional static
- `Range` single-range `206 Partial Content` (`<start>-<end>`, `<start>-`,
  `-<suffix>`) on `GET`/`HEAD` for files (offset `sendfile`) and `embed`;
  `Accept-Ranges: bytes` on `200`/`206`; multi-range/garbage falls back to
  `200`; unsatisfiable (`start >= size`, `start > end`, `-0`, empty file)
  answers `416` with `Content-Range: bytes */<size>`.
- `If-Range`: exact `Last-Modified` match keeps the range, anything else
  (stale date, any `ETag` — file tags are weak) serves full `200`.
- `If-Modified-Since` → `304` via a pure-Goose IMF-fixdate parser (inverse
  of `http_date`, `0` C externs); RFC 9110 §13.2.2 precedence — any present
  `If-None-Match` disables IMS evaluation; malformed dates serve `200`.
- New `app.static_file(route, root, rel, cache_ctl = "")` single-file helper
  (non-breaking companion to `static_dir` / `static_dir_cached`).

### Precompressed sidecars (zero C libraries)
- `Accept-Encoding` negotiation (`br` preferred over `gzip`, `;q=0` honored):
  serves `<path>.br` / `<path>.gz` sidecars with original MIME,
  `Content-Encoding`, always-on `Vary: Accept-Encoding`, and `-br`/`-gz`
  `ETag` suffixes. Only probed for compressible types (text/JSON/XML/SVG/
  WASM — never media/fonts) and never combined with `Range`.

## v0.8.0 — Hardening (trusted proxies, no silent truncation, production basics)

**Breaking:** `app.rate_limit()` now keys by the socket peer IP (unspoofable).
Behind a reverse proxy, key explicitly instead:
`app.rate_limit_key(app.real_ip_trusted(nets), max, win)` with
`honk::parse_cidrs("127.0.0.1,10.0.0.0/8")` parsed once in `main`.

### Security & correctness
- Trusted proxies: `parse_cidrs` / `parse_ipv4` / `real_ip_trusted` with a
  right-to-left `X-Forwarded-For` walk (leftmost spoof ignored), fail-closed
  to the socket peer on malformed hops.
- C-side `honk_file_open` re-rejects `..` segments, backslashes, and NULs
  across FFI (defense in depth behind the Goose-side validator).
- WebSockets: strict UTF-8 validation on text messages (RFC 6455 §8.1),
  protocol error closes with `1007`.
- `app.cors_cfg()`: origin allowlist with exact-match echo, `Vary: Origin`
  always in allowlist mode, `credentials` refused with `"*"`, `Max-Age`.
- `app.request_id()` (validated echo or `w<worker>-<ns>`) + `app.access_log()`
  (single-write NDJSON, JSON-escaped, fork-safe).

### Raised ceilings (no more silent truncation where it hurts)
- Response headers `8 → 16`, route `:params` `4 → 8` (~400 B request stack).
- `status_text()`: added `206/408/409/412/413/414/415/416/431/500–504`.
- Static: `Last-Modified` (pure-Goose IMF-fixdate) + media MIME rows
  (`mp4/webm/mp3/wav/ogg/avif/gif/pdf/xml/woff`).
- Validators: `body_f64` / `require_float` / `require_float_range`.
- OpenAPI: `spec.op_raw()` (raw fragment before `responses`) + self-hostable
  `app.docs(..., cdn_url)`; in-memory `Tester` captures static `resp_hdrs`.

## v0.1.0 — First public release

Honk is a zero-copy HTTP/1.1 backend framework in Goose (AOT-compiled to C):
`89%` of hand-written C speed, `~2 MB` flat RSS, `~150 KiB` zero-dependency
binaries, and zero per-request heap allocations — with an API as small as
Hono or Flask.

### Transport & stack discipline (`src/shim/`, `src/honk_net/`)
- Linux `epoll` + `SO_REUSEPORT` multi-worker server with CPU pinning.
- `recv()` straight into the Goose data-stack top (`gs_rref`); only split
  tails spill to lazy per-connection C buffers; `EAGAIN` send tails queue
  with `EPOLLOUT` resume. Caps: 4096 conns/worker, 8 KiB headers (`431`),
  1 MiB bodies (`413`), 1 MiB pending-tx, idle + slowloris timeouts.
- All `gs_rref` access isolated in `honk_rref.h` with compile-time layout
  asserts; 900,000-turn stack-discipline test; ASan+UBSan+LSan clean.

### Router, middleware & JSON (`src/honk_ctx/`, `src/honk_json/`, `src/honk_router/`)
- Zero-copy `Ctx`: method/path/query/headers/params/body views, case-insensitive
  header lookup, typed `param_int`/`query_int_or`, percent-decoding, bearer
  tokens, cookies, redirects, CORS, wildcard routes with `..` rejection.
- Dispatch-as-code router (static, `:param`, multi-param, `404`/`405`) and
  composable middleware (before/after/auth-guard) — all inlined, zero-cost.
- Stdlib JSON only: zero-DOM `Reader` typed binding, DOM `parse`, in-place
  `format_*` emit, strict `400`s. `HEAD` + HTTP pipelining throughout.

### One-call API (`src/honk_serve/`) & `./honk` CLI
- `honk::listen/serve/request` blocks: a complete app in ~15 lines; framework
  owns the epoll loop, per-request scopes, default `404`, emit, and shutdown.
- `./honk setup|doctor|new|dev|build|test`: pinned-toolchain bootstrap,
  scaffolding, auto-reload dev, release/ASan builds, full test runner.

### Static files & SQLite (`src/honk_static/`, `src/honk_sqlite/`)
- Kernel-`sendfile()` static serving: MIME table, `HEAD`, `index.html`
  fallback, SPA mode, traversal/symlink/FIFO hardening, non-blocking
  `EAGAIN`+`EPOLLOUT` resume with zero fd leaks.
- Opt-in SQLite: per-worker WAL connections, prepared statements (injection-
  proof by construction), single-copy column readers into request scope.
  Non-SQLite binaries link no `libsqlite3` and keep their footprint.

### Benchmarks, examples & docs
- 10-framework shootout (`bench/run_bench_compete.py`): Honk wins every
  dynamic workload at 2.1–3.4× the nearest rival (single-core, WSL2
  indicative) — see `docs/history/phase3-report.md`.
- `examples/quickstart/` and `examples/fullstack_todo/` (single-binary Todo
  app: sendfile frontend + SQLite API); `Dockerfile`, GitHub Actions CI,
  `MIT` license; `QUICKSTART`/`GUIDE`/`API` docs + `CONTRIBUTING` invariants.
