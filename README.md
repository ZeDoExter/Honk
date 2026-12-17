# Honk — a zero-copy HTTP framework in Goose

Honk is an HTTP/1.1 + opt-in HTTP/2 (`tls/`) backend framework written in [Goose](https://github.com/aardappel/goose)
(ahead-of-time compiled to C) for Linux `epoll` servers: a **4-line single-file Hello World**,
**~2 MB flat RSS**, a **~184 KiB zero-dependency binary** (`167 KB` `FROM scratch` container),
and zero per-request heap allocations — at `95%` of hand-written C speed.

```sh
git clone https://github.com/ZeDoExter/Honk.git && cd Honk
./honk setup                               # prebuilt Goose when published (SHA-256 verified), else source build
./honk new my-api && ./honk dev my-api     # scaffold single main.goose + auto-reload
curl http://127.0.0.1:18080/               # Hello from my-api!
```

A complete Hello World is **4 lines of Goose** (no `.build` file needed):

```goose
import honk from "ZeDoExter/Honk@v1.5.0";
fn main() {
    honk::listen(18080) { app => app.get("/", "Hello, World!"); };
}
```

Static routes, `:params`, `*` wildcards, and streaming JSON in **9 lines** —
with automatic `404` / `405` handling and zero closure allocations:

```goose
import honk from "ZeDoExter/Honk@v1.5.0";
fn main() {
    honk::listen(18080) { app =>
        app.get("/health", "ok");
        app.get("/users/:name") { app.ok(app.param("name")); };
        app.get("/files/*") { app.ok(app.tail); };
        app.get("/json") { app.json() { j => j.set("message", "Hello, World!"); }; };
    };
}
```

New to Goose? [`docs/QUICKSTART.md`](docs/QUICKSTART.md) gets you productive in
5 minutes with a JS/Go/Python cheat sheet. Never heard of `epoll`? Good — you
will never touch it: routing, JSON, static `sendfile`, SQLite, and buffers are
zero-copy machinery under a short, readable API.

How it gets there:

- **Zero-copy I/O**: the kernel `recv()`s straight into the top of Goose's per-request
  data-stack buffer (`gs_rref`); only genuinely split request tails spill to lazily
  allocated C side buffers (`partial_rx` / `pending_tx`, freed on drain/close).
- **Zero-copy views**: method, path, query, headers, params, and body are slices into
  the request buffer — parsed in place with `picohttpparser`, never copied.
- **Scoped builders**: per-request builders live in an explicit inner scope and reset
  on every pipelined request (verified in generated C).
- **Dispatch-as-code**: `honk::listen`, `app.get/post/...`, and `app.json` are `inline fn`s
  that monomorphize straight into the worker loop — static route patterns fold at
  compile time, with no function-pointer tables and no per-request closures.

## Documentation index

| Doc | For |
|---|---|
| [`docs/QUICKSTART.md`](docs/QUICKSTART.md) | 5-minute tutorial + Goose cheat sheet |
| [`docs/GUIDE.md`](docs/GUIDE.md) | Recipes: routing, JSON, HTML, auth, CORS, static, gzip, WS, SQLite, deploy |
| [`docs/API.md`](docs/API.md) | Every public function, one table per module |
| [`examples/quickstart/`](examples/quickstart/) | Commented single-file API (`:params`, bearer auth, validated JSON POST) |
| [`examples/fullstack_todo/`](examples/fullstack_todo/) | ~45-line single-file Todo app (`sendfile` UI + SQLite API) |
| [`examples/auth_ssr/`](examples/auth_ssr/) | Production SSR + Auth starter (`honk_html` + Argon2id + signed cookies + CSRF + SQLite + `/metrics` + `Dockerfile`) |
| [`examples/microservices/`](examples/microservices/) | Gateway + users service reference stack (JWKS, pool, fan-out, circuit breaker, mTLS/h2c/gRPC, probes, metrics, Dockerfile, K8s manifest) |
| [`examples/chat/`](examples/chat/) | Multi-room WebSocket chat dogfood app (rooms + JWT + SQLite + rate limits) |
| [`docs/DECISIONS.md`](docs/DECISIONS.md) | Architecture decision record (D-001–D-042) |

## Build, test, deploy

```sh
./honk test                                # everything: 900k turns + suites + ASan
./honk new my-api --git                    # standalone repo pinned to ZeDoExter/Honk@v1.5.0
./honk build my-api --release              # -> my-api/dist/main, zero dependencies
./my-api/dist/main 8080                    # single worker (SIGINT/SIGTERM drains cleanly)
HONK_WORKERS=auto ./my-api/dist/main 8080  # scale across all available CPU cores
```

```sh
# Static musl FROM scratch Docker image (167 KB quickstart, 1.82 MB auth_ssr):
docker build -t honk:quickstart . && docker run --rm -p 18080:18080 honk:quickstart
```

### Manual commands (what `./honk` wraps)

```sh
# Any app imports honk.goose + honk.build directly — no per-app .build file needed:
./goose_repo/build-linux/goose build examples/quickstart/app.goose -o /tmp/app
/tmp/app 18080

# Regression (WSL2/Linux): 900k stack-discipline turns + correctness suites
./test/test_stack_discipline
python3 test/test_transport.py ./src/server_minimal
python3 test/test_framework.py ./src/server 18210 Release

# Hardened build (ASan + UBSan + LSan; must exit 0 with zero findings):
./honk build examples/quickstart --asan
```

**Deploy**: ship the Release binary as-is (`~184 KiB`, no runtime, no `node_modules`,
no venv) or build the static musl `FROM scratch` Docker image (`167 KB` quickstart,
`1.82 MB` fullstack SSR+SQLite). Serve TLS 1.2/1.3 + HTTP/2 (`h2` ALPN) directly via
opt-in `tls/`, or terminate TLS/ACME/HTTP/3 in Caddy/nginx in front of plain HTTP/1.1.

## How fast is it?

10-framework shootout, single core pinned (`taskset -c 0`, 1 worker each),
`wrk -t2 -c64 -d5s` on sibling cores, 5 interleaved rounds, medians.
**WSL2 indicative** — ratios are the robust readout (the full `bench/` harness
is preserved in git history at tag `v1.0.1`).

**Throughput, `req/s` (median of 5)**

| Framework | W1 Plaintext | W2 JSON | W3 Route+MW | W4 Validate |
|---|---:|---:|---:|---:|
| Bare C (epoll) | `124,004` | — | — | — |
| **Honk** | **`117,950`** | **`120,951`** | **`108,357`** | **`109,596`** |
| Rust Axum | `54,253` | `49,249` | `35,885` | `36,179` |
| Go net/http | `27,044` | `24,150` | `22,514` | `19,664` |
| Bun.serve | `63,682` | `63,059` | `35,086` | `30,240` |
| Elysia (Bun) | `74,667` | `66,435` | `32,895` | `17,303` |
| Hono (Bun) | `63,583` | `49,275` | `23,801` | `24,659` |
| Fastify (Node) | `15,299` | `14,285` | `14,092` | `12,414` |
| Express (Node) | `5,407` | `5,679` | `5,056` | `3,967` |
| FastAPI (uvicorn) | `6,932` | `6,329` | `3,146` | `4,555` |

Honk is `95%` of hand-written C on plaintext and **1.8–3.0× the nearest rival**
on every dynamic workload (`3.0×` on route+middleware and validation).
User-space cost stays at `0.67–0.98 µs/req` (rivals: `4.1–248 µs/req`).

**Memory (`VmRSS`, idle → 512 conns + load) · Cold start · Artifact**

| Framework | Idle | 512 conns | Cold start | Artifact |
|---|---:|---:|---:|---:|
| Bare C | `1,408 kB` | `1,536 kB` | `103 ms` | `0.03 MiB` |
| **Honk** | **`2,176 kB`** | **`2,304 kB`** | **`101 ms`** | **`0.20 MiB`** |
| Axum | `2,688 kB` | `13,824 kB` | `103 ms` | `1.88 MiB` |
| Go | `6,016 kB` | `22,496 kB` | `112 ms` | `7.06 MiB` |
| Bun / Elysia / Hono | `26–44 MB` | `36–51 MB` | `213 ms–1.9 s` | `102 MB` runtime + `1–4 MB` modules |
| Fastify / Express | `56–65 MB` | `78–102 MB` | `4.6–7.5 s`* | `2–8 MB` modules |
| FastAPI | `48 MB` | `54 MB` | `4.6 s`* | `52 MB` venv |

\* Node/Python cold starts pay WSL2 9P filesystem import cost on this box (disclosed,
not normalized); steady-state numbers are unaffected.

Every contender implements identical behavior — verified by preflight (status codes,
bodies, `X-Frame-Bench` hook header, six `400` classes) before timing. No access logs,
no pre-serialized literals, no strawman configs.

## Capabilities & roadmap

**Today**:

- **CLI & packaging**: `./honk` CLI (`setup` (prebuilt Goose + SHA-256 verify when published, else source build) / `doctor` / `new [--git]` / `dev` / `build` / `test`, `ccache`-accelerated C compiles), zero-sidecar root package (`import honk from "ZeDoExter/Honk@v1.5.0";`), static musl `FROM scratch` Dockerfiles (`167 KB` quickstart, `1.82 MB` auth_ssr), GitHub Actions CI.
- **Routing, config, & lifecycle**: `honk::listen`, unified zero-copy pattern routing (`get`/`post`/`put`/`patch`/`delete`/`options`/`all`, nestable `app.group("/api")`, up to 8 named `:params` + `param_dec` + suffixes like `/todos/:id/toggle`, `/*` `app.tail`, typed `*_int` routes, automatic `404`/`405`), `honk::env` / `env_or` / `env_int_or` / `load_dotenv`, `app.cors()` / `app.cors_cfg()` (origin allowlist + `Vary: Origin`), `app.bearer()`, `app.rate_limit()` / `rate_limit_key()`, `app.json_errors()`, `app.server_timing()`, `app.request_id()`, single-write NDJSON `app.access_log()`, `app.after()`, **periodic event-loop ticker** (`$HONK_TICK_MS`, `honk::set_tick_ms`, `app.on_tick { ... }` without socket/metrics overhead), **kernel-interruptible per-request deadlines & client-disconnect cancellation** (`$HONK_REQUEST_TIMEOUT_MS`, `app.deadline(ms)`, `app.cancelled()`, automatic `504`).
- **JSON, forms, & streaming**: nested `app.json` / `app.json_list` streaming (`j.set`, `j.obj`, `j.arr`) + field-named `require_*` validators (string, int, float, bool), URL-encoded forms (`app.form`, `require_form`) + zero-copy RFC 7578 `multipart/form-data` uploads (`app.multipart_file`, `each_part`), inbound `Transfer-Encoding: chunked` decoding (`CL+TE` smuggling defense), outbound chunked streaming (`app.stream`) + Server-Sent Events (`app.sse`), plus **non-blocking event-driven SSE & chunked streaming with cross-worker pub/sub** (`app.sse_subscribe`, `app.stream_open`, `sse_publish`, `stream_publish`, auto-keepalive, backpressure drop).
- **Static & media delivery**: kernel-`sendfile` `static_dir` / `static_dir_cached` / `static_file` + single-binary compile-time `app.embed` (`embed_file`), `ETag`/`304`, `Last-Modified`/`If-Modified-Since`, single-range `Range` (`206`/`416`) + `If-Range`, and zero-CPU precompressed `.br`/`.gz` sidecars.
- **Opt-in pure-Goose modules (0 bytes unless imported)**:
  - `honk_auth`: `HS256` JWT issue/verify/guard + HMAC-signed cookies + `delete_cookie`
  - `honk_pw`: password hashing with selectable KDF (`Argon2id` default, `scrypt`, `PBKDF2-SHA256`), OS CSPRNG salt, PHC format, constant-time `pw_verify` + `pw_needs_rehash`
  - `honk_ws`: non-blocking RFC 6455 WebSockets (`app.ws` per-message callback, `send_json`, auto `Ping`/`Pong`, UTF-8 checks) + zero-dep cross-worker room pub/sub (`ws.join`/`leave`/`broadcast`/`broadcast_others`, `honk::ws_broadcast`)
  - `honk_openapi`: OpenAPI `3.1.0` generator + self-hostable Scalar Docs UI (`app.openapi`, `app.docs`)
  - `honk_html`: XSS-safe streaming HTML builder (`app.html() { h => … }`, `h.tag`/`void`/`attr_url`/`flag`/`text`/`comment`, `honk::render_html`)
  - `honk_metrics`: Prometheus text `0.0.4` (`/metrics` status counters + 13-bucket latency histogram + active connections, **aggregated across workers via shared memory** with a `honk_workers` gauge), `app.healthz()` / `app.readyz()` K8s probes (503 while draining or on a failed dependency), OTLP span JSON (`otel_otlp_span_json`, `app.span_log`), and strict W3C `traceparent` propagation (`app.trace_id`, `app.propagate_trace`)
  - `honk_util`: `uuid_v4`, monotonic `uuid_v7`, `is_uuid`, `hex_encode` / `hex_decode`, leap-year-correct `format_rfc3339` / `format_rfc3339_ms` / `parse_rfc3339`, constant-time `verify_webhook_sha256` & `verify_stripe_sig`, magic-byte `detect_mime` (WebP/PNG/JPEG/GIF/AVIF/PDF/ZIP/GZIP/MP4/MP3/WAV/OGG/WASM/UTF-8 text), `url_encode` / `url_decode_pct`, and `QueryBuilder` (`query_begin` / `add` / `add_int` / `finish`)
  - `honk_test`: zero-socket in-memory unit test harness (`honk::tester()`)
- **Opt-in sibling packages (0 bytes / 0 extra links unless imported)**:
  - `sqlite/` (`-lsqlite3`): per-worker WAL `db_connect`, `BOOLEAN`-aware `sql_json` / `sql_json_one` / `sql_json_text`, `order_dir`, `like_escape`, `insert_text`/`run_int` + low-level `Stmt`
  - `gzip/` (`-lz`): explicit per-route dynamic gzip (`app.json_gz`, `text_gz`, `html_gz`, `Accept-Encoding` + `q=0` + `Vary`)
  - `redis/` (0 compile-time libs): RESP2 client over TCP, `rediss://` TLS 1.2/1.3, or Unix (`redis_connect_url`, `redis_ensure_connected`, `GET`/`SET`/`EX`/`NX`, `INCR`, hashes, lists, `PUBLISH`/`SUBSCRIBE`/`next_message`, `raw_cmd`)
  - `postgres/` (0 compile-time libs): PostgreSQL Wire v3.0 over TCP, `SSLRequest` TLS 1.2/1.3 (Neon / Supabase / RDS), or Unix with `SCRAM-SHA-256` auth, `pg_connect_url`, scoped `pg_tx`, `pg_ping` / `pg_ensure_connected`, parameterized `$1..$32` queries, and OID-aware `app.pg_json` streaming
  - `http/` (0 compile-time libs): outbound HTTP/1.1 & HTTPS (TLS 1.2/1.3 via runtime `libssl.so.3`, strict CA + hostname/IP SAN) client over TCP & Unix sockets (`http_get`/`post_json`/`put`/`patch`/`delete`/`head`/`http_unix`, chunked decoding, cross-origin auth-stripping redirects) + **outbound RFC 7578 `Multipart` builder** (`multipart_new`, `mp_field`, `mp_file`, `mp_finish`, `http_post_multipart`, `pool_post_multipart`) + **keep-alive `HttpPool` (32 slots/worker), `poll()`-multiplexed `HttpBatch` fan-out (16), `RetryCfg` retries with `Retry-After`, `CircuitBreaker`, outbound mTLS (`http_mtls_req`) and `http_trace_hdr`**
  - `s3/` (0 compile-time libs): zero-dep AWS SigV4 (`AWS4-HMAC-SHA256`) object storage client for S3, Cloudflare R2, and MinIO (`s3_cfg`, `s3_cfg_env`, `s3_put`/`s3_put_pool`, `s3_get`/`s3_get_pool`, `s3_head`, `s3_delete`, `s3_presign_get`, `s3_presign_put`)
  - `proc/` (0 external libs): zero-shell `fork`/`execvp` subprocess runner (`proc_pipe` with `stdin`/`stdout`/`stderr`, timeout, `max_out` cap, and instant `SIGKILL` on `app.cancelled()` / HTTP disconnect; `proc_spawn`/`proc_poll`/`proc_kill`/`proc_wait`) + OS filesystem helpers (`temp_file`, `temp_dir`, `mkdir_all`, `remove_all`, `file_stat`, `chmod_file`)
  - `crypto/` (runtime `libcrypto.so.3`, 0 compile-time libs): authenticated **AES-256-GCM** AEAD (`aes256_gcm_seal`, `aes256_gcm_seal_nonce`, `aes256_gcm_open`, `*_b64url` with tag-before-output decryption and memory wiping) + **RFC 5869 `hkdf_sha256`**
  - `tls/` (runtime `libssl.so.3`, zero compile-time `-lssl` / `-lnghttp2`): Native TLS 1.2/1.3 with **RFC 9113 HTTP/2 (`h2` ALPN + HPACK multiplexing + trailing HEADERS)**, **server mTLS (`listen_mtls*`, `peer_verified`/`peer_cn`/`peer_subject`)**, **cleartext `h2c` with HTTP/1.1 fallback (`listen_h2c*`)**, `http/1.1` + WSS fallback (`listen_tls`, `listen_tls_workers`, `listen_tls_at`, `static_dir`, multi-worker fork-safe)
  - `jwks/` (runtime `libcrypto.so.3`, 0 compile-time libs): asymmetric JWT verification (**RS256 / ES256 / EdDSA**) against a cached JWKS (`jwks_load_json`, `jwks_verify`) or a static PEM key, rejecting `alg: none` / `HS256` confusion, with `iss`/`aud`/`exp`/`nbf` checks and scoped `jwt_jwks` / `jwt_pem` guards
  - `grpc/` (0 compile-time libs): unary gRPC over h2/h2c (`grpc`, `grpc_ok`, `grpc_err`, `grpc-status`/`grpc-message` trailers) + protobuf varint/bytes helpers
  - `nats/` (0 compile-time libs): NATS client over TCP/TLS (`PUB`/`HPUB` headers, `SUB` queue groups, `MSG`/`HMSG`, auto `PING`/`PONG`, `nats_request` request-reply, `nats_js_pub` JetStream acks)
- **Networking & operations**: dual-stack IPv6 (`::`) + IPv4 + Unix domain sockets (`honk::listen_at` / `listen_at_workers` / `$HONK_BIND`), trusted-proxy right-to-left XFF walk (`real_ip_trusted` + unified 128-bit IPv4/IPv6 `parse_cidrs`), strict `400`/`404`/`405`/`429`/`413`/`431`/`501`/`504` caps, idle + slowloris timeouts, `SIGINT`/`SIGTERM` graceful outbound drain, zero-code `$HONK_WORKERS` / `honk::listen_workers` `SO_REUSEPORT` multi-core scaling on Linux `epoll`, and **dedicated non-serving worker supervisor** (`$HONK_SUPERVISE=1`, `honk::supervise`, `honk::listen_supervised`: crash respawn with backoff, `SIGHUP` rolling reload, `SIGUSR2` zero-downtime binary upgrade via `SCM_RIGHTS` listener preservation).

**Not yet**: HTTP/3 (terminate at Caddy/nginx when needed). See
[`docs/DECISIONS.md`](docs/DECISIONS.md) for the architecture record.
