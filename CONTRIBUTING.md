# Contributing to Honk

This page is for **framework contributors** (the `src/honk_*` packages, the C
shim, and the test/bench harness). Application developers: you will never need
any of this — see [`docs/QUICKSTART.md`](docs/QUICKSTART.md) instead.

## Architecture invariants (do not break)

1. **Stack discipline is the memory model.** Each live `u8[>..]`/`Node[>..]`
   builder owns one data stack; `stk->top` must equal `hdr->base + hdr->len`
   whenever a builder crosses into C, and every scope exit resets tops. All
   `gs_rref`/`gs_rhdr`/`gs_stack` touchpoints live in **one file only**:
   `src/shim/honk_rref.h` (with `_Static_assert` layout checks against the
   pinned Goose commit). No other C file may touch `hdr`/`stk`/`top`.
2. **Thread-local everything.** Workers share nothing: all shim state is
   `static __thread`, all Goose worker state is per-`thread_fn`. No locks, no
   globals-with-writers. `thread_fn` workers must always be built with
   `goose build` (never JIT).
3. **Candidate (iii) buffers.** Fast path = `recv()` straight into the turn's
   `rx_buf` top; only unparsed tails spill to lazy per-connection C buffers;
   only unsent bytes queue in `pending_tx`. Caps: 4096 conns/worker, 8 KiB
   headers (431), 1 MiB bodies (413), 1 MiB pending-tx, inbound `chunked`
   decoded in-place (non-chunked `Transfer-Encoding` returns 501, `CL+TE`
   returns 400). Any proposal needing a shim/buffer change must present options
   **before** touching `src/shim/`.
4. **Borrow §9.2 shapes the JSON API.** `read_string` views root at the
   caller's `r.text`: readers stay caller-owned, results accumulate in struct
   fields (never `var` re-binding across roots). See `D-006.5`.
5. **Blocks are inlined — value semantics.** A block parameter bound from a
   struct *value* is a copy; staging/mutations need a `&` crossing (the
   `request_run` forward in `honk_serve`). Never `return`/`break` inside a
   block (it exits the enclosing function/loop); use `if`/`else`. `thread_fn`
   must be top-level and cannot be generic or passed as a value.
6. **Pinned toolchain.** Goose `2239b92e` (`v2026.4-78-g2239b92e`, runtime
   `68cc5acec0ef`), GCC 13.3, WSL2 Ubuntu 24.04. Don't upgrade casually:
   `honk_rref.h` asserts will fail the build if layouts drift.

## Package layout

- `honk.goose` + `honk.build` — root package barrel & C shim sidecar.
- `src/honk_net/` — transport externs + `RawReq` (Goose side of the shim).
- `src/honk_ctx/` — `Ctx`, request views, forms/multipart, staging helpers, `emit`.
- `src/honk_serve/` — `honk::` runner (`listen`, `serve`, `request` blocks, non-blocking WS pump).
- `src/honk_app/` — concise App DSL (pattern routing, `group`, lifecycle guards, `JWriter`/`JArray`, validators, `stream`/`sse`).
- `src/honk_static/` — kernel `sendfile`, `ETag`/`304`, `Range`/`206`/`416`, `If-Modified-Since`, precompressed `.br`/`.gz`, `embed`.
- `src/honk_auth/` — opt-in pure-Goose SHA-256, HMAC-SHA256, `HS256` JWT, signed cookies.
- `src/honk_pw/` — opt-in pure-Goose password hashing (Argon2id v1.3 default, scrypt, PBKDF2-SHA256, PHC format).
- `src/honk_ws/` — opt-in RFC 6455 non-blocking WebSocket dispatch.
- `src/honk_openapi/` — opt-in OpenAPI `3.1.0` generator + Scalar Docs UI.
- `src/honk_html/` — opt-in XSS-safe streaming HTML builder (`Html`, `escape_html`, `is_safe_url`).
- `src/honk_test/` — opt-in zero-socket in-memory unit test harness (`honk::tester()`).
- `src/honk_json/` & `src/honk_router/` — benchmark/demo typed bindings & dispatch (`src/server.goose`).
- `src/shim/` — `honk_shim.c`, `honk_rref.h`, `honk_sqlite_shim.c`, `honk_gzip_shim.c`, `honk_sock_shim.c`, `honk_tls_shim.c`, vendored `picohttpparser.*`.
- `sqlite/`, `gzip/`, `redis/`, `postgres/`, `http/`, `tls/` — opt-in sibling packages (zero bytes unless imported).
- `src/server_minimal.goose` — transport-only demo (transport suite target).
- `src/server.goose` — full demo + bench mode (`argv[5]=1`) for shootouts.

Goose rule that shapes this: a root file cannot import two modules from one
directory, and there is no re-export — hence one directory per package, roots
declare packages (`import honk_net from "./honk_net";`), libraries reference
them bare (`import honk_net;`).

## Verification (run all of it)

```sh
./honk test     # builds everything; 900k turns; unit + transport + framework + web
                # + app-dsl + net + fullstack suites on Release AND ASan+UBSan+LSan
```

Manual equivalents (what CI runs):

```sh
./goose_repo/build-linux/goose build src/server.goose -o src/server
./goose_repo/build-linux/goose -o /tmp/s.c --standalone src/server.goose
gcc -O2 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
  -Isrc/shim -Igoose_repo/src/runtime /tmp/s.c src/shim/honk_shim.c \
  src/shim/picohttpparser.c -o src/server_asan -lm -pthread -ldl
./test/test_stack_discipline                                  # 900,000 turns
python3 test/test_transport.py ./src/server_minimal
python3 test/test_framework.py ./src/server 18210 Release
python3 test/test_framework.py ./src/server_asan 18310 ASan
python3 test/test_web.py ./test/helpers_app 18420 Release
python3 test/test_web.py ./test/helpers_app_asan 18421 ASan
python3 test/test_cli.py
```

ASan binaries must exit `0` via `honk_worker_shutdown()` (route-triggered
`honk_request_stop()`) so LSan runs; suites fail on any sanitizer token in
stderr. Never commit `/tmp` artifacts; `build/` is gitignored scratch.

## PR checklist

- [ ] `goose check` clean (zero warnings) on every touched root.
- [ ] `./honk test` green (Release + ASan, all suites, `0` findings).
- [ ] New hot-path code: `goose check --bce-lines` reviewed (untrusted-span
      checks stay; no new kept checks on `/plaintext`-shaped routes) and
      generated C spot-checked (dispatch still inlined, per-request tops reset).
- [ ] No `honk_rref.h` / buffer-design change without a written options review.
- [ ] User-facing change? Update `README.md` + `docs/API.md` (+ `GUIDE.md` recipe).
- [ ] Bench-affecting change? Note WSL2-indicative numbers + rerun command.

## Decisions (keep navigable)

`docs/DECISIONS.md` (D-001…), `docs/goose-issues.md`.
When renaming files, sweep every reference (docs + code + `.build` + CI).
