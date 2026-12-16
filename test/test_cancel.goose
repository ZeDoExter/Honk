// test/test_cancel.goose -- end-to-end kernel-level deadline & client-disconnect
// cancellation suite across http_get, HttpBatch, RetryCfg, and App DSL.
// Usage: ./test_cancel <port> <upstream_base_url>

import std;
import os;
import honk from "..";
import honk_http from "../http";
import honk.src.honk_net.honk_net;

struct CancelState {
    elapsed_ms: i64,
    cancelled: bool,
    disc: bool,
    ok: bool,
    rem_ok: bool,
}

fn join_url(base: const u8[:], path: const u8[:], out: u8[>..]&) -> const u8[:] {
    let s = out.len;
    out.append(base);
    out.append(path);
    return out[s..];
}

fn main() {
    let a = args();
    assert(a.len >= 3);
    let port_i, okp = parse_int(a[1]);
    assert(okp && port_i >= 1 && port_i <= 65535);
    let port = port_i as! i32;
    let upstream = a[2];

    var st = CancelState {
        elapsed_ms: -1,
        cancelled: false,
        disc: false,
        ok: false,
        rem_ok: false,
    };

    print("test_cancel listening on port ", port);
    flush_stdout();

    honk::listen(port) { app =>
        app.get("/health", "ok");

        app.get("/last_elapsed") {
            app.json() { j =>
                j.set("elapsed_ms", st.elapsed_ms);
                j.set("cancelled", st.cancelled);
                j.set("disc", st.disc);
                j.set("ok", st.ok);
                j.set("rem_ok", st.rem_ok);
            };
        };

        // Test 1: Slow upstream (3s) + app.deadline(150) -> aborts <400ms, returns 504.
        app.get("/slow-deadline") {
            app.deadline(150);
            let rem = app.remaining_ms(5000);
            st.rem_ok = rem > 0 && rem <= 150;
            var ubuf: u8[>..] = [];
            let t0 = honk_http::hsock_now_ms();
            let r, ok = honk_http::http_get(join_url(upstream, "/slow?ms=3000", ubuf), app.tmp, "", 5000);
            st.elapsed_ms = honk_http::hsock_now_ms() - t0;
            st.cancelled = app.cancelled();
            st.disc = honk::client_disconnected();
            st.ok = ok;
            if ok {
                app.ok(r.body(app.tmp[..]));
            }
            // Leave unstaged when cancelled -> resolve_unhandled emits 504 Gateway Timeout.
        };

        // Test 1b: json_errors() mode emits 504 JSON {"error":"gateway timeout"}.
        app.group("/json") {
            app.json_errors();
            app.get("/slow-deadline") {
                app.deadline(150);
                var ubuf: u8[>..] = [];
                let t0 = honk_http::hsock_now_ms();
                let r, ok = honk_http::http_get(join_url(upstream, "/slow?ms=3000", ubuf), app.tmp, "", 5000);
                st.elapsed_ms = honk_http::hsock_now_ms() - t0;
                st.cancelled = app.cancelled();
                st.ok = ok;
                if ok {
                    app.ok(r.body(app.tmp[..]));
                }
            };
        };

        // Test 2: Slow upstream (3s), client disconnects after 120ms -> aborts <350ms.
        app.get("/slow-disconnect") {
            var ubuf: u8[>..] = [];
            let t0 = honk_http::hsock_now_ms();
            let r, ok = honk_http::http_get(join_url(upstream, "/slow?ms=3000", ubuf), app.tmp, "", 5000);
            st.elapsed_ms = honk_http::hsock_now_ms() - t0;
            st.cancelled = app.cancelled();
            st.disc = honk::client_disconnected();
            st.ok = ok;
            if ok {
                app.ok(r.body(app.tmp[..]));
            } else {
                app.text(500, "aborted");
            }
        };

        // Test 3: HttpBatch 3-way slow fan-out (3s each) + app.deadline(180) -> aborts <400ms.
        app.get("/batch-deadline") {
            app.deadline(180);
            var ubuf: u8[>..] = [];
            var out: u8[>..] = [];
            var batch = honk_http::http_batch_new();
            honk_http::add(batch, "GET", join_url(upstream, "/slow?ms=3000&id=1", ubuf), "", "");
            honk_http::add(batch, "GET", join_url(upstream, "/slow?ms=3000&id=2", ubuf), "", "");
            honk_http::add(batch, "GET", join_url(upstream, "/slow?ms=3000&id=3", ubuf), "", "");
            let t0 = honk_http::hsock_now_ms();
            let rok = honk_http::run(batch, out, 5000);
            st.elapsed_ms = honk_http::hsock_now_ms() - t0;
            st.cancelled = app.cancelled();
            st.ok = rok;
            if rok {
                app.ok("unexpected");
            }
        };

        // Test 4a: RetryCfg backoff (5 x 1000ms) interrupted in <300ms on deadline.
        app.get("/retry-deadline") {
            app.deadline(150);
            var ubuf: u8[>..] = [];
            var out: u8[>..] = [];
            var rcfg = honk_http::retry_cfg_default();
            rcfg.max_attempts = 5;
            rcfg.base_backoff_ms = 1000;
            rcfg.max_backoff_ms = 1000;
            let t0 = honk_http::hsock_now_ms();
            let r, ok = honk_http::http_req_retry(
                "GET", join_url(upstream, "/always-503", ubuf), "", "", out, rcfg, "", 10000,
            );
            st.elapsed_ms = honk_http::hsock_now_ms() - t0;
            st.cancelled = app.cancelled();
            st.ok = ok;
            if ok && r.status == 200 {
                app.ok("ok");
            }
        };

        // Test 4b: RetryCfg backoff (5 x 1000ms) interrupted in <300ms on client disconnect.
        app.get("/retry-disconnect") {
            var ubuf: u8[>..] = [];
            var out: u8[>..] = [];
            var rcfg = honk_http::retry_cfg_default();
            rcfg.max_attempts = 5;
            rcfg.base_backoff_ms = 1000;
            rcfg.max_backoff_ms = 1000;
            let t0 = honk_http::hsock_now_ms();
            let r, ok = honk_http::http_req_retry(
                "GET", join_url(upstream, "/always-503", ubuf), "", "", out, rcfg, "", 10000,
            );
            st.elapsed_ms = honk_http::hsock_now_ms() - t0;
            st.cancelled = app.cancelled();
            st.disc = honk::client_disconnected();
            st.ok = ok;
            if ok && r.status == 200 {
                app.ok("ok");
            } else {
                app.text(500, "aborted");
            }
        };

        app.post("/__shutdown") {
            honk_request_stop();
            app.ok("shutting down");
        };
    };
}
