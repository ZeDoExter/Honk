// test/bench_micro.goose -- microservice client benchmark:
//   cold connection-per-request  vs  keep-alive HttpPool
//   sequential 4-way fan-out    vs  concurrent HttpBatch fan-out
//
// Usage: ./bench_micro <upstream_port>
// Prints machine-readable `RESULT <name> <n> <elapsed_ms>` lines for
// test/bench_micro.py, which renders the comparison table.

import std;
import os;
import honk_http from "../http";

const COLD_N: i64 = 100;
const POOL_N: i64 = 1000;
const FAN_ITERS: i64 = 30;
const FAN_WIDTH: i64 = 4;
const FAN_SLOW_MS: i32 = 20;

fn build_url(port: const u8[:], path: const u8[:], out: u8[>..]&) -> const u8[:] {
    let s = out.len;
    out.append("http://127.0.0.1:");
    out.append(port);
    out.append(path);
    return out[s..];
}

fn result(name: const u8[:], n: i64, ms: i64) {
    print("RESULT ", name, " ", n, " ", ms);
}

fn main() {
    let a = args();
    assert(a.len >= 2);
    let port = a[1];
    var ubuf: u8[>..] = [];
    var out: u8[>..] = [];

    // 1. Cold: fresh TCP connection per request (http_get).
    var t = honk_http::hsock_now_ms();
    for i in COLD_N {
        let r, ok = honk_http::http_get(build_url(port, "/fast", ubuf), out);
        assert(ok && r.status == 200);
    }
    result("cold", COLD_N, honk_http::hsock_now_ms() - t);

    // 2. Keep-alive: one pooled connection reused across requests.
    var pool = honk_http::http_pool_new();
    t = honk_http::hsock_now_ms();
    for i in POOL_N {
        let r, ok = honk_http::pool_get(pool, build_url(port, "/fast", ubuf), out);
        assert(ok && r.status == 200);
    }
    result("pool", POOL_N, honk_http::hsock_now_ms() - t);
    honk_http::http_pool_close(pool);

    // 3. Sequential fan-out: 4 downstream calls per iteration, one after another.
    var pool2 = honk_http::http_pool_new();
    t = honk_http::hsock_now_ms();
    for it in FAN_ITERS {
        for k in FAN_WIDTH {
            let r, ok = honk_http::pool_get(pool2, build_url(port, "/slow?ms=20", ubuf), out);
            assert(ok && r.status == 200);
        }
    }
    result("fanout_seq", FAN_ITERS, honk_http::hsock_now_ms() - t);
    honk_http::http_pool_close(pool2);

    // 4. Concurrent fan-out: the same 4 calls multiplexed in one HttpBatch.
    t = honk_http::hsock_now_ms();
    for it in FAN_ITERS {
        var batch = honk_http::http_batch_new();
        for k in FAN_WIDTH {
            honk_http::add(batch, "GET", build_url(port, "/slow?ms=20", ubuf), "", "");
        }
        assert(honk_http::run(batch, out));
    }
    result("fanout_batch", FAN_ITERS, honk_http::hsock_now_ms() - t);

    print("BENCH DONE");
}
