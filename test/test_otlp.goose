// test/test_otlp.goose -- batching + deterministic sampling + OTLP/HTTP export.
// Usage: ./test_otlp <collector_port>

import std;
import os;
import honk from "..";
import honk_http from "../http";
import honk_otlp from "../otlp";

fn main() {
    let a = args();
    assert(a.len >= 2);
    var url: u8[>..] = [];
    url.append("http://127.0.0.1:");
    url.append(a[1]);
    url.append("/v1/traces");

    // 1-in-2 sampling over 6 spans -> 3 kept in the batch.
    var b = honk_otlp::otlp_new("checkout", 2);
    for i in 6 {
        let _ = honk_otlp::otlp_add(b, "GET /work", "4bf92f3577b34da6a3ce929d0e0e4736",
                                    "00f067aa0ba902b7", "", 200, 1000 + i, 1005 + i);
    }
    assert(b.count == 3);
    assert(honk_otlp::otlp_export(b, url[..]));
    assert(b.count == 0);

    // Sampling history continues across flushes: 2 adds -> 1 kept.
    let _ = honk_otlp::otlp_add(b, "POST /pay", "4bf92f3577b34da6a3ce929d0e0e4736",
                                "1122334455667788", "00f067aa0ba902b7", 500, 2000, 2010);
    let _ = honk_otlp::otlp_add(b, "POST /pay", "4bf92f3577b34da6a3ce929d0e0e4736",
                                "8877665544332211", "", 200, 2001, 2011);
    assert(b.count == 1);
    assert(honk_otlp::otlp_export(b, url[..]));

    print("ALL OTLP EXPORTER TESTS PASSED");
}
