// test/test_metrics_multi.goose -- 4-worker shared-memory metrics, OTLP spans,
// K8s healthz/readyz probes, and configurable graceful drain integration test.
// Usage: ./test_metrics_multi [port]

import std;
import os;
import honk from "..";
import honk.src.honk_metrics.honk_metrics;
import honk.src.honk_test.honk_test;

fn run_unit_checks() {
    var out: u8[>..] = [];
    let span_json = honk::otel_otlp_span_json(
        out, "checkout", "POST /pay",
        "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7", "1122334455667788",
        201, 1700000000000000000, 1700000000005000000
    );
    assert(span_json.len > 100);

    var t = honk::tester();
    t.get("/healthz") { app => app.healthz(); };
    assert(t.status == 200 && t.body() == "{\"status\":\"ok\"}");

    t.get("/readyz") { app => app.readyz(); };
    assert(t.status == 200 && t.body() == "{\"status\":\"ready\"}");

    t.get("/readyz") { app => app.readyz() { false }; };
    assert(t.status == 503 && t.body() == "{\"status\":\"unhealthy\"}");

    t.get("/readyz") { app => app.readyz() { true }; };
    assert(t.status == 200 && t.body() == "{\"status\":\"ready\"}");

    // In-memory tester (fd < 0) must keep per-instance counters, never shared memory.
    var tm = honk::metrics_new();
    var mt = honk::tester();
    mt.get("/m") { app =>
        tm.metrics_begin(app);
        app.ok("x");
        tm.metrics_record(app);
    };
    assert(!tm.use_shm);
    assert(tm.req_2xx == 1 && tm.dur_count == 1);

    honk::set_drain_ms(1500);
}

fn main() {
    run_unit_checks();

    let port = honk::arg_port(18510);
    var m = honk::metrics_new();

    print("test_metrics_multi listening on port ", port);
    flush_stdout();

    honk::listen(port) { app =>
        m.metrics_begin(app);
        app.propagate_trace();

        app.healthz();
        app.readyz();
        app.readyz("/readyz-fail") { false };
        app.readyz("/readyz-dep") { app.query_str != "down=1" };

        app.get("/metrics") {
            app.metrics_endpoint(m);
        };

        app.get("/ping") {
            app.json() { j =>
                j.set("worker", honk_worker_id() as! i64);
                j.set("trace_id", app.trace_id());
            };
        };

        app.get("/otlp") {
            let tid = app.trace_id();
            let payload = honk::otel_otlp_span_json(
                app.tmp, "orders-svc", "GET /otlp",
                tid, "00f067aa0ba902b7", "1111222233334444",
                app.status, 1700000000000000000, 1700000000012345678
            );
            app.json_raw(200, payload);
        };

        app.get("/span-log") {
            app.span_log("orders-svc", "GET /span-log");
            app.ok("logged");
        };

        app.post("/__drain") {
            honk_request_stop();
            app.ok("draining");
        };

        app.after() {
            m.metrics_record(app);
        };
    };
}
