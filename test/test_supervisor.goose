// test/test_supervisor.goose -- Dedicated supervisor process test app.
// Covers: HONK_SUPERVISE=1 / honk::listen_supervised, crash respawn + backoff,
// honk_worker_restarts_total metric, SIGHUP rolling reload, SIGUSR2 re-exec
// upgrade, and SIGTERM graceful shutdown.
// Usage: ./test_supervisor [port] [mode: env|supervised]

import std;
import os;
import honk from "..";
import honk.src.honk_metrics.honk_metrics;

extern fn getpid() -> i32;
extern fn getppid() -> i32;
extern fn _exit(code: i32);

inline fn sup_routes(app: honk::Ctx&, m: honk::Metrics&) {
    m.metrics_begin(app);

    app.healthz();

    app.get("/metrics") {
        app.metrics_endpoint(m);
    };

    app.get("/pid") {
        var vbuf: u8[>..] = [];
        let ver = honk::env_or("TEST_VERSION", "v1", vbuf);
        app.json() { j =>
            j.set("pid", getpid() as! i64);
            j.set("ppid", getppid() as! i64);
            j.set("worker_id", honk_worker_id() as! i64);
            j.set("version", ver);
        };
    };

    app.all("/crash") {
        _exit(42);
    };

    app.after() {
        m.metrics_record(app);
    };
}

fn main() {
    let port = honk::arg_port(18530);
    let a = args();
    var use_direct = false;
    if a.len > 2 && a[2] == "supervised" {
        use_direct = true;
    }

    var m = honk::metrics_new();
    print("test_supervisor listening on port ", port);
    flush_stdout();

    if use_direct {
        honk::listen_supervised(port, 3) { app =>
            sup_routes(app, m);
        };
    } else {
        honk::listen(port) { app =>
            sup_routes(app, m);
        };
    }
}
