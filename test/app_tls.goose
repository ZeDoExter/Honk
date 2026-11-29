// test/app_tls.goose -- 2-worker Native TLS (HTTPS/1.1 + static + WSS) test server.
// Usage: ./app_tls <port> <cert.pem> <key.pem>

import std;
import os;
import honk from "..";
import honk.src.honk_ws.honk_ws;
import honk_tls from "../tls";

fn main() {
    let a = args();
    assert(a.len >= 4);
    let port_i, ok_p = parse_int(a[1]);
    assert(ok_p);
    let port = port_i as! i32;
    let cert = a[2];
    let key = a[3];

    print("app_tls listening on https port ", port);
    flush_stdout();
    honk_tls::listen_tls_workers(port, 2, cert, key) { app =>
        app.get("/", "hello-tls");
        app.get("/json") {
            app.json() { j =>
                j.set("tls", true);
                j.set("worker", honk_worker_id() as! i64);
            };
        };
        app.post("/echo") {
            app.ok(app.body);
        };
        app.static_dir("/static", "test/static_fixtures");
        app.ws("/wss") { msg, ws =>
            ws.send(msg);
        };
    };
}
