// test/app_tls.goose -- 2-worker Native TLS + mTLS (HTTPS + H2 + static + WSS) test server.
// Usage: ./app_tls <port> <cert.pem> <key.pem> [client_ca.pem [optional]]

import std;
import os;
import honk from "..";
import honk.src.honk_ws.honk_ws;
import honk_tls from "../tls";

inline fn serve_routes(app: honk::Ctx&) {
    app.get("/", "hello-tls");
    app.get("/json") {
        app.json() { j =>
            j.set("tls", true);
            j.set("worker", honk_worker_id() as! i64);
        };
    };
    app.get("/mtls") {
        app.json() { j =>
            j.set("verified", honk_tls::peer_verified(app));
            j.set("cn", honk_tls::peer_cn(app));
            j.set("subject", honk_tls::peer_subject(app));
        };
    };
    app.post("/echo") {
        app.ok(app.body);
    };
    app.static_dir("/static", "test/static_fixtures");
    app.ws("/wss") { msg, ws =>
        ws.send(msg);
    };
}

fn main() {
    let a = args();
    assert(a.len >= 4);
    let port_i, ok_p = parse_int(a[1]);
    assert(ok_p);
    let port = port_i as! i32;
    let cert = a[2];
    let key = a[3];

    if a.len >= 5 {
        let client_ca = a[4];
        let req_client = !(a.len >= 6 && a[5] == "optional");
        print("app_tls listening on mtls port ", port);
        flush_stdout();
        honk_tls::listen_mtls_workers(port, 2, cert, key, client_ca, req_client) { app =>
            serve_routes(app);
        };
    } else {
        print("app_tls listening on https port ", port);
        flush_stdout();
        honk_tls::listen_tls_workers(port, 2, cert, key) { app =>
            serve_routes(app);
        };
    }
}
