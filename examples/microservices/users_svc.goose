// examples/microservices/users_svc.goose -- internal service:
// cleartext HTTP/2 (h2c prior-knowledge, HTTP/1.1 fallback), unary gRPC,
// Kubernetes probes and plain JSON routes.
//
// Usage: ./users_svc <port>

import std;
import os;
import honk from "../..";
import honk_tls from "../../tls";
import honk_grpc from "../../grpc";

fn main() {
    let a = args();
    assert(a.len >= 2);
    let port_i, okp = parse_int(a[1]);
    assert(okp);
    let port = port_i as! i32;

    print("users_svc listening on ", port);
    flush_stdout();

    honk_tls::listen_h2c_workers(port, 2) { app =>
        app.healthz();
        app.readyz();

        app.get("/users/:id") {
            let id = app.param("id");
            if id.len > 0 {
                app.ok("ada");
            } else {
                app.text(404, "not found");
            }
        };

        app.get("/orders") {
            app.ok("2");
        };

        app.get("/meta") {
            app.json() { j =>
                j.set("svc", "users");
                j.set("ok", true);
            };
        };

        honk_grpc::grpc(app, "/users.Users/Get") { _req =>
            var pb: u8[>..] = [];
            honk_grpc::pb_write_str(pb, 1, "ada-grpc");
            honk_grpc::grpc_ok(app, pb[..]);
        };
    };
}
