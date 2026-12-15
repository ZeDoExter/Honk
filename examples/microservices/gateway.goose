// examples/microservices/gateway.goose -- edge API gateway:
// JWKS guard + keep-alive pool + concurrent fan-out + circuit breaker +
// /metrics + /healthz + /readyz + W3C traceparent.
//
// Usage: ./gateway <port> <users_svc_base_url> <issuer> <audience> <jwks.json>

import std;
import os;
import honk from "../..";
import honk_http from "../../http";
import honk_jwks from "../../jwks";
import honk.src.honk_metrics.honk_metrics;

fn main() {
    let a = args();
    assert(a.len >= 6);
    let port_i, okp = parse_int(a[1]);
    assert(okp);
    let port = port_i as! i32;
    let upstream = a[2];
    let issuer = a[3];
    let audience = a[4];

    var raw: u8[>..] = [];
    assert(read_file(a[5], raw));
    var store = honk_jwks::jwks_new(300);
    let nk, okk = honk_jwks::jwks_load_json(store, raw[..]);
    assert(okk && nk > 0);

    var pool = honk_http::http_pool_new();
    var cb = honk_http::cb_new(5, 5000);
    var m = honk::metrics_new();

    print("gateway listening on ", port);
    flush_stdout();

    honk::listen(port) { app =>
        m.metrics_begin(app);
        app.propagate_trace();

        app.healthz();
        app.readyz();
        app.get("/metrics") { app.metrics_endpoint(m); };

        app.group("/api") {
            honk_jwks::jwt_jwks(app, store, issuer, audience, 5) { _claims =>
                app.get("/users/:id") {
                    if !honk_http::cb_allow(cb) {
                        app.json_error(503, "upstream circuit open");
                    } else {
                        let id = app.param("id");
                        var u1: u8[>..] = [];
                        u1.append(upstream);
                        u1.append("/users/");
                        u1.append(id);
                        var u2: u8[>..] = [];
                        u2.append(upstream);
                        u2.append("/orders?user=");
                        u2.append(id);

                        var batch = honk_http::http_batch_new();
                        honk_http::add(batch, "GET", u1[..], "", "");
                        honk_http::add(batch, "GET", u2[..], "", "");
                        var out: u8[>..] = [];
                        let rok = honk_http::run(batch, out, 1000);
                        if !rok {
                            honk_http::cb_record_fail(cb);
                            app.json_error(502, "upstream fan-out failed");
                        } else {
                            honk_http::cb_record_ok(cb);
                            let ru = honk_http::resp(batch, 0);
                            let ro = honk_http::resp(batch, 1);
                            let user = ru.body(out[..]);
                            let orders_s = ro.body(out[..]);
                            let orders, orders_ok = parse_int(orders_s);
                            app.json() { j =>
                                j.set("id", id);
                                j.set("user", user);
                                j.set("orders", if orders_ok { orders } else { 0 });
                                j.set("trace_id", app.trace_id());
                            };
                        }
                    }
                };

                app.get("/upstream") {
                    if !honk_http::cb_allow(cb) {
                        app.json_error(503, "upstream circuit open");
                    } else {
                        var u3: u8[>..] = [];
                        u3.append(upstream);
                        u3.append("/meta");
                        var out2: u8[>..] = [];
                        let rr, rok = honk_http::pool_get(pool, u3[..], out2, "", 1000);
                        if !rok || rr.status != 200 {
                            honk_http::cb_record_fail(cb);
                            app.json_error(502, "upstream failed");
                        } else {
                            honk_http::cb_record_ok(cb);
                            app.ok("upstream ok");
                        }
                    }
                };
            };
        };

        app.after() { m.metrics_record(app); };
    };
}
