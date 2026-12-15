// test/app_grpc.goose -- 2-worker gRPC (TLS h2 + cleartext h2c + HTTP/1.1 /healthz) test server.
// Usage:
//   ./app_grpc tls <port> <cert.pem> <key.pem>
//   ./app_grpc h2c <port>

import std;
import os;
import honk from "..";
import honk_tls from "../tls";
import honk_grpc from "../grpc";

inline fn serve_grpc_routes(app: honk::Ctx&) {
    app.get("/healthz", "ok");

    honk_grpc::grpc(app, "/echo.EchoService/Echo") { req =>
        var name_buf: u8[1024] = [0; 1024];
        var name_len: i64 = 0;
        var count: u64 = 0;
        var pos: i64 = 0;
        var parse_ok = true;
        while pos < req.len {
            let fnum, wtype, tok = honk_grpc::pb_read_tag(req, pos);
            if !tok { parse_ok = false; break; }
            if fnum == 1 && wtype == honk_grpc::PB_WIRE_LEN {
                let s, sok = honk_grpc::pb_read_bytes(req, pos);
                if !sok || s.len > name_buf.len { parse_ok = false; break; }
                for i in s.len { name_buf[i] = s[i]; }
                name_len = s.len;
            } else if fnum == 2 && wtype == honk_grpc::PB_WIRE_VARINT {
                let v, vok = honk_grpc::pb_read_varint(req, pos);
                if !vok { parse_ok = false; break; }
                count = v;
            } else {
                if !honk_grpc::pb_skip_field(req, pos, wtype) {
                    parse_ok = false;
                    break;
                }
            }
        }
        if !parse_ok {
            honk_grpc::grpc_err(app, honk_grpc::GRPC_INVALID_ARGUMENT, "bad protobuf");
        } else if name_buf[..name_len] == "missing" {
            honk_grpc::grpc_err(app, honk_grpc::GRPC_NOT_FOUND, "item 42 not found");
        } else if name_buf[..name_len] == "bad%" {
            honk_grpc::grpc_err(app, honk_grpc::GRPC_INVALID_ARGUMENT, "100% bad\ninput");
        } else {
            var msg: u8[>..] = [];
            msg.append("hello ");
            msg.append(name_buf[..name_len]);
            var pb: u8[>..] = [];
            honk_grpc::pb_write_str(pb, 1, msg);
            honk_grpc::pb_write_tag(pb, 2, honk_grpc::PB_WIRE_VARINT);
            honk_grpc::pb_write_varint(pb, count + 1);
            honk_grpc::grpc_ok(app, pb);
        }
    };

    honk_grpc::grpc(app, "/echo.EchoService/Big") { req =>
        honk_grpc::grpc_ok(app, req);
    };
}

fn main() {
    let a = args();
    assert(a.len >= 3);
    let mode = a[1];
    let port_i, ok_p = parse_int(a[2]);
    assert(ok_p);
    let port = port_i as! i32;

    if mode == "tls" {
        assert(a.len >= 5);
        print("app_grpc listening on tls port ", port);
        flush_stdout();
        honk_tls::listen_tls_workers(port, 2, a[3], a[4]) { app =>
            serve_grpc_routes(app);
        };
    } else {
        print("app_grpc listening on h2c port ", port);
        flush_stdout();
        honk_tls::listen_h2c_workers(port, 2) { app =>
            serve_grpc_routes(app);
        };
    }
}
