// test/app_ws_pubsub.goose -- 2-worker cross-process WebSocket pub/sub test server.
// Usage: ./app_ws_pubsub [port]

import std;
import os;
import honk from "..";
import honk.src.honk_ws.honk_ws;

fn main() {
    let port = honk::arg_port(18490);
    print("app_ws_pubsub listening on port ", port);
    flush_stdout();
    honk::listen_workers(port, 2) { app =>
        app.ws("/ws/:room") { msg, ws =>
            let room = app.param("room");
            if msg == "join" {
                ws.join(room);
                ws.send_json() { j =>
                    j.set("joined", room);
                    j.set("worker", honk_worker_id() as! i64);
                };
            } else if msg == "leave" {
                ws.leave(room);
                ws.send("left");
            } else if msg.len > 4 && msg[..4] == "say:" {
                ws.broadcast_others(room, msg[4..]);
            } else if msg.len > 4 && msg[..4] == "all:" {
                ws.broadcast(room, msg[4..]);
            }
        };

        app.post("/push/:room") {
            let room = app.param("room");
            honk::ws_broadcast(room, app.body);
            app.ok("pushed");
        };
    };
}
