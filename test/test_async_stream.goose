// test/test_async_stream.goose -- Non-blocking async SSE & chunked stream test server.
// Usage: ./test_async_stream [port]
// Respects $HONK_WORKERS and $HONK_MAX_PENDING_TX.

import std;
import os;
import honk from "..";

fn main() {
    let port = honk::arg_port(18492);
    print("test_async_stream listening on port ", port);
    flush_stdout();
    honk::listen(port) { app =>
        app.get("/ping", "pong");

        app.get("/events/:channel") {
            let ch = app.param("channel");
            let ka = app.query_int_or("ka", 15000) as! i32;
            let shrink = app.query_int_or("shrink", 0);
            if shrink != 0 {
                honk_shrink_sndbuf(app.fd);
            }
            let fd = app.sse_subscribe(ch, ka);
            let welcome = app.query_int_or("welcome", 0);
            if fd >= 0 && welcome != 0 {
                var wbuf: u8[>..] = [];
                wbuf.append("worker=");
                format(wbuf, honk_worker_id() as! i64);
                honk::sse_send_event(fd, "0", "welcome", wbuf);
            }
        };

        app.get("/direct-sse") {
            let fd = app.sse_subscribe("", 15000);
            if fd >= 0 {
                honk::sse_send(fd, "hello-direct");
                honk::sse_send_event(fd, "42", "ping", "direct-ev");
                honk::stream_close(fd);
            }
        };

        app.get("/direct-stream") {
            let fd = app.stream_open("text/plain");
            if fd >= 0 {
                honk::stream_push(fd, "part1;");
                honk::stream_push(fd, "part2");
                honk::stream_close(fd);
            }
        };

        app.get("/stream/:channel") {
            let ch = app.param("channel");
            let _fd = app.stream_open("text/plain", ch);
        };

        app.post("/pub/:channel") {
            let ch = app.param("channel");
            let id_v = app.query_str_or("id", "");
            let ev_v = app.query_str_or("event", "");
            var sent: i32 = 0;
            if id_v.len > 0 || ev_v.len > 0 {
                sent = honk::sse_publish_event(ch, id_v, ev_v, app.body);
            } else {
                sent = honk::sse_publish(ch, app.body);
            }
            app.json() { j => j.set("sent", sent as! i64); };
        };

        app.post("/stream-pub/:channel") {
            let ch = app.param("channel");
            let sent = honk::stream_publish(ch, app.body);
            app.json() { j => j.set("sent", sent as! i64); };
        };

        app.post("/stream-close/:channel") {
            let ch = app.param("channel");
            honk::stream_close_channel(ch);
            app.ok("closed");
        };

        app.get("/subs/:channel") {
            let ch = app.param("channel");
            let cnt = honk::stream_subscribers(ch);
            app.json() { j => j.set("count", cnt as! i64); };
        };

        app.get("/sync-sse") {
            app.sse() { ev => ev.send("sync-ok"); };
        };

        app.get("/sync-stream") {
            app.stream("text/plain") { s => s.write("sync-chunk"); };
        };
    };
}
