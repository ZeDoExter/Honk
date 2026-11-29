// test/test_redis.goose -- exercises opt-in `redis/` RESP2 client over TCP & Unix sockets.
// Usage: ./test_redis <tcp_port> <unix_sock_path>

import std;
import os;
import honk_redis from "../redis";

fn main() {
    let a = args();
    assert(a.len >= 3);
    let port_i, ok_p = parse_int(a[1]);
    assert(ok_p);
    let port = port_i as! i32;
    let unix_path = a[2];

    // 1. TCP connection: PING, AUTH, SELECT, GET/SET/EX/NX, DEL, EXISTS, EXPIRE, TTL, INCR/INCRBY
    var r, ok = honk_redis::redis_connect("127.0.0.1", port, 2000);
    assert(ok);
    assert(r.ping());
    assert(r.auth("s3cr3t"));
    assert(!r.auth("wrong"));
    assert(r.auth_user("admin", "s3cr3t"));
    assert(r.select_db(1));

    var out: u8[>..] = [];
    let _, missing = r.get("no-such-key", out);
    assert(!missing);

    // Binary-safe bulk value containing CRLF and NUL byte.
    var binval: u8[>..] = [];
    binval.append("line1\r\n");
    binval.push(0);
    binval.append("line2");
    assert(r.set("k:bin", binval[..], 60));
    let got_bin, ok_bin = r.get("k:bin", out);
    assert(ok_bin && got_bin == binval[..]);
    assert(r.exists("k:bin"));
    let t_v, t_ok = r.ttl("k:bin");
    assert(t_ok && t_v == 60);
    assert(r.expire("k:bin", 120));
    let t_v2, t_ok2 = r.ttl("k:bin");
    assert(t_ok2 && t_v2 == 120);

    // SET NX distributed lock semantics
    assert(r.set_nx("lock:1", "owner-a", 30));
    assert(!r.set_nx("lock:1", "owner-b", 30));
    let d1, dok1 = r.del("lock:1");
    assert(dok1 && d1 == 1);
    assert(!r.exists("lock:1"));

    // Counters
    let c1, cok1 = r.incr("hits");
    assert(cok1 && c1 == 1);
    let c2, cok2 = r.incr_by("hits", 9);
    assert(cok2 && c2 == 10);

    // Hashes
    assert(r.hset("user:1", "name", "Ada"));
    let hn, hnok = r.hget("user:1", "name", out);
    assert(hnok && hn == "Ada");
    let _, hmiss = r.hget("user:1", "missing", out);
    assert(!hmiss);

    // Lists
    let l1, lok1 = r.lpush("q", "a");
    let l2, lok2 = r.rpush("q", "b");
    assert(lok1 && l1 == 1 && lok2 && l2 == 2);
    let p1, pok1 = r.lpop("q", out);
    let p2, pok2 = r.lpop("q", out);
    let _, pok3 = r.lpop("q", out);
    assert(pok1 && p1 == "a" && pok2 && p2 == "b" && !pok3);

    // 2. Pub/Sub across two connections (publisher on `r`, subscriber on `sub`)
    var sub, sok = honk_redis::redis_connect("127.0.0.1", port, 2000);
    assert(sok);
    assert(sub.subscribe("room:1"));
    // Timeout when no messages have been published yet
    var ch_buf: u8[>..] = [];
    var msg_buf: u8[>..] = [];
    let _, _, st0 = sub.next_message(ch_buf, msg_buf, 80);
    assert(st0 == 0);

    let nsub, pub_ok = r.publish("room:1", "hello-pubsub");
    assert(pub_ok && nsub == 1);
    let ch1, m1, st1 = sub.next_message(ch_buf, msg_buf, 1000);
    assert(st1 == 1 && ch1 == "room:1" && m1 == "hello-pubsub");
    assert(sub.unsubscribe("room:1"));
    sub.redis_close();

    // 3. Split-chunk TCP reply test (server trickles bytes 1-by-1)
    let split_v, split_ok = r.get("__split__", out);
    assert(split_ok && split_v == "trickled-response-ok");

    // 4. Error reply handling (-ERR) returns false cleanly without corrupting stream
    let _, err_ok = r.get("__err__", out);
    assert(!err_ok);
    assert(r.ping());

    r.redis_close();

    // 5. Unix domain socket connection
    var u_spec: u8[>..] = [];
    u_spec.append("unix:");
    u_spec.append(unix_path);
    var ru, uok = honk_redis::redis_connect(u_spec[..], 0, 2000);
    assert(uok);
    assert(ru.ping());
    assert(ru.set("unix_k", "unix_v"));
    let uv, uvok = ru.get("unix_k", out);
    assert(uvok && uv == "unix_v");
    ru.redis_close();

    // 6. Connect refusal fails cleanly
    var rbad, badok = honk_redis::redis_connect("127.0.0.1", 1, 200);
    assert(!badok);
    rbad.redis_close();

    print("ALL REDIS RESP2 CLIENT TESTS PASSED");
}
