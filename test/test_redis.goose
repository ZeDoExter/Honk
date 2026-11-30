// test/test_redis.goose -- exercises opt-in `redis/` RESP2 client over TCP, TLS, & Unix sockets.
// Usage: ./test_redis <tcp_port> <unix_sock_path> <tls_port> <ca_pem>

import std;
import os;
import honk_redis from "../redis";

fn main() {
    let a = args();
    assert(a.len >= 5);
    let port_i, ok_p = parse_int(a[1]);
    assert(ok_p);
    let port = port_i as! i32;
    let unix_path = a[2];
    let tls_port_i, ok_tp = parse_int(a[3]);
    assert(ok_tp);
    let tls_port = tls_port_i as! i32;
    let ca_pem = a[4];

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

    // 4b. Resilience: mid-flight server drop fails once (never silently retries),
    // then next call auto-reconnects AND replays AUTH + SELECT cleanly!
    let _, drop_ok = r.get("__drop_mid__", out);
    assert(!drop_ok);
    let st_v, st_ok = r.get("__state__", out);
    assert(st_ok && st_v == "auth=1|db=1");
    assert(r.redis_reconnect());
    let st_v2, st_ok2 = r.get("__state__", out);
    assert(st_ok2 && st_v2 == "auth=1|db=1");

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

    // 7. Redis TLS (`rediss://` + `redis_connect_tls`, IP SAN + DNS SNI + reconnect + fail-closed)
    var rt, rtok = honk_redis::redis_connect("rediss://127.0.0.1", tls_port, 3000, ca_pem);
    assert(rtok);
    assert(rt.ping());
    assert(rt.auth("s3cr3t"));
    assert(rt.select_db(3));
    assert(rt.set("tls_k", "tls_v", 60));
    let tv, tvok = rt.get("tls_k", out);
    assert(tvok && tv == "tls_v");
    let tc, tcok = rt.incr("tls_hits");
    assert(tcok && tc == 1);
    // TLS server-drop recovery replays AUTH + SELECT cleanly (zero leaks under LSan)
    let _, tdrop_ok = rt.get("__drop_mid__", out);
    assert(!tdrop_ok);
    assert(rt.redis_ensure_connected());
    let tst, tstok = rt.get("__state__", out);
    assert(tstok && tst == "auth=1|db=3");
    rt.redis_close();

    // DNS SNI (`localhost`) via redis_connect_tls
    var rt_dns, tdns_ok = honk_redis::redis_connect_tls("localhost", tls_port, ca_pem, 3000);
    assert(tdns_ok);
    assert(rt_dns.ping());
    let tv2, tv2ok = rt_dns.get("tls_k", out);
    assert(tv2ok && tv2 == "tls_v");
    rt_dns.redis_close();

    // Explicit verify=false (unverified TLS)
    var rt_nv, tnv_ok = honk_redis::redis_connect_tls("127.0.0.1", tls_port, "", 3000, false);
    assert(tnv_ok);
    assert(rt_nv.ping());
    rt_nv.redis_close();

    // Fail-closed: `rediss://` with default system CA against self-signed cert MUST fail
    var rt_bad, tbad_ok = honk_redis::redis_connect("rediss://127.0.0.1", tls_port, 3000);
    assert(!tbad_ok);
    rt_bad.redis_close();

    // 8. redis_connect_url() (redis:// & rediss:// with ACL user, password, %XX decode, and /db)
    var rurl_tls: u8[>..] = [];
    rurl_tls.append("rediss://admin:s3cr3%74@127.0.0.1:");
    rurl_tls.append(a[3]);
    rurl_tls.append("/4");
    var rtu, rtu_ok = honk_redis::redis_connect_url(rurl_tls[..], 3000, ca_pem);
    assert(rtu_ok && rtu.ping());
    let rust, rust_ok = rtu.get("__state__", out);
    assert(rust_ok && rust == "auth=1|db=4");
    rtu.redis_close();

    var rurl_tcp: u8[>..] = [];
    rurl_tcp.append("redis://:s3cr3t@127.0.0.1:");
    rurl_tcp.append(a[1]);
    rurl_tcp.append("/2");
    var rtp, rtp_ok = honk_redis::redis_connect_url(rurl_tcp[..], 3000);
    assert(rtp_ok && rtp.ping());
    let rpst, rpst_ok = rtp.get("__state__", out);
    assert(rpst_ok && rpst == "auth=1|db=2");
    rtp.redis_close();

    var rbad_u, rbad_uok = honk_redis::redis_connect_url("http://127.0.0.1:6379/0");
    assert(!rbad_uok);
    rbad_u.redis_close();

    print("ALL REDIS RESP2 + TLS CLIENT TESTS PASSED");
}
