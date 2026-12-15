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

    // 9. Redis Streams (XADD, XLEN, XGROUP CREATE + BUSYGROUP, XREADGROUP, XACK)
    var rs, rs_ok = honk_redis::redis_connect("127.0.0.1", port, 2000);
    assert(rs_ok);
    var id_buf: u8[>..] = [];
    var fld_buf: u8[>..] = [];
    var val_buf: u8[>..] = [];

    assert(rs.xgroup_create("events:orders", "workers", "0", true));
    // Re-creating existing group handles BUSYGROUP cleanly and returns true
    assert(rs.xgroup_create("events:orders", "workers", "0", true));

    // Empty stream read (non-blocking and short blocking timeout) returns status 0
    let _, _, _, xr_empty = rs.xreadgroup("workers", "c1", "events:orders", id_buf, fld_buf, val_buf);
    assert(xr_empty == 0);
    let _, _, _, xr_blk = rs.xreadgroup("workers", "c1", "events:orders", id_buf, fld_buf, val_buf, 40);
    assert(xr_blk == 0);

    let xid1, xok1 = rs.xadd("events:orders", "order", "o-101", id_buf);
    let xid2, xok2 = rs.xadd("events:orders", "order", "o-102", id_buf);
    assert(xok1 && xok2 && xid1.len > 0 && xid2.len > 0 && xid1 != xid2);
    let slen, slen_ok = rs.xlen("events:orders");
    assert(slen_ok && slen == 2);

    let rid1, rf1, rv1, st_r1 = rs.xreadgroup("workers", "c1", "events:orders", id_buf, fld_buf, val_buf);
    assert(st_r1 == 1 && rid1 == xid1 && rf1 == "order" && rv1 == "o-101");

    // Pending entry can be re-read with read_id="0" before XACK
    let pid1, pf1, pv1, st_p1 = rs.xreadgroup("workers", "c1", "events:orders", id_buf, fld_buf, val_buf, 0, "0");
    assert(st_p1 == 1 && pid1 == xid1 && pf1 == "order" && pv1 == "o-101");

    let ack1, ack1_ok = rs.xack("events:orders", "workers", xid1);
    assert(ack1_ok && ack1 == 1);
    let ack1_dup, ack1_dup_ok = rs.xack("events:orders", "workers", xid1);
    assert(ack1_dup_ok && ack1_dup == 0);

    let rid2, rf2, rv2, st_r2 = rs.xreadgroup("workers", "c2", "events:orders", id_buf, fld_buf, val_buf, 50);
    assert(st_r2 == 1 && rid2 == xid2 && rf2 == "order" && rv2 == "o-102");
    let ack2, ack2_ok = rs.xack("events:orders", "workers", xid2);
    assert(ack2_ok && ack2 == 1);

    // XADD with MAXLEN ~ 2 trims stream
    let _, m1 = rs.xadd("events:orders", "order", "o-103", id_buf, 2);
    let _, m2 = rs.xadd("events:orders", "order", "o-104", id_buf, 2);
    assert(m1 && m2);
    let slen2, slen2_ok = rs.xlen("events:orders");
    assert(slen2_ok && slen2 == 2);

    // 10. Safe Distributed Locks (SET key token NX PX ttl_ms + atomic EVAL release)
    assert(!rs.lock_acquire("dlock:job", "tok-a", 0));
    assert(rs.lock_acquire("dlock:job", "tok-a", 5000));
    assert(!rs.lock_acquire("dlock:job", "tok-b", 5000));
    // Wrong token MUST fail to release and keep lock held
    assert(!rs.lock_release("dlock:job", "tok-b"));
    assert(rs.exists("dlock:job"));
    // Owner token releases atomically
    assert(rs.lock_release("dlock:job", "tok-a"));
    assert(!rs.exists("dlock:job"));
    assert(!rs.lock_release("dlock:job", "tok-a"));
    // Can be re-acquired by another owner now
    assert(rs.lock_acquire("dlock:job", "tok-b", 5000));
    assert(rs.lock_release("dlock:job", "tok-b"));

    // Distributed fixed-window rate limit (shared across workers via Redis).
    assert(rs.rate_allow_redis("rl:job", 3, 60000) == 2);
    assert(rs.rate_allow_redis("rl:job", 3, 60000) == 1);
    assert(rs.rate_allow_redis("rl:job", 3, 60000) == 0);
    let rl_over = rs.rate_allow_redis("rl:job", 3, 60000);
    assert(rl_over < 0);
    assert(rs.rate_allow_redis("rl:other", 1, 60000) == 0);

    // Per-worker connection pool: lazy dial, reuse, pinned raw slot, limiter.
    var rpool, rpool_ok = honk_redis::redis_pool_new("127.0.0.1", port);
    assert(rpool_ok);
    assert(honk_redis::redis_pool_set(rpool, "pool:k", "v1", 60));
    var pval: u8[>..] = [];
    let pgv, pgok = honk_redis::redis_pool_get(rpool, "pool:k", pval);
    assert(pgok && pgv == "v1");
    let pinc, pincok = honk_redis::redis_pool_incr(rpool, "pool:n");
    assert(pincok && pinc == 1);
    let pn, pnok = honk_redis::redis_pool_del(rpool, "pool:k");
    assert(pnok && pn == 1);
    assert(honk_redis::redis_pool_rate_allow(rpool, "rl:pool", 2, 60000) == 1);

    let pslot = honk_redis::redis_pool_checkout(rpool);
    assert(pslot >= 0);
    var raw_w: u8[>..] = [];
    honk_redis::resp_start(raw_w, 1);
    honk_redis::resp_arg(raw_w, "PING");
    var raw_out: u8[>..] = [];
    let prep = honk_redis::redis_pool_cmd(rpool, pslot, raw_w[..], raw_out);
    assert(prep.kind == honk_redis::RESP_SIMPLE);
    honk_redis::redis_pool_release(rpool, pslot);
    honk_redis::redis_pool_close(rpool);

    // Shared session + JWT revocation state (same helpers work on pool.conns[i])
    assert(honk_redis::session_save(rs, "sess:abc", "user=ada", 60));
    var sval: u8[>..] = [];
    assert(honk_redis::session_load(rs, "sess:abc", sval) && sval == "user=ada");
    assert(honk_redis::session_touch(rs, "sess:abc", 120));
    let sttl, sttl_ok = rs.ttl("sess:abc");
    assert(sttl_ok && sttl > 60);
    assert(honk_redis::session_exists(rs, "sess:abc"));
    assert(honk_redis::session_revoke(rs, "sess:abc"));
    assert(!honk_redis::session_load(rs, "sess:abc", sval));
    assert(honk_redis::jwt_revoke(rs, "jti-1", 60));
    assert(honk_redis::jwt_revoked(rs, "jti-1"));
    assert(!honk_redis::jwt_revoked(rs, "jti-unknown"));

    rs.redis_close();

    print("ALL REDIS RESP2 + TLS + STREAMS + LOCKS TESTS PASSED");
}
