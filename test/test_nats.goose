// test/test_nats.goose -- exercises opt-in `nats/` zero-dep NATS client over TCP & TLS.
// Reuses src/shim/honk_sock_shim.c (same socket+TLS shim as honk_redis / honk_http).
// Usage: ./test_nats <port> <auth_port> <tok_port> <tls_port> <ca_pem>

import std;
import os;
import honk from "..";
import honk_nats from "../nats";

fn main() {
    let a = args();
    assert(a.len >= 6);
    let port_i, ok_p = parse_int(a[1]);
    assert(ok_p);
    let port = port_i as! i32;

    let auth_port_i, ok_ap = parse_int(a[2]);
    assert(ok_ap);
    let auth_port = auth_port_i as! i32;

    let tok_port_i, ok_tp = parse_int(a[3]);
    assert(ok_tp);
    let tok_port = tok_port_i as! i32;

    let tls_port_i, ok_tlsp = parse_int(a[4]);
    assert(ok_tlsp);
    let tls_port = tls_port_i as! i32;

    let ca_pem = a[5];

    var subj_buf: u8[>..] = [];
    var reply_buf: u8[>..] = [];
    var hdrs_buf: u8[>..] = [];
    var payload_buf: u8[>..] = [];

    // 1. Plain TCP connect + INFO parsing + PUB / SUB / MSG / PING-PONG / UNSUB
    var pub_c, pub_ok = honk_nats::nats_connect("127.0.0.1", port, 3000);
    var sub_c, sub_ok = honk_nats::nats_connect("nats://127.0.0.1", port, 3000);
    assert(pub_ok && sub_ok);
    assert(pub_c.headers_supported);
    assert(pub_c.max_payload > 0);

    assert(sub_c.nats_sub("orders.created", 1));

    // Timeout returns status 0 cleanly when no message is waiting
    let _, st0 = sub_c.nats_next(subj_buf, reply_buf, hdrs_buf, payload_buf, 60);
    assert(st0 == 0);

    // Binary-safe payload with CRLF and NUL byte (server also sends PING before MSG)
    var bin_msg: u8[>..] = [];
    bin_msg.append("hello\r\n");
    bin_msg.push(0);
    bin_msg.append("nats");
    assert(pub_c.nats_pub("orders.created", bin_msg[..]));

    let m1, st1 = sub_c.nats_next(subj_buf, reply_buf, hdrs_buf, payload_buf, 2000);
    assert(st1 == 1);
    assert(!m1.has_headers);
    assert(m1.sid == 1);
    assert(m1.subject(subj_buf[..]) == "orders.created");
    assert(m1.reply(reply_buf[..]) == "");
    assert(m1.payload(payload_buf[..]) == bin_msg[..]);

    // 2. HPUB / HMSG + W3C traceparent header propagation + case-insensitive lookup
    assert(sub_c.nats_sub("events.trace", 2));
    let tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    var hdr_in: u8[>..] = [];
    hdr_in.append("traceparent: ");
    hdr_in.append(tp);
    hdr_in.append("\r\nX-Origin: api-gw");
    assert(pub_c.nats_hpub("events.trace", hdr_in[..], "span-payload"));

    let m2, st2 = sub_c.nats_next(subj_buf, reply_buf, hdrs_buf, payload_buf, 2000);
    assert(st2 == 1 && m2.has_headers && m2.sid == 2);
    assert(m2.subject(subj_buf[..]) == "events.trace");
    assert(m2.payload(payload_buf[..]) == "span-payload");
    let got_tp, ok_tp2 = m2.header(hdrs_buf[..], "TraceParent");
    let got_org, ok_org = m2.header(hdrs_buf[..], "x-origin");
    assert(ok_tp2 && got_tp == tp);
    assert(ok_org && got_org == "api-gw");

    // Security: reject CRLF / whitespace / header smuggling in PUB/HPUB/SUB
    assert(!pub_c.nats_pub("bad subject", "x"));
    assert(!pub_c.nats_pub("bad\r\nsub", "x"));
    assert(!pub_c.nats_pub("good.sub", "x", "bad reply"));
    assert(!pub_c.nats_hpub("events.trace", "X-Bad: 1\r\n\r\nPUB evil 0\r\n", "x"));
    assert(!pub_c.nats_hpub("events.trace", "BadHeaderNoColon", "x"));
    assert(!sub_c.nats_sub("bad subj", 9));

    // UNSUB stops delivery
    assert(sub_c.nats_unsub(1));
    assert(sub_c.nats_unsub(2));
    assert(pub_c.nats_pub("orders.created", "after-unsub"));
    let _, st_after = sub_c.nats_next(subj_buf, reply_buf, hdrs_buf, payload_buf, 60);
    assert(st_after == 0);

    // 3. Queue Groups (`SUB <subject> <queue_group> <sid>`)
    var q1, q1_ok = honk_nats::nats_connect("127.0.0.1", port, 3000);
    var q2, q2_ok = honk_nats::nats_connect("127.0.0.1", port, 3000);
    assert(q1_ok && q2_ok);
    assert(q1.nats_sub("jobs.work", 10, "workers"));
    assert(q2.nats_sub("jobs.work", 11, "workers"));

    // Sync barrier via PING/PONG ensured by server processing before PUB
    assert(pub_c.nats_pub("jobs.work", "job-1"));
    assert(pub_c.nats_pub("jobs.work", "job-2"));
    assert(pub_c.nats_pub("jobs.work", "job-3"));
    assert(pub_c.nats_pub("jobs.work", "job-4"));

    var q_total: i64 = 0;
    loop {
        let _, qst = q1.nats_next(subj_buf, reply_buf, hdrs_buf, payload_buf, 120);
        if qst == 1 { q_total++; continue; }
        break;
    }
    loop {
        let _, qst = q2.nats_next(subj_buf, reply_buf, hdrs_buf, payload_buf, 120);
        if qst == 1 { q_total++; continue; }
        break;
    }
    assert(q_total == 4);
    q1.nats_close();
    q2.nats_close();

    // 4. Request-Reply (`nats_request`, CSPRNG `_INBOX.<hex>`, with & without headers)
    var req_out: u8[>..] = [];
    let rep1, rep1_ok = pub_c.nats_request("svc.echo", "ping-req", req_out, 2000);
    assert(rep1_ok && rep1 == "echo:ping-req");

    let rep2, rep2_ok = pub_c.nats_request("svc.trace_echo", "ping-hdr", req_out, 2000, hdr_in[..]);
    assert(rep2_ok && rep2 == tp);

    // Timeout on unserved request returns false cleanly
    let _, rep_to_ok = pub_c.nats_request("svc.nobody", "hello", req_out, 80);
    assert(!rep_to_ok);

    // 5. JetStream acknowledged publish (`nats_js_pub` -> PubAck JSON)
    var ack_out: u8[>..] = [];
    let js_ack, js_ok = pub_c.nats_js_pub("orders.js", "{\"order\":42}", ack_out, 2000);
    assert(js_ok && js_ack == "{\"stream\":\"ORDERS\",\"seq\":1,\"duplicate\":false}");

    let _, js_err_ok = pub_c.nats_js_pub("orders.js.err", "{\"order\":99}", ack_out, 2000);
    assert(!js_err_ok);

    // 6. Reconnect (`nats_ensure_connected`) after server drops idle socket
    assert(pub_c.nats_pub("__drop_mid__", "bye"));
    let _, drop_st = pub_c.nats_next(subj_buf, reply_buf, hdrs_buf, payload_buf, 300);
    assert(drop_st == -1);
    assert(pub_c.nats_ensure_connected());
    let rep3, rep3_ok = pub_c.nats_request("svc.echo", "after-reconn", req_out, 2000);
    assert(rep3_ok && rep3 == "echo:after-reconn");

    pub_c.nats_close();
    sub_c.nats_close();

    // 7. Auth via nats_connect_url (user:pass@ and token@ + wrong creds fail closed)
    var u_up: u8[>..] = [];
    u_up.append("nats://alice:s3cr%33t@127.0.0.1:");
    u_up.append(a[2]);
    var na, na_ok = honk_nats::nats_connect_url(u_up[..], 3000);
    assert(na_ok);
    var ra_out: u8[>..] = [];
    let ra, ra_ok = na.nats_request("svc.echo", "authed", ra_out, 2000);
    assert(ra_ok && ra == "echo:authed");
    na.nats_close();

    var u_badup: u8[>..] = [];
    u_badup.append("nats://alice:wrong@127.0.0.1:");
    u_badup.append(a[2]);
    var nbad, nbad_ok = honk_nats::nats_connect_url(u_badup[..], 3000);
    assert(!nbad_ok);
    nbad.nats_close();

    var u_tok: u8[>..] = [];
    u_tok.append("nats://tok_secret_99@127.0.0.1:");
    u_tok.append(a[3]);
    var nt, nt_ok = honk_nats::nats_connect_url(u_tok[..], 3000);
    assert(nt_ok);
    nt.nats_close();

    var u_badtok: u8[>..] = [];
    u_badtok.append("nats://wrong_tok@127.0.0.1:");
    u_badtok.append(a[3]);
    var nbt, nbt_ok = honk_nats::nats_connect_url(u_badtok[..], 3000);
    assert(!nbt_ok);
    nbt.nats_close();

    // 8. TLS mode (`tls://` via nats_connect_url, nats_connect_tls, DNS SNI, & fail-closed)
    var u_tls: u8[>..] = [];
    u_tls.append("tls://alice:s3cr3t@127.0.0.1:");
    u_tls.append(a[4]);
    var ntls, ntls_ok = honk_nats::nats_connect_url(u_tls[..], 3000, ca_pem);
    assert(ntls_ok);
    assert(ntls.nats_sub("tls.topic", 5));
    assert(ntls.nats_hpub("tls.topic", hdr_in[..], "secret-msg"));
    let mt, mst = ntls.nats_next(subj_buf, reply_buf, hdrs_buf, payload_buf, 2000);
    assert(mst == 1 && mt.has_headers && mt.payload(payload_buf[..]) == "secret-msg");
    let t_tp, t_tp_ok = mt.header(hdrs_buf[..], "traceparent");
    assert(t_tp_ok && t_tp == tp);
    let rtls, rtls_ok = ntls.nats_request("svc.echo", "tls-req", req_out, 2000);
    assert(rtls_ok && rtls == "echo:tls-req");
    ntls.nats_close();

    // DNS SNI (`localhost`) via nats_connect_tls
    var nsni, nsni_ok = honk_nats::nats_connect_tls("localhost", tls_port, ca_pem, 3000, true, "alice", "s3cr3t");
    assert(nsni_ok);
    nsni.nats_close();

    // Fail-closed: `tls://` without custom CA against self-signed cert MUST fail
    var n_untrust, n_untrust_ok = honk_nats::nats_connect_url(u_tls[..], 3000);
    assert(!n_untrust_ok);
    n_untrust.nats_close();

    // Invalid URL scheme fails cleanly
    var n_http, n_http_ok = honk_nats::nats_connect_url("http://127.0.0.1:4222");
    assert(!n_http_ok);
    n_http.nats_close();

    print("ALL NATS TCP + TLS + HEADERS + REQUEST + JS TESTS PASSED");
}
