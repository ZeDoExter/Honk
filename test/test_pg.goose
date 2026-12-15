// test/test_pg.goose -- exercises opt-in `postgres/` Wire v3.0 + SCRAM-SHA-256 + TLS client.
// Usage: ./test_pg <tcp_port> <unix_sock_path> <tls_port> <ca_pem>

import std;
import os;
import honk from "..";
import honk_pg from "../postgres";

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

    // 1. SCRAM-SHA-256 authentication over TCP (wrong password must fail cleanly)
    var bad_pg, bad_ok = honk_pg::pg_connect("127.0.0.1", port, "ada", "wrong-pw", "appdb", 2000);
    assert(!bad_ok && bad_pg.pg_last_error().len > 0);
    bad_pg.pg_close();

    var pg, ok = honk_pg::pg_connect("127.0.0.1", port, "ada", "s3cr3t-pg!", "appdb", 2000);
    assert(ok);

    // 2. Parameterized DDL/DML exec (`$1`, `$2`, NULL)
    assert(pg.pg_exec("CREATE TABLE items (id INT, title TEXT)"));
    var pb: u8[>..] = [];
    var p = honk_pg::pg_params(pb);
    p.add("hello \"world\"");
    p.add(42);
    p.add(true);
    p.add_null();
    assert(pg.pg_exec_params("INSERT INTO items VALUES ($1,$2,$3,$4)", p));

    // 3. Typed JSON streaming across OIDs: int4, text, bool, float8, jsonb, NULL
    var out: u8[>..] = [];
    let jall, jok = pg.pg_query_json("SELECT * FROM items", out);
    assert(jok);
    assert(jall == "[{\"id\":1,\"title\":\"Ada\",\"done\":true,\"score\":9.5,\"meta\":{\"k\":1},\"note\":null},{\"id\":2,\"title\":\"Bob \\\"B\\\"\",\"done\":false,\"score\":0.25,\"meta\":[1,2],\"note\":\"ok\"}]");

    // 4. Parameterized single-row query (found + not-found)
    var pb2: u8[>..] = [];
    var p2 = honk_pg::pg_params(pb2);
    p2.add(1);
    let jone, ok1 = pg.pg_query_one_json("SELECT * FROM items WHERE id=$1", p2, out);
    assert(ok1 && jone == "{\"id\":1,\"title\":\"Ada\",\"done\":true,\"score\":9.5,\"meta\":{\"k\":1},\"note\":null}");

    var pb3: u8[>..] = [];
    var p3 = honk_pg::pg_params(pb3);
    p3.add(999);
    let _, ok_miss = pg.pg_query_one_json("SELECT * FROM items WHERE id=$1", p3, out);
    assert(!ok_miss);

    // 5. SQL error surfaces cleanly in pg_last_error() and connection remains usable after ReadyForQuery
    assert(!pg.pg_exec("SELECT * FROM __fail__"));
    assert(pg.pg_last_error() == "relation \"__fail__\" does not exist");
    assert(pg.pg_ping());
    assert(pg.pg_exec("SELECT 1"));

    // 5b. Resilience: mid-flight server drop fails once (never silently retries writes),
    // then next query auto-reconnects cleanly; explicit pg_reconnect + pg_ping also work.
    assert(!pg.pg_exec("SELECT '__drop_mid__'"));
    assert(pg.pg_exec("SELECT 1"));
    assert(pg.pg_ping());
    assert(pg.pg_reconnect());
    assert(pg.pg_ping());

    pg.pg_close();

    // 6. Unix domain socket + CleartextPassword auth path
    var u_spec: u8[>..] = [];
    u_spec.append("unix:");
    u_spec.append(unix_path);
    var upg, uok = honk_pg::pg_connect(u_spec[..], 0, "clearuser", "clear-pw", "appdb", 2000);
    assert(uok);
    assert(upg.pg_exec("SELECT 1"));
    upg.pg_close();

    // 7. Cloud DB TLS: SSLRequest ('S') + TLS 1.2/1.3 + SCRAM-SHA-256 + verify-full (IP & DNS SNI)
    var tpg, tok = honk_pg::pg_connect_tls("127.0.0.1", tls_port, "ada", "s3cr3t-pg!", "appdb", ca_pem, 3000);
    assert(tok);
    assert(tpg.pg_ping());
    let tj, tjok = tpg.pg_query_json("SELECT * FROM items", out);
    assert(tjok && tj == "[{\"id\":1,\"title\":\"Ada\",\"done\":true,\"score\":9.5,\"meta\":{\"k\":1},\"note\":null},{\"id\":2,\"title\":\"Bob \\\"B\\\"\",\"done\":false,\"score\":0.25,\"meta\":[1,2],\"note\":\"ok\"}]");
    // TLS server-drop recovery (zero fd/OpenSSL leaks under LSan)
    assert(!tpg.pg_exec("SELECT '__drop_mid__'"));
    assert(tpg.pg_ensure_connected());
    assert(tpg.pg_ping());
    assert(tpg.pg_exec("SELECT 1"));
    tpg.pg_close();

    // DNS SNI verification (`localhost`)
    var tpg_dns, tdns_ok = honk_pg::pg_connect_tls("localhost", tls_port, "ada", "s3cr3t-pg!", "appdb", ca_pem, 3000);
    assert(tdns_ok);
    assert(tpg_dns.pg_exec("SELECT 1"));
    tpg_dns.pg_close();

    // sslmode="require" encrypts without CA verify
    var rpg, rok = honk_pg::pg_connect("127.0.0.1", tls_port, "ada", "s3cr3t-pg!", "appdb", 3000, "require");
    assert(rok);
    assert(rpg.pg_exec("SELECT 1"));
    rpg.pg_close();

    // Fail-closed: verify-full against untrusted self-signed cert (default system CA) MUST fail
    var bad_ca, bad_ca_ok = honk_pg::pg_connect_tls("127.0.0.1", tls_port, "ada", "s3cr3t-pg!", "appdb", "", 3000);
    assert(!bad_ca_ok && bad_ca.pg_last_error() == "tls certificate verification failed");
    bad_ca.pg_close();

    // Fail-closed: server rejects SSLRequest with 'N'
    var no_ssl, no_ssl_ok = honk_pg::pg_connect_tls("127.0.0.1", port, "ada", "s3cr3t-pg!", "appdb", ca_pem, 3000);
    assert(!no_ssl_ok && no_ssl.pg_last_error() == "server does not support tls");
    no_ssl.pg_close();

    // Fail-closed: invalid sslmode
    var bad_m, bad_m_ok = honk_pg::pg_connect("127.0.0.1", port, "ada", "s3cr3t-pg!", "appdb", 2000, "bogus");
    assert(!bad_m_ok);
    bad_m.pg_close();

    // 8. pg_connect_url() (percent-encoded pw + ?sslmode=verify-full + plain) & pg_tx() (COMMIT + ROLLBACK)
    var url_tls: u8[>..] = [];
    url_tls.append("postgresql://ada:s3cr3t-pg%21@127.0.0.1:");
    url_tls.append(a[3]);
    url_tls.append("/appdb?sslmode=verify-full&channel_binding=require");
    var upg_tls, utls_ok = honk_pg::pg_connect_url(url_tls[..], 3000, ca_pem);
    assert(utls_ok && upg_tls.pg_ping());

    // Scoped pg_tx: commit path + rollback path
    let tx_ok = upg_tls.pg_tx() { tx =>
        if !upg_tls.pg_exec("SELECT 1") { tx.rollback(); }
    };
    assert(tx_ok);
    let tx_rb = upg_tls.pg_tx() { tx =>
        let _ = upg_tls.pg_exec("SELECT 1");
        tx.rollback();
    };
    assert(!tx_rb);
    let txlog, txl_ok = upg_tls.pg_query_json("SELECT '__txlog__'", out);
    assert(txl_ok && txlog == "[{\"log\":\"BCBR\"}]");
    upg_tls.pg_close();

    var url_bad, ubad_ok = honk_pg::pg_connect_url("http://127.0.0.1:5432/appdb");
    assert(!ubad_ok);
    url_bad.pg_close();

    // 8. Per-worker connection pool: lazy dial, reuse, params, broken-slot recovery.
    var pool, pool_ok = honk_pg::pg_pool_new("127.0.0.1", port, "ada", "s3cr3t-pg!", "appdb", 2000);
    assert(pool_ok);
    assert(honk_pg::pg_pool_exec(pool, "SELECT 1"));
    let pj, pjok = honk_pg::pg_pool_query_json(pool, "SELECT * FROM items", out);
    assert(pjok && pj.len > 0);
    var pb4: u8[>..] = [];
    var p4 = honk_pg::pg_params(pb4);
    p4.add(1);
    let pj1, pj1ok = honk_pg::pg_pool_query_json_params(pool, "SELECT * FROM items WHERE id=$1", p4, out);
    assert(pj1ok && pj1.len > 0);
    for i in 6 {
        assert(honk_pg::pg_pool_exec(pool, "SELECT 1"));
    }
    // Mid-flight drop fails once, then the slot re-dials on the next checkout.
    assert(!honk_pg::pg_pool_exec(pool, "SELECT '__drop_mid__'"));
    let recovered = honk_pg::pg_pool_exec(pool, "SELECT 1");
    if !recovered { assert(honk_pg::pg_pool_exec(pool, "SELECT 1")); }
    honk_pg::pg_pool_close(pool);

    print("ALL POSTGRES WIRE V3 + SCRAM-SHA-256 + TLS TESTS PASSED");
}
