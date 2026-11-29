// test/test_pg.goose -- exercises opt-in `postgres/` Wire v3.0 + SCRAM-SHA-256 client.
// Usage: ./test_pg <tcp_port> <unix_sock_path>

import std;
import os;
import honk from "..";
import honk_pg from "../postgres";

fn main() {
    let a = args();
    assert(a.len >= 3);
    let port_i, ok_p = parse_int(a[1]);
    assert(ok_p);
    let port = port_i as! i32;
    let unix_path = a[2];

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
    assert(pg.pg_exec("SELECT 1"));

    pg.pg_close();

    // 6. Unix domain socket + CleartextPassword auth path
    var u_spec: u8[>..] = [];
    u_spec.append("unix:");
    u_spec.append(unix_path);
    var upg, uok = honk_pg::pg_connect(u_spec[..], 0, "clearuser", "clear-pw", "appdb", 2000);
    assert(uok);
    assert(upg.pg_exec("SELECT 1"));
    upg.pg_close();

    print("ALL POSTGRES WIRE V3 + SCRAM-SHA-256 TESTS PASSED");
}
