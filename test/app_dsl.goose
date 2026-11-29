// test/app_dsl.goose -- exercises unified pattern routing, named/indexed
// params, suffix *_int routes, overloaded j.set, SIGINT/SIGTERM drain, and
// HONK_WORKERS / listen_workers fork scaling.
// Usage: ./app_dsl [port] [explicit_workers]

import std;
import os;
import honk from "..";
import honk.src.honk_ws.honk_ws;
import honk.src.honk_openapi.honk_openapi;
import honk.src.honk_html.honk_html;
import honk_gzip from "../gzip";

fn dsl_routes(app: honk::Ctx&) {
    app.get("/", "dsl root");
    app.get_text("/txt", "plain literal");
    app.get_json_raw("/jraw", "{\"raw\":1}");

    // First-match-wins: second handler on the same method+path must not run.
    app.get("/first", "winner");
    app.get("/first", "loser");

    app.get("/wid") {
        app.json() { j =>
            j.set("worker", honk_worker_id() as! i64);
        };
    };

    // Overloaded j.set (str, i64, f64, bool) + jnull + raw.
    app.get("/jtypes") {
        app.json() { j =>
            j.set("s", "a\"b");
            j.set("i", -9);
            j.set("f", 2.5);
            j.set("b", true);
            j.jnull("n");
            j.raw("r", "[1,2]");
        };
    };

    app.post("/echo-json") {
        let s, sok = app.body_str("s");
        let n, nok = app.body_int("n");
        let b, bok = app.body_bool("b");
        if !sok || !nok || !bok {
            app.json_error(400, "missing typed fields");
        } else {
            app.created_json() { j =>
                j.set("s", s);
                j.set("n", n);
                j.set("b", b);
            };
        }
    };

    app.post("/req-str") {
        app.require_str("title") { t =>
            app.ok(t);
        };
    };

    app.put("/item") { app.ok_json(); };
    app.patch("/item") { app.ok("patched"); };
    app.delete("/item") { app.no_content(); };

    // Unified pattern routing: named app.param("..."), app.param(0), suffix, /*
    app.get("/p/:slug") {
        app.ok(app.param("slug"));
    };
    app.get("/orgs/:org/repos/:repo") {
        app.json() { j =>
            j.set("org", app.param("org"));
            j.set("repo", app.param("repo"));
            j.set("first_idx", app.param(0));
        };
    };
    app.get("/w/*") {
        app.ok(app.tail);
    };

    // Typed *_int routes across all methods, including literal suffixes!
    app.get_int("/i/:id") { id =>
        app.json() { j => j.set("id", id); };
    };
    app.post_int("/i/:id/clone") { id =>
        app.created_json() { j => j.set("cloned", id); };
    };
    app.put_int("/i/:id/publish") { id =>
        app.json() { j => j.set("published", id); };
    };
    app.patch_int("/i/:id/toggle") { id =>
        app.json() { j => j.set("toggled", id); };
    };
    app.patch_int("/i/:id") { id =>
        app.json() { j => j.set("patched", id); };
    };
    app.delete_int("/i/:id") { id =>
        app.json() { j => j.set("deleted", id); };
    };

    // Legacy compat aliases
    app.get_param("/compat/p/:x") { x => app.ok(x); };
    app.get2("/compat/a/:x/b/:y") { x, y =>
        app.json() { j => j.str("x", x); j.str("y", y); };
    };
    app.get_wild("/compat/w/*") { rest => app.ok(rest); };
    app.patch_wild("/pw/") { rest => app.ok(rest); };

    // v0.4.0: nested group + bearer + nested JSON + named-field range validator
    app.group("/v1") {
        app.get("/tree") {
            app.json() { j =>
                j.obj("meta") { m => m.set("ver", 4); };
                j.arr("items") { a => a.add("x"); a.add("y"); };
            };
        };
        app.post("/age-check") {
            app.require_int_range("age", 1, 130) { age =>
                app.json() { j => j.set("age", age); };
            };
        };
        app.group("/sec") {
            app.bearer() { tok =>
                app.get("/who") { app.ok(tok); };
            };
        };
        app.get("/my-ip") {
            app.ok(app.client_ip());
        };
        app.get("/rl-tcp") {
            app.rate_limit_key("tcp-k", 2, 60);
            if !app.handled {
                app.ok("allowed");
            }
        };
        app.get("/stream") {
            app.stream("text/plain") { s =>
                s.write("chunk-one\n");
                s.write("chunk-two\n");
            };
        };
        app.get("/sse") {
            app.sse() { ev =>
                ev.retry(2000);
                ev.send("hi\nthere");
                ev.event("upd", "{\"k\":1}");
            };
        };
        app.post("/form") {
            app.require_form("msg") { m =>
                app.ok(m);
            };
        };
        app.post("/upload") {
            let f, ok = app.multipart_file("doc");
            if !ok {
                app.json_error(400, "missing doc");
            } else {
                app.json() { j =>
                    j.set("name", f.filename);
                    j.set("len", f.data.len);
                    j.set("tag", app.form_or("tag", ""));
                };
            }
        };
        app.ws("/ws/:room") { msg, ws =>
            ws.send_json() { j =>
                j.set("room", app.param("room"));
                j.set("msg", msg);
            };
        };
        app.openapi("/openapi.json", "DSL API", "0.7.0") { spec =>
            spec.op("GET", "/todos", "List");
            spec.op_body("POST", "/todos", "Create", "{\"type\":\"object\"}");
            spec.op_int("PATCH", "/todos/:id/toggle", "Toggle");
            spec.op_auth("DELETE", "/todos/:id", "Delete");
        };
        app.docs("/docs", "/v1/openapi.json", "DSL API");
    };

    // Dynamic gzip: 5120-byte JSON, tiny text (threshold), 2200-byte HTML.
    app.get("/gz/big") {
        var b: u8[>..] = [];
        for _ in 80 {
            b.append("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF");
        }
        app.json_gz(200, b[..]);
    };
    app.get("/gz/small") {
        app.text_gz(200, "tiny");
    };
    app.get("/gz/html") {
        var b: u8[>..] = [];
        for _ in 40 {
            b.append("<p>0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF</p>");
        }
        app.html_gz(200, b[..]);
    };

    // Opt-in streaming HTML builder: full page, custom status, and render_html + html_gz interop.
    app.get("/html/page") {
        let title, ok_t = app.query_decoded("t");
        let url, ok_u = app.query_decoded("u");
        let t_val = if ok_t { title } else { "Honk" };
        let u_val = if ok_u { url } else { "/home" };
        app.html() { h =>
            h.doctype();
            h.tag("html") {
                h.tag("body") {
                    h.tag("h1", t_val);
                    h.tag("a") {
                        h.attr_url("href", u_val);
                        h.text("link");
                    };
                    h.void("input") {
                        h.attr("type", "checkbox");
                        h.flag("checked", true);
                        h.flag("disabled", false);
                    };
                    h.comment("--> x");
                };
            };
        };
    };
    app.get("/html/err") {
        app.html(422) { h =>
            h.tag("p", "invalid <x>");
        };
    };
    app.get("/html/gz") {
        var b: u8[>..] = [];
        honk::render_html(b) { h =>
            h.tag("ul") {
                for i in 40 {
                    h.tag("li") {
                        h.attr("data-i", i);
                        h.text("item-0123456789ABCDEF-");
                        h.text(i);
                    };
                }
            };
        };
        app.html_gz(200, b[..]);
    };

    // 128 KiB response with shrunk SO_SNDBUF (16 KiB) for SIGTERM drain test.
    app.get("/bigstream") {
        honk_shrink_sndbuf(app.fd);
        for _ in 8192 {
            app.res.append("0123456789ABCDEF");
        }
        app.ok(app.res[..]);
    };
}

fn main() {
    let port = honk::arg_port(18430);
    var explicit_workers: i32 = -1;
    let a = args();
    if a.len > 2 {
        let v, ok = parse_int(a[2]);
        if ok { explicit_workers = v as! i32; }
    }
    print("app_dsl listening on port ", port);
    flush_stdout();
    if explicit_workers >= 0 {
        honk::listen_workers(port, explicit_workers) { app =>
            dsl_routes(app);
        };
    } else {
        honk::listen(port) { app =>
            dsl_routes(app);
        };
    }
}
