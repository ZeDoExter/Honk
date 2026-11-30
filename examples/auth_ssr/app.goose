// examples/auth_ssr/app.goose -- Fullstack SSR + Auth production starter (no .build file).
//
// Combines:
//   - honk_html    (XSS-safe streaming SSR HTML, 0 heap allocs)
//   - honk_pw      (Argon2id v1.3 OWASP password hashing, pure Goose)
//   - honk_auth    (HMAC-SHA256 signed HttpOnly/SameSite=Lax session cookies)
//   - honk_metrics (Prometheus /metrics + W3C traceparent)
//   - honk_sqlite  (WAL-mode SQLite with prepared statements)
//
// Run:    ./honk dev examples/auth_ssr
// Usage:  ./app [port=18080] [db_path=auth.db] [session_secret]

import std;
import os;
import honk from "../..";
import honk.src.honk_html.honk_html;
import honk.src.honk_pw.honk_pw;
import honk.src.honk_auth.honk_auth;
import honk.src.honk_metrics.honk_metrics;
import honk_sqlite from "../../sqlite";

fn ascii_eq_ci(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in a.len {
        var ca = a[i];
        var cb = b[i];
        if ca >= 'A' && ca <= 'Z' { ca = ca + 32; }
        if cb >= 'A' && cb <= 'Z' { cb = cb + 32; }
        if ca != cb { return false; }
    }
    return true;
}

// Origin/CSRF guard for state-changing POSTs: when `Origin` is present, it MUST
// match `http://<Host>` or `https://<Host>`.
fn csrf_origin_ok(app: honk::Ctx&) -> bool {
    let orig, has_orig = app.header("Origin");
    if !has_orig || orig.len == 0 { return true; }
    let host, has_host = app.header("Host");
    if !has_host || host.len == 0 { return false; }
    if orig.len == 7 + host.len && ascii_eq_ci(orig[..7], "http://") && ascii_eq_ci(orig[7..], host) {
        return true;
    }
    if orig.len == 8 + host.len && ascii_eq_ci(orig[..8], "https://") && ascii_eq_ci(orig[8..], host) {
        return true;
    }
    return false;
}

fn page_shell<F>(app: honk::Ctx&, status: i64, title: const u8[:]) {
    app.set_header("X-Content-Type-Options", "nosniff");
    app.set_header("X-Frame-Options", "DENY");
    app.html(status) { h =>
        h.doctype();
        h.tag("html") {
            h.attr("lang", "en");
            h.tag("head") {
                h.void("meta") { h.attr("charset", "utf-8"); };
                h.tag("title", title);
                h.tag("style") {
                    h.raw("body{font-family:system-ui,sans-serif;max-width:440px;margin:3rem auto;padding:0 1rem;color:#111}input,button{display:block;width:100%;padding:.6rem;margin:.5rem 0;box-sizing:border-box}.err{color:#b00}");
                };
            };
            h.tag("body") {
                h.tag("h1", title);
                F(h);
            };
        };
    };
}

fn render_auth_form(app: honk::Ctx&, status: i64, title: const u8[:], action: const u8[:], err_msg: const u8[:]) {
    page_shell(app, status, title) { h =>
        if err_msg.len > 0 { h.tag("p") { h.attr("class", "err"); h.text(err_msg); }; }
        h.tag("form") {
            h.attr("method", "POST");
            h.attr("action", action);
            h.void("input") { h.attr("name", "email"); h.attr("type", "text"); h.attr("placeholder", "Email"); h.flag("required"); };
            h.void("input") { h.attr("name", "password"); h.attr("type", "password"); h.attr("placeholder", "Password (min 8)"); h.flag("required"); };
            h.tag("button") { h.attr("type", "submit"); h.text(title); };
        };
        h.tag("p") {
            h.tag("a") { h.attr_url("href", if action == "/login" { "/register" } else { "/login" }); h.text(if action == "/login" { "Create an account" } else { "Already have an account? Log in" }); };
        };
    };
}

fn db_find_hash(db: Db&, email: const u8[:], out: u8[>..]&) -> const u8[:], bool {
    var st, ok = db_prepare(db, "SELECT pw_hash FROM users WHERE email = ?1;");
    if !ok { return "", false; }
    if !bind_text(st, 1, email) { stmt_finalize(st); return "", false; }
    let rc = stmt_step(st);
    if rc != ROW { stmt_finalize(st); return "", false; }
    let s = out.len;
    hsql_col_text(st.h, 0, out);
    stmt_finalize(st);
    return out[s..], true;
}

fn db_create_user(db: Db&, email: const u8[:], pw_hash: const u8[:]) -> bool {
    var st, ok = db_prepare(db, "INSERT INTO users(email, pw_hash) VALUES (?1, ?2);");
    if !ok { return false; }
    if !bind_text(st, 1, email) || !bind_text(st, 2, pw_hash) {
        stmt_finalize(st);
        return false;
    }
    let rc = stmt_step(st);
    stmt_finalize(st);
    return rc == DONE;
}

fn main() {
    let a = args();
    let port = honk::arg_port(18080);
    let db_path = if a.len > 2 { a[2] } else { "auth.db" };

    // Secret: explicit CLI arg for multi-worker/prod, or fresh CSPRNG bytes for single-worker dev.
    var secret_buf: u8[32] = [0; 32];
    var secret_len: i64 = 32;
    if a.len > 3 && a[3].len >= 16 {
        let n = if a[3].len > 32 { 32 } else { a[3].len };
        for i in n { secret_buf[i] = a[3][i]; }
        secret_len = n;
    } else {
        guard random_bytes(secret_buf[..]) else { abort("random_bytes failed"); }
    }
    let secret = secret_buf[..secret_len];

    var db = db_connect(db_path,
        "CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL);");
    var metrics = honk::metrics_new();

    print("auth_ssr listening on port ", port);
    flush_stdout();
    honk::listen(port) { app =>
        metrics.metrics_begin(app);
        app.propagate_trace();

        app.get("/health", "ok");
        app.get("/metrics") { app.metrics_endpoint(metrics, "auth_ssr"); };

        app.get("/") {
            let _, authed = app.signed_cookie("sid", secret);
            app.redirect(if authed { "/dashboard" } else { "/login" });
        };

        app.get("/login") { render_auth_form(app, 200, "Log in", "/login", ""); };
        app.get("/register") { render_auth_form(app, 200, "Register", "/register", ""); };

        app.post("/register") {
            if !csrf_origin_ok(app) {
                app.text(403, "Forbidden (CSRF origin mismatch)");
            } else {
                let email, eok = app.form("email");
                let pw, pok = app.form("password");
                if !eok || !pok || email.len < 3 || email.len > 120 || pw.len < 8 || pw.len > 128 {
                    render_auth_form(app, 400, "Register", "/register", "Valid email and 8+ char password required.");
                } else {
                    let phc, hok = app.pw_hash(pw);
                    if !hok {
                        app.text(500, "Password hashing failed");
                    } else if !db_create_user(db, email, phc) {
                        render_auth_form(app, 409, "Register", "/register", "Account already exists.");
                    } else {
                        app.set_signed_cookie("sid", email, secret);
                        app.redirect("/dashboard");
                    }
                }
            }
        };

        app.post("/login") {
            if !csrf_origin_ok(app) {
                app.text(403, "Forbidden (CSRF origin mismatch)");
            } else {
                let email, eok = app.form("email");
                let pw, pok = app.form("password");
                var ok_login = false;
                if eok && pok {
                    var hbuf: u8[>..] = [];
                    let stored, found = db_find_hash(db, email, hbuf);
                    if found && honk::pw_verify(pw, stored) {
                        ok_login = true;
                    }
                }
                if !ok_login {
                    render_auth_form(app, 401, "Log in", "/login", "Invalid email or password.");
                } else {
                    app.set_signed_cookie("sid", email, secret);
                    app.redirect("/dashboard");
                }
            }
        };

        app.get("/dashboard") {
            let user, authed = app.signed_cookie("sid", secret);
            if !authed {
                app.redirect("/login");
            } else {
                page_shell(app, 200, "Dashboard") { h =>
                    h.tag("p") { h.text("Signed in as: "); h.tag("strong", user); };
                    h.tag("form") {
                        h.attr("method", "POST");
                        h.attr("action", "/logout");
                        h.tag("button") { h.attr("type", "submit"); h.text("Log out"); };
                    };
                };
            }
        };

        app.post("/logout") {
            if !csrf_origin_ok(app) {
                app.text(403, "Forbidden (CSRF origin mismatch)");
            } else {
                app.set_cookie("sid", "", "Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
                app.redirect("/login");
            }
        };

        app.after() { metrics.metrics_record(app); };
    };
    db_close(db);
    db_shutdown();
}
