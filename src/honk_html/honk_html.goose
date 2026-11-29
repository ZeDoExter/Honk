// honk_html.goose -- opt-in XSS-safe streaming HTML builder (`honk::` namespace).
//
// Opt-in submodule (`import honk.src.honk_html.honk_html;`): 100% pure Goose,
// zero C dependencies, zero per-request heap allocations, and zero bytes
// compiled into binaries that do not import it.
//
// Streams directly into `app.res` (or any caller-owned `u8[>..]`) using native
// Goose `if`/`for` control flow — matching `app.json()` / `JWriter`:
//   app.html() { h =>
//       h.doctype();
//       h.tag("html") {
//           h.tag("body") {
//               h.tag("h1", user_title);
//               h.tag("a") { h.attr_url("href", user_url); h.text("Visit"); };
//               h.void("br");
//           };
//       };
//   };
//
// Trust boundary: tag and attribute *names* are trusted developer literals;
// text, attribute values, URLs (`attr_url`), and comments are untrusted input.

namespace honk;

import std;
import json;
import src.honk_ctx.honk_ctx;

// Escape HTML metacharacters (`& < > " '`) into `out` using chunked slice
// copies for clean runs (zero heap allocations).
fn escape_html(out: u8[>..]&, s: const u8[:]) {
    var seg: i64 = 0;
    var i: i64 = 0;
    while i < s.len {
        let ch = s[i];
        if ch == '&' || ch == '<' || ch == '>' || ch == '"' || ch == '\'' {
            if i > seg { out.append(s[seg..i]); }
            if ch == '&' { out.append("&amp;"); }
            else if ch == '<' { out.append("&lt;"); }
            else if ch == '>' { out.append("&gt;"); }
            else if ch == '"' { out.append("&quot;"); }
            else { out.append("&#39;"); }
            seg = i + 1;
        }
        i++;
    }
    if seg < s.len { out.append(s[seg..]); }
}

// Trim leading and trailing ASCII C0 controls + space (<= 0x20).
fn html_trim_ctrl(s: const u8[:]) -> const u8[:] {
    var lo: i64 = 0;
    var hi = s.len;
    while lo < hi && s[lo] <= 0x20 { lo++; }
    while hi > lo && s[hi - 1] <= 0x20 { hi--; }
    return s[lo..hi];
}

// Case-insensitive ASCII equality against a lowercase literal `lit`.
fn html_eq_ci(s: const u8[:], lit: const u8[:]) -> bool {
    if s.len != lit.len { return false; }
    for i in s.len {
        var c = s[i];
        if c >= 'A' && c <= 'Z' { c = c + 32; }
        if c != lit[i] { return false; }
    }
    return true;
}

// True when `url` is safe for href/src/action attributes: empty, relative
// (`/`, `./`, `../`, `?`, `#`, or no `:` before `/`/`?`/`#`), or an allowlisted
// scheme (`http:`, `https:`, `mailto:`, `tel:`, case-insensitive). Rejects
// embedded ASCII control chars before the scheme delimiter (`java\tscript:`).
fn is_safe_url(url: const u8[:]) -> bool {
    let s = html_trim_ctrl(url);
    if s.len == 0 { return true; }
    var i: i64 = 0;
    while i < s.len {
        let ch = s[i];
        if ch < 0x20 || ch == 0x7f { return false; }
        if ch == '/' || ch == '?' || ch == '#' { return true; }
        if ch == ':' {
            let scheme = s[..i];
            return html_eq_ci(scheme, "http")
                || html_eq_ci(scheme, "https")
                || html_eq_ci(scheme, "mailto")
                || html_eq_ci(scheme, "tel");
        }
        i++;
    }
    return true;
}

// Streaming HTML writer over a caller-owned buffer (typically `app.res`).
struct Html {
    out: u8[>..]&,
    in_open_tag: bool,
}

inline fn close_open(h: Html&) {
    if h.in_open_tag {
        h.out.push('>');
        h.in_open_tag = false;
    }
}

// Emit `<!DOCTYPE html>` (closes any currently open tag first).
inline fn doctype(h: Html&) {
    close_open(h);
    h.out.append("<!DOCTYPE html>");
}

// Open an element, run its attribute + child block, close `>` and `</name>`.
inline fn tag<F>(h: Html&, name: const u8[:]) {
    close_open(h);
    h.out.push('<');
    h.out.append(name);
    h.in_open_tag = true;
    F();
    close_open(h);
    h.out.append("</");
    h.out.append(name);
    h.out.push('>');
}

// One-line leaf element with escaped text content: `h.tag("h1", title);`.
inline fn tag(h: Html&, name: const u8[:], content: const u8[:]) {
    close_open(h);
    h.out.push('<');
    h.out.append(name);
    h.out.push('>');
    escape_html(h.out, content);
    h.out.append("</");
    h.out.append(name);
    h.out.push('>');
}

// Void element with attributes (`<input ...>`, `<meta ...>`), no closing tag.
inline fn void<F>(h: Html&, name: const u8[:]) {
    close_open(h);
    h.out.push('<');
    h.out.append(name);
    h.in_open_tag = true;
    F();
    close_open(h);
}

// One-line void element without attributes (`h.void("br");`, `h.void("hr");`).
inline fn void(h: Html&, name: const u8[:]) {
    close_open(h);
    h.out.push('<');
    h.out.append(name);
    h.out.push('>');
}

// Escaped double-quoted attribute (` key="escaped"`). Must be called before
// any child content inside an open `tag` or `void` block.
inline fn attr(h: Html&, name: const u8[:], val: const u8[:]) {
    assert(h.in_open_tag);
    if !h.in_open_tag { return; }
    h.out.push(' ');
    h.out.append(name);
    h.out.append("=\"");
    escape_html(h.out, val);
    h.out.push('"');
}

// Integer attribute (` key="42"`).
inline fn attr(h: Html&, name: const u8[:], val: i64) {
    assert(h.in_open_tag);
    if !h.in_open_tag { return; }
    h.out.push(' ');
    h.out.append(name);
    h.out.append("=\"");
    json::format_int(h.out, val);
    h.out.push('"');
}

// URL-sanitized attribute (`href`, `src`, `action`). Trims ASCII controls/space,
// allows relative URLs and `http:`/`https:`/`mailto:`/`tel:`, replaces unsafe
// schemes (`javascript:`, `vbscript:`, `data:`, ...) with `"#"`, then escapes.
inline fn attr_url(h: Html&, name: const u8[:], url: const u8[:]) {
    assert(h.in_open_tag);
    if !h.in_open_tag { return; }
    h.out.push(' ');
    h.out.append(name);
    h.out.append("=\"");
    let trimmed = html_trim_ctrl(url);
    if is_safe_url(trimmed) {
        escape_html(h.out, trimmed);
    } else {
        h.out.push('#');
    }
    h.out.push('"');
}

// Boolean attribute (` disabled`, ` checked`, ` required`).
inline fn flag(h: Html&, name: const u8[:]) {
    assert(h.in_open_tag);
    if !h.in_open_tag { return; }
    h.out.push(' ');
    h.out.append(name);
}

// Conditional boolean attribute: emits ` name` only when `cond` is true.
inline fn flag(h: Html&, name: const u8[:], cond: bool) {
    assert(h.in_open_tag);
    if !h.in_open_tag || !cond { return; }
    h.out.push(' ');
    h.out.append(name);
}

// Escaped text node (overloaded for `const u8[:]`, `i64`, `f64`, `bool`).
inline fn text(h: Html&, s: const u8[:]) {
    close_open(h);
    escape_html(h.out, s);
}

inline fn text(h: Html&, val: i64) {
    close_open(h);
    json::format_int(h.out, val);
}

inline fn text(h: Html&, val: f64) {
    close_open(h);
    json::format_number(h.out, val);
}

inline fn text(h: Html&, val: bool) {
    close_open(h);
    json::format_bool(h.out, val);
}

// Unescaped HTML escape hatch (caller guarantees safety).
inline fn raw(h: Html&, s: const u8[:]) {
    close_open(h);
    h.out.append(s);
}

// HTML comment `<!-- ... -->` neutralized against `--`, leading `>`/`-`, and
// trailing `-` breakout (HTML5 §13.1.6).
fn comment(h: Html&, s: const u8[:]) {
    close_open(h);
    h.out.append("<!--");
    if s.len > 0 && (s[0] == '>' || s[0] == '-') {
        h.out.push(' ');
    }
    var prev_dash = false;
    for ch in s {
        if ch == '-' && prev_dash {
            h.out.push(' ');
        }
        h.out.push(ch);
        prev_dash = ch == '-';
    }
    if prev_dash {
        h.out.push(' ');
    }
    h.out.append("-->");
}

inline fn html_run<F>(w: Html&) {
    F(w);
    close_open(w);
}

// Render HTML into any caller-owned buffer (pairs cleanly with `html_gz`).
inline fn render_html<F>(out: u8[>..]&) {
    var w = Html { out: out, in_open_tag: false };
    html_run(w) { h => F(h); };
}

// Stream a `status` `text/html; charset=utf-8` response straight into `app.res`.
inline fn html<F>(app: Ctx&, status: i64) {
    var w = Html { out: app.res, in_open_tag: false };
    let start = app.res.len;
    html_run(w) { h => F(h); };
    app.status = status;
    app.ctype = "text/html; charset=utf-8";
    app.resp_body = app.res[start..];
    app.responded = true;
}

// Stream a `200 OK` `text/html; charset=utf-8` response straight into `app.res`.
inline fn html<F>(app: Ctx&) {
    var w = Html { out: app.res, in_open_tag: false };
    let start = app.res.len;
    html_run(w) { h => F(h); };
    app.status = 200;
    app.ctype = "text/html; charset=utf-8";
    app.resp_body = app.res[start..];
    app.responded = true;
}
