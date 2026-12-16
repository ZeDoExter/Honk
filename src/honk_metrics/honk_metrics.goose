// honk_metrics.goose -- opt-in Prometheus `/metrics` + W3C `traceparent` (`honk::`).
//
// Opt-in submodule (`import honk.src.honk_metrics.honk_metrics;`): 100% pure Goose,
// zero C dependencies, zero per-request heap allocations, and zero bytes compiled
// into binaries that do not import it.
//
// Usage:
//   var m = honk::metrics_new();
//   honk::listen(18080) { app =>
//       m.metrics_begin(app);
//       app.get("/metrics") { app.metrics_endpoint(m); };
//       app.get("/ping") { app.ok(app.trace_id()); };
//       app.after() { m.metrics_record(app); };
//   };

namespace honk;

import std;
import os;
import json;
import src.honk_net.honk_net;
import src.honk_ctx.honk_ctx;

// --- W3C Trace Context (`traceparent` Level 1) ---

fn tp_is_hex_lower(ch: u8) -> bool {
    return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
}

fn tp_hex_val(ch: u8) -> u8 {
    if ch >= '0' && ch <= '9' { return ch - '0'; }
    return ch - 'a' + 10;
}

fn tp_all_zero(s: const u8[:]) -> bool {
    for ch in s {
        if ch != '0' { return false; }
    }
    return true;
}

fn tp_append_hex_rand(out: u8[>..]&, nbytes: i64) {
    var raw: u8[16] = [0; 16];
    let n = if nbytes > 16 { 16 } else { nbytes };
    if !random_bytes(raw[..n]) {
        // Fallback: monotonic clock + worker id (never all-zero).
        var v: u64 = (honk_now_ns() as! u64) ^ ((honk_worker_id() as! u64) << 48) ^ 0x9e3779b97f4a7c15;
        for i in n {
            v = v * 6364136223846793005 + 1442695040888963407;
            raw[i] = ((v >> 56) & 0xff) as! u8;
        }
    }
    var nonzero = false;
    for i in n {
        if raw[i] != 0 { nonzero = true; break; }
    }
    if !nonzero { raw[n - 1] = 1; }
    let hx = "0123456789abcdef";
    for i in n {
        let b = raw[i];
        out.push(hx[((b >> 4) & 15) as! i64]);
        out.push(hx[(b & 15) as! i64]);
    }
}

// Parse a W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`).
// Returns `(trace_id, parent_id, flags, ok)` as zero-copy slices.
// Rejects version `ff`, non-lowercase hex, wrong length, and all-zero IDs.
fn parse_traceparent(hdr: const u8[:]) -> const u8[:], const u8[:], u8, bool {
    if hdr.len != 55 { return "", "", 0, false; }
    if hdr[0] != '0' || hdr[1] != '0' || hdr[2] != '-' || hdr[35] != '-' || hdr[52] != '-' {
        return "", "", 0, false;
    }
    let tid = hdr[3..35];
    let pid = hdr[36..52];
    for ch in tid { if !tp_is_hex_lower(ch) { return "", "", 0, false; } }
    for ch in pid { if !tp_is_hex_lower(ch) { return "", "", 0, false; } }
    if !tp_is_hex_lower(hdr[53]) || !tp_is_hex_lower(hdr[54]) {
        return "", "", 0, false;
    }
    if tp_all_zero(tid) || tp_all_zero(pid) {
        return "", "", 0, false;
    }
    let flags = (tp_hex_val(hdr[53]) << 4) | tp_hex_val(hdr[54]);
    return tid, pid, flags, true;
}

// Extract the 32-hex W3C `trace-id` from incoming `traceparent`, or generate a
// fresh CSPRNG 16-byte trace ID into `app.tmp` when absent or malformed.
inline fn trace_id(app: Ctx&) -> const u8[:] {
    let tp, has_tp = app.header("traceparent");
    if has_tp {
        let tid, _, _, ok = parse_traceparent(tp);
        if ok { return tid; }
    }
    let start = app.tmp.len;
    tp_append_hex_rand(app.tmp, 16);
    return app.tmp[start..];
}

// Format a child W3C `traceparent` (`00-<trace_id>-<new_span_id>-<flags>`) into
// `out` for outbound microservice propagation (e.g. `honk_http::http_get`).
fn traceparent_next(app: Ctx&, out: u8[>..]&) -> const u8[:] {
    let start = out.len;
    out.append("00-");
    let tp, has_tp = app.header("traceparent");
    var flags: u8 = 1; // sampled
    var used_incoming = false;
    if has_tp {
        let tid, _, f, ok = parse_traceparent(tp);
        if ok {
            out.append(tid);
            flags = f;
            used_incoming = true;
        }
    }
    if !used_incoming {
        tp_append_hex_rand(out, 16);
    }
    out.push('-');
    tp_append_hex_rand(out, 8);
    out.push('-');
    let hx = "0123456789abcdef";
    out.push(hx[((flags >> 4) & 15) as! i64]);
    out.push(hx[(flags & 15) as! i64]);
    return out[start..];
}

// Attach a child W3C `traceparent` response header on `app` and return its value.
inline fn propagate_trace(app: Ctx&) -> const u8[:] {
    let val = traceparent_next(app, app.tmp);
    app.set_header("traceparent", val);
    return val;
}

// --- Prometheus Text Exposition Format 0.0.4 (zero heap allocs on hot path) ---

// 12 finite upper bounds in nanoseconds + index 12 for +Inf:
// 0.5ms, 1ms, 5ms, 10ms, 25ms, 50ms, 100ms, 250ms, 500ms, 1s, 2.5s, 5s.
const METRICS_NBUCKETS: i64 = 13;

struct Metrics {
    req_2xx: i64,
    req_3xx: i64,
    req_4xx: i64,
    req_5xx: i64,
    req_other: i64,
    dur_count: i64,
    dur_sum_ns: i64,
    buckets: i64[13],
    use_shm: bool,
}

fn metrics_new() -> Metrics {
    return Metrics {
        req_2xx: 0, req_3xx: 0, req_4xx: 0, req_5xx: 0, req_other: 0,
        dur_count: 0, dur_sum_ns: 0,
        buckets: [0; 13],
        use_shm: false,
    };
}

// Start per-request latency timer (idempotent with `app.server_timing()`).
inline fn metrics_begin(m: Metrics&, app: Ctx&) {
    if app.fd >= 0 { m.use_shm = true; }
    if app.t0_ns == 0 {
        app.t0_ns = honk_now_ns();
    }
}

fn metrics_bucket_idx(dur_ns: i64) -> i64 {
    if dur_ns <= 500000 { return 0; }      // 0.0005s
    if dur_ns <= 1000000 { return 1; }     // 0.001s
    if dur_ns <= 5000000 { return 2; }     // 0.005s
    if dur_ns <= 10000000 { return 3; }    // 0.01s
    if dur_ns <= 25000000 { return 4; }    // 0.025s
    if dur_ns <= 50000000 { return 5; }    // 0.05s
    if dur_ns <= 100000000 { return 6; }   // 0.1s
    if dur_ns <= 250000000 { return 7; }   // 0.25s
    if dur_ns <= 500000000 { return 8; }   // 0.5s
    if dur_ns <= 1000000000 { return 9; }  // 1s
    if dur_ns <= 2500000000 { return 10; } // 2.5s
    if dur_ns <= 5000000000 { return 11; } // 5s
    return 12;                             // +Inf
}

fn metrics_record_raw(m: Metrics&, status: i64, dur_ns: i64) {
    if status >= 200 && status < 300 { m.req_2xx++; }
    else if status >= 300 && status < 400 { m.req_3xx++; }
    else if status >= 400 && status < 500 { m.req_4xx++; }
    else if status >= 500 && status < 600 { m.req_5xx++; }
    else { m.req_other++; }

    let d = if dur_ns > 0 { dur_ns } else { 0 };
    m.dur_count++;
    m.dur_sum_ns = m.dur_sum_ns + d;
    let b = metrics_bucket_idx(d);
    m.buckets[b]++;
}

// Record the finalized request status and duration (call inside `app.after() { ... }`).
inline fn metrics_record(m: Metrics&, app: Ctx&) {
    let dt = if app.t0_ns > 0 { honk_now_ns() - app.t0_ns } else { 0 };
    if app.fd >= 0 {
        m.use_shm = true;
        honk_shm_metrics_record(app.status, dt);
    } else {
        metrics_record_raw(m, app.status, dt);
    }
}

fn metrics_append_ns_sec(out: u8[>..]&, ns: i64) {
    let sec = ns / 1000000000;
    let rem = ns % 1000000000;
    format(out, sec);
    out.push('.');
    var div: i64 = 100000000;
    while div >= 1 {
        out.push(('0' + ((rem / div) % 10)) as! u8);
        div = div / 10;
    }
}

fn metrics_bucket_label(idx: i64) -> const u8[:] {
    if idx == 0 { return "0.0005"; }
    if idx == 1 { return "0.001"; }
    if idx == 2 { return "0.005"; }
    if idx == 3 { return "0.01"; }
    if idx == 4 { return "0.025"; }
    if idx == 5 { return "0.05"; }
    if idx == 6 { return "0.1"; }
    if idx == 7 { return "0.25"; }
    if idx == 8 { return "0.5"; }
    if idx == 9 { return "1"; }
    if idx == 10 { return "2.5"; }
    if idx == 11 { return "5"; }
    return "+Inf";
}

fn metrics_append_counter(out: u8[>..]&, pfx: const u8[:], cls: const u8[:], val: i64) {
    out.append(pfx);
    out.append("_requests_total{status_class=\"");
    out.append(cls);
    out.append("\"} ");
    format(out, val);
    out.push('\n');
}

// Render Prometheus text exposition format 0.0.4 into `out`.
fn metrics_render(m: Metrics&, out: u8[>..]&, prefix: const u8[:] = "honk") {
    let pfx = if prefix.len > 0 { prefix } else { "honk" };
    let r2 = if m.use_shm { honk_shm_req_class(2) } else { m.req_2xx };
    let r3 = if m.use_shm { honk_shm_req_class(3) } else { m.req_3xx };
    let r4 = if m.use_shm { honk_shm_req_class(4) } else { m.req_4xx };
    let r5 = if m.use_shm { honk_shm_req_class(5) } else { m.req_5xx };
    let ro = if m.use_shm { honk_shm_req_class(0) } else { m.req_other };
    let dsum = if m.use_shm { honk_shm_dur_sum_ns() } else { m.dur_sum_ns };
    let dcnt = if m.use_shm { honk_shm_dur_count() } else { m.dur_count };
    let aconns = if m.use_shm { honk_shm_active_conns() } else { honk_active_conns() as! i64 };
    let wcnt = if m.use_shm { honk_shm_workers_count() } else { 1 };
    let wrestarts = if m.use_shm { honk_shm_worker_restarts() } else { 0 };

    out.append("# HELP "); out.append(pfx); out.append("_requests_total Total HTTP requests by status class.\n");
    out.append("# TYPE "); out.append(pfx); out.append("_requests_total counter\n");
    metrics_append_counter(out, pfx, "2xx", r2);
    metrics_append_counter(out, pfx, "3xx", r3);
    metrics_append_counter(out, pfx, "4xx", r4);
    metrics_append_counter(out, pfx, "5xx", r5);
    if ro > 0 {
        metrics_append_counter(out, pfx, "other", ro);
    }

    out.append("# HELP "); out.append(pfx); out.append("_request_duration_seconds HTTP request latency histogram.\n");
    out.append("# TYPE "); out.append(pfx); out.append("_request_duration_seconds histogram\n");
    var cum: i64 = 0;
    for i in METRICS_NBUCKETS {
        let bv = if m.use_shm { honk_shm_bucket(i) } else { m.buckets[i] };
        cum = cum + bv;
        out.append(pfx);
        out.append("_request_duration_seconds_bucket{le=\"");
        out.append(metrics_bucket_label(i));
        out.append("\"} ");
        format(out, cum);
        out.push('\n');
    }
    out.append(pfx); out.append("_request_duration_seconds_sum ");
    metrics_append_ns_sec(out, dsum);
    out.push('\n');
    out.append(pfx); out.append("_request_duration_seconds_count ");
    format(out, dcnt);
    out.push('\n');

    out.append("# HELP "); out.append(pfx); out.append("_active_connections Current open connections across all workers.\n");
    out.append("# TYPE "); out.append(pfx); out.append("_active_connections gauge\n");
    out.append(pfx); out.append("_active_connections ");
    format(out, aconns);
    out.push('\n');

    out.append("# HELP "); out.append(pfx); out.append("_workers Number of worker processes.\n");
    out.append("# TYPE "); out.append(pfx); out.append("_workers gauge\n");
    out.append(pfx); out.append("_workers ");
    format(out, wcnt);
    out.push('\n');

    out.append("# HELP "); out.append(pfx); out.append("_worker_restarts_total Total unexpected worker restarts by supervisor.\n");
    out.append("# TYPE "); out.append(pfx); out.append("_worker_restarts_total counter\n");
    out.append(pfx); out.append("_worker_restarts_total ");
    format(out, wrestarts);
    out.push('\n');
}

// Stage a `200 OK` Prometheus `/metrics` response straight into `app.res`.
inline fn metrics_endpoint(app: Ctx&, m: Metrics&, prefix: const u8[:] = "honk") {
    if app.fd >= 0 { m.use_shm = true; }
    let start = app.res.len;
    metrics_render(m, app.res, prefix);
    app.status = 200;
    app.ctype = "text/plain; version=0.0.4; charset=utf-8";
    app.resp_body = app.res[start..];
    app.responded = true;
}

// --- OTLP / Structured Trace Span Helpers (zero heap allocs) ---

// Format a standard OTLP/HTTP JSON `resourceSpans` payload ready to POST to
// an OpenTelemetry Collector `/v1/traces` endpoint (zero heap allocations).
fn otel_otlp_span_json(out: u8[>..]&, service: const u8[:], span_name: const u8[:],
                       trace_id: const u8[:], span_id: const u8[:], parent_id: const u8[:],
                       status_code: i64, start_ns: i64, end_ns: i64) -> const u8[:] {
    let start = out.len;
    let s_ns = if start_ns >= 0 { start_ns } else { 0 };
    let e_ns = if end_ns >= s_ns { end_ns } else { s_ns };
    let otel_code: i64 = if status_code >= 500 { 2 } else { 1 };

    out.append("{\"resourceSpans\":[{\"resource\":{\"attributes\":[{\"key\":\"service.name\",\"value\":{\"stringValue\":");
    json::format_string(out, service);
    out.append("}}]},\"scopeSpans\":[{\"scope\":{\"name\":\"honk\"},\"spans\":[{\"traceId\":");
    json::format_string(out, trace_id);
    out.append(",\"spanId\":");
    json::format_string(out, span_id);
    if parent_id.len > 0 {
        out.append(",\"parentSpanId\":");
        json::format_string(out, parent_id);
    }
    out.append(",\"name\":");
    json::format_string(out, span_name);
    out.append(",\"kind\":2,\"startTimeUnixNano\":\"");
    format(out, s_ns);
    out.append("\",\"endTimeUnixNano\":\"");
    format(out, e_ns);
    out.append("\",\"attributes\":[{\"key\":\"http.response.status_code\",\"value\":{\"intValue\":\"");
    format(out, status_code);
    out.append("\"}}],\"status\":{\"code\":");
    json::format_int(out, otel_code);
    out.append("}}]}]}]}");
    return out[start..];
}

// Emit a single-write OTel-compatible NDJSON span via `honk_log_line`.
// Call inside `app.after() { app.span_log("svc", "GET /route"); };`.
inline fn span_log(app: Ctx&, service_name: const u8[:], route_name: const u8[:]) {
    var line: u8[>..] = [];
    var tid_buf: u8[>..] = [];
    var sid_buf: u8[>..] = [];
    var pid_buf: u8[>..] = [];
    let tp, has_tp = app.header("traceparent");
    if has_tp {
        let ptid, ppid, _, ok = parse_traceparent(tp);
        if ok {
            tid_buf.append(ptid);
            pid_buf.append(ppid);
        }
    }
    if tid_buf.len == 0 {
        tp_append_hex_rand(tid_buf, 16);
    }
    tp_append_hex_rand(sid_buf, 8);
    let now_ns = honk_now_ns();
    let dur_ns = if app.t0_ns > 0 && now_ns >= app.t0_ns { now_ns - app.t0_ns } else { 0 };
    let unix_s = honk_unix_sec();
    let end_unix_ns = unix_s * 1000000000;
    let start_unix_ns = if end_unix_ns >= dur_ns { end_unix_ns - dur_ns } else { 0 };

    line.push('{');
    json::format_key(line, "ts"); json::format_int(line, unix_s);
    line.push(',');
    json::format_key(line, "service"); json::format_string(line, service_name);
    line.push(',');
    json::format_key(line, "name"); json::format_string(line, route_name);
    line.push(',');
    json::format_key(line, "trace_id"); json::format_string(line, tid_buf[..]);
    line.push(',');
    json::format_key(line, "span_id"); json::format_string(line, sid_buf[..]);
    if pid_buf.len > 0 {
        line.push(',');
        json::format_key(line, "parent_span_id"); json::format_string(line, pid_buf[..]);
    }
    line.push(',');
    json::format_key(line, "method"); json::format_string(line, app.method);
    line.push(',');
    json::format_key(line, "path"); json::format_string(line, app.path);
    line.push(',');
    json::format_key(line, "status"); json::format_int(line, app.status);
    line.push(',');
    json::format_key(line, "start_ns"); json::format_int(line, start_unix_ns);
    line.push(',');
    json::format_key(line, "end_ns"); json::format_int(line, end_unix_ns);
    line.push(',');
    json::format_key(line, "dur_ns"); json::format_int(line, dur_ns);
    line.push(',');
    json::format_key(line, "worker"); json::format_int(line, honk_worker_id());
    line.append("}\n");
    honk_log_line(line);
}
