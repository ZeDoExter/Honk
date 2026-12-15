// honk_otlp.goose -- opt-in OTLP/HTTP JSON span exporter with batching + sampling.
//
// Declared beside honk_otlp.build so apps need no .build file of their own:
//   import honk from "..";
//   import honk_http from "../http";
//   import honk_otlp from "../otlp";
//
// Fixed-capacity batches (zero heap allocations) are formatted as an OTLP/HTTP
// `resourceSpans` JSON payload and POSTed to a collector (`/v1/traces`).

namespace honk_otlp;

import std;
import json;
import honk from "..";
import honk_http from "../http";

const OTLP_MAX_SPANS: i64 = 16;
const OTLP_SPANS_CAP: i64 = 8192;

struct OtlpBatch {
    service_buf: u8[64],
    service_len: i64,
    spans_buf: u8[8192],
    spans_len: i64,
    count: i64,
    seen: i64,
    sample_every: i64,
    dropped: i64,
}

fn otlp_new(service: const u8[:], sample_every: i64 = 1) -> OtlpBatch {
    var b = OtlpBatch {
        service_buf: [0; 64],
        service_len: 0,
        spans_buf: [0; 8192],
        spans_len: 0,
        count: 0,
        seen: 0,
        sample_every: if sample_every < 1 { 1 } else { sample_every },
        dropped: 0,
    };
    let n = if service.len > 64 { 64 } else { service.len };
    for i in n { b.service_buf[i] = service[i]; }
    b.service_len = n;
    return b;
}

// Deterministic 1-in-N sampling (the first span of every N is kept).
fn otlp_sampled(b: OtlpBatch&) -> bool {
    b.seen++;
    if b.sample_every <= 1 { return true; }
    return (b.seen % b.sample_every) == 1;
}

// Append one span. Returns false when sampled out or the batch is full
// (`dropped` counts the latter).
fn otlp_add(b: OtlpBatch&, name: const u8[:], trace_id: const u8[:], span_id: const u8[:],
            parent_id: const u8[:], status: i64, start_ms: i64, end_ms: i64) -> bool {
    if !otlp_sampled(b) { return false; }
    if b.count >= OTLP_MAX_SPANS { b.dropped++; return false; }

    let start_ns = start_ms * 1000000;
    let end_ns = if end_ms >= start_ms { end_ms * 1000000 } else { start_ns };
    var s: u8[>..] = [];
    if b.count > 0 { s.push(','); }
    s.append("{\"traceId\":");
    json::format_string(s, trace_id);
    s.append(",\"spanId\":");
    json::format_string(s, span_id);
    if parent_id.len > 0 {
        s.append(",\"parentSpanId\":");
        json::format_string(s, parent_id);
    }
    s.append(",\"name\":");
    json::format_string(s, name);
    s.append(",\"kind\":2,\"startTimeUnixNano\":\"");
    format(s, start_ns);
    s.append("\",\"endTimeUnixNano\":\"");
    format(s, end_ns);
    s.append("\",\"attributes\":[{\"key\":\"http.response.status_code\",\"value\":{\"intValue\":\"");
    format(s, status);
    s.append("\"}}],\"status\":{\"code\":");
    format(s, if status >= 500 { 2 } else { 1 });
    s.push('}');
    s.push('}');

    if b.spans_len + s.len > OTLP_SPANS_CAP { b.dropped++; return false; }
    for i in s.len { b.spans_buf[b.spans_len + i] = s[i]; }
    b.spans_len += s.len;
    b.count++;
    return true;
}

// Format the current batch as an OTLP/HTTP JSON payload.
fn otlp_payload(b: OtlpBatch&, out: u8[>..]&) -> const u8[:] {
    let start = out.len;
    out.append("{\"resourceSpans\":[{\"resource\":{\"attributes\":[{\"key\":\"service.name\",\"value\":{\"stringValue\":");
    json::format_string(out, b.service_buf[..b.service_len]);
    out.append("}}]},\"scopeSpans\":[{\"scope\":{\"name\":\"honk\"},\"spans\":[");
    out.append(b.spans_buf[..b.spans_len]);
    out.append("]}]}]}");
    return out[start..];
}

fn otlp_reset(b: OtlpBatch&) {
    b.spans_len = 0;
    b.count = 0;
}

// POST the batch to an OTLP/HTTP collector (e.g. `http://localhost:4318/v1/traces`)
// and reset it. Sampling history is kept across flushes.
fn otlp_export(b: OtlpBatch&, url: const u8[:], ca_file: const u8[:] = "",
               timeout_ms: i32 = 5000) -> bool {
    var payload: u8[>..] = [];
    let _ = otlp_payload(b, payload);
    var out: u8[>..] = [];
    let r, ok = honk_http::http_post(url, payload[..], "application/json", out,
                                    "", timeout_ms, ca_file);
    otlp_reset(b);
    return ok && r.status >= 200 && r.status < 300;
}
