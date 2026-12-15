/* honk_h2.c -- opt-in RFC 9113 HTTP/2 + RFC 7541 HPACK codec for Honk `tls/`.
 *
 * Zero external dependencies (no libnghttp2-dev), zero bytes in plain-HTTP
 * binaries, LSan-clean shutdown. Supports:
 *  - RFC 9113 framing: SETTINGS, PING, WINDOW_UPDATE, HEADERS, CONTINUATION,
 *    DATA, PRIORITY, RST_STREAM, GOAWAY, PADDED frames.
 *  - RFC 7541 HPACK: all 61 static entries, dynamic table (FIFO eviction +
 *    size updates), integer prefix coding, and full Appendix B Huffman decode.
 *  - Multiplexed concurrent streams (up to 128) mapped onto Honk's existing
 *    pipelined HTTP/1.1 worker loop + flow-controlled DATA framing for large
 *    responses (including `static_dir` multi-chunk writes).
 */

#include "honk_h2.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern void honk_tls_arm_epollout(int32_t fd);

/* RFC 9113 frame types & flags */
#define H2_FT_DATA          0x00
#define H2_FT_HEADERS       0x01
#define H2_FT_PRIORITY      0x02
#define H2_FT_RST_STREAM    0x03
#define H2_FT_SETTINGS      0x04
#define H2_FT_PING          0x06
#define H2_FT_GOAWAY        0x07
#define H2_FT_WINDOW_UPDATE 0x08
#define H2_FT_CONTINUATION  0x09

#define H2_FL_ACK           0x01
#define H2_FL_END_STREAM    0x01
#define H2_FL_END_HEADERS   0x04
#define H2_FL_PADDED        0x08
#define H2_FL_PRIORITY      0x20

/* RFC 9113 error codes */
#define H2_ERR_NO_ERROR            0x0
#define H2_ERR_PROTOCOL_ERROR      0x1
#define H2_ERR_FLOW_CONTROL_ERROR  0x3
#define H2_ERR_FRAME_SIZE_ERROR    0x6
#define H2_ERR_COMPRESSION_ERROR   0x9
#define H2_ERR_ENHANCE_YOUR_CALM   0xb

/* Limits */
#define H2_PREFACE_LEN            24
#define H2_LOCAL_MAX_STREAMS      128
#define H2_LOCAL_MAX_FRAME_SIZE   16384
#define H2_LOCAL_HEADER_TBL_SIZE  4096
#define H2_MAX_HDR_BLOCK          65536
#define H2_MAX_BODY_SIZE          1048576
#define H2_MAX_TX_BACKLOG         (4 * 1024 * 1024)
#define H2_MAX_DYN_ENTRIES        256
#define H2_MAX_PENDING_RESPS      256

static const uint8_t H2_PREFACE[H2_PREFACE_LEN] =
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/* --- Dynamic byte buffer helper --- */

typedef struct {
    uint8_t *data;
    size_t len;
    size_t off;
    size_t cap;
} h2_buf_t;

static void h2_buf_free(h2_buf_t *b) {
    free(b->data);
    b->data = NULL;
    b->len = b->off = b->cap = 0;
}

static int h2_buf_reserve(h2_buf_t *b, size_t add) {
    if (b->off > 0 && b->off == b->len) {
        b->off = b->len = 0;
    } else if (b->off > 0 && b->off >= 8192 && b->off * 2 >= b->cap) {
        size_t rem = b->len - b->off;
        memmove(b->data, b->data + b->off, rem);
        b->off = 0;
        b->len = rem;
    }
    if (b->len + add <= b->cap) return 0;
    size_t ncap = b->cap ? b->cap * 2 : 4096;
    while (ncap < b->len + add) ncap *= 2;
    uint8_t *nd = (uint8_t *)realloc(b->data, ncap);
    if (!nd) return -1;
    b->data = nd;
    b->cap = ncap;
    return 0;
}

static int h2_buf_append(h2_buf_t *b, const void *src, size_t n) {
    if (n == 0) return 0;
    if (h2_buf_reserve(b, n) < 0) return -1;
    memcpy(b->data + b->len, src, n);
    b->len += n;
    return 0;
}

static int h2_buf_push(h2_buf_t *b, uint8_t ch) {
    if (h2_buf_reserve(b, 1) < 0) return -1;
    b->data[b->len++] = ch;
    return 0;
}

static int h2_buf_append_str(h2_buf_t *b, const char *s) {
    return h2_buf_append(b, s, strlen(s));
}

/* --- RFC 7541 Appendix B Canonical Huffman Decoder --- */

static const uint8_t HPACK_HUFF_LENS[257] = {
    13,23,28,28,28,28,28,28,28,24,30,28,28,30,28,28,
    28,28,28,28,28,28,30,28,28,28,28,28,28,28,28,28,
     6,10,10,12,13, 6, 8,11,10,10, 8,11, 8, 6, 6, 6,
     5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8,15, 6,12,10,
    13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
     7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8,13,19,13,14, 6,
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
     6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7,15,11,14,13,28,
    20,22,20,20,22,22,22,23,22,23,23,23,23,23,24,23,
    24,24,22,23,24,23,23,23,23,21,22,23,22,23,23,24,
    22,21,20,22,22,23,23,21,23,22,22,24,21,22,23,23,
    21,21,22,21,23,22,23,23,20,22,22,22,23,22,22,23,
    26,26,20,19,22,23,22,25,26,26,26,27,27,26,24,25,
    19,21,26,27,27,26,27,24,21,21,26,26,28,27,27,27,
    20,24,20,21,22,21,21,23,22,22,25,25,24,24,26,23,
    26,27,26,26,27,27,27,27,27,28,27,27,27,27,27,26,
    30
};

static int g_huff_ready = 0;
static uint32_t g_huff_first_code[31];
static uint16_t g_huff_count[31];
static uint16_t g_huff_offset[31];
static uint16_t g_huff_syms[257];

static void hpack_huff_init(void) {
    if (g_huff_ready) return;
    memset(g_huff_count, 0, sizeof(g_huff_count));
    for (int s = 0; s < 257; s++) {
        g_huff_count[HPACK_HUFF_LENS[s]]++;
    }
    uint16_t off = 0;
    uint32_t code = 0;
    for (int l = 1; l <= 30; l++) {
        code <<= 1;
        g_huff_first_code[l] = code;
        g_huff_offset[l] = off;
        off = (uint16_t)(off + g_huff_count[l]);
        code += g_huff_count[l];
    }
    uint16_t pos[31];
    memcpy(pos, g_huff_offset, sizeof(pos));
    for (int s = 0; s < 257; s++) {
        int l = HPACK_HUFF_LENS[s];
        g_huff_syms[pos[l]++] = (uint16_t)s;
    }
    g_huff_ready = 1;
}

static int hpack_huff_decode(const uint8_t *in, size_t in_len, h2_buf_t *out, size_t max_out) {
    hpack_huff_init();
    uint32_t code = 0;
    int blen = 0;
    for (size_t i = 0; i < in_len; i++) {
        uint8_t byte = in[i];
        for (int b = 7; b >= 0; b--) {
            code = (code << 1) | ((uint32_t)(byte >> b) & 1u);
            blen++;
            if (blen > 30) return -1;
            uint16_t cnt = g_huff_count[blen];
            if (cnt > 0) {
                uint32_t fc = g_huff_first_code[blen];
                if (code >= fc && code - fc < cnt) {
                    uint16_t sym = g_huff_syms[g_huff_offset[blen] + (code - fc)];
                    if (sym == 256) return -1; /* EOS symbol forbidden in stream (RFC 7541 §5.2) */
                    if (out->len >= max_out) return -1;
                    if (h2_buf_push(out, (uint8_t)sym) < 0) return -1;
                    code = 0;
                    blen = 0;
                }
            }
        }
    }
    /* Remaining padding must be <= 7 bits and all 1s (prefix of EOS). */
    if (blen > 7) return -1;
    if (blen > 0 && code != ((1u << blen) - 1u)) return -1;
    return 0;
}

/* --- RFC 7541 Appendix A Static Table (indices 1..61) --- */

typedef struct {
    const char *name;
    const char *val;
} hpack_kv_t;

static const hpack_kv_t HPACK_STATIC[62] = {
    { "", "" },
    { ":authority", "" },
    { ":method", "GET" },
    { ":method", "POST" },
    { ":path", "/" },
    { ":path", "/index.html" },
    { ":scheme", "http" },
    { ":scheme", "https" },
    { ":status", "200" },
    { ":status", "204" },
    { ":status", "206" },
    { ":status", "304" },
    { ":status", "400" },
    { ":status", "404" },
    { ":status", "500" },
    { "accept-charset", "" },
    { "accept-encoding", "gzip, deflate" },
    { "accept-language", "" },
    { "accept-ranges", "" },
    { "accept", "" },
    { "access-control-allow-origin", "" },
    { "age", "" },
    { "allow", "" },
    { "authorization", "" },
    { "cache-control", "" },
    { "content-disposition", "" },
    { "content-encoding", "" },
    { "content-language", "" },
    { "content-length", "" },
    { "content-location", "" },
    { "content-range", "" },
    { "content-type", "" },
    { "cookie", "" },
    { "date", "" },
    { "etag", "" },
    { "expect", "" },
    { "expires", "" },
    { "from", "" },
    { "host", "" },
    { "if-match", "" },
    { "if-modified-since", "" },
    { "if-none-match", "" },
    { "if-range", "" },
    { "if-unmodified-since", "" },
    { "last-modified", "" },
    { "link", "" },
    { "location", "" },
    { "max-forwards", "" },
    { "proxy-authenticate", "" },
    { "proxy-authorization", "" },
    { "range", "" },
    { "referer", "" },
    { "refresh", "" },
    { "retry-after", "" },
    { "server", "" },
    { "set-cookie", "" },
    { "strict-transport-security", "" },
    { "transfer-encoding", "" },
    { "user-agent", "" },
    { "vary", "" },
    { "via", "" },
    { "www-authenticate", "" },
};

/* --- Per-connection HPACK Dynamic Table --- */

typedef struct {
    char *name;
    size_t name_len;
    char *val;
    size_t val_len;
} hpack_dyn_entry_t;

typedef struct {
    hpack_dyn_entry_t entries[H2_MAX_DYN_ENTRIES];
    int head; /* index of newest entry (mod H2_MAX_DYN_ENTRIES) */
    int count;
    size_t size;
    size_t max_size;
} hpack_dyn_t;

static void hpack_dyn_evict_to(hpack_dyn_t *d, size_t target) {
    while (d->count > 0 && d->size > target) {
        int oldest = (d->head + d->count - 1) % H2_MAX_DYN_ENTRIES;
        hpack_dyn_entry_t *e = &d->entries[oldest];
        d->size -= e->name_len + e->val_len + 32;
        free(e->name);
        free(e->val);
        e->name = e->val = NULL;
        e->name_len = e->val_len = 0;
        d->count--;
    }
}

static void hpack_dyn_free(hpack_dyn_t *d) {
    hpack_dyn_evict_to(d, 0);
}

static int hpack_dyn_insert(hpack_dyn_t *d, const uint8_t *name, size_t nlen,
                            const uint8_t *val, size_t vlen) {
    size_t esize = nlen + vlen + 32;
    if (esize > d->max_size) {
        hpack_dyn_evict_to(d, 0);
        return 0;
    }
    hpack_dyn_evict_to(d, d->max_size - esize);
    if (d->count >= H2_MAX_DYN_ENTRIES) {
        int oldest = (d->head + d->count - 1) % H2_MAX_DYN_ENTRIES;
        hpack_dyn_entry_t *oe = &d->entries[oldest];
        d->size -= oe->name_len + oe->val_len + 32;
        free(oe->name);
        free(oe->val);
        oe->name = oe->val = NULL;
        d->count--;
    }
    int nhead = (d->head - 1 + H2_MAX_DYN_ENTRIES) % H2_MAX_DYN_ENTRIES;
    char *nc = (char *)malloc(nlen + 1);
    char *vc = (char *)malloc(vlen + 1);
    if (!nc || !vc) {
        free(nc);
        free(vc);
        return -1;
    }
    memcpy(nc, name, nlen);
    nc[nlen] = '\0';
    memcpy(vc, val, vlen);
    vc[vlen] = '\0';
    d->entries[nhead].name = nc;
    d->entries[nhead].name_len = nlen;
    d->entries[nhead].val = vc;
    d->entries[nhead].val_len = vlen;
    d->head = nhead;
    d->count++;
    d->size += esize;
    return 0;
}

static int hpack_lookup(const hpack_dyn_t *d, uint64_t idx,
                        const uint8_t **name, size_t *nlen,
                        const uint8_t **val, size_t *vlen) {
    if (idx == 0) return -1;
    if (idx <= 61) {
        *name = (const uint8_t *)HPACK_STATIC[idx].name;
        *nlen = strlen(HPACK_STATIC[idx].name);
        *val = (const uint8_t *)HPACK_STATIC[idx].val;
        *vlen = strlen(HPACK_STATIC[idx].val);
        return 0;
    }
    uint64_t di = idx - 62;
    if (di >= (uint64_t)d->count) return -1;
    int slot = (d->head + (int)di) % H2_MAX_DYN_ENTRIES;
    const hpack_dyn_entry_t *e = &d->entries[slot];
    *name = (const uint8_t *)e->name;
    *nlen = e->name_len;
    *val = (const uint8_t *)e->val;
    *vlen = e->val_len;
    return 0;
}

static int hpack_dec_int(const uint8_t *buf, size_t len, size_t *pos, int prefix_bits, uint64_t *out) {
    if (*pos >= len) return -1;
    uint64_t mask = (1ULL << prefix_bits) - 1ULL;
    uint64_t v = buf[(*pos)++] & mask;
    if (v < mask) {
        *out = v;
        return 0;
    }
    uint64_t m = 0;
    while (*pos < len) {
        uint8_t b = buf[(*pos)++];
        if (m >= 56) return -1;
        v += ((uint64_t)(b & 0x7f)) << m;
        m += 7;
        if ((b & 0x80) == 0) {
            *out = v;
            return 0;
        }
    }
    return -1;
}

static int hpack_dec_str(const uint8_t *buf, size_t len, size_t *pos, h2_buf_t *out, size_t max_str) {
    if (*pos >= len) return -1;
    int huff = (buf[*pos] & 0x80) != 0;
    uint64_t slen = 0;
    if (hpack_dec_int(buf, len, pos, 7, &slen) < 0) return -1;
    if (slen > len - *pos || slen > max_str) return -1;
    const uint8_t *raw = buf + *pos;
    *pos += (size_t)slen;
    out->len = out->off = 0;
    if (huff) {
        return hpack_huff_decode(raw, (size_t)slen, out, max_str);
    }
    return h2_buf_append(out, raw, (size_t)slen);
}

static int hpack_enc_int(h2_buf_t *out, uint8_t prefix_byte, int prefix_bits, uint64_t val) {
    uint64_t mask = (1ULL << prefix_bits) - 1ULL;
    if (val < mask) {
        return h2_buf_push(out, (uint8_t)(prefix_byte | (uint8_t)val));
    }
    if (h2_buf_push(out, (uint8_t)(prefix_byte | (uint8_t)mask)) < 0) return -1;
    val -= mask;
    while (val >= 128) {
        if (h2_buf_push(out, (uint8_t)((val & 0x7f) | 0x80)) < 0) return -1;
        val >>= 7;
    }
    return h2_buf_push(out, (uint8_t)val);
}

static int hpack_enc_str(h2_buf_t *out, const uint8_t *s, size_t len) {
    if (hpack_enc_int(out, 0x00, 7, len) < 0) return -1;
    return h2_buf_append(out, s, len);
}

static int hpack_static_name_idx(const uint8_t *name, size_t nlen) {
    for (int i = 15; i <= 61; i++) {
        if (strlen(HPACK_STATIC[i].name) == nlen &&
            memcmp(HPACK_STATIC[i].name, name, nlen) == 0) {
            return i;
        }
    }
    return 0;
}

/* --- Stream, response, and flow-control structs --- */

typedef struct {
    int active;
    uint32_t id;
    int headers_done;
    int end_stream;
    int is_head;
    int has_method;
    int has_path;
    int has_authority;
    int has_host;
    int has_cl;
    int has_cookie;
    int64_t peer_window_delta;
    char method[16];
    h2_buf_t hdr_block;
    h2_buf_t path;
    h2_buf_t authority;
    h2_buf_t reg_hdrs;
    h2_buf_t cookie_hdr;
    h2_buf_t body;
} h2_stream_t;

typedef struct {
    uint32_t stream_id;
    int is_head;
    int cancelled;
    int headers_parsed;
    int has_trailers;
    int trailers_sent;
    int64_t content_length;
    int64_t body_sent;
    int32_t peer_window;
    h2_buf_t h1_hdr_buf;
    h2_buf_t deferred_body;
    h2_buf_t trailer_block;
    int deferred_fin;
} h2_resp_t;

struct honk_h2_conn {
    void *ssl;
    int fd;
    honk_h2_raw_read_fn raw_read;
    honk_h2_raw_write_fn raw_write;

    int preface_done;
    int fatal;
    int peer_eof;
    uint32_t last_peer_sid;
    uint32_t expect_cont_sid;
    uint32_t peer_max_frame_size;
    int32_t peer_initial_window;
    int32_t peer_conn_window;

    h2_buf_t rx_buf;
    h2_buf_t tx_buf;
    h2_buf_t h1_in;
    hpack_dyn_t dyn;

    h2_stream_t *streams;
    int max_streams;

    h2_resp_t resps[H2_MAX_PENDING_RESPS];
    int resp_head;
    int resp_count;
};

/* --- Wire framing helpers --- */

static uint32_t rd_be24(const uint8_t *p) {
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | (uint32_t)p[2];
}

static uint32_t rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static int h2_emit_frame(honk_h2_conn_t *h2, uint8_t type, uint8_t flags,
                         uint32_t sid, const void *payload, size_t len) {
    uint8_t hdr[9];
    hdr[0] = (uint8_t)((len >> 16) & 0xff);
    hdr[1] = (uint8_t)((len >> 8) & 0xff);
    hdr[2] = (uint8_t)(len & 0xff);
    hdr[3] = type;
    hdr[4] = flags;
    hdr[5] = (uint8_t)((sid >> 24) & 0x7f);
    hdr[6] = (uint8_t)((sid >> 16) & 0xff);
    hdr[7] = (uint8_t)((sid >> 8) & 0xff);
    hdr[8] = (uint8_t)(sid & 0xff);
    if (h2_buf_append(&h2->tx_buf, hdr, 9) < 0) return -1;
    if (len > 0 && h2_buf_append(&h2->tx_buf, payload, len) < 0) return -1;
    return 0;
}

static int h2_send_goaway(honk_h2_conn_t *h2, uint32_t err_code) {
    uint8_t p[8];
    uint32_t lsid = h2->last_peer_sid & 0x7fffffffu;
    p[0] = (uint8_t)(lsid >> 24);
    p[1] = (uint8_t)(lsid >> 16);
    p[2] = (uint8_t)(lsid >> 8);
    p[3] = (uint8_t)(lsid);
    p[4] = (uint8_t)(err_code >> 24);
    p[5] = (uint8_t)(err_code >> 16);
    p[6] = (uint8_t)(err_code >> 8);
    p[7] = (uint8_t)(err_code);
    h2->fatal = 1;
    return h2_emit_frame(h2, H2_FT_GOAWAY, 0, 0, p, 8);
}

static int h2_send_window_update(honk_h2_conn_t *h2, uint32_t sid, uint32_t inc) {
    if (inc == 0) return 0;
    uint8_t p[4];
    p[0] = (uint8_t)((inc >> 24) & 0x7f);
    p[1] = (uint8_t)((inc >> 16) & 0xff);
    p[2] = (uint8_t)((inc >> 8) & 0xff);
    p[3] = (uint8_t)(inc & 0xff);
    return h2_emit_frame(h2, H2_FT_WINDOW_UPDATE, 0, sid, p, 4);
}

static int h2_send_rst(honk_h2_conn_t *h2, uint32_t sid, uint32_t err_code) {
    uint8_t p[4];
    p[0] = (uint8_t)(err_code >> 24);
    p[1] = (uint8_t)(err_code >> 16);
    p[2] = (uint8_t)(err_code >> 8);
    p[3] = (uint8_t)(err_code);
    return h2_emit_frame(h2, H2_FT_RST_STREAM, 0, sid, p, 4);
}

static int h2_flush_tx(honk_h2_conn_t *h2) {
    while (h2->tx_buf.off < h2->tx_buf.len) {
        size_t rem = h2->tx_buf.len - h2->tx_buf.off;
        ssize_t n = h2->raw_write(h2->ssl, h2->fd, h2->tx_buf.data + h2->tx_buf.off, rem);
        if (n > 0) {
            h2->tx_buf.off += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EAGAIN) {
            honk_tls_arm_epollout((int32_t)h2->fd);
            return 0;
        }
        return -1;
    }
    h2->tx_buf.off = h2->tx_buf.len = 0;
    return 0;
}

/* --- Stream & response slot management --- */

static void h2_stream_reset(h2_stream_t *s) {
    h2_buf_free(&s->hdr_block);
    h2_buf_free(&s->path);
    h2_buf_free(&s->authority);
    h2_buf_free(&s->reg_hdrs);
    h2_buf_free(&s->cookie_hdr);
    h2_buf_free(&s->body);
    memset(s, 0, sizeof(*s));
}

static h2_stream_t *h2_stream_find(honk_h2_conn_t *h2, uint32_t sid) {
    for (int i = 0; i < h2->max_streams; i++) {
        if (h2->streams[i].active && h2->streams[i].id == sid) return &h2->streams[i];
    }
    return NULL;
}

static h2_stream_t *h2_stream_open(honk_h2_conn_t *h2, uint32_t sid) {
    for (int i = 0; i < h2->max_streams; i++) {
        if (!h2->streams[i].active) {
            memset(&h2->streams[i], 0, sizeof(h2->streams[i]));
            h2->streams[i].active = 1;
            h2->streams[i].id = sid;
            return &h2->streams[i];
        }
    }
    return NULL;
}

static void h2_resp_reset(h2_resp_t *r) {
    h2_buf_free(&r->h1_hdr_buf);
    h2_buf_free(&r->deferred_body);
    h2_buf_free(&r->trailer_block);
    memset(r, 0, sizeof(*r));
}

static h2_resp_t *h2_resp_enqueue(honk_h2_conn_t *h2, uint32_t sid, int is_head, int64_t win_delta) {
    if (h2->resp_count >= H2_MAX_PENDING_RESPS) return NULL;
    int idx = (h2->resp_head + h2->resp_count) % H2_MAX_PENDING_RESPS;
    h2_resp_t *r = &h2->resps[idx];
    memset(r, 0, sizeof(*r));
    r->stream_id = sid;
    r->is_head = is_head;
    r->content_length = -1;
    r->peer_window = (int32_t)((int64_t)h2->peer_initial_window + win_delta);
    h2->resp_count++;
    return r;
}

static void h2_resp_pop_head(honk_h2_conn_t *h2) {
    if (h2->resp_count <= 0) return;
    h2_resp_reset(&h2->resps[h2->resp_head]);
    h2->resp_head = (h2->resp_head + 1) % H2_MAX_PENDING_RESPS;
    h2->resp_count--;
}

/* Flush any flow-controlled deferred DATA frames across pending responses. */
static int h2_flush_deferred_data(honk_h2_conn_t *h2) {
    for (int k = 0; k < h2->resp_count; k++) {
        int idx = (h2->resp_head + k) % H2_MAX_PENDING_RESPS;
        h2_resp_t *r = &h2->resps[idx];
        if (r->cancelled) {
            h2_buf_free(&r->deferred_body);
            h2_buf_free(&r->trailer_block);
            r->trailers_sent = 1;
            continue;
        }
        while (r->deferred_body.off < r->deferred_body.len) {
            if (h2->peer_conn_window <= 0 || r->peer_window <= 0) break;
            size_t avail = r->deferred_body.len - r->deferred_body.off;
            size_t chunk = avail;
            if (chunk > h2->peer_max_frame_size) chunk = h2->peer_max_frame_size;
            if (chunk > (size_t)h2->peer_conn_window) chunk = (size_t)h2->peer_conn_window;
            if (chunk > (size_t)r->peer_window) chunk = (size_t)r->peer_window;
            int is_last = (r->deferred_body.off + chunk == r->deferred_body.len) && r->deferred_fin;
            uint8_t dflags = (is_last && !r->has_trailers) ? H2_FL_END_STREAM : 0;
            if (h2_emit_frame(h2, H2_FT_DATA, dflags,
                              r->stream_id, r->deferred_body.data + r->deferred_body.off, chunk) < 0) {
                return -1;
            }
            r->deferred_body.off += chunk;
            h2->peer_conn_window -= (int32_t)chunk;
            r->peer_window -= (int32_t)chunk;
        }
        if (r->deferred_body.off >= r->deferred_body.len) {
            h2_buf_free(&r->deferred_body);
            if (r->deferred_fin && r->has_trailers && !r->trailers_sent) {
                if (h2_emit_frame(h2, H2_FT_HEADERS,
                                  (uint8_t)(H2_FL_END_HEADERS | H2_FL_END_STREAM),
                                  r->stream_id, r->trailer_block.data, r->trailer_block.len) < 0) {
                    return -1;
                }
                r->trailers_sent = 1;
                h2_buf_free(&r->trailer_block);
            }
        }
    }
    /* Pop completed head slots whose headers + body + deferred data + trailers are fully emitted. */
    while (h2->resp_count > 0) {
        h2_resp_t *r = &h2->resps[h2->resp_head];
        int done = r->headers_parsed && r->deferred_fin &&
                   (r->deferred_body.off >= r->deferred_body.len) &&
                   (!r->has_trailers || r->trailers_sent);
        if (!done) break;
        h2_resp_pop_head(h2);
    }
    return 0;
}

/* --- Inbound HPACK header block -> HTTP/1.1 request synthesis --- */

static int has_crlf_or_nul(const uint8_t *s, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (s[i] == '\r' || s[i] == '\n' || s[i] == 0) return 1;
    }
    return 0;
}

static int is_forbidden_h2_req_hdr(const uint8_t *name, size_t nlen) {
    if (nlen == 10 && memcmp(name, "connection", 10) == 0) return 1;
    if (nlen == 10 && memcmp(name, "keep-alive", 10) == 0) return 1;
    if (nlen == 17 && memcmp(name, "transfer-encoding", 17) == 0) return 1;
    if (nlen == 7 && memcmp(name, "upgrade", 7) == 0) return 1;
    if (nlen == 16 && memcmp(name, "proxy-connection", 16) == 0) return 1;
    return 0;
}

static int h2_apply_header(h2_stream_t *s, int *seen_regular,
                           const uint8_t *name, size_t nlen,
                           const uint8_t *val, size_t vlen) {
    if (nlen == 0 || has_crlf_or_nul(name, nlen) || has_crlf_or_nul(val, vlen)) return -1;
    for (size_t i = 0; i < nlen; i++) {
        if (name[i] >= 'A' && name[i] <= 'Z') return -1; /* RFC 9113 §8.2.1: lowercase only */
    }
    if (name[0] == ':') {
        if (*seen_regular) return -1; /* pseudo-headers must precede regular headers */
        if (nlen == 7 && memcmp(name, ":method", 7) == 0) {
            if (s->has_method || vlen == 0 || vlen >= sizeof(s->method)) return -1;
            memcpy(s->method, val, vlen);
            s->method[vlen] = '\0';
            s->has_method = 1;
            s->is_head = (vlen == 4 && memcmp(val, "HEAD", 4) == 0);
            return 0;
        }
        if (nlen == 5 && memcmp(name, ":path", 5) == 0) {
            if (s->has_path || vlen == 0) return -1;
            s->has_path = 1;
            return h2_buf_append(&s->path, val, vlen);
        }
        if (nlen == 10 && memcmp(name, ":authority", 10) == 0) {
            if (s->has_authority) return -1;
            s->has_authority = 1;
            return h2_buf_append(&s->authority, val, vlen);
        }
        if (nlen == 7 && memcmp(name, ":scheme", 7) == 0) {
            return vlen > 0 ? 0 : -1;
        }
        return -1; /* unknown pseudo-header */
    }
    *seen_regular = 1;
    if (is_forbidden_h2_req_hdr(name, nlen)) return -1;
    if (nlen == 2 && memcmp(name, "te", 2) == 0) {
        if (!(vlen == 8 && memcmp(val, "trailers", 8) == 0)) return -1;
        return 0;
    }
    if (nlen == 4 && memcmp(name, "host", 4) == 0) s->has_host = 1;
    if (nlen == 14 && memcmp(name, "content-length", 14) == 0) {
        s->has_cl = 1;
        return 0; /* we synthesize exact Content-Length from actual DATA bytes */
    }
    if (nlen == 6 && memcmp(name, "cookie", 6) == 0) {
        /* RFC 9113 §8.2.3: coalesce split cookie header fields with "; ". */
        if (s->has_cookie && h2_buf_append(&s->cookie_hdr, "; ", 2) < 0) return -1;
        s->has_cookie = 1;
        return h2_buf_append(&s->cookie_hdr, val, vlen);
    }
    if (h2_buf_append(&s->reg_hdrs, name, nlen) < 0) return -1;
    if (h2_buf_append(&s->reg_hdrs, ": ", 2) < 0) return -1;
    if (h2_buf_append(&s->reg_hdrs, val, vlen) < 0) return -1;
    return h2_buf_append(&s->reg_hdrs, "\r\n", 2);
}

static int h2_decode_headers(honk_h2_conn_t *h2, h2_stream_t *s) {
    const uint8_t *buf = s->hdr_block.data;
    size_t len = s->hdr_block.len;
    size_t pos = 0;
    int seen_regular = 0;
    int seen_field = 0;
    h2_buf_t ntmp = {0}, vtmp = {0};
    int rc = 0;

    while (pos < len) {
        uint8_t b = buf[pos];
        if (b & 0x80) {
            /* Indexed Header Field */
            seen_field = 1;
            uint64_t idx = 0;
            if (hpack_dec_int(buf, len, &pos, 7, &idx) < 0) { rc = -1; break; }
            const uint8_t *nm, *vl;
            size_t nl, vl_len;
            if (hpack_lookup(&h2->dyn, idx, &nm, &nl, &vl, &vl_len) < 0) { rc = -1; break; }
            if (h2_apply_header(s, &seen_regular, nm, nl, vl, vl_len) < 0) { rc = -2; break; }
        } else if ((b & 0xe0) == 0x20) {
            /* Dynamic Table Size Update (must precede header fields) */
            if (seen_field) { rc = -1; break; }
            uint64_t nsz = 0;
            if (hpack_dec_int(buf, len, &pos, 5, &nsz) < 0) { rc = -1; break; }
            if (nsz > H2_LOCAL_HEADER_TBL_SIZE) { rc = -1; break; }
            h2->dyn.max_size = (size_t)nsz;
            hpack_dyn_evict_to(&h2->dyn, (size_t)nsz);
        } else {
            /* Literal Header Field (incremental, without, or never indexed) */
            seen_field = 1;
            int indexing = (b & 0x40) != 0;
            int pbits = indexing ? 6 : 4;
            uint64_t idx = 0;
            if (hpack_dec_int(buf, len, &pos, pbits, &idx) < 0) { rc = -1; break; }
            const uint8_t *nm = NULL;
            size_t nl = 0;
            if (idx > 0) {
                const uint8_t *unused_v;
                size_t unused_vl;
                if (hpack_lookup(&h2->dyn, idx, &nm, &nl, &unused_v, &unused_vl) < 0) { rc = -1; break; }
                ntmp.len = ntmp.off = 0;
                if (h2_buf_append(&ntmp, nm, nl) < 0) { rc = -1; break; }
            } else {
                if (hpack_dec_str(buf, len, &pos, &ntmp, 8192) < 0) { rc = -1; break; }
            }
            if (hpack_dec_str(buf, len, &pos, &vtmp, 16384) < 0) { rc = -1; break; }
            if (indexing) {
                if (hpack_dyn_insert(&h2->dyn, ntmp.data, ntmp.len, vtmp.data, vtmp.len) < 0) {
                    rc = -1; break;
                }
            }
            if (h2_apply_header(s, &seen_regular, ntmp.data, ntmp.len, vtmp.data, vtmp.len) < 0) {
                rc = -2; break;
            }
        }
    }

    h2_buf_free(&ntmp);
    h2_buf_free(&vtmp);
    h2_buf_free(&s->hdr_block);
    if (rc < 0) return rc;
    if (!s->has_method || !s->has_path) return -2;
    s->headers_done = 1;
    return 0;
}

static int h2_finalize_stream_request(honk_h2_conn_t *h2, h2_stream_t *s) {
    if (!h2_resp_enqueue(h2, s->id, s->is_head, s->peer_window_delta)) {
        h2_send_rst(h2, s->id, H2_ERR_ENHANCE_YOUR_CALM);
        h2_stream_reset(s);
        return 0;
    }
    h2_buf_t *q = &h2->h1_in;
    if (h2_buf_append_str(q, s->method) < 0) return -1;
    if (h2_buf_push(q, ' ') < 0) return -1;
    if (h2_buf_append(q, s->path.data, s->path.len) < 0) return -1;
    if (h2_buf_append_str(q, " HTTP/1.1\r\nConnection: keep-alive\r\n") < 0) return -1;
    if (!s->has_host) {
        if (h2_buf_append_str(q, "Host: ") < 0) return -1;
        if (s->authority.len > 0) {
            if (h2_buf_append(q, s->authority.data, s->authority.len) < 0) return -1;
        } else {
            if (h2_buf_append_str(q, "localhost") < 0) return -1;
        }
        if (h2_buf_append_str(q, "\r\n") < 0) return -1;
    }
    if (s->reg_hdrs.len > 0 && h2_buf_append(q, s->reg_hdrs.data, s->reg_hdrs.len) < 0) return -1;
    if (s->has_cookie) {
        if (h2_buf_append_str(q, "cookie: ") < 0) return -1;
        if (h2_buf_append(q, s->cookie_hdr.data, s->cookie_hdr.len) < 0) return -1;
        if (h2_buf_append_str(q, "\r\n") < 0) return -1;
    }
    if (s->body.len > 0 || s->has_cl) {
        char cl[64];
        int cln = snprintf(cl, sizeof(cl), "Content-Length: %zu\r\n", s->body.len);
        if (h2_buf_append(q, cl, (size_t)cln) < 0) return -1;
    }
    if (h2_buf_append_str(q, "\r\n") < 0) return -1;
    if (s->body.len > 0 && h2_buf_append(q, s->body.data, s->body.len) < 0) return -1;
    h2_stream_reset(s);
    return 0;
}

/* --- Process inbound RFC 9113 frames from rx_buf --- */

static int h2_process_rx(honk_h2_conn_t *h2) {
    if (h2->fatal) return -1;
    if (!h2->preface_done) {
        size_t avail = h2->rx_buf.len - h2->rx_buf.off;
        if (avail < H2_PREFACE_LEN) return 0;
        if (memcmp(h2->rx_buf.data + h2->rx_buf.off, H2_PREFACE, H2_PREFACE_LEN) != 0) {
            h2_send_goaway(h2, H2_ERR_PROTOCOL_ERROR);
            return -1;
        }
        h2->rx_buf.off += H2_PREFACE_LEN;
        h2->preface_done = 1;
    }

    while (!h2->fatal && (h2->rx_buf.len - h2->rx_buf.off) >= 9) {
        const uint8_t *fh = h2->rx_buf.data + h2->rx_buf.off;
        uint32_t flen = rd_be24(fh);
        uint8_t ftype = fh[3];
        uint8_t fflags = fh[4];
        uint32_t sid = rd_be32(fh + 5) & 0x7fffffffu;

        if (flen > H2_LOCAL_MAX_FRAME_SIZE) {
            h2_send_goaway(h2, H2_ERR_FRAME_SIZE_ERROR);
            return -1;
        }
        if ((h2->rx_buf.len - h2->rx_buf.off) < 9 + (size_t)flen) break;

        const uint8_t *pay = fh + 9;
        h2->rx_buf.off += 9 + (size_t)flen;

        if (h2->expect_cont_sid != 0 &&
            (ftype != H2_FT_CONTINUATION || sid != h2->expect_cont_sid)) {
            h2_send_goaway(h2, H2_ERR_PROTOCOL_ERROR);
            return -1;
        }

        if (ftype == H2_FT_SETTINGS) {
            if (sid != 0) { h2_send_goaway(h2, H2_ERR_PROTOCOL_ERROR); return -1; }
            if (fflags & H2_FL_ACK) {
                if (flen != 0) { h2_send_goaway(h2, H2_ERR_FRAME_SIZE_ERROR); return -1; }
                continue;
            }
            if ((flen % 6) != 0) { h2_send_goaway(h2, H2_ERR_FRAME_SIZE_ERROR); return -1; }
            for (uint32_t i = 0; i < flen; i += 6) {
                uint16_t id = (uint16_t)(((uint16_t)pay[i] << 8) | pay[i + 1]);
                uint32_t val = rd_be32(pay + i + 2);
                if (id == 4) { /* SETTINGS_INITIAL_WINDOW_SIZE */
                    if (val > 0x7fffffffu) { h2_send_goaway(h2, H2_ERR_FLOW_CONTROL_ERROR); return -1; }
                    int64_t delta = (int64_t)val - (int64_t)h2->peer_initial_window;
                    for (int i = 0; i < h2->max_streams; i++) {
                        if (h2->streams[i].active &&
                            (int64_t)val + h2->streams[i].peer_window_delta > 0x7fffffffLL) {
                            h2_send_goaway(h2, H2_ERR_FLOW_CONTROL_ERROR);
                            return -1;
                        }
                    }
                    for (int k = 0; k < h2->resp_count; k++) {
                        int ridx = (h2->resp_head + k) % H2_MAX_PENDING_RESPS;
                        int64_t nw = (int64_t)h2->resps[ridx].peer_window + delta;
                        if (nw > 0x7fffffffLL) {
                            h2_send_goaway(h2, H2_ERR_FLOW_CONTROL_ERROR);
                            return -1;
                        }
                        h2->resps[ridx].peer_window = (int32_t)nw;
                    }
                    h2->peer_initial_window = (int32_t)val;
                } else if (id == 5) { /* SETTINGS_MAX_FRAME_SIZE */
                    if (val < 16384 || val > 16777215) {
                        h2_send_goaway(h2, H2_ERR_PROTOCOL_ERROR);
                        return -1;
                    }
                    h2->peer_max_frame_size = val > 16384 ? 16384 : val;
                }
            }
            if (h2_emit_frame(h2, H2_FT_SETTINGS, H2_FL_ACK, 0, NULL, 0) < 0) return -1;
            if (h2_flush_deferred_data(h2) < 0) return -1;
        } else if (ftype == H2_FT_PING) {
            if (sid != 0 || flen != 8) {
                h2_send_goaway(h2, sid != 0 ? H2_ERR_PROTOCOL_ERROR : H2_ERR_FRAME_SIZE_ERROR);
                return -1;
            }
            if (!(fflags & H2_FL_ACK)) {
                if (h2_emit_frame(h2, H2_FT_PING, H2_FL_ACK, 0, pay, 8) < 0) return -1;
            }
        } else if (ftype == H2_FT_WINDOW_UPDATE) {
            if (flen != 4) { h2_send_goaway(h2, H2_ERR_FRAME_SIZE_ERROR); return -1; }
            uint32_t inc = rd_be32(pay) & 0x7fffffffu;
            if (inc == 0) { h2_send_goaway(h2, H2_ERR_PROTOCOL_ERROR); return -1; }
            if (sid == 0) {
                if ((int64_t)h2->peer_conn_window + (int64_t)inc > 0x7fffffffLL) {
                    h2_send_goaway(h2, H2_ERR_FLOW_CONTROL_ERROR);
                    return -1;
                }
                h2->peer_conn_window += (int32_t)inc;
            } else {
                h2_stream_t *s = h2_stream_find(h2, sid);
                if (s) {
                    /* Client may grow a stream's receive window before END_STREAM (e.g. curl 8.18+). */
                    if ((int64_t)h2->peer_initial_window + s->peer_window_delta + (int64_t)inc > 0x7fffffffLL) {
                        h2_send_rst(h2, sid, H2_ERR_FLOW_CONTROL_ERROR);
                        h2_stream_reset(s);
                    } else {
                        s->peer_window_delta += (int64_t)inc;
                    }
                } else {
                    for (int k = 0; k < h2->resp_count; k++) {
                        int ridx = (h2->resp_head + k) % H2_MAX_PENDING_RESPS;
                        if (h2->resps[ridx].stream_id == sid) {
                            if ((int64_t)h2->resps[ridx].peer_window + (int64_t)inc > 0x7fffffffLL) {
                                h2_send_rst(h2, sid, H2_ERR_FLOW_CONTROL_ERROR);
                                h2->resps[ridx].cancelled = 1;
                            } else {
                                h2->resps[ridx].peer_window += (int32_t)inc;
                            }
                            break;
                        }
                    }
                }
            }
            if (h2_flush_deferred_data(h2) < 0) return -1;
        } else if (ftype == H2_FT_PRIORITY) {
            if (sid == 0 || flen != 5) {
                h2_send_goaway(h2, sid == 0 ? H2_ERR_PROTOCOL_ERROR : H2_ERR_FRAME_SIZE_ERROR);
                return -1;
            }
        } else if (ftype == H2_FT_RST_STREAM) {
            if (sid == 0 || flen != 4) {
                h2_send_goaway(h2, sid == 0 ? H2_ERR_PROTOCOL_ERROR : H2_ERR_FRAME_SIZE_ERROR);
                return -1;
            }
            h2_stream_t *s = h2_stream_find(h2, sid);
            if (s) h2_stream_reset(s);
            for (int k = 0; k < h2->resp_count; k++) {
                int ridx = (h2->resp_head + k) % H2_MAX_PENDING_RESPS;
                if (h2->resps[ridx].stream_id == sid) h2->resps[ridx].cancelled = 1;
            }
        } else if (ftype == H2_FT_GOAWAY) {
            if (sid != 0 || flen < 8) { h2_send_goaway(h2, H2_ERR_PROTOCOL_ERROR); return -1; }
            h2->peer_eof = 1;
        } else if (ftype == H2_FT_HEADERS || ftype == H2_FT_CONTINUATION) {
            if (sid == 0 || (sid & 1u) == 0) {
                h2_send_goaway(h2, H2_ERR_PROTOCOL_ERROR);
                return -1;
            }
            const uint8_t *frag = pay;
            size_t frag_len = flen;
            if (ftype == H2_FT_HEADERS) {
                size_t pad = 0;
                if (fflags & H2_FL_PADDED) {
                    if (frag_len < 1) { h2_send_goaway(h2, H2_ERR_FRAME_SIZE_ERROR); return -1; }
                    pad = frag[0];
                    frag++;
                    frag_len--;
                }
                if (fflags & H2_FL_PRIORITY) {
                    if (frag_len < 5) { h2_send_goaway(h2, H2_ERR_FRAME_SIZE_ERROR); return -1; }
                    frag += 5;
                    frag_len -= 5;
                }
                if (pad > frag_len) { h2_send_goaway(h2, H2_ERR_PROTOCOL_ERROR); return -1; }
                frag_len -= pad;
            }
            h2_stream_t *s = h2_stream_find(h2, sid);
            if (ftype == H2_FT_HEADERS) {
                if (s && s->headers_done) {
                    /* Trailing HEADERS (trailers): honor END_STREAM cleanly. */
                    if (fflags & H2_FL_END_STREAM) {
                        if (h2_finalize_stream_request(h2, s) < 0) return -1;
                    }
                    continue;
                }
                if (sid <= h2->last_peer_sid) {
                    h2_send_goaway(h2, H2_ERR_PROTOCOL_ERROR);
                    return -1;
                }
                h2->last_peer_sid = sid;
                s = h2_stream_open(h2, sid);
                if (!s) {
                    h2_send_rst(h2, sid, H2_ERR_ENHANCE_YOUR_CALM);
                    continue;
                }
                if (fflags & H2_FL_END_STREAM) s->end_stream = 1;
            } else if (!s) {
                h2_send_goaway(h2, H2_ERR_PROTOCOL_ERROR);
                return -1;
            }

            if (s->hdr_block.len + frag_len > H2_MAX_HDR_BLOCK) {
                h2_send_goaway(h2, H2_ERR_COMPRESSION_ERROR);
                return -1;
            }
            if (h2_buf_append(&s->hdr_block, frag, frag_len) < 0) return -1;

            if (fflags & H2_FL_END_HEADERS) {
                h2->expect_cont_sid = 0;
                int drc = h2_decode_headers(h2, s);
                if (drc == -1) {
                    h2_send_goaway(h2, H2_ERR_COMPRESSION_ERROR);
                    return -1;
                }
                if (drc < 0) {
                    h2_send_rst(h2, sid, H2_ERR_PROTOCOL_ERROR);
                    h2_stream_reset(s);
                    continue;
                }
                if (s->end_stream) {
                    if (h2_finalize_stream_request(h2, s) < 0) return -1;
                }
            } else {
                h2->expect_cont_sid = sid;
            }
        } else if (ftype == H2_FT_DATA) {
            if (sid == 0) { h2_send_goaway(h2, H2_ERR_PROTOCOL_ERROR); return -1; }
            const uint8_t *d = pay;
            size_t dlen = flen;
            if (fflags & H2_FL_PADDED) {
                if (dlen < 1) { h2_send_goaway(h2, H2_ERR_FRAME_SIZE_ERROR); return -1; }
                size_t pad = d[0];
                d++;
                dlen--;
                if (pad > dlen) { h2_send_goaway(h2, H2_ERR_PROTOCOL_ERROR); return -1; }
                dlen -= pad;
            }
            /* Replenish connection flow control window immediately for received payload. */
            if (flen > 0 && h2_send_window_update(h2, 0, flen) < 0) return -1;
            h2_stream_t *s = h2_stream_find(h2, sid);
            if (!s || !s->headers_done) {
                h2_send_rst(h2, sid, H2_ERR_PROTOCOL_ERROR);
                continue;
            }
            if (s->body.len + dlen > H2_MAX_BODY_SIZE) {
                h2_send_rst(h2, sid, H2_ERR_ENHANCE_YOUR_CALM);
                h2_stream_reset(s);
                continue;
            }
            if (dlen > 0 && h2_buf_append(&s->body, d, dlen) < 0) return -1;
            if (fflags & H2_FL_END_STREAM) {
                if (h2_finalize_stream_request(h2, s) < 0) return -1;
            } else if (flen > 0) {
                if (h2_send_window_update(h2, sid, flen) < 0) return -1;
            }
        }
        /* Unknown frame types must be ignored per RFC 9113 §4.1. */
    }
    return 0;
}

/* --- Outbound HTTP/1.1 response -> RFC 9113 HEADERS + DATA frames --- */

static int ascii_ci_eq(const uint8_t *a, size_t alen, const char *lit) {
    size_t blen = strlen(lit);
    if (alen != blen) return 0;
    for (size_t i = 0; i < alen; i++) {
        uint8_t ca = a[i];
        if (ca >= 'A' && ca <= 'Z') ca = (uint8_t)(ca + 32);
        if (ca != (uint8_t)lit[i]) return 0;
    }
    return 1;
}

static int ascii_ci_prefix(const uint8_t *a, size_t alen, const char *lit) {
    size_t blen = strlen(lit);
    if (alen < blen) return 0;
    for (size_t i = 0; i < blen; i++) {
        uint8_t ca = a[i];
        if (ca >= 'A' && ca <= 'Z') ca = (uint8_t)(ca + 32);
        if (ca != (uint8_t)lit[i]) return 0;
    }
    return 1;
}

static int h2_encode_header_kv(h2_buf_t *hb, const uint8_t *nm, size_t nl,
                               const uint8_t *val, size_t vl) {
    uint8_t lnm[256];
    if (nl == 0 || nl >= sizeof(lnm)) return 0;
    for (size_t k = 0; k < nl; k++) {
        uint8_t c = nm[k];
        lnm[k] = (c >= 'A' && c <= 'Z') ? (uint8_t)(c + 32) : c;
    }
    int sidx = hpack_static_name_idx(lnm, nl);
    if (sidx > 0) {
        if (hpack_enc_int(hb, 0x00, 4, (uint64_t)sidx) < 0) return -1;
    } else {
        if (h2_buf_push(hb, 0x00) < 0) return -1;
        if (hpack_enc_str(hb, lnm, nl) < 0) return -1;
    }
    return hpack_enc_str(hb, val, vl);
}

static int h2_encode_status(h2_buf_t *hb, const uint8_t *st, size_t st_len) {
    if (st_len == 3) {
        if (memcmp(st, "200", 3) == 0) return h2_buf_push(hb, 0x88);
        if (memcmp(st, "204", 3) == 0) return h2_buf_push(hb, 0x89);
        if (memcmp(st, "206", 3) == 0) return h2_buf_push(hb, 0x8a);
        if (memcmp(st, "304", 3) == 0) return h2_buf_push(hb, 0x8b);
        if (memcmp(st, "400", 3) == 0) return h2_buf_push(hb, 0x8c);
        if (memcmp(st, "404", 3) == 0) return h2_buf_push(hb, 0x8d);
        if (memcmp(st, "500", 3) == 0) return h2_buf_push(hb, 0x8e);
    }
    /* Literal without indexing, name index 8 (:status) */
    if (h2_buf_push(hb, 0x08) < 0) return -1;
    return hpack_enc_str(hb, st, st_len);
}

static int h2_emit_body_chunk(honk_h2_conn_t *h2, h2_resp_t *r,
                              const uint8_t *body, size_t blen, int is_final) {
    if (r->cancelled) {
        if (is_final) r->deferred_fin = 1;
        return 0;
    }
    size_t off = 0;
    if (r->deferred_body.len == 0) {
        while (off < blen && h2->peer_conn_window > 0 && r->peer_window > 0) {
            size_t chunk = blen - off;
            if (chunk > h2->peer_max_frame_size) chunk = h2->peer_max_frame_size;
            if (chunk > (size_t)h2->peer_conn_window) chunk = (size_t)h2->peer_conn_window;
            if (chunk > (size_t)r->peer_window) chunk = (size_t)r->peer_window;
            int fin = is_final && (off + chunk == blen);
            uint8_t dflags = (fin && !r->has_trailers) ? H2_FL_END_STREAM : 0;
            if (h2_emit_frame(h2, H2_FT_DATA, dflags,
                              r->stream_id, body + off, chunk) < 0) {
                return -1;
            }
            off += chunk;
            h2->peer_conn_window -= (int32_t)chunk;
            r->peer_window -= (int32_t)chunk;
        }
    }
    if (off < blen) {
        if (h2_buf_append(&r->deferred_body, body + off, blen - off) < 0) return -1;
    } else if (is_final && blen == 0 && r->deferred_body.len == 0 && !r->has_trailers) {
        if (h2_emit_frame(h2, H2_FT_DATA, H2_FL_END_STREAM, r->stream_id, NULL, 0) < 0) return -1;
    }
    if (is_final) r->deferred_fin = 1;
    return 0;
}

static int h2_emit_h1_response_headers(honk_h2_conn_t *h2, h2_resp_t *r,
                                       const uint8_t *head, size_t head_len) {
    /* Status line: "HTTP/1.1 NNN ..." */
    size_t pos = 0;
    while (pos < head_len && head[pos] != '\n') pos++;
    size_t sl_end = (pos > 0 && head[pos - 1] == '\r') ? pos - 1 : pos;
    if (sl_end < 12 || memcmp(head, "HTTP/1.", 7) != 0) return -1;
    const uint8_t *st = head + 9;
    int status_code = (st[0] - '0') * 100 + (st[1] - '0') * 10 + (st[2] - '0');

    h2_buf_t hb = {0};
    if (h2_encode_status(&hb, st, 3) < 0) { h2_buf_free(&hb); return -1; }

    int64_t cl = -1;
    if (pos < head_len) pos++;
    while (pos < head_len) {
        size_t ls = pos;
        while (pos < head_len && head[pos] != '\n') pos++;
        size_t le = (pos > ls && head[pos - 1] == '\r') ? pos - 1 : pos;
        if (pos < head_len) pos++;
        if (le == ls) break;

        size_t col = ls;
        while (col < le && head[col] != ':') col++;
        if (col == ls || col >= le) continue;
        const uint8_t *nm = head + ls;
        size_t nl = col - ls;
        size_t vs = col + 1;
        while (vs < le && (head[vs] == ' ' || head[vs] == '\t')) vs++;
        size_t ve = le;
        while (ve > vs && (head[ve - 1] == ' ' || head[ve - 1] == '\t')) ve--;
        const uint8_t *val = head + vs;
        size_t vl = ve - vs;

        /* Strip HTTP/1.1 hop-by-hop headers (RFC 9113 §8.2.2). */
        if (ascii_ci_eq(nm, nl, "connection") ||
            ascii_ci_eq(nm, nl, "keep-alive") ||
            ascii_ci_eq(nm, nl, "transfer-encoding") ||
            ascii_ci_eq(nm, nl, "upgrade") ||
            ascii_ci_eq(nm, nl, "proxy-connection")) {
            continue;
        }
        /* Strip X-Honk-Trailer-* and encode into trailing HEADERS block (RFC 9113 §8.1). */
        if (nl > 15 && ascii_ci_prefix(nm, nl, "x-honk-trailer-")) {
            const uint8_t *tnm = nm + 15;
            size_t tnl = nl - 15;
            if (tnm[0] != ':' &&
                !ascii_ci_eq(tnm, tnl, "connection") &&
                !ascii_ci_eq(tnm, tnl, "keep-alive") &&
                !ascii_ci_eq(tnm, tnl, "transfer-encoding") &&
                !ascii_ci_eq(tnm, tnl, "upgrade") &&
                !ascii_ci_eq(tnm, tnl, "proxy-connection") &&
                !ascii_ci_eq(tnm, tnl, "content-length") &&
                !ascii_ci_eq(tnm, tnl, "host") &&
                !ascii_ci_eq(tnm, tnl, "te")) {
                if (h2_encode_header_kv(&r->trailer_block, tnm, tnl, val, vl) < 0) {
                    h2_buf_free(&hb);
                    return -1;
                }
                r->has_trailers = 1;
            }
            continue;
        }
        if (ascii_ci_eq(nm, nl, "content-length")) {
            int64_t parsed = 0;
            for (size_t k = 0; k < vl; k++) {
                if (val[k] >= '0' && val[k] <= '9') parsed = parsed * 10 + (val[k] - '0');
            }
            cl = parsed;
        }

        if (h2_encode_header_kv(&hb, nm, nl, val, vl) < 0) {
            h2_buf_free(&hb);
            return -1;
        }
    }

    int no_body = r->is_head || (status_code >= 100 && status_code < 200) ||
                  status_code == 204 || status_code == 304 || cl == 0;
    int send_trailers = r->has_trailers && !r->is_head &&
                        !(status_code >= 100 && status_code < 200) &&
                        status_code != 204 && status_code != 304;
    if (!send_trailers && r->has_trailers) {
        h2_buf_free(&r->trailer_block);
        r->has_trailers = 0;
    }
    r->headers_parsed = 1;
    r->content_length = no_body ? 0 : cl;
    r->body_sent = 0;

    int rc = 0;
    if (!r->cancelled) {
        uint8_t fl = (uint8_t)(H2_FL_END_HEADERS | ((no_body && !r->has_trailers) ? H2_FL_END_STREAM : 0));
        rc = h2_emit_frame(h2, H2_FT_HEADERS, fl, r->stream_id, hb.data, hb.len);
    }
    if (no_body) {
        r->deferred_fin = 1;
        if (r->has_trailers && !r->trailers_sent) {
            if (!r->cancelled && rc == 0) {
                rc = h2_emit_frame(h2, H2_FT_HEADERS,
                                   (uint8_t)(H2_FL_END_HEADERS | H2_FL_END_STREAM),
                                   r->stream_id, r->trailer_block.data, r->trailer_block.len);
            }
            r->trailers_sent = 1;
            h2_buf_free(&r->trailer_block);
        }
    }
    h2_buf_free(&hb);
    return rc;
}

/* --- Public lifecycle & hook entrypoints --- */

honk_h2_conn_t *honk_h2_new(void *ssl, int fd,
                            honk_h2_raw_read_fn raw_read,
                            honk_h2_raw_write_fn raw_write) {
    hpack_huff_init();
    honk_h2_conn_t *h2 = (honk_h2_conn_t *)calloc(1, sizeof(honk_h2_conn_t));
    if (!h2) return NULL;
    h2->streams = (h2_stream_t *)calloc(H2_LOCAL_MAX_STREAMS, sizeof(h2_stream_t));
    if (!h2->streams) {
        free(h2);
        return NULL;
    }
    h2->ssl = ssl;
    h2->fd = fd;
    h2->raw_read = raw_read;
    h2->raw_write = raw_write;
    h2->max_streams = H2_LOCAL_MAX_STREAMS;
    h2->peer_max_frame_size = 16384;
    h2->peer_initial_window = 65535;
    h2->peer_conn_window = 65535;
    h2->dyn.max_size = H2_LOCAL_HEADER_TBL_SIZE;

    /* Emit server connection preface (SETTINGS frame):
     * HEADER_TABLE_SIZE=4096, MAX_CONCURRENT_STREAMS=128, MAX_FRAME_SIZE=16384. */
    uint8_t settings[18] = {
        0x00, 0x01, 0x00, 0x00, 0x10, 0x00,
        0x00, 0x03, 0x00, 0x00, 0x00, 0x80,
        0x00, 0x05, 0x00, 0x00, 0x40, 0x00,
    };
    if (h2_emit_frame(h2, H2_FT_SETTINGS, 0, 0, settings, sizeof(settings)) < 0) {
        honk_h2_free(h2);
        return NULL;
    }
    return h2;
}

void honk_h2_free(honk_h2_conn_t *h2) {
    if (!h2) return;
    if (h2->streams) {
        for (int i = 0; i < h2->max_streams; i++) {
            if (h2->streams[i].active) h2_stream_reset(&h2->streams[i]);
        }
        free(h2->streams);
    }
    for (int i = 0; i < H2_MAX_PENDING_RESPS; i++) {
        h2_resp_reset(&h2->resps[i]);
    }
    hpack_dyn_free(&h2->dyn);
    h2_buf_free(&h2->rx_buf);
    h2_buf_free(&h2->tx_buf);
    h2_buf_free(&h2->h1_in);
    free(h2);
}

int honk_h2_feed(honk_h2_conn_t *h2, const uint8_t *data, size_t len) {
    if (len == 0) return 0;
    return h2_buf_append(&h2->rx_buf, data, len);
}

ssize_t honk_h2_on_recv(honk_h2_conn_t *h2, void *out_buf, size_t out_len) {
    /* Flush any pending control/response frames first (also handles EPOLLOUT wakeups). */
    if (h2_flush_tx(h2) < 0) { errno = EIO; return -1; }

    /* Pull raw decrypted bytes until EAGAIN/EOF. */
    uint8_t tmp[16384];
    for (;;) {
        ssize_t n = h2->raw_read(h2->ssl, h2->fd, tmp, sizeof(tmp));
        if (n > 0) {
            if (h2_buf_append(&h2->rx_buf, tmp, (size_t)n) < 0) { errno = ENOMEM; return -1; }
            if (h2->rx_buf.len - h2->rx_buf.off > (2 * 1024 * 1024)) break;
            continue;
        }
        if (n == 0) {
            h2->peer_eof = 1;
            break;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        return -1;
    }

    if (h2_process_rx(h2) < 0) {
        h2_flush_tx(h2);
        errno = EPROTO;
        return -1;
    }
    if (h2_flush_tx(h2) < 0) { errno = EIO; return -1; }

    size_t avail = h2->h1_in.len - h2->h1_in.off;
    if (avail > 0) {
        size_t take = avail < out_len ? avail : out_len;
        memcpy(out_buf, h2->h1_in.data + h2->h1_in.off, take);
        h2->h1_in.off += take;
        if (h2->h1_in.off == h2->h1_in.len) h2->h1_in.off = h2->h1_in.len = 0;
        return (ssize_t)take;
    }
    if (h2->peer_eof && h2->tx_buf.off >= h2->tx_buf.len) {
        return 0;
    }
    errno = EAGAIN;
    return -1;
}

ssize_t honk_h2_on_send(honk_h2_conn_t *h2, const void *data, size_t len) {
    if (len == 0) return 0;
    if (h2_flush_tx(h2) < 0) { errno = EIO; return -1; }
    if (h2->tx_buf.len - h2->tx_buf.off > H2_MAX_TX_BACKLOG) {
        honk_tls_arm_epollout((int32_t)h2->fd);
        errno = EAGAIN;
        return -1;
    }

    const uint8_t *p = (const uint8_t *)data;
    size_t rem = len;

    while (rem > 0) {
        /* Find the first response slot that still expects H1 bytes from Honk. */
        h2_resp_t *r = NULL;
        for (int k = 0; k < h2->resp_count; k++) {
            int idx = (h2->resp_head + k) % H2_MAX_PENDING_RESPS;
            h2_resp_t *cand = &h2->resps[idx];
            if (!cand->headers_parsed || !cand->deferred_fin) {
                r = cand;
                break;
            }
        }
        if (!r) { errno = EPROTO; return -1; }

        if (!r->headers_parsed) {
            if (h2_buf_append(&r->h1_hdr_buf, p, rem) < 0) { errno = ENOMEM; return -1; }
            /* Scan for end of HTTP/1.1 header block "\r\n\r\n". */
            const uint8_t *hb = r->h1_hdr_buf.data;
            size_t hl = r->h1_hdr_buf.len;
            size_t hend = 0;
            for (size_t i = 0; i + 3 < hl; i++) {
                if (hb[i] == '\r' && hb[i + 1] == '\n' && hb[i + 2] == '\r' && hb[i + 3] == '\n') {
                    hend = i + 4;
                    break;
                }
            }
            if (hend == 0) {
                if (hl > 65536) { errno = EPROTO; return -1; }
                rem = 0;
                break;
            }
            if (h2_emit_h1_response_headers(h2, r, hb, hend) < 0) { errno = EPROTO; return -1; }
            /* Any trailing bytes after "\r\n\r\n" belong to this response's body (or next). */
            size_t tail_len = hl - hend;
            uint8_t *tail_copy = NULL;
            if (tail_len > 0) {
                tail_copy = (uint8_t *)malloc(tail_len);
                if (!tail_copy) { errno = ENOMEM; return -1; }
                memcpy(tail_copy, hb + hend, tail_len);
            }
            h2_buf_free(&r->h1_hdr_buf);
            if (tail_copy) {
                size_t toff = 0;
                if (!r->deferred_fin) {
                    size_t take = tail_len;
                    if (r->content_length >= 0) {
                        int64_t need = r->content_length - r->body_sent;
                        if (need < 0) need = 0;
                        if (take > (size_t)need) take = (size_t)need;
                    }
                    r->body_sent += (int64_t)take;
                    int fin = (r->content_length >= 0 && r->body_sent >= r->content_length);
                    if (h2_emit_body_chunk(h2, r, tail_copy, take, fin) < 0) {
                        free(tail_copy);
                        errno = EIO;
                        return -1;
                    }
                    toff = take;
                }
                /* If Honk ever coalesced another response into the same send(), feed remainder. */
                if (toff < tail_len) {
                    ssize_t sub = honk_h2_on_send(h2, tail_copy + toff, tail_len - toff);
                    free(tail_copy);
                    if (sub < 0) return -1;
                } else {
                    free(tail_copy);
                }
            }
            rem = 0;
            break;
        } else {
            /* Subsequent body chunk (e.g., `static_dir` pread chunks). */
            size_t take = rem;
            if (r->content_length >= 0) {
                int64_t need = r->content_length - r->body_sent;
                if (need < 0) need = 0;
                if (take > (size_t)need) take = (size_t)need;
            }
            r->body_sent += (int64_t)take;
            int fin = (r->content_length >= 0 && r->body_sent >= r->content_length);
            if (h2_emit_body_chunk(h2, r, p, take, fin) < 0) { errno = EIO; return -1; }
            p += take;
            rem -= take;
        }
    }

    if (h2_flush_deferred_data(h2) < 0) { errno = EIO; return -1; }
    if (h2_flush_tx(h2) < 0) { errno = EIO; return -1; }
    return (ssize_t)len;
}
