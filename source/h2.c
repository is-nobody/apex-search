#include "h2.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hpack_tables.inc"

enum frame_type {
    FT_DATA = 0,
    FT_HEADERS = 1,
    FT_PRIORITY = 2,
    FT_RST_STREAM = 3,
    FT_SETTINGS = 4,
    FT_PUSH_PROMISE = 5,
    FT_PING = 6,
    FT_GOAWAY = 7,
    FT_WINDOW_UPDATE = 8,
    FT_CONTINUATION = 9,
};

#define FLAG_END_STREAM 0x1
#define FLAG_ACK 0x1
#define FLAG_END_HEADERS 0x4
#define FLAG_PADDED 0x8
#define FLAG_PRIORITY 0x20

#define K_MAX_FRAME_SEND 16384
#define K_BODY_CAP (8u * 1024 * 1024)

static void put_u24(apx_str* s, uint32_t v) {
    apx_str_append_ch(s, (char)((v >> 16) & 0xff));
    apx_str_append_ch(s, (char)((v >> 8) & 0xff));
    apx_str_append_ch(s, (char)(v & 0xff));
}
static void put_u16(apx_str* s, uint16_t v) {
    apx_str_append_ch(s, (char)(v >> 8));
    apx_str_append_ch(s, (char)(v & 0xff));
}
static void put_u32(apx_str* s, uint32_t v) {
    apx_str_append_ch(s, (char)((v >> 24) & 0xff));
    apx_str_append_ch(s, (char)((v >> 16) & 0xff));
    apx_str_append_ch(s, (char)((v >> 8) & 0xff));
    apx_str_append_ch(s, (char)(v & 0xff));
}

static void frame_header(apx_str* h, uint32_t len, uint8_t t, uint8_t flags, uint32_t stream) {
    apx_str_clear(h);
    put_u24(h, len);
    apx_str_append_ch(h, (char)t);
    apx_str_append_ch(h, (char)flags);
    put_u32(h, stream & 0x7fffffff);
}

typedef struct huff_node {
    int32_t sym;
    int32_t child[2];
} huff_node;

typedef struct huff_tree {
    huff_node* nodes;
    size_t n, cap;
} huff_tree;

static apx_mutex g_huff_mu;
static huff_tree g_huff;
static bool g_huff_mu_ready = false;

static int32_t huff_new_node(huff_tree* t) {
    if (t->n == t->cap) {
        t->cap = t->cap ? t->cap * 2 : 1024;
        t->nodes = (huff_node*)realloc(t->nodes, t->cap * sizeof(huff_node));
        if (!t->nodes) apx_oom();
    }
    t->nodes[t->n].sym = -1;
    t->nodes[t->n].child[0] = -1;
    t->nodes[t->n].child[1] = -1;
    return (int32_t)t->n++;
}

static void huff_build(huff_tree* t) {
    huff_new_node(t);
    for (int sym = 0; sym < 257; sym++) {
        uint32_t code = kHuffCode[sym];
        uint8_t len = kHuffLen[sym];
        int32_t cur = 0;
        for (int bit = len - 1; bit >= 0; bit--) {
            int b = (code >> bit) & 1;
            if (t->nodes[cur].child[b] < 0) {
                int32_t idx = huff_new_node(t);
                t->nodes[cur].child[b] = idx;
            }
            cur = t->nodes[cur].child[b];
        }
        t->nodes[cur].sym = sym;
    }
}

static const huff_tree* huff_tree_get(void) {
    if (!g_huff_mu_ready) {
        apx_mutex_init(&g_huff_mu);
        g_huff_mu_ready = true;
    }
    apx_mutex_lock(&g_huff_mu);
    if (g_huff.nodes == NULL) huff_build(&g_huff);
    apx_mutex_unlock(&g_huff_mu);
    return &g_huff;
}

static bool huff_decode(const huff_tree* t, const uint8_t* p, size_t n, apx_str* out) {
    int32_t cur = 0;
    int depth = 0;
    for (size_t i = 0; i < n; i++) {
        for (int bit = 7; bit >= 0; bit--) {
            int b = (p[i] >> bit) & 1;
            cur = t->nodes[cur].child[b];
            if (cur < 0) return false;
            if (t->nodes[cur].sym >= 0) {
                if (t->nodes[cur].sym < 256) apx_str_append_ch(out, (char)t->nodes[cur].sym);
                cur = 0;
                depth = 0;
            } else if (++depth > 30) {
                return false;
            }
        }
    }
    return true;
}

typedef struct hpack_reader {
    const uint8_t* p;
    size_t n, off;
    bool bad;
} hpack_reader;

static uint64_t hp_int_with_prefix(hpack_reader* r, unsigned prefix_bits, uint64_t first) {
    uint64_t max_prefix = (1ull << prefix_bits) - 1;
    uint64_t v = first & max_prefix;
    if (v < max_prefix) return v;
    uint64_t m = 0;
    for (;;) {
        if (r->off >= r->n) {
            r->bad = true;
            return v;
        }
        uint8_t b = r->p[r->off++];
        v += (uint64_t)(b & 0x7f) << m;
        if (!(b & 0x80)) return v;
        m += 7;
        if (m > 42) {
            r->bad = true;
            return v;
        }
    }
}

static bool hp_str(hpack_reader* r, apx_str* out) {
    if (r->off >= r->n) {
        r->bad = true;
        return false;
    }
    bool huff = (r->p[r->off] & 0x80) != 0;
    uint64_t len = hp_int_with_prefix(r, 7, r->p[r->off++]);
    if (r->bad || len > r->n - r->off) {
        r->bad = true;
        return false;
    }
    if (huff) {
        if (!huff_decode(huff_tree_get(), r->p + r->off, (size_t)len, out)) {
            r->bad = true;
            return false;
        }
    } else {
        apx_str_assign(out, (const char*)r->p + r->off, (size_t)len);
    }
    r->off += (size_t)len;
    return true;
}

static uint8_t hp_u8(hpack_reader* r) {
    if (r->off >= r->n) {
        r->bad = true;
        return 0;
    }
    return r->p[r->off++];
}

static void hpack_encode_str(apx_str* out, const char* s, size_t n) {
    if (n < 127) {
        apx_str_append_ch(out, (char)n);
    } else {
        apx_str_append_ch(out, (char)127);
        size_t v = n - 127;
        while (v >= 128) {
            apx_str_append_ch(out, (char)((v & 0x7f) | 0x80));
            v >>= 7;
        }
        apx_str_append_ch(out, (char)v);
    }
    apx_str_append(out, s, n);
}

static void hpack_encode_literal(apx_str* out, const char* name, const char* value) {
    apx_str_append_ch(out, (char)0x00);
    hpack_encode_str(out, name, strlen(name));
    hpack_encode_str(out, value, strlen(value));
}

typedef struct hpack_dyn_table {
    apx_kv* entries;
    size_t n, cap;
    size_t bytes;
    size_t max_size;
} hpack_dyn_table;

static size_t dyn_entry_size(const apx_str* a, const apx_str* b) {
    return a->len + b->len + 32;
}

static void dyn_add(hpack_dyn_table* t, const char* name, const char* value) {
    apx_str n = {0}, v = {0};
    apx_str_assign_c(&n, name);
    apx_str_assign_c(&v, value);
    size_t sz = dyn_entry_size(&n, &v);
    if (sz > t->max_size) {
        for (size_t i = 0; i < t->n; i++) apx_kv_free(&t->entries[i]);
        t->n = 0;
        t->bytes = 0;
        apx_str_free(&n);
        apx_str_free(&v);
        return;
    }
    if (t->n == t->cap) {
        t->cap = t->cap ? t->cap * 2 : 16;
        t->entries = (apx_kv*)realloc(t->entries, t->cap * sizeof(apx_kv));
        if (!t->entries) apx_oom();
    }
    memmove(t->entries + 1, t->entries, t->n * sizeof(apx_kv));
    t->entries[0].key = n;
    t->entries[0].val = v;
    t->n++;
    t->bytes += sz;

    while (t->bytes > t->max_size && t->n > 0) {
        t->bytes -= dyn_entry_size(&t->entries[t->n - 1].key, &t->entries[t->n - 1].val);
        apx_kv_free(&t->entries[t->n - 1]);
        t->n--;
    }
}

static void dyn_set_max(hpack_dyn_table* t, size_t m) {
    if (m > 4096) m = 4096;
    t->max_size = m;
    while (t->bytes > t->max_size && t->n > 0) {
        t->bytes -= dyn_entry_size(&t->entries[t->n - 1].key, &t->entries[t->n - 1].val);
        apx_kv_free(&t->entries[t->n - 1]);
        t->n--;
    }
}

static void dyn_free(hpack_dyn_table* t) {
    for (size_t i = 0; i < t->n; i++) apx_kv_free(&t->entries[i]);
    free(t->entries);
    free(t);
}

static bool lookup_index(uint64_t idx, const hpack_dyn_table* dyn, apx_str* name, apx_str* value) {
    if (idx == 0) return false;
    if (idx <= 61) {
        apx_str_assign_c(name, kHpackStatic[idx - 1].name);
        apx_str_assign_c(value, kHpackStatic[idx - 1].value);
        return true;
    }
    uint64_t d = idx - 62;
    if (d >= dyn->n) return false;
    apx_str_assign(name, apx_cstr(&dyn->entries[d].key), dyn->entries[d].key.len);
    apx_str_assign(value, apx_cstr(&dyn->entries[d].val), dyn->entries[d].val.len);
    return true;
}

static bool hpack_decode(const uint8_t* p, size_t n, hpack_dyn_table* dyn, apx_kv_vec* out) {
    hpack_reader r = {p, n, 0, false};
    while (!r.bad && r.off < r.n) {
        uint8_t b = hp_u8(&r);
        if (r.bad) break;
        if (b & 0x80) {
            uint64_t idx = hp_int_with_prefix(&r, 7, b);
            apx_str name = {0}, value = {0};
            if (r.bad || !lookup_index(idx, dyn, &name, &value)) {
                apx_str_free(&name);
                apx_str_free(&value);
                return false;
            }
            apx_kv kv = {name, value};
            apx_kv_vec_push(out, kv);
        } else if (b & 0x40) {
            uint64_t idx = hp_int_with_prefix(&r, 6, b);
            apx_str name = {0}, value = {0};
            if (idx == 0) {
                if (!hp_str(&r, &name)) {
                    apx_str_free(&name);
                    apx_str_free(&value);
                    return false;
                }
            } else if (!lookup_index(idx, dyn, &name, &value)) {
                apx_str_free(&name);
                apx_str_free(&value);
                return false;
            } else {
                apx_str_clear(&value);
            }
            if (!hp_str(&r, &value)) {
                apx_str_free(&name);
                apx_str_free(&value);
                return false;
            }
            dyn_add(dyn, apx_cstr(&name), apx_cstr(&value));
            apx_kv kv;
            kv.key = name;
            kv.val = value;
            apx_kv_vec_push(out, kv);
            name = (apx_str){0};
            value = (apx_str){0};
            apx_str_free(&name);
            apx_str_free(&value);
        } else if (b & 0x20) {
            dyn_set_max(dyn, (size_t)hp_int_with_prefix(&r, 5, b));
        } else {
            uint64_t idx = hp_int_with_prefix(&r, 4, b);
            apx_str name = {0}, value = {0};
            if (idx == 0) {
                if (!hp_str(&r, &name)) {
                    apx_str_free(&name);
                    apx_str_free(&value);
                    return false;
                }
            } else if (!lookup_index(idx, dyn, &name, &value)) {
                apx_str_free(&name);
                apx_str_free(&value);
                return false;
            } else {
                apx_str_clear(&value);
            }
            if (!hp_str(&r, &value)) {
                apx_str_free(&name);
                apx_str_free(&value);
                return false;
            }
            apx_kv kv;
            kv.key = name;
            kv.val = value;
            apx_kv_vec_push(out, kv);
            name = (apx_str){0};
            value = (apx_str){0};
            apx_str_free(&name);
            apx_str_free(&value);
        }
    }
    return !r.bad;
}

bool h2_hpack_decode_for_test(const char* block, size_t len, apx_kv_vec* out) {
    hpack_dyn_table* dyn = (hpack_dyn_table*)calloc(1, sizeof *dyn);
    if (!dyn) apx_oom();
    dyn->max_size = 4096;
    bool ok = hpack_decode((const uint8_t*)block, len, dyn, out);
    dyn_free(dyn);
    return ok;
}

typedef struct framer {
    tls_client* tls;
    apx_str err;
    apx_str pending;
    int64_t deadline_now;
} framer;

static int fr_remaining(framer* f, int64_t deadline) {
    (void)f;
    if (deadline < 0) return -1;
    int64_t left = deadline - util_steady_ms();
    return left < 1 ? 1 : (int)left;
}

static bool fr_send_frame(framer* f, uint8_t t, uint8_t flags, uint32_t stream, const void* payload,
                          size_t len) {
    apx_str h = {0};
    frame_header(&h, (uint32_t)len, t, flags, stream);
    apx_str_append(&h, (const char*)payload, len);
    bool ok = tls_client_write_all(f->tls, (const uint8_t*)h.data, h.len,
                                   fr_remaining(f, f->deadline_now));
    apx_str_free(&h);
    return ok;
}

static bool fr_fill(framer* f, size_t n) {
    while (f->pending.len < n) {
        uint8_t buf[16384];
        int r = tls_client_read_some(f->tls, buf, sizeof buf, fr_remaining(f, f->deadline_now));
        if (r < 0) {
            apx_str_assign_c(&f->err, tls_client_error(f->tls));
            return false;
        }
        if (r == 0) {
            apx_str_assign_c(&f->err, "h2: connection closed");
            return false;
        }
        apx_str_append(&f->pending, (const char*)buf, (size_t)r);
    }
    return true;
}

static bool fr_next_frame(framer* f, uint8_t* type, uint8_t* flags, uint32_t* stream,
                          apx_str* payload) {
    if (!fr_fill(f, 9)) return false;
    uint32_t len = ((uint32_t)(uint8_t)f->pending.data[0] << 16) |
                   ((uint32_t)(uint8_t)f->pending.data[1] << 8) | (uint8_t)f->pending.data[2];
    *type = (uint8_t)f->pending.data[3];
    *flags = (uint8_t)f->pending.data[4];
    *stream = ((uint32_t)(uint8_t)f->pending.data[5] << 24) |
              ((uint32_t)(uint8_t)f->pending.data[6] << 16) |
              ((uint32_t)(uint8_t)f->pending.data[7] << 8) | (uint32_t)(uint8_t)f->pending.data[8];
    *stream &= 0x7fffffff;
    if (len > 1u << 20) {
        apx_str_assign_c(&f->err, "h2: oversized frame");
        return false;
    }
    memmove(f->pending.data, f->pending.data + 9, f->pending.len - 9);
    f->pending.len -= 9;
    if (len > 0 && !fr_fill(f, len)) return false;
    apx_str_assign(payload, apx_cstr(&f->pending), len);
    memmove(f->pending.data, f->pending.data + len, f->pending.len - len);
    f->pending.len -= len;
    return true;
}

static void fr_free(framer* f) {
    apx_str_free(&f->err);
    apx_str_free(&f->pending);
}

void h2_conn_init(h2_conn* c) {
    memset(c, 0, sizeof *c);
    tls_client_init(&c->tls);
    c->next_stream = 1;
}

void h2_conn_close(h2_conn* c) {
    tls_client_close(&c->tls);
    tls_client_free(&c->tls);
    tls_client_init(&c->tls);
    c->open = false;
    c->next_stream = 1;
    apx_str_clear(&c->host);
    c->port = 0;
    if (c->hpack_dyn) {
        dyn_free((hpack_dyn_table*)c->hpack_dyn);
        c->hpack_dyn = NULL;
    }
}

void h2_conn_free(h2_conn* c) {
    h2_conn_close(c);
    tls_client_free(&c->tls);
    apx_str_free(&c->host);
}

static int finish_block(h2_conn* conn, const apx_str* header_block, apx_kv_vec* decoded,
                        bool* got_headers) {
    hpack_dyn_table* dyn = (hpack_dyn_table*)conn->hpack_dyn;
    if (!dyn) {
        dyn = (hpack_dyn_table*)calloc(1, sizeof *dyn);
        if (!dyn) apx_oom();
        dyn->max_size = 4096;
        conn->hpack_dyn = dyn;
    }
    apx_kv_vec tmp = {0};
    if (!hpack_decode((const uint8_t*)apx_cstr(header_block), header_block->len, dyn, &tmp))
        return 0;
    int st = 0;
    for (size_t i = 0; i < tmp.n; i++)
        if (strcmp(apx_cstr(&tmp.items[i].key), ":status") == 0) {
            st = atoi(apx_cstr(&tmp.items[i].val));
            break;
        }
    if (st >= 100 && st < 200) {
        apx_kv_vec_free(&tmp);
        return 1;
    }
    apx_kv_vec_free(decoded);
    *decoded = tmp;
    *got_headers = true;
    return 2;
}

static bool exchange_once(h2_conn* conn, const char* scheme, const char* method,
                          const char* target, const apx_kv_vec* headers, const char* body,
                          size_t body_len, int64_t deadline, http_response* out) {
    framer f;
    memset(&f, 0, sizeof f);
    f.tls = &conn->tls;
    f.deadline_now = deadline;

    bool result = false;

    if (!conn->open) {
        const char* alpn[] = {"h2", "http/1.1"};
        tls_client_set_alpn(&conn->tls, alpn, 2);
        if (!tls_client_connect(&conn->tls, apx_cstr(&conn->host), conn->port,
                                fr_remaining(&f, deadline))) {
            apx_str_assign_c(&out->error, tls_client_error(&conn->tls));
            goto done;
        }
        if (strcmp(tls_client_negotiated_proto(&conn->tls), "h2") != 0) {
            const char* np = tls_client_negotiated_proto(&conn->tls);
            apx_str_assign_c(&out->error, "h2: server did not negotiate h2 (");
            apx_str_append_c(&out->error, np[0] ? np : "none");
            apx_str_append_ch(&out->error, ')');
            goto done;
        }
        static const char kPreface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        apx_str settings = {0};
        put_u16(&settings, 2);
        put_u32(&settings, 0);
        put_u16(&settings, 4);
        put_u32(&settings, 0x3fff0000);
        apx_str data = {0};
        apx_str_append_c(&data, kPreface);
        apx_str fh = {0};
        frame_header(&fh, (uint32_t)settings.len, FT_SETTINGS, 0, 0);
        apx_str_append_str(&data, &fh);
        apx_str_append_str(&data, &settings);
        apx_str wu = {0};
        put_u32(&wu, 0x3fff0000);
        apx_str fh2 = {0};
        frame_header(&fh2, 4, FT_WINDOW_UPDATE, 0, 0);
        apx_str_append_str(&data, &fh2);
        apx_str_append_str(&data, &wu);
        if (!tls_client_write_all(&conn->tls, (const uint8_t*)data.data, data.len,
                                  fr_remaining(&f, deadline))) {
            apx_str_assign_c(&out->error, tls_client_error(&conn->tls));
            apx_str_free(&settings);
            apx_str_free(&data);
            apx_str_free(&fh);
            apx_str_free(&wu);
            apx_str_free(&fh2);
            goto done;
        }
        apx_str_free(&settings);
        apx_str_free(&data);
        apx_str_free(&fh);
        apx_str_free(&wu);
        apx_str_free(&fh2);
        conn->next_stream = 1;
        conn->open = true;
    }

    uint32_t stream = conn->next_stream;
    conn->next_stream += 2;

    {
        apx_str block = {0};
        hpack_encode_literal(&block, ":method", method);
        hpack_encode_literal(&block, ":scheme", scheme);
        hpack_encode_literal(&block, ":authority", apx_cstr(&conn->host));
        hpack_encode_literal(&block, ":path", target);
        static const char* const kForbidden[] = {
            "host", "connection", "content-length", "transfer-encoding",
            "keep-alive", "upgrade", "proxy-connection", "te", "trailer"};
        for (size_t i = 0; i < headers->n; i++) {
            apx_str name = {0};
            util_to_lower_out(&name, apx_cstr(&headers->items[i].key));
            bool skip = false;
            for (size_t k = 0; k < sizeof kForbidden / sizeof kForbidden[0]; k++)
                if (strcmp(apx_cstr(&name), kForbidden[k]) == 0) {
                    skip = true;
                    break;
                }
            if (skip || name.len == 0 || name.data[0] == ':') {
                apx_str_free(&name);
                continue;
            }
            hpack_encode_literal(&block, apx_cstr(&name), apx_cstr(&headers->items[i].val));
            apx_str_free(&name);
        }
        if (body_len) {
            char lenbuf[24];
            snprintf(lenbuf, sizeof lenbuf, "%zu", body_len);
            hpack_encode_literal(&block, "content-length", lenbuf);
        }
        uint8_t flags = FLAG_END_HEADERS | (body_len == 0 ? FLAG_END_STREAM : 0);
        if (getenv("APEX_DEBUG_HTTP")) {
            fprintf(stderr, "[apex-h2] >>> %s https://%s%s (stream %u)\n", method,
                    apx_cstr(&conn->host), target, stream);
            for (size_t i = 0; i < headers->n; i++)
                fprintf(stderr, "[apex-h2] >>> %s: %s\n", apx_cstr(&headers->items[i].key),
                        apx_cstr(&headers->items[i].val));
        }
        if (!fr_send_frame(&f, FT_HEADERS, flags, stream, block.data, block.len)) {
            apx_str_assign_c(&out->error, tls_client_error(f.tls));
            apx_str_free(&block);
            goto done;
        }
        apx_str_free(&block);
        for (size_t off = 0; off < body_len; off += K_MAX_FRAME_SEND) {
            size_t n = K_MAX_FRAME_SEND < body_len - off ? K_MAX_FRAME_SEND : body_len - off;
            bool last = (off + n == body_len);
            if (!fr_send_frame(&f, FT_DATA, last ? FLAG_END_STREAM : 0, stream, body + off, n)) {
                apx_str_assign_c(&out->error, tls_client_error(f.tls));
                goto done;
            }
        }
    }

    {
        apx_str header_block = {0};
        bool got_headers = false, end_stream = false, block_done = false;
        apx_kv_vec decoded = {0};

        while (!end_stream) {
            uint8_t type, flags;
            uint32_t fr_stream;
            apx_str payload = {0};
            if (!fr_next_frame(&f, &type, &flags, &fr_stream, &payload)) {
                h2_conn_close(conn);
                apx_str_assign_c(&out->error, f.err.len ? apx_cstr(&f.err) : "h2: read failed");
                apx_str_free(&payload);
                apx_str_free(&header_block);
                apx_kv_vec_free(&decoded);
                goto done;
            }
            if (fr_stream != 0 && fr_stream != stream) {
                apx_str_free(&payload);
                continue;
            }
            switch (type) {
                case FT_SETTINGS: {
                    if (!(flags & FLAG_ACK)) {
                        if (!fr_send_frame(&f, FT_SETTINGS, FLAG_ACK, 0, NULL, 0)) {
                            apx_str_assign_c(&out->error, tls_client_error(f.tls));
                            apx_str_free(&payload);
                            apx_str_free(&header_block);
                            apx_kv_vec_free(&decoded);
                            goto done;
                        }
                    }
                    break;
                }
                case FT_PING: {
                    if (!(flags & FLAG_ACK) && payload.len == 8) {
                        if (!fr_send_frame(&f, FT_PING, FLAG_ACK, 0, payload.data, 8)) {
                            apx_str_assign_c(&out->error, tls_client_error(f.tls));
                            apx_str_free(&payload);
                            apx_str_free(&header_block);
                            apx_kv_vec_free(&decoded);
                            goto done;
                        }
                    }
                    break;
                }
                case FT_HEADERS: {
                    const char* p = payload.data;
                    size_t n = payload.len;
                    if (flags & FLAG_PADDED) {
                        if (n == 0) {
                            apx_str_assign_c(&out->error, "h2: bad padding");
                            apx_str_free(&payload);
                            apx_str_free(&header_block);
                            apx_kv_vec_free(&decoded);
                            goto done;
                        }
                        size_t pad = (uint8_t)p[0];
                        p += 1;
                        n -= 1;
                        if (pad > n) {
                            apx_str_assign_c(&out->error, "h2: bad padding");
                            apx_str_free(&payload);
                            apx_str_free(&header_block);
                            apx_kv_vec_free(&decoded);
                            goto done;
                        }
                        n -= pad;
                    }
                    if (flags & FLAG_PRIORITY) {
                        if (n < 5) {
                            apx_str_assign_c(&out->error, "h2: bad priority");
                            apx_str_free(&payload);
                            apx_str_free(&header_block);
                            apx_kv_vec_free(&decoded);
                            goto done;
                        }
                        p += 5;
                        n -= 5;
                    }
                    if (block_done) {
                        if (flags & FLAG_END_STREAM) end_stream = true;
                        break;
                    }
                    apx_str_append(&header_block, p, n);
                    if (flags & FLAG_END_HEADERS) {
                        block_done = true;
                        int r = finish_block(conn, &header_block, &decoded, &got_headers);
                        if (r == 0) {
                            apx_str_assign_c(&out->error, "h2: HPACK decode failed");
                            apx_str_free(&payload);
                            apx_str_free(&header_block);
                            apx_kv_vec_free(&decoded);
                            goto done;
                        }
                        if (r == 1) {
                            apx_str_clear(&header_block);
                            block_done = false;
                        }
                    }
                    if (flags & FLAG_END_STREAM) end_stream = true;
                    break;
                }
                case FT_CONTINUATION: {
                    if (!block_done) {
                        apx_str_append(&header_block, apx_cstr(&payload), payload.len);
                        if (flags & FLAG_END_HEADERS) {
                            block_done = true;
                            int r = finish_block(conn, &header_block, &decoded, &got_headers);
                            if (r == 0) {
                                apx_str_assign_c(&out->error, "h2: HPACK decode failed");
                                apx_str_free(&payload);
                                apx_str_free(&header_block);
                                apx_kv_vec_free(&decoded);
                                goto done;
                            }
                            if (r == 1) {
                                apx_str_clear(&header_block);
                                block_done = false;
                            }
                        }
                    }
                    break;
                }
                case FT_DATA: {
                    const char* p = payload.data;
                    size_t n = payload.len;
                    if (flags & FLAG_PADDED) {
                        if (n == 0) {
                            apx_str_assign_c(&out->error, "h2: bad padding");
                            apx_str_free(&payload);
                            apx_str_free(&header_block);
                            apx_kv_vec_free(&decoded);
                            goto done;
                        }
                        size_t pad = (uint8_t)p[0];
                        p += 1;
                        n -= 1;
                        if (pad > n) {
                            apx_str_assign_c(&out->error, "h2: bad padding");
                            apx_str_free(&payload);
                            apx_str_free(&header_block);
                            apx_kv_vec_free(&decoded);
                            goto done;
                        }
                        n -= pad;
                    }
                    if (out->body.len + n > K_BODY_CAP) {
                        apx_str_assign_c(&out->error, "h2: response too large");
                        apx_str_free(&payload);
                        apx_str_free(&header_block);
                        apx_kv_vec_free(&decoded);
                        goto done;
                    }
                    apx_str_append(&out->body, p, n);
                    if (flags & FLAG_END_STREAM) end_stream = true;
                    break;
                }
                case FT_RST_STREAM: {
                    uint32_t code = payload.len >= 4
                                        ? ((uint32_t)(uint8_t)payload.data[0] << 24) |
                                              ((uint32_t)(uint8_t)payload.data[1] << 16) |
                                              ((uint32_t)(uint8_t)payload.data[2] << 8) |
                                              (uint32_t)(uint8_t)payload.data[3]
                                        : 0;
                    char buf[64];
                    snprintf(buf, sizeof buf, "h2: stream reset (code %u)", code);
                    apx_str_assign_c(&out->error, buf);
                    apx_str_free(&payload);
                    apx_str_free(&header_block);
                    apx_kv_vec_free(&decoded);
                    goto done;
                }
                case FT_GOAWAY: {
                    h2_conn_close(conn);
                    apx_str_assign_c(&out->error, "h2: server sent GOAWAY");
                    apx_str_free(&payload);
                    apx_str_free(&header_block);
                    apx_kv_vec_free(&decoded);
                    goto done;
                }
                default:
                    break;
            }
            apx_str_free(&payload);
        }

        if (!got_headers) {
            apx_str_assign_c(&out->error, "h2: no response headers");
            apx_str_free(&header_block);
            apx_kv_vec_free(&decoded);
            goto done;
        }
        for (size_t i = 0; i < decoded.n; i++) {
            if (getenv("APEX_DEBUG_HTTP"))
                fprintf(stderr, "[apex-h2] %s: %s\n", apx_cstr(&decoded.items[i].key),
                        apx_cstr(&decoded.items[i].val));
            if (strcmp(apx_cstr(&decoded.items[i].key), ":status") == 0) {
                out->status = atoi(apx_cstr(&decoded.items[i].val));
                apx_str_assign(&out->reason, apx_cstr(&decoded.items[i].val),
                               decoded.items[i].val.len);
            } else if (decoded.items[i].key.len && decoded.items[i].key.data[0] != ':') {
                apx_kv* existing =
                    apx_kv_map_find(&out->headers, apx_cstr(&decoded.items[i].key));
                if (!existing) {
                    apx_kv_map_set(&out->headers, apx_cstr(&decoded.items[i].key),
                                   apx_cstr(&decoded.items[i].val), decoded.items[i].val.len);
                } else {
                    apx_str_append_c(&existing->val, ", ");
                    apx_str_append_str(&existing->val, &decoded.items[i].val);
                }
            }
        }
        for (size_t i = 0; i < decoded.n; i++)
            if (strcmp(apx_cstr(&decoded.items[i].key), "set-cookie") == 0) {
                apx_kv sc;
                memset(&sc, 0, sizeof sc);
                apx_str_assign_c(&sc.key, "set-cookie");
                apx_str_assign(&sc.val, apx_cstr(&decoded.items[i].val),
                               decoded.items[i].val.len);
                apx_kv_vec_push(&out->set_cookies, sc);
            }
        if (out->status <= 0) {
            apx_str_assign_c(&out->error, "h2: no :status in response");
            apx_str_free(&header_block);
            apx_kv_vec_free(&decoded);
            goto done;
        }
        result = true;
        apx_str_free(&header_block);
        apx_kv_vec_free(&decoded);
    }

done:
    fr_free(&f);
    return result;
}

bool h2_exchange(h2_conn* conn, const char* host, uint16_t port, const char* scheme,
                 const char* method, const char* target, const apx_kv_vec* headers,
                 const char* body, size_t body_len, int64_t deadline, http_response* out) {
    if (strcmp(scheme, "https") != 0) {
        apx_str_assign_c(&out->error, "h2: requires https");
        return false;
    }
    bool reused = false;
    if (conn->open) reused = (strcmp(apx_cstr(&conn->host), host) == 0 && conn->port == port);
    if (!reused) {
        h2_conn_close(conn);
        apx_str_assign_c(&conn->host, host);
        conn->port = port;
    }
    int64_t start = util_steady_ms();
    if (exchange_once(conn, scheme, method, target, headers, body, body_len, deadline, out)) {
        out->elapsed_ms = util_steady_ms() - start;
        return true;
    }
    if (reused && out->status == 0) {
        if (getenv("APEX_DEBUG_HTTP"))
            fprintf(stderr, "[apex-h2] stale reused connection (%s); reconnecting\n",
                    apx_cstr(&out->error));
        h2_conn_close(conn);
        apx_str_assign_c(&conn->host, host);
        conn->port = port;
        http_response_reset(out);
        if (exchange_once(conn, scheme, method, target, headers, body, body_len, deadline, out)) {
            out->elapsed_ms = util_steady_ms() - start;
            return true;
        }
    }
    out->elapsed_ms = util_steady_ms() - start;
    return false;
}