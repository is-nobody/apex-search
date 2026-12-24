// source/h2.c
// Implementation of HTTP/2 for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#include "h2.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hpack_tables.inc"

// frame types from rfc 9113 section 6
enum frame_type {
    FT_DATA = 0,               // stream payload data
    FT_HEADERS = 1,            // compressed header block fragment
    FT_PRIORITY = 2,           // stream priority, unused here
    FT_RST_STREAM = 3,         // hard stream reset
    FT_SETTINGS = 4,          // connection parameter exchange
    FT_PUSH_PROMISE = 5,       // server push, client refuses it implicitly
    FT_PING = 6,               // keepalive probe or ack
    FT_GOAWAY = 7,             // server is shutting the connection down
    FT_WINDOW_UPDATE = 8,      // flow-control credit grant
    FT_CONTINUATION = 9,       // continuation of a split header block
};

#define FLAG_END_STREAM 0x1   // sender half of the stream is closed
#define FLAG_ACK 0x1          // acknowledgement for settings and ping frames
#define FLAG_END_HEADERS 0x4  // header block is complete, no continuation follows
#define FLAG_PADDED 0x8       // payload starts with a one byte padding length
#define FLAG_PRIORITY 0x20   // headers payload starts with five priority bytes

#define K_MAX_FRAME_SEND 16384   // max payload we emit, the spec default frame size
#define K_BODY_CAP (8u * 1024 * 1024)   // cap on response body to bound memory use

// appends a 24 bit big endian value, the frame length width
static void put_u24(apx_str* s, uint32_t v) {
    apx_str_append_ch(s, (char)((v >> 16) & 0xff));   // high byte first
    apx_str_append_ch(s, (char)((v >> 8) & 0xff));    // middle byte
    apx_str_append_ch(s, (char)(v & 0xff));           // low byte last
}
// appends a 16 bit big endian value
static void put_u16(apx_str* s, uint16_t v) {
    apx_str_append_ch(s, (char)(v >> 8));             // high byte first
    apx_str_append_ch(s, (char)(v & 0xff));            // low byte last
}
// appends a 32 bit big endian value
static void put_u32(apx_str* s, uint32_t v) {
    apx_str_append_ch(s, (char)((v >> 24) & 0xff));   // high byte first
    apx_str_append_ch(s, (char)((v >> 16) & 0xff));
    apx_str_append_ch(s, (char)((v >> 8) & 0xff));
    apx_str_append_ch(s, (char)(v & 0xff));           // low byte last
}

// writes the nine byte fixed frame header: length, type, flags, stream id
static void frame_header(apx_str* h, uint32_t len, uint8_t t, uint8_t flags, uint32_t stream) {
    apx_str_clear(h);
    put_u24(h, len);                               // payload length, 24 bits
    apx_str_append_ch(h, (char)t);                 // frame type byte
    apx_str_append_ch(h, (char)flags);             // flag bitfield
    put_u32(h, stream & 0x7fffffff);               // stream id, top bit reserved
}

// node of the binary decoding tree, sym -1 means internal node
typedef struct huff_node {
    int32_t sym;                                   // decoded symbol or -1 if internal
    int32_t child[2];                              // child node indexes by bit value
} huff_node;

// growable array backing the huffman decoding tree
typedef struct huff_tree {
    huff_node* nodes;                              // node array, index 0 is the root
    size_t n, cap;                                // used count and capacity
} huff_tree;

static apx_mutex g_huff_mu;                        // guards the lazy tree build
static huff_tree g_huff;                           // shared decode tree, built once
static bool g_huff_mu_ready = false;               // mutex init flag

// allocates one tree node, growing the backing array as needed
static int32_t huff_new_node(huff_tree* t) {
    if (t->n == t->cap) {                          // array is full
        t->cap = t->cap ? t->cap * 2 : 1024;       // double or start at 1024
        t->nodes = (huff_node*)realloc(t->nodes, t->cap * sizeof(huff_node));
        if (!t->nodes) apx_oom();                 // fatal on allocation failure
    }
    t->nodes[t->n].sym = -1;                       // fresh node is internal
    t->nodes[t->n].child[0] = -1;                 // no children yet
    t->nodes[t->n].child[1] = -1;
    return (int32_t)t->n++;                        // return the node index
}

// builds the decoding tree from the static code table: each code word is walked
// bit by bit from its most significant bit, creating internal nodes as needed,
// and the leaf stores the symbol that code word represents
static void huff_build(huff_tree* t) {
    huff_new_node(t);                              // node 0 is the root
    for (int sym = 0; sym < 257; sym++) {          // 256 symbols plus eos
        uint32_t code = kHuffCode[sym];
        uint8_t len = kHuffLen[sym];
        int32_t cur = 0;                            // walk starts at the root
        for (int bit = len - 1; bit >= 0; bit--) {  // msb first
            int b = (code >> bit) & 1;
            if (t->nodes[cur].child[b] < 0) {      // branch missing, create it
                int32_t idx = huff_new_node(t);
                t->nodes[cur].child[b] = idx;
            }
            cur = t->nodes[cur].child[b];          // descend one level
        }
        t->nodes[cur].sym = sym;                   // leaf records the symbol
    }
}

// returns the shared tree, building it lazily under a lock on first use
static const huff_tree* huff_tree_get(void) {
    if (!g_huff_mu_ready) {                        // mutex not initialized yet
        apx_mutex_init(&g_huff_mu);
        g_huff_mu_ready = true;
    }
    apx_mutex_lock(&g_huff_mu);                    // lock around the check+build
    if (g_huff.nodes == NULL) huff_build(&g_huff); // one time build
    apx_mutex_unlock(&g_huff_mu);
    return &g_huff;                                 // safe to read after build
}

// decodes a huffman coded byte sequence by walking the tree one bit at a time.
// the eos symbol (256) is never appended, it only resets the walk; a depth
// guard rejects bit strings that stay internal for more than 30 levels
static bool huff_decode(const huff_tree* t, const uint8_t* p, size_t n, apx_str* out) {
    int32_t cur = 0;                                // current node, start at root
    int depth = 0;                                  // steps since last leaf
    for (size_t i = 0; i < n; i++) {
        for (int bit = 7; bit >= 0; bit--) {        // msb of each byte first
            int b = (p[i] >> bit) & 1;
            cur = t->nodes[cur].child[b];          // follow the branch
            if (cur < 0) return false;             // dangling branch, bad code
            if (t->nodes[cur].sym >= 0) {          // reached a leaf
                if (t->nodes[cur].sym < 256) apx_str_append_ch(out, (char)t->nodes[cur].sym);
                cur = 0;                           // restart at the root
                depth = 0;
            } else if (++depth > 30) {             // code longer than any valid one
                return false;
            }
        }
    }
    return true;                                    // trailing partial code is ignored
}

// cursor over a hpack block, bad is set on any malformed input
typedef struct hpack_reader {
    const uint8_t* p;                              // block start
    size_t n, off;                                 // block length and cursor
    bool bad;                                      // parse error flag
} hpack_reader;

// decodes an integer with an n-bit prefix: when the prefix is all ones the
// real value continues as a 7-bits-per-byte varint, most significant group last
static uint64_t hp_int_with_prefix(hpack_reader* r, unsigned prefix_bits, uint64_t first) {
    uint64_t max_prefix = (1ull << prefix_bits) - 1;   // all ones pattern
    uint64_t v = first & max_prefix;                // prefix bits only
    if (v < max_prefix) return v;                   // value fits in the prefix
    uint64_t m = 0;                                 // shift for the current byte
    for (;;) {
        if (r->off >= r->n) {                       // ran out of input
            r->bad = true;
            return v;
        }
        uint8_t b = r->p[r->off++];                 // next continuation byte
        v += (uint64_t)(b & 0x7f) << m;             // add the low 7 bits
        if (!(b & 0x80)) return v;                  // high bit clear: done
        m += 7;                                     // next byte shifts 7 more
        if (m > 42) {                               // far beyond 64 bits, reject
            r->bad = true;
            return v;
        }
    }
}

// reads one string field: huffman bit, 7-bit prefix length, then the bytes
static bool hp_str(hpack_reader* r, apx_str* out) {
    if (r->off >= r->n) {                          // nothing left to read
        r->bad = true;
        return false;
    }
    bool huff = (r->p[r->off] & 0x80) != 0;        // top bit means huffman coded
    uint64_t len = hp_int_with_prefix(r, 7, r->p[r->off++]);  // length after the flag
    if (r->bad || len > r->n - r->off) {           // length past end of block
        r->bad = true;
        return false;
    }
    if (huff) {
        if (!huff_decode(huff_tree_get(), r->p + r->off, (size_t)len, out)) {
            r->bad = true;                         // invalid code word
            return false;
        }
    } else {
        apx_str_assign(out, (const char*)r->p + r->off, (size_t)len);  // raw copy
    }
    r->off += (size_t)len;                         // consume the string bytes
    return true;
}

// reads one byte, flags the reader bad at end of input
static uint8_t hp_u8(hpack_reader* r) {
    if (r->off >= r->n) {
        r->bad = true;                             // read past end
        return 0;
    }
    return r->p[r->off++];                         // consume and return
}

// writes a string field: 7-bit prefix length, longer lengths as a varint
static void hpack_encode_str(apx_str* out, const char* s, size_t n) {
    if (n < 127) {
        apx_str_append_ch(out, (char)n);           // short form, no huffman bit
    } else {
        apx_str_append_ch(out, (char)127);          // 127 means read the varint
        size_t v = n - 127;                         // remainder after the prefix
        while (v >= 128) {
            apx_str_append_ch(out, (char)((v & 0x7f) | 0x80));  // continuation byte
            v >>= 7;
        }
        apx_str_append_ch(out, (char)v);            // final low group, no high bit
    }
    apx_str_append(out, s, n);                     // raw bytes, never huffman coded
}

// writes a literal header field with a new name (opcode 0x00, no indexing)
static void hpack_encode_literal(apx_str* out, const char* name, const char* value) {
    apx_str_append_ch(out, (char)0x00);            // literal, new name, never indexed
    hpack_encode_str(out, name, strlen(name));
    hpack_encode_str(out, value, strlen(value));
}

// connection-wide hpack dynamic table, newest entry first
typedef struct hpack_dyn_table {
    apx_kv* entries;                              // entry array, index 0 is newest
    size_t n, cap;                                 // count and capacity
    size_t bytes;                                  // sum of entry sizes for eviction
    size_t max_size;                               // protocol cap in bytes
} hpack_dyn_table;

// hpack entry size is name + value lengths plus the 32 byte overhead
static size_t dyn_entry_size(const apx_str* a, const apx_str* b) {
    return a->len + b->len + 32;                   // per rfc 7541 section 4.1
}

// inserts a header at the front and evicts oldest entries past the cap. when the
// entry alone exceeds the max size the whole table is emptied instead
static void dyn_add(hpack_dyn_table* t, const char* name, const char* value) {
    apx_str n = {0}, v = {0};
    apx_str_assign_c(&n, name);
    apx_str_assign_c(&v, value);
    size_t sz = dyn_entry_size(&n, &v);
    if (sz > t->max_size) {                        // entry can never fit
        for (size_t i = 0; i < t->n; i++) apx_kv_free(&t->entries[i]);
        t->n = 0;                                  // empty the whole table
        t->bytes = 0;
        apx_str_free(&n);
        apx_str_free(&v);
        return;
    }
    if (t->n == t->cap) {                          // grow the entry array
        t->cap = t->cap ? t->cap * 2 : 16;
        t->entries = (apx_kv*)realloc(t->entries, t->cap * sizeof(apx_kv));
        if (!t->entries) apx_oom();
    }
    memmove(t->entries + 1, t->entries, t->n * sizeof(apx_kv));  // shift down one slot
    t->entries[0].key = n;                         // newest goes to index 0
    t->entries[0].val = v;
    t->n++;
    t->bytes += sz;

    while (t->bytes > t->max_size && t->n > 0) {  // evict from the tail
        t->bytes -= dyn_entry_size(&t->entries[t->n - 1].key, &t->entries[t->n - 1].val);
        apx_kv_free(&t->entries[t->n - 1]);
        t->n--;                                    // oldest entry dropped
    }
}

// applies a new size cap from a dynamic table size update, evicting if needed
static void dyn_set_max(hpack_dyn_table* t, size_t m) {
    if (m > 4096) m = 4096;                        // we never advertise more
    t->max_size = m;
    while (t->bytes > t->max_size && t->n > 0) {  // evict from the tail
        t->bytes -= dyn_entry_size(&t->entries[t->n - 1].key, &t->entries[t->n - 1].val);
        apx_kv_free(&t->entries[t->n - 1]);
        t->n--;                                    // oldest entry dropped
    }
}

// frees all entries and the table itself
static void dyn_free(hpack_dyn_table* t) {
    for (size_t i = 0; i < t->n; i++) apx_kv_free(&t->entries[i]);
    free(t->entries);                             // entry array
    free(t);                                       // table struct
}

// resolves a hpack index to a header pair. indexes 1..61 hit the static table,
// 62 and up address the dynamic table where 62 is the most recently added entry
static bool lookup_index(uint64_t idx, const hpack_dyn_table* dyn, apx_str* name, apx_str* value) {
    if (idx == 0) return false;                   // index zero is invalid
    if (idx <= 61) {                              // static table range
        apx_str_assign_c(name, kHpackStatic[idx - 1].name);
        apx_str_assign_c(value, kHpackStatic[idx - 1].value);
        return true;
    }
    uint64_t d = idx - 62;                        // zero based dynamic slot
    if (d >= dyn->n) return false;                // index past the current entries
    apx_str_assign(name, apx_cstr(&dyn->entries[d].key), dyn->entries[d].key.len);
    apx_str_assign(value, apx_cstr(&dyn->entries[d].val), dyn->entries[d].val.len);
    return true;
}

// decodes a whole hpack block by dispatching on the top bits of each opcode:
// 1xxxxxxx is an indexed field, 01xxxxxx a literal with incremental indexing,
// 001xxxxx a dynamic table size update, anything else a literal without indexing
static bool hpack_decode(const uint8_t* p, size_t n, hpack_dyn_table* dyn, apx_kv_vec* out) {
    hpack_reader r = {p, n, 0, false};             // cursor over the block
    while (!r.bad && r.off < r.n) {
        uint8_t b = hp_u8(&r);                     // opcode byte
        if (r.bad) break;
        if (b & 0x80) {                            // indexed header field
            uint64_t idx = hp_int_with_prefix(&r, 7, b);  // 7-bit prefix index
            apx_str name = {0}, value = {0};
            if (r.bad || !lookup_index(idx, dyn, &name, &value)) {  // bad index kills the block
                apx_str_free(&name);
                apx_str_free(&value);
                return false;
            }
            apx_kv kv = {name, value};
            apx_kv_vec_push(out, kv);              // emit the resolved pair
        } else if (b & 0x40) {                     // literal, incremental indexing
            uint64_t idx = hp_int_with_prefix(&r, 6, b);  // 6-bit prefix index for the name
            apx_str name = {0}, value = {0};
            if (idx == 0) {                        // zero means a brand new name
                if (!hp_str(&r, &name)) {
                    apx_str_free(&name);
                    apx_str_free(&value);
                    return false;
                }
            } else if (!lookup_index(idx, dyn, &name, &value)) {  // indexed name, bad fails
                apx_str_free(&name);
                apx_str_free(&value);
                return false;
            } else {
                apx_str_clear(&value);             // keep the name, value comes next
            }
            if (!hp_str(&r, &value)) {              // literal value string
                apx_str_free(&name);
                apx_str_free(&value);
                return false;
            }
            dyn_add(dyn, apx_cstr(&name), apx_cstr(&value));  // add to the dynamic table
            apx_kv kv;
            kv.key = name;
            kv.val = value;
            apx_kv_vec_push(out, kv);
            name = (apx_str){0};                   // ownership moved into out and dyn,
            value = (apx_str){0};                  // the frees below are no-ops on zero
            apx_str_free(&name);
            apx_str_free(&value);
        } else if (b & 0x20) {                     // dynamic table size update
            dyn_set_max(dyn, (size_t)hp_int_with_prefix(&r, 5, b));  // apply the new cap
        } else {
            uint64_t idx = hp_int_with_prefix(&r, 4, b);  // literal, no indexing
            apx_str name = {0}, value = {0};
            if (idx == 0) {                        // zero means a brand new name
                if (!hp_str(&r, &name)) {
                    apx_str_free(&name);
                    apx_str_free(&value);
                    return false;
                }
            } else if (!lookup_index(idx, dyn, &name, &value)) {  // indexed name, bad fails
                apx_str_free(&name);
                apx_str_free(&value);
                return false;
            } else {
                apx_str_clear(&value);             // keep the name, value comes next
            }
            if (!hp_str(&r, &value)) {              // literal value string
                apx_str_free(&name);
                apx_str_free(&value);
                return false;
            }
            apx_kv kv;
            kv.key = name;
            kv.val = value;
            apx_kv_vec_push(out, kv);              // emitted but never tabled
            name = (apx_str){0};                   // ownership moved into out,
            value = (apx_str){0};                  // the frees below are no-ops on zero
            apx_str_free(&name);
            apx_str_free(&value);
        }
    }
    return !r.bad;                                 // any malformed byte poisons the result
}

// decodes a raw hpack block with a throwaway table, selftests only
bool h2_hpack_decode_for_test(const char* block, size_t len, apx_kv_vec* out) {
    hpack_dyn_table* dyn = (hpack_dyn_table*)calloc(1, sizeof *dyn);
    if (!dyn) apx_oom();
    dyn->max_size = 4096;                          // spec default cap
    bool ok = hpack_decode((const uint8_t*)block, len, dyn, out);
    dyn_free(dyn);                                 // table not reused between runs
    return ok;
}

// framing layer over the tls connection: writes whole frames, buffers reads
typedef struct framer {
    tls_client* tls;                                // transport to read and write
    apx_str err;                                   // last framing error message
    apx_str pending;                                // bytes read but not yet consumed
    int64_t deadline_now;                           // deadline used for every io wait
} framer;

// ms left until the deadline, -1 for no deadline, clamped to at least 1
static int fr_remaining(framer* f, int64_t deadline) {
    (void)f;
    if (deadline < 0) return -1;                   // no timeout requested
    int64_t left = deadline - util_steady_ms();
    return left < 1 ? 1 : (int)left;                // 1ms floor so poll never blocks forever
}

// writes one frame: header plus payload, in a single tls write
static bool fr_send_frame(framer* f, uint8_t t, uint8_t flags, uint32_t stream, const void* payload,
                          size_t len) {
    apx_str h = {0};
    frame_header(&h, (uint32_t)len, t, flags, stream);
    apx_str_append(&h, (const char*)payload, len);  // payload glued to the header
    bool ok = tls_client_write_all(f->tls, (const uint8_t*)h.data, h.len,
                                   fr_remaining(f, f->deadline_now));
    apx_str_free(&h);                             // frame buffer is scratch
    return ok;
}

// reads from tls until at least n bytes are buffered in pending
static bool fr_fill(framer* f, size_t n) {
    while (f->pending.len < n) {
        uint8_t buf[16384];
        int r = tls_client_read_some(f->tls, buf, sizeof buf, fr_remaining(f, f->deadline_now));
        if (r < 0) {
            apx_str_assign_c(&f->err, tls_client_error(f->tls));  // transport error
            return false;
        }
        if (r == 0) {
            apx_str_assign_c(&f->err, "h2: connection closed");  // orderly eof mid-frame
            return false;
        }
        apx_str_append(&f->pending, (const char*)buf, (size_t)r);  // stash the bytes
    }
    return true;
}

// parses the next frame out of the pending buffer, refilling from tls as needed.
// payload points into a copy handed to the caller; pending keeps any leftover bytes
static bool fr_next_frame(framer* f, uint8_t* type, uint8_t* flags, uint32_t* stream,
                          apx_str* payload) {
    if (!fr_fill(f, 9)) return false;              // need the fixed header first
    uint32_t len = ((uint32_t)(uint8_t)f->pending.data[0] << 16) |
                   ((uint32_t)(uint8_t)f->pending.data[1] << 8) | (uint8_t)f->pending.data[2];
    *type = (uint8_t)f->pending.data[3];
    *flags = (uint8_t)f->pending.data[4];
    *stream = ((uint32_t)(uint8_t)f->pending.data[5] << 24) |
              ((uint32_t)(uint8_t)f->pending.data[6] << 16) |
              ((uint32_t)(uint8_t)f->pending.data[7] << 8) | (uint32_t)(uint8_t)f->pending.data[8];
    *stream &= 0x7fffffff;                         // strip the reserved top bit
    if (len > 1u << 20) {
        apx_str_assign_c(&f->err, "h2: oversized frame");  // sanity bound on payload size
        return false;
    }
    memmove(f->pending.data, f->pending.data + 9, f->pending.len - 9);  // drop the header
    f->pending.len -= 9;
    if (len > 0 && !fr_fill(f, len)) return false;  // pull the full payload in
    apx_str_assign(payload, apx_cstr(&f->pending), len);  // copy out the payload
    memmove(f->pending.data, f->pending.data + len, f->pending.len - len);  // consume it
    f->pending.len -= len;
    return true;
}

// releases the framer scratch buffers
static void fr_free(framer* f) {
    apx_str_free(&f->err);                         // error message
    apx_str_free(&f->pending);                     // read buffer
}

// zeroes the connection and starts stream numbering from 1
void h2_conn_init(h2_conn* c) {
    memset(c, 0, sizeof *c);
    tls_client_init(&c->tls);
    c->next_stream = 1;                             // first valid client stream id
}

// tears down the session and hpack state but leaves the struct reusable
void h2_conn_close(h2_conn* c) {
    tls_client_close(&c->tls);
    tls_client_free(&c->tls);
    tls_client_init(&c->tls);                      // reinit so the struct can reconnect
    c->open = false;                               // next exchange redoes the handshake
    c->next_stream = 1;                             // stream ids restart on a new session
    apx_str_clear(&c->host);
    c->port = 0;
    if (c->hpack_dyn) {
        dyn_free((hpack_dyn_table*)c->hpack_dyn);  // dynamic table is per connection
        c->hpack_dyn = NULL;
    }
}

// close then release the remaining owned memory
void h2_conn_free(h2_conn* c) {
    h2_conn_close(c);
    tls_client_free(&c->tls);                     // second free is a no-op when closed
    apx_str_free(&c->host);
}

// decodes one complete header block. returns 0 on hpack failure, 1 when the
// block was only informational (1xx trailers are discarded), 2 for the final
// response headers which are stored in decoded
static int finish_block(h2_conn* conn, const apx_str* header_block, apx_kv_vec* decoded,
                        bool* got_headers) {
    hpack_dyn_table* dyn = (hpack_dyn_table*)conn->hpack_dyn;
    if (!dyn) {
        dyn = (hpack_dyn_table*)calloc(1, sizeof *dyn);  // lazily create on first response
        if (!dyn) apx_oom();
        dyn->max_size = 4096;                       // spec default cap
        conn->hpack_dyn = dyn;
    }
    apx_kv_vec tmp = {0};
    if (!hpack_decode((const uint8_t*)apx_cstr(header_block), header_block->len, dyn, &tmp))
        return 0;                                  // malformed hpack block
    int st = 0;
    for (size_t i = 0; i < tmp.n; i++)
        if (strcmp(apx_cstr(&tmp.items[i].key), ":status") == 0) {   // the status code
            st = atoi(apx_cstr(&tmp.items[i].val));
            break;
        }
    if (st >= 100 && st < 200) {                   // informational, a real block follows
        apx_kv_vec_free(&tmp);
        return 1;
    }
    apx_kv_vec_free(decoded);                     // drop any previous final headers
    *decoded = tmp;                                // take ownership of the new set
    *got_headers = true;
    return 2;                                      // final header block decoded
}

// runs one request/response exchange on a single stream: on a fresh
// connection it performs the tls handshake with alpn, sends the magic preface
// and initial settings, then writes the request and pumps frames until the
// server half-closes the stream
static bool exchange_once(h2_conn* conn, const char* scheme, const char* method,
                          const char* target, const apx_kv_vec* headers, const char* body,
                          size_t body_len, int64_t deadline, http_response* out) {
    framer f;
    memset(&f, 0, sizeof f);
    f.tls = &conn->tls;                             // frame over the connection transport
    f.deadline_now = deadline;

    bool result = false;

    if (!conn->open) {                              // first exchange on this connection
        const char* alpn[] = {"h2", "http/1.1"};
        tls_client_set_alpn(&conn->tls, alpn, 2);   // offer h2, fall back in alpn
        if (!tls_client_connect(&conn->tls, apx_cstr(&conn->host), conn->port,
                                fr_remaining(&f, deadline))) {
            apx_str_assign_c(&out->error, tls_client_error(&conn->tls));  // handshake failed
            goto done;
        }
        if (strcmp(tls_client_negotiated_proto(&conn->tls), "h2") != 0) {
            const char* np = tls_client_negotiated_proto(&conn->tls);
            apx_str_assign_c(&out->error, "h2: server did not negotiate h2 (");  // alpn refused h2
            apx_str_append_c(&out->error, np[0] ? np : "none");
            apx_str_append_ch(&out->error, ')');
            goto done;
        }
        // every http/2 connection starts with this exact 24 byte ascii preface;
        // a server seeing anything else must close the connection
        static const char kPreface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        apx_str settings = {0};
        put_u16(&settings, 2);                     // setting id 2: enable push
        put_u32(&settings, 0);                     // 0 disables server push
        put_u16(&settings, 4);                     // setting id 4: initial window size
        put_u32(&settings, 0x3fff0000);            // ~1gb so body flow control never stalls
        apx_str data = {0};
        apx_str_append_c(&data, kPreface);          // preface first, then frames
        apx_str fh = {0};
        frame_header(&fh, (uint32_t)settings.len, FT_SETTINGS, 0, 0);
        apx_str_append_str(&data, &fh);
        apx_str_append_str(&data, &settings);
        apx_str wu = {0};
        put_u32(&wu, 0x3fff0000);                   // connection window update, same trick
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
        conn->next_stream = 1;                     // handshake done, streams restart
        conn->open = true;                          // connection is reusable now
    }

    uint32_t stream = conn->next_stream;
    conn->next_stream += 2;                        // client streams are odd, server even

    {
        // build the hpack block with literal (never indexed) fields: no dynamic
        // table on our side keeps the encoder stateless and the block self contained
        apx_str block = {0};
        hpack_encode_literal(&block, ":method", method);   // request pseudo headers
        hpack_encode_literal(&block, ":scheme", scheme);
        hpack_encode_literal(&block, ":authority", apx_cstr(&conn->host));
        hpack_encode_literal(&block, ":path", target);
        // hop-by-hop and connection-managed headers are forbidden in http/2,
        // forwarding them would be a protocol violation
        static const char* const kForbidden[] = {
            "host", "connection", "content-length", "transfer-encoding",
            "keep-alive", "upgrade", "proxy-connection", "te", "trailer"};
        for (size_t i = 0; i < headers->n; i++) {
            apx_str name = {0};
            util_to_lower_out(&name, apx_cstr(&headers->items[i].key));  // names must be lowercase
            bool skip = false;
            for (size_t k = 0; k < sizeof kForbidden / sizeof kForbidden[0]; k++)
                if (strcmp(apx_cstr(&name), kForbidden[k]) == 0) {
                    skip = true;                    // drop the forbidden header
                    break;
                }
            if (skip || name.len == 0 || name.data[0] == ':') {  // empty or pseudo, skip it
                apx_str_free(&name);
                continue;
            }
            hpack_encode_literal(&block, apx_cstr(&name), apx_cstr(&headers->items[i].val));
            apx_str_free(&name);
        }
        if (body_len) {
            char lenbuf[24];
            snprintf(lenbuf, sizeof lenbuf, "%zu", body_len);
            hpack_encode_literal(&block, "content-length", lenbuf);  // explicit body length
        }
        uint8_t flags = FLAG_END_HEADERS | (body_len == 0 ? FLAG_END_STREAM : 0);  // half-close
        if (getenv("SINTER_DEBUG_HTTP")) {           // verbose request logging behind env flag
            fprintf(stderr, "[sinter-h2] >>> %s https://%s%s (stream %u)\n", method,
                    apx_cstr(&conn->host), target, stream);
            for (size_t i = 0; i < headers->n; i++)
                fprintf(stderr, "[sinter-h2] >>> %s: %s\n", apx_cstr(&headers->items[i].key),
                        apx_cstr(&headers->items[i].val));
        }
        if (!fr_send_frame(&f, FT_HEADERS, flags, stream, block.data, block.len)) {
            apx_str_assign_c(&out->error, tls_client_error(f.tls));
            apx_str_free(&block);
            goto done;
        }
        apx_str_free(&block);
        for (size_t off = 0; off < body_len; off += K_MAX_FRAME_SEND) {  // chunk the body
            size_t n = K_MAX_FRAME_SEND < body_len - off ? K_MAX_FRAME_SEND : body_len - off;
            bool last = (off + n == body_len);     // last chunk half-closes the stream
            if (!fr_send_frame(&f, FT_DATA, last ? FLAG_END_STREAM : 0, stream, body + off, n)) {
                apx_str_assign_c(&out->error, tls_client_error(f.tls));
                goto done;
            }
        }
    }

    {
        // response pump: accumulate header fragments across continuation frames,
        // decode each complete block once, and buffer body data until end_stream
        apx_str header_block = {0};
        bool got_headers = false, end_stream = false, block_done = false;
        apx_kv_vec decoded = {0};

        while (!end_stream) {                        // until the server half-closes
            uint8_t type, flags;
            uint32_t fr_stream;
            apx_str payload = {0};
            if (!fr_next_frame(&f, &type, &flags, &fr_stream, &payload)) {
                h2_conn_close(conn);                 // framing broke, connection unusable
                apx_str_assign_c(&out->error, f.err.len ? apx_cstr(&f.err) : "h2: read failed");
                apx_str_free(&payload);
                apx_str_free(&header_block);
                apx_kv_vec_free(&decoded);
                goto done;
            }
            if (fr_stream != 0 && fr_stream != stream) {  // other streams: we send none,
                apx_str_free(&payload);             // drop whatever the server interleaves
                continue;
            }
            switch (type) {
                case FT_SETTINGS: {
                    if (!(flags & FLAG_ACK)) {        // server settings, must ack them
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
                    if (!(flags & FLAG_ACK) && payload.len == 8) {  // echo probes back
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
                    if (flags & FLAG_PADDED) {        // strip pad length and padding
                        if (n == 0) {
                            apx_str_assign_c(&out->error, "h2: bad padding");
                            apx_str_free(&payload);
                            apx_str_free(&header_block);
                            apx_kv_vec_free(&decoded);
                            goto done;
                        }
                        size_t pad = (uint8_t)p[0];
                        p += 1;                       // skip pad length byte
                        n -= 1;
                        if (pad > n) {               // pad longer than the frame
                            apx_str_assign_c(&out->error, "h2: bad padding");
                            apx_str_free(&payload);
                            apx_str_free(&header_block);
                            apx_kv_vec_free(&decoded);
                            goto done;
                        }
                        n -= pad;
                    }
                    if (flags & FLAG_PRIORITY) {     // strip the five priority bytes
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
                    if (block_done) {               // post-trailer headers: flag only
                        if (flags & FLAG_END_STREAM) end_stream = true;
                        break;
                    }
                    apx_str_append(&header_block, p, n);  // accumulate the fragment
                    if (flags & FLAG_END_HEADERS) {  // block complete, decode it now
                        block_done = true;
                        int r = finish_block(conn, &header_block, &decoded, &got_headers);
                        if (r == 0) {
                            apx_str_assign_c(&out->error, "h2: HPACK decode failed");
                            apx_str_free(&payload);
                            apx_str_free(&header_block);
                            apx_kv_vec_free(&decoded);
                            goto done;
                        }
                        if (r == 1) {               // informational block, wait for the real one
                            apx_str_clear(&header_block);
                            block_done = false;
                        }
                    }
                    if (flags & FLAG_END_STREAM) end_stream = true;  // trailers only
                    break;
                }
                case FT_CONTINUATION: {
                    if (!block_done) {              // more fragments of an open block
                        apx_str_append(&header_block, apx_cstr(&payload), payload.len);
                        if (flags & FLAG_END_HEADERS) {  // block complete, decode it now
                            block_done = true;
                            int r = finish_block(conn, &header_block, &decoded, &got_headers);
                            if (r == 0) {
                                apx_str_assign_c(&out->error, "h2: HPACK decode failed");
                                apx_str_free(&payload);
                                apx_str_free(&header_block);
                                apx_kv_vec_free(&decoded);
                                goto done;
                            }
                            if (r == 1) {           // informational block, wait for the real one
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
                    if (flags & FLAG_PADDED) {        // strip pad length and padding
                        if (n == 0) {
                            apx_str_assign_c(&out->error, "h2: bad padding");
                            apx_str_free(&payload);
                            apx_str_free(&header_block);
                            apx_kv_vec_free(&decoded);
                            goto done;
                        }
                        size_t pad = (uint8_t)p[0];
                        p += 1;                       // skip pad length byte
                        n -= 1;
                        if (pad > n) {               // pad longer than the frame
                            apx_str_assign_c(&out->error, "h2: bad padding");
                            apx_str_free(&payload);
                            apx_str_free(&header_block);
                            apx_kv_vec_free(&decoded);
                            goto done;
                        }
                        n -= pad;
                    }
                    if (out->body.len + n > K_BODY_CAP) {  // refuse to buffer unbounded bodies
                        apx_str_assign_c(&out->error, "h2: response too large");
                        apx_str_free(&payload);
                        apx_str_free(&header_block);
                        apx_kv_vec_free(&decoded);
                        goto done;
                    }
                    apx_str_append(&out->body, p, n);  // grow the response body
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
                    snprintf(buf, sizeof buf, "h2: stream reset (code %u)", code);   // error code
                    apx_str_assign_c(&out->error, buf);
                    apx_str_free(&payload);
                    apx_str_free(&header_block);
                    apx_kv_vec_free(&decoded);
                    goto done;
                }
                case FT_GOAWAY: {
                    h2_conn_close(conn);             // server is done with this connection
                    apx_str_assign_c(&out->error, "h2: server sent GOAWAY");
                    apx_str_free(&payload);
                    apx_str_free(&header_block);
                    apx_kv_vec_free(&decoded);
                    goto done;
                }
                default:
                    break;                           // unknown frames are skipped per spec
            }
            apx_str_free(&payload);
        }

        if (!got_headers) {                        // stream ended before any headers
            apx_str_assign_c(&out->error, "h2: no response headers");
            apx_str_free(&header_block);
            apx_kv_vec_free(&decoded);
            goto done;
        }
        for (size_t i = 0; i < decoded.n; i++) {
            if (getenv("SINTER_DEBUG_HTTP"))           // verbose response logging
                fprintf(stderr, "[sinter-h2] %s: %s\n", apx_cstr(&decoded.items[i].key),
                        apx_cstr(&decoded.items[i].val));
            if (strcmp(apx_cstr(&decoded.items[i].key), ":status") == 0) {
                out->status = atoi(apx_cstr(&decoded.items[i].val));  // pseudo header is the code
                apx_str_assign(&out->reason, apx_cstr(&decoded.items[i].val),
                               decoded.items[i].val.len);
            } else if (decoded.items[i].key.len && decoded.items[i].key.data[0] != ':') {
                apx_kv* existing =
                    apx_kv_map_find(&out->headers, apx_cstr(&decoded.items[i].key));
                if (!existing) {
                    apx_kv_map_set(&out->headers, apx_cstr(&decoded.items[i].key),
                                   apx_cstr(&decoded.items[i].val), decoded.items[i].val.len);
                } else {
                    // repeat headers fold into one comma separated value, per spec
                    apx_str_append_c(&existing->val, ", ");
                    apx_str_append_str(&existing->val, &decoded.items[i].val);
                }
            }
        }
        for (size_t i = 0; i < decoded.n; i++)      // set-cookie values never fold, keep raw
            if (strcmp(apx_cstr(&decoded.items[i].key), "set-cookie") == 0) {
                apx_kv sc;
                memset(&sc, 0, sizeof sc);
                apx_str_assign_c(&sc.key, "set-cookie");
                apx_str_assign(&sc.val, apx_cstr(&decoded.items[i].val),
                               decoded.items[i].val.len);
                apx_kv_vec_push(&out->set_cookies, sc);
            }
        if (out->status <= 0) {                     // guard against a missing :status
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
    fr_free(&f);                                     // release framing scratch
    return result;
}

// top level exchange entry: validates the scheme, reuses the connection for the
// same host and port, and retries once from scratch when a reused connection
// turned out to be stale (servers drop idle sessions without notice)
bool h2_exchange(h2_conn* conn, const char* host, uint16_t port, const char* scheme,
                 const char* method, const char* target, const apx_kv_vec* headers,
                 const char* body, size_t body_len, int64_t deadline, http_response* out) {
    if (strcmp(scheme, "https") != 0) {             // http/2 over plaintext is out of scope
        apx_str_assign_c(&out->error, "h2: requires https");
        return false;
    }
    bool reused = false;
    if (conn->open) reused = (strcmp(apx_cstr(&conn->host), host) == 0 && conn->port == port);
    if (!reused) {                                  // different endpoint, start over
        h2_conn_close(conn);
        apx_str_assign_c(&conn->host, host);
        conn->port = port;
    }
    int64_t start = util_steady_ms();
    if (exchange_once(conn, scheme, method, target, headers, body, body_len, deadline, out)) {
        out->elapsed_ms = util_steady_ms() - start;  // report total wall time
        return true;
    }
    if (reused && out->status == 0) {               // died before any response: stale session
        if (getenv("SINTER_DEBUG_HTTP"))
            fprintf(stderr, "[sinter-h2] stale reused connection (%s); reconnecting\n",
                    apx_cstr(&out->error));
        h2_conn_close(conn);                        // drop the dead connection
        apx_str_assign_c(&conn->host, host);
        conn->port = port;
        http_response_reset(out);                   // clear the failed attempt
        if (exchange_once(conn, scheme, method, target, headers, body, body_len, deadline, out)) {
            out->elapsed_ms = util_steady_ms() - start;
            return true;
        }
    }
    out->elapsed_ms = util_steady_ms() - start;
    return false;
}