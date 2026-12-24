// source/tls.c
// Implementation of TLS for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#include "tls.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto.h"
#include "x25519.h"

// cursor over a record/handshake buffer; every read checks bounds and
// latches a sticky bad flag instead of throwing
typedef struct tls_reader {
    const uint8_t* p;                            // base pointer
    size_t n, off;                               // total length and current offset
    bool bad;                                    // set once a read runs past the end
} tls_reader;

// points a reader at a byte range
static void tls_reader_init(tls_reader* r, const uint8_t* d, size_t len) {
    r->p = d;
    r->n = len;
    r->off = 0;
    r->bad = false;
}
static bool rd_ok(const tls_reader* r) { return r->off <= r->n; }   // no read has failed yet
static size_t rd_left(const tls_reader* r) { return r->n - r->off; }  // bytes left to consume
static void rd_fail(tls_reader* r) {
    r->bad = true;                               // latch the failure
    r->off = r->n;                               // force future reads to fail too
}
static uint8_t rd_u8(tls_reader* r) {            // read one byte, 0 on underrun
    if (r->off < r->n) return r->p[r->off++];
    rd_fail(r);
    return 0;
}
static uint16_t rd_u16(tls_reader* r) {          // read a big-endian u16
    if (r->off + 2 > r->n) {
        rd_fail(r);
        return 0;
    }
    uint16_t v = (uint16_t)((r->p[r->off] << 8) | r->p[r->off + 1]);
    r->off += 2;
    return v;
}
static uint32_t rd_u24(tls_reader* r) {          // read a big-endian 24-bit length
    if (r->off + 3 > r->n) {
        rd_fail(r);
        return 0;
    }
    uint32_t v = ((uint32_t)r->p[r->off] << 16) | ((uint32_t)r->p[r->off + 1] << 8) |
                 r->p[r->off + 2];
    r->off += 3;
    return v;
}
#if defined(__GNUC__)
// gcc-only: keep rd_u24 referenced
__attribute__((unused)) static uint32_t rd_u24_unused(tls_reader* r) { return rd_u24(r); }
#endif
static const uint8_t* rd_take(tls_reader* r, size_t k) {  // borrow k bytes without copying
    if (r->off + k > r->n) {
        rd_fail(r);
        return NULL;
    }
    const uint8_t* ret = r->p + r->off;
    r->off += k;
    return ret;
}
static void rd_skip(tls_reader* r, size_t k) {   // advance over k bytes
    if (r->off + k > r->n) {
        rd_fail(r);
        return;
    }
    r->off += k;
}

// tag length is 16 bytes for both supported aeads
static size_t aead_tag_len(const tls_aead* a) {
    (void)a;
    return 16;
}

// encrypts pt into out, writing the 16-byte tag at out + pt_len
static void aead_seal(const tls_aead* a, const uint8_t* nonce, const uint8_t* aad,
                      size_t aad_len, const uint8_t* pt, size_t pt_len, uint8_t* out) {
    if (a->kind == 0)                                // aes-128-gcm route
        crypto_gcm_encrypt(&a->gcm, nonce, pt, pt_len, aad, aad_len, out, out + pt_len);
    else                                             // chacha20poly1305 route
        crypto_cc20p1305_encrypt(&a->chacha, pt, pt_len, aad, aad_len, nonce, out, out + pt_len);
}

// decrypts a record whose last 16 bytes are the tag; false on any
// authentication failure, plaintext only after the tag verifies
static bool aead_open(const tls_aead* a, const uint8_t* nonce, const uint8_t* aad,
                      size_t aad_len, const uint8_t* ct, size_t ct_len, uint8_t* pt) {
    if (ct_len < 16) return false;                   // room for the tag only
    if (a->kind == 0)
        return crypto_gcm_decrypt(&a->gcm, nonce, ct, ct_len - 16, aad, aad_len, ct + ct_len - 16,
                                  pt);
    return crypto_cc20p1305_decrypt(&a->chacha, ct, ct_len - 16, aad, aad_len, nonce,
                                    ct + ct_len - 16, pt);
}

typedef struct tls_directional_keys tls_directional_keys;

// cipher suite ids we offer or recognize
enum {
    SUITE_UNKNOWN = 0,                               // before a suite is negotiated
    TLS_AES_128_GCM_SHA256 = 0x1301,                 // tls 1.3, aes-128-gcm
    TLS_CHACHA20_POLY1305_SHA256 = 0x1303,           // tls 1.3, chacha20poly1305
    ECDHE_RSA_AES128_GCM_SHA256 = 0xc02f,             // tls 1.2, rsa + gcm
    ECDHE_ECDSA_AES128_GCM_SHA256 = 0xc02b,          // tls 1.2, ecdsa + gcm
    ECDHE_RSA_CHACHA20 = 0xcca8,                     // tls 1.2, rsa + chacha
    ECDHE_ECDSA_CHACHA20 = 0xcca9,                   // tls 1.2, ecdsa + chacha
};

// human-readable suite name for error messages
static const char* suite_name(uint16_t s) {
    switch (s) {
        case 0x1301: return "TLS_AES_128_GCM_SHA256";
        case 0x1303: return "TLS_CHACHA20_POLY1305_SHA256";
        case 0xc02f: return "ECDHE_RSA_AES128_GCM_SHA256";
        case 0xc02b: return "ECDHE_ECDSA_AES128_GCM_SHA256";
        case 0xcca8: return "ECDHE_RSA_CHACHA20_POLY1305";
        case 0xcca9: return "ECDHE_ECDSA_CHACHA20_POLY1305";
        default: return "unknown";
    }
}

// hkdf extract with fixed 32-byte salt and ikm, as used by tls 1.3
static void hkdf_extract32(const uint8_t* salt, const uint8_t* ikm, uint8_t out[32]) {
    crypto_hkdf_extract(salt, 32, ikm, 32, out);
}

// builds the hkdf "info" struct: length, "tls13 " + label, context
static void expand_label(const uint8_t* secret, const char* label, const uint8_t* ctx,
                         size_t ctx_len, uint8_t* out, size_t out_len) {
    uint8_t info[300];
    size_t n = 0;
    info[n++] = (uint8_t)(out_len >> 8);             // output length, big-endian
    info[n++] = (uint8_t)(out_len & 0xff);
    char full[64];
    snprintf(full, sizeof full, "tls13 %s", label);   // rfc 8446 label prefix
    size_t fl = strlen(full);
    info[n++] = (uint8_t)fl;
    memcpy(info + n, full, fl);
    n += fl;
    info[n++] = (uint8_t)ctx_len;                    // context bytes last
    if (ctx_len) memcpy(info + n, ctx, ctx_len);
    n += ctx_len;
    crypto_hkdf_expand(secret, 32, info, n, out, out_len);
}

// derive_secret: hash the transcript, then expand the label over that hash
static void derive_secret(const uint8_t* secret, const char* label, const uint8_t* transcript,
                          size_t transcript_len, uint8_t out[32]) {
    uint8_t hash[32];
    crypto_sha256_buf(transcript, transcript_len, hash);
    expand_label(secret, label, hash, 32, out, 32);
}

// parses an alpn extension value: takes the first protocol in the list
static void parse_alpn_list(apx_str* out, const uint8_t* ev, uint16_t el) {
    tls_reader r;
    tls_reader_init(&r, ev, el);
    apx_str_clear(out);
    uint16_t total = rd_u16(&r);
    if (total > el) return;                          // length lies: reject silently
    uint8_t len = rd_u8(&r);
    const uint8_t* p = rd_take(&r, len);
    if (!p) return;
    apx_str_assign(out, (const char*)p, len);
}

// stores the first error; later errors are dropped so the root cause stays
static void tls_set_error(tls_client* c, const char* msg) {
    if (c->err.len == 0) apx_str_assign_c(&c->err, msg);
}

// same, but takes ownership of a heap message to avoid a copy
static void tls_set_error_take(tls_client* c, apx_str* msg) {
    if (c->err.len == 0) {
        c->err = *msg;                               // steal the buffer
        msg->data = NULL;
        msg->len = msg->cap = 0;
    } else {
        apx_str_free(msg);                          // already have an error: free it
    }
}

// computes the timeout still left; clamps to at least 1ms so a
// zero/deadline-passed timeout still runs one poll instead of spinning
static int tls_remaining(int timeout_ms, int64_t start) {
    if (timeout_ms < 0) return -1;                   // infinite: pass through
    int used = (int)(util_steady_ms() - start);
    int left = timeout_ms - used;
    return left < 1 ? 1 : left;
}

// frees the offered alpn list
static void alpn_clear(tls_client* c) {
    for (size_t i = 0; i < c->alpn_n; i++) apx_str_free(&c->alpn[i]);
    free(c->alpn);
    c->alpn = NULL;
    c->alpn_n = c->alpn_cap = 0;
}

// appends one protocol to the offered list, growing it geometrically
static void alpn_push(tls_client* c, const char* proto) {
    if (c->alpn_n == c->alpn_cap) {
        c->alpn_cap = c->alpn_cap ? c->alpn_cap * 2 : 4;
        c->alpn = (apx_str*)realloc(c->alpn, c->alpn_cap * sizeof(apx_str));
        if (!c->alpn) apx_oom();
    }
    c->alpn[c->alpn_n] = (apx_str){0};
    apx_str_assign_c(&c->alpn[c->alpn_n], proto);
    c->alpn_n++;
}

// resets a client to a blank idle state
void tls_client_init(tls_client* c) {
    memset(c, 0, sizeof *c);
    net_socket_init(&c->sock);
    c->state = TLS_STATE_IDLE;
}

// closes the connection and releases every owned buffer
void tls_client_free(tls_client* c) {
    tls_client_close(c);
    apx_str_free(&c->host);
    alpn_clear(c);
    apx_str_free(&c->negotiated_proto);
    apx_bytes_free(&c->transcript);
    apx_bytes_free(&c->in_buf);
    apx_bytes_free(&c->app_backlog);
    apx_bytes_free(&c->hs_frag);
    apx_str_free(&c->err);
    apx_str_free(&c->version);
    apx_str_free(&c->proto);
}

// replaces the alpn offer list with the given protocols
void tls_client_set_alpn(tls_client* c, const char* const* protos, size_t n) {
    alpn_clear(c);
    for (size_t i = 0; i < n; i++) alpn_push(c, protos[i]);
}

// returns the negotiated protocol name as a c string
const char* tls_client_negotiated_proto(const tls_client* c) {
    return apx_cstr(&c->negotiated_proto);
}

// returns the negotiated tls version as a c string
const char* tls_client_negotiated_version(const tls_client* c) {
    return apx_cstr(&c->version);
}

// returns the stored error message as a c string
const char* tls_client_error(const tls_client* c) { return apx_cstr(&c->err); }

// true while the session is established
bool tls_client_connected(const tls_client* c) { return c->state == TLS_STATE_ESTABLISHED; }

// closes the socket and marks the client closed
void tls_client_close(tls_client* c) {
    net_socket_close(&c->sock);
    c->established = false;
    c->state = TLS_STATE_CLOSED;
}

// picks a random grease value so our hello looks like a browser hello
static uint16_t grease_value(void) {
    static const uint16_t kGrease[] = {              // the ietf grease table
        0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
        0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
    };
    uint8_t idx = 0;
    util_random_bytes(&idx, 1);
    return kGrease[idx & 0xf];                       // random entry from the table
}

// writes one tls record: 5-byte header then payload
static bool send_record(tls_client* c, uint8_t type, const uint8_t* payload, size_t len,
                        int timeout_ms) {
    uint8_t hdr[5] = {type, 0x03, 0x03, (uint8_t)(len >> 8), (uint8_t)(len & 0xff)};  // header
    if (!net_socket_write_all(&c->sock, hdr, 5, timeout_ms)) {
        apx_str msg = {0};
        apx_str_assign_c(&msg, "net: ");
        apx_str_append_c(&msg, net_socket_error(&c->sock));
        tls_set_error_take(c, &msg);
        return false;
    }
    if (len && !net_socket_write_all(&c->sock, payload, len, timeout_ms)) {
        apx_str msg = {0};                            // reuse the same net error path
        apx_str_assign_c(&msg, "net: ");
        apx_str_append_c(&msg, net_socket_error(&c->sock));
        tls_set_error_take(c, &msg);
        return false;
    }
    return true;
}

// reads from the socket until at least n bytes sit in in_buf
static bool fill_input(tls_client* c, size_t n, int timeout_ms) {
    while (c->in_buf.n - c->in_off < n) {
        if (c->in_off > 0 && c->in_off == c->in_buf.n) {
            apx_bytes_clear(&c->in_buf);             // fully consumed: reset the buffer
            c->in_off = 0;
        }
        uint8_t tmp[16384];
        int r = net_socket_read_some(&c->sock, tmp, sizeof tmp, timeout_ms);
        if (r < 0) {
            apx_str msg = {0};                        // wrap the socket error text
            apx_str_assign_c(&msg, "net: ");
            apx_str_append_c(&msg, net_socket_error(&c->sock));
            tls_set_error_take(c, &msg);
            return false;
        }
        if (r == 0) {
            tls_set_error(c, "tls: connection closed by peer");
            return false;
        }
        apx_bytes_push(&c->in_buf, tmp, (size_t)r);   // append what arrived
    }
    return true;
}

// reads one whole record: header first, then its exact payload length
static bool read_record(tls_client* c, uint8_t* type, apx_bytes* body, int timeout_ms) {
    if (!fill_input(c, 5, timeout_ms)) return false;  // header bytes
    *type = c->in_buf.data[c->in_off];
    uint16_t len = (uint16_t)((c->in_buf.data[c->in_off + 3] << 8) | c->in_buf.data[c->in_off + 4]);
    if (len > 17000) {
        tls_set_error(c, "tls: record too large");   // sanity cap, real max is 16k+overhead
        return false;
    }
    c->in_off += 5;
    if (!fill_input(c, len, timeout_ms)) return false;  // wait for the body
    apx_bytes_clear(body);
    apx_bytes_push(body, c->in_buf.data + c->in_off, len);
    c->in_off += len;
    if (c->in_off == c->in_buf.n) {                   // buffer drained: reset it
        apx_bytes_clear(&c->in_buf);
        c->in_off = 0;
    }
    return true;
}

// derives a direction's key and iv from a traffic secret via hkdf labels
static void make_keys13(const uint8_t secret[32], uint16_t suite, tls_directional_keys* k) {
    uint8_t key[32], iv[12];
    bool chacha = (suite == TLS_CHACHA20_POLY1305_SHA256);
    expand_label(secret, "key", NULL, 0, key, chacha ? 32 : 16);  // key size depends on suite
    expand_label(secret, "iv", NULL, 0, iv, 12);
    if (suite == TLS_AES_128_GCM_SHA256) {
        k->aead.kind = 0;
        crypto_gcm_init(&k->aead.gcm, key, 16);
    } else {
        k->aead.kind = 1;                             // chacha20poly1305 context
        crypto_cc20p1305_init(&k->aead.chacha, key);
    }
    memcpy(k->iv, iv, 12);
    k->seq = 0;                                       // sequence restarts per key epoch
}

// forms the tls 1.3 nonce: iv with the sequence xored into the right half
static void nonce13(const tls_directional_keys* k, uint8_t out[12]) {
    memcpy(out, k->iv, 12);
    uint64_t s = k->seq;
    for (int i = 0; i < 8; i++) out[11 - i] ^= (uint8_t)(s >> (8 * i));  // xor seq, little-endian
}

// sends a tls 1.3 app record: type byte rides inside the ciphertext as
// the tls 1.3 inner content type, aad is the 5-byte record header
static bool send_encrypted13(tls_client* c, uint8_t inner_type, const uint8_t* data, size_t len,
                             int timeout_ms) {
    size_t pt_len = len + 1;                         // payload + inner type byte
    uint8_t* pt = (uint8_t*)malloc(pt_len);
    if (!pt) apx_oom();
    memcpy(pt, data, len);
    pt[len] = inner_type;                            // trailing content type
    size_t total = pt_len + aead_tag_len(&c->write_keys.aead);
    uint8_t* out = (uint8_t*)malloc(total);
    if (!out) apx_oom();
    uint8_t nonce[12];
    uint8_t aad[5] = {23, 3, 3, (uint8_t)(total >> 8), (uint8_t)(total & 0xff)};  // header as aad
    nonce13(&c->write_keys, nonce);
    aead_seal(&c->write_keys.aead, nonce, aad, 5, pt, pt_len, out);
    c->write_keys.seq++;                             // consume the nonce/sequence
    bool ok = send_record(c, 23, out, total, timeout_ms);
    free(pt);
    free(out);
    return ok;
}

// decrypts a tls 1.3 record: strips the tag, then strips the zero padding
// and reads the real content type from the last plaintext byte
static bool decrypt13(tls_client* c, const apx_bytes* body, uint8_t* inner_type,
                      apx_bytes* content) {
    if (body->n < 17) {                              // needs type byte + tag at minimum
        tls_set_error(c, "tls: bad encrypted record");
        return false;
    }
    uint8_t* pt = (uint8_t*)malloc(body->n - 16);
    if (!pt) apx_oom();
    uint8_t nonce[12];
    uint8_t aad[5] = {23, 3, 3, (uint8_t)(body->n >> 8), (uint8_t)(body->n & 0xff)};  // aad
    nonce13(&c->read_keys, nonce);
    if (!aead_open(&c->read_keys.aead, nonce, aad, 5, body->data, body->n, pt)) {
        free(pt);
        tls_set_error(c, "tls: record authentication failed");
        return false;
    }
    c->read_keys.seq++;                              // consume the nonce/sequence
    size_t end = body->n - 16;
    while (end > 0 && pt[end - 1] == 0) end--;      // scan back over zero padding
    if (end == 0) {
        free(pt);
        tls_set_error(c, "tls: empty decrypted record");
        return false;
    }
    *inner_type = pt[end - 1];                       // content type after the padding
    apx_bytes_clear(content);
    apx_bytes_push(content, pt, end - 1);
    free(pt);
    return true;
}

// sends a tls 1.2 record: gcm carries an explicit 8-byte salt in the record,
// chacha builds the nonce as iv xor the 64-bit sequence, aad is 13 bytes
static bool send_encrypted12(tls_client* c, uint8_t type, const uint8_t* data, size_t len,
                             int timeout_ms) {
    bool gcm = (c->suite == ECDHE_RSA_AES128_GCM_SHA256 ||
                c->suite == ECDHE_ECDSA_AES128_GCM_SHA256);
    size_t explicit_len = gcm ? 8 : 0;                 // explicit salt, gcm only
    size_t total = explicit_len + len + 16;             // salt + ct + tag
    uint8_t* rec = (uint8_t*)calloc(1, total);
    if (!rec) apx_oom();
    uint64_t seq = c->write_keys.seq;
    if (gcm)
        for (int i = 0; i < 8; i++) rec[explicit_len - 1 - i] = (uint8_t)(seq >> (8 * i));  // salt
    uint8_t nonce[12], aad[13];
    for (int i = 0; i < 8; i++) aad[i] = (uint8_t)(seq >> (8 * (7 - i)));  // sequence first
    aad[8] = type; aad[9] = 3; aad[10] = 3;
    aad[11] = (uint8_t)(len >> 8); aad[12] = (uint8_t)(len & 0xff);      // plaintext length in aad
    if (gcm) {
        memcpy(nonce, c->write_keys.iv, 4);            // fixed half + explicit salt
        memcpy(nonce + 4, rec, 8);
        crypto_gcm_encrypt(&c->write_keys.aead.gcm, nonce, data, len, aad, 13,
                           rec + explicit_len, rec + explicit_len + len);
    } else {
        memcpy(nonce, c->write_keys.iv, 12);
        for (int i = 0; i < 8; i++) nonce[11 - i] ^= (uint8_t)(seq >> (8 * i));  // iv xor seq
        crypto_cc20p1305_encrypt(&c->write_keys.aead.chacha, data, len, aad, 13, nonce,
                                 rec + explicit_len, rec + explicit_len + len);
    }
    c->write_keys.seq++;                              // consume the nonce/sequence
    bool ok = send_record(c, type, rec, total, timeout_ms);
    free(rec);
    return ok;
}

// decrypts a tls 1.2 record: builds the same aad/nonce as the sender,
// authenticates, and only then hands back the plaintext
static bool decrypt12(tls_client* c, uint8_t type, const apx_bytes* body, apx_bytes* content) {
    bool gcm = (c->suite == ECDHE_RSA_AES128_GCM_SHA256 ||
                c->suite == ECDHE_ECDSA_AES128_GCM_SHA256);
    size_t explicit_len = gcm ? 8 : 0;                 // explicit salt, gcm only
    if (body->n < explicit_len + 16) {
        tls_set_error(c, "tls: bad 1.2 record");
        return false;
    }
    size_t ct_len = body->n - explicit_len - 16;       // strip salt and tag
    uint8_t nonce[12], aad[13];
    uint64_t seq = c->read_keys.seq;
    for (int i = 0; i < 8; i++) aad[i] = (uint8_t)(seq >> (8 * (7 - i)));
    aad[8] = type; aad[9] = 3; aad[10] = 3;
    aad[11] = (uint8_t)(ct_len >> 8); aad[12] = (uint8_t)(ct_len & 0xff);
    if (gcm) {
        memcpy(nonce, c->read_keys.iv, 4);             // fixed half + salt from the record
        memcpy(nonce + 4, body->data, 8);
    } else {
        memcpy(nonce, c->read_keys.iv, 12);
        for (int i = 0; i < 8; i++) nonce[11 - i] ^= (uint8_t)(seq >> (8 * i));  // iv xor seq
    }
    uint8_t* content_buf = (uint8_t*)malloc(ct_len ? ct_len : 1);
    if (!content_buf) apx_oom();
    bool ok;
    if (gcm) {
        ok = crypto_gcm_decrypt(&c->read_keys.aead.gcm, nonce, body->data + explicit_len, ct_len,
                                aad, 13, body->data + explicit_len + ct_len, content_buf);
    } else {
        ok = crypto_cc20p1305_decrypt(&c->read_keys.aead.chacha, body->data + explicit_len, ct_len,
                                      aad, 13, nonce, body->data + explicit_len + ct_len,
                                      content_buf);
    }
    if (!ok) {
        free(content_buf);
        tls_set_error(c, "tls: 1.2 record authentication failed");
        return false;
    }
    c->read_keys.seq++;                              // consume the nonce/sequence
    apx_bytes_clear(content);
    apx_bytes_push(content, content_buf, ct_len);
    free(content_buf);
    return true;
}

// pulls the next handshake message: records may split or merge messages, so
// bytes land in hs_frag until a full 4-byte header + body is present; also
// decrypts tls 1.3 records, drops ccs, fails on alerts, and app data that
// arrives mid-handshake is parked in app_backlog
static bool next_handshake_message(tls_client* c, int timeout_ms, uint8_t* msg_type,
                                   apx_bytes* body, bool expect_encrypted) {
    for (;;) {
        if (c->hs_frag.n >= 4) {
            size_t mlen = ((size_t)c->hs_frag.data[1] << 16) | ((size_t)c->hs_frag.data[2] << 8) |
                          c->hs_frag.data[3];
            if (mlen > 1u << 19) {                    // 512K cap guards memory abuse
                tls_set_error(c, "tls: oversized handshake message");
                return false;
            }
            if (c->hs_frag.n >= 4 + mlen) {            // a complete message is buffered
                *msg_type = c->hs_frag.data[0];
                apx_bytes_clear(body);
                apx_bytes_push(body, c->hs_frag.data + 4, mlen);
                apx_bytes_push(&c->transcript, c->hs_frag.data, 4 + mlen);  // transcript hash
                memmove(c->hs_frag.data, c->hs_frag.data + 4 + mlen, c->hs_frag.n - 4 - mlen);
                c->hs_frag.n -= 4 + mlen;
                return true;
            }
        }
        uint8_t type;
        apx_bytes rec = {0};
        if (!read_record(c, &type, &rec, timeout_ms)) {
            apx_bytes_free(&rec);
            return false;
        }
        if (type == 20) {                              // change cipher spec: ignore
            apx_bytes_free(&rec);
            continue;
        }
        if (type == 21) {                              // plaintext alert: fail with detail
            if (rec.n >= 2) {
                int level = rec.data[0], desc = rec.data[1];
                char buf[64];
                snprintf(buf, sizeof buf, "tls: alert from server (level %d, %d)", level, desc);
                tls_set_error(c, buf);
            } else {
                tls_set_error(c, "tls: bad alert");
            }
            apx_bytes_free(&rec);
            return false;
        }
        if (c->v13 && type == 23) {                    // encrypted record after key change
            uint8_t inner;
            apx_bytes content = {0};
            bool ok = decrypt13(c, &rec, &inner, &content);
            apx_bytes_free(&rec);
            if (!ok) {
                apx_bytes_free(&content);
                return false;
            }
            if (inner == 22) {                         // handshake: keep assembling
                apx_bytes_push(&c->hs_frag, content.data, content.n);
                apx_bytes_free(&content);
                continue;
            }
            if (inner == 23) {                         // early app data: park it
                apx_bytes_push(&c->app_backlog, content.data, content.n);
                apx_bytes_free(&content);
                continue;
            }
            apx_bytes_free(&content);
            if (inner == 21) {
                tls_set_error(c, "tls: encrypted alert during handshake");
                return false;
            }
            tls_set_error(c, "tls: unexpected encrypted record type during handshake");
            return false;
        }
        if (type == 22) {                              // plaintext handshake record
            if (expect_encrypted) {
                tls_set_error(c, "tls: unexpected plaintext handshake record");
                apx_bytes_free(&rec);
                return false;
            }
            apx_bytes_push(&c->hs_frag, rec.data, rec.n);
            apx_bytes_free(&rec);
            continue;
        }
        apx_bytes_free(&rec);
        tls_set_error(c, "tls: unexpected record type during handshake");
        return false;
    }
}

// parks decrypted app data for a later read
static void queue_app_data(tls_client* c, const uint8_t* p, size_t n) {
    apx_bytes_push(&c->app_backlog, p, n);
}

// serializes the client hello with the extensions a modern server expects
static void build_client_hello(tls_client* c, apx_bytes* msg_out) {
    apx_bytes body = {0};
    apx_bytes ext = {0};

    apx_bytes_u16(&body, 0x0303);                    // legacy_version: tls 1.2
    util_random_bytes(c->client_random, 32);
    apx_bytes_push(&body, c->client_random, 32);
    c->session_id_len = 32;
    util_random_bytes(c->session_id, 32);
    apx_bytes_vec8(&body, c->session_id, 32);         // random id: middlebox compatibility
    uint16_t grease = grease_value();
    uint16_t suites[] = {grease, 0x1301, 0x1303, 0xc02f, 0xc02b, 0xcca8, 0xcca9};
    apx_bytes_u16(&body, (uint16_t)(sizeof suites / 2 * 2));
    for (size_t i = 0; i < sizeof suites / sizeof suites[0]; i++) apx_bytes_u16(&body, suites[i]);
    apx_bytes_u8(&body, 1);                          // compression methods length
    apx_bytes_u8(&body, 0);                          // null compression only

    apx_bytes_u16(&ext, grease);                     // grease at the head of the list
    apx_bytes_u16(&ext, 0);                           // empty grease payload
    {
        apx_bytes list = {0};
        apx_bytes entry = {0};
        apx_bytes_u8(&entry, 0);                     // dns name type
        apx_bytes_u16(&entry, (uint16_t)c->host.len);
        apx_bytes_push(&entry, c->host.data, c->host.len);
        apx_bytes_u16(&list, (uint16_t)entry.n);
        apx_bytes_push(&list, entry.data, entry.n);
        apx_bytes_u16(&ext, 0);                      // server name indication
        apx_bytes_u16(&ext, (uint16_t)list.n);
        apx_bytes_push(&ext, list.data, list.n);
        apx_bytes_free(&list);
        apx_bytes_free(&entry);
    }
    apx_bytes_u16(&ext, 23);                         // extended master secret
    apx_bytes_u16(&ext, 0);
    apx_bytes_u16(&ext, 0xff01);                     // renegotiation info
    apx_bytes_u16(&ext, 1);
    apx_bytes_u8(&ext, 0);
    apx_bytes_u16(&ext, 10);                         // supported groups
    apx_bytes_u16(&ext, 6);
    apx_bytes_u16(&ext, 4);                          // two 2-byte group entries
    apx_bytes_u16(&ext, grease);
    apx_bytes_u16(&ext, 0x001d);                     // x25519
    apx_bytes_u16(&ext, 11);                         // ec point formats
    apx_bytes_u16(&ext, 2);
    apx_bytes_u8(&ext, 1);
    apx_bytes_u8(&ext, 0);                           // uncompressed points only
    apx_bytes_u16(&ext, 35);                         // session ticket: empty
    apx_bytes_u16(&ext, 0);
    apx_bytes_u16(&ext, 22);                         // encrypt then mac: empty
    apx_bytes_u16(&ext, 0);
    {
        uint16_t algs[] = {0x0404, 0x0804, 0x0503, 0x0805, 0x0501, 0x0403, 0x0806};
        apx_bytes a = {0};
        apx_bytes_u16(&a, (uint16_t)(sizeof algs / 2 * 2));
        for (size_t i = 0; i < sizeof algs / sizeof algs[0]; i++) apx_bytes_u16(&a, algs[i]);
        apx_bytes_u16(&ext, 13);                     // signature algorithms
        apx_bytes_u16(&ext, (uint16_t)a.n);
        apx_bytes_push(&ext, a.data, a.n);
        apx_bytes_free(&a);
    }
    apx_bytes_u16(&ext, 43);                         // supported versions
    apx_bytes_u16(&ext, 7);
    apx_bytes_u8(&ext, 6);                           // one grease + two real versions
    apx_bytes_u16(&ext, grease);
    apx_bytes_u16(&ext, 0x0304);                     // tls 1.3
    apx_bytes_u16(&ext, 0x0303);                     // tls 1.2
    apx_bytes_u16(&ext, 29);                         // psk key exchange modes
    apx_bytes_u16(&ext, 2);
    apx_bytes_u8(&ext, 1);
    apx_bytes_u8(&ext, 1);                           // psk with dhe
    {
        util_random_bytes(c->priv_key, 32);
        crypto_x25519_public_key(c->pub_key, c->priv_key);
        apx_bytes share = {0};
        apx_bytes_u16(&share, grease);               // client shares entry
        apx_bytes_u16(&share, 1);                    // one key share entry
        apx_bytes_u8(&share, 0x42);                   // grease group id
        apx_bytes_u16(&share, 0x001d);
        apx_bytes_u16(&share, 32);
        apx_bytes_push(&share, c->pub_key, 32);      // our x25519 public key
        apx_bytes ks = {0};
        apx_bytes_u16(&ks, (uint16_t)share.n);
        apx_bytes_push(&ks, share.data, share.n);
        apx_bytes_u16(&ext, 51);                     // key share extension
        apx_bytes_u16(&ext, (uint16_t)ks.n);
        apx_bytes_push(&ext, ks.data, ks.n);
        apx_bytes_free(&ks);
        apx_bytes_free(&share);
    }
    if (c->alpn_n) {
        apx_bytes proto = {0};
        for (size_t i = 0; i < c->alpn_n; i++) {
            if (c->alpn[i].len > 255) continue;       // wire limit: one length byte
            apx_bytes_vec8(&proto, c->alpn[i].data, c->alpn[i].len);
        }
        apx_bytes alpn_body = {0};
        apx_bytes_u16(&alpn_body, (uint16_t)proto.n);
        apx_bytes_push(&alpn_body, proto.data, proto.n);
        apx_bytes_u16(&ext, 16);                     // alpn
        apx_bytes_u16(&ext, (uint16_t)alpn_body.n);
        apx_bytes_push(&ext, alpn_body.data, alpn_body.n);
        apx_bytes_free(&alpn_body);
        apx_bytes_free(&proto);
    }

    apx_bytes_u16(&body, (uint16_t)ext.n);
    apx_bytes_push(&body, ext.data, ext.n);

    apx_bytes_u8(msg_out, 1);                        // client hello message type
    apx_bytes_u24(msg_out, (uint32_t)body.n);
    apx_bytes_push(msg_out, body.data, body.n);

    apx_bytes_free(&body);
    apx_bytes_free(&ext);
}

// runs the tls 1.3 key schedule and flight: derive the handshake secret from
// the x25519 share, read the server's encrypted extensions and finished,
// verify it, send ccs + client finished, then switch to app traffic keys
static bool handshake13(tls_client* c, const uint8_t* server_key_share, size_t key_share_len,
                        int timeout_ms, int64_t start) {
    (void)key_share_len;
    uint8_t zero[32] = {0};
    hkdf_extract32(zero, zero, c->early_secret);     // early secret from an empty ikm
    uint8_t derived[32];
    derive_secret(c->early_secret, "derived", NULL, 0, derived);

    uint8_t shared[32];
    crypto_x25519(shared, c->priv_key, server_key_share);
    static const uint8_t all_zero_shared[32] = {0};
    if (memcmp(shared, all_zero_shared, 32) == 0) {   // all-zero share means a bad peer key
        tls_set_error(c, "tls: x25519 shared secret is zero");
        return false;
    }
    hkdf_extract32(derived, shared, c->handshake_secret);  // handshake secret

    derive_secret(c->handshake_secret, "c hs traffic", c->transcript.data, c->transcript.n,
                  c->c_hs_secret);                    // client handshake traffic secret
    derive_secret(c->handshake_secret, "s hs traffic", c->transcript.data, c->transcript.n,
                  c->s_hs_secret);                    // server handshake traffic secret

    make_keys13(c->c_hs_secret, c->suite, &c->write_keys);
    make_keys13(c->s_hs_secret, c->suite, &c->read_keys);

    bool saw_finished = false;
    uint8_t msg_type;
    apx_bytes body = {0};
    apx_bytes server_finished_hmac = {0};
    while (!saw_finished) {
        if (!next_handshake_message(c, tls_remaining(timeout_ms, start), &msg_type, &body,
                                    true)) {
            apx_bytes_free(&body);
            apx_bytes_free(&server_finished_hmac);
            return false;
        }
        switch (msg_type) {
            case 8: {                                 // encrypted extensions
                tls_reader ee;
                tls_reader_init(&ee, body.data, body.n);
                uint16_t total = body.n >= 2 ? rd_u16(&ee) : 0;
                if (total + 2 <= (uint16_t)body.n) {
                    tls_reader er;
                    tls_reader_init(&er, body.data + 2, total);
                    while (rd_ok(&er) && rd_left(&er) >= 4) {
                        uint16_t et = rd_u16(&er);
                        uint16_t el = rd_u16(&er);
                        const uint8_t* ev = rd_take(&er, el);
                        if (!ev) break;
                        if (et == 16 && el >= 2) parse_alpn_list(&c->negotiated_proto, ev, el);
                    }
                }
                break;
            }
            case 11:                                // certificate: unused for verification
            case 13:                                // certificate request
            case 15:                                // certificate verify
                break;
            case 20:                                 // server finished
                if (body.n != 32) {
                    tls_set_error(c, "tls: bad server Finished length");
                    apx_bytes_free(&body);
                    apx_bytes_free(&server_finished_hmac);
                    return false;
                }
                apx_bytes_clear(&server_finished_hmac);
                apx_bytes_push(&server_finished_hmac, body.data, body.n);
                saw_finished = true;
                break;
            default:
                break;
        }
    }
    apx_bytes_free(&body);

    {
        // verify the server finished: hmac over the transcript *without* the
        // finished message itself, hence trimming the last 36 bytes (4 + 32)
        apx_bytes tr = {0};
        apx_bytes_push(&tr, c->transcript.data, c->transcript.n);
        if (tr.n >= 36) tr.n -= 36;
        uint8_t fk[32], hash[32];
        expand_label(c->s_hs_secret, "finished", NULL, 0, fk, 32);  // finished key
        crypto_sha256_buf(tr.data, tr.n, hash);
        uint8_t vm[32];
        crypto_hmac_sha256(fk, 32, hash, 32, vm);
        apx_bytes_free(&tr);
        if (!crypto_ct_equal(vm, server_finished_hmac.data, 32)) {
            tls_set_error(c, "tls: server Finished verification failed");
            apx_bytes_free(&server_finished_hmac);
            return false;
        }
    }
    apx_bytes_free(&server_finished_hmac);

    derive_secret(c->handshake_secret, "derived", NULL, 0, derived);
    uint8_t zero2[32] = {0};
    hkdf_extract32(derived, zero2, c->master_secret);  // master secret, empty ikm
    derive_secret(c->master_secret, "c ap traffic", c->transcript.data, c->transcript.n,
                  c->c_ap_secret);                     // client application traffic secret
    derive_secret(c->master_secret, "s ap traffic", c->transcript.data, c->transcript.n,
                  c->s_ap_secret);                     // server application traffic secret

    {
        uint8_t ccs[1] = {1};                          // compatibility ccs, middlebox appeasement
        if (!send_record(c, 20, ccs, 1, tls_remaining(timeout_ms, start))) return false;
        uint8_t fk[32], hash[32], vm[32];
        expand_label(c->c_hs_secret, "finished", NULL, 0, fk, 32);
        crypto_sha256_buf(c->transcript.data, c->transcript.n, hash);
        crypto_hmac_sha256(fk, 32, hash, 32, vm);     // our finished over the full transcript
        apx_bytes fin = {0};
        apx_bytes_u8(&fin, 20);
        apx_bytes_u24(&fin, 32);
        apx_bytes_push(&fin, vm, 32);
        bool ok = send_encrypted13(c, 22, fin.data, fin.n, tls_remaining(timeout_ms, start));
        apx_bytes_free(&fin);
        if (!ok) return false;
    }

    make_keys13(c->c_ap_secret, c->suite, &c->write_keys);  // switch to app traffic keys
    make_keys13(c->s_ap_secret, c->suite, &c->read_keys);
    c->established = true;
    return true;
}

// the tls 1.2 prf: label + seeds drive hmac-sha256 in the classic p_hash
// chain, a(i+1) = hmac(secret, a(i)), output = concat of hmac(secret, a | seed)
static void prf12(const uint8_t* secret, size_t secret_len, const char* label, const uint8_t* seed_a,
                  size_t seed_a_len, const uint8_t* seed_b, size_t seed_b_len, uint8_t* out,
                  size_t out_len) {
    size_t label_len = strlen(label);
    uint8_t* seed = (uint8_t*)malloc(label_len + seed_a_len + seed_b_len + 1);
    if (!seed) apx_oom();
    size_t seed_len = 0;
    memcpy(seed, label, label_len);                  // seed = label | seed_a | seed_b
    seed_len = label_len;
    if (seed_a_len) {
        memcpy(seed + seed_len, seed_a, seed_a_len);
        seed_len += seed_a_len;
    }
    if (seed_b && seed_b_len) {
        memcpy(seed + seed_len, seed_b, seed_b_len);
        seed_len += seed_b_len;
    }
    size_t done = 0;
    uint8_t Ai[32];
    crypto_hmac_sha256(secret, secret_len, seed, seed_len, Ai);  // a(1)
    while (done < out_len) {
        uint8_t input[32 + 512];
        memcpy(input, Ai, 32);                        // a(i) | seed
        size_t n = 32;
        if (seed_len <= 480) {
            memcpy(input + n, seed, seed_len);
            n += seed_len;
        }
        uint8_t Ti[32];
        crypto_hmac_sha256(secret, secret_len, input, n, Ti);   // t(i)
        crypto_hmac_sha256(secret, secret_len, Ai, 32, Ai);      // advance a(i) -> a(i+1)
        size_t take = out_len - done > 32 ? 32 : out_len - done;
        memcpy(out + done, Ti, take);                 // append this block
        done += take;
    }
    free(seed);
}

// runs the tls 1.2 flight: read certificate + server key exchange, do the
// x25519 exchange, send our key exchange, derive the key block, then verify
// the encrypted server finished before flipping to established
static bool handshake12(tls_client* c, int timeout_ms, int64_t start) {
    uint8_t msg_type;
    apx_bytes body = {0};
    apx_bytes server_ecdh_pub = {0};
    bool saw_server_hello_done = false;

    while (!saw_server_hello_done) {
        if (!next_handshake_message(c, tls_remaining(timeout_ms, start), &msg_type, &body,
                                    false)) {
            apx_bytes_free(&body);
            apx_bytes_free(&server_ecdh_pub);
            return false;
        }
        switch (msg_type) {
            case 11:                                // certificate chain: skip
                break;
            case 12: {                              // server key exchange
                tls_reader r;
                tls_reader_init(&r, body.data, body.n);
                uint8_t curve_type = rd_u8(&r);
                uint16_t named_curve = rd_u16(&r);
                uint8_t pub_len = rd_u8(&r);
                const uint8_t* pub = rd_take(&r, pub_len);
                if (curve_type != 3 || named_curve != 0x001d || pub_len != 32 || !pub) {
                    tls_set_error(c, "tls: server ECDHE is not x25519 (unsupported)");
                    apx_bytes_free(&body);
                    apx_bytes_free(&server_ecdh_pub);
                    return false;
                }
                apx_bytes_clear(&server_ecdh_pub);
                apx_bytes_push(&server_ecdh_pub, pub, 32);
                break;
            }
            case 13:                                // certificate request: skip
                break;
            case 14:                                 // server hello done: move on
                saw_server_hello_done = true;
                break;
            default:
                break;
        }
    }
    apx_bytes_free(&body);

    if (server_ecdh_pub.n == 0) {
        tls_set_error(c, "tls: no ServerKeyExchange from server");
        apx_bytes_free(&server_ecdh_pub);
        return false;
    }

    crypto_x25519(c->pre_master, c->priv_key, server_ecdh_pub.data);  // shared premaster
    apx_bytes_free(&server_ecdh_pub);

    {
        apx_bytes cke = {0};
        apx_bytes msg = {0};
        apx_bytes_vec8(&cke, c->pub_key, 32);         // our public key in a vec8
        apx_bytes_u8(&msg, 16);                       // client key exchange
        apx_bytes_u24(&msg, (uint32_t)cke.n);
        apx_bytes_push(&msg, cke.data, cke.n);
        apx_bytes_push(&c->transcript, msg.data, msg.n);  // feed it into the transcript
        bool ok = send_record(c, 22, msg.data, msg.n, tls_remaining(timeout_ms, start));
        apx_bytes_free(&cke);
        apx_bytes_free(&msg);
        if (!ok) return false;
    }

    if (c->ems) {
        uint8_t session_hash[32];
        crypto_sha256_buf(c->transcript.data, c->transcript.n, session_hash);
        prf12(c->pre_master, 32, "extended master secret", session_hash, 32, NULL, 0, c->master12,
              48);                                    // rfc 7627 binding to the transcript
    } else {
        prf12(c->pre_master, 32, "master secret", c->client_random, 32, c->server_random, 32,
              c->master12, 48);                      // classic randoms-based master
    }

    bool chacha12 = (c->suite == ECDHE_RSA_CHACHA20 || c->suite == ECDHE_ECDSA_CHACHA20);
    size_t key_len = chacha12 ? 32 : 16, iv_len = chacha12 ? 12 : 4;
    size_t block_len = 2 * (key_len + iv_len);        // both directions from one block
    prf12(c->master12, 48, "key expansion", c->server_random, 32, c->client_random, 32,
          c->key_block, block_len);

    const uint8_t* c_key = c->key_block;
    const uint8_t* s_key = c->key_block + key_len;     // server half after client half
    const uint8_t* c_iv = c->key_block + 2 * key_len;
    const uint8_t* s_iv = c->key_block + 2 * key_len + iv_len;

    {
        uint8_t ccs[1] = {1};                          // change cipher spec
        if (!send_record(c, 20, ccs, 1, tls_remaining(timeout_ms, start))) return false;
    }

    {
        tls_directional_keys* k = &c->write_keys;      // client write keys first
        if (c->suite == ECDHE_RSA_AES128_GCM_SHA256 ||
            c->suite == ECDHE_ECDSA_AES128_GCM_SHA256) {
            k->aead.kind = 0;
            crypto_gcm_init(&k->aead.gcm, c_key, 16);
        } else {
            k->aead.kind = 1;
            crypto_cc20p1305_init(&k->aead.chacha, c_key);
        }
        memcpy(k->iv, c_iv, iv_len);
        k->seq = 0;
    }
    {
        uint8_t hash[32], vd[12];
        crypto_sha256_buf(c->transcript.data, c->transcript.n, hash);
        prf12(c->master12, 48, "client finished", hash, 32, NULL, 0, vd, 12);  // verify data
        apx_bytes fin = {0};
        apx_bytes_u8(&fin, 20);                       // finished message
        apx_bytes_u24(&fin, 12);
        apx_bytes_push(&fin, vd, 12);
        bool ok = send_encrypted12(c, 22, fin.data, fin.n, tls_remaining(timeout_ms, start));
        if (ok) apx_bytes_push(&c->transcript, fin.data, fin.n);
        apx_bytes_free(&fin);
        if (!ok) return false;
    }

    {
        tls_directional_keys* k = &c->read_keys;       // server read keys once sent
        if (c->suite == ECDHE_RSA_AES128_GCM_SHA256 ||
            c->suite == ECDHE_ECDSA_AES128_GCM_SHA256) {
            k->aead.kind = 0;
            crypto_gcm_init(&k->aead.gcm, s_key, 16);
        } else {
            k->aead.kind = 1;
            crypto_cc20p1305_init(&k->aead.chacha, s_key);
        }
        memcpy(k->iv, s_iv, iv_len);
        k->seq = 0;
    }

    bool saw_server_finished = false, saw_server_ccs = false;
    while (!saw_server_finished) {
        uint8_t rtype;
        apx_bytes rec = {0};
        if (!read_record(c, &rtype, &rec, tls_remaining(timeout_ms, start))) {
            apx_bytes_free(&rec);
            return false;
        }
        if (rtype == 20) {                             // server ccs: records go encrypted now
            saw_server_ccs = true;
            apx_bytes_free(&rec);
            continue;
        }
        if (rtype == 21) {
            tls_set_error(c, "tls: alert during 1.2 handshake");
            apx_bytes_free(&rec);
            return false;
        }
        if (rtype != 22) {
            tls_set_error(c, "tls: unexpected record after client Finished");
            apx_bytes_free(&rec);
            return false;
        }
        apx_bytes content = {0};
        if (saw_server_ccs) {
            bool ok = decrypt12(c, 22, &rec, &content);  // encrypted from here on
            apx_bytes_free(&rec);
            if (!ok) {
                apx_bytes_free(&content);
                return false;
            }
        } else {
            content = rec;                            // still plaintext, take as is
            rec = (apx_bytes){0};
        }
        apx_bytes_push(&c->hs_frag, content.data, content.n);
        apx_bytes_free(&content);
        while (c->hs_frag.n >= 4) {                    // walk the assembled messages
            size_t mlen = ((size_t)c->hs_frag.data[1] << 16) |
                          ((size_t)c->hs_frag.data[2] << 8) | c->hs_frag.data[3];
            if (c->hs_frag.n < 4 + mlen) break;
            uint8_t mtype = c->hs_frag.data[0];
            apx_bytes mbody = {0};
            apx_bytes_push(&mbody, c->hs_frag.data + 4, mlen);
            if (mtype == 20) {                         // server finished: verify
                if (mbody.n != 12) {
                    tls_set_error(c, "tls: bad 1.2 Finished length");
                    apx_bytes_free(&mbody);
                    return false;
                }
                uint8_t hash[32], vd[12];
                size_t t_len = c->transcript.n;
                crypto_sha256_buf(c->transcript.data, t_len, hash);
                prf12(c->master12, 48, "server finished", hash, 32, NULL, 0, vd, 12);
                if (!crypto_ct_equal(vd, mbody.data, 12)) {  // constant-time compare
                    tls_set_error(c, "tls: 1.2 server Finished verification failed");
                    apx_bytes_free(&mbody);
                    return false;
                }
                saw_server_finished = true;
            }
            apx_bytes_push(&c->transcript, c->hs_frag.data, 4 + mlen);
            memmove(c->hs_frag.data, c->hs_frag.data + 4 + mlen, c->hs_frag.n - 4 - mlen);
            c->hs_frag.n -= 4 + mlen;
            apx_bytes_free(&mbody);
            if (mtype == 4) continue;                  // hello request: keep going
        }
    }

    c->established = true;
    return true;
}

// drives a full connection: reset state, connect tcp, send the hello,
// parse server hello, then dispatch to the 1.3 or 1.2 handshake
bool tls_client_connect(tls_client* c, const char* host, uint16_t port, int timeout_ms) {
    int64_t start = util_steady_ms();
    apx_str_assign_c(&c->host, host);
    apx_str_clear(&c->negotiated_proto);
    apx_str_clear(&c->proto);
    if (c->alpn_n == 0) alpn_push(c, "http/1.1");     // sane default offer
    apx_str_clear(&c->err);
    apx_bytes_clear(&c->transcript);
    apx_bytes_clear(&c->hs_frag);
    apx_bytes_clear(&c->app_backlog);
    c->app_backlog_off = 0;
    apx_bytes_clear(&c->in_buf);
    c->in_off = 0;

    if (!net_socket_connect(&c->sock, host, port, timeout_ms < 0 ? -1 : timeout_ms)) {
        apx_str_assign_c(&c->err, net_socket_error(&c->sock));
        return false;
    }

    apx_bytes ch = {0};
    build_client_hello(c, &ch);
    apx_bytes_push(&c->transcript, ch.data, ch.n);    // hello starts the transcript
    if (!send_record(c, 22, ch.data, ch.n, tls_remaining(timeout_ms, start))) {
        apx_bytes_free(&ch);
        return false;
    }
    apx_bytes_free(&ch);

    uint8_t msg_type;
    apx_bytes sh = {0};
    if (!next_handshake_message(c, tls_remaining(timeout_ms, start), &msg_type, &sh, false) ||
        msg_type != 2) {
        if (c->err.len == 0) apx_str_assign_c(&c->err, "tls: expected ServerHello");
        apx_bytes_free(&sh);
        return false;
    }
    tls_reader r;
    tls_reader_init(&r, sh.data, sh.n);
    uint16_t legacy_version = rd_u16(&r);
    (void)legacy_version;                              // the real version lives in ext 43
    const uint8_t* srv_random = rd_take(&r, 32);
    if (!srv_random) {
        apx_str_assign_c(&c->err, "tls: bad ServerHello");
        apx_bytes_free(&sh);
        return false;
    }
    memcpy(c->server_random, srv_random, 32);
    uint8_t sid_len = rd_u8(&r);
    if (sid_len > 32) {
        apx_str_assign_c(&c->err, "tls: bad session id echo");
        apx_bytes_free(&sh);
        return false;
    }
    rd_skip(&r, sid_len);                              // skip the echoed session id
    uint16_t suite = rd_u16(&r);
    c->suite = suite;
    uint8_t comp = rd_u8(&r);
    if (comp != 0) {
        apx_str_assign_c(&c->err, "tls: compression must be null");
        apx_bytes_free(&sh);
        return false;
    }

    bool have_supported_versions = false;
    bool saw_ems = false;
    uint16_t sh_version = 0;
    apx_bytes server_key_share = {0};
    uint16_t ext_len = rd_u16(&r);
    const uint8_t* exts = rd_take(&r, ext_len);
    if (!exts && ext_len) {
        apx_str_assign_c(&c->err, "tls: bad ServerHello extensions");
        apx_bytes_free(&sh);
        apx_bytes_free(&server_key_share);
        return false;
    }
    if (exts) {
        tls_reader er;
        tls_reader_init(&er, exts, ext_len);
        while (rd_ok(&er) && rd_left(&er) >= 4) {
            uint16_t et = rd_u16(&er);
            uint16_t el = rd_u16(&er);
            const uint8_t* ev = rd_take(&er, el);
            if (!ev) break;
            if (et == 43 && el >= 2) {                 // supported versions: the real pick
                have_supported_versions = true;
                sh_version = (uint16_t)((ev[0] << 8) | ev[1]);
            } else if (et == 23) {                     // extended master secret offered
                saw_ems = true;
            } else if (et == 16 && el >= 2) {           // alpn in the hello (1.2 case)
                parse_alpn_list(&c->negotiated_proto, ev, el);
            } else if (et == 51 && el >= 36) {         // server x25519 key share
                tls_reader kr;
                tls_reader_init(&kr, ev, el);
                uint16_t group = rd_u16(&kr);
                uint16_t klen = rd_u16(&kr);
                const uint8_t* k = rd_take(&kr, klen);
                if (k && group == 0x001d && klen == 32) {
                    apx_bytes_clear(&server_key_share);
                    apx_bytes_push(&server_key_share, k, 32);
                }
            }
        }
    }

    if (have_supported_versions && sh_version == 0x0304) {  // server picked tls 1.3
        c->v13 = true;
        apx_str_assign_c(&c->version, "TLS 1.3");
        if (server_key_share.n == 0) {
            apx_str_assign_c(&c->err, "tls: server did not send an x25519 key share");
            apx_bytes_free(&sh);
            apx_bytes_free(&server_key_share);
            return false;
        }
        if (!handshake13(c, server_key_share.data, server_key_share.n, timeout_ms, start)) {
            if (c->err.len == 0)
                apx_str_assign_c(&c->err, "tls: TLS 1.3 handshake failed");
            apx_bytes_free(&sh);
            apx_bytes_free(&server_key_share);
            return false;
        }
        apx_str_assign(&c->proto, apx_cstr(&c->negotiated_proto), c->negotiated_proto.len);
        apx_bytes_free(&sh);
        apx_bytes_free(&server_key_share);
        c->state = TLS_STATE_ESTABLISHED;
        return true;
    }

    c->v13 = false;
    c->ems = saw_ems;
    apx_str_assign_c(&c->version, "TLS 1.2");       // fell back to 1.2
    if (suite != 0xc02f && suite != 0xc02b && suite != 0xcca8 && suite != 0xcca9) {
        apx_str msg = {0};                              // only our four suites are supported
        apx_str_assign_c(&msg, "tls: server chose unsupported suite ");
        apx_str_append_c(&msg, suite_name(suite));
        c->err = msg;
        apx_bytes_free(&sh);
        apx_bytes_free(&server_key_share);
        return false;
    }
    if (!handshake12(c, timeout_ms, start)) {
        if (c->err.len == 0) apx_str_assign_c(&c->err, "tls: TLS 1.2 handshake failed");
        apx_bytes_free(&sh);
        apx_bytes_free(&server_key_share);
        return false;
    }
    apx_str_assign(&c->proto, apx_cstr(&c->negotiated_proto), c->negotiated_proto.len);
    apx_bytes_free(&sh);
    apx_bytes_free(&server_key_share);
    c->state = TLS_STATE_ESTABLISHED;
    return true;
}

// writes application data in record-sized chunks
bool tls_client_write_all(tls_client* c, const uint8_t* data, size_t len, int timeout_ms) {
    if (!c->established) {
        apx_str_assign_c(&c->err, "tls: connection not established");
        return false;
    }
    size_t off = 0;
    while (off < len) {
        size_t chunk = len - off > 14000 ? 14000 : len - off;  // stay under the record limit
        bool ok = c->v13 ? send_encrypted13(c, 23, data + off, chunk, timeout_ms)
                         : send_encrypted12(c, 23, data + off, chunk, timeout_ms);
        if (!ok) return false;
        off += chunk;
    }
    return true;
}

// reads decrypted app data: backlog first, then records until data or
// close_notify; key updates (tls 1.3 new session ticket) roll the read keys
int tls_client_read_some(tls_client* c, uint8_t* buf, size_t cap, int timeout_ms) {
    if (!c->established) {
        if (c->err.len == 0) apx_str_assign_c(&c->err, "tls: connection not established");
        return -1;
    }
    if (c->app_backlog_off < c->app_backlog.n) {       // serve parked bytes first
        size_t n = c->app_backlog.n - c->app_backlog_off;
        if (n > cap) n = cap;
        memcpy(buf, c->app_backlog.data + c->app_backlog_off, n);
        c->app_backlog_off += n;
        if (c->app_backlog_off == c->app_backlog.n) {
            apx_bytes_clear(&c->app_backlog);           // drained: reset
            c->app_backlog_off = 0;
        }
        return (int)n;
    }
    for (;;) {
        uint8_t rtype;
        apx_bytes rec = {0};
        if (!read_record(c, &rtype, &rec, timeout_ms)) {
            if (strcmp(apx_cstr(&c->err), "tls: connection closed by peer") == 0) {
                apx_str_clear(&c->err);                 // clean eof: report as zero read
                apx_bytes_free(&rec);
                return 0;
            }
            apx_bytes_free(&rec);
            return -1;
        }
        if (rtype == 20) {                             // stray ccs: ignore
            apx_bytes_free(&rec);
            continue;
        }
        if (rtype == 21) {
            bool close_notify = rec.n >= 2 && rec.data[0] == 1 && rec.data[1] == 0;
            apx_bytes_free(&rec);
            if (close_notify) return 0;                 // orderly close
            apx_str_assign_c(&c->err, "tls: alert from server");
            return -1;
        }
        if (c->v13 && rtype == 23) {                    // encrypted tls 1.3 record
            uint8_t inner;
            apx_bytes content = {0};
            bool ok = decrypt13(c, &rec, &inner, &content);
            apx_bytes_free(&rec);
            if (!ok) {
                apx_bytes_free(&content);
                return -1;
            }
            if (inner == 23) {                         // application data
                if (content.n == 0) {
                    apx_bytes_free(&content);
                    continue;                          // empty record: skip
                }
                size_t n = content.n > cap ? cap : content.n;
                memcpy(buf, content.data, n);
                if (n < content.n) queue_app_data(c, content.data + n, content.n - n);  // park rest
                apx_bytes_free(&content);
                return (int)n;
            }
            if (inner == 22) {                         // post-handshake messages
                apx_bytes_push(&c->hs_frag, content.data, content.n);
                apx_bytes_free(&content);
                while (c->hs_frag.n >= 4) {
                    size_t mlen = ((size_t)c->hs_frag.data[1] << 16) |
                                  ((size_t)c->hs_frag.data[2] << 8) | c->hs_frag.data[3];
                    if (c->hs_frag.n < 4 + mlen) break;
                    uint8_t mtype = c->hs_frag.data[0];
                    apx_bytes mbody = {0};
                    apx_bytes_push(&mbody, c->hs_frag.data + 4, mlen);
                    memmove(c->hs_frag.data, c->hs_frag.data + 4 + mlen,
                            c->hs_frag.n - 4 - mlen);
                    c->hs_frag.n -= 4 + mlen;
                    if (mtype == 24) {                  // key update from the server
                        if (mbody.n && mbody.data[0] == 0) {
                            uint8_t ns[32];
                            expand_label(c->s_ap_secret, "traffic upd", NULL, 0, ns, 32);
                            memcpy(c->s_ap_secret, ns, 32);  // roll the secret forward
                            make_keys13(c->s_ap_secret, c->suite, &c->read_keys);
                        }
                    }
                    apx_bytes_free(&mbody);
                }
                continue;
            }
            if (inner == 21) {                         // encrypted alert
                bool close_notify = content.n >= 2 && content.data[0] == 1 && content.data[1] == 0;
                if (close_notify) {
                    apx_bytes_free(&content);
                    return 0;                          // orderly close
                }
                char errbuf[80];
                snprintf(errbuf, sizeof errbuf, "tls: encrypted alert from server (level %d, code %d)",
                         content.n >= 1 ? content.data[0] : -1, content.n >= 2 ? content.data[1] : -1);
                apx_str_assign_c(&c->err, errbuf);
                apx_bytes_free(&content);
                return -1;
            }
            apx_bytes_free(&content);
            continue;
        }
        if (!c->v13 && rtype == 23) {                    // encrypted tls 1.2 record
            apx_bytes content = {0};
            bool ok = decrypt12(c, 23, &rec, &content);
            apx_bytes_free(&rec);
            if (!ok) {
                apx_bytes_free(&content);
                return -1;
            }
            if (content.n == 0) {
                apx_bytes_free(&content);
                continue;
            }
            size_t n = content.n > cap ? cap : content.n;
            memcpy(buf, content.data, n);
            if (n < content.n) queue_app_data(c, content.data + n, content.n - n);  // park the rest
            apx_bytes_free(&content);
            return (int)n;
        }
        apx_bytes_free(&rec);
        continue;
    }
}

// debug helper: renders the client hello for a host as hex, no connection
void tls_debug_client_hello_hex(apx_str* out, const char* host) {
    tls_client c;
    tls_client_init(&c);
    apx_str_assign_c(&c.host, host);
    apx_bytes ch = {0};
    build_client_hello(&c, &ch);
    util_hex_encode(out, ch.data, ch.n);
    apx_bytes_free(&ch);
    tls_client_free(&c);
}