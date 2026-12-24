// source/util.c
// Implementation of Util for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
  #ifndef NOMINMAX
    #define NOMINMAX
  #endif
  #include <windows.h>
  #include <io.h>
  #include <intrin.h>
#else
  #include <unistd.h>
  #include <fcntl.h>
  #include <time.h>
#endif

#ifdef __EMSCRIPTEN__
extern char* (*sinter_random_hex_hook)(void);   // host hook supplying hex randomness
#endif

// global flag disabling ansi color output
bool util_g_no_color = false;

// reports out of memory and aborts the process
void apx_oom(void) {
    fprintf(stderr, "sinter: out of memory\n");    // last message before dying
    abort();                                     // no recovery possible
}

// realloc wrapper that never returns null, zero sizes become one byte
static void* apx_xrealloc(void* p, size_t n) {
    void* r = realloc(p, n ? n : 1);              // realloc(0) would free, use 1
    if (!r) apx_oom();                            // die on allocation failure
    return r;
}

// frees the buffer and zeroes the struct
void apx_str_free(apx_str* s) {
    free(s->data);                                // release buffer
    s->data = NULL;                               // back to empty
    s->len = s->cap = 0;
}

// resets length to zero, keeps the buffer
void apx_str_clear(apx_str* s) {
    s->len = 0;
    if (s->data) s->data[0] = '\0';               // keep terminator valid
}

// grows capacity to at least cap by doubling
void apx_str_reserve(apx_str* s, size_t cap) {
    if (cap <= s->cap) return;                    // already big enough
    if (s->cap == 0) s->cap = 32;                 // first growth floor
    while (s->cap < cap) s->cap *= 2;             // double until it fits
    s->data = (char*)apx_xrealloc(s->data, s->cap);  // grow the buffer
    s->data[s->len] = '\0';                       // keep terminator valid
}

// replaces content with n bytes from p
void apx_str_assign(apx_str* s, const char* p, size_t n) {
    apx_str_reserve(s, n + 1);                    // room for terminator
    if (n) memcpy(s->data, p, n);                  // copy payload
    s->len = n;                                   // new length
    s->data[n] = '\0';                            // terminate
}

// assigns a null terminated string, null maps to empty
void apx_str_assign_c(apx_str* s, const char* z) {
    apx_str_assign(s, z, z ? strlen(z) : 0);      // null means zero bytes
}

// appends n bytes from p
void apx_str_append(apx_str* s, const char* p, size_t n) {
    if (!n) return;                               // nothing to do
    apx_str_reserve(s, s->len + n + 1);          // room for data plus terminator
    memcpy(s->data + s->len, p, n);              // copy at the tail
    s->len += n;                                  // advance length
    s->data[s->len] = '\0';                       // keep terminator valid
}

// appends a null terminated string when non-null
void apx_str_append_c(apx_str* s, const char* z) {
    if (z) apx_str_append(s, z, strlen(z));      // null is a no-op
}

// appends a single character
void apx_str_append_ch(apx_str* s, char c) {
    apx_str_append(s, &c, 1);                     // one byte from the stack
}

// appends another apx_str
void apx_str_append_str(apx_str* s, const apx_str* o) {
    apx_str_append(s, o->data, o->len);           // length-aware copy
}

// appends the decimal form of v
void apx_str_append_int(apx_str* s, long long v) {
    char buf[32];                                 // 20 digits worst case plus sign
    snprintf(buf, sizeof buf, "%lld", v);        // format decimal
    apx_str_append_c(s, buf);
}

// frees the byte buffer and zeroes the struct
void apx_bytes_free(apx_bytes* b) {
    free(b->data);                                // release buffer
    b->data = NULL;                               // back to empty
    b->n = b->cap = 0;
}

// resets length to zero, keeps the buffer
void apx_bytes_clear(apx_bytes* b) {
    b->n = 0;
}

// appends n bytes, growing as needed
void apx_bytes_push(apx_bytes* b, const void* p, size_t n) {
    if (!n) return;                               // nothing to do
    if (b->n + n > b->cap) {                      // not enough space
        if (b->cap == 0) b->cap = 256;            // first growth floor
        while (b->cap < b->n + n) b->cap *= 2;   // double until it fits
        b->data = (uint8_t*)apx_xrealloc(b->data, b->cap);  // grow the buffer
    }
    memcpy(b->data + b->n, p, n);                 // copy at the tail
    b->n += n;                                    // advance length
}

// appends one byte
void apx_bytes_u8(apx_bytes* b, uint8_t v) {
    apx_bytes_push(b, &v, 1);
}

// appends v as a big endian 16-bit value
void apx_bytes_u16(apx_bytes* b, uint16_t v) {
    uint8_t t[2] = {(uint8_t)(v >> 8), (uint8_t)(v & 0xff)};  // high byte first
    apx_bytes_push(b, t, 2);
}

// appends v as a big endian 24-bit value
void apx_bytes_u24(apx_bytes* b, uint32_t v) {
    // high, mid and low bytes in that order
    uint8_t t[3] = {(uint8_t)((v >> 16) & 0xff), (uint8_t)((v >> 8) & 0xff), (uint8_t)(v & 0xff)};
    apx_bytes_push(b, t, 3);
}

// appends n bytes prefixed with an 8-bit length
void apx_bytes_vec8(apx_bytes* b, const void* p, size_t n) {
    apx_bytes_u8(b, (uint8_t)n);                 // length prefix
    apx_bytes_push(b, p, n);                     // then the payload
}

// appends n bytes prefixed with a big endian 16-bit length
void apx_bytes_vec16(apx_bytes* b, const void* p, size_t n) {
    apx_bytes_u16(b, (uint16_t)n);               // length prefix
    apx_bytes_push(b, p, n);                     // then the payload
}

// frees every string and the vector storage
void apx_str_vec_free(apx_str_vec* v) {
    for (size_t i = 0; i < v->n; i++) apx_str_free(&v->items[i]);  // free each owner
    free(v->items);                               // then the array
    v->items = NULL;
    v->n = v->cap = 0;
}

// pushes an owned string, growing as needed
void apx_str_vec_push(apx_str_vec* v, apx_str s) {
    if (v->n == v->cap) {                         // array is full
        v->cap = v->cap ? v->cap * 2 : 8;         // double from 8
        v->items = (apx_str*)apx_xrealloc(v->items, v->cap * sizeof(apx_str));  // grow
    }
    v->items[v->n++] = s;                         // store and advance
}

// frees both strings of the pair
void apx_kv_free(apx_kv* kv) {
    apx_str_free(&kv->key);
    apx_str_free(&kv->val);
}

// frees every pair and the vector storage
void apx_kv_vec_free(apx_kv_vec* v) {
    for (size_t i = 0; i < v->n; i++) apx_kv_free(&v->items[i]);  // free each pair
    free(v->items);                               // then the array
    v->items = NULL;
    v->n = v->cap = 0;
}

// pushes an owned pair, growing as needed
void apx_kv_vec_push(apx_kv_vec* v, apx_kv kv) {
    if (v->n == v->cap) {                         // array is full
        v->cap = v->cap ? v->cap * 2 : 8;         // double from 8
        v->items = (apx_kv*)apx_xrealloc(v->items, v->cap * sizeof(apx_kv));  // grow
    }
    v->items[v->n++] = kv;                        // store and advance
}

// frees every pair and the map storage
void apx_kv_map_free(apx_kv_map* m) {
    for (size_t i = 0; i < m->n; i++) apx_kv_free(&m->items[i]);  // free each pair
    free(m->items);                                // then the array
    m->items = NULL;
    m->n = m->cap = 0;
}

// true when the map has no entries
bool apx_kv_map_empty(const apx_kv_map* m) {
    return m->n == 0;
}

// binary search for the first entry not below key
static size_t apx_kv_map_lower_bound(const apx_kv_map* m, const char* key) {
    size_t lo = 0, hi = m->n;                     // half open range [lo, hi)
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;           // overflow safe midpoint
        if (strcmp(m->items[mid].key.data, key) < 0) lo = mid + 1;  // key sits right of mid
        else hi = mid;                             // key is at or left of mid
    }
    return lo;                                     // insertion point
}

// finds a mutable entry by key, or null
apx_kv* apx_kv_map_find(apx_kv_map* m, const char* key) {
    size_t i = apx_kv_map_lower_bound(m, key);
    if (i < m->n && strcmp(m->items[i].key.data, key) == 0) return &m->items[i];  // hit
    return NULL;                                   // miss
}

// const wrapper that reuses the mutable find
const apx_kv* apx_kv_map_find_const(const apx_kv_map* m, const char* key) {
    return apx_kv_map_find((apx_kv_map*)m, key);   // cast away const on this read-only path
}

// sets or inserts a key, keeping entries sorted
void apx_kv_map_set(apx_kv_map* m, const char* key, const char* val, size_t valLen) {
    size_t i = apx_kv_map_lower_bound(m, key);    // insertion point
    if (i < m->n && strcmp(m->items[i].key.data, key) == 0) {  // existing entry
        apx_str_assign(&m->items[i].val, val, valLen);  // just replace the value
        return;
    }
    if (m->n == m->cap) {                          // array is full
        m->cap = m->cap ? m->cap * 2 : 8;          // double from 8
        m->items = (apx_kv*)apx_xrealloc(m->items, m->cap * sizeof(apx_kv));  // grow
    }
    memmove(m->items + i + 1, m->items + i, (m->n - i) * sizeof(apx_kv));  // shift tail right
    memset(&m->items[i], 0, sizeof(apx_kv));      // zero the new slot
    apx_str_assign_c(&m->items[i].key, key);
    apx_str_assign(&m->items[i].val, val, valLen);
    m->n++;
}

// removes a key when present
void apx_kv_map_erase(apx_kv_map* m, const char* key) {
    size_t i = apx_kv_map_lower_bound(m, key);
    if (i < m->n && strcmp(m->items[i].key.data, key) == 0) {
        apx_kv_free(&m->items[i]);                 // release strings
        memmove(m->items + i, m->items + i + 1, (m->n - i - 1) * sizeof(apx_kv));  // shift left
        m->n--;
    }
}

#ifdef _WIN32
// atomic fetch-add on long, returns the previous value
long apx_atomic_add_long(volatile long* p, long v) {
    return _InterlockedExchangeAdd((volatile long*)p, v);
}
// atomic fetch-add on 64-bit, returns the previous value
int64_t apx_atomic_add_i64(volatile int64_t* p, int64_t v) {
    return _InterlockedExchangeAdd64((volatile int64_t*)p, v);
}
#else
// atomic fetch-add on long, returns the previous value
long apx_atomic_add_long(volatile long* p, long v) {
    return __atomic_fetch_add(p, v, __ATOMIC_SEQ_CST);
}
// atomic fetch-add on 64-bit, returns the previous value
int64_t apx_atomic_add_i64(volatile int64_t* p, int64_t v) {
    return __atomic_fetch_add(p, v, __ATOMIC_SEQ_CST);
}
#endif

#ifdef _WIN32

// allocates and initializes a critical section
void apx_mutex_init(apx_mutex* m) {
    m->cs = malloc(sizeof(CRITICAL_SECTION));
    if (!m->cs) apx_oom();                       // die on allocation failure
    InitializeCriticalSection((CRITICAL_SECTION*)m->cs);
}
// blocks until the mutex is held
void apx_mutex_lock(apx_mutex* m) { EnterCriticalSection((CRITICAL_SECTION*)m->cs); }
// releases the mutex
void apx_mutex_unlock(apx_mutex* m) { LeaveCriticalSection((CRITICAL_SECTION*)m->cs); }
// frees the mutex resources
void apx_mutex_destroy(apx_mutex* m) {
    if (m->cs) {
        DeleteCriticalSection((CRITICAL_SECTION*)m->cs);
        free(m->cs);
        m->cs = NULL;
    }
}
// allocates and initializes a condition variable
void apx_cond_init(apx_cond* c) {
    c->cv = malloc(sizeof(CONDITION_VARIABLE));
    if (!c->cv) apx_oom();                       // die on allocation failure
    InitializeConditionVariable((CONDITION_VARIABLE*)c->cv);
}
// frees the condition variable storage
void apx_cond_destroy(apx_cond* c) {
    free(c->cv);
    c->cv = NULL;
}
// waits up to ms for a signal, true when signalled
bool apx_cond_wait_ms(apx_cond* c, apx_mutex* m, uint32_t ms) {
    return SleepConditionVariableCS((CONDITION_VARIABLE*)c->cv, (CRITICAL_SECTION*)m->cs,
                                    ms) != 0;
}
// wakes every waiter
void apx_cond_signal_all(apx_cond* c) { WakeAllConditionVariable((CONDITION_VARIABLE*)c->cv); }

#else

// initializes the mutex
void apx_mutex_init(apx_mutex* m) {
    pthread_mutex_init(&m->mu, NULL);
}
// blocks until the mutex is held
void apx_mutex_lock(apx_mutex* m) { pthread_mutex_lock(&m->mu); }
// releases the mutex
void apx_mutex_unlock(apx_mutex* m) { pthread_mutex_unlock(&m->mu); }
// frees the mutex resources
void apx_mutex_destroy(apx_mutex* m) { pthread_mutex_destroy(&m->mu); }

// initializes the condvar
void apx_cond_init(apx_cond* c) { pthread_cond_init(&c->cv, NULL); }
// frees the condvar resources
void apx_cond_destroy(apx_cond* c) { pthread_cond_destroy(&c->cv); }

// waits up to ms for a signal, true when signalled. the pthread api needs an
// absolute deadline rather than a duration, so the timeout is added to the
// current clock_realtime reading and the nanoseconds are renormalized when the
// addition overflows a second.
bool apx_cond_wait_ms(apx_cond* c, apx_mutex* m, uint32_t ms) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);           // absolute base time
    ts.tv_sec += ms / 1000;                       // whole seconds of timeout
    ts.tv_nsec += (long)(ms % 1000) * 1000000L;   // plus nanosecond remainder
    if (ts.tv_nsec >= 1000000000L) {              // overflowed one second
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;                // renormalize nanoseconds
    }
    int rc = pthread_cond_timedwait(&c->cv, &m->mu, &ts);
    return rc == 0;                               // zero when signalled
}
// wakes every waiter
void apx_cond_signal_all(apx_cond* c) { pthread_cond_broadcast(&c->cv); }

#endif

// lowercases the string in place, ascii only
void util_to_lower(apx_str* s) {
    for (size_t i = 0; i < s->len; i++) {
        char c = s->data[i];
        if (c >= 'A' && c <= 'Z') s->data[i] = (char)(c + 32);  // fold a-z
    }
}

// copies s into out then lowercases it
void util_to_lower_out(apx_str* out, const char* s) {
    apx_str_assign_c(out, s);
    util_to_lower(out);
}

// strips leading and trailing bytes <= ' ' in place
void util_trim(apx_str* s) {
    size_t a = 0, b = s->len;                     // trim range [a, b)
    while (a < b && (unsigned char)s->data[a] <= ' ') a++;      // skip leading
    while (b > a && (unsigned char)s->data[b - 1] <= ' ') b--;  // skip trailing
    if (a) memmove(s->data, s->data + a, b - a);  // move content to front
    s->len = b - a;                               // new length
    if (s->data) s->data[s->len] = '\0';           // keep terminator
}

// true when s begins with prefix
bool util_starts_with(const char* s, const char* prefix) {
    size_t sn = strlen(s), pn = strlen(prefix);
    return sn >= pn && 0 == memcmp(s, prefix, pn);  // compare the prefix bytes
}

// true when s ends with suffix
bool util_ends_with(const char* s, const char* suffix) {
    size_t sn = strlen(s), pn = strlen(suffix);
    return sn >= pn && 0 == memcmp(s + sn - pn, suffix, pn);  // compare the tail
}

// true when needle appears anywhere in s
bool util_contains(const char* s, const char* needle) {
    return strstr(s, needle) != NULL;
}

// case insensitive substring test via lowered copies
bool util_icontains(const char* s, const char* needle) {
    apx_str a = {0}, b = {0};                     // lowered scratch copies
    util_to_lower_out(&a, s);
    util_to_lower_out(&b, needle);
    bool r = util_contains(a.data ? a.data : "", b.data ? b.data : "");  // "" for empty
    apx_str_free(&a);
    apx_str_free(&b);
    return r;
}

// case insensitive equality without allocation
bool util_iequals(const char* a, const char* b) {
    size_t an = strlen(a), bn = strlen(b);
    if (an != bn) return false;                   // different lengths cannot match
    for (size_t i = 0; i < an; i++) {
        char x = a[i], y = b[i];
        if (x >= 'A' && x <= 'Z') x += 32;        // fold to lowercase
        if (y >= 'A' && y <= 'Z') y += 32;        // fold to lowercase
        if (x != y) return false;
    }
    return true;
}

// replaces every occurrence of from with to into a fresh buffer
void util_replace_all(apx_str* s, const char* from, const char* to) {
    size_t fn = strlen(from);
    if (!fn || !s->data) return;                 // empty pattern or string
    apx_str out = {0};                           // rebuilt output
    size_t pos = 0;                              // scan start
    while (pos <= s->len) {
        const char* found = NULL;
        if (pos + fn <= s->len) found = strstr(s->data + pos, from);  // search from pos
        if (!found) break;                       // no more matches
        size_t at = (size_t)(found - s->data);    // match offset
        apx_str_append(&out, s->data + pos, at - pos);  // text before the match
        apx_str_append_c(&out, to);              // emit replacement
        pos = at + fn;                           // continue past the match
    }
    apx_str_append_c(&out, s->data + pos);       // trailing tail
    apx_str_free(s);
    *s = out;                                    // swap in rebuilt string
}

// splits s on delim into owned tokens, keeps empty tokens
void util_split(apx_str_vec* out, const char* s, char delim) {
    size_t n = strlen(s);
    size_t start = 0;                            // current token start
    for (size_t i = 0; i <= n; i++) {
        if (i == n || s[i] == delim) {           // delimiter or end of string
            apx_str tok = {0};
            apx_str_assign(&tok, s + start, i - start);  // token text
            apx_str_vec_push(out, tok);
            start = i + 1;                       // next token starts past delim
        }
    }
}

// joins the vector with sep between items
void util_join(apx_str* out, const apx_str_vec* v, const char* sep) {
    for (size_t i = 0; i < v->n; i++) {
        if (i) apx_str_append_c(out, sep);       // separator only between items
        apx_str_append_str(out, &v->items[i]);
    }
}

// bytes in the utf-8 sequence starting with b, 0 when invalid
size_t util_utf8_seq_len(unsigned char b) {
    if (b < 0x80) return 1;                      // ascii: 1 byte
    if ((b >> 5) == 0x6) return 2;              // 2-byte utf-8
    if ((b >> 4) == 0xE) return 3;              // 3-byte utf-8
    if ((b >> 3) == 0x1E) return 4;              // 4-byte utf-8
    return 0;                                    // invalid lead byte
}

// copies at most maxChars utf-8 characters of s
void util_utf8_truncate(apx_str* out, const char* s, size_t maxChars) {
    size_t n = strlen(s);
    size_t chars = 0, i = 0;                    // counters and byte cursor
    while (i < n && chars < maxChars) {
        size_t k = util_utf8_seq_len((unsigned char)s[i]);
        if (k == 0 || i + k > n) break;         // invalid or cut-off sequence
        apx_str_append(out, s + i, k);          // copy whole characters only
        i += k;
        chars++;
    }
}

// uppercase hex digit table
static const char* const HEX = "0123456789ABCDEF";

// true for uri unreserved characters per rfc 3986
static bool isUnreserved(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '-' || c == '_' || c == '.' || c == '~';
}

// percent encodes n bytes, optionally encoding slashes
void util_percent_encode(apx_str* out, const char* s, size_t n, bool encodeSlash) {
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (isUnreserved(c) || (!encodeSlash && c == '/')) {  // keep as-is
            apx_str_append_ch(out, (char)c);
        } else {                                 // escape everything else
            apx_str_append_ch(out, '%');
            apx_str_append_ch(out, HEX[c >> 4]); // high nibble
            apx_str_append_ch(out, HEX[c & 15]);  // low nibble
        }
    }
}

// hex digit value, -1 when not a hex char
static int hexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// percent decodes n bytes, optionally treating plus as space
void util_percent_decode(apx_str* out, const char* s, size_t n, bool plusAsSpace) {
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (c == '%' && i + 2 < n && hexVal(s[i + 1]) >= 0 && hexVal(s[i + 2]) >= 0) {
            // valid escape: combine the two hex digits
            apx_str_append_ch(out, (char)((hexVal(s[i + 1]) << 4) | hexVal(s[i + 2])));
            i += 2;                             // consumed the two hex digits
        } else if (plusAsSpace && c == '+') {    // legacy form encoding
            apx_str_append_ch(out, ' ');
        } else {
            apx_str_append_ch(out, c);
        }
    }
}

// standard and url-safe base64 alphabets
static const char* const B64STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const char* const B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

// base64 encodes n bytes with padding
void util_base64_encode(apx_str* out, const void* data, size_t n) {
    const unsigned char* bytes = (const unsigned char*)data;
    size_t i = 0;
    while (i + 2 < n) {                          // full 3-byte groups
        uint32_t v = ((uint32_t)bytes[i] << 16) | ((uint32_t)bytes[i + 1] << 8) | bytes[i + 2];
        apx_str_append_ch(out, B64STD[(v >> 18) & 63]);  // 6 bits per output char
        apx_str_append_ch(out, B64STD[(v >> 12) & 63]);
        apx_str_append_ch(out, B64STD[(v >> 6) & 63]);
        apx_str_append_ch(out, B64STD[v & 63]);
        i += 3;
    }
    if (i + 1 == n) {                           // one byte left: 2 chars + "=="
        uint32_t v = (uint32_t)bytes[i] << 16;
        apx_str_append_ch(out, B64STD[(v >> 18) & 63]);
        apx_str_append_ch(out, B64STD[(v >> 12) & 63]);
        apx_str_append_c(out, "==");
    } else if (i + 2 == n) {                    // two bytes left: 3 chars + "="
        uint32_t v = ((uint32_t)bytes[i] << 16) | ((uint32_t)bytes[i + 1] << 8);
        apx_str_append_ch(out, B64STD[(v >> 18) & 63]);
        apx_str_append_ch(out, B64STD[(v >> 12) & 63]);
        apx_str_append_ch(out, B64STD[(v >> 6) & 63]);
        apx_str_append_ch(out, '=');
    }
}

// base64 digit value, -1 for padding or unknown chars
static int b64Val(char c, bool urlAlphabet) {
    const char* tbl = urlAlphabet ? B64URL : B64STD;
    if (!c) return -1;                           // embedded nul is never valid
    const char* p = strchr(tbl, c);
    if (!p || c == '=') return -1;              // padding is not a value
    return (int)(p - tbl);
}

// base64 decodes, skipping padding and newlines
void util_base64_decode(apx_str* out, const char* s, bool urlAlphabet) {
    uint32_t acc = 0;                           // bit accumulator
    int bits = 0;                               // bits buffered in acc
    for (const char* p = s; *p; p++) {
        char c = *p;
        if (c == '=' || c == '\n' || c == '\r') continue;  // skip padding and line breaks
        int v = b64Val(c, urlAlphabet);
        if (v < 0) continue;                    // skip anything not in alphabet
        acc = (acc << 6) | (uint32_t)v;         // add 6 bits
        bits += 6;
        if (bits >= 8) {
            bits -= 8;                          // a full byte is ready
            apx_str_append_ch(out, (char)((acc >> bits) & 0xFF));  // emit top 8 bits
        }
    }
}

// encodes n bytes as uppercase hex
void util_hex_encode(apx_str* out, const void* data, size_t n) {
    const unsigned char* p = (const unsigned char*)data;
    for (size_t i = 0; i < n; i++) {
        apx_str_append_ch(out, HEX[p[i] >> 4]); // high nibble
        apx_str_append_ch(out, HEX[p[i] & 15]);  // low nibble
    }
}

// decodes hex digit pairs, false on odd length or bad digit
bool util_hex_decode(apx_str* out, const char* hex) {
    size_t n = strlen(hex);
    if (n % 2) return false;                   // odd length is invalid
    for (size_t i = 0; i < n; i += 2) {
        int hi = hexVal(hex[i]), lo = hexVal(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;     // not a hex digit
        apx_str_append_ch(out, (char)((hi << 4) | lo));
    }
    return true;
}

// monotonic milliseconds since an arbitrary epoch
int64_t util_steady_ms(void) {
#ifdef _WIN32
    static LARGE_INTEGER freq = {0};           // cached query frequency
    static int haveFreq = 0;
    if (!haveFreq) {
        QueryPerformanceFrequency(&freq);       // read once, never changes
        haveFreq = 1;
    }
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    return (int64_t)(now.QuadPart * 1000 / freq.QuadPart);  // ticks to milliseconds
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);        // immune to wall clock changes
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
#endif
}

// formats milliseconds as "n ms" or "n.n s"
void util_ms_human(apx_str* out, int64_t ms) {
    char buf[32];
    if (ms < 1000) snprintf(buf, sizeof buf, "%lld ms", (long long)ms);  // sub-second
    else snprintf(buf, sizeof buf, "%.1f s", ms / 1000.0);               // seconds
    apx_str_append_c(out, buf);
}

#ifdef __EMSCRIPTEN__
// splitmix64 finalizer, a cheap avalanche step for fallback randomness
static uint64_t splitmix(uint64_t x) {
    x += 0x9E3779B97F4A7C15ull;                   // golden ratio increment
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;  // stir high bits down
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;  // stir again
    return x ^ (x >> 31);                         // final xor shift
}
#endif

// total bytes drawn from real entropy sources, for accounting
static volatile int64_t g_drawn = 0;

// fills out with n random bytes from the best source the platform offers: the
// wasm host hook, bcrypt genrandom, or /dev/urandom. when every source fails
// it falls back to a splitmix counter mixed with its own address, which is not
// cryptographic, and that path is detectable because g_drawn is untouched.
void util_random_bytes(void* out, size_t n) {
    unsigned char* p = (unsigned char*)out;
#ifdef __EMSCRIPTEN__
    size_t done = 0;
    while (done < n) {
        char* hexPtr = sinter_random_hex_hook ? sinter_random_hex_hook() : NULL;  // host randomness
        if (!hexPtr) break;                       // hook missing, fall through
        size_t hexLen = strlen(hexPtr);
        for (size_t i = 0; i + 1 < hexLen && done < n; i += 2, done++) {
            int hi = hexVal(hexPtr[i]);
            int lo = hexVal(hexPtr[i + 1]);
            // bad hex digit decodes as 0
            p[done] = (unsigned char)((hi < 0 || lo < 0) ? 0 : ((hi << 4) | lo));
        }
        free(hexPtr);                             // hook owns the buffer
    }
    if (done == n) {
        apx_atomic_add_i64(&g_drawn, (int64_t)n);  // real entropy served
        return;
    }
    static volatile int64_t ctr = 0;              // fallback seed counter
    uint64_t v = (uint64_t)apx_atomic_add_i64(&ctr, 1) + (uint64_t)(uintptr_t)&ctr;  // seed
    // take the top 24 bits of each mixed value
    for (size_t i = 0; i < n; i++) p[i] = (unsigned char)(splitmix(v + i * 131) >> 40);
#elif defined(_WIN32)
    typedef LONG(WINAPI * PFN_BCryptGenRandom)(HANDLE, PUCHAR, ULONG, ULONG);
    static PFN_BCryptGenRandom fn = NULL;         // resolved once
    static bool tried = false;
    if (!tried) {
        tried = true;
        HMODULE h = LoadLibraryA("bcrypt.dll");  // may be missing on old systems
        if (h) fn = (PFN_BCryptGenRandom)(void*)GetProcAddress(h, "BCryptGenRandom");
    }
    if (fn) {
        fn(NULL, (PUCHAR)p, (ULONG)n, 0x00000002);  // use system preferred rng
        apx_atomic_add_i64(&g_drawn, (int64_t)n);  // real entropy served
        return;
    }
    for (size_t i = 0; i < n; i++) p[i] = (unsigned char)(rand() ^ (i * 131));  // last resort
#else
    static int fd = -1;                           // cached /dev/urandom fd
    if (fd < 0) fd = open("/dev/urandom", O_RDONLY);  // open once
    if (fd >= 0) {
        size_t got = 0;
        while (got < n) {
            ssize_t r = read(fd, p + got, n - got);  // may return partial reads
            if (r <= 0) break;
            got += (size_t)r;
        }
        if (got == n) {
            apx_atomic_add_i64(&g_drawn, (int64_t)n);  // real entropy served
            return;
        }
    }
    for (size_t i = 0; i < n; i++) p[i] = (unsigned char)(rand() ^ (i * 131));  // last resort
#endif
}

// returns a random 64-bit value
uint64_t util_random_seed(void) {
    uint64_t v = 0;
    util_random_bytes(&v, sizeof v);
    return v;
}

// total random bytes drawn from real entropy sources
uint64_t util_random_bytes_drawn(void) {
    return (uint64_t)g_drawn;
}

// appends hex for nbytes random bytes
void util_random_hex(apx_str* out, size_t nbytes) {
    uint8_t* b = (uint8_t*)malloc(nbytes ? nbytes : 1);  // malloc(0) is dodgy
    if (!b) apx_oom();
    util_random_bytes(b, nbytes);
    util_hex_encode(out, b, nbytes);
    free(b);
}

// true when stdout is a terminal
bool util_stdout_is_tty(void) {
#ifdef _WIN32
    return _isatty(_fileno(stdout)) != 0;
#else
    return isatty(fileno(stdout)) != 0;
#endif
}

// true when stderr is a terminal
bool util_stderr_is_tty(void) {
#ifdef _WIN32
    return _isatty(_fileno(stderr)) != 0;
#else
    return isatty(fileno(stderr)) != 0;
#endif
}

// wraps s in an ansi escape when colors are enabled
void util_ansi(apx_str* out, const char* code, const char* s) {
    if (util_g_no_color || !util_stdout_is_tty()) {  // disabled or piped
        apx_str_append_c(out, s);                 // plain text only
        return;
    }
    apx_str_append_c(out, "\033[");               // escape prefix
    apx_str_append_c(out, code);                  // the color code
    apx_str_append_c(out, "m");
    apx_str_append_c(out, s);                     // the payload
    apx_str_append_c(out, "\033[0m");             // reset to defaults
}

// reads a whole file into out, false on open failure
bool util_read_file(apx_str* out, const char* path) {
    FILE* f = fopen(path, "rb");
    if (!f) return false;
    char buf[65536];                             // 64KB read chunks
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0) apx_str_append(out, buf, n);  // stream it
    fclose(f);
    return true;
}