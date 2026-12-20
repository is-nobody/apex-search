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
extern char* (*apex_random_hex_hook)(void);
#endif

bool util_g_no_color = false;

void apx_oom(void) {
    fprintf(stderr, "apex: out of memory\n");
    abort();
}

static void* apx_xrealloc(void* p, size_t n) {
    void* r = realloc(p, n ? n : 1);
    if (!r) apx_oom();
    return r;
}

void apx_str_free(apx_str* s) {
    free(s->data);
    s->data = NULL;
    s->len = s->cap = 0;
}

void apx_str_clear(apx_str* s) {
    s->len = 0;
    if (s->data) s->data[0] = '\0';
}

void apx_str_reserve(apx_str* s, size_t cap) {
    if (cap <= s->cap) return;
    if (s->cap == 0) s->cap = 32;
    while (s->cap < cap) s->cap *= 2;
    s->data = (char*)apx_xrealloc(s->data, s->cap);
    s->data[s->len] = '\0';
}

void apx_str_assign(apx_str* s, const char* p, size_t n) {
    apx_str_reserve(s, n + 1);
    if (n) memcpy(s->data, p, n);
    s->len = n;
    s->data[n] = '\0';
}

void apx_str_assign_c(apx_str* s, const char* z) {
    apx_str_assign(s, z, z ? strlen(z) : 0);
}

void apx_str_append(apx_str* s, const char* p, size_t n) {
    if (!n) return;
    apx_str_reserve(s, s->len + n + 1);
    memcpy(s->data + s->len, p, n);
    s->len += n;
    s->data[s->len] = '\0';
}

void apx_str_append_c(apx_str* s, const char* z) {
    if (z) apx_str_append(s, z, strlen(z));
}

void apx_str_append_ch(apx_str* s, char c) {
    apx_str_append(s, &c, 1);
}

void apx_str_append_str(apx_str* s, const apx_str* o) {
    apx_str_append(s, o->data, o->len);
}

void apx_str_append_int(apx_str* s, long long v) {
    char buf[32];
    snprintf(buf, sizeof buf, "%lld", v);
    apx_str_append_c(s, buf);
}

void apx_bytes_free(apx_bytes* b) {
    free(b->data);
    b->data = NULL;
    b->n = b->cap = 0;
}

void apx_bytes_clear(apx_bytes* b) {
    b->n = 0;
}

void apx_bytes_push(apx_bytes* b, const void* p, size_t n) {
    if (!n) return;
    if (b->n + n > b->cap) {
        if (b->cap == 0) b->cap = 256;
        while (b->cap < b->n + n) b->cap *= 2;
        b->data = (uint8_t*)apx_xrealloc(b->data, b->cap);
    }
    memcpy(b->data + b->n, p, n);
    b->n += n;
}

void apx_bytes_u8(apx_bytes* b, uint8_t v) {
    apx_bytes_push(b, &v, 1);
}

void apx_bytes_u16(apx_bytes* b, uint16_t v) {
    uint8_t t[2] = {(uint8_t)(v >> 8), (uint8_t)(v & 0xff)};
    apx_bytes_push(b, t, 2);
}

void apx_bytes_u24(apx_bytes* b, uint32_t v) {
    uint8_t t[3] = {(uint8_t)((v >> 16) & 0xff), (uint8_t)((v >> 8) & 0xff), (uint8_t)(v & 0xff)};
    apx_bytes_push(b, t, 3);
}

void apx_bytes_vec8(apx_bytes* b, const void* p, size_t n) {
    apx_bytes_u8(b, (uint8_t)n);
    apx_bytes_push(b, p, n);
}

void apx_bytes_vec16(apx_bytes* b, const void* p, size_t n) {
    apx_bytes_u16(b, (uint16_t)n);
    apx_bytes_push(b, p, n);
}

void apx_str_vec_free(apx_str_vec* v) {
    for (size_t i = 0; i < v->n; i++) apx_str_free(&v->items[i]);
    free(v->items);
    v->items = NULL;
    v->n = v->cap = 0;
}

void apx_str_vec_push(apx_str_vec* v, apx_str s) {
    if (v->n == v->cap) {
        v->cap = v->cap ? v->cap * 2 : 8;
        v->items = (apx_str*)apx_xrealloc(v->items, v->cap * sizeof(apx_str));
    }
    v->items[v->n++] = s;
}

void apx_kv_free(apx_kv* kv) {
    apx_str_free(&kv->key);
    apx_str_free(&kv->val);
}

void apx_kv_vec_free(apx_kv_vec* v) {
    for (size_t i = 0; i < v->n; i++) apx_kv_free(&v->items[i]);
    free(v->items);
    v->items = NULL;
    v->n = v->cap = 0;
}

void apx_kv_vec_push(apx_kv_vec* v, apx_kv kv) {
    if (v->n == v->cap) {
        v->cap = v->cap ? v->cap * 2 : 8;
        v->items = (apx_kv*)apx_xrealloc(v->items, v->cap * sizeof(apx_kv));
    }
    v->items[v->n++] = kv;
}

void apx_kv_map_free(apx_kv_map* m) {
    for (size_t i = 0; i < m->n; i++) apx_kv_free(&m->items[i]);
    free(m->items);
    m->items = NULL;
    m->n = m->cap = 0;
}

bool apx_kv_map_empty(const apx_kv_map* m) {
    return m->n == 0;
}

static size_t apx_kv_map_lower_bound(const apx_kv_map* m, const char* key) {
    size_t lo = 0, hi = m->n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (strcmp(m->items[mid].key.data, key) < 0) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

apx_kv* apx_kv_map_find(apx_kv_map* m, const char* key) {
    size_t i = apx_kv_map_lower_bound(m, key);
    if (i < m->n && strcmp(m->items[i].key.data, key) == 0) return &m->items[i];
    return NULL;
}

const apx_kv* apx_kv_map_find_const(const apx_kv_map* m, const char* key) {
    return apx_kv_map_find((apx_kv_map*)m, key);
}

void apx_kv_map_set(apx_kv_map* m, const char* key, const char* val, size_t valLen) {
    size_t i = apx_kv_map_lower_bound(m, key);
    if (i < m->n && strcmp(m->items[i].key.data, key) == 0) {
        apx_str_assign(&m->items[i].val, val, valLen);
        return;
    }
    if (m->n == m->cap) {
        m->cap = m->cap ? m->cap * 2 : 8;
        m->items = (apx_kv*)apx_xrealloc(m->items, m->cap * sizeof(apx_kv));
    }
    memmove(m->items + i + 1, m->items + i, (m->n - i) * sizeof(apx_kv));
    memset(&m->items[i], 0, sizeof(apx_kv));
    apx_str_assign_c(&m->items[i].key, key);
    apx_str_assign(&m->items[i].val, val, valLen);
    m->n++;
}

void apx_kv_map_erase(apx_kv_map* m, const char* key) {
    size_t i = apx_kv_map_lower_bound(m, key);
    if (i < m->n && strcmp(m->items[i].key.data, key) == 0) {
        apx_kv_free(&m->items[i]);
        memmove(m->items + i, m->items + i + 1, (m->n - i - 1) * sizeof(apx_kv));
        m->n--;
    }
}

#ifdef _WIN32
long apx_atomic_add_long(volatile long* p, long v) {
    return _InterlockedExchangeAdd((volatile long*)p, v);
}
int64_t apx_atomic_add_i64(volatile int64_t* p, int64_t v) {
    return _InterlockedExchangeAdd64((volatile int64_t*)p, v);
}
#else
long apx_atomic_add_long(volatile long* p, long v) {
    return __atomic_fetch_add(p, v, __ATOMIC_SEQ_CST);
}
int64_t apx_atomic_add_i64(volatile int64_t* p, int64_t v) {
    return __atomic_fetch_add(p, v, __ATOMIC_SEQ_CST);
}
#endif

#ifdef _WIN32

void apx_mutex_init(apx_mutex* m) {
    m->cs = malloc(sizeof(CRITICAL_SECTION));
    if (!m->cs) apx_oom();
    InitializeCriticalSection((CRITICAL_SECTION*)m->cs);
}
void apx_mutex_lock(apx_mutex* m) { EnterCriticalSection((CRITICAL_SECTION*)m->cs); }
void apx_mutex_unlock(apx_mutex* m) { LeaveCriticalSection((CRITICAL_SECTION*)m->cs); }
void apx_mutex_destroy(apx_mutex* m) {
    if (m->cs) {
        DeleteCriticalSection((CRITICAL_SECTION*)m->cs);
        free(m->cs);
        m->cs = NULL;
    }
}
void apx_cond_init(apx_cond* c) {
    c->cv = malloc(sizeof(CONDITION_VARIABLE));
    if (!c->cv) apx_oom();
    InitializeConditionVariable((CONDITION_VARIABLE*)c->cv);
}
void apx_cond_destroy(apx_cond* c) {
    free(c->cv);
    c->cv = NULL;
}
bool apx_cond_wait_ms(apx_cond* c, apx_mutex* m, uint32_t ms) {
    return SleepConditionVariableCS((CONDITION_VARIABLE*)c->cv, (CRITICAL_SECTION*)m->cs,
                                    ms) != 0;
}
void apx_cond_signal_all(apx_cond* c) { WakeAllConditionVariable((CONDITION_VARIABLE*)c->cv); }

#else

void apx_mutex_init(apx_mutex* m) {
    pthread_mutex_init(&m->mu, NULL);
}
void apx_mutex_lock(apx_mutex* m) { pthread_mutex_lock(&m->mu); }
void apx_mutex_unlock(apx_mutex* m) { pthread_mutex_unlock(&m->mu); }
void apx_mutex_destroy(apx_mutex* m) { pthread_mutex_destroy(&m->mu); }

void apx_cond_init(apx_cond* c) { pthread_cond_init(&c->cv, NULL); }
void apx_cond_destroy(apx_cond* c) { pthread_cond_destroy(&c->cv); }

bool apx_cond_wait_ms(apx_cond* c, apx_mutex* m, uint32_t ms) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += ms / 1000;
    ts.tv_nsec += (long)(ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    int rc = pthread_cond_timedwait(&c->cv, &m->mu, &ts);
    return rc == 0;
}
void apx_cond_signal_all(apx_cond* c) { pthread_cond_broadcast(&c->cv); }

#endif

void util_to_lower(apx_str* s) {
    for (size_t i = 0; i < s->len; i++) {
        char c = s->data[i];
        if (c >= 'A' && c <= 'Z') s->data[i] = (char)(c + 32);
    }
}

void util_to_lower_out(apx_str* out, const char* s) {
    apx_str_assign_c(out, s);
    util_to_lower(out);
}

void util_trim(apx_str* s) {
    size_t a = 0, b = s->len;
    while (a < b && (unsigned char)s->data[a] <= ' ') a++;
    while (b > a && (unsigned char)s->data[b - 1] <= ' ') b--;
    if (a) memmove(s->data, s->data + a, b - a);
    s->len = b - a;
    if (s->data) s->data[s->len] = '\0';
}

bool util_starts_with(const char* s, const char* prefix) {
    size_t sn = strlen(s), pn = strlen(prefix);
    return sn >= pn && 0 == memcmp(s, prefix, pn);
}

bool util_ends_with(const char* s, const char* suffix) {
    size_t sn = strlen(s), pn = strlen(suffix);
    return sn >= pn && 0 == memcmp(s + sn - pn, suffix, pn);
}

bool util_contains(const char* s, const char* needle) {
    return strstr(s, needle) != NULL;
}

bool util_icontains(const char* s, const char* needle) {
    apx_str a = {0}, b = {0};
    util_to_lower_out(&a, s);
    util_to_lower_out(&b, needle);
    bool r = util_contains(a.data ? a.data : "", b.data ? b.data : "");
    apx_str_free(&a);
    apx_str_free(&b);
    return r;
}

bool util_iequals(const char* a, const char* b) {
    size_t an = strlen(a), bn = strlen(b);
    if (an != bn) return false;
    for (size_t i = 0; i < an; i++) {
        char x = a[i], y = b[i];
        if (x >= 'A' && x <= 'Z') x += 32;
        if (y >= 'A' && y <= 'Z') y += 32;
        if (x != y) return false;
    }
    return true;
}

void util_replace_all(apx_str* s, const char* from, const char* to) {
    size_t fn = strlen(from);
    if (!fn || !s->data) return;
    apx_str out = {0};
    size_t pos = 0;
    while (pos <= s->len) {
        const char* found = NULL;
        if (pos + fn <= s->len) found = strstr(s->data + pos, from);
        if (!found) break;
        size_t at = (size_t)(found - s->data);
        apx_str_append(&out, s->data + pos, at - pos);
        apx_str_append_c(&out, to);
        pos = at + fn;
    }
    apx_str_append_c(&out, s->data + pos);
    apx_str_free(s);
    *s = out;
}

void util_split(apx_str_vec* out, const char* s, char delim) {
    size_t n = strlen(s);
    size_t start = 0;
    for (size_t i = 0; i <= n; i++) {
        if (i == n || s[i] == delim) {
            apx_str tok = {0};
            apx_str_assign(&tok, s + start, i - start);
            apx_str_vec_push(out, tok);
            start = i + 1;
        }
    }
}

void util_join(apx_str* out, const apx_str_vec* v, const char* sep) {
    for (size_t i = 0; i < v->n; i++) {
        if (i) apx_str_append_c(out, sep);
        apx_str_append_str(out, &v->items[i]);
    }
}

size_t util_utf8_seq_len(unsigned char b) {
    if (b < 0x80) return 1;
    if ((b >> 5) == 0x6) return 2;
    if ((b >> 4) == 0xE) return 3;
    if ((b >> 3) == 0x1E) return 4;
    return 0;
}

void util_utf8_truncate(apx_str* out, const char* s, size_t maxChars) {
    size_t n = strlen(s);
    size_t chars = 0, i = 0;
    while (i < n && chars < maxChars) {
        size_t k = util_utf8_seq_len((unsigned char)s[i]);
        if (k == 0 || i + k > n) break;
        apx_str_append(out, s + i, k);
        i += k;
        chars++;
    }
}

static const char* const HEX = "0123456789ABCDEF";

static bool isUnreserved(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '-' || c == '_' || c == '.' || c == '~';
}

void util_percent_encode(apx_str* out, const char* s, size_t n, bool encodeSlash) {
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (isUnreserved(c) || (!encodeSlash && c == '/')) {
            apx_str_append_ch(out, (char)c);
        } else {
            apx_str_append_ch(out, '%');
            apx_str_append_ch(out, HEX[c >> 4]);
            apx_str_append_ch(out, HEX[c & 15]);
        }
    }
}

static int hexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

void util_percent_decode(apx_str* out, const char* s, size_t n, bool plusAsSpace) {
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (c == '%' && i + 2 < n && hexVal(s[i + 1]) >= 0 && hexVal(s[i + 2]) >= 0) {
            apx_str_append_ch(out, (char)((hexVal(s[i + 1]) << 4) | hexVal(s[i + 2])));
            i += 2;
        } else if (plusAsSpace && c == '+') {
            apx_str_append_ch(out, ' ');
        } else {
            apx_str_append_ch(out, c);
        }
    }
}

static const char* const B64STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const char* const B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

void util_base64_encode(apx_str* out, const void* data, size_t n) {
    const unsigned char* bytes = (const unsigned char*)data;
    size_t i = 0;
    while (i + 2 < n) {
        uint32_t v = ((uint32_t)bytes[i] << 16) | ((uint32_t)bytes[i + 1] << 8) | bytes[i + 2];
        apx_str_append_ch(out, B64STD[(v >> 18) & 63]);
        apx_str_append_ch(out, B64STD[(v >> 12) & 63]);
        apx_str_append_ch(out, B64STD[(v >> 6) & 63]);
        apx_str_append_ch(out, B64STD[v & 63]);
        i += 3;
    }
    if (i + 1 == n) {
        uint32_t v = (uint32_t)bytes[i] << 16;
        apx_str_append_ch(out, B64STD[(v >> 18) & 63]);
        apx_str_append_ch(out, B64STD[(v >> 12) & 63]);
        apx_str_append_c(out, "==");
    } else if (i + 2 == n) {
        uint32_t v = ((uint32_t)bytes[i] << 16) | ((uint32_t)bytes[i + 1] << 8);
        apx_str_append_ch(out, B64STD[(v >> 18) & 63]);
        apx_str_append_ch(out, B64STD[(v >> 12) & 63]);
        apx_str_append_ch(out, B64STD[(v >> 6) & 63]);
        apx_str_append_ch(out, '=');
    }
}

static int b64Val(char c, bool urlAlphabet) {
    const char* tbl = urlAlphabet ? B64URL : B64STD;
    if (!c) return -1;
    const char* p = strchr(tbl, c);
    if (!p || c == '=') return -1;
    return (int)(p - tbl);
}

void util_base64_decode(apx_str* out, const char* s, bool urlAlphabet) {
    uint32_t acc = 0;
    int bits = 0;
    for (const char* p = s; *p; p++) {
        char c = *p;
        if (c == '=' || c == '\n' || c == '\r') continue;
        int v = b64Val(c, urlAlphabet);
        if (v < 0) continue;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            apx_str_append_ch(out, (char)((acc >> bits) & 0xFF));
        }
    }
}

void util_hex_encode(apx_str* out, const void* data, size_t n) {
    const unsigned char* p = (const unsigned char*)data;
    for (size_t i = 0; i < n; i++) {
        apx_str_append_ch(out, HEX[p[i] >> 4]);
        apx_str_append_ch(out, HEX[p[i] & 15]);
    }
}

bool util_hex_decode(apx_str* out, const char* hex) {
    size_t n = strlen(hex);
    if (n % 2) return false;
    for (size_t i = 0; i < n; i += 2) {
        int hi = hexVal(hex[i]), lo = hexVal(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        apx_str_append_ch(out, (char)((hi << 4) | lo));
    }
    return true;
}

int64_t util_steady_ms(void) {
#ifdef _WIN32
    static LARGE_INTEGER freq = {0};
    static int haveFreq = 0;
    if (!haveFreq) {
        QueryPerformanceFrequency(&freq);
        haveFreq = 1;
    }
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    return (int64_t)(now.QuadPart * 1000 / freq.QuadPart);
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
#endif
}

void util_ms_human(apx_str* out, int64_t ms) {
    char buf[32];
    if (ms < 1000) snprintf(buf, sizeof buf, "%lld ms", (long long)ms);
    else snprintf(buf, sizeof buf, "%.1f s", ms / 1000.0);
    apx_str_append_c(out, buf);
}

#ifdef __EMSCRIPTEN__
static uint64_t splitmix(uint64_t x) {
    x += 0x9E3779B97F4A7C15ull;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
    return x ^ (x >> 31);
}
#endif

static volatile int64_t g_drawn = 0;

void util_random_bytes(void* out, size_t n) {
    unsigned char* p = (unsigned char*)out;
#ifdef __EMSCRIPTEN__
    size_t done = 0;
    while (done < n) {
        char* hexPtr = apex_random_hex_hook ? apex_random_hex_hook() : NULL;
        if (!hexPtr) break;
        size_t hexLen = strlen(hexPtr);
        for (size_t i = 0; i + 1 < hexLen && done < n; i += 2, done++) {
            int hi = hexVal(hexPtr[i]);
            int lo = hexVal(hexPtr[i + 1]);
            p[done] = (unsigned char)((hi < 0 || lo < 0) ? 0 : ((hi << 4) | lo));
        }
        free(hexPtr);
    }
    if (done == n) {
        apx_atomic_add_i64(&g_drawn, (int64_t)n);
        return;
    }
    static volatile int64_t ctr = 0;
    uint64_t v = (uint64_t)apx_atomic_add_i64(&ctr, 1) + (uint64_t)(uintptr_t)&ctr;
    for (size_t i = 0; i < n; i++) p[i] = (unsigned char)(splitmix(v + i * 131) >> 40);
#elif defined(_WIN32)
    typedef LONG(WINAPI * PFN_BCryptGenRandom)(HANDLE, PUCHAR, ULONG, ULONG);
    static PFN_BCryptGenRandom fn = NULL;
    static bool tried = false;
    if (!tried) {
        tried = true;
        HMODULE h = LoadLibraryA("bcrypt.dll");
        if (h) fn = (PFN_BCryptGenRandom)(void*)GetProcAddress(h, "BCryptGenRandom");
    }
    if (fn) {
        fn(NULL, (PUCHAR)p, (ULONG)n, 0x00000002);
        apx_atomic_add_i64(&g_drawn, (int64_t)n);
        return;
    }
    for (size_t i = 0; i < n; i++) p[i] = (unsigned char)(rand() ^ (i * 131));
#else
    static int fd = -1;
    if (fd < 0) fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        size_t got = 0;
        while (got < n) {
            ssize_t r = read(fd, p + got, n - got);
            if (r <= 0) break;
            got += (size_t)r;
        }
        if (got == n) {
            apx_atomic_add_i64(&g_drawn, (int64_t)n);
            return;
        }
    }
    for (size_t i = 0; i < n; i++) p[i] = (unsigned char)(rand() ^ (i * 131));
#endif
}

uint64_t util_random_seed(void) {
    uint64_t v = 0;
    util_random_bytes(&v, sizeof v);
    return v;
}

uint64_t util_random_bytes_drawn(void) {
    return (uint64_t)g_drawn;
}

void util_random_hex(apx_str* out, size_t nbytes) {
    uint8_t* b = (uint8_t*)malloc(nbytes ? nbytes : 1);
    if (!b) apx_oom();
    util_random_bytes(b, nbytes);
    util_hex_encode(out, b, nbytes);
    free(b);
}

bool util_stdout_is_tty(void) {
#ifdef _WIN32
    return _isatty(_fileno(stdout)) != 0;
#else
    return isatty(fileno(stdout)) != 0;
#endif
}

bool util_stderr_is_tty(void) {
#ifdef _WIN32
    return _isatty(_fileno(stderr)) != 0;
#else
    return isatty(fileno(stderr)) != 0;
#endif
}

void util_ansi(apx_str* out, const char* code, const char* s) {
    if (util_g_no_color || !util_stdout_is_tty()) {
        apx_str_append_c(out, s);
        return;
    }
    apx_str_append_c(out, "\033[");
    apx_str_append_c(out, code);
    apx_str_append_c(out, "m");
    apx_str_append_c(out, s);
    apx_str_append_c(out, "\033[0m");
}

bool util_read_file(apx_str* out, const char* path) {
    FILE* f = fopen(path, "rb");
    if (!f) return false;
    char buf[65536];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0) apx_str_append(out, buf, n);
    fclose(f);
    return true;
}