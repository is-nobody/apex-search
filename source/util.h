#ifndef APEX_UTIL_H
#define APEX_UTIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct apx_str {
    char* data;
    size_t len;
    size_t cap;
} apx_str;

typedef struct apx_bytes {
    uint8_t* data;
    size_t n;
    size_t cap;
} apx_bytes;

typedef struct apx_kv {
    apx_str key;
    apx_str val;
} apx_kv;

typedef struct apx_kv_vec {
    apx_kv* items;
    size_t n;
    size_t cap;
} apx_kv_vec;

typedef struct apx_str_vec {
    apx_str* items;
    size_t n;
    size_t cap;
} apx_str_vec;

void apx_str_free(apx_str* s);
static inline const char* apx_cstr(const apx_str* s) { return s->data ? s->data : ""; }
void apx_str_clear(apx_str* s);
void apx_str_reserve(apx_str* s, size_t cap);
void apx_str_assign(apx_str* s, const char* p, size_t n);
void apx_str_assign_c(apx_str* s, const char* z);
void apx_str_append(apx_str* s, const char* p, size_t n);
void apx_str_append_c(apx_str* s, const char* z);
void apx_str_append_ch(apx_str* s, char c);
void apx_str_append_str(apx_str* s, const apx_str* o);
void apx_str_append_int(apx_str* s, long long v);

void apx_bytes_free(apx_bytes* b);
void apx_bytes_clear(apx_bytes* b);
void apx_bytes_push(apx_bytes* b, const void* p, size_t n);
void apx_bytes_u8(apx_bytes* b, uint8_t v);
void apx_bytes_u16(apx_bytes* b, uint16_t v);
void apx_bytes_u24(apx_bytes* b, uint32_t v);
void apx_bytes_vec8(apx_bytes* b, const void* p, size_t n);
void apx_bytes_vec16(apx_bytes* b, const void* p, size_t n);

void apx_str_vec_free(apx_str_vec* v);
void apx_str_vec_push(apx_str_vec* v, apx_str s);

void apx_kv_free(apx_kv* kv);
void apx_kv_vec_free(apx_kv_vec* v);
void apx_kv_vec_push(apx_kv_vec* v, apx_kv kv);

typedef struct apx_kv_map {
    apx_kv* items;
    size_t n;
    size_t cap;
} apx_kv_map;

void apx_kv_map_free(apx_kv_map* m);
bool apx_kv_map_empty(const apx_kv_map* m);
apx_kv* apx_kv_map_find(apx_kv_map* m, const char* key);
const apx_kv* apx_kv_map_find_const(const apx_kv_map* m, const char* key);
void apx_kv_map_set(apx_kv_map* m, const char* key, const char* val, size_t valLen);
void apx_kv_map_erase(apx_kv_map* m, const char* key);

void apx_oom(void);

long apx_atomic_add_long(volatile long* p, long v);
int64_t apx_atomic_add_i64(volatile int64_t* p, int64_t v);

#ifdef _WIN32
typedef struct apx_mutex { void* cs; } apx_mutex;
typedef struct apx_cond { void* cv; } apx_cond;
#else
#include <pthread.h>
typedef struct apx_mutex { pthread_mutex_t mu; } apx_mutex;
typedef struct apx_cond { pthread_cond_t cv; } apx_cond;
#endif

void apx_mutex_init(apx_mutex* m);
void apx_mutex_lock(apx_mutex* m);
void apx_mutex_unlock(apx_mutex* m);
void apx_mutex_destroy(apx_mutex* m);

void apx_cond_init(apx_cond* c);
void apx_cond_destroy(apx_cond* c);
bool apx_cond_wait_ms(apx_cond* c, apx_mutex* m, uint32_t ms);
void apx_cond_signal_all(apx_cond* c);

extern bool util_g_no_color;

void util_to_lower(apx_str* s);
void util_to_lower_out(apx_str* out, const char* s);
void util_trim(apx_str* s);

bool util_starts_with(const char* s, const char* prefix);
bool util_ends_with(const char* s, const char* suffix);
bool util_contains(const char* s, const char* needle);
bool util_icontains(const char* s, const char* needle);
bool util_iequals(const char* a, const char* b);

void util_replace_all(apx_str* s, const char* from, const char* to);
void util_split(apx_str_vec* out, const char* s, char delim);
void util_join(apx_str* out, const apx_str_vec* v, const char* sep);

size_t util_utf8_seq_len(unsigned char b);
void util_utf8_truncate(apx_str* out, const char* s, size_t maxChars);

void util_percent_encode(apx_str* out, const char* s, size_t n, bool encodeSlash);
void util_percent_decode(apx_str* out, const char* s, size_t n, bool plusAsSpace);

void util_base64_encode(apx_str* out, const void* data, size_t n);
void util_base64_decode(apx_str* out, const char* s, bool urlAlphabet);

void util_hex_encode(apx_str* out, const void* data, size_t n);
bool util_hex_decode(apx_str* out, const char* hex);

int64_t util_steady_ms(void);
void util_ms_human(apx_str* out, int64_t ms);

void util_random_bytes(void* out, size_t n);
void util_random_hex(apx_str* out, size_t nbytes);
uint64_t util_random_seed(void);
uint64_t util_random_bytes_drawn(void);

bool util_stdout_is_tty(void);
bool util_stderr_is_tty(void);
void util_ansi(apx_str* out, const char* code, const char* s);

bool util_read_file(apx_str* out, const char* path);

#endif