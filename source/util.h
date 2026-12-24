// source/util.h
// Implementation of Util for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#ifndef SINTER_UTIL_H
#define SINTER_UTIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// growable string, keeps a null terminator at data[len]
typedef struct apx_str {
    char* data;                                   // buffer, null terminated
    size_t len;                                   // bytes used, excluding terminator
    size_t cap;                                   // allocated capacity
} apx_str;

// growable byte buffer for building wire payloads
typedef struct apx_bytes {
    uint8_t* data;                                // buffer
    size_t n;                                     // bytes used
    size_t cap;                                   // allocated capacity
} apx_bytes;

// owned key/value string pair
typedef struct apx_kv {
    apx_str key;                                  // key string
    apx_str val;                                  // value string
} apx_kv;

// growable vector of key/value pairs
typedef struct apx_kv_vec {
    apx_kv* items;                                // items array
    size_t n;                                     // count
    size_t cap;                                   // capacity
} apx_kv_vec;

// growable vector of owned strings
typedef struct apx_str_vec {
    apx_str* items;                               // items array
    size_t n;                                     // count
    size_t cap;                                   // capacity
} apx_str_vec;

// frees the buffer and zeroes the struct
void apx_str_free(apx_str* s);
// returns data as a c string, "" when empty
static inline const char* apx_cstr(const apx_str* s) { return s->data ? s->data : ""; }
// resets length to zero, keeps the buffer
void apx_str_clear(apx_str* s);
// grows capacity to at least cap by doubling
void apx_str_reserve(apx_str* s, size_t cap);
// replaces content with n bytes from p
void apx_str_assign(apx_str* s, const char* p, size_t n);
// assigns a null terminated string
void apx_str_assign_c(apx_str* s, const char* z);
// appends n bytes from p
void apx_str_append(apx_str* s, const char* p, size_t n);
// appends a null terminated string when non-null
void apx_str_append_c(apx_str* s, const char* z);
// appends a single character
void apx_str_append_ch(apx_str* s, char c);
// appends another apx_str
void apx_str_append_str(apx_str* s, const apx_str* o);
// appends the decimal form of v
void apx_str_append_int(apx_str* s, long long v);

// frees the byte buffer and zeroes the struct
void apx_bytes_free(apx_bytes* b);
// resets length to zero, keeps the buffer
void apx_bytes_clear(apx_bytes* b);
// appends n bytes, growing as needed
void apx_bytes_push(apx_bytes* b, const void* p, size_t n);
// appends one byte
void apx_bytes_u8(apx_bytes* b, uint8_t v);
// appends v as a big endian 16-bit value
void apx_bytes_u16(apx_bytes* b, uint16_t v);
// appends v as a big endian 24-bit value
void apx_bytes_u24(apx_bytes* b, uint32_t v);
// appends n bytes prefixed with an 8-bit length
void apx_bytes_vec8(apx_bytes* b, const void* p, size_t n);
// appends n bytes prefixed with a big endian 16-bit length
void apx_bytes_vec16(apx_bytes* b, const void* p, size_t n);

// frees every string and the vector storage
void apx_str_vec_free(apx_str_vec* v);
// pushes an owned string, growing as needed
void apx_str_vec_push(apx_str_vec* v, apx_str s);

// frees both strings of the pair
void apx_kv_free(apx_kv* kv);
// frees every pair and the vector storage
void apx_kv_vec_free(apx_kv_vec* v);
// pushes an owned pair, growing as needed
void apx_kv_vec_push(apx_kv_vec* v, apx_kv kv);

// ordered key/value map with binary search by key
typedef struct apx_kv_map {
    apx_kv* items;                                // items kept sorted by key
    size_t n;                                     // count
    size_t cap;                                   // capacity
} apx_kv_map;

// frees every pair and the map storage
void apx_kv_map_free(apx_kv_map* m);
// true when the map has no entries
bool apx_kv_map_empty(const apx_kv_map* m);
// finds a mutable entry by key, or null
apx_kv* apx_kv_map_find(apx_kv_map* m, const char* key);
// finds a const entry by key, or null
const apx_kv* apx_kv_map_find_const(const apx_kv_map* m, const char* key);
// sets or inserts a key, keeps entries sorted
void apx_kv_map_set(apx_kv_map* m, const char* key, const char* val, size_t valLen);
// removes a key when present
void apx_kv_map_erase(apx_kv_map* m, const char* key);

// reports out of memory and aborts the process
void apx_oom(void);

// atomic fetch-add on long, returns the previous value
long apx_atomic_add_long(volatile long* p, long v);
// atomic fetch-add on 64-bit, returns the previous value
int64_t apx_atomic_add_i64(volatile int64_t* p, int64_t v);

#ifdef _WIN32
// mutex wrapper around a heap allocated critical section
typedef struct apx_mutex { void* cs; } apx_mutex;
// condvar wrapper around a heap allocated condition variable
typedef struct apx_cond { void* cv; } apx_cond;
#else
#include <pthread.h>
// mutex wrapper around pthread_mutex_t
typedef struct apx_mutex { pthread_mutex_t mu; } apx_mutex;
// condvar wrapper around pthread_cond_t
typedef struct apx_cond { pthread_cond_t cv; } apx_cond;
#endif

// initializes the mutex, pair with destroy
void apx_mutex_init(apx_mutex* m);
// blocks until the mutex is held
void apx_mutex_lock(apx_mutex* m);
// releases the mutex
void apx_mutex_unlock(apx_mutex* m);
// frees the mutex resources
void apx_mutex_destroy(apx_mutex* m);

// initializes the condvar
void apx_cond_init(apx_cond* c);
// frees the condvar resources
void apx_cond_destroy(apx_cond* c);
// waits up to ms for a signal, true when signalled
bool apx_cond_wait_ms(apx_cond* c, apx_mutex* m, uint32_t ms);
// wakes every waiter
void apx_cond_signal_all(apx_cond* c);

// global flag disabling ansi color output
extern bool util_g_no_color;

// lowercases the string in place, ascii only
void util_to_lower(apx_str* s);
// copies s into out then lowercases it
void util_to_lower_out(apx_str* out, const char* s);
// strips leading and trailing whitespace in place
void util_trim(apx_str* s);

// true when s begins with prefix
bool util_starts_with(const char* s, const char* prefix);
// true when s ends with suffix
bool util_ends_with(const char* s, const char* suffix);
// true when needle appears anywhere in s
bool util_contains(const char* s, const char* needle);
// case insensitive substring test
bool util_icontains(const char* s, const char* needle);
// case insensitive equality test
bool util_iequals(const char* a, const char* b);

// replaces every occurrence of from with to
void util_replace_all(apx_str* s, const char* from, const char* to);
// splits s on delim into owned tokens, keeps empties
void util_split(apx_str_vec* out, const char* s, char delim);
// joins the vector with sep between items
void util_join(apx_str* out, const apx_str_vec* v, const char* sep);

// bytes in the utf-8 sequence starting with b, 0 when invalid
size_t util_utf8_seq_len(unsigned char b);
// copies at most maxChars utf-8 characters of s
void util_utf8_truncate(apx_str* out, const char* s, size_t maxChars);

// percent encodes n bytes, optionally encoding slashes
void util_percent_encode(apx_str* out, const char* s, size_t n, bool encodeSlash);
// percent decodes n bytes, optionally treating plus as space
void util_percent_decode(apx_str* out, const char* s, size_t n, bool plusAsSpace);

// base64 encodes n bytes with padding
void util_base64_encode(apx_str* out, const void* data, size_t n);
// base64 decodes, ignoring padding and whitespace
void util_base64_decode(apx_str* out, const char* s, bool urlAlphabet);

// encodes n bytes as uppercase hex
void util_hex_encode(apx_str* out, const void* data, size_t n);
// decodes hex digit pairs, false on bad input
bool util_hex_decode(apx_str* out, const char* hex);

// monotonic clock in milliseconds
int64_t util_steady_ms(void);
// formats milliseconds as "n ms" or "n.n s"
void util_ms_human(apx_str* out, int64_t ms);

// fills out with n random bytes
void util_random_bytes(void* out, size_t n);
// appends hex for nbytes random bytes
void util_random_hex(apx_str* out, size_t nbytes);
// returns a random 64-bit value
uint64_t util_random_seed(void);
// total random bytes drawn from real entropy sources
uint64_t util_random_bytes_drawn(void);

// true when stdout is a terminal
bool util_stdout_is_tty(void);
// true when stderr is a terminal
bool util_stderr_is_tty(void);
// wraps s in an ansi escape when colors are enabled
void util_ansi(apx_str* out, const char* code, const char* s);

// reads a whole file into out, false on open failure
bool util_read_file(apx_str* out, const char* path);

#endif