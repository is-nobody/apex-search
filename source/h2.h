// source/h2.h
// Implementation of HTTP/2 for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#ifndef SINTER_H2_H
#define SINTER_H2_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "http.h"
#include "tls.h"
#include "util.h"

// state for one multiplexed http/2 connection over tls
typedef struct h2_conn {
    tls_client tls;                                // tls transport backing the connection
    apx_str host;                                  // host the connection is pinned to
    uint16_t port;                                 // remote port
    bool open;                                     // true after the preface/settings handshake
    uint32_t next_stream;                          // next odd client stream id (1, 3, 5, ...)
    void* hpack_dyn;                               // hpack dynamic table, opaque pointer
} h2_conn;

// resets a connection struct without owning memory yet
void h2_conn_init(h2_conn* c);
// closes the wire and releases all connection-owned memory
void h2_conn_free(h2_conn* c);
// tears down the tls session and hpack state, keeps the struct usable
void h2_conn_close(h2_conn* c);
// performs one full request/response exchange, reusing the connection when possible
bool h2_exchange(h2_conn* conn, const char* host, uint16_t port, const char* scheme,
                 const char* method, const char* target, const apx_kv_vec* headers,
                 const char* body, size_t body_len, int64_t deadline, http_response* out);

// decodes a raw hpack block with a throwaway dynamic table, used only by selftests
bool h2_hpack_decode_for_test(const char* block, size_t len, apx_kv_vec* out);

#endif