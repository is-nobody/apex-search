#ifndef APEX_H2_H
#define APEX_H2_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "http.h"
#include "tls.h"
#include "util.h"

typedef struct h2_conn {
    tls_client tls;
    apx_str host;
    uint16_t port;
    bool open;
    uint32_t next_stream;
    void* hpack_dyn;
} h2_conn;

void h2_conn_init(h2_conn* c);
void h2_conn_free(h2_conn* c);
void h2_conn_close(h2_conn* c);

bool h2_exchange(h2_conn* conn, const char* host, uint16_t port, const char* scheme,
                 const char* method, const char* target, const apx_kv_vec* headers,
                 const char* body, size_t body_len, int64_t deadline, http_response* out);

bool h2_hpack_decode_for_test(const char* block, size_t len, apx_kv_vec* out);

#endif