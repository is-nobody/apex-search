#ifndef APEX_TLS_H
#define APEX_TLS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "net.h"
#include "util.h"

#include "crypto.h"
#include "net.h"
#include "util.h"
#include "x25519.h"

typedef enum tls_state {
    TLS_STATE_IDLE = 0,
    TLS_STATE_HANDSHAKE,
    TLS_STATE_ESTABLISHED,
    TLS_STATE_CLOSED
} tls_state;

typedef struct tls_aead {
    int kind;
    crypto_gcm gcm;
    crypto_chacha20poly1305 chacha;
} tls_aead;

typedef struct tls_directional_keys {
    tls_aead aead;
    uint8_t iv[12];
    uint64_t seq;
} tls_directional_keys;

struct tls_client {
    net_socket sock;
    apx_str host;
    apx_str* alpn;
    size_t alpn_n, alpn_cap;
    apx_str negotiated_proto;

    bool v13;
    bool ems;
    uint16_t suite;

    uint8_t early_secret[32], handshake_secret[32], master_secret[32];
    uint8_t c_hs_secret[32], s_hs_secret[32], c_ap_secret[32], s_ap_secret[32];
    uint8_t client_random[32], server_random[32];
    uint8_t session_id[32];
    uint8_t session_id_len;

    uint8_t priv_key[32], pub_key[32];

    uint8_t pre_master[32], master12[48], key_block[128];

    tls_directional_keys read_keys, write_keys;

    apx_bytes transcript;

    apx_bytes in_buf;
    size_t in_off;

    apx_bytes app_backlog;
    size_t app_backlog_off;

    apx_bytes hs_frag;

    apx_str err;
    bool established;
    tls_state state;
    apx_str version;
    apx_str proto;
};

typedef struct tls_client tls_client;

void tls_client_init(tls_client* c);
void tls_client_free(tls_client* c);

bool tls_client_connect(tls_client* c, const char* host, uint16_t port, int timeout_ms);
void tls_client_set_alpn(tls_client* c, const char* const* protos, size_t n);
const char* tls_client_negotiated_proto(const tls_client* c);
bool tls_client_write_all(tls_client* c, const uint8_t* data, size_t len, int timeout_ms);
int tls_client_read_some(tls_client* c, uint8_t* buf, size_t cap, int timeout_ms);
const char* tls_client_error(const tls_client* c);
void tls_client_close(tls_client* c);
bool tls_client_connected(const tls_client* c);
const char* tls_client_negotiated_version(const tls_client* c);

void tls_debug_client_hello_hex(apx_str* out, const char* host);

#endif