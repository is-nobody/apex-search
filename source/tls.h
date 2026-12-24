// source/tls.h
// Interface of TLS for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#ifndef SINTER_TLS_H
#define SINTER_TLS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "net.h"
#include "util.h"

#include "crypto.h"
#include "net.h"
#include "util.h"
#include "x25519.h"

// connection lifecycle states, in order
typedef enum tls_state {
    TLS_STATE_IDLE = 0,                           // freshly initialized, no connection yet
    TLS_STATE_HANDSHAKE,                          // handshake in progress
    TLS_STATE_ESTABLISHED,                         // keys active, application traffic flows
    TLS_STATE_CLOSED                               // socket closed, session over
} tls_state;

// record cipher: one of the two aeads is live depending on the suite
typedef struct tls_aead {
    int kind;                                      // 0 = aes-128-gcm, 1 = chacha20poly1305
    crypto_gcm gcm;                                // gcm context for kind 0
    crypto_chacha20poly1305 chacha;                 // chacha context for kind 1
} tls_aead;

// one direction of the record layer: aead plus iv and sequence number
typedef struct tls_directional_keys {
    tls_aead aead;                                 // cipher context
    uint8_t iv[12];                                // base iv, xored with the sequence number
    uint64_t seq;                                  // record sequence, part of the nonce
} tls_directional_keys;

// a minimal tls 1.2 / 1.3 client over x25519 with gcm or chacha suites
struct tls_client {
    net_socket sock;                               // underlying tcp socket
    apx_str host;                                  // hostname we are connecting to
    apx_str* alpn;                                 // offered alpn protocol list
    size_t alpn_n, alpn_cap;                       // count and capacity of alpn entries
    apx_str negotiated_proto;                      // alpn name the server picked

    bool v13;                                      // true once tls 1.3 is negotiated
    bool ems;                                      // server offered extended master secret
    uint16_t suite;                                // negotiated cipher suite id

    uint8_t early_secret[32], handshake_secret[32], master_secret[32];      // tls 1.3 key schedule
    uint8_t c_hs_secret[32], s_hs_secret[32], c_ap_secret[32], s_ap_secret[32];  // traffic secrets
    uint8_t client_random[32], server_random[32];  // hellos' randoms
    uint8_t session_id[32];                        // legacy session id echo
    uint8_t session_id_len;                         // its length

    uint8_t priv_key[32], pub_key[32];              // x25519 keypair

    uint8_t pre_master[32], master12[48], key_block[128];  // tls 1.2 secrets

    tls_directional_keys read_keys, write_keys;   // per-direction record protection

    apx_bytes transcript;                          // running hash transcript of the handshake

    apx_bytes in_buf;                               // raw bytes read off the socket
    size_t in_off;                                 // consume offset into in_buf

    apx_bytes app_backlog;                         // decrypted data waiting for the reader
    size_t app_backlog_off;                        // consume offset into app_backlog

    apx_bytes hs_frag;                             // reassembled handshake bytes

    apx_str err;                                   // first error message, if any
    bool established;                              // application traffic is allowed
    tls_state state;                               // lifecycle state
    apx_str version;                               // negotiated version string
    apx_str proto;                                 // negotiated alpn protocol
};

typedef struct tls_client tls_client;

// initializes a tls client, must be paired with tls_client_free
void tls_client_init(tls_client* c);
// frees all owned memory and closes the connection
void tls_client_free(tls_client* c);

// runs the full handshake against host:port, true on success
bool tls_client_connect(tls_client* c, const char* host, uint16_t port, int timeout_ms);
// replaces the offered alpn protocol list
void tls_client_set_alpn(tls_client* c, const char* const* protos, size_t n);
// returns the negotiated alpn protocol, empty string when none
const char* tls_client_negotiated_proto(const tls_client* c);
// writes all data as encrypted application records
bool tls_client_write_all(tls_client* c, const uint8_t* data, size_t len, int timeout_ms);
// reads some decrypted bytes, 0 on clean close, -1 on error
int tls_client_read_some(tls_client* c, uint8_t* buf, size_t cap, int timeout_ms);
// returns the first stored error message, empty when none
const char* tls_client_error(const tls_client* c);
// closes the connection and marks the client closed
void tls_client_close(tls_client* c);
// true while the session is established
bool tls_client_connected(const tls_client* c);
// returns the negotiated version string, e.g. "TLS 1.3"
const char* tls_client_negotiated_version(const tls_client* c);

// debug helper: renders the client hello for a host as hex
void tls_debug_client_hello_hex(apx_str* out, const char* host);

#endif