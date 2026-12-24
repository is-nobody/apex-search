// source/crypto.h
// Interface of Crypto for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#ifndef SINTER_CRYPTO_H
#define SINTER_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// sha-256 state: eight working words plus pending partial block
typedef struct crypto_sha256 {
    uint32_t h[8];                              // intermediate hash words
    uint64_t total_len;                         // total bytes absorbed so far
    uint8_t buf[64];                            // partial block buffer
    size_t buf_len;                             // bytes currently buffered
} crypto_sha256;

// resets a sha-256 context to its initial state
void crypto_sha256_init(crypto_sha256* s);
// absorbs data into a sha-256 context
void crypto_sha256_update(crypto_sha256* s, const void* data, size_t len);
// finishes the hash and writes the 32-byte digest
void crypto_sha256_final(crypto_sha256* s, uint8_t out[32]);
// one-shot sha-256 over a memory buffer
void crypto_sha256_buf(const void* data, size_t len, uint8_t out[32]);

// hmac-sha256: ipad/opad keyed construction over a message
void crypto_hmac_sha256(const uint8_t* key, size_t key_len, const void* msg, size_t msg_len,
                        uint8_t out[32]);

// hkdf extract: salt and input key material in, pseudorandom key out
void crypto_hkdf_extract(const uint8_t* salt, size_t salt_len, const uint8_t* ikm, size_t ikm_len,
                         uint8_t out_prk[32]);
// hkdf expand: derives output key material from prk, info and length
void crypto_hkdf_expand(const uint8_t* prk, size_t prk_len, const uint8_t* info, size_t info_len,
                        uint8_t* out_okm, size_t out_len);

// aes-128 context: eleven round keys precomputed from a 16-byte key
typedef struct crypto_aes128 {
    uint32_t round_keys[44];                     // 44 words = 11 round keys
} crypto_aes128;

// expands a 16-byte key into the round key schedule
void crypto_aes128_init(crypto_aes128* a, const uint8_t key[16]);
// encrypts one 16-byte aes block in place into out
void crypto_aes128_encrypt_block(const crypto_aes128* a, const uint8_t in[16], uint8_t out[16]);

// gcm context: the aes block cipher plus the ghash subkey H
typedef struct crypto_gcm {
    crypto_aes128 aes;                           // underlying aes-128 cipher
    uint8_t H[16];                               // ghash subkey = E_K(0^128)
} crypto_gcm;

// initializes gcm from a 16-byte key
void crypto_gcm_init(crypto_gcm* g, const uint8_t* key, size_t key_len);
// computes the raw ghash over aad and ciphertext (not the final tag)
void crypto_gcm_ghash(const crypto_gcm* g, const uint8_t* aad, size_t aad_len, const uint8_t* ct,
                      size_t ct_len, uint8_t out[16]);
// encrypts and authenticates: ciphertext out, 16-byte tag appended
void crypto_gcm_encrypt(const crypto_gcm* g, const uint8_t iv[12], const uint8_t* plaintext,
                        size_t len, const uint8_t* aad, size_t aad_len, uint8_t* ciphertext,
                        uint8_t tag[16]);
// verifies the tag first; returns false and writes nothing on mismatch
bool crypto_gcm_decrypt(const crypto_gcm* g, const uint8_t iv[12], const uint8_t* ciphertext,
                        size_t len, const uint8_t* aad, size_t aad_len, const uint8_t tag[16],
                        uint8_t* plaintext);

// chacha20poly1305 context: just stores the 32-byte raw key
typedef struct crypto_chacha20poly1305 {
    uint8_t key[32];                             // symmetric key used per message
} crypto_chacha20poly1305;

// stores a 32-byte key for the aead
void crypto_cc20p1305_init(crypto_chacha20poly1305* c, const uint8_t k[32]);
// generates one 64-byte chacha20 keystream block for a counter
void crypto_chacha_block(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                         uint8_t out[64]);
// encrypts and authenticates: ciphertext out plus 16-byte tag
void crypto_cc20p1305_encrypt(const crypto_chacha20poly1305* c, const uint8_t* plaintext,
                              size_t len, const uint8_t* aad, size_t aad_len,
                              const uint8_t nonce[12], uint8_t* ciphertext, uint8_t tag[16]);
// verifies the tag first; returns false and writes nothing on mismatch
bool crypto_cc20p1305_decrypt(const crypto_chacha20poly1305* c, const uint8_t* ciphertext,
                              size_t len, const uint8_t* aad, size_t aad_len,
                              const uint8_t nonce[12], const uint8_t tag[16], uint8_t* plaintext);

// constant-time equality: no early exit, so timing leaks nothing
bool crypto_ct_equal(const uint8_t* a, const uint8_t* b, size_t n);

#endif