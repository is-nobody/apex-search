#ifndef APEX_CRYPTO_H
#define APEX_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct crypto_sha256 {
    uint32_t h[8];
    uint64_t total_len;
    uint8_t buf[64];
    size_t buf_len;
} crypto_sha256;

void crypto_sha256_init(crypto_sha256* s);
void crypto_sha256_update(crypto_sha256* s, const void* data, size_t len);
void crypto_sha256_final(crypto_sha256* s, uint8_t out[32]);
void crypto_sha256_buf(const void* data, size_t len, uint8_t out[32]);

void crypto_hmac_sha256(const uint8_t* key, size_t key_len, const void* msg, size_t msg_len,
                        uint8_t out[32]);

void crypto_hkdf_extract(const uint8_t* salt, size_t salt_len, const uint8_t* ikm, size_t ikm_len,
                         uint8_t out_prk[32]);
void crypto_hkdf_expand(const uint8_t* prk, size_t prk_len, const uint8_t* info, size_t info_len,
                        uint8_t* out_okm, size_t out_len);

typedef struct crypto_aes128 {
    uint32_t round_keys[44];
} crypto_aes128;

void crypto_aes128_init(crypto_aes128* a, const uint8_t key[16]);
void crypto_aes128_encrypt_block(const crypto_aes128* a, const uint8_t in[16], uint8_t out[16]);

typedef struct crypto_gcm {
    crypto_aes128 aes;
    uint8_t H[16];
} crypto_gcm;

void crypto_gcm_init(crypto_gcm* g, const uint8_t* key, size_t key_len);
void crypto_gcm_ghash(const crypto_gcm* g, const uint8_t* aad, size_t aad_len, const uint8_t* ct,
                      size_t ct_len, uint8_t out[16]);
void crypto_gcm_encrypt(const crypto_gcm* g, const uint8_t iv[12], const uint8_t* plaintext,
                        size_t len, const uint8_t* aad, size_t aad_len, uint8_t* ciphertext,
                        uint8_t tag[16]);
bool crypto_gcm_decrypt(const crypto_gcm* g, const uint8_t iv[12], const uint8_t* ciphertext,
                        size_t len, const uint8_t* aad, size_t aad_len, const uint8_t tag[16],
                        uint8_t* plaintext);

typedef struct crypto_chacha20poly1305 {
    uint8_t key[32];
} crypto_chacha20poly1305;

void crypto_cc20p1305_init(crypto_chacha20poly1305* c, const uint8_t k[32]);
void crypto_chacha_block(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                         uint8_t out[64]);
void crypto_cc20p1305_encrypt(const crypto_chacha20poly1305* c, const uint8_t* plaintext,
                              size_t len, const uint8_t* aad, size_t aad_len,
                              const uint8_t nonce[12], uint8_t* ciphertext, uint8_t tag[16]);
bool crypto_cc20p1305_decrypt(const crypto_chacha20poly1305* c, const uint8_t* ciphertext,
                              size_t len, const uint8_t* aad, size_t aad_len,
                              const uint8_t nonce[12], const uint8_t tag[16], uint8_t* plaintext);

bool crypto_ct_equal(const uint8_t* a, const uint8_t* b, size_t n);

#endif