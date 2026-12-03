#pragma once

#include <cstdint>
#include <cstddef>
#include <string>

namespace crypto {

struct Sha256 {
    uint32_t h[8];
    uint64_t totalLen = 0;
    uint8_t buf[64];
    size_t bufLen = 0;

    Sha256();
    void update(const void* data, size_t len);
    void final(uint8_t out[32]);
};

std::string sha256(const std::string& data);
void sha256(const void* data, size_t len, uint8_t out[32]);

void hmacSha256(const uint8_t* key, size_t keyLen, const void* msg, size_t msgLen, uint8_t out[32]);
std::string hmacSha256(const std::string& key, const std::string& msg);

void hkdfExtract(const uint8_t* salt, size_t saltLen, const uint8_t* ikm, size_t ikmLen, uint8_t outPrk[32]);
void hkdfExpand(const uint8_t* prk, size_t prkLen, const uint8_t* info, size_t infoLen,
                uint8_t* outOkm, size_t outLen);

struct Aes128 {
    uint32_t roundKeys[44];

    void init(const uint8_t key[16]);
    void encryptBlock(const uint8_t in[16], uint8_t out[16]) const;
};

struct Gcm {
    Aes128 aes;
    uint8_t H[16];

    void init(const uint8_t* key, size_t keyLen);
    void ghash(const uint8_t* aad, size_t aadLen, const uint8_t* ct, size_t ctLen, uint8_t out[16]) const;
    void encrypt(const uint8_t iv[12], const uint8_t* plaintext, size_t len, const uint8_t* aad,
                 size_t aadLen, uint8_t* ciphertext, uint8_t tag[16]) const;
    bool decrypt(const uint8_t iv[12], const uint8_t* ciphertext, size_t len, const uint8_t* aad,
                 size_t aadLen, const uint8_t tag[16], uint8_t* plaintext) const;
};

struct ChaCha20Poly1305 {
    uint8_t key[32];

    void init(const uint8_t k[32]);
    static void chachaBlock(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                            uint8_t out[64]);
    void encrypt(const uint8_t* plaintext, size_t len, const uint8_t* aad, size_t aadLen,
                 const uint8_t nonce[12], uint8_t* ciphertext, uint8_t tag[16]) const;
    bool decrypt(const uint8_t* ciphertext, size_t len, const uint8_t* aad, size_t aadLen,
                 const uint8_t nonce[12], const uint8_t tag[16], uint8_t* plaintext) const;
};

bool ctEqual(const uint8_t* a, const uint8_t* b, size_t n);

}