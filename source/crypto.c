// source/crypto.c
// Implementation of Crypto for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#include "crypto.h"

#include <string.h>

// sha-256 round constants: fractional parts of cube roots of primes
static const uint32_t SHA256_K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

// rotates a 32-bit word right by n bits
static inline uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

// resets the hash state to the sha-256 initialization vector
void crypto_sha256_init(crypto_sha256* s) {
    s->h[0] = 0x6a09e667; s->h[1] = 0xbb67ae85; s->h[2] = 0x3c6ef372; s->h[3] = 0xa54ff53a;
    s->h[4] = 0x510e527f; s->h[5] = 0x9b05688c; s->h[6] = 0x1f83d9ab; s->h[7] = 0x5be0cd19;
    s->total_len = 0;                               // no bytes absorbed yet
    s->buf_len = 0;                                  // no partial block buffered
}

// one sha-256 compression round: extends the 16-word block to 64 words and
// mixes them through eight working variables a..h, then adds them into h
static void sha256_compress(uint32_t h[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)                     // big-endian load of input block
        w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) | block[i * 4 + 3];
    for (int i = 16; i < 64; i++) {                   // message schedule extension
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {                   // 64 compression rounds
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);            // choice function
        uint32_t t1 = hh + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);   // majority function
        uint32_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;            // shift working variables
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;       // feed-forward into state
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

// absorbs data into the hash, compressing full 64-byte blocks as they form
void crypto_sha256_update(crypto_sha256* s, const void* data, size_t len) {
    const uint8_t* p = (const uint8_t*)data;
    s->total_len += len;                             // track total for the final length field
    while (len > 0) {
        size_t take = 64 - s->buf_len;               // space left in the partial block
        if (take > len) take = len;
        memcpy(s->buf + s->buf_len, p, take);
        s->buf_len += take;
        p += take;
        len -= take;
        if (s->buf_len == 64) {                      // block complete: compress now
            sha256_compress(s->h, s->buf);
            s->buf_len = 0;
        }
    }
}

// finishes the digest: appends the 0x80 terminator, zero padding up to 56
// bytes and the big-endian bit length, then writes the 32-byte digest
void crypto_sha256_final(crypto_sha256* s, uint8_t out[32]) {
    uint64_t bitLen = s->total_len * 8;              // message length in bits
    uint8_t pad = 0x80;                              // end-of-message marker
    crypto_sha256_update(s, &pad, 1);
    uint8_t zero = 0;
    while (s->buf_len != 56) crypto_sha256_update(s, &zero, 1);  // pad to 56 bytes mod 64
    uint8_t lenBytes[8];
    for (int i = 0; i < 8; i++) lenBytes[i] = (uint8_t)(bitLen >> (56 - 8 * i));  // big-endian
    crypto_sha256_update(s, lenBytes, 8);
    for (int i = 0; i < 8; i++) {                    // emit h as big-endian bytes
        out[i * 4] = (uint8_t)(s->h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(s->h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(s->h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)s->h[i];
    }
}

// one-shot sha-256 over a buffer
void crypto_sha256_buf(const void* data, size_t len, uint8_t out[32]) {
    crypto_sha256 s;
    crypto_sha256_init(&s);
    crypto_sha256_update(&s, data, len);
    crypto_sha256_final(&s, out);
}

// hmac-sha256: long keys are hashed to 64 bytes, short keys zero-padded
void crypto_hmac_sha256(const uint8_t* key, size_t key_len, const void* msg, size_t msg_len,
                        uint8_t out[32]) {
    uint8_t k0[64] = {0};                            // key padded to one block
    if (key_len > 64) {
        crypto_sha256_buf(key, key_len, k0);         // hash long keys down to 32 bytes
    } else {
        memcpy(k0, key, key_len);                    // short keys copy + zero pad
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = k0[i] ^ 0x36;                      // inner pad constant
        opad[i] = k0[i] ^ 0x5c;                      // outer pad constant
    }
    crypto_sha256 inner;
    crypto_sha256_init(&inner);
    crypto_sha256_update(&inner, ipad, 64);          // ipad prefixes the message
    crypto_sha256_update(&inner, msg, msg_len);
    uint8_t ih[32];                                  // inner digest
    crypto_sha256_final(&inner, ih);
    crypto_sha256 outer;
    crypto_sha256_init(&outer);
    crypto_sha256_update(&outer, opad, 64);          // opad prefixes the inner digest
    crypto_sha256_update(&outer, ih, 32);
    crypto_sha256_final(&outer, out);
}

// hkdf extract: empty salt is defined as 32 zero bytes
void crypto_hkdf_extract(const uint8_t* salt, size_t salt_len, const uint8_t* ikm, size_t ikm_len,
                         uint8_t out_prk[32]) {
    uint8_t zeros[32] = {0};
    if (!salt || salt_len == 0) {                    // default salt per rfc 5869
        salt = zeros;
        salt_len = 32;
    }
    crypto_hmac_sha256(salt, salt_len, ikm, ikm_len, out_prk);  // prk = hmac(salt, ikm)
}

// hkdf expand: t(i) = hmac(prk, t(i-1) | info | i), output taken in 32-byte
// chunks, counter starts at 1 per rfc 5869
void crypto_hkdf_expand(const uint8_t* prk, size_t prk_len, const uint8_t* info, size_t info_len,
                        uint8_t* out_okm, size_t out_len) {
    uint8_t t[32];                                   // previous output block t(0) = empty
    size_t t_len = 0;
    size_t produced = 0;                              // bytes emitted so far
    uint8_t counter = 1;                              // block counter, first block is 1
    while (produced < out_len) {
        uint8_t input[32 + 256 + 1];                 // t | info | counter
        size_t n = 0;
        if (t_len) {
            memcpy(input, t, t_len);                  // previous block feeds back in
            n = t_len;
        }
        if (info_len) {
            size_t take = info_len;
            if (n + take > sizeof(input) - 1) take = sizeof(input) - 1 - n;  // clamp to buffer
            memcpy(input + n, info, take);
            n += take;
        }
        input[n++] = counter++;                       // append then bump counter
        crypto_hmac_sha256(prk, prk_len, input, n, t);
        size_t take = out_len - produced;
        if (take > 32) take = 32;                     // last chunk may be partial
        memcpy(out_okm + produced, t, take);
        produced += take;
        t_len = 32;                                   // all later blocks carry t
    }
}

static uint8_t AES_SBOX[256];                        // substitution box, built lazily below
static bool aes_init_done = false;                   // guards the one-time sbox build

// multiplies two elements of the gf(2^8) field used by aes
static uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    while (b) {
        if (b & 1) p ^= a;                           // accumulate on set bits
        uint8_t hi = a & 0x80;                       // detect overflow past 8 bits
        a <<= 1;
        if (hi) a ^= 0x1b;                           // reduce by the aes polynomial
        b >>= 1;
    }
    return p;
}

// inverts a field element via a^254: 0 maps to 0 by convention
static uint8_t gf_inv(uint8_t a) {
    if (a == 0) return 0;                            // zero has no inverse
    uint8_t result = 1;
    uint8_t base = a;
    int e = 254;                                      // a^254 = a^-1 in gf(2^8)
    while (e) {
        if (e & 1) result = gf_mul(result, base);    // square-and-multiply
        base = gf_mul(base, base);
        e >>= 1;
    }
    return result;
}

// builds the aes sbox algebraically: s = affine transform of the field inverse
static void init_aes_sbox(void) {
    if (aes_init_done) return;                       // build only once
    for (int i = 0; i < 256; i++) {
        uint8_t inv = gf_inv((uint8_t)i);            // multiplicative inverse in gf(2^8)
        uint8_t b = inv;
        uint8_t s = (uint8_t)(b ^ ((b << 1) | (b >> 7)) ^ ((b << 2) | (b >> 6)) ^
                              ((b << 3) | (b >> 5)) ^ ((b << 4) | (b >> 4)) ^ 0x63);
        AES_SBOX[i] = s;                              // affine transform + 0x63 offset
    }
    aes_init_done = true;
}

// expands a 16-byte key into the 44-word round key schedule
void crypto_aes128_init(crypto_aes128* a, const uint8_t key[16]) {
    init_aes_sbox();
    static const uint8_t RCON[11] = {0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36};
    for (int i = 0; i < 4; i++)                       // first round key = the key itself
        a->round_keys[i] = ((uint32_t)key[i * 4] << 24) | ((uint32_t)key[i * 4 + 1] << 16) |
                           ((uint32_t)key[i * 4 + 2] << 8) | key[i * 4 + 3];
    for (int i = 4; i < 44; i++) {                   // expand the remaining 40 words
        uint32_t temp = a->round_keys[i - 1];
        if (i % 4 == 0) {
            temp = (temp << 8) | (temp >> 24);       // rotate word left by 8 bits
            temp = ((uint32_t)AES_SBOX[(temp >> 24) & 0xFF] << 24) |
                   ((uint32_t)AES_SBOX[(temp >> 16) & 0xFF] << 16) |
                   ((uint32_t)AES_SBOX[(temp >> 8) & 0xFF] << 8) |
                   (uint32_t)AES_SBOX[temp & 0xFF];  // substitute each byte
            temp ^= ((uint32_t)RCON[i / 4] << 24);   // xor the round constant
        }
        a->round_keys[i] = a->round_keys[i - 4] ^ temp;
    }
}

// encrypts one 16-byte block: add-round-key, then 10 rounds of sub-bytes,
// shift-rows and mix-columns (mix omitted in the last round)
void crypto_aes128_encrypt_block(const crypto_aes128* a, const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    memcpy(s, in, 16);
    for (int c = 0; c < 4; c++) {                     // initial whitening key
        uint32_t rk = a->round_keys[c];
        s[c * 4] ^= (uint8_t)(rk >> 24);
        s[c * 4 + 1] ^= (uint8_t)(rk >> 16);
        s[c * 4 + 2] ^= (uint8_t)(rk >> 8);
        s[c * 4 + 3] ^= (uint8_t)rk;
    }
    for (int round = 1; round <= 10; round++) {
        for (int i = 0; i < 16; i++) s[i] = AES_SBOX[s[i]];  // sub-bytes
        uint8_t t;
        t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
        t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
        if (round != 10) {                            // mix-columns, skipped on last round
            for (int c = 0; c < 4; c++) {
                uint8_t a0 = s[c * 4], a1 = s[c * 4 + 1], a2 = s[c * 4 + 2], a3 = s[c * 4 + 3];
                s[c * 4] = (uint8_t)(gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3);
                s[c * 4 + 1] = (uint8_t)(a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3);
                s[c * 4 + 2] = (uint8_t)(a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3));
                s[c * 4 + 3] = (uint8_t)(gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2));
            }
        }
        for (int c = 0; c < 4; c++) {                 // add round key
            uint32_t rk = a->round_keys[round * 4 + c];
            s[c * 4] ^= (uint8_t)(rk >> 24);
            s[c * 4 + 1] ^= (uint8_t)(rk >> 16);
            s[c * 4 + 2] ^= (uint8_t)(rk >> 8);
            s[c * 4 + 3] ^= (uint8_t)rk;
        }
    }
    memcpy(out, s, 16);
}

// gf(2^128) multiply used by ghash: horner-style, v doubles each step and
// gets reduced by the 0xE1 polynomial whenever its low bit shifts out
static void gf128_mul(const uint8_t X[16], const uint8_t Y[16], uint8_t out[16]) {
    uint8_t Z[16] = {0};                              // accumulator, starts at zero
    uint8_t V[16];
    memcpy(V, Y, 16);                                 // v = y
    for (int i = 0; i < 128; i++) {
        if ((X[i / 8] >> (7 - (i % 8))) & 1) {       // bit i of x set: xor v in
            for (int k = 0; k < 16; k++) Z[k] ^= V[k];
        }
        bool lsb = (V[15] & 1) != 0;                  // save bit before shifting
        for (int k = 15; k > 0; k--) V[k] = (uint8_t)((V[k] >> 1) | (V[k - 1] << 7));
        V[0] >>= 1;
        if (lsb) V[0] ^= 0xE1;                       // reduce modulo the ghash polynomial
    }
    memcpy(out, Z, 16);
}

// gcm init: h = e_k(0^128), the ghash authentication subkey
void crypto_gcm_init(crypto_gcm* g, const uint8_t* key, size_t key_len) {
    (void)key_len;
    crypto_aes128_init(&g->aes, key);
    uint8_t zero[16] = {0};                           // encrypt the all-zero block
    crypto_aes128_encrypt_block(&g->aes, zero, g->H);
}

// ghash: folds aad, ciphertext and a length block into a 16-byte digest
void crypto_gcm_ghash(const crypto_gcm* g, const uint8_t* aad, size_t aad_len, const uint8_t* ct,
                      size_t ct_len, uint8_t out[16]) {
    uint8_t acc[16] = {0};                            // running accumulator x
    uint8_t block[16];
    size_t i = 0;
    while (i < aad_len) {                             // absorb aad, zero-padded blocks
        memset(block, 0, 16);
        size_t take = aad_len - i > 16 ? 16 : aad_len - i;
        memcpy(block, aad + i, take);
        for (int k = 0; k < 16; k++) acc[k] ^= block[k];
        gf128_mul(acc, g->H, acc);                    // acc = (acc ^ block) * h
        i += 16;
    }
    i = 0;
    while (i < ct_len) {                              // absorb ciphertext blocks
        memset(block, 0, 16);
        size_t take = ct_len - i > 16 ? 16 : ct_len - i;
        memcpy(block, ct + i, take);
        for (int k = 0; k < 16; k++) acc[k] ^= block[k];
        gf128_mul(acc, g->H, acc);
        i += 16;
    }
    uint64_t aBits = (uint64_t)aad_len * 8, cBits = (uint64_t)ct_len * 8;
    for (int k = 0; k < 8; k++) block[k] = (uint8_t)(aBits >> (56 - 8 * k));      // aad bit length
    for (int k = 0; k < 8; k++) block[8 + k] = (uint8_t)(cBits >> (56 - 8 * k));  // ct bit length
    for (int k = 0; k < 16; k++) acc[k] ^= block[k];  // final length block
    gf128_mul(acc, g->H, acc);
    memcpy(out, acc, 16);
}

// increments the last 4 bytes of a 16-byte counter block
static void inc32(uint8_t block[16]) {
    for (int k = 15; k >= 12; k--) {
        if (++block[k]) break;                        // stop on first non-carry
    }
}

// gcm encrypt: j0 = iv | 1, keystream from ctr(j0)+1, tag = ghash ^ e_k(j0)
void crypto_gcm_encrypt(const crypto_gcm* g, const uint8_t iv[12], const uint8_t* plaintext,
                        size_t len, const uint8_t* aad, size_t aad_len, uint8_t* ciphertext,
                        uint8_t tag[16]) {
    uint8_t J0[16];
    memcpy(J0, iv, 12);
    J0[12] = 0; J0[13] = 0; J0[14] = 0; J0[15] = 1;  // j0 for the 96-bit iv case
    uint8_t ctr[16];
    memcpy(ctr, J0, 16);                              // counter starts at j0
    uint8_t ks[16];
    for (size_t off = 0; off < len; off += 16) {
        inc32(ctr);                                   // advance counter first
        crypto_aes128_encrypt_block(&g->aes, ctr, ks);
        size_t take = len - off > 16 ? 16 : len - off;
        for (size_t k = 0; k < take; k++) ciphertext[off + k] = plaintext[off + k] ^ ks[k];
    }
    uint8_t s[16];
    crypto_gcm_ghash(g, aad, aad_len, ciphertext, len, s);
    crypto_aes128_encrypt_block(&g->aes, J0, ks);     // e_k(j0) masks the ghash
    for (int k = 0; k < 16; k++) tag[k] = s[k] ^ ks[k];
}

// gcm decrypt: verifies the tag before decrypting, so a bad tag never
// releases a single plaintext byte to the caller
bool crypto_gcm_decrypt(const crypto_gcm* g, const uint8_t iv[12], const uint8_t* ciphertext,
                        size_t len, const uint8_t* aad, size_t aad_len, const uint8_t tag[16],
                        uint8_t* plaintext) {
    uint8_t J0[16];
    memcpy(J0, iv, 12);
    J0[12] = 0; J0[13] = 0; J0[14] = 0; J0[15] = 1;  // j0 for the 96-bit iv case
    uint8_t s[16];
    crypto_gcm_ghash(g, aad, aad_len, ciphertext, len, s);
    uint8_t ks[16];
    crypto_aes128_encrypt_block(&g->aes, J0, ks);
    uint8_t calc[16];
    for (int k = 0; k < 16; k++) calc[k] = s[k] ^ ks[k];
    if (!crypto_ct_equal(calc, tag, 16)) return false;  // constant-time tag check
    uint8_t ctr[16];
    memcpy(ctr, J0, 16);
    for (size_t off = 0; off < len; off += 16) {      // same ctr keystream as encrypt
        inc32(ctr);
        crypto_aes128_encrypt_block(&g->aes, ctr, ks);
        size_t take = len - off > 16 ? 16 : len - off;
        for (size_t k = 0; k < take; k++) plaintext[off + k] = ciphertext[off + k] ^ ks[k];
    }
    return true;
}

// rotates a 32-bit word left by n bits
static inline uint32_t rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

// one chacha quarter round: four add/xor/rotate steps on a column or diagonal
#define QR(a, b, c, d)                                  \
    a += b; d ^= a; d = rotl32(d, 16);                  \
    c += d; b ^= c; b = rotl32(b, 12);                  \
    a += b; d ^= a; d = rotl32(d, 8);                   \
    c += d; b ^= c; b = rotl32(b, 7);

// reads a 32-bit little-endian word
static inline uint32_t le32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

// generates one 64-byte chacha20 block: state, 10 double rounds, add state
void crypto_chacha_block(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                         uint8_t out[64]) {
    uint32_t state[16] = {
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,  // "expand 32-byte k" constants
        le32(key), le32(key + 4), le32(key + 8), le32(key + 12),
        le32(key + 16), le32(key + 20), le32(key + 24), le32(key + 28),
        counter, le32(nonce), le32(nonce + 4), le32(nonce + 8)
    };
    uint32_t x[16];
    memcpy(x, state, sizeof x);                       // keep state for the final add
    for (int i = 0; i < 10; i++) {                    // 10 double rounds = 20 rounds
        QR(x[0], x[4], x[8], x[12]);
        QR(x[1], x[5], x[9], x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);                 // diagonal half of the double round
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8], x[13]);
        QR(x[3], x[4], x[9], x[14]);
    }
    for (int i = 0; i < 16; i++) x[i] += state[i];    // add the original state in
    for (int i = 0; i < 16; i++) {                    // serialize little-endian
        out[i * 4] = (uint8_t)x[i];
        out[i * 4 + 1] = (uint8_t)(x[i] >> 8);
        out[i * 4 + 2] = (uint8_t)(x[i] >> 16);
        out[i * 4 + 3] = (uint8_t)(x[i] >> 24);
    }
}

// poly1305 state: 26-bit limb accumulator and the clamped multiplier r
typedef struct poly1305 {
    uint32_t r[5];                                    // clamped r as 26-bit limbs
    uint32_t h[5];                                    // accumulator limbs
    uint32_t pad[4];                                  // second key half for the final add
    uint8_t buf[16];                                  // partial block buffer
    size_t buf_len;                                   // bytes currently buffered
} poly1305;

// loads the key: r is clamped to 124 bits, pad is saved for the finish
static void poly1305_init(poly1305* p, const uint8_t key[32]) {
    p->r[0] = (le32(key) & 0x3ffffff);
    p->r[1] = ((le32(key + 3) >> 2) & 0x3ffff03);    // clamping clears some bits
    p->r[2] = ((le32(key + 6) >> 4) & 0x3ffc0ff);
    p->r[3] = ((le32(key + 9) >> 6) & 0x3f03fff);
    p->r[4] = ((le32(key + 12) >> 8) & 0x00fffff);
    for (int i = 0; i < 5; i++) p->h[i] = 0;         // start with a zero accumulator
    p->pad[0] = le32(key + 16);
    p->pad[1] = le32(key + 20);
    p->pad[2] = le32(key + 24);
    p->pad[3] = le32(key + 28);
    p->buf_len = 0;
}

// h = h * r modulo 2^130 - 5, carried in 26-bit limbs; the 5x factors fold
// the top bits back in because 2^130 = 5 mod the prime
static void poly1305_mul_r(poly1305* p) {
    uint32_t* h = p->h;
    const uint32_t* r = p->r;
    uint64_t d0 = (uint64_t)h[0] * r[0] + (uint64_t)h[1] * (5 * r[4]) + (uint64_t)h[2] * (5 * r[3]) +
                  (uint64_t)h[3] * (5 * r[2]) + (uint64_t)h[4] * (5 * r[1]);
    uint64_t d1 = (uint64_t)h[0] * r[1] + (uint64_t)h[1] * r[0] + (uint64_t)h[2] * (5 * r[4]) +
                  (uint64_t)h[3] * (5 * r[3]) + (uint64_t)h[4] * (5 * r[2]);
    uint64_t d2 = (uint64_t)h[0] * r[2] + (uint64_t)h[1] * r[1] + (uint64_t)h[2] * r[0] +
                  (uint64_t)h[3] * (5 * r[4]) + (uint64_t)h[4] * (5 * r[3]);
    uint64_t d3 = (uint64_t)h[0] * r[3] + (uint64_t)h[1] * r[2] + (uint64_t)h[2] * r[1] +
                  (uint64_t)h[3] * r[0] + (uint64_t)h[4] * (5 * r[4]);
    uint64_t d4 = (uint64_t)h[0] * r[4] + (uint64_t)h[1] * r[3] + (uint64_t)h[2] * r[2] +
                  (uint64_t)h[3] * r[1] + (uint64_t)h[4] * r[0];
    uint64_t c;
    c = d0 >> 26; h[0] = (uint32_t)(d0 & 0x3ffffff); // carry-propagate the limbs
    d1 += c; c = d1 >> 26; h[1] = (uint32_t)(d1 & 0x3ffffff);
    d2 += c; c = d2 >> 26; h[2] = (uint32_t)(d2 & 0x3ffffff);
    d3 += c; c = d3 >> 26; h[3] = (uint32_t)(d3 & 0x3ffffff);
    d4 += c; c = d4 >> 26; h[4] = (uint32_t)(d4 & 0x3ffffff);
    h[0] += (uint32_t)c * 5;                         // fold final carry times 5
    c = h[0] >> 26; h[0] &= 0x3ffffff;
    h[1] += (uint32_t)c;
}

// absorbs 16-byte blocks: appends a 2^128 bit then multiplies by r; a
// trailing partial block is padded with a single 1 bit at the right place
static void poly1305_blocks(poly1305* p, const uint8_t* m, size_t bytes) {
    uint32_t hibit = 1u << 24;                        // the appended 2^128 in limb 4
    while (bytes >= 16) {
        uint32_t x0 = le32(m), x1 = le32(m + 4), x2 = le32(m + 8), x3 = le32(m + 12);
        p->h[0] += x0 & 0x3ffffff;                   // add block into accumulator
        p->h[1] += ((x0 >> 26) | (x1 << 6)) & 0x3ffffff;
        p->h[2] += ((x1 >> 20) | (x2 << 12)) & 0x3ffffff;
        p->h[3] += ((x2 >> 14) | (x3 << 18)) & 0x3ffffff;
        p->h[4] += (x3 >> 8) | hibit;
        poly1305_mul_r(p);
        m += 16;
        bytes -= 16;
    }
    if (bytes) {                                      // final partial block
        uint8_t block[16] = {0};
        memcpy(block, m, bytes);
        block[bytes] = 1;                             // mark the short length
        p->h[0] += le32(block) & 0x3ffffff;
        p->h[1] += ((le32(block) >> 26) | (le32(block + 4) << 6)) & 0x3ffffff;
        p->h[2] += ((le32(block + 4) >> 20) | (le32(block + 8) << 12)) & 0x3ffffff;
        p->h[3] += ((le32(block + 8) >> 14) | (le32(block + 12) << 18)) & 0x3ffffff;
        p->h[4] += (le32(block + 12) >> 8);
        poly1305_mul_r(p);
    }
}

// buffers input so only whole 16-byte blocks reach poly1305_blocks
static void poly1305_update(poly1305* p, const uint8_t* m, size_t len) {
    if (p->buf_len) {                                 // top up the partial block
        size_t take = 16 - p->buf_len;
        if (take > len) take = len;
        memcpy(p->buf + p->buf_len, m, take);
        p->buf_len += take;
        m += take;
        len -= take;
        if (p->buf_len == 16) {
            poly1305_blocks(p, p->buf, 16);
            p->buf_len = 0;
        }
    }
    if (len >= 16) {                                  // whole blocks straight through
        size_t whole = len & ~(size_t)15;
        poly1305_blocks(p, m, whole);
        m += whole;
        len -= whole;
    }
    if (len) {                                        // keep the tail for next time
        memcpy(p->buf, m, len);
        p->buf_len = len;
    }
}

// finishes poly1305: fully reduces h, adds the pad half of the key and
// writes the 16-byte tag little-endian
static void poly1305_final(poly1305* p, uint8_t tag[16]) {
    if (p->buf_len) {
        poly1305_blocks(p, p->buf, p->buf_len);       // flush the last partial block
        p->buf_len = 0;
    }
    uint32_t* h = p->h;
    uint32_t g0 = h[0] >> 26, g1 = h[1] >> 26, g2 = h[2] >> 26, g3 = h[3] >> 26, g4 = h[4] >> 26;
    h[0] &= 0x3ffffff; h[1] &= 0x3ffffff; h[2] &= 0x3ffffff; h[3] &= 0x3ffffff; h[4] &= 0x3ffffff;
    h[1] += g0; h[2] += g1; h[3] += g2; h[4] += g3; h[0] += g4 * 5;  // first carry pass
    g0 = h[0] >> 26; h[0] &= 0x3ffffff; h[1] += g0;
    g0 = h[0] + 5; g1 = h[1] + (g0 >> 26); g0 &= 0x3ffffff;  // compare against 2^130 - 5
    g2 = h[2] + (g1 >> 26); g1 &= 0x3ffffff;
    g3 = h[3] + (g2 >> 26); g2 &= 0x3ffffff;
    g4 = h[4] + (g3 >> 26) - (1u << 26); g3 &= 0x3ffffff;
    uint32_t mask = (g4 >> 31) - 1;                   // all-ones when h < p
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h[0] = (h[0] & mask) | g0;                       // select reduced or subtracted form
    h[1] = (h[1] & mask) | g1;
    h[2] = (h[2] & mask) | g2;
    h[3] = (h[3] & mask) | g3;
    h[4] = (h[4] & mask) | g4;
    uint32_t w0 = (uint32_t)h[0] | ((uint32_t)h[1] << 26);  // repack to 32-bit words
    uint32_t w1 = (uint32_t)(h[1] >> 6) | ((uint32_t)h[2] << 20);
    uint32_t w2 = (uint32_t)(h[2] >> 12) | ((uint32_t)h[3] << 14);
    uint32_t w3 = (uint32_t)(h[3] >> 18) | ((uint32_t)h[4] << 8);
    uint64_t f = (uint64_t)w0 + p->pad[0]; uint32_t t0 = (uint32_t)f;
    f = (uint64_t)w1 + p->pad[1] + (f >> 32); uint32_t t1 = (uint32_t)f;  // add pad with carries
    f = (uint64_t)w2 + p->pad[2] + (f >> 32); uint32_t t2 = (uint32_t)f;
    f = (uint64_t)w3 + p->pad[3] + (f >> 32); uint32_t t3 = (uint32_t)f;
    for (int i = 0; i < 4; i++) {
        uint32_t w = i == 0 ? t0 : i == 1 ? t1 : i == 2 ? t2 : t3;
        tag[i * 4] = (uint8_t)(w);                   // little-endian tag bytes
        tag[i * 4 + 1] = (uint8_t)(w >> 8);
        tag[i * 4 + 2] = (uint8_t)(w >> 16);
        tag[i * 4 + 3] = (uint8_t)(w >> 24);
    }
}

// stores the 32-byte aead key
void crypto_cc20p1305_init(crypto_chacha20poly1305* c, const uint8_t k[32]) {
    memcpy(c->key, k, 32);
}

// computes the rfc 8446 aead tag: poly key from chacha block 0, then
// aad | pad | ct | pad | lengths fed through poly1305
static void poly_aead_tag(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* aad,
                          size_t aad_len, const uint8_t* ct, size_t ct_len, uint8_t tag[16]) {
    uint8_t poly_key_block[64];
    crypto_chacha_block(key, nonce, 0, poly_key_block);  // counter 0 makes the poly key
    poly1305 p;
    poly1305_init(&p, poly_key_block);
    poly1305_update(&p, aad, aad_len);
    static const uint8_t ZEROS[16] = {0};
    size_t padA = (16 - (aad_len % 16)) % 16;        // align aad to a 16-byte multiple
    if (padA) poly1305_update(&p, ZEROS, padA);
    poly1305_update(&p, ct, ct_len);
    size_t padC = (16 - (ct_len % 16)) % 16;         // align ct to a 16-byte multiple
    if (padC) poly1305_update(&p, ZEROS, padC);
    uint8_t lens[16];
    for (int k = 0; k < 8; k++) lens[k] = (uint8_t)((uint64_t)aad_len >> (8 * k));     // aad length
    for (int k = 0; k < 8; k++) lens[8 + k] = (uint8_t)((uint64_t)ct_len >> (8 * k));  // ct length
    poly1305_update(&p, lens, 16);
    poly1305_final(&p, tag);
}

// chacha20poly1305 encrypt: keystream from counter 1, tag over the aad and ct
void crypto_cc20p1305_encrypt(const crypto_chacha20poly1305* c, const uint8_t* plaintext,
                              size_t len, const uint8_t* aad, size_t aad_len,
                              const uint8_t nonce[12], uint8_t* ciphertext, uint8_t tag[16]) {
    uint8_t ks[64];
    uint32_t counter = 1;                            // message blocks start at counter 1
    size_t off = 0;
    while (off < len) {
        crypto_chacha_block(c->key, nonce, counter++, ks);
        size_t take = len - off > 64 ? 64 : len - off;
        for (size_t k = 0; k < take; k++) ciphertext[off + k] = plaintext[off + k] ^ ks[k];
        off += take;
    }
    poly_aead_tag(c->key, nonce, aad, aad_len, ciphertext, len, tag);
}

// chacha20poly1305 decrypt: verifies the tag first, only then runs the
// keystream, so a bad tag never exposes plaintext
bool crypto_cc20p1305_decrypt(const crypto_chacha20poly1305* c, const uint8_t* ciphertext,
                              size_t len, const uint8_t* aad, size_t aad_len,
                              const uint8_t nonce[12], const uint8_t tag[16], uint8_t* plaintext) {
    uint8_t calc[16];
    poly_aead_tag(c->key, nonce, aad, aad_len, ciphertext, len, calc);
    if (!crypto_ct_equal(calc, tag, 16)) return false;  // constant-time tag check
    uint8_t ks[64];
    uint32_t counter = 1;                            // same keystream as encrypt
    size_t off = 0;
    while (off < len) {
        crypto_chacha_block(c->key, nonce, counter++, ks);
        size_t take = len - off > 64 ? 64 : len - off;
        for (size_t k = 0; k < take; k++) plaintext[off + k] = ciphertext[off + k] ^ ks[k];
        off += take;
    }
    return true;
}

// constant-time comparison: ors every xor difference into one byte so the
// loop body never depends on the data, then tests only the final result
bool crypto_ct_equal(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t diff = 0;                                 // accumulate all differences
    for (size_t i = 0; i < n; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;                                 // one comparison at the very end
}