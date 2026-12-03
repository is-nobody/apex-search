#include "crypto.h"

#include <cstring>

namespace crypto {

static const uint32_t SHA256_K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

static inline uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

Sha256::Sha256() {
    h[0] = 0x6a09e667; h[1] = 0xbb67ae85; h[2] = 0x3c6ef372; h[3] = 0xa54ff53a;
    h[4] = 0x510e527f; h[5] = 0x9b05688c; h[6] = 0x1f83d9ab; h[7] = 0x5be0cd19;
    totalLen = 0;
    bufLen = 0;
}

static void sha256Compress(uint32_t h[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) | block[i * 4 + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = hh + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

void Sha256::update(const void* data, size_t len) {
    const uint8_t* p = (const uint8_t*)data;
    totalLen += len;
    while (len > 0) {
        size_t take = 64 - bufLen;
        if (take > len) take = len;
        memcpy(buf + bufLen, p, take);
        bufLen += take;
        p += take;
        len -= take;
        if (bufLen == 64) {
            sha256Compress(h, buf);
            bufLen = 0;
        }
    }
}

void Sha256::final(uint8_t out[32]) {
    uint64_t bitLen = totalLen * 8;
    uint8_t pad = 0x80;
    update(&pad, 1);
    uint8_t zero = 0;
    while (bufLen != 56) update(&zero, 1);
    uint8_t lenBytes[8];
    for (int i = 0; i < 8; i++) lenBytes[i] = (uint8_t)(bitLen >> (56 - 8 * i));
    update(lenBytes, 8);
    for (int i = 0; i < 8; i++) {
        out[i * 4] = (uint8_t)(h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)h[i];
    }
}

void sha256(const void* data, size_t len, uint8_t out[32]) {
    Sha256 s;
    s.update(data, len);
    s.final(out);
}

std::string sha256(const std::string& data) {
    uint8_t out[32];
    sha256(data.data(), data.size(), out);
    return std::string((char*)out, 32);
}


void hmacSha256(const uint8_t* key, size_t keyLen, const void* msg, size_t msgLen, uint8_t out[32]) {
    uint8_t k0[64] = {0};
    if (keyLen > 64) {
        sha256(key, keyLen, k0);
    } else {
        memcpy(k0, key, keyLen);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = k0[i] ^ 0x36;
        opad[i] = k0[i] ^ 0x5c;
    }
    Sha256 inner;
    inner.update(ipad, 64);
    inner.update(msg, msgLen);
    uint8_t ih[32];
    inner.final(ih);
    Sha256 outer;
    outer.update(opad, 64);
    outer.update(ih, 32);
    outer.final(out);
}

std::string hmacSha256(const std::string& key, const std::string& msg) {
    uint8_t out[32];
    hmacSha256((const uint8_t*)key.data(), key.size(), msg.data(), msg.size(), out);
    return std::string((char*)out, 32);
}


void hkdfExtract(const uint8_t* salt, size_t saltLen, const uint8_t* ikm, size_t ikmLen, uint8_t outPrk[32]) {
    uint8_t zeros[32] = {0};
    if (!salt || saltLen == 0) {
        salt = zeros;
        saltLen = 32;
    }
    hmacSha256(salt, saltLen, ikm, ikmLen, outPrk);
}

void hkdfExpand(const uint8_t* prk, size_t prkLen, const uint8_t* info, size_t infoLen,
                uint8_t* outOkm, size_t outLen) {
    uint8_t t[32];
    size_t tLen = 0;
    size_t produced = 0;
    uint8_t counter = 1;
    while (produced < outLen) {
        uint8_t input[32 + 256 + 1];
        size_t n = 0;
        if (tLen) {
            memcpy(input, t, tLen);
            n = tLen;
        }
        if (infoLen) {
            size_t take = infoLen;
            if (n + take > sizeof(input) - 1) take = sizeof(input) - 1 - n;
            memcpy(input + n, info, take);
            n += take;
        }
        input[n++] = counter++;
        hmacSha256(prk, prkLen, input, n, t);
        size_t take = outLen - produced;
        if (take > 32) take = 32;
        memcpy(outOkm + produced, t, take);
        produced += take;
        tLen = 32;
    }
}


static uint8_t AES_SBOX[256];
static bool aesInit = false;

static uint8_t gfMul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    while (b) {
        if (b & 1) p ^= a;
        uint8_t hi = a & 0x80;
        a <<= 1;
        if (hi) a ^= 0x1b;
        b >>= 1;
    }
    return p;
}

static uint8_t gfInv(uint8_t a) {
    if (a == 0) return 0;
    uint8_t result = 1;
    uint8_t base = a;
    int e = 254;
    while (e) {
        if (e & 1) result = gfMul(result, base);
        base = gfMul(base, base);
        e >>= 1;
    }
    return result;
}

static void initAesSbox() {
    if (aesInit) return;
    for (int i = 0; i < 256; i++) {
        uint8_t inv = gfInv((uint8_t)i);
        uint8_t b = inv;
        uint8_t s = (uint8_t)(b ^ ((b << 1) | (b >> 7)) ^ ((b << 2) | (b >> 6)) ^
                              ((b << 3) | (b >> 5)) ^ ((b << 4) | (b >> 4)) ^ 0x63);
        AES_SBOX[i] = s;
    }
    aesInit = true;
}

void Aes128::init(const uint8_t key[16]) {
    initAesSbox();
    static const uint8_t RCON[11] = {0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36};
    for (int i = 0; i < 4; i++)
        roundKeys[i] = ((uint32_t)key[i * 4] << 24) | ((uint32_t)key[i * 4 + 1] << 16) |
                       ((uint32_t)key[i * 4 + 2] << 8) | key[i * 4 + 3];
    for (int i = 4; i < 44; i++) {
        uint32_t temp = roundKeys[i - 1];
        if (i % 4 == 0) {
            temp = (temp << 8) | (temp >> 24);
            temp = ((uint32_t)AES_SBOX[(temp >> 24) & 0xFF] << 24) |
                   ((uint32_t)AES_SBOX[(temp >> 16) & 0xFF] << 16) |
                   ((uint32_t)AES_SBOX[(temp >> 8) & 0xFF] << 8) |
                   (uint32_t)AES_SBOX[temp & 0xFF];
            temp ^= ((uint32_t)RCON[i / 4] << 24);
        }
        roundKeys[i] = roundKeys[i - 4] ^ temp;
    }
}

void Aes128::encryptBlock(const uint8_t in[16], uint8_t out[16]) const {
    uint8_t s[16];
    memcpy(s, in, 16);
    for (int c = 0; c < 4; c++) {
        uint32_t rk = roundKeys[c];
        s[c * 4] ^= (uint8_t)(rk >> 24);
        s[c * 4 + 1] ^= (uint8_t)(rk >> 16);
        s[c * 4 + 2] ^= (uint8_t)(rk >> 8);
        s[c * 4 + 3] ^= (uint8_t)rk;
    }
    for (int round = 1; round <= 10; round++) {
        for (int i = 0; i < 16; i++) s[i] = AES_SBOX[s[i]];
        uint8_t t;
        t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
        t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
        if (round != 10) {
            for (int c = 0; c < 4; c++) {
                uint8_t a0 = s[c * 4], a1 = s[c * 4 + 1], a2 = s[c * 4 + 2], a3 = s[c * 4 + 3];
                s[c * 4] = (uint8_t)(gfMul(a0, 2) ^ gfMul(a1, 3) ^ a2 ^ a3);
                s[c * 4 + 1] = (uint8_t)(a0 ^ gfMul(a1, 2) ^ gfMul(a2, 3) ^ a3);
                s[c * 4 + 2] = (uint8_t)(a0 ^ a1 ^ gfMul(a2, 2) ^ gfMul(a3, 3));
                s[c * 4 + 3] = (uint8_t)(gfMul(a0, 3) ^ a1 ^ a2 ^ gfMul(a3, 2));
            }
        }
        for (int c = 0; c < 4; c++) {
            uint32_t rk = roundKeys[round * 4 + c];
            s[c * 4] ^= (uint8_t)(rk >> 24);
            s[c * 4 + 1] ^= (uint8_t)(rk >> 16);
            s[c * 4 + 2] ^= (uint8_t)(rk >> 8);
            s[c * 4 + 3] ^= (uint8_t)rk;
        }
    }
    memcpy(out, s, 16);
}


static void gf128Mul(const uint8_t X[16], const uint8_t Y[16], uint8_t out[16]) {
    uint8_t Z[16] = {0};
    uint8_t V[16];
    memcpy(V, Y, 16);
    for (int i = 0; i < 128; i++) {
        if ((X[i / 8] >> (7 - (i % 8))) & 1) {
            for (int k = 0; k < 16; k++) Z[k] ^= V[k];
        }
        bool lsb = V[15] & 1;
        for (int k = 15; k > 0; k--) V[k] = (uint8_t)((V[k] >> 1) | (V[k - 1] << 7));
        V[0] >>= 1;
        if (lsb) V[0] ^= 0xE1;
    }
    memcpy(out, Z, 16);
}

void Gcm::init(const uint8_t* key, size_t keyLen) {
    (void)keyLen;
    aes.init(key);
    uint8_t zero[16] = {0};
    aes.encryptBlock(zero, H);
}

void Gcm::ghash(const uint8_t* aad, size_t aadLen, const uint8_t* ct, size_t ctLen, uint8_t out[16]) const {
    uint8_t acc[16] = {0};
    uint8_t block[16];
    size_t i = 0;
    while (i < aadLen) {
        memset(block, 0, 16);
        size_t take = aadLen - i > 16 ? 16 : aadLen - i;
        memcpy(block, aad + i, take);
        for (int k = 0; k < 16; k++) acc[k] ^= block[k];
        gf128Mul(acc, H, acc);
        i += 16;
    }
    i = 0;
    while (i < ctLen) {
        memset(block, 0, 16);
        size_t take = ctLen - i > 16 ? 16 : ctLen - i;
        memcpy(block, ct + i, take);
        for (int k = 0; k < 16; k++) acc[k] ^= block[k];
        gf128Mul(acc, H, acc);
        i += 16;
    }
    uint64_t aBits = (uint64_t)aadLen * 8, cBits = (uint64_t)ctLen * 8;
    for (int k = 0; k < 8; k++) block[k] = (uint8_t)(aBits >> (56 - 8 * k));
    for (int k = 0; k < 8; k++) block[8 + k] = (uint8_t)(cBits >> (56 - 8 * k));
    for (int k = 0; k < 16; k++) acc[k] ^= block[k];
    gf128Mul(acc, H, acc);
    memcpy(out, acc, 16);
}

static void inc32(uint8_t block[16]) {
    for (int k = 15; k >= 12; k--) {
        if (++block[k]) break;
    }
}

void Gcm::encrypt(const uint8_t iv[12], const uint8_t* plaintext, size_t len, const uint8_t* aad,
                  size_t aadLen, uint8_t* ciphertext, uint8_t tag[16]) const {
    uint8_t J0[16];
    memcpy(J0, iv, 12);
    J0[12] = 0; J0[13] = 0; J0[14] = 0; J0[15] = 1;
    uint8_t ctr[16];
    memcpy(ctr, J0, 16);
    uint8_t ks[16];
    for (size_t off = 0; off < len; off += 16) {
        inc32(ctr);
        aes.encryptBlock(ctr, ks);
        size_t take = len - off > 16 ? 16 : len - off;
        for (size_t k = 0; k < take; k++) ciphertext[off + k] = plaintext[off + k] ^ ks[k];
    }
    uint8_t s[16];
    ghash(aad, aadLen, ciphertext, len, s);
    aes.encryptBlock(J0, ks);
    for (int k = 0; k < 16; k++) tag[k] = s[k] ^ ks[k];
}

bool Gcm::decrypt(const uint8_t iv[12], const uint8_t* ciphertext, size_t len, const uint8_t* aad,
                  size_t aadLen, const uint8_t tag[16], uint8_t* plaintext) const {
    uint8_t J0[16];
    memcpy(J0, iv, 12);
    J0[12] = 0; J0[13] = 0; J0[14] = 0; J0[15] = 1;
    uint8_t s[16];
    ghash(aad, aadLen, ciphertext, len, s);
    uint8_t ks[16];
    aes.encryptBlock(J0, ks);
    uint8_t calc[16];
    for (int k = 0; k < 16; k++) calc[k] = s[k] ^ ks[k];
    if (!ctEqual(calc, tag, 16)) return false;
    uint8_t ctr[16];
    memcpy(ctr, J0, 16);
    for (size_t off = 0; off < len; off += 16) {
        inc32(ctr);
        aes.encryptBlock(ctr, ks);
        size_t take = len - off > 16 ? 16 : len - off;
        for (size_t k = 0; k < take; k++) plaintext[off + k] = ciphertext[off + k] ^ ks[k];
    }
    return true;
}


static inline uint32_t rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

#define QR(a, b, c, d)                                  \
    a += b; d ^= a; d = rotl32(d, 16);                  \
    c += d; b ^= c; b = rotl32(b, 12);                  \
    a += b; d ^= a; d = rotl32(d, 8);                   \
    c += d; b ^= c; b = rotl32(b, 7);

static inline uint32_t le32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

void ChaCha20Poly1305::chachaBlock(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                                   uint8_t out[64]) {
    uint32_t state[16] = {
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
        le32(key), le32(key + 4), le32(key + 8), le32(key + 12),
        le32(key + 16), le32(key + 20), le32(key + 24), le32(key + 28),
        counter, le32(nonce), le32(nonce + 4), le32(nonce + 8)
    };
    uint32_t x[16];
    memcpy(x, state, sizeof x);
    for (int i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8], x[12]);
        QR(x[1], x[5], x[9], x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8], x[13]);
        QR(x[3], x[4], x[9], x[14]);
    }
    for (int i = 0; i < 16; i++) x[i] += state[i];
    for (int i = 0; i < 16; i++) {
        out[i * 4] = (uint8_t)x[i];
        out[i * 4 + 1] = (uint8_t)(x[i] >> 8);
        out[i * 4 + 2] = (uint8_t)(x[i] >> 16);
        out[i * 4 + 3] = (uint8_t)(x[i] >> 24);
    }
}


struct Poly1305 {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
    uint8_t buf[16];
    size_t bufLen = 0;

    void init(const uint8_t key[32]) {
        r[0] = (le32(key) & 0x3ffffff);
        r[1] = ((le32(key + 3) >> 2) & 0x3ffff03);
        r[2] = ((le32(key + 6) >> 4) & 0x3ffc0ff);
        r[3] = ((le32(key + 9) >> 6) & 0x3f03fff);
        r[4] = ((le32(key + 12) >> 8) & 0x00fffff);
        for (int i = 0; i < 5; i++) h[i] = 0;
        pad[0] = le32(key + 16);
        pad[1] = le32(key + 20);
        pad[2] = le32(key + 24);
        pad[3] = le32(key + 28);
        bufLen = 0;
    }

    void blocks(const uint8_t* m, size_t bytes) {
        uint32_t hibit = 1 << 24;
        while (bytes >= 16) {
            uint32_t x0 = le32(m), x1 = le32(m + 4), x2 = le32(m + 8), x3 = le32(m + 12);
            h[0] += x0 & 0x3ffffff;
            h[1] += ((x0 >> 26) | (x1 << 6)) & 0x3ffffff;
            h[2] += ((x1 >> 20) | (x2 << 12)) & 0x3ffffff;
            h[3] += ((x2 >> 14) | (x3 << 18)) & 0x3ffffff;
            h[4] += (x3 >> 8) | hibit;
            mulR();
            m += 16;
            bytes -= 16;
        }
        if (bytes) {
            uint8_t block[16] = {0};
            memcpy(block, m, bytes);
            block[bytes] = 1;
            h[0] += le32(block) & 0x3ffffff;
            h[1] += ((le32(block) >> 26) | (le32(block + 4) << 6)) & 0x3ffffff;
            h[2] += ((le32(block + 4) >> 20) | (le32(block + 8) << 12)) & 0x3ffffff;
            h[3] += ((le32(block + 8) >> 14) | (le32(block + 12) << 18)) & 0x3ffffff;
            h[4] += (le32(block + 12) >> 8);
            mulR();
        }
    }

    void mulR() {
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
        c = d0 >> 26; h[0] = (uint32_t)(d0 & 0x3ffffff);
        d1 += c; c = d1 >> 26; h[1] = (uint32_t)(d1 & 0x3ffffff);
        d2 += c; c = d2 >> 26; h[2] = (uint32_t)(d2 & 0x3ffffff);
        d3 += c; c = d3 >> 26; h[3] = (uint32_t)(d3 & 0x3ffffff);
        d4 += c; c = d4 >> 26; h[4] = (uint32_t)(d4 & 0x3ffffff);
        h[0] += (uint32_t)c * 5;
        c = h[0] >> 26; h[0] &= 0x3ffffff;
        h[1] += (uint32_t)c;
    }

    void update(const uint8_t* m, size_t len) {
        if (bufLen) {
            size_t take = 16 - bufLen;
            if (take > len) take = len;
            memcpy(buf + bufLen, m, take);
            bufLen += take;
            m += take;
            len -= take;
            if (bufLen == 16) {
                blocks(buf, 16);
                bufLen = 0;
            }
        }
        if (len >= 16) {
            size_t whole = len & ~(size_t)15;
            blocks(m, whole);
            m += whole;
            len -= whole;
        }
        if (len) {
            memcpy(buf, m, len);
            bufLen = len;
        }
    }

    void final(uint8_t tag[16]) {
        if (bufLen) {
            blocks(buf, bufLen);
            bufLen = 0;
        }
        uint32_t g0 = h[0] >> 26, g1 = h[1] >> 26, g2 = h[2] >> 26, g3 = h[3] >> 26, g4 = h[4] >> 26;
        h[0] &= 0x3ffffff; h[1] &= 0x3ffffff; h[2] &= 0x3ffffff; h[3] &= 0x3ffffff; h[4] &= 0x3ffffff;
        h[1] += g0; h[2] += g1; h[3] += g2; h[4] += g3; h[0] += g4 * 5;
        g0 = h[0] >> 26; h[0] &= 0x3ffffff; h[1] += g0;
        g0 = h[0] + 5; g1 = h[1] + (g0 >> 26); g0 &= 0x3ffffff;
        g2 = h[2] + (g1 >> 26); g1 &= 0x3ffffff;
        g3 = h[3] + (g2 >> 26); g2 &= 0x3ffffff;
        g4 = h[4] + (g3 >> 26) - (1u << 26); g3 &= 0x3ffffff;
        uint32_t mask = (g4 >> 31) - 1;
        g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
        mask = ~mask;
        h[0] = (h[0] & mask) | g0;
        h[1] = (h[1] & mask) | g1;
        h[2] = (h[2] & mask) | g2;
        h[3] = (h[3] & mask) | g3;
        h[4] = (h[4] & mask) | g4;
        uint32_t w0 = (uint32_t)h[0] | ((uint32_t)h[1] << 26);
        uint32_t w1 = (uint32_t)(h[1] >> 6) | ((uint32_t)h[2] << 20);
        uint32_t w2 = (uint32_t)(h[2] >> 12) | ((uint32_t)h[3] << 14);
        uint32_t w3 = (uint32_t)(h[3] >> 18) | ((uint32_t)h[4] << 8);
        uint64_t f = (uint64_t)w0 + pad[0]; uint32_t t0 = (uint32_t)f;
        f = (uint64_t)w1 + pad[1] + (f >> 32); uint32_t t1 = (uint32_t)f;
        f = (uint64_t)w2 + pad[2] + (f >> 32); uint32_t t2 = (uint32_t)f;
        f = (uint64_t)w3 + pad[3] + (f >> 32); uint32_t t3 = (uint32_t)f;
        for (int i = 0; i < 4; i++) {
            uint32_t w = i == 0 ? t0 : i == 1 ? t1 : i == 2 ? t2 : t3;
            tag[i * 4] = (uint8_t)(w);
            tag[i * 4 + 1] = (uint8_t)(w >> 8);
            tag[i * 4 + 2] = (uint8_t)(w >> 16);
            tag[i * 4 + 3] = (uint8_t)(w >> 24);
        }
    }
};

void ChaCha20Poly1305::init(const uint8_t k[32]) {
    memcpy(key, k, 32);
}

static void polyAeadTag(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* aad, size_t aadLen,
                        const uint8_t* ct, size_t ctLen, uint8_t tag[16]) {
    uint8_t polyKeyBlock[64];
    ChaCha20Poly1305::chachaBlock(key, nonce, 0, polyKeyBlock);
    Poly1305 p;
    p.init(polyKeyBlock);
    p.update(aad, aadLen);
    static const uint8_t ZEROS[16] = {0};
    size_t padA = (16 - (aadLen % 16)) % 16;
    if (padA) p.update(ZEROS, padA);
    p.update(ct, ctLen);
    size_t padC = (16 - (ctLen % 16)) % 16;
    if (padC) p.update(ZEROS, padC);
    uint8_t lens[16];
    for (int k = 0; k < 8; k++) lens[k] = (uint8_t)((uint64_t)aadLen >> (8 * k));
    for (int k = 0; k < 8; k++) lens[8 + k] = (uint8_t)((uint64_t)ctLen >> (8 * k));
    p.update(lens, 16);
    p.final(tag);
}

void ChaCha20Poly1305::encrypt(const uint8_t* plaintext, size_t len, const uint8_t* aad, size_t aadLen,
                               const uint8_t nonce[12], uint8_t* ciphertext, uint8_t tag[16]) const {
    uint8_t ks[64];
    uint32_t counter = 1;
    size_t off = 0;
    while (off < len) {
        chachaBlock(key, nonce, counter++, ks);
        size_t take = len - off > 64 ? 64 : len - off;
        for (size_t k = 0; k < take; k++) ciphertext[off + k] = plaintext[off + k] ^ ks[k];
        off += take;
    }
    polyAeadTag(key, nonce, aad, aadLen, ciphertext, len, tag);
}

bool ChaCha20Poly1305::decrypt(const uint8_t* ciphertext, size_t len, const uint8_t* aad, size_t aadLen,
                               const uint8_t nonce[12], const uint8_t tag[16], uint8_t* plaintext) const {
    uint8_t calc[16];
    polyAeadTag(key, nonce, aad, aadLen, ciphertext, len, calc);
    if (!ctEqual(calc, tag, 16)) return false;
    uint8_t ks[64];
    uint32_t counter = 1;
    size_t off = 0;
    while (off < len) {
        chachaBlock(key, nonce, counter++, ks);
        size_t take = len - off > 64 ? 64 : len - off;
        for (size_t k = 0; k < take; k++) plaintext[off + k] = ciphertext[off + k] ^ ks[k];
        off += take;
    }
    return true;
}

bool ctEqual(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

}