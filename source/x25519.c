#include "x25519.h"

#include <stdbool.h>
#include <string.h>

typedef int64_t gf[16];

static void gf_copy(gf o, const gf a) {
    for (int i = 0; i < 16; i++) o[i] = a[i];
}

static void gf_zero(gf o) {
    for (int i = 0; i < 16; i++) o[i] = 0;
}

static void gf_one(gf o) {
    gf_zero(o);
    o[0] = 1;
}

static void gf_add(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] + b[i];
}

static void gf_sub(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] - b[i];
}

static void gf_mul(gf o, const gf a, const gf b) {
    int64_t t[31];
    for (int i = 0; i < 31; i++) t[i] = 0;
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 16; j++)
            t[i + j] += a[i] * b[j];
    for (int i = 0; i < 15; i++)
        t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; i++) o[i] = t[i];
    for (int pass = 0; pass < 2; pass++) {
        int64_t c = 0;
        for (int i = 0; i < 15; i++) {
            c += o[i];
            o[i] = c & 0xffff;
            c >>= 16;
        }
        c += o[15];
        o[15] = c & 0x7fff;
        c >>= 15;
        if (c) o[0] += 19 * c;
    }
}

static void gf_sq(gf o, const gf a) {
    gf_mul(o, a, a);
}

static void gf_mul_small(gf o, const gf a, int64_t small) {
    int64_t c = 0;
    for (int i = 0; i < 15; i++) {
        c += a[i] * small;
        o[i] = c & 0xffff;
        c >>= 16;
    }
    c += a[15] * small;
    o[15] = c & 0x7fff;
    c >>= 15;
    if (c) o[0] += 19 * c;
    c = o[0] >> 16;
    if (c) {
        o[0] &= 0xffff;
        int64_t cc = 0;
        for (int i = 1; i < 15 && c; i++) {
            cc = o[i] + c;
            o[i] = cc & 0xffff;
            c = cc >> 16;
        }
        if (c) {
            o[15] += c;
        }
    }
}

static void gf_inv(gf o, const gf a) {
    gf c;
    gf_copy(c, a);
    for (int i = 253; i >= 0; i--) {
        gf_sq(c, c);
        if (i != 2 && i != 4) gf_mul(c, c, a);
    }
    gf_copy(o, c);
}

static void gf_from_bytes(gf o, const uint8_t in[32]) {
    for (int i = 0; i < 16; i++)
        o[i] = (int64_t)in[i * 2] + ((int64_t)in[i * 2 + 1] << 8);
    o[15] &= 0x7fff;
}

static int64_t p_limb(int i) {
    return i == 15 ? 0x7fff : (i == 0 ? 0xffed : 0xffff);
}

static void gf_pack(uint8_t out[32], const gf n) {
    gf t;
    gf_copy(t, n);
    for (int pass = 0; pass < 6; pass++) {
        int64_t c = 0;
        bool folded = false;
        for (int i = 0; i < 15; i++) {
            c += t[i];
            t[i] = c & 0xffff;
            c >>= 16;
        }
        c += t[15];
        t[15] = c & 0x7fff;
        c >>= 15;
        if (c != 0) {
            t[0] += 19 * c;
            folded = true;
        }
        if (!folded) break;
    }
    int64_t cmp = 0;
    for (int i = 15; i >= 0; i--) {
        int64_t pi = p_limb(i);
        if (t[i] > pi) {
            cmp = 1;
            break;
        }
        if (t[i] < pi) {
            cmp = -1;
            break;
        }
    }
    if (cmp >= 0) {
        int64_t borrow = 0;
        for (int i = 0; i < 16; i++) {
            int64_t v = t[i] - p_limb(i) - borrow;
            if (v < 0) {
                v += 1 << 16;
                borrow = 1;
            } else
                borrow = 0;
            t[i] = v;
        }
    }
    for (int i = 0; i < 16; i++) {
        out[i * 2] = (uint8_t)(t[i] & 0xff);
        out[i * 2 + 1] = (uint8_t)(t[i] >> 8);
    }
}

static void cswap(int b, gf x2, gf x3, gf z2, gf z3) {
    int64_t mask = (int64_t)(0 - b);
    for (int i = 0; i < 16; i++) {
        int64_t t = mask & (x2[i] ^ x3[i]);
        x2[i] ^= t;
        x3[i] ^= t;
        t = mask & (z2[i] ^ z3[i]);
        z2[i] ^= t;
        z3[i] ^= t;
    }
}

void crypto_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t u[32]) {
    uint8_t k[32];
    memcpy(k, scalar, 32);
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    gf x1, x2, z2, x3, z3;
    gf_from_bytes(x1, u);
    gf_one(x2);
    gf_zero(z2);
    gf_copy(x3, x1);
    gf_one(z3);

    int swap = 0;
    gf a, b, c, d, e, aa, bb, da, cb, t0, t1;

    for (int pos = 254; pos >= 0; pos--) {
        int bit = (k[pos >> 3] >> (pos & 7)) & 1;
        swap ^= bit;
        cswap(swap, x2, x3, z2, z3);
        swap = bit;

        gf_add(a, x2, z2);
        gf_sq(aa, a);
        gf_sub(b, x2, z2);
        gf_sq(bb, b);
        gf_sub(e, aa, bb);
        gf_add(c, x3, z3);
        gf_sub(d, x3, z3);
        gf_mul(da, d, a);
        gf_mul(cb, c, b);
        gf_add(t0, da, cb);
        gf_sq(x3, t0);
        gf_sub(t0, da, cb);
        gf_sq(t1, t0);
        gf_mul(z3, x1, t1);
        gf_mul(x2, aa, bb);
        gf_mul_small(t1, e, 121665);
        gf_add(t1, aa, t1);
        gf_mul(z2, e, t1);
    }
    cswap(swap, x2, x3, z2, z3);

    gf zi;
    gf_inv(zi, z2);
    gf t;
    gf_mul(t, x2, zi);
    gf_pack(out, t);
}

void crypto_x25519_public_key(uint8_t pub[32], const uint8_t priv[32]) {
    uint8_t base[32];
    memset(base, 0, 32);
    base[0] = 9;
    crypto_x25519(pub, priv, base);
}