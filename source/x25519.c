// source/x25519.c
// Implementation of X25519 for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#include "x25519.h"

#include <stdbool.h>
#include <string.h>

typedef int64_t gf[16];   // field element: 16 radix-2^16 limbs, little-endian

// copy one field element into another
static void gf_copy(gf o, const gf a) {
    for (int i = 0; i < 16; i++) o[i] = a[i];
}

// zero out a field element
static void gf_zero(gf o) {
    for (int i = 0; i < 16; i++) o[i] = 0;
}

// set a field element to one
static void gf_one(gf o) {
    gf_zero(o);
    o[0] = 1;
}

// add two field elements limb-wise
static void gf_add(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] + b[i];
}

// subtract two field elements limb-wise
static void gf_sub(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] - b[i];
}

// multiply two field elements modulo p = 2^255 - 19. schoolbook multiply
// into a 31-limb product, fold the high half with 38 = 2^255 mod p, then
// carry twice so every limb stays below 2^16 with headroom for the ladder
static void gf_mul(gf o, const gf a, const gf b) {
    int64_t t[31];
    for (int i = 0; i < 31; i++) t[i] = 0;
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 16; j++)
            t[i + j] += a[i] * b[j];
    for (int i = 0; i < 15; i++)
        t[i] += 38 * t[i + 16];                 // fold high limbs: 2^256 == 38
    for (int i = 0; i < 16; i++) o[i] = t[i];
    for (int pass = 0; pass < 2; pass++) {
        int64_t c = 0;
        for (int i = 0; i < 15; i++) {
            c += o[i];
            o[i] = c & 0xffff;                 // keep 16 bits per limb
            c >>= 16;                          // carry up to the next limb
        }
        c += o[15];
        o[15] = c & 0x7fff;                    // top limb keeps only 15 bits
        c >>= 15;
        if (c) o[0] += 19 * c;                 // wrap overflow back as +19
    }
}

// square a field element (multiplication with itself)
static void gf_sq(gf o, const gf a) {
    gf_mul(o, a, a);
}

// multiply a field element by a small constant in a single carry pass,
// including the odd final limb handling that keeps the value below 2^255
static void gf_mul_small(gf o, const gf a, int64_t small) {
    int64_t c = 0;
    for (int i = 0; i < 15; i++) {
        c += a[i] * small;
        o[i] = c & 0xffff;                     // 16 bits per low limb
        c >>= 16;                              // carry up
    }
    c += a[15] * small;
    o[15] = c & 0x7fff;                        // top limb holds 15 bits
    c >>= 15;
    if (c) o[0] += 19 * c;                     // wrap overflow back as +19
    c = o[0] >> 16;
    if (c) {
        o[0] &= 0xffff;
        int64_t cc = 0;
        for (int i = 1; i < 15 && c; i++) {
            cc = o[i] + c;
            o[i] = cc & 0xffff;                // push the carry upward
            c = cc >> 16;
        }
        if (c) {
            o[15] += c;                        // last stop for the carry
        }
    }
}

// multiplicative inverse via fermat: a^(p-2) mod p with p = 2^255 - 19.
// the chain is a fixed sequence of squarings and multiplications that
// hardcodes the bit pattern of the exponent, so no table lookups and
// no data-dependent branching on secret values
static void gf_inv(gf o, const gf a) {
    gf c;
    gf_copy(c, a);
    for (int i = 253; i >= 0; i--) {
        gf_sq(c, c);                           // square at every chain step
        if (i != 2 && i != 4) gf_mul(c, c, a);  // skipped bits of p-2
    }
    gf_copy(o, c);
}

// load 32 little-endian bytes into limbs and mask the top bit so the value
// is below p, per rfc 7748
static void gf_from_bytes(gf o, const uint8_t in[32]) {
    for (int i = 0; i < 16; i++)
        o[i] = (int64_t)in[i * 2] + ((int64_t)in[i * 2 + 1] << 8);
    o[15] &= 0x7fff;                           // drop the ignored top bit
}

// limb i of the prime 2^255 - 19 in radix 2^16
static int64_t p_limb(int i) {
    return i == 15 ? 0x7fff : (i == 0 ? 0xffed : 0xffff);
}

// serialize a field element to 32 bytes. carries until the value settles,
// subtracts p once if it is still >= p, then writes little-endian limbs.
// a few passes suffice because the inputs are already fully reduced or
// only slightly above p after the ladder
static void gf_pack(uint8_t out[32], const gf n) {
    gf t;
    gf_copy(t, n);
    for (int pass = 0; pass < 6; pass++) {
        int64_t c = 0;
        bool folded = false;
        for (int i = 0; i < 15; i++) {
            c += t[i];
            t[i] = c & 0xffff;                // 16 bits per low limb
            c >>= 16;                          // carry up
        }
        c += t[15];
        t[15] = c & 0x7fff;                    // top limb keeps 15 bits
        c >>= 15;
        if (c != 0) {
            t[0] += 19 * c;                    // wrap overflow back as +19
            folded = true;
        }
        if (!folded) break;                    // fully carried, done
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
    if (cmp >= 0) {                            // still >= p: subtract p once
        int64_t borrow = 0;
        for (int i = 0; i < 16; i++) {
            int64_t v = t[i] - p_limb(i) - borrow;
            if (v < 0) {
                v += 1 << 16;                  // borrow from the next limb
                borrow = 1;
            } else
                borrow = 0;
            t[i] = v;
        }
    }
    for (int i = 0; i < 16; i++) {
        out[i * 2] = (uint8_t)(t[i] & 0xff);  // low byte of the limb
        out[i * 2 + 1] = (uint8_t)(t[i] >> 8); // high byte of the limb
    }
}

// conditional swap of two projective point pairs: when b is set the mask is
// all ones and the xor dance exchanges the limbs without any branch, so the
// ladder never leaks which point is which through control flow or memory
// access patterns - this is the swap-in-oblivious trick rfc 7748 requires
static void cswap(int b, gf x2, gf x3, gf z2, gf z3) {
    int64_t mask = (int64_t)(0 - b);           // 0 or all-ones, branch-free
    for (int i = 0; i < 16; i++) {
        int64_t t = mask & (x2[i] ^ x3[i]);    // difference only when swapping
        x2[i] ^= t;
        x3[i] ^= t;
        t = mask & (z2[i] ^ z3[i]);
        z2[i] ^= t;
        z3[i] ^= t;
    }
}

// x25519 scalar multiplication per rfc 7748: clamp the scalar, then run the
// montgomery ladder over 255 bits. every iteration performs the same fixed
// differential-addition step regardless of the current bit, with cswap doing
// the swap-in-oblivious exchange, so the sequence of operations does not
// depend on the secret. the result is the affine x-coordinate of scalar*u
void crypto_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t u[32]) {
    uint8_t k[32];
    memcpy(k, scalar, 32);
    k[0] &= 248;                               // clear the low 3 bits
    k[31] &= 127;                              // clear the top bit
    k[31] |= 64;                               // set bit 254: clamped scalar

    gf x1, x2, z2, x3, z3;
    gf_from_bytes(x1, u);                      // u-coordinate of the peer
    gf_one(x2);                                // point 1 = (x2:z2)
    gf_zero(z2);
    gf_copy(x3, x1);                           // point 2 = (x3:z3) = u
    gf_one(z3);

    int swap = 0;
    gf a, b, c, d, e, aa, bb, da, cb, t0, t1;

    for (int pos = 254; pos >= 0; pos--) {
        int bit = (k[pos >> 3] >> (pos & 7)) & 1;  // current scalar bit
        swap ^= bit;                           // swap only when the bit flips
        cswap(swap, x2, x3, z2, z3);
        swap = bit;

        // montgomery differential addition and doubling step
        gf_add(a, x2, z2);
        gf_sq(aa, a);
        gf_sub(b, x2, z2);
        gf_sq(bb, b);
        gf_sub(e, aa, bb);                     // a^2 - b^2 = 4*x2*z2
        gf_add(c, x3, z3);
        gf_sub(d, x3, z3);
        gf_mul(da, d, a);
        gf_mul(cb, c, b);
        gf_add(t0, da, cb);
        gf_sq(x3, t0);                         // x3 = (da + cb)^2
        gf_sub(t0, da, cb);
        gf_sq(t1, t0);
        gf_mul(z3, x1, t1);                    // z3 = x1*(da - cb)^2
        gf_mul(x2, aa, bb);                     // x2 = a^2 * b^2
        gf_mul_small(t1, e, 121665);            // 121665 = (486662 - 2)/4
        gf_add(t1, aa, t1);
        gf_mul(z2, e, t1);                      // z2 = e*(aa + 121665*e)
    }
    cswap(swap, x2, x3, z2, z3);               // undo the last lazy swap

    gf zi;
    gf_inv(zi, z2);                            // projective -> affine
    gf t;
    gf_mul(t, x2, zi);
    gf_pack(out, t);                           // 32-byte little-endian x
}

// derive the public key: scalar-multiply the private key by the standard
// base point 9 (the u-coordinate of the montgomery curve generator)
void crypto_x25519_public_key(uint8_t pub[32], const uint8_t priv[32]) {
    uint8_t base[32];
    memset(base, 0, 32);
    base[0] = 9;                               // rfc 7748 base point
    crypto_x25519(pub, priv, base);
}