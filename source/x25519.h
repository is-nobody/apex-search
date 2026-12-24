// source/x25519.h
// Implementation of X25519 for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#ifndef SINTER_X25519_H
#define SINTER_X25519_H

#include <stddef.h>
#include <stdint.h>

// computes the x25519 shared secret from a 32-byte scalar and peer u-coordinate
void crypto_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t u[32]);

// derives the 32-byte public key for a private scalar against the base point 9
void crypto_x25519_public_key(uint8_t pub[32], const uint8_t priv[32]);

#endif