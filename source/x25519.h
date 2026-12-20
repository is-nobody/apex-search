#ifndef APEX_X25519_H
#define APEX_X25519_H

#include <stddef.h>
#include <stdint.h>

void crypto_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t u[32]);

void crypto_x25519_public_key(uint8_t pub[32], const uint8_t priv[32]);

#endif