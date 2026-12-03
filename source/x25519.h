#pragma once

#include <cstdint>
#include <cstddef>
#include <string>

namespace crypto {

void x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t u[32]);

void x25519PublicKey(uint8_t pub[32], const uint8_t priv[32]);

}