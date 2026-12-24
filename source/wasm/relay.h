// source/wasm/relay.h
// Implementation of WASM relay for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#ifndef WASM_RELAY_H
#define WASM_RELAY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../util.h"

// exchange one raw request through the js relay hook; raw_out receives the
// decoded response body, false and err are returned on failure
bool wasm_relay_exchange(const char* scheme, const char* host, const char* port,
                         const char* request, size_t request_len, apx_str* raw_out,
                         int64_t deadline, apx_str* err);

#endif