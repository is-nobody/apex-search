// source/identity.h
// Implementation of Identity for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#ifndef SINTER_IDENTITY_H
#define SINTER_IDENTITY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "util.h"

// a per-request browser persona: user-agent, client hints and language
// drawn together so the headers stay mutually consistent
typedef struct identity_persona {
    apx_str user_agent;              // full user-agent header value
    apx_str sec_ch_ua;               // sec-ch-ua brand list with grease
    apx_str sec_ch_ua_mobile;        // sec-ch-ua-mobile value, "?0" for desktop
    apx_str sec_ch_ua_platform;      // quoted platform word, e.g. "Windows"
    apx_str accept_language;         // accept-language header value
    apx_str platform_word;           // bare platform word without quotes
    apx_str chrome_major;            // chrome major version as a string
    uint64_t seed;                   // seed the persona was derived from
} identity_persona;

// zeroes a persona without freeing anything, all strings start empty
void identity_persona_init(identity_persona* p);
// frees every string owned by the persona
void identity_persona_free(identity_persona* p);
// deep-copies all string fields and the seed into dst
void identity_persona_copy(identity_persona* dst, const identity_persona* src);

// generates a persona, optionally pinned to a chrome major and optionally seeded
void identity_generate(identity_persona* out, int chrome_major_wanted, uint64_t seed);

// returns the list of supported chrome major versions and its length
const int* identity_chrome_majors(size_t* n);

// deterministically derives a full persona from a 64-bit seed
void identity_persona_from_seed(identity_persona* out, uint64_t seed);

// true unless SINTER_PRIVACY=off is set in the environment
bool identity_enabled(void);

#endif