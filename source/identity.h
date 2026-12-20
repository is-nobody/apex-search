#ifndef APEX_IDENTITY_H
#define APEX_IDENTITY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "util.h"

typedef struct identity_persona {
    apx_str user_agent;
    apx_str sec_ch_ua;
    apx_str sec_ch_ua_mobile;
    apx_str sec_ch_ua_platform;
    apx_str accept_language;
    apx_str platform_word;
    apx_str chrome_major;
    uint64_t seed;
} identity_persona;

void identity_persona_init(identity_persona* p);
void identity_persona_free(identity_persona* p);
void identity_persona_copy(identity_persona* dst, const identity_persona* src);

void identity_generate(identity_persona* out, int chrome_major_wanted, uint64_t seed);

const int* identity_chrome_majors(size_t* n);

void identity_persona_from_seed(identity_persona* out, uint64_t seed);

bool identity_enabled(void);

#endif