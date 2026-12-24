// source/identity.c
// Implementation of Identity for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#include "identity.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const int kChromeMajors[] = {143, 142, 141, 140};   // chrome majors still plausible
#define K_MAJOR_COUNT (sizeof kChromeMajors / sizeof kChromeMajors[0])  // count of chrome majors

// ties a platform together: ua token, platform word and grease brand suffix
typedef struct platform_def {
    const char* ua_token;          // exact user-agent platform token
    const char* platform_word;     // short platform name for hints
    const char* brand_suffix;      // grease spelling used with this platform
} platform_def;

// the three desktop platforms personas are drawn from
static const platform_def kPlatforms[] = {
    {"Windows NT 10.0; Win64; x64", "Windows", "Not:A-Brand"},
    {"Macintosh; Intel Mac OS X 10_15_7", "macOS", "Not(A:Brand"},
    {"X11; Linux x86_64", "Linux", "Not_A Brand"},
};
#define K_PLATFORM_COUNT (sizeof kPlatforms / sizeof kPlatforms[0])  // count of platforms

// a primary plus fallback accept-language pair
typedef struct lang_def {
    const char* primary;           // primary accept-language tag
    const char* second;            // fallback tag, empty for none
} lang_def;

// accept-language pairs the personas rotate through
static const lang_def kLangs[] = {
    {"en-US", "en"}, {"en-GB", "en"}, {"en-US", ""}, {"de-DE", "en"},
    {"fr-FR", "en"}, {"es-ES", "en"}, {"en-CA", "en"}, {"ja-JP", "en"},
};
#define K_LANG_COUNT (sizeof kLangs / sizeof kLangs[0])  // count of language pairs

// sec-ch-ua "grease" brand spellings and their fake versions
static const char* const kBrandVariants[][2] = {
    {"Not:A-Brand", "24"},
    {"Not(A:Brand", "8"},
    {"Not_A Brand", "24"},
};
#define K_BRAND_COUNT (sizeof kBrandVariants / sizeof kBrandVariants[0])  // count of grease brands

// splitmix64 finalizer: add, xor-shift, multiply, repeat. cheap and good
// enough to decorrelate consecutive seeds into well-spread draws
static uint64_t split_mix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ull;              // golden ratio increment
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;  // mix bits downward
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;  // mix bits upward
    return x ^ (x >> 31);                   // final avalanche xor
}

// minimal prng state: one 64-bit word advanced by splitmix64
typedef struct rng {
    uint64_t s;                             // current prng state
} rng;

// seed the rng, zero maps to one so state and output differ on first draw
static void rng_init(rng* r, uint64_t seed) { r->s = seed ? seed : 1; }
// advance the state and return the new value as the next draw
static uint64_t rng_next(rng* r) {
    r->s = split_mix64(r->s);
    return r->s;
}
// pick a uniform index in [0, n), 0 when n is zero
static size_t rng_pick(rng* r, size_t n) { return n ? (size_t)(rng_next(r) % n) : 0; }

// expose the supported chrome majors to callers such as the selftest
const int* identity_chrome_majors(size_t* n) {
    *n = K_MAJOR_COUNT;
    return kChromeMajors;
}

// true unless SINTER_PRIVACY is set to "off"; the lookup is cached in a static
bool identity_enabled(void) {
    static int cached = -1;
    if (cached < 0) {
        const char* e = getenv("SINTER_PRIVACY");
        cached = (e && util_iequals(e, "off")) ? 0 : 1;
    }
    return cached != 0;
}

// zero a persona so every string starts out empty
void identity_persona_init(identity_persona* p) {
    memset(p, 0, sizeof *p);
}

// free every string owned by the persona
void identity_persona_free(identity_persona* p) {
    apx_str_free(&p->user_agent);
    apx_str_free(&p->sec_ch_ua);
    apx_str_free(&p->sec_ch_ua_mobile);
    apx_str_free(&p->sec_ch_ua_platform);
    apx_str_free(&p->accept_language);
    apx_str_free(&p->platform_word);
    apx_str_free(&p->chrome_major);
}

// deep-copy every string field and the seed into dst
void identity_persona_copy(identity_persona* dst, const identity_persona* src) {
    apx_str_assign(&dst->user_agent, apx_cstr(&src->user_agent), src->user_agent.len);
    apx_str_assign(&dst->sec_ch_ua, apx_cstr(&src->sec_ch_ua), src->sec_ch_ua.len);
    apx_str_assign(&dst->sec_ch_ua_mobile, apx_cstr(&src->sec_ch_ua_mobile),
                   src->sec_ch_ua_mobile.len);
    apx_str_assign(&dst->sec_ch_ua_platform, apx_cstr(&src->sec_ch_ua_platform),
                   src->sec_ch_ua_platform.len);
    apx_str_assign(&dst->accept_language, apx_cstr(&src->accept_language),
                   src->accept_language.len);
    apx_str_assign(&dst->platform_word, apx_cstr(&src->platform_word), src->platform_word.len);
    apx_str_assign(&dst->chrome_major, apx_cstr(&src->chrome_major), src->chrome_major.len);
    dst->seed = src->seed;
}

// derive a full persona from one 64-bit seed: all draws come from the same
// rng stream so the same seed always reproduces the same persona, and every
// field (major, platform, brands, grease, language) is drawn from it in order
void identity_persona_from_seed(identity_persona* out, uint64_t seed) {
    identity_persona_init(out);
    rng r;
    rng_init(&r, seed);
    out->seed = seed;

    int major = kChromeMajors[rng_pick(&r, K_MAJOR_COUNT)];   // draw a chrome major
    const platform_def* plat = &kPlatforms[rng_pick(&r, K_PLATFORM_COUNT)];  // draw a platform
    apx_str_assign_c(&out->platform_word, plat->platform_word);
    char majorBuf[16];
    snprintf(majorBuf, sizeof majorBuf, "%d", major);
    apx_str_assign_c(&out->chrome_major, majorBuf);

    // a plain chrome-on-<platform> user-agent string
    char ua[192];
    snprintf(ua, sizeof ua,
             "Mozilla/5.0 (%s) AppleWebKit/537.36 (KHTML, like Gecko) "
             "Chrome/%d.0.0.0 Safari/537.36",
             plat->ua_token, major);
    apx_str_assign_c(&out->user_agent, ua);

    // real chrome ships brand order swapped half the time, so do the same
    const char* brand[2] = {"Chromium", "Google Chrome"};
    if (rng_pick(&r, 2)) {
        const char* tmp = brand[0];
        brand[0] = brand[1];                  // swap the two brands
        brand[1] = tmp;
    }
    const char* const* grease = kBrandVariants[rng_pick(&r, K_BRAND_COUNT)];  // draw a grease brand
    char ch[128];
    // the sec-ch-ua header: two real brands plus one grease entry, versions
    // trailing the real chrome major so the hint matches the user-agent
    snprintf(ch, sizeof ch, "\"%s\";v=\"%d\", \"%s\";v=\"%d\", \"%s\";v=\"%s\"",
             brand[0], major - 1, brand[1], major, grease[0], grease[1]);
    apx_str_assign_c(&out->sec_ch_ua, ch);
    apx_str_assign_c(&out->sec_ch_ua_mobile, "?0");   // desktop: never mobile
    apx_str_assign_c(&out->sec_ch_ua_platform, "\"");   // quoted platform word
    apx_str_append_c(&out->sec_ch_ua_platform, plat->platform_word);
    apx_str_append_c(&out->sec_ch_ua_platform, "\"");

    const lang_def* lang = &kLangs[rng_pick(&r, K_LANG_COUNT)];  // draw a language pair
    if (lang->second[0]) {
        apx_str_assign_c(&out->accept_language, lang->primary);
        apx_str_append_c(&out->accept_language, ",");
        apx_str_append_c(&out->accept_language, lang->second);
        apx_str_append_c(&out->accept_language, ";q=0.9");   // demoted fallback
    } else {
        apx_str_assign_c(&out->accept_language, lang->primary);  // single tag only
    }
}

// generate a persona. with privacy off a fixed windows/chrome 143 persona
// is returned. a pinned chrome major retries up to 8 random draws and falls
// back to a seed derived from the wanted major, so the version is guaranteed;
// otherwise one draw from the given seed or fresh os entropy
void identity_generate(identity_persona* out, int chrome_major_wanted, uint64_t seed) {
    if (!identity_enabled()) {
        identity_persona_init(out);
        // one consistent static persona when rotation is disabled
        apx_str_assign_c(
            &out->user_agent,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36");
        apx_str_assign_c(
            &out->sec_ch_ua,
            "\"Chromium\";v=\"143\", \"Not:A-Brand\";v=\"24\", \"Google Chrome\";v=\"143\"");
        apx_str_assign_c(&out->sec_ch_ua_mobile, "?0");
        apx_str_assign_c(&out->sec_ch_ua_platform, "\"Windows\"");
        apx_str_assign_c(&out->accept_language, "en-US,en;q=0.9");
        apx_str_assign_c(&out->platform_word, "Windows");
        apx_str_assign_c(&out->chrome_major, "143");
        return;
    }
    if (chrome_major_wanted > 0) {
        // redraw until the drawn major matches the pinned one
        for (int attempt = 0; attempt < 8; attempt++) {
            identity_persona_from_seed(out, seed ? seed : util_random_seed());
            if (atoi(apx_cstr(&out->chrome_major)) == chrome_major_wanted) return;
            identity_persona_free(out);
        }
        // deterministic fallback: derive a seed that lands on the wanted major
        identity_persona_from_seed(out, split_mix64((uint64_t)chrome_major_wanted) ^ 0xC0FFEEull);
        return;
    }
    identity_persona_from_seed(out, seed ? seed : util_random_seed());  // one plain draw
}
