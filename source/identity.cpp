#include "identity.h"

#include "util.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace identity {

namespace {

const int kChromeMajors[] = {143, 142, 141, 140};
constexpr size_t kMajorCount = sizeof kChromeMajors / sizeof kChromeMajors[0];

struct Platform {
    const char* uaToken;
    const char* platformWord;
    const char* brandSuffix;
};
const Platform kPlatforms[] = {
    {"Windows NT 10.0; Win64; x64", "Windows", "Not:A-Brand"},
    {"Macintosh; Intel Mac OS X 10_15_7", "macOS", "Not(A:Brand"},
    {"X11; Linux x86_64", "Linux", "Not_A Brand"},
};
constexpr size_t kPlatformCount = sizeof kPlatforms / sizeof kPlatforms[0];

struct Lang {
    const char* primary;
    const char* second;
};
const Lang kLangs[] = {
    {"en-US", "en"}, {"en-GB", "en"}, {"en-US", ""}, {"de-DE", "en"},
    {"fr-FR", "en"}, {"es-ES", "en"}, {"en-CA", "en"}, {"ja-JP", "en"},
};

const char* const kBrandVariants[][2] = {
    {"Not:A-Brand", "24"},
    {"Not(A:Brand", "8"},
    {"Not_A Brand", "24"},
};

uint64_t splitMix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ull;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
    return x ^ (x >> 31);
}

struct Rng {
    uint64_t s;
    explicit Rng(uint64_t seed) : s(seed ? seed : 1) {}
    uint64_t next() { s = splitMix64(s); return s; }
    size_t pick(size_t n) { return n ? (size_t)(next() % n) : 0; }
};

}

const std::vector<int>& chromeMajors() {
    static const std::vector<int> v(kChromeMajors, kChromeMajors + kMajorCount);
    return v;
}

bool enabled() {
    static int cached = -1;
    if (cached < 0) {
        const char* e = getenv("APEX_PRIVACY");
        cached = (e && util::iequals(e, "off")) ? 0 : 1;
    }
    return cached != 0;
}

Persona personaFromSeed(uint64_t seed) {
    Rng rng(seed);
    Persona p;
    p.seed = seed;

    int major = kChromeMajors[rng.pick(kMajorCount)];
    const Platform& plat = kPlatforms[rng.pick(kPlatformCount)];
    p.platformWord = plat.platformWord;
    p.chromeMajor = std::to_string(major);

    char ua[192];
    snprintf(ua, sizeof ua,
             "Mozilla/5.0 (%s) AppleWebKit/537.36 (KHTML, like Gecko) "
             "Chrome/%d.0.0.0 Safari/537.36",
             plat.uaToken, major);
    p.userAgent = ua;

    const char* brand[2] = {"Chromium", "Google Chrome"};
    if (rng.pick(2)) std::swap(brand[0], brand[1]);
    const auto& grease = kBrandVariants[rng.pick(sizeof kBrandVariants / sizeof kBrandVariants[0])];
    char ch[128];
    snprintf(ch, sizeof ch, "\"%s\";v=\"%d\", \"%s\";v=\"%d\", \"%s\";v=\"%s\"",
             brand[0], major - 1, brand[1], major, grease[0], grease[1]);
    p.secChUa = ch;
    p.secChUaMobile = "?0";
    p.secChUaPlatform = std::string("\"") + plat.platformWord + "\"";

    const Lang& lang = kLangs[rng.pick(sizeof kLangs / sizeof kLangs[0])];
    p.acceptLanguage = lang.second[0] ? (std::string(lang.primary) + "," + lang.second + ";q=0.9")
                                     : std::string(lang.primary);
    return p;
}

Persona generate(int chromeMajorWanted, uint64_t seed) {
    if (!enabled()) {
        Persona p;
        p.userAgent =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";
        p.secChUa = "\"Chromium\";v=\"143\", \"Not:A-Brand\";v=\"24\", \"Google Chrome\";v=\"143\"";
        p.secChUaMobile = "?0";
        p.secChUaPlatform = "\"Windows\"";
        p.acceptLanguage = "en-US,en;q=0.9";
        p.platformWord = "Windows";
        p.chromeMajor = "143";
        return p;
    }
    if (chromeMajorWanted > 0) {
        for (int attempt = 0; attempt < 8; attempt++) {
            Persona p = personaFromSeed(seed ? seed : util::randomSeed());
            if (atoi(p.chromeMajor.c_str()) == chromeMajorWanted) return p;
        }
        return personaFromSeed(splitMix64(chromeMajorWanted) ^ 0xC0FFEEull);
    }
    return personaFromSeed(seed ? seed : util::randomSeed());
}

}