#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace identity {

struct Persona {
    std::string userAgent;
    std::string secChUa;
    std::string secChUaMobile;
    std::string secChUaPlatform;
    std::string acceptLanguage;
    std::string platformWord;
    std::string chromeMajor;
    uint64_t seed = 0;
};

Persona generate(int chromeMajorWanted = 0, uint64_t seed = 0);

extern const std::vector<int>& chromeMajors();

Persona personaFromSeed(uint64_t seed);

bool enabled();

}