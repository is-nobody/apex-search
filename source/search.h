#pragma once

#include <string>
#include <vector>

#include "engines.h"

namespace search {

struct Attempt {
    std::string engine;
    int tier = 0;
    bool ok = false;
    std::string reason;
    std::string engineInfo;
    size_t results = 0;
    int64_t elapsedMs = 0;
};

struct SearchResult {
    bool ok = false;
    std::string engine;
    int tier = 0;
    std::string error;
    std::vector<engines::WebResult> web;
    std::vector<Attempt> attempts;
    int64_t totalElapsedMs = 0;
    size_t count() const { return web.size(); }
};

extern const std::vector<std::vector<std::string>>& tiers();

extern const std::vector<int>& tierWindows();

void dedupeWeb(std::vector<engines::WebResult>& v);

std::string resultJson(const std::string& query, const SearchResult& r, int limit,
                       bool withAttempts = false);

std::string attemptJson(const Attempt& a);

SearchResult run(const std::string& query, int tierTimeoutMs = 1000, int maxCycles = 3);

}