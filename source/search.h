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
    std::vector<engines::ImageResult> images;
    std::vector<engines::VideoResult> videos;
    std::vector<Attempt> attempts;
    int64_t totalElapsedMs = 0;
    size_t count() const { return web.size() + images.size() + videos.size(); }
};

extern const std::vector<std::vector<std::string>>& tiers();

SearchResult run(const std::string& query, engines::Section section,
                 int tierTimeoutMs = 1000);

}