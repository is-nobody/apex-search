#include "search.h"

#include "engines.h"
#include "url.h"
#include "util.h"

#include <algorithm>
#include <cstdio>

namespace search {

const std::vector<std::vector<std::string>>& tiers() {
    static const std::vector<std::vector<std::string>> tiers = {
        {"brave", "duckduckgo"},
        {"startpage", "mojeek"},
        {"ecosia", "yahoo"},
        {"google", "bing"},
    };
    return tiers;
}

namespace {

void dedupeWeb(std::vector<engines::WebResult>& v) {
    std::vector<engines::WebResult> out;
    std::vector<std::string> seen;
    for (auto& r : v) {
        std::string key = url::canonicalKey(r.url);
        if (key.empty() || std::find(seen.begin(), seen.end(), key) != seen.end()) continue;
        seen.push_back(key);
        out.push_back(std::move(r));
    }
    v.swap(out);
}

void dedupeImages(std::vector<engines::ImageResult>& v) {
    std::vector<engines::ImageResult> out;
    std::vector<std::string> seen;
    for (auto& r : v) {
        std::string key = url::canonicalKey(r.imageUrl.empty() ? r.thumbUrl : r.imageUrl);
        if (key.empty() || std::find(seen.begin(), seen.end(), key) != seen.end()) continue;
        seen.push_back(key);
        out.push_back(std::move(r));
    }
    v.swap(out);
}

void dedupeVideos(std::vector<engines::VideoResult>& v) {
    std::vector<engines::VideoResult> out;
    std::vector<std::string> seen;
    for (auto& r : v) {
        std::string key = url::canonicalKey(r.pageUrl);
        if (key.empty() || std::find(seen.begin(), seen.end(), key) != seen.end()) continue;
        seen.push_back(key);
        out.push_back(std::move(r));
    }
    v.swap(out);
}

}

SearchResult run(const std::string& query, engines::Section section, int tierTimeoutMs) {
    SearchResult res;
    int64_t start = util::steadyMs();
    const auto& table = tiers();

    for (size_t tierIdx = 0; tierIdx < table.size(); tierIdx++) {
        bool lastTier = (tierIdx + 1 == table.size());
        int tierBudget = lastTier ? -1 : tierTimeoutMs;

        for (const std::string& engine : table[tierIdx]) {
            int budget = tierBudget;
            Attempt att;
            att.engine = engine;
            att.tier = (int)tierIdx + 1;
            int64_t t0 = util::steadyMs();
            engines::Outcome out = engines::search(engine, section, query, budget);
            att.elapsedMs = util::steadyMs() - t0;
            att.ok = out.ok;
            att.results = out.count();
            att.engineInfo = out.engineInfo;
            att.reason = out.error;
            if (out.timeout) att.reason = "timeout";
            else if (out.blocked) att.reason = "blocked (captcha/rate limit)";
            res.attempts.push_back(att);

            if (out.ok && out.count() > 0) {
                res.ok = true;
                res.engine = engine;
                res.tier = att.tier;
                res.web = std::move(out.web);
                res.images = std::move(out.images);
                res.videos = std::move(out.videos);
                dedupeWeb(res.web);
                dedupeImages(res.images);
                dedupeVideos(res.videos);
                res.totalElapsedMs = util::steadyMs() - start;
                return res;
            }
        }
    }

    res.error = "all tiers failed";
    res.totalElapsedMs = util::steadyMs() - start;
    return res;
}

}