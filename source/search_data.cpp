#include "search.h"

#include "engines.h"
#include "json.h"
#include "url.h"
#include "util.h"

#include <algorithm>

namespace search {

const std::vector<std::vector<std::string>>& tiers() {
    static const std::vector<std::vector<std::string>> tiers = {
        {"brave", "duckduckgo", "startpage"},
        {"mojeek", "ecosia", "yahoo"},
        {"google", "bing", "mojeek"},
    };
    return tiers;
}

const std::vector<int>& tierWindows() {
    static const std::vector<int> windows = {1, 1, 5};
    return windows;
}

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

namespace {

std::string attemptsJson(const SearchResult& r) {
    std::string out = "[";
    for (size_t i = 0; i < r.attempts.size(); i++) {
        if (i) out += ",";
        out += attemptJson(r.attempts[i]);
    }
    out += "]";
    return out;
}

}

std::string attemptJson(const Attempt& a) {
    std::string out = "{\"engine\":\"" + json::escape(a.engine) +
                      "\",\"tier\":" + std::to_string(a.tier) +
                      ",\"ok\":" + (a.ok ? "true" : "false") +
                      ",\"results\":" + std::to_string(a.results) +
                      ",\"elapsed_ms\":" + std::to_string(a.elapsedMs) +
                      ",\"reason\":\"" + json::escape(a.reason) +
                      "\",\"info\":\"" + json::escape(a.engineInfo) + "\"}";
    return out;
}

std::string resultJson(const std::string& query, const SearchResult& r, int limit,
                       bool withAttempts) {
    if (!r.ok) {
        std::string out = "{\"ok\":false,\"error\":\"" +
                          json::escape(r.error.empty() ? "no results" : r.error) + "\"";
        if (withAttempts) out += ",\"attempts\":" + attemptsJson(r);
        return out + "}";
    }
    std::string out = "{\"ok\":true,\"query\":\"" + json::escape(query) +
                      "\",\"engine\":\"" + json::escape(r.engine) +
                      "\",\"tier\":" + std::to_string(r.tier) +
                      ",\"elapsed_ms\":" + std::to_string(r.totalElapsedMs) + ",\"results\":[";
    bool first = true;
    int n = 0;
    for (const auto& w : r.web) {
        if (n++ >= limit) break;
        if (!first) out += ",";
        first = false;
        out += "{\"type\":\"web\",\"title\":\"" + json::escape(w.title) + "\",\"url\":\"" +
               json::escape(w.url) + "\",\"display_url\":\"" + json::escape(w.displayUrl) +
               "\",\"description\":\"" + json::escape(w.snippet) + "\"}";
    }
    out += "]";
    if (withAttempts) out += ",\"attempts\":" + attemptsJson(r);
    out += "}";
    return out;
}

}
