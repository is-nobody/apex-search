#pragma once

#include <string>
#include <vector>

namespace engines {

struct WebResult {
    std::string title;
    std::string url;
    std::string displayUrl;
    std::string snippet;
};

struct Outcome {
    bool ok = false;
    bool blocked = false;
    bool timeout = false;
    std::string error;
    std::string engineInfo;
    std::vector<WebResult> web;
    size_t count() const { return web.size(); }
};

extern const std::vector<std::string>& engineIds();

Outcome search(const std::string& engineId, const std::string& query, int timeoutMs);

Outcome parseCapture(const std::string& engineId, const std::string& body);

std::string unwrapRedirect(const std::string& url);

bool isBraveCloak(const std::string& url);

}