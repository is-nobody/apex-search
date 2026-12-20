#pragma once

#include <string>
#include <vector>

namespace engines {

enum class Section { Web, Images, Videos };

inline const char* sectionName(Section s) {
    switch (s) {
        case Section::Web: return "all";
        case Section::Images: return "images";
        case Section::Videos: return "videos";
    }
    return "all";
}

struct WebResult {
    std::string title;
    std::string url;
    std::string displayUrl;
    std::string snippet;
};

struct ImageResult {
    std::string title;
    std::string thumbUrl;
    std::string imageUrl;
    std::string pageUrl;
    int width = 0, height = 0;
};

struct VideoResult {
    std::string title;
    std::string pageUrl;
    std::string thumbUrl;
    std::string duration;
    std::string source;
    std::string snippet;
};

struct Outcome {
    bool ok = false;
    bool blocked = false;
    bool timeout = false;
    std::string error;
    std::string engineInfo;
    std::vector<WebResult> web;
    std::vector<ImageResult> images;
    std::vector<VideoResult> videos;
    size_t count() const { return web.size() + images.size() + videos.size(); }
};

extern const std::vector<std::string>& engineIds();

Outcome search(const std::string& engineId, Section s, const std::string& query,
               int timeoutMs);

Outcome parseCapture(const std::string& engineId, Section s, const std::string& body);

std::string unwrapRedirect(const std::string& url);

bool isBraveCloak(const std::string& url);

}