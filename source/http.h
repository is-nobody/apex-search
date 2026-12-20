#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "tls.h"

namespace http {

struct Response {
    int status = 0;
    std::string reason;
    std::map<std::string, std::string> headers;
    std::vector<std::pair<std::string, std::string>> setCookies;
    std::string body;
    std::string finalUrl;
    std::string error;
    int64_t elapsedMs = 0;
};

struct Request {
    std::string method = "GET";
    std::string url;
    std::map<std::string, std::string> headers;
    std::string body;
    int timeoutMs = 10000;
    int maxRedirects = 5;
    bool useCookies = true;
    bool http2 = false;
};

Response fetch(const Request& req);

Response get(const std::string& url, int timeoutMs = 10000);

extern const char* const kUserAgent;
void addBrowserHeaders(Request& r);

}