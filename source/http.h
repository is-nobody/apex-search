#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "identity.h"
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
    std::shared_ptr<identity::Persona> persona =
        std::make_shared<identity::Persona>(identity::generate());
};

class CookieJar {
public:
    void store(const std::string& host, const Response& resp);
    std::string headerFor(const std::string& host) const;

private:
    std::map<std::string, std::map<std::string, std::string>> jar_;
};

Response fetch(const Request& req);

Response get(const std::string& url, int timeoutMs = 10000);

extern const char* const kUserAgent;
void addBrowserHeaders(Request& r);

}