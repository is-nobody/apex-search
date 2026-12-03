#pragma once

#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace url {

struct Parsed {
    std::string scheme;
    std::string host;
    std::string port;
    std::string path;
    std::string query;
    std::string fragment;
    std::string str() const;
};

std::optional<Parsed> parse(const std::string& s);

std::string resolve(const std::string& base, const std::string& ref);

std::vector<std::pair<std::string, std::string>> queryParams(const std::string& query);
std::optional<std::string> getParam(const std::string& urlOrQuery, const std::string& name);

std::string canonicalKey(const std::string& u);

std::string host(const std::string& u);
std::string breadcrumb(const std::string& u);

}