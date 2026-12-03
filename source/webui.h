#pragma once

#include <cstdint>
#include <string>

#include "engines.h"

namespace webui {

int serve(uint16_t port, std::string& error);

std::string renderPage(const std::string& query, engines::Section section,
                       const std::string& resultHtml);

std::string renderResults(const engines::WebResult& r);
std::string renderResults(const engines::ImageResult& r);
std::string renderResults(const engines::VideoResult& r);

}