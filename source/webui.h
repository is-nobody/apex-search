#pragma once

#include <cstdint>
#include <string>

#include "engines.h"

namespace webui {

int serve(uint16_t port, std::string& error);

std::string renderPage(const std::string& query, const std::string& resultHtml);

std::string renderResults(const engines::WebResult& r);

}