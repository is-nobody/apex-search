#pragma once

#include <cstdint>
#include <string>

namespace wasm_relay {

bool exchange(const std::string& scheme, const std::string& host, const std::string& port,
              const std::string& request, std::string& rawOut, int64_t deadline,
              std::string& err);

}