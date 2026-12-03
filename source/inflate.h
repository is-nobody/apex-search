#pragma once

#include <cstdint>
#include <string>

namespace inflate {

enum class Format { Gzip, Zlib, Raw, Auto };

bool decompress(const std::string& in, std::string& out, Format format = Format::Auto,
                size_t maxOutput = 32 * 1024 * 1024);

}