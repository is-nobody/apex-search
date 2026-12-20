#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <optional>
#include <chrono>

namespace util {

std::string toLower(const std::string& s);
std::string trim(const std::string& s);
bool startsWith(const std::string& s, const std::string& prefix);
bool endsWith(const std::string& s, const std::string& suffix);
bool contains(const std::string& s, const std::string& needle);
bool icontains(const std::string& s, const std::string& needle);
bool iequals(const std::string& a, const std::string& b);
std::string replaceAll(std::string s, const std::string& from, const std::string& to);
std::vector<std::string> split(const std::string& s, char delim);
std::string join(const std::vector<std::string>& v, const std::string& sep);

size_t utf8SeqLen(unsigned char b);
std::string utf8Truncate(const std::string& s, size_t maxChars);

std::string percentEncode(const std::string& s, bool encodeSlash = true);
std::string percentDecode(const std::string& s, bool plusAsSpace = false);

std::string base64Encode(const std::string& bytes);
std::string base64Decode(const std::string& s, bool urlAlphabet = false);

std::string hexEncode(const void* data, size_t len);
std::optional<std::string> hexDecode(const std::string& hex);

int64_t steadyMs();
std::string msHuman(int64_t ms);

void randomBytes(void* out, size_t n);
std::string randomHex(size_t nbytes);

uint64_t randomSeed();

uint64_t randomBytesDrawn();

bool stdoutIsTty();
bool stderrIsTty();
extern bool g_noColor;
std::string ansi(const char* code, const std::string& s);

std::optional<std::string> readFile(const std::string& path);

}