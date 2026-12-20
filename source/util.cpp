#include "util.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#ifdef _WIN32
  #ifndef NOMINMAX
    #define NOMINMAX
  #endif
  #include <windows.h>
#else
  #include <unistd.h>
  #include <fcntl.h>
#endif

namespace util {

bool g_noColor = false;

std::string toLower(const std::string& s) {
    std::string r(s);
    for (char& c : r)
        if (c >= 'A' && c <= 'Z') c += 32;
    return r;
}

std::string trim(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && (unsigned char)s[a] <= ' ') a++;
    while (b > a && (unsigned char)s[b - 1] <= ' ') b--;
    return s.substr(a, b - a);
}

bool startsWith(const std::string& s, const std::string& prefix) {
    return s.size() >= prefix.size() && 0 == s.compare(0, prefix.size(), prefix);
}
bool endsWith(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() && 0 == s.compare(s.size() - suffix.size(), suffix.size(), suffix);
}
bool contains(const std::string& s, const std::string& needle) {
    return s.find(needle) != std::string::npos;
}
bool icontains(const std::string& s, const std::string& needle) {
    return contains(toLower(s), toLower(needle));
}
bool iequals(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        char x = a[i], y = b[i];
        if (x >= 'A' && x <= 'Z') x += 32;
        if (y >= 'A' && y <= 'Z') y += 32;
        if (x != y) return false;
    }
    return true;
}

std::string replaceAll(std::string s, const std::string& from, const std::string& to) {
    if (from.empty()) return s;
    size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
    return s;
}

std::vector<std::string> split(const std::string& s, char delim) {
    std::vector<std::string> out;
    size_t start = 0;
    for (size_t i = 0; i <= s.size(); i++) {
        if (i == s.size() || s[i] == delim) {
            out.push_back(s.substr(start, i - start));
            start = i + 1;
        }
    }
    return out;
}

std::string join(const std::vector<std::string>& v, const std::string& sep) {
    std::string r;
    for (size_t i = 0; i < v.size(); i++) {
        if (i) r += sep;
        r += v[i];
    }
    return r;
}

size_t utf8SeqLen(unsigned char b) {
    if (b < 0x80) return 1;
    if ((b >> 5) == 0x6) return 2;
    if ((b >> 4) == 0xE) return 3;
    if ((b >> 3) == 0x1E) return 4;
    return 0;
}

std::string utf8Truncate(const std::string& s, size_t maxChars) {
    std::string out;
    size_t chars = 0, i = 0;
    while (i < s.size() && chars < maxChars) {
        size_t n = utf8SeqLen((unsigned char)s[i]);
        if (n == 0 || i + n > s.size()) break;
        out.append(s, i, n);
        i += n;
        chars++;
    }
    return out;
}

static const char* const HEX = "0123456789ABCDEF";

static bool isUnreserved(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '-' || c == '_' || c == '.' || c == '~';
}

std::string percentEncode(const std::string& s, bool encodeSlash) {
    std::string out;
    out.reserve(s.size() * 3);
    for (unsigned char c : s) {
        if (isUnreserved(c) || (!encodeSlash && c == '/')) {
            out += (char)c;
        } else {
            out += '%';
            out += HEX[c >> 4];
            out += HEX[c & 15];
        }
    }
    return out;
}

static int hexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::string percentDecode(const std::string& s, bool plusAsSpace) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) {
        char c = s[i];
        if (c == '%' && i + 2 < s.size() && hexVal(s[i + 1]) >= 0 && hexVal(s[i + 2]) >= 0) {
            out += (char)((hexVal(s[i + 1]) << 4) | hexVal(s[i + 2]));
            i += 2;
        } else if (plusAsSpace && c == '+') {
            out += ' ';
        } else {
            out += c;
        }
    }
    return out;
}

static const char* const B64STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const char* const B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

std::string base64Encode(const std::string& bytes) {
    std::string out;
    size_t i = 0;
    while (i + 2 < bytes.size()) {
        uint32_t v = ((unsigned char)bytes[i] << 16) | ((unsigned char)bytes[i + 1] << 8) | (unsigned char)bytes[i + 2];
        out += B64STD[(v >> 18) & 63]; out += B64STD[(v >> 12) & 63];
        out += B64STD[(v >> 6) & 63];  out += B64STD[v & 63];
        i += 3;
    }
    if (i + 1 == bytes.size()) {
        uint32_t v = (unsigned char)bytes[i] << 16;
        out += B64STD[(v >> 18) & 63]; out += B64STD[(v >> 12) & 63];
        out += "==";
    } else if (i + 2 == bytes.size()) {
        uint32_t v = ((unsigned char)bytes[i] << 16) | ((unsigned char)bytes[i + 1] << 8);
        out += B64STD[(v >> 18) & 63]; out += B64STD[(v >> 12) & 63]; out += B64STD[(v >> 6) & 63];
        out += '=';
    }
    return out;
}

std::string base64Decode(const std::string& s, bool urlAlphabet) {
    auto val = [&](char c) -> int {
        const char* tbl = urlAlphabet ? B64URL : B64STD;
        const char* p = strchr(tbl, c);
        if (!p || c == '=') return -1;
        return (int)(p - tbl);
    };
    std::string out;
    uint32_t acc = 0;
    int bits = 0;
    for (char c : s) {
        if (c == '=' || c == '\n' || c == '\r') continue;
        int v = val(c);
        if (v < 0) continue;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out += (char)((acc >> bits) & 0xFF);
        }
    }
    return out;
}

std::string hexEncode(const void* data, size_t len) {
    const unsigned char* p = (const unsigned char*)data;
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; i++) {
        out += HEX[p[i] >> 4];
        out += HEX[p[i] & 15];
    }
    return out;
}

std::optional<std::string> hexDecode(const std::string& hex) {
    if (hex.size() % 2) return std::nullopt;
    std::string out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = hexVal(hex[i]), lo = hexVal(hex[i + 1]);
        if (hi < 0 || lo < 0) return std::nullopt;
        out += (char)((hi << 4) | lo);
    }
    return out;
}

int64_t steadyMs() {
    return (int64_t)std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch()).count();
}

std::string msHuman(int64_t ms) {
    char buf[32];
    if (ms < 1000) snprintf(buf, sizeof buf, "%lld ms", (long long)ms);
    else snprintf(buf, sizeof buf, "%.1f s", ms / 1000.0);
    return buf;
}

#ifdef __EMSCRIPTEN__
extern "C" char* (*apex_random_hex_hook)(void);
static char* apex_random_hex_js(void) { return apex_random_hex_hook ? apex_random_hex_hook() : nullptr; }
#endif

namespace {
std::atomic<uint64_t> g_drawn{0};

inline uint64_t splitmix(uint64_t x) {
    x += 0x9E3779B97F4A7C15ull;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
    return x ^ (x >> 31);
}
}

void randomBytes(void* out, size_t n) {
    unsigned char* p = (unsigned char*)out;
#ifdef __EMSCRIPTEN__
    size_t done = 0;
    while (done < n) {
        char* hexPtr = apex_random_hex_js();
        if (!hexPtr) break;
        std::string hex(hexPtr);
        free(hexPtr);
        for (size_t i = 0; i + 1 < hex.size() && done < n; i += 2, done++)
            p[done] = (unsigned char)strtoul(hex.substr(i, 2).c_str(), nullptr, 16);
    }
    if (done == n) {
        g_drawn += n;
        return;
    }
    static std::atomic<uint64_t> ctr{0};
    uint64_t v = ctr.fetch_add(1) + (uint64_t)(uintptr_t)&ctr;
    for (size_t i = 0; i < n; i++) p[i] = (unsigned char)(splitmix(v + i * 131) >> 40);
#elif defined(_WIN32)
    typedef LONG (WINAPI *PFN_BCryptGenRandom)(HANDLE, PUCHAR, ULONG, ULONG);
    static PFN_BCryptGenRandom fn = nullptr;
    static bool tried = false;
    if (!tried) {
        tried = true;
        HMODULE h = LoadLibraryA("bcrypt.dll");
        if (h) fn = (PFN_BCryptGenRandom)GetProcAddress(h, "BCryptGenRandom");
    }
    if (fn) {
        fn(nullptr, (PUCHAR)p, (ULONG)n, 0x00000002 );
        g_drawn += n;
        return;
    }
    for (size_t i = 0; i < n; i++) p[i] = (unsigned char)(rand() ^ (i * 131));
#else
    static int fd = -1;
    if (fd < 0) fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        size_t got = 0;
        while (got < n) {
            ssize_t r = read(fd, p + got, n - got);
            if (r <= 0) break;
            got += (size_t)r;
        }
        if (got == n) {
            g_drawn += n;
            return;
        }
    }
    for (size_t i = 0; i < n; i++) p[i] = (unsigned char)(rand() ^ (i * 131));
#endif
}

uint64_t randomSeed() {
    uint64_t v = 0;
    randomBytes(&v, sizeof v);
    return v;
}

uint64_t randomBytesDrawn() {
    return g_drawn.load();
}

std::string randomHex(size_t nbytes) {
    std::string b(nbytes, '\0');
    randomBytes(&b[0], nbytes);
    return hexEncode(b.data(), nbytes);
}

bool stdoutIsTty() {
#ifdef _WIN32
    return _isatty(_fileno(stdout));
#else
    return isatty(fileno(stdout));
#endif
}
bool stderrIsTty() {
#ifdef _WIN32
    return _isatty(_fileno(stderr));
#else
    return isatty(fileno(stderr));
#endif
}

std::string ansi(const char* code, const std::string& s) {
    if (g_noColor || !stdoutIsTty()) return s;
    return std::string("\033[") + code + "m" + s + "\033[0m";
}

std::optional<std::string> readFile(const std::string& path) {
    FILE* f = fopen(path.c_str(), "rb");
    if (!f) return std::nullopt;
    std::string out;
    char buf[65536];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0) out.append(buf, n);
    fclose(f);
    return out;
}

}