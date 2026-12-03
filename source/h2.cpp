#include "h2.h"

#include "tls.h"
#include "util.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "hpack_tables.inc"

namespace h2 {

namespace {

enum FrameType : uint8_t {
    FT_DATA = 0, FT_HEADERS = 1, FT_PRIORITY = 2, FT_RST_STREAM = 3,
    FT_SETTINGS = 4, FT_PUSH_PROMISE = 5, FT_PING = 6, FT_GOAWAY = 7,
    FT_WINDOW_UPDATE = 8, FT_CONTINUATION = 9,
};

constexpr uint8_t FLAG_END_STREAM = 0x1;
constexpr uint8_t FLAG_ACK = 0x1;
constexpr uint8_t FLAG_END_HEADERS = 0x4;
constexpr uint8_t FLAG_PADDED = 0x8;
constexpr uint8_t FLAG_PRIORITY = 0x20;

constexpr size_t kMaxFrameSend = 16384;
constexpr size_t kBodyCap = 8u * 1024 * 1024;

void putU24(std::string& s, uint32_t v) {
    s.push_back((char)((v >> 16) & 0xff));
    s.push_back((char)((v >> 8) & 0xff));
    s.push_back((char)(v & 0xff));
}
void putU16(std::string& s, uint16_t v) {
    s.push_back((char)(v >> 8));
    s.push_back((char)(v & 0xff));
}
void putU32(std::string& s, uint32_t v) {
    s.push_back((char)((v >> 24) & 0xff));
    s.push_back((char)((v >> 16) & 0xff));
    s.push_back((char)((v >> 8) & 0xff));
    s.push_back((char)(v & 0xff));
}

std::string frameHeader(uint32_t len, FrameType t, uint8_t flags, uint32_t stream) {
    std::string h;
    putU24(h, len);
    h.push_back((char)t);
    h.push_back((char)flags);
    putU32(h, stream & 0x7fffffff);
    return h;
}


struct HuffTree {
    struct Node {
        int32_t sym = -1;
        int32_t child[2] = {-1, -1};
    };
    std::vector<Node> nodes;
    HuffTree() {
        nodes.reserve(1024);
        nodes.emplace_back();
        for (int sym = 0; sym < 257; sym++) {
            uint32_t code = kHuffCode[sym];
            uint8_t len = kHuffLen[sym];
            int32_t cur = 0;
            for (int bit = len - 1; bit >= 0; bit--) {
                int b = (code >> bit) & 1;
                if (nodes[cur].child[b] < 0) {
                    nodes[cur].child[b] = (int32_t)nodes.size();
                    nodes.emplace_back();
                }
                cur = nodes[cur].child[b];
            }
            nodes[cur].sym = sym;
        }
    }
    bool decode(const uint8_t* p, size_t n, std::string& out) const {
        out.reserve(out.size() + n * 2);
        int32_t cur = 0;
        int depth = 0;
        for (size_t i = 0; i < n; i++) {
            for (int bit = 7; bit >= 0; bit--) {
                int b = (p[i] >> bit) & 1;
                cur = nodes[cur].child[b];
                if (cur < 0) return false;
                if (nodes[cur].sym >= 0) {
                    if (nodes[cur].sym < 256) out.push_back((char)nodes[cur].sym);
                    cur = 0;
                    depth = 0;
                } else if (++depth > 30) {
                    return false;
                }
            }
        }
        return true;
    }
};
const HuffTree& huffTree() {
    static const HuffTree t;
    return t;
}

struct HpackReader {
    const uint8_t* p;
    size_t n, off = 0;
    bool bad = false;

    uint64_t intWithPrefix(unsigned prefixBits, uint64_t first) {
        uint64_t maxPrefix = (1ull << prefixBits) - 1;
        uint64_t v = first & maxPrefix;
        if (v < maxPrefix) return v;
        uint64_t m = 0;
        for (;;) {
            if (off >= n) { bad = true; return v; }
            uint8_t b = p[off++];
            v += (uint64_t)(b & 0x7f) << m;
            if (!(b & 0x80)) return v;
            m += 7;
            if (m > 42) { bad = true; return v; }
        }
    }

    bool str(std::string& out) {
        if (off >= n) { bad = true; return false; }
        bool huff = p[off] & 0x80;
        uint64_t len = intWithPrefix(7, p[off++]);
        if (bad || len > n - off) { bad = true; return false; }
        if (huff) {
            if (!huffTree().decode(p + off, (size_t)len, out)) { bad = true; return false; }
        } else {
            out.assign((const char*)p + off, (size_t)len);
        }
        off += (size_t)len;
        return true;
    }

    uint8_t u8() {
        if (off >= n) { bad = true; return 0; }
        return p[off++];
    }
};





void hpackEncodeStr(std::string& out, const std::string& s) {
    size_t n = s.size();
    if (n < 127) {
        out.push_back((char)n);
    } else {
        out.push_back((char)127);
        size_t v = n - 127;
        while (v >= 128) {
            out.push_back((char)((v & 0x7f) | 0x80));
            v >>= 7;
        }
        out.push_back((char)v);
    }
    out.append(s);
}

void hpackEncodeLiteral(std::string& out, const std::string& name, const std::string& value) {
    out.push_back((char)0x00);
    hpackEncodeStr(out, name);
    hpackEncodeStr(out, value);
}


struct Framer {
    explicit Framer(tls::Client& t) : tls(t) {}
    tls::Client& tls;
    std::string err;

    std::string pending;
    int64_t deadlineNow = -1;

    int remaining(int64_t deadline) {
        if (deadline < 0) return -1;
        int64_t left = deadline - util::steadyMs();
        return left < 1 ? 1 : (int)left;
    }

    bool sendFrame(FrameType t, uint8_t flags, uint32_t stream, const void* payload, size_t len) {
        std::string f = frameHeader((uint32_t)len, t, flags, stream);
        f.append((const char*)payload, len);
        return tls.writeAll((const uint8_t*)f.data(), f.size(), remaining(deadlineNow));
    }

    bool fill(size_t n) {
        while (pending.size() < n) {
            uint8_t buf[16384];
            int r = tls.readSome(buf, sizeof buf, remaining(deadlineNow));
            if (r < 0) { err = tls.error(); return false; }
            if (r == 0) { err = "h2: connection closed"; return false; }
            pending.append((const char*)buf, r);
        }
        return true;
    }

    bool nextFrame(uint8_t& type, uint8_t& flags, uint32_t& stream, std::string& payload) {
        if (!fill(9)) return false;
        uint32_t len = ((uint8_t)pending[0] << 16) | ((uint8_t)pending[1] << 8) | (uint8_t)pending[2];
        type = (uint8_t)pending[3];
        flags = (uint8_t)pending[4];
        stream = ((uint32_t)(uint8_t)pending[5] << 24) | ((uint32_t)(uint8_t)pending[6] << 16) |
                 ((uint32_t)(uint8_t)pending[7] << 8) | (uint32_t)(uint8_t)pending[8];
        stream &= 0x7fffffff;
        if (len > 1u << 20) { err = "h2: oversized frame"; return false; }
        pending.erase(0, 9);
        if (len > 0 && !fill(len)) return false;
        payload.assign(pending, 0, len);
        pending.erase(0, len);
        return true;
    }
};

}


struct HpackDynTable {
    std::vector<std::pair<std::string, std::string>> entries;
    size_t bytes = 0;
    size_t maxSize = 4096;

    size_t entrySize(const std::string& a, const std::string& b) const {
        return a.size() + b.size() + 32;
    }
    void add(std::string name, std::string value) {
        size_t sz = entrySize(name, value);
        if (sz > maxSize) {
            entries.clear();
            bytes = 0;
            return;
        }
        entries.insert(entries.begin(), {std::move(name), std::move(value)});
        bytes += sz;
        evict();
    }
    void evict() {
        while (bytes > maxSize && !entries.empty()) {
            bytes -= entrySize(entries.back().first, entries.back().second);
            entries.pop_back();
        }
    }
    void setMax(size_t m) {
        if (m > 4096) m = 4096;
        maxSize = m;
        evict();
    }
};

bool lookupIndex(uint64_t idx, const HpackDynTable& dyn, std::string& name, std::string& value) {
    if (idx == 0) return false;
    if (idx <= 61) {
        name = kHpackStatic[idx - 1].name;
        value = kHpackStatic[idx - 1].value;
        return true;
    }
    uint64_t d = idx - 62;
    if (d >= dyn.entries.size()) return false;
    name = dyn.entries[d].first;
    value = dyn.entries[d].second;
    return true;
}

bool hpackDecode(const uint8_t* p, size_t n, HpackDynTable& dyn,
                 std::vector<std::pair<std::string, std::string>>& out) {
    HpackReader r{p, n};
    while (!r.bad && r.off < r.n) {
        uint8_t b = r.u8();
        if (r.bad) break;
        if (b & 0x80) {
            uint64_t idx = r.intWithPrefix(7, b);
            std::string name, value;
            if (r.bad || !lookupIndex(idx, dyn, name, value)) return false;
            out.emplace_back(std::move(name), std::move(value));
        } else if (b & 0x40) {
            uint64_t idx = r.intWithPrefix(6, b);
            std::string name, value;
            if (idx == 0) {
                if (!r.str(name)) return false;
            } else if (!lookupIndex(idx, dyn, name, value)) {
                return false;
            } else {
                value.clear();
            }
            if (!r.str(value)) return false;
            dyn.add(name, value);
            out.emplace_back(std::move(name), std::move(value));
        } else if (b & 0x20) {
            dyn.setMax((size_t)r.intWithPrefix(5, b));
        } else {
            uint64_t idx = r.intWithPrefix(4, b);
            std::string name, value;
            if (idx == 0) {
                if (!r.str(name)) return false;
            } else if (!lookupIndex(idx, dyn, name, value)) {
                return false;
            } else {
                value.clear();
            }
            if (!r.str(value)) return false;
            out.emplace_back(std::move(name), std::move(value));
        }
    }
    return !r.bad;
}


bool hpackDecodeForTest(const std::string& block,
                        std::vector<std::pair<std::string, std::string>>& out) {
    HpackDynTable dyn;
    return hpackDecode((const uint8_t*)block.data(), block.size(), dyn, out);
}

namespace {

bool exchangeOnce(Conn& conn, const std::string& scheme, const std::string& method,
                  const std::string& target,
                  const std::vector<std::pair<std::string, std::string>>& headers,
                  const std::string& body, int64_t deadline, http::Response& out) {
    Framer f(conn.tls);
    f.deadlineNow = deadline;
    auto rem = [&]() { return f.remaining(deadline); };

    if (!conn.open) {
        conn.tls.setAlpn({"h2", "http/1.1"});
        if (!conn.tls.connect(conn.host, conn.port, rem())) {
            out.error = conn.tls.error();
            return false;
        }
        if (conn.tls.negotiatedProto() != "h2") {
            out.error = "h2: server did not negotiate h2 (" +
                        (conn.tls.negotiatedProto().empty() ? std::string("none")
                                                            : conn.tls.negotiatedProto()) +
                        ")";
            return false;
        }
        static const char kPreface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        std::string settings;
        putU16(settings, 2);
        putU32(settings, 0);
        putU16(settings, 4);
        putU32(settings, 0x3fff0000);
        std::string data(kPreface);
        data += frameHeader((uint32_t)settings.size(), FT_SETTINGS, 0, 0);
        data += settings;
        std::string wu;
        putU32(wu, 0x3fff0000);
        data += frameHeader(4, FT_WINDOW_UPDATE, 0, 0);
        data += wu;
        if (!conn.tls.writeAll((const uint8_t*)data.data(), data.size(), rem())) {
            out.error = conn.tls.error();
            return false;
        }
        conn.nextStream = 1;
        conn.open = true;
    }

    uint32_t stream = conn.nextStream;
    conn.nextStream += 2;

    {
        std::string block;
        hpackEncodeLiteral(block, ":method", method);
        hpackEncodeLiteral(block, ":scheme", scheme);
        hpackEncodeLiteral(block, ":authority", conn.host);
        hpackEncodeLiteral(block, ":path", target);
        static const char* const kForbidden[] = {
            "host", "connection", "content-length", "transfer-encoding",
            "keep-alive", "upgrade", "proxy-connection", "te", "trailer"};
        for (const auto& kv : headers) {
            std::string name = util::toLower(kv.first);
            bool skip = false;
            for (const char* bad : kForbidden)
                if (name == bad) { skip = true; break; }
            if (skip || name.empty() || name[0] == ':') continue;
            hpackEncodeLiteral(block, name, kv.second);
        }
        if (!body.empty()) {
            char lenbuf[24];
            snprintf(lenbuf, sizeof lenbuf, "%zu", body.size());
            hpackEncodeLiteral(block, "content-length", lenbuf);
        }
        uint8_t flags = FLAG_END_HEADERS | (body.empty() ? FLAG_END_STREAM : 0);
        if (getenv("APEX_DEBUG_HTTP")) {
            fprintf(stderr, "[apex-h2] >>> %s https://%s%s (stream %u)\n", method.c_str(),
                    conn.host.c_str(), target.c_str(), stream);
            for (const auto& kv : headers)
                fprintf(stderr, "[apex-h2] >>> %s: %s\n", kv.first.c_str(), kv.second.c_str());
        }
        if (!f.sendFrame(FT_HEADERS, flags, stream, block.data(), block.size())) {
            out.error = f.tls.error();
            return false;
        }
        for (size_t off = 0; off < body.size(); off += kMaxFrameSend) {
            size_t n = std::min(kMaxFrameSend, body.size() - off);
            bool last = (off + n == body.size());
            if (!f.sendFrame(FT_DATA, last ? FLAG_END_STREAM : 0, stream,
                             body.data() + off, n)) {
                out.error = f.tls.error();
                return false;
            }
        }
    }

    std::string headerBlock;
    bool gotHeaders = false, endStream = false, blockDone = false;
    std::vector<std::pair<std::string, std::string>> decoded;
    auto finishBlock = [&]() -> int {
        HpackDynTable* dyn = (HpackDynTable*)conn.hpackDyn;
        if (!dyn) {
            dyn = new HpackDynTable();
            conn.hpackDyn = dyn;
        }
        std::vector<std::pair<std::string, std::string>> tmp;
        if (!hpackDecode((const uint8_t*)headerBlock.data(), headerBlock.size(), *dyn, tmp)) {
            out.error = "h2: HPACK decode failed";
            return 0;
        }
        int st = 0;
        for (auto& kv : tmp)
            if (kv.first == ":status") { st = atoi(kv.second.c_str()); break; }
        if (st >= 100 && st < 200) return 1;
        decoded = std::move(tmp);
        gotHeaders = true;
        return 2;
    };
    while (!endStream) {
        uint8_t type, flags;
        uint32_t frStream;
        std::string payload;
        if (!f.nextFrame(type, flags, frStream, payload)) {
            conn.close();
            out.error = f.err.empty() ? "h2: read failed" : f.err;
            return false;
        }
        if (frStream != 0 && frStream != stream) continue;
        switch (type) {
            case FT_SETTINGS: {
                if (!(flags & FLAG_ACK)) {
                    if (!f.sendFrame(FT_SETTINGS, FLAG_ACK, 0, nullptr, 0)) {
                        out.error = f.tls.error();
                        return false;
                    }
                }
                break;
            }
            case FT_PING: {
                if (!(flags & FLAG_ACK) && payload.size() == 8) {
                    if (!f.sendFrame(FT_PING, FLAG_ACK, 0, payload.data(), 8)) {
                        out.error = f.tls.error();
                        return false;
                    }
                }
                break;
            }
            case FT_HEADERS: {
                const char* p = payload.data();
                size_t n = payload.size();
                if (flags & FLAG_PADDED) {
                    if (n == 0) { out.error = "h2: bad padding"; return false; }
                    size_t pad = (uint8_t)p[0];
                    p += 1; n -= 1;
                    if (pad > n) { out.error = "h2: bad padding"; return false; }
                    n -= pad;
                }
                if (flags & FLAG_PRIORITY) {
                    if (n < 5) { out.error = "h2: bad priority"; return false; }
                    p += 5; n -= 5;
                }
                if (blockDone) {
                    if (flags & FLAG_END_STREAM) endStream = true;
                    break;
                }
                headerBlock.append(p, n);
                if (flags & FLAG_END_HEADERS) {
                    blockDone = true;
                    int r = finishBlock();
                    if (r == 0) return false;
                    if (r == 1) {
                        headerBlock.clear();
                        blockDone = false;
                    }
                }
                if (flags & FLAG_END_STREAM) endStream = true;
                break;
            }
            case FT_CONTINUATION: {
                if (!blockDone) {
                    headerBlock.append(payload);
                    if (flags & FLAG_END_HEADERS) {
                        blockDone = true;
                        int r = finishBlock();
                        if (r == 0) return false;
                        if (r == 1) {
                            headerBlock.clear();
                            blockDone = false;
                        }
                    }
                }
                break;
            }
            case FT_DATA: {
                const char* p = payload.data();
                size_t n = payload.size();
                if (flags & FLAG_PADDED) {
                    if (n == 0) { out.error = "h2: bad padding"; return false; }
                    size_t pad = (uint8_t)p[0];
                    p += 1; n -= 1;
                    if (pad > n) { out.error = "h2: bad padding"; return false; }
                    n -= pad;
                }
                if (out.body.size() + n > kBodyCap) {
                    out.error = "h2: response too large";
                    return false;
                }
                out.body.append(p, n);
                if (flags & FLAG_END_STREAM) endStream = true;
                break;
            }
            case FT_RST_STREAM: {
                uint32_t code = payload.size() >= 4
                    ? ((uint32_t)(uint8_t)payload[0] << 24) | ((uint32_t)(uint8_t)payload[1] << 16) |
                          ((uint32_t)(uint8_t)payload[2] << 8) | (uint32_t)(uint8_t)payload[3]
                    : 0;
                out.error = "h2: stream reset (code " + std::to_string(code) + ")";
                return false;
            }
            case FT_GOAWAY: {
                conn.close();
                out.error = "h2: server sent GOAWAY";
                return false;
            }
            default:
                break;
        }
    }

    if (!gotHeaders) { out.error = "h2: no response headers"; return false; }
    for (auto& kv : decoded) {
        if (getenv("APEX_DEBUG_HTTP"))
            fprintf(stderr, "[apex-h2] %s: %s\n", kv.first.c_str(), kv.second.c_str());
        if (kv.first == ":status") {
            out.status = atoi(kv.second.c_str());
            out.reason = kv.second;
        } else if (!kv.first.empty() && kv.first[0] != ':') {
            if (!out.headers.count(kv.first)) out.headers[kv.first] = kv.second;
            else out.headers[kv.first] += ", " + kv.second;
        }
    }
    for (auto& kv : decoded)
        if (kv.first == "set-cookie") out.setCookies.emplace_back(kv.first, kv.second);
    if (out.status <= 0) { out.error = "h2: no :status in response"; return false; }
    return true;
}

}

Conn::~Conn() { close(); }

void Conn::close() {
    tls.close();
    open = false;
    nextStream = 1;
    host.clear();
    port = 0;
    delete (HpackDynTable*)hpackDyn;
    hpackDyn = nullptr;
}

bool exchange(Conn& conn, const std::string& host, uint16_t port,
              const std::string& scheme, const std::string& method,
              const std::string& target,
              const std::vector<std::pair<std::string, std::string>>& headers,
              const std::string& body, int64_t deadline, http::Response& out) {
    if (scheme != "https") { out.error = "h2: requires https"; return false; }
    bool reused = false;
    if (conn.open) reused = (conn.host == host && conn.port == port);
    if (!reused) {
        conn.close();
        conn.host = host;
        conn.port = port;
    }
    int64_t start = util::steadyMs();
    if (exchangeOnce(conn, scheme, method, target, headers, body, deadline, out)) {
        out.elapsedMs = util::steadyMs() - start;
        return true;
    }
    if (reused && out.status == 0) {
        if (getenv("APEX_DEBUG_HTTP"))
            fprintf(stderr, "[apex-h2] stale reused connection (%s); reconnecting\n",
                    out.error.c_str());
        conn.close();
        conn.host = host;
        conn.port = port;
        out = http::Response();
        if (exchangeOnce(conn, scheme, method, target, headers, body, deadline, out)) {
            out.elapsedMs = util::steadyMs() - start;
            return true;
        }
    }
    out.elapsedMs = util::steadyMs() - start;
    return false;
}

}