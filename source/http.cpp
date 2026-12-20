#include <cstdio>
#include <cstdlib>
#include "http.h"

#include "h2.h"
#include "inflate.h"
#include "net.h"
#include "tls.h"
#include "url.h"
#include "util.h"
#include "wasm/relay.h"

#include <cstring>
#include <mutex>

namespace http {

const char* const kUserAgent =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";

void addBrowserHeaders(Request& r) {
    if (!r.headers.count("User-Agent")) r.headers["User-Agent"] = kUserAgent;
    if (!r.headers.count("Accept"))
        r.headers["Accept"] =
            "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8";
    if (!r.headers.count("Accept-Language")) r.headers["Accept-Language"] = "en-US,en;q=0.9";
    if (!r.headers.count("Accept-Encoding")) r.headers["Accept-Encoding"] = "gzip, deflate";
    if (!r.headers.count("sec-ch-ua"))
        r.headers["sec-ch-ua"] = "\"Chromium\";v=\"143\", \"Not:A-Brand\";v=\"24\", \"Google Chrome\";v=\"143\"";
    if (!r.headers.count("sec-ch-ua-mobile")) r.headers["sec-ch-ua-mobile"] = "?0";
    if (!r.headers.count("sec-ch-ua-platform")) r.headers["sec-ch-ua-platform"] = "\"Windows\"";
    if (!r.headers.count("Upgrade-Insecure-Requests")) r.headers["Upgrade-Insecure-Requests"] = "1";
    if (!r.headers.count("Sec-Fetch-Dest")) r.headers["Sec-Fetch-Dest"] = "document";
    if (!r.headers.count("Sec-Fetch-Mode")) r.headers["Sec-Fetch-Mode"] = "navigate";
    if (!r.headers.count("Sec-Fetch-Site")) r.headers["Sec-Fetch-Site"] = "none";
    if (!r.headers.count("Sec-Fetch-User")) r.headers["Sec-Fetch-User"] = "?1";
}

namespace {

std::map<std::string, std::map<std::string, std::string>>& cookieJar() {
    static std::map<std::string, std::map<std::string, std::string>> jar;
    return jar;
}

std::mutex& cookieMu() {
    static std::mutex mu;
    return mu;
}

std::string headerValue(const std::map<std::string, std::string>& headers,
                        const std::string& lcName) {
    for (const auto& kv : headers) {
        if (util::iequals(util::toLower(kv.first), lcName)) return kv.second;
    }
    return "";
}

struct Wire {
    static bool exchange(const std::string& scheme, const std::string& host,
                          const std::string& port, const std::string& request,
                          std::string& rawOut, int64_t deadline, std::string& err) {
#ifdef __EMSCRIPTEN__
        return wasm_relay::exchange(scheme, host, port, request, rawOut, deadline, err);
#else
        auto opTimeout = [&]() -> int {
            if (deadline < 0) return -1;
            int64_t left = deadline - util::steadyMs();
            return left < 1 ? 1 : (int)left;
        };
        net::Socket plain;
        tls::Client tlsC;
        bool tlsConn = (scheme == "https");
        uint16_t p = (uint16_t)atoi(port.c_str());
        if (tlsConn) {
            if (!tlsC.connect(host, p, opTimeout())) { err = tlsC.error(); return false; }
        } else {
            if (!plain.connect(host, p, opTimeout())) { err = plain.error(); return false; }
        }
        if (getenv("APEX_DEBUG_HTTP")) {
            fprintf(stderr, "[apex-http] connected to %s:%u (tls=%d)\n", host.c_str(), p, (int)tlsConn);
        }
        auto sendAll = [&](const char* data, size_t len) {
            return tlsConn ? tlsC.writeAll((const uint8_t*)data, len, opTimeout())
                           : plain.writeAll((const uint8_t*)data, len, opTimeout());
        };
        auto readSome = [&](uint8_t* buf, size_t cap) {
            return tlsConn ? tlsC.readSome(buf, cap, opTimeout()) : plain.readSome(buf, cap, opTimeout());
        };
        if (!sendAll(request.data(), request.size())) {
            err = tlsConn ? tlsC.error() : plain.error();
            return false;
        }
        rawOut.clear();
        uint8_t buf[16384];
        for (;;) {
            int r = readSome(buf, sizeof buf);
            if (r < 0) { err = tlsConn ? tlsC.error() : plain.error(); return false; }
            if (r == 0) break;
            rawOut.append((char*)buf, r);
            if (rawOut.size() > 8u * 1024 * 1024) break;
        }
        return true;
#endif
    }
};

bool parseResponseHead(const std::string& raw, size_t& headEnd, Response& resp) {
    headEnd = raw.find("\r\n\r\n");
    size_t sep = headEnd != std::string::npos ? 4 : 0;
    if (headEnd == std::string::npos) {
        headEnd = raw.find("\n\n");
        sep = headEnd != std::string::npos ? 2 : 0;
    }
    if (headEnd == std::string::npos) { resp.error = "http: no response header"; return false; }
    std::string head = raw.substr(0, headEnd);
    resp.body = raw.substr(headEnd + sep);
    size_t eol = head.find('\n');
    std::string statusLine = eol == std::string::npos ? head : head.substr(0, eol);
    util::trim(statusLine);
    size_t sp1 = statusLine.find(' ');
    if (sp1 == std::string::npos || sp1 + 1 >= statusLine.size()) {
        resp.error = "http: bad status line";
        return false;
    }
    size_t sp2 = statusLine.find(' ', sp1 + 1);
    resp.reason = sp2 == std::string::npos ? statusLine.substr(sp1 + 1)
                                           : statusLine.substr(sp2 + 1);
    resp.status = atoi(statusLine.substr(sp1 + 1, sp2 - sp1 - 1).c_str());
    if (resp.status <= 0) { resp.error = "http: bad status code"; return false; }
    size_t pos = eol == std::string::npos ? head.size() : eol + 1;
    while (pos < head.size()) {
        size_t nl = head.find('\n', pos);
        std::string line = head.substr(pos, nl == std::string::npos ? std::string::npos : nl - pos);
        pos = nl == std::string::npos ? head.size() : nl + 1;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string name = util::toLower(util::trim(line.substr(0, colon)));
        std::string value = util::trim(line.substr(colon + 1));
        if (name == "set-cookie") resp.setCookies.emplace_back(name, value);
        resp.headers[name] = value;
    }
    return true;
}

void storeCookies(const std::string& host, const Response& resp) {
    for (const auto& sc : resp.setCookies) {
        std::string pair = sc.second;
        size_t semi = pair.find(';');
        std::string kv = semi == std::string::npos ? pair : pair.substr(0, semi);
        size_t eq = kv.find('=');
        if (eq == std::string::npos) continue;
        std::string name = util::trim(kv.substr(0, eq));
        std::string value = util::trim(kv.substr(eq + 1));
        if (name.empty()) continue;
        std::lock_guard<std::mutex> lk(cookieMu());
        cookieJar()[host][name] = value;
    }
}

std::string cookieHeader(const std::string& host) {
    std::lock_guard<std::mutex> lk(cookieMu());
    auto it = cookieJar().find(host);
    if (it == cookieJar().end() || it->second.empty()) return "";
    std::string out;
    for (const auto& kv : it->second) {
        if (!out.empty()) out += "; ";
        out += kv.first + "=" + kv.second;
    }
    return out;
}

void dechunk(std::string& body) {
    std::string out;
    out.reserve(body.size());
    size_t pos = 0;
    for (;;) {
        size_t eol = body.find("\r\n", pos);
        if (eol == std::string::npos) break;
        std::string lenStr = body.substr(pos, eol - pos);
        size_t semi = lenStr.find(';');
        if (semi != std::string::npos) lenStr = lenStr.substr(0, semi);
        unsigned long len = strtoul(util::trim(lenStr).c_str(), nullptr, 16);
        if (len == 0) break;
        if (eol + 2 + len > body.size()) len = body.size() - eol - 2;
        out.append(body, eol + 2, len);
        pos = eol + 2 + len + 2;
        if (pos >= body.size()) break;
    }
    body.swap(out);
}

bool decodeBody(Response& resp) {
    std::string enc = util::toLower(headerValue(resp.headers, "content-encoding"));
    util::trim(enc);
    if (enc.empty() || enc == "identity") return true;
    std::string out;
    if (!inflate::decompress(resp.body, out, enc == "gzip" ? inflate::Format::Gzip
                                                              : inflate::Format::Auto)) {
        resp.error = "http: failed to decode " + enc + " body";
        return false;
    }
    resp.body.swap(out);
    return true;
}

bool shouldRedirect(int status) { return status == 301 || status == 302 || status == 303 ||
                                         status == 307 || status == 308; }

static const char* const kHeaderOrder[] = {
    "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "Upgrade-Insecure-Requests",
    "User-Agent", "Accept", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-User",
    "Sec-Fetch-Dest", "Referer", "Accept-Encoding", "Accept-Language", "Origin",
    "Content-Type", "Content-Length",
};

static std::string mergedCookieHeader(const Request& req, const std::string& jarLine) {
    std::string line = jarLine;
    for (const auto& kv : req.headers) {
        if (!util::iequals(kv.first, "Cookie")) continue;
        if (!line.empty()) line += "; ";
        line += kv.second;
    }
    return line;
}

static std::string secFetchSite(const std::string& fromHost, const std::string& toHost) {
    if (fromHost.empty() || toHost.empty()) return "none";
    if (fromHost == toHost) return "same-origin";
    auto tail = [](const std::string& h) {
        size_t dot = h.rfind('.');
        if (dot == std::string::npos) return h;
        size_t dot2 = h.rfind('.', dot - 1);
        return dot2 == std::string::npos ? h : h.substr(dot2 + 1);
    };
    if (tail(fromHost) == tail(toHost)) return "same-site";
    return "cross-site";
}

static std::string buildRequest(const std::string& method, const std::string& target,
                                const std::string& hostAndPort, const Request& req,
                                const std::string& cookieLine) {
    std::string request;
    request.reserve(512 + req.body.size());
    request += method + " " + target + " HTTP/1.1\r\n";
    request += "Host: " + hostAndPort + "\r\n";
    request += "Connection: close\r\n";
    auto emit = [&](const std::string& name, const std::string& value) {
        request += name + ": " + value + "\r\n";
    };
    for (const char* name : kHeaderOrder)
        for (const auto& kv : req.headers)
            if (kv.first == name) emit(kv.first, kv.second);
    for (const auto& kv : req.headers) {
        if (util::iequals(kv.first, "Cookie")) continue;
        bool ordered = false;
        for (const char* name : kHeaderOrder)
            if (kv.first == name) { ordered = true; break; }
        if (!ordered) emit(kv.first, kv.second);
    }
    if (!cookieLine.empty()) request += "Cookie: " + cookieLine + "\r\n";
    if (!req.body.empty()) {
        char buf[32];
        snprintf(buf, sizeof buf, "%zu", req.body.size());
        bool hasType = false;
        for (const auto& kv : req.headers)
            if (util::iequals(kv.first, "Content-Type")) hasType = true;
        if (!hasType && method == "POST")
            request += "Content-Type: application/x-www-form-urlencoded\r\n";
        request += std::string("Content-Length: ") + buf + "\r\n";
    }
    request += "\r\n";
    request += req.body;
    return request;
}

#ifndef __EMSCRIPTEN__
static void collectHeaderList(const Request& req, const std::string& cookieLine,
                               std::vector<std::pair<std::string, std::string>>& hs) {
    for (const char* name : kHeaderOrder) {
        auto it = req.headers.find(name);
        if (it != req.headers.end()) hs.emplace_back(it->first, it->second);
    }
    for (const auto& kv : req.headers) {
        if (util::iequals(kv.first, "Cookie")) continue;
        bool ordered = false;
        for (const char* name : kHeaderOrder)
            if (kv.first == name) { ordered = true; break; }
        if (!ordered) hs.emplace_back(kv.first, kv.second);
    }
    if (!cookieLine.empty()) hs.emplace_back("Cookie", cookieLine);
}
#endif

}

Response fetch(const Request& reqIn) {
    Request req = reqIn;
    addBrowserHeaders(req);
    Response finalResp;
    std::string current = req.url;
    std::string method = req.method;
    if (req.body.empty() && (method == "POST" || method == "PUT")) method = "POST";
    int64_t start = util::steadyMs();
    static const int64_t kUnlimitedCapMs = 30000;
    int64_t deadline = start + (req.timeoutMs < 0 ? kUnlimitedCapMs : req.timeoutMs);
    std::string prevHost;
#ifndef __EMSCRIPTEN__
    h2::Conn h2conn;
#else
    req.http2 = false;
#endif

    for (int hop = 0; hop <= req.maxRedirects; hop++) {
        auto parsed = url::parse(current);
        if (!parsed || parsed->host.empty()) {
            finalResp.error = "http: bad url " + current;
            return finalResp;
        }
        std::string scheme = parsed->scheme.empty() ? "http" : parsed->scheme;
        if (scheme != "http" && scheme != "https") {
            finalResp.error = "http: unsupported scheme " + scheme;
            return finalResp;
        }
        std::string port = parsed->port.empty()
                               ? (scheme == "https" ? "443" : "80") : parsed->port;
        std::string target = parsed->path.empty() ? "/" : parsed->path;
        if (!parsed->query.empty()) target += "?" + parsed->query;

        if (hop > 0) {
            req.headers["Sec-Fetch-Site"] = secFetchSite(prevHost, parsed->host);
            req.headers.erase("Sec-Fetch-User");
        }
        prevHost = parsed->host;

        Response resp;
        bool have = false;
        int64_t hopStart = util::steadyMs();
        if (scheme == "https" && req.http2) {
#ifndef __EMSCRIPTEN__
            std::vector<std::pair<std::string, std::string>> hs;
            std::string cookieLine = mergedCookieHeader(
                req, req.useCookies ? cookieHeader(parsed->host) : "");
            collectHeaderList(req, cookieLine, hs);
            if (h2::exchange(h2conn, parsed->host, (uint16_t)atoi(port.c_str()), "https", method,
                            target, hs, req.body, deadline, resp)) {
                have = true;
            } else if (resp.status > 0) {
                return resp;
            } else {
                if (getenv("APEX_DEBUG_HTTP"))
                    fprintf(stderr, "[apex-http] h2 fell back to http/1.1: %s\n",
                            resp.error.c_str());
                resp = Response();
            }
#endif
        }

        if (!have) {
            std::string cookieLine = mergedCookieHeader(
                req, req.useCookies ? cookieHeader(parsed->host) : "");
            std::string request = buildRequest(
                method, target,
                parsed->host + (parsed->port.empty() ? "" : ":" + parsed->port), req,
                cookieLine);

            if (getenv("APEX_DEBUG_HTTP")) {
                fprintf(stderr, "[apex-http] --- request to %s:%s ---\n%s--- end ---\n",
                        parsed->host.c_str(), port.c_str(), request.c_str());
            }

            std::string raw;
            std::string err;
            if (!Wire::exchange(scheme, parsed->host, port, request, raw, deadline, err)) {
                finalResp.error = err;
                finalResp.elapsedMs = util::steadyMs() - hopStart;
                return finalResp;
            }
            size_t headEnd = 0;
            if (!parseResponseHead(raw, headEnd, resp)) {
                resp.elapsedMs = util::steadyMs() - hopStart;
                return resp;
            }
        }
        resp.finalUrl = current;
        resp.elapsedMs = util::steadyMs() - hopStart;
        if (req.useCookies) storeCookies(parsed->host, resp);

        if (shouldRedirect(resp.status)) {
            std::string loc = headerValue(resp.headers, "location");
            if (loc.empty()) { resp.error = "http: redirect without location"; return resp; }
            std::string next = url::resolve(current, loc);
            if (hop == req.maxRedirects) {
                resp.error = "http: too many redirects";
                return resp;
            }
            if (resp.status == 303 || ((resp.status == 301 || resp.status == 302) && method == "POST")) {
                method = "GET";
                req.body.clear();
            }
            current = next;
            continue;
        }
        if (util::toLower(headerValue(resp.headers, "transfer-encoding")).find("chunked") !=
            std::string::npos) {
            dechunk(resp.body);
        }
        if (!decodeBody(resp)) return resp;
        return resp;
    }
    finalResp.error = "http: unreachable redirect loop";
    return finalResp;
}

Response get(const std::string& url, int timeoutMs) {
    Request r;
    r.url = url;
    r.timeoutMs = timeoutMs;
    return fetch(r);
}

}