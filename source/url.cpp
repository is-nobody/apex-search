#include "url.h"
#include "util.h"

namespace url {

std::string Parsed::str() const {
    std::string s = scheme + "://" + host;
    if (!port.empty()) s += ":" + port;
    if (path.empty()) s += "/";
    else s += path;
    if (!query.empty()) s += "?" + query;
    if (!fragment.empty()) s += "#" + fragment;
    return s;
}

std::optional<Parsed> parse(const std::string& s0) {
    std::string s = util::trim(s0);
    if (s.empty()) return std::nullopt;
    Parsed p;

    size_t h = s.find('#');
    if (h != std::string::npos) {
        p.fragment = s.substr(h + 1);
        s = s.substr(0, h);
    }
    size_t colon = s.find(':');
    if (colon != std::string::npos && colon > 0) {
        bool schemeOk = true;
        for (size_t i = 0; i < colon; i++) {
            char c = s[i];
            if (!(isalnum((unsigned char)c) || c == '+' || c == '-' || c == '.')) { schemeOk = false; break; }
        }
        if (schemeOk && colon + 3 <= s.size() && s.compare(colon + 1, 2, "//") == 0) {
            p.scheme = util::toLower(s.substr(0, colon));
            s = s.substr(colon + 3);
        } else if (schemeOk && p.scheme.empty() && colon + 1 == s.size()) {
            return std::nullopt;
        }
    }
    if (p.scheme.empty()) {
        if (util::startsWith(s, "//")) s = s.substr(2);
        else return std::nullopt;
    }

    size_t slash = s.find('/');
    std::string authority = (slash == std::string::npos) ? s : s.substr(0, slash);
    std::string rest = (slash == std::string::npos) ? "" : s.substr(slash);
    size_t at = authority.rfind('@');
    if (at != std::string::npos) authority = authority.substr(at + 1);
    size_t pc = authority.rfind(':');
    if (pc != std::string::npos && authority.find(']', pc) == std::string::npos) {
        bool digits = !authority.substr(pc + 1).empty();
        for (char c : authority.substr(pc + 1)) if (!isdigit((unsigned char)c)) digits = false;
        if (digits) {
            p.port = authority.substr(pc + 1);
            authority = authority.substr(0, pc);
        }
    }
    if (authority.empty()) return std::nullopt;
    p.host = util::toLower(authority);
    if ((p.scheme == "http" && p.port == "80") || (p.scheme == "https" && p.port == "443")) p.port.clear();

    size_t q = rest.find('?');
    if (q != std::string::npos) {
        p.query = rest.substr(q + 1);
        rest = rest.substr(0, q);
    }
    p.path = rest.empty() ? "/" : rest;
    return p;
}

std::string resolve(const std::string& base, const std::string& ref0) {
    std::string ref = util::trim(ref0);
    if (ref.empty()) return base;
    if (ref.find("://") != std::string::npos) {
        auto p = parse(ref);
        if (p) return p->str();
    }
    auto b = parse(base);
    if (!b) return ref;
    if (util::startsWith(ref, "//")) {
        auto p = parse(b->scheme + ":" + ref);
        return p ? p->str() : ref;
    }
    if (!ref.empty() && ref[0] == '#') {
        return base + ref;
    }
    if (!ref.empty() && ref[0] == '?') {
        auto p = *b;
        p.query = ref.substr(1);
        p.fragment.clear();
        return p.str();
    }
    auto p = *b;
    p.fragment.clear();
    if (!ref.empty() && ref[0] == '/') {
        p.path = ref;
        size_t q = p.path.find('?');
        if (q != std::string::npos) { p.query = p.path.substr(q + 1); p.path = p.path.substr(0, q); }
        return p.str();
    }
    std::string dir = b->path;
    size_t lastSlash = dir.rfind('/');
    if (lastSlash == std::string::npos) dir = "/";
    else dir = dir.substr(0, lastSlash + 1);
    std::string merged = dir + ref;
    std::vector<std::string> segs = util::split(merged, '/');
    std::vector<std::string> outSegs;
    for (size_t i = 0; i < segs.size(); i++) {
        if (segs[i] == "." ) { if (i == segs.size() - 1) outSegs.push_back(""); }
        else if (segs[i] == "..") { if (!outSegs.empty()) outSegs.pop_back(); if (i == segs.size() - 1) outSegs.push_back(""); }
        else outSegs.push_back(segs[i]);
    }
    std::string path;
    for (size_t i = 0; i < outSegs.size(); i++) {
        if (i) path += "/";
        path += outSegs[i];
    }
    p.path = path.empty() ? "/" : (path[0] == '/' ? path : "/" + path);
    size_t q = p.path.find('?');
    if (q != std::string::npos) { p.query = p.path.substr(q + 1); p.path = p.path.substr(0, q); }
    return p.str();
}

std::vector<std::pair<std::string, std::string>> queryParams(const std::string& query) {
    std::vector<std::pair<std::string, std::string>> out;
    for (const std::string& part : util::split(query, '&')) {
        if (part.empty()) continue;
        size_t eq = part.find('=');
        if (eq == std::string::npos) out.push_back({util::percentDecode(part, true), ""});
        else out.push_back({util::percentDecode(part.substr(0, eq), true),
                            util::percentDecode(part.substr(eq + 1), true)});
    }
    return out;
}

std::optional<std::string> getParam(const std::string& urlOrQuery, const std::string& name) {
    std::string q = urlOrQuery;
    size_t qm = q.find('?');
    if (qm != std::string::npos) q = q.substr(qm + 1);
    size_t hm = q.find('#');
    if (hm != std::string::npos) q = q.substr(0, hm);
    for (const auto& kv : queryParams(q)) {
        if (kv.first == name) return kv.second;
    }
    return std::nullopt;
}

std::string canonicalKey(const std::string& u) {
    auto p = parse(u);
    if (!p) return util::toLower(u);
    std::string host = p->host;
    if (util::startsWith(host, "www.")) host = host.substr(4);
    std::string path = p->path;
    while (path.size() > 1 && util::endsWith(path, "/")) path.pop_back();
    std::string keptQuery;
    for (const auto& kv : queryParams(p->query)) {
        const std::string& k = kv.first;
        if (util::startsWith(k, "utm_") || k == "gclid" || k == "fbclid" || k == "msclkid" ||
            k == "ref" || k == "ref_src" || k == "yclid") continue;
        if (!keptQuery.empty()) keptQuery += "&";
        keptQuery += util::percentEncode(kv.first) + "=" + util::percentEncode(kv.second);
    }
    return p->scheme + "://" + host + (p->port.empty() ? "" : ":" + p->port) + path +
           (keptQuery.empty() ? "" : "?" + keptQuery);
}

std::string host(const std::string& u) {
    auto p = parse(u);
    if (!p) return "";
    std::string h = p->host;
    if (util::startsWith(h, "www.")) h = h.substr(4);
    return h;
}

std::string breadcrumb(const std::string& u) {
    auto p = parse(u);
    if (!p) return u;
    std::string h = p->host;
    if (util::startsWith(h, "www.")) h = h.substr(4);
    std::string path = p->path;
    while (util::endsWith(path, "/")) { if (path.size() > 1) path.pop_back(); else break; }
    std::vector<std::string> segs;
    for (auto& s : util::split(path, '/')) if (!s.empty()) segs.push_back(s);
    std::string out = h;
    size_t shown = 0;
    for (auto it = segs.begin(); it != segs.end() && shown < 2; ++it, ++shown) {
        std::string s = util::percentDecode(*it);
        if (s.size() > 28) s = s.substr(0, 27) + "…";
        out += " › " + s;
    }
    return out;
}

}