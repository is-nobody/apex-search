#include "engines.h"

#include "html.h"
#include "http.h"
#include "json.h"
#include "url.h"
#include "util.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>

namespace engines {

using html::Document;
using html::Node;

static std::string textOf(const Node* n) { return n ? util::trim(n->textContent()) : ""; }

static std::string attrOf(const Node* n, const char* name) {
    if (!n) return "";
    const std::string* v = n->attr(name);
    return v ? *v : "";
}

static std::string absolutize(const std::string& base, const std::string& href) {
    if (href.empty()) return "";
    return url::resolve(base, html::decodeEntities(href));
}

static bool looksBlocked(const http::Response& r) {
    if (r.status == 403 || r.status == 429 || r.status == 503) return true;
    const std::string& b = r.body;
    static const char* const kWallPhrases[] = {
        "verify you are human",        "are you a robot",
        "unusual traffic",             "schedule a captcha",
        "solve the challenge",         "ecosia firewall",
        "enable javascript and cookies",
        "challenge-platform",          "cf-chl",
        "checking your browser",       "just a moment",
        "went wrong during verification",
        "press & hold",
        "one more step",
        "enablejs",
        "update your browser",
        "bots use duckduckgo",
    };
    for (const char* m : kWallPhrases)
        if (util::icontains(b, m)) return true;
    return false;
}

static void fillInfo(Outcome& o, const http::Response& r) {
    char buf[160];
    snprintf(buf, sizeof buf, "status=%d size=%zu elapsed=%lldms", r.status, r.body.size(),
             (long long)r.elapsedMs);
    o.engineInfo = buf;
}

static Outcome failInfo(const std::string& what) {
    Outcome o;
    o.error = what;
    return o;
}


static bool isJunkLink(const std::string& u, const std::string& host) {
    if (u.empty() || u.rfind("javascript:", 0) == 0 || u.rfind("mailto:", 0) == 0) return true;
    auto p = url::parse(u);
    if (!p) return true;
    std::string h = p->host;
    if (h.empty() || h.find(host) != std::string::npos) return true;
    if (util::endsWith(h, ".google.com") || h == "google.com" ||
        util::endsWith(h, ".bing.com") || h == "bing.com" ||
        util::endsWith(h, ".yahoo.com") || h == "yahoo.com" ||
        util::endsWith(h, ".brave.com") || h == "brave.com" ||
        util::endsWith(h, ".duckduckgo.com") || h == "duckduckgo.com" ||
        h == "spreadprivacy.com" || util::endsWith(h, "msn.com") ||
        h == "support.microsoft.com" || h == "go.microsoft.com" ||
        util::endsWith(h, "startpage.com") || util::endsWith(h, "startmail.com") ||
        util::endsWith(h, "mojeek.com") || util::endsWith(h, "ecosia.org"))
        return true;
    return false;
}

static void genericWeb(const Document& doc, const std::string& base,
                       const std::string& selfHost, std::vector<WebResult>& out) {
    for (const char* tag : {"h2", "h3"}) {
        for (Node* h : doc.root.select(tag)) {
            Node* a = h->selectFirst("a");
            if (!a) continue;
            std::string href = absolutize(base, attrOf(a, "href"));
            href = unwrapRedirect(href);
            if (isJunkLink(href, selfHost)) continue;
            std::string title = textOf(a);
            if (title.empty() || title.size() > 300) continue;
            WebResult r;
            r.title = title;
            r.url = href;
            r.displayUrl = url::breadcrumb(href);
            if (Node* p = h->parent)
                if (Node* sib = p->selectFirst("p")) r.snippet = util::utf8Truncate(textOf(sib), 300);
            if (r.snippet.empty())
                for (Node* p2 : doc.root.select("p"))
                    if (util::icontains(textOf(p2), title.substr(0, 24))) { r.snippet = util::utf8Truncate(textOf(p2), 300); break; }
            out.push_back(r);
            if (out.size() >= 30) return;
        }
    }
}

static void genericImages(const Document& doc, const std::string& base,
                          const std::string& selfHost, std::vector<ImageResult>& out) {
    for (Node* img : doc.root.select("img")) {
        std::string src = attrOf(img, "src");
        if (src.empty()) src = attrOf(img, "data-src");
        std::string alt = textOf(img);
        if (src.empty() || alt.empty()) continue;
        if (src.rfind("data:", 0) == 0) continue;
        std::string abs = absolutize(base, src);
        auto p = url::parse(abs);
        if (!p) continue;
        if (p->host.find(selfHost) != std::string::npos) continue;
        static const char* const junk[] = {"logo", "icon", "sprite", "avatar", "badge", "pixel"};
        std::string low = util::toLower(abs);
        bool bad = false;
        for (const char* j : junk) if (low.find(j) != std::string::npos) { bad = true; break; }
        if (bad) continue;
        ImageResult r;
        r.title = util::utf8Truncate(alt, 200);
        r.imageUrl = r.thumbUrl = abs;
        if (Node* a = img->closest("a")) {
            std::string href = absolutize(base, attrOf(a, "href"));
            r.pageUrl = unwrapRedirect(href);
            if (r.pageUrl.empty() && !href.empty()) r.pageUrl = href;
        }
        out.push_back(r);
        if (out.size() >= 40) return;
    }
}

static void genericVideos(const Document& doc, const std::string& base,
                          std::vector<VideoResult>& out) {
    static const char* const videoHosts[] = {"youtube.com", "youtu.be", "vimeo.com",
                                             "dailymotion.com", "twitch.tv", "tiktok.com"};
    for (Node* a : doc.root.select("a")) {
        std::string href = absolutize(base, attrOf(a, "href"));
        href = unwrapRedirect(href);
        if (href.empty()) continue;
        auto p = url::parse(href);
        if (!p) continue;
        bool isVideo = false;
        for (const char* vh : videoHosts)
            if (p->host.find(vh) != std::string::npos) { isVideo = true; break; }
        if (!isVideo) continue;
        Node* img = a->selectFirst("img");
        if (!img && a->parent) img = a->parent->selectFirst("img");
        if (!img) continue;
        VideoResult r;
        r.pageUrl = href;
        r.thumbUrl = absolutize(base, attrOf(img, "src").empty() ? attrOf(img, "data-src")
                                                                 : attrOf(img, "src"));
        r.title = util::utf8Truncate(textOf(a).empty() ? textOf(img) : textOf(a), 200);
        r.source = p->host;
        out.push_back(r);
        if (out.size() >= 30) return;
    }
}

bool isBraveCloak(const std::string& u) {
    auto p = url::parse(u);
    if (!p) return false;
    if (!util::endsWith(p->host, "search.brave.com") && !util::endsWith(p->host, "brave.com"))
        return false;
    return p->path == "/go" || p->path.rfind("/go/", 0) == 0;
}

static std::string cloakDestinationFromHtml(const std::string& body) {
    html::Document doc;
    if (!doc.parse(body)) return "";
    for (Node* a : doc.root.select("a")) {
        const std::string* cls = a->attr("class");
        if (!cls || cls->find("destination") == std::string::npos) continue;
        const std::string* href = a->attr("href");
        if (href && href->rfind("http", 0) == 0) return *href;
    }
    return "";
}

static std::string resolveBraveCloak(const std::string& u) {
    static std::mutex mu;
    static std::map<std::string, std::string> cache;
    static size_t cacheCount = 0;

    {
        std::lock_guard<std::mutex> lock(mu);
        auto it = cache.find(u);
        if (it != cache.end()) return it->second;
    }

    // Fetch outside the lock so one slow cloak lookup cannot serialize the
    // other engine workers (they never share a Brave cloak URL anyway).
    std::string target;
    http::Response r = http::get(u, 4000);
    if (r.error.empty()) {
        if (r.status >= 300 && r.status < 400 && !r.finalUrl.empty() &&
            !isBraveCloak(r.finalUrl))
            target = r.finalUrl;
        else if (r.status == 200 && !r.body.empty())
            target = cloakDestinationFromHtml(r.body);
    }

    {
        std::lock_guard<std::mutex> lock(mu);
        if (cacheCount >= 256) { cache.clear(); cacheCount = 0; }
        cache[u] = target;
        cacheCount++;
    }
    if (!target.empty() && getenv("APEX_DEBUG_HTTP"))
        fprintf(stderr, "[apex-cloak] %s -> %s\n", u.c_str(), target.c_str());
    return target;
}

std::string unwrapRedirect(const std::string& u) {
    if (u.empty()) return u;
    auto p = url::parse(u);
    if (!p) return u;
    if (util::endsWith(p->host, "duckduckgo.com") && (p->path == "/l/" || p->path == "/l")) {
        auto t = url::getParam(u, "uddg");
        if (t && !t->empty()) return *t;
    }
    if (util::endsWith(p->host, "google.com") && p->path == "/url") {
        auto t = url::getParam(u, "q");
        if (t && !t->empty() && t->rfind("http", 0) == 0) return *t;
    }
    if (util::endsWith(p->host, "bing.com") && p->path.rfind("/ck/", 0) == 0) {
        auto t = url::getParam(u, "u");
        if (t && t->size() > 2 && t->rfind("a1", 0) == 0) {
            std::string dec = util::base64Decode(t->substr(2), true);
            if (!dec.empty() && dec.rfind("http", 0) == 0) return dec;
        }
    }
    if (util::endsWith(p->host, "search.yahoo.com") && p->path.find(";") != std::string::npos) {
        size_t ru = u.find("RU=");
        if (ru != std::string::npos) {
            size_t end = u.find("/RK=", ru);
            if (end == std::string::npos) end = u.size();
            if (end > ru + 3) return util::percentDecode(u.substr(ru + 3, end - ru - 3), false);
        }
    }
    auto t = url::getParam(u, "u");
    if (t && t->size() > 8 && t->rfind("a1", 0) == 0) {
        std::string dec = util::base64Decode(t->substr(2), true);
        if (!dec.empty() && dec.rfind("http", 0) == 0) return dec;
    }
    if (isBraveCloak(u)) return resolveBraveCloak(u);
    return u;
}


struct Scraper {
    const char* id;
    std::string (*urlFor)(Section s, const std::string& q);
    void (*parse)(Section s, const Document& doc, const http::Response& resp,
                  const std::string& base, Outcome& out);
    Outcome (*custom)(Section s, const std::string& q, int timeoutMs) = nullptr;
};

static std::string q(const std::string& query) {
    return util::percentEncode(util::trim(query), false);
}

static void ddgParseWeb(const Document& doc, Outcome& out) {
    for (Node* a : doc.root.select("a", "result__a")) {
        Node* container = a->closest("div", "result");
        if (container && container->hasClass("result--ad")) continue;
        WebResult r;
        r.url = unwrapRedirect(absolutize("https://duckduckgo.com", attrOf(a, "href")));
        r.title = textOf(a);
        if (r.title.empty() || r.url.empty()) continue;
        r.displayUrl = url::breadcrumb(r.url);
        Node* body = a->closest("div", "result__body");
        if (!body) body = a->parent;
        if (body) {
            if (Node* sn = body->selectFirst("a", "result__snippet")) r.snippet = util::utf8Truncate(textOf(sn), 320);
            if (r.snippet.empty())
                if (Node* sn = body->selectFirst("div", "result__snippet")) r.snippet = util::utf8Truncate(textOf(sn), 320);
        }
        if (isJunkLink(r.url, "duckduckgo.com")) continue;
        out.web.push_back(std::move(r));
    }
}

static void ddgParseLite(const Document& doc, Outcome& out) {
    std::vector<Node*> links = doc.root.select("a", "result-link");
    std::vector<Node*> snippets = doc.root.select("td", "result-snippet");
    for (size_t i = 0; i < links.size(); i++) {
        Node* a = links[i];
        WebResult r;
        r.url = unwrapRedirect(absolutize("https://lite.duckduckgo.com", attrOf(a, "href")));
        r.title = textOf(a);
        if (r.title.empty() || r.url.empty()) continue;
        r.displayUrl = url::breadcrumb(r.url);
        if (i < snippets.size()) r.snippet = util::utf8Truncate(textOf(snippets[i]), 320);
        if (isJunkLink(r.url, "duckduckgo.com")) continue;
        out.web.push_back(std::move(r));
    }
}

static void ddgFormContext(http::Request& r, const char* origin) {
    r.headers["Origin"] = origin;
    r.headers["Referer"] = std::string(origin) + "/";
    r.headers["Sec-Fetch-Site"] = "same-origin";
    r.headers["Sec-Fetch-Mode"] = "navigate";
    r.headers["Sec-Fetch-Dest"] = "document";
    r.headers["Sec-Fetch-User"] = "?1";
    r.headers["Upgrade-Insecure-Requests"] = "1";
}

static Outcome ddgWeb(const std::string& query, int timeoutMs) {
    int64_t start = util::steadyMs();
    auto left = [&]() {
        if (timeoutMs < 0) return 12000;
        int64_t l = timeoutMs - (util::steadyMs() - start);
        return (int)(l < 150 ? 150 : l);
    };
    Outcome out;
    {
        http::Request req;
        req.url = "https://html.duckduckgo.com/html/";
        req.method = "POST";
        req.body = "q=" + q(query) + "&b=&kl=wt-wt";
        ddgFormContext(req, "https://html.duckduckgo.com");
        req.timeoutMs = left();
        http::Response r = http::fetch(req);
        fillInfo(out, r);
        if (!r.error.empty()) {
            out.error = r.error;
            out.timeout = util::icontains(r.error, "timeout");
        } else if (r.status >= 200 && r.status < 300 && !looksBlocked(r)) {
            Document doc;
            if (doc.parse(r.body)) {
                ddgParseWeb(doc, out);
                if (out.web.empty()) genericWeb(doc, r.finalUrl, "duckduckgo.com", out.web);
            }
        }
    }
    if (out.web.empty()) {
        http::Request req;
        req.url = "https://lite.duckduckgo.com/lite/?q=" + q(query);
        req.headers["Referer"] = "https://lite.duckduckgo.com/";
        req.headers["Sec-Fetch-Site"] = "same-origin";
        req.timeoutMs = left();
        http::Response r = http::fetch(req);
        if (r.error.empty()) fillInfo(out, r);
        if (!r.error.empty()) {
            if (out.error.empty()) { out.error = r.error; out.timeout = util::icontains(r.error, "timeout"); }
        } else if (r.status >= 200 && r.status < 300 && !looksBlocked(r)) {
            Document doc;
            if (doc.parse(r.body)) ddgParseLite(doc, out);
        }
    }
    if (out.web.empty()) {
        if (out.timeout) {
            out.error = out.error.empty() ? "timeout" : out.error;
        } else if (out.error.empty()) {
            out.blocked = true;
            out.error = "blocked page";
        }
    } else {
        out.ok = true;
        out.error.clear();
        out.timeout = false;
        out.blocked = false;
    }
    return out;
}

static Outcome ddgCustom(Section s, const std::string& query, int timeoutMs) {
    if (s == Section::Web) return ddgWeb(query, timeoutMs);
    Outcome out;
    http::Request lite;
    lite.url = s == Section::Images
                   ? "https://duckduckgo.com/?q=" + q(query) + "&iax=images&ia=images"
                   : "https://duckduckgo.com/?q=" + q(query) + "&iax=videos&ia=videos";
    lite.timeoutMs = timeoutMs;
    http::Response first = http::fetch(lite);
    fillInfo(out, first);
    if (first.status != 200 || first.error.size()) {
        out.error = first.error.empty() ? "ddg: first request failed" : first.error;
        out.blocked = looksBlocked(first);
        return out;
    }
    std::string vqd;
    {
        static const char* const marks[] = {"vqd=\"", "vqd=", "vqd': '"};
        for (const char* m : marks) {
            size_t pos = first.body.find(m);
            if (pos == std::string::npos) continue;
            size_t start = pos + strlen(m);
            size_t end = start;
            const char* stop = strchr(m, '"') ? "\"" : (strchr(m, '\'') ? "'" : "&\"'<");
            while (end < first.body.size() && !strchr(stop, first.body[end])) end++;
            vqd = first.body.substr(start, end - start);
            if (vqd.size() >= 10) break;
            vqd.clear();
        }
    }
    if (vqd.empty()) { out.error = "ddg: no vqd token"; return out; }
    http::Request js;
    js.url = std::string(s == Section::Images ? "https://duckduckgo.com/i.js"
                                              : "https://duckduckgo.com/v.js") +
             "?l=us-en&o=json&q=" + q(query) + "&vqd=" + util::percentEncode(vqd, false) +
             "&f=,,,&p=1";
    js.headers["Referer"] = "https://duckduckgo.com/";
    js.timeoutMs = timeoutMs;
    http::Response r = http::fetch(js);
    if (r.status != 200 || r.error.size() || r.body.empty()) {
        out.error = r.error.empty() ? "ddg: js request failed" : r.error;
        return out;
    }
    fillInfo(out, r);
    auto jv = json::parse(r.body);
    if (!jv) { out.error = "ddg: bad json"; return out; }
    const json::Value* results = (*jv)("results");
    if (!results || !results->isArray()) { out.error = "ddg: no results"; return out; }
    for (size_t i = 0; i < results->size(); i++) {
        const json::Value* it = results->at(i);
        if (!it) continue;
        auto str = [&](const char* k) -> std::string {
            const json::Value* v = (*it)(k);
            return v ? v->asString() : "";
        };
        if (s == Section::Images) {
            ImageResult im;
            im.title = util::utf8Truncate(str("title"), 200);
            im.imageUrl = str("image");
            im.thumbUrl = str("thumbnail");
            if (im.thumbUrl.empty()) im.thumbUrl = im.imageUrl;
            im.pageUrl = str("url");
            im.width = (int)strtol(str("width").c_str(), nullptr, 10);
            im.height = (int)strtol(str("height").c_str(), nullptr, 10);
            if (!im.imageUrl.empty()) out.images.push_back(std::move(im));
        } else {
            VideoResult v;
            v.title = util::utf8Truncate(str("title"), 200);
            v.pageUrl = str("content");
            if (v.pageUrl.empty()) v.pageUrl = str("url");
            const json::Value* imgs = (*it)("images");
            if (imgs) {
                for (const char* k : {"large", "medium", "motion", "small"}) {
                    const json::Value* im = (*imgs)(k);
                    if (im && !im->asString().empty()) { v.thumbUrl = im->asString(); break; }
                }
            }
            v.duration = str("duration");
            v.source = str("publisher");
            v.snippet = util::utf8Truncate(str("description"), 300);
            if (!v.pageUrl.empty()) out.videos.push_back(std::move(v));
        }
        if (out.count() >= 40) break;
    }
    if (out.count()) out.ok = true;
    return out;
}


static std::string braveUrl(Section s, const std::string& query) {
    switch (s) {
        case Section::Web: return "https://search.brave.com/search?q=" + q(query) + "&source=web";
        case Section::Images: return "https://search.brave.com/images?q=" + q(query) + "&source=web";
        case Section::Videos: return "https://search.brave.com/videos?q=" + q(query) + "&source=web";
    }
    return "";
}

static void braveParse(Section s, const Document& doc, const http::Response& resp,
                       const std::string& base, Outcome& out) {
    (void)resp;
    if (s == Section::Web) {
        std::vector<WebResult> parts;
        for (Node* sn : doc.root.select("div", "snippet")) {
            const std::string* dt = sn->attr("data-type");
            if (dt && *dt != "web") continue;
            if (sn->hasClass("ad") || sn->hasClass("result--ad")) continue;
            Node* a = sn->selectFirst("a");
            if (!a) continue;
            std::string href = unwrapRedirect(absolutize(base, attrOf(a, "href")));
            if (href.rfind("http", 0) != 0) continue;
            Node* titleNode = sn->selectFirst("div", "title");
            std::string title;
            if (titleNode) {
                title = attrOf(titleNode, "title");
                if (title.empty()) title = textOf(titleNode);
            }
            if (title.empty()) title = textOf(a);
            if (title.empty()) continue;
            WebResult r;
            r.title = title;
            r.url = href;
            if (Node* cite = sn->selectFirst("cite"))
                r.displayUrl = util::utf8Truncate(textOf(cite), 200);
            if (r.displayUrl.empty()) r.displayUrl = url::breadcrumb(href);
            if (Node* gs = sn->selectFirst("div", "generic-snippet")) {
                if (Node* c = gs->selectFirst("div", "content")) r.snippet = textOf(c);
                if (r.snippet.empty()) r.snippet = textOf(gs);
            }
            if (r.snippet.empty())
                if (Node* d = sn->selectFirst("div", "snippet-description"))
                    r.snippet = util::utf8Truncate(textOf(d), 320);
            r.snippet = util::utf8Truncate(r.snippet, 320);
            out.web.push_back(std::move(r));
            if (out.web.size() >= 30) break;
        }
        if (out.web.empty())
            for (Node* sn : doc.root.select("div", "snippet")) {
                if (sn->hasClass("ad") || sn->hasClass("result--ad")) continue;
                if (Node* a = sn->selectFirst("a", "result-header")) {
                    WebResult r;
                    r.url = unwrapRedirect(absolutize(base, attrOf(a, "href")));
                    r.title = textOf(sn->selectFirst("div", "title"));
                    if (r.title.empty()) r.title = textOf(a);
                    r.displayUrl = url::breadcrumb(r.url);
                    if (Node* d = sn->selectFirst("div", "snippet-description")) r.snippet = util::utf8Truncate(textOf(d), 320);
                    if (Node* d2 = sn->selectFirst("div", "description")) r.snippet = util::utf8Truncate(textOf(d2), 320);
                    if (!r.title.empty() && !r.url.empty()) out.web.push_back(std::move(r));
                }
            }
    } else if (s == Section::Images) {
        {
            const std::string& body = resp.body;
            size_t pos = 0;
            while (out.images.size() < 40) {
                size_t tb = body.find("thumbnail:{", pos);
                if (tb == std::string::npos) break;
                pos = tb + 11;
                size_t zone = tb + 1200;
                auto field = [&](const char* name, size_t from) -> std::string {
                    std::string pat = std::string(name) + ":\"";
                    size_t f = body.find(pat, from);
                    if (f == std::string::npos || f > zone) return "";
                    size_t fs = f + pat.size(), fe = body.find('"', fs);
                    if (fe == std::string::npos || fe > fs + 1500) return "";
                    return body.substr(fs, fe - fs);
                };
                std::string orig = field("original", tb);
                if (orig.rfind("http", 0) != 0) continue;
                std::string thumb = field("src", tb);
                if (thumb.empty()) thumb = field("resized", tb);
                int w = 0, h = 0;
                size_t fh = body.find("height:", tb);
                if (fh != std::string::npos && fh < zone) h = atoi(body.c_str() + fh + 7);
                size_t fw = body.find("width:", tb);
                if (fw != std::string::npos && fw < zone) w = atoi(body.c_str() + fw + 6);
                size_t t = body.rfind("title:\"", tb);
                size_t u = body.rfind("url:\"", tb);
                if (t == std::string::npos || u == std::string::npos || u < t || t + 1200 < tb)
                    continue;
                size_t ts = t + 7, te = body.find('"', ts);
                size_t us = u + 5, ue = body.find('"', us);
                if (te == std::string::npos || ue == std::string::npos) continue;
                std::string title = body.substr(ts, te - ts);
                std::string page = body.substr(us, ue - us);
                if (isBraveCloak(page)) page = resolveBraveCloak(page);
                if (page.rfind("http", 0) != 0) continue;
                ImageResult r;
                r.title = util::utf8Truncate(html::decodeEntities(title), 200);
                r.pageUrl = page;
                r.imageUrl = orig;
                r.thumbUrl = thumb.empty() ? orig : thumb;
                r.width = w;
                r.height = h;
                out.images.push_back(std::move(r));
            }
        }
        if (out.images.empty())
            for (Node* a : doc.root.select("a")) {
                Node* img = a->selectFirst("img");
                if (!img) continue;
                std::string href = unwrapRedirect(absolutize(base, attrOf(a, "href")));
                std::string src = attrOf(img, "src");
                if (src.empty()) src = attrOf(img, "data-src");
                if (src.empty()) continue;
                ImageResult r;
                r.title = util::utf8Truncate(textOf(img), 200);
                r.pageUrl = href;
                r.thumbUrl = src;
                r.imageUrl = src;
                if (!r.title.empty() && !r.thumbUrl.empty())
                    out.images.push_back(std::move(r));
                if (out.images.size() >= 40) return;
            }
    } else {
        for (Node* sn : doc.root.select("div", "snippet")) {
            Node* a = sn->selectFirst("a", "thumbnail");
            if (!a) a = sn->selectFirst("a");
            if (!a) continue;
            VideoResult v;
            v.pageUrl = unwrapRedirect(absolutize(base, attrOf(a, "href")));
            v.thumbUrl = absolutize(base, attrOf(a->selectFirst("img"), "src"));
            if (v.thumbUrl.empty()) v.thumbUrl = absolutize(base, attrOf(a->selectFirst("img"), "data-src"));
            v.title = textOf(sn->selectFirst("div", "title"));
            v.duration = textOf(sn->selectFirst("div", "duration"));
            v.snippet = util::utf8Truncate(textOf(sn->selectFirst("div", "description")), 300);
            if (Node* site = sn->selectFirst("span", "site")) v.source = textOf(site);
            if (v.source.empty() && sn->selectFirst("div", "site-name-content"))
                v.source = textOf(sn->selectFirst("div", "site-name-content"));
            if (!v.title.empty() && !v.pageUrl.empty()) out.videos.push_back(std::move(v));
        }
    }
}


static std::string startpageUrl(Section s, const std::string& query) {
    switch (s) {
        case Section::Web: return "https://www.startpage.com/sp/search?query=" + q(query) + "&cat=web&language=english";
        case Section::Images: return "https://www.startpage.com/sp/search?query=" + q(query) + "&cat=pics&language=english";
        case Section::Videos: return "https://www.startpage.com/sp/search?query=" + q(query) + "&cat=video&language=english";
    }
    return "";
}

static void startpageParse(Section s, const Document& doc, const http::Response&, const std::string& base,
                           Outcome& out) {
    if (s == Section::Web) {
        for (Node* a : doc.root.select("a", "result-title")) {
            std::string href = attrOf(a, "href");
            if (href.empty() || href.rfind("http", 0) != 0) continue;
            WebResult r;
            r.url = unwrapRedirect(absolutize(base, href));
            r.title = textOf(a->selectFirst("h2"));
            if (r.title.empty()) r.title = textOf(a);
            r.displayUrl = url::breadcrumb(r.url);
            Node* card = a->closest("div", "result");
            if (card) {
                if (Node* d = card->selectFirst("p", "description")) r.snippet = util::utf8Truncate(textOf(d), 320);
                if (Node* u = card->selectFirst("div", "wgl-display-url")) r.displayUrl = textOf(u);
                if (Node* u2 = card->selectFirst("span", "wgl-display-url")) r.displayUrl = textOf(u2);
            }
            if (!r.title.empty() && !r.url.empty()) out.web.push_back(std::move(r));
        }
        if (out.web.empty())
            for (Node* a : doc.root.select("a", "w-gl__result-title")) {
                WebResult r;
                r.url = unwrapRedirect(absolutize(base, attrOf(a, "href")));
                r.title = textOf(a);
                r.displayUrl = url::breadcrumb(r.url);
                Node* card = a->closest("div", "w-gl__result");
                if (card) {
                    if (Node* d = card->selectFirst("p", "w-gl__description")) r.snippet = util::utf8Truncate(textOf(d), 320);
                    if (Node* u = card->selectFirst("span", "w-gl__url")) r.displayUrl = textOf(u);
                }
                if (!r.title.empty() && !r.url.empty()) out.web.push_back(std::move(r));
            }
        if (out.web.empty())
            for (Node* h : doc.root.select("h2")) {
                Node* a = h->selectFirst("a");
                if (!a) continue;
                WebResult r;
                r.url = unwrapRedirect(absolutize(base, attrOf(a, "href")));
                r.title = textOf(a);
                r.displayUrl = url::breadcrumb(r.url);
                if (!r.title.empty() && !r.url.empty()) out.web.push_back(std::move(r));
            }
    } else if (s == Section::Images) {
        for (Node* a : doc.root.select("a", "image-container")) {
            Node* img = a->selectFirst("img");
            if (!img) continue;
            ImageResult r;
            r.pageUrl = unwrapRedirect(absolutize(base, attrOf(a, "href")));
            r.thumbUrl = absolutize(base, attrOf(img, "src"));
            if (r.thumbUrl.empty()) r.thumbUrl = absolutize(base, attrOf(img, "data-src"));
            r.imageUrl = attrOf(a, "data-url");
            if (r.imageUrl.empty()) r.imageUrl = r.thumbUrl;
            r.title = util::utf8Truncate(attrOf(img, "title").empty() ? textOf(img) : attrOf(img, "title"), 200);
            if (!r.thumbUrl.empty()) out.images.push_back(std::move(r));
            if (out.images.size() >= 40) return;
        }
    } else {
        for (Node* a : doc.root.select("a", "video-container")) {
            Node* img = a->selectFirst("img");
            if (!img) continue;
            VideoResult v;
            v.pageUrl = unwrapRedirect(absolutize(base, attrOf(a, "href")));
            v.thumbUrl = absolutize(base, attrOf(img, "src"));
            if (v.thumbUrl.empty()) v.thumbUrl = absolutize(base, attrOf(img, "data-src"));
            v.title = util::utf8Truncate(attrOf(a, "title").empty() ? textOf(a) : attrOf(a, "title"), 200);
            v.duration = textOf(a->selectFirst("div", "duration"));
            if (!v.title.empty() && !v.pageUrl.empty()) out.videos.push_back(std::move(v));
        }
    }
}

static Outcome startpageCustom(Section s, const std::string& query, int timeoutMs) {
    int64_t start = util::steadyMs();
    auto left = [&]() {
        if (timeoutMs < 0) return 12000;
        int64_t l = timeoutMs - (util::steadyMs() - start);
        return (int)(l < 150 ? 150 : l);
    };
    std::string url = startpageUrl(s, query);
    http::Response r;
    bool walled = false;
    for (int attempt = 0; attempt < 2; attempt++) {
        http::Request req;
        req.url = url;
        req.timeoutMs = left();
        r = http::fetch(req);
        if (r.error.empty() && r.status == 200 && !looksBlocked(r)) break;
        walled = true;
    }
    Outcome out;
    fillInfo(out, r);
    if (!r.error.empty()) {
        out.error = r.error;
        out.timeout = util::icontains(r.error, "timeout");
        return out;
    }
    if (r.status != 200) { out.error = "http status " + std::to_string(r.status); out.blocked = true; return out; }
    Document doc;
    if (!doc.parse(r.body)) { out.error = "html parse failed"; return out; }
    std::string base = r.finalUrl.empty() ? url : r.finalUrl;
    startpageParse(s, doc, r, base, out);
    if (s == Section::Web && out.web.empty()) genericWeb(doc, base, "startpage.com", out.web);
    if (s == Section::Images && out.images.empty()) genericImages(doc, base, "startpage.com", out.images);
    if (s == Section::Videos && out.videos.empty()) genericVideos(doc, base, out.videos);
    if (out.count() > 0) { out.ok = true; return out; }
    if (walled || looksBlocked(r)) { out.blocked = true; out.error = "blocked page"; return out; }
    out.error = "no results parsed";
    return out;
}


static std::string mojeekUrl(Section s, const std::string& query) {
    switch (s) {
        case Section::Web: return "https://www.mojeek.com/search?q=" + q(query);
        case Section::Images: return "https://www.mojeek.com/search?q=" + q(query) + "&fmt=images";
        case Section::Videos: return "https://www.mojeek.com/search?q=" + q(query) + "&fmt=videos";
    }
    return "";
}

static void mojeekParse(Section s, const Document& doc, const http::Response&, const std::string& base,
                        Outcome& out) {
    if (s == Section::Web) {
        for (Node* li : doc.root.select("li")) {
            if (!li->hasClass("result")) continue;
            Node* a = li->selectFirst("a");
            if (!a) continue;
            WebResult r;
            r.url = unwrapRedirect(absolutize(base, attrOf(a, "href")));
            r.title = textOf(a);
            r.displayUrl = url::breadcrumb(r.url);
            if (Node* p = li->selectFirst("p", "s")) r.snippet = util::utf8Truncate(textOf(p), 320);
            if (!r.title.empty() && !r.url.empty()) out.web.push_back(std::move(r));
        }
        if (out.web.empty())
            for (Node* a : doc.root.select("a", "title")) {
                WebResult r;
                r.url = unwrapRedirect(absolutize(base, attrOf(a, "href")));
                r.title = textOf(a);
                r.displayUrl = url::breadcrumb(r.url);
                Node* p = a->closest("li") ? a->closest("li")->selectFirst("p") : nullptr;
                if (p) r.snippet = util::utf8Truncate(textOf(p), 320);
                if (!r.title.empty() && !r.url.empty()) out.web.push_back(std::move(r));
            }
    } else if (s == Section::Images) {
        for (Node* img : doc.root.select("img")) {
            std::string src = attrOf(img, "src");
            if (src.empty()) src = attrOf(img, "data-src");
            if (src.empty()) continue;
            ImageResult r;
            r.thumbUrl = r.imageUrl = absolutize(base, src);
            r.title = util::utf8Truncate(textOf(img), 200);
            if (Node* a = img->closest("a")) r.pageUrl = unwrapRedirect(absolutize(base, attrOf(a, "href")));
            if (!r.thumbUrl.empty() && !r.title.empty()) out.images.push_back(std::move(r));
            if (out.images.size() >= 40) return;
        }
    } else {
        genericVideos(doc, base, out.videos);
    }
}


static std::string ecosiaUrl(Section s, const std::string& query) {
    switch (s) {
        case Section::Web: return "https://www.ecosia.org/search?q=" + q(query);
        case Section::Images: return "https://www.ecosia.org/images?q=" + q(query);
        case Section::Videos: return "https://www.ecosia.org/videos?q=" + q(query);
    }
    return "";
}

static void ecosiaParse(Section s, const Document& doc, const http::Response&, const std::string& base,
                        Outcome& out) {
    if (s == Section::Web) {
        for (Node* res : doc.root.select("article")) {
            if (!res->hasClass("result")) continue;
            if (res->hasClass("ad")) continue;
            Node* a = res->selectFirst("a");
            if (!a) continue;
            WebResult r;
            r.url = unwrapRedirect(absolutize(base, attrOf(a, "href")));
            r.title = textOf(res->selectFirst("div", "result__title"));
            if (r.title.empty()) r.title = textOf(a);
            r.displayUrl = url::breadcrumb(r.url);
            if (Node* d = res->selectFirst("p", "result__description")) r.snippet = util::utf8Truncate(textOf(d), 320);
            if (Node* d2 = res->selectFirst("div", "result__description")) r.snippet = util::utf8Truncate(textOf(d2), 320);
            if (!r.title.empty() && !r.url.empty()) out.web.push_back(std::move(r));
        }
        if (out.web.empty())
            for (Node* res : doc.root.select("div", "result")) {
                Node* a = res->selectFirst("a", "result__link");
                if (!a) a = res->selectFirst("a");
                if (!a) continue;
                WebResult r;
                r.url = unwrapRedirect(absolutize(base, attrOf(a, "href")));
                r.title = textOf(res->selectFirst("h2"));
                if (r.title.empty()) r.title = textOf(a);
                r.displayUrl = url::breadcrumb(r.url);
                if (!r.title.empty() && !r.url.empty()) out.web.push_back(std::move(r));
            }
    } else if (s == Section::Images) {
        for (Node* a : doc.root.select("a", "image-result")) {
            Node* img = a->selectFirst("img");
            if (!img) continue;
            ImageResult r;
            r.pageUrl = unwrapRedirect(absolutize(base, attrOf(a, "href")));
            std::string src = attrOf(img, "src");
            if (src.empty()) src = attrOf(img, "data-src");
            r.thumbUrl = absolutize(base, src);
            r.imageUrl = attrOf(a, "data-image");
            if (r.imageUrl.empty()) r.imageUrl = r.thumbUrl;
            r.title = util::utf8Truncate(attrOf(img, "alt"), 200);
            if (!r.thumbUrl.empty()) out.images.push_back(std::move(r));
            if (out.images.size() >= 40) return;
        }
        if (out.images.empty()) genericImages(doc, base, "ecosia.org", out.images);
    } else {
        for (Node* res : doc.root.select("div", "video-result")) {
            Node* a = res->selectFirst("a");
            if (!a) continue;
            VideoResult v;
            v.pageUrl = unwrapRedirect(absolutize(base, attrOf(a, "href")));
            v.thumbUrl = absolutize(base, attrOf(res->selectFirst("img"), "src"));
            v.title = textOf(res->selectFirst("h2"));
            if (v.title.empty()) v.title = util::utf8Truncate(textOf(a), 200);
            if (!v.title.empty() && !v.pageUrl.empty()) out.videos.push_back(std::move(v));
        }
        if (out.videos.empty()) genericVideos(doc, base, out.videos);
    }
}


static std::string yahooUrl(Section s, const std::string& query) {
    switch (s) {
        case Section::Web: return "https://search.yahoo.com/search?p=" + q(query) + "&ei=UTF-8&fp=1";
        case Section::Images: return "https://images.search.yahoo.com/search/images?p=" + q(query) + "&ei=UTF-8";
        case Section::Videos: return "https://video.search.yahoo.com/search/video?p=" + q(query) + "&ei=UTF-8";
    }
    return "";
}

static void yahooParse(Section s, const Document& doc, const http::Response&, const std::string& base,
                       Outcome& out) {
    if (s == Section::Web) {
        for (Node* ct : doc.root.select("div", "compTitle")) {
            Node* a = ct->selectFirst("a");
            if (!a) continue;
            std::string href = unwrapRedirect(absolutize(base, attrOf(a, "href")));
            if (href.empty() || href.rfind("http", 0) != 0) continue;
            if (ct->hasClass("ad")) continue;
            WebResult r;
            r.url = href;
            if (Node* h3 = a->selectFirst("h3")) r.title = textOf(h3);
            if (r.title.empty()) r.title = textOf(a->selectFirst("span"));
            if (r.title.empty()) r.title = textOf(a);
            r.displayUrl = url::breadcrumb(r.url);
            Node* card = ct->closest("li");
            if (!card) card = ct->parent;
            if (card)
                if (Node* t = card->selectFirst("div", "compText"))
                    if (Node* p = t->selectFirst("p")) r.snippet = util::utf8Truncate(textOf(p), 320);
            if (!r.title.empty() && !r.url.empty()) out.web.push_back(std::move(r));
        }
        if (out.web.empty())
            for (Node* h : doc.root.select("h3", "title")) {
                Node* a = h->selectFirst("a");
                if (!a) a = h->closest("a");
                if (!a) continue;
                std::string href = unwrapRedirect(absolutize(base, attrOf(a, "href")));
                if (href.empty() || href.rfind("http", 0) != 0) continue;
                WebResult r;
                r.url = href;
                r.title = textOf(h);
                if (r.title.empty()) r.title = textOf(a);
                r.displayUrl = url::breadcrumb(r.url);
                Node* card = a->closest("li");
                if (!card) card = a->closest("div", "algo");
                if (card) {
                    if (Node* p = card->selectFirst("div", "compText")) r.snippet = util::utf8Truncate(textOf(p), 320);
                    if (Node* p2 = card->selectFirst("p")) r.snippet = util::utf8Truncate(textOf(p2), 320);
                }
                if (!r.title.empty() && !r.url.empty()) out.web.push_back(std::move(r));
            }
        if (out.web.empty())
            for (Node* div : doc.root.select("div", "algo")) {
                Node* a = div->selectFirst("a");
                if (!a) continue;
                WebResult r;
                r.url = unwrapRedirect(absolutize(base, attrOf(a, "href")));
                r.title = textOf(a);
                r.displayUrl = url::breadcrumb(r.url);
                if (Node* p = div->selectFirst("div", "compText")) r.snippet = util::utf8Truncate(textOf(p), 320);
                if (Node* p2 = div->selectFirst("p")) r.snippet = util::utf8Truncate(textOf(p2), 320);
                if (!r.title.empty() && !r.url.empty()) out.web.push_back(std::move(r));
            }
    } else if (s == Section::Images) {
        for (Node* li : doc.root.select("li")) {
            if (!li->hasClass("tile")) continue;
            Node* a = li->selectFirst("a");
            if (!a) continue;
            ImageResult r;
            r.imageUrl = unwrapRedirect(absolutize(base, attrOf(a, "data-origurl")));
            r.pageUrl = unwrapRedirect(absolutize(base, attrOf(a, "data-referenceurl")));
            Node* img = a->selectFirst("img");
            std::string src = attrOf(img, "src");
            if (src.empty()) src = attrOf(img, "data-src");
            r.thumbUrl = absolutize(base, src);
            if (r.imageUrl.empty() && !r.thumbUrl.empty()) {
                auto t = url::getParam(attrOf(a, "href"), "imgurl");
                if (t) r.imageUrl = *t;
            }
            r.title = textOf(li->selectFirst("p", "tile-title"));
            if (r.title.empty()) r.title = util::utf8Truncate(attrOf(img, "title"), 200);
            std::string dims = textOf(li->selectFirst("p", "tile-more-detail"));
            if (!dims.empty()) {
                int w = 0, h = 0;
                char x = 0;
                if (sscanf(dims.c_str(), "%d%c%d", &w, &x, &h) == 3 && x == 'x') {
                    r.width = w;
                    r.height = h;
                }
            }
            if (!r.thumbUrl.empty() && !r.imageUrl.empty()) out.images.push_back(std::move(r));
            if (out.images.size() >= 40) return;
        }
        if (out.images.empty()) {
            for (Node* a : doc.root.select("a")) {
                Node* img = a->selectFirst("img");
                if (!img) continue;
                std::string src = attrOf(img, "src");
                if (src.empty()) src = attrOf(img, "data-src");
                if (src.empty()) continue;
                ImageResult r;
                r.pageUrl = unwrapRedirect(absolutize(base, attrOf(a, "href")));
                r.thumbUrl = absolutize(base, src);
                r.imageUrl = unwrapRedirect(absolutize(base, attrOf(a, "data-origurl")));
                if (r.imageUrl.empty()) r.imageUrl = r.thumbUrl;
                r.title = util::utf8Truncate(attrOf(img, "alt"), 200);
                if (!r.thumbUrl.empty()) out.images.push_back(std::move(r));
                if (out.images.size() >= 40) return;
            }
        }
    } else {
        for (Node* li : doc.root.select("li")) {
            if (!li->hasClass("tile")) continue;
            Node* a = li->selectFirst("a");
            if (!a) continue;
            VideoResult v;
            v.pageUrl = unwrapRedirect(absolutize(base, attrOf(a, "data-referenceurl")));
            if (v.pageUrl.empty()) v.pageUrl = unwrapRedirect(absolutize(base, attrOf(a, "href")));
            v.thumbUrl = absolutize(base, attrOf(li->selectFirst("img"), "src"));
            v.title = textOf(li->selectFirst("p", "tile-title"));
            if (v.title.empty()) v.title = util::utf8Truncate(attrOf(li->selectFirst("img"), "title"), 200);
            v.duration = textOf(li->selectFirst("p", "time"));
            if (v.duration.empty())
                for (Node* p : li->select("p"))
                    if (p->hasClass("time")) { v.duration = textOf(p); break; }
            if (Node* d = li->selectFirst("p", "tile-domain")) v.source = textOf(d);
            if (Node* d2 = li->selectFirst("p", "tile-description")) v.snippet = util::utf8Truncate(textOf(d2), 300);
            if (!v.title.empty() && !v.pageUrl.empty()) out.videos.push_back(std::move(v));
        }
    }
}


static std::string googleUrl(Section s, const std::string& query) {
    const char* cookie =
        "SOCS=CAESHAgBEhJnd3NfMjAyMzA4MTAtMF9SQzIaAmVuIAEaBgiA_LyaBg; CONSENT=YES+cb";
    (void)cookie;
    switch (s) {
        case Section::Web: return "https://www.google.com/search?q=" + q(query) + "&num=20&hl=en&gl=us";
        case Section::Images: return "https://www.google.com/search?q=" + q(query) + "&udm=2&hl=en&gl=us";
        case Section::Videos: return "https://www.google.com/search?q=" + q(query) + "&tbm=vid&hl=en&gl=us";
    }
    return "";
}

static void googleHeaders(http::Request& r) {
    r.headers["Cookie"] = "SOCS=CAESHAgBEhJnd3NfMjAyMzA4MTAtMF9SQzIaAmVuIAEaBgiA_LyaBg; CONSENT=YES+cb";
    r.headers["Sec-Fetch-Dest"] = "document";
    r.headers["Sec-Fetch-Mode"] = "navigate";
    r.headers["Sec-Fetch-Site"] = "none";
}

static void googleParse(Section s, const Document& doc, const http::Response&, const std::string& base,
                        Outcome& out) {
    if (s == Section::Web) {
        for (Node* h3 : doc.root.select("h3")) {
            Node* a = h3->closest("a");
            if (!a && h3->parent) a = h3->parent->selectFirst("a");
            if (!a) continue;
            std::string href = unwrapRedirect(absolutize(base, attrOf(a, "href")));
            if (href.rfind("http", 0) != 0) continue;
            WebResult r;
            r.url = href;
            r.title = textOf(h3);
            r.displayUrl = url::breadcrumb(r.url);
            if (r.title.empty() || isJunkLink(r.url, "google.com")) continue;
            Node* wrap = h3->closest("div", "g");
            if (!wrap) wrap = h3->closest("div", "MjjYud");
            if (!wrap && h3->parent && h3->parent->parent) wrap = h3->parent->parent;
            if (wrap)
                if (Node* d = wrap->selectFirst("div", "VwiC3b"))
                    r.snippet = util::utf8Truncate(textOf(d), 320);
            out.web.push_back(std::move(r));
            if (out.web.size() >= 30) break;
        }
        if (out.web.empty()) {
            for (Node* div : doc.root.select("div", "ezO2md")) {
                Node* a = div->selectFirst("a");
                if (!a) continue;
                std::string href = unwrapRedirect(absolutize(base, attrOf(a, "href")));
                WebResult r;
                r.url = href;
                r.title = textOf(a);
                r.displayUrl = url::breadcrumb(href);
                if (Node* d = div->selectFirst("div", "BNeawe")) r.snippet = util::utf8Truncate(textOf(d), 320);
                if (!r.title.empty() && !isJunkLink(r.url, "google.com")) out.web.push_back(std::move(r));
            }
        }
        if (out.web.empty()) genericWeb(doc, base, "google.com", out.web);
    } else if (s == Section::Images) {
        for (Node* a : doc.root.select("a")) {
            Node* img = a->selectFirst("img");
            if (!img) continue;
            std::string src = attrOf(img, "src");
            if (src.empty()) src = attrOf(img, "data-src");
            if (src.empty() || src.rfind("data:", 0) == 0) continue;
            ImageResult r;
            r.pageUrl = unwrapRedirect(absolutize(base, attrOf(a, "href")));
            r.thumbUrl = absolutize(base, src);
            r.imageUrl = r.thumbUrl;
            r.title = util::utf8Truncate(attrOf(img, "alt"), 200);
            if (r.title.empty()) continue;
            if (!r.thumbUrl.empty()) out.images.push_back(std::move(r));
            if (out.images.size() >= 40) return;
        }
    } else {
        for (Node* a : doc.root.select("a")) {
            Node* img = a->selectFirst("img");
            if (!img) continue;
            std::string href = unwrapRedirect(absolutize(base, attrOf(a, "href")));
            auto p = url::parse(href);
            if (!p) continue;
            static const char* const vh[] = {"youtube.com", "youtu.be", "vimeo.com", "dailymotion.com"};
            bool isVideo = false;
            for (const char* h : vh) if (p->host.find(h) != std::string::npos) { isVideo = true; break; }
            if (!isVideo && !util::icontains(attrOf(a, "href"), "tbm=vid")) continue;
            VideoResult v;
            v.pageUrl = href;
            v.thumbUrl = absolutize(base, attrOf(img, "src"));
            v.title = util::utf8Truncate(attrOf(img, "alt").empty() ? textOf(a) : attrOf(img, "alt"), 200);
            v.source = p->host;
            if (!v.title.empty()) out.videos.push_back(std::move(v));
            if (out.videos.size() >= 30) return;
        }
        if (out.videos.empty()) genericVideos(doc, base, out.videos);
    }
}


static std::string bingUrl(Section s, const std::string& query) {
    switch (s) {
        case Section::Web:
            return "https://www.bing.com/search?q=" + q(query) + "&mkt=en-US&setlang=en-US&cc=US&count=20";
        case Section::Images:
            return "https://www.bing.com/images/search?q=" + q(query) + "&mkt=en-US&setlang=en-US&cc=US&count=40&form=HDRSC2";
        case Section::Videos:
            return "https://www.bing.com/videos/search?q=" + q(query) + "&mkt=en-US&setlang=en-US&cc=US&form=HDRSC3";
    }
    return "";
}

static void bingHeaders(http::Request& r) {
    r.headers["Accept-Language"] = "en-US,en;q=0.9";
    r.headers["Cookie"] = "_EDGE_CD=m=en-us; SRCHHPGUSR=SRCHLANG=en; "
                         "_EDGE_S=mkt=en-us&ui=en-us";
}

static void bingParse(Section s, const Document& doc, const http::Response&, const std::string& base,
                      Outcome& out) {
    if (s == Section::Web) {
        for (Node* li : doc.root.select("li", "b_algo")) {
            Node* h2 = li->selectFirst("h2");
            Node* a = h2 ? h2->selectFirst("a") : nullptr;
            if (!a) a = li->selectFirst("a");
            if (!a) continue;
            WebResult r;
            r.url = unwrapRedirect(absolutize(base, attrOf(a, "href")));
            r.title = textOf(a);
            r.displayUrl = url::breadcrumb(r.url);
            if (Node* c = li->selectFirst("cite")) r.displayUrl = textOf(c);
            if (Node* p = li->selectFirst("p", "b_lineclamp2")) r.snippet = util::utf8Truncate(textOf(p), 320);
            if (r.snippet.empty())
                if (Node* cap = li->selectFirst("div", "b_caption"))
                    if (Node* p2 = cap->selectFirst("p")) r.snippet = util::utf8Truncate(textOf(p2), 320);
            if (!r.title.empty() && !r.url.empty()) out.web.push_back(std::move(r));
        }
    } else if (s == Section::Images) {
        for (Node* a : doc.root.select("a", "iusc")) {
            std::string m = html::decodeEntities(attrOf(a, "m"));
            auto jv = json::parse(m);
            if (!jv) continue;
            auto str = [&](const char* k) -> std::string {
                const json::Value* v = (*jv)(k);
                return v ? v->asString() : "";
            };
            ImageResult r;
            r.title = util::utf8Truncate(str("t"), 200);
            r.imageUrl = str("murl");
            r.pageUrl = str("purl");
            r.thumbUrl = str("turl");
            if (r.thumbUrl.empty()) {
                Node* img = a->selectFirst("img");
                r.thumbUrl = absolutize(base, attrOf(img, "src"));
                if (r.thumbUrl.empty()) r.thumbUrl = absolutize(base, attrOf(img, "data-src"));
            }
            if (!r.imageUrl.empty() || !r.thumbUrl.empty()) out.images.push_back(std::move(r));
            if (out.images.size() >= 40) return;
        }
    } else {
        for (Node* card : doc.root.select("div", "mc_vtvc")) {
            VideoResult v;
            std::string mmeta = html::decodeEntities(attrOf(card, "mmeta"));
            auto jv = json::parse(mmeta);
            if (jv) {
                auto str = [&](const char* k) -> std::string {
                    const json::Value* x = (*jv)(k);
                    return x ? x->asString() : "";
                };
                v.pageUrl = str("murl");
                v.thumbUrl = str("turl");
            }
            if (v.pageUrl.empty()) {
                Node* con = card->selectFirst("div", "mc_vtvc_con_rc");
                v.pageUrl = unwrapRedirect(absolutize(base, attrOf(con, "ourl")));
            }
            if (v.title.empty()) v.title = util::utf8Truncate(attrOf(card->selectFirst("div", "mc_vtvc_title"), "title"), 200);
            if (v.title.empty()) v.title = textOf(card->selectFirst("div", "mc_vtvc_title"));
            if (v.duration.empty()) v.duration = textOf(card->selectFirst("div", "mc_bc_rc"));
            if (v.thumbUrl.empty()) {
                Node* thumb = card->selectFirst("div", "rms_iac");
                v.thumbUrl = absolutize(base, attrOf(thumb, "data-src"));
            }
            if (Node* row = card->selectFirst("span", "mc_vtvc_meta_row_channel"))
                v.source = textOf(row);
            if (v.source.empty())
                for (Node* meta : card->select("div", "mc_vtvc_meta_row")) {
                    std::string t = textOf(meta->selectFirst("span"));
                    if (!t.empty()) { v.source = t; break; }
                }
            if (!v.title.empty() && !v.pageUrl.empty()) out.videos.push_back(std::move(v));
            if (out.videos.size() >= 30) return;
        }
    }
}


static const Scraper kScrapers[] = {
    {"duckduckgo", nullptr, nullptr, ddgCustom},
    {"brave", braveUrl, braveParse, nullptr},
    {"startpage", startpageUrl, startpageParse, startpageCustom},
    {"mojeek", mojeekUrl, mojeekParse, nullptr},
    {"ecosia", ecosiaUrl, ecosiaParse, nullptr},
    {"yahoo", yahooUrl, yahooParse, nullptr},
    {"google", googleUrl, googleParse, nullptr},
    {"bing", bingUrl, bingParse, nullptr},
};

const std::vector<std::string>& engineIds() {
    static std::vector<std::string> ids = [] {
        std::vector<std::string> v;
        for (const auto& s : kScrapers) v.push_back(s.id);
        return v;
    }();
    return ids;
}

static void dumpResponse(const std::string& engine, const char* tag,
                         const http::Response& r) {
    const char* dir = getenv("APEX_DUMP_DIR");
    if (!dir || !*dir) return;
    static std::atomic<int> counter{0};
    char path[1024];
    snprintf(path, sizeof path, "%s/%s_%s_%d.html", dir, engine.c_str(), tag,
             counter.fetch_add(1));
    FILE* f = fopen(path, "wb");
    if (!f) return;
    fprintf(f, "<!-- apex dump engine=%s tag=%s url=%s status=%d error=%s elapsed=%lldms -->\n",
            engine.c_str(), tag, r.finalUrl.c_str(), r.status, r.error.c_str(),
            (long long)r.elapsedMs);
    fwrite(r.body.data(), 1, r.body.size(), f);
    fclose(f);
}

Outcome search(const std::string& engineId, Section s, const std::string& query, int timeoutMs) {
    const Scraper* sc = nullptr;
    for (const auto& cand : kScrapers)
        if (engineId == cand.id) { sc = &cand; break; }
    if (!sc) return failInfo("unknown engine: " + engineId);

    if (sc->custom) return sc->custom(s, query, timeoutMs);

    int64_t t0 = util::steadyMs();
    http::Request req;
    req.url = sc->urlFor(s, query);
    req.timeoutMs = timeoutMs;
    if (engineId == "google") googleHeaders(req);
    if (engineId == "bing") bingHeaders(req);
    http::Response r = http::fetch(req);
    dumpResponse(engineId, "first", r);
    Outcome out;
    fillInfo(out, r);
    if (r.error.size()) { out.error = r.error; out.timeout = util::icontains(r.error, "timeout"); return out; }
    int badStatus = (r.status != 200) ? r.status : 0;

    Document doc;
    bool parsed = doc.parse(r.body);
    std::string base = r.finalUrl.empty() ? req.url : r.finalUrl;
    if (parsed) sc->parse(s, doc, r, base, out);

    if (parsed) {
        if (s == Section::Web && out.web.empty()) genericWeb(doc, base, engineId, out.web);
        if (s == Section::Images && out.images.empty()) genericImages(doc, base, engineId, out.images);
        if (s == Section::Videos && out.videos.empty()) genericVideos(doc, base, out.videos);
    }

    if (out.count() == 0 && badStatus == 0 && !r.setCookies.empty()) {
        int left = timeoutMs < 0 ? -1 : (int)(timeoutMs - (util::steadyMs() - t0));
        if (left > 300 || left < 0) {
            http::Request req2 = req;
            req2.timeoutMs = left;
            http::Response r2 = http::fetch(req2);
            dumpResponse(engineId, "retry", r2);
            if (r2.error.empty() && r2.status == 200) {
                Document doc2;
                if (doc2.parse(r2.body)) {
                    std::string base2 = r2.finalUrl.empty() ? req.url : r2.finalUrl;
                    sc->parse(s, doc2, r2, base2, out);
                    if (out.web.empty() && out.images.empty() && out.videos.empty()) {
                        if (s == Section::Web) genericWeb(doc2, base2, engineId, out.web);
                        if (s == Section::Images) genericImages(doc2, base2, engineId, out.images);
                        if (s == Section::Videos) genericVideos(doc2, base2, out.videos);
                    }
                    fillInfo(out, r2);
                }
            }
        }
    }

    if (out.count() > 0) { out.ok = true; return out; }

    if (badStatus == 403 || badStatus == 429 || badStatus == 503 || (parsed && looksBlocked(r))) {
        out.blocked = true;
        out.error = badStatus ? ("blocked (http " + std::to_string(badStatus) + ")") : "blocked page";
        return out;
    }
    if (badStatus) { out.error = "http status " + std::to_string(badStatus); return out; }
    if (!parsed) { out.error = "html parse failed"; return out; }
    out.error = "no results parsed";
    return out;
}

Outcome parseCapture(const std::string& engineId, Section s, const std::string& body) {
    const Scraper* sc = nullptr;
    for (const auto& cand : kScrapers)
        if (engineId == cand.id) { sc = &cand; break; }
    Outcome out;
    if (!sc) { out.error = "unknown engine"; return out; }
    if (engineId == "duckduckgo" && s != Section::Web) {
        auto jv = json::parse(body);
        if (jv) {
            const json::Value* results = (*jv)("results");
            if (results && results->isArray())
                for (size_t i = 0; i < results->size(); i++) {
                    const json::Value* it = results->at(i);
                    if (!it) continue;
                    auto str = [&](const char* k) -> std::string {
                        const json::Value* v = (*it)(k);
                        return v ? v->asString() : "";
                    };
                    if (s == Section::Images) {
                        ImageResult im;
                        im.title = util::utf8Truncate(str("title"), 200);
                        im.imageUrl = str("image");
                        im.thumbUrl = str("thumbnail");
                        im.pageUrl = str("url");
                        if (!im.imageUrl.empty()) out.images.push_back(std::move(im));
                    } else {
                        VideoResult v;
                        v.title = util::utf8Truncate(str("title"), 200);
                        v.pageUrl = str("content");
                        if (v.pageUrl.empty()) v.pageUrl = str("url");
                        v.duration = str("duration");
                        v.source = str("publisher");
                        if (!v.pageUrl.empty()) out.videos.push_back(std::move(v));
                    }
                }
            out.ok = out.count() > 0;
        }
        if (!out.ok) out.error = "no results in json capture";
        return out;
    }
    Document doc;
    if (!doc.parse(body)) { out.error = "html parse failed"; return out; }
    std::string base = std::string("https://") + (engineId == "duckduckgo" ? "duckduckgo.com"
                                       : engineId == "brave" ? "search.brave.com"
                                       : engineId == "startpage" ? "www.startpage.com"
                                       : engineId == "mojeek" ? "www.mojeek.com"
                                       : engineId == "ecosia" ? "www.ecosia.org"
                                       : engineId == "yahoo" ? (s == Section::Web ? "search.yahoo.com"
                                                                     : s == Section::Images ? "images.search.yahoo.com"
                                                                     : "video.search.yahoo.com")
                                       : engineId == "google" ? "www.google.com"
                                                               : "www.bing.com") + "/";
    http::Response fakeResp;
    fakeResp.status = 200;
    fakeResp.body = body;
    if (engineId == "duckduckgo") ddgParseWeb(doc, out);
    else sc->parse(s, doc, fakeResp, base, out);
    out.ok = out.count() > 0;
    if (!out.ok) out.error = "no results parsed";
    return out;
}

}