#include "engines.h"

#include "html.h"
#include "http.h"
#include "identity.h"
#include "json.h"
#include "url.h"
#include "util.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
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
    std::string (*urlFor)(const std::string& q);
    void (*parse)(const Document& doc, const http::Response& resp,
                  const std::string& base, Outcome& out);
    Outcome (*custom)(const std::string& q, int timeoutMs) = nullptr;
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
    auto persona = std::make_shared<identity::Persona>(identity::generate());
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
        req.persona = persona;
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
        req.persona = persona;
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

static std::string braveUrl(const std::string& query) {
    return "https://search.brave.com/search?q=" + q(query) + "&source=web";
}

static void braveParse(const Document& doc, const http::Response& resp,
                       const std::string& base, Outcome& out) {
    (void)resp;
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
}


static std::string startpageUrl(const std::string& query) {
    return "https://www.startpage.com/sp/search?query=" + q(query) + "&cat=web&language=english";
}

static void startpageParse(const Document& doc, const http::Response&, const std::string& base,
                           Outcome& out) {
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
}

static Outcome startpageCustom(const std::string& query, int timeoutMs) {
    int64_t start = util::steadyMs();
    auto persona = std::make_shared<identity::Persona>(identity::generate());
    auto left = [&]() {
        if (timeoutMs < 0) return 12000;
        int64_t l = timeoutMs - (util::steadyMs() - start);
        return (int)(l < 150 ? 150 : l);
    };
    std::string url = startpageUrl(query);
    http::Response r;
    bool walled = false;
    for (int attempt = 0; attempt < 2; attempt++) {
        http::Request req;
        req.url = url;
        req.timeoutMs = left();
        req.persona = persona;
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
    startpageParse(doc, r, base, out);
    if (out.web.empty()) genericWeb(doc, base, "startpage.com", out.web);
    if (out.count() > 0) { out.ok = true; return out; }
    if (walled || looksBlocked(r)) { out.blocked = true; out.error = "blocked page"; return out; }
    out.error = "no results parsed";
    return out;
}


static std::string mojeekUrl(const std::string& query) {
    return "https://www.mojeek.com/search?q=" + q(query);
}

static void mojeekParse(const Document& doc, const http::Response&, const std::string& base,
                        Outcome& out) {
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
}


static std::string ecosiaUrl(const std::string& query) {
    return "https://www.ecosia.org/search?q=" + q(query);
}

static void ecosiaParse(const Document& doc, const http::Response&, const std::string& base,
                        Outcome& out) {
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
}


static std::string yahooUrl(const std::string& query) {
    return "https://search.yahoo.com/search?p=" + q(query) + "&ei=UTF-8&fp=1";
}

static void yahooParse(const Document& doc, const http::Response&, const std::string& base,
                       Outcome& out) {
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
}


static std::string googleUrl(const std::string& query) {
    return "https://www.google.com/search?q=" + q(query) + "&num=20&hl=en&gl=us";
}

static void googleHeaders(http::Request& r) {
    r.headers["Cookie"] = "SOCS=CAESHAgBEhJnd3NfMjAyMzA4MTAtMF9SQzIaAmVuIAEaBgiA_LyaBg; CONSENT=YES+cb";
    r.headers["Sec-Fetch-Dest"] = "document";
    r.headers["Sec-Fetch-Mode"] = "navigate";
    r.headers["Sec-Fetch-Site"] = "none";
}

static void bingHeaders(http::Request& r, const identity::Persona& p) {
    r.headers["Accept-Language"] = p.acceptLanguage;
    r.headers["Cookie"] = "_EDGE_CD=m=en-us; SRCHHPGUSR=SRCHLANG=en; "
                         "_EDGE_S=mkt=en-us&ui=en-us";
}

static void googleParse(const Document& doc, const http::Response&, const std::string& base,
                        Outcome& out) {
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
}


static std::string bingUrl(const std::string& query) {
    return "https://www.bing.com/search?q=" + q(query) + "&mkt=en-US&setlang=en-US&cc=US&count=20";
}

static void bingParse(const Document& doc, const http::Response&, const std::string& base,
                      Outcome& out) {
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
}


static const Scraper kScrapers[] = {
    {"duckduckgo", nullptr, nullptr, ddgWeb},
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

Outcome search(const std::string& engineId, const std::string& query, int timeoutMs) {
    const Scraper* sc = nullptr;
    for (const auto& cand : kScrapers)
        if (engineId == cand.id) { sc = &cand; break; }
    if (!sc) return failInfo("unknown engine: " + engineId);

    if (sc->custom) return sc->custom(query, timeoutMs);

    int64_t t0 = util::steadyMs();
    http::Request req;
    req.url = sc->urlFor(query);
    req.timeoutMs = timeoutMs;
    req.persona = std::make_shared<identity::Persona>(identity::generate());
    if (engineId == "google") googleHeaders(req);
    if (engineId == "bing") bingHeaders(req, *req.persona);
    http::Response r = http::fetch(req);
    dumpResponse(engineId, "first", r);
    Outcome out;
    fillInfo(out, r);
    if (r.error.size()) { out.error = r.error; out.timeout = util::icontains(r.error, "timeout"); return out; }
    int badStatus = (r.status != 200) ? r.status : 0;

    Document doc;
    bool parsed = doc.parse(r.body);
    std::string base = r.finalUrl.empty() ? req.url : r.finalUrl;
    if (parsed) sc->parse(doc, r, base, out);

    if (parsed && out.web.empty()) genericWeb(doc, base, engineId, out.web);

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
                    sc->parse(doc2, r2, base2, out);
                    if (out.web.empty()) genericWeb(doc2, base2, engineId, out.web);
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

Outcome parseCapture(const std::string& engineId, const std::string& body) {
    const Scraper* sc = nullptr;
    for (const auto& cand : kScrapers)
        if (engineId == cand.id) { sc = &cand; break; }
    Outcome out;
    if (!sc) { out.error = "unknown engine"; return out; }
    Document doc;
    if (!doc.parse(body)) { out.error = "html parse failed"; return out; }
    std::string base = std::string("https://") + (engineId == "duckduckgo" ? "duckduckgo.com"
                                       : engineId == "brave" ? "search.brave.com"
                                       : engineId == "startpage" ? "www.startpage.com"
                                       : engineId == "mojeek" ? "www.mojeek.com"
                                       : engineId == "ecosia" ? "www.ecosia.org"
                                       : engineId == "yahoo" ? "search.yahoo.com"
                                       : engineId == "google" ? "www.google.com"
                                                               : "www.bing.com") + "/";
    http::Response fakeResp;
    fakeResp.status = 200;
    fakeResp.body = body;
    if (engineId == "duckduckgo") ddgParseWeb(doc, out);
    else sc->parse(doc, fakeResp, base, out);
    out.ok = out.count() > 0;
    if (!out.ok) out.error = "no results parsed";
    return out;
}

}