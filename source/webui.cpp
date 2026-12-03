#include "webui.h"

#include "html.h"
#include "net.h"
#include "search.h"
#include "url.h"
#include "util.h"

#include <cstring>
#include <thread>

namespace webui {

using html::escapeForHtml;

namespace {

const char* const kStyle = R"css(
:root { --bg:#101418; --panel:#171d24; --line:#232c36; --fg:#e6edf3; --dim:#8b98a5;
        --accent:#4f8cff; --dimmer:#5a6672; }
* { box-sizing:border-box; margin:0; padding:0; }
html,body { background:var(--bg); color:var(--fg);
  font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,"Noto Sans",sans-serif; }
a { color:inherit; text-decoration:none; }
.wrap { max-width:720px; margin:0 auto; padding:28px 18px 80px; }
.brand { display:flex; align-items:baseline; gap:10px; margin-bottom:26px; }
.brand h1 { font-size:22px; font-weight:700; letter-spacing:.5px; }
.brand h1 span { color:var(--accent); }
.brand small { color:var(--dimmer); font-size:12px; }
form { display:flex; gap:8px; }
input[type=search] { flex:1; background:var(--panel); color:var(--fg);
  border:1px solid var(--line); border-radius:10px; padding:12px 16px; font-size:16px; outline:none; }
input[type=search]:focus { border-color:var(--accent); }
button { background:var(--accent); color:#fff; border:0; border-radius:10px;
  padding:12px 20px; font-size:15px; font-weight:600; cursor:pointer; }
button:hover { filter:brightness(1.1); }
.tabs { display:flex; gap:4px; margin:18px 0 6px; border-bottom:1px solid var(--line); }
.tabs a { padding:8px 14px; color:var(--dim); border-radius:8px 8px 0 0; font-size:14px; }
.tabs a:hover { color:var(--fg); background:var(--panel); }
.tabs a.on { color:var(--fg); border-bottom:2px solid var(--accent); font-weight:600; }
.meta { color:var(--dimmer); font-size:12px; margin:12px 2px 22px; }
.res { padding:16px 2px 14px; border-bottom:1px solid var(--line); }
.res h2 { font-size:17px; font-weight:600; margin-bottom:3px; }
.res h2 a:hover { text-decoration:underline; }
.res .u { color:#7fb57f; font-size:12.5px; word-break:break-all; margin-bottom:6px; display:block; }
.res .d { color:var(--dim); font-size:13.5px; }
.igrid { display:grid; grid-template-columns:repeat(auto-fill,minmax(180px,1fr)); gap:14px; margin-top:18px; }
.icard { background:var(--panel); border:1px solid var(--line); border-radius:12px;
  overflow:hidden; transition:border-color .15s; display:block; }
.icard:hover { border-color:var(--accent); }
.icard .im { height:140px; display:flex; align-items:center; justify-content:center; background:#0c0f13; }
.icard img { max-width:100%; max-height:140px; display:block; }
.icard .t { padding:9px 11px; font-size:12.5px; color:var(--dim);
  white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
.vcard { display:flex; gap:14px; padding:16px 2px; border-bottom:1px solid var(--line); }
.vcard .im { position:relative; flex:0 0 200px; }
.vcard img { width:200px; border-radius:10px; display:block; background:#0c0f13; min-height:82px; }
.vcard .dur { position:absolute; right:6px; bottom:6px; background:rgba(0,0,0,.75);
  color:#fff; font-size:11px; padding:2px 6px; border-radius:5px; }
.vcard h2 { font-size:15.5px; font-weight:600; margin-bottom:4px; }
.vcard h2 a:hover { text-decoration:underline; }
.vcard .s { color:var(--dimmer); font-size:12px; margin-bottom:6px; }
.vcard .d { color:var(--dim); font-size:13px; }
.foot { margin-top:44px; color:var(--dimmer); font-size:11.5px; text-align:center; }
.fail { background:#2a1d1d; border:1px solid #57393b; color:#e0a3a3; border-radius:10px;
  padding:14px 18px; margin-top:20px; font-size:14px; }
.spin { color:var(--dimmer); font-size:13px; margin-top:24px; display:none; }
.busy .spin { display:block; }
)css";

const char* const kScript = R"js(
(function () {
  var q = document.getElementById('q');
  if (q && !q.value) q.focus();
  var form = document.getElementById('sf');
  if (form) form.addEventListener('submit', function () {
    document.body.classList.add('busy');
  });
})();
)js";

std::string attrEsc(const std::string& s) { return escapeForHtml(s); }

}


std::string renderResults(const engines::WebResult& r) {
    std::string out = "<div class=\"res\">";
    out += "<h2><a href=\"" + attrEsc(r.url) + "\" rel=\"noopener\">" + escapeForHtml(r.title) + "</a></h2>";
    if (!r.displayUrl.empty())
        out += "<span class=\"u\">" + escapeForHtml(r.displayUrl) + "</span>";
    else
        out += "<span class=\"u\">" + escapeForHtml(url::host(r.url)) + "</span>";
    if (!r.snippet.empty()) out += "<div class=\"d\">" + escapeForHtml(r.snippet) + "</div>";
    out += "</div>";
    return out;
}

std::string renderResults(const engines::ImageResult& r) {
    std::string href = r.imageUrl.empty() ? r.pageUrl : r.imageUrl;
    std::string out = "<a class=\"icard\" href=\"" + attrEsc(href) + "\" target=\"_blank\" rel=\"noopener\">";
    out += "<div class=\"im\"><img src=\"" + attrEsc(r.thumbUrl) + "\" loading=\"lazy\" alt=\"\" ";
    out += "onerror=\"this.parentNode.parentNode.style.display='none'\"></div>";
    out += "<div class=\"t\">" + escapeForHtml(r.title.empty() ? "image" : r.title);
    if (r.width > 0 && r.height > 0) {
        char dim[48];
        snprintf(dim, sizeof dim, " · %dx%d", r.width, r.height);
        out += escapeForHtml(dim);
    }
    out += "</div></a>";
    return out;
}

std::string renderResults(const engines::VideoResult& r) {
    std::string out = "<div class=\"vcard\">";
    out += "<a class=\"im\" href=\"" + attrEsc(r.pageUrl) + "\" target=\"_blank\" rel=\"noopener\">";
    out += "<img src=\"" + attrEsc(r.thumbUrl) + "\" loading=\"lazy\" alt=\"\" "
           "onerror=\"this.style.visibility='hidden'\">";
    if (!r.duration.empty())
        out += "<span class=\"dur\">" + escapeForHtml(r.duration) + "</span>";
    out += "</a><div>";
    out += "<h2><a href=\"" + attrEsc(r.pageUrl) + "\" target=\"_blank\" rel=\"noopener\">"
           + escapeForHtml(r.title) + "</a></h2>";
    if (!r.source.empty()) out += "<div class=\"s\">" + escapeForHtml(r.source) + "</div>";
    if (!r.snippet.empty())
        out += "<div class=\"d\">" + escapeForHtml(util::utf8Truncate(r.snippet, 220)) + "</div>";
    out += "</div></div>";
    return out;
}

namespace {

std::string tabLink(const std::string& q, engines::Section want, engines::Section cur,
                   const char* label) {
    std::string href = "/search?q=" + util::percentEncode(q, false) +
                       "&s=" + engines::sectionName(want);
    bool on = (want == cur);
    return std::string("<a href=\"") + (on ? "#" : attrEsc(href)) + "\"" +
           (on ? " class=\"on\"" : "") + ">" + label + "</a>";
}

}

std::string renderPage(const std::string& query, engines::Section section,
                       const std::string& resultHtml) {
    std::string q = escapeForHtml(query);
    std::string page = "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n";
    page += "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n";
    page += "<title>" + (query.empty() ? "Apex Search" : q + " — Apex Search") + "</title>\n";
    page += std::string("<style>") + kStyle + "</style>\n</head>\n<body>\n<div class=\"wrap\">\n";
    page += "<div class=\"brand\"><h1>apex<span>·</span>search</h1>"
            "<small>tiered · local · no ads</small></div>\n";
    page += "<form id=\"sf\" action=\"/search\" method=\"get\">\n";
    page += "<input type=\"search\" id=\"q\" name=\"q\" value=\"" + q +
            "\" placeholder=\"Search the web…\" autocomplete=\"off\" autofocus>\n";
    page += std::string("<input type=\"hidden\" name=\"s\" value=\"") + engines::sectionName(section) + "\">\n";
    page += "<button type=\"submit\">Search</button>\n</form>\n";
    if (!query.empty()) {
        page += "<div class=\"tabs\">\n";
        page += tabLink(query, engines::Section::Web, section, "All") + "\n";
        page += tabLink(query, engines::Section::Images, section, "Images") + "\n";
        page += tabLink(query, engines::Section::Videos, section, "Videos") + "\n";
        page += "</div>\n";
    }
    page += resultHtml;
    page += "<div class=\"foot\">apex-search · results fetched directly from public search "
            "engines through your own connection</div>\n";
    page += std::string("</div>\n<script>") + kScript + "</script>\n</body>\n</html>\n";
    return page;
}


namespace {

struct HttpReq {
    std::string method;
    std::string path;
    std::string query;
    std::map<std::string, std::string> params;
};

const char* statusText(int code) {
    switch (code) {
        case 200: return "OK";
        case 303: return "See Other";
        case 400: return "Bad Request";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        default: return "Internal Server Error";
    }
}

bool sendResponse(net::Socket& s, int code, const std::string& contentType,
                  const std::string& body) {
    char head[256];
    snprintf(head, sizeof head,
             "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
             "Cache-Control: no-store\r\nConnection: close\r\n"
             "Referrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\n\r\n",
             code, statusText(code), contentType.c_str(), body.size());
    std::string all(head);
    all += body;
    return s.writeAll((const uint8_t*)all.data(), all.size(), 10000);
}

engines::Section sectionFromParams(const HttpReq& req) {
    auto it = req.params.find("s");
    if (it != req.params.end()) {
        if (it->second == "images") return engines::Section::Images;
        if (it->second == "videos") return engines::Section::Videos;
    }
    return engines::Section::Web;
}

std::string handleSearch(const HttpReq& req) {
    std::string query;
    auto it = req.params.find("q");
    if (it != req.params.end()) query = util::trim(it->second);
    engines::Section section = sectionFromParams(req);

    std::string inner;
    if (query.empty()) return renderPage("", section, "");

    search::SearchResult r = search::run(query, section);
    if (!r.ok) {
        std::string fail = "<div class=\"fail\"><b>No results.</b> All tiers failed to "
                           "return results through your connection.</div>";
        if (!r.attempts.empty()) {
            fail += "<div class=\"meta\">";
            for (const auto& a : r.attempts)
                fail += escapeForHtml(a.engine + " (t" + std::to_string(a.tier) + "): " +
                                        a.reason + " · ") +
                        escapeForHtml(a.engineInfo) + "<br>";
            fail += "</div>";
        }
        return renderPage(query, section, fail);
    }

    char meta[256];
    snprintf(meta, sizeof meta, "%zu result%s via <b>%s</b> (tier %d) in %lld ms%s",
             r.count(), r.count() == 1 ? "" : "s", r.engine.c_str(), r.tier,
             (long long)r.totalElapsedMs, section != engines::Section::Web ? "" : "");
    inner += std::string("<div class=\"meta\">") + meta + "</div>\n";

    if (section == engines::Section::Web) {
        for (const auto& w : r.web) inner += renderResults(w);
    } else if (section == engines::Section::Images) {
        inner += "<div class=\"igrid\">\n";
        for (const auto& i : r.images) inner += renderResults(i);
        inner += "</div>\n";
    } else {
        for (const auto& v : r.videos) inner += renderResults(v);
    }
    return renderPage(query, section, inner);
}

void handleClient(net::Socket& s) {
    std::string buf;
    uint8_t tmp[4096];
    while (buf.find("\r\n\r\n") == std::string::npos && buf.size() < 16384) {
        int r = s.readSome(tmp, sizeof tmp, 8000);
        if (r <= 0) return;
        buf.append((char*)tmp, r);
    }
    size_t lineEnd = buf.find("\r\n");
    std::string line = lineEnd == std::string::npos ? buf : buf.substr(0, lineEnd);
    HttpReq req;
    size_t sp1 = line.find(' ');
    size_t sp2 = sp1 == std::string::npos ? std::string::npos : line.find(' ', sp1 + 1);
    if (sp1 == std::string::npos || sp2 == std::string::npos) {
        sendResponse(s, 400, "text/plain; charset=utf-8", "bad request");
        return;
    }
    req.method = line.substr(0, sp1);
    std::string target = line.substr(sp1 + 1, sp2 - sp1 - 1);
    size_t qm = target.find('?');
    req.path = util::percentDecode(qm == std::string::npos ? target : target.substr(0, qm), false);
    if (qm != std::string::npos) req.query = target.substr(qm + 1);
    for (const auto& kv : url::queryParams(req.query)) req.params[kv.first] = kv.second;

    if (req.method != "GET" && req.method != "HEAD") {
        sendResponse(s, 405, "text/plain; charset=utf-8", "method not allowed");
        return;
    }
    if (req.path == "/" || req.path == "/search") {
        std::string page = handleSearch(req);
        if (req.method == "HEAD") page.clear();
        sendResponse(s, 200, "text/html; charset=utf-8", page);
        return;
    }
    if (req.path == "/healthz") {
        sendResponse(s, 200, "text/plain; charset=utf-8", "ok");
        return;
    }
    sendResponse(s, 404, "text/plain; charset=utf-8", "not found");
}

}

int serve(uint16_t port, std::string& error) {
    net::Socket listener;
    if (!listener.listenLocal(port, error)) return 1;
    printf("apex-search UI: http://127.0.0.1:%u/  (Ctrl+C to stop)\n", (unsigned)port);
    fflush(stdout);
    for (;;) {
        net::Socket client;
        if (!listener.acceptClient(client, -1)) {
            error = listener.error();
            return 1;
        }
        handleClient(client);
    }
    return 0;
}

}