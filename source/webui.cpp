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
/* apex-ui theme converted to CSS — every value maps to source/ui_theme.h
   of https://github.com/is-nobody/apex-ui (colors as ARGB -> #rrggbb) */
:root {
  --bg:#1e1e1e;        /* UI_C_BG         window background */
  --bar:#181818;        /* UI_C_TB_BG      title/menu/status bar strip */
  --panel:#252526;      /* UI_C_PANEL      panel / input surface */
  --panel-alt:#2a2d2e; /* UI_C_PANEL_ALT  hovered surface */
  --fg:#d4d4d4;        /* UI_C_FG         primary text */
  --fg-dim:#969696;    /* UI_C_FG_DIM     secondary text */
  --fg-muted:#6e6e6e;  /* UI_C_FG_MUTED   muted text */
  --accent:#3a3d41;    /* UI_C_ACCENT     button fill */
  --accent-h:#4a4d51;  /* UI_C_ACCENT_H   button fill, hovered */
  --accent-a:#2a2d2e;  /* UI_C_ACCENT_A   button fill, pressed */
  --accent-t:#e8e8e8;  /* UI_C_ACCENT_T   text on accent fill */
  --teal:#4ec9b0;      /* UI_C_TEAL       semantic teal (links) */
  --red:#f48771;       /* UI_C_RED        semantic red (errors) */
  --border:#3c3c3c;    /* UI_C_BORDER     hairline */
  --border-s:#454545;  /* UI_C_BORDER_S   strong border */
  --focus:#4a4a4a;     /* UI_C_FOCUS      focus ring */
  --sel:#454545;       /* UI_C_SEL_BG     selection fill */
  --radius:6px;        /* UI_RADIUS */
  --radius-sm:4px;     /* UI_RADIUS_SM */
  --pad:16px;
}
* { box-sizing:border-box; margin:0; padding:0; }
html,body { background:var(--bg); color:var(--fg);
  font:14px/21px system-ui,-apple-system,"Segoe UI",Roboto,"Noto Sans",sans-serif;
  /* UI_FS_BODY=14, UI_LINE_H=21 */ }
::selection { background:var(--sel); }
a { color:inherit; text-decoration:none; }
.wrap { max-width:720px; margin:0 auto; padding:0 var(--pad) 60px; }
/* brand row == custom titlebar: #181818 strip, 35px, hairline below
   (ui_render_titlebar: fill TB_BG + 1px UI_C_BORDER, UI_TITLEBAR_H=35) */
.brand { display:flex; align-items:center; gap:10px; height:35px;
  margin:0 calc(var(--pad) * -1); padding:0 var(--pad);
  background:var(--bar); border-bottom:1px solid var(--border); }
.brand h1 { font-size:14px; font-weight:600; color:#cccccc; letter-spacing:.4px; }
/* UI_C_TB_FG */
.brand h1 span { color:var(--teal); }
.brand small { color:var(--fg-muted); font-size:12px; margin-left:auto; }
/* UI_FS_SMALL */
form { display:flex; gap:8px; margin-top:14px; }
/* UI_GAP=8, UI_PAD_SCREEN=14 */
/* input == WK_INPUT: PANEL fill, 1px BORDER, radius 6, 30px tall */
input[type=search] { flex:1; height:30px; background:var(--panel); color:var(--fg);
  border:1px solid var(--border); border-radius:var(--radius); padding:0 8px;
  font:inherit; outline:none; }
/* focused input gets a 2px ring OUTSIDE the widget, border unchanged
   (ui_render.c: stroke_round(x-2,y-2,ww+4,hh+4,UI_RADIUS+2,UI_C_FOCUS)) */
input[type=search]:focus { outline:2px solid var(--focus); outline-offset:2px; }
input[type=search]::placeholder { color:var(--fg-muted); }
/* button == WK_BUTTON: ACCENT fill, BORDER_S stroke, radius 6, 30px,
   centered ACCENT_T label; hover ACCENT_H, pressed ACCENT_A */
button { height:30px; background:var(--accent); color:var(--accent-t);
  border:1px solid var(--border-s); border-radius:var(--radius); padding:0 18px;
  font:inherit; font-weight:600; cursor:pointer; }
button:hover { background:var(--accent-h); }
button:active { background:var(--accent-a); }
/* tab strip == WK_TABS: #181818 strip, 2px gaps, 4px padding,
   chips radius 6 (UI_TAB_RADIUS), UI_TABS_H=35 incl. strip padding */
.tabs { display:flex; gap:2px; margin:16px 0 4px; padding:4px 4px 0;
  background:var(--bar); border-radius:var(--radius) var(--radius) 0 0; }
.tabs a { height:31px; line-height:31px; padding:0 12px; border-radius:var(--radius);
  color:var(--fg-dim); background:var(--bg); font-size:14px; }
.tabs a:hover { color:#cccccc; background:var(--panel-alt); }
/* UI_C_TAB_FG_HOV / UI_C_TAB_BG_HOV */
.tabs a.on { color:#ffffff; background:var(--panel-alt); font-weight:600; }
/* UI_C_TAB_FG_ACT / UI_C_TAB_BG_ACT */
.meta { color:var(--fg-dim); font-size:12px; margin:12px 2px 8px; }
/* statusbar text: UI_C_STATUSBAR_FG at UI_FS_SMALL */
/* results == WK_SEPARATOR rows: 1px UI_C_BORDER between items */
.res { padding:13px 2px; border-bottom:1px solid var(--border); }
.res h2 { font-size:16px; font-weight:600; margin-bottom:3px; }
/* UI_FS_H2 */
.res h2 a:hover { color:var(--teal); text-decoration:underline; }
.res .u { color:var(--teal); font-size:12.5px; word-break:break-all;
  margin-bottom:5px; display:block; }
.res .d { color:var(--fg-dim); font-size:14px; line-height:21px; }
/* image grid == WK_PANEL cards: PANEL fill, BORDER stroke, radius 6;
   hover lifts the surface to PANEL_ALT with a BORDER_S edge */
.igrid { display:grid; grid-template-columns:repeat(auto-fill,minmax(180px,1fr));
  gap:8px; margin-top:16px; }
/* UI_GAP */
.icard { background:var(--panel); border:1px solid var(--border);
  border-radius:var(--radius); overflow:hidden; display:block;
  transition:background .12s,border-color .12s; }
.icard:hover { background:var(--panel-alt); border-color:var(--border-s); }
.icard .im { height:140px; display:flex; align-items:center; justify-content:center;
  background:var(--bg); }
.icard img { max-width:100%; max-height:140px; display:block; }
.icard .t { padding:8px 10px; font-size:12px; color:var(--fg-dim);
  white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
.vcard { display:flex; gap:12px; padding:13px 2px; border-bottom:1px solid var(--border); }
.vcard .im { position:relative; flex:0 0 200px; }
.vcard img { width:200px; border-radius:var(--radius-sm); display:block;
  background:var(--bg); min-height:82px; }
/* duration chip: SEL_BG fill + ACCENT_T glyph, 3px radius like a status item */
.vcard .dur { position:absolute; right:6px; bottom:6px; background:var(--sel);
  color:var(--accent-t); font-size:11px; padding:2px 6px; border-radius:3px; }
.vcard h2 { font-size:15px; font-weight:600; margin-bottom:4px; }
.vcard h2 a:hover { color:var(--teal); text-decoration:underline; }
.vcard .s { color:var(--fg-muted); font-size:12px; margin-bottom:6px; }
.vcard .d { color:var(--fg-dim); font-size:13px; line-height:20px; }
/* footer == statusbar: #181818 strip, 1px top hairline, UI_C_STATUSBAR_FG */
.foot { margin:44px calc(var(--pad) * -1) 0; padding:8px var(--pad);
  background:var(--bar); border-top:1px solid var(--border);
  color:var(--fg-dim); font-size:12px; text-align:center; }
/* failure box == notification: NOTIF_BG fill, NOTIF_BORDER stroke,
   10px radius (UI_NOTIF_RADIUS), red heading, NOTIF_BODY grey text */
.fail { background:var(--panel-alt); border:1px solid var(--border-s);
  color:#b0b0b0; border-radius:10px; padding:14px 16px; margin-top:18px;
  font-size:13px; line-height:18px; }
/* UI_NOTIF_* */
.fail b { color:var(--red); }
.fail .meta { margin:10px 0 0; font-size:12px; }
.spin { color:var(--fg-dim); font-size:13px; margin-top:24px; display:none; }
.busy .spin { display:block; }
/* scrollbars: transparent track, 0x66797979 thumb, 0x80B4B4B4 active,
   10px wide (UI_C_SCROLL_*, UI_SCROLL_W) */
::-webkit-scrollbar { width:10px; height:10px; }
::-webkit-scrollbar-track { background:transparent; }
::-webkit-scrollbar-thumb { background:rgba(121,121,121,.4); border-radius:5px; }
::-webkit-scrollbar-thumb:active { background:rgba(180,180,180,.5); }
html { scrollbar-width:thin; scrollbar-color:rgba(121,121,121,.4) transparent; }
@media (max-width:640px) {
  :root { --pad:14px; }
  .brand small { display:none; }
  input[type=search] { font-size:16px; }   /* stop mobile zoom-on-focus */
  .igrid { grid-template-columns:repeat(auto-fill,minmax(140px,1fr)); }
  .vcard .im { flex-basis:140px; }
  .vcard img { width:140px; }
}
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