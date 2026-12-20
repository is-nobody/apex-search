#include "engines.h"
#include "http.h"
#include "json.h"
#include "search.h"
#include "selftest.h"
#include "util.h"
#include "webui.h"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace {

const char* const kUsage =
    "apex-search — tiered meta-search over public engines (no APIs, no ads)\n"
    "\n"
    "Usage:\n"
    "  apex QUERY [options]              search the web (default section: all)\n"
    "  apex --serve [PORT]               start the local web UI (default port 8022)\n"
    "  apex --selftest                    run known-answer tests\n"
    "\n"
    "Options:\n"
    "  -s, --section all|images|videos   result section (default: all)\n"
    "  -o, --output plain|json            output format (default: plain)\n"
    "  -t, --tier-timeout MS             tier window unit in ms (default: 1000;\n"
    "                                    tiers 1-2 wait 1 unit, tier 3 waits 5)\n"
    "  -c, --cycles N                     tier-cycle retries before giving up\n"
    "                                    (default: 3; tier 3 loops back to tier 1)\n"
    "  -e, --engine ID                   query exactly one engine (brave, duckduckgo,\n"
    "                                    startpage, mojeek, ecosia, yahoo, google, bing)\n"
    "  -v, --verbose                     show the tier fallback trace\n"
    "  -n, --limit N                     print at most N results (default: 20)\n"
    "  -h, --help                        this help\n"
    "\n"
    "Tiers (3 engines fired simultaneously per tier, in fallback order):\n"
    "  1  brave.com, duckduckgo.com, startpage.com   (~1s window, then fall back)\n"
    "  2  mojeek.com, ecosia.org, yahoo.com          (~1s window, then fall back)\n"
    "  3  google.com, bing.com, mojeek.com           (~5s window, then cycle to tier 1)\n"
    "\n"
    "Tiers fire on a strict stagger; whichever engine answers first wins.\n";

engines::Section sectionFrom(const std::string& s) {
    if (s == "images" || s == "img" || s == "i") return engines::Section::Images;
    if (s == "videos" || s == "video" || s == "v") return engines::Section::Videos;
    return engines::Section::Web;
}

int cmdSearch(const std::string& query, engines::Section section, const std::string& engineFilter,
              bool jsonOut, bool verbose, int tierTimeout, int cycles, int limit) {
    if (util::trim(query).empty()) {
        fprintf(stderr, "empty query\n");
        return 2;
    }

    search::SearchResult r;
    std::vector<search::Attempt> attempts;
    if (!engineFilter.empty()) {
        int64_t t0 = util::steadyMs();
        engines::Outcome out = engines::search(engineFilter, section, query, -1);
        search::Attempt a;
        a.engine = engineFilter;
        a.tier = 0;
        a.ok = out.ok;
        a.results = out.count();
        a.engineInfo = out.engineInfo;
        a.reason = out.error;
        a.elapsedMs = util::steadyMs() - t0;
        attempts.push_back(a);
        if (out.ok) {
            r.ok = true;
            r.engine = engineFilter;
            r.tier = 0;
            r.web = std::move(out.web);
            r.images = std::move(out.images);
            r.videos = std::move(out.videos);
        }
        r.attempts = attempts;
        r.totalElapsedMs = util::steadyMs() - t0;
    } else {
        r = search::run(query, section, tierTimeout, cycles);
    }

    if (!r.ok) {
        if (jsonOut) {
            printf("{\"ok\":false,\"error\":\"%s\"}\n",
                   json::escape(r.error.empty() ? "no results" : r.error).c_str());
        } else {
            fprintf(stderr, "apex: %s\n", r.error.empty() ? "no results" : r.error.c_str());
            if (verbose)
                for (const auto& a : r.attempts)
                    fprintf(stderr, "  [%s t%d] %-12s %-28s %s\n",
                            a.ok ? "+" : "-", a.tier, a.engine.c_str(), a.reason.c_str(),
                            a.engineInfo.c_str());
        }
        return 1;
    }

    if (jsonOut) {
        std::string out = "{\"ok\":true,\"query\":\"" + json::escape(query) +
                          "\",\"section\":\"" + engines::sectionName(section) +
                          "\",\"engine\":\"" + r.engine + "\",\"tier\":" + std::to_string(r.tier) +
                          ",\"elapsed_ms\":" + std::to_string(r.totalElapsedMs) + ",\"results\":[";
        bool first = true;
        int n = 0;
        for (const auto& w : r.web) {
            if (n++ >= limit) break;
            if (!first) out += ",";
            first = false;
            out += "{\"type\":\"web\",\"title\":\"" + json::escape(w.title) + "\",\"url\":\"" +
                   json::escape(w.url) + "\",\"display_url\":\"" + json::escape(w.displayUrl) +
                   "\",\"description\":\"" + json::escape(w.snippet) + "\"}";
        }
        for (const auto& i : r.images) {
            if (n++ >= limit) break;
            if (!first) out += ",";
            first = false;
            out += "{\"type\":\"image\",\"title\":\"" + json::escape(i.title) + "\",\"url\":\"" +
                   json::escape(i.imageUrl.empty() ? i.thumbUrl : i.imageUrl) +
                   "\",\"thumb_url\":\"" + json::escape(i.thumbUrl) + "\",\"page_url\":\"" +
                   json::escape(i.pageUrl) + "\"";
            if (i.width > 0 && i.height > 0)
                out += ",\"width\":" + std::to_string(i.width) +
                       ",\"height\":" + std::to_string(i.height);
            out += "}";
        }
        for (const auto& v : r.videos) {
            if (n++ >= limit) break;
            if (!first) out += ",";
            first = false;
            out += "{\"type\":\"video\",\"title\":\"" + json::escape(v.title) + "\",\"url\":\"" +
                   json::escape(v.pageUrl) + "\",\"thumb_url\":\"" + json::escape(v.thumbUrl) +
                   "\",\"duration\":\"" + json::escape(v.duration) + "\",\"source\":\"" +
                   json::escape(v.source) + "\",\"description\":\"" + json::escape(v.snippet) +
                   "\"}";
        }
        out += "]}";
        printf("%s\n", out.c_str());
        if (verbose) {
            for (const auto& a : r.attempts)
                fprintf(stderr, "  [%s t%d] %-12s %-28s %s\n", a.ok ? "+" : "-", a.tier,
                        a.engine.c_str(), a.reason.c_str(), a.engineInfo.c_str());
        }
        return 0;
    }

    int n = 0;
    for (const auto& w : r.web) {
        if (n++ >= limit) break;
        printf("%s\n", w.title.c_str());
        printf("  %s\n", w.url.c_str());
        if (!w.snippet.empty()) printf("  %s\n", util::utf8Truncate(w.snippet, 240).c_str());
        printf("\n");
    }
    for (const auto& i : r.images) {
        if (n++ >= limit) break;
        printf("%s\n", i.title.c_str());
        printf("  image:  %s\n", (i.imageUrl.empty() ? i.thumbUrl : i.imageUrl).c_str());
        if (!i.pageUrl.empty()) printf("  page:   %s\n", i.pageUrl.c_str());
        if (i.width > 0 && i.height > 0) printf("  size:   %dx%d\n", i.width, i.height);
        printf("\n");
    }
    for (const auto& v : r.videos) {
        if (n++ >= limit) break;
        std::string head = v.title;
        if (!v.duration.empty()) head += "  [" + v.duration + "]";
        if (!v.source.empty()) head += "  (" + v.source + ")";
        printf("%s\n", head.c_str());
        printf("  %s\n", v.pageUrl.c_str());
        if (!v.snippet.empty()) printf("  %s\n", util::utf8Truncate(v.snippet, 240).c_str());
        printf("\n");
    }
    if (verbose) {
        fprintf(stderr, "engine: %s (tier %d), %lld ms\n", r.engine.c_str(), r.tier,
                (long long)r.totalElapsedMs);
        for (const auto& a : r.attempts)
            fprintf(stderr, "  [%s t%d] %-12s %-28s %s\n", a.ok ? "+" : "-", a.tier,
                    a.engine.c_str(), a.reason.c_str(), a.engineInfo.c_str());
    }
    return 0;
}

}

int main(int argc, char** argv) {
    if (argc > 3 && strcmp(argv[1], "--parse-sample") == 0) {
        std::string engine = argv[2], section = argv[3], file = argv[4];
        std::ifstream f(file, std::ios::binary);
        std::stringstream ss;
        ss << f.rdbuf();
        std::string body = ss.str();
        http::Response fake;
        fake.status = 200;
        fake.body = body;
        fake.finalUrl = "https://example.com/";
        engines::Outcome out = engines::parseCapture(engine, sectionFrom(section), body);
        printf("engine=%s section=%s ok=%d count=%zu\n", engine.c_str(), section.c_str(),
               (int)out.ok, out.count());
        int n = 0;
        for (const auto& w : out.web)
            printf("[%d] %s\n    %s\n    %s\n", n++, w.title.c_str(), w.url.c_str(),
                   util::utf8Truncate(w.snippet, 100).c_str());
        for (const auto& i : out.images)
            printf("[%d] %s\n    img: %s\n    thumb: %s\n", n++, i.title.c_str(),
                   i.imageUrl.c_str(), i.thumbUrl.substr(0, 100).c_str());
        for (const auto& v : out.videos)
            printf("[%d] %s [%s] (%s)\n    %s\n    thumb: %s\n", n++, v.title.c_str(),
                   v.duration.c_str(), v.source.c_str(), v.pageUrl.c_str(),
                   v.thumbUrl.substr(0, 100).c_str());
        return out.count() > 0 ? 0 : 1;
    }

    std::string query, section = "all", output = "plain", engine;
    bool verbose = false;
    int tierTimeout = 1000, limit = 20, cycles = 3, servePort = -1;

    std::vector<std::string> positional;
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        auto next = [&](const char* what) -> std::string {
            if (i + 1 >= argc) {
                fprintf(stderr, "missing value for %s\n", what);
                exit(2);
            }
            return argv[++i];
        };
        if (a == "-h" || a == "--help") {
            printf("%s", kUsage);
            return 0;
        } else if (a == "--selftest") {
            return selftest::runAll();
        } else if (a == "--serve") {
            servePort = 8022;
            if (i + 1 < argc && argv[i + 1][0] != '-') servePort = atoi(next("--serve").c_str());
            if (servePort <= 0 || servePort > 65535) {
                fprintf(stderr, "invalid port\n");
                return 2;
            }
        } else if (a == "-s" || a == "--section") {
            section = next("--section");
        } else if (a == "-o" || a == "--output") {
            output = next("--output");
        } else if (a == "-e" || a == "--engine") {
            engine = next("--engine");
        } else if (a == "-t" || a == "--tier-timeout") {
            tierTimeout = atoi(next("--tier-timeout").c_str());
            if (tierTimeout <= 0) tierTimeout = 1000;
        } else if (a == "-c" || a == "--cycles") {
            cycles = atoi(next("--cycles").c_str());
            if (cycles <= 0) cycles = 3;
        } else if (a == "-n" || a == "--limit") {
            limit = atoi(next("--limit").c_str());
            if (limit <= 0) limit = 20;
        } else if (a == "-v" || a == "--verbose") {
            verbose = true;
        } else if (a == "--no-color") {
            util::g_noColor = true;
        } else if (!a.empty() && a[0] == '-' && a != "-") {
            fprintf(stderr, "unknown option: %s\n\n%s", a.c_str(), kUsage);
            return 2;
        } else {
            if (!positional.empty()) positional.push_back(" ");
            positional.push_back(a);
        }
    }

    if (servePort > 0) {
        std::string err;
        return webui::serve((uint16_t)servePort, err);
    }

    std::string joined;
    for (const auto& p : positional) joined += p;
    bool jsonOut = (output == "json" || output == "j");

    if (!engine.empty()) {
        bool known = false;
        for (const auto& id : engines::engineIds())
            if (id == engine) known = true;
        if (!known) {
            fprintf(stderr, "unknown engine '%s' (try: brave, duckduckgo, startpage, mojeek, "
                            "ecosia, yahoo, google, bing)\n",
                    engine.c_str());
            return 2;
        }
    }

    if (joined.empty() && engine.empty()) {
        printf("%s", kUsage);
        return 0;
    }
    return cmdSearch(joined, sectionFrom(section), engine, jsonOut, verbose, tierTimeout, cycles, limit);
}