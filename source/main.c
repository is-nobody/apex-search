// source/main.c
// Implementation of CLI entry point for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "engines.h"
#include "http.h"
#include "json.h"
#include "search.h"
#include "selftest.h"
#include "util.h"

// usage, privacy posture and tier map printed by --help
static const char* const kUsage =
    "sinter-search — tiered meta-search over public engines (no APIs, no ads)\n"
    "\n"
    "Usage:\n"
    "  sinter QUERY [options]              search the web\n"
    "  sinter QUERY --images               search images instead of the web\n"
    "  sinter QUERY --videos               search videos instead of the web\n"
    "  sinter --selftest                    run known-answer tests\n"
    "\n"
    "Options:\n"
    "  -o, --output plain|json            output format (default: plain)\n"
    "  -t, --tier-timeout MS             tier window unit in ms (default: 1000;\n"
    "                                    tiers 1-2 wait 1 unit, tier 3 waits 5)\n"
    "  -c, --cycles N                     tier-cycle retries before giving up\n"
    "                                    (default: 3; tier 3 loops back to tier 1)\n"
    "  -e, --engine ID                   query exactly one engine (brave, duckduckgo,\n"
    "                                    startpage, mojeek, ecosia, yahoo, google, bing,\n"
    "                                    qwant, lilo, yandex, yep)\n"
    "  -i, --images                       search images (engines without an image\n"
    "                                    flow are skipped; mojeek and yep never run)\n"
    "  -V, --videos                       search videos (engines without a video\n"
    "                                    flow are skipped; mojeek and yep never run)\n"
    "  -v, --verbose                     show the tier fallback trace\n"
    "  -n, --limit N                     print at most N results (default: 20;\n"
    "                                    images and videos cap at 25 per engine)\n"
    "  -h, --help                        this help\n"
    "\n"
    "Privacy posture (both CLI and WASM builds):\n"
    "  * Every engine attempt starts from a fresh, coherent browser persona\n"
    "    (User-Agent, client hints, Accept-Language, platform) drawn from\n"
    "    real entropy; retries of the SAME attempt reuse that identity so a\n"
    "    challenge/redirect chain sees one browser, never two.\n"
    "  * No cookie ever outlives its own request: an ephemeral in-memory jar\n"
    "    covers only the redirect/retry hops of the current fetch and is\n"
    "    discarded afterwards. Nothing is written to disk, nothing links one\n"
    "    search to the next.\n"
    "  * TLS ClientHello GREASE values rotate per connection (Chrome-style)\n"
    "    instead of a constant that would mark every request as one client.\n"
    "  * SINTER_PRIVACY=off pins the legacy fixed fingerprint for debugging.\n"
    "\n"
    "Tiers (engines fired simultaneously per tier, in fallback order):\n"
    "  1  brave.com, duckduckgo.com, startpage.com              (~1s window, then fall back)\n"
    "  2  qwant.com, mojeek.com, ecosia.org, lilo.org, yep.com   (~1s window, then fall back)\n"
    "  3  google.com, bing.com, yandex.com, yahoo.com  (~5s window, then cycle to tier 1)\n"
    "\n"
    "Tiers fire on a strict stagger; whichever engine answers first wins.\n";

// run one search and print it in the requested format; engine_filter, when
// non-empty, bypasses the tier race and queries that single engine directly
static int cmd_search(const char* query, const char* engine_filter, bool json_out, bool verbose,
                      int tier_timeout, int cycles, int limit, engines_kind kind) {
    apx_str q = {0};
    apx_str_assign_c(&q, query);
    util_trim(&q);  // reject whitespace-only queries
    if (q.len == 0) {
        fprintf(stderr, "empty query\n");
        apx_str_free(&q);
        return 2;  // usage error
    }
    apx_str_free(&q);

    search_result r;
    search_result_init(&r);
    if (engine_filter[0]) {  // single-engine mode, no tier race
        int64_t t0 = util_steady_ms();
        engines_outcome out;
        engines_outcome_init(&out);
        engines_search(&out, engine_filter, kind, query, -1);  // -1: no budget cap
        search_attempt a;
        search_attempt_init(&a);
        apx_str_assign_c(&a.engine, engine_filter);
        a.tier = 0;  // tier 0 marks the single-engine path
        a.ok = out.ok;
        a.results = engines_outcome_count(&out);
        apx_str_assign(&a.engine_info, apx_cstr(&out.engine_info), out.engine_info.len);
        apx_str_assign(&a.reason, apx_cstr(&out.error), out.error.len);
        a.elapsed_ms = util_steady_ms() - t0;  // measured fetch duration
        if (r.attempts_n == r.attempts_cap) {  // grow the trace array
            r.attempts_cap = r.attempts_cap ? r.attempts_cap * 2 : 4;
            r.attempts = (search_attempt*)realloc(r.attempts,
                                                  r.attempts_cap * sizeof(search_attempt));
            if (!r.attempts) apx_oom();
        }
        r.attempts[r.attempts_n++] = a;  // record the single attempt
        r.kind = kind;                    // the result reports its kind
        if (out.ok) {                    // adopt the results wholesale
            r.ok = true;
            apx_str_assign_c(&r.engine, engine_filter);
            r.tier = 0;
            r.web = out.web;  // steal the array
            r.web_n = out.web_n;
            r.web_cap = out.web_cap;
            out.web = NULL;  // ownership moved to the result
            out.web_n = out.web_cap = 0;
            r.images = out.images;  // steal the image array too
            r.images_n = out.images_n;
            r.images_cap = out.images_cap;
            out.images = NULL;
            out.images_n = out.images_cap = 0;
            r.videos = out.videos;  // steal the video array too
            r.videos_n = out.videos_n;
            r.videos_cap = out.videos_cap;
            out.videos = NULL;
            out.videos_n = out.videos_cap = 0;
        }
        r.total_elapsed_ms = util_steady_ms() - t0;
        engines_outcome_free(&out);
    } else {
        search_run(&r, kind, query, tier_timeout, cycles);  // the tiered race
    }

    if (!r.ok) {  // nothing won: report the failure
        if (json_out) {
            apx_str j = {0};
            search_result_json(&j, query, &r, limit, false);
            printf("%s\n", apx_cstr(&j));
            apx_str_free(&j);
        } else {
            fprintf(stderr, "sinter: %s\n", r.error.len ? apx_cstr(&r.error) : "no results");
            if (verbose)  // print the fallback trace
                for (size_t i = 0; i < r.attempts_n; i++) {
                    const search_attempt* a = &r.attempts[i];
                    fprintf(stderr, "  [%s t%d] %-12s %-28s %s\n", a->ok ? "+" : "-", a->tier,
                            apx_cstr(&a->engine), apx_cstr(&a->reason), apx_cstr(&a->engine_info));
                }
        }
        search_result_free(&r);
        return 1;  // search failed
    }

    if (json_out) {  // winner: machine-readable output
        apx_str j = {0};
        search_result_json(&j, query, &r, limit, false);
        printf("%s\n", apx_cstr(&j));
        apx_str_free(&j);
        if (verbose) {  // the trace goes to stderr, not the json stream
            for (size_t i = 0; i < r.attempts_n; i++) {
                const search_attempt* a = &r.attempts[i];
                fprintf(stderr, "  [%s t%d] %-12s %-28s %s\n", a->ok ? "+" : "-", a->tier,
                        apx_cstr(&a->engine), apx_cstr(&a->reason), apx_cstr(&a->engine_info));
            }
        }
        search_result_free(&r);
        return 0;
    }

    int n = 0;
    if (r.kind == ENGINES_IMAGES) {  // plain-text image output
        for (size_t i = 0; i < r.images_n; i++) {
            if (n++ >= limit) break;            // honor the result limit
            printf("%s\n", apx_cstr(&r.images[i].title));
            printf("  %s\n", apx_cstr(&r.images[i].image_url));
            if (r.images[i].page_url.len)       // source page when known
                printf("  %s\n", apx_cstr(&r.images[i].page_url));
            if (r.images[i].width || r.images[i].height) {  // pixel size
                printf("  %dx%d\n", r.images[i].width, r.images[i].height);
            }
            printf("\n");  // blank line between images
        }
    } else if (r.kind == ENGINES_VIDEOS) {  // plain-text video output
        for (size_t i = 0; i < r.videos_n; i++) {
            if (n++ >= limit) break;            // honor the result limit
            printf("%s\n", apx_cstr(&r.videos[i].title));
            printf("  %s\n", apx_cstr(&r.videos[i].video_url));
            if (r.videos[i].page_url.len)       // watch page when known
                printf("  %s\n", apx_cstr(&r.videos[i].page_url));
            if (r.videos[i].duration.len)       // playing time when known
                printf("  %s\n", apx_cstr(&r.videos[i].duration));
            if (r.videos[i].publisher.len) {    // channel when known
                printf("  %s\n", apx_cstr(&r.videos[i].publisher));
            }
            printf("\n");  // blank line between videos
        }
    } else {
        for (size_t i = 0; i < r.web_n; i++) {  // winner: plain-text output
            if (n++ >= limit) break;                // honor the result limit
            printf("%s\n", apx_cstr(&r.web[i].title));
            printf("  %s\n", apx_cstr(&r.web[i].url));
            if (r.web[i].snippet.len) {  // snippet when the engine gave one
                apx_str trunc = {0};
                util_utf8_truncate(&trunc, apx_cstr(&r.web[i].snippet), 240);  // keep it short
                printf("  %s\n", apx_cstr(&trunc));
                apx_str_free(&trunc);
            }
            printf("\n");  // blank line between results
        }
    }
    if (verbose) {  // winning engine and the full trace
        fprintf(stderr, "engine: %s (tier %d), %lld ms\n", apx_cstr(&r.engine), r.tier,
                (long long)r.total_elapsed_ms);
        for (size_t i = 0; i < r.attempts_n; i++) {
            const search_attempt* a = &r.attempts[i];
            fprintf(stderr, "  [%s t%d] %-12s %-28s %s\n", a->ok ? "+" : "-", a->tier,
                    apx_cstr(&a->engine), apx_cstr(&a->reason), apx_cstr(&a->engine_info));
        }
    }
    search_result_free(&r);
    return 0;
}

// parse options and dispatch: selftest, parse-sample or a web search
int main(int argc, char** argv) {
    if (argc > 2 && strcmp(argv[1], "--parse-sample") == 0) {
        // hidden mode: parse a captured engine page to exercise its extractor
        const char* engine = argv[2];
        const char* file = argc > 3 ? argv[3] : NULL;  // reads a saved page
        bool images = false;                       // --images before the path
        bool videos = false;                       // --videos before the path
        int argn = 3;                              // first optional argument
        while (argn < argc && argv[argn][0] == '-') {
            if (strcmp(argv[argn], "-i") == 0 || strcmp(argv[argn], "--images") == 0) {
                images = true;                     // parse an image capture
                argn++;
            } else if (strcmp(argv[argn], "-V") == 0 || strcmp(argv[argn], "--videos") == 0) {
                videos = true;                     // parse a video capture
                argn++;
            } else {
                break;                            // not our flag: treat as path
            }
        }
        file = argn < argc ? argv[argn] : file;    // path after the flags
        apx_str body = {0};
        if (file) util_read_file(&body, file);
        engines_outcome out;
        engines_outcome_init(&out);
        engines_parse_capture(&out, engine,
                              videos ? ENGINES_VIDEOS : (images ? ENGINES_IMAGES : ENGINES_WEB),
                              apx_cstr(&body));
        printf("engine=%s ok=%d count=%zu\n", engine, (int)out.ok,
               engines_outcome_count(&out));
        int n = 0;
        if (out.kind == ENGINES_IMAGES) {          // dump what was parsed
            for (size_t i = 0; i < out.images_n; i++) {
                printf("[%d] %s\n    %s\n    %s\n    %dx%d\n", n++, apx_cstr(&out.images[i].title),
                       apx_cstr(&out.images[i].image_url), apx_cstr(&out.images[i].page_url),
                       out.images[i].width, out.images[i].height);
            }
        } else if (out.kind == ENGINES_VIDEOS) {   // dump the videos parsed
            for (size_t i = 0; i < out.videos_n; i++) {
                printf("[%d] %s\n    %s\n    %s\n    %s\n    %s\n", n++,
                       apx_cstr(&out.videos[i].title), apx_cstr(&out.videos[i].video_url),
                       apx_cstr(&out.videos[i].page_url), apx_cstr(&out.videos[i].duration),
                       apx_cstr(&out.videos[i].publisher));
            }
        } else {
            for (size_t i = 0; i < out.web_n; i++) {
                apx_str trunc = {0};
                util_utf8_truncate(&trunc, apx_cstr(&out.web[i].snippet), 100);  // keep it short
                printf("[%d] %s\n    %s\n    %s\n", n++, apx_cstr(&out.web[i].title),
                       apx_cstr(&out.web[i].url), apx_cstr(&trunc));
                apx_str_free(&trunc);
            }
        }
        int rc = engines_outcome_count(&out) > 0 ? 0 : 1;  // rc 1 if nothing parsed
        engines_outcome_free(&out);
        apx_str_free(&body);
        return rc;
    }

    apx_str query = {0}, output = {0}, engine = {0};
    apx_str_assign_c(&output, "plain");  // default output format
    bool verbose = false, images = false, videos = false;
    int tier_timeout = 1000, limit = 20, cycles = 3;  // cli defaults

    for (int i = 1; i < argc; i++) {  // walk the arguments
        const char* a = argv[i];
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            printf("%s", kUsage);
            return 0;
        } else if (strcmp(a, "--selftest") == 0) {
            return selftest_run_all();  // known-answer tests
        } else if (strcmp(a, "-o") == 0 || strcmp(a, "--output") == 0) {
            if (i + 1 >= argc) {  // value must follow
                fprintf(stderr, "missing value for --output\n");
                return 2;
            }
            apx_str_assign_c(&output, argv[++i]);
        } else if (strcmp(a, "-e") == 0 || strcmp(a, "--engine") == 0) {
            if (i + 1 >= argc) {  // value must follow
                fprintf(stderr, "missing value for --engine\n");
                return 2;
            }
            apx_str_assign_c(&engine, argv[++i]);  // single-engine mode
        } else if (strcmp(a, "-t") == 0 || strcmp(a, "--tier-timeout") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "missing value for --tier-timeout\n");
                return 2;
            }
            tier_timeout = atoi(argv[++i]);
            if (tier_timeout <= 0) tier_timeout = 1000;  // sane default
        } else if (strcmp(a, "-c") == 0 || strcmp(a, "--cycles") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "missing value for --cycles\n");
                return 2;
            }
            cycles = atoi(argv[++i]);
            if (cycles <= 0) cycles = 3;  // sane default
        } else if (strcmp(a, "-n") == 0 || strcmp(a, "--limit") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "missing value for --limit\n");
                return 2;
            }
            limit = atoi(argv[++i]);
            if (limit <= 0) limit = 20;  // sane default
        } else if (strcmp(a, "-i") == 0 || strcmp(a, "--images") == 0) {
            images = true;  // search images instead of the web
        } else if (strcmp(a, "-V") == 0 || strcmp(a, "--videos") == 0) {
            videos = true;  // search videos instead of the web
        } else if (strcmp(a, "-v") == 0 || strcmp(a, "--verbose") == 0) {
            verbose = true;  // show the fallback trace
        } else if (strcmp(a, "--no-color") == 0) {
            util_g_no_color = true;  // force colors off
        } else if (a[0] == '-' && a[1] != '\0' && strcmp(a, "-") != 0) {
            fprintf(stderr, "unknown option: %s\n\n%s", a, kUsage);  // reject and show help
            return 2;
        } else {
            if (query.len) apx_str_append_c(&query, " ");  // join words with spaces
            apx_str_append_c(&query, a);
        }
    }

    bool json_out = strcmp(apx_cstr(&output), "json") == 0 || strcmp(apx_cstr(&output), "j") == 0;

    if (engine.len) {  // validate the -e engine id against the kind
        bool known = false;
        size_t n_ids = 0;
        const char* const* ids = engines_ids(&n_ids);
        for (size_t i = 0; i < n_ids; i++)
            if (strcmp(ids[i], apx_cstr(&engine)) == 0) known = true;  // recognized id
        if (known && images && !engines_supports_images(apx_cstr(&engine)))
            known = false;  // engine has no image flow
        if (known && videos && !engines_supports_videos(apx_cstr(&engine)))
            known = false;  // engine has no video flow
        if (!known) {
            if (images || videos)
                fprintf(stderr, "unknown %s engine '%s' (try: brave, duckduckgo, "
                                "startpage, qwant, ecosia, lilo, google, bing, yandex, yahoo)\n",
                        images ? "image" : "video", apx_cstr(&engine));
            else
                fprintf(stderr, "unknown engine '%s' (try: brave, duckduckgo, startpage, mojeek, "
                                "ecosia, yahoo, google, bing, qwant, lilo, yandex, yep)\n",
                        apx_cstr(&engine));
            apx_str_free(&query);
            apx_str_free(&output);
            apx_str_free(&engine);
            return 2;  // usage error
        }
    }

    if (query.len == 0 && engine.len == 0) {  // nothing to do
        printf("%s", kUsage);
        apx_str_free(&query);
        apx_str_free(&output);
        apx_str_free(&engine);
        return 0;
    }

    engines_kind kind = videos ? ENGINES_VIDEOS : (images ? ENGINES_IMAGES : ENGINES_WEB);
    int rc = cmd_search(apx_cstr(&query), apx_cstr(&engine), json_out, verbose, tier_timeout,
                        cycles, limit, kind);
    apx_str_free(&query);  // release the option strings
    apx_str_free(&output);
    apx_str_free(&engine);
    return rc;
}