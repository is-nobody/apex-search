#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "engines.h"
#include "http.h"
#include "json.h"
#include "search.h"
#include "selftest.h"
#include "util.h"

static const char* const kUsage =
    "apex-search — tiered meta-search over public engines (no APIs, no ads)\n"
    "\n"
    "Usage:\n"
    "  apex QUERY [options]              search the web\n"
    "  apex --selftest                    run known-answer tests\n"
    "\n"
    "Options:\n"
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
    "  * APEX_PRIVACY=off pins the legacy fixed fingerprint for debugging.\n"
    "\n"
    "Tiers (3 engines fired simultaneously per tier, in fallback order):\n"
    "  1  brave.com, duckduckgo.com, startpage.com   (~1s window, then fall back)\n"
    "  2  mojeek.com, ecosia.org, yahoo.com          (~1s window, then fall back)\n"
    "  3  google.com, bing.com, mojeek.com            (~5s window, then cycle to tier 1)\n"
    "\n"
    "Tiers fire on a strict stagger; whichever engine answers first wins.\n";

static int cmd_search(const char* query, const char* engine_filter, bool json_out, bool verbose,
                      int tier_timeout, int cycles, int limit) {
    apx_str q = {0};
    apx_str_assign_c(&q, query);
    util_trim(&q);
    if (q.len == 0) {
        fprintf(stderr, "empty query\n");
        apx_str_free(&q);
        return 2;
    }
    apx_str_free(&q);

    search_result r;
    search_result_init(&r);
    if (engine_filter[0]) {
        int64_t t0 = util_steady_ms();
        engines_outcome out;
        engines_outcome_init(&out);
        engines_search(&out, engine_filter, query, -1);
        search_attempt a;
        search_attempt_init(&a);
        apx_str_assign_c(&a.engine, engine_filter);
        a.tier = 0;
        a.ok = out.ok;
        a.results = engines_outcome_count(&out);
        apx_str_assign(&a.engine_info, apx_cstr(&out.engine_info), out.engine_info.len);
        apx_str_assign(&a.reason, apx_cstr(&out.error), out.error.len);
        a.elapsed_ms = util_steady_ms() - t0;
        if (r.attempts_n == r.attempts_cap) {
            r.attempts_cap = r.attempts_cap ? r.attempts_cap * 2 : 4;
            r.attempts = (search_attempt*)realloc(r.attempts,
                                                  r.attempts_cap * sizeof(search_attempt));
            if (!r.attempts) apx_oom();
        }
        r.attempts[r.attempts_n++] = a;
        if (out.ok) {
            r.ok = true;
            apx_str_assign_c(&r.engine, engine_filter);
            r.tier = 0;
            r.web = out.web;
            r.web_n = out.web_n;
            r.web_cap = out.web_cap;
            out.web = NULL;
            out.web_n = out.web_cap = 0;
        }
        r.total_elapsed_ms = util_steady_ms() - t0;
        engines_outcome_free(&out);
    } else {
        search_run(&r, query, tier_timeout, cycles);
    }

    if (!r.ok) {
        if (json_out) {
            apx_str j = {0};
            search_result_json(&j, query, &r, limit, false);
            printf("%s\n", apx_cstr(&j));
            apx_str_free(&j);
        } else {
            fprintf(stderr, "apex: %s\n", r.error.len ? apx_cstr(&r.error) : "no results");
            if (verbose)
                for (size_t i = 0; i < r.attempts_n; i++) {
                    const search_attempt* a = &r.attempts[i];
                    fprintf(stderr, "  [%s t%d] %-12s %-28s %s\n", a->ok ? "+" : "-", a->tier,
                            apx_cstr(&a->engine), apx_cstr(&a->reason), apx_cstr(&a->engine_info));
                }
        }
        search_result_free(&r);
        return 1;
    }

    if (json_out) {
        apx_str j = {0};
        search_result_json(&j, query, &r, limit, false);
        printf("%s\n", apx_cstr(&j));
        apx_str_free(&j);
        if (verbose) {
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
    for (size_t i = 0; i < r.web_n; i++) {
        if (n++ >= limit) break;
        printf("%s\n", apx_cstr(&r.web[i].title));
        printf("  %s\n", apx_cstr(&r.web[i].url));
        if (r.web[i].snippet.len) {
            apx_str trunc = {0};
            util_utf8_truncate(&trunc, apx_cstr(&r.web[i].snippet), 240);
            printf("  %s\n", apx_cstr(&trunc));
            apx_str_free(&trunc);
        }
        printf("\n");
    }
    if (verbose) {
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

int main(int argc, char** argv) {
    if (argc > 2 && strcmp(argv[1], "--parse-sample") == 0) {
        const char* engine = argv[2];
        const char* file = argc > 3 ? argv[3] : NULL;
        apx_str body = {0};
        if (file) util_read_file(&body, file);
        engines_outcome out;
        engines_outcome_init(&out);
        engines_parse_capture(&out, engine, apx_cstr(&body));
        printf("engine=%s ok=%d count=%zu\n", engine, (int)out.ok, engines_outcome_count(&out));
        int n = 0;
        for (size_t i = 0; i < out.web_n; i++) {
            apx_str trunc = {0};
            util_utf8_truncate(&trunc, apx_cstr(&out.web[i].snippet), 100);
            printf("[%d] %s\n    %s\n    %s\n", n++, apx_cstr(&out.web[i].title),
                   apx_cstr(&out.web[i].url), apx_cstr(&trunc));
            apx_str_free(&trunc);
        }
        int rc = engines_outcome_count(&out) > 0 ? 0 : 1;
        engines_outcome_free(&out);
        apx_str_free(&body);
        return rc;
    }

    apx_str query = {0}, output = {0}, engine = {0};
    apx_str_assign_c(&output, "plain");
    bool verbose = false;
    int tier_timeout = 1000, limit = 20, cycles = 3;

    for (int i = 1; i < argc; i++) {
        const char* a = argv[i];
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            printf("%s", kUsage);
            return 0;
        } else if (strcmp(a, "--selftest") == 0) {
            return selftest_run_all();
        } else if (strcmp(a, "-o") == 0 || strcmp(a, "--output") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "missing value for --output\n");
                return 2;
            }
            apx_str_assign_c(&output, argv[++i]);
        } else if (strcmp(a, "-e") == 0 || strcmp(a, "--engine") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "missing value for --engine\n");
                return 2;
            }
            apx_str_assign_c(&engine, argv[++i]);
        } else if (strcmp(a, "-t") == 0 || strcmp(a, "--tier-timeout") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "missing value for --tier-timeout\n");
                return 2;
            }
            tier_timeout = atoi(argv[++i]);
            if (tier_timeout <= 0) tier_timeout = 1000;
        } else if (strcmp(a, "-c") == 0 || strcmp(a, "--cycles") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "missing value for --cycles\n");
                return 2;
            }
            cycles = atoi(argv[++i]);
            if (cycles <= 0) cycles = 3;
        } else if (strcmp(a, "-n") == 0 || strcmp(a, "--limit") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "missing value for --limit\n");
                return 2;
            }
            limit = atoi(argv[++i]);
            if (limit <= 0) limit = 20;
        } else if (strcmp(a, "-v") == 0 || strcmp(a, "--verbose") == 0) {
            verbose = true;
        } else if (strcmp(a, "--no-color") == 0) {
            util_g_no_color = true;
        } else if (a[0] == '-' && a[1] != '\0' && strcmp(a, "-") != 0) {
            fprintf(stderr, "unknown option: %s\n\n%s", a, kUsage);
            return 2;
        } else {
            if (query.len) apx_str_append_c(&query, " ");
            apx_str_append_c(&query, a);
        }
    }

    bool json_out = strcmp(apx_cstr(&output), "json") == 0 || strcmp(apx_cstr(&output), "j") == 0;

    if (engine.len) {
        bool known = false;
        size_t n_ids = 0;
        const char* const* ids = engines_ids(&n_ids);
        for (size_t i = 0; i < n_ids; i++)
            if (strcmp(ids[i], apx_cstr(&engine)) == 0) known = true;
        if (!known) {
            fprintf(stderr, "unknown engine '%s' (try: brave, duckduckgo, startpage, mojeek, "
                            "ecosia, yahoo, google, bing)\n",
                    apx_cstr(&engine));
            apx_str_free(&query);
            apx_str_free(&output);
            apx_str_free(&engine);
            return 2;
        }
    }

    if (query.len == 0 && engine.len == 0) {
        printf("%s", kUsage);
        apx_str_free(&query);
        apx_str_free(&output);
        apx_str_free(&engine);
        return 0;
    }

    int rc = cmd_search(apx_cstr(&query), apx_cstr(&engine), json_out, verbose, tier_timeout,
                        cycles, limit);
    apx_str_free(&query);
    apx_str_free(&output);
    apx_str_free(&engine);
    return rc;
}