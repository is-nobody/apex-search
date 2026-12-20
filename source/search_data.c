#include "search.h"

#include <stdlib.h>
#include <string.h>

#include "json.h"
#include "url.h"

static const char* const kTier0[] = {"brave", "duckduckgo", "startpage"};
static const char* const kTier1[] = {"mojeek", "ecosia", "yahoo"};
static const char* const kTier2[] = {"google", "bing", "mojeek"};

static const search_tier_info kTiers[] = {
    {kTier0, 3},
    {kTier1, 3},
    {kTier2, 3},
};
#define K_TIER_COUNT (sizeof kTiers / sizeof kTiers[0])

static const int kWindows[] = {1, 1, 5};
#define K_WINDOW_COUNT (sizeof kWindows / sizeof kWindows[0])

const search_tier_info* search_tiers(size_t* n_tiers) {
    *n_tiers = K_TIER_COUNT;
    return kTiers;
}

const int* search_tier_windows(size_t* n) {
    *n = K_WINDOW_COUNT;
    return kWindows;
}

void search_attempt_init(search_attempt* a) {
    memset(a, 0, sizeof *a);
}

void search_attempt_free(search_attempt* a) {
    apx_str_free(&a->engine);
    apx_str_free(&a->reason);
    apx_str_free(&a->engine_info);
}

void search_attempt_copy(search_attempt* dst, const search_attempt* src) {
    search_attempt_init(dst);
    apx_str_assign(&dst->engine, apx_cstr(&src->engine), src->engine.len);
    dst->tier = src->tier;
    dst->ok = src->ok;
    apx_str_assign(&dst->reason, apx_cstr(&src->reason), src->reason.len);
    apx_str_assign(&dst->engine_info, apx_cstr(&src->engine_info), src->engine_info.len);
    dst->results = src->results;
    dst->elapsed_ms = src->elapsed_ms;
}

void search_result_init(search_result* r) {
    memset(r, 0, sizeof *r);
}

void search_result_free(search_result* r) {
    apx_str_free(&r->engine);
    apx_str_free(&r->error);
    for (size_t i = 0; i < r->web_n; i++) engines_web_result_free(&r->web[i]);
    free(r->web);
    for (size_t i = 0; i < r->attempts_n; i++) search_attempt_free(&r->attempts[i]);
    free(r->attempts);
    r->web = NULL;
    r->web_n = r->web_cap = 0;
    r->attempts = NULL;
    r->attempts_n = r->attempts_cap = 0;
}

size_t search_result_count(const search_result* r) {
    return r->web_n;
}

void search_dedupe_web(engines_web_result** v, size_t* n) {
    engines_web_result* out = NULL;
    size_t out_n = 0, out_cap = 0;
    apx_str* seen = NULL;
    size_t seen_n = 0, seen_cap = 0;

    for (size_t i = 0; i < *n; i++) {
        apx_str key = {0};
        url_canonical_key(&key, apx_cstr(&(*v)[i].url));
        bool dup = false;
        if (key.len == 0) {
            dup = true;
        } else {
            for (size_t k = 0; k < seen_n; k++) {
                if (strcmp(apx_cstr(&seen[k]), apx_cstr(&key)) == 0) {
                    dup = true;
                    break;
                }
            }
        }
        if (dup) {
            apx_str_free(&key);
            engines_web_result_free(&(*v)[i]);
            continue;
        }
        if (seen_n == seen_cap) {
            seen_cap = seen_cap ? seen_cap * 2 : 16;
            seen = (apx_str*)realloc(seen, seen_cap * sizeof(apx_str));
            if (!seen) apx_oom();
        }
        seen[seen_n++] = key;
        if (out_n == out_cap) {
            out_cap = out_cap ? out_cap * 2 : 16;
            out = (engines_web_result*)realloc(out, out_cap * sizeof(engines_web_result));
            if (!out) apx_oom();
        }
        out[out_n++] = (*v)[i];
    }
    for (size_t i = 0; i < seen_n; i++) apx_str_free(&seen[i]);
    free(seen);
    free(*v);
    *v = out;
    *n = out_n;
}

static void attempts_json(apx_str* out, const search_result* r) {
    apx_str_append_ch(out, '[');
    for (size_t i = 0; i < r->attempts_n; i++) {
        if (i) apx_str_append_ch(out, ',');
        search_attempt_json(out, &r->attempts[i]);
    }
    apx_str_append_ch(out, ']');
}

void search_attempt_json(apx_str* out, const search_attempt* a) {
    apx_str_append_c(out, "{\"engine\":\"");
    json_escape(out, apx_cstr(&a->engine));
    apx_str_append_c(out, "\",\"tier\":");
    apx_str_append_int(out, a->tier);
    apx_str_append_c(out, ",\"ok\":");
    apx_str_append_c(out, a->ok ? "true" : "false");
    apx_str_append_c(out, ",\"results\":");
    apx_str_append_int(out, (long long)a->results);
    apx_str_append_c(out, ",\"elapsed_ms\":");
    apx_str_append_int(out, (long long)a->elapsed_ms);
    apx_str_append_c(out, ",\"reason\":\"");
    json_escape(out, apx_cstr(&a->reason));
    apx_str_append_c(out, "\",\"info\":\"");
    json_escape(out, apx_cstr(&a->engine_info));
    apx_str_append_c(out, "\"}");
}

void search_result_json(apx_str* out, const char* query, const search_result* r, int limit,
                        bool with_attempts) {
    apx_str_clear(out);
    if (!r->ok) {
        apx_str_append_c(out, "{\"ok\":false,\"error\":\"");
        json_escape(out, r->error.len ? apx_cstr(&r->error) : "no results");
        apx_str_append_c(out, "\"");
        if (with_attempts) {
            apx_str_append_c(out, ",\"attempts\":");
            attempts_json(out, r);
        }
        apx_str_append_c(out, "}");
        return;
    }
    apx_str_append_c(out, "{\"ok\":true,\"query\":\"");
    json_escape(out, query);
    apx_str_append_c(out, "\",\"engine\":\"");
    json_escape(out, apx_cstr(&r->engine));
    apx_str_append_c(out, "\",\"tier\":");
    apx_str_append_int(out, r->tier);
    apx_str_append_c(out, ",\"elapsed_ms\":");
    apx_str_append_int(out, (long long)r->total_elapsed_ms);
    apx_str_append_c(out, ",\"results\":[");
    int n = 0;
    for (size_t i = 0; i < r->web_n; i++) {
        if (n++ >= limit) break;
        if (n > 1) apx_str_append_ch(out, ',');
        apx_str_append_c(out, "{\"type\":\"web\",\"title\":\"");
        json_escape(out, apx_cstr(&r->web[i].title));
        apx_str_append_c(out, "\",\"url\":\"");
        json_escape(out, apx_cstr(&r->web[i].url));
        apx_str_append_c(out, "\",\"display_url\":\"");
        json_escape(out, apx_cstr(&r->web[i].display_url));
        apx_str_append_c(out, "\",\"description\":\"");
        json_escape(out, apx_cstr(&r->web[i].snippet));
        apx_str_append_c(out, "\"}");
    }
    apx_str_append_c(out, "]");
    if (with_attempts) {
        apx_str_append_c(out, ",\"attempts\":");
        attempts_json(out, r);
    }
    apx_str_append_c(out, "}");
}