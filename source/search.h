#ifndef APEX_SEARCH_H
#define APEX_SEARCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "engines.h"
#include "util.h"

typedef struct search_attempt {
    apx_str engine;
    int tier;
    bool ok;
    apx_str reason;
    apx_str engine_info;
    size_t results;
    int64_t elapsed_ms;
} search_attempt;

void search_attempt_init(search_attempt* a);
void search_attempt_free(search_attempt* a);
void search_attempt_copy(search_attempt* dst, const search_attempt* src);

typedef struct search_result {
    bool ok;
    apx_str engine;
    int tier;
    apx_str error;
    engines_web_result* web;
    size_t web_n, web_cap;
    search_attempt* attempts;
    size_t attempts_n, attempts_cap;
    int64_t total_elapsed_ms;
} search_result;

void search_result_init(search_result* r);
void search_result_free(search_result* r);
size_t search_result_count(const search_result* r);

typedef struct search_tier_info {
    const char* const* engines;
    size_t n;
} search_tier_info;

const search_tier_info* search_tiers(size_t* n_tiers);
const int* search_tier_windows(size_t* n);

void search_dedupe_web(engines_web_result** v, size_t* n);

void search_result_json(apx_str* out, const char* query, const search_result* r, int limit,
                        bool with_attempts);

void search_attempt_json(apx_str* out, const search_attempt* a);

void search_run(search_result* res, const char* query, int tier_timeout_ms, int max_cycles);

#endif