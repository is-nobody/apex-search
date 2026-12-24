// source/search.h
// Implementation of Search for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#ifndef SINTER_SEARCH_H
#define SINTER_SEARCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "engines.h"
#include "util.h"

// one engine attempt: what was tried, whether it worked and why not
typedef struct search_attempt {
    apx_str engine;       // engine id, e.g. "brave"
    int tier;             // 1-based tier the engine ran in
    bool ok;              // true when it returned usable results
    apx_str reason;       // failure or completion reason
    apx_str engine_info;  // human-readable engine details
    size_t results;       // number of parsed results
    int64_t elapsed_ms;   // attempt duration in milliseconds
} search_attempt;

// zero an attempt record without freeing anything
void search_attempt_init(search_attempt* a);
// free the strings owned by an attempt record
void search_attempt_free(search_attempt* a);
// deep-copy an attempt record into a fresh destination
void search_attempt_copy(search_attempt* dst, const search_attempt* src);

// final race outcome: the winning engine, its results and the full trace
typedef struct search_result {
    bool ok;                          // true when some engine won the race
    engines_kind kind;                // which kind of search was run
    apx_str engine;                   // winning engine id
    int tier;                         // tier the winner ran in
    apx_str error;                    // error text when nothing won
    engines_web_result* web;          // deduped web results
    size_t web_n, web_cap;            // result count and capacity
    engines_image_result* images;     // deduped image results
    size_t images_n, images_cap;      // image count and capacity
    engines_video_result* videos;     // deduped video results
    size_t videos_n, videos_cap;      // video count and capacity
    search_attempt* attempts;         // full attempt trace
    size_t attempts_n, attempts_cap;  // attempt count and capacity
    int64_t total_elapsed_ms;         // wall time of the whole search
} search_result;

// zero a search result
void search_result_init(search_result* r);
// free all storage owned by a search result
void search_result_free(search_result* r);
// return the number of results the result kind carries
size_t search_result_count(const search_result* r);

// one fallback tier: a set of engines fired in parallel
typedef struct search_tier_info {
    const char* const* engines;  // engine ids of this tier
    size_t n;                    // number of engines in this tier
} search_tier_info;

// return the static web tier table and write the tier count to n_tiers
const search_tier_info* search_tiers(size_t* n_tiers);
// return the static image tier table and write the tier count to n_tiers;
// only engines with an image flow are listed, in the same fallback order
const search_tier_info* search_image_tiers(size_t* n_tiers);
// return the static video tier table and write the tier count to n_tiers;
// only engines with a video flow are listed, in the same fallback order
const search_tier_info* search_video_tiers(size_t* n_tiers);
// return the static per-tier window units and write the count to n
const int* search_tier_windows(size_t* n);

// remove duplicate urls in place, keeping the first occurrence
void search_dedupe_web(engines_web_result** v, size_t* n);
// remove duplicate image urls in place, keeping the first occurrence
void search_dedupe_images(engines_image_result** v, size_t* n);
// remove duplicate video urls in place, keeping the first occurrence
void search_dedupe_videos(engines_video_result** v, size_t* n);

// serialize a whole search result to json, honoring limit and with_attempts
void search_result_json(apx_str* out, const char* query, const search_result* r, int limit,
                        bool with_attempts);

// serialize a single attempt record to json
void search_attempt_json(apx_str* out, const search_attempt* a);

// run the tiered engine race and fill res
void search_run(search_result* res, engines_kind kind, const char* query, int tier_timeout_ms,
                int max_cycles);

#endif
