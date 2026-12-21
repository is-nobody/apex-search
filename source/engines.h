// source/engines.h
// Implementation of Engines for Apex Search
// https://github.com/is-nobody/apex-search
// MIT license
#ifndef APEX_ENGINES_H
#define APEX_ENGINES_H

#include <stdbool.h>
#include <stddef.h>

#include "util.h"

// one organic web result extracted from a search engine page
typedef struct engines_web_result {
    apx_str title;                                 // result title
    apx_str url;                                   // target url after unwrapping
    apx_str display_url;                           // pretty url shown to the user
    apx_str snippet;                               // text snippet under the title
} engines_web_result;

// outcome of one engine search: status flags, diagnostics and collected results
typedef struct engines_outcome {
    bool ok;                                       // results were parsed
    bool blocked;                                  // bot wall was detected
    bool timeout;                                  // request timed out
    apx_str error;                                 // error message on failure
    apx_str engine_info;                           // status/size/elapsed diagnostics
    engines_web_result* web;                       // array of web results
    size_t web_n, web_cap;                         // used count and capacity
} engines_outcome;

// resets a web result to an empty state
void engines_web_result_init(engines_web_result* r);
// frees all strings owned by a web result
void engines_web_result_free(engines_web_result* r);
// resets an outcome to an empty state
void engines_outcome_init(engines_outcome* o);
// frees an outcome and its web result array
void engines_outcome_free(engines_outcome* o);
// deep-copies an outcome, duplicating every web result
void engines_outcome_copy(engines_outcome* dst, const engines_outcome* src);
// returns the number of collected web results
size_t engines_outcome_count(const engines_outcome* o);
// appends a web result, growing the array geometrically
void engines_outcome_push_web(engines_outcome* o, apx_str title, apx_str url, apx_str display_url,
                              apx_str snippet);

// returns the id list of all engines and sets *n to its length
const char* const* engines_ids(size_t* n);

// runs one engine end to end, filling out with results or an error
void engines_search(engines_outcome* out, const char* engine_id, const char* query,
                    int timeout_ms);

// parses a captured html body offline for engine testing, no network use
void engines_parse_capture(engines_outcome* out, const char* engine_id, const char* body);

// decodes known engine redirect wrappers into the destination url
void engines_unwrap_redirect(apx_str* out, const char* u);

// true when the url is a brave /go redirect wrapper
bool engines_is_brave_cloak(const char* u);

#endif