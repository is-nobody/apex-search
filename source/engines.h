#ifndef APEX_ENGINES_H
#define APEX_ENGINES_H

#include <stdbool.h>
#include <stddef.h>

#include "util.h"

typedef struct engines_web_result {
    apx_str title;
    apx_str url;
    apx_str display_url;
    apx_str snippet;
} engines_web_result;

typedef struct engines_outcome {
    bool ok;
    bool blocked;
    bool timeout;
    apx_str error;
    apx_str engine_info;
    engines_web_result* web;
    size_t web_n, web_cap;
} engines_outcome;

void engines_web_result_init(engines_web_result* r);
void engines_web_result_free(engines_web_result* r);
void engines_outcome_init(engines_outcome* o);
void engines_outcome_free(engines_outcome* o);
void engines_outcome_copy(engines_outcome* dst, const engines_outcome* src);
size_t engines_outcome_count(const engines_outcome* o);
void engines_outcome_push_web(engines_outcome* o, apx_str title, apx_str url, apx_str display_url,
                              apx_str snippet);

const char* const* engines_ids(size_t* n);

void engines_search(engines_outcome* out, const char* engine_id, const char* query,
                    int timeout_ms);

void engines_parse_capture(engines_outcome* out, const char* engine_id, const char* body);

void engines_unwrap_redirect(apx_str* out, const char* u);

bool engines_is_brave_cloak(const char* u);

#endif