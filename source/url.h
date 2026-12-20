#ifndef APEX_URL_H
#define APEX_URL_H

#include <stdbool.h>
#include <stddef.h>

#include "util.h"

typedef struct url_parsed {
    apx_str scheme;
    apx_str host;
    apx_str port;
    apx_str path;
    apx_str query;
    apx_str fragment;
} url_parsed;

void url_parsed_init(url_parsed* p);
void url_parsed_free(url_parsed* p);
void url_parsed_str(const url_parsed* p, apx_str* out);

bool url_parse(url_parsed* out, const char* s);

void url_resolve(apx_str* out, const char* base, const char* ref);

void url_query_params(apx_kv_vec* out, const char* query);
bool url_get_param(apx_str* out, const char* url_or_query, const char* name);

void url_canonical_key(apx_str* out, const char* u);

void url_host(apx_str* out, const char* u);
void url_breadcrumb(apx_str* out, const char* u);

#endif