// source/url.h
// Implementation of URL for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#ifndef SINTER_URL_H
#define SINTER_URL_H

#include <stdbool.h>
#include <stddef.h>

#include "util.h"

// the six components of a parsed absolute url
typedef struct url_parsed {
    apx_str scheme;                                // lowercased scheme without ':', e.g. https
    apx_str host;                                  // lowercased hostname, no userinfo
    apx_str port;                                  // port digits, empty when default
    apx_str path;                                  // path starting with '/'
    apx_str query;                                 // query without the leading '?'
    apx_str fragment;                              // fragment without the leading '#'
} url_parsed;

// zeroes a parsed url before use
void url_parsed_init(url_parsed* p);
// frees all six component strings
void url_parsed_free(url_parsed* p);
// rebuilds the url string from its components, adding back delimiters
void url_parsed_str(const url_parsed* p, apx_str* out);

// parses an absolute http-style url, false when the input is not one
bool url_parse(url_parsed* out, const char* s);

// resolves a reference against a base url (absolute, root-relative or relative)
void url_resolve(apx_str* out, const char* base, const char* ref);

// splits a query string into percent-decoded key/value pairs
void url_query_params(apx_kv_vec* out, const char* query);
// extracts one query parameter value by name, false when absent
bool url_get_param(apx_str* out, const char* url_or_query, const char* name);

// builds a canonical cache key: no www, trailing slashes or tracking params
void url_canonical_key(apx_str* out, const char* u);

// extracts the hostname without a leading www.
void url_host(apx_str* out, const char* u);
// builds a short "host › seg › seg" display string for a url
void url_breadcrumb(apx_str* out, const char* u);

#endif