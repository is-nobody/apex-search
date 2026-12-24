// source/http.h
// Implementation of HTTP for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#ifndef SINTER_HTTP_H
#define SINTER_HTTP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "identity.h"
#include "tls.h"
#include "util.h"

// parsed result of one http exchange, redirects included
typedef struct http_response {
    int status;                                    // http status code, 0 if none received
    apx_str reason;                                // reason phrase from the status line
    apx_kv_map headers;                            // response headers, keys lowercased
    apx_kv_vec set_cookies;                        // raw set-cookie header values
    apx_str body;                                  // decoded response body
    apx_str final_url;                              // url after following redirects
    apx_str error;                                 // error message, empty on success
    int64_t elapsed_ms;                            // wall-clock duration of the exchange
} http_response;

// zeroes the struct, no allocation
void http_response_init(http_response* r);
// releases all owned strings and header storage
void http_response_free(http_response* r);
// frees then reinitializes for reuse
void http_response_reset(http_response* r);
// transfers ownership of src into dst, leaves src zeroed
void http_response_move(http_response* dst, http_response* src);

// one outgoing request with options and attached identity
typedef struct http_request {
    apx_str method;                                // request method, defaults to GET
    apx_str url;                                   // absolute request url
    apx_kv_map headers;                            // extra request headers
    apx_str body;                                  // request payload
    int timeout_ms;                                // overall deadline, negative means capped
    int max_redirects;                             // redirect follow limit
    bool use_cookies;                              // maintain a jar across redirects
    bool http2;                                    // prefer http/2 over https
    identity_persona* persona;                      // browser identity for headers
} http_request;

// zeroes the struct and applies request defaults
void http_request_init(http_request* r);
// releases request-owned memory including the persona
void http_request_free(http_request* r);
// deep copy, the persona is duplicated so it can outlive src
void http_request_copy(http_request* dst, const http_request* src);

// one stored cookie keyed by host and name
typedef struct http_cookie {
    apx_str host;                                  // host the cookie belongs to
    apx_str name;                                  // cookie name
    apx_str value;                                 // cookie value
} http_cookie;

// growable list of cookies kept sorted by (host, name)
typedef struct http_cookie_jar {
    http_cookie* items;                            // cookie array
    size_t n, cap;                                 // count and capacity
} http_cookie_jar;

// zeroes the jar, no allocation
void http_cookie_jar_init(http_cookie_jar* j);
// frees every cookie and the array
void http_cookie_jar_free(http_cookie_jar* j);
// parses set-cookie headers from resp and merges them into the jar
void http_cookie_jar_store(http_cookie_jar* j, const char* host, const http_response* resp);
// renders the cookie header value for the given host into out
void http_cookie_jar_header_for(const http_cookie_jar* j, const char* host, apx_str* out);

// performs the full fetch with redirects, cookies and compression handling
void http_fetch(http_response* out, const http_request* req_in);

// convenience wrapper: simple GET with a timeout
void http_get(http_response* out, const char* url, int timeout_ms);

// fallback user agent string used when no persona is attached
extern const char* const http_k_user_agent;
// fills in browser-like headers from the persona, existing ones win
void http_add_browser_headers(http_request* r);

#endif