#ifndef APEX_HTTP_H
#define APEX_HTTP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "identity.h"
#include "tls.h"
#include "util.h"

typedef struct http_response {
    int status;
    apx_str reason;
    apx_kv_map headers;
    apx_kv_vec set_cookies;
    apx_str body;
    apx_str final_url;
    apx_str error;
    int64_t elapsed_ms;
} http_response;

void http_response_init(http_response* r);
void http_response_free(http_response* r);
void http_response_reset(http_response* r);
void http_response_move(http_response* dst, http_response* src);

typedef struct http_request {
    apx_str method;
    apx_str url;
    apx_kv_map headers;
    apx_str body;
    int timeout_ms;
    int max_redirects;
    bool use_cookies;
    bool http2;
    identity_persona* persona;
} http_request;

void http_request_init(http_request* r);
void http_request_free(http_request* r);
void http_request_copy(http_request* dst, const http_request* src);

typedef struct http_cookie {
    apx_str host;
    apx_str name;
    apx_str value;
} http_cookie;

typedef struct http_cookie_jar {
    http_cookie* items;
    size_t n, cap;
} http_cookie_jar;

void http_cookie_jar_init(http_cookie_jar* j);
void http_cookie_jar_free(http_cookie_jar* j);
void http_cookie_jar_store(http_cookie_jar* j, const char* host, const http_response* resp);
void http_cookie_jar_header_for(const http_cookie_jar* j, const char* host, apx_str* out);

void http_fetch(http_response* out, const http_request* req_in);

void http_get(http_response* out, const char* url, int timeout_ms);

extern const char* const http_k_user_agent;

void http_add_browser_headers(http_request* r);

#endif