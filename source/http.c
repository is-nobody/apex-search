// source/http.c
// Implementation of HTTP for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#include "http.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "h2.h"
#include "inflate.h"
#include "net.h"
#include "url.h"
#include "wasm/relay.h"

// chrome-on-windows identity used when no persona supplies a user agent
const char* const http_k_user_agent =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";

// zeroes the struct, no allocation
void http_response_init(http_response* r) {
    memset(r, 0, sizeof *r);
}

// releases every owned string and collection
void http_response_free(http_response* r) {
    apx_str_free(&r->reason);
    apx_kv_map_free(&r->headers);
    apx_kv_vec_free(&r->set_cookies);
    apx_str_free(&r->body);
    apx_str_free(&r->final_url);
    apx_str_free(&r->error);
}

// frees then reinitializes for reuse
void http_response_reset(http_response* r) {
    http_response_free(r);
    http_response_init(r);
}

// moves src into dst, leaving src zeroed
void http_response_move(http_response* dst, http_response* src) {
    http_response_free(dst);                         // drop whatever dst held before
    *dst = *src;
    http_response_init(src);                        // caller keeps owning only dst
}

// zeroes the struct and applies request defaults
void http_request_init(http_request* r) {
    memset(r, 0, sizeof *r);
    apx_str_assign_c(&r->method, "GET");            // default method
    r->timeout_ms = 10000;                           // ten second overall budget
    r->max_redirects = 5;                           // browsers cap at ~20, 5 is plenty
    r->use_cookies = true;
    r->http2 = false;
    r->persona = NULL;                              // identity attached later
}

// releases request-owned memory including the persona
void http_request_free(http_request* r) {
    apx_str_free(&r->method);
    apx_str_free(&r->url);
    apx_kv_map_free(&r->headers);
    apx_str_free(&r->body);
    if (r->persona) {
        identity_persona_free(r->persona);
        free(r->persona);
        r->persona = NULL;
    }
}

// deep copy, the persona is duplicated so it can outlive src
void http_request_copy(http_request* dst, const http_request* src) {
    http_request_init(dst);
    apx_str_assign(&dst->method, apx_cstr(&src->method), src->method.len);
    apx_str_assign(&dst->url, apx_cstr(&src->url), src->url.len);
    for (size_t i = 0; i < src->headers.n; i++)
        apx_kv_map_set(&dst->headers, apx_cstr(&src->headers.items[i].key),
                       apx_cstr(&src->headers.items[i].val), src->headers.items[i].val.len);
    apx_str_assign(&dst->body, apx_cstr(&src->body), src->body.len);
    dst->timeout_ms = src->timeout_ms;
    dst->max_redirects = src->max_redirects;
    dst->use_cookies = src->use_cookies;
    dst->http2 = src->http2;
    if (src->persona) {
        dst->persona = (identity_persona*)malloc(sizeof(identity_persona));
        if (!dst->persona) apx_oom();
        identity_persona_init(dst->persona);
        identity_persona_copy(dst->persona, src->persona);
    }
}

// zeroes the jar, no allocation
void http_cookie_jar_init(http_cookie_jar* j) {
    memset(j, 0, sizeof *j);
}

// frees every cookie and the array
void http_cookie_jar_free(http_cookie_jar* j) {
    for (size_t i = 0; i < j->n; i++) {
        apx_str_free(&j->items[i].host);
        apx_str_free(&j->items[i].name);
        apx_str_free(&j->items[i].value);
    }
    free(j->items);
    memset(j, 0, sizeof *j);                       // leave it usable again
}

// orders cookies by host then name, used for the sorted insert below
static int cookie_cmp(const char* host, const char* name, const http_cookie* c) {
    int r = strcmp(host, apx_cstr(&c->host));
    if (r) return r;                                // hosts differ, that decides
    return strcmp(name, apx_cstr(&c->name));        // same host, compare names
}

// parses set-cookie headers and merges them into the sorted jar: existing
// (host, name) pairs get their value replaced, new ones are inserted in order
void http_cookie_jar_store(http_cookie_jar* j, const char* host, const http_response* resp) {
    for (size_t i = 0; i < resp->set_cookies.n; i++) {
        const apx_str* pair = &resp->set_cookies.items[i].val;
        const char* semi = memchr(apx_cstr(pair), ';', pair->len);  // attributes start after ;
        apx_str kv = {0};
        if (semi)                                   // keep only the name=value part
            apx_str_assign(&kv, apx_cstr(pair), (size_t)(semi - apx_cstr(pair)));
        else
            apx_str_assign(&kv, apx_cstr(pair), pair->len);

        const char* eq = memchr(apx_cstr(&kv), '=', kv.len);
        if (!eq) {                                   // malformed cookie, skip it
            apx_str_free(&kv);
            continue;
        }
        apx_str name = {0}, value = {0};
        apx_str_assign(&name, apx_cstr(&kv), (size_t)(eq - apx_cstr(&kv)));
        apx_str_assign(&value, eq + 1, kv.len - (size_t)(eq - apx_cstr(&kv)) - 1);
        util_trim(&name);
        util_trim(&value);
        if (name.len == 0) {                         // empty name, skip it
            apx_str_free(&name);
            apx_str_free(&value);
            apx_str_free(&kv);
            continue;
        }

        size_t lo = 0;                               // binary-search style scan for the slot
        while (lo < j->n && cookie_cmp(host, apx_cstr(&name), &j->items[lo]) > 0) lo++;
        if (lo < j->n && cookie_cmp(host, apx_cstr(&name), &j->items[lo]) == 0) {
            apx_str_assign(&j->items[lo].value, apx_cstr(&value), value.len);  // update in place
        } else {
            if (j->n == j->cap) {                    // grow the cookie array
                j->cap = j->cap ? j->cap * 2 : 8;
                j->items = (http_cookie*)realloc(j->items, j->cap * sizeof(http_cookie));
                if (!j->items) apx_oom();
            }
            memmove(j->items + lo + 1, j->items + lo, (j->n - lo) * sizeof(http_cookie));  // shift
            memset(&j->items[lo], 0, sizeof(http_cookie));
            apx_str_assign_c(&j->items[lo].host, host);
            j->items[lo].name = name;                // jar takes ownership of name/value
            j->items[lo].value = value;
            name = (apx_str){0};                     // moved, frees below are no-ops
            value = (apx_str){0};
            j->n++;
        }
        apx_str_free(&name);
        apx_str_free(&value);
        apx_str_free(&kv);
    }
}

// renders the cookie header value for the exact host, name=value; name=value
void http_cookie_jar_header_for(const http_cookie_jar* j, const char* host, apx_str* out) {
    apx_str_clear(out);
    bool first = true;
    for (size_t i = 0; i < j->n; i++) {
        if (strcmp(host, apx_cstr(&j->items[i].host)) != 0) continue;  // not this host
        if (!first) apx_str_append_c(out, "; ");    // separator between pairs
        first = false;
        apx_str_append_str(out, &j->items[i].name);
        apx_str_append_ch(out, '=');
        apx_str_append_str(out, &j->items[i].value);
    }
}

// fills in browser-like headers from the persona; headers already present win
void http_add_browser_headers(http_request* r) {
    if (!r->persona) {
        r->persona = (identity_persona*)malloc(sizeof(identity_persona));
        if (!r->persona) apx_oom();
        identity_persona_init(r->persona);
        identity_generate(r->persona, 0, 0);         // deterministic random identity
    }
    const identity_persona* p = r->persona;
    if (!apx_kv_map_find(&r->headers, "User-Agent"))
        apx_kv_map_set(&r->headers, "User-Agent", apx_cstr(&p->user_agent), p->user_agent.len);
    if (!apx_kv_map_find(&r->headers, "Accept"))
        apx_kv_map_set(&r->headers, "Accept",
                       "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
                       strlen("text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"));
    if (!apx_kv_map_find(&r->headers, "Accept-Language"))
        apx_kv_map_set(&r->headers, "Accept-Language", apx_cstr(&p->accept_language),
                       p->accept_language.len);
    if (!apx_kv_map_find(&r->headers, "Accept-Encoding"))
        apx_kv_map_set(&r->headers, "Accept-Encoding", "gzip, deflate", strlen("gzip, deflate"));
    if (!apx_kv_map_find(&r->headers, "sec-ch-ua"))
        apx_kv_map_set(&r->headers, "sec-ch-ua", apx_cstr(&p->sec_ch_ua), p->sec_ch_ua.len);
    if (!apx_kv_map_find(&r->headers, "sec-ch-ua-mobile"))
        apx_kv_map_set(&r->headers, "sec-ch-ua-mobile", apx_cstr(&p->sec_ch_ua_mobile),
                       p->sec_ch_ua_mobile.len);
    if (!apx_kv_map_find(&r->headers, "sec-ch-ua-platform"))
        apx_kv_map_set(&r->headers, "sec-ch-ua-platform", apx_cstr(&p->sec_ch_ua_platform),
                       p->sec_ch_ua_platform.len);
    if (!apx_kv_map_find(&r->headers, "Upgrade-Insecure-Requests"))
        apx_kv_map_set(&r->headers, "Upgrade-Insecure-Requests", "1", 1);
    if (!apx_kv_map_find(&r->headers, "Sec-Fetch-Dest"))
        apx_kv_map_set(&r->headers, "Sec-Fetch-Dest", "document", strlen("document"));
    if (!apx_kv_map_find(&r->headers, "Sec-Fetch-Mode"))
        apx_kv_map_set(&r->headers, "Sec-Fetch-Mode", "navigate", strlen("navigate"));
    if (!apx_kv_map_find(&r->headers, "Sec-Fetch-Site"))
        apx_kv_map_set(&r->headers, "Sec-Fetch-Site", "none", 4);
    if (!apx_kv_map_find(&r->headers, "Sec-Fetch-User"))
        apx_kv_map_set(&r->headers, "Sec-Fetch-User", "?1", 2);
}

// copies the value of a header matched case-insensitively, cleared if missing
static void header_value(apx_str* out, const apx_kv_map* headers, const char* lc_name) {
    for (size_t i = 0; i < headers->n; i++) {
        if (util_iequals(apx_cstr(&headers->items[i].key), lc_name)) {  // case blind match
            apx_str_assign(out, apx_cstr(&headers->items[i].val), headers->items[i].val.len);
            return;
        }
    }
    apx_str_clear(out);                              // not found, empty result
}

#ifndef __EMSCRIPTEN__
// ms left until the deadline, -1 for none, clamped to at least 1
static int wire_op_timeout(int64_t deadline) {
    if (deadline < 0) return -1;                    // no timeout requested
    int64_t left = deadline - util_steady_ms();
    return left < 1 ? 1 : (int)left;                 // 1ms floor so poll never blocks forever
}
#endif

// sends a serialized request over tls or plain tcp and reads the raw reply.
// under emscripten the whole exchange is delegated to the wasm relay instead
static bool wire_exchange(const char* scheme, const char* host, const char* port,
                          const char* request, size_t request_len, apx_str* raw_out,
                          int64_t deadline, apx_str* err) {
#ifdef __EMSCRIPTEN__
    return wasm_relay_exchange(scheme, host, port, request, request_len, raw_out, deadline, err);
#else
    net_socket plain;
    net_socket_init(&plain);
    tls_client tls_c;
    tls_client_init(&tls_c);
    bool tls_conn = (strcmp(scheme, "https") == 0);  // https goes over tls, else raw tcp
    uint16_t p = (uint16_t)atoi(port);
    bool ok = false;

    if (tls_conn) {
        if (!tls_client_connect(&tls_c, host, p, wire_op_timeout(deadline))) {
            apx_str_assign_c(err, tls_client_error(&tls_c));  // tls handshake failed
            goto done;
        }
    } else {
        if (!net_socket_connect(&plain, host, p, wire_op_timeout(deadline))) {
            apx_str_assign_c(err, net_socket_error(&plain));  // tcp connect failed
            goto done;
        }
    }
    if (getenv("SINTER_DEBUG_HTTP")) {                // verbose connection logging
        fprintf(stderr, "[sinter-http] connected to %s:%u (tls=%d)\n", host, (unsigned)p,
                (int)tls_conn);
    }

    {
        bool sent = tls_conn
                        ? tls_client_write_all(&tls_c, (const uint8_t*)request, request_len,
                                               wire_op_timeout(deadline))
                        : net_socket_write_all(&plain, (const uint8_t*)request, request_len,
                                               wire_op_timeout(deadline));
        if (!sent) {                                 // write half failed
            apx_str_assign_c(err, tls_conn ? tls_client_error(&tls_c) : net_socket_error(&plain));
            goto done;
        }
    }

    apx_str_clear(raw_out);
    uint8_t buf[16384];
    for (;;) {                                       // read until eof or the cap
        int r = tls_conn ? tls_client_read_some(&tls_c, buf, sizeof buf, wire_op_timeout(deadline))
                         : net_socket_read_some(&plain, buf, sizeof buf, wire_op_timeout(deadline));
        if (r < 0) {
            apx_str_assign_c(err, tls_conn ? tls_client_error(&tls_c) : net_socket_error(&plain));
            goto done;
        }
        if (r == 0) break;                           // peer closed, response complete
        apx_str_append(raw_out, (const char*)buf, (size_t)r);
        if (raw_out->len > 8u * 1024 * 1024) break;  // 8mb safety cap on the raw buffer
    }
    ok = true;

done:
    net_socket_free(&plain);                          // frees are safe on unused handles
    tls_client_free(&tls_c);
    return ok;
#endif
}

// splits the raw reply into status line, headers and body, filling resp.
// tolerates both crlf and bare lf line endings
static bool parse_response_head(const apx_str* raw, http_response* resp) {
    const char* head_end = NULL;
    size_t sep = 0;
    const char* found = strstr(apx_cstr(raw), "\r\n\r\n");  // canonical separator
    if (found) {
        head_end = found;
        sep = 4;                                   // length of the separator
    } else {
        found = strstr(apx_cstr(raw), "\n\n");    // sloppy servers use bare lf
        if (found) {
            head_end = found;
            sep = 2;
        }
    }
    if (!head_end) {
        apx_str_assign_c(&resp->error, "http: no response header");  // body only, unusable
        return false;
    }
    size_t head_len = (size_t)(head_end - apx_cstr(raw));
    apx_str head = {0};
    apx_str_assign(&head, apx_cstr(raw), head_len);  // header section, first only
    apx_str_assign(&resp->body, head_end + sep, raw->len - head_len - sep);  // rest is the body

    const char* eol = memchr(head.data, '\n', head.len);  // end of the status line
    apx_str status_line = {0};
    if (eol)
        apx_str_assign(&status_line, head.data, (size_t)(eol - head.data));
    else
        apx_str_assign(&status_line, apx_cstr(&head), head.len);
    const char* sp1 = memchr(status_line.data, ' ', status_line.len);  // after "HTTP/1.1"
    if (!sp1 || (size_t)(sp1 - status_line.data) + 1 >= status_line.len) {
        apx_str_assign_c(&resp->error, "http: bad status line");
        apx_str_free(&head);
        apx_str_free(&status_line);
        return false;
    }
    size_t sp1_off = (size_t)(sp1 - status_line.data);
    const char* sp2 = memchr(sp1 + 1, ' ', status_line.len - sp1_off - 1);  // before the reason
    if (sp2)
        apx_str_assign(&resp->reason, sp2 + 1, status_line.len - (size_t)(sp2 - status_line.data) - 1);
    else
        apx_str_assign(&resp->reason, sp1 + 1, status_line.len - sp1_off - 1);
    {
        apx_str code = {0};
        apx_str_assign(&code, sp1 + 1, sp2 ? (size_t)(sp2 - sp1 - 1) : status_line.len - sp1_off - 1);
        resp->status = atoi(apx_cstr(&code));      // parse the numeric code
        apx_str_free(&code);
    }
    if (resp->status <= 0) {
        apx_str_assign_c(&resp->error, "http: bad status code");
        apx_str_free(&head);
        apx_str_free(&status_line);
        return false;
    }

    size_t pos = eol ? (size_t)(eol - head.data) + 1 : head.len;  // header lines start here
    while (pos < head.len) {
        const char* nl = memchr(head.data + pos, '\n', head.len - pos);
        apx_str line = {0};
        if (nl) {
            apx_str_assign(&line, head.data + pos, (size_t)(nl - (head.data + pos)));
            pos = (size_t)(nl - head.data) + 1;    // next line after this one
        } else {
            apx_str_assign(&line, head.data + pos, head.len - pos);
            pos = head.len;                        // last line without a newline
        }
        if (line.len && line.data[line.len - 1] == '\r') {  // tolerate crlf
            line.len--;
            line.data[line.len] = '\0';
        }
        if (line.len == 0) {                        // blank line ends the headers
            apx_str_free(&line);
            continue;
        }
        const char* colon = memchr(line.data, ':', line.len);
        if (!colon) {                              // junk line, skip it
            apx_str_free(&line);
            continue;
        }
        apx_str name = {0}, value = {0};
        apx_str_assign(&name, line.data, (size_t)(colon - line.data));
        util_to_lower(&name);                      // header names are stored lowercased
        util_trim(&name);
        apx_str_assign(&value, colon + 1, line.len - (size_t)(colon - line.data) - 1);
        util_trim(&value);
        if (strcmp(apx_cstr(&name), "set-cookie") == 0) {  // raw cookie, kept separate
            apx_kv sc;
            memset(&sc, 0, sizeof sc);
            apx_str_assign_c(&sc.key, "set-cookie");
            sc.val = value;
            value = (apx_str){0};                  // ownership moved into sc
            apx_kv_vec_push(&resp->set_cookies, sc);
        }
        apx_kv_map_set(&resp->headers, apx_cstr(&name), apx_cstr(&value), value.len);
        apx_str_free(&name);
        apx_str_free(&value);
        apx_str_free(&line);
    }
    apx_str_free(&head);
    apx_str_free(&status_line);
    return true;
}

// decodes a chunked transfer encoding body into a plain byte string
static void dechunk(apx_str* body) {
    apx_str out = {0};
    size_t pos = 0;
    for (;;) {
        const char* crlf = NULL;
        if (pos + 1 < body->len) {
            for (size_t k = pos; k + 1 < body->len; k++) {  // scan for the next line end
                if (body->data[k] == '\r' && body->data[k + 1] == '\n') {
                    crlf = body->data + k;
                    break;
                }
            }
        }
        if (!crlf) break;                          // no more size lines, done
        size_t eol = (size_t)(crlf - body->data);
        apx_str len_str = {0};
        apx_str_assign(&len_str, body->data + pos, eol - pos);
        const char* semi = memchr(len_str.data, ';', len_str.len);
        if (semi) {                                 // strip chunk extensions
            len_str.len = (size_t)(semi - len_str.data);
            len_str.data[len_str.len] = '\0';
        }
        util_trim(&len_str);
        unsigned long len = strtoul(apx_cstr(&len_str), NULL, 16);  // hex chunk size
        apx_str_free(&len_str);
        if (len == 0) break;                       // terminal chunk
        if (eol + 2 + len > body->len) len = body->len - eol - 2;  // clamp to what we have
        apx_str_append(&out, body->data + eol + 2, len);  // copy the chunk payload
        pos = eol + 2 + len + 2;                    // skip the trailing crlf
        if (pos >= body->len) break;                // truncated body, stop here
    }
    apx_str_free(body);
    *body = out;                                    // replace with the decoded body
}

// inflates a compressed response body based on content-encoding
static bool decode_body(http_response* resp) {
    apx_str enc = {0};
    header_value(&enc, &resp->headers, "content-encoding");
    util_to_lower(&enc);
    util_trim(&enc);
    if (enc.len == 0 || strcmp(apx_cstr(&enc), "identity") == 0) {
        apx_str_free(&enc);                          // uncompressed, nothing to do
        return true;
    }
    apx_str out = {0};
    bool ok = inflate_decompress(apx_cstr(&resp->body), resp->body.len, &out,
                                 strcmp(apx_cstr(&enc), "gzip") == 0 ? INFLATE_GZIP : INFLATE_AUTO,
                                 32 * 1024 * 1024);  // 32mb output cap
    if (!ok) {
        apx_str_assign_c(&resp->error, "http: failed to decode ");
        apx_str_append_str(&resp->error, &enc);     // report which encoding failed
        apx_str_append_c(&resp->error, " body");
        apx_str_free(&out);
        apx_str_free(&enc);
        return false;
    }
    apx_str_free(&resp->body);
    resp->body = out;                                // swap in the decoded body
    apx_str_free(&enc);
    return true;
}

// the statuses that carry a redirect target in the location header
static bool should_redirect(int status) {
    return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
}

// the order real chrome sends its headers, imitated to blend in with browsers
static const char* const kHeaderOrder[] = {
    "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "Upgrade-Insecure-Requests",
    "User-Agent", "Accept", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-User",
    "Sec-Fetch-Dest", "Referer", "Accept-Encoding", "Accept-Language", "Origin",
    "Content-Type", "Content-Length",
};

// true when the header is one of the fixed-order browser headers
static bool header_is_ordered(const char* name) {
    for (size_t i = 0; i < sizeof kHeaderOrder / sizeof kHeaderOrder[0]; i++)
        if (strcmp(name, kHeaderOrder[i]) == 0) return true;
    return false;
}

// merges the jar cookie line with any request cookie header into one value
static void merged_cookie_header(apx_str* out, const http_request* req, const apx_str* jar_line) {
    apx_str_assign(out, apx_cstr(jar_line), jar_line->len);
    for (size_t i = 0; i < req->headers.n; i++) {
        if (!util_iequals(apx_cstr(&req->headers.items[i].key), "Cookie")) continue;  // others skip
        if (out->len) apx_str_append_c(out, "; ");    // separator if the jar had cookies
        apx_str_append_str(out, &req->headers.items[i].val);
    }
}

// returns the registrable domain: the last two labels of the host
static const char* host_tail(const char* h) {
    const char* dot = strrchr(h, '.');               // last label separator
    if (!dot) return h;                             // no dot at all, whole host
    const char* dot2 = NULL;
    for (const char* p = dot - 1; p >= h; p--) {
        if (*p == '.') {
            dot2 = p;                               // second to last separator
            break;
        }
    }
    return dot2 ? dot2 + 1 : h;                     // after the second to last dot
}

// computes the sec-fetch-site value comparing origins and registrable domains
static void sec_fetch_site(apx_str* out, const char* from_host, const char* to_host) {
    if (!from_host[0] || !to_host[0]) {
        apx_str_assign_c(out, "none");               // no origin on one side
        return;
    }
    if (strcmp(from_host, to_host) == 0) {
        apx_str_assign_c(out, "same-origin");        // identical hosts
        return;
    }
    if (strcmp(host_tail(from_host), host_tail(to_host)) == 0) {
        apx_str_assign_c(out, "same-site");         // same registrable domain
        return;
    }
    apx_str_assign_c(out, "cross-site");
}

// serializes one http/1.1 request: request line, host, ordered headers, then
// the remaining ones, with the cookie header and body at the very end
static void build_request(apx_str* request, const char* method, const char* target,
                          const char* host_and_port, const http_request* req,
                          const apx_str* cookie_line) {
    apx_str_clear(request);
    apx_str_append_c(request, method);
    apx_str_append_c(request, " ");
    apx_str_append_c(request, target);
    apx_str_append_c(request, " HTTP/1.1\r\n");    // request line
    apx_str_append_c(request, "Host: ");
    apx_str_append_c(request, host_and_port);
    apx_str_append_c(request, "\r\n");
    apx_str_append_c(request, "Connection: close\r\n");  // no pooling, read till eof

    for (size_t i = 0; i < sizeof kHeaderOrder / sizeof kHeaderOrder[0]; i++) {  // chrome order
        const apx_kv* kv = apx_kv_map_find_const(&req->headers, kHeaderOrder[i]);
        if (kv) {
            apx_str_append_c(request, apx_cstr(&kv->key));
            apx_str_append_c(request, ": ");
            apx_str_append_str(request, &kv->val);
            apx_str_append_c(request, "\r\n");
        }
    }
    for (size_t i = 0; i < req->headers.n; i++) {   // the unordered remainder
        const apx_kv* kv = &req->headers.items[i];
        if (util_iequals(apx_cstr(&kv->key), "Cookie")) continue;  // sent last instead
        if (header_is_ordered(apx_cstr(&kv->key))) continue;        // already emitted above
        apx_str_append_c(request, apx_cstr(&kv->key));
        apx_str_append_c(request, ": ");
        apx_str_append_str(request, &kv->val);
        apx_str_append_c(request, "\r\n");
    }
    if (cookie_line->len) {                          // merged cookie header last
        apx_str_append_c(request, "Cookie: ");
        apx_str_append_str(request, cookie_line);
        apx_str_append_c(request, "\r\n");
    }
    if (req->body.len) {
        char buf[32];
        snprintf(buf, sizeof buf, "%zu", req->body.len);
        bool has_type = apx_kv_map_find_const(&req->headers, "Content-Type") != NULL;
        if (!has_type && strcmp(method, "POST") == 0)
            apx_str_append_c(request, "Content-Type: application/x-www-form-urlencoded\r\n");
        apx_str_append_c(request, "Content-Length: ");  // body always has a length
        apx_str_append_c(request, buf);
        apx_str_append_c(request, "\r\n");
    }
    apx_str_append_c(request, "\r\n");              // blank line ends the headers
    apx_str_append(request, apx_cstr(&req->body), req->body.len);
}

#ifndef __EMSCRIPTEN__
// collects the request headers as a vector in browser order for the h2 path
static void collect_header_list(const http_request* req, const apx_str* cookie_line,
                                apx_kv_vec* hs) {
    for (size_t i = 0; i < sizeof kHeaderOrder / sizeof kHeaderOrder[0]; i++) {  // chrome order
        const apx_kv* kv = apx_kv_map_find_const(&req->headers, kHeaderOrder[i]);
        if (kv) {
            apx_kv copy;
            memset(&copy, 0, sizeof copy);
            apx_str_assign(&copy.key, apx_cstr(&kv->key), kv->key.len);
            apx_str_assign(&copy.val, apx_cstr(&kv->val), kv->val.len);
            apx_kv_vec_push(hs, copy);
        }
    }
    for (size_t i = 0; i < req->headers.n; i++) {   // the unordered remainder
        const apx_kv* kv = &req->headers.items[i];
        if (util_iequals(apx_cstr(&kv->key), "Cookie")) continue;  // sent last instead
        if (header_is_ordered(apx_cstr(&kv->key))) continue;        // already emitted above
        apx_kv copy;
        memset(&copy, 0, sizeof copy);
        apx_str_assign(&copy.key, apx_cstr(&kv->key), kv->key.len);
        apx_str_assign(&copy.val, apx_cstr(&kv->val), kv->val.len);
        apx_kv_vec_push(hs, copy);
    }
    if (cookie_line->len) {                          // merged cookie header last
        apx_kv copy;
        memset(&copy, 0, sizeof copy);
        apx_str_assign_c(&copy.key, "Cookie");
        apx_str_assign(&copy.val, apx_cstr(cookie_line), cookie_line->len);
        apx_kv_vec_push(hs, copy);
    }
}
#endif

// performs the full fetch: copies the request, adds browser headers, then
// walks redirect hops over http/1.1 or http/2 while maintaining the cookie jar
void http_fetch(http_response* out, const http_request* req_in) {
    http_request req;
    http_request_copy(&req, req_in);                // work on a copy we own
    http_add_browser_headers(&req);               // persona headers fill the gaps

    http_response final_resp;
    http_response_init(&final_resp);
    apx_str current = {0};
    apx_str_assign(&current, apx_cstr(&req.url), req.url.len);
    apx_str method = {0};
    apx_str_assign(&method, apx_cstr(&req.method), req.method.len);
    if (req.body.len == 0 &&
        (strcmp(apx_cstr(&method), "POST") == 0 || strcmp(apx_cstr(&method), "PUT") == 0))
        apx_str_assign_c(&method, "POST");         // keep POST alive even with no body

    int64_t start = util_steady_ms();
    const int64_t k_unlimited_cap_ms = 30000;       // negative timeout still stops at 30s
    int64_t deadline = start + (req.timeout_ms < 0 ? k_unlimited_cap_ms : req.timeout_ms);
    apx_str prev_host = {0};                        // host of the previous hop for sec-fetch-site
    http_cookie_jar jar;
    http_cookie_jar_init(&jar);
    req.http2 = false;                              // http/1.1 is the default wire
#ifndef __EMSCRIPTEN__
    h2_conn h2conn;
    h2_conn_init(&h2conn);
#endif

    bool done = false;
    for (int hop = 0; hop <= req.max_redirects && !done; hop++) {  // one iteration per hop
        url_parsed parsed;
        if (!url_parse(&parsed, apx_cstr(&current)) || parsed.host.len == 0) {
            apx_str_assign_c(&final_resp.error, "http: bad url ");  // unparseable, give up
            apx_str_append_str(&final_resp.error, &current);
            break;
        }
        apx_str scheme = {0};
        if (parsed.scheme.len == 0)
            apx_str_assign_c(&scheme, "http");     // default scheme per rfc
        else
            apx_str_assign(&scheme, apx_cstr(&parsed.scheme), parsed.scheme.len);
        if (strcmp(apx_cstr(&scheme), "http") != 0 && strcmp(apx_cstr(&scheme), "https") != 0) {
            apx_str_assign_c(&final_resp.error, "http: unsupported scheme ");  // ftp and friends
            apx_str_append_str(&final_resp.error, &scheme);
            apx_str_free(&scheme);
            url_parsed_free(&parsed);
            break;
        }
        apx_str port = {0};
        if (parsed.port.len == 0)
            apx_str_assign_c(&port, strcmp(apx_cstr(&scheme), "https") == 0 ? "443" : "80");  // ports
        else
            apx_str_assign(&port, apx_cstr(&parsed.port), parsed.port.len);
        apx_str target = {0};
        if (parsed.path.len == 0)
            apx_str_assign_c(&target, "/");        // origin form needs at least /
        else
            apx_str_assign(&target, apx_cstr(&parsed.path), parsed.path.len);
        if (parsed.query.len) {
            apx_str_append_ch(&target, '?');
            apx_str_append_str(&target, &parsed.query);  // reattach the query string
        }

        if (hop > 0) {                              // redirects update sec-fetch-site
            apx_str sfs = {0};
            sec_fetch_site(&sfs, apx_cstr(&prev_host), apx_cstr(&parsed.host));
            apx_kv_map_set(&req.headers, "Sec-Fetch-Site", apx_cstr(&sfs), sfs.len);
            apx_str_free(&sfs);
            apx_kv_map_erase(&req.headers, "Sec-Fetch-User");  // no user activation on hops
        }
        apx_str_assign(&prev_host, apx_cstr(&parsed.host), parsed.host.len);

        http_response resp;
        http_response_init(&resp);
        bool have = false;
        int64_t hop_start = util_steady_ms();
        if (strcmp(apx_cstr(&scheme), "https") == 0 && req.http2) {
#ifndef __EMSCRIPTEN__
            apx_kv_vec hs = {0};
            apx_str cookie_line = {0};
            if (req.use_cookies)                     // jar cookies for this host
                http_cookie_jar_header_for(&jar, apx_cstr(&parsed.host), &cookie_line);
            merged_cookie_header(&cookie_line, &req, &cookie_line);  // plus explicit ones
            collect_header_list(&req, &cookie_line, &hs);
            apx_str_free(&cookie_line);
            if (h2_exchange(&h2conn, apx_cstr(&parsed.host), (uint16_t)atoi(apx_cstr(&port)),
                            "https", apx_cstr(&method), apx_cstr(&target), &hs,
                            apx_cstr(&req.body), req.body.len, deadline, &resp)) {
                have = true;                         // h2 exchange succeeded
            } else if (resp.status > 0) {             // real response, stop redirecting
                apx_kv_vec_free(&hs);
                apx_str_free(&scheme);
                apx_str_free(&port);
                apx_str_free(&target);
                url_parsed_free(&parsed);
                http_response_move(out, &resp);
                http_response_free(&resp);
                done = true;
                break;
            } else {
                if (getenv("SINTER_DEBUG_HTTP"))
                    fprintf(stderr, "[sinter-http] h2 fell back to http/1.1: %s\n",
                            apx_cstr(&resp.error));
                http_response_reset(&resp);          // wipe the h2 failure, try 1.1
            }
            apx_kv_vec_free(&hs);
#endif
        }

        if (!have) {                                // http/1.1 fallback path
            apx_str cookie_line = {0};
            if (req.use_cookies)                     // jar cookies for this host
                http_cookie_jar_header_for(&jar, apx_cstr(&parsed.host), &cookie_line);
            merged_cookie_header(&cookie_line, &req, &cookie_line);  // plus explicit ones

            apx_str host_and_port = {0};
            apx_str_append_str(&host_and_port, &parsed.host);
            if (parsed.port.len) {
                apx_str_append_ch(&host_and_port, ':');  // include the port when explicit
                apx_str_append_str(&host_and_port, &parsed.port);
            }
            apx_str request = {0};
            build_request(&request, apx_cstr(&method), apx_cstr(&target),
                          apx_cstr(&host_and_port), &req, &cookie_line);

            if (getenv("SINTER_DEBUG_HTTP")) {         // verbose request dump
                fprintf(stderr, "[sinter-http] --- request to %s:%s ---\n%s--- end ---\n",
                        apx_cstr(&parsed.host), apx_cstr(&port), apx_cstr(&request));
            }

            apx_str raw = {0};
            apx_str err = {0};
            bool wire_ok = wire_exchange(apx_cstr(&scheme), apx_cstr(&parsed.host),
                                         apx_cstr(&port), apx_cstr(&request), request.len, &raw,
                                         deadline, &err);
            apx_str_free(&request);
            if (!wire_ok) {                           // transport level failure
                apx_str_free(&raw);
                apx_str_free(&cookie_line);
                apx_str_free(&host_and_port);
                apx_str_free(&scheme);
                apx_str_free(&port);
                apx_str_free(&target);
                url_parsed_free(&parsed);
                final_resp.error = err;                // move the error message over
                final_resp.elapsed_ms = util_steady_ms() - hop_start;
                http_response_move(out, &final_resp);
                http_response_free(&resp);
                done = true;
                break;
            }
            apx_str_free(&err);
            if (!parse_response_head(&raw, &resp)) {  // unparseable reply
                apx_str_free(&raw);
                apx_str_free(&cookie_line);
                apx_str_free(&host_and_port);
                apx_str_free(&scheme);
                apx_str_free(&port);
                apx_str_free(&target);
                url_parsed_free(&parsed);
                resp.elapsed_ms = util_steady_ms() - hop_start;
                http_response_move(out, &resp);
                http_response_free(&resp);
                done = true;
                break;
            }
            apx_str_free(&raw);
            apx_str_free(&cookie_line);
            apx_str_free(&host_and_port);
        }
        apx_str_free(&scheme);
        apx_str_free(&port);
        apx_str_free(&target);

        apx_str_assign(&resp.final_url, apx_cstr(&current), current.len);  // final hop url
        resp.elapsed_ms = util_steady_ms() - hop_start;
        if (req.use_cookies) http_cookie_jar_store(&jar, apx_cstr(&parsed.host), &resp);  // jar
        url_parsed_free(&parsed);

        if (should_redirect(resp.status)) {           // follow the location header
            apx_str loc = {0};
            header_value(&loc, &resp.headers, "location");
            if (loc.len == 0) {
                apx_str_assign_c(&resp.error, "http: redirect without location");
                http_response_move(out, &resp);
                http_response_free(&resp);
                done = true;
                break;
            }
            if (hop == req.max_redirects) {           // budget spent, stop following
                apx_str_assign_c(&resp.error, "http: too many redirects");
                http_response_move(out, &resp);
                http_response_free(&resp);
                done = true;
                break;
            }
            apx_str next = {0};
            url_resolve(&next, apx_cstr(&current), apx_cstr(&loc));  // relative or absolute
            apx_str_free(&loc);
            if (resp.status == 303 ||                  // 303 always becomes GET
                ((resp.status == 301 || resp.status == 302) &&
                 strcmp(apx_cstr(&method), "POST") == 0)) {  // historic POST redirect quirk
                apx_str_assign_c(&method, "GET");
                apx_str_clear(&req.body);              // GET drops the body
            }
            apx_str_free(&current);
            current = next;                            // hop to the resolved url
            http_response_free(&resp);
            continue;                                  // next loop iteration
        }

        {
            apx_str te = {0};
            header_value(&te, &resp.headers, "transfer-encoding");
            util_to_lower(&te);
            if (util_contains(apx_cstr(&te), "chunked")) dechunk(&resp.body);  // undo chunking
            apx_str_free(&te);
        }
        if (!decode_body(&resp)) {                    // gzip/deflate decoding may fail
            http_response_move(out, &resp);
            http_response_free(&resp);
            done = true;
            break;
        }
        http_response_move(out, &resp);               // success, hand it to the caller
        http_response_free(&resp);
        done = true;
        break;
    }

    if (!done) {                                      // loop exhausted without a verdict
        apx_str_assign_c(&final_resp.error, "http: unreachable redirect loop");
        http_response_move(out, &final_resp);
    }

    http_response_free(&final_resp);
    apx_str_free(&current);                           // scratch cleanup
    apx_str_free(&method);
    apx_str_free(&prev_host);
    http_cookie_jar_free(&jar);
#ifndef __EMSCRIPTEN__
    h2_conn_free(&h2conn);
#endif
    http_request_free(&req);
}

// convenience wrapper: simple GET with a timeout
void http_get(http_response* out, const char* url, int timeout_ms) {
    http_request r;
    http_request_init(&r);
    apx_str_assign_c(&r.url, url);
    if (timeout_ms >= 0) r.timeout_ms = timeout_ms;   // keep the default when negative
    http_fetch(out, &r);
    http_request_free(&r);
}