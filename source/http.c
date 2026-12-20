#include "http.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "h2.h"
#include "inflate.h"
#include "net.h"
#include "url.h"
#include "wasm/relay.h"

const char* const http_k_user_agent =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";

void http_response_init(http_response* r) {
    memset(r, 0, sizeof *r);
}

void http_response_free(http_response* r) {
    apx_str_free(&r->reason);
    apx_kv_map_free(&r->headers);
    apx_kv_vec_free(&r->set_cookies);
    apx_str_free(&r->body);
    apx_str_free(&r->final_url);
    apx_str_free(&r->error);
}

void http_response_reset(http_response* r) {
    http_response_free(r);
    http_response_init(r);
}

void http_response_move(http_response* dst, http_response* src) {
    http_response_free(dst);
    *dst = *src;
    http_response_init(src);
}

void http_request_init(http_request* r) {
    memset(r, 0, sizeof *r);
    apx_str_assign_c(&r->method, "GET");
    r->timeout_ms = 10000;
    r->max_redirects = 5;
    r->use_cookies = true;
    r->http2 = false;
    r->persona = NULL;
}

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

void http_cookie_jar_init(http_cookie_jar* j) {
    memset(j, 0, sizeof *j);
}

void http_cookie_jar_free(http_cookie_jar* j) {
    for (size_t i = 0; i < j->n; i++) {
        apx_str_free(&j->items[i].host);
        apx_str_free(&j->items[i].name);
        apx_str_free(&j->items[i].value);
    }
    free(j->items);
    memset(j, 0, sizeof *j);
}

static int cookie_cmp(const char* host, const char* name, const http_cookie* c) {
    int r = strcmp(host, apx_cstr(&c->host));
    if (r) return r;
    return strcmp(name, apx_cstr(&c->name));
}

void http_cookie_jar_store(http_cookie_jar* j, const char* host, const http_response* resp) {
    for (size_t i = 0; i < resp->set_cookies.n; i++) {
        const apx_str* pair = &resp->set_cookies.items[i].val;
        const char* semi = memchr(apx_cstr(pair), ';', pair->len);
        apx_str kv = {0};
        if (semi)
            apx_str_assign(&kv, apx_cstr(pair), (size_t)(semi - apx_cstr(pair)));
        else
            apx_str_assign(&kv, apx_cstr(pair), pair->len);

        const char* eq = memchr(apx_cstr(&kv), '=', kv.len);
        if (!eq) {
            apx_str_free(&kv);
            continue;
        }
        apx_str name = {0}, value = {0};
        apx_str_assign(&name, apx_cstr(&kv), (size_t)(eq - apx_cstr(&kv)));
        apx_str_assign(&value, eq + 1, kv.len - (size_t)(eq - apx_cstr(&kv)) - 1);
        util_trim(&name);
        util_trim(&value);
        if (name.len == 0) {
            apx_str_free(&name);
            apx_str_free(&value);
            apx_str_free(&kv);
            continue;
        }

        size_t lo = 0;
        while (lo < j->n && cookie_cmp(host, apx_cstr(&name), &j->items[lo]) > 0) lo++;
        if (lo < j->n && cookie_cmp(host, apx_cstr(&name), &j->items[lo]) == 0) {
            apx_str_assign(&j->items[lo].value, apx_cstr(&value), value.len);
        } else {
            if (j->n == j->cap) {
                j->cap = j->cap ? j->cap * 2 : 8;
                j->items = (http_cookie*)realloc(j->items, j->cap * sizeof(http_cookie));
                if (!j->items) apx_oom();
            }
            memmove(j->items + lo + 1, j->items + lo, (j->n - lo) * sizeof(http_cookie));
            memset(&j->items[lo], 0, sizeof(http_cookie));
            apx_str_assign_c(&j->items[lo].host, host);
            j->items[lo].name = name;
            j->items[lo].value = value;
            name = (apx_str){0};
            value = (apx_str){0};
            j->n++;
        }
        apx_str_free(&name);
        apx_str_free(&value);
        apx_str_free(&kv);
    }
}

void http_cookie_jar_header_for(const http_cookie_jar* j, const char* host, apx_str* out) {
    apx_str_clear(out);
    bool first = true;
    for (size_t i = 0; i < j->n; i++) {
        if (strcmp(host, apx_cstr(&j->items[i].host)) != 0) continue;
        if (!first) apx_str_append_c(out, "; ");
        first = false;
        apx_str_append_str(out, &j->items[i].name);
        apx_str_append_ch(out, '=');
        apx_str_append_str(out, &j->items[i].value);
    }
}

void http_add_browser_headers(http_request* r) {
    if (!r->persona) {
        r->persona = (identity_persona*)malloc(sizeof(identity_persona));
        if (!r->persona) apx_oom();
        identity_persona_init(r->persona);
        identity_generate(r->persona, 0, 0);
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

static void header_value(apx_str* out, const apx_kv_map* headers, const char* lc_name) {
    for (size_t i = 0; i < headers->n; i++) {
        if (util_iequals(apx_cstr(&headers->items[i].key), lc_name)) {
            apx_str_assign(out, apx_cstr(&headers->items[i].val), headers->items[i].val.len);
            return;
        }
    }
    apx_str_clear(out);
}

#ifndef __EMSCRIPTEN__
static int wire_op_timeout(int64_t deadline) {
    if (deadline < 0) return -1;
    int64_t left = deadline - util_steady_ms();
    return left < 1 ? 1 : (int)left;
}
#endif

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
    bool tls_conn = (strcmp(scheme, "https") == 0);
    uint16_t p = (uint16_t)atoi(port);
    bool ok = false;

    if (tls_conn) {
        if (!tls_client_connect(&tls_c, host, p, wire_op_timeout(deadline))) {
            apx_str_assign_c(err, tls_client_error(&tls_c));
            goto done;
        }
    } else {
        if (!net_socket_connect(&plain, host, p, wire_op_timeout(deadline))) {
            apx_str_assign_c(err, net_socket_error(&plain));
            goto done;
        }
    }
    if (getenv("APEX_DEBUG_HTTP")) {
        fprintf(stderr, "[apex-http] connected to %s:%u (tls=%d)\n", host, (unsigned)p,
                (int)tls_conn);
    }

    {
        bool sent = tls_conn
                        ? tls_client_write_all(&tls_c, (const uint8_t*)request, request_len,
                                               wire_op_timeout(deadline))
                        : net_socket_write_all(&plain, (const uint8_t*)request, request_len,
                                               wire_op_timeout(deadline));
        if (!sent) {
            apx_str_assign_c(err, tls_conn ? tls_client_error(&tls_c) : net_socket_error(&plain));
            goto done;
        }
    }

    apx_str_clear(raw_out);
    uint8_t buf[16384];
    for (;;) {
        int r = tls_conn ? tls_client_read_some(&tls_c, buf, sizeof buf, wire_op_timeout(deadline))
                         : net_socket_read_some(&plain, buf, sizeof buf, wire_op_timeout(deadline));
        if (r < 0) {
            apx_str_assign_c(err, tls_conn ? tls_client_error(&tls_c) : net_socket_error(&plain));
            goto done;
        }
        if (r == 0) break;
        apx_str_append(raw_out, (const char*)buf, (size_t)r);
        if (raw_out->len > 8u * 1024 * 1024) break;
    }
    ok = true;

done:
    net_socket_free(&plain);
    tls_client_free(&tls_c);
    return ok;
#endif
}

static bool parse_response_head(const apx_str* raw, http_response* resp) {
    const char* head_end = NULL;
    size_t sep = 0;
    const char* found = strstr(apx_cstr(raw), "\r\n\r\n");
    if (found) {
        head_end = found;
        sep = 4;
    } else {
        found = strstr(apx_cstr(raw), "\n\n");
        if (found) {
            head_end = found;
            sep = 2;
        }
    }
    if (!head_end) {
        apx_str_assign_c(&resp->error, "http: no response header");
        return false;
    }
    size_t head_len = (size_t)(head_end - apx_cstr(raw));
    apx_str head = {0};
    apx_str_assign(&head, apx_cstr(raw), head_len);
    apx_str_assign(&resp->body, head_end + sep, raw->len - head_len - sep);

    const char* eol = memchr(head.data, '\n', head.len);
    apx_str status_line = {0};
    if (eol)
        apx_str_assign(&status_line, head.data, (size_t)(eol - head.data));
    else
        apx_str_assign(&status_line, apx_cstr(&head), head.len);
    const char* sp1 = memchr(status_line.data, ' ', status_line.len);
    if (!sp1 || (size_t)(sp1 - status_line.data) + 1 >= status_line.len) {
        apx_str_assign_c(&resp->error, "http: bad status line");
        apx_str_free(&head);
        apx_str_free(&status_line);
        return false;
    }
    size_t sp1_off = (size_t)(sp1 - status_line.data);
    const char* sp2 = memchr(sp1 + 1, ' ', status_line.len - sp1_off - 1);
    if (sp2)
        apx_str_assign(&resp->reason, sp2 + 1, status_line.len - (size_t)(sp2 - status_line.data) - 1);
    else
        apx_str_assign(&resp->reason, sp1 + 1, status_line.len - sp1_off - 1);
    {
        apx_str code = {0};
        apx_str_assign(&code, sp1 + 1, sp2 ? (size_t)(sp2 - sp1 - 1) : status_line.len - sp1_off - 1);
        resp->status = atoi(apx_cstr(&code));
        apx_str_free(&code);
    }
    if (resp->status <= 0) {
        apx_str_assign_c(&resp->error, "http: bad status code");
        apx_str_free(&head);
        apx_str_free(&status_line);
        return false;
    }

    size_t pos = eol ? (size_t)(eol - head.data) + 1 : head.len;
    while (pos < head.len) {
        const char* nl = memchr(head.data + pos, '\n', head.len - pos);
        apx_str line = {0};
        if (nl) {
            apx_str_assign(&line, head.data + pos, (size_t)(nl - (head.data + pos)));
            pos = (size_t)(nl - head.data) + 1;
        } else {
            apx_str_assign(&line, head.data + pos, head.len - pos);
            pos = head.len;
        }
        if (line.len && line.data[line.len - 1] == '\r') {
            line.len--;
            line.data[line.len] = '\0';
        }
        if (line.len == 0) {
            apx_str_free(&line);
            continue;
        }
        const char* colon = memchr(line.data, ':', line.len);
        if (!colon) {
            apx_str_free(&line);
            continue;
        }
        apx_str name = {0}, value = {0};
        apx_str_assign(&name, line.data, (size_t)(colon - line.data));
        util_to_lower(&name);
        util_trim(&name);
        apx_str_assign(&value, colon + 1, line.len - (size_t)(colon - line.data) - 1);
        util_trim(&value);
        if (strcmp(apx_cstr(&name), "set-cookie") == 0) {
            apx_kv sc;
            memset(&sc, 0, sizeof sc);
            apx_str_assign_c(&sc.key, "set-cookie");
            sc.val = value;
            value = (apx_str){0};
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

static void dechunk(apx_str* body) {
    apx_str out = {0};
    size_t pos = 0;
    for (;;) {
        const char* crlf = NULL;
        if (pos + 1 < body->len) {
            for (size_t k = pos; k + 1 < body->len; k++) {
                if (body->data[k] == '\r' && body->data[k + 1] == '\n') {
                    crlf = body->data + k;
                    break;
                }
            }
        }
        if (!crlf) break;
        size_t eol = (size_t)(crlf - body->data);
        apx_str len_str = {0};
        apx_str_assign(&len_str, body->data + pos, eol - pos);
        const char* semi = memchr(len_str.data, ';', len_str.len);
        if (semi) {
            len_str.len = (size_t)(semi - len_str.data);
            len_str.data[len_str.len] = '\0';
        }
        util_trim(&len_str);
        unsigned long len = strtoul(apx_cstr(&len_str), NULL, 16);
        apx_str_free(&len_str);
        if (len == 0) break;
        if (eol + 2 + len > body->len) len = body->len - eol - 2;
        apx_str_append(&out, body->data + eol + 2, len);
        pos = eol + 2 + len + 2;
        if (pos >= body->len) break;
    }
    apx_str_free(body);
    *body = out;
}

static bool decode_body(http_response* resp) {
    apx_str enc = {0};
    header_value(&enc, &resp->headers, "content-encoding");
    util_to_lower(&enc);
    util_trim(&enc);
    if (enc.len == 0 || strcmp(apx_cstr(&enc), "identity") == 0) {
        apx_str_free(&enc);
        return true;
    }
    apx_str out = {0};
    bool ok = inflate_decompress(apx_cstr(&resp->body), resp->body.len, &out,
                                 strcmp(apx_cstr(&enc), "gzip") == 0 ? INFLATE_GZIP : INFLATE_AUTO,
                                 32 * 1024 * 1024);
    if (!ok) {
        apx_str_assign_c(&resp->error, "http: failed to decode ");
        apx_str_append_str(&resp->error, &enc);
        apx_str_append_c(&resp->error, " body");
        apx_str_free(&out);
        apx_str_free(&enc);
        return false;
    }
    apx_str_free(&resp->body);
    resp->body = out;
    apx_str_free(&enc);
    return true;
}

static bool should_redirect(int status) {
    return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
}

static const char* const kHeaderOrder[] = {
    "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "Upgrade-Insecure-Requests",
    "User-Agent", "Accept", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-User",
    "Sec-Fetch-Dest", "Referer", "Accept-Encoding", "Accept-Language", "Origin",
    "Content-Type", "Content-Length",
};

static bool header_is_ordered(const char* name) {
    for (size_t i = 0; i < sizeof kHeaderOrder / sizeof kHeaderOrder[0]; i++)
        if (strcmp(name, kHeaderOrder[i]) == 0) return true;
    return false;
}

static void merged_cookie_header(apx_str* out, const http_request* req, const apx_str* jar_line) {
    apx_str_assign(out, apx_cstr(jar_line), jar_line->len);
    for (size_t i = 0; i < req->headers.n; i++) {
        if (!util_iequals(apx_cstr(&req->headers.items[i].key), "Cookie")) continue;
        if (out->len) apx_str_append_c(out, "; ");
        apx_str_append_str(out, &req->headers.items[i].val);
    }
}

static const char* host_tail(const char* h) {
    const char* dot = strrchr(h, '.');
    if (!dot) return h;
    const char* dot2 = NULL;
    for (const char* p = dot - 1; p >= h; p--) {
        if (*p == '.') {
            dot2 = p;
            break;
        }
    }
    return dot2 ? dot2 + 1 : h;
}

static void sec_fetch_site(apx_str* out, const char* from_host, const char* to_host) {
    if (!from_host[0] || !to_host[0]) {
        apx_str_assign_c(out, "none");
        return;
    }
    if (strcmp(from_host, to_host) == 0) {
        apx_str_assign_c(out, "same-origin");
        return;
    }
    if (strcmp(host_tail(from_host), host_tail(to_host)) == 0) {
        apx_str_assign_c(out, "same-site");
        return;
    }
    apx_str_assign_c(out, "cross-site");
}

static void build_request(apx_str* request, const char* method, const char* target,
                          const char* host_and_port, const http_request* req,
                          const apx_str* cookie_line) {
    apx_str_clear(request);
    apx_str_append_c(request, method);
    apx_str_append_c(request, " ");
    apx_str_append_c(request, target);
    apx_str_append_c(request, " HTTP/1.1\r\n");
    apx_str_append_c(request, "Host: ");
    apx_str_append_c(request, host_and_port);
    apx_str_append_c(request, "\r\n");
    apx_str_append_c(request, "Connection: close\r\n");

    for (size_t i = 0; i < sizeof kHeaderOrder / sizeof kHeaderOrder[0]; i++) {
        const apx_kv* kv = apx_kv_map_find_const(&req->headers, kHeaderOrder[i]);
        if (kv) {
            apx_str_append_c(request, apx_cstr(&kv->key));
            apx_str_append_c(request, ": ");
            apx_str_append_str(request, &kv->val);
            apx_str_append_c(request, "\r\n");
        }
    }
    for (size_t i = 0; i < req->headers.n; i++) {
        const apx_kv* kv = &req->headers.items[i];
        if (util_iequals(apx_cstr(&kv->key), "Cookie")) continue;
        if (header_is_ordered(apx_cstr(&kv->key))) continue;
        apx_str_append_c(request, apx_cstr(&kv->key));
        apx_str_append_c(request, ": ");
        apx_str_append_str(request, &kv->val);
        apx_str_append_c(request, "\r\n");
    }
    if (cookie_line->len) {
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
        apx_str_append_c(request, "Content-Length: ");
        apx_str_append_c(request, buf);
        apx_str_append_c(request, "\r\n");
    }
    apx_str_append_c(request, "\r\n");
    apx_str_append(request, apx_cstr(&req->body), req->body.len);
}

#ifndef __EMSCRIPTEN__
static void collect_header_list(const http_request* req, const apx_str* cookie_line,
                                apx_kv_vec* hs) {
    for (size_t i = 0; i < sizeof kHeaderOrder / sizeof kHeaderOrder[0]; i++) {
        const apx_kv* kv = apx_kv_map_find_const(&req->headers, kHeaderOrder[i]);
        if (kv) {
            apx_kv copy;
            memset(&copy, 0, sizeof copy);
            apx_str_assign(&copy.key, apx_cstr(&kv->key), kv->key.len);
            apx_str_assign(&copy.val, apx_cstr(&kv->val), kv->val.len);
            apx_kv_vec_push(hs, copy);
        }
    }
    for (size_t i = 0; i < req->headers.n; i++) {
        const apx_kv* kv = &req->headers.items[i];
        if (util_iequals(apx_cstr(&kv->key), "Cookie")) continue;
        if (header_is_ordered(apx_cstr(&kv->key))) continue;
        apx_kv copy;
        memset(&copy, 0, sizeof copy);
        apx_str_assign(&copy.key, apx_cstr(&kv->key), kv->key.len);
        apx_str_assign(&copy.val, apx_cstr(&kv->val), kv->val.len);
        apx_kv_vec_push(hs, copy);
    }
    if (cookie_line->len) {
        apx_kv copy;
        memset(&copy, 0, sizeof copy);
        apx_str_assign_c(&copy.key, "Cookie");
        apx_str_assign(&copy.val, apx_cstr(cookie_line), cookie_line->len);
        apx_kv_vec_push(hs, copy);
    }
}
#endif

void http_fetch(http_response* out, const http_request* req_in) {
    http_request req;
    http_request_copy(&req, req_in);
    http_add_browser_headers(&req);

    http_response final_resp;
    http_response_init(&final_resp);
    apx_str current = {0};
    apx_str_assign(&current, apx_cstr(&req.url), req.url.len);
    apx_str method = {0};
    apx_str_assign(&method, apx_cstr(&req.method), req.method.len);
    if (req.body.len == 0 &&
        (strcmp(apx_cstr(&method), "POST") == 0 || strcmp(apx_cstr(&method), "PUT") == 0))
        apx_str_assign_c(&method, "POST");

    int64_t start = util_steady_ms();
    const int64_t k_unlimited_cap_ms = 30000;
    int64_t deadline = start + (req.timeout_ms < 0 ? k_unlimited_cap_ms : req.timeout_ms);
    apx_str prev_host = {0};
    http_cookie_jar jar;
    http_cookie_jar_init(&jar);
    req.http2 = false;
#ifndef __EMSCRIPTEN__
    h2_conn h2conn;
    h2_conn_init(&h2conn);
#endif

    bool done = false;
    for (int hop = 0; hop <= req.max_redirects && !done; hop++) {
        url_parsed parsed;
        if (!url_parse(&parsed, apx_cstr(&current)) || parsed.host.len == 0) {
            apx_str_assign_c(&final_resp.error, "http: bad url ");
            apx_str_append_str(&final_resp.error, &current);
            break;
        }
        apx_str scheme = {0};
        if (parsed.scheme.len == 0)
            apx_str_assign_c(&scheme, "http");
        else
            apx_str_assign(&scheme, apx_cstr(&parsed.scheme), parsed.scheme.len);
        if (strcmp(apx_cstr(&scheme), "http") != 0 && strcmp(apx_cstr(&scheme), "https") != 0) {
            apx_str_assign_c(&final_resp.error, "http: unsupported scheme ");
            apx_str_append_str(&final_resp.error, &scheme);
            apx_str_free(&scheme);
            url_parsed_free(&parsed);
            break;
        }
        apx_str port = {0};
        if (parsed.port.len == 0)
            apx_str_assign_c(&port, strcmp(apx_cstr(&scheme), "https") == 0 ? "443" : "80");
        else
            apx_str_assign(&port, apx_cstr(&parsed.port), parsed.port.len);
        apx_str target = {0};
        if (parsed.path.len == 0)
            apx_str_assign_c(&target, "/");
        else
            apx_str_assign(&target, apx_cstr(&parsed.path), parsed.path.len);
        if (parsed.query.len) {
            apx_str_append_ch(&target, '?');
            apx_str_append_str(&target, &parsed.query);
        }

        if (hop > 0) {
            apx_str sfs = {0};
            sec_fetch_site(&sfs, apx_cstr(&prev_host), apx_cstr(&parsed.host));
            apx_kv_map_set(&req.headers, "Sec-Fetch-Site", apx_cstr(&sfs), sfs.len);
            apx_str_free(&sfs);
            apx_kv_map_erase(&req.headers, "Sec-Fetch-User");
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
            if (req.use_cookies)
                http_cookie_jar_header_for(&jar, apx_cstr(&parsed.host), &cookie_line);
            merged_cookie_header(&cookie_line, &req, &cookie_line);
            collect_header_list(&req, &cookie_line, &hs);
            apx_str_free(&cookie_line);
            if (h2_exchange(&h2conn, apx_cstr(&parsed.host), (uint16_t)atoi(apx_cstr(&port)),
                            "https", apx_cstr(&method), apx_cstr(&target), &hs,
                            apx_cstr(&req.body), req.body.len, deadline, &resp)) {
                have = true;
            } else if (resp.status > 0) {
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
                if (getenv("APEX_DEBUG_HTTP"))
                    fprintf(stderr, "[apex-http] h2 fell back to http/1.1: %s\n",
                            apx_cstr(&resp.error));
                http_response_reset(&resp);
            }
            apx_kv_vec_free(&hs);
#endif
        }

        if (!have) {
            apx_str cookie_line = {0};
            if (req.use_cookies)
                http_cookie_jar_header_for(&jar, apx_cstr(&parsed.host), &cookie_line);
            merged_cookie_header(&cookie_line, &req, &cookie_line);

            apx_str host_and_port = {0};
            apx_str_append_str(&host_and_port, &parsed.host);
            if (parsed.port.len) {
                apx_str_append_ch(&host_and_port, ':');
                apx_str_append_str(&host_and_port, &parsed.port);
            }
            apx_str request = {0};
            build_request(&request, apx_cstr(&method), apx_cstr(&target),
                          apx_cstr(&host_and_port), &req, &cookie_line);

            if (getenv("APEX_DEBUG_HTTP")) {
                fprintf(stderr, "[apex-http] --- request to %s:%s ---\n%s--- end ---\n",
                        apx_cstr(&parsed.host), apx_cstr(&port), apx_cstr(&request));
            }

            apx_str raw = {0};
            apx_str err = {0};
            bool wire_ok = wire_exchange(apx_cstr(&scheme), apx_cstr(&parsed.host),
                                         apx_cstr(&port), apx_cstr(&request), request.len, &raw,
                                         deadline, &err);
            apx_str_free(&request);
            if (!wire_ok) {
                apx_str_free(&raw);
                apx_str_free(&cookie_line);
                apx_str_free(&host_and_port);
                apx_str_free(&scheme);
                apx_str_free(&port);
                apx_str_free(&target);
                url_parsed_free(&parsed);
                final_resp.error = err;
                final_resp.elapsed_ms = util_steady_ms() - hop_start;
                http_response_move(out, &final_resp);
                http_response_free(&resp);
                done = true;
                break;
            }
            apx_str_free(&err);
            if (!parse_response_head(&raw, &resp)) {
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

        apx_str_assign(&resp.final_url, apx_cstr(&current), current.len);
        resp.elapsed_ms = util_steady_ms() - hop_start;
        if (req.use_cookies) http_cookie_jar_store(&jar, apx_cstr(&parsed.host), &resp);
        url_parsed_free(&parsed);

        if (should_redirect(resp.status)) {
            apx_str loc = {0};
            header_value(&loc, &resp.headers, "location");
            if (loc.len == 0) {
                apx_str_assign_c(&resp.error, "http: redirect without location");
                http_response_move(out, &resp);
                http_response_free(&resp);
                done = true;
                break;
            }
            if (hop == req.max_redirects) {
                apx_str_assign_c(&resp.error, "http: too many redirects");
                http_response_move(out, &resp);
                http_response_free(&resp);
                done = true;
                break;
            }
            apx_str next = {0};
            url_resolve(&next, apx_cstr(&current), apx_cstr(&loc));
            apx_str_free(&loc);
            if (resp.status == 303 ||
                ((resp.status == 301 || resp.status == 302) &&
                 strcmp(apx_cstr(&method), "POST") == 0)) {
                apx_str_assign_c(&method, "GET");
                apx_str_clear(&req.body);
            }
            apx_str_free(&current);
            current = next;
            http_response_free(&resp);
            continue;
        }

        {
            apx_str te = {0};
            header_value(&te, &resp.headers, "transfer-encoding");
            util_to_lower(&te);
            if (util_contains(apx_cstr(&te), "chunked")) dechunk(&resp.body);
            apx_str_free(&te);
        }
        if (!decode_body(&resp)) {
            http_response_move(out, &resp);
            http_response_free(&resp);
            done = true;
            break;
        }
        http_response_move(out, &resp);
        http_response_free(&resp);
        done = true;
        break;
    }

    if (!done) {
        apx_str_assign_c(&final_resp.error, "http: unreachable redirect loop");
        http_response_move(out, &final_resp);
    }

    http_response_free(&final_resp);
    apx_str_free(&current);
    apx_str_free(&method);
    apx_str_free(&prev_host);
    http_cookie_jar_free(&jar);
#ifndef __EMSCRIPTEN__
    h2_conn_free(&h2conn);
#endif
    http_request_free(&req);
}

void http_get(http_response* out, const char* url, int timeout_ms) {
    http_request r;
    http_request_init(&r);
    apx_str_assign_c(&r.url, url);
    if (timeout_ms >= 0) r.timeout_ms = timeout_ms;
    http_fetch(out, &r);
    http_request_free(&r);
}