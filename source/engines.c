#include "engines.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "html.h"
#include "http.h"
#include "identity.h"
#include "json.h"
#include "url.h"

void engines_web_result_init(engines_web_result* r) {
    memset(r, 0, sizeof *r);
}

void engines_web_result_free(engines_web_result* r) {
    apx_str_free(&r->title);
    apx_str_free(&r->url);
    apx_str_free(&r->display_url);
    apx_str_free(&r->snippet);
}

void engines_outcome_init(engines_outcome* o) {
    memset(o, 0, sizeof *o);
}

void engines_outcome_free(engines_outcome* o) {
    apx_str_free(&o->error);
    apx_str_free(&o->engine_info);
    for (size_t i = 0; i < o->web_n; i++) engines_web_result_free(&o->web[i]);
    free(o->web);
    o->web = NULL;
    o->web_n = o->web_cap = 0;
}

void engines_outcome_copy(engines_outcome* dst, const engines_outcome* src) {
    engines_outcome_init(dst);
    dst->ok = src->ok;
    dst->blocked = src->blocked;
    dst->timeout = src->timeout;
    apx_str_assign(&dst->error, apx_cstr(&src->error), src->error.len);
    apx_str_assign(&dst->engine_info, apx_cstr(&src->engine_info), src->engine_info.len);
    for (size_t i = 0; i < src->web_n; i++) {
        engines_web_result r;
        engines_web_result_init(&r);
        apx_str_assign(&r.title, apx_cstr(&src->web[i].title), src->web[i].title.len);
        apx_str_assign(&r.url, apx_cstr(&src->web[i].url), src->web[i].url.len);
        apx_str_assign(&r.display_url, apx_cstr(&src->web[i].display_url), src->web[i].display_url.len);
        apx_str_assign(&r.snippet, apx_cstr(&src->web[i].snippet), src->web[i].snippet.len);
        if (dst->web_n == dst->web_cap) {
            dst->web_cap = dst->web_cap ? dst->web_cap * 2 : 8;
            dst->web = (engines_web_result*)realloc(dst->web, dst->web_cap * sizeof(engines_web_result));
            if (!dst->web) apx_oom();
        }
        dst->web[dst->web_n++] = r;
    }
}

size_t engines_outcome_count(const engines_outcome* o) {
    return o->web_n;
}

void engines_outcome_push_web(engines_outcome* o, apx_str title, apx_str url, apx_str display_url,
                              apx_str snippet) {
    if (o->web_n == o->web_cap) {
        o->web_cap = o->web_cap ? o->web_cap * 2 : 8;
        o->web = (engines_web_result*)realloc(o->web, o->web_cap * sizeof(engines_web_result));
        if (!o->web) apx_oom();
    }
    engines_web_result* r = &o->web[o->web_n++];
    r->title = title;
    r->url = url;
    r->display_url = display_url;
    r->snippet = snippet;
}

static void text_of(apx_str* out, const html_node* n) {
    apx_str_clear(out);
    if (!n) return;
    html_node_text_content(n, out);
    util_trim(out);
}

static void attr_of(apx_str* out, const html_node* n, const char* name) {
    apx_str_clear(out);
    if (!n) return;
    const char* v = html_node_attr(n, name);
    if (v) apx_str_assign_c(out, v);
}

static void absolutize(apx_str* out, const char* base, const char* href) {
    apx_str_clear(out);
    if (!href || !href[0]) return;
    apx_str decoded = {0};
    html_decode_entities(&decoded, href, strlen(href));
    url_resolve(out, base, apx_cstr(&decoded));
    apx_str_free(&decoded);
}

static bool looks_blocked(const http_response* r) {
    if (r->status == 403 || r->status == 429 || r->status == 503) return true;
    const char* b = apx_cstr(&r->body);
    static const char* const kWallPhrases[] = {
        "verify you are human",        "are you a robot",
        "unusual traffic",             "schedule a captcha",
        "solve the challenge",         "ecosia firewall",
        "enable javascript and cookies",
        "challenge-platform",          "cf-chl",
        "checking your browser",       "just a moment",
        "went wrong during verification",
        "press & hold",
        "one more step",
        "enablejs",
        "update your browser",
        "bots use duckduckgo",
    };
    for (size_t i = 0; i < sizeof kWallPhrases / sizeof kWallPhrases[0]; i++)
        if (util_icontains(b, kWallPhrases[i])) return true;
    return false;
}

static void fill_info(engines_outcome* o, const http_response* r) {
    char buf[160];
    snprintf(buf, sizeof buf, "status=%d size=%zu elapsed=%lldms", r->status, r->body.len,
             (long long)r->elapsed_ms);
    apx_str_assign_c(&o->engine_info, buf);
}

static bool is_junk_link(const char* u, const char* host) {
    if (!u[0] || util_starts_with(u, "javascript:") || util_starts_with(u, "mailto:")) return true;
    url_parsed p;
    if (!url_parse(&p, u)) return true;
    apx_str h = {0};
    apx_str_assign(&h, apx_cstr(&p.host), p.host.len);
    bool junk = false;
    if (h.len == 0 || util_contains(apx_cstr(&h), host)) {
        junk = true;
    } else if (util_ends_with(apx_cstr(&h), ".google.com") || strcmp(apx_cstr(&h), "google.com") == 0 ||
               util_ends_with(apx_cstr(&h), ".bing.com") || strcmp(apx_cstr(&h), "bing.com") == 0 ||
               util_ends_with(apx_cstr(&h), ".yahoo.com") || strcmp(apx_cstr(&h), "yahoo.com") == 0 ||
               util_ends_with(apx_cstr(&h), ".brave.com") || strcmp(apx_cstr(&h), "brave.com") == 0 ||
               util_ends_with(apx_cstr(&h), ".duckduckgo.com") ||
               strcmp(apx_cstr(&h), "duckduckgo.com") == 0 ||
               strcmp(apx_cstr(&h), "spreadprivacy.com") == 0 ||
               util_ends_with(apx_cstr(&h), "msn.com") ||
               strcmp(apx_cstr(&h), "support.microsoft.com") == 0 ||
               strcmp(apx_cstr(&h), "go.microsoft.com") == 0 ||
               util_ends_with(apx_cstr(&h), "startpage.com") ||
               util_ends_with(apx_cstr(&h), "startmail.com") ||
               util_ends_with(apx_cstr(&h), "mojeek.com") ||
               util_ends_with(apx_cstr(&h), "ecosia.org")) {
        junk = true;
    }
    apx_str_free(&h);
    url_parsed_free(&p);
    return junk;
}

static void generic_web(const html_document* doc, const char* base, const char* self_host,
                        engines_outcome* out) {
    static const char* const tags[] = {"h2", "h3"};
    for (size_t t = 0; t < 2; t++) {
        html_node** heads = NULL;
        size_t heads_n = 0;
        html_node_select(&doc->root, tags[t], NULL, &heads, &heads_n);
        for (size_t i = 0; i < heads_n; i++) {
            html_node* h = heads[i];
            html_node* a = html_node_select_first(h, "a", NULL);
            if (!a) continue;
            apx_str href0 = {0}, href = {0}, title = {0};
            attr_of(&href0, a, "href");
            absolutize(&href, base, apx_cstr(&href0));
            apx_str_free(&href0);
            {
                apx_str un = {0};
                engines_unwrap_redirect(&un, apx_cstr(&href));
                apx_str_free(&href);
                href = un;
            }
            if (is_junk_link(apx_cstr(&href), self_host)) {
                apx_str_free(&href);
                apx_str_free(&title);
                continue;
            }
            text_of(&title, a);
            if (title.len == 0 || title.len > 300) {
                apx_str_free(&href);
                apx_str_free(&title);
                continue;
            }
            apx_str snippet = {0};
            apx_str display = {0};
            url_breadcrumb(&display, apx_cstr(&href));
            if (h->parent) {
                html_node* sib = html_node_select_first(h->parent, "p", NULL);
                if (sib) {
                    text_of(&snippet, sib);
                    apx_str trunc = {0};
                    util_utf8_truncate(&trunc, apx_cstr(&snippet), 300);
                    apx_str_free(&snippet);
                    snippet = trunc;
                }
            }
            if (snippet.len == 0) {
                html_node** ps = NULL;
                size_t ps_n = 0;
                html_node_select(&doc->root, "p", NULL, &ps, &ps_n);
                for (size_t k = 0; k < ps_n; k++) {
                    apx_str ptext = {0}, prefix = {0}, ptext_trunc = {0};
                    text_of(&ptext, ps[k]);
                    apx_str_assign(&prefix, apx_cstr(&title), title.len < 24 ? title.len : 24);
                    if (util_icontains(apx_cstr(&ptext), apx_cstr(&prefix))) {
                        util_utf8_truncate(&ptext_trunc, apx_cstr(&ptext), 300);
                        apx_str_free(&snippet);
                        snippet = ptext_trunc;
                        apx_str_free(&ptext);
                        apx_str_free(&prefix);
                        break;
                    }
                    apx_str_free(&ptext);
                    apx_str_free(&prefix);
                }
                free(ps);
            }
            engines_outcome_push_web(out, title, href, display, snippet);
            if (out->web_n >= 30) {
                free(heads);
                return;
            }
        }
        free(heads);
    }
}

bool engines_is_brave_cloak(const char* u) {
    url_parsed p;
    if (!url_parse(&p, u)) return false;
    bool cloak = false;
    if (util_ends_with(apx_cstr(&p.host), "search.brave.com") ||
        util_ends_with(apx_cstr(&p.host), "brave.com")) {
        cloak = strcmp(apx_cstr(&p.path), "/go") == 0 || util_starts_with(apx_cstr(&p.path), "/go/");
    }
    url_parsed_free(&p);
    return cloak;
}

static void cloak_destination_from_html(apx_str* out, const char* body) {
    apx_str_clear(out);
    html_document doc;
    html_document_init(&doc);
    if (!html_document_parse(&doc, body, strlen(body))) {
        html_document_free(&doc);
        return;
    }
    html_node** as = NULL;
    size_t as_n = 0;
    html_node_select(&doc.root, "a", NULL, &as, &as_n);
    for (size_t i = 0; i < as_n; i++) {
        const char* cls = html_node_attr(as[i], "class");
        if (!cls || !util_contains(cls, "destination")) continue;
        const char* href = html_node_attr(as[i], "href");
        if (href && util_starts_with(href, "http")) {
            apx_str_assign_c(out, href);
            break;
        }
    }
    free(as);
    html_document_free(&doc);
}

typedef struct cloak_cache_entry {
    apx_str url;
    apx_str target;
} cloak_cache_entry;

static apx_mutex g_cloak_mu;
static cloak_cache_entry* g_cloak_cache;
static size_t g_cloak_cache_n, g_cloak_cache_cap;
static size_t g_cloak_cache_count;
static bool g_cloak_mu_ready = false;

static void resolve_brave_cloak(apx_str* out, const char* u) {
    apx_str_clear(out);
    if (!g_cloak_mu_ready) {
        apx_mutex_init(&g_cloak_mu);
        g_cloak_mu_ready = true;
    }

    apx_mutex_lock(&g_cloak_mu);
    for (size_t i = 0; i < g_cloak_cache_n; i++) {
        if (strcmp(apx_cstr(&g_cloak_cache[i].url), u) == 0) {
            apx_str_assign(out, apx_cstr(&g_cloak_cache[i].target), g_cloak_cache[i].target.len);
            apx_mutex_unlock(&g_cloak_mu);
            return;
        }
    }
    apx_mutex_unlock(&g_cloak_mu);

    apx_str target = {0};
    http_response r;
    http_response_init(&r);
    http_get(&r, u, 4000);
    if (r.error.len == 0) {
        if (r.status >= 300 && r.status < 400 && r.final_url.len && !engines_is_brave_cloak(apx_cstr(&r.final_url))) {
            apx_str_assign(&target, apx_cstr(&r.final_url), r.final_url.len);
        } else if (r.status == 200 && r.body.len) {
            cloak_destination_from_html(&target, apx_cstr(&r.body));
        }
    }
    http_response_free(&r);

    apx_mutex_lock(&g_cloak_mu);
    if (g_cloak_cache_count >= 256) {
        for (size_t i = 0; i < g_cloak_cache_n; i++) {
            apx_str_free(&g_cloak_cache[i].url);
            apx_str_free(&g_cloak_cache[i].target);
        }
        g_cloak_cache_n = 0;
        g_cloak_cache_count = 0;
    }
    bool exists = false;
    for (size_t i = 0; i < g_cloak_cache_n; i++) {
        if (strcmp(apx_cstr(&g_cloak_cache[i].url), u) == 0) {
            apx_str_assign(&g_cloak_cache[i].target, apx_cstr(&target), target.len);
            exists = true;
            break;
        }
    }
    if (!exists) {
        if (g_cloak_cache_n == g_cloak_cache_cap) {
            g_cloak_cache_cap = g_cloak_cache_cap ? g_cloak_cache_cap * 2 : 16;
            g_cloak_cache =
                (cloak_cache_entry*)realloc(g_cloak_cache, g_cloak_cache_cap * sizeof(cloak_cache_entry));
            if (!g_cloak_cache) apx_oom();
        }
        g_cloak_cache[g_cloak_cache_n].url = (apx_str){0};
        g_cloak_cache[g_cloak_cache_n].target = (apx_str){0};
        apx_str_assign_c(&g_cloak_cache[g_cloak_cache_n].url, u);
        apx_str_assign(&g_cloak_cache[g_cloak_cache_n].target, apx_cstr(&target), target.len);
        g_cloak_cache_n++;
        g_cloak_cache_count++;
    }
    apx_mutex_unlock(&g_cloak_mu);

    if (target.len && getenv("APEX_DEBUG_HTTP"))
        fprintf(stderr, "[apex-cloak] %s -> %s\n", u, apx_cstr(&target));
    apx_str_assign(out, apx_cstr(&target), target.len);
    apx_str_free(&target);
}

void engines_unwrap_redirect(apx_str* out, const char* u) {
    apx_str_clear(out);
    if (!u[0]) {
        apx_str_append_c(out, u);
        return;
    }
    url_parsed p;
    bool have = url_parse(&p, u);
    if (!have) {
        apx_str_append_c(out, u);
        return;
    }

    apx_str t = {0};
    if (util_ends_with(apx_cstr(&p.host), "duckduckgo.com") &&
        (strcmp(apx_cstr(&p.path), "/l/") == 0 || strcmp(apx_cstr(&p.path), "/l") == 0)) {
        if (url_get_param(&t, u, "uddg") && t.len) {
            apx_str_assign(out, apx_cstr(&t), t.len);
            goto done;
        }
    }
    if (util_ends_with(apx_cstr(&p.host), "google.com") && strcmp(apx_cstr(&p.path), "/url") == 0) {
        if (url_get_param(&t, u, "q") && t.len && util_starts_with(apx_cstr(&t), "http")) {
            apx_str_assign(out, apx_cstr(&t), t.len);
            goto done;
        }
    }
    if (util_ends_with(apx_cstr(&p.host), "bing.com") && util_starts_with(apx_cstr(&p.path), "/ck/")) {
        if (url_get_param(&t, u, "u") && t.len > 2 && util_starts_with(apx_cstr(&t), "a1")) {
            apx_str dec = {0};
            util_base64_decode(&dec, apx_cstr(&t) + 2, true);
            if (dec.len && util_starts_with(apx_cstr(&dec), "http")) {
                apx_str_assign(out, apx_cstr(&dec), dec.len);
                apx_str_free(&dec);
                goto done;
            }
            apx_str_free(&dec);
        }
    }
    if (util_ends_with(apx_cstr(&p.host), "search.yahoo.com") &&
        util_contains(apx_cstr(&p.path), ";")) {
        const char* ru = strstr(u, "RU=");
        if (ru) {
            const char* end = strstr(ru, "/RK=");
            if (!end) end = u + strlen(u);
            if ((size_t)(end - ru) > 3) {
                apx_str dec = {0};
                util_percent_decode(&dec, ru + 3, (size_t)(end - ru) - 3, false);
                apx_str_assign(out, apx_cstr(&dec), dec.len);
                apx_str_free(&dec);
                goto done;
            }
        }
    }
    if (url_get_param(&t, u, "u") && t.len > 8 && util_starts_with(apx_cstr(&t), "a1")) {
        apx_str dec = {0};
        util_base64_decode(&dec, apx_cstr(&t) + 2, true);
        if (dec.len && util_starts_with(apx_cstr(&dec), "http")) {
            apx_str_assign(out, apx_cstr(&dec), dec.len);
            apx_str_free(&dec);
            goto done;
        }
        apx_str_free(&dec);
    }
    if (engines_is_brave_cloak(u)) {
        resolve_brave_cloak(out, u);
        goto done;
    }
    apx_str_assign_c(out, u);

done:
    apx_str_free(&t);
    if (have) url_parsed_free(&p);
}

typedef struct engines_scraper {
    const char* id;
    void (*url_for)(apx_str* out, const char* query);
    void (*parse)(const html_document* doc, const http_response* resp, const char* base,
                  engines_outcome* out);
    void (*custom)(engines_outcome* out, const char* query, int timeout_ms);
} engines_scraper;

static void q_encode(apx_str* out, const char* query) {
    apx_str trimmed = {0};
    apx_str_assign_c(&trimmed, query);
    util_trim(&trimmed);
    util_percent_encode(out, apx_cstr(&trimmed), trimmed.len, false);
    apx_str_free(&trimmed);
}

static void ddg_parse_web(const html_document* doc, engines_outcome* out) {
    html_node** links = NULL;
    size_t links_n = 0;
    html_node_select(&doc->root, "a", "result__a", &links, &links_n);
    for (size_t i = 0; i < links_n; i++) {
        html_node* a = links[i];
        html_node* container = html_node_closest(a, "div", "result");
        if (container && html_node_has_class(container, "result--ad")) continue;
        apx_str href0 = {0}, href = {0}, un = {0}, title = {0}, display = {0}, snippet = {0};
        attr_of(&href0, a, "href");
        absolutize(&href, "https://duckduckgo.com", apx_cstr(&href0));
        engines_unwrap_redirect(&un, apx_cstr(&href));
        text_of(&title, a);
        if (title.len == 0 || un.len == 0) {
            apx_str_free(&href0);
            apx_str_free(&href);
            apx_str_free(&un);
            apx_str_free(&title);
            apx_str_free(&display);
            apx_str_free(&snippet);
            continue;
        }
        url_breadcrumb(&display, apx_cstr(&un));
        html_node* body = html_node_closest(a, "div", "result__body");
        if (!body) body = a->parent;
        if (body) {
            html_node* sn = html_node_select_first(body, "a", "result__snippet");
            if (sn) {
                text_of(&snippet, sn);
                apx_str trunc = {0};
                util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
                apx_str_free(&snippet);
                snippet = trunc;
            }
            if (snippet.len == 0) {
                html_node* sn2 = html_node_select_first(body, "div", "result__snippet");
                if (sn2) {
                    text_of(&snippet, sn2);
                    apx_str trunc = {0};
                    util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
                    apx_str_free(&snippet);
                    snippet = trunc;
                }
            }
        }
        if (is_junk_link(apx_cstr(&un), "duckduckgo.com")) {
            apx_str_free(&href0);
            apx_str_free(&href);
            apx_str_free(&un);
            apx_str_free(&title);
            apx_str_free(&display);
            apx_str_free(&snippet);
            continue;
        }
        apx_str_free(&href0);
        apx_str_free(&href);
        engines_outcome_push_web(out, title, un, display, snippet);
    }
    free(links);
}

static void ddg_parse_lite(const html_document* doc, engines_outcome* out) {
    html_node** links = NULL;
    size_t links_n = 0;
    html_node** snippets = NULL;
    size_t snippets_n = 0;
    html_node_select(&doc->root, "a", "result-link", &links, &links_n);
    html_node_select(&doc->root, "td", "result-snippet", &snippets, &snippets_n);
    for (size_t i = 0; i < links_n; i++) {
        html_node* a = links[i];
        apx_str href0 = {0}, href = {0}, un = {0}, title = {0}, display = {0}, snippet = {0};
        attr_of(&href0, a, "href");
        absolutize(&href, "https://lite.duckduckgo.com", apx_cstr(&href0));
        engines_unwrap_redirect(&un, apx_cstr(&href));
        text_of(&title, a);
        if (title.len == 0 || un.len == 0) {
            apx_str_free(&href0);
            apx_str_free(&href);
            apx_str_free(&un);
            apx_str_free(&title);
            apx_str_free(&display);
            apx_str_free(&snippet);
            continue;
        }
        url_breadcrumb(&display, apx_cstr(&un));
        if (i < snippets_n) {
            text_of(&snippet, snippets[i]);
            apx_str trunc = {0};
            util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
            apx_str_free(&snippet);
            snippet = trunc;
        }
        if (is_junk_link(apx_cstr(&un), "duckduckgo.com")) {
            apx_str_free(&href0);
            apx_str_free(&href);
            apx_str_free(&un);
            apx_str_free(&title);
            apx_str_free(&display);
            apx_str_free(&snippet);
            continue;
        }
        apx_str_free(&href0);
        apx_str_free(&href);
        engines_outcome_push_web(out, title, un, display, snippet);
    }
    free(links);
    free(snippets);
}

static void ddg_form_context(http_request* r, const char* origin) {
    apx_kv_map_set(&r->headers, "Origin", origin, strlen(origin));
    apx_str referer = {0};
    apx_str_assign_c(&referer, origin);
    apx_str_append_ch(&referer, '/');
    apx_kv_map_set(&r->headers, "Referer", apx_cstr(&referer), referer.len);
    apx_str_free(&referer);
    apx_kv_map_set(&r->headers, "Sec-Fetch-Site", "same-origin", strlen("same-origin"));
    apx_kv_map_set(&r->headers, "Sec-Fetch-Mode", "navigate", strlen("navigate"));
    apx_kv_map_set(&r->headers, "Sec-Fetch-Dest", "document", strlen("document"));
    apx_kv_map_set(&r->headers, "Sec-Fetch-User", "?1", 2);
    apx_kv_map_set(&r->headers, "Upgrade-Insecure-Requests", "1", 1);
}

static int ddg_left(int64_t start, int timeout_ms) {
    if (timeout_ms < 0) return 12000;
    int64_t l = timeout_ms - (util_steady_ms() - start);
    return (int)(l < 150 ? 150 : l);
}

static void ddg_web(engines_outcome* out, const char* query, int timeout_ms) {
    int64_t start = util_steady_ms();
    identity_persona persona;
    identity_persona_init(&persona);
    identity_generate(&persona, 0, 0);

    engines_outcome_init(out);

    {
        http_request req;
        http_request_init(&req);
        apx_str_assign_c(&req.url, "https://html.duckduckgo.com/html/");
        apx_str_assign_c(&req.method, "POST");
        apx_str enc = {0};
        q_encode(&enc, query);
        apx_str_assign_c(&req.body, "q=");
        apx_str_append_str(&req.body, &enc);
        apx_str_append_c(&req.body, "&b=&kl=wt-wt");
        apx_str_free(&enc);
        ddg_form_context(&req, "https://html.duckduckgo.com");
        req.timeout_ms = ddg_left(start, timeout_ms);
        req.persona = (identity_persona*)malloc(sizeof(identity_persona));
        if (!req.persona) apx_oom();
        identity_persona_init(req.persona);
        identity_persona_copy(req.persona, &persona);
        http_response r;
        http_response_init(&r);
        http_fetch(&r, &req);
        fill_info(out, &r);
        if (r.error.len) {
            apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
            out->timeout = util_icontains(apx_cstr(&r.error), "timeout");
        } else if (r.status >= 200 && r.status < 300 && !looks_blocked(&r)) {
            html_document doc;
            html_document_init(&doc);
            if (html_document_parse(&doc, apx_cstr(&r.body), r.body.len)) {
                ddg_parse_web(&doc, out);
                if (out->web_n == 0)
                    generic_web(&doc, apx_cstr(&r.final_url), "duckduckgo.com", out);
            }
            html_document_free(&doc);
        }
        http_response_free(&r);
        http_request_free(&req);
    }
    if (out->web_n == 0) {
        http_request req;
        http_request_init(&req);
        apx_str enc = {0};
        q_encode(&enc, query);
        apx_str_assign_c(&req.url, "https://lite.duckduckgo.com/lite/?q=");
        apx_str_append_str(&req.url, &enc);
        apx_str_free(&enc);
        apx_kv_map_set(&req.headers, "Referer", "https://lite.duckduckgo.com/",
                       strlen("https://lite.duckduckgo.com/"));
        apx_kv_map_set(&req.headers, "Sec-Fetch-Site", "same-origin", strlen("same-origin"));
        req.timeout_ms = ddg_left(start, timeout_ms);
        req.persona = (identity_persona*)malloc(sizeof(identity_persona));
        if (!req.persona) apx_oom();
        identity_persona_init(req.persona);
        identity_persona_copy(req.persona, &persona);
        http_response r;
        http_response_init(&r);
        http_fetch(&r, &req);
        if (r.error.len == 0) fill_info(out, &r);
        if (r.error.len) {
            if (out->error.len == 0) {
                apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
                out->timeout = util_icontains(apx_cstr(&r.error), "timeout");
            }
        } else if (r.status >= 200 && r.status < 300 && !looks_blocked(&r)) {
            html_document doc;
            html_document_init(&doc);
            if (html_document_parse(&doc, apx_cstr(&r.body), r.body.len)) ddg_parse_lite(&doc, out);
            html_document_free(&doc);
        }
        http_response_free(&r);
        http_request_free(&req);
    }
    if (out->web_n == 0) {
        if (out->timeout) {
            if (out->error.len == 0) apx_str_assign_c(&out->error, "timeout");
        } else if (out->error.len == 0) {
            out->blocked = true;
            apx_str_assign_c(&out->error, "blocked page");
        }
    } else {
        out->ok = true;
        apx_str_clear(&out->error);
        out->timeout = false;
        out->blocked = false;
    }
    identity_persona_free(&persona);
}

static void brave_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://search.brave.com/search?q=");
    apx_str_append_str(out, &enc);
    apx_str_append_c(out, "&source=web");
    apx_str_free(&enc);
}

static void brave_parse(const html_document* doc, const http_response* resp, const char* base,
                        engines_outcome* out) {
    (void)resp;
    html_node** sns = NULL;
    size_t sns_n = 0;
    html_node_select(&doc->root, "div", "snippet", &sns, &sns_n);
    for (size_t i = 0; i < sns_n; i++) {
        html_node* sn = sns[i];
        const char* dt = html_node_attr(sn, "data-type");
        if (dt && strcmp(dt, "web") != 0) continue;
        if (html_node_has_class(sn, "ad") || html_node_has_class(sn, "result--ad")) continue;
        html_node* a = html_node_select_first(sn, "a", NULL);
        if (!a) continue;
        apx_str href0 = {0}, href = {0}, un = {0};
        attr_of(&href0, a, "href");
        absolutize(&href, base, apx_cstr(&href0));
        engines_unwrap_redirect(&un, apx_cstr(&href));
        if (!util_starts_with(apx_cstr(&un), "http")) {
            apx_str_free(&href0);
            apx_str_free(&href);
            apx_str_free(&un);
            continue;
        }
        apx_str title = {0}, display = {0}, snippet = {0};
        html_node* title_node = html_node_select_first(sn, "div", "title");
        if (title_node) {
            attr_of(&title, title_node, "title");
            if (title.len == 0) text_of(&title, title_node);
        }
        if (title.len == 0) text_of(&title, a);
        if (title.len == 0) {
            apx_str_free(&href0);
            apx_str_free(&href);
            apx_str_free(&un);
            apx_str_free(&title);
            apx_str_free(&display);
            apx_str_free(&snippet);
            continue;
        }
        html_node* cite = html_node_select_first(sn, "cite", NULL);
        if (cite) {
            apx_str t = {0};
            text_of(&t, cite);
            util_utf8_truncate(&display, apx_cstr(&t), 200);
            apx_str_free(&t);
        }
        if (display.len == 0) url_breadcrumb(&display, apx_cstr(&un));
        html_node* gs = html_node_select_first(sn, "div", "generic-snippet");
        if (gs) {
            html_node* c = html_node_select_first(gs, "div", "content");
            if (c) text_of(&snippet, c);
            if (snippet.len == 0) text_of(&snippet, gs);
        }
        if (snippet.len == 0) {
            html_node* d = html_node_select_first(sn, "div", "snippet-description");
            if (d) {
                text_of(&snippet, d);
                apx_str trunc = {0};
                util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
                apx_str_free(&snippet);
                snippet = trunc;
            }
        }
        {
            apx_str trunc = {0};
            util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
            apx_str_free(&snippet);
            snippet = trunc;
        }
        apx_str_free(&href0);
        apx_str_free(&href);
        engines_outcome_push_web(out, title, un, display, snippet);
        if (out->web_n >= 30) break;
    }
    if (out->web_n == 0) {
        for (size_t i = 0; i < sns_n; i++) {
            html_node* sn = sns[i];
            if (html_node_has_class(sn, "ad") || html_node_has_class(sn, "result--ad")) continue;
            html_node* a = html_node_select_first(sn, "a", "result-header");
            if (!a) continue;
            apx_str href0 = {0}, href = {0}, un = {0}, title = {0}, display = {0}, snippet = {0};
            attr_of(&href0, a, "href");
            absolutize(&href, base, apx_cstr(&href0));
            engines_unwrap_redirect(&un, apx_cstr(&href));
            html_node* tn = html_node_select_first(sn, "div", "title");
            text_of(&title, tn);
            if (title.len == 0) text_of(&title, a);
            url_breadcrumb(&display, apx_cstr(&un));
            html_node* d = html_node_select_first(sn, "div", "snippet-description");
            if (d) {
                text_of(&snippet, d);
                apx_str trunc = {0};
                util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
                apx_str_free(&snippet);
                snippet = trunc;
            }
            html_node* d2 = html_node_select_first(sn, "div", "description");
            if (d2) {
                text_of(&snippet, d2);
                apx_str trunc = {0};
                util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
                apx_str_free(&snippet);
                snippet = trunc;
            }
            if (title.len && un.len) {
                apx_str_free(&href0);
                apx_str_free(&href);
                engines_outcome_push_web(out, title, un, display, snippet);
            } else {
                apx_str_free(&href0);
                apx_str_free(&href);
                apx_str_free(&un);
                apx_str_free(&title);
                apx_str_free(&display);
                apx_str_free(&snippet);
            }
        }
    }
    free(sns);
}

static void startpage_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://www.startpage.com/sp/search?query=");
    apx_str_append_str(out, &enc);
    apx_str_append_c(out, "&cat=web&language=english");
    apx_str_free(&enc);
}

static void startpage_parse(const html_document* doc, const http_response* resp, const char* base,
                            engines_outcome* out) {
    (void)resp;
    html_node** as = NULL;
    size_t as_n = 0;
    html_node_select(&doc->root, "a", "result-title", &as, &as_n);
    for (size_t i = 0; i < as_n; i++) {
        html_node* a = as[i];
        apx_str href = {0};
        attr_of(&href, a, "href");
        if (href.len == 0 || !util_starts_with(apx_cstr(&href), "http")) {
            apx_str_free(&href);
            continue;
        }
        apx_str abs = {0}, un = {0}, title = {0}, display = {0}, snippet = {0};
        absolutize(&abs, base, apx_cstr(&href));
        engines_unwrap_redirect(&un, apx_cstr(&abs));
        html_node* h2 = html_node_select_first(a, "h2", NULL);
        text_of(&title, h2);
        if (title.len == 0) text_of(&title, a);
        url_breadcrumb(&display, apx_cstr(&un));
        html_node* card = html_node_closest(a, "div", "result");
        if (card) {
            html_node* d = html_node_select_first(card, "p", "description");
            if (d) {
                text_of(&snippet, d);
                apx_str trunc = {0};
                util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
                apx_str_free(&snippet);
                snippet = trunc;
            }
            html_node* u = html_node_select_first(card, "div", "wgl-display-url");
            if (u) {
                apx_str t = {0};
                text_of(&t, u);
                apx_str_assign(&display, apx_cstr(&t), t.len);
                apx_str_free(&t);
            }
            html_node* u2 = html_node_select_first(card, "span", "wgl-display-url");
            if (u2) {
                apx_str t = {0};
                text_of(&t, u2);
                apx_str_assign(&display, apx_cstr(&t), t.len);
                apx_str_free(&t);
            }
        }
        if (title.len && un.len) {
            apx_str_free(&href);
            apx_str_free(&abs);
            engines_outcome_push_web(out, title, un, display, snippet);
        } else {
            apx_str_free(&href);
            apx_str_free(&abs);
            apx_str_free(&un);
            apx_str_free(&title);
            apx_str_free(&display);
            apx_str_free(&snippet);
        }
    }
    free(as);

    if (out->web_n == 0) {
        html_node_select(&doc->root, "a", "w-gl__result-title", &as, &as_n);
        for (size_t i = 0; i < as_n; i++) {
            html_node* a = as[i];
            apx_str href0 = {0}, abs = {0}, un = {0}, title = {0}, display = {0}, snippet = {0};
            attr_of(&href0, a, "href");
            absolutize(&abs, base, apx_cstr(&href0));
            engines_unwrap_redirect(&un, apx_cstr(&abs));
            text_of(&title, a);
            url_breadcrumb(&display, apx_cstr(&un));
            html_node* card = html_node_closest(a, "div", "w-gl__result");
            if (card) {
                html_node* d = html_node_select_first(card, "p", "w-gl__description");
                if (d) {
                    text_of(&snippet, d);
                    apx_str trunc = {0};
                    util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
                    apx_str_free(&snippet);
                    snippet = trunc;
                }
                html_node* u = html_node_select_first(card, "span", "w-gl__url");
                if (u) {
                    apx_str t = {0};
                    text_of(&t, u);
                    apx_str_assign(&display, apx_cstr(&t), t.len);
                    apx_str_free(&t);
                }
            }
            if (title.len && un.len) {
                apx_str_free(&href0);
                apx_str_free(&abs);
                engines_outcome_push_web(out, title, un, display, snippet);
            } else {
                apx_str_free(&href0);
                apx_str_free(&abs);
                apx_str_free(&un);
                apx_str_free(&title);
                apx_str_free(&display);
                apx_str_free(&snippet);
            }
        }
        free(as);
    }
    if (out->web_n == 0) {
        html_node_select(&doc->root, "h2", NULL, &as, &as_n);
        for (size_t i = 0; i < as_n; i++) {
            html_node* h = as[i];
            html_node* a = html_node_select_first(h, "a", NULL);
            if (!a) continue;
            apx_str href0 = {0}, abs = {0}, un = {0}, title = {0}, display = {0}, snippet = {0};
            attr_of(&href0, a, "href");
            absolutize(&abs, base, apx_cstr(&href0));
            engines_unwrap_redirect(&un, apx_cstr(&abs));
            text_of(&title, a);
            url_breadcrumb(&display, apx_cstr(&un));
            if (title.len && un.len) {
                apx_str_free(&href0);
                apx_str_free(&abs);
                engines_outcome_push_web(out, title, un, display, snippet);
            } else {
                apx_str_free(&href0);
                apx_str_free(&abs);
                apx_str_free(&un);
                apx_str_free(&title);
                apx_str_free(&display);
                apx_str_free(&snippet);
            }
        }
        free(as);
    }
}

static void startpage_custom(engines_outcome* out, const char* query, int timeout_ms) {
    int64_t start = util_steady_ms();
    identity_persona persona;
    identity_persona_init(&persona);
    identity_generate(&persona, 0, 0);

    apx_str url = {0};
    startpage_url(&url, query);
    http_response r;
    http_response_init(&r);
    bool walled = false;
    for (int attempt = 0; attempt < 2; attempt++) {
        http_request req;
        http_request_init(&req);
        apx_str_assign(&req.url, apx_cstr(&url), url.len);
        req.timeout_ms = ddg_left(start, timeout_ms);
        req.persona = (identity_persona*)malloc(sizeof(identity_persona));
        if (!req.persona) apx_oom();
        identity_persona_init(req.persona);
        identity_persona_copy(req.persona, &persona);
        http_response_free(&r);
        http_response_init(&r);
        http_fetch(&r, &req);
        http_request_free(&req);
        if (r.error.len == 0 && r.status == 200 && !looks_blocked(&r)) break;
        walled = true;
    }

    engines_outcome_init(out);
    fill_info(out, &r);
    if (r.error.len) {
        apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
        out->timeout = util_icontains(apx_cstr(&r.error), "timeout");
        goto done;
    }
    if (r.status != 200) {
        char buf[64];
        snprintf(buf, sizeof buf, "http status %d", r.status);
        apx_str_assign_c(&out->error, buf);
        out->blocked = true;
        goto done;
    }
    {
        html_document doc;
        html_document_init(&doc);
        if (!html_document_parse(&doc, apx_cstr(&r.body), r.body.len)) {
            apx_str_assign_c(&out->error, "html parse failed");
            html_document_free(&doc);
            goto done;
        }
        const char* base = r.final_url.len ? apx_cstr(&r.final_url) : apx_cstr(&url);
        startpage_parse(&doc, &r, base, out);
        if (out->web_n == 0) generic_web(&doc, base, "startpage.com", out);
        html_document_free(&doc);
    }
    if (engines_outcome_count(out) > 0) {
        out->ok = true;
        goto done;
    }
    if (walled || looks_blocked(&r)) {
        out->blocked = true;
        apx_str_assign_c(&out->error, "blocked page");
        goto done;
    }
    apx_str_assign_c(&out->error, "no results parsed");

done:
    http_response_free(&r);
    apx_str_free(&url);
    identity_persona_free(&persona);
}

static void mojeek_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://www.mojeek.com/search?q=");
    apx_str_append_str(out, &enc);
    apx_str_free(&enc);
}

static void mojeek_parse(const html_document* doc, const http_response* resp, const char* base,
                         engines_outcome* out) {
    (void)resp;
    html_node** lis = NULL;
    size_t lis_n = 0;
    html_node_select(&doc->root, "li", NULL, &lis, &lis_n);
    for (size_t i = 0; i < lis_n; i++) {
        html_node* li = lis[i];
        if (!html_node_has_class(li, "result")) continue;
        html_node* a = html_node_select_first(li, "a", NULL);
        if (!a) continue;
        apx_str href0 = {0}, abs = {0}, un = {0}, title = {0}, display = {0}, snippet = {0};
        attr_of(&href0, a, "href");
        absolutize(&abs, base, apx_cstr(&href0));
        engines_unwrap_redirect(&un, apx_cstr(&abs));
        text_of(&title, a);
        url_breadcrumb(&display, apx_cstr(&un));
        html_node* p = html_node_select_first(li, "p", "s");
        if (p) {
            text_of(&snippet, p);
            apx_str trunc = {0};
            util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
            apx_str_free(&snippet);
            snippet = trunc;
        }
        if (title.len && un.len) {
            apx_str_free(&href0);
            apx_str_free(&abs);
            engines_outcome_push_web(out, title, un, display, snippet);
        } else {
            apx_str_free(&href0);
            apx_str_free(&abs);
            apx_str_free(&un);
            apx_str_free(&title);
            apx_str_free(&display);
            apx_str_free(&snippet);
        }
    }
    free(lis);

    if (out->web_n == 0) {
        html_node** as = NULL;
        size_t as_n = 0;
        html_node_select(&doc->root, "a", "title", &as, &as_n);
        for (size_t i = 0; i < as_n; i++) {
            html_node* a = as[i];
            apx_str href0 = {0}, abs = {0}, un = {0}, title = {0}, display = {0}, snippet = {0};
            attr_of(&href0, a, "href");
            absolutize(&abs, base, apx_cstr(&href0));
            engines_unwrap_redirect(&un, apx_cstr(&abs));
            text_of(&title, a);
            url_breadcrumb(&display, apx_cstr(&un));
            html_node* li = html_node_closest(a, "li", NULL);
            html_node* p = li ? html_node_select_first(li, "p", NULL) : NULL;
            if (p) {
                text_of(&snippet, p);
                apx_str trunc = {0};
                util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
                apx_str_free(&snippet);
                snippet = trunc;
            }
            if (title.len && un.len) {
                apx_str_free(&href0);
                apx_str_free(&abs);
                engines_outcome_push_web(out, title, un, display, snippet);
            } else {
                apx_str_free(&href0);
                apx_str_free(&abs);
                apx_str_free(&un);
                apx_str_free(&title);
                apx_str_free(&display);
                apx_str_free(&snippet);
            }
        }
        free(as);
    }
}

static void ecosia_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://www.ecosia.org/search?q=");
    apx_str_append_str(out, &enc);
    apx_str_free(&enc);
}

static void ecosia_parse(const html_document* doc, const http_response* resp, const char* base,
                         engines_outcome* out) {
    (void)resp;
    html_node** ress = NULL;
    size_t ress_n = 0;
    html_node_select(&doc->root, "article", NULL, &ress, &ress_n);
    for (size_t i = 0; i < ress_n; i++) {
        html_node* res = ress[i];
        if (!html_node_has_class(res, "result")) continue;
        if (html_node_has_class(res, "ad")) continue;
        html_node* a = html_node_select_first(res, "a", NULL);
        if (!a) continue;
        apx_str href0 = {0}, abs = {0}, un = {0}, title = {0}, display = {0}, snippet = {0};
        attr_of(&href0, a, "href");
        absolutize(&abs, base, apx_cstr(&href0));
        engines_unwrap_redirect(&un, apx_cstr(&abs));
        html_node* tn = html_node_select_first(res, "div", "result__title");
        text_of(&title, tn);
        if (title.len == 0) text_of(&title, a);
        url_breadcrumb(&display, apx_cstr(&un));
        html_node* d = html_node_select_first(res, "p", "result__description");
        if (d) {
            text_of(&snippet, d);
            apx_str trunc = {0};
            util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
            apx_str_free(&snippet);
            snippet = trunc;
        }
        html_node* d2 = html_node_select_first(res, "div", "result__description");
        if (d2) {
            text_of(&snippet, d2);
            apx_str trunc = {0};
            util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
            apx_str_free(&snippet);
            snippet = trunc;
        }
        if (title.len && un.len) {
            apx_str_free(&href0);
            apx_str_free(&abs);
            engines_outcome_push_web(out, title, un, display, snippet);
        } else {
            apx_str_free(&href0);
            apx_str_free(&abs);
            apx_str_free(&un);
            apx_str_free(&title);
            apx_str_free(&display);
            apx_str_free(&snippet);
        }
    }
    free(ress);

    if (out->web_n == 0) {
        html_node_select(&doc->root, "div", "result", &ress, &ress_n);
        for (size_t i = 0; i < ress_n; i++) {
            html_node* res = ress[i];
            html_node* a = html_node_select_first(res, "a", "result__link");
            if (!a) a = html_node_select_first(res, "a", NULL);
            if (!a) continue;
            apx_str href0 = {0}, abs = {0}, un = {0}, title = {0}, display = {0}, snippet = {0};
            attr_of(&href0, a, "href");
            absolutize(&abs, base, apx_cstr(&href0));
            engines_unwrap_redirect(&un, apx_cstr(&abs));
            html_node* h2 = html_node_select_first(res, "h2", NULL);
            text_of(&title, h2);
            if (title.len == 0) text_of(&title, a);
            url_breadcrumb(&display, apx_cstr(&un));
            if (title.len && un.len) {
                apx_str_free(&href0);
                apx_str_free(&abs);
                engines_outcome_push_web(out, title, un, display, snippet);
            } else {
                apx_str_free(&href0);
                apx_str_free(&abs);
                apx_str_free(&un);
                apx_str_free(&title);
                apx_str_free(&display);
                apx_str_free(&snippet);
            }
        }
        free(ress);
    }
}

static void yahoo_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://search.yahoo.com/search?p=");
    apx_str_append_str(out, &enc);
    apx_str_append_c(out, "&ei=UTF-8&fp=1");
    apx_str_free(&enc);
}

static void yahoo_parse(const html_document* doc, const http_response* resp, const char* base,
                        engines_outcome* out) {
    (void)resp;
    html_node** cts = NULL;
    size_t cts_n = 0;
    html_node_select(&doc->root, "div", "compTitle", &cts, &cts_n);
    for (size_t i = 0; i < cts_n; i++) {
        html_node* ct = cts[i];
        html_node* a = html_node_select_first(ct, "a", NULL);
        if (!a) continue;
        apx_str href0 = {0}, abs = {0}, un = {0};
        attr_of(&href0, a, "href");
        absolutize(&abs, base, apx_cstr(&href0));
        engines_unwrap_redirect(&un, apx_cstr(&abs));
        if (un.len == 0 || !util_starts_with(apx_cstr(&un), "http")) {
            apx_str_free(&href0);
            apx_str_free(&abs);
            apx_str_free(&un);
            continue;
        }
        if (html_node_has_class(ct, "ad")) {
            apx_str_free(&href0);
            apx_str_free(&abs);
            apx_str_free(&un);
            continue;
        }
        apx_str title = {0}, display = {0}, snippet = {0};
        html_node* h3 = html_node_select_first(a, "h3", NULL);
        if (h3) text_of(&title, h3);
        if (title.len == 0) {
            html_node* span = html_node_select_first(a, "span", NULL);
            text_of(&title, span);
        }
        if (title.len == 0) text_of(&title, a);
        url_breadcrumb(&display, apx_cstr(&un));
        html_node* card = html_node_closest(ct, "li", NULL);
        if (!card) card = ct->parent;
        if (card) {
            html_node* t = html_node_select_first(card, "div", "compText");
            if (t) {
                html_node* p = html_node_select_first(t, "p", NULL);
                if (p) {
                    text_of(&snippet, p);
                    apx_str trunc = {0};
                    util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
                    apx_str_free(&snippet);
                    snippet = trunc;
                }
            }
        }
        if (title.len && un.len) {
            apx_str_free(&href0);
            apx_str_free(&abs);
            engines_outcome_push_web(out, title, un, display, snippet);
        } else {
            apx_str_free(&href0);
            apx_str_free(&abs);
            apx_str_free(&un);
            apx_str_free(&title);
            apx_str_free(&display);
            apx_str_free(&snippet);
        }
    }
    free(cts);

    if (out->web_n == 0) {
        html_node_select(&doc->root, "h3", "title", &cts, &cts_n);
        for (size_t i = 0; i < cts_n; i++) {
            html_node* h = cts[i];
            html_node* a = html_node_select_first(h, "a", NULL);
            if (!a) a = html_node_closest(h, "a", NULL);
            if (!a) continue;
            apx_str href0 = {0}, abs = {0}, un = {0};
            attr_of(&href0, a, "href");
            absolutize(&abs, base, apx_cstr(&href0));
            engines_unwrap_redirect(&un, apx_cstr(&abs));
            if (un.len == 0 || !util_starts_with(apx_cstr(&un), "http")) {
                apx_str_free(&href0);
                apx_str_free(&abs);
                apx_str_free(&un);
                continue;
            }
            apx_str title = {0}, display = {0}, snippet = {0};
            text_of(&title, h);
            if (title.len == 0) text_of(&title, a);
            url_breadcrumb(&display, apx_cstr(&un));
            html_node* card = html_node_closest(a, "li", NULL);
            if (!card) card = html_node_closest(a, "div", "algo");
            if (card) {
                html_node* p = html_node_select_first(card, "div", "compText");
                if (p) {
                    text_of(&snippet, p);
                    apx_str trunc = {0};
                    util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
                    apx_str_free(&snippet);
                    snippet = trunc;
                }
                html_node* p2 = html_node_select_first(card, "p", NULL);
                if (p2) {
                    text_of(&snippet, p2);
                    apx_str trunc = {0};
                    util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
                    apx_str_free(&snippet);
                    snippet = trunc;
                }
            }
            if (title.len && un.len) {
                apx_str_free(&href0);
                apx_str_free(&abs);
                engines_outcome_push_web(out, title, un, display, snippet);
            } else {
                apx_str_free(&href0);
                apx_str_free(&abs);
                apx_str_free(&un);
                apx_str_free(&title);
                apx_str_free(&display);
                apx_str_free(&snippet);
            }
        }
        free(cts);
    }
    if (out->web_n == 0) {
        html_node_select(&doc->root, "div", "algo", &cts, &cts_n);
        for (size_t i = 0; i < cts_n; i++) {
            html_node* div = cts[i];
            html_node* a = html_node_select_first(div, "a", NULL);
            if (!a) continue;
            apx_str href0 = {0}, abs = {0}, un = {0}, title = {0}, display = {0}, snippet = {0};
            attr_of(&href0, a, "href");
            absolutize(&abs, base, apx_cstr(&href0));
            engines_unwrap_redirect(&un, apx_cstr(&abs));
            text_of(&title, a);
            url_breadcrumb(&display, apx_cstr(&un));
            html_node* p = html_node_select_first(div, "div", "compText");
            if (p) {
                text_of(&snippet, p);
                apx_str trunc = {0};
                util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
                apx_str_free(&snippet);
                snippet = trunc;
            }
            html_node* p2 = html_node_select_first(div, "p", NULL);
            if (p2) {
                text_of(&snippet, p2);
                apx_str trunc = {0};
                util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
                apx_str_free(&snippet);
                snippet = trunc;
            }
            if (title.len && un.len) {
                apx_str_free(&href0);
                apx_str_free(&abs);
                engines_outcome_push_web(out, title, un, display, snippet);
            } else {
                apx_str_free(&href0);
                apx_str_free(&abs);
                apx_str_free(&un);
                apx_str_free(&title);
                apx_str_free(&display);
                apx_str_free(&snippet);
            }
        }
        free(cts);
    }
}

static void google_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://www.google.com/search?q=");
    apx_str_append_str(out, &enc);
    apx_str_append_c(out, "&num=20&hl=en&gl=us");
    apx_str_free(&enc);
}

static void google_headers(http_request* r) {
    apx_kv_map_set(
        &r->headers, "Cookie",
        "SOCS=CAESHAgBEhJnd3NfMjAyMzA4MTAtMF9SQzIaAmVuIAEaBgiA_LyaBg; CONSENT=YES+cb",
        strlen("SOCS=CAESHAgBEhJnd3NfMjAyMzA4MTAtMF9SQzIaAmVuIAEaBgiA_LyaBg; CONSENT=YES+cb"));
    apx_kv_map_set(&r->headers, "Sec-Fetch-Dest", "document", strlen("document"));
    apx_kv_map_set(&r->headers, "Sec-Fetch-Mode", "navigate", strlen("navigate"));
    apx_kv_map_set(&r->headers, "Sec-Fetch-Site", "none", 4);
}

static void bing_headers(http_request* r, const identity_persona* p) {
    apx_kv_map_set(&r->headers, "Accept-Language", apx_cstr(&p->accept_language),
                   p->accept_language.len);
    apx_kv_map_set(&r->headers, "Cookie",
                   "_EDGE_CD=m=en-us; SRCHHPGUSR=SRCHLANG=en; _EDGE_S=mkt=en-us&ui=en-us",
                   strlen("_EDGE_CD=m=en-us; SRCHHPGUSR=SRCHLANG=en; _EDGE_S=mkt=en-us&ui=en-us"));
}

static void google_parse(const html_document* doc, const http_response* resp, const char* base,
                         engines_outcome* out) {
    (void)resp;
    html_node** h3s = NULL;
    size_t h3s_n = 0;
    html_node_select(&doc->root, "h3", NULL, &h3s, &h3s_n);
    for (size_t i = 0; i < h3s_n; i++) {
        html_node* h3 = h3s[i];
        html_node* a = html_node_closest(h3, "a", NULL);
        if (!a && h3->parent) a = html_node_select_first(h3->parent, "a", NULL);
        if (!a) continue;
        apx_str href0 = {0}, abs = {0}, un = {0};
        attr_of(&href0, a, "href");
        absolutize(&abs, base, apx_cstr(&href0));
        engines_unwrap_redirect(&un, apx_cstr(&abs));
        if (!util_starts_with(apx_cstr(&un), "http")) {
            apx_str_free(&href0);
            apx_str_free(&abs);
            apx_str_free(&un);
            continue;
        }
        apx_str title = {0}, display = {0}, snippet = {0};
        text_of(&title, h3);
        url_breadcrumb(&display, apx_cstr(&un));
        if (title.len == 0 || is_junk_link(apx_cstr(&un), "google.com")) {
            apx_str_free(&href0);
            apx_str_free(&abs);
            apx_str_free(&un);
            apx_str_free(&title);
            apx_str_free(&display);
            apx_str_free(&snippet);
            continue;
        }
        html_node* wrap = html_node_closest(h3, "div", "g");
        if (!wrap) wrap = html_node_closest(h3, "div", "MjjYud");
        if (!wrap && h3->parent && h3->parent->parent) wrap = h3->parent->parent;
        if (wrap) {
            html_node* d = html_node_select_first(wrap, "div", "VwiC3b");
            if (d) {
                text_of(&snippet, d);
                apx_str trunc = {0};
                util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
                apx_str_free(&snippet);
                snippet = trunc;
            }
        }
        apx_str_free(&href0);
        apx_str_free(&abs);
        engines_outcome_push_web(out, title, un, display, snippet);
        if (out->web_n >= 30) break;
    }
    free(h3s);

    if (out->web_n == 0) {
        html_node** divs = NULL;
        size_t divs_n = 0;
        html_node_select(&doc->root, "div", "ezO2md", &divs, &divs_n);
        for (size_t i = 0; i < divs_n; i++) {
            html_node* div = divs[i];
            html_node* a = html_node_select_first(div, "a", NULL);
            if (!a) continue;
            apx_str href0 = {0}, abs = {0}, un = {0}, title = {0}, display = {0}, snippet = {0};
            attr_of(&href0, a, "href");
            absolutize(&abs, base, apx_cstr(&href0));
            engines_unwrap_redirect(&un, apx_cstr(&abs));
            text_of(&title, a);
            url_breadcrumb(&display, apx_cstr(&un));
            html_node* d = html_node_select_first(div, "div", "BNeawe");
            if (d) {
                text_of(&snippet, d);
                apx_str trunc = {0};
                util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
                apx_str_free(&snippet);
                snippet = trunc;
            }
            if (title.len && !is_junk_link(apx_cstr(&un), "google.com")) {
                apx_str_free(&href0);
                apx_str_free(&abs);
                engines_outcome_push_web(out, title, un, display, snippet);
            } else {
                apx_str_free(&href0);
                apx_str_free(&abs);
                apx_str_free(&un);
                apx_str_free(&title);
                apx_str_free(&display);
                apx_str_free(&snippet);
            }
        }
        free(divs);
    }
    if (out->web_n == 0) generic_web(doc, base, "google.com", out);
}

static void bing_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://www.bing.com/search?q=");
    apx_str_append_str(out, &enc);
    apx_str_append_c(out, "&mkt=en-US&setlang=en-US&cc=US&count=20");
    apx_str_free(&enc);
}

static void bing_parse(const html_document* doc, const http_response* resp, const char* base,
                       engines_outcome* out) {
    (void)resp;
    html_node** lis = NULL;
    size_t lis_n = 0;
    html_node_select(&doc->root, "li", "b_algo", &lis, &lis_n);
    for (size_t i = 0; i < lis_n; i++) {
        html_node* li = lis[i];
        html_node* h2 = html_node_select_first(li, "h2", NULL);
        html_node* a = h2 ? html_node_select_first(h2, "a", NULL) : NULL;
        if (!a) a = html_node_select_first(li, "a", NULL);
        if (!a) continue;
        apx_str href0 = {0}, abs = {0}, un = {0}, title = {0}, display = {0}, snippet = {0};
        attr_of(&href0, a, "href");
        absolutize(&abs, base, apx_cstr(&href0));
        engines_unwrap_redirect(&un, apx_cstr(&abs));
        text_of(&title, a);
        url_breadcrumb(&display, apx_cstr(&un));
        html_node* c = html_node_select_first(li, "cite", NULL);
        if (c) {
            apx_str t = {0};
            text_of(&t, c);
            apx_str_assign(&display, apx_cstr(&t), t.len);
            apx_str_free(&t);
        }
        html_node* p = html_node_select_first(li, "p", "b_lineclamp2");
        if (p) {
            text_of(&snippet, p);
            apx_str trunc = {0};
            util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
            apx_str_free(&snippet);
            snippet = trunc;
        }
        if (snippet.len == 0) {
            html_node* cap = html_node_select_first(li, "div", "b_caption");
            if (cap) {
                html_node* p2 = html_node_select_first(cap, "p", NULL);
                if (p2) {
                    text_of(&snippet, p2);
                    apx_str trunc = {0};
                    util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
                    apx_str_free(&snippet);
                    snippet = trunc;
                }
            }
        }
        if (title.len && un.len) {
            apx_str_free(&href0);
            apx_str_free(&abs);
            engines_outcome_push_web(out, title, un, display, snippet);
        } else {
            apx_str_free(&href0);
            apx_str_free(&abs);
            apx_str_free(&un);
            apx_str_free(&title);
            apx_str_free(&display);
            apx_str_free(&snippet);
        }
    }
    free(lis);
}

static const engines_scraper kScrapers[] = {
    {"duckduckgo", NULL, NULL, ddg_web},
    {"brave", brave_url, brave_parse, NULL},
    {"startpage", startpage_url, startpage_parse, startpage_custom},
    {"mojeek", mojeek_url, mojeek_parse, NULL},
    {"ecosia", ecosia_url, ecosia_parse, NULL},
    {"yahoo", yahoo_url, yahoo_parse, NULL},
    {"google", google_url, google_parse, NULL},
    {"bing", bing_url, bing_parse, NULL},
};

const char* const* engines_ids(size_t* n) {
    static const char* ids[sizeof kScrapers / sizeof kScrapers[0]];
    static bool ready = false;
    if (!ready) {
        for (size_t i = 0; i < sizeof kScrapers / sizeof kScrapers[0]; i++) ids[i] = kScrapers[i].id;
        ready = true;
    }
    *n = sizeof kScrapers / sizeof kScrapers[0];
    return ids;
}

static void dump_response(const char* engine, const char* tag, const http_response* r) {
    const char* dir = getenv("APEX_DUMP_DIR");
    if (!dir || !*dir) return;
    static volatile long counter = 0;
    long id = apx_atomic_add_long(&counter, 1);
    char path[1024];
    snprintf(path, sizeof path, "%s/%s_%s_%ld.html", dir, engine, tag, id);
    FILE* f = fopen(path, "wb");
    if (!f) return;
    fprintf(f, "<!-- apex dump engine=%s tag=%s url=%s status=%d error=%s elapsed=%lldms -->\n",
            engine, tag, apx_cstr(&r->final_url), r->status, apx_cstr(&r->error),
            (long long)r->elapsed_ms);
    fwrite(r->body.data, 1, r->body.len, f);
    fclose(f);
}

void engines_search(engines_outcome* out, const char* engine_id, const char* query,
                    int timeout_ms) {
    engines_outcome_init(out);

    const engines_scraper* sc = NULL;
    for (size_t i = 0; i < sizeof kScrapers / sizeof kScrapers[0]; i++)
        if (strcmp(engine_id, kScrapers[i].id) == 0) {
            sc = &kScrapers[i];
            break;
        }
    if (!sc) {
        apx_str_assign_c(&out->error, "unknown engine: ");
        apx_str_append_c(&out->error, engine_id);
        return;
    }

    if (sc->custom) {
        sc->custom(out, query, timeout_ms);
        return;
    }

    int64_t t0 = util_steady_ms();
    http_request req;
    http_request_init(&req);
    sc->url_for(&req.url, query);
    req.timeout_ms = timeout_ms;
    req.persona = (identity_persona*)malloc(sizeof(identity_persona));
    if (!req.persona) apx_oom();
    identity_persona_init(req.persona);
    identity_generate(req.persona, 0, 0);
    if (strcmp(engine_id, "google") == 0) google_headers(&req);
    if (strcmp(engine_id, "bing") == 0) bing_headers(&req, req.persona);

    http_response r;
    http_response_init(&r);
    http_fetch(&r, &req);
    dump_response(engine_id, "first", &r);
    fill_info(out, &r);
    if (r.error.len) {
        apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
        out->timeout = util_icontains(apx_cstr(&r.error), "timeout");
        http_response_free(&r);
        http_request_free(&req);
        return;
    }
    int bad_status = (r.status != 200) ? r.status : 0;

    html_document doc;
    html_document_init(&doc);
    bool parsed = html_document_parse(&doc, apx_cstr(&r.body), r.body.len);
    const char* base = r.final_url.len ? apx_cstr(&r.final_url) : apx_cstr(&req.url);
    if (parsed) sc->parse(&doc, &r, base, out);

    if (parsed && out->web_n == 0) generic_web(&doc, base, engine_id, out);

    if (engines_outcome_count(out) == 0 && bad_status == 0 && r.set_cookies.n > 0) {
        int left = timeout_ms < 0 ? -1 : (int)(timeout_ms - (util_steady_ms() - t0));
        if (left > 300 || left < 0) {
            http_request req2;
            http_request_copy(&req2, &req);
            req2.timeout_ms = left;
            http_response r2;
            http_response_init(&r2);
            http_fetch(&r2, &req2);
            dump_response(engine_id, "retry", &r2);
            if (r2.error.len == 0 && r2.status == 200) {
                html_document doc2;
                html_document_init(&doc2);
                if (html_document_parse(&doc2, apx_cstr(&r2.body), r2.body.len)) {
                    const char* base2 = r2.final_url.len ? apx_cstr(&r2.final_url) : apx_cstr(&req.url);
                    sc->parse(&doc2, &r2, base2, out);
                    if (out->web_n == 0) generic_web(&doc2, base2, engine_id, out);
                    fill_info(out, &r2);
                }
                html_document_free(&doc2);
            }
            http_response_free(&r2);
            http_request_free(&req2);
        }
    }

    if (engines_outcome_count(out) > 0) {
        out->ok = true;
        html_document_free(&doc);
        http_response_free(&r);
        http_request_free(&req);
        return;
    }

    if (bad_status == 403 || bad_status == 429 || bad_status == 503 ||
        (parsed && looks_blocked(&r))) {
        out->blocked = true;
        if (bad_status) {
            char buf[64];
            snprintf(buf, sizeof buf, "blocked (http %d)", bad_status);
            apx_str_assign_c(&out->error, buf);
        } else {
            apx_str_assign_c(&out->error, "blocked page");
        }
        html_document_free(&doc);
        http_response_free(&r);
        http_request_free(&req);
        return;
    }
    if (bad_status) {
        char buf[64];
        snprintf(buf, sizeof buf, "http status %d", bad_status);
        apx_str_assign_c(&out->error, buf);
    } else if (!parsed) {
        apx_str_assign_c(&out->error, "html parse failed");
    } else {
        apx_str_assign_c(&out->error, "no results parsed");
    }
    html_document_free(&doc);
    http_response_free(&r);
    http_request_free(&req);
}

void engines_parse_capture(engines_outcome* out, const char* engine_id, const char* body) {
    engines_outcome_init(out);
    const engines_scraper* sc = NULL;
    for (size_t i = 0; i < sizeof kScrapers / sizeof kScrapers[0]; i++)
        if (strcmp(engine_id, kScrapers[i].id) == 0) {
            sc = &kScrapers[i];
            break;
        }
    if (!sc) {
        apx_str_assign_c(&out->error, "unknown engine");
        return;
    }
    html_document doc;
    html_document_init(&doc);
    if (!html_document_parse(&doc, body, strlen(body))) {
        apx_str_assign_c(&out->error, "html parse failed");
        html_document_free(&doc);
        return;
    }
    const char* host =
        strcmp(engine_id, "duckduckgo") == 0 ? "duckduckgo.com"
        : strcmp(engine_id, "brave") == 0     ? "search.brave.com"
        : strcmp(engine_id, "startpage") == 0 ? "www.startpage.com"
        : strcmp(engine_id, "mojeek") == 0    ? "www.mojeek.com"
        : strcmp(engine_id, "ecosia") == 0    ? "www.ecosia.org"
        : strcmp(engine_id, "yahoo") == 0     ? "search.yahoo.com"
        : strcmp(engine_id, "google") == 0    ? "www.google.com"
                                              : "www.bing.com";
    apx_str base = {0};
    apx_str_assign_c(&base, "https://");
    apx_str_append_c(&base, host);
    apx_str_append_ch(&base, '/');

    http_response fake;
    http_response_init(&fake);
    fake.status = 200;
    apx_str_assign_c(&fake.body, body);

    if (strcmp(engine_id, "duckduckgo") == 0) ddg_parse_web(&doc, out);
    else sc->parse(&doc, &fake, apx_cstr(&base), out);
    out->ok = engines_outcome_count(out) > 0;
    if (!out->ok) apx_str_assign_c(&out->error, "no results parsed");

    http_response_free(&fake);
    apx_str_free(&base);
    html_document_free(&doc);
}