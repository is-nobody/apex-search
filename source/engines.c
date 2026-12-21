// source/engines.c
// Implementation of Engines for Apex Search
// https://github.com/is-nobody/apex-search
// MIT license
#include "engines.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "html.h"
#include "http.h"
#include "identity.h"
#include "json.h"
#include "url.h"

// resets a web result to an empty state
void engines_web_result_init(engines_web_result* r) {
    memset(r, 0, sizeof *r);                    // zero all fields
}

// frees all strings owned by a web result
void engines_web_result_free(engines_web_result* r) {
    apx_str_free(&r->title);                    // free title
    apx_str_free(&r->url);                      // free url
    apx_str_free(&r->display_url);              // free display url
    apx_str_free(&r->snippet);                  // free snippet
}

// resets an outcome to an empty state
void engines_outcome_init(engines_outcome* o) {
    memset(o, 0, sizeof *o);                    // zero all fields
}

// frees an outcome and its web result array
void engines_outcome_free(engines_outcome* o) {
    apx_str_free(&o->error);                   // free error string
    apx_str_free(&o->engine_info);             // free info string
    for (size_t i = 0; i < o->web_n; i++) engines_web_result_free(&o->web[i]);  // free each result
    free(o->web);                               // free the result array
    o->web = NULL;                              // clear array pointer
    o->web_n = o->web_cap = 0;                  // reset count and capacity
}

// deep-copies an outcome, duplicating every web result
void engines_outcome_copy(engines_outcome* dst, const engines_outcome* src) {
    engines_outcome_init(dst);                  // start from empty
    dst->ok = src->ok;                          // copy status flags
    dst->blocked = src->blocked;
    dst->timeout = src->timeout;
    apx_str_assign(&dst->error, apx_cstr(&src->error), src->error.len);
    apx_str_assign(&dst->engine_info, apx_cstr(&src->engine_info), src->engine_info.len);
    for (size_t i = 0; i < src->web_n; i++) {   // clone each result
        engines_web_result r;
        engines_web_result_init(&r);
        apx_str_assign(&r.title, apx_cstr(&src->web[i].title), src->web[i].title.len);
        apx_str_assign(&r.url, apx_cstr(&src->web[i].url), src->web[i].url.len);
        apx_str_assign(&r.display_url, apx_cstr(&src->web[i].display_url), src->web[i].display_url.len);
        apx_str_assign(&r.snippet, apx_cstr(&src->web[i].snippet), src->web[i].snippet.len);
        if (dst->web_n == dst->web_cap) {       // array full: grow
            dst->web_cap = dst->web_cap ? dst->web_cap * 2 : 8;  // double capacity
            dst->web = (engines_web_result*)realloc(dst->web, dst->web_cap * sizeof(engines_web_result));
            if (!dst->web) apx_oom();           // abort on OOM
        }
        dst->web[dst->web_n++] = r;             // store the clone
    }
}

// returns the number of collected web results
size_t engines_outcome_count(const engines_outcome* o) {
    return o->web_n;                            // stored result count
}

// appends a web result, growing the array geometrically
void engines_outcome_push_web(engines_outcome* o, apx_str title, apx_str url, apx_str display_url,
                              apx_str snippet) {
    if (o->web_n == o->web_cap) {               // array full: grow
        o->web_cap = o->web_cap ? o->web_cap * 2 : 8;  // double capacity, start at 8
        o->web = (engines_web_result*)realloc(o->web, o->web_cap * sizeof(engines_web_result));
        if (!o->web) apx_oom();                 // abort on OOM
    }
    engines_web_result* r = &o->web[o->web_n++];  // take the next slot
    r->title = title;                           // transfer title
    r->url = url;                               // transfer url
    r->display_url = display_url;               // transfer display url
    r->snippet = snippet;                       // transfer snippet
}

// extracts and trims the text content of a node
static void text_of(apx_str* out, const html_node* n) {
    apx_str_clear(out);                         // reset output
    if (!n) return;                             // null node: empty text
    html_node_text_content(n, out);              // collect descendant text
    util_trim(out);                             // trim surrounding whitespace
}

// reads an attribute of a node into out, empty when missing
static void attr_of(apx_str* out, const html_node* n, const char* name) {
    apx_str_clear(out);                         // reset output
    if (!n) return;                             // null node: empty value
    const char* v = html_node_attr(n, name);    // look up the attribute
    if (v) apx_str_assign_c(out, v);            // copy value when found
}

// resolves an href against a base url after entity decoding
static void absolutize(apx_str* out, const char* base, const char* href) {
    apx_str_clear(out);                         // reset output
    if (!href || !href[0]) return;              // nothing to resolve
    apx_str decoded = {0};                       // decoded href scratch
    html_decode_entities(&decoded, href, strlen(href));  // undo &amp; style escapes
    url_resolve(out, base, apx_cstr(&decoded));  // join with the base url
    apx_str_free(&decoded);                     // free scratch
}

// heuristic wall detector: block status codes or captcha phrases in the body
static bool looks_blocked(const http_response* r) {
    if (r->status == 403 || r->status == 429 || r->status == 503) return true;  // blocked status
    const char* b = apx_cstr(&r->body);         // body to scan
    static const char* const kWallPhrases[] = {  // phrases printed by bot walls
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
    for (size_t i = 0; i < sizeof kWallPhrases / sizeof kWallPhrases[0]; i++)  // scan every phrase
        if (util_icontains(b, kWallPhrases[i])) return true;  // phrase hit: blocked
    return false;                               // no wall detected
}

// records status, size and elapsed diagnostics into engine_info
static void fill_info(engines_outcome* o, const http_response* r) {
    char buf[160];                              // scratch for the info line
    snprintf(buf, sizeof buf, "status=%d size=%zu elapsed=%lldms", r->status, r->body.len,
             (long long)r->elapsed_ms);
    apx_str_assign_c(&o->engine_info, buf);     // store into the outcome
}

// true when a link targets the engine host itself or a known engine domain
static bool is_junk_link(const char* u, const char* host) {
    if (!u[0] || util_starts_with(u, "javascript:") || util_starts_with(u, "mailto:")) return true;
    url_parsed p;
    if (!url_parse(&p, u)) return true;        // unparseable link is junk
    apx_str h = {0};                           // host of the candidate link
    apx_str_assign(&h, apx_cstr(&p.host), p.host.len);
    bool junk = false;
    if (h.len == 0 || util_contains(apx_cstr(&h), host)) {  // empty or engine's own host
        junk = true;
    // hosts of rival search engines are navigation, not results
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
               util_ends_with(apx_cstr(&h), "ecosia.org") ||
               util_ends_with(apx_cstr(&h), "qwant.com") ||
               util_ends_with(apx_cstr(&h), "lilo.org") ||
               util_ends_with(apx_cstr(&h), "seznam.cz") ||
               util_ends_with(apx_cstr(&h), "zbozi.cz") ||
               util_ends_with(apx_cstr(&h), "yandex.com") ||
               util_ends_with(apx_cstr(&h), "yandex.ru") ||
               strcmp(apx_cstr(&h), "ya.ru") == 0 ||
               util_ends_with(apx_cstr(&h), "yep.com")) {
        junk = true;                            // rival engine host
    }
    apx_str_free(&h);                           // free host copy
    url_parsed_free(&p);                        // free parsed url
    return junk;
}

// layout-agnostic fallback: heading links, sibling paragraphs and text probes
static void generic_web(const html_document* doc, const char* base, const char* self_host,
                        engines_outcome* out) {
    static const char* const tags[] = {"h2", "h3"};  // heading tags that carry links
    for (size_t t = 0; t < 2; t++) {           // try each heading tag
        html_node** heads = NULL;               // selected heading nodes
        size_t heads_n = 0;
        html_node_select(&doc->root, tags[t], NULL, &heads, &heads_n);  // grab headings by tag
        for (size_t i = 0; i < heads_n; i++) {
            html_node* h = heads[i];
            html_node* a = html_node_select_first(h, "a", NULL);  // first link inside the heading
            if (!a) continue;                    // heading without a link
            apx_str href0 = {0}, href = {0}, title = {0};
            attr_of(&href0, a, "href");         // raw href attribute
            absolutize(&href, base, apx_cstr(&href0));  // make it absolute
            apx_str_free(&href0);
            {
                apx_str un = {0};
                engines_unwrap_redirect(&un, apx_cstr(&href));  // strip redirect wrapper
                apx_str_free(&href);
                href = un;
            }
            if (is_junk_link(apx_cstr(&href), self_host)) {  // engine self-link: skip
                apx_str_free(&href);
                apx_str_free(&title);
                continue;
            }
            text_of(&title, a);
            if (title.len == 0 || title.len > 300) {  // empty or oversized title
                apx_str_free(&href);
                apx_str_free(&title);
                continue;
            }
            apx_str snippet = {0};
            apx_str display = {0};
            url_breadcrumb(&display, apx_cstr(&href));  // pretty url breadcrumb
            if (h->parent) {
                html_node* sib = html_node_select_first(h->parent, "p", NULL);  // sibling paragraph
                if (sib) {
                    text_of(&snippet, sib);      // use it as the snippet
                    apx_str trunc = {0};
                    util_utf8_truncate(&trunc, apx_cstr(&snippet), 300);  // cap at 300 chars
                    apx_str_free(&snippet);
                    snippet = trunc;
                }
            }
            if (snippet.len == 0) {             // fall back to any paragraph
                html_node** ps = NULL;
                size_t ps_n = 0;
                html_node_select(&doc->root, "p", NULL, &ps, &ps_n);
                for (size_t k = 0; k < ps_n; k++) {
                    apx_str ptext = {0}, prefix = {0}, ptext_trunc = {0};
                    text_of(&ptext, ps[k]);
                    // probe: a paragraph echoing the title is usually its snippet
                    apx_str_assign(&prefix, apx_cstr(&title), title.len < 24 ? title.len : 24);
                    if (util_icontains(apx_cstr(&ptext), apx_cstr(&prefix))) {  // title echoed here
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
            engines_outcome_push_web(out, title, href, display, snippet);  // store the result
            if (out->web_n >= 30) {             // cap of 30 results
                free(heads);
                return;
            }
        }
        free(heads);
    }
}

// true when the url is a brave /go redirect wrapper
bool engines_is_brave_cloak(const char* u) {
    url_parsed p;
    if (!url_parse(&p, u)) return false;        // unparsed cannot be a cloak
    bool cloak = false;
    if (util_ends_with(apx_cstr(&p.host), "search.brave.com") ||
        util_ends_with(apx_cstr(&p.host), "brave.com")) {  // brave hosts only
        cloak = strcmp(apx_cstr(&p.path), "/go") == 0 || util_starts_with(apx_cstr(&p.path), "/go/");
    }
    url_parsed_free(&p);
    return cloak;
}

// extracts the destination link from a brave cloak interstitial page
static void cloak_destination_from_html(apx_str* out, const char* body) {
    apx_str_clear(out);                         // reset output
    html_document doc;
    html_document_init(&doc);
    if (!html_document_parse(&doc, body, strlen(body))) {  // bail on bad html
        html_document_free(&doc);
        return;
    }
    html_node** as = NULL;                       // all anchors
    size_t as_n = 0;
    html_node_select(&doc.root, "a", NULL, &as, &as_n);
    for (size_t i = 0; i < as_n; i++) {
        const char* cls = html_node_attr(as[i], "class");
        if (!cls || !util_contains(cls, "destination")) continue;  // want the destination anchor
        const char* href = html_node_attr(as[i], "href");
        if (href && util_starts_with(href, "http")) {  // absolute target link
            apx_str_assign_c(out, href);
            break;
        }
    }
    free(as);
    html_document_free(&doc);
}

// one cloak url and the destination it resolved to
typedef struct cloak_cache_entry {
    apx_str url;                                 // cloak url key
    apx_str target;                             // resolved destination
} cloak_cache_entry;

static apx_mutex g_cloak_mu;                     // guards the cache below
static cloak_cache_entry* g_cloak_cache;         // cloak resolution cache
static size_t g_cloak_cache_n, g_cloak_cache_cap;  // used slots and capacity
static size_t g_cloak_cache_count;               // resolutions since last flush
static bool g_cloak_mu_ready = false;            // lazy mutex init flag

// resolves a brave cloak url, fetching once and caching the destination
static void resolve_brave_cloak(apx_str* out, const char* u) {
    apx_str_clear(out);                         // reset output
    if (!g_cloak_mu_ready) {                   // lazy one-time init
        apx_mutex_init(&g_cloak_mu);
        g_cloak_mu_ready = true;
    }

    apx_mutex_lock(&g_cloak_mu);               // lock for the cache read
    for (size_t i = 0; i < g_cloak_cache_n; i++) {  // scan cache entries
        if (strcmp(apx_cstr(&g_cloak_cache[i].url), u) == 0) {  // cache hit
            apx_str_assign(out, apx_cstr(&g_cloak_cache[i].target), g_cloak_cache[i].target.len);
            apx_mutex_unlock(&g_cloak_mu);     // release before return
            return;
        }
    }
    apx_mutex_unlock(&g_cloak_mu);              // unlock for network work

    apx_str target = {0};                       // resolved destination
    http_response r;
    http_response_init(&r);
    http_get(&r, u, 4000);                     // fetch the cloak page, 4s cap
    if (r.error.len == 0) {
        if (r.status >= 300 && r.status < 400 && r.final_url.len && !engines_is_brave_cloak(apx_cstr(&r.final_url))) {
            apx_str_assign(&target, apx_cstr(&r.final_url), r.final_url.len);
        } else if (r.status == 200 && r.body.len) {  // parse the interstitial html
            cloak_destination_from_html(&target, apx_cstr(&r.body));
        }
    }
    http_response_free(&r);

    apx_mutex_lock(&g_cloak_mu);                // lock for the cache update
    if (g_cloak_cache_count >= 256) {           // flush when too many resolutions
        for (size_t i = 0; i < g_cloak_cache_n; i++) {
            apx_str_free(&g_cloak_cache[i].url);
            apx_str_free(&g_cloak_cache[i].target);
        }
        g_cloak_cache_n = 0;                    // drop every entry
        g_cloak_cache_count = 0;
    }
    bool exists = false;
    for (size_t i = 0; i < g_cloak_cache_n; i++) {  // update the entry if present
        if (strcmp(apx_cstr(&g_cloak_cache[i].url), u) == 0) {
            apx_str_assign(&g_cloak_cache[i].target, apx_cstr(&target), target.len);
            exists = true;
            break;
        }
    }
    if (!exists) {                              // otherwise append a new entry
        if (g_cloak_cache_n == g_cloak_cache_cap) {  // grow the storage
            g_cloak_cache_cap = g_cloak_cache_cap ? g_cloak_cache_cap * 2 : 16;
            g_cloak_cache =
                (cloak_cache_entry*)realloc(g_cloak_cache, g_cloak_cache_cap * sizeof(cloak_cache_entry));
            if (!g_cloak_cache) apx_oom();      // abort on OOM
        }
        g_cloak_cache[g_cloak_cache_n].url = (apx_str){0};
        g_cloak_cache[g_cloak_cache_n].target = (apx_str){0};
        apx_str_assign_c(&g_cloak_cache[g_cloak_cache_n].url, u);
        apx_str_assign(&g_cloak_cache[g_cloak_cache_n].target, apx_cstr(&target), target.len);
        g_cloak_cache_n++;
        g_cloak_cache_count++;
    }
    apx_mutex_unlock(&g_cloak_mu);

    if (target.len && getenv("APEX_DEBUG_HTTP"))  // debug tracing when enabled
        fprintf(stderr, "[apex-cloak] %s -> %s\n", u, apx_cstr(&target));
    apx_str_assign(out, apx_cstr(&target), target.len);  // hand back the destination
    apx_str_free(&target);
}

// decodes known engine redirect wrappers into the destination url
void engines_unwrap_redirect(apx_str* out, const char* u) {
    apx_str_clear(out);                         // reset output
    if (!u[0]) {                                 // empty input passes through
        apx_str_append_c(out, u);
        return;
    }
    url_parsed p;
    bool have = url_parse(&p, u);
    if (!have) {                                 // unparseable passes through
        apx_str_append_c(out, u);
        return;
    }

    apx_str t = {0};                             // scratch for param values
    // duckduckgo /l/ wrapper keeps the target in the uddg param
    if (util_ends_with(apx_cstr(&p.host), "duckduckgo.com") &&
        (strcmp(apx_cstr(&p.path), "/l/") == 0 || strcmp(apx_cstr(&p.path), "/l") == 0)) {
        if (url_get_param(&t, u, "uddg") && t.len) {  // target found in uddg
            apx_str_assign(out, apx_cstr(&t), t.len);
            goto done;
        }
    }
    // google /url wrapper keeps the target in the q param
    if (util_ends_with(apx_cstr(&p.host), "google.com") && strcmp(apx_cstr(&p.path), "/url") == 0) {
        if (url_get_param(&t, u, "q") && t.len && util_starts_with(apx_cstr(&t), "http")) {
            apx_str_assign(out, apx_cstr(&t), t.len);
            goto done;
        }
    }
    // bing /ck/ wrapper base64-encodes the target behind an a1 prefix
    if (util_ends_with(apx_cstr(&p.host), "bing.com") && util_starts_with(apx_cstr(&p.path), "/ck/")) {
        if (url_get_param(&t, u, "u") && t.len > 2 && util_starts_with(apx_cstr(&t), "a1")) {
            apx_str dec = {0};
            util_base64_decode(&dec, apx_cstr(&t) + 2, true);  // decode past the a1 prefix
            if (dec.len && util_starts_with(apx_cstr(&dec), "http")) {  // looks like a url
                apx_str_assign(out, apx_cstr(&dec), dec.len);
                apx_str_free(&dec);
                goto done;
            }
            apx_str_free(&dec);
        }
    }
    // yahoo wraps the target as an RU=.../RK= pair in the path
    if (util_ends_with(apx_cstr(&p.host), "search.yahoo.com") &&
        util_contains(apx_cstr(&p.path), ";")) {
        const char* ru = strstr(u, "RU=");        // encoded target marker
        if (ru) {
            const char* end = strstr(ru, "/RK="); // terminator marker
            if (!end) end = u + strlen(u);      // may run to the end
            if ((size_t)(end - ru) > 3) {       // non-empty target span
                apx_str dec = {0};
                util_percent_decode(&dec, ru + 3, (size_t)(end - ru) - 3, false);  // decode RU
                apx_str_assign(out, apx_cstr(&dec), dec.len);
                apx_str_free(&dec);
                goto done;
            }
        }
    }
    // yandex clck wrappers keep the target in the u param, percent-encoded
    if ((util_ends_with(apx_cstr(&p.host), "yandex.com") ||
         util_ends_with(apx_cstr(&p.host), "yandex.ru") || util_ends_with(apx_cstr(&p.host), "ya.ru")) &&
        util_starts_with(apx_cstr(&p.path), "/clck/")) {
        if (url_get_param(&t, u, "u") && t.len) {  // target found in u
            apx_str dec = {0};
            util_percent_decode(&dec, apx_cstr(&t), t.len, false);  // undo percent escapes
            if (dec.len && util_starts_with(apx_cstr(&dec), "http")) {  // looks like a url
                apx_str_assign(out, apx_cstr(&dec), dec.len);
                apx_str_free(&dec);
                goto done;
            }
            apx_str_free(&dec);
        }
    }
    // generic case: an a1-prefixed base64 url in the u param
    if (url_get_param(&t, u, "u") && t.len > 8 && util_starts_with(apx_cstr(&t), "a1")) {
        apx_str dec = {0};
        util_base64_decode(&dec, apx_cstr(&t) + 2, true);  // decode past the a1 prefix
        if (dec.len && util_starts_with(apx_cstr(&dec), "http")) {  // looks like a url
            apx_str_assign(out, apx_cstr(&dec), dec.len);
            apx_str_free(&dec);
            goto done;
        }
        apx_str_free(&dec);
    }
    if (engines_is_brave_cloak(u)) {             // brave cloak needs a fetch
        resolve_brave_cloak(out, u);
        goto done;
    }
    apx_str_assign_c(out, u);                   // no wrapper: url unchanged

done:
    apx_str_free(&t);                            // free scratch
    if (have) url_parsed_free(&p);               // free parsed url
}

// descriptor for one engine: id, url builder, html parser, custom runner
typedef struct engines_scraper {
    const char* id;                              // engine identifier string
    void (*url_for)(apx_str* out, const char* query);  // build the search url
    void (*parse)(const html_document* doc, const http_response* resp, const char* base,
                  engines_outcome* out);          // parse the result page
    void (*custom)(engines_outcome* out, const char* query, int timeout_ms);  // full custom flow
} engines_scraper;

// trims and percent-encodes a query for url embedding
static void q_encode(apx_str* out, const char* query) {
    apx_str trimmed = {0};
    apx_str_assign_c(&trimmed, query);
    util_trim(&trimmed);                          // drop surrounding whitespace
    util_percent_encode(out, apx_cstr(&trimmed), trimmed.len, false);  // encode for a query string
    apx_str_free(&trimmed);
}

// parses duckduckgo html results from result__a links
static void ddg_parse_web(const html_document* doc, engines_outcome* out) {
    html_node** links = NULL;
    size_t links_n = 0;
    html_node_select(&doc->root, "a", "result__a", &links, &links_n);  // organic result links
    for (size_t i = 0; i < links_n; i++) {
        html_node* a = links[i];
        html_node* container = html_node_closest(a, "div", "result");  // owning result block
        if (container && html_node_has_class(container, "result--ad")) continue;  // skip ads
        apx_str href0 = {0}, href = {0}, un = {0}, title = {0}, display = {0}, snippet = {0};
        attr_of(&href0, a, "href");
        absolutize(&href, "https://duckduckgo.com", apx_cstr(&href0));  // resolve against ddg
        engines_unwrap_redirect(&un, apx_cstr(&href));  // strip /l/ wrapper
        text_of(&title, a);
        if (title.len == 0 || un.len == 0) {     // need both title and target
            apx_str_free(&href0);
            apx_str_free(&href);
            apx_str_free(&un);
            apx_str_free(&title);
            apx_str_free(&display);
            apx_str_free(&snippet);
            continue;
        }
        url_breadcrumb(&display, apx_cstr(&un));  // pretty url
        html_node* body = html_node_closest(a, "div", "result__body");  // snippet container
        if (!body) body = a->parent;
        if (body) {
            html_node* sn = html_node_select_first(body, "a", "result__snippet");  // anchor snippet
            if (sn) {
                text_of(&snippet, sn);
                apx_str trunc = {0};
                util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);  // cap at 320 chars
                apx_str_free(&snippet);
                snippet = trunc;
            }
            if (snippet.len == 0) {             // fall back to a div snippet
                html_node* sn2 = html_node_select_first(body, "div", "result__snippet");
                if (sn2) {
                    text_of(&snippet, sn2);
                    apx_str trunc = {0};
                    util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);  // cap at 320 chars
                    apx_str_free(&snippet);
                    snippet = trunc;
                }
            }
        }
        if (is_junk_link(apx_cstr(&un), "duckduckgo.com")) {  // engine self-link: skip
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
        engines_outcome_push_web(out, title, un, display, snippet);  // store the result
    }
    free(links);
}

// parses duckduckgo lite results from the table layout
static void ddg_parse_lite(const html_document* doc, engines_outcome* out) {
    html_node** links = NULL;
    size_t links_n = 0;
    html_node** snippets = NULL;
    size_t snippets_n = 0;
    html_node_select(&doc->root, "a", "result-link", &links, &links_n);     // result links
    html_node_select(&doc->root, "td", "result-snippet", &snippets, &snippets_n);  // snippet cells
    for (size_t i = 0; i < links_n; i++) {
        html_node* a = links[i];
        apx_str href0 = {0}, href = {0}, un = {0}, title = {0}, display = {0}, snippet = {0};
        attr_of(&href0, a, "href");
        absolutize(&href, "https://lite.duckduckgo.com", apx_cstr(&href0));  // resolve against lite
        engines_unwrap_redirect(&un, apx_cstr(&href));  // strip /l/ wrapper
        text_of(&title, a);
        if (title.len == 0 || un.len == 0) {     // need both title and target
            apx_str_free(&href0);
            apx_str_free(&href);
            apx_str_free(&un);
            apx_str_free(&title);
            apx_str_free(&display);
            apx_str_free(&snippet);
            continue;
        }
        url_breadcrumb(&display, apx_cstr(&un));  // pretty url
        if (i < snippets_n) {                     // snippet cells pair by index
            text_of(&snippet, snippets[i]);
            apx_str trunc = {0};
            util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);  // cap at 320 chars
            apx_str_free(&snippet);
            snippet = trunc;
        }
        if (is_junk_link(apx_cstr(&un), "duckduckgo.com")) {  // engine self-link: skip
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
        engines_outcome_push_web(out, title, un, display, snippet);  // store the result
    }
    free(links);
    free(snippets);
}

// sets browser-like form navigation headers for a duckduckgo post
static void ddg_form_context(http_request* r, const char* origin) {
    apx_kv_map_set(&r->headers, "Origin", origin, strlen(origin));
    apx_str referer = {0};
    apx_str_assign_c(&referer, origin);
    apx_str_append_ch(&referer, '/');               // referer is origin plus slash
    apx_kv_map_set(&r->headers, "Referer", apx_cstr(&referer), referer.len);
    apx_str_free(&referer);
    // fetch metadata headers a browser form submit would send
    apx_kv_map_set(&r->headers, "Sec-Fetch-Site", "same-origin", strlen("same-origin"));
    apx_kv_map_set(&r->headers, "Sec-Fetch-Mode", "navigate", strlen("navigate"));
    apx_kv_map_set(&r->headers, "Sec-Fetch-Dest", "document", strlen("document"));
    apx_kv_map_set(&r->headers, "Sec-Fetch-User", "?1", 2);
    apx_kv_map_set(&r->headers, "Upgrade-Insecure-Requests", "1", 1);
}

// computes the remaining time budget, floored at 150ms
static int ddg_left(int64_t start, int timeout_ms) {
    if (timeout_ms < 0) return 12000;            // no limit: default 12s
    int64_t l = timeout_ms - (util_steady_ms() - start);  // spent time subtracted
    return (int)(l < 150 ? 150 : l);            // floor at 150ms
}

// duckduckgo flow: html endpoint post first, lite endpoint as fallback
static void ddg_web(engines_outcome* out, const char* query, int timeout_ms) {
    int64_t start = util_steady_ms();           // budget clock for the whole flow
    identity_persona persona;
    identity_persona_init(&persona);
    identity_generate(&persona, 0, 0);           // browser identity for the session

    engines_outcome_init(out);

    {
        // primary html endpoint expects a form post
        http_request req;
        http_request_init(&req);
        apx_str_assign_c(&req.url, "https://html.duckduckgo.com/html/");
        apx_str_assign_c(&req.method, "POST");
        apx_str enc = {0};
        q_encode(&enc, query);
        apx_str_assign_c(&req.body, "q=");
        apx_str_append_str(&req.body, &enc);
        apx_str_append_c(&req.body, "&b=&kl=wt-wt");  // blank params, no region
        apx_str_free(&enc);
        ddg_form_context(&req, "https://html.duckduckgo.com");
        req.timeout_ms = ddg_left(start, timeout_ms);  // remaining budget
        req.persona = (identity_persona*)malloc(sizeof(identity_persona));
        if (!req.persona) apx_oom();              // abort on OOM
        identity_persona_init(req.persona);
        identity_persona_copy(req.persona, &persona);  // reuse the same identity
        http_response r;
        http_response_init(&r);
        http_fetch(&r, &req);
        fill_info(out, &r);                     // record diagnostics
        if (r.error.len) {                      // transport error
            apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
            out->timeout = util_icontains(apx_cstr(&r.error), "timeout");  // classify timeouts
        } else if (r.status >= 200 && r.status < 300 && !looks_blocked(&r)) {  // usable response
            html_document doc;
            html_document_init(&doc);
            if (html_document_parse(&doc, apx_cstr(&r.body), r.body.len)) {
                ddg_parse_web(&doc, out);
                if (out->web_n == 0)            // structured parse found nothing
                    generic_web(&doc, apx_cstr(&r.final_url), "duckduckgo.com", out);
            }
            html_document_free(&doc);
        }
        http_response_free(&r);
        http_request_free(&req);
    }
    if (out->web_n == 0) {
        // fallback: the lite endpoint with a plain get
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
        req.timeout_ms = ddg_left(start, timeout_ms);  // remaining budget
        req.persona = (identity_persona*)malloc(sizeof(identity_persona));
        if (!req.persona) apx_oom();              // abort on OOM
        identity_persona_init(req.persona);
        identity_persona_copy(req.persona, &persona);  // reuse the same identity
        http_response r;
        http_response_init(&r);
        http_fetch(&r, &req);
        if (r.error.len == 0) fill_info(out, &r);  // keep latest diagnostics
        if (r.error.len) {
            if (out->error.len == 0) {           // keep the first error
                apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
                out->timeout = util_icontains(apx_cstr(&r.error), "timeout");  // classify timeouts
            }
        } else if (r.status >= 200 && r.status < 300 && !looks_blocked(&r)) {  // usable response
            html_document doc;
            html_document_init(&doc);
            if (html_document_parse(&doc, apx_cstr(&r.body), r.body.len)) ddg_parse_lite(&doc, out);
            html_document_free(&doc);
        }
        http_response_free(&r);
        http_request_free(&req);
    }
    if (out->web_n == 0) {
        if (out->timeout) {                      // report the timeout reason
            if (out->error.len == 0) apx_str_assign_c(&out->error, "timeout");
        } else if (out->error.len == 0) {        // otherwise assume a bot wall
            out->blocked = true;
            apx_str_assign_c(&out->error, "blocked page");
        }
    } else {
        out->ok = true;                         // results were parsed
        apx_str_clear(&out->error);
        out->timeout = false;
        out->blocked = false;
    }
    identity_persona_free(&persona);
}

// builds a brave search url
static void brave_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://search.brave.com/search?q=");
    apx_str_append_str(out, &enc);
    apx_str_append_c(out, "&source=web");
    apx_str_free(&enc);
}

// parses brave results from div snippet blocks
static void brave_parse(const html_document* doc, const http_response* resp, const char* base,
                        engines_outcome* out) {
    (void)resp;
    html_node** sns = NULL;
    size_t sns_n = 0;
    html_node_select(&doc->root, "div", "snippet", &sns, &sns_n);  // result snippet divs
    for (size_t i = 0; i < sns_n; i++) {
        html_node* sn = sns[i];
        const char* dt = html_node_attr(sn, "data-type");
        if (dt && strcmp(dt, "web") != 0) continue;  // only web results
        if (html_node_has_class(sn, "ad") || html_node_has_class(sn, "result--ad")) continue;  // ad
        html_node* a = html_node_select_first(sn, "a", NULL);  // result link
        if (!a) continue;
        apx_str href0 = {0}, href = {0}, un = {0};
        attr_of(&href0, a, "href");
        absolutize(&href, base, apx_cstr(&href0));  // make it absolute
        engines_unwrap_redirect(&un, apx_cstr(&href));  // strip /go cloak
        if (!util_starts_with(apx_cstr(&un), "http")) {  // not a web link
            apx_str_free(&href0);
            apx_str_free(&href);
            apx_str_free(&un);
            continue;
        }
        apx_str title = {0}, display = {0}, snippet = {0};
        html_node* title_node = html_node_select_first(sn, "div", "title");  // title block
        if (title_node) {
            attr_of(&title, title_node, "title");  // title attribute first
            if (title.len == 0) text_of(&title, title_node);  // then its text
        }
        if (title.len == 0) text_of(&title, a);  // last resort: link text
        if (title.len == 0) {                     // no title at all
            apx_str_free(&href0);
            apx_str_free(&href);
            apx_str_free(&un);
            apx_str_free(&title);
            apx_str_free(&display);
            apx_str_free(&snippet);
            continue;
        }
        html_node* cite = html_node_select_first(sn, "cite", NULL);  // display url cite
        if (cite) {
            apx_str t = {0};
            text_of(&t, cite);
            util_utf8_truncate(&display, apx_cstr(&t), 200);  // cap at 200 chars
            apx_str_free(&t);
        }
        if (display.len == 0) url_breadcrumb(&display, apx_cstr(&un));  // pretty url
        html_node* gs = html_node_select_first(sn, "div", "generic-snippet");  // snippet block
        if (gs) {
            html_node* c = html_node_select_first(gs, "div", "content");
            if (c) text_of(&snippet, c);         // content div first
            if (snippet.len == 0) text_of(&snippet, gs);  // then the whole block
        }
        if (snippet.len == 0) {
            html_node* d = html_node_select_first(sn, "div", "snippet-description");
            if (d) {
                text_of(&snippet, d);            // description div
                apx_str trunc = {0};
                util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);  // cap at 320 chars
                apx_str_free(&snippet);
                snippet = trunc;
            }
        }
        {
            apx_str trunc = {0};
            util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);  // final cap at 320 chars
            apx_str_free(&snippet);
            snippet = trunc;
        }
        apx_str_free(&href0);
        apx_str_free(&href);
        engines_outcome_push_web(out, title, un, display, snippet);  // store the result
        if (out->web_n >= 30) break;              // cap of 30 results
    }
    if (out->web_n == 0) {
        // fallback pass: result-header links when no data-type divs parsed
        for (size_t i = 0; i < sns_n; i++) {
            html_node* sn = sns[i];
            if (html_node_has_class(sn, "ad") || html_node_has_class(sn, "result--ad")) continue;
            html_node* a = html_node_select_first(sn, "a", "result-header");  // header link
            if (!a) continue;
            apx_str href0 = {0}, href = {0}, un = {0}, title = {0}, display = {0}, snippet = {0};
            attr_of(&href0, a, "href");
            absolutize(&href, base, apx_cstr(&href0));  // make it absolute
            engines_unwrap_redirect(&un, apx_cstr(&href));  // strip /go cloak
            html_node* tn = html_node_select_first(sn, "div", "title");
            text_of(&title, tn);
            if (title.len == 0) text_of(&title, a);  // fall back to link text
            url_breadcrumb(&display, apx_cstr(&un));  // pretty url
            html_node* d = html_node_select_first(sn, "div", "snippet-description");
            if (d) {
                text_of(&snippet, d);
                apx_str trunc = {0};
                util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);  // cap at 320 chars
                apx_str_free(&snippet);
                snippet = trunc;
            }
            html_node* d2 = html_node_select_first(sn, "div", "description");
            if (d2) {
                text_of(&snippet, d2);            // description overrides
                apx_str trunc = {0};
                util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);  // cap at 320 chars
                apx_str_free(&snippet);
                snippet = trunc;
            }
            if (title.len && un.len) {
                apx_str_free(&href0);
                apx_str_free(&href);
                engines_outcome_push_web(out, title, un, display, snippet);  // store the result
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

// builds a startpage search url
static void startpage_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://www.startpage.com/sp/search?query=");
    apx_str_append_str(out, &enc);
    apx_str_append_c(out, "&cat=web&language=english");
    apx_str_free(&enc);
}

// parses startpage results with three selector fallback passes
static void startpage_parse(const html_document* doc, const http_response* resp, const char* base,
                            engines_outcome* out) {
    (void)resp;
    html_node** as = NULL;
    size_t as_n = 0;
    html_node_select(&doc->root, "a", "result-title", &as, &as_n);  // organic result titles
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
        html_node* h2 = html_node_select_first(a, "h2", NULL);  // title lives in an h2
        text_of(&title, h2);
        if (title.len == 0) text_of(&title, a);
        url_breadcrumb(&display, apx_cstr(&un));
        html_node* card = html_node_closest(a, "div", "result");  // result card
        if (card) {
            html_node* d = html_node_select_first(card, "p", "description");  // snippet paragraph
            if (d) {
                text_of(&snippet, d);
                apx_str trunc = {0};
                util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
                apx_str_free(&snippet);
                snippet = trunc;
            }
            html_node* u = html_node_select_first(card, "div", "wgl-display-url");  // display url
            if (u) {
                apx_str t = {0};
                text_of(&t, u);
                apx_str_assign(&display, apx_cstr(&t), t.len);
                apx_str_free(&t);
            }
            html_node* u2 = html_node_select_first(card, "span", "wgl-display-url");  // url span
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
        // fallback pass: legacy w-gl__ result classes
        html_node_select(&doc->root, "a", "w-gl__result-title", &as, &as_n);  // legacy titles
        for (size_t i = 0; i < as_n; i++) {
            html_node* a = as[i];
            apx_str href0 = {0}, abs = {0}, un = {0}, title = {0}, display = {0}, snippet = {0};
            attr_of(&href0, a, "href");
            absolutize(&abs, base, apx_cstr(&href0));
            engines_unwrap_redirect(&un, apx_cstr(&abs));
            text_of(&title, a);
            url_breadcrumb(&display, apx_cstr(&un));
            html_node* card = html_node_closest(a, "div", "w-gl__result");  // legacy result card
            if (card) {
                html_node* d = html_node_select_first(card, "p", "w-gl__description");  // snippet
                if (d) {
                    text_of(&snippet, d);
                    apx_str trunc = {0};
                    util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
                    apx_str_free(&snippet);
                    snippet = trunc;
                }
                html_node* u = html_node_select_first(card, "span", "w-gl__url");  // url span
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
        // last resort: any h2 heading link
        html_node_select(&doc->root, "h2", NULL, &as, &as_n);  // all h2 headings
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

// custom startpage flow: one retry, then classify the outcome
static void startpage_custom(engines_outcome* out, const char* query, int timeout_ms) {
    int64_t start = util_steady_ms();             // budget clock for the flow
    identity_persona persona;
    identity_persona_init(&persona);
    identity_generate(&persona, 0, 0);           // browser identity for the session

    apx_str url = {0};
    startpage_url(&url, query);
    http_response r;
    http_response_init(&r);
    bool walled = false;
    for (int attempt = 0; attempt < 2; attempt++) {  // second attempt when walled
        http_request req;
        http_request_init(&req);
        apx_str_assign(&req.url, apx_cstr(&url), url.len);
        req.timeout_ms = ddg_left(start, timeout_ms);  // remaining budget
        req.persona = (identity_persona*)malloc(sizeof(identity_persona));
        if (!req.persona) apx_oom();               // abort on OOM
        identity_persona_init(req.persona);
        identity_persona_copy(req.persona, &persona);  // reuse the same identity
        http_response_free(&r);                   // drop the previous attempt
        http_response_init(&r);
        http_fetch(&r, &req);
        http_request_free(&req);
        if (r.error.len == 0 && r.status == 200 && !looks_blocked(&r)) break;  // good response
        walled = true;
    }

    engines_outcome_init(out);
    fill_info(out, &r);                         // record diagnostics
    if (r.error.len) {                          // transport error
        apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
        out->timeout = util_icontains(apx_cstr(&r.error), "timeout");  // classify timeouts
        goto done;
    }
    if (r.status != 200) {                      // unexpected status
        char buf[64];
        snprintf(buf, sizeof buf, "http status %d", r.status);
        apx_str_assign_c(&out->error, buf);
        out->blocked = true;
        goto done;
    }
    {
        html_document doc;
        html_document_init(&doc);
        if (!html_document_parse(&doc, apx_cstr(&r.body), r.body.len)) {  // bail on bad html
            apx_str_assign_c(&out->error, "html parse failed");
            html_document_free(&doc);
            goto done;
        }
        const char* base = r.final_url.len ? apx_cstr(&r.final_url) : apx_cstr(&url);
        startpage_parse(&doc, &r, base, out);
        if (out->web_n == 0) generic_web(&doc, base, "startpage.com", out);  // fallback parser
        html_document_free(&doc);
    }
    if (engines_outcome_count(out) > 0) {
        out->ok = true;                        // results were parsed
        goto done;
    }
    if (walled || looks_blocked(&r)) {           // bot wall detected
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

// builds a mojeek search url
static void mojeek_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://www.mojeek.com/search?q=");
    apx_str_append_str(out, &enc);
    apx_str_free(&enc);
}

// parses mojeek results from li blocks, with an a.title fallback
static void mojeek_parse(const html_document* doc, const http_response* resp, const char* base,
                         engines_outcome* out) {
    (void)resp;
    html_node** lis = NULL;
    size_t lis_n = 0;
    html_node_select(&doc->root, "li", NULL, &lis, &lis_n);
    for (size_t i = 0; i < lis_n; i++) {
        html_node* li = lis[i];
        if (!html_node_has_class(li, "result")) continue;  // only result items
        html_node* a = html_node_select_first(li, "a", NULL);
        if (!a) continue;
        apx_str href0 = {0}, abs = {0}, un = {0}, title = {0}, display = {0}, snippet = {0};
        attr_of(&href0, a, "href");
        absolutize(&abs, base, apx_cstr(&href0));
        engines_unwrap_redirect(&un, apx_cstr(&abs));
        text_of(&title, a);
        url_breadcrumb(&display, apx_cstr(&un));
        html_node* p = html_node_select_first(li, "p", "s");  // snippet paragraph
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
        // fallback pass: a.title links inside result items
        html_node** as = NULL;
        size_t as_n = 0;
        html_node_select(&doc->root, "a", "title", &as, &as_n);  // titled links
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

// builds an ecosia search url
static void ecosia_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://www.ecosia.org/search?q=");
    apx_str_append_str(out, &enc);
    apx_str_free(&enc);
}

// parses ecosia results from article blocks, with a div fallback
static void ecosia_parse(const html_document* doc, const http_response* resp, const char* base,
                         engines_outcome* out) {
    (void)resp;
    html_node** ress = NULL;
    size_t ress_n = 0;
    html_node_select(&doc->root, "article", NULL, &ress, &ress_n);
    for (size_t i = 0; i < ress_n; i++) {
        html_node* res = ress[i];
        if (!html_node_has_class(res, "result")) continue;  // only result articles
        if (html_node_has_class(res, "ad")) continue;  // skip ads
        html_node* a = html_node_select_first(res, "a", NULL);
        if (!a) continue;
        apx_str href0 = {0}, abs = {0}, un = {0}, title = {0}, display = {0}, snippet = {0};
        attr_of(&href0, a, "href");
        absolutize(&abs, base, apx_cstr(&href0));
        engines_unwrap_redirect(&un, apx_cstr(&abs));
        html_node* tn = html_node_select_first(res, "div", "result__title");  // title block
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
        // fallback pass: div.result containers
        html_node_select(&doc->root, "div", "result", &ress, &ress_n);  // result divs
        for (size_t i = 0; i < ress_n; i++) {
            html_node* res = ress[i];
            html_node* a = html_node_select_first(res, "a", "result__link");  // result link
            if (!a) a = html_node_select_first(res, "a", NULL);  // any link as fallback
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

// builds a yahoo search url
static void yahoo_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://search.yahoo.com/search?p=");
    apx_str_append_str(out, &enc);
    apx_str_append_c(out, "&ei=UTF-8&fp=1");
    apx_str_free(&enc);
}

// parses yahoo results from compTitle blocks, with two fallbacks
static void yahoo_parse(const html_document* doc, const http_response* resp, const char* base,
                        engines_outcome* out) {
    (void)resp;
    html_node** cts = NULL;
    size_t cts_n = 0;
    html_node_select(&doc->root, "div", "compTitle", &cts, &cts_n);  // title blocks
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
        if (html_node_has_class(ct, "ad")) {     // skip ads
            apx_str_free(&href0);
            apx_str_free(&abs);
            apx_str_free(&un);
            continue;
        }
        apx_str title = {0}, display = {0}, snippet = {0};
        html_node* h3 = html_node_select_first(a, "h3", NULL);  // title in an h3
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
        // fallback pass: h3.title headings
        html_node_select(&doc->root, "h3", "title", &cts, &cts_n);  // titled headings
        for (size_t i = 0; i < cts_n; i++) {
            html_node* h = cts[i];
            html_node* a = html_node_select_first(h, "a", NULL);
            if (!a) a = html_node_closest(h, "a", NULL);  // or the closest ancestor link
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
            html_node* card = html_node_closest(a, "li", NULL);  // owning list item
            if (!card) card = html_node_closest(a, "div", "algo");  // or algo block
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
        // fallback pass: div.algo result blocks
        html_node_select(&doc->root, "div", "algo", &cts, &cts_n);  // algo blocks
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

// builds a google search url
static void google_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://www.google.com/search?q=");
    apx_str_append_str(out, &enc);
    apx_str_append_c(out, "&num=20&hl=en&gl=us");
    apx_str_free(&enc);
}

// sets a consent cookie and fetch metadata to look like a browser
static void google_headers(http_request* r) {
    // consent cookies to dodge the cookie wall
    apx_kv_map_set(
        &r->headers, "Cookie",
        "SOCS=CAESHAgBEhJnd3NfMjAyMzA4MTAtMF9SQzIaAmVuIAEaBgiA_LyaBg; CONSENT=YES+cb",
        strlen("SOCS=CAESHAgBEhJnd3NfMjAyMzA4MTAtMF9SQzIaAmVuIAEaBgiA_LyaBg; CONSENT=YES+cb"));
    // fetch metadata for a top-level navigation
    apx_kv_map_set(&r->headers, "Sec-Fetch-Dest", "document", strlen("document"));
    apx_kv_map_set(&r->headers, "Sec-Fetch-Mode", "navigate", strlen("navigate"));
    apx_kv_map_set(&r->headers, "Sec-Fetch-Site", "none", 4);
}

// sets language and market cookies so bing serves en-us results
static void bing_headers(http_request* r, const identity_persona* p) {
    apx_kv_map_set(&r->headers, "Accept-Language", apx_cstr(&p->accept_language),  // language
                   p->accept_language.len);
    // market and language cookies for the en-us edition
    apx_kv_map_set(&r->headers, "Cookie",
                   "_EDGE_CD=m=en-us; SRCHHPGUSR=SRCHLANG=en; _EDGE_S=mkt=en-us&ui=en-us",
                   strlen("_EDGE_CD=m=en-us; SRCHHPGUSR=SRCHLANG=en; _EDGE_S=mkt=en-us&ui=en-us"));
}

// parses google results from h3 headings, with a mobile layout fallback
static void google_parse(const html_document* doc, const http_response* resp, const char* base,
                         engines_outcome* out) {
    (void)resp;
    html_node** h3s = NULL;
    size_t h3s_n = 0;
    html_node_select(&doc->root, "h3", NULL, &h3s, &h3s_n);  // candidate result headings
    for (size_t i = 0; i < h3s_n; i++) {
        html_node* h3 = h3s[i];
        html_node* a = html_node_closest(h3, "a", NULL);  // nearest ancestor link
        if (!a && h3->parent) a = html_node_select_first(h3->parent, "a", NULL);  // or sibling link
        if (!a) continue;
        apx_str href0 = {0}, abs = {0}, un = {0};
        attr_of(&href0, a, "href");
        absolutize(&abs, base, apx_cstr(&href0));
        engines_unwrap_redirect(&un, apx_cstr(&abs));
        if (!util_starts_with(apx_cstr(&un), "http")) {  // not a web link
            apx_str_free(&href0);
            apx_str_free(&abs);
            apx_str_free(&un);
            continue;
        }
        apx_str title = {0}, display = {0}, snippet = {0};
        text_of(&title, h3);
        url_breadcrumb(&display, apx_cstr(&un));
        if (title.len == 0 || is_junk_link(apx_cstr(&un), "google.com")) {  // self-link: skip
            apx_str_free(&href0);
            apx_str_free(&abs);
            apx_str_free(&un);
            apx_str_free(&title);
            apx_str_free(&display);
            apx_str_free(&snippet);
            continue;
        }
        html_node* wrap = html_node_closest(h3, "div", "g");  // result wrapper
        if (!wrap) wrap = html_node_closest(h3, "div", "MjjYud");  // alternate wrapper
        if (!wrap && h3->parent && h3->parent->parent) wrap = h3->parent->parent;  // last resort
        if (wrap) {
            html_node* d = html_node_select_first(wrap, "div", "VwiC3b");  // snippet div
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
        if (out->web_n >= 30) break;              // cap of 30 results
    }
    free(h3s);

    if (out->web_n == 0) {
        // fallback pass: mobile layout result divs
        html_node** divs = NULL;
        size_t divs_n = 0;
        html_node_select(&doc->root, "div", "ezO2md", &divs, &divs_n);  // mobile result blocks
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
            html_node* d = html_node_select_first(div, "div", "BNeawe");  // mobile snippet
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
    if (out->web_n == 0) generic_web(doc, base, "google.com", out);  // layout-agnostic fallback
}

// builds a bing search url
static void bing_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://www.bing.com/search?q=");
    apx_str_append_str(out, &enc);
    apx_str_append_c(out, "&mkt=en-US&setlang=en-US&cc=US&count=20");
    apx_str_free(&enc);
}

// parses bing results from b_algo list items
static void bing_parse(const html_document* doc, const http_response* resp, const char* base,
                       engines_outcome* out) {
    (void)resp;
    html_node** lis = NULL;
    size_t lis_n = 0;
    html_node_select(&doc->root, "li", "b_algo", &lis, &lis_n);  // organic result items
    for (size_t i = 0; i < lis_n; i++) {
        html_node* li = lis[i];
        html_node* h2 = html_node_select_first(li, "h2", NULL);  // heading holds the link
        html_node* a = h2 ? html_node_select_first(h2, "a", NULL) : NULL;
        if (!a) a = html_node_select_first(li, "a", NULL);  // otherwise any link
        if (!a) continue;
        apx_str href0 = {0}, abs = {0}, un = {0}, title = {0}, display = {0}, snippet = {0};
        attr_of(&href0, a, "href");
        absolutize(&abs, base, apx_cstr(&href0));
        engines_unwrap_redirect(&un, apx_cstr(&abs));
        text_of(&title, a);
        url_breadcrumb(&display, apx_cstr(&un));
        html_node* c = html_node_select_first(li, "cite", NULL);  // display url cite
        if (c) {
            apx_str t = {0};
            text_of(&t, c);
            apx_str_assign(&display, apx_cstr(&t), t.len);
            apx_str_free(&t);
        }
        html_node* p = html_node_select_first(li, "p", "b_lineclamp2");  // two-line snippet
        if (p) {
            text_of(&snippet, p);
            apx_str trunc = {0};
            util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);
            apx_str_free(&snippet);
            snippet = trunc;
        }
        if (snippet.len == 0) {
            html_node* cap = html_node_select_first(li, "div", "b_caption");  // caption fallback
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

// builds a qwant search url for the v3 json api
static void qwant_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://api.qwant.com/v3/search/web?q=");
    apx_str_append_str(out, &enc);
    apx_str_append_c(out, "&count=10&locale=en_US&offset=0&device=desktop&safesearch=1&displayed=true");
    apx_str_free(&enc);
}

// builds a lilo search url: lilo proxies the same v3 api from its own origin
static void lilo_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://search.lilo.org/v3/search/web?q=");
    apx_str_append_str(out, &enc);
    apx_str_append_c(out, "&count=10&locale=en_US&offset=0&device=desktop&safesearch=1&displayed=true");
    apx_str_free(&enc);
}

// parses a qwant/lilo v3 json body into web results, engine agnostic
static void qwantish_parse_json(engines_outcome* out, const char* body) {
    json_value* v = json_parse(body, 64);
    if (!v) {                                    // body is not json at all
        apx_str_assign_c(&out->error, "json parse failed");
        return;
    }
    const json_value* data = json_get(v, "data");
    const json_value* status = json_get(v, "status");
    if (status && json_is_string(status) && strcmp(json_as_string(status), "error") == 0) {
        // api walls answer 200/403 with a status:error envelope
        const json_value* code = data ? json_get(data, "error_code") : NULL;
        char buf[64];
        snprintf(buf, sizeof buf, "blocked (error_code %d)", code ? json_as_int(code, 0) : 0);
        apx_str_assign_c(&out->error, buf);
        out->blocked = true;
        json_value_free(v);
        return;
    }
    const json_value* items = data ? json_get(json_get(data, "result"), "items") : NULL;
    if (!items) {                                // unexpected envelope shape
        apx_str_assign_c(&out->error, "no result items");
        json_value_free(v);
        return;
    }
    // web answers group results by mainline blocks typed web/ads/images/...
    const json_value* mainline = json_get(items, "mainline");
    for (size_t b = 0; mainline && b < json_size(mainline); b++) {
        const json_value* row = json_at(mainline, b);
        const json_value* type = json_get(row, "type");
        if (type && json_is_string(type) && strcmp(json_as_string(type), "web") != 0)
            continue;                            // keep only organic web blocks
        const json_value* list = json_get(row, "items");
        for (size_t i = 0; list && i < json_size(list); i++) {
            const json_value* item = json_at(list, i);
            const char* title = json_as_string(json_get(item, "title"));
            const char* url = json_as_string(json_get(item, "url"));
            const char* desc = json_as_string(json_get(item, "desc"));
            if (!title[0] || !util_starts_with(url, "http")) continue;  // need a linkable result
            apx_str t = {0}, u = {0}, d = {0}, display = {0};
            apx_str_assign_c(&t, title);
            apx_str_assign_c(&u, url);
            apx_str_assign_c(&d, desc);
            {
                apx_str trunc = {0};
                util_utf8_truncate(&trunc, apx_cstr(&d), 320);  // cap at 320 chars
                apx_str_free(&d);
                d = trunc;
            }
            url_breadcrumb(&display, url);       // pretty url
            engines_outcome_push_web(out, t, u, display, d);
        }
    }
    if (out->web_n == 0 && json_size(mainline) == 0) {
        // news/videos style envelopes list items directly
        const json_value* list = json_is_array(items) ? items : NULL;
        for (size_t i = 0; list && i < json_size(list); i++) {
            const json_value* item = json_at(list, i);
            const char* title = json_as_string(json_get(item, "title"));
            const char* url = json_as_string(json_get(item, "url"));
            const char* desc = json_as_string(json_get(item, "desc"));
            if (!title[0] || !util_starts_with(url, "http")) continue;
            apx_str t = {0}, u = {0}, d = {0}, display = {0};
            apx_str_assign_c(&t, title);
            apx_str_assign_c(&u, url);
            apx_str_assign_c(&d, desc);
            {
                apx_str trunc = {0};
                util_utf8_truncate(&trunc, apx_cstr(&d), 320);
                apx_str_free(&d);
                d = trunc;
            }
            url_breadcrumb(&display, url);
            engines_outcome_push_web(out, t, u, display, d);
        }
    }
    json_value_free(v);
}

// shared custom flow for the qwant/lilo json api engines
static void qwantish_run(engines_outcome* out, const char* query, int timeout_ms, const char* engine_id,
                        void (*url_for)(apx_str*, const char*)) {
    int64_t start = util_steady_ms();            // budget clock for the flow
    identity_persona persona;
    identity_persona_init(&persona);
    identity_generate(&persona, 0, 0);           // browser identity for the session

    apx_str url = {0};
    url_for(&url, query);                        // engine-specific api url
    http_request req;
    http_request_init(&req);
    apx_str_assign(&req.url, apx_cstr(&url), url.len);
    req.timeout_ms = ddg_left(start, timeout_ms);  // remaining budget
    req.persona = (identity_persona*)malloc(sizeof(identity_persona));
    if (!req.persona) apx_oom();                  // abort on OOM
    identity_persona_init(req.persona);
    identity_persona_copy(req.persona, &persona);  // reuse the same identity
    // the browser fetches the api with xhr headers against its own origin
    apx_str origin = {0};
    apx_str_assign_c(&origin, strcmp(engine_id, "lilo") == 0 ? "https://search.lilo.org"
                                                             : "https://www.qwant.com");
    apx_kv_map_set(&req.headers, "Accept", "application/json, text/plain, */*",
                   strlen("application/json, text/plain, */*"));
    apx_kv_map_set(&req.headers, "Origin", apx_cstr(&origin), origin.len);
    apx_str referer = {0};
    apx_str_assign(&referer, apx_cstr(&origin), origin.len);
    apx_str_append_ch(&referer, '/');            // referer is origin plus slash
    apx_kv_map_set(&req.headers, "Referer", apx_cstr(&referer), referer.len);
    apx_kv_map_set(&req.headers, "Sec-Fetch-Dest", "empty", strlen("empty"));
    apx_kv_map_set(&req.headers, "Sec-Fetch-Mode", "cors", strlen("cors"));
    apx_kv_map_set(&req.headers, "Sec-Fetch-Site",
                   strcmp(engine_id, "lilo") == 0 ? "same-origin" : "same-site",
                   strcmp(engine_id, "lilo") == 0 ? strlen("same-origin") : strlen("same-site"));

    http_response r;
    http_response_init(&r);
    http_fetch(&r, &req);

    engines_outcome_init(out);
    fill_info(out, &r);                          // record diagnostics
    if (r.error.len) {                           // transport error
        apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
        out->timeout = util_icontains(apx_cstr(&r.error), "timeout");  // classify timeouts
    } else if (r.body.len) {
        qwantish_parse_json(out, apx_cstr(&r.body));  // extract the results
        if (out->web_n > 0) {
            out->ok = true;                      // results were parsed
            apx_str_clear(&out->error);
        } else if (!out->blocked && out->error.len == 0 && r.status != 200) {
            char buf[64];
            snprintf(buf, sizeof buf, "http status %d", r.status);
            apx_str_assign_c(&out->error, buf);
            out->blocked = (r.status == 403 || r.status == 429 || r.status == 503);
        }
    } else {
        char buf[64];
        snprintf(buf, sizeof buf, "http status %d", r.status);
        apx_str_assign_c(&out->error, buf);
        out->blocked = (r.status == 403 || r.status == 429 || r.status == 503);
    }
    http_response_free(&r);
    http_request_free(&req);
    apx_str_free(&url);
    apx_str_free(&origin);
    apx_str_free(&referer);
    identity_persona_free(&persona);
}

// qwant flow: one call against the v3 json api
static void qwant_web(engines_outcome* out, const char* query, int timeout_ms) {
    qwantish_run(out, query, timeout_ms, "qwant", qwant_url);
}

// lilo flow: same api, proxied through the lilo origin
static void lilo_web(engines_outcome* out, const char* query, int timeout_ms) {
    qwantish_run(out, query, timeout_ms, "lilo", lilo_url);
}

// builds a yandex search url
static void yandex_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://yandex.com/search/?text=");
    apx_str_append_str(out, &enc);
    apx_str_free(&enc);
}

// parses yandex results from serp-item blocks with organic title links
static void yandex_parse(const html_document* doc, const http_response* resp, const char* base,
                        engines_outcome* out) {
    (void)resp;
    // desktop serves li.serp-item, mobile renders div.serp-item: try both tags
    for (int tag = 0; tag < 2; tag++) {
        html_node** items = NULL;
        size_t items_n = 0;
        html_node_select(&doc->root, tag == 0 ? "li" : "div", "serp-item", &items, &items_n);
        for (size_t i = 0; i < items_n; i++) {
            html_node* item = items[i];
            // organic title link: bem name first, legacy name second
            html_node* a = html_node_select_first(item, "a", "OrganicTitle-Link");
            if (!a) a = html_node_select_first(item, "a", "organic__url");
            if (!a) continue;                       // not an organic result
            apx_str href0 = {0}, href = {0}, un = {0}, title = {0}, display = {0}, snippet = {0};
            attr_of(&href0, a, "href");
            absolutize(&href, base, apx_cstr(&href0));  // make it absolute
            engines_unwrap_redirect(&un, apx_cstr(&href));  // strip /clck/jsredir wrapper
            // ad links travel through yabs/an hosts of the yandex family
            if (!util_starts_with(apx_cstr(&un), "http") ||
                is_junk_link(apx_cstr(&un), "yandex")) {  // ad or engine self-link: skip
                apx_str_free(&href0);
                apx_str_free(&href);
                apx_str_free(&un);
                apx_str_free(&title);
                apx_str_free(&display);
                apx_str_free(&snippet);
                continue;
            }
            // title text lives in the LinkText span, else in the anchor itself
            html_node* tspan = html_node_select_first(a, "span", "OrganicTitle-LinkText");
            if (tspan) text_of(&title, tspan);
            if (title.len == 0) text_of(&title, a);
            url_breadcrumb(&display, apx_cstr(&un));  // pretty url
            // snippet: bem span first, then legacy containers
            html_node* sn = html_node_select_first(item, "span", "OrganicTextContentSpan");
            if (!sn) sn = html_node_select_first(item, "div", "organic__content-wrapper");
            if (!sn) sn = html_node_select_first(item, "div", "TextContainer");
            if (sn) {
                text_of(&snippet, sn);
                apx_str trunc = {0};
                util_utf8_truncate(&trunc, apx_cstr(&snippet), 320);  // cap at 320 chars
                apx_str_free(&snippet);
                snippet = trunc;
            }
            if (title.len && un.len) {
                apx_str_free(&href0);
                apx_str_free(&href);
                engines_outcome_push_web(out, title, un, display, snippet);  // store the result
            } else {
                apx_str_free(&href0);
                apx_str_free(&href);
                apx_str_free(&un);
                apx_str_free(&title);
                apx_str_free(&display);
                apx_str_free(&snippet);
            }
            if (out->web_n >= 30) {                 // cap of 30 results
                free(items);
                return;
            }
        }
        free(items);
        if (out->web_n > 0) return;                 // desktop parse succeeded
    }
}

// strips html markup from a fragment by parsing it and taking the text
static void strip_html_text(apx_str* out, const char* html) {
    apx_str_clear(out);
    if (!html || !html[0]) return;
    html_document doc;
    html_document_init(&doc);
    if (!html_document_parse(&doc, html, strlen(html))) {  // bail on bad html
        html_document_free(&doc);
        apx_str_assign_c(out, html);               // fall back to raw text
        return;
    }
    html_node_text_content(&doc.root, out);         // collect descendant text
    util_trim(out);                                 // trim surrounding whitespace
    html_document_free(&doc);
}

// parses a yep api json body: a top-level array whose second element
// carries the web results under the key "results"
static void yep_parse_json(engines_outcome* out, const char* body) {
    json_value* v = json_parse(body, 64);
    if (!v || !json_is_array(v)) {                 // not the expected envelope
        if (v) json_value_free(v);
        apx_str_assign_c(&out->error, "json parse failed");
        return;
    }
    for (size_t e = 0; e < json_size(v); e++) {    // scan elements for results
        const json_value* row = json_at(v, e);
        if (!json_is_object(row)) continue;
        const json_value* list = json_get(row, "results");
        if (!json_is_array(list)) continue;
        for (size_t i = 0; i < json_size(list); i++) {
            const json_value* item = json_at(list, i);
            const char* title = json_as_string(json_get(item, "title"));
            const char* url = json_as_string(json_get(item, "url"));
            const char* snippet = json_as_string(json_get(item, "snippet"));
            if (!title[0] || !util_starts_with(url, "http")) continue;  // need a linkable result
            apx_str t = {0}, u = {0}, s = {0}, display = {0};
            apx_str_assign_c(&t, title);
            apx_str_assign_c(&u, url);
            strip_html_text(&s, snippet);           // snippets carry markup
            {
                apx_str trunc = {0};
                util_utf8_truncate(&trunc, apx_cstr(&s), 320);  // cap at 320 chars
                apx_str_free(&s);
                s = trunc;
            }
            url_breadcrumb(&display, url);          // pretty url
            engines_outcome_push_web(out, t, u, display, s);
        }
    }
    json_value_free(v);
}

// yep flow: json api first, then the html page with the generic parser
static void yep_web(engines_outcome* out, const char* query, int timeout_ms) {
    int64_t start = util_steady_ms();              // budget clock for the flow
    identity_persona persona;
    identity_persona_init(&persona);
    identity_generate(&persona, 0, 0);            // browser identity for the session

    engines_outcome_init(out);

    // primary: the json api the web app calls from yep.com
    {
        apx_str enc = {0};
        q_encode(&enc, query);
        http_request req;
        http_request_init(&req);
        apx_str_assign_c(&req.url, "https://api.yep.com/search?query=");
        apx_str_append_str(&req.url, &enc);
        apx_str_append_c(&req.url, "&safeSearch=strict&limit=20");
        apx_str_free(&enc);
        req.timeout_ms = ddg_left(start, timeout_ms);  // remaining budget
        req.persona = (identity_persona*)malloc(sizeof(identity_persona));
        if (!req.persona) apx_oom();               // abort on OOM
        identity_persona_init(req.persona);
        identity_persona_copy(req.persona, &persona);  // reuse the same identity
        apx_kv_map_set(&req.headers, "Accept", "application/json, text/plain, */*",
                       strlen("application/json, text/plain, */*"));
        apx_kv_map_set(&req.headers, "Origin", "https://yep.com", strlen("https://yep.com"));
        apx_kv_map_set(&req.headers, "Referer", "https://yep.com/", strlen("https://yep.com/"));
        apx_kv_map_set(&req.headers, "x-csrf-protection", "1", 1);
        apx_kv_map_set(&req.headers, "Sec-Fetch-Dest", "empty", strlen("empty"));
        apx_kv_map_set(&req.headers, "Sec-Fetch-Mode", "cors", strlen("cors"));
        apx_kv_map_set(&req.headers, "Sec-Fetch-Site", "same-site", strlen("same-site"));
        http_response r;
        http_response_init(&r);
        http_fetch(&r, &req);
        fill_info(out, &r);                        // record diagnostics
        if (r.error.len) {                         // transport error
            apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
            out->timeout = util_icontains(apx_cstr(&r.error), "timeout");  // classify timeouts
        } else if (r.body.len) {
            yep_parse_json(out, apx_cstr(&r.body));  // extract the results
        }
        if (out->web_n == 0 && !out->blocked &&
            (r.status == 403 || r.status == 429 || r.status == 503 || looks_blocked(&r))) {
            out->blocked = true;                  // the api stood behind a bot wall
            apx_str_assign_c(&out->error, "blocked page");
        } else if (out->web_n == 0 && out->error.len == 0 && r.status != 0) {
            char buf[64];
            snprintf(buf, sizeof buf, "http status %d", r.status);
            apx_str_assign_c(&out->error, buf);
            out->blocked = (r.status == 403 || r.status == 429 || r.status == 503);
        }
        http_response_free(&r);
        http_request_free(&req);
    }

    // fallback: the server-rendered page, parsed by the generic pass
    if (out->web_n == 0 && ddg_left(start, timeout_ms) > 300) {
        apx_str enc = {0};
        q_encode(&enc, query);
        http_request req;
        http_request_init(&req);
        apx_str_assign_c(&req.url, "https://yep.com/web?q=");
        apx_str_append_str(&req.url, &enc);
        apx_str_free(&enc);
        req.timeout_ms = ddg_left(start, timeout_ms);  // remaining budget
        req.persona = (identity_persona*)malloc(sizeof(identity_persona));
        if (!req.persona) apx_oom();               // abort on OOM
        identity_persona_init(req.persona);
        identity_persona_copy(req.persona, &persona);  // reuse the same identity
        apx_kv_map_set(&req.headers, "Referer", "https://yep.com/", strlen("https://yep.com/"));
        http_response r;
        http_response_init(&r);
        http_fetch(&r, &req);
        if (r.error.len == 0 && r.status == 200 && !looks_blocked(&r)) {  // usable response
            html_document doc;
            html_document_init(&doc);
            if (html_document_parse(&doc, apx_cstr(&r.body), r.body.len)) {
                generic_web(&doc, r.final_url.len ? apx_cstr(&r.final_url) : apx_cstr(&req.url),
                            "yep.com", out);       // layout-agnostic fallback
                fill_info(out, &r);               // keep fallback diagnostics
            }
            html_document_free(&doc);
        }
        http_response_free(&r);
        http_request_free(&req);
    }

    if (out->web_n > 0) {                          // results were parsed
        out->ok = true;
        apx_str_clear(&out->error);
        out->timeout = false;
        out->blocked = false;
    }
    identity_persona_free(&persona);
}

// engine table: id, url builder, html parser, custom runner
static const engines_scraper kScrapers[] = {
    {"duckduckgo", NULL, NULL, ddg_web},           // custom flow only
    {"brave", brave_url, brave_parse, NULL},      // url and parse hooks
    {"startpage", startpage_url, startpage_parse, startpage_custom},  // all three hooks
    {"mojeek", mojeek_url, mojeek_parse, NULL},   // url and parse hooks
    {"ecosia", ecosia_url, ecosia_parse, NULL},   // url and parse hooks
    {"yahoo", yahoo_url, yahoo_parse, NULL},       // url and parse hooks
    {"google", google_url, google_parse, NULL},   // url and parse hooks
    {"bing", bing_url, bing_parse, NULL},         // url and parse hooks
    {"qwant", NULL, NULL, qwant_web},              // json api flow
    {"lilo", NULL, NULL, lilo_web},                // json api flow, lilo proxied
    {"yandex", yandex_url, yandex_parse, NULL},   // url and parse hooks
    {"yep", NULL, NULL, yep_web},                  // json api flow + html fallback
};

// returns the id list of all engines and sets *n to its length
const char* const* engines_ids(size_t* n) {
    static const char* ids[sizeof kScrapers / sizeof kScrapers[0]];  // stable id array
    static bool ready = false;                     // built-once flag
    if (!ready) {                                  // fill the ids on first call
        for (size_t i = 0; i < sizeof kScrapers / sizeof kScrapers[0]; i++) ids[i] = kScrapers[i].id;
        ready = true;
    }
    *n = sizeof kScrapers / sizeof kScrapers[0];   // report the count
    return ids;
}

// optionally writes a response body to APEX_DUMP_DIR for debugging
static void dump_response(const char* engine, const char* tag, const http_response* r) {
    const char* dir = getenv("APEX_DUMP_DIR");
    if (!dir || !*dir) return;                     // dumping disabled
    static volatile long counter = 0;              // unique file counter
    long id = apx_atomic_add_long(&counter, 1);    // atomic increment
    char path[1024];
    snprintf(path, sizeof path, "%s/%s_%s_%ld.html", dir, engine, tag, id);  // dump file name
    FILE* f = fopen(path, "wb");
    if (!f) return;                                // cannot open: skip
    // header comment with engine, tag, url, status, error
    fprintf(f, "<!-- apex dump engine=%s tag=%s url=%s status=%d error=%s elapsed=%lldms -->\n",
            engine, tag, apx_cstr(&r->final_url), r->status, apx_cstr(&r->error),
            (long long)r->elapsed_ms);
    fwrite(r->body.data, 1, r->body.len, f);       // raw body bytes
    fclose(f);
}

// runs one engine end to end, filling out with results or an error
void engines_search(engines_outcome* out, const char* engine_id, const char* query,
                    int timeout_ms) {
    engines_outcome_init(out);

    const engines_scraper* sc = NULL;
    for (size_t i = 0; i < sizeof kScrapers / sizeof kScrapers[0]; i++)  // find the engine
        if (strcmp(engine_id, kScrapers[i].id) == 0) {
            sc = &kScrapers[i];
            break;
        }
    if (!sc) {                                  // unknown engine id
        apx_str_assign_c(&out->error, "unknown engine: ");
        apx_str_append_c(&out->error, engine_id);
        return;
    }

    if (sc->custom) {                            // engine ships its own flow
        sc->custom(out, query, timeout_ms);
        return;
    }

    int64_t t0 = util_steady_ms();               // budget clock for retries
    http_request req;
    http_request_init(&req);
    sc->url_for(&req.url, query);                // build the search url
    req.timeout_ms = timeout_ms;
    req.persona = (identity_persona*)malloc(sizeof(identity_persona));
    if (!req.persona) apx_oom();                 // abort on OOM
    identity_persona_init(req.persona);
    identity_generate(req.persona, 0, 0);       // fresh browser identity
    if (strcmp(engine_id, "google") == 0) google_headers(&req);  // consent cookies
    if (strcmp(engine_id, "bing") == 0) bing_headers(&req, req.persona);  // market cookies

    http_response r;
    http_response_init(&r);
    http_fetch(&r, &req);
    dump_response(engine_id, "first", &r);       // optional debug dump
    fill_info(out, &r);                          // record diagnostics
    if (r.error.len) {                           // transport error
        apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
        out->timeout = util_icontains(apx_cstr(&r.error), "timeout");  // classify timeouts
        http_response_free(&r);
        http_request_free(&req);
        return;
    }
    int bad_status = (r.status != 200) ? r.status : 0;  // zero when status is ok

    html_document doc;
    html_document_init(&doc);
    bool parsed = html_document_parse(&doc, apx_cstr(&r.body), r.body.len);
    const char* base = r.final_url.len ? apx_cstr(&r.final_url) : apx_cstr(&req.url);  // base url
    if (parsed) sc->parse(&doc, &r, base, out);   // engine-specific parse

    if (parsed && out->web_n == 0) generic_web(&doc, base, engine_id, out);  // fallback parser

    if (engines_outcome_count(out) == 0 && bad_status == 0 && r.set_cookies.n > 0) {
        // some engines set consent cookies on the first hit: retry once with them
        int left = timeout_ms < 0 ? -1 : (int)(timeout_ms - (util_steady_ms() - t0));  // time left
        if (left > 300 || left < 0) {             // skip retry when out of time
            http_request req2;
            http_request_copy(&req2, &req);       // reuse persona and headers
            req2.timeout_ms = left;
            http_response r2;
            http_response_init(&r2);
            http_fetch(&r2, &req2);
            dump_response(engine_id, "retry", &r2);  // optional debug dump
            if (r2.error.len == 0 && r2.status == 200) {
                html_document doc2;
                html_document_init(&doc2);
                if (html_document_parse(&doc2, apx_cstr(&r2.body), r2.body.len)) {
                    const char* base2 = r2.final_url.len ? apx_cstr(&r2.final_url) : apx_cstr(&req.url);
                    sc->parse(&doc2, &r2, base2, out);  // engine-specific parse
                    if (out->web_n == 0) generic_web(&doc2, base2, engine_id, out);  // fallback
                    fill_info(out, &r2);           // keep retry diagnostics
                }
                html_document_free(&doc2);
            }
            http_response_free(&r2);
            http_request_free(&req2);
        }
    }

    if (engines_outcome_count(out) > 0) {        // results were parsed
        out->ok = true;
        html_document_free(&doc);
        http_response_free(&r);
        http_request_free(&req);
        return;
    }

    if (bad_status == 403 || bad_status == 429 || bad_status == 503 ||
        (parsed && looks_blocked(&r))) {         // bot wall detected
        out->blocked = true;
        if (bad_status) {
            char buf[64];
            snprintf(buf, sizeof buf, "blocked (http %d)", bad_status);  // status in the message
            apx_str_assign_c(&out->error, buf);
        } else {
            apx_str_assign_c(&out->error, "blocked page");
        }
        html_document_free(&doc);
        http_response_free(&r);
        http_request_free(&req);
        return;
    }
    if (bad_status) {                             // unexpected status
        char buf[64];
        snprintf(buf, sizeof buf, "http status %d", bad_status);
        apx_str_assign_c(&out->error, buf);
    } else if (!parsed) {                         // html would not parse
        apx_str_assign_c(&out->error, "html parse failed");
    } else {
        apx_str_assign_c(&out->error, "no results parsed");
    }
    html_document_free(&doc);
    http_response_free(&r);
    http_request_free(&req);
}

// parses a captured html body offline, without any network use
void engines_parse_capture(engines_outcome* out, const char* engine_id, const char* body) {
    engines_outcome_init(out);
    const engines_scraper* sc = NULL;
    for (size_t i = 0; i < sizeof kScrapers / sizeof kScrapers[0]; i++)  // find the engine
        if (strcmp(engine_id, kScrapers[i].id) == 0) {
            sc = &kScrapers[i];
            break;
        }
    if (!sc) {                                  // unknown engine id
        apx_str_assign_c(&out->error, "unknown engine");
        return;
    }
    html_document doc;
    html_document_init(&doc);
    if (!html_document_parse(&doc, body, strlen(body))) {  // bail on bad html
        apx_str_assign_c(&out->error, "html parse failed");
        html_document_free(&doc);
        return;
    }
    // map the engine id to its site host for base resolution
    const char* host =
        strcmp(engine_id, "duckduckgo") == 0 ? "duckduckgo.com"
        : strcmp(engine_id, "brave") == 0     ? "search.brave.com"
        : strcmp(engine_id, "startpage") == 0 ? "www.startpage.com"
        : strcmp(engine_id, "mojeek") == 0    ? "www.mojeek.com"
        : strcmp(engine_id, "ecosia") == 0    ? "www.ecosia.org"
        : strcmp(engine_id, "yahoo") == 0     ? "search.yahoo.com"
        : strcmp(engine_id, "google") == 0    ? "www.google.com"
        : strcmp(engine_id, "qwant") == 0     ? "api.qwant.com"
        : strcmp(engine_id, "lilo") == 0      ? "search.lilo.org"
        : strcmp(engine_id, "yandex") == 0    ? "yandex.com"
                                              : "www.bing.com";
    apx_str base = {0};
    apx_str_assign_c(&base, "https://");         // synthesize a base url
    apx_str_append_c(&base, host);
    apx_str_append_ch(&base, '/');

    http_response fake;                           // stand-in response for parse hooks
    http_response_init(&fake);
    fake.status = 200;
    apx_str_assign_c(&fake.body, body);

    if (strcmp(engine_id, "duckduckgo") == 0) {  // ddg html variant
        ddg_parse_web(&doc, out);
    } else if (strcmp(engine_id, "qwant") == 0 || strcmp(engine_id, "lilo") == 0) {
        // qwant and lilo captures are api json, not html
        html_document_free(&doc);
        qwantish_parse_json(out, body);
        http_response_free(&fake);
        apx_str_free(&base);
        out->ok = engines_outcome_count(out) > 0;    // success when results exist
        if (!out->ok && out->error.len == 0) apx_str_assign_c(&out->error, "no results parsed");
        return;
    } else if (strcmp(engine_id, "yep") == 0) {
        // yep captures are api json, not html
        html_document_free(&doc);
        yep_parse_json(out, body);
        http_response_free(&fake);
        apx_str_free(&base);
        out->ok = engines_outcome_count(out) > 0;    // success when results exist
        if (!out->ok && out->error.len == 0) apx_str_assign_c(&out->error, "no results parsed");
        return;
    } else {
        sc->parse(&doc, &fake, apx_cstr(&base), out);
    }
    out->ok = engines_outcome_count(out) > 0;    // success when results exist
    if (!out->ok) apx_str_assign_c(&out->error, "no results parsed");

    http_response_free(&fake);
    apx_str_free(&base);
    html_document_free(&doc);
}