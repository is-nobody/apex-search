// source/engines.c
// Implementation of Engines for Sinter Search
// https://github.com/is-nobody/sinter-search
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

// resets an image result to an empty state
void engines_image_result_init(engines_image_result* r) {
    memset(r, 0, sizeof *r);                    // zero all fields
}

// frees all strings owned by an image result
void engines_image_result_free(engines_image_result* r) {
    apx_str_free(&r->title);                     // free title
    apx_str_free(&r->image_url);               // free image url
    apx_str_free(&r->thumb_url);               // free thumb url
    apx_str_free(&r->page_url);                // free page url
}

// resets a video result to an empty state
void engines_video_result_init(engines_video_result* r) {
    memset(r, 0, sizeof *r);                    // zero all fields
}

// frees all strings owned by a video result
void engines_video_result_free(engines_video_result* r) {
    apx_str_free(&r->title);                    // free title
    apx_str_free(&r->video_url);               // free video url
    apx_str_free(&r->thumb_url);               // free thumb url
    apx_str_free(&r->page_url);                // free page url
    apx_str_free(&r->duration);                // free duration text
    apx_str_free(&r->publisher);               // free publisher text
}

// resets an outcome to an empty state
void engines_outcome_init(engines_outcome* o) {
    memset(o, 0, sizeof *o);                    // zero all fields
}

// frees an outcome and all three of its result arrays
void engines_outcome_free(engines_outcome* o) {
    apx_str_free(&o->error);                   // free error string
    apx_str_free(&o->engine_info);             // free info string
    for (size_t i = 0; i < o->web_n; i++) engines_web_result_free(&o->web[i]);  // free each result
    free(o->web);                               // free the result array
    o->web = NULL;                              // clear array pointer
    o->web_n = o->web_cap = 0;                  // reset count and capacity
    for (size_t i = 0; i < o->images_n; i++) engines_image_result_free(&o->images[i]);  // each image
    free(o->images);                            // free the image result array
    o->images = NULL;                           // clear array pointer
    o->images_n = o->images_cap = 0;            // reset count and capacity
    for (size_t i = 0; i < o->videos_n; i++) engines_video_result_free(&o->videos[i]);  // each video
    free(o->videos);                            // free the video result array
    o->videos = NULL;                           // clear array pointer
    o->videos_n = o->videos_cap = 0;            // reset count and capacity
}

// deep-copies an outcome, duplicating every web, image and video result
void engines_outcome_copy(engines_outcome* dst, const engines_outcome* src) {
    engines_outcome_init(dst);                  // start from empty
    dst->ok = src->ok;                          // copy status flags
    dst->blocked = src->blocked;
    dst->timeout = src->timeout;
    dst->kind = src->kind;                      // copy the search kind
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
    for (size_t i = 0; i < src->images_n; i++) {  // clone each image result
        engines_image_result r;
        engines_image_result_init(&r);
        apx_str_assign(&r.title, apx_cstr(&src->images[i].title), src->images[i].title.len);
        apx_str_assign(&r.image_url, apx_cstr(&src->images[i].image_url), src->images[i].image_url.len);
        apx_str_assign(&r.thumb_url, apx_cstr(&src->images[i].thumb_url), src->images[i].thumb_url.len);
        apx_str_assign(&r.page_url, apx_cstr(&src->images[i].page_url), src->images[i].page_url.len);
        r.width = src->images[i].width;
        r.height = src->images[i].height;
        if (dst->images_n == dst->images_cap) {  // array full: grow
            dst->images_cap = dst->images_cap ? dst->images_cap * 2 : 8;  // double capacity
            dst->images = (engines_image_result*)realloc(dst->images,
                                                        dst->images_cap * sizeof(engines_image_result));
            if (!dst->images) apx_oom();       // abort on OOM
        }
        dst->images[dst->images_n++] = r;       // store the clone
    }
    for (size_t i = 0; i < src->videos_n; i++) {  // clone each video result
        engines_video_result r;
        engines_video_result_init(&r);
        apx_str_assign(&r.title, apx_cstr(&src->videos[i].title), src->videos[i].title.len);
        apx_str_assign(&r.video_url, apx_cstr(&src->videos[i].video_url), src->videos[i].video_url.len);
        apx_str_assign(&r.thumb_url, apx_cstr(&src->videos[i].thumb_url), src->videos[i].thumb_url.len);
        apx_str_assign(&r.page_url, apx_cstr(&src->videos[i].page_url), src->videos[i].page_url.len);
        apx_str_assign(&r.duration, apx_cstr(&src->videos[i].duration), src->videos[i].duration.len);
        apx_str_assign(&r.publisher, apx_cstr(&src->videos[i].publisher), src->videos[i].publisher.len);
        r.width = src->videos[i].width;
        r.height = src->videos[i].height;
        if (dst->videos_n == dst->videos_cap) {  // array full: grow
            dst->videos_cap = dst->videos_cap ? dst->videos_cap * 2 : 8;  // double capacity
            dst->videos = (engines_video_result*)realloc(dst->videos,
                                                        dst->videos_cap * sizeof(engines_video_result));
            if (!dst->videos) apx_oom();       // abort on OOM
        }
        dst->videos[dst->videos_n++] = r;       // store the clone
    }
}

// returns the number of results the outcome kind carries
size_t engines_outcome_count(const engines_outcome* o) {
    if (o->kind == ENGINES_IMAGES) return o->images_n;    // image count
    if (o->kind == ENGINES_VIDEOS) return o->videos_n;    // video count
    return o->web_n;                                       // web count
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

// appends an image result, growing the array geometrically
void engines_outcome_push_image(engines_outcome* o, apx_str title, apx_str image_url,
                                apx_str thumb_url, apx_str page_url, int width, int height) {
    if (o->images_n == o->images_cap) {         // array full: grow
        o->images_cap = o->images_cap ? o->images_cap * 2 : 8;  // double capacity, start at 8
        o->images = (engines_image_result*)realloc(o->images,
                                                   o->images_cap * sizeof(engines_image_result));
        if (!o->images) apx_oom();              // abort on OOM
    }
    engines_image_result* r = &o->images[o->images_n++];  // take the next slot
    r->title = title;                           // transfer title
    r->image_url = image_url;                   // transfer image url
    r->thumb_url = thumb_url;                  // transfer thumb url
    r->page_url = page_url;                     // transfer page url
    r->width = width;                           // pixel width, 0 when unknown
    r->height = height;                         // pixel height, 0 when unknown
}

// appends a video result, growing the array geometrically
void engines_outcome_push_video(engines_outcome* o, apx_str title, apx_str video_url,
                                apx_str thumb_url, apx_str page_url, apx_str duration,
                                apx_str publisher, int width, int height) {
    if (o->videos_n == o->videos_cap) {         // array full: grow
        o->videos_cap = o->videos_cap ? o->videos_cap * 2 : 8;  // double capacity, start at 8
        o->videos = (engines_video_result*)realloc(o->videos,
                                                   o->videos_cap * sizeof(engines_video_result));
        if (!o->videos) apx_oom();               // abort on OOM
    }
    engines_video_result* r = &o->videos[o->videos_n++];  // take the next slot
    r->title = title;                           // transfer title
    r->video_url = video_url;                   // transfer video url
    r->thumb_url = thumb_url;                   // transfer thumb url
    r->page_url = page_url;                     // transfer page url
    r->duration = duration;                     // transfer duration text
    r->publisher = publisher;                   // transfer publisher text
    r->width = width;                           // pixel width, 0 when unknown
    r->height = height;                         // pixel height, 0 when unknown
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

    if (target.len && getenv("SINTER_DEBUG_HTTP"))  // debug tracing when enabled
        fprintf(stderr, "[sinter-cloak] %s -> %s\n", u, apx_cstr(&target));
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

// per-engine image cap: "first 25, or everything when fewer were returned"
#define K_IMAGE_CAP 25

// scans the content of a js/json string literal starting just past the opening
// quote; returns a pointer to the closing quote or null when the text ends
// first. backslash escapes are stepped over so embedded quotes cannot end
// the scan, which keeps marker scanning safe against \" inside values
static const char* scan_literal(const char* s) {
    bool esc = false;                           // previous char was a backslash
    for (const char* p = s; *p; p++) {           // scan to the terminator
        if (esc) {                              // escaped char: never special
            esc = false;
            continue;
        }
        if (*p == '\\') {                       // next char is escaped
            esc = true;
            continue;
        }
        if (*p == '"') return p;                // unescaped quote: literal ends
    }
    return NULL;                                // unterminated literal
}

// decodes the escaped content of a js/json string literal into out; the raw
// bytes are wrapped into a tiny json document so the json parser handles
// \u escapes, and are kept as-is when the wrapper would not parse
static void decode_literal(apx_str* out, const char* raw, size_t n) {
    if (n > 8192) {                             // oversize: not worth wrapping
        apx_str_assign(out, raw, n);            // keep the raw bytes
        return;
    }
    apx_str tmp = {0}, wrapper = {0};
    apx_str_assign(&tmp, raw, n);               // copy the literal content
    apx_str_append_c(&wrapper, "{\"v\":\"");    // tiny wrapper document
    apx_str_append_str(&wrapper, &tmp);
    apx_str_append_c(&wrapper, "\"}");
    json_value* v = json_parse(apx_cstr(&wrapper), 32);
    const json_value* val = v ? json_get(v, "v") : NULL;
    if (json_is_string(val)) {                  // wrapper parsed: real decode
        apx_str_clear(out);
        apx_str_assign_c(out, json_as_string(val));
    } else {
        apx_str_assign(out, raw, n);            // decode failed: keep raw
    }
    json_value_free(v);
    apx_str_free(&tmp);
    apx_str_free(&wrapper);
}

// finds the earliest occurrence of key:"value" or "key":"value" inside
// [from,to); svelte payloads quote values but not keys, json quotes both.
// writes the decoded value into out and returns true when the key was found
static bool window_str(apx_str* out, const char* from, const char* to, const char* key) {
    if (!from || !to || from >= to || !*from) return false;  // empty window
    apx_str quoted = {0}, bare = {0};
    apx_str_append_c(&quoted, "\"");            // "key":"
    apx_str_append_c(&quoted, key);
    apx_str_append_c(&quoted, "\":\"");
    apx_str_append_c(&bare, key);               // key:"
    apx_str_append_c(&bare, ":\"");
    size_t nq = quoted.len, nb = bare.len;      // pattern sizes for skipping
    const char* hit_q = strstr(from, apx_cstr(&quoted));
    const char* hit_b = strstr(from, apx_cstr(&bare));
    if (hit_q && hit_q >= to) hit_q = NULL;     // quoted key outside the window
    if (hit_b && hit_b >= to) hit_b = NULL;     // bare key outside the window
    const char* hit = NULL;                     // whichever pattern hits first
    size_t skip = 0;                            // bytes from hit to the value
    if (hit_q && hit_b) {
        hit = hit_q < hit_b ? hit_q : hit_b;    // earliest of the two
        skip = hit_q < hit_b ? nq : nb;
    } else if (hit_q) {
        hit = hit_q;                            // only the quoted form matched
        skip = nq;
    } else if (hit_b) {
        hit = hit_b;                            // only the bare form matched
        skip = nb;
    }
    apx_str_free(&quoted);
    apx_str_free(&bare);
    if (!hit) return false;                     // key absent in the window
    const char* v = hit + skip;                 // value starts after the marker
    const char* end = scan_literal(v);          // closing quote of the value
    if (!end || end >= to) return false;        // literal leaks past the window
    decode_literal(out, v, (size_t)(end - v));  // unescape into out
    return true;
}

// finds key:N or "key":N inside [from,to) and writes it to out; returns
// true when a number was found
static bool window_int(int* out, const char* from, const char* to, const char* key) {
    if (!from || !to || from >= to || !*from) return false;  // empty window
    apx_str quoted = {0}, bare = {0};
    apx_str_append_c(&quoted, "\"");            // "key":
    apx_str_append_c(&quoted, key);
    apx_str_append_c(&quoted, "\":");
    apx_str_append_c(&bare, key);               // key:
    apx_str_append_c(&bare, ":");
    const char* hit_q = strstr(from, apx_cstr(&quoted));
    const char* hit_b = strstr(from, apx_cstr(&bare));
    if (hit_q && hit_q >= to) hit_q = NULL;     // quoted key outside the window
    if (hit_b && hit_b >= to) hit_b = NULL;     // bare key outside the window
    const char* hit = NULL;
    size_t skip = 0;
    if (hit_q && hit_b) {
        hit = hit_q < hit_b ? hit_q : hit_b;
        skip = hit_q < hit_b ? quoted.len : bare.len;
    } else if (hit_q) {
        hit = hit_q;
        skip = quoted.len;
    } else if (hit_b) {
        hit = hit_b;
        skip = bare.len;
    }
    apx_str_free(&quoted);
    apx_str_free(&bare);
    if (!hit) return false;                     // key absent in the window
    const char* p = hit + skip;                 // number starts here
    while (p < to && (*p == ' ' || *p == '\t')) p++;  // skip stray padding
    bool neg = false;
    if (p < to && *p == '-') {                  // negative numbers count too
        neg = true;
        p++;
    }
    if (p >= to || *p < '0' || *p > '9') return false;  // no digits at all
    long v = 0;                                 // bounded accumulate
    while (p < to && *p >= '0' && *p <= '9') {
        v = v * 10 + (*p - '0');                // one digit at a time
        if (v > 1000000) v = 1000000;           // clamp absurd values
        p++;
    }
    *out = neg ? -(int)v : (int)v;              // store the parsed number
    return true;
}

// pushes one image when the required urls are present; width/height may stay
// zero. the caller keeps ownership of every field the push did not adopt
static void push_image(engines_outcome* out, apx_str* title, apx_str* image, apx_str* thumb,
                       apx_str* page, int width, int height) {
    if (image->len == 0 || !util_starts_with(apx_cstr(image), "http")) return;  // need media
    if (thumb->len == 0) apx_str_assign(thumb, apx_cstr(image), image->len);   // image as thumb
    if (title->len > 300) {                     // trim absurdly long titles
        apx_str trunc = {0};
        util_utf8_truncate(&trunc, apx_cstr(title), 300);
        apx_str_free(title);
        *title = trunc;
    }
    engines_outcome_push_image(out, *title, *image, *thumb, *page, width, height);
    *title = (apx_str){0};                      // ownership moved to the array
    *image = (apx_str){0};
    *thumb = (apx_str){0};
    *page = (apx_str){0};
}

// one persona-driven fetch; r is initialized here and owned by the caller
static void persona_fetch(http_response* r, const char* url, const identity_persona* persona,
                          int timeout_ms) {
    http_request req;
    http_request_init(&req);
    apx_str_assign_c(&req.url, url);
    req.timeout_ms = timeout_ms;
    req.persona = (identity_persona*)malloc(sizeof(identity_persona));
    if (!req.persona) apx_oom();                // abort on OOM
    identity_persona_init(req.persona);
    identity_persona_copy(req.persona, persona);  // request owns its copy
    http_response_init(r);
    http_fetch(r, &req);
    http_request_free(&req);
}

// classifies the outcome of an image flow: ok with results, or a classified
// error (transport text, timeout, bot wall, http status, nothing parsed)
static void finish_image_outcome(engines_outcome* out, const http_response* r) {
    if (out->images_n > 0) {                    // results were parsed
        out->ok = true;
        apx_str_clear(&out->error);
        out->timeout = false;
        out->blocked = false;
        return;
    }
    if (out->error.len) return;                 // first error already recorded
    if (out->timeout) {
        apx_str_assign_c(&out->error, "timeout");
        return;
    }
    if (r && (r->status == 403 || r->status == 429 || r->status == 503 ||
             (r->body.len && looks_blocked(r)))) {
        out->blocked = true;                    // bot wall detected
        apx_str_assign_c(&out->error, "blocked page");
        return;
    }
    if (r && r->status && r->status != 200) {
        char buf[64];
        snprintf(buf, sizeof buf, "http status %d", r->status);
        apx_str_assign_c(&out->error, buf);
        return;
    }
    apx_str_assign_c(&out->error, "no results parsed");
}

// builds a bing image search url
static void bing_images_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://www.bing.com/images/search?q=");
    apx_str_append_str(out, &enc);
    apx_str_append_c(out, "&mkt=en-US&setlang=en-US&cc=US&count=60");
    apx_str_free(&enc);
}

// parses bing image tiles: every a.iusc carries an m attribute with a json
// payload holding purl (page), murl (full image) and turl (thumbnail); the
// inner img alt text carries the title
static void bing_images_parse(const html_document* doc, const http_response* resp,
                              const char* base, engines_outcome* out) {
    (void)resp;
    (void)base;                                 // m payloads are absolute urls
    html_node** as = NULL;
    size_t as_n = 0;
    html_node_select(&doc->root, "a", "iusc", &as, &as_n);  // image tile anchors
    for (size_t i = 0; i < as_n && out->images_n < K_IMAGE_CAP; i++) {
        html_node* a = as[i];
        const char* m = html_node_attr(a, "m");  // json payload in the attribute
        if (!m || !m[0]) continue;              // tile without metadata
        json_value* v = json_parse(m, 32);
        const char* murl = json_as_string(json_get(v, "murl"));  // full image
        const char* turl = json_as_string(json_get(v, "turl"));  // thumbnail
        const char* purl = json_as_string(json_get(v, "purl"));  // source page
        apx_str title = {0}, image = {0}, thumb = {0}, page = {0};
        if (util_starts_with(murl, "http")) {
            apx_str_assign_c(&image, murl);    // full-size image url
            if (util_starts_with(turl, "http")) apx_str_assign_c(&thumb, turl);
            if (util_starts_with(purl, "http")) apx_str_assign_c(&page, purl);
            html_node* img = html_node_select_first(a, "img", NULL);  // tile img
            attr_of(&title, img, "alt");        // alt text carries the title
            if (title.len == 0) text_of(&title, a);  // last resort: anchor text
            push_image(out, &title, &image, &thumb, &page, 0, 0);  // no dims
        }
        apx_str_free(&title);                   // not moved when skipped
        apx_str_free(&image);
        apx_str_free(&thumb);
        apx_str_free(&page);
        json_value_free(v);
    }
    free(as);
}

// builds a google image search url
static void google_images_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://www.google.com/search?q=");
    apx_str_append_str(out, &enc);
    apx_str_append_c(out, "&tbm=isch&safe=active");
    apx_str_free(&enc);
}

// parses google image results from /imgres?imgurl=...&imgrefurl=...&w=..&h=..
// anchors; the inner img gives the thumbnail and its alt text the title
static void google_images_parse(const html_document* doc, const http_response* resp,
                                const char* base, engines_outcome* out) {
    (void)resp;
    (void)base;                                 // imgres params are absolute
    html_node** as = NULL;
    size_t as_n = 0;
    html_node_select(&doc->root, "a", NULL, &as, &as_n);  // every anchor
    for (size_t i = 0; i < as_n && out->images_n < K_IMAGE_CAP; i++) {
        html_node* a = as[i];
        const char* href = html_node_attr(a, "href");  // anchor target
        if (!href || !strstr(href, "/imgres?")) continue;  // not an image link
        apx_str image = {0}, page = {0}, thumb = {0}, title = {0};
        url_get_param(&image, href, "imgurl");  // full-size image url
        if (!util_starts_with(apx_cstr(&image), "http")) {  // some layouts
            apx_str_free(&image);               // keep the url in q= instead
            url_get_param(&image, href, "q");
        }
        url_get_param(&page, href, "imgrefurl");  // page hosting the image
        int width = 0, height = 0;
        {
            apx_str w = {0}, h = {0};
            url_get_param(&w, href, "w");       // pixel width parameter
            url_get_param(&h, href, "h");       // pixel height parameter
            width = atoi(apx_cstr(&w));
            height = atoi(apx_cstr(&h));
            apx_str_free(&w);
            apx_str_free(&h);
        }
        html_node* img = html_node_select_first(a, "img", NULL);  // thumbnail
        if (img) {
            const char* src = html_node_attr(img, "src");  // thumb url
            if (src && util_starts_with(src, "http")) apx_str_assign_c(&thumb, src);
            attr_of(&title, img, "alt");        // alt text is the title
        }
        if (thumb.len == 0) attr_of(&thumb, a, "data-src");  // lazy-load attr
        if (title.len == 0) text_of(&title, a);  // last resort: anchor text
        push_image(out, &title, &image, &thumb, &page, width, height);
        apx_str_free(&title);                   // not moved when skipped
        apx_str_free(&image);
        apx_str_free(&thumb);
        apx_str_free(&page);
    }
    free(as);
}

// builds a yahoo image search url; vm=r keeps the server-rendered layout
static void yahoo_images_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://images.search.yahoo.com/search/images?p=");
    apx_str_append_str(out, &enc);
    apx_str_append_c(out, "&vm=r&ei=UTF-8");
    apx_str_free(&enc);
}

// parses yahoo image tiles from the vm=r layout: every li.tile holds an
// image-tile anchor with data-origurl (image) and data-referenceurl (page),
// a thumb img whose data-meta carries {"ow":W,"oh":H}, plus tile-title and
// tile-domain texts
static void yahoo_images_parse(const html_document* doc, const http_response* resp,
                               const char* base, engines_outcome* out) {
    (void)resp;
    (void)base;                                 // tile data urls are absolute
    html_node** lis = NULL;
    size_t lis_n = 0;
    html_node_select(&doc->root, "li", "tile", &lis, &lis_n);  // image tiles
    for (size_t i = 0; i < lis_n && out->images_n < K_IMAGE_CAP; i++) {
        html_node* li = lis[i];
        html_node* a = html_node_select_first(li, "a", NULL);  // tile anchor
        if (!a) continue;                        // tile without a link
        apx_str image = {0}, page = {0}, thumb = {0}, title = {0};
        const char* orig = html_node_attr(a, "data-origurl");   // full image
        const char* ref = html_node_attr(a, "data-referenceurl");  // page
        if (orig && util_starts_with(orig, "http")) apx_str_assign_c(&image, orig);
        if (ref && util_starts_with(ref, "http")) apx_str_assign_c(&page, ref);
        int width = 0, height = 0;
        html_node* img = html_node_select_first(a, "img", NULL);  // thumbnail
        if (img) {
            const char* src = html_node_attr(img, "src");  // thumb url
            if (src && util_starts_with(src, "http")) apx_str_assign_c(&thumb, src);
            const char* meta = html_node_attr(img, "data-meta");  // {"ow":W,"oh":H}
            if (meta && meta[0]) {
                json_value* v = json_parse(meta, 16);
                width = json_as_int(json_get(v, "ow"), 0);   // original width
                height = json_as_int(json_get(v, "oh"), 0);  // original height
                json_value_free(v);
            }
            attr_of(&title, img, "alt");         // alt text first
        }
        if (title.len == 0) {                    // tile-title paragraph next
            html_node* t = html_node_select_first(a, "p", "tile-title");
            text_of(&title, t);
        }
        if (title.len == 0) {                    // then the domain paragraph
            html_node* d = html_node_select_first(a, "p", "tile-domain");
            text_of(&title, d);
        }
        push_image(out, &title, &image, &thumb, &page, width, height);
        apx_str_free(&title);                    // not moved when skipped
        apx_str_free(&image);
        apx_str_free(&thumb);
        apx_str_free(&page);
    }
    free(lis);
}

// parses brave images out of the sveltekit payload the images serp embeds:
// response:{type:"images",...,results:[{title,url,thumbnail:{src},
// properties:{url,width,height},...}]}. keys are unquoted js identifiers, so
// the payload is marker-scanned instead of json-parsed; item windows run
// from one {title:" to the next
static void brave_images_parse_body(const char* body, engines_outcome* out) {
    const char* bend = body + strlen(body);      // end of the payload text
    const char* images = strstr(body, "type:\"images\"");  // images response
    if (!images) return;                         // payload has no image data
    const char* results = strstr(images, "results:[");    // results array
    if (!results || results >= bend) return;
    const char* item = strstr(results, "{title:\"");       // first item start
    while (item && out->images_n < K_IMAGE_CAP) {
        const char* next = strstr(item + 1, "{title:\"");  // next item window
        const char* to = next ? next : (item + 131072 < bend ? item + 131072 : bend);
        apx_str title = {0}, image = {0}, thumb = {0}, page = {0};
        const char* props = strstr(item, "properties:{");  // full image lives here
        if (props && props < to) {
            window_str(&image, props, to, "url");  // properties.url: full image
            int width = 0, height = 0;
            if (window_int(&width, props, to, "width"))   // properties.width
                window_int(&height, props, to, "height");  // properties.height
            const char* thumb_at = strstr(item, "thumbnail:{");  // thumb block
            if (thumb_at && thumb_at < props)
                window_str(&thumb, thumb_at, props, "src");  // thumbnail.src
            if (props > item + 8) window_str(&page, item, props, "url");  // page
            window_str(&title, item, to, "title");  // item title
            push_image(out, &title, &image, &thumb, &page, width, height);
        }
        apx_str_free(&title);                    // not moved when skipped
        apx_str_free(&image);
        apx_str_free(&thumb);
        apx_str_free(&page);
        item = next;                             // continue with the next item
    }
}

// brave image flow: the images serp embeds everything in the boot payload
static void brave_images(engines_outcome* out, const char* query, int timeout_ms) {
    int64_t start = util_steady_ms();            // budget clock for the flow
    identity_persona persona;
    identity_persona_init(&persona);
    identity_generate(&persona, 0, 0);           // browser identity for the session
    engines_outcome_init(out);
    out->kind = ENGINES_IMAGES;                  // outcome carries image results

    apx_str url = {0}, enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(&url, "https://search.brave.com/images?q=");
    apx_str_append_str(&url, &enc);
    apx_str_append_c(&url, "&source=web");
    apx_str_free(&enc);

    http_response r;
    persona_fetch(&r, apx_cstr(&url), &persona, ddg_left(start, timeout_ms));
    fill_info(out, &r);                         // record diagnostics
    if (r.error.len) {                          // transport error
        apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
        out->timeout = util_icontains(apx_cstr(&r.error), "timeout");
    } else if (r.body.len) {
        brave_images_parse_body(apx_cstr(&r.body), out);  // payload marker scan
    }
    finish_image_outcome(out, &r);               // classify ok or failure
    http_response_free(&r);
    apx_str_free(&url);
    identity_persona_free(&persona);
}

// parses the duckduckgo i.js json: results[] with title, image, thumbnail,
// url (source page), width and height
static void ddg_images_parse_json(const char* body, engines_outcome* out) {
    json_value* v = json_parse(body, 64);
    if (!v) {                                    // body is not json at all
        apx_str_assign_c(&out->error, "json parse failed");
        return;
    }
    const json_value* results = json_get(v, "results");
    for (size_t i = 0; json_is_array(results) && i < json_size(results) &&
                       out->images_n < K_IMAGE_CAP; i++) {
        const json_value* item = json_at(results, i);
        const char* image = json_as_string(json_get(item, "image"));     // full
        const char* thumb = json_as_string(json_get(item, "thumbnail"));  // grid
        const char* page = json_as_string(json_get(item, "url"));        // source
        const char* title = json_as_string(json_get(item, "title"));
        apx_str t = {0}, im = {0}, th = {0}, pg = {0};
        if (util_starts_with(image, "http")) {  // need a media url
            apx_str_assign_c(&t, title);
            apx_str_assign_c(&im, image);
            if (util_starts_with(thumb, "http")) apx_str_assign_c(&th, thumb);
            if (util_starts_with(page, "http")) apx_str_assign_c(&pg, page);
            int w = json_as_int(json_get(item, "width"), 0);
            int h = json_as_int(json_get(item, "height"), 0);
            push_image(out, &t, &im, &th, &pg, w, h);
        }
        apx_str_free(&t);                        // not moved when skipped
        apx_str_free(&im);
        apx_str_free(&th);
        apx_str_free(&pg);
    }
    json_value_free(v);
}

// extracts the duckduckgo vqd token from a serp body; the token shows up in
// three encodings across deployments: vqd="..", vqd=..&, vqd='..'
static void ddg_vqd_token(apx_str* out, const char* body) {
    const char* hit = strstr(body, "vqd=\"");     // json-ish quoted form
    if (hit) {
        const char* v = hit + 5;
        const char* e = scan_literal(v);
        if (e && e > v) {
            decode_literal(out, v, (size_t)(e - v));
            return;                             // found: stop here
        }
    }
    hit = strstr(body, "vqd=");                  // query fragment form
    if (hit) {
        const char* v = hit + 4;
        const char* e = v;
        while (*e && *e != '&' && *e != '"' && *e != '\'' && *e != '<' &&
               *e != '>' && e - v < 256)
            e++;                                 // token chars only
        if (e > v) {
            apx_str_clear(out);
            apx_str_assign(out, v, (size_t)(e - v));
            return;
        }
    }
    hit = strstr(body, "vqd='");                  // single quoted form
    if (hit) {
        const char* v = hit + 5;
        const char* e = v;
        while (*e && *e != '\'' && *e != '<' && e - v < 256) e++;
        if (e > v) {
            apx_str_clear(out);
            apx_str_assign(out, v, (size_t)(e - v));
            return;
        }
    }
}

// duckduckgo image flow: fetch the serp for the vqd token, then the i.js
// endpoint answers a clean json list. both hops reuse one identity
static void ddg_images(engines_outcome* out, const char* query, int timeout_ms) {
    int64_t start = util_steady_ms();            // budget clock for the flow
    identity_persona persona;
    identity_persona_init(&persona);
    identity_generate(&persona, 0, 0);           // browser identity for the session
    engines_outcome_init(out);
    out->kind = ENGINES_IMAGES;                  // outcome carries image results

    apx_str enc = {0}, vqd = {0};
    q_encode(&enc, query);

    // hop one: the serp embeds the vqd token the api requires
    apx_str url = {0};
    apx_str_assign_c(&url, "https://duckduckgo.com/?q=");
    apx_str_append_str(&url, &enc);
    http_response r;
    persona_fetch(&r, apx_cstr(&url), &persona, ddg_left(start, timeout_ms));
    fill_info(out, &r);                         // record diagnostics
    if (r.error.len) {                          // transport error
        apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
        out->timeout = util_icontains(apx_cstr(&r.error), "timeout");
    } else if (r.status == 200 && r.body.len) {
        ddg_vqd_token(&vqd, apx_cstr(&r.body));  // extract the api token
    }
    http_response_free(&r);

    // hop two: the i.js endpoint returns the image json
    if (vqd.len) {
        apx_str_clear(&url);
        apx_str_assign_c(&url, "https://duckduckgo.com/i.js?l=wt-wt&o=json&q=");
        apx_str_append_str(&url, &enc);
        apx_str_append_c(&url, "&vqd=");
        apx_str venc = {0};
        util_percent_encode(&venc, apx_cstr(&vqd), vqd.len, false);
        apx_str_append_str(&url, &venc);
        apx_str_append_c(&url, "&p=1&ct=AT");
        apx_str_free(&venc);
        persona_fetch(&r, apx_cstr(&url), &persona, ddg_left(start, timeout_ms));
        fill_info(out, &r);                     // keep latest diagnostics
        if (r.error.len) {
            apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
            out->timeout = util_icontains(apx_cstr(&r.error), "timeout");
        } else if (r.body.len) {
            ddg_images_parse_json(apx_cstr(&r.body), out);  // extract images
        }
        finish_image_outcome(out, &r);
        http_response_free(&r);
    } else if (out->error.len == 0) {
        apx_str_assign_c(&out->error, "vqd token not found");
        finish_image_outcome(out, NULL);
    } else {
        finish_image_outcome(out, NULL);         // keep the bootstrap error
    }

    apx_str_free(&enc);
    apx_str_free(&url);
    apx_str_free(&vqd);
    identity_persona_free(&persona);
}

// parses the startpage images payload: the serp embeds its data as a
// React.createElement(UIStartpage.AppSerpImages, {...}) props document; the
// props json is located by marker, brace-matched, then properly json-parsed.
// image items carry title, rawImageUrl, altClickUrl (page), thumbnailUrl and
// width/height
static void startpage_images_parse_body(const char* body, engines_outcome* out) {
    static const char kMarker[] = "React.createElement(UIStartpage.AppSerpImages, {";
    const char* hit = strstr(body, kMarker);     // locate the props document
    if (!hit) return;                           // not an images serp
    const char* open = hit + sizeof kMarker - 2;  // points at the '{'
    if (*open != '{') return;                    // malformed marker
    int depth = 0;                               // brace-match the props object
    const char* p = open;
    const char* close = NULL;
    while (*p) {
        if (*p == '"') {                         // skip whole string literals
            const char* e = scan_literal(p + 1);
            if (!e) return;                      // unterminated: give up
            p = e;
        } else if (*p == '{') {
            depth++;
        } else if (*p == '}') {
            depth--;
            if (depth == 0) {                    // props object ends here
                close = p;
                break;
            }
        }
        p++;
    }
    if (!close) return;                         // braces never balanced
    apx_str json = {0};
    apx_str_assign(&json, open, (size_t)(close - open) + 1);  // keep the braces
    json_value* v = json_parse(apx_cstr(&json), 64);
    apx_str_free(&json);
    if (!v) return;                              // props were not valid json

    // walk render.presenter.regions.mainline -> blocks with image results
    const json_value* render = json_get(v, "render");
    const json_value* presenter = json_get(render, "presenter");
    const json_value* regions = json_get(presenter, "regions");
    const json_value* mainline = json_get(regions, "mainline");
    for (size_t b = 0; json_is_array(mainline) && b < json_size(mainline); b++) {
        const json_value* block = json_at(mainline, b);
        const json_value* dtype = json_get(block, "display_type");
        if (!json_is_string(dtype) || !util_contains(json_as_string(dtype), "images"))
            continue;                            // keep only image blocks
        const json_value* results = json_get(block, "results");
        for (size_t i = 0; json_is_array(results) && i < json_size(results) &&
                           out->images_n < K_IMAGE_CAP; i++) {
            const json_value* item = json_at(results, i);
            const char* raw = json_as_string(json_get(item, "rawImageUrl"));
            const char* alt = json_as_string(json_get(item, "altClickUrl"));
            const char* thumb = json_as_string(json_get(item, "thumbnailUrl"));
            const char* title = json_as_string(json_get(item, "title"));
            apx_str t = {0}, im = {0}, th = {0}, pg = {0};
            if (util_starts_with(raw, "http")) {  // need a media url
                apx_str_assign_c(&t, title);
                apx_str_assign_c(&im, raw);
                if (util_starts_with(alt, "http")) apx_str_assign_c(&pg, alt);
                if (thumb[0] == '/') {            // thumbnailUrl is site-relative
                    apx_str_assign_c(&th, "https://www.startpage.com");
                    apx_str_append_c(&th, thumb);
                }
                int w = json_as_int(json_get(item, "width"), 0);
                int h = json_as_int(json_get(item, "height"), 0);
                push_image(out, &t, &im, &th, &pg, w, h);
            }
            apx_str_free(&t);                    // not moved when skipped
            apx_str_free(&im);
            apx_str_free(&th);
            apx_str_free(&pg);
        }
    }
    json_value_free(v);
}

// startpage image flow: same serp fetch as the web flow, cat=images
static void startpage_images(engines_outcome* out, const char* query, int timeout_ms) {
    int64_t start = util_steady_ms();            // budget clock for the flow
    identity_persona persona;
    identity_persona_init(&persona);
    identity_generate(&persona, 0, 0);           // browser identity for the session
    engines_outcome_init(out);
    out->kind = ENGINES_IMAGES;                  // outcome carries image results

    apx_str url = {0}, enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(&url, "https://www.startpage.com/sp/search?query=");
    apx_str_append_str(&url, &enc);
    apx_str_append_c(&url, "&cat=images&language=english");
    apx_str_free(&enc);

    http_response r;
    persona_fetch(&r, apx_cstr(&url), &persona, ddg_left(start, timeout_ms));
    fill_info(out, &r);                         // record diagnostics
    if (r.error.len) {                          // transport error
        apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
        out->timeout = util_icontains(apx_cstr(&r.error), "timeout");
    } else if (r.status == 200 && r.body.len) {
        startpage_images_parse_body(apx_cstr(&r.body), out);  // props json scan
    }
    finish_image_outcome(out, &r);               // classify ok or failure
    http_response_free(&r);
    apx_str_free(&url);
    identity_persona_free(&persona);
}

// builds a qwant images api url; images answer with a plain items array
static void qwant_images_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://api.qwant.com/v3/search/images?q=");
    apx_str_append_str(out, &enc);
    apx_str_append_c(out, "&count=30&locale=en_US&offset=0&device=desktop&safesearch=1&displayed=true");
    apx_str_free(&enc);
}

// builds a lilo images api url; lilo proxies the qwant v3 api from its origin
static void lilo_images_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://search.lilo.org/v3/search/images?q=");
    apx_str_append_str(out, &enc);
    apx_str_append_c(out, "&count=30&locale=en_US&offset=0&device=desktop&safesearch=1&displayed=true");
    apx_str_free(&enc);
}

// parses a qwant/lilo v3 images json: data.result.items is a plain array of
// {title, url (page), media (image), thumbnail, width, height, desc}
static void qwantish_images_parse_json(engines_outcome* out, const char* body) {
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
    for (size_t i = 0; json_is_array(items) && i < json_size(items) &&
                       out->images_n < K_IMAGE_CAP; i++) {
        const json_value* item = json_at(items, i);
        const char* media = json_as_string(json_get(item, "media"));       // full
        const char* thumb = json_as_string(json_get(item, "thumbnail"));    // grid
        const char* page = json_as_string(json_get(item, "url"));          // source
        const char* title = json_as_string(json_get(item, "title"));
        apx_str t = {0}, im = {0}, th = {0}, pg = {0};
        if (util_starts_with(media, "http")) {  // need a media url
            apx_str_assign_c(&t, title);
            apx_str_assign_c(&im, media);
            if (util_starts_with(thumb, "http")) apx_str_assign_c(&th, thumb);
            if (util_starts_with(page, "http")) apx_str_assign_c(&pg, page);
            int w = json_as_int(json_get(item, "width"), 0);
            int h = json_as_int(json_get(item, "height"), 0);
            push_image(out, &t, &im, &th, &pg, w, h);
        }
        apx_str_free(&t);                        // not moved when skipped
        apx_str_free(&im);
        apx_str_free(&th);
        apx_str_free(&pg);
    }
    json_value_free(v);
}

// shared custom flow for the qwant/lilo image api engines
static void qwantish_images_run(engines_outcome* out, const char* query, int timeout_ms,
                               const char* engine_id, void (*url_for)(apx_str*, const char*)) {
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
    out->kind = ENGINES_IMAGES;                  // outcome carries image results
    fill_info(out, &r);                          // record diagnostics
    if (r.error.len) {                           // transport error
        apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
        out->timeout = util_icontains(apx_cstr(&r.error), "timeout");  // classify timeouts
    } else if (r.body.len) {
        qwantish_images_parse_json(out, apx_cstr(&r.body));  // extract the images
    }
    finish_image_outcome(out, &r);               // classify ok or failure
    http_response_free(&r);
    http_request_free(&req);
    apx_str_free(&url);
    apx_str_free(&origin);
    apx_str_free(&referer);
    identity_persona_free(&persona);
}

// qwant image flow: one call against the v3 images json api
static void qwant_images(engines_outcome* out, const char* query, int timeout_ms) {
    qwantish_images_run(out, query, timeout_ms, "qwant", qwant_images_url);
}

// lilo image flow: same images api, proxied through the lilo origin
static void lilo_images(engines_outcome* out, const char* query, int timeout_ms) {
    qwantish_images_run(out, query, timeout_ms, "lilo", lilo_images_url);
}

// scans a body for yandex image batches: every "origUrl":" occurrence carries
// the full image; "thumb", "alt" and dimension fields live within a small
// window around it, because the batches mix html fragments into the json
static void yandex_images_parse_body(engines_outcome* out, const char* body) {
    const char* bend = body + strlen(body);      // end of the batch text
    const char* b = body;
    while (out->images_n < K_IMAGE_CAP) {
        const char* orig_at = strstr(b, "\"origUrl\":\"");  // next image item
        if (!orig_at) break;                     // no more items
        const char* v = orig_at + 11;            // value just past the marker
        const char* end = scan_literal(v);
        if (!end) break;                         // unterminated: stop scanning
        apx_str image = {0};
        decode_literal(&image, v, (size_t)(end - v));  // full-size image url
        if (util_starts_with(apx_cstr(&image), "http")) {
            // window: 2000 bytes before and after, clamped to the body
            const char* w_from = orig_at - 2000 > body ? orig_at - 2000 : body;
            const char* w_to = end + 2000 < bend ? end + 2000 : bend;
            apx_str thumb = {0}, page = {0}, title = {0};
            // the nearest "thumb":" inside the window is this item's thumb
            const char* th = w_from;
            const char* last_thumb = NULL;
            while ((th = strstr(th, "\"thumb\":\"")) && th < w_to) {
                last_thumb = th;                 // remember the closest one
                th += 9;
            }
            if (last_thumb) {                    // string form: "thumb":"url"
                const char* tv = last_thumb + 9;
                const char* te = scan_literal(tv);
                if (te) decode_literal(&thumb, tv, (size_t)(te - tv));
            } else {                            // object form: "thumb":{"url":...}
                const char* to = strstr(w_from, "\"thumb\":{");
                if (to && to < w_to) window_str(&thumb, to, w_to, "url");
            }
            window_str(&title, orig_at, w_to, "alt");       // alt after orig
            if (title.len == 0) window_str(&title, w_from, orig_at, "alt");
            // hosting page: some builds expose docUrl or sourceUrl nearby
            if (!window_str(&page, orig_at, w_to, "docUrl"))
                window_str(&page, w_from, orig_at, "docUrl");
            if (page.len == 0) window_str(&page, w_from, end, "sourceUrl");
            int width = 0, height = 0;
            if (!window_int(&width, orig_at, w_to, "width"))
                window_int(&width, w_from, orig_at, "width");
            if (!window_int(&height, orig_at, w_to, "height"))
                window_int(&height, w_from, orig_at, "height");
            push_image(out, &title, &image, &thumb, &page, width, height);
            apx_str_free(&title);                // not moved when skipped
            apx_str_free(&image);
            apx_str_free(&thumb);
            apx_str_free(&page);
        } else {
            apx_str_free(&image);
        }
        b = end;                                 // continue past this item
    }
}

// extracts the tmpl_version deployment id yandex embeds in the images serp;
// it appears as a json key, a url fragment or a raw release tag
static bool yandex_tmpl_version(apx_str* out, const char* body) {
    const char* hit = strstr(body, "\"tmpl_version\":\"");  // json key form
    if (hit) {
        const char* v = hit + 16;
        const char* e = scan_literal(v);
        if (e && e > v) {
            decode_literal(out, v, (size_t)(e - v));
            return true;                        // found the deployment id
        }
    }
    hit = strstr(body, "tmpl_version=");         // url fragment form
    if (hit) {
        const char* v = hit + 13;
        const char* e = v;
        while (*e && *e != '&' && *e != '"' && *e != '\'' && *e != '<' &&
               *e != '>' && e - v < 128)
            e++;
        if (e > v) {
            apx_str_clear(out);
            util_percent_decode(out, v, (size_t)(e - v), false);
            return true;
        }
    }
    hit = strstr(body, "releases-frontend-images-v");  // raw release tag form
    if (hit) {
        const char* v = hit;
        const char* e = v;
        while (*e && ((*e >= 'a' && *e <= 'z') || (*e >= 'A' && *e <= 'Z') ||
                      (*e >= '0' && *e <= '9') || *e == '-' || *e == '_' || *e == '.'))
            e++;                                 // release tag charset
        if (e > v + 10) {
            apx_str_clear(out);
            apx_str_assign(out, v, (size_t)(e - v));
            return true;
        }
    }
    return false;                                // deployment id not found
}

// yandex image flow: bootstrap the serp for tmpl_version (and serpid), then
// the json batch endpoint answers image data; the serp body itself is the
// fallback when the endpoint refuses to answer
static void yandex_images(engines_outcome* out, const char* query, int timeout_ms) {
    int64_t start = util_steady_ms();            // budget clock for the flow
    identity_persona persona;
    identity_persona_init(&persona);
    identity_generate(&persona, 0, 0);           // browser identity for the session
    engines_outcome_init(out);
    out->kind = ENGINES_IMAGES;                  // outcome carries image results

    apx_str enc = {0}, tmpl = {0}, serpid = {0};
    q_encode(&enc, query);

    // hop one: the serp embeds the deployment id the batch endpoint needs
    apx_str url = {0};
    apx_str_assign_c(&url, "https://yandex.com/images/search?text=");
    apx_str_append_str(&url, &enc);
    http_response r;
    persona_fetch(&r, apx_cstr(&url), &persona, ddg_left(start, timeout_ms));
    fill_info(out, &r);                         // record diagnostics
    if (r.error.len) {                          // transport error
        apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
        out->timeout = util_icontains(apx_cstr(&r.error), "timeout");
    } else if (r.status == 200 && r.body.len) {
        const char* b = apx_cstr(&r.body);
        yandex_tmpl_version(&tmpl, b);           // deployment id, required
        const char* hit = strstr(b, "\"serpid\":\"");  // session id, optional
        if (hit) {
            const char* v = hit + 10;
            const char* e = scan_literal(v);
            if (e && e > v) decode_literal(&serpid, v, (size_t)(e - v));
        }
        yandex_images_parse_body(out, b);         // serp may already have items
    }
    http_response_free(&r);

    // hop two: the json batch endpoint with the bootstrapped identifiers
    if (tmpl.len && out->images_n < K_IMAGE_CAP) {
        apx_str_clear(&url);
        apx_str_assign_c(&url, "https://yandex.com/images/search?format=json&request=");
        apx_str req = {0};
        apx_str_append_c(&req, "{\"blocks\":[{\"block\":\"extra-content\",\"params\":{},"
                                "\"version\":2},{\"block\":{\"block\":"
                                "\"i-react-ajax-adapter:ajax\"},\"params\":{\"type\":"
                                "\"ImagesApp\",\"ajaxKey\":\"serpList/fetch\"},\"version\":2}]}");
        apx_str renc = {0};
        util_percent_encode(&renc, apx_cstr(&req), req.len, true);  // full encoding
        apx_str_append_str(&url, &renc);
        apx_str_append_c(&url, "&text=");
        apx_str_append_str(&url, &enc);
        apx_str_append_c(&url, "&p=0&serpListType=horizontal&tmpl_version=");
        apx_str tenc = {0};
        util_percent_encode(&tenc, apx_cstr(&tmpl), tmpl.len, true);
        apx_str_append_str(&url, &tenc);
        if (serpid.len) {
            apx_str_append_c(&url, "&serpid=");
            apx_str senc = {0};
            util_percent_encode(&senc, apx_cstr(&serpid), serpid.len, true);
            apx_str_append_str(&url, &senc);
            apx_str_free(&senc);
        }
        apx_str_free(&req);
        apx_str_free(&renc);
        apx_str_free(&tenc);
        persona_fetch(&r, apx_cstr(&url), &persona, ddg_left(start, timeout_ms));
        fill_info(out, &r);                     // keep latest diagnostics
        if (r.error.len) {
            apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
            out->timeout = util_icontains(apx_cstr(&r.error), "timeout");
        } else if (r.body.len) {
            yandex_images_parse_body(out, apx_cstr(&r.body));  // batch scan
        }
        finish_image_outcome(out, &r);
        http_response_free(&r);
    } else {
        if (out->images_n == 0 && out->error.len == 0 && tmpl.len == 0)
            apx_str_assign_c(&out->error, "tmpl_version not found");
        finish_image_outcome(out, NULL);         // classify the serp-only path
    }

    apx_str_free(&enc);
    apx_str_free(&url);
    apx_str_free(&tmpl);
    apx_str_free(&serpid);
    identity_persona_free(&persona);
}

// picks the first string field from a list of candidate keys; json objects
// from different deployments name things differently
static void json_first_string(apx_str* out, const json_value* obj, const char* const* keys,
                              size_t n) {
    for (size_t i = 0; i < n; i++) {             // try the keys in order
        const json_value* f = json_get(obj, keys[i]);
        if (json_is_string(f) && json_as_string(f)[0]) {
            apx_str_clear(out);
            apx_str_assign_c(out, json_as_string(f));
            return;                             // first hit wins
        }
    }
}

// true when the field exists and holds an http url
static bool json_http_field(const json_value* obj, const char* key) {
    const json_value* f = json_get(obj, key);
    return json_is_string(f) && util_starts_with(json_as_string(f), "http");
}

// recursive walker for next.js style data graphs: any object that carries an
// unambiguous image key (media/imageUrl/mediaUrl/...) is emitted as an image
// result. this adapts to ecosia renaming its internal keys between deploys
static void ecosia_walk_json(engines_outcome* out, const json_value* v, int depth) {
    if (!v || depth > 12 || out->images_n >= K_IMAGE_CAP) return;  // bounds
    if (v->type == JSON_ARRAY) {                 // walk every array element
        for (size_t i = 0; i < v->arr_n && out->images_n < K_IMAGE_CAP; i++)
            ecosia_walk_json(out, v->arr[i], depth + 1);
        return;
    }
    if (v->type != JSON_OBJECT) return;          // only objects can be items
    static const char* const kImageKeys[] = {"imageUrl", "image_url", "mediaUrl",
                                              "media_url", "media", "rawImageUrl"};
    static const char* const kThumbKeys[] = {"thumbnailUrl", "thumbnail_url",
                                             "thumbnail", "thumbUrl", "thumb_url"};
    static const char* const kPageKeys[] = {"sourceUrl", "source_url", "webpageUrl",
                                            "webpage_url", "pageUrl", "page_url",
                                            "clickUrl", "url"};
    static const char* const kTitleKeys[] = {"title", "alt"};
    for (size_t k = 0; k < sizeof kImageKeys / sizeof kImageKeys[0]; k++) {
        if (json_http_field(v, kImageKeys[k])) {  // an image item for sure
            apx_str title = {0}, image = {0}, thumb = {0}, page = {0};
            json_first_string(&image, v, kImageKeys,
                              sizeof kImageKeys / sizeof kImageKeys[0]);
            json_first_string(&thumb, v, kThumbKeys,
                              sizeof kThumbKeys / sizeof kThumbKeys[0]);
            json_first_string(&page, v, kPageKeys,
                              sizeof kPageKeys / sizeof kPageKeys[0]);
            json_first_string(&title, v, kTitleKeys,
                              sizeof kTitleKeys / sizeof kTitleKeys[0]);
            int w = json_as_int(json_get(v, "width"), 0);
            int h = json_as_int(json_get(v, "height"), 0);
            push_image(out, &title, &image, &thumb, &page, w, h);
            apx_str_free(&title);                // not moved when skipped
            apx_str_free(&image);
            apx_str_free(&thumb);
            apx_str_free(&page);
            break;                              // object consumed: stop here
        }
    }
    for (size_t i = 0; i < v->obj_n && out->images_n < K_IMAGE_CAP; i++)
        ecosia_walk_json(out, v->obj[i].val, depth + 1);  // recurse into members
}

// parses ecosia images: the serp is a next.js page whose __NEXT_DATA__ script
// carries the hydrated state; a raw marker pass is the fallback
static void ecosia_images_parse(const html_document* doc, const char* body,
                                engines_outcome* out) {
    if (doc) {                                   // next state script walk
        apx_str next = {0};
        html_document_script_content_by_id(doc, "__NEXT_DATA__", &next);
        if (next.len) {
            json_value* v = json_parse(apx_cstr(&next), 64);
            if (v) {
                ecosia_walk_json(out, v, 0);     // walk the state graph
                json_value_free(v);
            }
        }
        apx_str_free(&next);
    }
    if (out->images_n > 0) return;               // next data carried results
    const char* bend = body + strlen(body);      // end of the body text
    const char* b = body;                        // fallback: raw marker scan
    while (out->images_n < K_IMAGE_CAP) {
        const char* hit = strstr(b, "\"thumbnailUrl\":\"");  // thumb marker
        if (!hit) break;                         // no more items
        const char* tv = hit + 16;
        const char* te = scan_literal(tv);
        if (!te) break;                          // unterminated: stop scanning
        apx_str thumb = {0}, image = {0}, page = {0}, title = {0};
        decode_literal(&thumb, tv, (size_t)(te - tv));
        // sibling keys sit in a window around the thumbnail
        const char* w_from = hit - 700 > body ? hit - 700 : body;
        const char* w_to = te + 700 < bend ? te + 700 : bend;
        window_str(&image, w_from, w_to, "imageUrl");
        if (image.len == 0) window_str(&image, w_from, w_to, "mediaUrl");
        if (image.len == 0) window_str(&image, w_from, w_to, "media");
        window_str(&page, w_from, w_to, "sourceUrl");
        window_str(&title, w_from, w_to, "title");
        int w = 0, h = 0;
        window_int(&w, w_from, w_to, "width");
        window_int(&h, w_from, w_to, "height");
        push_image(out, &title, &image, &thumb, &page, w, h);
        apx_str_free(&title);                    // not moved when skipped
        apx_str_free(&image);
        apx_str_free(&thumb);
        apx_str_free(&page);
        b = te;                                  // continue past this marker
    }
}

// ecosia image flow: the /images serp carries next.js data or raw markers
static void ecosia_images(engines_outcome* out, const char* query, int timeout_ms) {
    int64_t start = util_steady_ms();            // budget clock for the flow
    identity_persona persona;
    identity_persona_init(&persona);
    identity_generate(&persona, 0, 0);           // browser identity for the session
    engines_outcome_init(out);
    out->kind = ENGINES_IMAGES;                  // outcome carries image results

    apx_str url = {0}, enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(&url, "https://www.ecosia.org/images?q=");
    apx_str_append_str(&url, &enc);
    apx_str_free(&enc);

    http_response r;
    persona_fetch(&r, apx_cstr(&url), &persona, ddg_left(start, timeout_ms));
    fill_info(out, &r);                         // record diagnostics
    if (r.error.len) {                          // transport error
        apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
        out->timeout = util_icontains(apx_cstr(&r.error), "timeout");
    } else if (r.status == 200 && r.body.len) {
        html_document doc;
        html_document_init(&doc);
        if (html_document_parse(&doc, apx_cstr(&r.body), r.body.len))
            ecosia_images_parse(&doc, apx_cstr(&r.body), out);  // next data walk
        else
            ecosia_images_parse(NULL, apx_cstr(&r.body), out);  // marker fallback
        html_document_free(&doc);
    }
    finish_image_outcome(out, &r);               // classify ok or failure
    http_response_free(&r);
    apx_str_free(&url);
    identity_persona_free(&persona);
}

// per-engine video cap: "first 25, or everything when fewer were returned"
#define K_VIDEO_CAP 25

// parses "h:mm:ss", "mm:ss" or "ss" clock text into seconds, -1 when malformed
static int parse_clock(const char* s) {
    if (!s || !s[0]) return -1;                  // nothing to parse
    int parts[4];                                // up to h, m, m, s digits groups
    int n = 0;                                   // groups seen so far
    const char* p = s;
    while (*p && n < 4) {                        // split on colons
        if (!(*p >= '0' && *p <= '9')) return -1;  // clock text is digits only
        long v = 0;                              // this group's value
        int digits = 0;
        while (*p >= '0' && *p <= '9') {
            v = v * 10 + (*p - '0');
            if (v > 100000) return -1;           // absurd group: reject
            p++;
            digits++;
        }
        if (digits > 4) return -1;               // group too wide: reject
        parts[n++] = (int)v;                     // store the group
        if (*p == ':') {                         // separator to the next group
            p++;
            continue;
        }
        break;                                   // clock text ends here
    }
    if (*p) return -1;                           // trailing junk: reject
    if (n == 0) return -1;                       // no digits at all
    if (n == 1) return parts[0] < 36000 ? parts[0] : -1;         // "ss" or "mmm"
    if (n == 2) return parts[0] < 600 && parts[1] < 60 ? parts[0] * 60 + parts[1] : -1;  // "m:ss"
    if (n == 3) return parts[0] < 100 && parts[1] < 60 && parts[2] < 60
                    ? parts[0] * 3600 + parts[1] * 60 + parts[2] : -1;                     // "h:mm:ss"
    return -1;                                   // four groups never appear
}

// formats a second count as "h:mm:ss" (or "mm:ss" under an hour) clock text
static void format_clock(apx_str* out, int seconds) {
    if (seconds < 0) {                           // unknown duration stays empty
        apx_str_clear(out);
        return;
    }
    char buf[32];
    if (seconds >= 3600)
        snprintf(buf, sizeof buf, "%d:%02d:%02d", seconds / 3600, (seconds / 60) % 60,
                 seconds % 60);
    else
        snprintf(buf, sizeof buf, "%d:%02d", seconds / 60, seconds % 60);
    apx_str_clear(out);
    apx_str_assign_c(out, buf);                  // store the clock text
}

// pushes one video when the required urls are present; width/height may stay
// zero. the caller keeps ownership of every field the push did not adopt
static void push_video(engines_outcome* out, apx_str* title, apx_str* video, apx_str* thumb,
                       apx_str* page, apx_str* duration, apx_str* publisher, int width, int height) {
    if (video->len == 0 && page->len == 0) return;  // need a target of some kind
    if (video->len == 0) apx_str_assign(video, apx_cstr(page), page->len);  // page as video
    if (thumb->len == 0) {                       // placeholder poster tile
        apx_str_assign_c(thumb, "data:,");       // decodable but blank
    }
    if (title->len > 300) {                      // trim absurdly long titles
        apx_str trunc = {0};
        util_utf8_truncate(&trunc, apx_cstr(title), 300);
        apx_str_free(title);
        *title = trunc;
    }
    engines_outcome_push_video(out, *title, *video, *thumb, *page, *duration, *publisher,
                               width, height);
    *title = (apx_str){0};                      // ownership moved to the array
    *video = (apx_str){0};
    *thumb = (apx_str){0};
    *page = (apx_str){0};
    *duration = (apx_str){0};
    *publisher = (apx_str){0};
}

// classifies the outcome of a video flow: ok with results, or a classified
// error (transport text, timeout, bot wall, http status, nothing parsed)
static void finish_video_outcome(engines_outcome* out, const http_response* r) {
    if (out->videos_n > 0) {                     // results were parsed
        out->ok = true;
        apx_str_clear(&out->error);
        out->timeout = false;
        out->blocked = false;
        return;
    }
    if (out->error.len) return;                  // first error already recorded
    if (out->timeout) {
        apx_str_assign_c(&out->error, "timeout");
        return;
    }
    if (r && (r->status == 403 || r->status == 429 || r->status == 503 ||
             (r->body.len && looks_blocked(r)))) {
        out->blocked = true;                     // bot wall detected
        apx_str_assign_c(&out->error, "blocked page");
        return;
    }
    if (r && r->status && r->status != 200) {
        char buf[64];
        snprintf(buf, sizeof buf, "http status %d", r->status);
        apx_str_assign_c(&out->error, buf);
        return;
    }
    apx_str_assign_c(&out->error, "no results parsed");
}

// builds a bing video search url
static void bing_videos_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://www.bing.com/videos/search?q=");
    apx_str_append_str(out, &enc);
    apx_str_append_c(out, "&mkt=en-US&setlang=en-US&cc=US");
    apx_str_free(&enc);
}

// parses bing video tiles: every div.vrhdata carries a vrhm attribute with a
// json payload holding murl (video), pgurl (page), smturl (poster), du
// (duration) and vt (title); channel/publisher arrive as crtnamemore text
static void bing_videos_parse(const html_document* doc, const http_response* resp,
                              const char* base, engines_outcome* out) {
    (void)resp;
    (void)base;                                 // vrhm urls are absolute
    html_node** divs = NULL;
    size_t divs_n = 0;
    html_node_select(&doc->root, "div", "vrhdata", &divs, &divs_n);  // video tiles
    for (size_t i = 0; i < divs_n && out->videos_n < K_VIDEO_CAP; i++) {
        html_node* div = divs[i];
        const char* m = html_node_attr(div, "vrhm");  // json payload in the attribute
        if (!m || !m[0]) continue;              // tile without metadata
        json_value* v = json_parse(m, 32);
        const char* murl = json_as_string(json_get(v, "murl"));  // video target
        const char* pgurl = json_as_string(json_get(v, "pgurl"));  // hosting page
        const char* smturl = json_as_string(json_get(v, "smturl"));  // poster
        const char* du = json_as_string(json_get(v, "du"));    // "mm:ss" duration
        const char* vt = json_as_string(json_get(v, "vt"));    // tile title
        apx_str title = {0}, video = {0}, thumb = {0}, page = {0}, dur = {0}, pub = {0};
        if (util_starts_with(murl, "http")) {
            apx_str_assign_c(&video, murl);    // video url
            if (util_starts_with(pgurl, "http")) apx_str_assign_c(&page, pgurl);
            if (util_starts_with(smturl, "http")) apx_str_assign_c(&thumb, smturl);
            if (du && du[0]) apx_str_assign_c(&dur, du);  // clock text as-is
            if (vt && vt[0]) apx_str_assign_c(&title, vt);
            if (title.len == 0) text_of(&title, div);  // last resort: tile text
            // crtnamemore reads "More <channel> videos": strip the words
            const char* more = json_as_string(json_get(v, "crtnamemore"));
            if (more && more[0]) {
                apx_str p = {0};
                apx_str_assign_c(&p, more);
                util_replace_all(&p, "More ", "");
                util_replace_all(&p, " videos", "");
                if (p.len) {
                    apx_str_free(&pub);
                    pub = p;
                } else {
                    apx_str_free(&p);
                }
            }
            push_video(out, &title, &video, &thumb, &page, &dur, &pub, 0, 0);
        }
        apx_str_free(&title);                   // not moved when skipped
        apx_str_free(&video);
        apx_str_free(&thumb);
        apx_str_free(&page);
        apx_str_free(&dur);
        apx_str_free(&pub);
        json_value_free(v);
    }
    free(divs);
}

// builds a google video search url
static void google_videos_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://www.google.com/search?q=");
    apx_str_append_str(out, &enc);
    apx_str_append_c(out, "&tbm=vid&safe=active");
    apx_str_free(&enc);
}

// parses google video results: like the image flow, from anchors whose href
// carries a /url? redirect; the poster img, the title h3, the play-time text
// and the source line live in the surrounding result block
static void google_videos_parse(const html_document* doc, const http_response* resp,
                                const char* base, engines_outcome* out) {
    (void)resp;
    (void)base;                                 // /url? params are absolute
    html_node** as = NULL;
    size_t as_n = 0;
    html_node_select(&doc->root, "a", NULL, &as, &as_n);  // every anchor
    for (size_t i = 0; i < as_n && out->videos_n < K_VIDEO_CAP; i++) {
        html_node* a = as[i];
        const char* href = html_node_attr(a, "href");  // anchor target
        if (!href || !util_starts_with(href, "/url?")) continue;  // not a redirect link
        apx_str video = {0}, page = {0}, thumb = {0}, title = {0}, dur = {0}, pub = {0};
        url_get_param(&video, href, "url");     // wrapped destination
        if (!util_starts_with(apx_cstr(&video), "http")) {  // some layouts keep q=
            apx_str_free(&video);
            url_get_param(&video, href, "q");
        }
        if (!util_starts_with(apx_cstr(&video), "http")) {  // still nothing usable
            apx_str_free(&video);
            continue;
        }
        {
            apx_str un = {0};
            engines_unwrap_redirect(&un, apx_cstr(&video));  // paranoia double unwrap
            apx_str_free(&video);
            video = un;
        }
        if (is_junk_link(apx_cstr(&video), "google.com")) {  // self link: skip
            apx_str_free(&video);
            continue;
        }
        html_node* img = html_node_select_first(a, "img", NULL);  // poster image
        if (img) {
            const char* src = html_node_attr(img, "src");  // poster url
            if (src && util_starts_with(src, "http")) apx_str_assign_c(&thumb, src);
            attr_of(&title, img, "alt");        // alt text is the title
        }
        if (thumb.len == 0) attr_of(&thumb, a, "data-src");  // lazy-load attr
        if (title.len == 0) text_of(&title, a);  // last resort: anchor text
        // duration text hides in any descendant clock like "1:23"
        {
            html_node* block = html_node_closest(a, "div", NULL);
            if (!block && a->parent) block = a->parent;
            if (block) {
                apx_str text = {0};
                text_of(&text, block);          // whole block text
                // scan for the first clock token shaped mm:ss / h:mm:ss
                const char* b = apx_cstr(&text);
                for (size_t k = 0; k + 2 < text.len; k++) {
                    if (b[k] >= '0' && b[k] <= '9') {
                        size_t e = k;
                        int colons = 0;
                        while (e < text.len && ((b[e] >= '0' && b[e] <= '9') || b[e] == ':')) {
                            if (b[e] == ':') colons++;
                            e++;
                        }
                        // a clock is 1-2 colons, short, and followed by a break
                        if (colons >= 1 && colons <= 2 && e - k <= 8 && (e - k) >= 3) {
                            apx_str tok = {0};
                            apx_str_assign(&tok, b + k, e - k);
                            if (parse_clock(apx_cstr(&tok)) >= 0) {
                                apx_str_free(&dur);
                                dur = tok;      // first clock in the block
                                k = e - 1;       // jump past the number run
                                break;           // stop at the first hit
                            } else {
                                apx_str_free(&tok);
                            }
                        }
                        k = e - 1;               // jump past the number run
                    } else if (b[k] == ' ') {
                        continue;                 // skip spaces between words
                    }
                }
                apx_str_free(&text);
            }
        }
        // publisher: the hostname of the video url
        {
            apx_str host = {0};
            url_host(&host, apx_cstr(&video));
            if (host.len) pub = host;
            else apx_str_free(&host);
        }
        push_video(out, &title, &video, &thumb, &page, &dur, &pub, 0, 0);
        apx_str_free(&title);                   // not moved when skipped
        apx_str_free(&video);
        apx_str_free(&thumb);
        apx_str_free(&page);
        apx_str_free(&dur);
        apx_str_free(&pub);
    }
    free(as);
}

// builds a yahoo video search url; vm=r keeps the server-rendered layout
static void yahoo_videos_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://video.search.yahoo.com/search/video?p=");
    apx_str_append_str(out, &enc);
    apx_str_append_c(out, "&ei=UTF-8");
    apx_str_free(&enc);
}

// parses yahoo video tiles: every li.tile holds a media-tile anchor with
// data-referenceurl (page; data-origurl is the embed player), a poster img
// whose alt carries the title, a time <p> with the duration, a tile-domain
// publisher line and a "N views" line
static void yahoo_videos_parse(const html_document* doc, const http_response* resp,
                               const char* base, engines_outcome* out) {
    (void)resp;
    (void)base;                                 // tile data urls are absolute
    html_node** lis = NULL;
    size_t lis_n = 0;
    html_node_select(&doc->root, "li", "tile", &lis, &lis_n);  // video tiles
    for (size_t i = 0; i < lis_n && out->videos_n < K_VIDEO_CAP; i++) {
        html_node* li = lis[i];
        html_node* a = html_node_select_first(li, "a", NULL);  // tile anchor
        if (!a) continue;                        // tile without a link
        apx_str title = {0}, video = {0}, thumb = {0}, page = {0}, dur = {0}, pub = {0};
        const char* ref = html_node_attr(a, "data-referenceurl");  // watch page
        const char* orig = html_node_attr(a, "data-origurl");      // embed player
        if (orig && util_starts_with(orig, "http")) apx_str_assign_c(&video, orig);
        if (ref && util_starts_with(ref, "http")) apx_str_assign_c(&page, ref);
        if (video.len == 0 && page.len) apx_str_assign(&video, apx_cstr(&page), page.len);
        if (video.len == 0) continue;            // neither target usable
        html_node* img = html_node_select_first(a, "img", NULL);  // poster
        if (img) {
            const char* src = html_node_attr(img, "src");  // poster url
            if (src && util_starts_with(src, "http")) apx_str_assign_c(&thumb, src);
            attr_of(&title, img, "alt");         // alt text is the title
        }
        if (title.len == 0) {                    // tile-title paragraph next
            html_node* t = html_node_select_first(a, "p", "tile-title");
            text_of(&title, t);
        }
        if (title.len == 0) {                    // then the domain paragraph
            html_node* d = html_node_select_first(a, "p", "tile-domain");
            text_of(&title, d);
        }
        if (title.len) {                         // alts carry encoded markup:
            apx_str clean = {0};                 // decode entities, strip tags
            html_decode_entities(&clean, apx_cstr(&title), title.len);
            apx_str_free(&title);
            strip_html_text(&title, apx_cstr(&clean));
            apx_str_free(&clean);
        }
        // duration: the time <p> holds bare clock text like "50:01"
        {
            html_node** ps = NULL;
            size_t ps_n = 0;
            html_node_select(a, "p", "time", &ps, &ps_n);  // caption2 time overlay
            for (size_t k = 0; k < ps_n; k++) {
                apx_str txt = {0};
                text_of(&txt, ps[k]);
                if (txt.len && parse_clock(apx_cstr(&txt)) >= 0) {
                    apx_str_free(&dur);
                    dur = txt;
                    break;                       // first clock-looking text wins
                }
                apx_str_free(&txt);
            }
            free(ps);
        }
        // publisher: tile-domain line, else the hostname of the page
        {
            html_node* d = html_node_select_first(a, "p", "tile-domain");
            text_of(&pub, d);
        }
        if (pub.len == 0 && page.len) {
            apx_str host = {0};
            url_host(&host, apx_cstr(&page));
            if (host.len) pub = host;
            else apx_str_free(&host);
        }
        push_video(out, &title, &video, &thumb, &page, &dur, &pub, 0, 0);
        apx_str_free(&title);                    // not moved when skipped
        apx_str_free(&video);
        apx_str_free(&thumb);
        apx_str_free(&page);
        apx_str_free(&dur);
        apx_str_free(&pub);
    }
    free(lis);
}

// parses brave videos out of the sveltekit payload the videos serp embeds:
// response:{type:"videos",...,results:[{title,url,description,
// video:{duration,...},thumbnail:{src,original},page_age,...}]}. keys are
// unquoted js identifiers, so the payload is marker-scanned like the images
// flow; item windows run from one {title:" to the next
static void brave_videos_parse_body(const char* body, engines_outcome* out) {
    const char* bend = body + strlen(body);      // end of the payload text
    const char* videos = strstr(body, "type:\"videos\"");  // videos response
    if (!videos) return;                         // payload has no video data
    const char* results = strstr(videos, "results:[");     // results array
    if (!results || results >= bend) return;
    const char* item = strstr(results, "{title:\"");       // first item start
    while (item && out->videos_n < K_VIDEO_CAP) {
        const char* next = strstr(item + 1, "{title:\"");  // next item window
        const char* to = next ? next : (item + 131072 < bend ? item + 131072 : bend);
        apx_str title = {0}, video = {0}, thumb = {0}, page = {0}, dur = {0}, pub = {0};
        // the first url: before video:{ is this item's watch page
        const char* vblock = strstr(item, "video:{");       // video meta block
        if (vblock && vblock < to) {
            window_str(&page, item, vblock, "url");         // item url: watch page
            // the video itself rides in video:{} only as metadata, so the
            // watch page doubles as the target
            apx_str_assign(&video, apx_cstr(&page), page.len);
            window_str(&dur, vblock, to, "duration");       // video.duration
            window_str(&pub, vblock, to, "publisher");      // video.publisher
        }
        const char* tblock = strstr(item, "thumbnail:{");   // thumb block
        if (tblock && tblock < to) {
            // prefer thumbnail.src; original is the raw poster
            if (!window_str(&thumb, tblock, to, "src"))
                window_str(&thumb, tblock, to, "original");
        }
        window_str(&title, item, to, "title");   // item title
        push_video(out, &title, &video, &thumb, &page, &dur, &pub, 0, 0);
        apx_str_free(&title);                    // not moved when skipped
        apx_str_free(&video);
        apx_str_free(&thumb);
        apx_str_free(&page);
        apx_str_free(&dur);
        apx_str_free(&pub);
        item = next;                             // continue with the next item
    }
}

// brave video flow: the videos serp embeds everything in the boot payload
static void brave_videos(engines_outcome* out, const char* query, int timeout_ms) {
    int64_t start = util_steady_ms();            // budget clock for the flow
    identity_persona persona;
    identity_persona_init(&persona);
    identity_generate(&persona, 0, 0);           // browser identity for the session
    engines_outcome_init(out);
    out->kind = ENGINES_VIDEOS;                  // outcome carries video results

    apx_str url = {0}, enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(&url, "https://search.brave.com/videos?q=");
    apx_str_append_str(&url, &enc);
    apx_str_append_c(&url, "&source=web");
    apx_str_free(&enc);

    http_response r;
    persona_fetch(&r, apx_cstr(&url), &persona, ddg_left(start, timeout_ms));
    fill_info(out, &r);                         // record diagnostics
    if (r.error.len) {                          // transport error
        apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
        out->timeout = util_icontains(apx_cstr(&r.error), "timeout");
    } else if (r.body.len) {
        brave_videos_parse_body(apx_cstr(&r.body), out);  // payload marker scan
    }
    finish_video_outcome(out, &r);               // classify ok or failure
    http_response_free(&r);
    apx_str_free(&url);
    identity_persona_free(&persona);
}

// parses the duckduckgo v.js json: results[] with title, content (the watch
// page url), embed_url (player), image (poster), duration (seconds) and
// publisher
static void ddg_videos_parse_json(const char* body, engines_outcome* out) {
    json_value* v = json_parse(body, 64);
    if (!v) {                                    // body is not json at all
        apx_str_assign_c(&out->error, "json parse failed");
        return;
    }
    const json_value* results = json_get(v, "results");
    for (size_t i = 0; json_is_array(results) && i < json_size(results) &&
                       out->videos_n < K_VIDEO_CAP; i++) {
        const json_value* item = json_at(results, i);
        const char* embed = json_as_string(json_get(item, "embed_url"));  // player
        const char* content = json_as_string(json_get(item, "content"));  // watch page
        const char* image = json_as_string(json_get(item, "image"));      // poster
        const char* title = json_as_string(json_get(item, "title"));
        double dsecs = json_as_number(json_get(item, "duration"), 0);     // seconds
        const char* publisher = json_as_string(json_get(item, "publisher"));
        apx_str t = {0}, vid = {0}, th = {0}, pg = {0}, du = {0}, pu = {0};
        if (util_starts_with(embed, "http")) {   // prefer the playable url
            apx_str_assign_c(&vid, embed);
            if (util_starts_with(content, "http")) apx_str_assign_c(&pg, content);
        } else if (util_starts_with(content, "http")) {  // page doubles as target
            apx_str_assign_c(&vid, content);
        }
        if (vid.len == 0) {                      // nothing usable in this item
            continue;
        }
        apx_str_assign_c(&t, title);
        if (util_starts_with(image, "http")) apx_str_assign_c(&th, image);
        if (dsecs > 0 && dsecs < 36000) format_clock(&du, (int)dsecs);
        if (publisher && publisher[0]) apx_str_assign_c(&pu, publisher);
        push_video(out, &t, &vid, &th, &pg, &du, &pu, 0, 0);
        apx_str_free(&t);                        // not moved when skipped
        apx_str_free(&vid);
        apx_str_free(&th);
        apx_str_free(&pg);
        apx_str_free(&du);
        apx_str_free(&pu);
    }
    json_value_free(v);
}

// duckduckgo video flow: fetch the serp for the vqd token, then the v.js
// endpoint answers a clean json list. both hops reuse one identity
static void ddg_videos(engines_outcome* out, const char* query, int timeout_ms) {
    int64_t start = util_steady_ms();            // budget clock for the flow
    identity_persona persona;
    identity_persona_init(&persona);
    identity_generate(&persona, 0, 0);           // browser identity for the session
    engines_outcome_init(out);
    out->kind = ENGINES_VIDEOS;                  // outcome carries video results

    apx_str enc = {0}, vqd = {0};
    q_encode(&enc, query);

    // hop one: the serp embeds the vqd token the api requires
    apx_str url = {0};
    apx_str_assign_c(&url, "https://duckduckgo.com/?q=");
    apx_str_append_str(&url, &enc);
    http_response r;
    persona_fetch(&r, apx_cstr(&url), &persona, ddg_left(start, timeout_ms));
    fill_info(out, &r);                         // record diagnostics
    if (r.error.len) {                          // transport error
        apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
        out->timeout = util_icontains(apx_cstr(&r.error), "timeout");
    } else if (r.status == 200 && r.body.len) {
        ddg_vqd_token(&vqd, apx_cstr(&r.body));  // extract the api token
    }
    http_response_free(&r);

    // hop two: the v.js endpoint returns the video json
    if (vqd.len) {
        apx_str_clear(&url);
        apx_str_assign_c(&url, "https://duckduckgo.com/v.js?l=wt-wt&o=json&q=");
        apx_str_append_str(&url, &enc);
        apx_str_append_c(&url, "&vqd=");
        apx_str venc = {0};
        util_percent_encode(&venc, apx_cstr(&vqd), vqd.len, false);
        apx_str_append_str(&url, &venc);
        apx_str_append_c(&url, "&p=1");
        apx_str_free(&venc);
        persona_fetch(&r, apx_cstr(&url), &persona, ddg_left(start, timeout_ms));
        fill_info(out, &r);                     // keep latest diagnostics
        if (r.error.len) {
            apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
            out->timeout = util_icontains(apx_cstr(&r.error), "timeout");
        } else if (r.body.len) {
            ddg_videos_parse_json(apx_cstr(&r.body), out);  // extract videos
        }
        finish_video_outcome(out, &r);
        http_response_free(&r);
    } else if (out->error.len == 0) {
        apx_str_assign_c(&out->error, "vqd token not found");
        finish_video_outcome(out, NULL);
    } else {
        finish_video_outcome(out, NULL);         // keep the bootstrap error
    }

    apx_str_free(&enc);
    apx_str_free(&url);
    apx_str_free(&vqd);
    identity_persona_free(&persona);
}

// parses the startpage videos payload: the serp embeds its data as a
// React.createElement(UIStartpage.AppSerpVideos, {...}) props document, the
// same shape the images flow reads with AppSerpImages. video items carry
// title, url/videoUrl, thumbnailUrl and duration-like text fields
static void startpage_videos_parse_body(const char* body, engines_outcome* out) {
    static const char kMarker[] = "React.createElement(UIStartpage.AppSerpVideos, {";
    const char* hit = strstr(body, kMarker);     // locate the props document
    if (!hit) return;                           // not a videos serp
    const char* open = hit + sizeof kMarker - 2;  // points at the '{'
    if (*open != '{') return;                    // malformed marker
    int depth = 0;                               // brace-match the props object
    const char* p = open;
    const char* close = NULL;
    while (*p) {
        if (*p == '"') {                         // skip whole string literals
            const char* e = scan_literal(p + 1);
            if (!e) return;                      // unterminated: give up
            p = e;
        } else if (*p == '{') {
            depth++;
        } else if (*p == '}') {
            depth--;
            if (depth == 0) {                    // props object ends here
                close = p;
                break;
            }
        }
        p++;
    }
    if (!close) return;                         // braces never balanced
    apx_str json = {0};
    apx_str_assign(&json, open, (size_t)(close - open) + 1);  // keep the braces
    json_value* v = json_parse(apx_cstr(&json), 64);
    apx_str_free(&json);
    if (!v) return;                              // props were not valid json

    // walk render.presenter.regions.mainline -> blocks with video results
    const json_value* render = json_get(v, "render");
    const json_value* presenter = json_get(render, "presenter");
    const json_value* regions = json_get(presenter, "regions");
    const json_value* mainline = json_get(regions, "mainline");
    for (size_t b = 0; json_is_array(mainline) && b < json_size(mainline); b++) {
        const json_value* block = json_at(mainline, b);
        const json_value* dtype = json_get(block, "display_type");
        if (!json_is_string(dtype) || !util_contains(json_as_string(dtype), "video"))
            continue;                            // keep only video blocks
        const json_value* results = json_get(block, "results");
        for (size_t i = 0; json_is_array(results) && i < json_size(results) &&
                           out->videos_n < K_VIDEO_CAP; i++) {
            const json_value* item = json_at(results, i);
            const char* url = json_as_string(json_get(item, "url"));
            const char* video = json_as_string(json_get(item, "videoUrl"));
            const char* thumb = json_as_string(json_get(item, "thumbnailUrl"));
            const char* title = json_as_string(json_get(item, "title"));
            const char* dur = json_as_string(json_get(item, "duration"));
            apx_str t = {0}, vid = {0}, th = {0}, pg = {0}, du = {0}, pu = {0};
            if (util_starts_with(video, "http")) {  // prefer the playable url
                apx_str_assign_c(&vid, video);
                if (util_starts_with(url, "http")) apx_str_assign_c(&pg, url);
            } else if (util_starts_with(url, "http")) {  // page doubles as target
                apx_str_assign_c(&vid, url);
            }
            if (vid.len == 0) {                  // nothing usable in this item
                continue;
            }
            apx_str_assign_c(&t, title);
            if (thumb[0] == '/') {               // thumbnailUrl is site-relative
                apx_str_assign_c(&th, "https://www.startpage.com");
                apx_str_append_c(&th, thumb);
            } else if (util_starts_with(thumb, "http")) {
                apx_str_assign_c(&th, thumb);
            }
            if (dur && dur[0] && parse_clock(dur) >= 0) apx_str_assign_c(&du, dur);
            // publisher: the hostname of the page url
            if (pg.len) {
                apx_str host = {0};
                url_host(&host, apx_cstr(&pg));
                if (host.len) pu = host;
                else apx_str_free(&host);
            }
            push_video(out, &t, &vid, &th, &pg, &du, &pu, 0, 0);
            apx_str_free(&t);                    // not moved when skipped
            apx_str_free(&vid);
            apx_str_free(&th);
            apx_str_free(&pg);
            apx_str_free(&du);
            apx_str_free(&pu);
        }
    }
    json_value_free(v);
}

// startpage video flow: same serp fetch as the web flow, cat=videos
static void startpage_videos(engines_outcome* out, const char* query, int timeout_ms) {
    int64_t start = util_steady_ms();            // budget clock for the flow
    identity_persona persona;
    identity_persona_init(&persona);
    identity_generate(&persona, 0, 0);           // browser identity for the session
    engines_outcome_init(out);
    out->kind = ENGINES_VIDEOS;                  // outcome carries video results

    apx_str url = {0}, enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(&url, "https://www.startpage.com/sp/search?query=");
    apx_str_append_str(&url, &enc);
    apx_str_append_c(&url, "&cat=videos&language=english");
    apx_str_free(&enc);

    http_response r;
    persona_fetch(&r, apx_cstr(&url), &persona, ddg_left(start, timeout_ms));
    fill_info(out, &r);                         // record diagnostics
    if (r.error.len) {                          // transport error
        apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
        out->timeout = util_icontains(apx_cstr(&r.error), "timeout");
    } else if (r.status == 200 && r.body.len) {
        startpage_videos_parse_body(apx_cstr(&r.body), out);  // props json scan
    }
    finish_video_outcome(out, &r);               // classify ok or failure
    http_response_free(&r);
    apx_str_free(&url);
    identity_persona_free(&persona);
}

// builds a qwant videos api url; the videos endpoint answers like the web
// one, a mainline of typed blocks whose "videos" rows carry the items
static void qwant_videos_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://api.qwant.com/v3/search/videos?q=");
    apx_str_append_str(out, &enc);
    apx_str_append_c(out, "&count=30&locale=en_US&offset=0&device=desktop&safesearch=1&displayed=true");
    apx_str_free(&enc);
}

// builds a lilo videos api url; lilo proxies the qwant v3 api from its origin
static void lilo_videos_url(apx_str* out, const char* query) {
    apx_str enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(out, "https://search.lilo.org/v3/search/videos?q=");
    apx_str_append_str(out, &enc);
    apx_str_append_c(out, "&count=30&locale=en_US&offset=0&device=desktop&safesearch=1&displayed=true");
    apx_str_free(&enc);
}

// parses a qwant/lilo v3 videos json: data.result.items holds a mainline of
// typed blocks; "videos" rows carry items with title, url (page), media
// (embed), thumbnail, duration (seconds) and channel_name/publisher
static void qwantish_videos_parse_json(engines_outcome* out, const char* body) {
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
    // videos answers group results by mainline blocks typed videos/ads/...
    const json_value* mainline = json_get(items, "mainline");
    for (size_t b = 0; mainline && b < json_size(mainline); b++) {
        const json_value* row = json_at(mainline, b);
        const json_value* type = json_get(row, "type");
        if (type && json_is_string(type) && strcmp(json_as_string(type), "videos") != 0)
            continue;                            // keep only video blocks
        const json_value* list = json_get(row, "items");
        for (size_t i = 0; list && json_is_array(list) && i < json_size(list) &&
                           out->videos_n < K_VIDEO_CAP; i++) {
            const json_value* item = json_at(list, i);
            const char* title = json_as_string(json_get(item, "title"));
            const char* url = json_as_string(json_get(item, "url"));        // page
            const char* media = json_as_string(json_get(item, "media"));    // embed
            const char* thumb = json_as_string(json_get(item, "thumbnail"));
            const char* channel = json_as_string(json_get(item, "channel_name"));
            const char* publisher = json_as_string(json_get(item, "publisher"));
            double dsecs = json_as_number(json_get(item, "duration"), 0);   // seconds
            apx_str t = {0}, vid = {0}, th = {0}, pg = {0}, du = {0}, pu = {0};
            if (util_starts_with(media, "http")) {  // prefer the playable url
                apx_str_assign_c(&vid, media);
                if (util_starts_with(url, "http")) apx_str_assign_c(&pg, url);
            } else if (util_starts_with(url, "http")) {  // page doubles as target
                apx_str_assign_c(&vid, url);
            }
            if (vid.len == 0) continue;          // nothing usable in this item
            apx_str_assign_c(&t, title ? title : "");
            if (util_starts_with(thumb, "http")) apx_str_assign_c(&th, thumb);
            if (dsecs > 0 && dsecs < 36000) format_clock(&du, (int)dsecs);  // secs to clock
            if (channel && channel[0]) apx_str_assign_c(&pu, channel);
            else if (publisher && publisher[0]) apx_str_assign_c(&pu, publisher);
            push_video(out, &t, &vid, &th, &pg, &du, &pu, 0, 0);
            apx_str_free(&t);                    // not moved when skipped
            apx_str_free(&vid);
            apx_str_free(&th);
            apx_str_free(&pg);
            apx_str_free(&du);
            apx_str_free(&pu);
        }
    }
    json_value_free(v);
}

// shared custom flow for the qwant/lilo video api engines
static void qwantish_videos_run(engines_outcome* out, const char* query, int timeout_ms,
                                const char* engine_id, void (*url_for)(apx_str*, const char*)) {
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
    out->kind = ENGINES_VIDEOS;                  // outcome carries video results
    fill_info(out, &r);                          // record diagnostics
    if (r.error.len) {                           // transport error
        apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
        out->timeout = util_icontains(apx_cstr(&r.error), "timeout");  // classify timeouts
    } else if (r.body.len) {
        qwantish_videos_parse_json(out, apx_cstr(&r.body));  // extract the videos
    }
    finish_video_outcome(out, &r);               // classify ok or failure
    http_response_free(&r);
    http_request_free(&req);
    apx_str_free(&url);
    apx_str_free(&origin);
    apx_str_free(&referer);
    identity_persona_free(&persona);
}

// qwant video flow: one call against the v3 videos json api
static void qwant_videos(engines_outcome* out, const char* query, int timeout_ms) {
    qwantish_videos_run(out, query, timeout_ms, "qwant", qwant_videos_url);
}

// lilo video flow: same videos api, proxied through the lilo origin
static void lilo_videos(engines_outcome* out, const char* query, int timeout_ms) {
    qwantish_videos_run(out, query, timeout_ms, "lilo", lilo_videos_url);
}

// true when the "url" hit at p sits inside a thumb object: walking back
// from p, the first brace belongs to a "thumb":{ that has not closed yet
static bool url_inside_thumb(const char* body, const char* p) {
    const char* lo = p - 160 > body ? p - 160 : body;  // look-back window
    for (const char* q = p - 1; q >= lo; q--) {
        if (*q == '}') return false;             // an object closed: outside
        if (*q == '{') {                         // an object opened: thumb?
            if (q - body >= 8 && strncmp(q - 8, "\"thumb\":{", 8) == 0)
                return true;                     // still inside the thumb object
            return false;                        // some other object: outside
        }
    }
    return false;                                // no brace nearby: outside
}

// scans a body for yandex video batches: video items ride the same
// "origUrl"-style json the images flow reads; the item url is the anchor,
// thumb objects carry their own url and are skipped as anchors
static void yandex_videos_parse_body(engines_outcome* out, const char* body) {
    const char* bend = body + strlen(body);      // end of the batch text
    const char* b = body;
    while (out->videos_n < K_VIDEO_CAP) {
        const char* orig_at = strstr(b, "\"url\":\"");  // next item anchor
        if (!orig_at) break;                     // no more items
        const char* v = orig_at + 7;             // value just past the marker
        const char* end = scan_literal(v);
        if (!end) break;                         // unterminated: stop scanning
        apx_str video = {0};
        if (url_inside_thumb(body, orig_at)) {   // the thumb's own url
            b = end;                             // skip it, keep scanning
            continue;
        }
        decode_literal(&video, v, (size_t)(end - v));  // item target url
        if (util_starts_with(apx_cstr(&video), "http")) {
            // window: 2000 bytes before and after, clamped to the body
            const char* w_from = orig_at - 2000 > body ? orig_at - 2000 : body;
            const char* w_to = end + 2000 < bend ? end + 2000 : bend;
            apx_str thumb = {0}, page = {0}, title = {0}, dur = {0}, pub = {0};
            // the last "thumb":{ before the anchor is this item's poster;
            // take the nearest one, then read its url
            const char* th = w_from;
            const char* last_thumb = NULL;
            while ((th = strstr(th, "\"thumb\":{")) && th < orig_at) {
                last_thumb = th;                 // remember the closest one
                th += 9;
            }
            if (last_thumb) window_str(&thumb, last_thumb, orig_at, "url");
            window_str(&title, w_from, w_to, "title");     // item title
            // hosting page: docs/docUrl variants near the item
            if (!window_str(&page, orig_at, w_to, "docUrl"))
                window_str(&page, w_from, orig_at, "docUrl");
            if (page.len == 0) window_str(&page, w_from, end, "sourceUrl");
            // duration: seconds count or clock text in a field named
            // duration; sibling fields usually precede the url, so the
            // backward window is tried first, forward as a fallback
            {
                int secs = 0;
                if (!window_int(&secs, w_from, orig_at, "duration"))
                    window_int(&secs, orig_at, w_to, "duration");
                if (secs > 0) {
                    format_clock(&dur, secs);    // seconds to clock text
                } else {
                    apx_str txt = {0};
                    if (window_str(&txt, w_from, w_to, "duration") &&
                        parse_clock(apx_cstr(&txt)) >= 0) {
                        apx_str_free(&dur);
                        dur = txt;              // clock text like "3:21"
                    } else {
                        apx_str_free(&txt);
                    }
                }
            }
            // publisher: site field near the item, else the page hostname
            if (!window_str(&pub, w_from, w_to, "site") && page.len) {
                apx_str host = {0};
                url_host(&host, apx_cstr(&page));
                if (host.len) pub = host;
                else apx_str_free(&host);
            }
            push_video(out, &title, &video, &thumb, &page, &dur, &pub, 0, 0);
            apx_str_free(&title);                // not moved when skipped
            apx_str_free(&thumb);
            apx_str_free(&page);
            apx_str_free(&dur);
            apx_str_free(&pub);
        }
        apx_str_free(&video);
        b = end;                                 // continue past this item
    }
}

// yandex video flow: the serp itself carries the batch json in modern
// deployments; no bootstrap hop is needed, tmpl_version is not required
static void yandex_videos(engines_outcome* out, const char* query, int timeout_ms) {
    int64_t start = util_steady_ms();            // budget clock for the flow
    identity_persona persona;
    identity_persona_init(&persona);
    identity_generate(&persona, 0, 0);           // browser identity for the session
    engines_outcome_init(out);
    out->kind = ENGINES_VIDEOS;                  // outcome carries video results

    apx_str url = {0}, enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(&url, "https://yandex.com/video/search?text=");
    apx_str_append_str(&url, &enc);
    apx_str_free(&enc);

    http_response r;
    persona_fetch(&r, apx_cstr(&url), &persona, ddg_left(start, timeout_ms));
    fill_info(out, &r);                         // record diagnostics
    if (r.error.len) {                          // transport error
        apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
        out->timeout = util_icontains(apx_cstr(&r.error), "timeout");
    } else if (r.status == 200 && r.body.len) {
        yandex_videos_parse_body(out, apx_cstr(&r.body));  // batch scan
    }
    finish_video_outcome(out, &r);               // classify ok or failure
    http_response_free(&r);
    apx_str_free(&url);
    identity_persona_free(&persona);
}

// recursive walker for next.js style data graphs: any object that carries an
// unambiguous video key (videoUrl/mediaUrl/embedUrl/...) is emitted as a
// video result. this adapts to ecosia renaming its internal keys between
// deployments, mirroring the images walker
static void ecosia_walk_videos(engines_outcome* out, const json_value* v, int depth) {
    if (!v || depth > 12 || out->videos_n >= K_VIDEO_CAP) return;  // bounds
    if (v->type == JSON_ARRAY) {                 // walk every array element
        for (size_t i = 0; i < v->arr_n && out->videos_n < K_VIDEO_CAP; i++)
            ecosia_walk_videos(out, v->arr[i], depth + 1);
        return;
    }
    if (v->type != JSON_OBJECT) return;          // only objects can be items
    static const char* const kVideoKeys[] = {"videoUrl", "video_url", "mediaUrl",
                                             "media_url", "embedUrl", "embed_url"};
    static const char* const kThumbKeys[] = {"thumbnailUrl", "thumbnail_url",
                                             "thumbnail", "thumbUrl", "thumb_url"};
    static const char* const kPageKeys[] = {"sourceUrl", "source_url", "webpageUrl",
                                            "webpage_url", "pageUrl", "page_url",
                                            "clickUrl", "url"};
    static const char* const kTitleKeys[] = {"title"};
    static const char* const kPublisherKeys[] = {"publisher", "provider"};
    for (size_t k = 0; k < sizeof kVideoKeys / sizeof kVideoKeys[0]; k++) {
        if (json_http_field(v, kVideoKeys[k])) {  // a video item for sure
            apx_str title = {0}, video = {0}, thumb = {0}, page = {0}, dur = {0}, pub = {0};
            json_first_string(&video, v, kVideoKeys,
                              sizeof kVideoKeys / sizeof kVideoKeys[0]);
            json_first_string(&thumb, v, kThumbKeys,
                              sizeof kThumbKeys / sizeof kThumbKeys[0]);
            json_first_string(&page, v, kPageKeys,
                              sizeof kPageKeys / sizeof kPageKeys[0]);
            json_first_string(&title, v, kTitleKeys,
                              sizeof kTitleKeys / sizeof kTitleKeys[0]);
            {
                int secs = json_as_int(json_get(v, "duration"), 0);
                if (secs > 0) format_clock(&dur, secs);
            }
            json_first_string(&pub, v, kPublisherKeys,
                              sizeof kPublisherKeys / sizeof kPublisherKeys[0]);
            push_video(out, &title, &video, &thumb, &page, &dur, &pub, 0, 0);
            apx_str_free(&title);                // not moved when skipped
            apx_str_free(&video);
            apx_str_free(&thumb);
            apx_str_free(&page);
            apx_str_free(&dur);
            apx_str_free(&pub);
            break;                              // object consumed: stop here
        }
    }
    for (size_t i = 0; i < v->obj_n && out->videos_n < K_VIDEO_CAP; i++)
        ecosia_walk_videos(out, v->obj[i].val, depth + 1);  // recurse into members
}

// parses ecosia videos: the /videos serp is a next.js page like /images; the
// state graph carries video objects whose keys differ between deployments,
// so a recursive walk keyed on video field names is the robust route
static void ecosia_videos_parse(const html_document* doc, const char* body,
                                engines_outcome* out) {
    if (doc) {                                   // next state script walk
        apx_str next = {0};
        html_document_script_content_by_id(doc, "__NEXT_DATA__", &next);
        if (next.len) {
            json_value* v = json_parse(apx_cstr(&next), 64);
            if (v) {
                ecosia_walk_videos(out, v, 0);   // walk the state graph
                json_value_free(v);
            }
        }
        apx_str_free(&next);
    }
    if (out->videos_n > 0) return;               // next data carried results
    const char* bend = body + strlen(body);      // end of the body text
    const char* b = body;                        // fallback: raw marker scan
    while (out->videos_n < K_VIDEO_CAP) {
        const char* hit = strstr(b, "\"mediaUrl\":\"");  // embed marker
        if (!hit) {
            hit = strstr(b, "\"videoUrl\":\"");  // alternate embed marker
            if (!hit) break;
        }
        const char* mv = hit + (strstr(hit, "\"mediaUrl\":\"") == hit ? 12 : 12);
        // the marker length is the same for both keys; decode the value
        const char* me = scan_literal(mv);
        if (!me) break;                          // unterminated: stop scanning
        apx_str video = {0};
        decode_literal(&video, mv, (size_t)(me - mv));
        if (util_starts_with(apx_cstr(&video), "http")) {
            // window around the marker for siblings
            const char* w_from = hit - 700 > body ? hit - 700 : body;
            const char* w_to = me + 700 < bend ? me + 700 : bend;
            apx_str thumb = {0}, page = {0}, title = {0}, dur = {0}, pub = {0};
            window_str(&page, w_from, w_to, "sourceUrl");
            if (page.len == 0) window_str(&page, w_from, w_to, "url");
            window_str(&thumb, w_from, w_to, "thumbnailUrl");
            if (thumb.len == 0) window_str(&thumb, w_from, w_to, "thumbnail");
            window_str(&title, w_from, w_to, "title");
            {
                int secs = 0;
                if (window_int(&secs, w_from, w_to, "duration"))
                    format_clock(&dur, secs);    // seconds to clock text
            }
            window_str(&pub, w_from, w_to, "publisher");
            if (pub.len == 0) window_str(&pub, w_from, w_to, "provider");
            push_video(out, &title, &video, &thumb, &page, &dur, &pub, 0, 0);
            apx_str_free(&title);                // not moved when skipped
            apx_str_free(&thumb);
            apx_str_free(&page);
            apx_str_free(&dur);
            apx_str_free(&pub);
        }
        apx_str_free(&video);
        b = me;                                  // continue past this marker
    }
}

// ecosia video flow: the /videos serp carries next.js data or raw markers
static void ecosia_videos(engines_outcome* out, const char* query, int timeout_ms) {
    int64_t start = util_steady_ms();            // budget clock for the flow
    identity_persona persona;
    identity_persona_init(&persona);
    identity_generate(&persona, 0, 0);           // browser identity for the session
    engines_outcome_init(out);
    out->kind = ENGINES_VIDEOS;                  // outcome carries video results

    apx_str url = {0}, enc = {0};
    q_encode(&enc, query);
    apx_str_assign_c(&url, "https://www.ecosia.org/videos?q=");
    apx_str_append_str(&url, &enc);
    apx_str_free(&enc);

    http_response r;
    persona_fetch(&r, apx_cstr(&url), &persona, ddg_left(start, timeout_ms));
    fill_info(out, &r);                         // record diagnostics
    if (r.error.len) {                          // transport error
        apx_str_assign(&out->error, apx_cstr(&r.error), r.error.len);
        out->timeout = util_icontains(apx_cstr(&r.error), "timeout");
    } else if (r.status == 200 && r.body.len) {
        html_document doc;
        html_document_init(&doc);
        if (html_document_parse(&doc, apx_cstr(&r.body), r.body.len))
            ecosia_videos_parse(&doc, apx_cstr(&r.body), out);  // next data walk
        else
            ecosia_videos_parse(NULL, apx_cstr(&r.body), out);  // marker fallback
        html_document_free(&doc);
    }
    finish_video_outcome(out, &r);               // classify ok or failure
    http_response_free(&r);
    apx_str_free(&url);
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

// image engine table: same hook shape, ten engines with an image flow;
// mojeek (thin image coverage) and yep (no image endpoint) are excluded
static const engines_scraper kImageScrapers[] = {
    {"duckduckgo", NULL, NULL, ddg_images},          // vqd token + i.js json
    {"brave", NULL, NULL, brave_images},             // svelte payload markers
    {"startpage", NULL, NULL, startpage_images},     // serp props json
    {"qwant", NULL, NULL, qwant_images},             // v3 images json api
    {"ecosia", NULL, NULL, ecosia_images},           // next data graph walk
    {"lilo", NULL, NULL, lilo_images},               // lilo-proxied qwant api
    {"google", google_images_url, google_images_parse, NULL},  // imgres anchors
    {"bing", bing_images_url, bing_images_parse, NULL},        // iusc tiles
    {"yandex", NULL, NULL, yandex_images},          // bootstrap + json batches
    {"yahoo", yahoo_images_url, yahoo_images_parse, NULL},     // vm=r tiles
};

// video engine table: same hook shape, ten engines with a video flow;
// mojeek (thin video coverage) and yep (no video endpoint) are excluded,
// mirroring the image table one to one
static const engines_scraper kVideoScrapers[] = {
    {"duckduckgo", NULL, NULL, ddg_videos},          // vqd token + v.js json
    {"brave", NULL, NULL, brave_videos},             // svelte payload markers
    {"startpage", NULL, NULL, startpage_videos},     // serp props json
    {"qwant", NULL, NULL, qwant_videos},             // v3 videos json api
    {"ecosia", NULL, NULL, ecosia_videos},           // next data graph walk
    {"lilo", NULL, NULL, lilo_videos},               // lilo-proxied qwant api
    {"google", google_videos_url, google_videos_parse, NULL},  // /url? redirect anchors
    {"bing", bing_videos_url, bing_videos_parse, NULL},        // vrhdata tiles
    {"yandex", NULL, NULL, yandex_videos},          // serp batch markers
    {"yahoo", yahoo_videos_url, yahoo_videos_parse, NULL},     // li.tile video tiles
};

// finds the scraper table entry for an engine id by search kind
static const engines_scraper* find_scraper(const char* engine_id, engines_kind kind) {
    const engines_scraper* table;                 // table for this kind
    size_t n;                                     // entries in that table
    if (kind == ENGINES_IMAGES) {
        table = kImageScrapers;
        n = sizeof kImageScrapers / sizeof kImageScrapers[0];
    } else if (kind == ENGINES_VIDEOS) {
        table = kVideoScrapers;
        n = sizeof kVideoScrapers / sizeof kVideoScrapers[0];
    } else {
        table = kScrapers;
        n = sizeof kScrapers / sizeof kScrapers[0];
    }
    for (size_t i = 0; i < n; i++)              // scan the matching table
        if (strcmp(engine_id, table[i].id) == 0) return &table[i];
    return NULL;                                // unknown id for this kind
}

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

// returns the id list of engines with an image flow and sets *n to its length
const char* const* engines_image_ids(size_t* n) {
    static const char* ids[sizeof kImageScrapers / sizeof kImageScrapers[0]];  // stable array
    static bool ready = false;                    // built-once flag
    if (!ready) {                                 // fill the ids on first call
        for (size_t i = 0; i < sizeof kImageScrapers / sizeof kImageScrapers[0]; i++)
            ids[i] = kImageScrapers[i].id;
        ready = true;
    }
    *n = sizeof kImageScrapers / sizeof kImageScrapers[0];  // report the count
    return ids;
}

// true when the engine id has an image flow implemented
bool engines_supports_images(const char* engine_id) {
    return find_scraper(engine_id, ENGINES_IMAGES) != NULL;  // table hit check
}

// returns the id list of engines with a video flow and sets *n to its length
const char* const* engines_video_ids(size_t* n) {
    static const char* ids[sizeof kVideoScrapers / sizeof kVideoScrapers[0]];  // stable array
    static bool ready = false;                    // built-once flag
    if (!ready) {                                 // fill the ids on first call
        for (size_t i = 0; i < sizeof kVideoScrapers / sizeof kVideoScrapers[0]; i++)
            ids[i] = kVideoScrapers[i].id;
        ready = true;
    }
    *n = sizeof kVideoScrapers / sizeof kVideoScrapers[0];  // report the count
    return ids;
}

// true when the engine id has a video flow implemented
bool engines_supports_videos(const char* engine_id) {
    return find_scraper(engine_id, ENGINES_VIDEOS) != NULL;  // table hit check
}

// optionally writes a response body to SINTER_DUMP_DIR for debugging
static void dump_response(const char* engine, const char* tag, const http_response* r) {
    const char* dir = getenv("SINTER_DUMP_DIR");
    if (!dir || !*dir) return;                     // dumping disabled
    static volatile long counter = 0;              // unique file counter
    long id = apx_atomic_add_long(&counter, 1);    // atomic increment
    char path[1024];
    snprintf(path, sizeof path, "%s/%s_%s_%ld.html", dir, engine, tag, id);  // dump file name
    FILE* f = fopen(path, "wb");
    if (!f) return;                                // cannot open: skip
    // header comment with engine, tag, url, status, error
    fprintf(f, "<!-- sinter dump engine=%s tag=%s url=%s status=%d error=%s elapsed=%lldms -->\n",
            engine, tag, apx_cstr(&r->final_url), r->status, apx_cstr(&r->error),
            (long long)r->elapsed_ms);
    fwrite(r->body.data, 1, r->body.len, f);       // raw body bytes
    fclose(f);
}

// runs one engine end to end, filling out with results or an error
void engines_search(engines_outcome* out, const char* engine_id, engines_kind kind,
                    const char* query, int timeout_ms) {
    engines_outcome_init(out);
    out->kind = kind;                             // outcome reports the kind

    const engines_scraper* sc = find_scraper(engine_id, kind);  // table by kind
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

    if (kind == ENGINES_WEB && parsed && out->web_n == 0)  // web-only fallback parser
        generic_web(&doc, base, engine_id, out);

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
                    if (kind == ENGINES_WEB && out->web_n == 0)  // web-only fallback
                        generic_web(&doc2, base2, engine_id, out);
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
void engines_parse_capture(engines_outcome* out, const char* engine_id, engines_kind kind,
                           const char* body) {
    engines_outcome_init(out);
    out->kind = kind;                             // capture reports the kind
    const engines_scraper* sc = find_scraper(engine_id, kind);  // table by kind
    if (!sc) {                                  // unknown engine id
        apx_str_assign_c(&out->error, "unknown engine");
        return;
    }

    // body-driven image captures never need the html dom: json payloads and
    // embedded markers are scanned directly on the raw text. bing, google and
    // yahoo parse from the dom like their web counterparts
    if (kind == ENGINES_IMAGES) {
        if (strcmp(engine_id, "bing") == 0 || strcmp(engine_id, "google") == 0 ||
            strcmp(engine_id, "yahoo") == 0) {
            html_document doc;                     // dom hook engines
            html_document_init(&doc);
            if (!html_document_parse(&doc, body, strlen(body))) {  // bail on bad html
                apx_str_assign_c(&out->error, "html parse failed");
                html_document_free(&doc);
                return;
            }
            // map the engine id to its image site host for base resolution
            const char* host = strcmp(engine_id, "yahoo") == 0 ? "images.search.yahoo.com"
                               : strcmp(engine_id, "google") == 0 ? "www.google.com"
                                                                  : "www.bing.com";
            apx_str base = {0};
            apx_str_assign_c(&base, "https://");    // synthesize a base url
            apx_str_append_c(&base, host);
            apx_str_append_ch(&base, '/');
            http_response fake;                    // stand-in response for parse hooks
            http_response_init(&fake);
            fake.status = 200;
            apx_str_assign_c(&fake.body, body);
            sc->parse(&doc, &fake, apx_cstr(&base), out);
            http_response_free(&fake);
            apx_str_free(&base);
            html_document_free(&doc);
        } else if (strcmp(engine_id, "duckduckgo") == 0) {  // i.js api json capture
            ddg_images_parse_json(body, out);
        } else if (strcmp(engine_id, "qwant") == 0 || strcmp(engine_id, "lilo") == 0) {
            qwantish_images_parse_json(out, body);  // v3 images json capture
        } else if (strcmp(engine_id, "brave") == 0) {
            brave_images_parse_body(body, out);     // svelte payload capture
        } else if (strcmp(engine_id, "startpage") == 0) {
            startpage_images_parse_body(body, out);  // props json capture
        } else if (strcmp(engine_id, "yandex") == 0) {
            yandex_images_parse_body(out, body);     // batch markers capture
        } else if (strcmp(engine_id, "ecosia") == 0) {
            html_document doc;                     // next data needs the dom
            html_document_init(&doc);
            if (html_document_parse(&doc, body, strlen(body)))
                ecosia_images_parse(&doc, body, out);
            else
                ecosia_images_parse(NULL, body, out);  // marker fallback
            html_document_free(&doc);
        }
        out->ok = engines_outcome_count(out) > 0;  // success when results exist
        if (!out->ok && out->error.len == 0) apx_str_assign_c(&out->error, "no results parsed");
        return;
    }

    // body-driven video captures mirror the image ones: json payloads and
    // embedded markers are scanned on the raw text; bing, google and yahoo
    // parse from the dom
    if (kind == ENGINES_VIDEOS) {
        if (strcmp(engine_id, "bing") == 0 || strcmp(engine_id, "google") == 0 ||
            strcmp(engine_id, "yahoo") == 0) {
            html_document doc;                     // dom hook engines
            html_document_init(&doc);
            if (!html_document_parse(&doc, body, strlen(body))) {  // bail on bad html
                apx_str_assign_c(&out->error, "html parse failed");
                html_document_free(&doc);
                return;
            }
            // map the engine id to its video site host for base resolution
            const char* host = strcmp(engine_id, "yahoo") == 0 ? "video.search.yahoo.com"
                               : strcmp(engine_id, "google") == 0 ? "www.google.com"
                                                                  : "www.bing.com";
            apx_str base = {0};
            apx_str_assign_c(&base, "https://");    // synthesize a base url
            apx_str_append_c(&base, host);
            apx_str_append_ch(&base, '/');
            http_response fake;                    // stand-in response for parse hooks
            http_response_init(&fake);
            fake.status = 200;
            apx_str_assign_c(&fake.body, body);
            sc->parse(&doc, &fake, apx_cstr(&base), out);
            http_response_free(&fake);
            apx_str_free(&base);
            html_document_free(&doc);
        } else if (strcmp(engine_id, "duckduckgo") == 0) {  // v.js api json capture
            ddg_videos_parse_json(body, out);
        } else if (strcmp(engine_id, "qwant") == 0 || strcmp(engine_id, "lilo") == 0) {
            qwantish_videos_parse_json(out, body);  // v3 videos json capture
        } else if (strcmp(engine_id, "brave") == 0) {
            brave_videos_parse_body(body, out);     // svelte payload capture
        } else if (strcmp(engine_id, "startpage") == 0) {
            startpage_videos_parse_body(body, out);  // props json capture
        } else if (strcmp(engine_id, "yandex") == 0) {
            yandex_videos_parse_body(out, body);     // batch markers capture
        } else if (strcmp(engine_id, "ecosia") == 0) {
            html_document doc;                     // next data needs the dom
            html_document_init(&doc);
            if (html_document_parse(&doc, body, strlen(body)))
                ecosia_videos_parse(&doc, body, out);
            else
                ecosia_videos_parse(NULL, body, out);  // marker fallback
            html_document_free(&doc);
        }
        out->ok = engines_outcome_count(out) > 0;  // success when results exist
        if (!out->ok && out->error.len == 0) apx_str_assign_c(&out->error, "no results parsed");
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