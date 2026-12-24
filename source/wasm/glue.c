// source/wasm/glue.c
// Implementation of WASM glue for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#include <emscripten.h>
#include <emscripten/em_js.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "engines.h"
#include "json.h"
#include "search.h"
#include "search_runner.h"
#include "selftest.h"
#include "url.h"
#include "util.h"
#include "wasm/relay.h"

EM_JS_DEPS(sinterw, "$UTF8ToString,$stringToNewUTF8");  // js string helpers imported into wasm

// js-side entropy: 16 crypto-random bytes as hex; the browser supplies the
// randomness so the wasm build needs no host prng
static EM_JS(char*, sinterw_random_hex_impl, (void), {
    var hex = '';
    try {
        var bytes = new Uint8Array(16);
        (self.crypto || (typeof crypto !== 'undefined' ? crypto : null))
            .getRandomValues(bytes);
        for (var i = 0; i < 16; i++) {
            var h = bytes[i].toString(16);
            hex += h.length < 2 ? '0' + h : h;
        }
        return stringToNewUTF8(hex);
    } catch (e) {
        return 0;
    }
});

// call the js implementation above
static char* sinter_random_hex(void) { return sinterw_random_hex_impl(); }

// overridable hook so tests can pin deterministic hex output
char* (*sinter_random_hex_hook)(void) = sinter_random_hex;

// forward a spawn-attempt request to the js host hooks; kind is "web",
// "images" or "videos" so pre-images hosts that ignore the extra argument
// keep working
EM_JS(void, sinterw_spawn_attempt_js, (int id, const char* engine, int tier,
                                    const char* query, int budgetMs, int kind), {
    var hooks = Module['sinterSearchHooks'] || {};
    if (hooks.onSpawnAttempt)
        hooks.onSpawnAttempt(id, UTF8ToString(engine), tier, UTF8ToString(query), budgetMs,
                             kind === 1 ? 'images' : kind === 2 ? 'videos' : 'web');
});

// forward a timer arm to the js host hooks
EM_JS(void, sinterw_set_timer_js, (int id, int delayMs), {
    var hooks = Module['sinterSearchHooks'] || {};
    if (hooks.onSetTimer) hooks.onSetTimer(id, delayMs);
});

// forward a timer clear to the js host hooks
EM_JS(void, sinterw_clear_timers_js, (void), {
    var hooks = Module['sinterSearchHooks'] || {};
    if (hooks.onClearTimers) hooks.onClearTimers();
});

// forward the final result json to the js host hooks
EM_JS(void, sinterw_emit_result_js, (const char* json), {
    var hooks = Module['sinterSearchHooks'] || {};
    if (hooks.onEmitResult) hooks.onEmitResult(UTF8ToString(json));
});

// forward one finished attempt json to the js host hooks
EM_JS(void, sinterw_attempt_progress_js, (const char* json), {
    var hooks = Module['sinterSearchHooks'] || {};
    if (hooks.onAttemptProgress) hooks.onAttemptProgress(UTF8ToString(json));
});

// log a debug line to the js console when the host wants it
EM_JS(void, sinterw_log_js, (const char* msg), {
    var hooks = Module['sinterSearchHooks'] || {};
    if (hooks.debug) console.log('[sinter-wasm]', UTF8ToString(msg));
});

// relay one http exchange through the js hook, json in and json out
EM_JS(char*, sinterw_relay_http_js, (const char* reqJson), {
    var hooks = Module['sinterSearchHooks'] || {};
    if (!hooks.onRelayHttp)
        return stringToNewUTF8('{"ok":false,"error":"relay hook missing"}');
    var resp = hooks.onRelayHttp(UTF8ToString(reqJson));
    return stringToNewUTF8(typeof resp === 'string' ? resp : JSON.stringify(resp));
});

// forward the backend spawn callback into its js hook
static void host_spawn_attempt(void* ud, int attempt_id, const char* engine, int tier,
                               const char* query, int budget_ms, engines_kind kind) {
    (void)ud;  // userdata is unused, hooks read module globals
    sinterw_spawn_attempt_js(attempt_id, engine, tier, query, budget_ms, (int)kind);
}

// forward the backend timer arm into its js hook
static void host_set_timer(void* ud, int timer_id, int64_t delay_ms) {
    (void)ud;  // userdata is unused, hooks read module globals
    sinterw_set_timer_js(timer_id, (int)delay_ms);
}

// forward the backend timer clear into its js hook
static void host_clear_timers(void* ud) {
    (void)ud;  // userdata is unused, hooks read module globals
    sinterw_clear_timers_js();
}

// forward the backend result emission into its js hook
static void host_emit_result(void* ud, const char* json) {
    (void)ud;  // userdata is unused, hooks read module globals
    sinterw_emit_result_js(json);
}

// forward the backend attempt progress into its js hook
static void host_attempt_progress(void* ud, const char* json) {
    (void)ud;  // userdata is unused, hooks read module globals
    sinterw_attempt_progress_js(json);
}

// the backend vtable the runner uses: every callback lands in a js hook
static search_runner_backend g_backend = {
    NULL,                   // userdata, none needed
    host_spawn_attempt,     // start one engine attempt
    host_set_timer,         // arm the tier window timer
    host_clear_timers,      // drop every armed timer
    host_emit_result,       // deliver the final result json
    host_attempt_progress,  // stream one finished attempt
};

static search_runner g_runner;       // the single runner instance
static bool g_runner_ready = false;  // init-once guard for the runner

// lazily construct the runner the first time js calls in
static void ensure_runner_init(void) {
    if (!g_runner_ready) {
        search_runner_init(&g_runner, &g_backend);
        g_runner_ready = true;
    }
}

// copy n bytes into a fresh null-terminated c string
static char* dup_cstring(const char* s, size_t n) {
    char* p = (char*)malloc(n + 1);  // room for the terminator
    if (!p) return NULL;
    memcpy(p, s, n);
    p[n] = '\0';  // terminate the copy
    return p;
}

// serialize an engines outcome plus timing as json for the js host; web
// outcomes list web items, image outcomes image items and video outcomes
// video items in the same results array, each tagged with its type
static void outcome_json(apx_str* j, const engines_outcome* out, int64_t elapsed_ms) {
    apx_str_clear(j);
    apx_str_append_c(j, "{\"ok\":");
    apx_str_append_c(j, out->ok ? "true" : "false");
    apx_str_append_c(j, ",\"blocked\":");
    apx_str_append_c(j, out->blocked ? "true" : "false");
    apx_str_append_c(j, ",\"timeout\":");
    apx_str_append_c(j, out->timeout ? "true" : "false");
    apx_str_append_c(j, ",\"kind\":\"");
    if (out->kind == ENGINES_IMAGES) apx_str_append_c(j, "images");
    else if (out->kind == ENGINES_VIDEOS) apx_str_append_c(j, "videos");
    else apx_str_append_c(j, "web");
    apx_str_append_c(j, "\",\"error\":\"");
    json_escape(j, apx_cstr(&out->error));  // escaped error text
    apx_str_append_c(j, "\",\"engine_info\":\"");
    json_escape(j, apx_cstr(&out->engine_info));  // engine details
    apx_str_append_c(j, "\",\"elapsed_ms\":");
    apx_str_append_int(j, (long long)elapsed_ms);  // measured duration
    apx_str_append_c(j, ",\"results\":[");
    if (out->kind == ENGINES_VIDEOS) {          // one object per video result
        for (size_t i = 0; i < out->videos_n; i++) {
            if (i) apx_str_append_ch(j, ',');          // comma between items
            apx_str_append_c(j, "{\"type\":\"video\",\"title\":\"");
            json_escape(j, apx_cstr(&out->videos[i].title));  // video title
            apx_str_append_c(j, "\",\"video_url\":\"");
            json_escape(j, apx_cstr(&out->videos[i].video_url));  // video target
            apx_str_append_c(j, "\",\"thumb_url\":\"");
            json_escape(j, apx_cstr(&out->videos[i].thumb_url));  // poster
            apx_str_append_c(j, "\",\"page_url\":\"");
            json_escape(j, apx_cstr(&out->videos[i].page_url));  // watch page
            apx_str_append_c(j, "\",\"duration\":\"");
            json_escape(j, apx_cstr(&out->videos[i].duration));  // clock text
            apx_str_append_c(j, "\",\"publisher\":\"");
            json_escape(j, apx_cstr(&out->videos[i].publisher));  // channel
            apx_str_append_c(j, "\",\"width\":");
            apx_str_append_int(j, out->videos[i].width);   // pixel width
            apx_str_append_c(j, ",\"height\":");
            apx_str_append_int(j, out->videos[i].height);  // pixel height
            apx_str_append_c(j, "}");
        }
    } else if (out->kind == ENGINES_IMAGES) {   // one object per image result
        for (size_t i = 0; i < out->images_n; i++) {
            if (i) apx_str_append_ch(j, ',');          // comma between items
            apx_str_append_c(j, "{\"type\":\"image\",\"title\":\"");
            json_escape(j, apx_cstr(&out->images[i].title));  // image title
            apx_str_append_c(j, "\",\"image_url\":\"");
            json_escape(j, apx_cstr(&out->images[i].image_url));  // full image
            apx_str_append_c(j, "\",\"thumb_url\":\"");
            json_escape(j, apx_cstr(&out->images[i].thumb_url));  // thumbnail
            apx_str_append_c(j, "\",\"page_url\":\"");
            json_escape(j, apx_cstr(&out->images[i].page_url));  // source page
            apx_str_append_c(j, "\",\"width\":");
            apx_str_append_int(j, out->images[i].width);   // pixel width
            apx_str_append_c(j, ",\"height\":");
            apx_str_append_int(j, out->images[i].height);  // pixel height
            apx_str_append_c(j, "}");
        }
    } else {
        for (size_t i = 0; i < out->web_n; i++) {  // one object per web result
            if (i) apx_str_append_ch(j, ',');          // comma between items
            apx_str_append_c(j, "{\"title\":\"");
            json_escape(j, apx_cstr(&out->web[i].title));  // result title
            apx_str_append_c(j, "\",\"url\":\"");
            json_escape(j, apx_cstr(&out->web[i].url));  // result url
            apx_str_append_c(j, "\",\"display_url\":\"");
            json_escape(j, apx_cstr(&out->web[i].display_url));  // display url
            apx_str_append_c(j, "\",\"description\":\"");
            json_escape(j, apx_cstr(&out->web[i].snippet));  // snippet
            apx_str_append_c(j, "\"}");
        }
    }
    apx_str_append_c(j, "]}");
}

// read a boolean json field, defaulting to false when absent
static bool json_bool_field(const json_value* v, const char* k) {
    const json_value* f = json_get(v, k);
    return json_is_bool(f) && f->boolean;
}

// parse the json an attempt produced on the js side back into an engines
// outcome; returns false when the payload is not an object
static bool parse_outcome(const char* json, engines_outcome* out, int64_t* elapsed_ms) {
    json_value* v = json_parse(json, 64);
    if (!json_is_object(v)) {  // not the expected envelope
        json_value_free(v);
        return false;
    }
    out->ok = json_bool_field(v, "ok");
    out->blocked = json_bool_field(v, "blocked");
    out->timeout = json_bool_field(v, "timeout");
    const json_value* kind = json_get(v, "kind");  // absent in old envelopes: web
    if (json_is_string(kind) && strcmp(json_as_string(kind), "images") == 0)
        out->kind = ENGINES_IMAGES;               // image envelope
    else if (json_is_string(kind) && strcmp(json_as_string(kind), "videos") == 0)
        out->kind = ENGINES_VIDEOS;               // video envelope
    else
        out->kind = ENGINES_WEB;
    const json_value* err = json_get(v, "error");
    apx_str_assign(&out->error, err ? json_as_string(err) : "", err ? strlen(json_as_string(err)) : 0);
    const json_value* info = json_get(v, "engine_info");
    apx_str_assign(&out->engine_info, info ? json_as_string(info) : "",
                   info ? strlen(json_as_string(info)) : 0);
    const json_value* em = json_get(v, "elapsed_ms");
    *elapsed_ms = em ? (int64_t)json_as_number(em, 0) : 0;  // measured duration
    const json_value* rs = json_get(v, "results");
    if (json_is_array(rs)) {  // rebuild each result
        for (size_t i = 0; i < json_size(rs); i++) {
            const json_value* r = json_at(rs, i);
            if (!r) continue;  // holes are tolerated
            const json_value* f;
            const json_value* type = json_get(r, "type");
            bool is_video = (json_is_string(type) && strcmp(json_as_string(type), "video") == 0) ||
                            json_get(r, "video_url");
            bool is_image = (json_is_string(type) && strcmp(json_as_string(type), "image") == 0) ||
                           json_get(r, "image_url");
            if (is_video) {  // video item: its own field set
                apx_str title = {0}, video = {0}, thumb = {0}, page = {0}, dur = {0}, pub = {0};
                f = json_get(r, "title");
                apx_str_assign_c(&title, f ? json_as_string(f) : "");
                f = json_get(r, "video_url");
                apx_str_assign_c(&video, f ? json_as_string(f) : "");
                f = json_get(r, "thumb_url");
                apx_str_assign_c(&thumb, f ? json_as_string(f) : "");
                f = json_get(r, "page_url");
                apx_str_assign_c(&page, f ? json_as_string(f) : "");
                f = json_get(r, "duration");
                apx_str_assign_c(&dur, f ? json_as_string(f) : "");
                f = json_get(r, "publisher");
                apx_str_assign_c(&pub, f ? json_as_string(f) : "");
                int w = json_as_int(json_get(r, "width"), 0);   // pixel width
                int h = json_as_int(json_get(r, "height"), 0);  // pixel height
                engines_outcome_push_video(out, title, video, thumb, page, dur, pub, w, h);
            } else if (is_image) {  // image item: its own field set
                apx_str title = {0}, image = {0}, thumb = {0}, page = {0};
                f = json_get(r, "title");
                apx_str_assign_c(&title, f ? json_as_string(f) : "");
                f = json_get(r, "image_url");
                apx_str_assign_c(&image, f ? json_as_string(f) : "");
                f = json_get(r, "thumb_url");
                apx_str_assign_c(&thumb, f ? json_as_string(f) : "");
                f = json_get(r, "page_url");
                apx_str_assign_c(&page, f ? json_as_string(f) : "");
                int w = json_as_int(json_get(r, "width"), 0);   // pixel width
                int h = json_as_int(json_get(r, "height"), 0);  // pixel height
                engines_outcome_push_image(out, title, image, thumb, page, w, h);
            } else {  // web item: its own field set
                apx_str title = {0}, url = {0}, display = {0}, snippet = {0};
                f = json_get(r, "title");
                apx_str_assign_c(&title, f ? json_as_string(f) : "");
                f = json_get(r, "url");
                apx_str_assign_c(&url, f ? json_as_string(f) : "");
                f = json_get(r, "display_url");
                apx_str_assign_c(&display, f ? json_as_string(f) : "");
                f = json_get(r, "description");
                apx_str_assign_c(&snippet, f ? json_as_string(f) : "");
                engines_outcome_push_web(out, title, url, display, snippet);
            }
        }
    }
    json_value_free(v);
    return true;
}

// relay one raw http exchange through the js host: wrap the request in a
// json envelope with a base64 body, invoke the hook and decode the raw
// response; false and err are returned when the exchange fails
bool wasm_relay_exchange(const char* scheme, const char* host, const char* port,
                         const char* request, size_t request_len, apx_str* raw_out,
                         int64_t deadline, apx_str* err) {
    int timeout_ms = 30000;  // default relay timeout
    if (deadline >= 0) {     // clamp to the remaining deadline
        int64_t left = deadline - util_steady_ms();
        timeout_ms = (int)(left < 1 ? 1 : (left > 30000 ? 30000 : left));
    }
    // request envelope: scheme, host, port, timeout and base64 body
    apx_str req = {0};
    apx_str_append_c(&req, "{\"scheme\":\"");
    json_escape(&req, scheme);
    apx_str_append_c(&req, "\",\"host\":\"");
    json_escape(&req, host);
    apx_str_append_c(&req, "\",\"port\":\"");
    json_escape(&req, port);
    apx_str_append_c(&req, "\",\"timeout_ms\":");
    apx_str_append_int(&req, timeout_ms);
    apx_str_append_c(&req, ",\"request_b64\":\"");
    util_base64_encode(&req, request, request_len);  // request body as base64
    apx_str_append_c(&req, "\"}");

    // debug line so the host can trace relayed exchanges
    apx_str log = {0};
    apx_str_append_c(&log, "relay ");
    apx_str_append_c(&log, scheme);
    apx_str_append_c(&log, "://");
    apx_str_append_c(&log, host);
    apx_str_append_c(&log, ":");
    apx_str_append_c(&log, port);
    apx_str_append_c(&log, " (");
    apx_str_append_int(&log, (long long)request_len);
    apx_str_append_c(&log, " bytes, ");
    apx_str_append_int(&log, timeout_ms);
    apx_str_append_c(&log, "ms)");
    sinterw_log_js(apx_cstr(&log));
    apx_str_free(&log);

    char* resp_ptr = sinterw_relay_http_js(apx_cstr(&req));  // call the js hook
    apx_str_free(&req);
    if (!resp_ptr) {
        apx_str_assign_c(err, "relay: no response");  // hook missing or crashed
        return false;
    }

    json_value* v = json_parse(resp_ptr, 64);
    if (!json_is_object(v)) {  // not the expected envelope
        json_value_free(v);
        free(resp_ptr);
        apx_str_assign_c(err, "relay: bad envelope");
        return false;
    }
    bool ok = json_bool_field(v, "ok");
    if (!ok) {  // the host-side exchange failed
        const json_value* e = json_get(v, "error");
        apx_str_assign_c(err, e ? json_as_string(e) : "relay: exchange failed");
        if (err->len == 0) apx_str_assign_c(err, "relay: exchange failed");  // empty error text
        json_value_free(v);
        free(resp_ptr);
        return false;
    }
    const json_value* raw = json_get(v, "raw_b64");  // the raw response body
    apx_str_clear(raw_out);
    util_base64_decode(raw_out, raw ? json_as_string(raw) : "", false);  // decode base64 body
    json_value_free(v);
    free(resp_ptr);  // js-allocated string, freed here
    return true;
}

// begin a search from js; attempts come back via the host hooks
int sinter_search_start(const char* query, int tier_timeout_ms, int max_cycles, int limit) {
    if (!query || !*query) return -1;  // reject empty queries
    ensure_runner_init();
    search_runner_start(&g_runner, ENGINES_WEB, query, tier_timeout_ms, max_cycles, limit,
                        util_steady_ms());
    return 0;
}

// begin an image search from js; attempts come back via the host hooks
int sinter_search_start_images(const char* query, int tier_timeout_ms, int max_cycles, int limit) {
    if (!query || !*query) return -1;  // reject empty queries
    ensure_runner_init();
    search_runner_start(&g_runner, ENGINES_IMAGES, query, tier_timeout_ms, max_cycles, limit,
                        util_steady_ms());
    return 0;
}

// begin a video search from js; attempts come back via the host hooks
int sinter_search_start_videos(const char* query, int tier_timeout_ms, int max_cycles, int limit) {
    if (!query || !*query) return -1;  // reject empty queries
    ensure_runner_init();
    search_runner_start(&g_runner, ENGINES_VIDEOS, query, tier_timeout_ms, max_cycles, limit,
                        util_steady_ms());
    return 0;
}

// deliver an armed timer tick from js
void sinter_search_timer(int timer_id) {
    ensure_runner_init();
    search_runner_on_timer(&g_runner, timer_id, util_steady_ms());
}

// deliver a finished attempt outcome from js
int sinter_search_attempt_done(int attempt_id, const char* outcome_json) {
    if (!outcome_json) return -1;  // the payload is required
    engines_outcome out;
    engines_outcome_init(&out);
    int64_t elapsed_ms = 0;
    if (!parse_outcome(outcome_json, &out, &elapsed_ms)) {  // malformed payload
        engines_outcome_free(&out);
        return -2;
    }
    ensure_runner_init();
    search_runner_on_attempt_done(&g_runner, attempt_id, &out, elapsed_ms, util_steady_ms());
    engines_outcome_free(&out);
    return 0;
}

// abort the running search from js
void sinter_search_cancel(void) {
    ensure_runner_init();
    search_runner_cancel(&g_runner, util_steady_ms());
}

// run one engine attempt synchronously and return its json; js frees it
char* sinter_attempt_run(const char* engine, const char* query, int budget_ms) {
    if (!engine || !query) {  // caller must pass both
        static const char bad[] = "{\"ok\":false,\"error\":\"bad arguments\"}";
        return dup_cstring(bad, sizeof bad - 1);
    }
    int64_t t0 = util_steady_ms();
    engines_outcome out;
    engines_outcome_init(&out);
    engines_search(&out, engine, ENGINES_WEB, query, budget_ms);
    apx_str j = {0};
    outcome_json(&j, &out, util_steady_ms() - t0);
    engines_outcome_free(&out);
    char* result = dup_cstring(apx_cstr(&j), j.len);  // freed with sinter_free
    apx_str_free(&j);
    return result;
}

// run one image attempt synchronously and return its json; js frees it
char* sinter_attempt_run_images(const char* engine, const char* query, int budget_ms) {
    if (!engine || !query) {  // caller must pass both
        static const char bad[] = "{\"ok\":false,\"error\":\"bad arguments\"}";
        return dup_cstring(bad, sizeof bad - 1);
    }
    int64_t t0 = util_steady_ms();
    engines_outcome out;
    engines_outcome_init(&out);
    engines_search(&out, engine, ENGINES_IMAGES, query, budget_ms);
    apx_str j = {0};
    outcome_json(&j, &out, util_steady_ms() - t0);
    engines_outcome_free(&out);
    char* result = dup_cstring(apx_cstr(&j), j.len);  // freed with sinter_free
    apx_str_free(&j);
    return result;
}

// run one video attempt synchronously and return its json; js frees it
char* sinter_attempt_run_videos(const char* engine, const char* query, int budget_ms) {
    if (!engine || !query) {  // caller must pass both
        static const char bad[] = "{\"ok\":false,\"error\":\"bad arguments\"}";
        return dup_cstring(bad, sizeof bad - 1);
    }
    int64_t t0 = util_steady_ms();
    engines_outcome out;
    engines_outcome_init(&out);
    engines_search(&out, engine, ENGINES_VIDEOS, query, budget_ms);
    apx_str j = {0};
    outcome_json(&j, &out, util_steady_ms() - t0);
    engines_outcome_free(&out);
    char* result = dup_cstring(apx_cstr(&j), j.len);  // freed with sinter_free
    apx_str_free(&j);
    return result;
}

// parse a captured engine page and return its json; js frees it
char* sinter_parse_capture(const char* engine, const char* body) {
    if (!engine || !body) {  // caller must pass both
        static const char bad[] = "{\"ok\":false,\"error\":\"bad arguments\"}";
        return dup_cstring(bad, sizeof bad - 1);
    }
    engines_outcome out;
    engines_outcome_init(&out);
    engines_parse_capture(&out, engine, ENGINES_WEB, body);
    apx_str j = {0};
    outcome_json(&j, &out, 0);  // no timing for a pure parse
    engines_outcome_free(&out);
    char* result = dup_cstring(apx_cstr(&j), j.len);  // freed with sinter_free
    apx_str_free(&j);
    return result;
}

// parse a captured image page and return its json; js frees it
char* sinter_parse_capture_images(const char* engine, const char* body) {
    if (!engine || !body) {  // caller must pass both
        static const char bad[] = "{\"ok\":false,\"error\":\"bad arguments\"}";
        return dup_cstring(bad, sizeof bad - 1);
    }
    engines_outcome out;
    engines_outcome_init(&out);
    engines_parse_capture(&out, engine, ENGINES_IMAGES, body);
    apx_str j = {0};
    outcome_json(&j, &out, 0);  // no timing for a pure parse
    engines_outcome_free(&out);
    char* result = dup_cstring(apx_cstr(&j), j.len);  // freed with sinter_free
    apx_str_free(&j);
    return result;
}

// parse a captured video page and return its json; js frees it
char* sinter_parse_capture_videos(const char* engine, const char* body) {
    if (!engine || !body) {  // caller must pass both
        static const char bad[] = "{\"ok\":false,\"error\":\"bad arguments\"}";
        return dup_cstring(bad, sizeof bad - 1);
    }
    engines_outcome out;
    engines_outcome_init(&out);
    engines_parse_capture(&out, engine, ENGINES_VIDEOS, body);
    apx_str j = {0};
    outcome_json(&j, &out, 0);  // no timing for a pure parse
    engines_outcome_free(&out);
    char* result = dup_cstring(apx_cstr(&j), j.len);  // freed with sinter_free
    apx_str_free(&j);
    return result;
}

// run the known-answer test suite from js
int sinter_selftest(void) { return selftest_run_all(); }

// version banner for the wasm build
const char* sinter_version(void) {
    return "sinter-search wasm (web + images + videos, engine parity with native build)";
}

// free a string the wasm side returned to js
void sinter_free(void* p) { free(p); }