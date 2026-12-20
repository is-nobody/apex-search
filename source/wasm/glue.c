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

EM_JS_DEPS(apexw, "$UTF8ToString,$stringToNewUTF8");

static EM_JS(char*, apexw_random_hex_impl, (void), {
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

static char* apex_random_hex(void) { return apexw_random_hex_impl(); }

char* (*apex_random_hex_hook)(void) = apex_random_hex;

EM_JS(void, apexw_spawn_attempt_js, (int id, const char* engine, int tier,
                                    const char* query, int budgetMs), {
    var hooks = Module['apexSearchHooks'] || {};
    if (hooks.onSpawnAttempt)
        hooks.onSpawnAttempt(id, UTF8ToString(engine), tier, UTF8ToString(query), budgetMs);
});

EM_JS(void, apexw_set_timer_js, (int id, int delayMs), {
    var hooks = Module['apexSearchHooks'] || {};
    if (hooks.onSetTimer) hooks.onSetTimer(id, delayMs);
});

EM_JS(void, apexw_clear_timers_js, (void), {
    var hooks = Module['apexSearchHooks'] || {};
    if (hooks.onClearTimers) hooks.onClearTimers();
});

EM_JS(void, apexw_emit_result_js, (const char* json), {
    var hooks = Module['apexSearchHooks'] || {};
    if (hooks.onEmitResult) hooks.onEmitResult(UTF8ToString(json));
});

EM_JS(void, apexw_attempt_progress_js, (const char* json), {
    var hooks = Module['apexSearchHooks'] || {};
    if (hooks.onAttemptProgress) hooks.onAttemptProgress(UTF8ToString(json));
});

EM_JS(void, apexw_log_js, (const char* msg), {
    var hooks = Module['apexSearchHooks'] || {};
    if (hooks.debug) console.log('[apex-wasm]', UTF8ToString(msg));
});

EM_JS(char*, apexw_relay_http_js, (const char* reqJson), {
    var hooks = Module['apexSearchHooks'] || {};
    if (!hooks.onRelayHttp)
        return stringToNewUTF8('{"ok":false,"error":"relay hook missing"}');
    var resp = hooks.onRelayHttp(UTF8ToString(reqJson));
    return stringToNewUTF8(typeof resp === 'string' ? resp : JSON.stringify(resp));
});

static void host_spawn_attempt(void* ud, int attempt_id, const char* engine, int tier,
                               const char* query, int budget_ms) {
    (void)ud;
    apexw_spawn_attempt_js(attempt_id, engine, tier, query, budget_ms);
}

static void host_set_timer(void* ud, int timer_id, int64_t delay_ms) {
    (void)ud;
    apexw_set_timer_js(timer_id, (int)delay_ms);
}

static void host_clear_timers(void* ud) {
    (void)ud;
    apexw_clear_timers_js();
}

static void host_emit_result(void* ud, const char* json) {
    (void)ud;
    apexw_emit_result_js(json);
}

static void host_attempt_progress(void* ud, const char* json) {
    (void)ud;
    apexw_attempt_progress_js(json);
}

static search_runner_backend g_backend = {
    NULL,
    host_spawn_attempt,
    host_set_timer,
    host_clear_timers,
    host_emit_result,
    host_attempt_progress,
};

static search_runner g_runner;
static bool g_runner_ready = false;

static void ensure_runner_init(void) {
    if (!g_runner_ready) {
        search_runner_init(&g_runner, &g_backend);
        g_runner_ready = true;
    }
}

static char* dup_cstring(const char* s, size_t n) {
    char* p = (char*)malloc(n + 1);
    if (!p) return NULL;
    memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

static void outcome_json(apx_str* j, const engines_outcome* out, int64_t elapsed_ms) {
    apx_str_clear(j);
    apx_str_append_c(j, "{\"ok\":");
    apx_str_append_c(j, out->ok ? "true" : "false");
    apx_str_append_c(j, ",\"blocked\":");
    apx_str_append_c(j, out->blocked ? "true" : "false");
    apx_str_append_c(j, ",\"timeout\":");
    apx_str_append_c(j, out->timeout ? "true" : "false");
    apx_str_append_c(j, ",\"error\":\"");
    json_escape(j, apx_cstr(&out->error));
    apx_str_append_c(j, "\",\"engine_info\":\"");
    json_escape(j, apx_cstr(&out->engine_info));
    apx_str_append_c(j, "\",\"elapsed_ms\":");
    apx_str_append_int(j, (long long)elapsed_ms);
    apx_str_append_c(j, ",\"results\":[");
    for (size_t i = 0; i < out->web_n; i++) {
        if (i) apx_str_append_ch(j, ',');
        apx_str_append_c(j, "{\"title\":\"");
        json_escape(j, apx_cstr(&out->web[i].title));
        apx_str_append_c(j, "\",\"url\":\"");
        json_escape(j, apx_cstr(&out->web[i].url));
        apx_str_append_c(j, "\",\"display_url\":\"");
        json_escape(j, apx_cstr(&out->web[i].display_url));
        apx_str_append_c(j, "\",\"description\":\"");
        json_escape(j, apx_cstr(&out->web[i].snippet));
        apx_str_append_c(j, "\"}");
    }
    apx_str_append_c(j, "]}");
}

static bool json_bool_field(const json_value* v, const char* k) {
    const json_value* f = json_get(v, k);
    return json_is_bool(f) && f->boolean;
}

static bool parse_outcome(const char* json, engines_outcome* out, int64_t* elapsed_ms) {
    json_value* v = json_parse(json, 64);
    if (!json_is_object(v)) {
        json_value_free(v);
        return false;
    }
    out->ok = json_bool_field(v, "ok");
    out->blocked = json_bool_field(v, "blocked");
    out->timeout = json_bool_field(v, "timeout");
    const json_value* err = json_get(v, "error");
    apx_str_assign(&out->error, err ? json_as_string(err) : "", err ? strlen(json_as_string(err)) : 0);
    const json_value* info = json_get(v, "engine_info");
    apx_str_assign(&out->engine_info, info ? json_as_string(info) : "",
                   info ? strlen(json_as_string(info)) : 0);
    const json_value* em = json_get(v, "elapsed_ms");
    *elapsed_ms = em ? (int64_t)json_as_number(em, 0) : 0;
    const json_value* rs = json_get(v, "results");
    if (json_is_array(rs)) {
        for (size_t i = 0; i < json_size(rs); i++) {
            const json_value* r = json_at(rs, i);
            if (!r) continue;
            apx_str title = {0}, url = {0}, display = {0}, snippet = {0};
            const json_value* f;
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
    json_value_free(v);
    return true;
}

bool wasm_relay_exchange(const char* scheme, const char* host, const char* port,
                         const char* request, size_t request_len, apx_str* raw_out,
                         int64_t deadline, apx_str* err) {
    int timeout_ms = 30000;
    if (deadline >= 0) {
        int64_t left = deadline - util_steady_ms();
        timeout_ms = (int)(left < 1 ? 1 : (left > 30000 ? 30000 : left));
    }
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
    util_base64_encode(&req, request, request_len);
    apx_str_append_c(&req, "\"}");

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
    apexw_log_js(apx_cstr(&log));
    apx_str_free(&log);

    char* resp_ptr = apexw_relay_http_js(apx_cstr(&req));
    apx_str_free(&req);
    if (!resp_ptr) {
        apx_str_assign_c(err, "relay: no response");
        return false;
    }

    json_value* v = json_parse(resp_ptr, 64);
    if (!json_is_object(v)) {
        json_value_free(v);
        free(resp_ptr);
        apx_str_assign_c(err, "relay: bad envelope");
        return false;
    }
    bool ok = json_bool_field(v, "ok");
    if (!ok) {
        const json_value* e = json_get(v, "error");
        apx_str_assign_c(err, e ? json_as_string(e) : "relay: exchange failed");
        if (err->len == 0) apx_str_assign_c(err, "relay: exchange failed");
        json_value_free(v);
        free(resp_ptr);
        return false;
    }
    const json_value* raw = json_get(v, "raw_b64");
    apx_str_clear(raw_out);
    util_base64_decode(raw_out, raw ? json_as_string(raw) : "", false);
    json_value_free(v);
    free(resp_ptr);
    return true;
}

int apex_search_start(const char* query, int tier_timeout_ms, int max_cycles, int limit) {
    if (!query || !*query) return -1;
    ensure_runner_init();
    search_runner_start(&g_runner, query, tier_timeout_ms, max_cycles, limit, util_steady_ms());
    return 0;
}

void apex_search_timer(int timer_id) {
    ensure_runner_init();
    search_runner_on_timer(&g_runner, timer_id, util_steady_ms());
}

int apex_search_attempt_done(int attempt_id, const char* outcome_json) {
    if (!outcome_json) return -1;
    engines_outcome out;
    engines_outcome_init(&out);
    int64_t elapsed_ms = 0;
    if (!parse_outcome(outcome_json, &out, &elapsed_ms)) {
        engines_outcome_free(&out);
        return -2;
    }
    ensure_runner_init();
    search_runner_on_attempt_done(&g_runner, attempt_id, &out, elapsed_ms, util_steady_ms());
    engines_outcome_free(&out);
    return 0;
}

void apex_search_cancel(void) {
    ensure_runner_init();
    search_runner_cancel(&g_runner, util_steady_ms());
}

char* apex_attempt_run(const char* engine, const char* query, int budget_ms) {
    if (!engine || !query) {
        static const char bad[] = "{\"ok\":false,\"error\":\"bad arguments\"}";
        return dup_cstring(bad, sizeof bad - 1);
    }
    int64_t t0 = util_steady_ms();
    engines_outcome out;
    engines_outcome_init(&out);
    engines_search(&out, engine, query, budget_ms);
    apx_str j = {0};
    outcome_json(&j, &out, util_steady_ms() - t0);
    engines_outcome_free(&out);
    char* result = dup_cstring(apx_cstr(&j), j.len);
    apx_str_free(&j);
    return result;
}

char* apex_parse_capture(const char* engine, const char* body) {
    if (!engine || !body) {
        static const char bad[] = "{\"ok\":false,\"error\":\"bad arguments\"}";
        return dup_cstring(bad, sizeof bad - 1);
    }
    engines_outcome out;
    engines_outcome_init(&out);
    engines_parse_capture(&out, engine, body);
    apx_str j = {0};
    outcome_json(&j, &out, 0);
    engines_outcome_free(&out);
    char* result = dup_cstring(apx_cstr(&j), j.len);
    apx_str_free(&j);
    return result;
}

int apex_selftest(void) { return selftest_run_all(); }

const char* apex_version(void) { return "apex-search wasm (engine parity with native build)"; }

void apex_free(void* p) { free(p); }