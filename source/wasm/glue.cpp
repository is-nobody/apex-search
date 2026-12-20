#include <emscripten.h>
#include <emscripten/em_js.h>

#include "engines.h"
#include "json.h"
#include "search.h"
#include "search_runner.h"
#include "selftest.h"
#include "url.h"
#include "util.h"
#include "wasm/relay.h"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>

EM_JS_DEPS(apexw, "$UTF8ToString,$stringToNewUTF8");

namespace {

EM_JS(char*, apexw_random_hex_impl, (void), {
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

}

extern "C" char* (*apex_random_hex_hook)(void) = apex_random_hex;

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

namespace {

class HostBackend final : public search_runner::Backend {
public:
    void spawnAttempt(int attemptId, const std::string& engine, int tier,
                      const std::string& query, int budgetMs) override {
        apexw_spawn_attempt_js(attemptId, engine.c_str(), tier, query.c_str(), budgetMs);
    }
    void setTimer(int timerId, int64_t delayMs) override {
        apexw_set_timer_js(timerId, (int)delayMs);
    }
    void clearTimers() override { apexw_clear_timers_js(); }
    void emitResult(const std::string& json) override { apexw_emit_result_js(json.c_str()); }
    void attemptProgress(const std::string& json) override {
        apexw_attempt_progress_js(json.c_str());
    }
};

HostBackend g_backend;
search_runner::Runner g_runner(&g_backend);

char* dupCString(const std::string& s) {
    char* p = (char*)malloc(s.size() + 1);
    if (!p) return nullptr;
    memcpy(p, s.data(), s.size());
    p[s.size()] = '\0';
    return p;
}

std::string outcomeJson(const engines::Outcome& out, int64_t elapsedMs) {
    std::string j = "{\"ok\":" + std::string(out.ok ? "true" : "false") +
                    ",\"blocked\":" + std::string(out.blocked ? "true" : "false") +
                    ",\"timeout\":" + std::string(out.timeout ? "true" : "false") +
                    ",\"error\":\"" + json::escape(out.error) +
                    "\",\"engine_info\":\"" + json::escape(out.engineInfo) +
                    "\",\"elapsed_ms\":" + std::to_string(elapsedMs) + ",\"results\":[";
    for (size_t i = 0; i < out.web.size(); i++) {
        if (i) j += ",";
        j += "{\"title\":\"" + json::escape(out.web[i].title) + "\",\"url\":\"" +
             json::escape(out.web[i].url) + "\",\"display_url\":\"" +
             json::escape(out.web[i].displayUrl) + "\",\"description\":\"" +
             json::escape(out.web[i].snippet) + "\"}";
    }
    j += "]}";
    return j;
}

bool parseOutcome(const std::string& json, engines::Outcome& out, int64_t& elapsedMs) {
    auto v = json::parse(json);
    if (!v || !v->isObject()) return false;
    auto b = [&](const char* k) { return v->get(k) && v->get(k)->isBool() && v->get(k)->boolean; };
    out.ok = b("ok");
    out.blocked = b("blocked");
    out.timeout = b("timeout");
    out.error = v->get("error") ? v->get("error")->asString() : "";
    out.engineInfo = v->get("engine_info") ? v->get("engine_info")->asString() : "";
    elapsedMs = v->get("elapsed_ms") ? (int64_t)v->get("elapsed_ms")->asNumber() : 0;
    const json::Value* rs = v->get("results");
    if (rs && rs->isArray())
        for (size_t i = 0; i < rs->size(); i++) {
            const json::Value* r = rs->at(i);
            if (!r) continue;
            engines::WebResult w;
            w.title = r->get("title") ? r->get("title")->asString() : "";
            w.url = r->get("url") ? r->get("url")->asString() : "";
            w.displayUrl = r->get("display_url") ? r->get("display_url")->asString() : "";
            w.snippet = r->get("description") ? r->get("description")->asString() : "";
            out.web.push_back(std::move(w));
        }
    return true;
}

}

namespace wasm_relay {

bool exchange(const std::string& scheme, const std::string& host, const std::string& port,
              const std::string& request, std::string& rawOut, int64_t deadline,
              std::string& err) {
    int timeoutMs = 30000;
    if (deadline >= 0) {
        int64_t left = deadline - util::steadyMs();
        timeoutMs = (int)(left < 1 ? 1 : (left > 30000 ? 30000 : left));
    }
    std::string req = "{\"scheme\":\"" + json::escape(scheme) + "\",\"host\":\"" +
                      json::escape(host) + "\",\"port\":\"" + json::escape(port) +
                      "\",\"timeout_ms\":" + std::to_string(timeoutMs) +
                      ",\"request_b64\":\"" + util::base64Encode(request) + "\"}";
    apexw_log_js(("relay " + scheme + "://" + host + ":" + port + " (" +
                  std::to_string(request.size()) + " bytes, " + std::to_string(timeoutMs) +
                  "ms)").c_str());

    char* respPtr = apexw_relay_http_js(req.c_str());
    if (!respPtr) {
        err = "relay: no response";
        return false;
    }
    std::string resp(respPtr);
    free(respPtr);

    auto v = json::parse(resp);
    if (!v || !v->isObject()) {
        err = "relay: bad envelope";
        return false;
    }
    bool ok = v->get("ok") && v->get("ok")->isBool() && v->get("ok")->boolean;
    if (!ok) {
        err = v->get("error") ? v->get("error")->asString() : "relay: exchange failed";
        if (err.empty()) err = "relay: exchange failed";
        return false;
    }
    rawOut = v->get("raw_b64") ? util::base64Decode(v->get("raw_b64")->asString(), false) : "";
    return true;
}

}

extern "C" {

int apex_search_start(const char* query, int tierTimeoutMs, int maxCycles, int limit) {
    if (!query || !*query) return -1;
    g_runner.start(query, tierTimeoutMs, maxCycles, limit, util::steadyMs());
    return 0;
}

void apex_search_timer(int timerId) { g_runner.onTimer(timerId, util::steadyMs()); }

int apex_search_attempt_done(int attemptId, const char* outcomeJson) {
    if (!outcomeJson) return -1;
    engines::Outcome out;
    int64_t elapsedMs = 0;
    if (!parseOutcome(outcomeJson, out, elapsedMs)) return -2;
    g_runner.onAttemptDone(attemptId, out, elapsedMs, util::steadyMs());
    return 0;
}

void apex_search_cancel(void) { g_runner.cancel(util::steadyMs()); }

char* apex_attempt_run(const char* engine, const char* query, int budgetMs) {
    if (!engine || !query) return dupCString("{\"ok\":false,\"error\":\"bad arguments\"}");
    int64_t t0 = util::steadyMs();
    engines::Outcome out = engines::search(engine, query, budgetMs);
    return dupCString(outcomeJson(out, util::steadyMs() - t0));
}

char* apex_parse_capture(const char* engine, const char* body) {
    if (!engine || !body) return dupCString("{\"ok\":false,\"error\":\"bad arguments\"}");
    engines::Outcome out = engines::parseCapture(engine, body);
    return dupCString(outcomeJson(out, 0));
}

int apex_selftest(void) { return selftest::runAll(); }

const char* apex_version(void) { return "apex-search wasm (engine parity with native build)"; }

void apex_free(void* p) { free(p); }

}