#include "search_runner.h"

#include <stdlib.h>
#include <string.h>

static void slot_push(search_runner* r, runner_slot* s) {
    if (r->slots_n == r->slots_cap) {
        r->slots_cap = r->slots_cap ? r->slots_cap * 2 : 16;
        r->slots = (runner_slot*)realloc(r->slots, r->slots_cap * sizeof(runner_slot));
        if (!r->slots) apx_oom();
    }
    r->slots[r->slots_n++] = *s;
}

void search_runner_init(search_runner* r, search_runner_backend* backend) {
    memset(r, 0, sizeof *r);
    r->backend = backend;
    r->tier_timeout_ms = 1000;
    r->max_cycles = 3;
    r->limit = 20;
    r->next_attempt_id = 1;
    r->phase = RUNNER_IDLE;
}

bool search_runner_active(const search_runner* r) { return r->phase == RUNNER_RUNNING; }

void search_runner_free(search_runner* r) {
    for (size_t i = 0; i < r->slots_n; i++) {
        search_attempt_free(&r->slots[i].att);
        engines_outcome_free(&r->slots[i].out);
    }
    free(r->slots);
    r->slots = NULL;
    r->slots_n = r->slots_cap = 0;
    apx_str_free(&r->query);
    r->phase = RUNNER_IDLE;
}

static void launch_tier(search_runner* r, size_t tier, int64_t now_ms) {
    size_t n_tiers = 0;
    const search_tier_info* table = search_tiers(&n_tiers);
    size_t n_windows = 0;
    const int* windows = search_tier_windows(&n_windows);

    for (size_t e = 0; e < table[tier].n; e++) {
        const char* engine = table[tier].engines[e];
        bool skip = false;
        if (tier > 0) {
            for (size_t i = r->cycle_begin; i < r->slots_n; i++) {
                if (!r->slots[i].done && strcmp(apx_cstr(&r->slots[i].att.engine), engine) == 0) {
                    skip = true;
                    break;
                }
            }
        }
        if (skip) continue;
        int64_t left = r->cycle_start + r->cycle_budget - now_ms;
        int64_t budget = left < 1 ? 1 : left;
        if (budget > 60000) budget = 60000;

        runner_slot s;
        memset(&s, 0, sizeof s);
        search_attempt_init(&s.att);
        engines_outcome_init(&s.out);
        s.id = r->next_attempt_id++;
        apx_str_assign_c(&s.att.engine, engine);
        s.att.tier = (int)tier + 1;
        s.launched_ms = now_ms;
        slot_push(r, &s);
        r->backend->spawn_attempt(r->backend->userdata, r->slots[r->slots_n - 1].id, engine,
                                  (int)tier + 1, apx_cstr(&r->query), (int)budget);
    }

    int64_t window_end = r->cycle_start;
    for (size_t k = 0; k <= tier; k++) window_end += (int64_t)windows[k] * r->tier_timeout_ms;
    r->window_end = window_end;
    r->timer_id++;
    r->timer_armed = true;
    r->backend->set_timer(r->backend->userdata, r->timer_id, window_end - now_ms);
}

void search_runner_start(search_runner* r, const char* query, int tier_timeout_ms, int max_cycles,
                         int limit, int64_t now_ms) {
    if (tier_timeout_ms <= 0) tier_timeout_ms = 1000;
    if (max_cycles < 1) max_cycles = 1;

    r->backend->clear_timers(r->backend->userdata);
    r->timer_armed = false;
    apx_str_assign_c(&r->query, query);
    r->tier_timeout_ms = tier_timeout_ms;
    r->max_cycles = max_cycles;
    r->limit = limit;
    for (size_t i = 0; i < r->slots_n; i++) {
        search_attempt_free(&r->slots[i].att);
        engines_outcome_free(&r->slots[i].out);
    }
    r->slots_n = 0;
    r->start_ms = now_ms;
    r->cycle_budget = 0;
    size_t n_windows = 0;
    const int* windows = search_tier_windows(&n_windows);
    for (size_t w = 0; w < n_windows; w++)
        r->cycle_budget += (int64_t)windows[w] * r->tier_timeout_ms;
    r->cycle = 0;
    r->tier = 0;
    r->cycle_begin = 0;
    r->cycle_start = now_ms;
    r->done_seq = 0;
    r->phase = RUNNER_RUNNING;

    launch_tier(r, r->tier, now_ms);
}

static runner_slot* first_usable(search_runner* r, size_t cycle_begin) {
    runner_slot* best = NULL;
    for (size_t i = cycle_begin; i < r->slots_n; i++) {
        runner_slot* s = &r->slots[i];
        if (!s->done || !s->att.ok) continue;
        if (!best || s->seq < best->seq) best = s;
    }
    return best;
}

static bool none_in_flight(const search_runner* r, size_t cycle_begin) {
    for (size_t i = cycle_begin; i < r->slots_n; i++)
        if (!r->slots[i].done) return false;
    return true;
}

static runner_slot* find_slot(search_runner* r, int attempt_id) {
    for (size_t i = 0; i < r->slots_n; i++)
        if (r->slots[i].id == attempt_id) return &r->slots[i];
    return NULL;
}

static void finish(search_runner* r) {
    r->phase = RUNNER_DONE;
    if (r->timer_armed) {
        r->timer_armed = false;
        r->backend->clear_timers(r->backend->userdata);
    }
}

static void harvest(search_runner* r, search_result* res, int64_t now_ms) {
    for (size_t i = 0; i < r->slots_n; i++) {
        search_attempt a;
        search_attempt_copy(&a, &r->slots[i].att);
        if (!r->slots[i].done) {
            apx_str_assign_c(&a.reason, "abandoned (still in flight)");
            a.elapsed_ms = now_ms - r->slots[i].launched_ms;
        }
        if (res->attempts_n == res->attempts_cap) {
            res->attempts_cap = res->attempts_cap ? res->attempts_cap * 2 : 16;
            res->attempts =
                (search_attempt*)realloc(res->attempts, res->attempts_cap * sizeof(search_attempt));
            if (!res->attempts) apx_oom();
        }
        res->attempts[res->attempts_n++] = a;
    }
}

static void finalize(search_runner* r, runner_slot* winner, int64_t now_ms) {
    search_result res;
    search_result_init(&res);
    res.ok = true;
    apx_str_assign(&res.engine, apx_cstr(&winner->att.engine), winner->att.engine.len);
    res.tier = winner->att.tier;
    res.web = winner->out.web;
    res.web_n = winner->out.web_n;
    res.web_cap = winner->out.web_cap;
    winner->out.web = NULL;
    winner->out.web_n = winner->out.web_cap = 0;
    search_dedupe_web(&res.web, &res.web_n);
    res.total_elapsed_ms = now_ms - r->start_ms;
    harvest(r, &res, now_ms);
    finish(r);
    apx_str json = {0};
    search_result_json(&json, apx_cstr(&r->query), &res, r->limit, true);
    r->backend->emit_result(r->backend->userdata, apx_cstr(&json));
    apx_str_free(&json);
    search_result_free(&res);
}

static void finalize_failure(search_runner* r, int64_t now_ms) {
    search_result res;
    search_result_init(&res);
    apx_str_assign_c(&res.error, "all tiers failed after ");
    apx_str_append_int(&res.error, r->max_cycles);
    apx_str_append_c(&res.error, " cycle(s)");
    res.total_elapsed_ms = now_ms - r->start_ms;
    harvest(r, &res, now_ms);
    finish(r);
    apx_str json = {0};
    search_result_json(&json, apx_cstr(&r->query), &res, r->limit, true);
    r->backend->emit_result(r->backend->userdata, apx_cstr(&json));
    apx_str_free(&json);
    search_result_free(&res);
}

static void check_advance(search_runner* r, int64_t now_ms) {
    if (r->phase != RUNNER_RUNNING) return;

    size_t n_tiers = 0;
    search_tiers(&n_tiers);
    bool last_tier = r->tier + 1 == n_tiers;
    if (last_tier && none_in_flight(r, r->cycle_begin)) {
        r->tier++;
    } else if (now_ms < r->window_end) {
        return;
    } else {
        r->tier++;
    }

    if (r->tier >= n_tiers) {
        r->cycle++;
        if (r->cycle >= (size_t)r->max_cycles) {
            finalize_failure(r, now_ms);
            return;
        }
        r->cycle_begin = r->slots_n;
        r->cycle_start = now_ms;
        r->tier = 0;
    }
    launch_tier(r, r->tier, now_ms);
}

void search_runner_on_attempt_done(search_runner* r, int attempt_id, const engines_outcome* out,
                                   int64_t elapsed_ms, int64_t now_ms) {
    if (r->phase != RUNNER_RUNNING) return;
    runner_slot* s = find_slot(r, attempt_id);
    if (!s || s->done) return;

    s->att.elapsed_ms = elapsed_ms;
    s->att.results = engines_outcome_count(out);
    apx_str_assign(&s->att.engine_info, apx_cstr(&out->engine_info), out->engine_info.len);
    apx_str_assign(&s->att.reason, apx_cstr(&out->error), out->error.len);
    if (out->timeout) apx_str_assign_c(&s->att.reason, "timeout");
    else if (out->blocked) apx_str_assign_c(&s->att.reason, "blocked (captcha/rate limit)");
    s->att.ok = out->ok && engines_outcome_count(out) > 0;
    if (s->att.ok) {
        engines_outcome_free(&s->out);
        engines_outcome_copy(&s->out, out);
    }
    s->seq = r->done_seq++;
    s->done = true;

    {
        apx_str json = {0};
        search_attempt_json(&json, &s->att);
        if (r->backend->attempt_progress)
            r->backend->attempt_progress(r->backend->userdata, apx_cstr(&json));
        apx_str_free(&json);
    }

    runner_slot* winner = first_usable(r, r->cycle_begin);
    if (winner) {
        finalize(r, winner, now_ms);
        return;
    }
    check_advance(r, now_ms);
}

void search_runner_on_timer(search_runner* r, int timer_id, int64_t now_ms) {
    if (r->phase != RUNNER_RUNNING) return;
    if (!r->timer_armed || timer_id != r->timer_id) return;
    r->timer_armed = false;

    runner_slot* winner = first_usable(r, r->cycle_begin);
    if (winner) {
        finalize(r, winner, now_ms);
        return;
    }
    check_advance(r, now_ms);
}

void search_runner_cancel(search_runner* r, int64_t now_ms) {
    (void)now_ms;
    if (r->phase != RUNNER_RUNNING) return;
    r->phase = RUNNER_IDLE;
    if (r->timer_armed) {
        r->timer_armed = false;
        r->backend->clear_timers(r->backend->userdata);
    }
}