// source/search_runner.c
// Implementation of Search Runner for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#include "search_runner.h"

#include <stdlib.h>
#include <string.h>

// append a slot record to the runner's array, growing it on demand
static void slot_push(search_runner* r, runner_slot* s) {
    if (r->slots_n == r->slots_cap) {
        r->slots_cap = r->slots_cap ? r->slots_cap * 2 : 16;  // grow the array
        r->slots = (runner_slot*)realloc(r->slots, r->slots_cap * sizeof(runner_slot));
        if (!r->slots) apx_oom();
    }
    r->slots[r->slots_n++] = *s;  // store the record by value
}

// initialize the runner with the host backend and default settings
void search_runner_init(search_runner* r, search_runner_backend* backend) {
    memset(r, 0, sizeof *r);
    r->backend = backend;       // host callback vtable
    r->tier_timeout_ms = 1000;  // one second window unit
    r->max_cycles = 3;          // three passes over the tiers
    r->limit = 20;              // twenty results by default
    r->next_attempt_id = 1;     // ids start at one
    r->phase = RUNNER_IDLE;     // nothing running yet
}

// true while a search is mid-race
bool search_runner_active(const search_runner* r) { return r->phase == RUNNER_RUNNING; }

// free every slot's storage and reset the runner to idle
void search_runner_free(search_runner* r) {
    for (size_t i = 0; i < r->slots_n; i++) {
        search_attempt_free(&r->slots[i].att);   // release attempt strings
        engines_outcome_free(&r->slots[i].out);  // release result array
    }
    free(r->slots);
    r->slots = NULL;
    r->slots_n = r->slots_cap = 0;  // array is gone
    apx_str_free(&r->query);        // release query text
    r->phase = RUNNER_IDLE;         // back to idle
}

// fire every engine of the given tier through the backend, skipping
// engines still in flight from this cycle, then arm the tier window timer
// that will advance the race if nothing wins in time
static void launch_tier(search_runner* r, size_t tier, int64_t now_ms) {
    size_t n_tiers = 0;
    // the image race fires the image tier table and the video race the video
    // tier table: engines without the matching flow (mojeek, yep) never
    // appear there
    const search_tier_info* table;
    if (r->kind == ENGINES_IMAGES)
        table = search_image_tiers(&n_tiers);
    else if (r->kind == ENGINES_VIDEOS)
        table = search_video_tiers(&n_tiers);
    else
        table = search_tiers(&n_tiers);
    size_t n_windows = 0;
    const int* windows = search_tier_windows(&n_windows);  // windows in units

    for (size_t e = 0; e < table[tier].n; e++) {
        const char* engine = table[tier].engines[e];
        bool skip = false;
        if (tier > 0) {
            // later tiers do not double-fire an engine this cycle; its
            // earlier attempt is still running and may still win
            for (size_t i = r->cycle_begin; i < r->slots_n; i++) {
                if (!r->slots[i].done && strcmp(apx_cstr(&r->slots[i].att.engine), engine) == 0) {
                    skip = true;  // already in flight
                    break;
                }
            }
        }
        if (skip) continue;
        int64_t left = r->cycle_start + r->cycle_budget - now_ms;  // budget left in cycle
        int64_t budget = left < 1 ? 1 : left;                      // always at least 1 ms
        if (budget > 60000) budget = 60000;                        // cap at one minute

        runner_slot s;
        memset(&s, 0, sizeof s);
        search_attempt_init(&s.att);
        engines_outcome_init(&s.out);
        s.id = r->next_attempt_id++;  // fresh unique attempt id
        apx_str_assign_c(&s.att.engine, engine);
        s.att.tier = (int)tier + 1;  // tiers are 1-based in reports
        s.launched_ms = now_ms;      // for abandoned-attempt timing
        slot_push(r, &s);
        r->backend->spawn_attempt(r->backend->userdata, r->slots[r->slots_n - 1].id, engine,
                                  (int)tier + 1, apx_cstr(&r->query), (int)budget, r->kind);
    }

    // window end: the cumulative tier windows since the cycle started
    int64_t window_end = r->cycle_start;
    for (size_t k = 0; k <= tier; k++) window_end += (int64_t)windows[k] * r->tier_timeout_ms;
    r->window_end = window_end;
    r->timer_id++;  // new token invalidates stale timer callbacks
    r->timer_armed = true;
    r->backend->set_timer(r->backend->userdata, r->timer_id, window_end - now_ms);
}

// begin a new search: drop old state, record settings and fire tier 1
void search_runner_start(search_runner* r, engines_kind kind, const char* query, int tier_timeout_ms,
                         int max_cycles, int limit, int64_t now_ms) {
    if (tier_timeout_ms <= 0) tier_timeout_ms = 1000;  // sane default unit
    if (max_cycles < 1) max_cycles = 1;                // at least one pass

    r->backend->clear_timers(r->backend->userdata);  // drop stale timers
    r->timer_armed = false;
    apx_str_assign_c(&r->query, query);
    r->kind = kind;                                // web or images race
    r->tier_timeout_ms = tier_timeout_ms;
    r->max_cycles = max_cycles;
    r->limit = limit;
    for (size_t i = 0; i < r->slots_n; i++) {  // release previous attempts
        search_attempt_free(&r->slots[i].att);
        engines_outcome_free(&r->slots[i].out);
    }
    r->slots_n = 0;  // reuse the array storage
    r->start_ms = now_ms;
    r->cycle_budget = 0;
    size_t n_windows = 0;
    const int* windows = search_tier_windows(&n_windows);
    // whole-cycle budget: the sum of all tier windows, so a cycle cannot
    // run forever even if every engine hangs
    for (size_t w = 0; w < n_windows; w++)
        r->cycle_budget += (int64_t)windows[w] * r->tier_timeout_ms;
    r->cycle = 0;        // first cycle
    r->tier = 0;         // first tier
    r->cycle_begin = 0;  // first slot of the cycle
    r->cycle_start = now_ms;
    r->done_seq = 0;            // fresh completion ordering
    r->phase = RUNNER_RUNNING;  // race is on

    launch_tier(r, r->tier, now_ms);
}

// find the successful slot of this cycle with the lowest completion seq
static runner_slot* first_usable(search_runner* r, size_t cycle_begin) {
    runner_slot* best = NULL;
    for (size_t i = cycle_begin; i < r->slots_n; i++) {
        runner_slot* s = &r->slots[i];
        if (!s->done || !s->att.ok) continue;       // skip unfinished and failed
        if (!best || s->seq < best->seq) best = s;  // keep the earliest finisher
    }
    return best;
}

// true when every slot of this cycle has finished
static bool none_in_flight(const search_runner* r, size_t cycle_begin) {
    for (size_t i = cycle_begin; i < r->slots_n; i++)
        if (!r->slots[i].done) return false;  // still running
    return true;
}

// locate a slot by its attempt id
static runner_slot* find_slot(search_runner* r, int attempt_id) {
    for (size_t i = 0; i < r->slots_n; i++)
        if (r->slots[i].id == attempt_id) return &r->slots[i];
    return NULL;
}

// mark the runner done and drop any armed timer
static void finish(search_runner* r) {
    r->phase = RUNNER_DONE;  // race over, result emitted
    if (r->timer_armed) {
        r->timer_armed = false;
        r->backend->clear_timers(r->backend->userdata);  // stop the window timer
    }
}

// copy all attempts into the result, marking unfinished slots abandoned
static void harvest(search_runner* r, search_result* res, int64_t now_ms) {
    for (size_t i = 0; i < r->slots_n; i++) {
        search_attempt a;
        search_attempt_copy(&a, &r->slots[i].att);
        if (!r->slots[i].done) {  // never finished before the race ended
            apx_str_assign_c(&a.reason, "abandoned (still in flight)");
            a.elapsed_ms = now_ms - r->slots[i].launched_ms;  // charge the time it got
        }
        if (res->attempts_n == res->attempts_cap) {
            res->attempts_cap = res->attempts_cap ? res->attempts_cap * 2 : 16;  // grow the array
            res->attempts =
                (search_attempt*)realloc(res->attempts, res->attempts_cap * sizeof(search_attempt));
            if (!res->attempts) apx_oom();
        }
        res->attempts[res->attempts_n++] = a;  // append the attempt record
    }
}

// build the winning result, emit it as json and stop the runner
static void finalize(search_runner* r, runner_slot* winner, int64_t now_ms) {
    search_result res;
    search_result_init(&res);
    res.ok = true;  // the race produced results
    res.kind = r->kind;  // the result reports its kind
    apx_str_assign(&res.engine, apx_cstr(&winner->att.engine), winner->att.engine.len);
    res.tier = winner->att.tier;
    // steal the winner's result arrays wholesale and zero the slot so the
    // runner's later cleanup will not free them a second time
    res.web = winner->out.web;
    res.web_n = winner->out.web_n;
    res.web_cap = winner->out.web_cap;
    winner->out.web = NULL;  // ownership moved to the result
    winner->out.web_n = winner->out.web_cap = 0;
    res.images = winner->out.images;
    res.images_n = winner->out.images_n;
    res.images_cap = winner->out.images_cap;
    winner->out.images = NULL;  // ownership moved to the result
    winner->out.images_n = winner->out.images_cap = 0;
    res.videos = winner->out.videos;
    res.videos_n = winner->out.videos_n;
    res.videos_cap = winner->out.videos_cap;
    winner->out.videos = NULL;  // ownership moved to the result
    winner->out.videos_n = winner->out.videos_cap = 0;
    if (r->kind == ENGINES_IMAGES)
        search_dedupe_images(&res.images, &res.images_n);  // dedupe media urls
    else if (r->kind == ENGINES_VIDEOS)
        search_dedupe_videos(&res.videos, &res.videos_n);  // dedupe video urls
    else
        search_dedupe_web(&res.web, &res.web_n);  // drop duplicate urls
    res.total_elapsed_ms = now_ms - r->start_ms;
    harvest(r, &res, now_ms);  // record every attempt of the race
    finish(r);
    apx_str json = {0};
    search_result_json(&json, apx_cstr(&r->query), &res, r->limit, true);  // with the trace
    r->backend->emit_result(r->backend->userdata, apx_cstr(&json));        // deliver to the host
    apx_str_free(&json);
    search_result_free(&res);
}

// build the all-tiers-failed result, emit it and stop the runner
static void finalize_failure(search_runner* r, int64_t now_ms) {
    search_result res;
    search_result_init(&res);
    apx_str_assign_c(&res.error, "all tiers failed after ");
    apx_str_append_int(&res.error, r->max_cycles);
    apx_str_append_c(&res.error, " cycle(s)");
    res.total_elapsed_ms = now_ms - r->start_ms;
    harvest(r, &res, now_ms);  // record every attempt of the race
    finish(r);
    apx_str json = {0};
    search_result_json(&json, apx_cstr(&r->query), &res, r->limit, true);  // with the trace
    r->backend->emit_result(r->backend->userdata, apx_cstr(&json));        // deliver to the host
    apx_str_free(&json);
    search_result_free(&res);
}

// decide whether the race moves on: advance the tier when nothing can
// win it any more, and when the last tier is done either loop back to tier
// 1 for another cycle or finalize the failure
static void check_advance(search_runner* r, int64_t now_ms) {
    if (r->phase != RUNNER_RUNNING) return;  // race already over

    size_t n_tiers = 0;
    if (r->kind == ENGINES_IMAGES)
        search_image_tiers(&n_tiers);  // image tier table
    else if (r->kind == ENGINES_VIDEOS)
        search_video_tiers(&n_tiers);  // video tier table
    else
        search_tiers(&n_tiers);         // web tier table
    bool last_tier = r->tier + 1 == n_tiers;  // no fallback past tier 3
    if (last_tier && none_in_flight(r, r->cycle_begin)) {
        r->tier++;  // everything answered, nothing won: move on
    } else if (now_ms < r->window_end) {
        return;  // window still open, wait for more attempts
    } else {
        r->tier++;  // window expired without a winner
    }

    if (r->tier >= n_tiers) {  // the whole cycle is exhausted
        r->cycle++;
        if (r->cycle >= (size_t)r->max_cycles) {  // no cycles left
            finalize_failure(r, now_ms);
            return;
        }
        r->cycle_begin = r->slots_n;  // new cycle starts fresh
        r->cycle_start = now_ms;
        r->tier = 0;  // back to tier 1
    }
    launch_tier(r, r->tier, now_ms);
}

// record a finished backend attempt, stream it, maybe finalize the winner
void search_runner_on_attempt_done(search_runner* r, int attempt_id, const engines_outcome* out,
                                   int64_t elapsed_ms, int64_t now_ms) {
    if (r->phase != RUNNER_RUNNING) return;  // race already over
    runner_slot* s = find_slot(r, attempt_id);
    if (!s || s->done) return;  // unknown or duplicate callback

    s->att.elapsed_ms = elapsed_ms;               // measured fetch duration
    s->att.results = engines_outcome_count(out);  // parsed result count
    apx_str_assign(&s->att.engine_info, apx_cstr(&out->engine_info), out->engine_info.len);
    apx_str_assign(&s->att.reason, apx_cstr(&out->error), out->error.len);
    // prefer the specific reasons over the generic error text
    if (out->timeout) apx_str_assign_c(&s->att.reason, "timeout");
    else if (out->blocked) apx_str_assign_c(&s->att.reason, "blocked (captcha/rate limit)");
    s->att.ok = out->ok && engines_outcome_count(out) > 0;  // ok needs real results
    if (s->att.ok) {
        engines_outcome_free(&s->out);       // drop any previous payload
        engines_outcome_copy(&s->out, out);  // keep a copy for the final result
    }
    s->seq = r->done_seq++;  // stamp completion order
    s->done = true;          // attempt is now settled

    {  // stream the attempt to the host as progress, if it wants it
        apx_str json = {0};
        search_attempt_json(&json, &s->att);
        if (r->backend->attempt_progress)
            r->backend->attempt_progress(r->backend->userdata, apx_cstr(&json));
        apx_str_free(&json);
    }

    runner_slot* winner = first_usable(r, r->cycle_begin);
    if (winner) {  // an engine answered with results
        finalize(r, winner, now_ms);
        return;
    }
    check_advance(r, now_ms);  // otherwise maybe move to the next tier
}

// handle the armed tier-window timer; stale ids are ignored
void search_runner_on_timer(search_runner* r, int timer_id, int64_t now_ms) {
    if (r->phase != RUNNER_RUNNING) return;                  // race already over
    if (!r->timer_armed || timer_id != r->timer_id) return;  // stale callback
    r->timer_armed = false;

    runner_slot* winner = first_usable(r, r->cycle_begin);
    if (winner) {  // an engine answered with results
        finalize(r, winner, now_ms);
        return;
    }
    check_advance(r, now_ms);  // window expired, move on
}

// abort a running search without emitting any result
void search_runner_cancel(search_runner* r, int64_t now_ms) {
    (void)now_ms;  // time is irrelevant when discarding
    if (r->phase != RUNNER_RUNNING) return;
    r->phase = RUNNER_IDLE;  // silently back to idle
    if (r->timer_armed) {
        r->timer_armed = false;
        r->backend->clear_timers(r->backend->userdata);  // stop the window timer
    }
}