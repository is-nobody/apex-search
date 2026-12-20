#include "search.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#include "engines.h"
#include "url.h"

typedef struct search_slot {
    search_attempt att;
    engines_outcome out;
    int64_t launched_ms;
    uint64_t seq;
    bool done;
    volatile long refs;
} search_slot;

typedef struct search_state {
    apx_mutex mu;
    apx_cond cv;
    uint64_t done_seq;
    search_slot** slots;
    size_t n, cap;
    volatile long refs;
} search_state;

static void slot_ref(search_slot* s) { apx_atomic_add_long(&s->refs, 1); }

static void slot_unref(search_slot* s) {
    if (apx_atomic_add_long(&s->refs, -1) == 1) {
        search_attempt_free(&s->att);
        engines_outcome_free(&s->out);
        free(s);
    }
}

static void state_ref(search_state* st) { apx_atomic_add_long(&st->refs, 1); }

static void state_unref(search_state* st) {
    if (apx_atomic_add_long(&st->refs, -1) == 1) {
        for (size_t i = 0; i < st->n; i++) slot_unref(st->slots[i]);
        free(st->slots);
        apx_cond_destroy(&st->cv);
        apx_mutex_destroy(&st->mu);
        free(st);
    }
}

typedef struct thread_arg {
    search_state* st;
    search_slot* slot;
    apx_str engine;
    apx_str query;
    int budget_ms;
} thread_arg;

static void* thread_fn(void* p) {
    thread_arg* arg = (thread_arg*)p;
    int64_t t0 = util_steady_ms();
    engines_outcome out;
    engines_outcome_init(&out);
    engines_search(&out, apx_cstr(&arg->engine), apx_cstr(&arg->query), arg->budget_ms);

    apx_mutex_lock(&arg->st->mu);
    arg->slot->att.elapsed_ms = util_steady_ms() - t0;
    arg->slot->att.results = engines_outcome_count(&out);
    apx_str_assign(&arg->slot->att.engine_info, apx_cstr(&out.engine_info), out.engine_info.len);
    apx_str_assign(&arg->slot->att.reason, apx_cstr(&out.error), out.error.len);
    if (out.timeout) apx_str_assign_c(&arg->slot->att.reason, "timeout");
    else if (out.blocked) apx_str_assign_c(&arg->slot->att.reason, "blocked (captcha/rate limit)");
    arg->slot->att.ok = out.ok && engines_outcome_count(&out) > 0;
    if (arg->slot->att.ok) {
        engines_outcome_free(&arg->slot->out);
        arg->slot->out = out;
        out = (engines_outcome){0};
    }
    arg->slot->seq = arg->st->done_seq++;
    arg->slot->done = true;
    apx_cond_signal_all(&arg->st->cv);
    apx_mutex_unlock(&arg->st->mu);

    search_state* st = arg->st;
    search_slot* slot = arg->slot;
    apx_str_free(&arg->engine);
    apx_str_free(&arg->query);
    free(arg);
    state_unref(st);
    slot_unref(slot);
    return NULL;
}

static void launch_engine(search_state* st, const char* engine, int tier, const char* query,
                          int budget_ms) {
    search_slot* slot = (search_slot*)calloc(1, sizeof *slot);
    if (!slot) apx_oom();
    search_attempt_init(&slot->att);
    engines_outcome_init(&slot->out);
    apx_str_assign_c(&slot->att.engine, engine);
    slot->att.tier = tier;
    slot->launched_ms = util_steady_ms();
    slot->refs = 1;

    apx_mutex_lock(&st->mu);
    if (st->n == st->cap) {
        st->cap = st->cap ? st->cap * 2 : 16;
        st->slots = (search_slot**)realloc(st->slots, st->cap * sizeof(search_slot*));
        if (!st->slots) apx_oom();
    }
    st->slots[st->n++] = slot;
    apx_mutex_unlock(&st->mu);

    thread_arg* arg = (thread_arg*)calloc(1, sizeof *arg);
    if (!arg) apx_oom();
    arg->st = st;
    arg->slot = slot;
    apx_str_assign_c(&arg->engine, engine);
    apx_str_assign_c(&arg->query, query);
    arg->budget_ms = budget_ms;
    state_ref(st);
    slot_ref(slot);

    pthread_t th;
    if (pthread_create(&th, NULL, thread_fn, arg) != 0) {
        apx_mutex_lock(&st->mu);
        apx_str_assign_c(&slot->att.reason, "thread spawn failed");
        slot->seq = st->done_seq++;
        slot->done = true;
        apx_cond_signal_all(&st->cv);
        apx_mutex_unlock(&st->mu);
        apx_str_free(&arg->engine);
        apx_str_free(&arg->query);
        free(arg);
        state_unref(st);
        slot_unref(slot);
    } else {
        pthread_detach(th);
    }
}

static bool engine_in_flight(const search_state* st, size_t cycle_begin, const char* engine) {
    for (size_t i = cycle_begin; i < st->n; i++) {
        const search_slot* s = st->slots[i];
        if (!s->done && strcmp(apx_cstr(&s->att.engine), engine) == 0) return true;
    }
    return false;
}

static search_slot* first_usable(const search_state* st, size_t cycle_begin) {
    search_slot* best = NULL;
    for (size_t i = cycle_begin; i < st->n; i++) {
        search_slot* s = st->slots[i];
        if (!s->done || !s->att.ok) continue;
        if (!best || s->seq < best->seq) best = s;
    }
    return best;
}

static bool none_in_flight(const search_state* st, size_t cycle_begin) {
    for (size_t i = cycle_begin; i < st->n; i++)
        if (!st->slots[i]->done) return false;
    return true;
}

static void harvest(search_state* st, search_result* res) {
    apx_mutex_lock(&st->mu);
    int64_t now = util_steady_ms();
    for (size_t i = 0; i < st->n; i++) {
        search_slot* s = st->slots[i];
        search_attempt a;
        search_attempt_copy(&a, &s->att);
        if (!s->done) {
            apx_str_assign_c(&a.reason, "abandoned (still in flight)");
            a.elapsed_ms = now - s->launched_ms;
        }
        if (res->attempts_n == res->attempts_cap) {
            res->attempts_cap = res->attempts_cap ? res->attempts_cap * 2 : 16;
            res->attempts =
                (search_attempt*)realloc(res->attempts, res->attempts_cap * sizeof(search_attempt));
            if (!res->attempts) apx_oom();
        }
        res->attempts[res->attempts_n++] = a;
    }
    apx_mutex_unlock(&st->mu);
}

void search_run(search_result* res, const char* query, int tier_timeout_ms, int max_cycles) {
    search_result_init(res);
    int64_t start = util_steady_ms();
    size_t n_tiers = 0;
    const search_tier_info* table = search_tiers(&n_tiers);
    size_t n_windows = 0;
    const int* windows = search_tier_windows(&n_windows);
    if (tier_timeout_ms <= 0) tier_timeout_ms = 1000;
    if (max_cycles < 1) max_cycles = 1;

    int64_t cycle_budget = 0;
    for (size_t w = 0; w < n_windows; w++) cycle_budget += (int64_t)windows[w] * tier_timeout_ms;

    search_state* st = (search_state*)calloc(1, sizeof *st);
    if (!st) apx_oom();
    apx_mutex_init(&st->mu);
    apx_cond_init(&st->cv);
    st->refs = 1;

    for (int cycle = 0; cycle < max_cycles; cycle++) {
        size_t cycle_begin = st->n;
        int64_t cycle_start = util_steady_ms();

        for (size_t tier = 0; tier < n_tiers; tier++) {
            for (size_t e = 0; e < table[tier].n; e++) {
                const char* engine = table[tier].engines[e];
                bool skip = false;
                apx_mutex_lock(&st->mu);
                skip = tier > 0 && engine_in_flight(st, cycle_begin, engine);
                apx_mutex_unlock(&st->mu);
                if (skip) continue;
                int64_t left = cycle_start + cycle_budget - util_steady_ms();
                int64_t budget = left < 1 ? 1 : left;
                if (budget > 60000) budget = 60000;
                launch_engine(st, engine, (int)tier + 1, query, (int)budget);
            }

            int64_t window_end = cycle_start;
            for (size_t k = 0; k <= tier; k++)
                window_end += (int64_t)windows[k] * tier_timeout_ms;

            search_slot* winner = NULL;
            bool last_tier = tier + 1 == n_tiers;
            apx_mutex_lock(&st->mu);
            for (;;) {
                winner = first_usable(st, cycle_begin);
                if (winner) break;
                if (last_tier && none_in_flight(st, cycle_begin)) break;
                int64_t left = window_end - util_steady_ms();
                if (left <= 0) break;
                uint32_t slice = left > 100 ? 100 : (uint32_t)left;
                apx_cond_wait_ms(&st->cv, &st->mu, slice);
            }
            apx_mutex_unlock(&st->mu);

            if (winner) {
                res->ok = true;
                apx_str_assign(&res->engine, apx_cstr(&winner->att.engine),
                               winner->att.engine.len);
                res->tier = winner->att.tier;
                res->web = winner->out.web;
                res->web_n = winner->out.web_n;
                res->web_cap = winner->out.web_cap;
                winner->out.web = NULL;
                winner->out.web_n = winner->out.web_cap = 0;
                search_dedupe_web(&res->web, &res->web_n);
                res->total_elapsed_ms = util_steady_ms() - start;
                harvest(st, res);
                state_unref(st);
                return;
            }
        }
    }

    apx_str_assign_c(&res->error, "all tiers failed after ");
    apx_str_append_int(&res->error, max_cycles);
    apx_str_append_c(&res->error, " cycle(s)");
    res->total_elapsed_ms = util_steady_ms() - start;
    harvest(st, res);
    state_unref(st);
}