// source/search.c
// Implementation of Search for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#include "search.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#include "engines.h"
#include "url.h"

// one in-flight engine attempt, shared between the state array and its
// worker thread; freed by whichever drops the last reference
typedef struct search_slot {
    search_attempt att;   // engine id, tier and outcome stats
    engines_outcome out;  // parsed results, only filled on success
    int64_t launched_ms;  // steady clock stamp at launch
    uint64_t seq;         // completion order, lowest seq wins the race
    bool done;            // set under st->mu when the attempt ends
    volatile long refs;   // atomic refcount: state array + worker
} search_slot;

// shared race state: every field except refs is guarded by mu; waiters
// sleep on cv and are woken under the same lock whenever a slot completes
typedef struct search_state {
    apx_mutex mu;         // guards slots, n, done_seq and slot fields
    apx_cond cv;          // signalled when a slot flips to done
    uint64_t done_seq;    // monotonic completion counter
    search_slot** slots;  // every launched slot, in launch order
    size_t n, cap;        // used and allocated slot counts
    volatile long refs;   // atomic refcount: main flow + workers
} search_state;

// take a reference on a slot; refs is atomic because the state teardown
// and the worker threads release it without holding the mutex
static void slot_ref(search_slot* s) { apx_atomic_add_long(&s->refs, 1); }

// drop a slot reference; the last unref frees the slot. the state array and
// the worker each hold one reference, so either may be the final owner and
// the atomic decrement alone decides that, without any lock held
static void slot_unref(search_slot* s) {
    if (apx_atomic_add_long(&s->refs, -1) == 1) {  // we dropped the last reference
        search_attempt_free(&s->att);                  // release attempt strings
        engines_outcome_free(&s->out);                 // release result array
        free(s);                                       // free the slot itself
    }
}

// take a reference on the shared state; atomic for the same reason as slots
static void state_ref(search_state* st) { apx_atomic_add_long(&st->refs, 1); }

// drop a state reference; the last unref tears everything down. the main
// flow and every worker hold one reference each, so the state outlives any
// single thread and is freed only after all of them are done
static void state_unref(search_state* st) {
    if (apx_atomic_add_long(&st->refs, -1) == 1) {                // we dropped the last reference
        for (size_t i = 0; i < st->n; i++) slot_unref(st->slots[i]);  // drop each slot ref
        free(st->slots);                                              // free the slot pointer array
        apx_cond_destroy(&st->cv);  // destroy the completion condvar
        apx_mutex_destroy(&st->mu);                                   // destroy the state mutex
        free(st);                                                     // free the state itself
    }
}

// per-thread launch arguments, owned and freed by the worker itself
typedef struct thread_arg {
    search_state* st;   // shared race state, worker holds a ref
    search_slot* slot;  // target slot, worker holds a ref
    apx_str engine;     // engine id copied for the thread
    apx_str query;      // query text copied for the thread
    engines_kind kind;  // which kind of search this attempt runs
    int budget_ms;      // per-attempt time budget in ms
} thread_arg;

// worker body for one engine attempt: run the fetch outside any lock,
// then take mu to publish the outcome and wake the waiter, and finally drop
// the references borrowed at launch. the slot itself is never freed here;
// the unref decides, so the state array may keep inspecting it afterwards
static void* thread_fn(void* p) {
    thread_arg* arg = (thread_arg*)p;
    int64_t t0 = util_steady_ms();  // attempt start in steady ms
    engines_outcome out;
    engines_outcome_init(&out);
    engines_search(&out, apx_cstr(&arg->engine), arg->kind, apx_cstr(&arg->query),
                   arg->budget_ms);

    // everything until the unlock runs under mu so the waiter observes the
    // done flag and the payload together, never half-published
    apx_mutex_lock(&arg->st->mu);
    arg->slot->att.elapsed_ms = util_steady_ms() - t0;     // measured fetch duration
    arg->slot->att.results = engines_outcome_count(&out);  // parsed result count
    apx_str_assign(&arg->slot->att.engine_info, apx_cstr(&out.engine_info), out.engine_info.len);
    apx_str_assign(&arg->slot->att.reason, apx_cstr(&out.error), out.error.len);
    // prefer the specific reasons over the generic error text
    if (out.timeout) apx_str_assign_c(&arg->slot->att.reason, "timeout");
    else if (out.blocked) apx_str_assign_c(&arg->slot->att.reason, "blocked (captcha/rate limit)");
    arg->slot->att.ok = out.ok && engines_outcome_count(&out) > 0;  // ok needs real results
    if (arg->slot->att.ok) {
        engines_outcome_free(&arg->slot->out);  // drop any previous payload
        arg->slot->out = out;                   // move ownership into the slot
        out = (engines_outcome){0};             // leave the stack copy empty
    }
    arg->slot->seq = arg->st->done_seq++;  // stamp completion order
    arg->slot->done = true;                // visible to the waiter only under mu
    apx_cond_signal_all(&arg->st->cv);     // wake the harvesting waiter
    apx_mutex_unlock(&arg->st->mu);

    // the thread is detached and never joined: free the args and release
    // the two launch-time references; whichever unref is last owns freeing
    search_state* st = arg->st;     // save before freeing arg
    search_slot* slot = arg->slot;  // save before freeing arg
    apx_str_free(&arg->engine);
    apx_str_free(&arg->query);
    free(arg);
    state_unref(st);   // drop the worker's state reference
    slot_unref(slot);  // drop the worker's slot reference
    return NULL;
}

// launch one engine attempt on a detached thread. the slot is registered
// in the state array under the lock before the thread starts, so harvest
// can account for it even if the thread never completes; the thread and
// the state each take a reference so the slot lives until both are done
static void launch_engine(search_state* st, const char* engine, int tier, const char* query,
                          int budget_ms, engines_kind kind) {
    search_slot* slot = (search_slot*)calloc(1, sizeof *slot);
    if (!slot) apx_oom();  // abort on allocation failure
    search_attempt_init(&slot->att);
    engines_outcome_init(&slot->out);
    apx_str_assign_c(&slot->att.engine, engine);
    slot->att.tier = tier;
    slot->launched_ms = util_steady_ms();  // used to time abandoned attempts
    slot->refs = 1;                        // the state array's own reference

    apx_mutex_lock(&st->mu);
    if (st->n == st->cap) {
        st->cap = st->cap ? st->cap * 2 : 16;  // grow the slot array
        st->slots = (search_slot**)realloc(st->slots, st->cap * sizeof(search_slot*));
        if (!st->slots) apx_oom();
    }
    st->slots[st->n++] = slot;  // register before the thread can complete
    apx_mutex_unlock(&st->mu);

    thread_arg* arg = (thread_arg*)calloc(1, sizeof *arg);
    if (!arg) apx_oom();
    arg->st = st;
    arg->slot = slot;
    apx_str_assign_c(&arg->engine, engine);  // copied so the thread owns it
    apx_str_assign_c(&arg->query, query);    // copied so the thread owns it
    arg->kind = kind;                        // which kind this attempt runs
    arg->budget_ms = budget_ms;
    state_ref(st);   // handed to the worker thread
    slot_ref(slot);  // handed to the worker thread

    pthread_t th;
    if (pthread_create(&th, NULL, thread_fn, arg) != 0) {
        // spawn failed: mark the slot done under the lock exactly like the
        // worker would, so the waiter wakes and harvest reports the failure,
        // then undo the references and args the thread would have released
        apx_mutex_lock(&st->mu);
        apx_str_assign_c(&slot->att.reason, "thread spawn failed");
        slot->seq = st->done_seq++;
        slot->done = true;
        apx_cond_signal_all(&st->cv);  // wake the waiter
        apx_mutex_unlock(&st->mu);
        apx_str_free(&arg->engine);
        apx_str_free(&arg->query);
        free(arg);
        state_unref(st);   // undo the worker's references
        slot_unref(slot);  // undo the worker's references
    } else {
        pthread_detach(th);  // never joined, the worker reaps itself
    }
}

// true when this engine already has an unfinished attempt in the cycle;
// callers must hold st->mu
static bool engine_in_flight(const search_state* st, size_t cycle_begin, const char* engine) {
    for (size_t i = cycle_begin; i < st->n; i++) {
        const search_slot* s = st->slots[i];
        if (!s->done && strcmp(apx_cstr(&s->att.engine), engine) == 0) return true;  // running dup
    }
    return false;
}

// find the successful slot of this cycle with the lowest completion seq,
// or null when no usable answer exists yet; callers must hold st->mu
static search_slot* first_usable(const search_state* st, size_t cycle_begin) {
    search_slot* best = NULL;
    for (size_t i = cycle_begin; i < st->n; i++) {
        search_slot* s = st->slots[i];
        if (!s->done || !s->att.ok) continue;       // skip unfinished and failed
        if (!best || s->seq < best->seq) best = s;  // keep the earliest finisher
    }
    return best;
}

// true when every slot of this cycle has finished; callers must hold st->mu
static bool none_in_flight(const search_state* st, size_t cycle_begin) {
    for (size_t i = cycle_begin; i < st->n; i++)
        if (!st->slots[i]->done) return false;  // still running
    return true;
}

// copy every attempt into the result for the fallback trace; slots still
// running are reported as abandoned with the time spent up to now
static void harvest(search_state* st, search_result* res) {
    apx_mutex_lock(&st->mu);
    int64_t now = util_steady_ms();
    for (size_t i = 0; i < st->n; i++) {
        search_slot* s = st->slots[i];
        search_attempt a;
        search_attempt_copy(&a, &s->att);
        if (!s->done) {  // never finished before the race ended
            apx_str_assign_c(&a.reason, "abandoned (still in flight)");
            a.elapsed_ms = now - s->launched_ms;  // charge the time it got
        }
        if (res->attempts_n == res->attempts_cap) {
            res->attempts_cap = res->attempts_cap ? res->attempts_cap * 2 : 16;  // grow the array
            res->attempts =
                (search_attempt*)realloc(res->attempts, res->attempts_cap * sizeof(search_attempt));
            if (!res->attempts) apx_oom();
        }
        res->attempts[res->attempts_n++] = a;  // append the attempt record
    }
    apx_mutex_unlock(&st->mu);
}

// run the tiered engine race for one query: fire every engine of a tier
// in parallel, wait one window for a usable answer, and fall back tier by
// tier (then cycle back to tier 1) until an engine wins or cycles run out
void search_run(search_result* res, engines_kind kind, const char* query, int tier_timeout_ms,
                int max_cycles) {
    search_result_init(res);
    res->kind = kind;                          // the result reports its kind
    int64_t start = util_steady_ms();  // total clock starts now
    size_t n_tiers = 0;
    // images race over the image tier table, videos over the video tier
    // table: only engines with the matching flow
    const search_tier_info* table;
    if (kind == ENGINES_IMAGES)
        table = search_image_tiers(&n_tiers);
    else if (kind == ENGINES_VIDEOS)
        table = search_video_tiers(&n_tiers);
    else
        table = search_tiers(&n_tiers);
    size_t n_windows = 0;
    const int* windows = search_tier_windows(&n_windows);  // windows in units
    if (tier_timeout_ms <= 0) tier_timeout_ms = 1000;      // sane default unit
    if (max_cycles < 1) max_cycles = 1;                    // at least one pass over the tiers

    int64_t cycle_budget = 0;
    // whole-cycle budget: the sum of all tier windows, so a cycle cannot
    // run forever even if every engine hangs
    for (size_t w = 0; w < n_windows; w++) cycle_budget += (int64_t)windows[w] * tier_timeout_ms;

    search_state* st = (search_state*)calloc(1, sizeof *st);
    if (!st) apx_oom();
    apx_mutex_init(&st->mu);
    apx_cond_init(&st->cv);
    st->refs = 1;  // the main flow's reference

    for (int cycle = 0; cycle < max_cycles; cycle++) {
        size_t cycle_begin = st->n;              // first slot index of this cycle
        int64_t cycle_start = util_steady_ms();  // cycle clock starts now

        for (size_t tier = 0; tier < n_tiers; tier++) {
            for (size_t e = 0; e < table[tier].n; e++) {
                const char* engine = table[tier].engines[e];
                bool skip = false;
                apx_mutex_lock(&st->mu);
                // tier 1 is always fired; later tiers skip an engine that
                // is still running from this cycle so the race stays fair
                skip = tier > 0 && engine_in_flight(st, cycle_begin, engine);
                apx_mutex_unlock(&st->mu);
                if (skip) continue;
                int64_t left = cycle_start + cycle_budget - util_steady_ms();  // budget left
                int64_t budget = left < 1 ? 1 : left;  // always at least 1 ms
                if (budget > 60000) budget = 60000;                            // cap at one minute
                launch_engine(st, engine, (int)tier + 1, query, (int)budget, kind);
            }

            // window end: the cumulative tier windows since cycle start
            int64_t window_end = cycle_start;
            for (size_t k = 0; k <= tier; k++)
                window_end += (int64_t)windows[k] * tier_timeout_ms;

            search_slot* winner = NULL;
            bool last_tier = tier + 1 == n_tiers;  // no fallback past the last tier
            apx_mutex_lock(&st->mu);
            // wait until a usable answer appears, the window expires, or (on
            // the last tier only) every attempt of the cycle has finished.
            // cv is signalled only under mu when a slot flips to done, so no
            // completion can slip by between the check and the wait
            for (;;) {
                winner = first_usable(st, cycle_begin);
                if (winner) break;  // an engine answered with results
                if (last_tier && none_in_flight(st, cycle_begin)) break;  // all done, none ok
                int64_t left = window_end - util_steady_ms();             // ms until window end
                if (left <= 0) break;                                     // window expired
                uint32_t slice = left > 100 ? 100 : (uint32_t)left;       // wake to re-check often
                apx_cond_wait_ms(&st->cv, &st->mu, slice);
            }
            apx_mutex_unlock(&st->mu);

            if (winner) {
                res->ok = true;  // the race produced results
                apx_str_assign(&res->engine, apx_cstr(&winner->att.engine),
                               winner->att.engine.len);
                res->tier = winner->att.tier;
                // steal the winner's result arrays wholesale and zero the
                // slot so its later unref will not free them a second time
                res->web = winner->out.web;
                res->web_n = winner->out.web_n;
                res->web_cap = winner->out.web_cap;
                winner->out.web = NULL;  // ownership moved to the result
                winner->out.web_n = winner->out.web_cap = 0;
                res->images = winner->out.images;
                res->images_n = winner->out.images_n;
                res->images_cap = winner->out.images_cap;
                winner->out.images = NULL;  // ownership moved to the result
                winner->out.images_n = winner->out.images_cap = 0;
                res->videos = winner->out.videos;
                res->videos_n = winner->out.videos_n;
                res->videos_cap = winner->out.videos_cap;
                winner->out.videos = NULL;  // ownership moved to the result
                winner->out.videos_n = winner->out.videos_cap = 0;
                if (kind == ENGINES_IMAGES)
                    search_dedupe_images(&res->images, &res->images_n);  // dedupe media urls
                else if (kind == ENGINES_VIDEOS)
                    search_dedupe_videos(&res->videos, &res->videos_n);  // dedupe video urls
                else
                    search_dedupe_web(&res->web, &res->web_n);  // drop duplicate urls
                res->total_elapsed_ms = util_steady_ms() - start;
                harvest(st, res);  // record every attempt of the race
                state_unref(st);   // drop the main flow's reference
                return;
            }
        }
    }

    // every tier of every cycle failed: report the total effort
    apx_str_assign_c(&res->error, "all tiers failed after ");
    apx_str_append_int(&res->error, max_cycles);
    apx_str_append_c(&res->error, " cycle(s)");
    res->total_elapsed_ms = util_steady_ms() - start;
    harvest(st, res);  // record every attempt of the race
    state_unref(st);   // drop the main flow's reference
}