// source/search_runner.h
// Implementation of Search Runner for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#ifndef SINTER_SEARCH_RUNNER_H
#define SINTER_SEARCH_RUNNER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "engines.h"
#include "search.h"
#include "util.h"

// host callbacks the runner drives a search with; js or native code fills
// this vtable, the runner itself never blocks or spawns threads
typedef struct search_runner_backend {
    void* userdata;  // opaque context passed to every callback
    void (*spawn_attempt)(void* ud, int attempt_id, const char* engine, int tier,
                          const char* query, int budget_ms,
                          engines_kind kind);   // start one engine attempt
    void (*set_timer)(void* ud, int timer_id, int64_t delay_ms);  // arm the window timer
    void (*clear_timers)(void* ud);                               // drop every armed timer
    void (*emit_result)(void* ud, const char* json);              // deliver the final json
    void (*attempt_progress)(void* ud, const char* json);         // stream one attempt
} search_runner_backend;

// lifecycle phases of the runner state machine
typedef enum runner_phase {
    RUNNER_IDLE = 0,  // no search in progress
    RUNNER_RUNNING,   // a search is mid-race
    RUNNER_DONE       // final result was emitted
} runner_phase;

// one engine attempt tracked by the runner, identified by its id
typedef struct runner_slot {
    int id;               // unique attempt id handed to spawn_attempt
    search_attempt att;   // engine id, tier and outcome stats
    engines_outcome out;  // results, only populated on success
    int64_t launched_ms;  // steady clock stamp at launch
    uint64_t seq;         // completion order, lowest seq wins
    bool done;            // set when the attempt callback arrived
} runner_slot;

// the non-blocking tiered race driver: a state machine over slots, tiers
// and retry cycles, driven entirely by backend callbacks
struct search_runner {
    search_runner_backend* backend;  // host callback vtable
    runner_slot* slots;              // attempt records, grows on demand
    size_t slots_n, slots_cap;       // used and allocated slot counts
    apx_str query;                   // current query text
    engines_kind kind;               // web, image or video search kind
    int tier_timeout_ms;             // window unit in milliseconds
    int max_cycles;                  // tier-cycle retries before giving up
    int limit;                       // max results serialized to json
    int64_t start_ms;                // steady clock stamp of the search start
    int64_t cycle_budget;            // sum of all tier windows for one cycle
    size_t cycle;                    // current retry cycle, zero-based
    size_t tier;                     // current tier being fired, zero-based
    size_t cycle_begin;              // first slot index of the current cycle
    int64_t cycle_start;             // steady clock stamp of the cycle start
    int64_t window_end;              // absolute end of the current tier window
    int timer_id;                    // current timer token, guards stale callbacks
    int next_attempt_id;             // monotonically increasing attempt ids
    uint64_t done_seq;               // completion counter for race ordering
    bool timer_armed;                // true while a window timer is pending
    runner_phase phase;              // current lifecycle phase
};

typedef struct search_runner search_runner;

// initialize the runner with the host backend and defaults
void search_runner_init(search_runner* r, search_runner_backend* backend);
// free all slot storage and reset the runner to idle
void search_runner_free(search_runner* r);

// begin a new search: resets state and fires tier 1 through the backend
void search_runner_start(search_runner* r, engines_kind kind, const char* query,
                         int tier_timeout_ms, int max_cycles, int limit, int64_t now_ms);

// deliver a finished attempt outcome from the backend
void search_runner_on_attempt_done(search_runner* r, int attempt_id, const engines_outcome* out,
                                   int64_t elapsed_ms, int64_t now_ms);

// deliver an armed timer tick from the backend
void search_runner_on_timer(search_runner* r, int timer_id, int64_t now_ms);

// abort a running search without emitting a result
void search_runner_cancel(search_runner* r, int64_t now_ms);

// true while a search is in progress
bool search_runner_active(const search_runner* r);

#endif