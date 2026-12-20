#ifndef APEX_SEARCH_RUNNER_H
#define APEX_SEARCH_RUNNER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "engines.h"
#include "search.h"
#include "util.h"

typedef struct search_runner_backend {
    void* userdata;
    void (*spawn_attempt)(void* ud, int attempt_id, const char* engine, int tier,
                          const char* query, int budget_ms);
    void (*set_timer)(void* ud, int timer_id, int64_t delay_ms);
    void (*clear_timers)(void* ud);
    void (*emit_result)(void* ud, const char* json);
    void (*attempt_progress)(void* ud, const char* json);
} search_runner_backend;

typedef enum runner_phase {
    RUNNER_IDLE = 0,
    RUNNER_RUNNING,
    RUNNER_DONE
} runner_phase;

typedef struct runner_slot {
    int id;
    search_attempt att;
    engines_outcome out;
    int64_t launched_ms;
    uint64_t seq;
    bool done;
} runner_slot;

struct search_runner {
    search_runner_backend* backend;
    runner_slot* slots;
    size_t slots_n, slots_cap;
    apx_str query;
    int tier_timeout_ms;
    int max_cycles;
    int limit;
    int64_t start_ms;
    int64_t cycle_budget;
    size_t cycle;
    size_t tier;
    size_t cycle_begin;
    int64_t cycle_start;
    int64_t window_end;
    int timer_id;
    int next_attempt_id;
    uint64_t done_seq;
    bool timer_armed;
    runner_phase phase;
};

typedef struct search_runner search_runner;

void search_runner_init(search_runner* r, search_runner_backend* backend);
void search_runner_free(search_runner* r);

void search_runner_start(search_runner* r, const char* query, int tier_timeout_ms, int max_cycles,
                         int limit, int64_t now_ms);

void search_runner_on_attempt_done(search_runner* r, int attempt_id, const engines_outcome* out,
                                   int64_t elapsed_ms, int64_t now_ms);

void search_runner_on_timer(search_runner* r, int timer_id, int64_t now_ms);

void search_runner_cancel(search_runner* r, int64_t now_ms);

bool search_runner_active(const search_runner* r);

#endif