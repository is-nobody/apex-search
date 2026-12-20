#pragma once

#include "engines.h"
#include "search.h"

#include <cstdint>
#include <string>
#include <vector>

namespace search_runner {

struct Backend {
    virtual void spawnAttempt(int attemptId, const std::string& engine, int tier,
                              const std::string& query, int budgetMs) = 0;
    virtual void setTimer(int timerId, int64_t delayMs) = 0;
    virtual void clearTimers() = 0;
    virtual void emitResult(const std::string& json) = 0;
    virtual void attemptProgress(const std::string& json) { (void)json; }
    virtual ~Backend() = default;
};

class Runner {
public:
    explicit Runner(Backend* backend) : backend_(backend) {}

    void start(const std::string& query, int tierTimeoutMs, int maxCycles, int limit,
               int64_t nowMs);

    void onAttemptDone(int attemptId, const engines::Outcome& out, int64_t elapsedMs,
                       int64_t nowMs);

    void onTimer(int timerId, int64_t nowMs);

    void cancel(int64_t nowMs);

    bool active() const { return phase_ == Phase::Running; }

private:
    struct Slot {
        int id = 0;
        search::Attempt att;
        engines::Outcome out;
        int64_t launchedMs = 0;
        uint64_t seq = 0;
        bool done = false;
    };

    void launchTier(size_t tier, int64_t nowMs);
    bool engineInFlight(size_t cycleBegin, const std::string& engine) const;
    Slot* firstUsable(size_t cycleBegin);
    bool noneInFlight(size_t cycleBegin) const;
    Slot* findSlot(int attemptId);
    void finalize(Slot* winner, int64_t nowMs);
    void finalizeFailure(int64_t nowMs);
    void harvest(search::SearchResult& res, int64_t nowMs);
    void checkAdvance(int64_t nowMs);
    void finish();

    Backend* backend_;
    std::vector<Slot> slots_;
    std::string query_;
    int tierTimeoutMs_ = 1000;
    int maxCycles_ = 3;
    int limit_ = 20;
    int64_t startMs_ = 0;
    int64_t cycleBudget_ = 0;
    size_t cycle_ = 0;
    size_t tier_ = 0;
    size_t cycleBegin_ = 0;
    int64_t cycleStart_ = 0;
    int64_t windowEnd_ = 0;
    int timerId_ = 0;
    int nextAttemptId_ = 1;
    uint64_t doneSeq_ = 0;
    bool timerArmed_ = false;

    enum class Phase { Idle, Running, Done };
    Phase phase_ = Phase::Idle;
};

}