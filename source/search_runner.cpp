#include "search_runner.h"

#include <algorithm>

namespace search_runner {

void Runner::start(const std::string& query, int tierTimeoutMs, int maxCycles, int limit,
                   int64_t nowMs) {
    if (tierTimeoutMs <= 0) tierTimeoutMs = 1000;
    if (maxCycles < 1) maxCycles = 1;

    backend_->clearTimers();
    timerArmed_ = false;
    query_ = query;
    tierTimeoutMs_ = tierTimeoutMs;
    maxCycles_ = maxCycles;
    limit_ = limit;
    slots_.clear();
    startMs_ = nowMs;
    cycleBudget_ = 0;
    for (int w : search::tierWindows()) cycleBudget_ += (int64_t)w * tierTimeoutMs_;
    cycle_ = 0;
    tier_ = 0;
    cycleBegin_ = 0;
    cycleStart_ = nowMs;
    doneSeq_ = 0;
    phase_ = Phase::Running;

    launchTier(tier_, nowMs);
}

void Runner::launchTier(size_t tier, int64_t nowMs) {
    const auto& table = search::tiers();
    for (const std::string& engine : table[tier]) {
        bool skip = tier > 0 && engineInFlight(cycleBegin_, engine);
        if (skip) continue;
        int64_t left = cycleStart_ + cycleBudget_ - nowMs;
        int budget = (int)std::min<int64_t>(std::max<int64_t>(1, left), 60000);

        Slot s;
        s.id = nextAttemptId_++;
        s.att.engine = engine;
        s.att.tier = (int)tier + 1;
        s.launchedMs = nowMs;
        slots_.push_back(std::move(s));
        backend_->spawnAttempt(slots_.back().id, engine, (int)tier + 1, query_, budget);
    }

    int64_t windowEnd = cycleStart_;
    for (size_t k = 0; k <= tier; k++)
        windowEnd += (int64_t)search::tierWindows()[k] * tierTimeoutMs_;
    windowEnd_ = windowEnd;
    timerId_++;
    timerArmed_ = true;
    backend_->setTimer(timerId_, windowEnd - nowMs);
}

bool Runner::engineInFlight(size_t cycleBegin, const std::string& engine) const {
    for (size_t i = cycleBegin; i < slots_.size(); i++) {
        if (!slots_[i].done && slots_[i].att.engine == engine) return true;
    }
    return false;
}

Runner::Slot* Runner::firstUsable(size_t cycleBegin) {
    Slot* best = nullptr;
    for (size_t i = cycleBegin; i < slots_.size(); i++) {
        Slot& s = slots_[i];
        if (!s.done || !s.att.ok) continue;
        if (!best || s.seq < best->seq) best = &s;
    }
    return best;
}

bool Runner::noneInFlight(size_t cycleBegin) const {
    for (size_t i = cycleBegin; i < slots_.size(); i++)
        if (!slots_[i].done) return false;
    return true;
}

void Runner::onAttemptDone(int attemptId, const engines::Outcome& out, int64_t elapsedMs,
                           int64_t nowMs) {
    if (phase_ != Phase::Running) return;
    Slot* s = findSlot(attemptId);
    if (!s || s->done) return;

    s->att.elapsedMs = elapsedMs;
    s->att.results = out.count();
    s->att.engineInfo = out.engineInfo;
    s->att.reason = out.error;
    if (out.timeout) s->att.reason = "timeout";
    else if (out.blocked) s->att.reason = "blocked (captcha/rate limit)";
    s->att.ok = out.ok && out.count() > 0;
    if (s->att.ok) s->out = out;
    s->seq = doneSeq_++;
    s->done = true;

    backend_->attemptProgress(search::attemptJson(s->att));

    if (Slot* winner = firstUsable(cycleBegin_)) {
        finalize(winner, nowMs);
        return;
    }
    checkAdvance(nowMs);
}

void Runner::onTimer(int timerId, int64_t nowMs) {
    if (phase_ != Phase::Running) return;
    if (!timerArmed_ || timerId != timerId_) return;
    timerArmed_ = false;

    if (Slot* winner = firstUsable(cycleBegin_)) {
        finalize(winner, nowMs);
        return;
    }
    checkAdvance(nowMs);
}

void Runner::checkAdvance(int64_t nowMs) {
    if (phase_ != Phase::Running) return;

    const auto& table = search::tiers();
    bool lastTier = tier_ + 1 == table.size();
    if (lastTier && noneInFlight(cycleBegin_)) {
        tier_++;
    } else if (nowMs < windowEnd_) {
        return;
    } else {
        tier_++;
    }

    if (tier_ >= table.size()) {
        cycle_++;
        if (cycle_ >= (size_t)maxCycles_) {
            finalizeFailure(nowMs);
            return;
        }
        cycleBegin_ = slots_.size();
        cycleStart_ = nowMs;
        tier_ = 0;
    }
    launchTier(tier_, nowMs);
}

void Runner::finalize(Slot* winner, int64_t nowMs) {
    search::SearchResult res;
    res.ok = true;
    res.engine = winner->att.engine;
    res.tier = winner->att.tier;
    res.web = std::move(winner->out.web);
    search::dedupeWeb(res.web);
    res.totalElapsedMs = nowMs - startMs_;
    harvest(res, nowMs);
    finish();
    backend_->emitResult(search::resultJson(query_, res, limit_, true));
}

void Runner::finalizeFailure(int64_t nowMs) {
    search::SearchResult res;
    res.error = "all tiers failed after " + std::to_string(maxCycles_) + " cycle(s)";
    res.totalElapsedMs = nowMs - startMs_;
    harvest(res, nowMs);
    finish();
    backend_->emitResult(search::resultJson(query_, res, limit_, true));
}

void Runner::finish() {
    phase_ = Phase::Done;
    if (timerArmed_) {
        timerArmed_ = false;
        backend_->clearTimers();
    }
}

void Runner::harvest(search::SearchResult& res, int64_t nowMs) {
    for (const auto& s : slots_) {
        search::Attempt a = s.att;
        if (!s.done) {
            a.reason = "abandoned (still in flight)";
            a.elapsedMs = nowMs - s.launchedMs;
        }
        res.attempts.push_back(std::move(a));
    }
}

void Runner::cancel(int64_t nowMs) {
    (void)nowMs;
    if (phase_ != Phase::Running) return;
    phase_ = Phase::Idle;
    if (timerArmed_) {
        timerArmed_ = false;
        backend_->clearTimers();
    }
}

Runner::Slot* Runner::findSlot(int attemptId) {
    for (auto& s : slots_)
        if (s.id == attemptId) return &s;
    return nullptr;
}

}