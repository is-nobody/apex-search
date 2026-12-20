#include "search.h"

#include "engines.h"
#include "url.h"
#include "util.h"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <thread>

namespace search {

namespace {

struct Slot {
    Attempt att;
    engines::Outcome out;
    int64_t launchedMs = 0;
    uint64_t seq = 0;
    bool done = false;
};

struct State {
    std::mutex mu;
    std::condition_variable cv;
    uint64_t doneSeq = 0;
    std::vector<std::shared_ptr<Slot>> slots;
};

void launchEngine(const std::shared_ptr<State>& st, const std::string& engine, int tier,
                  const std::string& query, int budgetMs) {
    auto slot = std::make_shared<Slot>();
    slot->att.engine = engine;
    slot->att.tier = tier;
    slot->launchedMs = util::steadyMs();
    {
        std::lock_guard<std::mutex> lk(st->mu);
        st->slots.push_back(slot);
    }
    std::thread([st, slot, engine, tier, query, budgetMs] {
        int64_t t0 = util::steadyMs();
        engines::Outcome out = engines::search(engine, query, budgetMs);
        std::lock_guard<std::mutex> lk(st->mu);
        slot->att.elapsedMs = util::steadyMs() - t0;
        slot->att.results = out.count();
        slot->att.engineInfo = out.engineInfo;
        slot->att.reason = out.error;
        if (out.timeout) slot->att.reason = "timeout";
        else if (out.blocked) slot->att.reason = "blocked (captcha/rate limit)";
        slot->att.ok = out.ok && out.count() > 0;
        if (slot->att.ok) slot->out = std::move(out);
        slot->seq = st->doneSeq++;
        slot->done = true;
        st->cv.notify_all();
    }).detach();
}

bool engineInFlight(const State& st, size_t cycleBegin, const std::string& engine) {
    for (size_t i = cycleBegin; i < st.slots.size(); i++) {
        const auto& s = st.slots[i];
        if (!s->done && s->att.engine == engine) return true;
    }
    return false;
}

std::shared_ptr<Slot> firstUsable(const State& st, size_t cycleBegin) {
    std::shared_ptr<Slot> best;
    for (size_t i = cycleBegin; i < st.slots.size(); i++) {
        const auto& s = st.slots[i];
        if (!s->done || !s->att.ok) continue;
        if (!best || s->seq < best->seq) best = s;
    }
    return best;
}

bool noneInFlight(const State& st, size_t cycleBegin) {
    for (size_t i = cycleBegin; i < st.slots.size(); i++)
        if (!st.slots[i]->done) return false;
    return true;
}

void harvest(State& st, SearchResult& res) {
    std::lock_guard<std::mutex> lk(st.mu);
    int64_t now = util::steadyMs();
    for (const auto& s : st.slots) {
        Attempt a = s->att;
        if (!s->done) {
            a.reason = "abandoned (still in flight)";
            a.elapsedMs = now - s->launchedMs;
        }
        res.attempts.push_back(std::move(a));
    }
}

}

SearchResult run(const std::string& query, int tierTimeoutMs, int maxCycles) {
    SearchResult res;
    int64_t start = util::steadyMs();
    const auto& table = tiers();
    const auto& windows = tierWindows();
    if (tierTimeoutMs <= 0) tierTimeoutMs = 1000;
    if (maxCycles < 1) maxCycles = 1;

    int64_t cycleBudget = 0;
    for (int w : windows) cycleBudget += (int64_t)w * tierTimeoutMs;

    auto st = std::make_shared<State>();
    for (int cycle = 0; cycle < maxCycles; cycle++) {
        size_t cycleBegin = st->slots.size();
        int64_t cycleStart = util::steadyMs();

        for (size_t tier = 0; tier < table.size(); tier++) {
            for (const std::string& engine : table[tier]) {
                bool skip = false;
                {
                    std::lock_guard<std::mutex> lk(st->mu);
                    skip = tier > 0 && engineInFlight(*st, cycleBegin, engine);
                }
                if (skip) continue;
                int64_t left = cycleStart + cycleBudget - util::steadyMs();
                int budget = (int)std::min<int64_t>(std::max<int64_t>(1, left), 60000);
                launchEngine(st, engine, (int)tier + 1, query, budget);
            }

            int64_t windowEnd = cycleStart;
            for (size_t k = 0; k <= tier; k++)
                windowEnd += (int64_t)windows[k] * tierTimeoutMs;

            std::shared_ptr<Slot> winner;
            bool lastTier = tier + 1 == table.size();
            {
                std::unique_lock<std::mutex> lk(st->mu);
                while (true) {
                    winner = firstUsable(*st, cycleBegin);
                    if (winner) break;
                    if (lastTier && noneInFlight(*st, cycleBegin)) break;
                    int64_t left = windowEnd - util::steadyMs();
                    if (left <= 0) break;
                    st->cv.wait_for(lk, std::chrono::milliseconds(left));
                }
            }
            if (winner) {
                res.ok = true;
                res.engine = winner->att.engine;
                res.tier = winner->att.tier;
                res.web = std::move(winner->out.web);
                dedupeWeb(res.web);
                res.totalElapsedMs = util::steadyMs() - start;
                harvest(*st, res);
                return res;
            }
        }
    }

    res.error = "all tiers failed after " + std::to_string(maxCycles) + " cycle(s)";
    res.totalElapsedMs = util::steadyMs() - start;
    harvest(*st, res);
    return res;
}

}