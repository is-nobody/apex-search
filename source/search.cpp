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

const std::vector<std::vector<std::string>>& tiers() {
    // Three engines per tier, fired simultaneously. Tier 3 re-issues mojeek
    // (the most scraping-tolerant engine) as a long-window retry; the retry is
    // skipped while the tier-2 request is still in flight.
    static const std::vector<std::vector<std::string>> tiers = {
        {"brave", "duckduckgo", "startpage"},
        {"mojeek", "ecosia", "yahoo"},
        {"google", "bing", "mojeek"},
    };
    return tiers;
}

const std::vector<int>& tierWindows() {
    // Wave window lengths in units of the tier timeout: tiers 1 and 2 each
    // wait one unit before the next tier fires; tier 3 waits five units
    // before the sequence cycles back to tier 1.
    static const std::vector<int> windows = {1, 1, 5};
    return windows;
}

namespace {

void dedupeWeb(std::vector<engines::WebResult>& v) {
    std::vector<engines::WebResult> out;
    std::vector<std::string> seen;
    for (auto& r : v) {
        std::string key = url::canonicalKey(r.url);
        if (key.empty() || std::find(seen.begin(), seen.end(), key) != seen.end()) continue;
        seen.push_back(key);
        out.push_back(std::move(r));
    }
    v.swap(out);
}

void dedupeImages(std::vector<engines::ImageResult>& v) {
    std::vector<engines::ImageResult> out;
    std::vector<std::string> seen;
    for (auto& r : v) {
        std::string key = url::canonicalKey(r.imageUrl.empty() ? r.thumbUrl : r.imageUrl);
        if (key.empty() || std::find(seen.begin(), seen.end(), key) != seen.end()) continue;
        seen.push_back(key);
        out.push_back(std::move(r));
    }
    v.swap(out);
}

void dedupeVideos(std::vector<engines::VideoResult>& v) {
    std::vector<engines::VideoResult> out;
    std::vector<std::string> seen;
    for (auto& r : v) {
        std::string key = url::canonicalKey(r.pageUrl);
        if (key.empty() || std::find(seen.begin(), seen.end(), key) != seen.end()) continue;
        seen.push_back(key);
        out.push_back(std::move(r));
    }
    v.swap(out);
}

// One in-flight engine request. Only its worker thread writes to it (under
// State::mu); once done=true the slot is immutable. Held via shared_ptr so a
// straggler that outlives run() never touches freed memory.
struct Slot {
    Attempt att;
    engines::Outcome out;  // valid only when att.ok
    int64_t launchedMs = 0;
    uint64_t seq = 0;  // completion order, assigned under State::mu
    bool done = false;
};

// Shared between run() and the detached engine workers of one invocation.
struct State {
    std::mutex mu;
    std::condition_variable cv;
    uint64_t doneSeq = 0;  // guarded by mu
    std::vector<std::shared_ptr<Slot>> slots;  // in launch order
};

void launchEngine(const std::shared_ptr<State>& st, const std::string& engine, int tier,
                  const std::string& query, engines::Section section, int budgetMs) {
    auto slot = std::make_shared<Slot>();
    slot->att.engine = engine;
    slot->att.tier = tier;
    slot->launchedMs = util::steadyMs();
    {
        std::lock_guard<std::mutex> lk(st->mu);
        st->slots.push_back(slot);
    }
    // Detached: on early return the straggler keeps running (its late answer
    // is simply never harvested) but stays safe — it only touches State/Slot
    // kept alive by shared_ptr and the thread-safe globals.
    std::thread([st, slot, engine, tier, query, section, budgetMs] {
        int64_t t0 = util::steadyMs();
        engines::Outcome out = engines::search(engine, section, query, budgetMs);
        std::lock_guard<std::mutex> lk(st->mu);
        slot->att.elapsedMs = util::steadyMs() - t0;
        slot->att.results = out.count();
        slot->att.engineInfo = out.engineInfo;
        slot->att.reason = out.error;
        if (out.timeout) slot->att.reason = "timeout";
        else if (out.blocked) slot->att.reason = "blocked (captcha/rate limit)";
        slot->att.ok = out.ok && out.count() > 0;
        if (slot->att.ok) slot->out = std::move(out);
        slot->seq = st->doneSeq++;  // records who answered first
        slot->done = true;
        st->cv.notify_all();
    }).detach();
}

// The helpers below read st.slots and slot fields; they must be called with
// st.mu held (workers mutate slot fields only under the same mutex).

bool engineInFlight(const State& st, size_t cycleBegin, const std::string& engine) {
    for (size_t i = cycleBegin; i < st.slots.size(); i++) {
        const auto& s = st.slots[i];
        if (!s->done && s->att.engine == engine) return true;
    }
    return false;
}

// The first usable response of the current cycle (smallest completion seq), or
// nullptr. Whichever engine answers first wins — regardless of tier.
std::shared_ptr<Slot> firstUsable(const State& st, size_t cycleBegin) {
    std::shared_ptr<Slot> best;
    for (size_t i = cycleBegin; i < st.slots.size(); i++) {
        const auto& s = st.slots[i];
        if (!s->done || !s->att.ok) continue;
        if (!best || s->seq < best->seq) best = s;
    }
    return best;
}

// True when nothing is still in flight in the current cycle: nothing can win
// anymore, so the cycle can restart (or end) without idling.
bool noneInFlight(const State& st, size_t cycleBegin) {
    for (size_t i = cycleBegin; i < st.slots.size(); i++)
        if (!st.slots[i]->done) return false;
    return true;
}

// Snapshot every attempt (launch order) into res.attempts; requests still in
// flight at return time are reported as abandoned.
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

}  // namespace

SearchResult run(const std::string& query, engines::Section section, int tierTimeoutMs,
                 int maxCycles) {
    SearchResult res;
    int64_t start = util::steadyMs();
    const auto& table = tiers();
    const auto& windows = tierWindows();
    if (tierTimeoutMs <= 0) tierTimeoutMs = 1000;
    if (maxCycles < 1) maxCycles = 1;

    // Total length of one tier cycle: 1 unit + 1 unit + 5 units.
    int64_t cycleBudget = 0;
    for (int w : windows) cycleBudget += (int64_t)w * tierTimeoutMs;

    auto st = std::make_shared<State>();
    for (int cycle = 0; cycle < maxCycles; cycle++) {
        // Only attempts from the current cycle are eligible; stragglers from
        // earlier cycles may still be writing into their slots, but a fresh
        // cycle means fresh requests.
        size_t cycleBegin = st->slots.size();
        int64_t cycleStart = util::steadyMs();

        for (size_t tier = 0; tier < table.size(); tier++) {
            // Fire this tier's engines simultaneously. Each request gets the
            // rest of the cycle as its budget: a straggler that lands in a
            // later window is a legitimate first responder too.
            for (const std::string& engine : table[tier]) {
                bool skip = false;
                {
                    std::lock_guard<std::mutex> lk(st->mu);
                    skip = tier > 0 && engineInFlight(*st, cycleBegin, engine);
                }
                if (skip) continue;  // same engine already in flight this cycle
                int64_t left = cycleStart + cycleBudget - util::steadyMs();
                int budget = (int)std::min<int64_t>(std::max<int64_t>(1, left), 60000);
                launchEngine(st, engine, (int)tier + 1, query, section, budget);
            }

            // End of this tier's exclusive window, relative to cycle start.
            int64_t windowEnd = cycleStart;
            for (size_t k = 0; k <= tier; k++)
                windowEnd += (int64_t)windows[k] * tierTimeoutMs;

            std::shared_ptr<Slot> winner;
            bool lastTier = tier + 1 == table.size();
            {
                std::unique_lock<std::mutex> lk(st->mu);
                while (true) {
                    // First usable response wins, the moment it lands. No
                    // tier preference, no holding the window: speed first.
                    winner = firstUsable(*st, cycleBegin);
                    if (winner) break;
                    // Last tier and every request of this cycle already
                    // completed (all failed/timed out): nothing can answer
                    // anymore, so loop back to tier 1 now instead of idling
                    // to the window end. Earlier tiers never fire early —
                    // the strict 1s/1s stagger is what keeps this from
                    // degenerating into querying all 9 engines at once.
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
                res.images = std::move(winner->out.images);
                res.videos = std::move(winner->out.videos);
                dedupeWeb(res.web);
                dedupeImages(res.images);
                dedupeVideos(res.videos);
                res.totalElapsedMs = util::steadyMs() - start;
                harvest(*st, res);
                return res;
            }
            // No usable response yet: the next tier fires at its scheduled
            // window end (strict stagger); after the last tier the cycle
            // loops back to tier 1.
        }
    }

    res.error = "all tiers failed after " + std::to_string(maxCycles) + " cycle(s)";
    res.totalElapsedMs = util::steadyMs() - start;
    harvest(*st, res);
    return res;
}

}
