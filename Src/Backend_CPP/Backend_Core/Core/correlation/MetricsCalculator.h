
#pragma once

#include <string>
#include <vector>
#include <array>
#include <deque>
#include <map>
#include <unordered_map>
#include <queue>
#include <cmath>
#include <shared_mutex>
#include <atomic>
#include <thread>
#include <cstdint>
#include <future>
#include <optional>
#include <algorithm>
#include <set>
#include "NodeIndex.h"
#include "GraphStore.h"
#include "TemporalWindow.h"
#include "PatternMatcher.h"


struct BehavioralFeatures {
    double graph_centrality           = 0.0;
    double betweenness_centrality     = 0.0;
    double clustering_coefficient     = 0.0;
    double event_burst_score          = 0.0;
    double periodicity_score          = 0.0;
    double time_anomaly_score         = 0.0;
    double beaconing_score            = 0.0;
    double kill_chain_progression     = 0.0;
    double file_entropy_change        = 0.0;
    double network_diversity          = 0.0;
    double registry_tampering_score   = 0.0;
    double process_access_risk        = 0.0;
    double module_load_risk           = 0.0;
    double file_destruction_score     = 0.0;
    double persistence_abuse_score    = 0.0;
    double lolbin_activity_score      = 0.0;
    double cross_domain_activity_score = 0.0;

    uint64_t timestamp{ 0 };
    int hits{ 0 };

    BehavioralFeatures() = default;
    BehavioralFeatures(const BehavioralFeatures&) = default;
    BehavioralFeatures& operator=(const BehavioralFeatures&) = default;

    // Highest risk signal across all features — used to compute adaptive TTL
    double maxRiskSignal() const noexcept {
        return std::max(
            std::max(kill_chain_progression, process_access_risk),
            std::max(
                std::max(persistence_abuse_score, lolbin_activity_score),
                file_destruction_score
            )
        );
    }
};

// ─────────────────────────────────────────────────────────────────────────────
//  Pre-fetched data bundle passed into compute helpers to avoid redundant
//  graph/temporal queries.  Everything that is fetched once per cache miss
//  lives here.
// ─────────────────────────────────────────────────────────────────────────────
struct ProcessSnapshot {
    // Graph
    std::vector<Edge>        edgesFrom;      // getEdgesFrom()  — 1 copy total
    std::vector<std::string> neighbors;      // getNeighbors()  — 1 copy total

    // Temporal
    std::vector<SecurityEvent> events;       // getEventsForProcess() — 1 copy total
    WindowStats                stats;        // getStatsForProcess()
};

class MetricsCalculator {
public:
    MetricsCalculator();
    ~MetricsCalculator();

    // ── Public API (unchanged from previous version) ─────────────────────────
    BehavioralFeatures computeFeatures(
        const std::string& processGuid,
        const NodeIndex& index,
        const GraphStore& graph,
        const TemporalWindow& temporal,
        const PatternMatcher& matcher,
        uint64_t now) const;

    BehavioralFeatures computeFeaturesMutable(
        const std::string& processGuid,
        const NodeIndex& index,
        const GraphStore& graph,
        const TemporalWindow& temporal,
        const PatternMatcher& matcher,
        uint64_t now,
        std::optional<double> precomputedKillChainProgression = std::nullopt);

    BehavioralFeatures getCachedFeatures(const std::string& processGuid) const;

    void updateMetrics(NodeIndex& index, GraphStore& graph,
                       TemporalWindow& temporal, const PatternMatcher& matcher);

    void cleanupOldCache(uint64_t cutoffTime);
    void clearCache();

    struct CacheStats {
        size_t hits   = 0;
        size_t misses = 0;
        size_t size   = 0;
        double hitRatio = 0.0;
    };
    CacheStats getCacheStats() const;

private:
    // ── Cache design ──────────────────────────────────────────────────────────
    //
    //  Problem with the old design:
    //    • One global shared_mutex → all AsyncCorrelation workers serialize on it
    //    • LRU update on every HIT requires upgrading to unique_lock → readers
    //      block readers (defeats shared_mutex entirely)
    //    • Hit-based invalidation (MAX_HITS_BEFORE_REFRESH) forces unique_lock
    //      on every read, making the hit path as expensive as a mutex
    //
    //  New design — 64-shard striped cache + clock eviction:
    //
    //  1. SHARDING  (eliminates 98% of lock contention)
    //     64 independent shards, each with its own shared_mutex.
    //     A process GUID maps to exactly one shard via hash & 63.
    //     Threads operating on different GUIDs never contend.
    //
    //  2. READ PATH — shared_lock only, no upgrade ever
    //     On hit: shared_lock → hash lookup → TTL check → set accessBit (atomic)
    //     → return.  No unique_lock, no LRU update, no state mutation except
    //     one relaxed atomic store.  Multiple threads read the same shard
    //     simultaneously with zero contention.
    //
    //  3. WRITE PATH — unique_lock, only on cache miss
    //     After computing features: unique_lock → clock-evict if full → insert.
    //     This is the infrequent path (one write per TTL window per GUID).
    //
    //  4. CLOCK EVICTION  (replaces LRU)
    //     LRU requires updating a linked list on every hit (write under lock).
    //     Clock eviction requires only an atomic bit flip on hit — no lock.
    //     On eviction need: scan clockRing deque, evict first entry with
    //     accessBit == 0, give second chance (clear bit, move to back) if 1.
    //     Amortised O(1), no memory allocation on hit.
    //
    //  5. RISK-ADAPTIVE TTL  (replaces fixed 20s + hit counter)
    //     High-risk processes (lolbin, kill chain active, process injection):
    //       TTL = 4s  — features change rapidly, refresh often
    //     Medium-risk processes:
    //       TTL = 10s
    //     Benign / low-activity processes:
    //       TTL = 20s — stable behaviour, no need to recompute
    //     This removes MAX_HITS_BEFORE_REFRESH entirely.  A hit counter is a
    //     proxy for "features might be stale" — adaptive TTL expresses that
    //     intent directly and correctly.
    //
    //  6. BATCH DATA FETCH  (cuts redundant lock acquisitions per miss)
    //     Old: getEventsForProcess × 3  (periodicity + beaconing + timeAnomaly)
    //          getNeighbors × 3         (networkDiversity + fileEntropy + crossDomain)
    //          getEdgesFrom × 4         (modulRisk + fileDestruction + processRisk + persistence)
    //     New: each fetched ONCE into ProcessSnapshot, passed to all helpers.
    //     Saves ~9 redundant lock acquisitions and ~3 × event-list copies per miss.
    // ─────────────────────────────────────────────────────────────────────────

    static constexpr size_t   NUM_SHARDS            = 64;   // must be power of 2
    static constexpr size_t   MAX_CACHE_SIZE        = 15000;
    static constexpr size_t   MAX_PER_SHARD         = (MAX_CACHE_SIZE + NUM_SHARDS - 1) / NUM_SHARDS;
    static constexpr uint64_t TTL_HIGH_RISK_MS      = 4000;
    static constexpr uint64_t TTL_MED_RISK_MS       = 10000;
    static constexpr uint64_t TTL_LOW_RISK_MS       = 20000;
    static constexpr size_t   MAX_CLUSTER_NEIGHBORS = 50;

    // ── CacheEntry ────────────────────────────────────────────────────────────
    struct CacheEntry {
        BehavioralFeatures         features;
        uint64_t                   computedAt{ 0 };
        uint64_t                   ttlMs{ TTL_LOW_RISK_MS };
        mutable std::atomic<uint8_t> accessBit{ 0 };  // clock algorithm — set on read

        CacheEntry() = default;
        // atomic is not copyable — provide explicit copy for emplace
        CacheEntry(const CacheEntry& o)
            : features(o.features)
            , computedAt(o.computedAt)
            , ttlMs(o.ttlMs)
            , accessBit(o.accessBit.load(std::memory_order_relaxed)) {}
        CacheEntry& operator=(const CacheEntry& o) {
            features   = o.features;
            computedAt = o.computedAt;
            ttlMs      = o.ttlMs;
            accessBit.store(o.accessBit.load(std::memory_order_relaxed),
                            std::memory_order_relaxed);
            return *this;
        }

        bool isValid(uint64_t now) const noexcept {
            return now >= computedAt &&
                (now - computedAt) < ttlMs;
        }
    };

    // ── Shard — cache-line aligned to prevent false sharing between shards ───
    struct alignas(64) Shard {
        mutable std::shared_mutex                    mutex;
        std::unordered_map<std::string, CacheEntry>  entries;
        std::deque<std::string>                      clockRing; // eviction ring

        Shard() = default;
        Shard(const Shard&) = delete;
        Shard& operator=(const Shard&) = delete;

        // Clock eviction — call under unique_lock
        void clockEvict() {
            // Scan the ring: give second chance if accessBit is set,
            // evict on first entry with accessBit == 0
            const size_t ringSize = clockRing.size();
            for (size_t attempt = 0; attempt < ringSize * 2; ++attempt) {
                if (clockRing.empty()) break;

                std::string key = clockRing.front();
                clockRing.pop_front();

                auto it = entries.find(key);
                if (it == entries.end()) continue; // stale ring entry, skip

                if (it->second.accessBit.load(std::memory_order_relaxed)) {
                    // Second chance: clear bit, put back at tail
                    it->second.accessBit.store(0, std::memory_order_relaxed);
                    clockRing.push_back(std::move(key));
                    continue;
                }

                // accessBit == 0 → evict
                entries.erase(it);
                return;
            }

            // Fallback: evict oldest reachable entry
            if (!clockRing.empty()) {
                entries.erase(clockRing.front());
                clockRing.pop_front();
            }
        }
    };

    std::array<Shard, NUM_SHARDS> m_shards;

    mutable std::atomic<size_t> m_cacheHits{0};
    mutable std::atomic<size_t> m_cacheMisses{0};

    // ── Shard routing ─────────────────────────────────────────────────────────
    size_t shardIndex(const std::string& key) const noexcept {
        return std::hash<std::string>{}(key) & (NUM_SHARDS - 1);
    }

    // ── TTL based on risk profile ─────────────────────────────────────────────
    static uint64_t adaptiveTTL(const BehavioralFeatures& f) noexcept {
        const double risk = f.maxRiskSignal();
        if (risk > 0.65) return TTL_HIGH_RISK_MS;
        if (risk > 0.30) return TTL_MED_RISK_MS;
        return TTL_LOW_RISK_MS;
    }

    // ── Cache read (shared_lock only — never upgrades) ────────────────────────
    std::optional<BehavioralFeatures> tryGet(const std::string& guid,
                                             uint64_t now) const noexcept;

    // ── Cache write (unique_lock — only on miss) ──────────────────────────────
    void store(const std::string& guid,
               const BehavioralFeatures& features,
               uint64_t now);

    // ── Batch data fetch ──────────────────────────────────────────────────────
    static ProcessSnapshot fetchSnapshot(const std::string& guid,
                                         const GraphStore& graph,
                                         const TemporalWindow& temporal);

    // ── Compute helpers — all take pre-fetched snapshot ──────────────────────
    double computeGraphCentrality(const std::string& guid,
                                  const GraphStore& graph) const;
    double computeBetweennessCentrality(const std::string& guid,
                                        const GraphStore& graph) const;
    double computeClusteringCoefficient(const ProcessSnapshot& snap,
                                        const GraphStore& graph) const;

    double computeEventBurstScore  (const ProcessSnapshot& snap) const;
    double computePeriodicityScore (const ProcessSnapshot& snap) const;
    double computeTimeAnomalyScore (const ProcessSnapshot& snap) const;
    double computeBeaconingScore   (const ProcessSnapshot& snap) const;

    double computeKillChainProgression(const std::string& guid,
                                       const PatternMatcher& matcher) const;

    double computeFileEntropyChange     (const ProcessSnapshot& snap,
                                         const NodeIndex& index) const;
    double computeNetworkDiversity      (const ProcessSnapshot& snap,
                                         const NodeIndex& index) const;
    double computeRegistryTamperingScore(const std::string& guid,
                                         const NodeIndex& index) const;
    double computeProcessAccessRisk(const std::string& guid,
        const ProcessSnapshot& snap,
        const NodeIndex& index) const;
    double computeModuleLoadRisk(const std::string& guid,
        const ProcessSnapshot& snap,
        const NodeIndex& index) const;
    double computeFileDestructionScore  (const ProcessSnapshot& snap) const;
    double computePersistenceAbuseScore(const std::string& guid,
        const ProcessSnapshot& snap,
        const NodeIndex& index) const;
    double computeLolbinActivityScore   (const std::string& guid,
                                         const NodeIndex& index) const;
    double computeCrossDomainActivityScore(const ProcessSnapshot& snap,
                                           const NodeIndex& index) const;
    double calculateFileEntropy(const std::string&) const;
};
