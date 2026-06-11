#include "MetricsCalculator.h"
#include <set>
#include <algorithm>
#include <numeric>
#include <limits>
#include <random>
#include <queue>
#include <iostream>

// ─────────────────────────────────────────────────────────────────────────────
//  Anonymous helpers (unchanged from original)
// ─────────────────────────────────────────────────────────────────────────────
namespace {

    std::string ToLowerCopy(std::string s) {
        std::transform(s.begin(), s.end(), s.begin(),
            [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return s;
    }

    bool HasTag(const NodeIndex& index, const std::string& guid, const std::string& tag) {
        auto tags = index.getTags(guid);
        return std::find(tags.begin(), tags.end(), tag) != tags.end();
    }

    bool EndsWithInsensitive(const std::string& value, const std::string& suffix) {
        const std::string lv = ToLowerCopy(value);
        const std::string ls = ToLowerCopy(suffix);
        return lv.size() >= ls.size() &&
            lv.compare(lv.size() - ls.size(), ls.size(), ls) == 0;
    }

} // namespace

// ─────────────────────────────────────────────────────────────────────────────
//  Ctor / Dtor
// ─────────────────────────────────────────────────────────────────────────────
MetricsCalculator::MetricsCalculator() = default;
MetricsCalculator::~MetricsCalculator() { clearCache(); }

// ─────────────────────────────────────────────────────────────────────────────
//  Cache: READ — shared_lock only, never upgrades to unique
//
//  Critical design point: accessBit is set with a RELAXED atomic store.
//  This is intentional.  The bit is only a hint for the clock eviction
//  algorithm — a missed store (e.g., two threads race to set it) has no
//  correctness consequence, only a slightly suboptimal eviction choice.
//  Using relaxed avoids the memory fence that a stronger order would impose
//  on the read hot path.
// ─────────────────────────────────────────────────────────────────────────────
std::optional<BehavioralFeatures>
MetricsCalculator::tryGet(const std::string& guid, uint64_t now) const noexcept {
    const size_t idx = shardIndex(guid);
    auto& shard = m_shards[idx];

    std::shared_lock<std::shared_mutex> lock(shard.mutex);

    auto it = shard.entries.find(guid);
    if (it == shard.entries.end())         return std::nullopt;
    if (!it->second.isValid(now))          return std::nullopt;

    // Mark as recently used for clock eviction — atomic, no lock upgrade
    it->second.accessBit.store(1, std::memory_order_relaxed);
    m_cacheHits.fetch_add(1, std::memory_order_relaxed);
    return it->second.features;
}

// ─────────────────────────────────────────────────────────────────────────────
//  Cache: WRITE — unique_lock, only executed on a cache miss
// ─────────────────────────────────────────────────────────────────────────────
void MetricsCalculator::store(const std::string& guid,
    const BehavioralFeatures& features,
    uint64_t now) {
    const size_t idx = shardIndex(guid);
    auto& shard = m_shards[idx];

    std::unique_lock<std::shared_mutex> lock(shard.mutex);

    // Evict if the shard is full
    if (shard.entries.size() >= MAX_PER_SHARD)
        shard.clockEvict();

    CacheEntry entry;
    entry.features = features;
    entry.computedAt = now;
    entry.ttlMs = adaptiveTTL(features);   // risk-adaptive TTL
    entry.accessBit.store(1, std::memory_order_relaxed);

    bool isNew = (shard.entries.find(guid) == shard.entries.end());
    shard.entries[guid] = std::move(entry);

    // Only add to clock ring on first insertion
    // (re-insertion of same guid reuses existing ring slot)
    if (isNew)
        shard.clockRing.push_back(guid);
}

// ─────────────────────────────────────────────────────────────────────────────
//  Batch data fetch
//
//  Fetches all expensive data (graph edges, neighbors, temporal events) ONCE
//  per cache miss and bundles them into a ProcessSnapshot.
//
//  Old code: getEventsForProcess × 3, getNeighbors × 3, getEdgesFrom × 4
//  New code: each called exactly once regardless of how many compute helpers
//            use them.  Reduces lock acquisitions from ~10 to 3 per miss.
// ─────────────────────────────────────────────────────────────────────────────
ProcessSnapshot MetricsCalculator::fetchSnapshot(const std::string& guid,
    const GraphStore& graph,
    const TemporalWindow& temporal) {
    ProcessSnapshot snap;
    snap.edgesFrom = graph.getEdgesFrom(guid);
    snap.neighbors = graph.getNeighbors(guid);
    snap.events = temporal.getEventsForProcess(guid);
    snap.stats = temporal.getStatsForProcess(guid);
    return snap;
}

// ─────────────────────────────────────────────────────────────────────────────
//  computeFeatures  (const — read-only cache path, returns empty on miss)
// ─────────────────────────────────────────────────────────────────────────────
BehavioralFeatures MetricsCalculator::computeFeatures(
    const std::string& processGuid,
    const NodeIndex&, const GraphStore&,
    const TemporalWindow&, const PatternMatcher&,
    uint64_t now) const
{
    if (auto hit = tryGet(processGuid, now); hit.has_value())
        return *hit;
    return BehavioralFeatures{};
}

// ─────────────────────────────────────────────────────────────────────────────
//  computeFeaturesMutable  — the main hot path
//
//  Called only when runDetectionForEvent() returns at least one hit.
//  Typical rate: 5–15 calls/sec on an active system.
//
//  Flow:
//    1. tryGet()  — shared_lock read, returns immediately on hit
//    2. fetchSnapshot()  — batch fetch all graph/temporal data (3 lock acq.)
//    3. compute all 17 feature scores from the snapshot
//    4. store()  — unique_lock write, clock-evict if needed
// ─────────────────────────────────────────────────────────────────────────────
BehavioralFeatures MetricsCalculator::computeFeaturesMutable(
    const std::string& processGuid,
    const NodeIndex& index,
    const GraphStore& graph,
    const TemporalWindow& temporal,
    const PatternMatcher& matcher,
    uint64_t now,
    std::optional<double> precomputedKillChainProgression)
{
    // ── 1. Cache hit — shared_lock, no unique_lock, no LRU update ────────────
    if (auto hit = tryGet(processGuid, now); hit.has_value()) {
        BehavioralFeatures cached = *hit;
        if (precomputedKillChainProgression.has_value()) {
            cached.kill_chain_progression =
                std::max(cached.kill_chain_progression, *precomputedKillChainProgression);
        }
        return cached;
    }

    m_cacheMisses.fetch_add(1, std::memory_order_relaxed);

    // ── 2. Batch data fetch — pay for graph/temporal locks exactly once ───────
    const ProcessSnapshot snap = fetchSnapshot(processGuid, graph, temporal);

    // ── 3. Compute all features from the pre-fetched snapshot ─────────────────
    BehavioralFeatures f;
    f.timestamp = now;

    // Graph topology — uses graph directly (BFS requires live queries)
    f.graph_centrality = computeGraphCentrality(processGuid, graph);
    f.betweenness_centrality = computeBetweennessCentrality(processGuid, graph);
    f.clustering_coefficient = computeClusteringCoefficient(snap, graph);

    // Temporal — all use snap.events / snap.stats (fetched once above)
    f.event_burst_score = computeEventBurstScore(snap);
    f.periodicity_score = computePeriodicityScore(snap);
    f.time_anomaly_score = computeTimeAnomalyScore(snap);
    f.beaconing_score = computeBeaconingScore(snap);

    // Kill chain — PatternMatcher internal state
    f.kill_chain_progression = precomputedKillChainProgression.value_or(
        computeKillChainProgression(processGuid, matcher));

    // Graph-topology features — use snap.neighbors / snap.edgesFrom
    f.file_entropy_change = computeFileEntropyChange(snap, index);
    f.network_diversity = computeNetworkDiversity(snap, index);
    f.registry_tampering_score = computeRegistryTamperingScore(processGuid, index);
    f.process_access_risk = computeProcessAccessRisk(processGuid, snap, index);
    f.module_load_risk = computeModuleLoadRisk(processGuid, snap, index);
    f.file_destruction_score = computeFileDestructionScore(snap);
    f.persistence_abuse_score = computePersistenceAbuseScore(processGuid, snap, index);
    f.lolbin_activity_score = computeLolbinActivityScore(processGuid, index);
    f.cross_domain_activity_score = computeCrossDomainActivityScore(snap, index);

    // ── 4. Store in cache with risk-adaptive TTL ──────────────────────────────
    store(processGuid, f, now);

    return f;
}

// ─────────────────────────────────────────────────────────────────────────────
//  getCachedFeatures — best-effort read, returns empty on miss (no compute)
// ─────────────────────────────────────────────────────────────────────────────
BehavioralFeatures MetricsCalculator::getCachedFeatures(
    const std::string& processGuid) const
{
    const size_t idx = shardIndex(processGuid);
    auto& shard = m_shards[idx];
    std::shared_lock<std::shared_mutex> lock(shard.mutex);
    auto it = shard.entries.find(processGuid);
    if (it != shard.entries.end()) return it->second.features;
    return BehavioralFeatures{};
}

// ─────────────────────────────────────────────────────────────────────────────
//  updateMetrics  — offline batch refresh called from management thread
//
//  Old problems:
//    1. Called computeFeaturesMutable on ALL graph nodes including files,
//       registry keys, network IPs — none of which have behavioral features.
//       On a system with 15,000 graph nodes, 14,800 of those calls were
//       computing betweenness centrality for a registry key path. Wasted.
//    2. Sequential — no parallelism even though features are independent
//       per process GUID.
//    3. Re-computed even if cache entry is still valid.
//
//  New approach:
//    1. Only process PROCESS-type nodes (uses findNodesByType)
//    2. Skip nodes whose cache entry is still valid (respect TTL)
//    3. Parallel computation across process nodes using std::async
//    4. After computing, write metrics into NodeIndex for IPC/dashboard
// ─────────────────────────────────────────────────────────────────────────────
void MetricsCalculator::updateMetrics(NodeIndex& index,
    GraphStore& graph,
    TemporalWindow& temporal,
    const PatternMatcher& matcher)
{
    // Only PROCESS nodes have meaningful behavioral features
    const auto processNodes = index.findNodesByType(NodeType::PROCESS);
    if (processNodes.empty()) return;

    const uint64_t now = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());

    // Partition: nodes needing refresh vs. nodes with valid cache
    std::vector<std::string> toRefresh;
    toRefresh.reserve(processNodes.size());

    for (const auto& node : processNodes) {
        const size_t si = shardIndex(node.id);
        auto& shard = m_shards[si];
        std::shared_lock lock(shard.mutex);
        auto it = shard.entries.find(node.id);
        // Skip if cache is still valid — features haven't expired
        if (it != shard.entries.end() && it->second.isValid(now))
            continue;
        toRefresh.push_back(node.id);
    }

    if (toRefresh.empty()) return;

    // Parallel refresh — each GUID is independent
    const unsigned int nThreads = std::max(1u,
        std::min(std::thread::hardware_concurrency(),
            static_cast<unsigned int>(toRefresh.size())));

    const size_t chunkSize = (toRefresh.size() + nThreads - 1) / nThreads;
    std::vector<std::future<void>> workers;
    workers.reserve(nThreads);

    for (unsigned int t = 0; t < nThreads; ++t) {
        const size_t start = t * chunkSize;
        const size_t end = std::min(start + chunkSize, toRefresh.size());
        if (start >= end) break;

        workers.push_back(std::async(std::launch::async,
            [&, start, end, now]() {
                for (size_t i = start; i < end; ++i) {
                    const std::string& nodeId = toRefresh[i];

                    // Full recompute — this node's cache has expired
                    auto f = computeFeaturesMutable(nodeId, index, graph,
                        temporal, matcher, now);

                    const double global_score = std::min(1.0,
                        0.10 * f.graph_centrality +
                        0.10 * f.betweenness_centrality +
                        0.06 * f.clustering_coefficient +
                        0.08 * f.event_burst_score +
                        0.08 * f.periodicity_score +
                        0.06 * f.time_anomaly_score +
                        0.08 * f.beaconing_score +
                        0.14 * f.kill_chain_progression +
                        0.05 * f.file_entropy_change +
                        0.05 * f.network_diversity +
                        0.08 * f.registry_tampering_score +
                        0.12 * f.process_access_risk +
                        0.08 * f.module_load_risk +
                        0.08 * f.file_destruction_score +
                        0.10 * f.persistence_abuse_score +
                        0.10 * f.lolbin_activity_score +
                        0.08 * f.cross_domain_activity_score);

                    // Push to NodeIndex for IPC/dashboard consumption
                    index.setMetric(nodeId, "behavioral_score", global_score);
                    index.setMetric(nodeId, "graph_centrality", f.graph_centrality);
                    index.setMetric(nodeId, "betweenness_centrality", f.betweenness_centrality);
                    index.setMetric(nodeId, "clustering_coefficient", f.clustering_coefficient);
                    index.setMetric(nodeId, "event_burst_score", f.event_burst_score);
                    index.setMetric(nodeId, "periodicity_score", f.periodicity_score);
                    index.setMetric(nodeId, "time_anomaly_score", f.time_anomaly_score);
                    index.setMetric(nodeId, "beaconing_score", f.beaconing_score);
                    index.setMetric(nodeId, "kill_chain_progression", f.kill_chain_progression);
                    index.setMetric(nodeId, "file_entropy_change", f.file_entropy_change);
                    index.setMetric(nodeId, "network_diversity", f.network_diversity);
                    index.setMetric(nodeId, "registry_tampering_score", f.registry_tampering_score);
                    index.setMetric(nodeId, "process_access_risk", f.process_access_risk);
                    index.setMetric(nodeId, "module_load_risk", f.module_load_risk);
                    index.setMetric(nodeId, "file_destruction_score", f.file_destruction_score);
                    index.setMetric(nodeId, "persistence_abuse_score", f.persistence_abuse_score);
                    index.setMetric(nodeId, "lolbin_activity_score", f.lolbin_activity_score);
                    index.setMetric(nodeId, "cross_domain_activity_score", f.cross_domain_activity_score);
                }
            }));
    }

    for (auto& fut : workers) fut.wait();
}

// ─────────────────────────────────────────────────────────────────────────────
//  Cache management
// ─────────────────────────────────────────────────────────────────────────────
void MetricsCalculator::cleanupOldCache(uint64_t cutoffTime) {
    for (auto& shard : m_shards) {
        std::unique_lock lock(shard.mutex);
        auto it = shard.entries.begin();
        while (it != shard.entries.end()) {
            if (it->second.computedAt < cutoffTime) {
                it = shard.entries.erase(it);
                // clockRing stale entries will be skipped naturally during eviction
            }
            else {
                ++it;
            }
        }
    }
}

void MetricsCalculator::clearCache() {
    for (auto& shard : m_shards) {
        std::unique_lock lock(shard.mutex);
        shard.entries.clear();
        shard.clockRing.clear();
    }
}

MetricsCalculator::CacheStats MetricsCalculator::getCacheStats() const {
    CacheStats stats;
    stats.hits = m_cacheHits.load(std::memory_order_relaxed);
    stats.misses = m_cacheMisses.load(std::memory_order_relaxed);
    for (auto& shard : m_shards) {
        std::shared_lock lock(shard.mutex);
        stats.size += shard.entries.size();
    }
    const size_t total = stats.hits + stats.misses;
    stats.hitRatio = total > 0 ? static_cast<double>(stats.hits) / total : 0.0;
    return stats;
}



double MetricsCalculator::computeGraphCentrality(
    const std::string& guid, const GraphStore& graph) const
{
    const auto& out = graph.getEdgesFromRef(guid);
    const auto& in = graph.getEdgesTo(guid);
    const size_t degree = out.size() + in.size();
    const size_t maxDegree = graph.getMaxDegree();
    return maxDegree ? static_cast<double>(degree) / maxDegree : 0.0;
}

double MetricsCalculator::computeBetweennessCentrality(
    const std::string& guid,
    const GraphStore& graph) const
{
    using Clock = std::chrono::steady_clock;

    thread_local std::vector<std::string> cachedNodes;
    thread_local Clock::time_point        lastCacheTime{};
    thread_local bool                     initialized = false;

    const auto now = Clock::now();
    if (!initialized || (now - lastCacheTime) > std::chrono::seconds(5)) {
        cachedNodes = graph.getAllNodeIds();
        lastCacheTime = now;
        initialized = true;
    }

    const auto& nodes = cachedNodes;
    const size_t nodeCount = nodes.size();
    if (nodeCount < 3) return 0.0;

    // FIX 3 — éviter la copie quand nodeCount <= 50 :
    // on travaille soit sur un échantillon alloué, soit directement sur nodes
    thread_local std::mt19937           rng(std::random_device{}());
    thread_local std::vector<std::string> sampledBuf;

    const std::vector<std::string>* sampledPtr = nullptr;

    if (nodeCount > 50) {
        sampledBuf.clear();
        sampledBuf.reserve(50);
        std::sample(nodes.begin(), nodes.end(),
            std::back_inserter(sampledBuf), 50, rng);
        sampledPtr = &sampledBuf;
    }
    else {
        sampledPtr = &nodes; 
    }

    const auto& sampled = *sampledPtr;

    thread_local std::unordered_map<std::string, int> dist;
    thread_local std::vector<std::string>             queueNodes;
    thread_local std::vector<int>                     queueDist;

    dist.reserve(2048);
    queueNodes.reserve(2048);
    queueDist.reserve(2048);

    int count = 0;

    for (const auto& s : sampled) {
        if (s == guid) continue;

        dist.clear();
        queueNodes.clear();
        queueDist.clear();

        //  try_emplace évite la copie de 's' si déjà présent
        dist.try_emplace(s, 0);
        queueNodes.push_back(s);
        queueDist.push_back(0);

        size_t head = 0;
        bool   found = false;   

        while (head < queueNodes.size()) {
            const auto& v = queueNodes[head];
            const int   baseDist = queueDist[head];
            ++head;

            const auto& neighbors = graph.getEdgesFromRef(v);
            const int   nextDist = baseDist + 1;

            for (const auto& w : neighbors) {
                auto [it, inserted] = dist.try_emplace(w.to, nextDist);
                if (inserted) {
                  
                    if (w.to == guid) {
                        found = true;
                        goto next_source; 
                    }
                    queueNodes.push_back(w.to);
                    queueDist.push_back(nextDist);
                }
            }
        }

    next_source:
        if (found) ++count;
       
    }

    return sampled.size() > 1
        ? static_cast<double>(count) / (sampled.size() - 1)
        : 0.0;
}

double MetricsCalculator::computeClusteringCoefficient(
    const ProcessSnapshot& snap, const GraphStore& graph) const
{
    thread_local std::mt19937 rng(std::random_device{}());
    std::vector<std::string> sampled;
    if (snap.neighbors.size() > MAX_CLUSTER_NEIGHBORS)
        std::sample(snap.neighbors.begin(), snap.neighbors.end(),
            std::back_inserter(sampled), MAX_CLUSTER_NEIGHBORS, rng);
    else
        sampled = snap.neighbors;

    size_t links = 0;
    for (size_t i = 0; i < sampled.size(); ++i)
        for (size_t j = i + 1; j < sampled.size(); ++j)
            if (graph.areConnected(sampled[i], sampled[j])) ++links;

    const size_t possible = sampled.size() * (sampled.size() - 1) / 2;
    return possible ? static_cast<double>(links) / possible : 0.0;
}

double MetricsCalculator::computeEventBurstScore(const ProcessSnapshot& snap) const {
    const double rate = snap.stats.eventsPerSecond;
    if (rate > 10.0) return 1.0;
    if (rate > 5.0)  return 0.7;
    if (rate > 2.0)  return 0.3;
    if (rate > 0.0)  return 0.1;
    return 0.0;
}

double MetricsCalculator::computePeriodicityScore(const ProcessSnapshot& snap) const {
    if (snap.events.size() < 3) return 0.0;

    std::vector<uint64_t> ts;
    ts.reserve(snap.events.size());
    for (const auto& e : snap.events) ts.push_back(e.timestamp_ms);
    std::sort(ts.begin(), ts.end());

    std::vector<double> intervals;
    intervals.reserve(ts.size() - 1);
    for (size_t i = 1; i < ts.size(); ++i) {
        double d = static_cast<double>(ts[i] - ts[i - 1]);
        if (d > 0.0) intervals.push_back(d);
    }
    if (intervals.size() < 2) return 0.0;

    const double mean = std::accumulate(intervals.begin(), intervals.end(), 0.0)
        / intervals.size();
    if (mean <= std::numeric_limits<double>::epsilon()) return 0.0;

    double sq = 0.0;
    for (double v : intervals) { double d = v - mean; sq += d * d; }
    const double cv = std::sqrt(sq / intervals.size()) / mean;
    if (!std::isfinite(cv)) return 0.0;

    double score = std::max(0.0, 1.0 - cv);
    if (std::abs(mean - 1000.0) < 100.0)  score = std::max(score, 0.80);
    if (std::abs(mean - 5000.0) < 500.0)  score = std::max(score, 0.90);
    if (std::abs(mean - 10000.0) < 1000.0) score = std::max(score, 0.95);
    return std::clamp(score, 0.0, 1.0);
}

double MetricsCalculator::computeTimeAnomalyScore(const ProcessSnapshot& snap) const {
    if (snap.events.empty()) return 0.0;
    size_t night = 0;
    for (const auto& e : snap.events) {
        const uint64_t hour = (e.timestamp_ms / 1000ULL % 86400ULL) / 3600ULL;
        if (hour < 6 || hour > 22) ++night;
    }
    return static_cast<double>(night) / snap.events.size();
}

double MetricsCalculator::computeBeaconingScore(const ProcessSnapshot& snap) const {
    std::vector<uint64_t> netTimes;
    for (const auto& e : snap.events)
        if (e.type == EventType::NetworkConnect || e.type == EventType::NetworkTraffic)
            netTimes.push_back(e.timestamp_ms);

    if (netTimes.size() < 3) return 0.0;
    std::sort(netTimes.begin(), netTimes.end());

    std::vector<double> intervals;
    intervals.reserve(netTimes.size() - 1);
    for (size_t i = 1; i < netTimes.size(); ++i) {
        double d = static_cast<double>(netTimes[i] - netTimes[i - 1]);
        if (d > 0.0) intervals.push_back(d);
    }
    if (intervals.size() < 2) return 0.0;

    const double mean = std::accumulate(intervals.begin(), intervals.end(), 0.0)
        / intervals.size();
    if (mean <= std::numeric_limits<double>::epsilon()) return 0.0;

    double var = 0.0;
    for (double v : intervals) { double d = v - mean; var += d * d; }
    const double cv = std::sqrt(var / intervals.size()) / mean;

    double score = std::max(0.0, 1.0 - cv);
    if (mean >= 3000.0 && mean <= 15000.0) score = std::max(score, 0.7);
    return std::clamp(score, 0.0, 1.0);
}

double MetricsCalculator::computeKillChainProgression(
    const std::string& guid, const PatternMatcher& matcher) const {
    return matcher.getKillChainProgression(guid);
}

double MetricsCalculator::computeNetworkDiversity(
    const ProcessSnapshot& snap, const NodeIndex& index) const
{
    std::set<std::string> nets;
    for (const auto& n : snap.neighbors) {
        auto node = index.getNode(n);
        if (node && node->type == NodeType::NETWORK) nets.insert(n);
    }
    return std::min(1.0, static_cast<double>(nets.size()) / 10.0);
}

double MetricsCalculator::computeFileEntropyChange(
    const ProcessSnapshot& snap, const NodeIndex& index) const
{
    double total = 0.0; int count = 0;
    for (const auto& n : snap.neighbors) {
        auto node = index.getNode(n);
        if (node && node->type == NodeType::FILE) {
            total += std::min(1.0, static_cast<double>(node->name.size()) / 100.0);
            ++count;
        }
    }
    return count > 0 ? total / count : 0.0;
}

double MetricsCalculator::computeRegistryTamperingScore(
    const std::string& guid, const NodeIndex& index) const {
    return HasTag(index, guid, "persistence_registry") ? 1.0 : 0.0;
}

double MetricsCalculator::computeProcessAccessRisk(
    const std::string& guid,                   
    const ProcessSnapshot& snap,
    const NodeIndex& index) const
{
    size_t accessEdges = 0;
    for (const auto& e : snap.edgesFrom)
        if (e.action == "ACCESSES_PROCESS" || e.action == "OPERATES_ON_PROCESS")
            ++accessEdges;

    double score = 0.0;
    if (accessEdges > 0) score += std::min(0.5, static_cast<double>(accessEdges) / 10.0);
    if (HasTag(index, guid, "accesses_lsass"))    score += 0.35;
    if (HasTag(index, guid, "high_process_access")) score += 0.25;
    return std::clamp(score, 0.0, 1.0);
}

double MetricsCalculator::computeModuleLoadRisk(
    const std::string& guid,                   
    const ProcessSnapshot& snap,
    const NodeIndex& index) const
{
    size_t loads = 0;
    for (const auto& e : snap.edgesFrom)
        if (e.action == "LOADS_MODULE") ++loads;

    double score = loads > 0 ? std::min(0.4, static_cast<double>(loads) / 20.0) : 0.0;
    if (HasTag(index, guid, "loads_unsigned_module")) score += 0.35;
    if (HasTag(index, guid, "loads_user_space_module")) score += 0.25;

    return std::clamp(score, 0.0, 1.0);
}

double MetricsCalculator::computeFileDestructionScore(
    const ProcessSnapshot& snap) const
{
    size_t dels = 0, writes = 0, creates = 0;
    for (const auto& e : snap.edgesFrom) {
        if (e.action == "DELETES_FILE") ++dels;
        else if (e.action == "WRITES_FILE")  ++writes;
        else if (e.action == "CREATES_FILE") ++creates;
    }
    const double ratio = static_cast<double>(dels) / (dels + writes + creates + 1);
    const double volume = std::min(0.5, static_cast<double>(dels) / 20.0);
    return std::clamp(ratio + volume, 0.0, 1.0);
}

double MetricsCalculator::computePersistenceAbuseScore(
    const std::string& guid,
    const ProcessSnapshot& snap,
    const NodeIndex& index) const
{
    double score = 0.0;

    // Tag check from Linker — applies once per process
    if (HasTag(index, guid, "persistence_registry")) {
        score += 0.5;
    }

    // Edge checks — applies per edge
    for (const auto& e : snap.edgesFrom) {
        const std::string tl = ToLowerCopy(e.to);
        if (e.action == "CREATES_REGISTRY" || e.action == "SETS_REGISTRY" ||
            e.action == "RENAMES_REGISTRY") {
            if (tl.find("\\run") != std::string::npos ||
                tl.find("\\runonce") != std::string::npos ||
                tl.find("\\startup") != std::string::npos ||
                tl.find("\\services") != std::string::npos ||
                tl.find("\\winlogon") != std::string::npos)
                score += 0.25;
        }
        if (e.action == "WRITES_FILE" || e.action == "CREATES_FILE") {
            if (tl.find("\\tasks\\") != std::string::npos ||
                tl.find("\\startup\\") != std::string::npos ||
                tl.find("schtasks") != std::string::npos)
                score += 0.20;
        }
    }
    return std::clamp(score, 0.0, 1.0);
}

double MetricsCalculator::computeLolbinActivityScore(
    const std::string& guid, const NodeIndex& index) const
{
    auto node = index.getNode(guid);
    if (!node) return 0.0;

    static const std::vector<std::string> lolbins = {
        "powershell.exe","cmd.exe","wscript.exe","cscript.exe","mshta.exe",
        "rundll32.exe","regsvr32.exe","wmic.exe","schtasks.exe","certutil.exe",
        "psexec.exe","msbuild.exe","installutil.exe","bitsadmin.exe",
        "scrcons.exe","vssadmin.exe","curl.exe"
    };
    const std::string name = ToLowerCopy(node->name);
    bool isLolbin = false;
    for (const auto& l : lolbins)
        if (name.find(l) != std::string::npos) { isLolbin = true; break; }
    if (!isLolbin) return 0.0;

    double score = 0.4;
    if (HasTag(index, guid, "suspicious_parent"))   score += 0.14;
    if (HasTag(index, guid, "writes_executable"))   score += 0.1;
    if (HasTag(index, guid, "accesses_lsass"))      score += 0.2;
    if (HasTag(index, guid, "persistence_registry"))score += 0.15;

    return std::clamp(score, 0.0, 1.0);
 
}

double MetricsCalculator::computeCrossDomainActivityScore(
    const ProcessSnapshot& snap, const NodeIndex& index) const
{
    bool file = false, reg = false, net = false, proc = false;
    for (const auto& n : snap.neighbors) {
        auto node = index.getNode(n);
        if (!node) continue;
        switch (node->type) {
        case NodeType::FILE:     file = true; break;
        case NodeType::REGISTRY: reg = true; break;
        case NodeType::NETWORK:  net = true; break;
        case NodeType::PROCESS:  proc = true; break;
        default: break;
        }
    }
    int domains = (file ? 1 : 0) + (reg ? 1 : 0) + (net ? 1 : 0) + (proc ? 1 : 0);
    return std::clamp(static_cast<double>(domains) / 4.0, 0.0, 1.0);
}

double MetricsCalculator::calculateFileEntropy(const std::string&) const {
    return 4.0;
}
