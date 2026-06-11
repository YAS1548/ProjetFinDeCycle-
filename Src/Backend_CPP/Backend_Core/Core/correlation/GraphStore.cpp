#include "GraphStore.h"
#include <algorithm>
#include <iostream>
#include <unordered_set>
#include <set>
#include <queue>
#include <cmath>

namespace {
    uint64_t ResolveEdgeTtl(const GraphStore::RetentionPolicy& policy, const std::string& action)
    {
        auto it = policy.ttlByAction.find(action);
        return (it != policy.ttlByAction.end()) ? it->second : policy.defaultTtlMs;
    }

    bool IsPinnedEdge(const GraphStore::RetentionPolicy& policy, const Edge& edge)
    {
        return policy.pinnedNodes.find(edge.from) != policy.pinnedNodes.end() ||
            policy.pinnedNodes.find(edge.to) != policy.pinnedNodes.end();
    }
}

GraphStore::GraphStore() : edgeCount(0), maxDegree(0) {}

bool GraphStore::isDuplicate(const std::string& from, const std::string& to,
    const std::string& action, uint64_t timestamp) const
{
    std::shared_lock lock(mutex);

    auto it = fromIndex.find(from);
    if (it == fromIndex.end()) return false;

    const auto& edges = it->second;

    size_t start = edges.size() > 100 ? edges.size() - 50 : 0;
    for (size_t i = start; i < edges.size(); ++i) {
        if (edges[i].to == to &&
            edges[i].action == action &&
            edges[i].timestamp == timestamp) {
            return true;
        }
    }
    return false;
}

void GraphStore::addEdge(const std::string& from,
    const std::string& to,
    const std::string& action,
    uint64_t timestamp)
{
    addEdge(from, to, action, timestamp, 1.0, {});
}

void GraphStore::addEdge(const std::string& from,
    const std::string& to,
    const std::string& action,
    uint64_t timestamp,
    double confidence,
    const std::unordered_map<std::string, std::string>& metadata)
{
    if (isDuplicate(from, to, action, timestamp)) {
        return;
    }

    // v16 — Early cap check with shared_lock to avoid write-lock thrashing
    {
        std::shared_lock<std::shared_mutex> readLock(mutex);
        auto it = fromIndex.find(from);
        if (it != fromIndex.end() && it->second.size() >= 1000) {
            return;
        }
    }

    std::unique_lock<std::shared_mutex> lock(mutex);

    Edge edge(from, to, action, timestamp);
    edge.confidence = confidence;
    edge.metadata = metadata;

    addToAllIndexes(edge);
    if (edge.action != "TRAFFIC_TO" && edge.action != "READS_FILE") {//v12
        updateMetadata(edge);
    }

    edgeCount++;


    updateMaxDegree(from, to);
}

// ========== GET MAX DEGREE ==========
size_t GraphStore::getMaxDegree() const
{
    uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();

    if (maxDegree.load() == 0) {
        const_cast<GraphStore*>(this)->refreshMaxDegree();
    }
    else if (now - lastMaxDegreeUpdate.load() > MAX_DEGREE_UPDATE_INTERVAL_MS) {
        const_cast<GraphStore*>(this)->refreshMaxDegree();
    }

    return maxDegree.load();
}


bool GraphStore::shouldRefreshMaxDegree(uint64_t now) const
{
    if (maxDegree.load() == 0) return true;
    if (now - lastMaxDegreeUpdate.load() > MAX_DEGREE_UPDATE_INTERVAL_MS) return true;
    return false;
}


void GraphStore::updateMaxDegree(const std::string& from, const std::string& to)
{
    size_t fromDegree = fromIndex[from].size() + toIndex[from].size();
    size_t toDegree = fromIndex[to].size() + toIndex[to].size();

    size_t currentMax = maxDegree.load();
    size_t newMax = std::max({ currentMax, fromDegree, toDegree });

    if (newMax > currentMax) {
        maxDegree.store(newMax);

        lastMaxDegreeUpdate.store(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count());
    }
}


void GraphStore::refreshMaxDegree() const
{
    std::shared_lock<std::shared_mutex> lock(mutex);

    size_t newMax = 0;

    for (const auto& [node, edges] : fromIndex) {
        size_t degree = edges.size();

        auto toIt = toIndex.find(node);
        if (toIt != toIndex.end()) {
            degree += toIt->second.size();
        }

        newMax = std::max(newMax, degree);
    }

    maxDegree.store(newMax);

    lastMaxDegreeUpdate.store(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
}


std::vector<Edge> GraphStore::getEdgesFrom(const std::string& node) const
{
    std::shared_lock<std::shared_mutex> lock(mutex);
    auto it = fromIndex.find(node);
    if (it != fromIndex.end()) {
        return it->second;
    }
    return {};
}
const std::vector<Edge>& GraphStore::getEdgesFromRef(const std::string& node) const//v10
{
    static const std::vector<Edge> empty;
    std::shared_lock<std::shared_mutex> lock(mutex);
    auto it = fromIndex.find(node);
    if (it != fromIndex.end()) {
        return it->second;
    }
    return empty;
}

std::vector<Edge> GraphStore::getEdgesTo(const std::string& node) const
{
    std::shared_lock<std::shared_mutex> lock(mutex);
    auto it = toIndex.find(node);
    if (it == toIndex.end()) return {};

    std::vector<Edge> result;
    result.reserve(it->second.size());
    for (const auto& ref : it->second) {
        auto fit = fromIndex.find(ref.fromNode);
        if (fit != fromIndex.end() && ref.index < fit->second.size())
            result.push_back(fit->second[ref.index]);
    }
    return result;
}//v10

/*const std::vector<Edge>& GraphStore::getEdgesToRef(const std::string& node) const
{
    static const std::vector<Edge> empty;
    std::shared_lock<std::shared_mutex> lock(mutex);

    auto it = toIndex.find(node);
    if (it != toIndex.end()) {
        return it->second;
    }
    return empty;
}*/

std::vector<Edge> GraphStore::getEdgesBetween(const std::string& from, const std::string& to) const
{
    std::shared_lock<std::shared_mutex> lock(mutex);

    std::vector<Edge> result;

    auto it = fromIndex.find(from);
    if (it != fromIndex.end()) {
        for (const auto& edge : it->second) {
            if (edge.to == to) {
                result.push_back(edge);
            }
        }
    }

    std::sort(result.begin(), result.end(),
        [](const Edge& a, const Edge& b) {
            return a.timestamp > b.timestamp;
        });

    return result;
}

std::vector<Edge> GraphStore::query(const EdgeQuery& query) const
{
    std::shared_lock<std::shared_mutex> lock(mutex);
    std::vector<Edge> result;

    if (query.from && !query.from->empty()) {
        auto it = fromIndex.find(*query.from);
        if (it != fromIndex.end()) {
            for (const auto& edge : it->second) {
                if (matchesQuery(edge, query)) {
                    result.push_back(edge);
                }
            }
        }
    }
    else if (query.to && !query.to->empty()) {
        auto it = toIndex.find(*query.to);
        if (it != toIndex.end()) {
            for (const auto& ref : it->second) {
                auto fit = fromIndex.find(ref.fromNode);
                if (fit != fromIndex.end() && ref.index < fit->second.size()) {
                    const Edge& edge = fit->second[ref.index];
                    if (matchesQuery(edge, query)) result.push_back(edge);
                }
            }
        }
    }
    else if (query.action && !query.action->empty()) {
        auto it = actionIndex.find(*query.action);
        if (it != actionIndex.end()) {
            for (const auto& ref : it->second) {
                auto fit = fromIndex.find(ref.fromNode);
                if (fit != fromIndex.end() && ref.index < fit->second.size()) {
                    const Edge& edge = fit->second[ref.index];
                    if (matchesQuery(edge, query)) result.push_back(edge);
                }
            }
        }
    }
    else if (query.startTime || query.endTime) {
        auto start = query.startTime.value_or(0);
        auto end = query.endTime.value_or(UINT64_MAX);

        auto startIt = timeIndex.lower_bound(start);
        auto endIt = timeIndex.upper_bound(end);

        for (auto it = startIt; it != endIt; ++it) {
            for (const auto& ref : it->second) {
                auto fit = fromIndex.find(ref.fromNode);
                if (fit != fromIndex.end() && ref.index < fit->second.size()) {
                    const Edge& edge = fit->second[ref.index];
                    if (matchesQuery(edge, query)) result.push_back(edge);
                }
            }
        }
    }

    if (result.size() > query.limit) {
        result.resize(query.limit);
    }

    return result;
}

void GraphStore::removeEdgesOlderThan(uint64_t timestamp)
{
    if (m_cleaning.load()) return;

    std::unique_lock<std::shared_mutex> lock(mutex);
    size_t removedCount = 0;

    // Pass 1: remove from fromIndex
    for (auto& [node, edges] : fromIndex) {
        auto it = std::remove_if(edges.begin(), edges.end(),
            [timestamp](const Edge& e) { return e.timestamp < timestamp; });
        removedCount += std::distance(it, edges.end());
        edges.erase(it, edges.end());
    }

    // Pass 2: rebuild secondary indexes
    toIndex.clear();
    timeIndex.clear();
    actionIndex.clear();
    metadataIndex.clear();
    maxDegree.store(0, std::memory_order_relaxed);
    lastMaxDegreeUpdate.store(0, std::memory_order_relaxed);

    for (auto& [fromNode, edges] : fromIndex) {
        for (size_t i = 0; i < edges.size(); ++i) {
            const Edge& e = edges[i];
            EdgeRef ref{ fromNode, i };
            toIndex[e.to].push_back(ref);
            uint64_t bucketKey = e.timestamp / 1000;  // v16
            timeIndex[bucketKey].push_back(ref);
            actionIndex[e.action].push_back(ref);
            updateMetadata(e);
            updateMaxDegree(e.from, e.to);
        }
    }

    edgeCount -= removedCount;
}//v10

bool GraphStore::matchesQuery(const Edge& edge, const EdgeQuery& query) const
{
    if (query.from && edge.from != *query.from) return false;
    if (query.to && edge.to != *query.to) return false;
    if (query.action && edge.action != *query.action) return false;
    if (query.startTime && edge.timestamp < *query.startTime) return false;
    if (query.endTime && edge.timestamp > *query.endTime) return false;
    if (query.minConfidence && edge.confidence < *query.minConfidence) return false;

    return true;
}

std::vector<std::string> GraphStore::getAllNodeIds() const
{
    std::shared_lock<std::shared_mutex> lock(mutex);
    std::unordered_set<std::string> uniqueNodes;

    for (const auto& [node, _] : fromIndex) {
        uniqueNodes.insert(node);
    }
    for (const auto& [node, _] : toIndex) {
        uniqueNodes.insert(node);
    }

    return std::vector<std::string>(uniqueNodes.begin(), uniqueNodes.end());
}

void GraphStore::clear()
{
    std::unique_lock<std::shared_mutex> lock(mutex);

    fromIndex.clear();
    toIndex.clear();
    timeIndex.clear();
    actionIndex.clear();
    metadataIndex.clear();

    edgeCount.store(0);
    maxDegree.store(0);
}

size_t GraphStore::getTotalEdgeCount() const
{
    return edgeCount.load(std::memory_order_relaxed);
}

std::vector<Edge> GraphStore::getEdgesModifiedSince(uint64_t timestamp) const
{
    std::shared_lock<std::shared_mutex> lock(mutex);
    std::vector<Edge> result;

    for (const auto& [time, edges] : timeIndex) {
        if (time >= timestamp) {
            for (const auto& ref : edges) {
                auto fit = fromIndex.find(ref.fromNode);
                if (fit != fromIndex.end() && ref.index < fit->second.size())
                    result.push_back(fit->second[ref.index]);
            }
        }
    }
    return result;
}//v10

bool GraphStore::areConnected(const std::string& node1, const std::string& node2) const
{
    std::shared_lock<std::shared_mutex> lock(mutex);

    auto it = fromIndex.find(node1);
    if (it == fromIndex.end()) return false;

    for (const auto& edge : it->second) {
        if (edge.to == node2) {
            return true;
        }
    }

    return false;
}

std::vector<std::string> GraphStore::getNeighbors(const std::string& node) const
{
    std::shared_lock<std::shared_mutex> lock(mutex);
    std::vector<std::string> neighbors;

    auto it = fromIndex.find(node);
    if (it == fromIndex.end()) return neighbors;

    neighbors.reserve(it->second.size());

    for (const auto& edge : it->second) {
        neighbors.push_back(edge.to);
    }

    return neighbors;
}

void GraphStore::addOrUpdateNode(const std::string& nodeId)
{
    std::unique_lock<std::shared_mutex> lock(mutex);

    if (fromIndex.find(nodeId) == fromIndex.end()) {
        fromIndex[nodeId] = {};
    }
    if (toIndex.find(nodeId) == toIndex.end()) {
        toIndex[nodeId] = {};
    }
}

std::vector<std::string> GraphStore::getNodesModifiedSince(uint64_t timestamp) const
{
    std::shared_lock<std::shared_mutex> lock(mutex);
    std::unordered_set<std::string> nodes;

    for (const auto& [time, edges] : timeIndex) {
        if (time >= timestamp) {
            for (const auto& ref : edges) {
                nodes.insert(ref.fromNode);
                auto fit = fromIndex.find(ref.fromNode);
                if (fit != fromIndex.end() && ref.index < fit->second.size())
                    nodes.insert(fit->second[ref.index].to);
            }
        }
    }
    return std::vector<std::string>(nodes.begin(), nodes.end());
}

std::vector<Edge> GraphStore::getAllEdges() const
{
    std::shared_lock<std::shared_mutex> lock(mutex);
    std::vector<Edge> result;
    result.reserve(edgeCount.load());
    for (const auto& [_, edges] : fromIndex) {
        result.insert(result.end(), edges.begin(), edges.end());
    }
    return result;
}//v10

void GraphStore::updateMetadata(const Edge& edge)//v12
{
    PairKey key{ edge.from, edge.to };
    auto& meta = metadataIndex[key];

    if (meta.count == 0) {
        meta.firstSeen = edge.timestamp;
    }

    meta.lastSeen = edge.timestamp;
    meta.count++;

    // Cap actions history — keep only most recent 100
    if (meta.actions.size() < 100) {
        meta.actions.push_back(edge.action);
    }
}

void GraphStore::addToAllIndexes(const Edge& edge)//v12
{
    auto& vec = fromIndex[edge.from];

    // Per-node edge cap: keep newest 1000 edges.
    // Sequence attacks need at most ~100 edges — 10× safety margin.
    static constexpr size_t MAX_EDGES_PER_NODE = 3000;
    if (vec.size() >= MAX_EDGES_PER_NODE) {
        return;  // Cap hit — edge dropped
    }

    vec.push_back(edge);
    size_t idx = vec.size() - 1;

    EdgeRef ref{ edge.from, idx };
    toIndex[edge.to].push_back(ref);
    uint64_t bucketKey = edge.timestamp / 1000;  // v16 — 1-second buckets
    timeIndex[bucketKey].push_back(ref);
    actionIndex[edge.action].push_back(ref);
}

void GraphStore::removeEdgesWithRetention(uint64_t now, const RetentionPolicy& policy)
{
    std::unique_lock<std::shared_mutex> lock(mutex);
    size_t oldEdgeCount = edgeCount.load(std::memory_order_relaxed);

    // Pass 1: rebuild fromIndex
    std::unordered_map<std::string, std::vector<Edge>> newFromIndex;
    size_t newEdgeCount = 0;
    metadataIndex.clear();

    for (auto& [fromNode, edges] : fromIndex) {
        std::vector<Edge> kept;
        kept.reserve(edges.size());
        for (auto& edge : edges) {
            uint64_t ttl = ResolveEdgeTtl(policy, edge.action);
            if (IsPinnedEdge(policy, edge)) ttl = std::max(ttl, policy.pinnedNodeMinTtlMs);
            if (now <= edge.timestamp || (now - edge.timestamp) <= ttl) {
                kept.push_back(std::move(edge));
                newEdgeCount++;
            }
        }
        if (!kept.empty())
            newFromIndex[fromNode] = std::move(kept);
    }
    static constexpr size_t MAX_EDGES_PER_NODE = 1000;//testv14
    for (auto& [fromNode, kept] : newFromIndex) {
        if (kept.size() > MAX_EDGES_PER_NODE) {
            size_t excess = kept.size() - MAX_EDGES_PER_NODE;
            kept.erase(kept.begin(), kept.begin() + excess);
            newEdgeCount -= excess;
        }
    }
    fromIndex.swap(newFromIndex);
    fromIndex.rehash(static_cast<size_t>(fromIndex.size() * 1.2));

    // Pass 2: rebuild secondary indexes
    toIndex.clear();
    timeIndex.clear();
    actionIndex.clear();
    maxDegree.store(0, std::memory_order_relaxed);
    lastMaxDegreeUpdate.store(0, std::memory_order_relaxed);

    for (auto& [fromNode, edges] : fromIndex) {
        for (size_t i = 0; i < edges.size(); ++i) {
            const Edge& e = edges[i];
            EdgeRef ref{ fromNode, i };
            toIndex[e.to].push_back(ref);
            uint64_t bucketKey = e.timestamp / 1000;
            timeIndex[bucketKey].push_back(ref);
            actionIndex[e.action].push_back(ref);
            updateMetadata(e);
            //updateMaxDegree(e.from, e.to);
        }
    }

    // Recalculate max degree once after all indexes are rebuilt
    maxDegree.store(0, std::memory_order_relaxed);
    lastMaxDegreeUpdate.store(0, std::memory_order_relaxed);
    for (auto& [fromNode, edges] : fromIndex) {
        for (auto& edge : edges) {
            updateMaxDegree(edge.from, edge.to);
        }
    }

    edgeCount.store(newEdgeCount, std::memory_order_relaxed);

    std::cout << "[GraphStore] Pruned edges: old="
        << oldEdgeCount << " new=" << newEdgeCount << std::endl;
}//v10
bool GraphStore::areConnectedBy(const std::string& from, const std::string& to, const std::string& action) const {
    std::shared_lock lock(mutex);
    auto it = fromIndex.find(from);
    if (it == fromIndex.end()) return false;
    for (const auto& edge : it->second) {
        if (edge.to == to && edge.action == action) return true;
    }
    return false;
}