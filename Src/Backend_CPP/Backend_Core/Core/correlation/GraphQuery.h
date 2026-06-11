#pragma once

#include <string>
#include <vector>
#include <optional>
#include <map>
#include <shared_mutex>
#include <atomic>
#include <chrono>
#include "NodeIndex.h"
#include "GraphStore.h"
#include "../Shared/SecurityEvent.h"

class GraphQuery {
public:
    struct Path {
        std::vector<Node> nodes;
        std::vector<Edge> edges;
        double confidence;
        uint64_t timestamp; 

        Path() : confidence(0.0), timestamp(0) {}
    };

    struct Aggregation {
        size_t node_count;
        size_t edge_count;
        double average_degree;
        std::map<NodeType, size_t> type_distribution;
        std::map<std::string, size_t> action_distribution;

        Aggregation() : node_count(0), edge_count(0), average_degree(0.0) {}
    };

    // Configuration des requêtes
    struct QueryConfig {
        int max_depth = 10;
        size_t max_results = 100;
        uint64_t timeout_ms = 100;  // Timeout en millisecondes
        double min_confidence = 0.1;
        bool use_cache = true;
    };

    GraphQuery();
    ~GraphQuery() = default;

    // ========== CONFIGURATION ==========
    void setConfig(const QueryConfig& config);
    QueryConfig getConfig() const;

    // ========== REQUÊTES DE CHEMIN ( es) ==========
    std::vector<Path> findPaths(const std::string& from_id,
        const std::string& to_id,
        const NodeIndex& index,
        const GraphStore& graph) const;

    std::vector<Path> findPaths(const std::string& from_id,
        const std::string& to_id,
        int max_depth,
        const NodeIndex& index,
        const GraphStore& graph) const;

    // ========== REQUÊTES DE VOISINAGE ( es) ==========
    std::vector<Node> getNeighbors(const std::string& node_id,
        std::optional<std::string> action_type,
        std::optional<uint64_t> time_window,
        const NodeIndex& index,
        const GraphStore& graph) const;

    // ========== DÉTECTION DE COMMUNAUTÉS ( e) ==========
    std::vector<std::vector<Node>> detectCommunities(const NodeIndex& index,
        const GraphStore& graph,
        size_t min_community_size = 2) const;

    // ========== REQUÊTES TEMPORELLES ( es) ==========
    std::vector<Node> getNodesActiveInWindow(uint64_t start,
        uint64_t end,
        const NodeIndex& index,
        const GraphStore& graph) const;

    // ========== STATISTIQUES (avec cache) ==========
    Aggregation getStats(const NodeIndex& index,
        const GraphStore& graph) const;

    // ========== GESTION DU CACHE ==========
    void clearCache();
    void setCacheSize(size_t max_entries);
    struct CacheStats {
        size_t hits{ 0 };
        size_t misses{ 0 };
        size_t size{ 0 };
        double hitRatio{ 0.0 };
    };
    CacheStats getCacheStats() const;

private:
    // ========== STRUCTURES INTERNES ==========

    // Nœud pour BFS  
    struct BFSNode {
        std::string id;
        std::vector<size_t> node_indices;  // Indices dans le vecteur de nœuds
        std::vector<size_t> edge_indices;   // Indices dans le vecteur d'arêtes
        uint64_t visited_bitset;            // Bitset pour les petits graphes (max 64 nœuds)
        int depth;

        BFSNode() : visited_bitset(0), depth(0) {}
    };

    // Cache pour les résultats de requêtes
    struct CacheKey {
        std::string from_id;
        std::string to_id;
        int max_depth;

        bool operator==(const CacheKey& other) const {
            return from_id == other.from_id &&
                to_id == other.to_id &&
                max_depth == other.max_depth;
        }
    };

    struct CacheKeyHash {
        std::size_t operator()(const CacheKey& key) const {
            return std::hash<std::string>()(key.from_id) ^
                (std::hash<std::string>()(key.to_id) << 1) ^
                (std::hash<int>()(key.max_depth) << 2);
        }
    };

    struct CacheEntry {
        std::vector<Path> paths;
        uint64_t timestamp;
        size_t accessCount;
    };

    // ========== MEMBRES ==========

    QueryConfig config;
    mutable std::shared_mutex configMutex;

    // Cache LRU pour les résultats
    mutable std::shared_mutex cacheMutex;
    mutable std::unordered_map<CacheKey, CacheEntry, CacheKeyHash> resultCache;
    mutable std::list<CacheKey> lruList;
    mutable std::unordered_map<CacheKey, std::list<CacheKey>::iterator, CacheKeyHash> lruIterators;
    mutable std::atomic<size_t> cacheHits{ 0 };
    mutable std::atomic<size_t> cacheMisses{ 0 };

    static constexpr uint64_t CACHE_TTL_MS = 100000;  // 100 secondes
    static constexpr size_t MAX_CACHE_SIZE = 1000;

    // ========== MÉTHODES PRIVÉES ==========

    double calculatePathConfidence(const Path& path, uint64_t current_time) const;
    std::vector<Node> getAllNodes(const NodeIndex& index) const;

    // Gestion du cache
    bool getFromCache(const CacheKey& key, std::vector<Path>& paths) const;
    void addToCache(const CacheKey& key, const std::vector<Path>& paths) const;
    void touchCacheEntry(const CacheKey& key) const;

    // BFS   avec timeout
    std::vector<Path> bfsFindPaths(
        const std::string& from_id,
        const std::string& to_id,
        int max_depth,
        const NodeIndex& index,
        const GraphStore& graph,
        uint64_t start_time
    ) const;
};