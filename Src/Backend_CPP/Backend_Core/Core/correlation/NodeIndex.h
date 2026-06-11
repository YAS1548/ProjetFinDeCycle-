#pragma once

#include <string>
#include <unordered_map>
#include <unordered_set>

#include <list>
#include <shared_mutex>
#include <chrono>
#include <vector>
#include <map>
#include <optional>
#include <set>
#include <atomic>
#include <memory>

enum class NodeType
{
    PROCESS,
    FILE,
    REGISTRY,
    NETWORK,
    UNKNOWN
};

// Structure enrichie d'un nœud
struct Node
{
    std::string id;
    NodeType type;
    std::string name;  
    uint32_t pid;
    uint64_t firstSeen;                   // Premier timestamp où ce nœud a été vu
    uint64_t lastSeen;                     // Dernier timestamp où ce nœud a été vu
    std::vector<std::string> tags;         // Tags pour marquage contextuel
    std::unordered_map<std::string, double> metrics;  // Métriques numériques
    std::string process_guid;
    Node() : type(NodeType::UNKNOWN), firstSeen(0), lastSeen(0) {}

    Node(const std::string& id, NodeType type)
        : id(id), type(type), firstSeen(0), lastSeen(0) {
    }
    
};

class NodeIndex
{
public:
    explicit NodeIndex(size_t cacheSize = 30000);
    ~NodeIndex() = default;
    void addNode(const std::string& id, NodeType type,
        const std::string& name, uint64_t timestamp,
        const std::string& process_guid);  
    // ========== Opérations de base ==========
    void addNode(const std::string& id, NodeType type);
    void addNode(const std::string& id, NodeType type, const std::string& name, uint64_t timestamp);
    void updateNodeTimestamp(const std::string& id, uint64_t timestamp);
    std::vector<std::reference_wrapper<const Node>> getAllNodesRef() const;
    // ========== Recherche ==========
    bool exists(const std::string& id) const;
    NodeType getType(const std::string& id) const;
    std::optional<Node> getNode(const std::string& id) const;
   
    // ========== Récupération de tous les nœuds ==========
    std::vector<std::string> getAllNodeIds() const;
    std::vector<Node> getAllNodes() const;

    // ========== Tags ==========
    void addTag(const std::string& id, const std::string& tag);
    bool hasTag(const std::string& id, const std::string& tag) const;
    std::vector<std::string> getTags(const std::string& id) const;

    // ========== Métriques ==========
    void setMetric(const std::string& id, const std::string& key, double value);
    std::optional<double> getMetric(const std::string& id, const std::string& key) const;

    // ========== Recherches avancées ==========
    std::vector<Node> findNodesByType(NodeType type) const;
    std::vector<Node> findNodesByTag(const std::string& tag) const;
    std::vector<Node> findNodesByNamePrefix(const std::string& prefix) const;
    std::vector<Node> findNodesActiveBetween(uint64_t start, uint64_t end) const;
    void clearAll();
    // ========== Cache et statistiques ==========
    void setCacheSize(size_t size);
    void clearCache();
    size_t getNodeCount() const;

    struct CacheStats {
        size_t hits{ 0 };
        size_t misses{ 0 };
        size_t size{ 0 };
        double hitRatio{ 0.0 };
    };
    CacheStats getCacheStats() const;

    // ========== Maintenance ==========
    void cleanupOldNodes(uint64_t cutoffTime);
    struct CleanupPolicy {
        uint64_t defaultTtlMs = 2ULL * 60ULL * 60ULL * 1000ULL;
        uint64_t processTtlMs = 4ULL * 60ULL * 60ULL * 1000ULL;
        uint64_t artifactTtlMs = 2ULL * 60ULL * 60ULL * 1000ULL;
        uint64_t pinnedNodeMinTtlMs = 8ULL * 60ULL * 60ULL * 1000ULL;
        uint64_t suspiciousNodeMinTtlMs = 4ULL * 60ULL * 60ULL * 1000ULL;
        double suspiciousBehavioralScore = 0.65;
        std::unordered_set<std::string> pinnedNodes;
    };

    void cleanupOldNodesSmart(
        uint64_t now,
        const CleanupPolicy& policy,
        const std::unordered_set<std::string>& protectedNodes = {});

    void refreshCache();

private:

    


    // ========== Cache LRU ==========
    struct CacheEntry {
        Node node;
        uint64_t lastAccess;
        size_t accessCount;
    };

    size_t cacheSize;
    mutable std::shared_mutex cacheMutex;
    mutable std::unordered_map<std::string, CacheEntry> cache;
    mutable std::list<std::string> lruList;
    mutable std::unordered_map<std::string, std::list<std::string>::iterator> lruIterators;
    std::unordered_map<std::string, Node> nodes;
    mutable std::shared_mutex nodesMutex;
    std::atomic<size_t> nodeCount{ 0 };
    // Statistiques du cache
    mutable std::atomic<size_t> cacheHits{ 0 };
    mutable std::atomic<size_t> cacheMisses{ 0 };

    // ========== Index secondaires ==========
    struct TypeIndex {
        std::vector<std::string> ids;
        mutable std::shared_mutex mutex;
    };
    std::unordered_map<NodeType, std::unique_ptr<TypeIndex>> indexByType;
    mutable std::shared_mutex typeIndexMutex;

    struct TagIndex {
        std::vector<std::string> ids;
        mutable std::shared_mutex mutex;
    };
    std::unordered_map<std::string, std::unique_ptr<TagIndex>> indexByTag;
    mutable std::shared_mutex tagIndexMutex;

    // Index temporels
    mutable std::shared_mutex timeIndexMutex;
    std::map<uint64_t, std::vector<std::string>> indexByFirstSeen;
    std::map<uint64_t, std::vector<std::string>> indexByLastSeen;

    // ========== Méthodes privées ==========
    void updateCache(const std::string& id, const Node& node) const;
    std::optional<Node> getFromCache(const std::string& id) const;
    void touchCacheEntry(const std::string& id) const;

    void updateSecondaryIndexes(const Node& node);
    void removeFromSecondaryIndexes(const Node& node);

    // Constants
    static constexpr uint64_t CACHE_TTL_MS = 60000;  // 60 secondes
    static constexpr size_t MAX_CACHE_ACCESS_BEFORE_REFRESH = 100;
};
