#pragma once

#include <vector>
#include <string>
#include <unordered_map>
#include <map>
#include <shared_mutex>
#include <chrono>
#include <queue>
#include <set>
#include <unordered_set>
#include <atomic>

#if defined(__has_include)
#if __has_include(<optional>)
#include <optional>
namespace optional_ns = std;
#elif __has_include(<experimental/optional>)
#include <experimental/optional>
namespace optional_ns = std::experimental;
#else
#error "No <optional> or <experimental/optional> header available. Please use a C++17 compiler or provide a compatible optional implementation."
#endif
#else
#include <optional>
namespace optional_ns = std;
#endif

template <typename T>
using optional_t = optional_ns::optional<T>;

// Structure d'arête enrichie
struct Edge
{
    std::string from;
    std::string to;
    std::string action;
    uint64_t timestamp;
    double confidence;
    std::unordered_map<std::string, std::string> metadata;

    Edge() : timestamp(0), confidence(1.0) {}

    Edge(const std::string& from, const std::string& to,
        const std::string& action, uint64_t timestamp)
        : from(from), to(to), action(action), timestamp(timestamp), confidence(1.0) {
    }
};
struct EdgeRef {//v10
    std::string fromNode;
    size_t      index;
};

// Métadonnées agrégées pour une paire de nœuds
struct EdgeMetadata
{
    uint64_t firstSeen;
    uint64_t lastSeen;
    uint64_t count;
    std::vector<std::string> actions;

    EdgeMetadata() : firstSeen(0), lastSeen(0), count(0) {}
};

// Options de recherche
struct EdgeQuery
{
    optional_t<std::string> from;
    optional_t<std::string> to;
    optional_t<std::string> action;
    optional_t<uint64_t> startTime;
    optional_t<uint64_t> endTime;
    optional_t<double> minConfidence;
    bool includeMetadata = true;
    size_t limit = 1000;
};

class GraphStore
{
public:
    GraphStore();

   
    void addEdge(const std::string& from,
        const std::string& to,
        const std::string& action,
        uint64_t timestamp);

    void addEdge(const std::string& from,
        const std::string& to,
        const std::string& action,
        uint64_t timestamp,
        double confidence,
        const std::unordered_map<std::string, std::string>& metadata);
    void setCleaning(bool cleaning) { m_cleaning.store(cleaning); }
    bool isCleaning() const { return m_cleaning.load(); }
    const std::vector<Edge>& getEdgesFromRef(const std::string& node) const;//v10
const std::vector<Edge>& getEdgesToRef(const std::string& node) const;//v10
    // Recherches
    std::vector<Edge> getEdgesFrom(const std::string& node) const;
    std::vector<Edge> getEdgesTo(const std::string& node) const;
    std::vector<Edge> getEdgesBetween(const std::string& from, const std::string& to) const;

    // Recherches avancées
    std::vector<Edge> query(const EdgeQuery& query) const;
    std::vector<Edge> getEdgesInTimeRange(uint64_t start, uint64_t end) const;
    std::vector<Edge> getEdgesByAction(const std::string& action) const;

    // Métadonnées et agrégation
    std::optional<EdgeMetadata> getEdgeMetadata(const std::string& from, const std::string& to) const;
    std::map<std::string, size_t> getActionCounts() const;
    size_t getTotalEdgeCount() const;

    //  Récupère le degré maximum du graphe (pour MetricsCalculator)
    size_t getMaxDegree() const;
    
    struct RetentionPolicy {//v2
        uint64_t defaultTtlMs = 30ULL * 60ULL * 1000ULL;
        uint64_t pinnedNodeMinTtlMs = 24ULL * 60ULL * 60ULL * 1000ULL;
        std::unordered_map<std::string, uint64_t> ttlByAction;
        std::unordered_set<std::string> pinnedNodes;
    };
    void removeEdgesWithRetention(uint64_t now, const RetentionPolicy& policy);
    bool areConnectedBy(const std::string& from, const std::string& to, const std::string& action) const;
    // Voisinage
    std::vector<std::string> getNeighbors(const std::string& node) const;
    std::vector<std::string> getNeighborsByAction(const std::string& node, const std::string& action) const;

    // Nettoyage et maintenance
    void removeEdgesOlderThan(uint64_t timestamp);
    void clear();

    // Statistiques
    struct Stats {
        size_t totalEdges;
        size_t uniquePairs;
        size_t uniqueActions;
        uint64_t oldestEdge;
        uint64_t newestEdge;
        std::map<std::string, size_t> topActions;
        size_t maxDegree;  //   Ajouté aux stats
    };

    Stats getStats() const;
    void forceRefreshMaxDegree() {
        refreshMaxDegree();
    }
    std::vector<Edge> getAllEdges() const;
    size_t getEdgeCount() const;
    std::vector<std::string> getAllNodeIds() const;
    bool areConnected(const std::string& node1, const std::string& node2) const;
    std::vector<std::string> getNodesModifiedSince(uint64_t timestamp) const;
    std::vector<Edge> getEdgesModifiedSince(uint64_t timestamp) const;
    void addOrUpdateNode(const std::string& nodeId);
    void addOrUpdateEdge(const Edge& edge);
    void refreshMaxDegree() const;
    
  
    bool shouldRefreshMaxDegree(uint64_t now) const;//v3
private:
    
    // Stockage principal
    std::unordered_map<std::string, std::vector<Edge>>     fromIndex;//v10
    std::unordered_map<std::string, std::vector<EdgeRef>>  toIndex;
    std::map<uint64_t, std::vector<EdgeRef>>               timeIndex;
    std::unordered_map<std::string, std::vector<EdgeRef>>  actionIndex;    
    std::atomic<bool> m_cleaning{ false };
    // Compteur atomique
    std::atomic<size_t> edgeCount;

    //   Cache pour le degré maximum (calculé automatiquement)
    mutable std::atomic<size_t> maxDegree{ 0 };
    mutable std::atomic<uint64_t> lastMaxDegreeUpdate{ 0 };
    static constexpr uint64_t MAX_DEGREE_UPDATE_INTERVAL_MS = 5000;  
  
    // Métadonnées
    struct PairKey {
        std::string from;
        std::string to;

        bool operator==(const PairKey& other) const {
            return from == other.from && to == other.to;
        }
    };

    struct PairKeyHash {
        std::size_t operator()(const PairKey& key) const {
            return std::hash<std::string>()(key.from) ^
                (std::hash<std::string>()(key.to) << 1);
        }
    };

    std::unordered_map<PairKey, EdgeMetadata, PairKeyHash> metadataIndex;

    // Mutex pour thread-safety
    mutable std::shared_mutex mutex;

    // Méthodes privées
    void addToAllIndexes(const Edge& edge);
    void updateMetadata(const Edge& edge);
    bool matchesQuery(const Edge& edge, const EdgeQuery& query) const;
    bool isDuplicate(const std::string& from, const std::string& to,
        const std::string& action, uint64_t timestamp) const;

   
    

    //   Méthode pour mettre à jour le maxDegree quand on ajoute une arête
    void updateMaxDegree(const std::string& from, const std::string& to);
};