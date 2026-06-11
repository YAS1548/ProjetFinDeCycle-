#include "GraphQuery.h"
#include <queue>
#include <unordered_set>
#include <algorithm>
#include <set>
#include <cmath>
#include <chrono>

// ========== CONSTRUCTEUR ==========

GraphQuery::GraphQuery()
{
    // Configuration par défaut
    config.max_depth = 10;
    config.max_results = 100;
    config.timeout_ms = 100;
    config.min_confidence = 0.1;
    config.use_cache = true;
}

// ========== CONFIGURATION ==========

void GraphQuery::setConfig(const QueryConfig& newConfig)
{
    std::unique_lock lock(configMutex);
    config = newConfig;
}

GraphQuery::QueryConfig GraphQuery::getConfig() const
{
    std::shared_lock lock(configMutex);
    return config;
}

// ========== GESTION DU CACHE ==========

bool GraphQuery::getFromCache(const CacheKey& key, std::vector<Path>& paths) const
{
    std::shared_lock lock(cacheMutex);

    auto it = resultCache.find(key);
    if (it != resultCache.end()) {
        uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();

        if (now - it->second.timestamp < CACHE_TTL_MS) {
            paths = it->second.paths;
            const_cast<GraphQuery*>(this)->touchCacheEntry(key);
            cacheHits.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
    }

    cacheMisses.fetch_add(1, std::memory_order_relaxed);
    return false;
}

void GraphQuery::addToCache(const CacheKey& key, const std::vector<Path>& paths) const
{
    if (!config.use_cache) return;

    std::unique_lock lock(cacheMutex);

    // Éviction LRU
    if (resultCache.size() >= MAX_CACHE_SIZE) {
        auto lruKey = lruList.back();
        lruList.pop_back();
        lruIterators.erase(lruKey);
        resultCache.erase(lruKey);
    }

    CacheEntry entry;
    entry.paths = paths;
    entry.timestamp = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    entry.accessCount = 1;

    resultCache[key] = entry;
    lruList.push_front(key);
    lruIterators[key] = lruList.begin();
}

void GraphQuery::touchCacheEntry(const CacheKey& key) const
{
    auto it = lruIterators.find(key);
    if (it != lruIterators.end()) {
        lruList.splice(lruList.begin(), lruList, it->second);
    }

    auto cacheIt = resultCache.find(key);
    if (cacheIt != resultCache.end()) {
        cacheIt->second.accessCount++;
    }
}

void GraphQuery::clearCache()
{
    std::unique_lock lock(cacheMutex);
    resultCache.clear();
    lruList.clear();
    lruIterators.clear();
    cacheHits = 0;
    cacheMisses = 0;
}

void GraphQuery::setCacheSize(size_t max_entries)
{
    std::unique_lock lock(cacheMutex);
    while (resultCache.size() > max_entries) {
        auto lruKey = lruList.back();
        lruList.pop_back();
        lruIterators.erase(lruKey);
        resultCache.erase(lruKey);
    }
}

GraphQuery::CacheStats GraphQuery::getCacheStats() const
{
    CacheStats stats;
    stats.hits = cacheHits.load();
    stats.misses = cacheMisses.load();

    {
        std::shared_lock lock(cacheMutex);
        stats.size = resultCache.size();
    }

    size_t total = stats.hits + stats.misses;
    stats.hitRatio = total > 0 ? (double)stats.hits / total : 0.0;

    return stats;
}

// ========== REQUÊTES DE CHEMIN  ES ==========

std::vector<GraphQuery::Path> GraphQuery::findPaths(const std::string& from_id,
    const std::string& to_id,
    const NodeIndex& index,
    const GraphStore& graph) const
{
    QueryConfig currentConfig;
    {
        std::shared_lock lock(configMutex);
        currentConfig = config;
    }

    return findPaths(from_id, to_id, currentConfig.max_depth, index, graph);
}

std::vector<GraphQuery::Path> GraphQuery::findPaths(const std::string& from_id,
    const std::string& to_id,
    int max_depth,
    const NodeIndex& index,
    const GraphStore& graph) const
{
    std::vector<Path> results;

    // Vérifier l'existence des nœuds
    if (!index.exists(from_id) || !index.exists(to_id)) {
        return results;
    }

    // Vérifier le cache
    CacheKey key{ from_id, to_id, max_depth };
    if (getFromCache(key, results)) {
        return results;
    }

    uint64_t start_time = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();

    // BFS  
    results = bfsFindPaths(from_id, to_id, max_depth, index, graph, start_time);

    // Trier par confiance
    uint64_t current_time = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();

    std::sort(results.begin(), results.end(),
        [current_time](const Path& a, const Path& b) {
            return a.confidence > b.confidence;
        });

    // Limiter le nombre de résultats
    QueryConfig currentConfig;
    {
        std::shared_lock lock(configMutex);
        currentConfig = config;
    }

    if (results.size() > currentConfig.max_results) {
        results.resize(currentConfig.max_results);
    }

    // Mettre en cache
    addToCache(key, results);

    return results;
}

// ========== BFS   AVEC TIMEOUT & RECONSTRUCTION ==========

std::vector<GraphQuery::Path> GraphQuery::bfsFindPaths(
    const std::string& from_id,
    const std::string& to_id,
    int max_depth,
    const NodeIndex& index,
    const GraphStore& graph,
    uint64_t start_time) const
{
    std::vector<Path> results;

    QueryConfig currentConfig;
    {
        std::shared_lock lock(configMutex);
        currentConfig = config;
    }

    auto start_node_opt = index.getNode(from_id);
    auto target_node_opt = index.getNode(to_id);
    if (!start_node_opt || !target_node_opt) return results;

    // Structures pour BFS (pas de copies de visited par node)
    std::queue<std::string> q;
    std::unordered_set<std::string> visited;
    visited.reserve(4096);

    // parent[node] = pair(parent_id, edge_used_to_reach_node)
    std::unordered_map<std::string, std::pair<std::string, Edge>> parent;
    parent.reserve(4096);

    // depth map pour respecter max_depth
    std::unordered_map<std::string, int> depth;
    depth.reserve(4096);

    // init
    q.push(from_id);
    visited.insert(from_id);
    depth[from_id] = 0;

    size_t iterations = 0;

    while (!q.empty()) {
        std::string current = q.front();
        q.pop();

        int curDepth = depth[current];
        if (curDepth >= max_depth) continue;

        // timeout check périodique (toutes les 512 itérations)
        if ((++iterations & 0x1FF) == 0) {
            uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            if (now - start_time > currentConfig.timeout_ms) {
                break;
            }
        }

        //  la référence pour éviter copie
        const auto& edges = graph.getEdgesFromRef(current); // <- nécessite GraphStore::getEdgesFromRef

        for (const auto& edge : edges) {
            const std::string& nbr = edge.to;

            if (visited.find(nbr) != visited.end()) continue;

            // marquer et stocker parent
            visited.insert(nbr);
            parent[nbr] = std::make_pair(current, edge);
            depth[nbr] = curDepth + 1;

            // si on atteint la cible, reconstruire le chemin
            if (nbr == to_id) {
                // reconstruire en remontant parent[]
                Path path;
                std::vector<std::string> nodeIds;
                std::vector<Edge> pathEdges;

                // remonter de to_id vers from_id
                std::string walk = to_id;
                while (walk != from_id) {
                    auto pit = parent.find(walk);
                    if (pit == parent.end()) break; // sécurité
                    pathEdges.push_back(pit->second.second);
                    nodeIds.push_back(walk);
                    walk = pit->second.first;
                }
                nodeIds.push_back(from_id); // ajouter le départ

                // nodeIds est de la cible->source, on inverse pour source->target
                std::reverse(nodeIds.begin(), nodeIds.end());
                std::reverse(pathEdges.begin(), pathEdges.end());

                // remplir Path.nodes (on récupère les Node via index.getNode -> copie mais nécessaire)
                for (const auto& id : nodeIds) {
                    auto nopt = index.getNode(id);
                    if (nopt) path.nodes.push_back(*nopt);
                }
                path.edges = std::move(pathEdges);

                uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count();
                path.confidence = calculatePathConfidence(path, now);

                results.push_back(std::move(path));

                if (results.size() >= currentConfig.max_results) {
                    return results;
                }

                // ne pas return immédiatement : on peut vouloir plusieurs chemins
                continue;
            }

            // sinon, continuer BFS
            q.push(nbr);
        }
    }

    return results;
}

// ========== REQUÊTES DE VOISINAGE  ES ==========

std::vector<Node> GraphQuery::getNeighbors(const std::string& node_id,
    std::optional<std::string> action_type,
    std::optional<uint64_t> time_window,
    const NodeIndex& index,
    const GraphStore& graph) const
{
    std::vector<Node> neighbors;
    std::unordered_set<std::string> seen;

    // UTILISER la référence pour éviter copie
    const auto& edges = graph.getEdgesFromRef(node_id);

    uint64_t current_time = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();

    neighbors.reserve(edges.size());
    seen.reserve(edges.size());

    for (const auto& edge : edges) {
        if (action_type && edge.action != *action_type) continue;
        if (time_window && (current_time - edge.timestamp > *time_window)) continue;

        if (seen.find(edge.to) != seen.end()) continue;

        auto node_opt = index.getNode(edge.to);
        if (node_opt) {
            neighbors.push_back(*node_opt);
            seen.insert(edge.to);
        }
    }

    return neighbors;
}

// ========== DÉTECTION DE COMMUNAUTÉS  E ==========

std::vector<std::vector<Node>> GraphQuery::detectCommunities(const NodeIndex& index,
    const GraphStore& graph,
    size_t min_community_size) const
{
    std::vector<std::vector<Node>> communities;

    // on parcourt la liste d'IDs (moins de copies)
    auto ids = index.getAllNodeIds();
    std::unordered_set<std::string> unvisited;
    unvisited.reserve(ids.size());
    for (const auto& id : ids) unvisited.insert(id);

    while (!unvisited.empty()) {
        std::string start = *unvisited.begin();
        unvisited.erase(start);

        std::vector<Node> community;
        std::queue<std::string> q;
        q.push(start);

        while (!q.empty()) {
            auto current_id = q.front(); q.pop();

            auto current_node_opt = index.getNode(current_id);
            if (!current_node_opt) continue;

            community.push_back(*current_node_opt);

            // UTILISER la référence pour éviter copie
            const auto& edges = graph.getEdgesFromRef(current_id);
            for (const auto& edge : edges) {
                auto it = unvisited.find(edge.to);
                if (it != unvisited.end()) {
                    unvisited.erase(it);
                    q.push(edge.to);
                }
            }
        }

        if (community.size() >= min_community_size) {
            communities.push_back(std::move(community));
        }
    }

    return communities;
}

// ========== REQUÊTES TEMPORELLES  ES ==========

std::vector<Node> GraphQuery::getNodesActiveInWindow(uint64_t start,
    uint64_t end,
    const NodeIndex& index,
    const GraphStore& graph) const
{
    std::vector<Node> active_nodes;

    // Utiliser GraphStore.getEdgesModifiedSince() qui est  
    auto recentEdges = graph.getEdgesModifiedSince(start);

    std::unordered_set<std::string> active_ids;
    active_ids.reserve(recentEdges.size());

    for (const auto& edge : recentEdges) {
        if (edge.timestamp <= end) {
            active_ids.insert(edge.from);
            active_ids.insert(edge.to);
        }
    }

    active_nodes.reserve(active_ids.size());
    for (const auto& id : active_ids) {
        auto node_opt = index.getNode(id);
        if (node_opt) {
            active_nodes.push_back(*node_opt);
        }
    }

    return active_nodes;
}

// ========== STATISTIQUES AVEC CACHE ==========

GraphQuery::Aggregation GraphQuery::getStats(const NodeIndex& index,
    const GraphStore& graph) const
{
    Aggregation stats;
    auto ids = index.getAllNodeIds();

    stats.node_count = ids.size();

    size_t total_degree = 0;
    std::unordered_map<std::string, size_t> actionCounts;

    // Utiliser getTotalEdgeCount() qui est O(1)
    stats.edge_count = graph.getTotalEdgeCount();

    for (const auto& id : ids) {
        const auto& edges = graph.getEdgesFromRef(id);
        total_degree += edges.size();

        for (const auto& edge : edges) {
            actionCounts[edge.action]++;
        }

        auto node_opt = index.getNode(id);
        if (node_opt) stats.type_distribution[node_opt->type]++;
    }

    stats.average_degree = stats.node_count > 0 ?
        static_cast<double>(total_degree) / stats.node_count : 0.0;

    // Top 5 actions
    std::vector<std::pair<std::string, size_t>> sortedActions;
    sortedActions.reserve(actionCounts.size());
    for (const auto& [action, count] : actionCounts) {
        sortedActions.emplace_back(action, count);
    }

    std::sort(sortedActions.begin(), sortedActions.end(),
        [](const auto& a, const auto& b) { return a.second > b.second; });

    for (size_t i = 0; i < std::min(size_t(5), sortedActions.size()); i++) {
        stats.action_distribution[sortedActions[i].first] = sortedActions[i].second;
    }

    return stats;
}

// ========== MÉTHODES PRIVÉES ==========

double GraphQuery::calculatePathConfidence(const Path& path, uint64_t current_time) const
{
    if (path.nodes.empty()) return 0.0;

    double confidence = 1.0;

    // Plus le chemin est long, moins il est fiable
    confidence *= std::pow(0.9, std::max<size_t>(1, path.nodes.size() - 1));

    // L'ancienneté des arêtes réduit la confiance
    for (const auto& edge : path.edges) {
        double age_factor = 1.0 - std::min(1.0,
            (current_time - edge.timestamp) / (7.0 * 24 * 3600 * 1000.0)); // 1 semaine
        confidence *= age_factor;
    }

    return std::max(0.0, std::min(1.0, confidence));
}

std::vector<Node> GraphQuery::getAllNodes(const NodeIndex& index) const
{
    auto ids = index.getAllNodeIds();

    std::vector<Node> allNodes;
    allNodes.reserve(ids.size());

    for (const auto& id : ids) {
        auto node_opt = index.getNode(id);
        if (node_opt) {
            allNodes.push_back(*node_opt);
        }
    }

    return allNodes;
}