#include "NodeIndex.h"
#include <algorithm>

NodeIndex::NodeIndex(size_t cacheSize)
    : cacheSize(cacheSize)
{
}

// ========== Opérations de base ==========

void NodeIndex::addNode(const std::string& id, NodeType type)
{
    std::unique_lock<std::shared_mutex> lock(nodesMutex);

    auto it = nodes.find(id);
    if (it == nodes.end()) {
        Node newNode(id, type);
        nodes[id] = newNode;
        nodeCount.fetch_add(1, std::memory_order_relaxed);
        updateSecondaryIndexes(newNode);
    }
}

void NodeIndex::addNode(const std::string& id, NodeType type,
    const std::string& name, uint64_t timestamp)
{
    std::unique_lock<std::shared_mutex> lock(nodesMutex);

    auto it = nodes.find(id);
    if (it == nodes.end()) {
        Node newNode(id, type);
        newNode.name = name;
        newNode.firstSeen = timestamp;
        newNode.lastSeen = timestamp;
        nodes[id] = newNode;
        nodeCount.fetch_add(1, std::memory_order_relaxed);
        updateSecondaryIndexes(newNode);
    }
    else {
        it->second.lastSeen = timestamp;
        if (it->second.name.empty() && !name.empty()) {
            it->second.name = name;
        }
        updateCache(id, it->second);
    }
}
void NodeIndex::addNode(const std::string& id, NodeType type,
    const std::string& name, uint64_t timestamp,
    const std::string& process_guid)
{
    std::unique_lock<std::shared_mutex> lock(nodesMutex);
    auto it = nodes.find(id);
    if (it == nodes.end()) {
        Node newNode(id, type);
        newNode.name = name;
        newNode.firstSeen = timestamp;
        newNode.lastSeen = timestamp;
        newNode.process_guid = process_guid;  // ← ici c'est correct
        nodes[id] = newNode;
        nodeCount.fetch_add(1, std::memory_order_relaxed);
        updateSecondaryIndexes(newNode);
    }
    else {
        it->second.lastSeen = timestamp;
        it->second.process_guid = process_guid;
        if (it->second.name.empty() && !name.empty())
            it->second.name = name;
        updateCache(id, it->second);
    }
}
void NodeIndex::updateNodeTimestamp(const std::string& id, uint64_t timestamp)
{
    std::unique_lock<std::shared_mutex> nodesLock(nodesMutex);
    std::unique_lock<std::shared_mutex> timeLock(timeIndexMutex);

    auto it = nodes.find(id);
    if (it != nodes.end()) {
        // Remove from old bucket
        uint64_t oldBucket = it->second.lastSeen / 1000;
        auto& lastSeenIndex = indexByLastSeen[oldBucket];
        lastSeenIndex.erase(std::remove(lastSeenIndex.begin(), lastSeenIndex.end(), id),
            lastSeenIndex.end());
        if (lastSeenIndex.empty()) {
            indexByLastSeen.erase(oldBucket);
        }

        // Update timestamp and add to new bucket
        it->second.lastSeen = timestamp;
        uint64_t newBucket = timestamp / 1000;
        indexByLastSeen[newBucket].push_back(id);

        updateCache(id, it->second);
    }
}

// ========== Recherche ==========

bool NodeIndex::exists(const std::string& id) const
{
    auto cached = getFromCache(id);
    if (cached) {
        cacheHits.fetch_add(1, std::memory_order_relaxed);
        return true;
    }

    std::shared_lock<std::shared_mutex> lock(nodesMutex);
    cacheMisses.fetch_add(1, std::memory_order_relaxed);
    return nodes.find(id) != nodes.end();
}

NodeType NodeIndex::getType(const std::string& id) const
{
    auto cached = getFromCache(id);
    if (cached) {
        cacheHits.fetch_add(1, std::memory_order_relaxed);
        return cached->type;
    }

    std::shared_lock<std::shared_mutex> lock(nodesMutex);
    cacheMisses.fetch_add(1, std::memory_order_relaxed);
    auto it = nodes.find(id);
    return (it != nodes.end()) ? it->second.type : NodeType::UNKNOWN;
}

std::optional<Node> NodeIndex::getNode(const std::string& id) const
{
    auto cached = getFromCache(id);
    if (cached) {
        cacheHits.fetch_add(1, std::memory_order_relaxed);
        return *cached;
    }

    std::shared_lock<std::shared_mutex> lock(nodesMutex);
    cacheMisses.fetch_add(1, std::memory_order_relaxed);
    auto it = nodes.find(id);
    if (it != nodes.end()) {
        const_cast<NodeIndex*>(this)->updateCache(id, it->second);
        return it->second;
    }

    return std::nullopt;
}

// ========== Récupération de tous les nœuds ==========

std::vector<std::string> NodeIndex::getAllNodeIds() const
{
    std::shared_lock<std::shared_mutex> lock(nodesMutex);
    std::vector<std::string> ids;
    ids.reserve(nodes.size());
    for (const auto& [id, _] : nodes) {
        ids.push_back(id);
    }
    return ids;
}
std::vector<Node> NodeIndex::getAllNodes() const
{
    std::shared_lock<std::shared_mutex> lock(nodesMutex);

    std::vector<Node> result;
    result.reserve(nodes.size());

    for (const auto& [id, node] : nodes) {
        result.push_back(node);
    }

    return result;
}
std::vector<std::reference_wrapper<const Node>> NodeIndex::getAllNodesRef() const {
    std::shared_lock<std::shared_mutex> lock(nodesMutex);
    std::vector<std::reference_wrapper<const Node>> result;
    result.reserve(nodes.size());
    for (const auto& [_, node] : nodes) {
        result.push_back(std::cref(node)); // pas de copie
    }
    return result;
}

// ========== Tags ==========

void NodeIndex::addTag(const std::string& id, const std::string& tag)
{
    // Étape 1: Récupérer le nœud sous lock
    std::unique_lock<std::shared_mutex> nodesLock(nodesMutex);

    auto it = nodes.find(id);
    if (it != nodes.end()) {
        // Vérifier si le tag existe déjà
        if (std::find(it->second.tags.begin(), it->second.tags.end(), tag)
            == it->second.tags.end()) {

            // Ajouter le tag au nœud
            it->second.tags.push_back(tag);

            // Mettre à jour l'index des tags (avec vérification)
            {
                std::unique_lock<std::shared_mutex> tagLock(tagIndexMutex);
                auto& tagIdx = indexByTag[tag];
                if (!tagIdx) {
                    tagIdx = std::make_unique<TagIndex>();
                }

                std::unique_lock<std::shared_mutex> idxLock(tagIdx->mutex);
                tagIdx->ids.push_back(id);
            }

            updateCache(id, it->second);
        }
    }
}

bool NodeIndex::hasTag(const std::string& id, const std::string& tag) const
{
    auto cached = getFromCache(id);
    if (cached) {
        cacheHits.fetch_add(1, std::memory_order_relaxed);
        const auto& tags = cached->tags;
        return std::find(tags.begin(), tags.end(), tag) != tags.end();
    }

    std::shared_lock<std::shared_mutex> nodesLock(nodesMutex);
    cacheMisses.fetch_add(1, std::memory_order_relaxed);
    auto it = nodes.find(id);
    if (it != nodes.end()) {
        const auto& tags = it->second.tags;
        return std::find(tags.begin(), tags.end(), tag) != tags.end();
    }

    return false;
}

std::vector<std::string> NodeIndex::getTags(const std::string& id) const
{
    auto cached = getFromCache(id);
    if (cached) {
        cacheHits.fetch_add(1, std::memory_order_relaxed);
        return cached->tags;
    }

    std::shared_lock<std::shared_mutex> nodesLock(nodesMutex);
    cacheMisses.fetch_add(1, std::memory_order_relaxed);
    auto it = nodes.find(id);
    if (it != nodes.end()) {
        return it->second.tags;
    }

    return {};
}

// ========== Métriques ==========

void NodeIndex::setMetric(const std::string& id, const std::string& key, double value)
{
    Node copy;

    {
        std::unique_lock<std::shared_mutex> nodesLock(nodesMutex);

        auto it = nodes.find(id);
        if (it != nodes.end()) {    
            it->second.metrics[key] = value;
            copy = it->second;
        }
        else {
            return;
        }
    }

    updateCache(id, copy);
}

std::optional<double> NodeIndex::getMetric(const std::string& id, const std::string& key) const
{
    auto cached = getFromCache(id);

    if (cached) {
        cacheHits.fetch_add(1, std::memory_order_relaxed);

        auto mit = cached->metrics.find(key);
        if (mit != cached->metrics.end()) {
            return mit->second;
        }

        return std::nullopt;
    }

    std::shared_lock<std::shared_mutex> nodesLock(nodesMutex);

    auto it = nodes.find(id);

    if (it != nodes.end()) {
        cacheMisses.fetch_add(1, std::memory_order_relaxed);

        auto mit = it->second.metrics.find(key);
        if (mit != it->second.metrics.end()) {
            return mit->second;
        }
    }

    return std::nullopt;
}

// ========== Recherches avancées ==========

std::vector<Node> NodeIndex::findNodesByType(NodeType type) const
{
    std::shared_lock<std::shared_mutex> typeLock(typeIndexMutex);

    auto it = indexByType.find(type);
    if (it == indexByType.end()) {
        return {};
    }

    std::shared_lock<std::shared_mutex> indexLock(it->second->mutex);
    std::vector<Node> result;
    result.reserve(it->second->ids.size());

    for (const auto& id : it->second->ids) {
        auto node = getNode(id);
        if (node) {
            result.push_back(*node);
        }
    }

    return result;
}

std::vector<Node> NodeIndex::findNodesByTag(const std::string& tag) const
{
    std::shared_lock<std::shared_mutex> tagLock(tagIndexMutex);

    auto it = indexByTag.find(tag);
    if (it == indexByTag.end()) {
        return {};
    }

    std::shared_lock<std::shared_mutex> indexLock(it->second->mutex);
    std::vector<Node> result;
    result.reserve(it->second->ids.size());

    for (const auto& id : it->second->ids) {
        auto node = getNode(id);
        if (node) {
            result.push_back(*node);
        }
    }

    return result;
}

std::vector<Node> NodeIndex::findNodesByNamePrefix(const std::string& prefix) const
{
    std::shared_lock<std::shared_mutex> nodesLock(nodesMutex);

    std::vector<Node> result;
    for (const auto& [id, node] : nodes) {
        if (node.name.substr(0, prefix.length()) == prefix) {
            result.push_back(node);
        }
    }
    return result;
}

std::vector<Node> NodeIndex::findNodesActiveBetween(uint64_t start, uint64_t end) const
{
    std::shared_lock<std::shared_mutex> timeLock(timeIndexMutex);

    std::vector<Node> result;

    auto startIt = indexByLastSeen.lower_bound(start);
    auto endIt = indexByLastSeen.upper_bound(end);

    for (auto it = startIt; it != endIt; ++it) {
        for (const auto& id : it->second) {
            auto node = getNode(id);
            if (node && node->firstSeen <= end) {
                result.push_back(*node);
            }
        }
    }

    return result;
}

// ========== Cache et statistiques ==========

void NodeIndex::setCacheSize(size_t size)
{
    std::unique_lock<std::shared_mutex> cacheLock(cacheMutex);
    cacheSize = size;

    while (lruList.size() > cacheSize) {
        auto last = lruList.back();
        lruList.pop_back();
        lruIterators.erase(last);
        cache.erase(last);
    }
}

void NodeIndex::clearCache()
{
    std::unique_lock<std::shared_mutex> cacheLock(cacheMutex);
    cache.clear();
    lruList.clear();
    lruIterators.clear();
    cacheHits = 0;
    cacheMisses = 0;
}

size_t NodeIndex::getNodeCount() const
{
    return nodeCount.load(std::memory_order_relaxed);
}

NodeIndex::CacheStats NodeIndex::getCacheStats() const
{
    CacheStats stats;
    stats.hits = cacheHits.load();
    stats.misses = cacheMisses.load();

    {
        std::shared_lock<std::shared_mutex> cacheLock(cacheMutex);
        stats.size = cache.size();
    }

    size_t total = stats.hits + stats.misses;
    stats.hitRatio = total > 0 ? (double)stats.hits / total : 0.0;

    return stats;
}

// ========== Maintenance ==========

void NodeIndex::cleanupOldNodes(uint64_t cutoffTime)
{
    std::vector<std::string> idsToRemove;

    // Collecter les IDs à supprimer
    {
        std::shared_lock<std::shared_mutex> nodesLock(nodesMutex);
        for (const auto& [id, node] : nodes) {
            if (node.lastSeen < cutoffTime) {
                idsToRemove.push_back(id);
            }
        }
    }

    // Supprimer chaque ID un par un (pour bien nettoyer les index)
    for (const auto& id : idsToRemove) {
        std::unique_lock<std::shared_mutex> nodesLock(nodesMutex);
        auto it = nodes.find(id);
        if (it != nodes.end()) {
            // Nettoyer les index secondaires
            removeFromSecondaryIndexes(it->second);

            // Supprimer du cache
            {
                std::unique_lock<std::shared_mutex> cacheLock(cacheMutex);
                auto cacheIt = cache.find(id);
                if (cacheIt != cache.end()) {
                    auto lruIt = lruIterators.find(id);
                    if (lruIt != lruIterators.end()) {
                        lruList.erase(lruIt->second);
                        lruIterators.erase(lruIt);
                    }
                    cache.erase(cacheIt);
                }
            }

            // Supprimer le nœud
            nodes.erase(it);
            nodeCount.fetch_sub(1, std::memory_order_relaxed);
        }
    }
}

void NodeIndex::refreshCache()
{
    std::unique_lock<std::shared_mutex> nodesLock(nodesMutex);
    std::unique_lock<std::shared_mutex> cacheLock(cacheMutex);

    uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();

    auto it = cache.begin();
    while (it != cache.end()) {
        if (now - it->second.lastAccess > CACHE_TTL_MS ||
            it->second.accessCount > MAX_CACHE_ACCESS_BEFORE_REFRESH) {
            auto lruIt = lruIterators.find(it->first);
            if (lruIt != lruIterators.end()) {
                lruList.erase(lruIt->second);
                lruIterators.erase(lruIt);
            }
            it = cache.erase(it);
        }
        else {
            ++it;
        }
    }
}
void NodeIndex::cleanupOldNodesSmart(
    uint64_t now,
    const CleanupPolicy& policy,
    const std::unordered_set<std::string>& protectedNodes)
{
    std::vector<std::string> idsToRemove;

    {
        std::shared_lock<std::shared_mutex> nodesLock(nodesMutex);

        for (const auto& [id, node] : nodes) {
            if (protectedNodes.find(id) != protectedNodes.end()) {
                continue;
            }

            uint64_t ttl = policy.defaultTtlMs;

            switch (node.type) {
            case NodeType::PROCESS:
                ttl = policy.processTtlMs;
                break;
            case NodeType::FILE:
            case NodeType::REGISTRY:
            case NodeType::NETWORK:
            case NodeType::UNKNOWN:
            default:
                ttl = policy.artifactTtlMs;
                break;
            }

            if (policy.pinnedNodes.find(id) != policy.pinnedNodes.end()) {
                ttl = std::max(ttl, policy.pinnedNodeMinTtlMs);
            }

            auto metricIt = node.metrics.find("behavioral_score");
            if (metricIt != node.metrics.end() &&
                metricIt->second >= policy.suspiciousBehavioralScore) {
                ttl = std::max(ttl, policy.suspiciousNodeMinTtlMs);
            }

            if (node.lastSeen == 0) {
                continue;
            }

            if (now > node.lastSeen && (now - node.lastSeen) > ttl) {
                idsToRemove.push_back(id);
            }
        }
    }

    for (const auto& id : idsToRemove) {
        std::unique_lock<std::shared_mutex> nodesLock(nodesMutex);
        auto it = nodes.find(id);

        if (it == nodes.end()) {
            continue;
        }

        removeFromSecondaryIndexes(it->second);

        {
            std::unique_lock<std::shared_mutex> cacheLock(cacheMutex);
            auto cacheIt = cache.find(id);
            if (cacheIt != cache.end()) {
                auto lruIt = lruIterators.find(id);
                if (lruIt != lruIterators.end()) {
                    lruList.erase(lruIt->second);
                    lruIterators.erase(lruIt);
                }
                cache.erase(cacheIt);
            }
        }

        nodes.erase(it);
        nodeCount.fetch_sub(1, std::memory_order_relaxed);
    }
    // V18 — cleanup empty time buckets after node deletion
    {
        std::unique_lock<std::shared_mutex> timeLock(timeIndexMutex);
        for (auto it = indexByFirstSeen.begin(); it != indexByFirstSeen.end(); ) {
            if (it->second.empty()) {
                it = indexByFirstSeen.erase(it);
            }
            else {
                ++it;
            }
        }
        for (auto it = indexByLastSeen.begin(); it != indexByLastSeen.end(); ) {
            if (it->second.empty()) {
                it = indexByLastSeen.erase(it);
            }
            else {
                ++it;
            }
        }
    }
}

// ========== Méthodes privées ==========

void NodeIndex::updateCache(const std::string& id, const Node& node) const
{
    std::unique_lock<std::shared_mutex> cacheLock(cacheMutex);

    auto it = cache.find(id);
    if (it != cache.end()) {
        it->second.node = node;
        it->second.accessCount++;
        it->second.lastAccess = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();

        auto lruIt = lruIterators.find(id);
        if (lruIt != lruIterators.end()) {
            lruList.splice(lruList.begin(), lruList, lruIt->second);
        }
    }
    else {
        if (cache.size() >= cacheSize) {
            std::string lruKey = lruList.back();
            lruList.pop_back();
            lruIterators.erase(lruKey);
            cache.erase(lruKey);
        }

        CacheEntry entry;
        entry.node = node;
        entry.accessCount = 1;
        entry.lastAccess = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();

        lruList.push_front(id);
        lruIterators[id] = lruList.begin();
        cache[id] = entry;
    }
}

std::optional<Node> NodeIndex::getFromCache(const std::string& id) const
{
    {
        std::shared_lock<std::shared_mutex> cacheLock(cacheMutex);

        auto it = cache.find(id);
        if (it == cache.end()) {
            return std::nullopt;
        }
    }

    // hors shared_lock
    const_cast<NodeIndex*>(this)->touchCacheEntry(id);

    std::shared_lock<std::shared_mutex> cacheLock(cacheMutex);

    auto it = cache.find(id);
    if (it != cache.end()) {
        return it->second.node;
    }

    return std::nullopt;
}

void NodeIndex::touchCacheEntry(const std::string& id) const
{
    std::unique_lock<std::shared_mutex> cacheLock(cacheMutex);

    auto it = cache.find(id);
    if (it != cache.end()) {
        it->second.accessCount++;
        it->second.lastAccess =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();

        auto lruIt = lruIterators.find(id);
        if (lruIt != lruIterators.end()) {
            lruList.splice(lruList.begin(), lruList, lruIt->second);
        }
    }
}

void NodeIndex::updateSecondaryIndexes(const Node& node)
{
    // Index par type
    {
        std::unique_lock<std::shared_mutex> typeLock(typeIndexMutex);
        auto& typeIdx = indexByType[node.type];
        if (!typeIdx) {
            typeIdx = std::make_unique<TypeIndex>();
        }
        std::unique_lock<std::shared_mutex> idxLock(typeIdx->mutex);
        typeIdx->ids.push_back(node.id);
    }

    // Index par tag 
    {
        std::unique_lock<std::shared_mutex> tagLock(tagIndexMutex);
        for (const auto& tag : node.tags) {
            auto& tagIdx = indexByTag[tag];
            if (!tagIdx) {
                tagIdx = std::make_unique<TagIndex>();
            }
            std::unique_lock<std::shared_mutex> idxLock(tagIdx->mutex);
            tagIdx->ids.push_back(node.id);
        }
    }

    // Index temporels
    {
        std::unique_lock<std::shared_mutex> timeLock(timeIndexMutex);
        if (node.firstSeen > 0) {
            uint64_t bucket = node.firstSeen / 1000;  // v16 — 1-second buckets
            indexByFirstSeen[bucket].push_back(node.id);
        }
        if (node.lastSeen > 0) {
            uint64_t bucket = node.lastSeen / 1000;  // v16
            indexByLastSeen[bucket].push_back(node.id);
        }
    }
}

void NodeIndex::removeFromSecondaryIndexes(const Node& node)
{
    // Index par type
    {
        std::unique_lock<std::shared_mutex> typeLock(typeIndexMutex);
        auto typeIt = indexByType.find(node.type);
        if (typeIt != indexByType.end()) {
            std::unique_lock<std::shared_mutex> idxLock(typeIt->second->mutex);
            auto& ids = typeIt->second->ids;
            ids.erase(std::remove(ids.begin(), ids.end(), node.id), ids.end());
            if (ids.empty()) {
                indexByType.erase(typeIt);
            }
        }
    }

    // Index par tag
    {
        std::unique_lock<std::shared_mutex> tagLock(tagIndexMutex);
        for (const auto& tag : node.tags) {
            auto tagIt = indexByTag.find(tag);
            if (tagIt != indexByTag.end()) {
                std::unique_lock<std::shared_mutex> idxLock(tagIt->second->mutex);
                auto& ids = tagIt->second->ids;
                ids.erase(std::remove(ids.begin(), ids.end(), node.id), ids.end());
                if (ids.empty()) {
                    indexByTag.erase(tagIt);
                }
            }
        }
    }

    // Index temporels
    {
        std::unique_lock<std::shared_mutex> timeLock(timeIndexMutex);
        uint64_t firstBucket = node.firstSeen / 1000;
        auto firstIt = indexByFirstSeen.find(firstBucket);
        if (firstIt != indexByFirstSeen.end()) {
            auto& ids = firstIt->second;
            ids.erase(std::remove(ids.begin(), ids.end(), node.id), ids.end());
            if (ids.empty()) {
                indexByFirstSeen.erase(firstIt);
            }
        }

        uint64_t lastBucket = node.lastSeen / 1000;
        auto lastIt = indexByLastSeen.find(lastBucket);
        if (lastIt != indexByLastSeen.end()) {
            auto& ids = lastIt->second;
            ids.erase(std::remove(ids.begin(), ids.end(), node.id), ids.end());
            if (ids.empty()) {
                indexByLastSeen.erase(lastIt);
            }
        }
    }
}///////////////////////////////////
void NodeIndex::clearAll()
{
    {
        std::unique_lock<std::shared_mutex> nodesLock(nodesMutex);
        nodes.clear();
    }
    nodeCount.store(0, std::memory_order_relaxed);

    {
        std::unique_lock<std::shared_mutex> typeLock(typeIndexMutex);
        indexByType.clear();
    }

    {
        std::unique_lock<std::shared_mutex> tagLock(tagIndexMutex);
        indexByTag.clear();
    }

    {
        std::unique_lock<std::shared_mutex> timeLock(timeIndexMutex);
        indexByFirstSeen.clear();
        indexByLastSeen.clear();
    }

    clearCache();
}
