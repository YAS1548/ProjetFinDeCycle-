/// PersistentStore.cpp
#include "PersistentStore.h"
#include <fstream>
#include <sstream>
#include <filesystem>
#include <zlib.h>
#include <vector>
#include <algorithm>
#include <iostream>

// ========== Helpers de compression ==========
static double readMetricOrDefault(const Node& node, const std::string& key);
static BehavioralFeatures extractBehavioralFeatures(const Node& node);
static bool hasAnyBehavioralMetric(const Node& node);
static void restoreBehavioralFeatures(
    const std::string& nodeId,
    const BehavioralFeatures& metrics,
    NodeIndex& index);

static std::vector<char> compressData(const std::vector<char>& data) {
    uLongf compressedSize = compressBound(data.size());
    std::vector<char> compressed(compressedSize);

    if (compress(reinterpret_cast<Bytef*>(compressed.data()), &compressedSize,
        reinterpret_cast<const Bytef*>(data.data()), data.size()) != Z_OK) {
        throw std::runtime_error("Compression failed");
    }

    compressed.resize(compressedSize);
    return compressed;
}

static std::vector<char> decompressData(const std::vector<char>& compressed, uLongf originalSize) {
    std::vector<char> decompressed(originalSize);

    if (uncompress(reinterpret_cast<Bytef*>(decompressed.data()), &originalSize,
        reinterpret_cast<const Bytef*>(compressed.data()), compressed.size()) != Z_OK) {
        throw std::runtime_error("Decompression failed");
    }

    return decompressed;
}

// ========== Sauvegarde complète avec compression ==========

void PersistentStore::saveSnapshot(const std::string& path,
    const GraphStore& graph,
    const NodeIndex& index)
{
    std::filesystem::create_directories(std::filesystem::path(path).parent_path());

    std::stringstream buffer;

    uint32_t magic = 0x47524150; // GRAP
    uint32_t version = 2;        // bump version
    buffer.write(reinterpret_cast<const char*>(&magic), sizeof(magic));
    buffer.write(reinterpret_cast<const char*>(&version), sizeof(version));

    auto node_ids = graph.getAllNodeIds();
    uint64_t node_count = node_ids.size();
    buffer.write(reinterpret_cast<const char*>(&node_count), sizeof(node_count));

    std::vector<std::pair<std::string, BehavioralFeatures>> metricsEntries;

    for (const auto& id : node_ids) {
        auto node_opt = index.getNode(id);
        if (node_opt) {
            saveNode(buffer, *node_opt);

            if (hasAnyBehavioralMetric(*node_opt)) {
                metricsEntries.push_back({ id, extractBehavioralFeatures(*node_opt) });
            }
        }
    }

    auto all_edges = graph.getAllEdges();
    uint64_t edge_count = all_edges.size();
    buffer.write(reinterpret_cast<const char*>(&edge_count), sizeof(edge_count));

    for (const auto& edge : all_edges) {
        saveEdge(buffer, edge);
    }

    uint64_t metrics_count = metricsEntries.size();
    buffer.write(reinterpret_cast<const char*>(&metrics_count), sizeof(metrics_count));

    for (const auto& [node_id, metrics] : metricsEntries) {
        saveString(buffer, node_id);
        saveMetrics(buffer, metrics);
    }

    std::string bufferStr = buffer.str();
    std::vector<char> data(bufferStr.begin(), bufferStr.end());
    auto compressed = compressData(data);

    std::ofstream file(path, std::ios::binary);
    if (!file) {
        throw std::runtime_error("Cannot open file for writing: " + path);
    }

    uint64_t originalSize = data.size();
    file.write(reinterpret_cast<const char*>(&originalSize), sizeof(originalSize));
    file.write(compressed.data(), compressed.size());

    if (!file) {
        throw std::runtime_error("Failed to write snapshot: " + path);
    }
}

void PersistentStore::loadSnapshot(const std::string& path,
    GraphStore& graph,
    NodeIndex& index)
{
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        throw std::runtime_error("Cannot open file for reading: " + path);
    }

    // Taille totale du fichier
    file.seekg(0, std::ios::end);
    size_t fileSize = static_cast<size_t>(file.tellg());
    file.seekg(0, std::ios::beg);

    std::cout << "[PersistentStore] Fichier: " << path << std::endl;
    std::cout << "[PersistentStore] Taille fichier: " << fileSize << " bytes" << std::endl;

    uint64_t originalSize = 0;
    file.read(reinterpret_cast<char*>(&originalSize), sizeof(originalSize));
    if (!file) {
        throw std::runtime_error("Corrupted snapshot: cannot read original size");
    }

    std::cout << "[PersistentStore] originalSize lu: " << originalSize << std::endl;

    size_t compressedSize = fileSize - sizeof(originalSize);
    std::cout << "[PersistentStore] compressedSize: " << compressedSize << std::endl;

    std::vector<char> compressed(compressedSize);
    file.read(compressed.data(), compressedSize);
    if (!file) {
        throw std::runtime_error("Corrupted snapshot: cannot read compressed data");
    }

    auto data = decompressData(compressed, originalSize);
    std::string dataStr(data.begin(), data.end());
    std::stringstream buffer(dataStr);

    uint32_t magic = 0;
    uint32_t version = 0;
    buffer.read(reinterpret_cast<char*>(&magic), sizeof(magic));
    buffer.read(reinterpret_cast<char*>(&version), sizeof(version));

    std::cout << "[PersistentStore] magic=0x" << std::hex << magic
        << " version=" << std::dec << version << std::endl;

    if (magic != 0x47524150) {
        throw std::runtime_error("Invalid snapshot format");
    }
    if (version != 2) {
        throw std::runtime_error("Unsupported snapshot version");
    }

    graph.clear();
    index.clearAll();

    uint64_t node_count = 0;
    buffer.read(reinterpret_cast<char*>(&node_count), sizeof(node_count));
    if (!buffer) {
        throw std::runtime_error("Corrupted snapshot: node count");
    }

    for (uint64_t i = 0; i < node_count; ++i) {
        Node node = loadNode(buffer);
        graph.addOrUpdateNode(node.id);
        index.addNode(node.id, node.type, node.name, node.firstSeen);
        index.updateNodeTimestamp(node.id, node.lastSeen);
        for (const auto& tag : node.tags) {
            index.addTag(node.id, tag);
        }
        for (const auto& [key, value] : node.metrics) {
            index.setMetric(node.id, key, value);
        }
    }

    uint64_t edge_count = 0;
    buffer.read(reinterpret_cast<char*>(&edge_count), sizeof(edge_count));
    if (!buffer) {
        throw std::runtime_error("Corrupted snapshot: edge count");
    }

    for (uint64_t i = 0; i < edge_count; ++i) {
        Edge edge = loadEdge(buffer);
        graph.addEdge(edge.from, edge.to, edge.action, edge.timestamp, edge.confidence, edge.metadata);
    }

    uint64_t metrics_count = 0;
    buffer.read(reinterpret_cast<char*>(&metrics_count), sizeof(metrics_count));
    if (!buffer) {
        throw std::runtime_error("Corrupted snapshot: metrics count");
    }

    for (uint64_t i = 0; i < metrics_count; ++i) {
        std::string node_id = loadString(buffer);
        BehavioralFeatures metrics = loadMetrics(buffer);
        restoreBehavioralFeatures(node_id, metrics, index);
    }
}
// ========== Sauvegarde incrémentale ==========

void PersistentStore::incrementalBackup(uint64_t since_timestamp,
    const std::string& backup_path,
    const GraphStore& graph,
    const NodeIndex& index)
{
    std::filesystem::create_directories(backup_path);

    std::string filename = backup_path + "/inc_" +
        std::to_string(since_timestamp) + ".bin";

    std::ofstream file(filename, std::ios::binary);
    if (!file) {
        return;
    }

    uint32_t magic = 0x494E4352; // INCR
    uint32_t version = 2;
    file.write(reinterpret_cast<const char*>(&magic), sizeof(magic));
    file.write(reinterpret_cast<const char*>(&version), sizeof(version));
    file.write(reinterpret_cast<const char*>(&since_timestamp), sizeof(since_timestamp));

    auto modified_nodes = graph.getNodesModifiedSince(since_timestamp);
    uint64_t node_count = modified_nodes.size();
    file.write(reinterpret_cast<const char*>(&node_count), sizeof(node_count));

    std::vector<std::pair<std::string, BehavioralFeatures>> metricsEntries;

    for (const auto& node_id : modified_nodes) {
        auto node_opt = index.getNode(node_id);
        if (node_opt) {
            saveNode(file, *node_opt);

            if (hasAnyBehavioralMetric(*node_opt)) {
                metricsEntries.push_back({ node_id, extractBehavioralFeatures(*node_opt) });
            }
        }
    }

    auto modified_edges = graph.getEdgesModifiedSince(since_timestamp);
    uint64_t edge_count = modified_edges.size();
    file.write(reinterpret_cast<const char*>(&edge_count), sizeof(edge_count));

    for (const auto& edge : modified_edges) {
        saveEdge(file, edge);
    }

    uint64_t metrics_count = metricsEntries.size();
    file.write(reinterpret_cast<const char*>(&metrics_count), sizeof(metrics_count));

    for (const auto& [node_id, metrics] : metricsEntries) {
        saveString(file, node_id);
        saveMetrics(file, metrics);
    }
}


// ========== Restauration depuis backup ==========

void PersistentStore::restoreFromBackup(const std::string& backup_path,
    uint64_t timestamp,
    GraphStore& graph,
    NodeIndex& index)
{
    graph.clear();
    index.clearAll();

    std::vector<std::pair<uint64_t, std::string>> backup_files;

    for (const auto& entry : std::filesystem::directory_iterator(backup_path)) {
        if (entry.path().extension() != ".bin") {
            continue;
        }

        std::string filename = entry.path().filename().string();
        if (filename.rfind("inc_", 0) != 0) {
            continue;
        }

        size_t pos = filename.find(".bin");
        if (pos == std::string::npos) {
            continue;
        }

        uint64_t ts = std::stoull(filename.substr(4, pos - 4));
        backup_files.push_back({ ts, entry.path().string() });
    }

    std::sort(backup_files.begin(), backup_files.end());

    for (const auto& [ts, filepath] : backup_files) {
        if (ts > timestamp) {
            break;
        }

        std::ifstream f(filepath, std::ios::binary);
        if (!f) {
            continue;
        }

        uint32_t magic = 0;
        uint32_t version = 0;
        uint64_t backup_time = 0;

        f.read(reinterpret_cast<char*>(&magic), sizeof(magic));
        f.read(reinterpret_cast<char*>(&version), sizeof(version));
        f.read(reinterpret_cast<char*>(&backup_time), sizeof(backup_time));

        if (!f || magic != 0x494E4352 || version != 2) {
            std::cerr << "Invalid backup: " << filepath << std::endl;
            continue;
        }

        uint64_t node_count = 0;
        f.read(reinterpret_cast<char*>(&node_count), sizeof(node_count));
        if (!f) {
            std::cerr << "Corrupted backup node_count: " << filepath << std::endl;
            continue;
        }

        for (uint64_t i = 0; i < node_count; ++i) {
            Node node = loadNode(f);
            graph.addOrUpdateNode(node.id);
            index.addNode(node.id, node.type, node.name, node.firstSeen);
            index.updateNodeTimestamp(node.id, node.lastSeen);

            for (const auto& tag : node.tags) {
                index.addTag(node.id, tag);
            }
            for (const auto& [key, value] : node.metrics) {
                index.setMetric(node.id, key, value);
            }
        }

        uint64_t edge_count = 0;
        f.read(reinterpret_cast<char*>(&edge_count), sizeof(edge_count));
        if (!f) {
            std::cerr << "Corrupted backup edge_count: " << filepath << std::endl;
            continue;
        }

        for (uint64_t i = 0; i < edge_count; ++i) {
            Edge edge = loadEdge(f);
            graph.addEdge(edge.from, edge.to, edge.action, edge.timestamp, edge.confidence, edge.metadata);
        }

        uint64_t metrics_count = 0;
        f.read(reinterpret_cast<char*>(&metrics_count), sizeof(metrics_count));
        if (!f) {
            std::cerr << "Corrupted backup metrics_count: " << filepath << std::endl;
            continue;
        }

        for (uint64_t i = 0; i < metrics_count; ++i) {
            std::string node_id = loadString(f);
            BehavioralFeatures metrics = loadMetrics(f);
            restoreBehavioralFeatures(node_id, metrics, index);
        }
    }
}


// ========== Méthodes privées ==========


void PersistentStore::saveString(std::ostream& file, const std::string& str) {
    uint64_t len = str.size();
    file.write(reinterpret_cast<const char*>(&len), sizeof(len));
    if (len > 0) {
        file.write(str.c_str(), len);
    }
}

std::string PersistentStore::loadString(std::istream& file) {
    uint64_t len;
    file.read(reinterpret_cast<char*>(&len), sizeof(len));
    if (!file) throw std::runtime_error("Corrupted data: string length");

    std::string str(len, '\0');
    if (len > 0) {
        file.read(&str[0], len);
        if (!file) throw std::runtime_error("Corrupted data: string content");
    }
    return str;
}

void PersistentStore::saveNode(std::ostream& file, const Node& node) {
    saveString(file, node.id);
    uint32_t type = static_cast<uint32_t>(node.type);
    file.write(reinterpret_cast<const char*>(&type), sizeof(type));
    saveString(file, node.name);
    file.write(reinterpret_cast<const char*>(&node.firstSeen), sizeof(node.firstSeen));
    file.write(reinterpret_cast<const char*>(&node.lastSeen), sizeof(node.lastSeen));
}

Node PersistentStore::loadNode(std::istream& file) {
    Node node;
    node.id = loadString(file);
    uint32_t type;
    file.read(reinterpret_cast<char*>(&type), sizeof(type));
    if (!file) throw std::runtime_error("Corrupted data: node type");

    node.type = static_cast<NodeType>(type);
    node.name = loadString(file);
    file.read(reinterpret_cast<char*>(&node.firstSeen), sizeof(node.firstSeen));
    file.read(reinterpret_cast<char*>(&node.lastSeen), sizeof(node.lastSeen));

    if (!file) throw std::runtime_error("Corrupted data: node timestamps");

    return node;
}

void PersistentStore::saveEdge(std::ostream& file, const Edge& edge) {
    saveString(file, edge.from);
    saveString(file, edge.to);
    saveString(file, edge.action);
    file.write(reinterpret_cast<const char*>(&edge.timestamp), sizeof(edge.timestamp));
    file.write(reinterpret_cast<const char*>(&edge.confidence), sizeof(edge.confidence));
}

Edge PersistentStore::loadEdge(std::istream& file) {
    Edge edge;
    edge.from = loadString(file);
    edge.to = loadString(file);
    edge.action = loadString(file);
    file.read(reinterpret_cast<char*>(&edge.timestamp), sizeof(edge.timestamp));
    file.read(reinterpret_cast<char*>(&edge.confidence), sizeof(edge.confidence));

    if (!file) throw std::runtime_error("Corrupted data: edge");

    return edge;
}

void PersistentStore::saveMetrics(std::ostream& file, const BehavioralFeatures& metrics) {
    file.write(reinterpret_cast<const char*>(&metrics.graph_centrality), sizeof(metrics.graph_centrality));
    file.write(reinterpret_cast<const char*>(&metrics.betweenness_centrality), sizeof(metrics.betweenness_centrality));
    file.write(reinterpret_cast<const char*>(&metrics.clustering_coefficient), sizeof(metrics.clustering_coefficient));
    file.write(reinterpret_cast<const char*>(&metrics.event_burst_score), sizeof(metrics.event_burst_score));
    file.write(reinterpret_cast<const char*>(&metrics.periodicity_score), sizeof(metrics.periodicity_score));
    file.write(reinterpret_cast<const char*>(&metrics.time_anomaly_score), sizeof(metrics.time_anomaly_score));
    file.write(reinterpret_cast<const char*>(&metrics.kill_chain_progression), sizeof(metrics.kill_chain_progression));
    file.write(reinterpret_cast<const char*>(&metrics.file_entropy_change), sizeof(metrics.file_entropy_change));
    file.write(reinterpret_cast<const char*>(&metrics.network_diversity), sizeof(metrics.network_diversity));
    file.write(reinterpret_cast<const char*>(&metrics.registry_tampering_score), sizeof(metrics.registry_tampering_score));
    file.write(reinterpret_cast<const char*>(&metrics.beaconing_score), sizeof(metrics.beaconing_score));
    file.write(reinterpret_cast<const char*>(&metrics.process_access_risk), sizeof(metrics.process_access_risk));
    file.write(reinterpret_cast<const char*>(&metrics.module_load_risk), sizeof(metrics.module_load_risk));
    file.write(reinterpret_cast<const char*>(&metrics.file_destruction_score), sizeof(metrics.file_destruction_score));
    file.write(reinterpret_cast<const char*>(&metrics.persistence_abuse_score), sizeof(metrics.persistence_abuse_score));
    file.write(reinterpret_cast<const char*>(&metrics.lolbin_activity_score), sizeof(metrics.lolbin_activity_score));
    file.write(reinterpret_cast<const char*>(&metrics.cross_domain_activity_score), sizeof(metrics.cross_domain_activity_score));
}

BehavioralFeatures PersistentStore::loadMetrics(std::istream& file) {
    BehavioralFeatures metrics;
    file.read(reinterpret_cast<char*>(&metrics.graph_centrality), sizeof(metrics.graph_centrality));
    file.read(reinterpret_cast<char*>(&metrics.betweenness_centrality), sizeof(metrics.betweenness_centrality));
    file.read(reinterpret_cast<char*>(&metrics.clustering_coefficient), sizeof(metrics.clustering_coefficient));
    file.read(reinterpret_cast<char*>(&metrics.event_burst_score), sizeof(metrics.event_burst_score));
    file.read(reinterpret_cast<char*>(&metrics.periodicity_score), sizeof(metrics.periodicity_score));
    file.read(reinterpret_cast<char*>(&metrics.time_anomaly_score), sizeof(metrics.time_anomaly_score));
    file.read(reinterpret_cast<char*>(&metrics.kill_chain_progression), sizeof(metrics.kill_chain_progression));
    file.read(reinterpret_cast<char*>(&metrics.file_entropy_change), sizeof(metrics.file_entropy_change));
    file.read(reinterpret_cast<char*>(&metrics.network_diversity), sizeof(metrics.network_diversity));
    file.read(reinterpret_cast<char*>(&metrics.registry_tampering_score), sizeof(metrics.registry_tampering_score));
    file.read(reinterpret_cast<char*>(&metrics.beaconing_score), sizeof(metrics.beaconing_score));
    file.read(reinterpret_cast<char*>(&metrics.process_access_risk), sizeof(metrics.process_access_risk));
    file.read(reinterpret_cast<char*>(&metrics.module_load_risk), sizeof(metrics.module_load_risk));
    file.read(reinterpret_cast<char*>(&metrics.file_destruction_score), sizeof(metrics.file_destruction_score));
    file.read(reinterpret_cast<char*>(&metrics.persistence_abuse_score), sizeof(metrics.persistence_abuse_score));
    file.read(reinterpret_cast<char*>(&metrics.lolbin_activity_score), sizeof(metrics.lolbin_activity_score));
    file.read(reinterpret_cast<char*>(&metrics.cross_domain_activity_score), sizeof(metrics.cross_domain_activity_score));
    if (!file) throw std::runtime_error("Corrupted data: metrics");

    return metrics;
}
static double readMetricOrDefault(const Node& node, const std::string& key) {
    auto it = node.metrics.find(key);
    return (it != node.metrics.end()) ? it->second : 0.0;
}

static BehavioralFeatures extractBehavioralFeatures(const Node& node) {
    BehavioralFeatures metrics;
    metrics.graph_centrality = readMetricOrDefault(node, "graph_centrality");
    metrics.betweenness_centrality = readMetricOrDefault(node, "betweenness_centrality");
    metrics.clustering_coefficient = readMetricOrDefault(node, "clustering_coefficient");
    metrics.event_burst_score = readMetricOrDefault(node, "event_burst_score");
    metrics.periodicity_score = readMetricOrDefault(node, "periodicity_score");
    metrics.time_anomaly_score = readMetricOrDefault(node, "time_anomaly_score");
    metrics.kill_chain_progression = readMetricOrDefault(node, "kill_chain_progression");
    metrics.file_entropy_change = readMetricOrDefault(node, "file_entropy_change");
    metrics.network_diversity = readMetricOrDefault(node, "network_diversity");

    metrics.registry_tampering_score = readMetricOrDefault(node, "registry_tampering_score");
    metrics.beaconing_score = readMetricOrDefault(node, "beaconing_score");
    metrics.process_access_risk = readMetricOrDefault(node, "process_access_risk");
    metrics.module_load_risk = readMetricOrDefault(node, "module_load_risk");
    metrics.file_destruction_score = readMetricOrDefault(node, "file_destruction_score");
    metrics.persistence_abuse_score = readMetricOrDefault(node, "persistence_abuse_score");
    metrics.lolbin_activity_score = readMetricOrDefault(node, "lolbin_activity_score");
    metrics.cross_domain_activity_score = readMetricOrDefault(node, "cross_domain_activity_score");
    return metrics;
}

static bool hasAnyBehavioralMetric(const Node& node) {
    static const char* keys[] = {
     "graph_centrality",
     "betweenness_centrality",
     "clustering_coefficient",
     "event_burst_score",
     "periodicity_score",
     "time_anomaly_score",
     "beaconing_score",
     "kill_chain_progression",
     "file_entropy_change",
     "network_diversity",
     "registry_tampering_score",
     "process_access_risk",
     "module_load_risk",
     "file_destruction_score",
     "persistence_abuse_score",
     "lolbin_activity_score",
     "cross_domain_activity_score"
    };

    for (const char* key : keys) {
        if (node.metrics.find(key) != node.metrics.end()) {
            return true;
        }
    }

    return false;
}

static void restoreBehavioralFeatures(
    const std::string& nodeId,
    const BehavioralFeatures& metrics,
    NodeIndex& index)
{
    index.setMetric(nodeId, "graph_centrality", metrics.graph_centrality);
    index.setMetric(nodeId, "betweenness_centrality", metrics.betweenness_centrality);
    index.setMetric(nodeId, "clustering_coefficient", metrics.clustering_coefficient);
    index.setMetric(nodeId, "event_burst_score", metrics.event_burst_score);
    index.setMetric(nodeId, "periodicity_score", metrics.periodicity_score);
    index.setMetric(nodeId, "time_anomaly_score", metrics.time_anomaly_score);
    index.setMetric(nodeId, "kill_chain_progression", metrics.kill_chain_progression);
    index.setMetric(nodeId, "file_entropy_change", metrics.file_entropy_change);
    index.setMetric(nodeId, "network_diversity", metrics.network_diversity);

    index.setMetric(nodeId, "registry_tampering_score", metrics.registry_tampering_score);
    index.setMetric(nodeId, "beaconing_score", metrics.beaconing_score);
    index.setMetric(nodeId, "process_access_risk", metrics.process_access_risk);
    index.setMetric(nodeId, "module_load_risk", metrics.module_load_risk);
    index.setMetric(nodeId, "file_destruction_score", metrics.file_destruction_score);
    index.setMetric(nodeId, "persistence_abuse_score", metrics.persistence_abuse_score);
    index.setMetric(nodeId, "lolbin_activity_score", metrics.lolbin_activity_score);
    index.setMetric(nodeId, "cross_domain_activity_score", metrics.cross_domain_activity_score);

}