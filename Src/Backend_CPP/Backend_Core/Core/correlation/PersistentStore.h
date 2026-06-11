#pragma once
#include <string>
#include <vector>
#include <fstream>
#include <iostream>
#include <cstdint>
#include "GraphStore.h"
#include "NodeIndex.h"
#include "MetricsCalculator.h"

class PersistentStore {
public:
    PersistentStore() = default;
    ~PersistentStore() = default;

    void saveSnapshot(const std::string& path,
        const GraphStore& graph,
        const NodeIndex& index);

    void loadSnapshot(const std::string& path,
        GraphStore& graph,
        NodeIndex& index);

    void incrementalBackup(uint64_t since_timestamp,
        const std::string& backup_path,
        const GraphStore& graph,
        const NodeIndex& index);

    void restoreFromBackup(const std::string& backup_path,
        uint64_t timestamp,
        GraphStore& graph,
        NodeIndex& index);

private:
    void saveString(std::ostream& file, const std::string& str);
    std::string loadString(std::istream& file);

    void saveNode(std::ostream& file, const Node& node);
    Node loadNode(std::istream& file);
    Node loadNode(std::istream& file, uint32_t version);

    void saveEdge(std::ostream& file, const Edge& edge);
    Edge loadEdge(std::istream& file);
    Edge loadEdge(std::istream& file, uint32_t version);

    void saveMetrics(std::ostream& file, const BehavioralFeatures& metrics);
    BehavioralFeatures loadMetrics(std::istream& file);
    BehavioralFeatures loadMetrics(std::istream& file, uint32_t version);
};
