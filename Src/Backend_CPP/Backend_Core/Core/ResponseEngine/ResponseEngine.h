#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "FusionEngine/FusionEngine.h"
#include "ProcessTracker.h"
#include "correlation/GraphStore.h"
#include "correlation/NodeIndex.h"

enum class ResponseStrategy {
    ExactProcess,
    RootAncestor,
    RootAndDescendants
};

struct ResponseAction {
    std::string id;
    std::string alert_id;
    std::string trigger_guid;
    std::string selected_root_guid;
    std::vector<std::string> target_guids;
    std::vector<uint32_t> target_pids;
    std::string strategy;
    std::string message;
    double final_score{ 0.0 };
    double kill_chain_progression{ 0.0 };
    uint64_t timestamp{ 0 };
    bool dry_run{ true };
    bool success{ false };
};

class ResponseEngine {
public:
    struct Config {
        bool enabled{ true };
        bool dry_run{ false};
        bool debug{ true };
        ResponseStrategy strategy{ ResponseStrategy::RootAndDescendants };
        double min_final_score{ 0.80 };
        double min_kill_chain_progression{ 0.75 };
        size_t min_source_count{ 1 };
        uint64_t dedup_window_ms{ 30000 };
        size_t max_recent_actions{ 500 };
    };

    ResponseEngine(ProcessTracker* processTracker, GraphStore* graphStore, NodeIndex* nodeIndex);
    ~ResponseEngine();

    void setConfig(const Config& config);
    Config getConfig() const;
    void setLogger(std::function<void(const std::string&)> logger);

    void onFusedAlert(const FusionAlert& alert);
    std::vector<ResponseAction> getRecentActions(size_t maxCount = 100) const;

private:
    struct QueuedAlert {
        FusionAlert alert;
    };

    void workerLoop();
    void handleAlert(const FusionAlert& alert);

    bool shouldActOnAlert(const FusionAlert& alert, double& outKillChainScore, std::string& outReason);
    std::string resolveRootCauseGuid(const std::string& triggerGuid);
    std::string resolveParentGuid(const std::string& guid) const;
    std::vector<std::string> buildTargetGuids(const std::string& triggerGuid, const std::string& rootGuid) const;
    void collectDescendantsPostOrder(const std::string& guid,
        std::unordered_set<std::string>& visited,
        std::vector<std::string>& ordered) const;

    bool isProtectedProcessGuid(const std::string& guid) const;
    bool isProtectedProcessName(const std::string& processName) const;
    std::string getProcessNameForGuid(const std::string& guid) const;
    std::string normalizeProcessName(const std::string& rawName) const;
    ProcessContext getProcessContext(const std::string& guid) const;

    bool tryMarkActioned(const std::string& guid, uint64_t now);
    void pruneRecentlyActioned(uint64_t now);

    bool killProcessByGuid(const std::string& guid, uint32_t& outPid, std::string& outMessage);
    bool killProcessByPid(uint32_t pid, std::string& outMessage) const;

    void recordAction(ResponseAction action);
    void log(const std::string& message) const;
    static uint64_t nowMs();
    static std::string strategyToString(ResponseStrategy strategy);

private:
    ProcessTracker* m_processTracker{ nullptr };
    GraphStore* m_graphStore{ nullptr };
    NodeIndex* m_nodeIndex{ nullptr };

    mutable std::mutex m_configMutex;
    Config m_config;

    std::function<void(const std::string&)> m_logger;

    mutable std::mutex m_queueMutex;
    std::condition_variable m_queueCv;
    std::vector<QueuedAlert> m_queue;

    mutable std::mutex m_historyMutex;
    std::vector<ResponseAction> m_recentActions;
    std::unordered_map<std::string, uint64_t> m_recentlyActioned;

    std::unordered_set<std::string> m_protectedProcessNames;

    std::atomic<bool> m_running{ true };
    std::thread m_worker;
};
