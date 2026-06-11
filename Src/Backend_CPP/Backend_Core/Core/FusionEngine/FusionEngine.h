#pragma once

#include <string>
#include <vector>
#include <unordered_map>
#include <map>
#include <memory>
#include <atomic>
#include <mutex>
#include <thread>
#include <condition_variable>
#include <array>
#include "correlation/CorrelationEngine.h"
#include "rule/RuleEngine.h"
#include "concurrentqueue.h"

struct FusionAlert {
    std::string id;
    std::string rule_id;           
    std::string rule_name;
    std::string description;
    std::string severity;
	std::string mitre_tactic;
    std::string mitre_technique;
    double final_score;
    double rule_score;
    double pattern_score;
    double ml_score;
    uint64_t timestamp;
    std::string process_guid;
    std::vector<std::string> sources;
    std::vector<SecurityEvent> evidence;
    std::map<std::string, double> metrics;
};

class FusionEngine {
public:
    FusionEngine();
    ~FusionEngine();

    void initialize(std::shared_ptr<CorrelationEngine> corrEngine,
        RuleEngine* ruleEngine);

    void onRuleVerdict(const RuleVerdict& verdict, const SecurityEvent& event);
    void onPatternAlert(const Alert& alert, const SecurityEvent& event);
   
    void onMLScore(const std::string& process_guid, double score, const SecurityEvent& event);

    void setWeights(double rule_weight, double pattern_weight, double ml_weight);
    void setMinScoreThreshold(double threshold);
    void setFusionWindowMs(uint64_t ms);
    void setDebug(bool enabled);

    struct Stats {
        size_t pending_count;
        size_t alerts_emitted;
        size_t alerts_consumed;
    };

    Stats getStats() const;
    std::vector<FusionAlert> consumeAlerts();
    std::mutex m_initMutex;
    bool m_initialized = false;

  
private:
    struct PendingScores {
        double rule_score{ 0.0 };
        double pattern_score{ 0.0 };
        double ml_score{ 0.0 };

        uint64_t first_seen{ 0 };
        uint64_t last_update{ 0 };

        std::string rule_name;
        std::string pattern_name;
        std::string description;
        std::string rule_id;              
        std::string mitre_tactic;        
        std::string mitre_technique;
        bool has_rule{ false };
        bool has_pattern{ false };
        bool has_ml{ false };

        std::vector<SecurityEvent> evidence;
        std::map<std::string, double> metrics;
        std::unordered_map<std::string, uint64_t> lastEmitTime;
    };
    static constexpr size_t NUM_SHARDS = 16;
    static constexpr size_t MAX_PER_SHARD = 3000 / NUM_SHARDS;
    struct alignas(64) Shard {
        std::mutex mutex;
        std::unordered_map<std::string, PendingScores> entries;
    };
    bool fuseAndEmit(const std::string& process_guid, Shard& shard);
    void sweeperLoop();
    double computeFinalScore(double rule, double pattern, double ml) const;
    std::string determineSeverity(double score) const;

    void appendEvidenceUnique(PendingScores& pending, const SecurityEvent& event);

    static uint64_t nowMs();

private:
   // std::unordered_map<std::string, PendingScores> m_pending;
    moodycamel::ConcurrentQueue<FusionAlert> m_outputAlerts;

    double m_ruleWeight{ 0.4 };
    double m_patternWeight{ 0.4 };
    double m_mlWeight{ 0.2 };
    double m_minThreshold{ 0.5 };

    std::string normalizeGuid(const std::wstring& wguid);
    std::string normalizeGuid(const std::string& guid);
    uint64_t m_fusionWindowMs{ 1500 };
    uint64_t m_ttlMs{ 60000 };
    static constexpr size_t MAX_PENDING = 3000;//v9
    std::shared_ptr<CorrelationEngine> m_corrEngine;
    RuleEngine* m_ruleEngine{ nullptr };
    size_t shardIndex(const std::string& guid) const {
        return std::hash<std::string>{}(guid) % NUM_SHARDS;
    }
    mutable std::mutex m_mutex;
    std::condition_variable m_cv;
    std::atomic<bool> m_running{ true };
    std::thread m_sweeper;
   
   mutable std::array<Shard, NUM_SHARDS> m_shards;
    std::atomic<size_t> m_emitted{ 0 };
    std::atomic<size_t> m_consumed{ 0 };

    bool m_debug{ false };
};
