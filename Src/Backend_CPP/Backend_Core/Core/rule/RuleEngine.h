#pragma once
#include "SecurityEvent.h"
#include "ProcessTracker.h"
#include "RuleLoader.h"
#include "RuleMatcher.h"
#include <vector>
#include <memory>
#include <optional>
#include <atomic>
#include <thread>
#include <mutex>

struct RuleVerdict {
    std::string ruleId;
    std::string ruleName;
    std::string category;
    std::string family;
    float score;
    int severity;
    std::string evidence;
    std::vector<std::string> tags;
    uint64_t timestamp_ms;
    std::string mitreTactic;
    std::string mitreTechnique;
};

class RuleEngine {
public:
    RuleEngine();
    ~RuleEngine();

    void Initialize(ProcessTracker* tracker);
    bool LoadRules(const std::string& filepath);
    std::optional<RuleVerdict> Evaluate(const SecurityEvent& ev);
    std::vector<RuleVerdict> EvaluateAll(const SecurityEvent& ev);
    void HotReload();

private:
    std::vector<RuleDefinition> m_rules;
    std::unique_ptr<RuleMatcher> m_matcher;
    ProcessTracker* m_tracker{ nullptr };

    std::string m_configPath;
    std::atomic<bool> m_reloadRequested{ false };
    std::thread m_reloadThread;
    std::mutex m_rulesMutex;

    void WatchForChanges();
    bool RuleApplies(const SecurityEvent& ev, const RuleDefinition& rule, std::string& evidence);
};
