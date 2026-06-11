#pragma once

#include "GraphStore.h"
#include "NodeIndex.h"
#include "../../../../Shared/SecurityEvent.h"

#include <algorithm>
#include <atomic>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <regex>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include <nlohmann/json.hpp>

using json = nlohmann::json;

struct PatternCondition {
    std::string type;
    std::vector<std::string> process_names;
    std::vector<std::string> parent_names;
    std::vector<std::string> target_process_names;
    std::vector<std::string> command_line_contains;
    std::vector<std::string> object_contains;
    std::vector<std::string> object_ends_with;
    std::vector<std::string> object_not_contains;
    std::unordered_map<std::string, std::string> attributes;
    bool is_elevated{ false };
    bool has_is_elevated{ false };
    bool parent_is_elevated{ false };
    bool has_parent_is_elevated{ false };
    std::vector<uint16_t> dest_ports;
    bool has_dest_ports = false;
    bool match_all = false;
    bool has_signature_state = false;
    std::string signature_state;          
    bool has_is_new_process = false;
    uint64_t max_process_age_ms = 0;
    bool has_dst_ip_reputation = false;
    std::string dst_ip_reputation;        

   
    std::string causal_link;          
    std::string role;
};

struct Scenario {
    std::string name;
    std::string description;
    std::string mitre_tactic;
    std::string mitre_technique;
    std::string severity;
    double base_score{ 0.0 };
    uint64_t time_window_ms{ 0 };
    bool cross_process = false;
    std::vector<PatternCondition> conditions;
    std::vector<PatternCondition> sequence;

    struct Aggregation {
        std::string type;
        int distinct_count{ 0 };
        std::string group_by;
        std::vector<std::string> process_names;
        std::vector<std::string> object_contains;
        std::vector<std::string> object_ends_with;
        std::vector<std::string> object_not_contains;
        std::unordered_map<std::string, std::string> attributes;
    };

    std::optional<Aggregation> aggregation;
    std::function<bool(const std::vector<SecurityEvent>&)> validator;
};

struct DetectionResult {
    std::string scenario_name;
    std::string mitre_tactic;
    std::string mitre_technique;
    std::string severity;
    double score{ 0.0 };
    uint64_t timestamp{ 0 };
    std::vector<SecurityEvent> matching_events;
    std::string process_guid;
    std::string description;
};

struct CompiledPattern {
    std::string pattern;
    std::regex regex;

    explicit CompiledPattern(const std::string& p)
        : pattern(p), regex(p, std::regex_constants::icase) {
    }
};

class PatternMatcher
{
public:
    PatternMatcher(GraphStore& store, NodeIndex& index);
    ~PatternMatcher();

    bool loadScenarios(const std::string& filepath);
    bool loadScenariosFromJson(const json& j);

    std::vector<DetectionResult> runDetection();
    //std::vector<DetectionResult> runDetectionForEvent(const SecurityEvent& event);
    std::vector<DetectionResult> runDetectionForEvent(const std::shared_ptr<const SecurityEvent>& eventPtr);
    void addScenario(const Scenario& scenario);
    void removeScenario(const std::string& name);
    void clearScenarios();
    double getKillChainProgression(const std::string& processGuid) const;

    void setMinScoreThreshold(double threshold);
    void setMaxEventsPerProcess(size_t max);
    void setMaxProcessWindowSize(size_t maxEvents);

    size_t getScenarioCount() const;
    size_t getDetectionCount() const;
    void clearAll();

private:
    struct ProcessEventWindow {
        std::deque<std::shared_ptr<const SecurityEvent>> events;  // v17 — O(1) pop_front
        std::atomic<bool> stopping{ false };
        std::atomic<uint64_t> lastSeen{ 0 };
        mutable std::mutex opMutex;

        /*void addEvent(const SecurityEvent& event) {
            auto ptr = std::make_shared<SecurityEvent>(event);
            std::lock_guard<std::mutex> lock(opMutex);
            events.push_back(ptr);
            lastSeen.store(event.timestamp_ms, std::memory_order_release);
        }*/
        void addEvent(const std::shared_ptr<const SecurityEvent>& eventPtr) {
            std::lock_guard<std::mutex> lock(opMutex);
            events.push_back(eventPtr);
            lastSeen.store(eventPtr->timestamp_ms, std::memory_order_release);
        }
        void trimToSize(size_t maxEvents) {
            std::lock_guard<std::mutex> lock(opMutex);
            if (maxEvents == 0) { events.clear(); return; }
            while (events.size() > maxEvents)
                events.pop_front();  // O(1) for deque
        }

        void trimEvents(uint64_t cutoffTime) {
            std::lock_guard<std::mutex> lock(opMutex);

            events.erase(
                std::remove_if(
                    events.begin(),
                    events.end(),
                    [cutoffTime](const std::shared_ptr<const SecurityEvent>& ptr) {
                        return !ptr || ptr->timestamp_ms < cutoffTime;
                    }),
                events.end());
          //  events.shrink_to_fit();//v9
        }

        size_t size() const {
            std::lock_guard<std::mutex> lock(opMutex);
            return events.size();
        }

        uint64_t getLastSeen() const {
            return lastSeen.load(std::memory_order_acquire);
        }

        std::vector<SecurityEvent> getEventCopies() const {
            if (stopping.load(std::memory_order_acquire)) {
                return {};
            }

            std::lock_guard<std::mutex> lock(opMutex);

            std::vector<SecurityEvent> copies;
            copies.reserve(events.size());

            for (const auto& ptr : events) {
                if (ptr) {
                    copies.push_back(*ptr);
                }
            }

            return copies;
        }
        // Return shared pointers instead of full SecurityEvent copies
        std::vector<std::shared_ptr<const SecurityEvent>> getEventPointers() const {
            if (stopping.load(std::memory_order_acquire)) {
                return {};
            }
            std::lock_guard<std::mutex> lock(opMutex);
            // Copy shared_ptrs only — 16 bytes each, no SecurityEvent allocation
            return std::vector<std::shared_ptr<const SecurityEvent>>(events.begin(), events.end());
        }
    };

    GraphStore& graphStore;
    NodeIndex& nodeIndex;

    std::vector<Scenario> scenarios;
    double minScoreThreshold;
    size_t maxEventsPerProcess;

    std::unordered_map<std::string, std::unique_ptr<ProcessEventWindow>> processWindows;
    mutable std::shared_mutex processWindowsMutex;

    std::atomic<size_t> totalDetections{ 0 };

    struct DetectionKey {
        std::string processGuid;
        std::string scenarioName;

        bool operator==(const DetectionKey& other) const {
            return processGuid == other.processGuid &&
                scenarioName == other.scenarioName;
        }
    };

    struct DetectionKeyHash {
        std::size_t operator()(const DetectionKey& key) const {
            return std::hash<std::string>()(key.processGuid) ^
                (std::hash<std::string>()(key.scenarioName) << 1);
        }
    };

    std::unordered_map<DetectionKey, uint64_t, DetectionKeyHash> lastDetectionTime;
    mutable std::shared_mutex detectionMutex;

    std::unordered_map<std::string, std::vector<size_t>> scenarioIndexByType;
    std::unordered_map<std::string, std::vector<size_t>> scenarioIndexBySequenceType;   // V18
    std::unordered_map<std::string, std::vector<size_t>> scenarioIndexByAggregationType; // V18

    mutable std::unordered_map<std::string, std::shared_ptr<CompiledPattern>> compiledPatterns;
    mutable std::shared_mutex regexMutex;

    bool matchCondition(const SecurityEvent& event, const PatternCondition& condition) const;
    bool matchProcessName(const std::string& processName, const std::vector<std::string>& patterns) const;
    bool matchParentName(const SecurityEvent& event, const std::vector<std::string>& patterns) const;
    bool matchCommandLine(const std::string& cmdline, const std::vector<std::string>& patterns, bool matchAll) const;
    bool matchObject(const std::string& object, const std::vector<std::string>& patterns) const;
    bool matchAttributes(
		const std::unordered_map<std::string, std::string>& actualAttributes,//v9
        const std::unordered_map<std::string, std::string>& expectedAttributes) const;
    bool matchAggregationFilters(const SecurityEvent& event, const Scenario::Aggregation& aggregation) const;

    std::vector<DetectionResult> detectSimpleConditions(const std::string& processGuid);
    std::vector<DetectionResult> detectSequences(const std::string& processGuid);
    std::vector<DetectionResult> detectAggregations(const std::string& processGuid);

    double calculateScore(const Scenario& scenario, const std::vector<SecurityEvent>& events) const;
    std::string generateDescription(const Scenario& scenario, const std::vector<SecurityEvent>& events) const;

    //void updateProcessWindow(const SecurityEvent& event);
    void updateProcessWindow(const std::shared_ptr<const SecurityEvent>& eventPtr);
    void cleanupOldEvents(uint64_t currentTime);
    std::vector<std::shared_ptr<const SecurityEvent>> copyEventsForProcess(const std::string& processGuid) const;

    bool wildcardMatch(const std::string& text, const std::string& pattern) const;
    std::vector<std::string> split(const std::string& s, char delimiter) const;

    bool isDuplicateDetection(const std::string& processGuid, const std::string& scenarioName, uint64_t timestamp);

    std::optional<DetectionResult> evaluateSimpleScenario(
        const Scenario& scenario,
        const std::string& processGuid,
        const std::vector<std::shared_ptr<const SecurityEvent>>& eventsPtr,
        bool applyDedup);

    std::optional<DetectionResult> evaluateSequenceScenario(
        const Scenario& scenario,
        const std::string& processGuid,
        const std::vector<std::shared_ptr<const SecurityEvent>>& eventsPtr,
        bool applyDedup);

    std::optional<DetectionResult> evaluateAggregationScenario(
        const Scenario& scenario,
        const std::string& processGuid,
        const std::vector<std::shared_ptr<const SecurityEvent>>& eventsPtr,
        bool applyDedup);
    std::string getSignatureState(const std::string& guid) const;
    uint64_t getProcessAgeMs(const std::string& guid) const;
    bool isIpReputation(const std::string& ip, const std::string& reputation) const;
    std::string getGuidFromEvent(const SecurityEvent& ev) const;
    std::vector<std::shared_ptr<const SecurityEvent>> getProcessTreeEvents(const std::string& rootGuid) const;
};
