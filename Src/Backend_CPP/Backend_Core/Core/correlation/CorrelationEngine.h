#pragma once

#include "GraphStore.h"
#include "Linker.h"
#include "PatternMatcher.h"
#include "TemporalWindow.h"
#include "NodeIndex.h"
#include "MetricsCalculator.h"
#include "GraphQuery.h"
#include <vector>
#include <memory>
#include <unordered_set>

#include <functional>
#include <mutex>
#include <shared_mutex>
#include <chrono>
#include <optional>
#include <atomic>
#include <thread>
#include <iostream>
#include <mutex>
#include "concurrentqueue.h"

// Structure d'alerte enrichie
struct Alert {
    std::string id;
    std::string rule_name;
    std::string description;
    std::string severity;              // LOW, MEDIUM, HIGH, CRITICAL
    std::string mitre_tactic;           // ex: TA0003
    std::string mitre_technique;        // ex: T1547.001
    double score;
    uint64_t timestamp;
    std::string process_guid;
    std::vector<std::string> tags;
    std::vector<SecurityEvent> evidence;
    std::map<std::string, double> metrics;

    Alert() : score(0.0), timestamp(0) {}
};

struct AncestryInfo {
    int depth;
    bool has_suspicious_ancestor;
    double parent_reputation;
    std::vector<std::string> lineage;
};

// Callback pour les alertes
using AlertCallback = std::function<void(const Alert&)>;

class CorrelationEngine
{
public:
    CorrelationEngine();
    ~CorrelationEngine();

    // ========== TRAITEMENT DES ÉVÉNEMENTS ==========

 

    void processEventDirect(const SecurityEvent& event);//v18
    //  Récupère les alertes produites (vide la file)
    std::vector<Alert> consumeAlerts();

  

    // ========== RÉCUPÉRATION DES ALERTES ==========
    // Méthodes originales (maintenues pour compatibilité)
    std::vector<Alert> getAlerts() const;
    std::vector<Alert> getAlertsForProcess(const std::string& process_guid) const;
    std::vector<Alert> getAlertsInTimeRange(uint64_t start, uint64_t end) const;
	PatternMatcher& getPatternMatcher() { return matcher; }//testi
    TemporalWindow& getTemporalWindow() { return window; }
    void updateMetrics();//v2 offline
    void processEventInternal(const std::shared_ptr<const SecurityEvent>& eventPtr);
    // ========== CALLBACKS ==========
    void setAlertCallback(AlertCallback callback);
    void clearAlertCallbacks();

	// ========== ANALYSE ET INVESTIGATION ==========
	BehavioralFeatures getProcessFeatures(const std::string& process_guid) ;
   // BehavioralFeatures getProcessFeatures(const std::string& process_guid, uint64_t now);//e,leve 2eme parametre 
    std::vector<std::string> getSuspiciousProcesses(double threshold = 0.7);
	GraphQuery::Path getProcessTree(const std::string& root_guid, int max_depth = 10) const;
	AncestryInfo getProcessAncestry(const std::string& processGuid) const;

    // ========== CONFIGURATION ==========
    void setTimeWindow(uint64_t seconds);
    void setMinAlertScore(double threshold);
    void enableMLScoring(bool enable);
    bool loadScenarios(const std::string& filepath);

    // ========== NETTOYAGE ==========
    void cleanupOldData(uint64_t maxAgeMs);
        
    // ========== STATISTIQUES ET MONITORING ==========
    struct Stats {
        size_t totalEventsProcessed;
        size_t totalAlertsGenerated;
        size_t activeProcesses;
        size_t totalEdges;
        double avgProcessingTimeMs;
        uint64_t uptimeMs;
        size_t pendingEvents;      
        size_t pendingAlerts;       
        size_t cacheHits;           
        size_t cacheMisses;        

        Stats() : totalEventsProcessed(0), totalAlertsGenerated(0),
            activeProcesses(0), totalEdges(0), avgProcessingTimeMs(0),
            uptimeMs(0), pendingEvents(0), pendingAlerts(0),
            cacheHits(0), cacheMisses(0) {
        }
    };
    MetricsCalculator& getMetricsCalculator() { return metricsCalculator; }//testi
    Stats getStats() ;
    std::vector<std::string> getAllProcessGuids() const;
    // ========== SAUVEGARDE/RESTAURATION ==========
    bool saveState(const std::string& filepath) const;
    bool loadState(const std::string& filepath);
    GraphStore& getGraphStore() { return graphStore; }
    const GraphStore& getGraphStore() const { return graphStore; }

    NodeIndex& getNodeIndex() { return nodeIndex; }
    const NodeIndex& getNodeIndex() const { return nodeIndex; }
    // ========== RESET ==========
    void reset();
    //   Nouvelle méthode pour vider le cache
   
private:
    // ========== COMPOSANTS PRINCIPAUX ==========
    GraphStore graphStore;
    NodeIndex nodeIndex;
    ProcessTracker tracker;
    Linker linker;
    PatternMatcher matcher;
    TemporalWindow window;
    MetricsCalculator metricsCalculator;
    GraphQuery graphQuery;

    // ========== ALERTES ==========
    std::vector<Alert> alerts;
    std::vector<AlertCallback> alertCallbacks;
    double minAlertScore;
    mutable std::shared_mutex alertsMutex;
    mutable std::shared_mutex m_globalMutex;

    // ========== STATISTIQUES ==========
    std::atomic<uint64_t> m_totalEventsProcessed{ 0 };
    std::atomic<uint64_t> m_totalAlertsGenerated{ 0 };
    std::atomic<uint64_t> m_totalProcessingTimeUs{ 0 };
    mutable std::mutex m_statsCacheMutex;
    mutable Stats m_cachedStatsSnapshot;
    mutable std::atomic<uint64_t> m_statsCacheTimestampMs{ 0 };
    mutable std::atomic<uint64_t> m_statsCacheEventsProcessed{ 0 };
    mutable std::atomic<uint64_t> m_statsCacheAlertsGenerated{ 0 };
    std::chrono::steady_clock::time_point startTime;
    double calculatePathConfidence(const GraphQuery::Path& path, uint64_t current_time) const;
    mutable std::shared_mutex callbacksMutex;

    void clearCache() {
        metricsCalculator.clearCache();
        std::cout << "[CorrelationEngine] Cache vidé" << std::endl;
    }

    // ========== ARCHITECTURE ==========
    moodycamel::ConcurrentQueue<Alert> pendingAlerts;
    std::atomic<bool> running{ true };

    // ========== MÉTHODES PRIVÉES ==========
   // void processEventInternal(const SecurityEvent& event);
  
    Alert generateAlert(
        const std::string& rule_name,
        const std::string& description,
        const std::string& severity,
        const std::string& mitre_tactic,
        const std::string& mitre_technique,
        double score,
        const std::string& process_guid,
        const std::vector<SecurityEvent>& evidence);

    void updateStats(uint64_t processingTimeUs, size_t generatedAlertCount);

    double computeSuspicionScore(const BehavioralFeatures& features) const;

    void enrichAlertWithProcessContext(
        Alert& alert,
        const std::string& processGuid,
        const BehavioralFeatures& features) const;

    std::string generateAlertId() const;

    BehavioralFeatures getCachedFeatures(
        const std::string& processGuid,
        uint64_t now,
        std::optional<double> precomputedKillChainProgression = std::nullopt);

    std::unordered_set<std::string> collectPinnedNodes(uint64_t now, uint64_t hotRetentionMs) const;

    std::thread maintenanceThread;

    static constexpr uint64_t AUTO_CLEANUP_INTERVAL_MS = 3ULL * 60ULL * 1000ULL;
    static constexpr uint64_t HOT_GRAPH_RETENTION_MS = 30ULL * 60ULL * 1000ULL;
    static constexpr uint64_t STATS_CACHE_TTL_MS = 2000;
    struct alignas(64) HotStats {
        std::atomic<uint64_t> cacheVersion{ 1 };  // incrémenté quand les stats changent

        struct Cached {
            uint64_t eventsProcessed = 0;
            uint64_t alertsGenerated = 0;
            uint64_t activeProcesses = 0;
            uint64_t totalEdges = 0;
            uint64_t pendingAlerts = 0;
            uint64_t cacheHits = 0;
            uint64_t cacheMisses = 0;
            double avgProcessingTimeMs = 0.0;
            uint64_t cachedAtMs = 0;
        };

        Cached cached;
        uint64_t lastCachedVersion = 0;
        std::mutex cacheMutex;

        static constexpr uint64_t CACHE_TTL_MS = 500;
    };

    HotStats m_hotStats;
};
