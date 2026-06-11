#pragma once

#include <deque>
#include <unordered_map>
#include <vector>
#include <string>
#include <chrono>
#include <optional>
#include <mutex>
#include <list>
#include <memory>
#include <algorithm>
#include <shared_mutex>
#include <atomic>
#include "../Shared/SecurityEvent.h"

struct WindowConfig {
    uint64_t sizeMs;
    uint64_t slideMs;
    std::string name;
     size_t   maxEvents = 0;
     WindowConfig(uint64_t size, uint64_t slide, const std::string& n, size_t maxEv = 0)
         : sizeMs(size), slideMs(slide), name(n), maxEvents(maxEv) {
     }
};

//     : Stats pré-calculées et maintenues à jour
struct WindowStats {
    uint64_t eventCount = 0;
    uint64_t uniqueProcesses = 0;
    uint64_t firstTimestamp = 0;
    uint64_t lastTimestamp = 0;
    double eventsPerSecond = 0.0;
    std::unordered_map<EventType, size_t> eventTypeCounts;

    // Métadonnées
    uint64_t lastUpdateTime{ 0 };
    bool isStale{ true };
};

struct TemporalAggregation {
    uint64_t windowStart;
    uint64_t windowEnd;
    size_t count;
    std::vector<EventType> types;
    std::vector<std::string> processGuids;
};

//     : EventPool simplifié
class EventPool {
public:
    static EventPool& getInstance() {
        static EventPool instance;
        return instance;
    }

    std::shared_ptr<SecurityEvent> createEvent(const SecurityEvent& event) {
        return std::make_shared<SecurityEvent>(event);  // Plus simple, pas de lock
    }

    void cleanup() {}  // Optionnel - peut être supprimé

private:
    EventPool() = default;
    ~EventPool() = default;
};

class TemporalWindow
{
public:
    explicit TemporalWindow(uint64_t windowSizeSeconds);
    TemporalWindow(const std::vector<WindowConfig>& configs);
    ~TemporalWindow() = default;

    //     : Batch processing
    void addEvent(const SecurityEvent& event);
   void addEvent(std::shared_ptr<SecurityEvent> event);
    void addEvent(const std::shared_ptr<const SecurityEvent>& eventPtr);
    void addEvents(const std::vector<SecurityEvent>& events);
    void addEvents(const std::vector<std::shared_ptr<const SecurityEvent>>& events);

    //     : Flush le buffer périodiquement
    void flush();

    // Query methods - avec cache
    std::vector<SecurityEvent> getEvents() const;
    std::vector<std::shared_ptr<const SecurityEvent>> getEventPointers() const;

    std::vector<SecurityEvent> getEventsInWindow(uint64_t startMs, uint64_t endMs) const;
    std::vector<SecurityEvent> getEventsForProcess(const std::string& processGuid) const;
    std::vector<SecurityEvent> getEventsForProcessInWindow(const std::string& processGuid,
        uint64_t startMs, uint64_t endMs) const;

    //     : Stats avec cache
    WindowStats getStats() const;
    WindowStats getStatsForWindow(uint64_t startMs, uint64_t endMs) const;
    WindowStats getStatsForProcess(const std::string& processGuid) const;

    // Agrégations (gardées mais utilisent le cache)
    std::vector<TemporalAggregation> aggregateByTime(uint64_t intervalMs) const;
    std::vector<TemporalAggregation> aggregateByProcess() const;
    std::vector<TemporalAggregation> aggregateByType() const;

    //     : Burst detection simplifiée
    bool isBurstDetected(double thresholdMultiplier = 3.0) const;
    std::optional<uint64_t> getLastBurstTime() const;
    double getCurrentEventRate() const;
    size_t getEventCountLastSeconds(int seconds) const;

    // Nettoyage
    void cleanup(uint64_t currentTimestamp);
    void clear();
    void resize(uint64_t newWindowSizeSeconds);

    // Configuration
    void addWindowConfig(const WindowConfig& config);
    void removeWindowConfig(const std::string& name);
    std::vector<WindowConfig> getWindowConfigs() const;

    static uint64_t getCurrentTimestampMs();

private:
    //     : Buffer pour batch processing
    static constexpr size_t BATCH_SIZE = 64;
    std::vector<std::shared_ptr<const SecurityEvent>> eventBuffer;
    mutable std::mutex bufferMutex;

    // Main storage
    std::deque<std::shared_ptr<const SecurityEvent>> mainEvents;
    mutable std::shared_mutex mainEventsMutex;  //   shared_mutex pour lectures multiples

    // Hierarchical windows
    struct HierarchicalWindow {
        WindowConfig config;
        std::deque<std::shared_ptr<const SecurityEvent>> events;
        uint64_t lastSlideTime;
        mutable std::shared_mutex eventsMutex;  //   shared_mutex

        HierarchicalWindow(const WindowConfig& cfg) : config(cfg), lastSlideTime(0) {}
        HierarchicalWindow(const HierarchicalWindow&) = delete;
        HierarchicalWindow& operator=(const HierarchicalWindow&) = delete;
        HierarchicalWindow(HierarchicalWindow&&) = default;
    };
    std::list<HierarchicalWindow> windows;
    mutable std::shared_mutex windowsMutex;

    //     : Index avec cache de stats
    struct ProcessEventIndex {
        std::deque<std::weak_ptr<const SecurityEvent>> events;
        mutable WindowStats cachedStats;
        mutable uint64_t statsLastUpdate{ 0 };
        mutable std::shared_mutex mutex;
    };
    std::unordered_map<std::string, std::unique_ptr<ProcessEventIndex>> processIndex;
    mutable std::shared_mutex processIndexMutex;

    struct TypeEventIndex {
        std::deque<std::weak_ptr<const SecurityEvent>> events;
        mutable WindowStats cachedStats;
        mutable uint64_t statsLastUpdate{ 0 };
        mutable std::shared_mutex mutex;
    };
    std::unordered_map<EventType, std::unique_ptr<TypeEventIndex>> typeIndex;
    mutable std::shared_mutex typeIndexMutex;

    //    Stats globales avec cache
    struct GlobalStats {
        uint64_t totalEvents{ 0 };
        uint64_t startTime{ 0 };
        uint64_t lastEventTime{ 0 };
        mutable WindowStats cachedStats;
        mutable uint64_t statsLastUpdate{ 0 };
        mutable std::shared_mutex mutex;
    } stats;

    //    Burst detection simplifiée
    struct BurstDetector {
        static constexpr size_t HISTORY_SIZE = 60;
        std::deque<uint64_t> eventCounts;
        uint64_t lastBurstTime{ 0 };
        double averageRate{ 0.0 };
        double stdDev{ 0.0 };
        uint64_t lastUpdateTime{ 0 };
        mutable std::shared_mutex mutex;

        void addEvent(uint64_t timestamp);
        void updateStats();
    } burstDetector;

    uint64_t mainWindowSizeMs;

    // Private helper methods
  

 

    // Cache invalidation
  
    void invalidateGlobalStats();
 
  
    void cleanupWindow(HierarchicalWindow& window, uint64_t currentTimestamp);
  
    uint64_t alignToWindow(uint64_t timestamp, uint64_t windowSize) const;

};