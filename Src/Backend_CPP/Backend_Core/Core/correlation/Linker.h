#pragma once

#include "../Shared/SecurityEvent.h"
#include "GraphStore.h"
#include "NodeIndex.h"
#include "StringUtils.h"
//#include "concurrentqueue.h"
#include <atomic>
#include <thread>
#include <vector>
#include <shared_mutex>
#include <unordered_set>
#include <condition_variable>
#include <mutex>
#include "ProcessTracker.h"
class Linker
{
public:
    Linker(GraphStore& store, NodeIndex& index, ProcessTracker& tracker);
    ~Linker();

    void linkEvent(const SecurityEvent& event);
  
    void flush() {}  

    struct Stats {
        size_t totalEventsProcessed{ 0 };
        size_t totalEdgesCreated{ 0 };
        size_t pendingEvents{ 0 };
        size_t cacheHits{ 0 };
        size_t cacheMisses{ 0 };
    };
    Stats getStats() const;

    static const std::vector<std::string> EXECUTABLE_EXTENSIONS;

private:
    GraphStore& graphStore;
    NodeIndex& nodeIndex;
    ProcessTracker& m_tracker;
    //moodycamel::ConcurrentQueue<SecurityEvent> pendingEvents;
   // std::vector<std::thread> workers;
   // std::atomic<bool> running{ true };
    //static constexpr int WORKER_COUNT = 2;
   // static constexpr size_t BATCH_SIZE = 64;

   // void processWorker();
    //void processBatch(std::vector<SecurityEvent>& batch);

    void handleProcessCreate(const SecurityEvent& event, const std::string& actorID);
    void handleProcessTerminate(const SecurityEvent& event, const std::string& actorID);
    void handleProcessAccess(const SecurityEvent& event, const std::string& actorID);
    void handleModuleLoad(const SecurityEvent& event, const std::string& actorID);
    void handleNetworkConnect(const SecurityEvent& event, const std::string& actorID);
    void handleNetworkTraffic(const SecurityEvent& event, const std::string& actorID);
    void handleFileCreate(const SecurityEvent& event, const std::string& actorID);
    void handleFileRead(const SecurityEvent& event, const std::string& actorID);
    void handleFileWrite(const SecurityEvent& event, const std::string& actorID);
    void handleFileDelete(const SecurityEvent& event, const std::string& actorID);
    void handleRegistryCreate(const SecurityEvent& event, const std::string& actorID);
    void handleRegistrySetValue(const SecurityEvent& event, const std::string& actorID);
    void handleRegistryDelete(const SecurityEvent& event, const std::string& actorID);
    void handleRegistryRename(const SecurityEvent& event, const std::string& actorID);
    void handleGenericObjectOperation(const SecurityEvent& event, const std::string& actorID);
    void handleUnknown(const SecurityEvent& event, const std::string& actorID);

    struct TagCache {
        std::unordered_set<std::string> tags;
        mutable std::shared_mutex mutex;
    };

    std::unordered_map<std::string, std::unique_ptr<TagCache>> tagCache;
    mutable std::shared_mutex tagCacheMutex;

    void addTagWithCache(const std::string& processId, const std::string& tag);

    struct SensitivePathPattern {
        std::string path;
        std::string tag;
    };

    static const std::vector<SensitivePathPattern> SENSITIVE_PATHS;
    static const std::vector<std::string> SUSPICIOUS_IP_PREFIXES;
   
    static const std::vector<std::string> PERSISTENCE_KEYS;
    static const std::vector<std::string> SUSPICIOUS_PROCESSES;
    static const std::vector<std::string> SUSPICIOUS_PARENTS;

   // std::condition_variable m_cv;
  //  std::mutex m_cvMutex;
  //  std::atomic<size_t> activeWorkers{ 0 };

    struct {
        std::atomic<size_t> totalEventsProcessed{ 0 };
        std::atomic<size_t> totalEdgesCreated{ 0 };
        std::atomic<size_t> cacheHits{ 0 };
        std::atomic<size_t> cacheMisses{ 0 };
    } stats;
};
