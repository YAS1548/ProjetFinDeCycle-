#pragma once

#define WIN32_LEAN_AND_MEAN
#define INITGUID
#define NOMINMAX
#include <windows.h>
#include <evntrace.h>
#include <tdh.h>
#include "krabs.hpp"

#include <atomic>
#include <thread>
#include <memory>
#include <functional>
#include <string>
#include <chrono>

#include "IEventSource.h"
#include "SecurityEvent.h" 
#include "EventBus.h"    

class EtwMonitor : public IEventSource
{
public:
    EtwMonitor();
    ~EtwMonitor() override;

    // Implémentation de IEventSource
    bool Start() override;
    void Stop() override;
    bool IsRunning() const override { return m_isRunning.load(); }
    void ConnectToEventBus(EventBus* bus) override;

private:
    // --- Callbacks ETW ---
    void OnProcessEvent(const EVENT_RECORD& record, const krabs::trace_context& context);
    void OnNetworkEvent(const EVENT_RECORD& record, const krabs::trace_context& context);
    void OnSysmonEvent(const EVENT_RECORD& record, const krabs::trace_context& context);
    struct DedupEntry {
        uint64_t timestamp;
        uint64_t expiresAt;
    };
    std::unordered_map<std::string, DedupEntry> m_dedupCache;
    std::mutex m_dedupMutex;
    static constexpr uint64_t DEDUP_WINDOW_DEFAULT_MS = 200;
    static constexpr uint64_t DEDUP_WINDOW_PROCESS_ACCESS_MS = 30000; 
    static constexpr uint64_t DEDUP_CACHE_TTL_MS = 4000; // 4 secondes
    static constexpr size_t MAX_DEDUP_ENTRIES = 10000;//v9
    void addToCache(const std::string& key, uint64_t now, EventType type);
    std::string GenerateDedupKey(const SecurityEvent& ev) const;
    bool isDuplicate(const std::string& key, uint64_t now);
    void addToCache(const std::string& key, uint64_t now);
    void cleanupDedupCache();
    // GUID des providers
    static const GUID PROCESS_PROVIDER_GUID;
    static const GUID NETWORK_PROVIDER_GUID;
    static const GUID SYSMON_PROVIDER_GUID;
    std::atomic<bool> m_stopped{ false };
    // EventBus (pour envoyer les événements normalisés vers la queue) 
    EventBus* m_eventBus{ nullptr };

    // statistiques & etat
    std::atomic<uint64_t> m_eventCount{ 0 };
    std::atomic<bool> m_isRunning{ false };
    std::atomic<bool> m_sysmonEnabled{ false }; 
    std::chrono::steady_clock::time_point m_lastEventTime;

    // Traces séparées
    std::unique_ptr<krabs::user_trace> m_userTrace;
    std::unique_ptr<krabs::kernel_trace> m_kernelTrace;

    // Providers
    std::unique_ptr<krabs::provider<>> m_processProvider;
    std::unique_ptr<krabs::kernel::network_tcpip_provider> m_networkProvider;
    std::unique_ptr<krabs::provider<>> m_sysmonProvider;

    // Threads
    std::thread m_userThread;
    std::thread m_kernelThread;
    std::thread m_monitorThread;
};