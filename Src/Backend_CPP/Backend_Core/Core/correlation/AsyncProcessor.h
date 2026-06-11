#pragma once
#include <string>
#include <vector>
#include <thread>
#include <atomic>
#include <memory>
#include <chrono>
#include <functional>
#include <shared_mutex>
#include <unordered_map>
#include <condition_variable>
#include "concurrentqueue.h"
#include "CorrelationEngine.h"

class AsyncCorrelationEngine {
public:
    struct Config {
        size_t input_queue_size = 10000;
        size_t output_queue_size =10000;
        int num_threads = 4;
        size_t batch_size = 32;
        std::chrono::milliseconds poll_interval{ 10 };
        bool enable_batch_processing = true;
        size_t dead_letter_queue_size = 1000;
    };

    AsyncCorrelationEngine(std::shared_ptr<CorrelationEngine> engine,
        const Config& config = Config{});
    ~AsyncCorrelationEngine();

    void start();
    void stop();
    void pause();
    void resume();

    
    bool pushEvent(const std::shared_ptr<const SecurityEvent>& eventPtr);
    bool pushEvents(const std::vector<std::shared_ptr<const SecurityEvent>>& events);

    bool popAlert(Alert& alert, std::chrono::milliseconds timeout = std::chrono::milliseconds(100));
    size_t popAlerts(std::vector<Alert>& alerts, size_t max_count = 100);

    struct Stats {
        size_t input_queue_size{ 0 };
        size_t output_queue_size{ 0 };
        size_t dead_letter_queue_size{ 0 };
        size_t num_workers{ 0 };
        size_t events_processed{ 0 };
        size_t alerts_generated{ 0 };
        size_t errors_count{ 0 };
        size_t batch_count{ 0 };
        double avg_processing_time_ms{ 0.0 };
        bool is_running{ false };
        bool is_paused{ false };
    };

    Stats getStats() const;

    size_t getInputQueueSize() const;
    size_t getOutputQueueSize() const;
    size_t getDeadLetterQueueSize() const;
    void clearQueues();

    std::vector<std::string> getDeadLetters(size_t max_count = 10);
    void setStatsCallback(std::function<void(const Stats&)> callback);

private:
    std::shared_ptr<CorrelationEngine> m_engine;
    Config m_config;

    moodycamel::ConcurrentQueue<std::shared_ptr<const SecurityEvent>> m_input_queue;
    moodycamel::ConcurrentQueue<Alert> m_output_queue;

    struct DeadLetter {
        std::shared_ptr<const SecurityEvent> event;  // Was SecurityEvent
        std::string error;
        uint64_t timestamp;
    };
    moodycamel::ConcurrentQueue<DeadLetter> m_dead_letter_queue;

    std::vector<std::thread> m_workers;
    std::thread m_alertPumpThread;
    std::thread m_monitorThread;

    std::atomic<bool> m_running{ false };
    std::atomic<bool> m_paused{ false };
    std::atomic<bool> m_alertPumpRunning{ false };
    std::atomic<bool> m_destructorCalled{ false };

    std::atomic<size_t> m_eventsProcessed{ 0 };
    std::atomic<size_t> m_alertsGenerated{ 0 };
    std::atomic<size_t> m_errorsCount{ 0 };
    std::atomic<size_t> m_batchCount{ 0 };
    std::atomic<uint64_t> m_totalProcessingTimeMs{ 0 };

    mutable std::shared_mutex m_stringCacheMutex;
    std::unordered_map<std::wstring, std::string> m_stringCache;

    std::function<void(const Stats&)> m_statsCallback;
    std::chrono::steady_clock::time_point m_startTime;

    void workerFunction(int worker_id);
    void processBatch(std::vector<std::shared_ptr<const SecurityEvent>>& batch);

    void alertPumpFunction();
    void flushEngineAlerts();

    std::string fastWstringToString(const std::wstring& wstr);
    void updateStats();
    void monitorFunction();

    std::condition_variable m_cv;
    std::mutex m_cvMutex;
};