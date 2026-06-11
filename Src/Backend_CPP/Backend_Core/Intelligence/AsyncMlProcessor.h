#pragma once

#include <string>
#include <vector>
#include <thread>
#include <atomic>
#include <memory>
#include <chrono>
#include <condition_variable>

#include "concurrentqueue.h"
#include "SecurityEvent.h"
#include "ProcessTracker.h"
#include "FeatureExtractor.h"
#include "OnnxInference.h"
#include "correlation/CorrelationEngine.h"
#include "FusionEngine/FusionEngine.h"


// PATCH #6: MlResult now holds shared_ptr instead of full SecurityEvent copy
struct MlResult {
    std::string                          process_guid;
    double                               score;
    std::shared_ptr<const SecurityEvent> original_event;  // ← Was: SecurityEvent
};

class AsyncMlProcessor {
public:
    struct Config {
        size_t                    input_queue_size = 10000;
        int                       num_threads = 1;
        std::chrono::milliseconds poll_interval{ 2 };
    };

    AsyncMlProcessor(
        OnnxInference* mlEngine,
        ProcessTracker* processTracker,
        FeatureExtractor* featureExtractor,
        std::shared_ptr<CorrelationEngine>  correlationEngine,
        std::unique_ptr<FusionEngine>* fusionEngine,
        const Config& config = Config{}
    );

    ~AsyncMlProcessor();

    // PATCH #6: Takes shared_ptr instead of const SecurityEvent&
    bool pushEvent(const std::shared_ptr<const SecurityEvent>& eventPtr);

    // Drain completed results into FusionEngine (call from any consumer thread)
    size_t drainResults();

    void start();
    void stop();

    size_t inputQueueSize()  const { return m_input_queue.size_approx(); }
    size_t outputQueueSize() const { return m_output_queue.size_approx(); }

private:
    OnnxInference* m_mlEngine;
    ProcessTracker* m_processTracker;
    FeatureExtractor* m_featureExtractor;
    std::shared_ptr<CorrelationEngine>  m_correlationEngine;
    std::unique_ptr<FusionEngine>* m_fusionEngine;

    Config m_config;

    // PATCH #6: Queues store shared_ptr instead of full SecurityEvent
    moodycamel::ConcurrentQueue<std::shared_ptr<const SecurityEvent>> m_input_queue;
    moodycamel::ConcurrentQueue<MlResult>                              m_output_queue;

    std::vector<std::thread> m_workers;
    std::atomic<bool>        m_running{ false };

    std::condition_variable m_cv;
    std::mutex              m_cvMutex;

    void workerFunction();
};