#pragma once

#include "SecurityEvent.h"
#include "rule/RuleEngine.h"
#include "FusionEngine/FusionEngine.h"
#include "concurrentqueue.h"
#include <thread>
#include <atomic>
#include <condition_variable>
#include <vector>
#include <memory>

class AsyncRuleProcessor {
public:
    struct Config {
        size_t queue_size = 10000;
        int    num_threads = 2;
    };

    AsyncRuleProcessor(RuleEngine* ruleEngine, FusionEngine* fusionEngine, const Config& cfg = {});
    ~AsyncRuleProcessor();

    void start();
    void stop();

    // PATCH #6: Takes shared_ptr instead of const SecurityEvent&
    bool pushEvent(const std::shared_ptr<const SecurityEvent>& eventPtr);

private:
    void workerLoop();

    RuleEngine* m_ruleEngine;
    FusionEngine* m_fusionEngine;
    Config m_config;

    // PATCH #6: Queue stores shared_ptr instead of full SecurityEvent
    moodycamel::ConcurrentQueue<std::shared_ptr<const SecurityEvent>> m_queue;

    std::vector<std::thread> m_workers;
    std::atomic<bool> m_running{ false };
    std::condition_variable m_cv;
    std::mutex m_cvMutex;
};