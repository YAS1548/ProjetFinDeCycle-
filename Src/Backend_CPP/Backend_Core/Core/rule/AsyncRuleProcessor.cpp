#include "AsyncRuleProcessor.h"
#include <chrono>

AsyncRuleProcessor::AsyncRuleProcessor(RuleEngine* ruleEngine, FusionEngine* fusionEngine, const Config& cfg)
    : m_ruleEngine(ruleEngine)
    , m_fusionEngine(fusionEngine)
    , m_config(cfg)
{
}

AsyncRuleProcessor::~AsyncRuleProcessor()
{
    stop();
}

void AsyncRuleProcessor::start()
{
    if (m_running.exchange(true, std::memory_order_acq_rel)) {
        return;  // Already running
    }

    m_workers.reserve(m_config.num_threads);
    for (int i = 0; i < m_config.num_threads; ++i) {
        m_workers.emplace_back(&AsyncRuleProcessor::workerLoop, this);
    }

    std::cout << "[AsyncRuleProcessor] Started with " << m_config.num_threads << " threads\n";
}

void AsyncRuleProcessor::stop()
{
    if (!m_running.exchange(false, std::memory_order_acq_rel)) {
        return;  // Already stopped
    }

    m_cv.notify_all();

    for (auto& t : m_workers) {
        if (t.joinable()) {
            t.join();
        }
    }
    m_workers.clear();

    
    std::shared_ptr<const SecurityEvent> eventPtr;
    size_t drainedCount = 0;
    while (m_queue.try_dequeue(eventPtr)) {
        auto verdict = m_ruleEngine->Evaluate(*eventPtr);
        if (verdict && m_fusionEngine) {
            m_fusionEngine->onRuleVerdict(*verdict, *eventPtr);
        }
        ++drainedCount;
    }
    if (drainedCount > 0) {
        std::cout << "[AsyncRuleProcessor] Drained " << drainedCount
            << " remaining events before stop\n";
    }

    std::cout << "[AsyncRuleProcessor] Stopped\n";
}
bool AsyncRuleProcessor::pushEvent(const std::shared_ptr<const SecurityEvent>& eventPtr)
{
    if (!m_running.load(std::memory_order_acquire)) {
        return false;
    }

    // Hard cap
    if (m_queue.size_approx() >= static_cast<size_t>(m_config.queue_size)) {
        return false;
    }

    m_queue.enqueue(eventPtr);
    m_cv.notify_one();
    return true;
}


void AsyncRuleProcessor::workerLoop()
{
    std::shared_ptr<const SecurityEvent> eventPtr;

    while (m_running.load(std::memory_order_acquire)) {
        if (m_queue.try_dequeue(eventPtr)) {
            auto verdict = m_ruleEngine->Evaluate(*eventPtr);
            if (verdict) {
                m_fusionEngine->onRuleVerdict(*verdict, *eventPtr);
            }
        }
        else {
            std::unique_lock<std::mutex> lock(m_cvMutex);
            m_cv.wait_for(lock, std::chrono::milliseconds(100),
                [this] {
                    return !m_running.load(std::memory_order_acquire)
                        || m_queue.size_approx() > 0;
                });
        }
    }
}