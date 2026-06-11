#include "AsyncProcessor.h"
#include <iostream>
#include <chrono>
#include <thread>
#include <algorithm>
#include <shared_mutex>

#ifdef min
#undef min
#endif
#ifdef max
#undef max
#endif

namespace {
    template<typename T>
    bool try_dequeue_timed(moodycamel::ConcurrentQueue<T>& q, T& item, std::chrono::milliseconds timeout) {
        auto deadline = std::chrono::steady_clock::now() + timeout;
        while (std::chrono::steady_clock::now() < deadline) {
            if (q.try_dequeue(item)) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        return false;
    }

    constexpr bool kVerboseAsyncCorrelationLogging =
#ifdef _DEBUG
        true;
#else
        false;
#endif
    ;
}

AsyncCorrelationEngine::AsyncCorrelationEngine(std::shared_ptr<CorrelationEngine> engine,
    const Config& config)
    : m_engine(engine)
    , m_config(config)
    , m_input_queue(config.input_queue_size)
    , m_output_queue(config.output_queue_size)
    , m_dead_letter_queue(config.dead_letter_queue_size)
{
    m_startTime = std::chrono::steady_clock::now();
}

AsyncCorrelationEngine::~AsyncCorrelationEngine() {
    stop();
}

void AsyncCorrelationEngine::start() {
    if (m_running.exchange(true)) {
        return;
    }

    m_paused = false;
    m_alertPumpRunning = true;

    const int num_threads = std::max(1, m_config.num_threads);
    for (int i = 0; i < num_threads; i++) {
        m_workers.emplace_back([this, i] { workerFunction(i); });
    }

    m_alertPumpThread = std::thread([this] { alertPumpFunction(); });

    if (m_statsCallback) {
        m_monitorThread = std::thread([this] { monitorFunction(); });
    }

    if (kVerboseAsyncCorrelationLogging) {
        std::cout << "[AsyncCorrelationEngine] Started with " << num_threads
            << " workers, batch size: " << m_config.batch_size << "\n";
    }
}

void AsyncCorrelationEngine::stop() {
    if (m_destructorCalled.exchange(true)) {
        return;
    }

    // 1. Arrêter d'accepter de nouveaux événements
    m_running = false;
    m_cv.notify_all();

    // 2. Attendre que les workers finissent de traiter la queue
    if (kVerboseAsyncCorrelationLogging) {
        std::cout << "[AsyncCorrelationEngine] Waiting for workers to drain queue..." << "\n";
    }
    for (auto& worker : m_workers) {
        if (worker.joinable()) {
            worker.join();
        }
    }
    m_workers.clear();

   
    // 4. Arrêter la pompe d'alertes
    m_alertPumpRunning = false;
    if (m_alertPumpThread.joinable()) {
        m_alertPumpThread.join();
    }

    // 5. Dernière vidange des alertes
    flushEngineAlerts();

    if (m_monitorThread.joinable()) {
        m_monitorThread.join();
    }

    if (kVerboseAsyncCorrelationLogging) {
        std::cout << "[AsyncCorrelationEngine] Stopped. Processed: "
            << m_eventsProcessed.load() << " events, Generated: "
            << m_alertsGenerated.load() << " alerts" << "\n";
    }
}

void AsyncCorrelationEngine::pause() {
    m_paused = true;
}

void AsyncCorrelationEngine::resume() {
    m_paused = false;
    m_cv.notify_all();
}
bool AsyncCorrelationEngine::pushEvent(const std::shared_ptr<const SecurityEvent>& eventPtr) {
    // Hard cap
    if (m_input_queue.size_approx() >= m_config.input_queue_size) {
        return false;
    }

    const bool enqueued = m_input_queue.enqueue(eventPtr);
    if (enqueued) {
        m_cv.notify_one();
    }
    return enqueued;
}


bool AsyncCorrelationEngine::pushEvents(const std::vector<std::shared_ptr<const SecurityEvent>>& events) {
    size_t success = 0;
    for (const auto& eventPtr : events) {
        if (m_input_queue.enqueue(eventPtr)) {
            ++success;
        }
    }
    if (success > 0) {
        m_cv.notify_all();
    }
    return success == events.size();
}

bool AsyncCorrelationEngine::popAlert(Alert& alert, std::chrono::milliseconds timeout) {
    return try_dequeue_timed(m_output_queue, alert, timeout);
}

size_t AsyncCorrelationEngine::popAlerts(std::vector<Alert>& alerts, size_t max_count) {
    alerts.clear();
    alerts.reserve(max_count);

    Alert alert;
    while (alerts.size() < max_count && m_output_queue.try_dequeue(alert)) {
        alerts.push_back(alert);
    }

    return alerts.size();
}

void AsyncCorrelationEngine::workerFunction(int worker_id) {
    (void)worker_id;

    
    std::vector<std::shared_ptr<const SecurityEvent>> batch;
    batch.reserve(m_config.batch_size);

    std::shared_ptr<const SecurityEvent> eventPtr;
    auto lastActivity = std::chrono::steady_clock::now();

    while (m_running.load()) {
        if (m_paused.load()) {
            std::unique_lock<std::mutex> lock(m_cvMutex);
            m_cv.wait_for(lock, std::chrono::milliseconds(100),
                [this] { return !m_running.load() || !m_paused.load(); });
            continue;
        }

        batch.clear();
        auto batchStart = std::chrono::steady_clock::now();

        for (size_t i = 0; i < m_config.batch_size; ++i) {
            if (m_input_queue.try_dequeue(eventPtr)) {
                batch.push_back(eventPtr);
            }
            else {
                break;
            }
        }

        bool shouldProcess = !batch.empty() && (
            batch.size() == m_config.batch_size ||
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - batchStart).count() > 2 ||
            m_input_queue.size_approx() == 0
            );

        if (shouldProcess) {
            lastActivity = std::chrono::steady_clock::now();
            auto start_time = std::chrono::high_resolution_clock::now();

            if (m_config.enable_batch_processing && batch.size() > 1) {
                processBatch(batch);
                m_batchCount++;
            }
            else {
                for (const auto& evtPtr : batch) {
                    try {
                        m_engine->processEventInternal(evtPtr);  
                        m_eventsProcessed++;
                    }
                    catch (const std::exception& e) {
                        m_errorsCount++;
                        DeadLetter dl{
                            evtPtr,
                            e.what(),
                            static_cast<uint64_t>(
                                std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::system_clock::now().time_since_epoch()).count())
                        };
                        m_dead_letter_queue.enqueue(dl);
                    }
                }
            }

            auto end_time = std::chrono::high_resolution_clock::now();
            auto processing_time = std::chrono::duration_cast<std::chrono::milliseconds>(
                end_time - start_time).count();
            m_totalProcessingTimeMs += static_cast<uint64_t>(processing_time);
        }
        else {
            if (!m_running.load()) {
                auto now = std::chrono::steady_clock::now();
                auto idleTime = std::chrono::duration_cast<std::chrono::milliseconds>(now - lastActivity).count();
                if (idleTime > 500) {
                    break;
                }
            }

            std::unique_lock<std::mutex> lock(m_cvMutex);
            m_cv.wait_for(lock, std::chrono::milliseconds(100),  
                [this] { return !m_running.load() || m_input_queue.size_approx() > 0; });
        }
    }
}

void AsyncCorrelationEngine::processBatch(std::vector<std::shared_ptr<const SecurityEvent>>& batch) {
    for (const auto& eventPtr : batch) {
        try {
            m_engine->processEventInternal(eventPtr);  // Dereference for processing
            m_eventsProcessed++;
        }
        catch (const std::exception& e) {
            m_errorsCount++;
            DeadLetter dl{
                eventPtr,
                e.what(),
                static_cast<uint64_t>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::system_clock::now().time_since_epoch()).count())
            };
            m_dead_letter_queue.enqueue(dl);
        }
    }
}

void AsyncCorrelationEngine::alertPumpFunction() {
    while (m_alertPumpRunning.load()) {
        flushEngineAlerts();
        std::this_thread::sleep_for(m_config.poll_interval);
    }

    // Drain final quand on coupe le thread
    flushEngineAlerts();
}

void AsyncCorrelationEngine::flushEngineAlerts() {
    if (!m_engine) {
        return;
    }

    auto alerts = m_engine->consumeAlerts();
    for (const auto& alert : alerts) {
        m_output_queue.enqueue(alert);
        m_alertsGenerated++;
    }
}


void AsyncCorrelationEngine::monitorFunction() {
    while (m_running.load()) {
        std::this_thread::sleep_for(std::chrono::seconds(5));
        if (m_statsCallback) {
            m_statsCallback(getStats());
        }
    }
}
size_t AsyncCorrelationEngine::getInputQueueSize() const {
    return m_input_queue.size_approx();
}

size_t AsyncCorrelationEngine::getOutputQueueSize() const {
    return m_output_queue.size_approx();
}

size_t AsyncCorrelationEngine::getDeadLetterQueueSize() const {
    return m_dead_letter_queue.size_approx();
}
AsyncCorrelationEngine::Stats AsyncCorrelationEngine::getStats() const {
    Stats stats;
    stats.input_queue_size = getInputQueueSize();
    stats.output_queue_size = getOutputQueueSize();
    stats.dead_letter_queue_size = getDeadLetterQueueSize();
    stats.num_workers = m_workers.size();
    stats.events_processed = m_eventsProcessed.load();
    stats.alerts_generated = m_alertsGenerated.load();
    stats.errors_count = m_errorsCount.load();
    stats.batch_count = m_batchCount.load();
    stats.is_running = m_running.load();
    stats.is_paused = m_paused.load();

    auto now = std::chrono::steady_clock::now();
    auto uptime = std::chrono::duration_cast<std::chrono::milliseconds>(now - m_startTime).count();

    if (stats.events_processed > 0) {
        stats.avg_processing_time_ms =
            static_cast<double>(m_totalProcessingTimeMs.load()) / stats.events_processed;
    }

    return stats;
}

void AsyncCorrelationEngine::updateStats() {
    if (m_statsCallback) {
        m_statsCallback(getStats());
    }
}
