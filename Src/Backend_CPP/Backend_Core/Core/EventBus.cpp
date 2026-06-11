#include "EventBus.h"
#include <iostream>
#include <chrono>

namespace {
constexpr bool kVerboseEventBusLogging =
#ifdef _DEBUG
    true;
#else
    false;
#endif
}

EventBus::EventBus() = default;

EventBus::~EventBus()
{
    Stop(std::chrono::seconds(5));
}

void EventBus::RegisterEngine(std::function<void(const std::shared_ptr<const SecurityEvent>&)> engineCallback)
{
    m_engines.push_back(std::move(engineCallback));
}

void EventBus::PushEvent(const SecurityEvent& event)
{
    if (!m_acceptingEvents.load(std::memory_order_acquire)) {
        return;
    }
    static constexpr size_t MAX_EVENTBUS_QUEUE = 2000000;
    if (m_queue.size_approx() >= MAX_EVENTBUS_QUEUE) {
        return; 
    }
    m_pushedCount.fetch_add(1, std::memory_order_relaxed);
    auto sharedEvent = std::make_shared<SecurityEvent>(event);
    m_queue.enqueue(sharedEvent);
    m_cv.notify_one();

    if (kVerboseEventBusLogging && m_pushedCount % 1000 == 0) {
        std::cout << "[EventBus] Pushed " << m_pushedCount
            << " events, Queue: " << m_queue.size_approx() << "\n";
    }
}

void EventBus::Start(int numWorkers)
{
    if (!m_workers.empty()) {
        return;
    }

    m_stop.store(false, std::memory_order_release);
    m_acceptingEvents.store(true, std::memory_order_release);
    m_workersExited.store(0, std::memory_order_release);

    for (int i = 0; i < numWorkers; ++i) {
        m_workers.emplace_back(&EventBus::WorkerThread, this, i);
    }

    if (kVerboseEventBusLogging) {
        std::cout << "[EventBus] Demarre avec " << numWorkers << " workers" << std::endl;
    }
}

bool EventBus::Stop(std::chrono::milliseconds timeout)
{
    if (m_stop.exchange(true, std::memory_order_acq_rel)) {
        return true;
    }

    m_acceptingEvents.store(false, std::memory_order_release);
    m_cv.notify_all();

    const auto deadline = std::chrono::steady_clock::now() + timeout;

    {
        std::unique_lock<std::mutex> lock(m_workersDoneMutex);
        const bool allExited = m_workersDoneCv.wait_until(
            lock,
            deadline,
            [this] {
                return m_workersExited.load(std::memory_order_acquire) == m_workers.size();
            });

        if (!allExited) {
            std::cerr << "[EventBus] Stop timeout. Workers exited: "
                << m_workersExited.load() << "/" << m_workers.size()
                << ", queue restante: " << m_queue.size_approx() << std::endl;
            return false;
        }
    }

    for (auto& worker : m_workers) {
        if (worker.joinable()) {
            worker.join();
        }
    }
    m_workers.clear();

   
    size_t dropped = 0;
    std::shared_ptr<const SecurityEvent> leftover;
    while (m_queue.try_dequeue(leftover)) {          
        ++dropped;
    }

    if (dropped > 0) {
        std::cerr << "[EventBus] " << dropped
            << " evenements restants ont ete purges apres arret complet." << std::endl;
    }

    if (kVerboseEventBusLogging) {
        std::cout << "[EventBus] Arrete - Evenements traites: "
            << m_processedCount.load()
            << ", Queue restante: " << m_queue.size_approx() << std::endl;
    }

    return true;
}

void EventBus::WorkerThread(int threadId)
{
    std::shared_ptr<const SecurityEvent> eventPtr;  // ← just a pointer

    while (true) {
        if (m_queue.try_dequeue(eventPtr)) {   // ← dequeues shared_ptr only
            for (const auto& engine : m_engines) {
                try {
                    engine(eventPtr);          // ← passes shared_ptr
                }
                catch (const std::exception& e) {
                    std::cerr << "[EventBus] Engine error: " << e.what() << std::endl;
                }
            }

            m_processedCount.fetch_add(1, std::memory_order_relaxed);

            if (kVerboseEventBusLogging && m_processedCount % 500 == 0) {
                std::cout << "[EventBus] Worker " << threadId
                    << " - Traite " << m_processedCount.load()
                    << " events" << std::endl;
            }
        }
        else {
            if (m_stop.load(std::memory_order_acquire)) {
                break;
            }

            std::unique_lock<std::mutex> lock(m_cvMutex);
            m_cv.wait_for(
                lock,
                std::chrono::milliseconds(100),//v17
                [this] {
                    return m_stop.load(std::memory_order_acquire)
                        || m_queue.size_approx() > 0;
                });
        }
    }

    {
        std::lock_guard<std::mutex> lock(m_workersDoneMutex);
        m_workersExited.fetch_add(1, std::memory_order_release);
    }
    m_workersDoneCv.notify_one();
}
