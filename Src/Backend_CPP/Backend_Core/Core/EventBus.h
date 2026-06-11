#pragma once
#include <vector>
#include <memory>
#include <thread>
#include <atomic>
#include <chrono>
#include "SecurityEvent.h"
#include "../Sensors/IEventSource.h"
#include "../ThirdParty/concurrentqueue.h"

#include <queue>
#include <mutex>
#include <condition_variable>

class EventBus {
public:
    EventBus();
    ~EventBus();

    // PATCH #6: Callback now receives shared_ptr — all processors share the same event
    void RegisterEngine(std::function<void(const std::shared_ptr<const SecurityEvent>&)> engineCallback);

    // PATCH #6: PushEvent still takes const& for caller convenience,
    // but internally wraps in shared_ptr before enqueueing
    void PushEvent(const SecurityEvent& event);

    void Start(int numWorkers = 1);

    // Retourne false si les workers ne sortent pas dans le délai.
    bool Stop(std::chrono::milliseconds timeout = std::chrono::seconds(5));

    size_t GetQueueSize() const { return m_queue.size_approx(); }
    uint64_t GetProcessedCount() const { return m_processedCount; }

private:
    void WorkerThread(int threadId);

    // PATCH #6: Changed callback signature
    std::vector<std::function<void(const std::shared_ptr<const SecurityEvent>&)>> m_engines;

    // PATCH #6: Queue stores shared_ptr instead of full SecurityEvent
    moodycamel::ConcurrentQueue<std::shared_ptr<const SecurityEvent>> m_queue;

    std::atomic<bool> m_stop{ false };
    std::atomic<bool> m_acceptingEvents{ true };
    std::atomic<size_t> m_workersExited{ 0 };

    std::vector<std::thread> m_workers;

    std::condition_variable m_cv;
    std::mutex m_cvMutex;

    std::condition_variable m_workersDoneCv;
    std::mutex m_workersDoneMutex;

    std::atomic<uint64_t> m_processedCount{ 0 };
    std::atomic<uint64_t> m_pushedCount{ 0 };
};