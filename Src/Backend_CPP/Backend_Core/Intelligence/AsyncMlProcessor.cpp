#include "AsyncMlProcessor.h"
#include "StringUtils.h"
#include <iostream>

// ============================================================
// Constructor
// ============================================================
AsyncMlProcessor::AsyncMlProcessor(
    OnnxInference* mlEngine,
    ProcessTracker* processTracker,
    FeatureExtractor* featureExtractor,
    std::shared_ptr<CorrelationEngine>  correlationEngine,
    std::unique_ptr<FusionEngine>* fusionEngine,
    const Config& config
)
    : m_mlEngine(mlEngine)
    , m_processTracker(processTracker)
    , m_featureExtractor(featureExtractor)
    , m_correlationEngine(std::move(correlationEngine))
    , m_fusionEngine(fusionEngine)
    , m_config(config)
{
}

// ============================================================
// Destructor
// ============================================================
AsyncMlProcessor::~AsyncMlProcessor()
{
    stop();
}

// ============================================================
// pushEvent — non-blocking, called from EventBus callback
// ============================================================
bool AsyncMlProcessor::pushEvent(const std::shared_ptr<const SecurityEvent>& eventPtr)
{
    if (!m_running.load(std::memory_order_acquire)) {
        return false;
    }

    // Hard cap
    if (m_input_queue.size_approx() >= static_cast<size_t>(m_config.input_queue_size)) {
        return false;
    }

    m_input_queue.enqueue(eventPtr);
    m_cv.notify_one();
    return true;
}

// ============================================================
// drainResults — pull all completed ML results into FusionEngine
// ============================================================
size_t AsyncMlProcessor::drainResults()
{
    size_t count = 0;
    MlResult result;
    while (m_output_queue.try_dequeue(result)) {
        if (m_fusionEngine && *m_fusionEngine && result.score > 0.0) {
            (*m_fusionEngine)->onMLScore(
                result.process_guid,
                result.score,
                *result.original_event
            );
        }
        ++count;
    }
    return count;
}

// ============================================================
// start
// ============================================================
void AsyncMlProcessor::start()
{
    if (m_running.exchange(true, std::memory_order_acq_rel)) {
        return;
    }

    m_workers.reserve(m_config.num_threads);
    for (int i = 0; i < m_config.num_threads; ++i) {
        m_workers.emplace_back(&AsyncMlProcessor::workerFunction, this);
    }

    std::cout << "[AsyncMlProcessor] Started with " << m_config.num_threads
        << " dedicated ML thread(s)" << std::endl;
}

// ============================================================
// stop
// ============================================================
void AsyncMlProcessor::stop()
{
    if (!m_running.exchange(false, std::memory_order_acq_rel)) {
        return;
    }

    m_cv.notify_all();

    for (auto& worker : m_workers) {
        if (worker.joinable()) {
            worker.join();
        }
    }
    m_workers.clear();

    // PATCH #6: Drain shared_ptr
    std::shared_ptr<const SecurityEvent> eventPtr;
    size_t drainedInputCount = 0;
    while (m_input_queue.try_dequeue(eventPtr)) {
        if (m_processTracker && m_featureExtractor && m_mlEngine && m_mlEngine->IsLoaded()) {
            const SecurityEvent& event = *eventPtr;
            ProcessContext ctx = m_processTracker->GetProcessInfo(event.pid);
            if (ctx.pid != 0 && !ctx.guid.empty()) {
                std::vector<float> features = m_featureExtractor->Extract(
                    ctx, event.timestamp_ms, m_correlationEngine.get());
                if (features.size() > 73) features.resize(73);
                while (features.size() < 73) features.push_back(0.0f);

                PredictionResult mlResult = m_mlEngine->Predict(features);
                if (mlResult.is_valid && mlResult.score > 0.0) {
                    m_output_queue.enqueue(MlResult{
                        wstringToString(ctx.guid),
                        static_cast<double>(mlResult.score),
                        eventPtr  // PATCH #6: Store shared_ptr, not full copy
                        });
                }
            }
        }
        ++drainedInputCount;
    }
    if (drainedInputCount > 0) {
        std::cout << "[AsyncMlProcessor] Drained " << drainedInputCount
            << " remaining input events before stop\n";
    }

    drainResults();
    std::cout << "[AsyncMlProcessor] Stopped" << std::endl;
}
// ============================================================
// workerFunction — dedicated ML thread
// ============================================================
void AsyncMlProcessor::workerFunction()
{
    std::shared_ptr<const SecurityEvent> eventPtr;

    while (m_running.load(std::memory_order_acquire)) {
        if (m_input_queue.try_dequeue(eventPtr)) {
            const SecurityEvent& event = *eventPtr;  // Dereference for access

            if (!m_processTracker) continue;
            ProcessContext ctx = m_processTracker->GetProcessInfo(event.pid);
            if (ctx.pid == 0 || ctx.guid.empty()) continue;

            if (!m_featureExtractor) continue;
            std::vector<float> features = m_featureExtractor->Extract(
                ctx, event.timestamp_ms, m_correlationEngine.get());

            if (features.size() > 73) features.resize(73);
            while (features.size() < 73) features.push_back(0.0f);

            if (!m_mlEngine || !m_mlEngine->IsLoaded()) continue;
            PredictionResult mlResult = m_mlEngine->Predict(features);

            if (mlResult.is_valid && mlResult.score > 0.0) {
                m_output_queue.enqueue(MlResult{
                    wstringToString(ctx.guid),
                    static_cast<double>(mlResult.score),
                    eventPtr  // PATCH #6: Store shared_ptr, not full copy
                    });
            }
        }
        else {
            std::unique_lock<std::mutex> lock(m_cvMutex);
            m_cv.wait_for(lock, m_config.poll_interval,
                [this] {
                    return !m_running.load(std::memory_order_acquire)
                        || m_input_queue.size_approx() > 0;
                });
        }
    }
}