#pragma once
#include <vector>
#include <memory>
#include <atomic>
#include "IEventSource.h"

class EventBus;

class SensorManager {
public:
    SensorManager();
    ~SensorManager();

    void Initialize(EventBus* eventBus);
    void StartAll();
    void StopAll();
    void AddSensor(std::unique_ptr<IEventSource> sensor);

private:
    std::vector<std::unique_ptr<IEventSource>> m_sensors;
    EventBus* m_eventBus{ nullptr };

    std::atomic<bool> m_stopping{ false };
};