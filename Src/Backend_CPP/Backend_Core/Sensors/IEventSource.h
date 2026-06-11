#pragma once

#include "SecurityEvent.h" 


class EventBus;

class IEventSource {
public:
    virtual ~IEventSource() = default;

    virtual bool Start() = 0;
    virtual void Stop() = 0;
    virtual bool IsRunning() const = 0;

    // La méthode avec EventBus* (la forward declaration suffit pour un pointeur)
    virtual void ConnectToEventBus(EventBus* bus) = 0;
};