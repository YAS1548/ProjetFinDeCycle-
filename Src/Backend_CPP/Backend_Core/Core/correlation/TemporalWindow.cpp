#define NOMINMAX
#include "TemporalWindow.h"
#include <algorithm>
#include <numeric>
#include <cmath>
#include <codecvt>
#include <unordered_set>
#include <set>
#include <string>
#include "StringUtils.h"
#include <cassert>
#include <iostream>
// ========== CONSTRUCTEURS / DESTRUCTEUR ==========

TemporalWindow::TemporalWindow(uint64_t windowSizeSeconds)
    : mainWindowSizeMs(windowSizeSeconds * 1000)
{
    // Réserver de l'espace pour le buffer
    eventBuffer.reserve(BATCH_SIZE);

    {
        std::unique_lock<std::shared_mutex> lock(stats.mutex);
        stats.startTime = getCurrentTimestampMs();
    }

    // Configurer les fenêtres hiérarchiques par défaut
    std::unique_lock<std::shared_mutex> windowsLock(windowsMutex);
    windows.emplace_back(WindowConfig(1000, 1000, "second", 2000));
    windows.emplace_back(WindowConfig(60000, 60000, "minute", 5000));//v15
   // windows.emplace_back(WindowConfig(3600000, 3600000, "hour", 50000));
}

TemporalWindow::TemporalWindow(const std::vector<WindowConfig>& configs)
    : mainWindowSizeMs(60000)
{
    eventBuffer.reserve(BATCH_SIZE);

    {
        std::unique_lock<std::shared_mutex> lock(stats.mutex);
        stats.startTime = getCurrentTimestampMs();
    }

    std::unique_lock<std::shared_mutex> windowsLock(windowsMutex);
    for (const auto& config : configs) {
        windows.emplace_back(config);
    }
}

// ========== AJOUT D'ÉVÉNEMENTS (  AVEC BATCH) ==========

/*void TemporalWindow::addEvent(const SecurityEvent& event)
{
    auto sharedEvent = EventPool::getInstance().createEvent(event);
    addEvent(sharedEvent);
}
*/
void TemporalWindow::addEvent(std::shared_ptr<SecurityEvent> event)
{
    if (!event) return;

    // Bufferiser l'événement
    bool shouldProcess = false;
    {
        std::lock_guard<std::mutex> lock(bufferMutex);
        eventBuffer.push_back(event);

        // Si le buffer est plein, traiter le lot
        if (eventBuffer.size() >= BATCH_SIZE) {
            shouldProcess = true;
        }
    }

    if (shouldProcess) {
        flush();
    }
}
void TemporalWindow::addEvent(const std::shared_ptr<const SecurityEvent>& eventPtr)
{
    if (!eventPtr) return;

    bool shouldProcess = false;
    {
        std::lock_guard<std::mutex> lock(bufferMutex);
        eventBuffer.push_back(eventPtr);

        if (eventBuffer.size() >= BATCH_SIZE) {
            shouldProcess = true;
        }
    }

    if (shouldProcess) {
        flush();
    }
}

void TemporalWindow::addEvents(const std::vector<SecurityEvent>& events)
{// Convertir les événements en shared_ptr en une seule passe
	std::vector<std::shared_ptr<const SecurityEvent>> sharedEvents;// Réserver de l'espace pour éviter les reallocations
    sharedEvents.reserve(events.size());

    for (const auto& event : events) {
        sharedEvents.push_back(EventPool::getInstance().createEvent(event));
    }

	addEvents(sharedEvents);// Ajouter tous les événements convertis
}

void TemporalWindow::addEvents(const std::vector<std::shared_ptr<const SecurityEvent>>& events)
{// contrairement a addevents (const std::vector<SecurityEvent>&), on suppose que les événements sont déjà sous forme de shared_ptr, donc pas besoin de conversion
	if (events.empty()) return;// Pas de travail à faire

    {
		std::lock_guard<std::mutex> lock(bufferMutex);// Ajouter tous les événements au buffer en une seule passe
		eventBuffer.insert(eventBuffer.end(), events.begin(), events.end());    // Si le buffer dépasse la taille de batch, traiter immédiatement
    }

    if (eventBuffer.size() >= BATCH_SIZE)
        flush();
}
/*
 //Traitement par lots
void TemporalWindow::flush()
{
    std::vector<std::shared_ptr<SecurityEvent>> batch;

    // Prendre le buffer sans lock prolongé
    {
        std::lock_guard<std::mutex> lock(bufferMutex);
        if (eventBuffer.empty()) return;
        batch.swap(eventBuffer);
    }

    // Traiter le lot
    uint64_t now = getCurrentTimestampMs();

    // Ajouter tous les événements à la fenêtre principale
    {
        std::unique_lock<std::shared_mutex> mainLock(mainEventsMutex);
        mainEvents.insert(mainEvents.end(), batch.begin(), batch.end());
    }

    // Ajouter aux fenêtres hiérarchiques
    for (const auto& event : batch) {
        addToAllWindows(event);
        updateIndices(event);
    }

    // Mettre à jour les stats (une seule fois par lot)
    if (!batch.empty()) {
        // Mettre à jour le compteur total
        {
            std::unique_lock<std::shared_mutex> lock(stats.mutex);
            stats.totalEvents += batch.size();
            stats.lastEventTime = batch.back()->timestamp_ms;
        }

        // Mettre à jour la burst detection
        for (const auto& event : batch) {
            burstDetector.addEvent(event->timestamp_ms);
        }

        // Nettoyer les vieux événements
        cleanup(now);

        // Invalider les caches
        invalidateGlobalStats();
        for (const auto& event : batch) {
            invalidateProcessStats(wstringToString(event->process_guid));
            invalidateTypeStats(event->type);
        }
    }
}
-----------------------------------------------------below
 void TemporalWindow::flush()
{
    std::vector<std::shared_ptr<SecurityEvent>> batch;

    // Prendre le buffer sans lock prolongé
    {
        std::lock_guard<std::mutex> lock(bufferMutex);
        if (eventBuffer.empty()) return;
        batch.swap(eventBuffer);
    }

    // Ajouter tous les événements à la fenêtre principale
    {
        std::unique_lock<std::shared_mutex> mainLock(mainEventsMutex);
        mainEvents.insert(mainEvents.end(), batch.begin(), batch.end());
    }

    // Ajouter aux fenêtres hiérarchiques
    for (const auto& event : batch) {
        addToAllWindows(event);
        updateIndices(event);
    }

    // Mettre à jour les stats (une seule fois par lot)
    if (!batch.empty()) {
        // Mettre à jour le compteur total
        {
            std::unique_lock<std::shared_mutex> lock(stats.mutex);
            stats.totalEvents += batch.size();
            stats.lastEventTime = batch.back()->timestamp_ms;
        }

        // Mettre à jour la burst detection
        for (const auto& event : batch) {
            burstDetector.addEvent(event->timestamp_ms);
        }

       
        cleanup(getCurrentTimestampMs());//v9

        // Invalider les caches
        invalidateGlobalStats();
        for (const auto& event : batch) {
            invalidateProcessStats(event->process_guid_str);  // v11
            invalidateTypeStats(event->type);
        }
    }
}*/
void TemporalWindow::flush()
{
    std::vector<std::shared_ptr<const SecurityEvent>> batch;

    //  Swap buffer
    {
        std::lock_guard<std::mutex> lock(bufferMutex);
        if (eventBuffer.empty()) return;
        batch.swap(eventBuffer);
    }

    if (batch.empty()) return;

    const uint64_t batchLastTs = batch.back()->timestamp_ms;

  
    {
        std::unique_lock<std::shared_mutex> mainLock(mainEventsMutex);
        mainEvents.insert(mainEvents.end(), batch.begin(), batch.end());
    }

    {
        std::shared_lock<std::shared_mutex> windowsLock(windowsMutex);
        for (auto& window : windows) {
            std::unique_lock<std::shared_mutex> winLock(window.eventsMutex);
            window.events.insert(window.events.end(), batch.begin(), batch.end());
            while (window.config.maxEvents > 0 &&
                window.events.size() > window.config.maxEvents) {
                window.events.pop_front();
            }
        }
    }

    {
      
        std::unique_lock<std::shared_mutex> procLock(processIndexMutex);
        for (const auto& event : batch) {
            if (!event || event->process_guid_str.empty()) continue;
            const std::string& guid = event->process_guid_str;

            auto it = processIndex.find(guid);
            if (it == processIndex.end()) {
                it = processIndex.emplace(guid, std::make_unique<ProcessEventIndex>()).first;
            }
            std::unique_lock<std::shared_mutex> idxLock(it->second->mutex);
            it->second->events.push_back(event);
            it->second->cachedStats.isStale = true;
        }
    }
    {
      
        std::unique_lock<std::shared_mutex> typeLock(typeIndexMutex);
        for (const auto& event : batch) {
            if (!event) continue;
            auto it = typeIndex.find(event->type);
            if (it == typeIndex.end()) {
                it = typeIndex.emplace(event->type, std::make_unique<TypeEventIndex>()).first;
            }
            std::unique_lock<std::shared_mutex> idxLock(it->second->mutex);
            it->second->events.push_back(event);
            it->second->cachedStats.isStale = true;
        }
    }

 
    {
        std::unique_lock<std::shared_mutex> lock(stats.mutex);
        stats.totalEvents += batch.size();
        stats.lastEventTime = batchLastTs;
    }

  
    for (const auto& event : batch) {
        burstDetector.addEvent(event->timestamp_ms);
    }

   
    static thread_local std::chrono::steady_clock::time_point lastCleanup{};
    auto now_tp = std::chrono::steady_clock::now();
    if (now_tp - lastCleanup > std::chrono::seconds(5)) {
        cleanup(getCurrentTimestampMs());
        lastCleanup = now_tp;
    }

    
    invalidateGlobalStats();
    // Supprimé : invalidateProcessStats/invalidateTypeStats par event
    // (stats sont déjà marquées isStale dans updateIndices)
}
// ========== MÉTHODES DE REQUÊTE ==========

std::vector<SecurityEvent> TemporalWindow::getEvents() const
{
    std::shared_lock<std::shared_mutex> mainLock(mainEventsMutex);

    std::vector<SecurityEvent> result;
    result.reserve(mainEvents.size());

    for (const auto& eventPtr : mainEvents) {
        if (eventPtr) {
            result.push_back(*eventPtr);
        }
    }

    return result;
}

std::vector<std::shared_ptr<const SecurityEvent>> TemporalWindow::getEventPointers() const
{
    std::shared_lock<std::shared_mutex> mainLock(mainEventsMutex);

    std::vector<std::shared_ptr<const SecurityEvent>> result;
    result.reserve(mainEvents.size());

    for (const auto& eventPtr : mainEvents) {
        if (eventPtr) {
            result.push_back(eventPtr);
        }
    }

    return result;
}

std::vector<SecurityEvent> TemporalWindow::getEventsInWindow(uint64_t startMs, uint64_t endMs) const
{
    std::shared_lock<std::shared_mutex> mainLock(mainEventsMutex);

    std::vector<SecurityEvent> result;

    for (const auto& eventPtr : mainEvents) {
        if (!eventPtr) continue;

        if (eventPtr->timestamp_ms < startMs) continue;
        if (eventPtr->timestamp_ms > endMs) break;

        result.push_back(*eventPtr);
    }

    return result;
}

std::vector<SecurityEvent> TemporalWindow::getEventsForProcess(const std::string& processGuid) const
{
    std::shared_lock<std::shared_mutex> mapLock(processIndexMutex);
    auto it = processIndex.find(processGuid);
    if (it == processIndex.end()) return {};

    auto* index = it->second.get();
    std::shared_lock<std::shared_mutex> indexLock(index->mutex);

    std::vector<SecurityEvent> result;
    for (const auto& weakEvent : index->events) {
        if (auto eventPtr = weakEvent.lock()) {
            //   Créer une copie temporaire PENDANT que le lock est maintenu
            SecurityEvent copy = *eventPtr;  // Copie sous lock
            result.push_back(std::move(copy));
        }
    }
    return result;
}

std::vector<SecurityEvent> TemporalWindow::getEventsForProcessInWindow(const std::string& processGuid,
    uint64_t startMs, uint64_t endMs) const
{
    std::shared_lock<std::shared_mutex> mapLock(processIndexMutex);
    auto it = processIndex.find(processGuid);
    if (it == processIndex.end()) return {};

    auto* index = it->second.get();
    std::shared_lock<std::shared_mutex> indexLock(index->mutex);

    std::vector<SecurityEvent> result;
    for (const auto& weakEvent : index->events) {
        if (auto eventPtr = weakEvent.lock()) {
            if (eventPtr->timestamp_ms >= startMs && eventPtr->timestamp_ms <= endMs) {
                //   Copie sous lock
                SecurityEvent copy = *eventPtr;
                result.push_back(std::move(copy));
            }
        }
    }
    return result;
}

// ========== STATISTIQUES  ES AVEC CACHE ==========

WindowStats TemporalWindow::getStats() const
{
    return getStatsForWindow(0, getCurrentTimestampMs());
}

WindowStats TemporalWindow::getStatsForWindow(uint64_t startMs, uint64_t endMs) const
{    // Si la fenêtre demandée ≤ 1 minute, utiliser la fenêtre "minute"
    if (endMs - startMs <= 60000) {
        std::shared_lock<std::shared_mutex> windowsLock(windowsMutex);
        for (const auto& window : windows) {
            if (window.config.name == "minute") {
                std::shared_lock<std::shared_mutex> winLock(window.eventsMutex);

                WindowStats stats;
                stats.firstTimestamp = UINT64_MAX;
                std::unordered_set<std::string> uniqueProcesses;

                for (const auto& eventPtr : window.events) {
                    if (!eventPtr) continue;
                    if (eventPtr->timestamp_ms >= startMs && eventPtr->timestamp_ms <= endMs) {
                        stats.eventCount++;
                        stats.eventTypeCounts[eventPtr->type]++;
                        uniqueProcesses.insert(eventPtr->process_guid_str);
                        stats.firstTimestamp = std::min(stats.firstTimestamp, eventPtr->timestamp_ms);
                        stats.lastTimestamp = std::max(stats.lastTimestamp, eventPtr->timestamp_ms);
                    }
                }
                stats.uniqueProcesses = uniqueProcesses.size();
                if (stats.lastTimestamp > stats.firstTimestamp) {
                    double durationSec = (stats.lastTimestamp - stats.firstTimestamp) / 1000.0;
                    if (durationSec > 0) stats.eventsPerSecond = stats.eventCount / durationSec;
                }
                if (stats.eventCount == 0) stats.firstTimestamp = 0;
                return stats;
            }
        }
    }
    // Si c'est la fenêtre complète, utiliser le cache global
    if (startMs == 0 && endMs >= getCurrentTimestampMs()) {
        std::shared_lock<std::shared_mutex> lock(stats.mutex);

        uint64_t now = getCurrentTimestampMs();
        if (!stats.cachedStats.isStale &&
            now - stats.statsLastUpdate < 1000) {
            return stats.cachedStats;
        }
    }

    // Sinon, calculer à la demande
    std::shared_lock<std::shared_mutex> mainLock(mainEventsMutex);

    WindowStats stats;
    stats.firstTimestamp = UINT64_MAX;
    stats.lastTimestamp = 0;

    std::unordered_set<std::string> uniqueProcesses;

    for (const auto& eventPtr : mainEvents) {
        if (!eventPtr) continue;

        if (eventPtr->timestamp_ms >= startMs && eventPtr->timestamp_ms <= endMs) {
            stats.eventCount++;
            stats.eventTypeCounts[eventPtr->type]++;
            uniqueProcesses.insert(eventPtr->process_guid_str);  // v11

            stats.firstTimestamp = std::min(stats.firstTimestamp, eventPtr->timestamp_ms);
            stats.lastTimestamp = std::max(stats.lastTimestamp, eventPtr->timestamp_ms);
        }
    }

    stats.uniqueProcesses = uniqueProcesses.size();

    if (stats.lastTimestamp > stats.firstTimestamp) {
        double durationSec = (stats.lastTimestamp - stats.firstTimestamp) / 1000.0;
        if (durationSec > 0) {
            stats.eventsPerSecond = stats.eventCount / durationSec;
        }
    }

    // Mettre en cache si c'est la fenêtre complète
    if (startMs == 0 && endMs >= getCurrentTimestampMs()) {
        std::unique_lock<std::shared_mutex> lock(this->stats.mutex);
        this->stats.cachedStats = stats;
        this->stats.statsLastUpdate = getCurrentTimestampMs();
        this->stats.cachedStats.isStale = false;
    }

    return stats;
}

WindowStats TemporalWindow::getStatsForProcess(const std::string& processGuid) const
{
    std::shared_lock<std::shared_mutex> mapLock(processIndexMutex);
    auto it = processIndex.find(processGuid);
    if (it == processIndex.end()) {
        return WindowStats{};
    }

    auto* index = it->second.get();
    uint64_t now = getCurrentTimestampMs();

    // Vérifier le cache
    {
        std::shared_lock<std::shared_mutex> indexLock(index->mutex);
        if (!index->cachedStats.isStale &&
            now - index->statsLastUpdate < 1000) {
            return index->cachedStats;
        }
    }

    //  Copie locale des weak_ptr pour éviter les races conditions
    std::deque<std::weak_ptr<const SecurityEvent>> localEvents;
    {
        std::shared_lock<std::shared_mutex> indexLock(index->mutex);
        localEvents = index->events;
    }

    // Cache miss - recalculer
    WindowStats stats;
    stats.firstTimestamp = UINT64_MAX;
    stats.lastTimestamp = 0;

    int validEvents = 0;
    for (const auto& weakEvent : localEvents) {
        if (auto eventPtr = weakEvent.lock()) {
            validEvents++;
            stats.eventCount++;
            stats.eventTypeCounts[eventPtr->type]++;

            stats.firstTimestamp = std::min(stats.firstTimestamp, eventPtr->timestamp_ms);
            stats.lastTimestamp = std::max(stats.lastTimestamp, eventPtr->timestamp_ms);
        }
    }
    if (stats.eventCount == 0) {
        stats.firstTimestamp = 0;
    }
    stats.uniqueProcesses = 1;

    if (stats.lastTimestamp > stats.firstTimestamp) {
        double durationSec = (stats.lastTimestamp - stats.firstTimestamp) / 1000.0;
        if (durationSec > 0) {
            stats.eventsPerSecond = stats.eventCount / durationSec;
        }
    }

    // Mettre en cache (sous lock)
    {
        std::unique_lock<std::shared_mutex> indexLock(index->mutex);
        index->cachedStats = stats;
        index->statsLastUpdate = now;
        index->cachedStats.isStale = false;
    }

    return stats;
}


// ========== AGRÉGATIONS ==========

std::vector<TemporalAggregation> TemporalWindow::aggregateByTime(uint64_t intervalMs) const
{
    std::shared_lock<std::shared_mutex> mainLock(mainEventsMutex);

    std::vector<TemporalAggregation> aggregations;
    if (mainEvents.empty()) return aggregations;

    uint64_t firstTime = mainEvents.front()->timestamp_ms;
    uint64_t lastTime = mainEvents.back()->timestamp_ms;

    firstTime = (firstTime / intervalMs) * intervalMs;
    lastTime = ((lastTime / intervalMs) + 1) * intervalMs;

    for (uint64_t windowStart = firstTime; windowStart < lastTime; windowStart += intervalMs) {
        uint64_t windowEnd = windowStart + intervalMs;
        TemporalAggregation agg;
        agg.windowStart = windowStart;
        agg.windowEnd = windowEnd;
        agg.count = 0;

        std::unordered_set<EventType> typeSet;
        std::unordered_set<std::string> processSet;

        for (const auto& eventPtr : mainEvents) {
            if (!eventPtr) continue;

            if (eventPtr->timestamp_ms >= windowStart && eventPtr->timestamp_ms < windowEnd) {
                agg.count++;
                typeSet.insert(eventPtr->type);
                processSet.insert(eventPtr->process_guid_str);  // v11
            }
        }

        if (agg.count > 0) {
            agg.types.assign(typeSet.begin(), typeSet.end());
            agg.processGuids.assign(processSet.begin(), processSet.end());
            aggregations.push_back(agg);
        }
    }

    return aggregations;
}

std::vector<TemporalAggregation> TemporalWindow::aggregateByProcess() const
{
    std::shared_lock<std::shared_mutex> mapLock(processIndexMutex);

    std::vector<TemporalAggregation> aggregations;

    for (const auto& [guid, indexPtr] : processIndex) {
        std::shared_lock<std::shared_mutex> indexLock(indexPtr->mutex);

        TemporalAggregation agg;
        agg.processGuids.push_back(guid);
        agg.count = 0;

        std::unordered_set<EventType> typeSet;
        uint64_t firstTime = UINT64_MAX;
        uint64_t lastTime = 0;

        for (const auto& weakEvent : indexPtr->events) {
            if (auto eventPtr = weakEvent.lock()) {
                agg.count++;
                typeSet.insert(eventPtr->type);
                firstTime = std::min(firstTime, eventPtr->timestamp_ms);
                lastTime = std::max(lastTime, eventPtr->timestamp_ms);
            }
        }

        if (agg.count > 0) {
            agg.windowStart = firstTime;
            agg.windowEnd = lastTime;
            agg.types.assign(typeSet.begin(), typeSet.end());
            aggregations.push_back(agg);
        }
    }

    return aggregations;
}

std::vector<TemporalAggregation> TemporalWindow::aggregateByType() const
{
    std::shared_lock<std::shared_mutex> mapLock(typeIndexMutex);

    std::vector<TemporalAggregation> aggregations;

    for (const auto& [type, indexPtr] : typeIndex) {
        std::shared_lock<std::shared_mutex> indexLock(indexPtr->mutex);

        TemporalAggregation agg;
        agg.types.push_back(type);
        agg.count = 0;

        std::unordered_set<std::string> processSet;
        uint64_t firstTime = UINT64_MAX;
        uint64_t lastTime = 0;

        for (const auto& weakEvent : indexPtr->events) {
            if (auto eventPtr = weakEvent.lock()) {
                agg.count++;
                processSet.insert(eventPtr->process_guid_str);  // v11
                firstTime = std::min(firstTime, eventPtr->timestamp_ms);
                lastTime = std::max(lastTime, eventPtr->timestamp_ms);
            }
        }

        if (agg.count > 0) {
            agg.windowStart = firstTime;
            agg.windowEnd = lastTime;
            agg.processGuids.assign(processSet.begin(), processSet.end());
            aggregations.push_back(agg);
        }
    }

    return aggregations;
}

// ========== BURST DETECTION  E ==========

void TemporalWindow::BurstDetector::addEvent(uint64_t timestamp)//v2
{
    std::unique_lock<std::shared_mutex> lock(mutex);

    if (eventCounts.empty()) {
        eventCounts.push_back(1);
        lastUpdateTime = timestamp;
        return;
    }

    if (timestamp - lastUpdateTime < 1000) {
        eventCounts.back()++;
    }
    else {
        eventCounts.push_back(1);
        lastUpdateTime = timestamp;
    }

    while (eventCounts.size() > HISTORY_SIZE) {
        eventCounts.pop_front();
    }

    // Mettre à jour les stats toutes les 10 secondes
    static uint64_t lastStatsUpdate = 0;
    if (timestamp - lastStatsUpdate > 10000) {
        updateStats();
        lastStatsUpdate = timestamp;
    }

    //   TOUJOURS vérifier le burst après chaque ajout
    // (pas seulement quand on update les stats)
    if (eventCounts.size() >= 10) {
        double currentRate = static_cast<double>(eventCounts.back());
        // Utiliser les stats disponibles (même si un peu anciennes)
        double threshold = averageRate + 3.0 * stdDev;
        if (currentRate > threshold) {
            lastBurstTime = timestamp;
        }
    }
}

void TemporalWindow::BurstDetector::updateStats()
{
    if (eventCounts.size() < 10) return;

    double sum = std::accumulate(eventCounts.begin(), eventCounts.end(), 0.0);
    averageRate = sum / eventCounts.size();

    double var = 0.0;
    for (auto v : eventCounts) {
        var += (v - averageRate) * (v - averageRate);
    }
    stdDev = std::sqrt(var / eventCounts.size());
}

bool TemporalWindow::isBurstDetected(double thresholdMultiplier) const//testi
{
    std::shared_lock<std::shared_mutex> lock(burstDetector.mutex);

    if (burstDetector.eventCounts.size() < 10) return false;

    // Prendre la dernière valeur de burstDetector (la seconde en cours)
    double currentRate = burstDetector.eventCounts.empty() ? 0.0 :
        static_cast<double>(burstDetector.eventCounts.back());

    return currentRate > burstDetector.averageRate +
        thresholdMultiplier * burstDetector.stdDev;
}

std::optional<uint64_t> TemporalWindow::getLastBurstTime() const
{
    std::shared_lock<std::shared_mutex> lock(burstDetector.mutex);

    if (burstDetector.lastBurstTime > 0) {
        return burstDetector.lastBurstTime;
    }
    return std::nullopt;
}

double TemporalWindow::getCurrentEventRate() const
{
    std::shared_lock<std::shared_mutex> mainLock(mainEventsMutex);

    if (mainEvents.size() < 2) return 0.0;

    uint64_t now = getCurrentTimestampMs();
    uint64_t windowStart = now - 5000;  // 5 secondes

    size_t recentCount = 0;
    for (auto it = mainEvents.rbegin(); it != mainEvents.rend(); ++it) {
        if (!*it) continue;

        if ((*it)->timestamp_ms >= windowStart) {
            recentCount++;
        }
        else {
            break;
        }
    }

    return recentCount / 5.0;
}

size_t TemporalWindow::getEventCountLastSeconds(int seconds) const
{
    // Utiliser la fenêtre "seconde" si la demande ≤ 1 seconde
    if (seconds <= 1) {
        std::shared_lock<std::shared_mutex> windowsLock(windowsMutex);
        for (const auto& window : windows) {
            if (window.config.name == "second") {
                std::shared_lock<std::shared_mutex> winLock(window.eventsMutex);
                return window.events.size();
            }
        }
    }

    // Fallback : parcourir mainEvents
    std::shared_lock<std::shared_mutex> mainLock(mainEventsMutex);
    uint64_t now = getCurrentTimestampMs();
    uint64_t start = now - static_cast<uint64_t>(seconds) * 1000;
    size_t count = 0;
    for (auto it = mainEvents.rbegin(); it != mainEvents.rend(); ++it) {
        if (!*it) continue;
        if ((*it)->timestamp_ms >= start) count++;
        else break;
    }
    return count;
}



void TemporalWindow::cleanup(uint64_t currentTimestamp)
{
  
    {
        std::unique_lock<std::shared_mutex> mainLock(mainEventsMutex);
        while (!mainEvents.empty()) {
            auto& eventPtr = mainEvents.front();
            if (!eventPtr) {
                mainEvents.pop_front();
                continue;
            }

            uint64_t age = currentTimestamp - eventPtr->timestamp_ms;
            if (age > mainWindowSizeMs) {
               /* std::cout << "[CLEANUP] removing event age=" << age << "ms (>"
                    << mainWindowSizeMs << "ms)" << std::endl;*/
                mainEvents.pop_front();
                
            }
            else {
                break;
            }
        }
    }

    // Nettoyer les fenêtres hiérarchiques
    {
        std::shared_lock<std::shared_mutex> windowsLock(windowsMutex);
        for (auto& window : windows) {
            cleanupWindow(window, currentTimestamp);
        }
    }

    // Nettoyer les index
    {
        std::unique_lock<std::shared_mutex> mapLock(processIndexMutex);
        for (auto it = processIndex.begin(); it != processIndex.end();) {
            auto* index = it->second.get();
            std::unique_lock<std::shared_mutex> indexLock(index->mutex);

            // Nettoyer les weak_ptr expirés
            auto& dq = index->events;
            dq.erase(
                std::remove_if(dq.begin(), dq.end(),
                    [](const std::weak_ptr<const SecurityEvent>& weak) {
                        return weak.expired();
                    }),
                dq.end()
            );

            if (dq.empty()) {
                indexLock.unlock();
                it = processIndex.erase(it);
            }
            else {
                index->cachedStats.isStale = true;  // Invalider le cache
                ++it;
            }
        }
    }

    {
        std::unique_lock<std::shared_mutex> mapLock(typeIndexMutex);
        for (auto it = typeIndex.begin(); it != typeIndex.end();) {
            auto* index = it->second.get();
            std::unique_lock<std::shared_mutex> indexLock(index->mutex);

            auto& dq = index->events;
            dq.erase(
                std::remove_if(dq.begin(), dq.end(),
                    [](const std::weak_ptr<const SecurityEvent>& weak) {
                        return weak.expired();
                    }),
                dq.end()
            );

            if (dq.empty()) {
                indexLock.unlock();
                it = typeIndex.erase(it);
            }
            else {
                index->cachedStats.isStale = true;  // Invalider le cache
                ++it;
            }
        }
    }
}

void TemporalWindow::clear()
{
    // Vider le buffer d'abord
    {
        std::lock_guard<std::mutex> lock(bufferMutex);
        eventBuffer.clear();
    }

    // Vider la fenêtre principale
    {
        std::unique_lock<std::shared_mutex> mainLock(mainEventsMutex);
        mainEvents.clear();
    }

    // Vider les fenêtres hiérarchiques
    {
        std::unique_lock<std::shared_mutex> windowsLock(windowsMutex);
        for (auto& window : windows) {
            std::unique_lock<std::shared_mutex> winLock(window.eventsMutex);
            window.events.clear();
        }
    }

    // Vider les index
    {
        std::unique_lock<std::shared_mutex> mapLock(processIndexMutex);
        processIndex.clear();
    }

    {
        std::unique_lock<std::shared_mutex> mapLock(typeIndexMutex);
        typeIndex.clear();
    }

    // Reset stats
    {
        std::unique_lock<std::shared_mutex> lock(stats.mutex);
        stats.totalEvents = 0;
        stats.lastEventTime = 0;
        stats.cachedStats = WindowStats{};
        stats.statsLastUpdate = 0;
        stats.cachedStats.isStale = true;
    }

    // Reset burst detector
    {
        std::unique_lock<std::shared_mutex> lock(burstDetector.mutex);
        burstDetector.eventCounts.clear();
        burstDetector.lastBurstTime = 0;
        burstDetector.averageRate = 0.0;
        burstDetector.stdDev = 0.0;
        burstDetector.lastUpdateTime = 0;
    }
}

void TemporalWindow::resize(uint64_t newWindowSizeSeconds)
{
    mainWindowSizeMs = newWindowSizeSeconds * 1000;

    uint64_t now = getCurrentTimestampMs();
    cleanup(now);

    // Invalider le cache global
    invalidateGlobalStats();
}

// ========== CONFIGURATION ==========

void TemporalWindow::addWindowConfig(const WindowConfig& config)
{
    std::unique_lock<std::shared_mutex> windowsLock(windowsMutex);
    windows.emplace_back(config);
}

void TemporalWindow::removeWindowConfig(const std::string& name)
{
    std::unique_lock<std::shared_mutex> windowsLock(windowsMutex);
    windows.remove_if([&name](const HierarchicalWindow& w) {
        return w.config.name == name;
        });
}

std::vector<WindowConfig> TemporalWindow::getWindowConfigs() const
{
    std::shared_lock<std::shared_mutex> windowsLock(windowsMutex);

    std::vector<WindowConfig> configs;
    for (const auto& window : windows) {
        configs.push_back(window.config);
    }
    return configs;
}

// ========== MÉTHODES PRIVÉES ==========


void TemporalWindow::cleanupWindow(HierarchicalWindow& window, uint64_t currentTimestamp)
{
    std::unique_lock<std::shared_mutex> winLock(window.eventsMutex);

    while (!window.events.empty()) {
        auto& eventPtr = window.events.front();
        if (!eventPtr) {
            window.events.pop_front();
            continue;
        }

        uint64_t age = currentTimestamp - eventPtr->timestamp_ms;
        if (age > window.config.sizeMs) {
            window.events.pop_front();
        }
        else {
            break;
        }
    }
    // V15 : hard cap on number of events
    while (window.config.maxEvents > 0 && window.events.size() > window.config.maxEvents)
        window.events.pop_front();
}

void TemporalWindow::invalidateGlobalStats()
{
    std::unique_lock<std::shared_mutex> lock(stats.mutex);
    stats.cachedStats.isStale = true;
}



uint64_t TemporalWindow::alignToWindow(uint64_t timestamp, uint64_t windowSize) const
{
    return (timestamp / windowSize) * windowSize;
}

uint64_t TemporalWindow::getCurrentTimestampMs()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
}