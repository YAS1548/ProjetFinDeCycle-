#pragma once

#include <string>
#include <vector>
#include <unordered_map>
#include <deque>
#include <mutex>
#include <shared_mutex>
#include "SecurityEvent.h"
#include "EventSummary.h"

// Structure pour stocker l'etat d'un processus (base pour le ML)
struct ProcessContext {
    uint32_t pid = 0;
    uint32_t ppid = 0;
    std::wstring imageName;
    std::wstring commandLine;
    std::wstring sha256;
    std::wstring guid;
    std::wstring parentGuid;
    uint32_t treeDepth = 0;
    bool ppidSpoofed = false;
    // Compteurs comportementaux globaux
    uint32_t networkCount = 0;
    uint32_t fileCount = 0;
    uint32_t registryCount = 0;
    uint32_t childCount = 0;

    // Compteurs V2 detailles
    uint32_t networkTrafficCount = 0;
    uint32_t fileReadCount = 0;
    uint32_t fileWriteCount = 0;
    uint32_t fileDeleteCount = 0;
    uint32_t registryCreateCount = 0;
    uint32_t registrySetCount = 0;
    uint32_t registryDeleteCount = 0;
    uint32_t registryRenameCount = 0;
    uint32_t moduleLoadCount = 0;
    uint32_t processAccessCount = 0;

    uint64_t startTime = 0;
    uint64_t lastSeenMs = 0;
    bool isAlive = true;
    bool isElevated{ false };           // Niveau d'intégrité (Admin ou non)
    bool integrityChanged{ false };     // Privilège plus élevé que le parent
    std::wstring parentName;          // Nom du processus parent
    bool parentIsSuspicious{ false };   // Parent est cmd/powershell/wmic/etc.
    uint64_t sessionId{ 0 };
    std::deque<EventSummary> history;
};

class ProcessTracker {
public:
    void OnEventReceived(const SecurityEvent& ev);

    void CleanupOldProcesses(uint32_t maxAgeMinutes);

    ProcessContext GetProcessInfo(uint32_t pid);
    ProcessContext GetProcessInfoByGuid(const std::wstring& guid);
    ProcessContext GetProcessInfoByGuid(const std::string& guid);
    uint32_t GetPidByGuid(const std::wstring& guid);
    uint32_t GetPidByGuid(const std::string& guid);

    std::vector<uint32_t> GetChildren(uint32_t pid);
    std::vector<std::wstring> GetChildrenGuids(const std::wstring& guid);

    std::wstring GetGuidFromPid(uint32_t pid);

    // Merge V2: enrichit un context deja cree par synthetic create
    void MergeLateProcessCreateMetadata(const SecurityEvent& ev);

private:
    std::unordered_map<std::wstring, ProcessContext> m_processes;
    std::unordered_map<uint32_t, std::wstring> m_pidToGuid;

    mutable std::shared_mutex m_mutex;

    void HandleProcessCreate(const SecurityEvent& ev);
    void HandleProcessTerminate(const SecurityEvent& ev);
    void UpdateBehavior(const SecurityEvent& ev);

    std::unordered_map<uint32_t, ProcessContext> m_recentDeadProcesses;
    void CleanupDeadCache();
};
