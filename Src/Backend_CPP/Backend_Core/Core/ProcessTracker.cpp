#include "ProcessTracker.h"
#include "StringUtils.h"
#include <chrono>
#include <algorithm>
#include <iostream>
#ifdef max
#undef max
#endif

#ifdef min
#undef min
#endif

namespace {
    bool IsBehaviorEvent(EventType type)
    {
        switch (type) {
        case EventType::ProcessAccess:
        case EventType::ModuleLoad:
        case EventType::NetworkConnect:
        case EventType::NetworkTraffic:
        case EventType::FileCreate:
        case EventType::FileRead:
        case EventType::FileWrite:
        case EventType::FileDelete:
        case EventType::RegistryCreate:
        case EventType::RegistrySetValue:
        case EventType::RegistryDelete:
        case EventType::RegistryRename:
        case EventType::PrivilegeChange:
        case EventType::GenericObjectOperation:
            return true;
        default:
            return false;
        }
    }

    std::wstring PreferredProcessImage(const SecurityEvent& ev)
    {
        if (!ev.image_path.empty()) {
            return ev.image_path;
        }
        return ev.process_name;
    }
}

void ProcessTracker::OnEventReceived(const SecurityEvent& ev)
{
    std::unique_lock<std::shared_mutex> lock(m_mutex);

    switch (ev.type) {
    case EventType::ProcessCreate:
        HandleProcessCreate(ev);
        break;

    case EventType::ProcessTerminate:
        HandleProcessTerminate(ev);
        break;

    default:
        if (IsBehaviorEvent(ev.type)) {
            UpdateBehavior(ev);
        }
        break;
    }
}

void ProcessTracker::HandleProcessCreate(const SecurityEvent& ev)
{
    ProcessContext ctx;
    ctx.pid = ev.pid;
    ctx.ppid = ev.ppid;
    ctx.guid = ev.process_guid;
    ctx.parentGuid = ev.parent_guid;
    ctx.imageName = PreferredProcessImage(ev);
    ctx.commandLine = ev.command_line;
    ctx.startTime = ev.timestamp_ms;
    ctx.lastSeenMs = ev.timestamp_ms;
    ctx.isAlive = true;

    ctx.networkCount = 0;
    ctx.fileCount = 0;
    ctx.registryCount = 0;
    ctx.childCount = 0;

    ctx.networkTrafficCount = 0;
    ctx.fileReadCount = 0;
    ctx.fileWriteCount = 0;
    ctx.fileDeleteCount = 0;
    ctx.registryCreateCount = 0;
    ctx.registrySetCount = 0;
    ctx.registryDeleteCount = 0;
    ctx.registryRenameCount = 0;
    ctx.moduleLoadCount = 0;
    ctx.processAccessCount = 0;

 
    ctx.isElevated = ev.isElevated;
    ctx.sessionId = ev.sessionId;

    if (!ev.parent_guid.empty()) {
        auto parentIt = m_processes.find(ev.parent_guid);
        if (parentIt != m_processes.end()) {
            ctx.treeDepth = parentIt->second.treeDepth + 1;
            parentIt->second.childCount++; 
            ctx.parentName = parentIt->second.imageName;
        }
        else {
            ctx.treeDepth = 0;
        }
    }
    else {
        ctx.treeDepth = 0;
    }
    if (ev.ppid != 0 && !ev.parent_guid.empty()) {
        auto realParentIt = m_pidToGuid.find(ev.ppid);
        if (realParentIt != m_pidToGuid.end() &&
            realParentIt->second != ev.parent_guid) {
            ctx.ppidSpoofed = true;
        }
    }
   
    m_processes[ev.process_guid] = ctx;

    if (ev.pid != 0) {
        m_pidToGuid[ev.pid] = ev.process_guid;
    }
}

void ProcessTracker::HandleProcessTerminate(const SecurityEvent& ev)
{
    std::wstring guid;

    auto itPid = m_pidToGuid.find(ev.pid);
    if (itPid != m_pidToGuid.end()) {
        guid = itPid->second;
    }
    else if (!ev.process_guid.empty()) {
        guid = ev.process_guid;
    }

    if (guid.empty()) {
        return;
    }

    auto itProc = m_processes.find(guid);
    if (itProc == m_processes.end()) {
        return;
    }

    itProc->second.isAlive = false;
    itProc->second.lastSeenMs = ev.timestamp_ms;
}

void ProcessTracker::UpdateBehavior(const SecurityEvent& ev)
{
    ProcessContext* ctx = nullptr;

    if (!ev.process_guid.empty()) {
        auto it = m_processes.find(ev.process_guid);
        if (it != m_processes.end()) {
            ctx = &it->second;
        }
    }

    if (!ctx && ev.pid != 0) {
        auto pidIt = m_pidToGuid.find(ev.pid);
        if (pidIt != m_pidToGuid.end()) {
            auto it = m_processes.find(pidIt->second);
            if (it != m_processes.end()) {
                ctx = &it->second;
            }
        }
    }

    if (!ctx && ev.pid != 0) {
        auto deadIt = m_recentDeadProcesses.find(ev.pid);
        if (deadIt != m_recentDeadProcesses.end()) {
            ctx = &deadIt->second;
        }
    }

    if (!ctx) {
        return;
    }

    if (ctx->guid.empty() && !ev.process_guid.empty()) {
        ctx->guid = ev.process_guid;
    }

    if (ctx->pid == 0 && ev.pid != 0) {
        ctx->pid = ev.pid;
    }

    if (ctx->ppid == 0 && ev.ppid != 0) {
        ctx->ppid = ev.ppid;
    }

    if (ctx->imageName.empty()) {
        ctx->imageName = PreferredProcessImage(ev);
    }

    if (ctx->commandLine.empty() && !ev.command_line.empty()) {
        ctx->commandLine = ev.command_line;
    }

    ctx->lastSeenMs = ev.timestamp_ms;

    switch (ev.type) {
    case EventType::NetworkConnect:
        ctx->networkCount++;
        break;

    case EventType::NetworkTraffic:
        ctx->networkCount++;
        ctx->networkTrafficCount++;
        break;

    case EventType::FileCreate:
        ctx->fileCount++;
        break;

    case EventType::FileRead:
        ctx->fileCount++;
        ctx->fileReadCount++;
        break;

    case EventType::FileWrite:
        ctx->fileCount++;
        ctx->fileWriteCount++;
        break;

    case EventType::FileDelete:
        ctx->fileCount++;
        ctx->fileDeleteCount++;
        break;

    case EventType::ModuleLoad:
        ctx->fileCount++;
        ctx->moduleLoadCount++;
        break;

    case EventType::RegistryCreate:
        ctx->registryCount++;
        ctx->registryCreateCount++;
        break;

    case EventType::RegistrySetValue:
        ctx->registryCount++;
        ctx->registrySetCount++;
        break;

    case EventType::RegistryDelete:
        ctx->registryCount++;
        ctx->registryDeleteCount++;
        break;

    case EventType::RegistryRename:
        ctx->registryCount++;
        ctx->registryRenameCount++;
        break;

    case EventType::ProcessAccess:
        ctx->processAccessCount++;
        break;

    default:
        break;
    }

    ctx->history.push_back(EventSummary::FromEvent(ev));

    const uint64_t fiveMinutesAgo = (ev.timestamp_ms > 300000) ? (ev.timestamp_ms - 300000) : 0;
    while (!ctx->history.empty() && ctx->history.front().timestamp_ms < fiveMinutesAgo) {
        ctx->history.pop_front();
    }

    while (ctx->history.size() > 200) {
        ctx->history.pop_front();
    }

    if (ctx->pid != 0 && !ctx->guid.empty()) {
        m_pidToGuid[ctx->pid] = ctx->guid;
    }
    if (ev.isElevated && !ctx->isElevated) {
        ctx->isElevated = true;
        ctx->integrityChanged = true;
    }
}

void ProcessTracker::CleanupOldProcesses(uint32_t maxAgeMinutes)
{
    std::unique_lock<std::shared_mutex> lock(m_mutex);

    const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();

    const uint64_t maxAgeMs = static_cast<uint64_t>(maxAgeMinutes) * 60 * 1000;

  
    const uint64_t zombieAgeMs = 30ULL * 60ULL * 1000ULL;  // 30 minutes
    size_t zombieCount = 0;
 

    for (auto it = m_processes.begin(); it != m_processes.end(); ) {
        const uint64_t ageMs = now - it->second.lastSeenMs;

        const bool isDeadExpired = !it->second.isAlive && ageMs > maxAgeMs;
        const bool isZombie = it->second.isAlive && ageMs > zombieAgeMs;

        if (isDeadExpired || isZombie) {
            if (isZombie) {
                ++zombieCount;
            }
        

            const uint32_t pid = it->second.pid;

         
            it->second.isAlive = false;

            if (m_recentDeadProcesses.size() < 1000) {
                m_recentDeadProcesses[pid] = std::move(it->second);
            }

            auto pidIt = m_pidToGuid.find(pid);
            if (pidIt != m_pidToGuid.end() && pidIt->second == it->first) {
                m_pidToGuid.erase(pidIt);
            }

            it = m_processes.erase(it);
            continue;
        }
        ++it;
    }

 
    if (zombieCount > 0) {
        std::cout << "[ProcessTracker] Purged " << zombieCount
            << " zombie processes (alive but not seen for >30 min)\n";
    }
    

    CleanupDeadCache();
}

void ProcessTracker::CleanupDeadCache()
{
    const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();

    for (auto it = m_recentDeadProcesses.begin(); it != m_recentDeadProcesses.end(); ) {
        const uint64_t ageMs = now - it->second.lastSeenMs;
        if (ageMs > 600000) {
            it = m_recentDeadProcesses.erase(it);
        }
        else {
            ++it;
        }
    }
}

ProcessContext ProcessTracker::GetProcessInfo(uint32_t pid)
{
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    auto pidIt = m_pidToGuid.find(pid);
    if (pidIt != m_pidToGuid.end()) {
        auto it = m_processes.find(pidIt->second);
        if (it != m_processes.end()) {
            return it->second;
        }
    }

    auto deadIt = m_recentDeadProcesses.find(pid);
    if (deadIt != m_recentDeadProcesses.end()) {
        return deadIt->second;
    }

    return ProcessContext{};
}

ProcessContext ProcessTracker::GetProcessInfoByGuid(const std::wstring& guid)
{
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    auto it = m_processes.find(guid);
    if (it != m_processes.end()) {
        return it->second;
    }

    for (const auto& [pid, ctx] : m_recentDeadProcesses) {
        (void)pid;
        if (ctx.guid == guid) {
            return ctx;
        }
    }

    return ProcessContext{};
}

ProcessContext ProcessTracker::GetProcessInfoByGuid(const std::string& guid)
{
    return GetProcessInfoByGuid(stringToWstring(guid));
}

uint32_t ProcessTracker::GetPidByGuid(const std::wstring& guid)
{
    return GetProcessInfoByGuid(guid).pid;
}

uint32_t ProcessTracker::GetPidByGuid(const std::string& guid)
{
    return GetProcessInfoByGuid(guid).pid;
}

std::vector<uint32_t> ProcessTracker::GetChildren(uint32_t pid)
{
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    std::vector<uint32_t> children;
    auto pidIt = m_pidToGuid.find(pid);
    if (pidIt == m_pidToGuid.end()) {
        return children;
    }

    const std::wstring parentGuid = pidIt->second;
    for (const auto& [guid, ctx] : m_processes) {
        (void)guid;
        if (ctx.parentGuid == parentGuid) {
            children.push_back(ctx.pid);
        }
    }

    return children;
}

std::vector<std::wstring> ProcessTracker::GetChildrenGuids(const std::wstring& guid)
{
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    std::vector<std::wstring> children;
    for (const auto& [childGuid, ctx] : m_processes) {
        if (ctx.parentGuid == guid) {
            children.push_back(childGuid);
        }
    }

    return children;
}

std::wstring ProcessTracker::GetGuidFromPid(uint32_t pid)
{
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    auto it = m_pidToGuid.find(pid);
    return (it != m_pidToGuid.end()) ? it->second : L"";
}

void ProcessTracker::MergeLateProcessCreateMetadata(const SecurityEvent& ev)
{
    std::unique_lock<std::shared_mutex> lock(m_mutex);

    auto it = m_processes.find(ev.process_guid);
    if (it == m_processes.end()) {
        HandleProcessCreate(ev);
        return;
    }

    auto& ctx = it->second;

    if (ctx.pid == 0) {
        ctx.pid = ev.pid;
    }
    if (ctx.ppid == 0) {
        ctx.ppid = ev.ppid;
    }

    const std::wstring preferredImage = PreferredProcessImage(ev);
    if (!preferredImage.empty()) {
        ctx.imageName = preferredImage;
    }

    if (!ev.command_line.empty()) {
        ctx.commandLine = ev.command_line;
    }

    if (ctx.guid.empty()) {
        ctx.guid = ev.process_guid;
    }

    if (ctx.startTime == 0 || ev.timestamp_ms < ctx.startTime) {
        ctx.startTime = ev.timestamp_ms;
    }

    ctx.lastSeenMs = std::max(ctx.lastSeenMs, ev.timestamp_ms);
    ctx.isAlive = true;

    if (ctx.parentGuid.empty() && !ev.parent_guid.empty()) {
        ctx.parentGuid = ev.parent_guid;

        auto parentIt = m_processes.find(ev.parent_guid);
        if (parentIt != m_processes.end()) {
            ctx.treeDepth = parentIt->second.treeDepth + 1;
            parentIt->second.childCount++;
        }
    }

    if (ev.pid != 0) {
        m_pidToGuid[ev.pid] = ev.process_guid;
    }
}
