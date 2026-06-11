#include "ResponseEngine.h"

#include <algorithm>
#include <chrono>
#include <cctype>
#include <iostream>
#include <sstream>

namespace {
    constexpr const char* kCreateProcessEdge = "CREATES_PROCESS";

    std::string JoinStrings(const std::vector<std::string>& values)
    {
        std::ostringstream oss;
        for (size_t i = 0; i < values.size(); ++i) {
            if (i > 0) {
                oss << ", ";
            }
            oss << values[i];
        }
        return oss.str();
    }

    std::string TrimCopy(std::string value)
    {
        value.erase(value.begin(), std::find_if(value.begin(), value.end(), [](unsigned char ch) {
            return !std::isspace(ch);
            }));
        value.erase(std::find_if(value.rbegin(), value.rend(), [](unsigned char ch) {
            return !std::isspace(ch);
            }).base(), value.end());
        return value;
    }
}

ResponseEngine::ResponseEngine(ProcessTracker* processTracker, GraphStore* graphStore, NodeIndex* nodeIndex)
    : m_processTracker(processTracker)
    , m_graphStore(graphStore)
    , m_nodeIndex(nodeIndex)
    , m_protectedProcessNames{
        "system",
        "idle",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "explorer.exe"
    }
{
    m_worker = std::thread(&ResponseEngine::workerLoop, this);
}

ResponseEngine::~ResponseEngine()
{
    m_running = false;
    m_queueCv.notify_all();
    if (m_worker.joinable()) {
        m_worker.join();
    }
}

void ResponseEngine::setConfig(const Config& config)
{
    std::lock_guard<std::mutex> lock(m_configMutex);
    m_config = config;
}

ResponseEngine::Config ResponseEngine::getConfig() const
{
    std::lock_guard<std::mutex> lock(m_configMutex);
    return m_config;
}

void ResponseEngine::setLogger(std::function<void(const std::string&)> logger)
{
    std::lock_guard<std::mutex> lock(m_configMutex);
    m_logger = std::move(logger);
}

void ResponseEngine::onFusedAlert(const FusionAlert& alert)
{
    const Config config = getConfig();
    if (!config.enabled) {
        return;
    }

    {
        std::lock_guard<std::mutex> lock(m_queueMutex);
        m_queue.push_back(QueuedAlert{ alert });
    }
    m_queueCv.notify_one();
}

std::vector<ResponseAction> ResponseEngine::getRecentActions(size_t maxCount) const
{
    std::lock_guard<std::mutex> lock(m_historyMutex);

    std::vector<ResponseAction> snapshot = m_recentActions;
    std::sort(snapshot.begin(), snapshot.end(),
        [](const ResponseAction& lhs, const ResponseAction& rhs) {
            return lhs.timestamp > rhs.timestamp;
        });

    if (snapshot.size() > maxCount) {
        snapshot.resize(maxCount);
    }
    return snapshot;
}

void ResponseEngine::workerLoop()
{
    while (m_running) {
        QueuedAlert workItem;
        {
            std::unique_lock<std::mutex> lock(m_queueMutex);
            m_queueCv.wait(lock, [this] {
                return !m_running || !m_queue.empty();
                });

            if (!m_running && m_queue.empty()) {
                return;
            }

            workItem = std::move(m_queue.front());
            m_queue.erase(m_queue.begin());
        }

        handleAlert(workItem.alert);
    }
}

void ResponseEngine::handleAlert(const FusionAlert& alert)
{
    ResponseAction action;
    action.alert_id = alert.id;
    action.trigger_guid = alert.process_guid;
    action.final_score = alert.final_score;
    action.timestamp = nowMs();
    action.dry_run = getConfig().dry_run;
    action.strategy = strategyToString(getConfig().strategy);
    action.id = "RESP_" + std::to_string(action.timestamp) + "_" + alert.id;

    double killChainScore = 0.0;
    std::string reason;
    if (!shouldActOnAlert(alert, killChainScore, reason)) {
        action.kill_chain_progression = killChainScore;
        action.message = reason;
        recordAction(std::move(action));
        return;
    }

    action.kill_chain_progression = killChainScore;

    std::string rootGuid = alert.process_guid;
    const Config config = getConfig();
    if (config.strategy != ResponseStrategy::ExactProcess) {
        rootGuid = resolveRootCauseGuid(alert.process_guid);
        if (rootGuid.empty()) {
            action.message = "No safe root cause process could be resolved";
            recordAction(std::move(action));
            return;
        }
    }

    action.selected_root_guid = rootGuid;

    if (isProtectedProcessGuid(rootGuid)) {
        action.message = "Protected process resolved as root; response aborted";
        recordAction(std::move(action));
        return;
    }

    const uint64_t now = nowMs();
    if (!tryMarkActioned(rootGuid, now)) {
        action.message = "Duplicate response suppressed for recently actioned root";
        recordAction(std::move(action));
        return;
    }

    std::vector<std::string> targetGuids = buildTargetGuids(alert.process_guid, rootGuid);
    if (targetGuids.empty()) {
        action.message = "No kill targets resolved from fused alert";
        recordAction(std::move(action));
        return;
    }

    action.target_guids = targetGuids;

    std::vector<std::string> killedTargets;
    for (const auto& targetGuid : targetGuids) {
        uint32_t pid = 0;
        std::string killMessage;
        const bool killed = killProcessByGuid(targetGuid, pid, killMessage);
        if (pid != 0) {
            action.target_pids.push_back(pid);
        }
        if (killed) {
            killedTargets.push_back(targetGuid);
        }
        log("[RESPONSE] " + killMessage);
    }

    action.success = !killedTargets.empty();
    if (action.success) {
        action.message = config.dry_run
            ? "Dry-run response prepared for: " + JoinStrings(killedTargets)
            : "Terminated process chain: " + JoinStrings(killedTargets);
    }
    else {
        action.message = "No process in the selected chain could be terminated";
    }

    recordAction(std::move(action));
}

bool ResponseEngine::shouldActOnAlert(const FusionAlert& alert, double& outKillChainScore, std::string& outReason)
{
    const Config config = getConfig();

    if (alert.process_guid.empty()) {
        outReason = "Fusion alert has no process GUID";
        return false;
    }

    if (alert.final_score < config.min_final_score) {
        outReason = "Fusion score below response threshold";
        return false;
    }

    const auto sourceIt = alert.metrics.find("source_count");
    const size_t sourceCount = (sourceIt != alert.metrics.end() && sourceIt->second > 0.0)
        ? static_cast<size_t>(sourceIt->second)
        : alert.sources.size();
    if (sourceCount < config.min_source_count) {
        outReason = "Fusion alert did not reach the minimum evidence source count";
        return false;
    }

    const auto killChainIt = alert.metrics.find("kill_chain_progression");
    if (killChainIt != alert.metrics.end()) {
        outKillChainScore = killChainIt->second;
        if (outKillChainScore < config.min_kill_chain_progression) {
            outReason = "Kill-chain progression below response threshold";
            return false;
        }
    }

    if (isProtectedProcessGuid(alert.process_guid)) {
        outReason = "Triggered process is protected by the response whitelist";
        return false;
    }

    outReason = "Response criteria matched";
    return true;
}

std::string ResponseEngine::resolveRootCauseGuid(const std::string& triggerGuid)
{
    std::unordered_set<std::string> visited;
    std::string current = triggerGuid;
    std::string lastSafe = triggerGuid;

    while (!current.empty() && visited.insert(current).second) {
        if (isProtectedProcessGuid(current)) {
            return lastSafe == current ? std::string{} : lastSafe;
        }

        const std::string parentGuid = resolveParentGuid(current);
        if (parentGuid.empty()) {
            return current;
        }

        if (isProtectedProcessGuid(parentGuid)) {
            return current;
        }

        lastSafe = parentGuid;
        current = parentGuid;
    }

    return lastSafe;
}

std::string ResponseEngine::resolveParentGuid(const std::string& guid) const
{
    const ProcessContext ctx = getProcessContext(guid);
    if (!ctx.parentGuid.empty()) {
        return wstringToString(ctx.parentGuid);
    }

    if (!m_graphStore) {
        return {};
    }

    const std::vector<Edge> incoming = m_graphStore->getEdgesTo(guid);
    uint64_t newestTs = 0;
    std::string parentGuid;
    for (const auto& edge : incoming) {
        if (edge.action != kCreateProcessEdge) {
            continue;
        }
        if (edge.timestamp >= newestTs) {
            newestTs = edge.timestamp;
            parentGuid = edge.from;
        }
    }
    return parentGuid;
}

std::vector<std::string> ResponseEngine::buildTargetGuids(const std::string& triggerGuid, const std::string& rootGuid) const
{
    const Config config = getConfig();
    if (config.strategy == ResponseStrategy::ExactProcess) {
        return { triggerGuid };
    }
    if (config.strategy == ResponseStrategy::RootAncestor) {
        return { rootGuid };
    }

    std::unordered_set<std::string> visited;
    std::vector<std::string> ordered;
    collectDescendantsPostOrder(rootGuid, visited, ordered);
    return ordered;
}

void ResponseEngine::collectDescendantsPostOrder(const std::string& guid,
    std::unordered_set<std::string>& visited,
    std::vector<std::string>& ordered) const
{
    if (!visited.insert(guid).second) {
        return;
    }

    if (m_graphStore) {
        const std::vector<Edge> outgoing = m_graphStore->getEdgesFrom(guid);
        for (const auto& edge : outgoing) {
            if (edge.action != kCreateProcessEdge) {
                continue;
            }
            collectDescendantsPostOrder(edge.to, visited, ordered);
        }
    }

    if (!isProtectedProcessGuid(guid)) {
        ordered.push_back(guid);
    }
}

bool ResponseEngine::isProtectedProcessGuid(const std::string& guid) const
{
    if (guid.empty()) {
        return true;
    }

    const ProcessContext ctx = getProcessContext(guid);
    if (ctx.pid != 0 && (ctx.pid <= 4 || ctx.pid == GetCurrentProcessId())) {
        return true;
    }

    const std::string processName = getProcessNameForGuid(guid);
    return isProtectedProcessName(processName);
}

bool ResponseEngine::isProtectedProcessName(const std::string& processName) const
{
    if (processName.empty()) {
        return false;
    }

    return m_protectedProcessNames.find(normalizeProcessName(processName)) != m_protectedProcessNames.end();
}

std::string ResponseEngine::getProcessNameForGuid(const std::string& guid) const
{
    const ProcessContext ctx = getProcessContext(guid);
    if (!ctx.imageName.empty()) {
        return wstringToString(ctx.imageName);
    }

    if (m_nodeIndex) {
        const auto node = m_nodeIndex->getNode(guid);
        if (node && !node->name.empty()) {
            return node->name;
        }
    }

    return {};
}

std::string ResponseEngine::normalizeProcessName(const std::string& rawName) const
{
    if (rawName.empty()) {
        return {};
    }

    std::string normalized = TrimCopy(rawName);
    std::replace(normalized.begin(), normalized.end(), '/', '\\');
    const size_t lastSlash = normalized.find_last_of('\\');
    if (lastSlash != std::string::npos) {
        normalized = normalized.substr(lastSlash + 1);
    }

    std::transform(normalized.begin(), normalized.end(), normalized.begin(),
        [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return normalized;
}

ProcessContext ResponseEngine::getProcessContext(const std::string& guid) const
{
    if (!m_processTracker) {
        return ProcessContext{};
    }
    return m_processTracker->GetProcessInfoByGuid(guid);
}

bool ResponseEngine::tryMarkActioned(const std::string& guid, uint64_t now)
{
    const Config config = getConfig();

    std::lock_guard<std::mutex> lock(m_historyMutex);
    pruneRecentlyActioned(now);

    const auto it = m_recentlyActioned.find(guid);
    if (it != m_recentlyActioned.end() && now - it->second < config.dedup_window_ms) {
        return false;
    }

    m_recentlyActioned[guid] = now;
    return true;
}

void ResponseEngine::pruneRecentlyActioned(uint64_t now)
{
    const uint64_t dedupWindowMs = m_config.dedup_window_ms;
    for (auto it = m_recentlyActioned.begin(); it != m_recentlyActioned.end(); ) {
        if (now - it->second > dedupWindowMs) {
            it = m_recentlyActioned.erase(it);
        }
        else {
            ++it;
        }
    }
}

bool ResponseEngine::killProcessByGuid(const std::string& guid, uint32_t& outPid, std::string& outMessage)
{
    const ProcessContext ctx = getProcessContext(guid);
    outPid = ctx.pid;

    if (guid.empty()) {
        outMessage = "Skipped empty process GUID";
        return false;
    }

    if (outPid == 0) {
        outMessage = "Skipped process GUID " + guid + " because no live PID could be resolved";
        return false;
    }

    if (isProtectedProcessGuid(guid)) {
        outMessage = "Skipped protected process PID " + std::to_string(outPid) + " for GUID " + guid;
        return false;
    }

    const Config config = getConfig();
    if (config.dry_run) {
        outMessage = "Dry-run: would terminate PID " + std::to_string(outPid) + " for GUID " + guid;
        return true;
    }

    const bool killed = killProcessByPid(outPid, outMessage);
    if (killed) {
        outMessage = "Terminated PID " + std::to_string(outPid) + " for GUID " + guid;
    }
    else {
        outMessage = "Failed to terminate PID " + std::to_string(outPid) + " for GUID " + guid + ": " + outMessage;
    }
    return killed;
}

bool ResponseEngine::killProcessByPid(uint32_t pid, std::string& outMessage) const
{
    HANDLE processHandle = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
    if (processHandle == nullptr) {
        outMessage = "OpenProcess failed with error " + std::to_string(GetLastError());
        return false;
    }

    const DWORD waitStatus = WaitForSingleObject(processHandle, 0);
    if (waitStatus == WAIT_OBJECT_0) {
        CloseHandle(processHandle);
        outMessage = "Process was already terminated";
        return false;
    }

    if (!TerminateProcess(processHandle, 1)) {
        outMessage = "TerminateProcess failed with error " + std::to_string(GetLastError());
        CloseHandle(processHandle);
        return false;
    }

    WaitForSingleObject(processHandle, 2000);
    CloseHandle(processHandle);
    return true;
}

void ResponseEngine::recordAction(ResponseAction action)
{
    action.timestamp = nowMs();
    const Config config = getConfig();

    {
        std::lock_guard<std::mutex> lock(m_historyMutex);
        m_recentActions.push_back(action);
        if (m_recentActions.size() > config.max_recent_actions) {
            m_recentActions.erase(m_recentActions.begin(),
                m_recentActions.begin() + (m_recentActions.size() - config.max_recent_actions));
        }
    }

    log("[RESPONSE] " + action.message);
}

void ResponseEngine::log(const std::string& message) const
{
    std::function<void(const std::string&)> loggerCopy;
    bool debug = false;
    {
        std::lock_guard<std::mutex> lock(m_configMutex);
        loggerCopy = m_logger;
        debug = m_config.debug;
    }

    if (loggerCopy) {
        loggerCopy(message);
        return;
    }

    if (debug) {
        std::cout << message << std::endl;
    }
}

uint64_t ResponseEngine::nowMs()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

std::string ResponseEngine::strategyToString(ResponseStrategy strategy)
{
    switch (strategy) {
    case ResponseStrategy::ExactProcess:
        return "ExactProcess";
    case ResponseStrategy::RootAncestor:
        return "RootAncestor";
    case ResponseStrategy::RootAndDescendants:
        return "RootAndDescendants";
    default:
        return "Unknown";
    }
}
