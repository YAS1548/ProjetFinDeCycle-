#include "Linker.h"
#include "StringUtils.h"
#include <algorithm>
#include <cctype>
#include <chrono>
#include <thread>
#include <iostream>

const std::vector<Linker::SensitivePathPattern> Linker::SENSITIVE_PATHS = {
    {"\\windows\\system32\\", "writes_to_sensitive_path"},
    {"\\programdata\\", "writes_to_sensitive_path"},
    {"\\appdata\\roaming\\", "writes_to_sensitive_path"},
    {"\\users\\public\\", "writes_to_sensitive_path"},
    {"\\windows\\tasks\\", "writes_to_sensitive_path"},
    {"\\temp\\", "writes_to_sensitive_path"},
    {"\\tmp\\", "writes_to_sensitive_path"},
    {"\\windows\\temp\\", "writes_to_sensitive_path"}
};

const std::vector<std::string> Linker::SUSPICIOUS_IP_PREFIXES = {
    "185.", "45.", "5."
};

const std::vector<std::string> Linker::EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".ps1", ".vbs", ".bat", ".cmd", ".js"
};

const std::vector<std::string> Linker::PERSISTENCE_KEYS = {
    "\\run", "\\runonce", "\\startup", "\\currentversion\\run",
    "\\currentversion\\runonce", "\\microsoft\\windows\\currentversion\\run",
    "\\microsoft\\windows\\currentversion\\runonce", "\\services", "\\winlogon"
};

const std::vector<std::string> Linker::SUSPICIOUS_PROCESSES = {
    "powershell", "cmd", "wscript", "cscript", "mshta", "regsvr32", "rundll32"
};

const std::vector<std::string> Linker::SUSPICIOUS_PARENTS = {
    "winword", "excel", "powerpnt", "outlook", "chrome", "firefox", "msedge"
};

namespace {
    inline void toLowerInPlace(std::string& s)
    {
        std::transform(s.begin(), s.end(), s.begin(),
            [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    }

    inline std::string toLowerCopy(std::string s)
    {
        toLowerInPlace(s);
        return s;
    }

    inline bool containsAny(const std::string& value, const std::vector<std::string>& patterns)
    {
        for (const auto& p : patterns) {
            if (value.find(p) != std::string::npos) {
                return true;
            }
        }
        return false;
    }

    inline std::string getProcessDisplayName(const SecurityEvent& event)
    {
        if (!event.process_name.empty()) {
            return event.process_name_str;
        }
        if (!event.image_path.empty()) {
            return wstringToString(event.image_path);
        }
        return {};
    }

    inline std::string getAttributeOrEmpty(const SecurityEvent& event, const std::string& key)
    {
        auto it = event.attributes.find(key);
        return (it != event.attributes.end()) ? it->second : "";
    }

    inline std::string getPrimaryObjectPath(const SecurityEvent& event)
    {
        if (!event.details.empty()) {
            return event.details_str;  // v11
        }

        const std::vector<std::string> keys = {
            "file_path",
            "module_path",
            "registry_key",
            "target_image_path",
            "prop_file_path",
            "prop_module_path",
            "prop_key",
            "prop_path",
            "prop_object_path"
        };

        for (const auto& key : keys) {
            const std::string value = getAttributeOrEmpty(event, key);
            if (!value.empty()) {
                return value;
            }
        }

        return {};
    }

    inline bool hasExecutableExtension(const std::string& lowerPath)
    {
        for (const auto& ext : Linker::EXECUTABLE_EXTENSIONS) {
            if (lowerPath.size() >= ext.size() &&
                lowerPath.compare(lowerPath.size() - ext.size(), ext.size(), ext) == 0) {
                return true;
            }
        }
        return false;
    }

    inline NodeType inferNodeTypeFromRawObject(const SecurityEvent& event)
    {
        const std::string rawObject = toLowerCopy(getAttributeOrEmpty(event, "apt29_object"));
        if (rawObject == "process") return NodeType::PROCESS;
        if (rawObject == "registry") return NodeType::REGISTRY;
        if (rawObject == "flow") return NodeType::NETWORK;
        if (rawObject == "file" || rawObject == "module") return NodeType::FILE;
        return NodeType::UNKNOWN;
    }
}

Linker::Linker(GraphStore& store, NodeIndex& index, ProcessTracker& tracker)
    : graphStore(store), nodeIndex(index), m_tracker(tracker)
{
}

Linker::~Linker()
{
   
}

void Linker::linkEvent(const SecurityEvent& event)
{
    const std::string& actorID = event.process_guid_str;
    if (actorID.empty()) return;
    nodeIndex.addNode(actorID, NodeType::PROCESS, getProcessDisplayName(event), event.timestamp_ms, event.process_guid_str);
   // nodeIndex.addNode(actorID, NodeType::PROCESS, getProcessDisplayName(event), event.timestamp_ms);
    nodeIndex.setMetric(actorID, "pid", static_cast<double>(event.pid));

    switch (event.type) {
    case EventType::ProcessCreate:       handleProcessCreate(event, actorID); break;
    case EventType::ProcessTerminate:    handleProcessTerminate(event, actorID); break;
    case EventType::ProcessAccess:       handleProcessAccess(event, actorID); break;
    case EventType::ModuleLoad:          handleModuleLoad(event, actorID); break;
    case EventType::NetworkConnect:      handleNetworkConnect(event, actorID); break;
    case EventType::NetworkTraffic:      handleNetworkTraffic(event, actorID); break;
    case EventType::FileCreate:          handleFileCreate(event, actorID); break;
    case EventType::FileRead:            handleFileRead(event, actorID); break;
    case EventType::FileWrite:           handleFileWrite(event, actorID); break;
    case EventType::FileDelete:          handleFileDelete(event, actorID); break;
    case EventType::RegistryCreate:      handleRegistryCreate(event, actorID); break;
    case EventType::RegistrySetValue:    handleRegistrySetValue(event, actorID); break;
    case EventType::RegistryDelete:      handleRegistryDelete(event, actorID); break;
    case EventType::RegistryRename:      handleRegistryRename(event, actorID); break;
    case EventType::GenericObjectOperation: handleGenericObjectOperation(event, actorID); break;
    default: break;
    }

    stats.totalEventsProcessed++;
}
/*void Linker::flush()//v9
{
    while (pendingEvents.size_approx() > 0 || activeWorkers.load(std::memory_order_relaxed) > 0) {
        std::unique_lock<std::mutex> lock(m_cvMutex);
        m_cv.wait_for(lock, std::chrono::milliseconds(1),
            [this] {
                return pendingEvents.size_approx() == 0
                    && activeWorkers.load(std::memory_order_relaxed) == 0;
            });
    }
}*/





void Linker::addTagWithCache(const std::string& processId, const std::string& tag)
{
    {
        std::shared_lock lock(tagCacheMutex);
        auto it = tagCache.find(processId);

        if (it != tagCache.end()) {
            std::shared_lock tagLock(it->second->mutex);
            if (it->second->tags.find(tag) != it->second->tags.end()) {
                stats.cacheHits.fetch_add(1, std::memory_order_relaxed);
                return;
            }
        }
    }

    nodeIndex.addTag(processId, tag);
    stats.cacheMisses.fetch_add(1, std::memory_order_relaxed);

    {
        std::unique_lock lock(tagCacheMutex);
        auto& cache = tagCache[processId];

        if (!cache) {
            cache = std::make_unique<TagCache>();
        }

        std::unique_lock tagLock(cache->mutex);
        cache->tags.insert(tag);
    }
}

void Linker::handleProcessCreate(const SecurityEvent& event, const std::string& actorID)
{
	nodeIndex.setMetric(actorID, "pid", static_cast<double>(event.pid));//pour front
    if (!event.parent_guid.empty()) {
        //const std::string parentID = wstringToString(event.parent_guid);
        const std::string& parentID = event.parent_guid_str;  // v11

        if (!parentID.empty()) {
            nodeIndex.addNode(parentID, NodeType::PROCESS,  
                event.parent_process_name_str,  
                event.timestamp_ms,
                event.parent_guid_str);
			nodeIndex.setMetric(parentID, "pid", static_cast<double>(event.ppid));//pour front
            graphStore.addEdge(parentID, actorID, "CREATES_PROCESS", event.timestamp_ms);
            stats.totalEdgesCreated++;
        }
    }

    std::string imageName = getProcessDisplayName(event);
    toLowerInPlace(imageName);

    if (!containsAny(imageName, SUSPICIOUS_PROCESSES) || event.parent_guid.empty()) {
        return;
    }

   // const std::string parentID = wstringToString(event.parent_guid);
    const std::string& parentID = event.parent_guid_str;  // v11
    auto parentNode = nodeIndex.getNode(parentID);

    if (!parentNode) {
        return;
    }

    std::string parentName = parentNode->name;
    toLowerInPlace(parentName);

    if (containsAny(parentName, SUSPICIOUS_PARENTS)) {
        addTagWithCache(actorID, "suspicious_parent");
    }
    static const std::vector<std::pair<std::string, std::string>> SYSTEM_PROCESS_PATHS = {
      {"lsass.exe",    "\\windows\\system32\\"},
      {"svchost.exe",  "\\windows\\system32\\"},
      {"csrss.exe",    "\\windows\\system32\\"},
      {"winlogon.exe", "\\windows\\system32\\"},
      {"explorer.exe", "\\windows\\"},
    };
    std::string lowerPath = event.image_path_str;  
    toLowerInPlace(lowerPath);

    for (const auto& [sysName, expectedPath] : SYSTEM_PROCESS_PATHS) {
        if (imageName == sysName && lowerPath.find(expectedPath) == std::string::npos) {
            addTagWithCache(actorID, "masquerading");
            break;
        }
    }
    uint64_t hour = (event.timestamp_ms / 3600000) % 24;
    if (hour >= 1 && hour <= 5) {
        addTagWithCache(actorID, "suspicious_start_time");
    }
 
    if (event.ppid != 0 && !event.parent_guid.empty()) {
        auto parentInfo = m_tracker.GetProcessInfo(event.ppid);
        if (!parentInfo.guid.empty() && parentInfo.guid != event.parent_guid) {
            addTagWithCache(actorID, "ppid_spoofed");
        }
    }
}



void Linker::handleProcessTerminate(const SecurityEvent& event, const std::string& actorID)
{
    addTagWithCache(actorID, "terminated");
    nodeIndex.updateNodeTimestamp(actorID, event.timestamp_ms);
}

void Linker::handleProcessAccess(const SecurityEvent& event, const std::string& actorID)
{
    std::string targetID = event.target_process_guid_str;  // v11
    if (targetID.empty() && event.target_pid != 0) {
        targetID = "pid:" + std::to_string(event.target_pid);
    }

    if (targetID.empty()) {
        return;
    }

    nodeIndex.addNode(targetID, NodeType::PROCESS,
        event.target_process_name_str,
        event.timestamp_ms,
        event.target_process_guid_str);

    graphStore.addEdge(actorID, targetID, "ACCESSES_PROCESS", event.timestamp_ms);
    stats.totalEdgesCreated++;

    std::string targetName = event.target_process_name_str;  // v11
    toLowerInPlace(targetName);

    if (targetName.find("lsass") != std::string::npos) {
        addTagWithCache(actorID, "accesses_lsass");
    }
    if (targetName.find("winlogon") != std::string::npos) {
        addTagWithCache(actorID, "accesses_winlogon");
    }

    std::string grantedAccess = getAttributeOrEmpty(event, "granted_access");
    toLowerInPlace(grantedAccess);
    if (grantedAccess.find("0x1fffff") != std::string::npos ||
        grantedAccess.find("0x1f3fff") != std::string::npos) {
        addTagWithCache(actorID, "high_process_access");
    }

    //Détection Process Hollowing (T1055.012) 
   
    if (nodeIndex.hasTag(actorID, "writes_executable")) {
        uint32_t mask = 0;
        auto it = event.attributes.find("granted_access");
        if (it != event.attributes.end()) {
            try { mask = std::stoul(it->second, nullptr, 16); }
            catch (...) {}
        }
        // PROCESS_VM_WRITE (0x20) + PROCESS_VM_OPERATION (0x8) = injection
        constexpr uint32_t INJECTION_MASK = 0x0020 | 0x0008;
        if ((mask & INJECTION_MASK) == INJECTION_MASK) {
            addTagWithCache(actorID, "hollow_candidate");
        }
    }
}

void Linker::handleModuleLoad(const SecurityEvent& event, const std::string& actorID)
{
    std::string modulePath = getPrimaryObjectPath(event);
    if (modulePath.empty()) {
        return;
    }

    nodeIndex.addNode(modulePath, NodeType::FILE);
    graphStore.addEdge(actorID, modulePath, "LOADS_MODULE", event.timestamp_ms);
    stats.totalEdgesCreated++;

    std::string lowerPath = modulePath;
    toLowerInPlace(lowerPath);

    std::string signedState = getAttributeOrEmpty(event, "module_signed");
    toLowerInPlace(signedState);

    if (!signedState.empty() && signedState != "true" && signedState != "yes") {
        addTagWithCache(actorID, "loads_unsigned_module");
        nodeIndex.setMetric(actorID, "module_signed", 0.0);
    }
    else if (!signedState.empty()) {
        nodeIndex.setMetric(actorID, "module_signed", 1.0);  
    }

    if (containsAny(lowerPath, { "\\users\\", "\\programdata\\", "\\appdata\\" })) {
        addTagWithCache(actorID, "loads_user_space_module");
    }
}

void Linker::handleNetworkConnect(const SecurityEvent& event, const std::string& actorID)
{
    std::string destID = event.dst_ip;
    destID += ':';
    destID += std::to_string(event.dst_port > 0 ? event.dst_port : 0);

    nodeIndex.addNode(destID, NodeType::NETWORK);
    graphStore.addEdge(actorID, destID, "CONNECTS_TO", event.timestamp_ms);
    stats.totalEdgesCreated++;

    for (const auto& prefix : SUSPICIOUS_IP_PREFIXES) {
        if (event.dst_ip.rfind(prefix, 0) == 0) {
            addTagWithCache(actorID, "suspicious_ip");
            break;
        }
    }
    auto current = nodeIndex.getMetric(actorID, "network_connections");
    double newValue = current.has_value() ? *current + 1.0 : 1.0;
    nodeIndex.setMetric(actorID, "network_connections", newValue);

    
    static const std::unordered_set<uint16_t> LATERAL_PORTS = {
        445,   
        135,  
        5985, 
        5986,  
        3389,  
    };

    if (LATERAL_PORTS.count(event.dst_port)) {
        addTagWithCache(actorID, "lateral_movement_candidate");
    }
}

void Linker::handleNetworkTraffic(const SecurityEvent& event, const std::string& actorID)
{
    std::string destID = event.dst_ip;
    destID += ':';
    destID += std::to_string(event.dst_port > 0 ? event.dst_port : 0);

    nodeIndex.addNode(destID, NodeType::NETWORK);
    graphStore.addEdge(actorID, destID, "TRAFFIC_TO", event.timestamp_ms);
    stats.totalEdgesCreated++;

    for (const auto& prefix : SUSPICIOUS_IP_PREFIXES) {
        if (event.dst_ip.rfind(prefix, 0) == 0) {
            addTagWithCache(actorID, "suspicious_ip");
            break;
        }
    }
}

void Linker::handleFileCreate(const SecurityEvent& event, const std::string& actorID)
{
    std::string filePath = getPrimaryObjectPath(event);
    if (filePath.empty()) {
        return;
    }

    nodeIndex.addNode(filePath, NodeType::FILE);
    graphStore.addEdge(actorID, filePath, "CREATES_FILE", event.timestamp_ms);
    stats.totalEdgesCreated++;

    std::string lowerPath = filePath;
    toLowerInPlace(lowerPath);

    for (const auto& pattern : SENSITIVE_PATHS) {
        if (lowerPath.find(pattern.path) != std::string::npos) {
            addTagWithCache(actorID, pattern.tag);
            break;
        }
    }

    if (hasExecutableExtension(lowerPath)) {
        addTagWithCache(actorID, "writes_executable");
    }
    if (lowerPath.find(".encrypted") != std::string::npos ||
        lowerPath.find(".crypted") != std::string::npos ||
        lowerPath.find(".locked") != std::string::npos) {
        addTagWithCache(actorID, "writes_ransomware_extension");
    }
}

void Linker::handleFileRead(const SecurityEvent& event, const std::string& actorID)
{
    std::string filePath = getPrimaryObjectPath(event);
    if (filePath.empty()) {
        return;
    }

    nodeIndex.addNode(filePath, NodeType::FILE);
    graphStore.addEdge(actorID, filePath, "READS_FILE", event.timestamp_ms);
    stats.totalEdgesCreated++;
    std::string lowerPath = filePath;

    //v2 
    toLowerInPlace(lowerPath);


    if (lowerPath.find("lsass") != std::string::npos ||
        lowerPath.find("sam") != std::string::npos ||
        lowerPath.find("security") != std::string::npos ||
        lowerPath.find("ntds.dit") != std::string::npos) {
        addTagWithCache(actorID, "reads_sensitive_file");
    }
}

void Linker::handleFileWrite(const SecurityEvent& event, const std::string& actorID)
{
    std::string filePath = getPrimaryObjectPath(event);
    if (filePath.empty()) {
        return;
    }

    nodeIndex.addNode(filePath, NodeType::FILE);
    graphStore.addEdge(actorID, filePath, "WRITES_FILE", event.timestamp_ms);
    stats.totalEdgesCreated++;

    std::string lowerPath = filePath;
    toLowerInPlace(lowerPath);

    for (const auto& pattern : SENSITIVE_PATHS) {
        if (lowerPath.find(pattern.path) != std::string::npos) {
            addTagWithCache(actorID, pattern.tag);
            break;
        }
    }

    if (hasExecutableExtension(lowerPath)) {
        addTagWithCache(actorID, "writes_executable");
    }
}

void Linker::handleFileDelete(const SecurityEvent& event, const std::string& actorID)
{
    std::string filePath = getPrimaryObjectPath(event);
    if (filePath.empty()) {
        return;
    }

    nodeIndex.addNode(filePath, NodeType::FILE);
    graphStore.addEdge(actorID, filePath, "DELETES_FILE", event.timestamp_ms);
    stats.totalEdgesCreated++;

    addTagWithCache(actorID, "deletes_file");

   
    std::string lowerPath = filePath;
    toLowerInPlace(lowerPath);

    if (lowerPath.find("\\winevt\\logs\\") != std::string::npos ||
        lowerPath.find("\\windows\\prefetch\\") != std::string::npos) {
        addTagWithCache(actorID, "defense_evasion");
        addTagWithCache(actorID, "deletes_logs");
    }
}

void Linker::handleRegistryCreate(const SecurityEvent& event, const std::string& actorID)
{
    std::string regKey = getPrimaryObjectPath(event);
    if (regKey.empty()) {
        return;
    }

    nodeIndex.addNode(regKey, NodeType::REGISTRY);
    graphStore.addEdge(actorID, regKey, "CREATES_REGISTRY", event.timestamp_ms);
    stats.totalEdgesCreated++;

    std::string lowerKey = regKey;
    toLowerInPlace(lowerKey);

    if (containsAny(lowerKey, PERSISTENCE_KEYS)) {
        addTagWithCache(actorID, "persistence_registry");
    }
}

void Linker::handleRegistrySetValue(const SecurityEvent& event, const std::string& actorID)
{
    std::string regKey = getPrimaryObjectPath(event);
    if (regKey.empty()) {
        return;
    }

    nodeIndex.addNode(regKey, NodeType::REGISTRY);
    graphStore.addEdge(actorID, regKey, "SETS_REGISTRY", event.timestamp_ms);
    stats.totalEdgesCreated++;

    std::string lowerKey = regKey;
    toLowerInPlace(lowerKey);

    if (containsAny(lowerKey, PERSISTENCE_KEYS)) {
        addTagWithCache(actorID, "persistence_registry");
    }
}

void Linker::handleRegistryDelete(const SecurityEvent& event, const std::string& actorID)
{
    std::string regKey = getPrimaryObjectPath(event);
    if (regKey.empty()) {
        return;
    }

    nodeIndex.addNode(regKey, NodeType::REGISTRY);
    graphStore.addEdge(actorID, regKey, "DELETES_REGISTRY", event.timestamp_ms);
    stats.totalEdgesCreated++;
}

void Linker::handleRegistryRename(const SecurityEvent& event, const std::string& actorID)
{
    std::string regKey = getPrimaryObjectPath(event);
    if (regKey.empty()) {
        return;
    }

    nodeIndex.addNode(regKey, NodeType::REGISTRY);
    graphStore.addEdge(actorID, regKey, "RENAMES_REGISTRY", event.timestamp_ms);
    stats.totalEdgesCreated++;

    std::string lowerKey = regKey;
    toLowerInPlace(lowerKey);

    if (containsAny(lowerKey, PERSISTENCE_KEYS)) {
        addTagWithCache(actorID, "persistence_registry");
    }
}

void Linker::handleGenericObjectOperation(const SecurityEvent& event, const std::string& actorID)
{
    const NodeType targetType = inferNodeTypeFromRawObject(event);

    if (targetType == NodeType::PROCESS) {
       // std::string targetID = wstringToString(event.target_process_guid);
        std::string targetID = event.target_process_guid_str;  // v11
        if (targetID.empty() && event.target_pid != 0) {
            targetID = "pid:" + std::to_string(event.target_pid);
        }

        if (!targetID.empty()) {
           
            //nodeIndex.addNode(targetID, NodeType::PROCESS, wstringToString(event.target_process_name), event.timestamp_ms);
            nodeIndex.addNode(targetID, NodeType::PROCESS, event.target_process_name_str, event.timestamp_ms);  // v11
           
            graphStore.addEdge(actorID, targetID, "OPERATES_ON_PROCESS", event.timestamp_ms);
            stats.totalEdgesCreated++;
        }
        return;
    }

    const std::string objectPath = getPrimaryObjectPath(event);
    if (objectPath.empty()) {
        return;
    }

    nodeIndex.addNode(objectPath, targetType == NodeType::UNKNOWN ? NodeType::FILE : targetType);
    switch (targetType) {
    case NodeType::FILE:
        graphStore.addEdge(actorID, objectPath, "OPERATES_ON_FILE", event.timestamp_ms);
        break;
    case NodeType::REGISTRY:
        graphStore.addEdge(actorID, objectPath, "OPERATES_ON_REGISTRY", event.timestamp_ms);
        break;
    case NodeType::NETWORK:
        graphStore.addEdge(actorID, objectPath, "OPERATES_ON_NETWORK", event.timestamp_ms);
        break;
    default:
        graphStore.addEdge(actorID, objectPath, "OPERATES_ON_OBJECT", event.timestamp_ms);
        break;
    }
    stats.totalEdgesCreated++;
}

void Linker::handleUnknown(const SecurityEvent&, const std::string&)
{
}

Linker::Stats Linker::getStats() const
{
    Stats s;
    s.totalEventsProcessed = stats.totalEventsProcessed.load();
    s.totalEdgesCreated = stats.totalEdgesCreated.load();
    s.pendingEvents = 0;  // No queue
    s.cacheHits = stats.cacheHits.load();
    s.cacheMisses = stats.cacheMisses.load();
    return s;
}
