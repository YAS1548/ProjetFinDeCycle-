#define NOMINMAX
#include "PatternMatcher.h"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <unordered_set>
#include "StringUtils.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#endif

namespace {
    std::string ToLowerCopy(std::string s)
    {
        std::transform(
            s.begin(),
            s.end(),
            s.begin(),
            [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return s;
    }
    thread_local std::string g_a1;
    thread_local std::string g_a2;
    thread_local std::string g_a3;

    inline const std::string& ToLowerArena(std::string& arena, const std::string& src) {
        arena.resize(src.size());
        std::transform(src.begin(), src.end(), arena.begin(),
            [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return arena;
    }
    std::string WildcardToRegex(const std::string& pattern)
    {
        std::string regex = "^";
        regex.reserve(pattern.size() * 2 + 2);

        for (char c : pattern) {
            switch (c) {
            case '*':
                regex += ".*";
                break;
            case '.':
            case '\\':
            case '+':
            case '?':
            case '^':
            case '$':
            case '(':
            case ')':
            case '[':
            case ']':
            case '{':
            case '}':
            case '|':
                regex.push_back('\\');
                regex.push_back(c);
                break;
            default:
                regex.push_back(c);
                break;
            }
        }

        regex.push_back('$');
        return regex;
    }

    std::string EventTypeToScenarioType(EventType type)
    {
        switch (type) {
        case EventType::ProcessCreate: return "PROCESS_CREATE";
        case EventType::ProcessTerminate: return "PROCESS_TERMINATE";
        case EventType::ProcessAccess: return "PROCESS_ACCESS";
        case EventType::ModuleLoad: return "MODULE_LOAD";
        case EventType::NetworkConnect: return "NETWORK_CONNECT";
        case EventType::NetworkTraffic: return "NETWORK_TRAFFIC";
        case EventType::FileCreate: return "FILE_CREATE";
        case EventType::FileRead: return "FILE_READ";
        case EventType::FileWrite: return "FILE_WRITE";
        case EventType::FileDelete: return "FILE_DELETE";
        case EventType::RegistryCreate: return "REGISTRY_CREATE";
        case EventType::RegistrySetValue: return "REGISTRY_SET_VALUE";
        case EventType::RegistryDelete: return "REGISTRY_DELETE";
        case EventType::RegistryRename: return "REGISTRY_RENAME";
        case EventType::PrivilegeChange: return "PRIVILEGE_CHANGE";
        case EventType::GenericObjectOperation: return "GENERIC_OBJECT_OPERATION";
        default: return "UNKNOWN";
        }
    }

    std::string GetAttributeOrEmpty(const SecurityEvent& event, const std::string& key)
    {
        auto it = event.attributes.find(key);
        return (it != event.attributes.end()) ? it->second : "";
    }

    std::string GetPrimaryObjectPath(const SecurityEvent& event)
    {
        if (!event.details.empty()) {
            return event.details_str;  // v11
        }

        static const std::vector<std::string> keys = {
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
            const std::string value = GetAttributeOrEmpty(event, key);
            if (!value.empty()) {
                return value;
            }
        }

        return {};
    }

    std::string BuildObjectBlob(const SecurityEvent& event)
    {
        std::string object = GetPrimaryObjectPath(event);

        
        if (event.type != EventType::ModuleLoad) {
            if (!event.image_path.empty()) {
                object += " " + wstringToString(event.image_path);
            }
        }
        if (!event.process_name.empty()) {
            object += " " + event.process_name_str;
        }

        if (!event.target_process_name.empty()) {
            object += " " + event.target_process_name_str;//v11
        }

        if (!event.dst_ip.empty()) {
            object += " " + event.dst_ip;
            if (event.dst_port != 0) {
                object += ":" + std::to_string(event.dst_port);
            }
        }

        static const std::unordered_set<std::string> IMPORTANT_ATTRS = {
       "file_path",
       "registry_key",
       "module_path",
       "command_line",
       "target_image_path"
        };

        for (const auto& [key, value] : event.attributes) {
            if (IMPORTANT_ATTRS.count(key)) {
                object += " " + key + "=" + value;
            }
        }
        return object;
    }

    bool EndsWithInsensitive(const std::string& value, const std::string& suffix)
    {
        const std::string& lowerValue = ToLowerArena(g_a1, value);
        const std::string& lowerSuffix = ToLowerArena(g_a2, suffix);
        return lowerValue.size() >= lowerSuffix.size() &&
            lowerValue.compare(
                lowerValue.size() - lowerSuffix.size(),
                lowerSuffix.size(),
                lowerSuffix) == 0;
    }

    std::string ResolveAggregationKey(const SecurityEvent& event, const std::string& groupBy)
    {
        if (groupBy == "dst_ip") {
            return event.dst_ip;
        }

        if (groupBy == "dst_ip_port" || groupBy == "network") {
            return event.dst_ip + ":" + std::to_string(event.dst_port);
        }

        if (groupBy == "target_process") {
            if (!event.target_process_guid.empty()) {
                return event.target_process_guid_str;
            }
            if (event.target_pid != 0) {
                return std::to_string(event.target_pid);
            }
            return event.target_process_name_str;//v11
        }

        if (groupBy == "registry_key") {
            auto it = event.attributes.find("registry_key");
            if (it != event.attributes.end()) {
                return it->second;
            }
        }

        if (groupBy == "file_path" || groupBy == "path") {
            auto it = event.attributes.find("file_path");
            if (it != event.attributes.end()) {
                return it->second;
            }
            return GetPrimaryObjectPath(event);
        }

        return BuildObjectBlob(event);
    }
}

PatternMatcher::PatternMatcher(GraphStore& store, NodeIndex& index)
    : graphStore(store)
    , nodeIndex(index)
    , minScoreThreshold(0.3)
    , maxEventsPerProcess(7000)
{
}

PatternMatcher::~PatternMatcher()
{
    clearAll();
}

bool PatternMatcher::loadScenarios(const std::string& filepath)
{
    try {
        std::ifstream file(filepath);
        if (!file.is_open()) {
            std::cerr << "Failed to open scenario file: " << filepath << std::endl;
            return false;
        }

        json j;
        file >> j;
        return loadScenariosFromJson(j);
    }
    catch (const std::exception& e) {
        std::cerr << "Error loading scenario file: " << e.what() << std::endl;
        return false;
    }
}

bool PatternMatcher::loadScenariosFromJson(const json& j)
{
    try {
        const json* scenarioArray = nullptr;

        if (j.contains("scenario")) {
            scenarioArray = &j.at("scenario");
        }
        else if (j.contains("scenarios")) {
            scenarioArray = &j.at("scenarios");
        }
        else {
            std::cerr << "JSON missing 'scenario' array" << std::endl;
            return false;
        }

        scenarios.clear();
        scenarioIndexByType.clear();

        {
            std::unique_lock<std::shared_mutex> regexLock(regexMutex);
            compiledPatterns.clear();
        }

        auto parseCondition = [](const json& cond) {
            PatternCondition condition;
            condition.type = cond.value("type", "");
            condition.match_all = cond.value("match_all", false);

            if (cond.contains("process_names")) {
                condition.process_names = cond.at("process_names").get<std::vector<std::string>>();
            }

            if (cond.contains("parent_names")) {
                condition.parent_names = cond.at("parent_names").get<std::vector<std::string>>();
            }

            if (cond.contains("target_process_names")) {
                condition.target_process_names = cond.at("target_process_names").get<std::vector<std::string>>();
            }

            if (cond.contains("command_line_contains")) {
                condition.command_line_contains = cond.at("command_line_contains").get<std::vector<std::string>>();
            }

            if (cond.contains("object_contains")) {
                condition.object_contains = cond.at("object_contains").get<std::vector<std::string>>();
            }

            if (cond.contains("object_ends_with")) {
                condition.object_ends_with = cond.at("object_ends_with").get<std::vector<std::string>>();
            }
            if (cond.contains("object_not_contains")) {
                condition.object_not_contains = cond.at("object_not_contains").get<std::vector<std::string>>();
            }
            if (cond.contains("attributes")) {
                condition.attributes = cond.at("attributes").get<std::unordered_map<std::string, std::string>>();
            }
          
            if (cond.contains("is_elevated")) {
                condition.is_elevated = cond["is_elevated"].get<bool>();
                condition.has_is_elevated = true;
            }

          
            if (cond.contains("parent_is_elevated")) {
                condition.parent_is_elevated = cond["parent_is_elevated"].get<bool>();
                condition.has_parent_is_elevated = true;
            }
            if (cond.contains("dest_port")) {
                if (cond["dest_port"].is_array()) {
                    condition.dest_ports = cond["dest_port"].get<std::vector<uint16_t>>();
                    condition.has_dest_ports = true;
                }
                else if (cond["dest_port"].is_number()) {
                    condition.dest_ports.push_back(cond["dest_port"].get<uint16_t>());
                    condition.has_dest_ports = true;
                }
            }
            if (cond.contains("signature_state")) {
                condition.signature_state = cond["signature_state"].get<std::string>();
                condition.has_signature_state = true;
            }
            if (cond.contains("max_process_age_ms")) {
                condition.max_process_age_ms = cond["max_process_age_ms"].get<uint64_t>();
                condition.has_is_new_process = true;
            }
            if (cond.contains("dst_ip_reputation")) {
                condition.dst_ip_reputation = cond["dst_ip_reputation"].get<std::string>();
                condition.has_dst_ip_reputation = true;
            }
            if (cond.contains("causal_link")) {
                condition.causal_link = cond["causal_link"].get<std::string>();
            }
            if (cond.contains("role")) {
                condition.role = cond["role"].get<std::string>();
            }
            return condition;
            };

        for (const auto& item : *scenarioArray) {
            Scenario scenario;

            scenario.name = item.value("name", "");
            scenario.description = item.value("description", "");
            scenario.mitre_tactic = item.value("mitre_tactic", "");
            scenario.mitre_technique = item.value("mitre_technique", "");
            scenario.severity = item.value("severity", "MEDIUM");
            scenario.base_score = item.value("base_score", 0.0);
            scenario.time_window_ms = item.value("time_window_ms", 0ULL);
            scenario.cross_process = item.value("cross_process", false);
            if (item.contains("conditions")) {
                for (const auto& cond : item.at("conditions")) {
                    scenario.conditions.push_back(parseCondition(cond));
                }
            }

            if (item.contains("sequence")) {
                for (const auto& cond : item.at("sequence")) {
                    scenario.sequence.push_back(parseCondition(cond));
                }
            }

            if (item.contains("aggregation")) {
                Scenario::Aggregation aggregation;
                const auto& agg = item.at("aggregation");

                aggregation.type = agg.value("type", "");
                aggregation.distinct_count = agg.value("distinct_count", 0);
                aggregation.group_by = agg.value("group_by", "");

                if (agg.contains("process_names")) {
                    aggregation.process_names = agg.at("process_names").get<std::vector<std::string>>();
                }

                if (agg.contains("object_contains")) {
                    aggregation.object_contains = agg.at("object_contains").get<std::vector<std::string>>();
                }

                if (agg.contains("object_ends_with")) {
                    aggregation.object_ends_with = agg.at("object_ends_with").get<std::vector<std::string>>();
                }

                if (agg.contains("attributes")) {
                    aggregation.attributes = agg.at("attributes").get<std::unordered_map<std::string, std::string>>();
                }

                scenario.aggregation = aggregation;
            }

            scenarios.push_back(std::move(scenario));

            const size_t scenarioIndex = scenarios.size() - 1;
            std::set<std::string> uniqueTypes;

            for (const auto& cond : scenarios.back().conditions) {
                if (!cond.type.empty()) {
                    uniqueTypes.insert(cond.type);
                }
            }

            for (const auto& type : uniqueTypes) {
                scenarioIndexByType[type].push_back(scenarioIndex);
            }
        }
        scenarioIndexBySequenceType.clear();
        scenarioIndexByAggregationType.clear();
        for (size_t idx = 0; idx < scenarios.size(); ++idx) {
            if (!scenarios[idx].sequence.empty()) {
                const std::string& firstType = scenarios[idx].sequence[0].type;
                if (!firstType.empty()) {
                    scenarioIndexBySequenceType[firstType].push_back(idx);
                }
            }
            if (scenarios[idx].aggregation.has_value()) {
                const std::string& aggType = scenarios[idx].aggregation->type;
                if (!aggType.empty()) {
                    scenarioIndexByAggregationType[aggType].push_back(idx);//v18
                }
            }
        }
        std::cout << "Loaded " << scenarios.size() << " detection scenarios" << std::endl;
        return true;
    }
   
   
    catch (const std::exception& e) {
        std::cerr << "Error parsing scenarios JSON: " << e.what() << std::endl;
        return false;
    }
}

std::vector<DetectionResult> PatternMatcher::runDetection()
{
    const uint64_t now = SecurityEvent::Now();
    cleanupOldEvents(now);

    std::vector<std::string> processGuids;
    {
        std::shared_lock<std::shared_mutex> lock(processWindowsMutex);
        processGuids.reserve(processWindows.size());
        for (const auto& [guid, _] : processWindows) {
            processGuids.push_back(guid);
        }
    }

    std::vector<DetectionResult> results;

    for (const auto& guid : processGuids) {
        auto simple = detectSimpleConditions(guid);
        auto sequences = detectSequences(guid);
        auto aggregations = detectAggregations(guid);

        results.insert(results.end(), simple.begin(), simple.end());
        results.insert(results.end(), sequences.begin(), sequences.end());
        results.insert(results.end(), aggregations.begin(), aggregations.end());
    }

    totalDetections.fetch_add(results.size(), std::memory_order_relaxed);
    return results;
}

std::vector<DetectionResult> PatternMatcher::runDetectionForEvent(const std::shared_ptr<const SecurityEvent>& eventPtr)
{
    const SecurityEvent& event = *eventPtr;

    updateProcessWindow(eventPtr); 

    static std::atomic<uint64_t> lastCleanup{ 0 };
    const uint64_t cleanupTime = (event.timestamp_ms != 0) ? event.timestamp_ms : SecurityEvent::Now();
    if (cleanupTime - lastCleanup.load(std::memory_order_relaxed) >= 2000) {
        lastCleanup.store(cleanupTime, std::memory_order_relaxed);
        cleanupOldEvents(cleanupTime);
    }

    const std::string& processGuid = event.process_guid_str;
    if (processGuid.empty()) return {};

    const auto eventsPtr = copyEventsForProcess(processGuid);
    if (eventsPtr.empty()) return {};

    std::vector<DetectionResult> results;
    const std::string eventTypeStr = EventTypeToScenarioType(event.type);

    auto indexedIt = scenarioIndexByType.find(eventTypeStr);
    if (indexedIt != scenarioIndexByType.end()) {
        for (size_t idx : indexedIt->second) {
            if (idx >= scenarios.size()) continue;
            auto result = evaluateSimpleScenario(scenarios[idx], processGuid, eventsPtr, true);
            if (result) results.push_back(std::move(*result));
        }
    }

    auto seqIt = scenarioIndexBySequenceType.find(eventTypeStr);
    if (seqIt != scenarioIndexBySequenceType.end()) {
        for (size_t idx : seqIt->second) {
            if (idx >= scenarios.size()) continue;
            auto result = evaluateSequenceScenario(scenarios[idx], processGuid, eventsPtr, true);
            if (result) results.push_back(std::move(*result));
        }
    }

    auto aggIt = scenarioIndexByAggregationType.find(eventTypeStr);
    if (aggIt != scenarioIndexByAggregationType.end()) {
        for (size_t idx : aggIt->second) {
            if (idx >= scenarios.size()) continue;
            auto result = evaluateAggregationScenario(scenarios[idx], processGuid, eventsPtr, true);
            if (result) results.push_back(std::move(*result));
        }
    }

    totalDetections.fetch_add(results.size(), std::memory_order_relaxed);
    return results;
}

void PatternMatcher::addScenario(const Scenario& scenario)
{
    scenarios.push_back(scenario);

    const size_t scenarioIndex = scenarios.size() - 1;
    std::set<std::string> uniqueTypes;

    for (const auto& cond : scenario.conditions) {
        if (!cond.type.empty()) {
            uniqueTypes.insert(cond.type);
        }
    }

    for (const auto& type : uniqueTypes) {
        scenarioIndexByType[type].push_back(scenarioIndex);
    }
}

void PatternMatcher::removeScenario(const std::string& name)
{
    scenarios.erase(
        std::remove_if(
            scenarios.begin(),
            scenarios.end(),
            [&name](const Scenario& scenario) {
                return scenario.name == name;
            }),
        scenarios.end());

    scenarioIndexByType.clear();

    for (size_t i = 0; i < scenarios.size(); ++i) {
        std::set<std::string> uniqueTypes;
        for (const auto& cond : scenarios[i].conditions) {
            if (!cond.type.empty()) {
                uniqueTypes.insert(cond.type);
            }
        }

        for (const auto& type : uniqueTypes) {
            scenarioIndexByType[type].push_back(i);
        }
    }
}

void PatternMatcher::clearScenarios()
{
    scenarios.clear();
    scenarioIndexByType.clear();
    scenarioIndexBySequenceType.clear();    // V18
    scenarioIndexByAggregationType.clear(); // V18
}

double PatternMatcher::getKillChainProgression(const std::string& processGuid) const
{
    auto* self = const_cast<PatternMatcher*>(this);
    const auto eventsPtr = copyEventsForProcess(processGuid);
    if (eventsPtr.empty()) { return 0.0; }

 

    double maxScore = 0.0;

    for (const auto& scenario : self->scenarios) {
        if (auto result = self->evaluateSimpleScenario(scenario, processGuid, eventsPtr, false)) {
            maxScore = std::max(maxScore, result->score);
        }

        if (auto result = self->evaluateSequenceScenario(scenario, processGuid, eventsPtr, false)) {
            maxScore = std::max(maxScore, result->score);
        }

        if (auto result = self->evaluateAggregationScenario(scenario, processGuid, eventsPtr, false)) {
            maxScore = std::max(maxScore, result->score);
        }
    }

    return maxScore;
}

void PatternMatcher::setMinScoreThreshold(double threshold)
{
    minScoreThreshold = std::max(0.0, std::min(1.0, threshold));
}

void PatternMatcher::setMaxEventsPerProcess(size_t max)
{
    maxEventsPerProcess = std::max<size_t>(1, max);
}

void PatternMatcher::setMaxProcessWindowSize(size_t maxEvents)
{
    setMaxEventsPerProcess(maxEvents);
}

size_t PatternMatcher::getScenarioCount() const
{
    return scenarios.size();
}

size_t PatternMatcher::getDetectionCount() const
{
    return totalDetections.load(std::memory_order_relaxed);
}

void PatternMatcher::clearAll()
{
    {
        std::unique_lock<std::shared_mutex> lock(processWindowsMutex);

        for (auto& [_, window] : processWindows) {
            if (!window) {
                continue;
            }

            window->stopping.store(true, std::memory_order_release);

            std::lock_guard<std::mutex> windowLock(window->opMutex);
            window->events.clear();
        }

        processWindows.clear();
    }

    {
        std::unique_lock<std::shared_mutex> detectionLock(detectionMutex);
        lastDetectionTime.clear();
    }
}
static const std::unordered_set<std::string> PATTERN_WHITELIST = {
    "svchost.exe", "services.exe", "lsass.exe", "csrss.exe",
    "winlogon.exe", "smss.exe", "wininit.exe", "spoolsv.exe",
    "chrome.exe", "firefox.exe", "msedge.exe", "brave.exe",
    "discord.exe", "devenv.exe", "explorer.exe", "msmpeng.exe",
    "epicgameslauncher.exe", "nvcontainer.exe", "nvdisplay.container.exe",
    "taskhostw.exe", "sihost.exe", "ctfmon.exe", "runtimebroker.exe",
    "searchapp.exe", "startmenuexperiencehost.exe", "systemsettings.exe",
    "textinputhost.exe", "dwm.exe", "conhost.exe","vmtoolsd.exe", "procexp.exe", "taskmgr.exe","docker.exe", "docker-compose.exe", "com.docker.backend.exe"
    
};

static bool IsWhitelistedProcess(const std::string& lowerProcessName) {
    return PATTERN_WHITELIST.find(lowerProcessName) != PATTERN_WHITELIST.end();
}
// Exceptions : Menaces critiques à NE PAS ignorer
static const std::unordered_set<std::string> CRITICAL_THREATS = {
    "mimikatz.exe", "cobaltstrike.exe", "metasploit.exe", "msfconsole.exe"
};

std::string PatternMatcher::getSignatureState(const std::string& guid) const {
    auto nodeOpt = nodeIndex.getNode(guid);
    if (!nodeOpt.has_value()) return "unknown";

    // Chercher dans metrics seulement
    auto mit = nodeOpt->metrics.find("module_signed");
    if (mit != nodeOpt->metrics.end()) {
        if (mit->second > 0.8) return "trusted";
        if (mit->second > 0.3) return "invalid";
        return "unsigned";
    }
    return "unknown";
}

uint64_t PatternMatcher::getProcessAgeMs(const std::string& guid) const {
    auto node = nodeIndex.getNode(guid);
    if (!node) return 0;
    uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    return (now > node->firstSeen) ? (now - node->firstSeen) : 0;
}

bool PatternMatcher::isIpReputation(const std::string& ip, const std::string& reputation) const {
    static const std::unordered_set<std::string> malicious = {
        "185.130.5.253", "45.155.205.233"
    };
    static const std::vector<std::string> suspiciousPrefixes = {
        "5.188.86."
    };

    if (reputation == "malicious") return malicious.count(ip) > 0;

    if (reputation == "suspicious") {
        for (const auto& prefix : suspiciousPrefixes)
            if (ip.rfind(prefix, 0) == 0) return true;
        return false;
    }
    if (reputation == "private") {
        return ip.rfind("192.168.", 0) == 0 ||
            ip.rfind("10.", 0) == 0 ||
            ip.rfind("172.16.", 0) == 0;
    }
    return false;
}

std::string PatternMatcher::getGuidFromEvent(const SecurityEvent& ev) const {
    return ev.process_guid_str;
}

std::vector<std::shared_ptr<const SecurityEvent>> PatternMatcher::getProcessTreeEvents(const std::string& rootGuid) const {
    std::vector<std::shared_ptr<const SecurityEvent>> all;
    auto addEvents = [&](const std::string& guid) {
        auto evts = copyEventsForProcess(guid);
        all.insert(all.end(), evts.begin(), evts.end());
        };
    addEvents(rootGuid);
    auto childEdges = graphStore.getEdgesFrom(rootGuid);
    for (const auto& edge : childEdges) {
        if (edge.action == "CREATES_PROCESS") {
            addEvents(edge.to);
        }
    }
    std::sort(all.begin(), all.end(),
        [](const auto& a, const auto& b) { return a->timestamp_ms < b->timestamp_ms; });
    return all;
}
// Cache thread-local pour éviter les locks répétés dans matchCondition
struct NodeCache {
    std::string guid;
    std::string signatureState;
    uint64_t ageMs = 0;
    bool valid = false;
};
thread_local NodeCache t_nodeCache;
bool PatternMatcher::matchCondition(const SecurityEvent& event, const PatternCondition& condition) const {
    // ========== WHITELIST CHECK - ==========
    const std::string& processName = ToLowerArena(g_a1, event.process_name_str);

    if (IsWhitelistedProcess(processName) &&
        CRITICAL_THREATS.find(processName) == CRITICAL_THREATS.end()) {

        // Exception : On autorise quand même la détection d'accès à LSASS/winlogon
        // si c'est une menace critique qui le fait
        if (condition.type != "PROCESS_ACCESS" ||
            (condition.target_process_names.size() == 1 &&
                (condition.target_process_names[0] == "lsass.exe" ||
                    condition.target_process_names[0] == "winlogon.exe"))) {
            // On laisse passer les accès à LSASS/winlogon pour analyse
        }
        else {
            return false;  // Ignorer tous les autres patterns
        }
    }
    if (EventTypeToScenarioType(event.type) != condition.type) {
        return false;
    }
    if (condition.has_is_elevated) {
        if (event.isElevated != condition.is_elevated) {
            return false;
        }
    }

    // Vérifier le niveau d'intégrité du parent
    if (condition.has_parent_is_elevated) {
        bool parentElevated = false;

        // Récupérer le parent via parent_guid
        if (!event.parent_guid.empty()) {
            const std::string& parentGuid = event.parent_guid_str;  // v11
            auto parentNode = nodeIndex.getNode(parentGuid);
            if (parentNode) {
                auto elevated = nodeIndex.getMetric(parentGuid, "is_elevated");
                parentElevated = elevated.has_value() && (*elevated > 0.5);
            }
        }

        if (parentElevated != condition.parent_is_elevated) {
            return false;
        }
    }
    if (condition.has_dest_ports) {
        if (std::find(condition.dest_ports.begin(), condition.dest_ports.end(), event.dst_port) == condition.dest_ports.end()) {
            return false;
        }
    }

    if (!condition.process_names.empty()) {
        const std::string& processName = event.process_name_str;  // v11
        if (!matchProcessName(processName, condition.process_names)) {
            return false;
        }
    }

    if (!condition.parent_names.empty()) {
        if (!matchParentName(event, condition.parent_names)) {
            return false;
        }
    }

    if (!condition.target_process_names.empty()) {
        const std::string& targetProcessName = event.target_process_name_str;  // v11
        if (!matchProcessName(targetProcessName, condition.target_process_names)) {
            return false;
        }
    }

    if (!condition.command_line_contains.empty()) {
        const std::string& cmdline = event.command_line_str;  // v11
        if (!matchCommandLine(cmdline, condition.command_line_contains, condition.match_all)) {
            return false;
        }
    }

    const std::string objectBlob = BuildObjectBlob(event);
    const std::string primaryObject = GetPrimaryObjectPath(event);

    if (!condition.object_contains.empty()) {
        if (!matchObject(objectBlob, condition.object_contains)) {
            return false;
        }
    }

    if (!condition.object_ends_with.empty()) {
        bool suffixMatch = false;

        for (const auto& suffix : condition.object_ends_with) {
            if (EndsWithInsensitive(primaryObject, suffix)) {
                suffixMatch = true;
                break;
            }
        }

        if (!suffixMatch) {
            return false;
        }
    }
    if (!condition.object_not_contains.empty()) {
        const std::string& lowerObject = ToLowerArena(g_a2, objectBlob);
        for (const auto& pattern : condition.object_not_contains) {
            const std::string& lowerPattern = ToLowerArena(g_a3, pattern);
            if (lowerObject.find(lowerPattern) != std::string::npos) {
                return false;
            }
        }
    }

    if (condition.has_signature_state || condition.has_is_new_process) {
        if (!t_nodeCache.valid || t_nodeCache.guid != event.process_guid_str) {
            t_nodeCache.guid = event.process_guid_str;
            t_nodeCache.signatureState = getSignatureState(event.process_guid_str);
            t_nodeCache.ageMs = getProcessAgeMs(event.process_guid_str);
            t_nodeCache.valid = true;
        }
        if (condition.has_signature_state) {
            if (t_nodeCache.signatureState != condition.signature_state)
                return false;
        }
        if (condition.has_is_new_process) {
            if (t_nodeCache.ageMs > condition.max_process_age_ms)
                return false;
        }
    }
    if (condition.has_dst_ip_reputation) {
        if (!isIpReputation(event.dst_ip, condition.dst_ip_reputation))
            return false;
    }

    return true;
}

bool PatternMatcher::matchProcessName(const std::string& processName, const std::vector<std::string>& patterns) const
{
    if (patterns.empty()) {
        return true;
    }

    for (const auto& pattern : patterns) {
        if (wildcardMatch(processName, pattern)) {
            return true;
        }
    }

    return false;
}

bool PatternMatcher::matchParentName(const SecurityEvent& event, const std::vector<std::string>& patterns) const
{
    const std::string& parentGuid = event.parent_guid_str;  // v11
    if (parentGuid.empty()) {
        return false;
    }

    const auto parentNode = nodeIndex.getNode(parentGuid);
    if (!parentNode.has_value()) {
        return false;
    }

    return matchProcessName(parentNode->name, patterns);
}

bool PatternMatcher::matchCommandLine(
    const std::string& cmdline,
    const std::vector<std::string>& patterns,
    bool matchAll) const
{
    if (patterns.empty()) {
        return true;
    }

    const std::string& lowerCmd = ToLowerArena(g_a1, cmdline);

    if (matchAll) {
        for (const auto& pattern : patterns) {
            const std::string& lowerPattern = ToLowerArena(g_a2, pattern);
            if (lowerCmd.find(lowerPattern) == std::string::npos) {
                return false;
            }
        }
        return true;
    }

    for (const auto& pattern : patterns) {
        const std::string& lowerPattern = ToLowerArena(g_a2, pattern);
        if (lowerCmd.find(lowerPattern) != std::string::npos) {
            return true;
        }
    }

    return false;
}

bool PatternMatcher::matchObject(const std::string& object, const std::vector<std::string>& patterns) const
{
    if (patterns.empty()) {
        return true;
    }

    const std::string& lowerObject = ToLowerArena(g_a1, object);

    for (const auto& pattern : patterns) {
        const std::string& lowerPattern = ToLowerArena(g_a2, pattern);
        if (lowerObject.find(lowerPattern) != std::string::npos) {
            return true;
        }
    }

    return false;
}

bool PatternMatcher::matchAttributes(
    const std::unordered_map<std::string, std::string>& actualAttributes,
    const std::unordered_map<std::string, std::string>& expectedAttributes) const
{
    if (expectedAttributes.empty()) {
        return true;
    }

    for (const auto& [key, expected] : expectedAttributes) {
        auto it = actualAttributes.find(key);
        if (it == actualAttributes.end()) {
            return false;
        }
        const std::string& actualLower = ToLowerArena(g_a1, it->second);
        const std::string& expectedLower = ToLowerArena(g_a2, expected);

        if (expectedLower == "*") {
            continue;
        }

        if (expectedLower.find('*') != std::string::npos) {
            if (!wildcardMatch(actualLower, expectedLower)) {
                return false;
            }
        }
        else if (actualLower.find(expectedLower) == std::string::npos) {
            return false;
        }
    }

    return true;
}

bool PatternMatcher::matchAggregationFilters(
    const SecurityEvent& event,
    const Scenario::Aggregation& aggregation) const
{
    if (!aggregation.process_names.empty()) {
        const std::string& processName = event.process_name_str;  // v11
        if (!matchProcessName(processName, aggregation.process_names)) {
            return false;
        }
    }

    const std::string objectBlob = BuildObjectBlob(event);

    if (!aggregation.object_contains.empty()) {
        if (!matchObject(objectBlob, aggregation.object_contains)) {
            return false;
        }
    }

    if (!aggregation.object_ends_with.empty()) {
        bool suffixMatch = false;
        for (const auto& suffix : aggregation.object_ends_with) {
            if (EndsWithInsensitive(objectBlob, suffix)) {
                suffixMatch = true;
                break;
            }
        }

        if (!suffixMatch) {
            return false;
        }
    }

    if (!matchAttributes(event.attributes, aggregation.attributes)) {
        return false;
    }
    

    return true;
}

std::vector<DetectionResult> PatternMatcher::detectSimpleConditions(const std::string& processGuid)
{
    const auto eventsPtr = copyEventsForProcess(processGuid);
    if (eventsPtr.empty()) { return {}; }

    std::vector<DetectionResult> results;

    for (const auto& scenario : scenarios) {
        auto result = evaluateSimpleScenario(scenario, processGuid, eventsPtr, true);
        if (result) {
            results.push_back(std::move(*result));
        }
    }

    return results;
}

std::vector<DetectionResult> PatternMatcher::detectSequences(const std::string& processGuid)
{
    const auto eventsPtr    = copyEventsForProcess(processGuid);
    if (eventsPtr.empty()) {
        return {};
    }

    std::vector<DetectionResult> results;

    for (const auto& scenario : scenarios) {
        auto result = evaluateSequenceScenario(scenario, processGuid, eventsPtr, true);
        if (result) {
            results.push_back(std::move(*result));
        }
    }

    return results;
}

std::vector<DetectionResult> PatternMatcher::detectAggregations(const std::string& processGuid)
{
    const auto eventsPtr = copyEventsForProcess(processGuid);
    if (eventsPtr.empty()) {
        return {};
    }

    std::vector<DetectionResult> results;

    for (const auto& scenario : scenarios) {
        auto result = evaluateAggregationScenario(scenario, processGuid, eventsPtr, true);
        if (result) {
            results.push_back(std::move(*result));
        }
    }

    return results;
}

double PatternMatcher::calculateScore(const Scenario& scenario, const std::vector<SecurityEvent>& events) const
{
    double score = scenario.base_score;

    if (!events.empty()) {
        const auto& lastEvent = events.back();
        const std::string& guid = lastEvent.process_guid_str;  // v11

        const auto node = nodeIndex.getNode(guid);
        if (node.has_value()) {
            uint64_t age = 0;
            if (lastEvent.timestamp_ms > node->firstSeen) {
                age = lastEvent.timestamp_ms - node->firstSeen;
            }

            if (age < 1000) {
                score *= 0.73;
            }
        }

        const bool strongSignal =
            nodeIndex.hasTag(guid, "suspicious_parent") ||
            nodeIndex.hasTag(guid, "hollow_candidate") ||
            nodeIndex.hasTag(guid, "accesses_lsass") ||
            nodeIndex.hasTag(guid, "accesses_winlogon") ||
            nodeIndex.hasTag(guid, "high_process_access");

        const bool mediumSignal =
            nodeIndex.hasTag(guid, "persistence_registry") ||
            nodeIndex.hasTag(guid, "masquerading") ||
            nodeIndex.hasTag(guid, "loads_unsigned_module") ||
            nodeIndex.hasTag(guid, "loads_user_space_module") ||
            nodeIndex.hasTag(guid, "writes_executable") ||
            nodeIndex.hasTag(guid, "writes_to_sensitive_path") ||
            nodeIndex.hasTag(guid, "writes_ransomware_extension") ||
            nodeIndex.hasTag(guid, "reads_sensitive_file") ||
            nodeIndex.hasTag(guid, "deletes_file") ||
            nodeIndex.hasTag(guid, "deletes_logs") ||
            nodeIndex.hasTag(guid, "suspicious_start_time") ||
            nodeIndex.hasTag(guid, "lateral_movement_candidate") ||
            nodeIndex.hasTag(guid, "ppid_spoofed") ||
            nodeIndex.hasTag(guid, "suspicious_ip");

        if (strongSignal) {
            score *= 1.20;
        }
        else if (mediumSignal) {
            score *= 1.10;
        }

        if (lastEvent.type == EventType::ProcessAccess) {
            const std::string& targetName = ToLowerArena(g_a1, lastEvent.target_process_name_str);
            if (targetName.find("lsass") != std::string::npos ||
                targetName.find("winlogon") != std::string::npos) {
                score *= 1.15;
            }
        }
    }

    if (scenario.severity == "CRITICAL") {
        score *= 1.25;
    }
    else if (scenario.severity == "HIGH") {
        score *= 1.10;
    }
    else if (scenario.severity == "LOW") {
        score *= 0.70;
    }

    return std::min(1.0, std::max(0.0, score));
}

std::string PatternMatcher::generateDescription(
    const Scenario& scenario,
    const std::vector<SecurityEvent>& events) const
{
    std::string description = scenario.description;

    if (events.empty()) {
        return description;
    }

    const auto& event = events.back();
    description += " | Process: " + event.process_name_str;  // v11

    switch (event.type) {
    case EventType::NetworkConnect:
    case EventType::NetworkTraffic:
        description += " | Destination: " + event.dst_ip + ":" + std::to_string(event.dst_port);
        break;

    case EventType::FileCreate:
    case EventType::FileRead:
    case EventType::FileWrite:
    case EventType::FileDelete:
    case EventType::ModuleLoad: {
        const std::string path = GetPrimaryObjectPath(event);
        if (!path.empty()) {
            description += " | Object: " + path;
        }
        break;
    }

    case EventType::RegistryCreate:
    case EventType::RegistrySetValue:
    case EventType::RegistryDelete:
    case EventType::RegistryRename: {
        const std::string key = GetPrimaryObjectPath(event);
        if (!key.empty()) {
            description += " | Registry: " + key;
        }
        break;
    }

    case EventType::ProcessAccess:
        description += " | Target: " + event.target_process_name_str;  // v11
        if (event.target_pid != 0) {
            description += " (PID " + std::to_string(event.target_pid) + ")";
        }
        break;

    case EventType::ProcessCreate:
        if (!event.command_line.empty()) {
            description += " | Cmd: " + event.command_line_str;  // v11
        }
        break;

    default: {
        const std::string object = GetPrimaryObjectPath(event);
        if (!object.empty()) {
            description += " | Details: " + object;
        }
        break;
    }
    }

    return description;
}

void PatternMatcher::updateProcessWindow(const std::shared_ptr<const SecurityEvent>& eventPtr)
{
    const SecurityEvent& event = *eventPtr;

    if (event.process_guid.empty() || event.timestamp_ms == 0) return;

    const std::string& processGuid = event.process_guid_str;

    {
        std::shared_lock<std::shared_mutex> lock(processWindowsMutex);
        auto it = processWindows.find(processGuid);
        if (it != processWindows.end() && it->second) {
            it->second->addEvent(eventPtr);  
            it->second->trimToSize(maxEventsPerProcess);
            return;
        }
    }

    {
        std::unique_lock<std::shared_mutex> lock(processWindowsMutex);
        auto it = processWindows.find(processGuid);
        if (it != processWindows.end() && it->second) {
            it->second->addEvent(eventPtr);
            it->second->trimToSize(maxEventsPerProcess);
            return;
        }
        auto& window = processWindows[processGuid];
        if (!window) {
            window = std::make_unique<ProcessEventWindow>();
        }
        window->addEvent(eventPtr);
        window->trimToSize(maxEventsPerProcess);
    }
}

void PatternMatcher::cleanupOldEvents(uint64_t currentTime)
{
    static constexpr uint64_t MAX_AGE_MS = 20ULL * 60ULL * 1000ULL;
    const uint64_t cutoffTime = (currentTime > MAX_AGE_MS) ? (currentTime - MAX_AGE_MS) : 0;

    std::vector<std::string> processesToRemove;

    {
        std::shared_lock<std::shared_mutex> lock(processWindowsMutex);

        for (const auto& [guid, window] : processWindows) {
            if (!window) {
                continue;
            }

            window->trimEvents(cutoffTime);

            const uint64_t lastSeen = window->getLastSeen();
            if (window->size() == 0 &&
                currentTime > lastSeen &&
                (currentTime - lastSeen) > MAX_AGE_MS) {
                processesToRemove.push_back(guid);
            }
        }
    }

    if (!processesToRemove.empty()) {
        std::unique_lock<std::shared_mutex> lock(processWindowsMutex);

        for (const auto& guid : processesToRemove) {
            auto it = processWindows.find(guid);
            if (it != processWindows.end() &&
                it->second &&
                it->second->size() == 0) {
                processWindows.erase(it);
            }
        }
    }
}

std::vector<std::shared_ptr<const SecurityEvent>> PatternMatcher::copyEventsForProcess(const std::string& processGuid) const
{
    if (processGuid.empty()) {
        return {};
    }

    std::shared_lock<std::shared_mutex> lock(processWindowsMutex);
    auto it = processWindows.find(processGuid);
    if (it == processWindows.end() || !it->second) {
        return {};
    }

    if (it->second->stopping.load(std::memory_order_acquire)) {
        return {};
    }

    return it->second->getEventPointers();  
}
bool PatternMatcher::wildcardMatch(const std::string& text, const std::string& pattern) const
{
    if (pattern == "*") {
        return true;
    }

    std::shared_ptr<CompiledPattern> compiled;

    {
        std::shared_lock<std::shared_mutex> lock(regexMutex);
        auto it = compiledPatterns.find(pattern);
        if (it != compiledPatterns.end()) {
            compiled = it->second;
        }
    }

    if (!compiled) {
        auto candidate = std::make_shared<CompiledPattern>(WildcardToRegex(pattern));

        std::unique_lock<std::shared_mutex> lock(regexMutex);
        auto [it, _] = compiledPatterns.emplace(pattern, candidate);
        compiled = it->second;
    }

    return std::regex_match(text, compiled->regex);
}

std::vector<std::string> PatternMatcher::split(const std::string& s, char delimiter) const
{
    std::vector<std::string> tokens;
    std::string token;
    std::istringstream tokenStream(s);

    while (std::getline(tokenStream, token, delimiter)) {
        tokens.push_back(token);
    }

    return tokens;
}

bool PatternMatcher::isDuplicateDetection(
    const std::string& processGuid,
    const std::string& scenarioName,
    uint64_t timestamp)
{
    DetectionKey key{ processGuid, scenarioName };

    {
        std::shared_lock<std::shared_mutex> lock(detectionMutex);
        auto it = lastDetectionTime.find(key);
        if (it != lastDetectionTime.end() && timestamp >= it->second) {
            if ((timestamp - it->second) < 30000ULL) {
                return true;
            }
        }
    }

    {
        std::unique_lock<std::shared_mutex> lock(detectionMutex);
        lastDetectionTime[key] = timestamp;

        // V17 — cleanup only when map exceeds threshold, not every call
        if (lastDetectionTime.size() > 5000) {
            const uint64_t cutoff = (timestamp > 60000ULL) ? (timestamp - 60000ULL) : 0;
            for (auto it = lastDetectionTime.begin(); it != lastDetectionTime.end();) {
                if (it->second < cutoff) {
                    it = lastDetectionTime.erase(it);
                }
                else {
                    ++it;
                }
            }
        }
    }

    return false;
}

std::optional<DetectionResult> PatternMatcher::evaluateSimpleScenario(
    const Scenario& scenario,
    const std::string& processGuid,
    const std::vector<std::shared_ptr<const SecurityEvent>>& eventsPtr,
    bool applyDedup)
{
    if (scenario.conditions.empty() || !scenario.sequence.empty() || scenario.aggregation.has_value()) {
        return std::nullopt;
    }

    std::vector<SecurityEvent> matchingEvents;
    matchingEvents.reserve(scenario.conditions.size());

    for (const auto& condition : scenario.conditions) {
        bool conditionMatched = false;

        for (const auto& eventPtr : eventsPtr) {
            if (matchCondition(*eventPtr, condition)) {        // Dereference for matchCondition
                matchingEvents.push_back(*eventPtr);            // Still copy SecurityEvent (evidence storage)
                conditionMatched = true;
                break;
            }
        }

        if (!conditionMatched) {
            return std::nullopt;
        }
    }

    DetectionResult result;
    result.scenario_name = scenario.name;
    result.mitre_tactic = scenario.mitre_tactic;
    result.mitre_technique = scenario.mitre_technique;
    result.severity = scenario.severity;
    result.score = calculateScore(scenario, matchingEvents);
    result.timestamp = matchingEvents.back().timestamp_ms;
    result.matching_events = matchingEvents;
    result.process_guid = processGuid;
    result.description = generateDescription(scenario, matchingEvents);

    if (result.score < minScoreThreshold) {
        return std::nullopt;
    }

    if (applyDedup && isDuplicateDetection(processGuid, scenario.name, result.timestamp)) {
        return std::nullopt;
    }

    return result;
}

std::optional<DetectionResult> PatternMatcher::evaluateSequenceScenario(
    const Scenario& scenario,
    const std::string& processGuid,
    const std::vector<std::shared_ptr<const SecurityEvent>>& eventsPtr,
    bool applyDedup)
{
    if (scenario.sequence.empty()) return std::nullopt;

   
    std::string parentGuid;
    {
        auto nodeOpt = nodeIndex.getNode(processGuid);
        if (nodeOpt.has_value()) {
            const auto& incoming = graphStore.getEdgesTo(processGuid);
            for (const auto& edge : incoming) {
                if (edge.action == "CREATES_PROCESS") {
                    parentGuid = edge.from;
                    break;
                }
            }
        }
    }

    const auto& searchEvents = scenario.cross_process
        ? getProcessTreeEvents(processGuid)
        : eventsPtr;
    if (searchEvents.empty()) return std::nullopt;

    for (size_t start = 0; start < searchEvents.size(); ++start) {
        if (!matchCondition(*searchEvents[start], scenario.sequence[0]))
            continue;

        std::vector<SecurityEvent> matchingEvents;
        matchingEvents.push_back(*searchEvents[start]);
        std::string lastGuid = getGuidFromEvent(*searchEvents[start]);
        const uint64_t firstTimestamp = searchEvents[start]->timestamp_ms;
        size_t nextCondIdx = 1;

        for (size_t i = start + 1; i < searchEvents.size() && nextCondIdx < scenario.sequence.size(); ++i) {
            if (scenario.time_window_ms != 0 &&
                searchEvents[i]->timestamp_ms > firstTimestamp &&
                (searchEvents[i]->timestamp_ms - firstTimestamp) > scenario.time_window_ms)
                break;

            const auto& cond = scenario.sequence[nextCondIdx];
            if (!matchCondition(*searchEvents[i], cond)) continue;

            std::string currGuid = getGuidFromEvent(*searchEvents[i]);

            // Vérification du rôle
            if (cond.role == "parent") {
                if (parentGuid.empty() || currGuid != parentGuid) continue;
            }
            else if (cond.role == "child") {
                if (!graphStore.areConnectedBy(processGuid, currGuid, "CREATES_PROCESS")) continue;
            }
            else {
                // role vide ou "same" → même processus
                if (currGuid != processGuid) continue;
            }

            // Vérification du lien causal
            if (!cond.causal_link.empty()) {
                if (!graphStore.areConnectedBy(lastGuid, currGuid, cond.causal_link))
                    continue;
            }

            matchingEvents.push_back(*searchEvents[i]);
            lastGuid = currGuid;
            nextCondIdx++;
        }

        if (nextCondIdx == scenario.sequence.size()) {
            if (scenario.validator && !scenario.validator(matchingEvents)) continue;
            DetectionResult result;
            result.scenario_name = scenario.name;
            result.mitre_tactic = scenario.mitre_tactic;
            result.mitre_technique = scenario.mitre_technique;
            result.severity = scenario.severity;
            result.score = calculateScore(scenario, matchingEvents);
            result.timestamp = matchingEvents.back().timestamp_ms;
            result.matching_events = matchingEvents;
            result.process_guid = processGuid;
            result.description = generateDescription(scenario, matchingEvents);

            if (result.score < minScoreThreshold) continue;
            if (applyDedup && isDuplicateDetection(processGuid, scenario.name, result.timestamp)) continue;

            return result;
        }
    }
    return std::nullopt;
}

std::optional<DetectionResult> PatternMatcher::evaluateAggregationScenario(
    const Scenario& scenario,
    const std::string& processGuid,
    const std::vector<std::shared_ptr<const SecurityEvent>>& eventsPtr,
    bool applyDedup)
{
    if (!scenario.aggregation.has_value() || eventsPtr.empty()) {
        return std::nullopt;
    }

    const auto& aggregation = *scenario.aggregation;
    const uint64_t latestTimestamp = eventsPtr.back()->timestamp_ms;
    const uint64_t windowStart =
        (scenario.time_window_ms != 0 && latestTimestamp > scenario.time_window_ms)
        ? (latestTimestamp - scenario.time_window_ms)
        : 0;

    std::set<std::string> distinctValues;
    std::vector<SecurityEvent> matchingEvents;

    for (const auto& event : eventsPtr) {
        if (EventTypeToScenarioType(event->type) != aggregation.type) {
            continue;
        }

        if (scenario.time_window_ms != 0 && event->timestamp_ms < windowStart) {
            continue;
        }

        if (!matchAggregationFilters(*event, aggregation)) {
            continue;
        }

        const std::string key = ResolveAggregationKey(*event, aggregation.group_by);
        if (key.empty()) {
            continue;
        }

        distinctValues.insert(key);
        matchingEvents.push_back(*event);
    }

    if (matchingEvents.empty()) {
        return std::nullopt;
    }

    if (aggregation.distinct_count > 0) {
        if (distinctValues.size() < static_cast<size_t>(aggregation.distinct_count)) {
            return std::nullopt;
        }
    }
    else if (distinctValues.empty()) {
        return std::nullopt;
    }

    DetectionResult result;
    result.scenario_name = scenario.name;
    result.mitre_tactic = scenario.mitre_tactic;
    result.mitre_technique = scenario.mitre_technique;
    result.severity = scenario.severity;
    result.score = calculateScore(scenario, matchingEvents);
    result.timestamp = latestTimestamp;
    result.matching_events = matchingEvents;
    result.process_guid = processGuid;
    result.description = "Process observed " +
        std::to_string(distinctValues.size()) +
        " distinct values for aggregation " + aggregation.type;

    if (!aggregation.group_by.empty()) {
        result.description += " grouped by " + aggregation.group_by;
    }

    if (result.score < minScoreThreshold) {
        return std::nullopt;
    }

    if (applyDedup && isDuplicateDetection(processGuid, scenario.name, result.timestamp)) {
        return std::nullopt;
    }

    return result;
}