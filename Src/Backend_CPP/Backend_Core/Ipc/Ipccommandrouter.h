#pragma once

#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <filesystem>
#include <string>
#include <vector>
#include <mutex>
#include <algorithm>
#include <chrono>
#include <memory>
#include <ctime>
#include <cstdio>
#include <optional>
#include <deque>
#include <atomic>
#include <set>
#include "correlation/CorrelationEngine.h"
#include "ProcessTracker.h"
#include "StringUtils.h"
#include "FusionEngine/FusionEngine.h"
#include "ResponseEngine/ResponseEngine.h"
#include "correlation/PersistentStore.h"
#include <nlohmann/json.hpp>

using json = nlohmann::json;

class IpcCommandRouter
{
public:
    IpcCommandRouter(
        std::shared_ptr<CorrelationEngine> engine,
        ProcessTracker& tracker,
        std::deque<std::shared_ptr<const SecurityEvent>>& recentEvents,
        std::atomic<bool>* running,
        std::mutex& eventsMutex,
        std::deque<FusionAlert>& recentAlerts,
        std::mutex& alertsMutex,
        ResponseEngine* responseEngine)
        : m_engine(engine)
        , m_tracker(tracker)
        , m_recentEvents(recentEvents)
        , m_eventsMutex(eventsMutex)
        , m_recentAlerts(recentAlerts)
        , m_alertsMutex(alertsMutex)
        , m_running(running)
        , m_responseEngine(responseEngine)
    {
    }

    std::string handle(const std::string& requestJson)
    {
        json request;
        try {
            request = json::parse(requestJson);
        }
        catch (...) {
            return errEnvelope("invalid json");
        }

        if (!request.contains("cmd") || !request["cmd"].is_string()) {
            return errEnvelope("missing cmd");
        }

        const std::string cmd = request["cmd"].get<std::string>();

        try {
            if (cmd == "health")              return handleHealth();
            if (cmd == "shutdown") return handleShutdown();
            if (cmd == "get_recent_alerts")   return handleGetRecentAlerts(request);
            if (cmd == "get_graph_snapshot")   return handleGetGraphSnapshot();
            if (cmd == "get_graph_stats")      return handleGetGraphStats();
            if (cmd == "get_recent_events")    return handleGetRecentEvents(request);
            if (cmd == "get_process_tree")     return handleGetProcessTree(request);
            if (cmd == "get_recent_responses") return handleGetRecentResponses(request);
            if (cmd == "save_state")           return handleSaveState(request);
            if (cmd == "load_state")           return handleLoadState(request);
            if (cmd == "incremental_backup")   return handleIncrementalBackup(request);
            if (cmd == "restore_from_backup")  return handleRestoreFromBackup(request);

            return errEnvelope("unknown cmd: " + cmd);
        }
        catch (const std::exception& ex) {
            return errEnvelope(std::string("handler error: ") + ex.what());
        }
    }

private:
    std::shared_ptr<CorrelationEngine> m_engine;
    ProcessTracker& m_tracker;
    std::deque<std::shared_ptr<const SecurityEvent>>& m_recentEvents;  // V15
    std::mutex& m_eventsMutex;
    std::mutex& m_alertsMutex;
    std::deque<FusionAlert>& m_recentAlerts;
    std::atomic<bool>* m_running;
    ResponseEngine* m_responseEngine{ nullptr };
    // ==============================================================
    // health
    // ==============================================================
    std::string handleHealth()
    {
        CorrelationEngine::Stats st = m_engine->getStats();

        json data;
        data["status"] = "ok";
        data["eventsProcessed"] = st.totalEventsProcessed;
        data["alertsGenerated"] = st.totalAlertsGenerated;
        data["activeProcesses"] = st.activeProcesses;
        data["pendingEvents"] = st.pendingEvents;

        return okEnvelope(data);
    }


    // ==============================================================
    // get_recent_alerts
    // ==============================================================
    std::string handleGetRecentAlerts(const json& request)
    {

        int count = 50;
        if (request.contains("count") && request["count"].is_number_integer()) {
            count = request["count"].get<int>();
        }
        if (count < 1)    count = 1;
        if (count > 5000) count = 5000;
        //std::cout << "[IPC] m_recentAlerts size: " << m_recentAlerts.size() << std::endl;//temporary log to check if alerts are being added to m_recentAlerts
        // ========== UTILISER LES ALERTES FUSIONNÉES ==========
        std::vector<FusionAlert> snapshot;
        {
            std::lock_guard<std::mutex> lock(m_alertsMutex);
            snapshot.assign(m_recentAlerts.begin(), m_recentAlerts.end());  // deque → vector
        }

        // Trier par timestamp décroissant
        std::sort(snapshot.begin(), snapshot.end(),
            [](const FusionAlert& a, const FusionAlert& b) {
                return a.timestamp > b.timestamp;
            });

        if (static_cast<int>(snapshot.size()) > count) {
            snapshot.resize(static_cast<size_t>(count));
        }

        json arr = json::array();
        for (const auto& alert : snapshot) {
            arr.push_back(fusionAlertToJson(alert));
        }
        return okEnvelope(arr);
    }
    std::string handleShutdown()
    {
        std::cout << "[IPC] Shutdown demandé par le frontend" << std::endl;

        if (m_running) {
            m_running->store(false);
        }

        json data;
        data["message"] = "shutdown initiated";

        return okEnvelope(data);
    }
    static json fusionAlertToJson(const FusionAlert& a)
    {

        json j;
        j["id"] = a.id;
        j["ruleId"] = a.rule_id;
        j["ruleName"] = a.rule_name;
        j["description"] = a.description;
        j["severity"] = mapSeverity(a.severity);
        j["mitreTactic"] = a.mitre_tactic;
        j["mitreTechnique"] = a.mitre_technique;
        j["finalScore"] = a.final_score;
        j["ruleScore"] = a.rule_score;
        j["patternScore"] = a.pattern_score;
        j["mlScore"] = a.ml_score;
        j["timestamp"] = timestampToIso8601(a.timestamp);
        j["processGuid"] = a.process_guid;
        j["processName"] = "";
        for (const auto& ev : a.evidence) {
            if (!ev.process_name_str.empty()) {
                j["processName"] = ev.process_name_str;
                break;
            }
        }
        j["sources"] = a.sources;
        j["metrics"] = a.metrics;
        return j;
    }

    std::string handleGetRecentResponses(const json& request)
    {
        if (m_responseEngine == nullptr) {
            return okEnvelope(json::array());
        }

        size_t count = 50;
        if (request.contains("count") && request["count"].is_number_integer()) {
            const int requested = request["count"].get<int>();
            if (requested > 0) {
                count = static_cast<size_t>(requested);
            }
        }
        count = std::min<size_t>(count, 5000);

        json arr = json::array();
        const auto responses = m_responseEngine->getRecentActions(count);
        for (const auto& action : responses) {
            arr.push_back(responseActionToJson(action));
        }
        return okEnvelope(arr);
    }

    static json responseActionToJson(const ResponseAction& action)
    {
        json j;
        j["id"] = action.id;
        j["alertId"] = action.alert_id;
        j["triggerGuid"] = action.trigger_guid;
        j["selectedRootGuid"] = action.selected_root_guid;
        j["targetGuids"] = action.target_guids;
        j["targetPids"] = action.target_pids;
        j["strategy"] = action.strategy;
        j["message"] = action.message;
        j["finalScore"] = action.final_score;
        j["killChainProgression"] = action.kill_chain_progression;
        j["timestamp"] = timestampToIso8601(action.timestamp);
        j["dryRun"] = action.dry_run;
        j["success"] = action.success;
        return j;
    }
    // ==============================================================
//  PERSISTENCE
// ==============================================================

    std::string handleSaveState(const json& request)
    {
        if (!request.contains("filepath") || !request["filepath"].is_string())
            return errEnvelope("missing 'filepath' (string) for save_state");

        const std::string filepath = request["filepath"].get<std::string>();
        if (filepath.empty())
            return errEnvelope("'filepath' must not be empty");
        std::cout << "[IPC] save_state: filepath=" << filepath << std::endl;

        std::filesystem::create_directories(std::filesystem::path(filepath).parent_path());

        const bool ok = m_engine->saveState(filepath);
        std::cout << "[IPC] save_state: result=" << (ok ? "OK" : "FAIL") << std::endl;

        if (!ok)
            return errEnvelope("CorrelationEngine::saveState returned false");

        json data;
        data["filepath"] = filepath;
        data["graph_file"] = filepath + ".graph.bin";
        data["meta_file"] = filepath + ".meta.json";
        return okEnvelope(data);
    }

    std::string handleLoadState(const json& request)
    {
        if (!request.contains("filepath") || !request["filepath"].is_string())
            return errEnvelope("missing 'filepath' (string) for load_state");

        const std::string filepath = request["filepath"].get<std::string>();
        if (filepath.empty())
            return errEnvelope("'filepath' must not be empty");

        const bool ok = m_engine->loadState(filepath);
        if (!ok)
            return errEnvelope("CorrelationEngine::loadState returned false (file missing or corrupted?)");

        json data;
        data["filepath"] = filepath;
        return okEnvelope(data);
    }

    std::string handleIncrementalBackup(const json& request)
    {
        if (!request.contains("backup_path") || !request["backup_path"].is_string())
            return errEnvelope("missing 'backup_path' (string) for incremental_backup");
        if (!request.contains("since_timestamp") || !request["since_timestamp"].is_number_unsigned())
            return errEnvelope("missing 'since_timestamp' (uint64) for incremental_backup");

        const std::string backupPath = request["backup_path"].get<std::string>();
        const uint64_t    sinceTs = request["since_timestamp"].get<uint64_t>();
        if (backupPath.empty())
            return errEnvelope("'backup_path' must not be empty");

        try {
            PersistentStore store;
            store.incrementalBackup(
                sinceTs,
                backupPath,
                m_engine->getGraphStore(),
                m_engine->getNodeIndex());
        }
        catch (const std::exception& e) {
            return errEnvelope(std::string("incrementalBackup failed: ") + e.what());
        }

        json data;
        data["backup_path"] = backupPath;
        data["since_timestamp"] = sinceTs;
        return okEnvelope(data);
    }

    std::string handleRestoreFromBackup(const json& request)
    {
        if (!request.contains("backup_path") || !request["backup_path"].is_string())
            return errEnvelope("missing 'backup_path' (string) for restore_from_backup");
        if (!request.contains("timestamp") || !request["timestamp"].is_number_unsigned())
            return errEnvelope("missing 'timestamp' (uint64) for restore_from_backup");

        const std::string backupPath = request["backup_path"].get<std::string>();
        const uint64_t    ts = request["timestamp"].get<uint64_t>();
        if (backupPath.empty())
            return errEnvelope("'backup_path' must not be empty");

        try {
            PersistentStore store;
            store.restoreFromBackup(
                backupPath,
                ts,
                m_engine->getGraphStore(),
                m_engine->getNodeIndex());
        }
        catch (const std::exception& e) {
            return errEnvelope(std::string("restoreFromBackup failed: ") + e.what());
        }

        json data;
        data["backup_path"] = backupPath;
        data["timestamp"] = ts;
        return okEnvelope(data);
    }
    // ==============================================================
    // get_graph_snapshot
    // ==============================================================
    std::string handleGetGraphSnapshot()
    {
        const NodeIndex& idx = m_engine->getNodeIndex();
        const GraphStore& gs = m_engine->getGraphStore();

        static constexpr size_t MAX_NODES = 500;
        static constexpr size_t MAX_EDGES = 1000;

        std::vector<Node> allNodes = idx.getAllNodes();
        bool nodesTruncated = allNodes.size() > MAX_NODES;
        if (nodesTruncated) allNodes.resize(MAX_NODES);

        json nodesArr = json::array();
        for (const auto& n : allNodes) nodesArr.push_back(nodeToJson(n));

        std::vector<Edge> allEdges = gs.getAllEdges();
        bool edgesTruncated = allEdges.size() > MAX_EDGES;
        if (edgesTruncated) allEdges.resize(MAX_EDGES);

        json edgesArr = json::array();
        for (const auto& e : allEdges) edgesArr.push_back(edgeToJson(e));

        json data;
        data["nodes"] = nodesArr;
        data["edges"] = edgesArr;
        data["truncated"] = nodesTruncated || edgesTruncated;
        return okEnvelope(data);
    }
    // ==============================================================
    // get_graph_stats
    // ==============================================================
    std::string handleGetGraphStats()
    {
        const NodeIndex& idx = m_engine->getNodeIndex();
        const GraphStore& gs = m_engine->getGraphStore();
        CorrelationEngine::Stats est = m_engine->getStats();

     
        std::vector<FusionAlert> alerts;
        {
            std::lock_guard<std::mutex> lock(m_alertsMutex);
            alerts.assign(m_recentAlerts.begin(), m_recentAlerts.end());
        }

        /*std::vector<Node> procNodes = idx.findNodesByType(NodeType::PROCESS);
        std::vector<Node> netNodes = idx.findNodesByType(NodeType::NETWORK);
        std::vector<Node> fileNodes = idx.findNodesByType(NodeType::FILE);
        std::vector<Node> regNodes = idx.findNodesByType(NodeType::REGISTRY);*/
        int procCount = 0, netCount = 0, fileCount = 0, regCount = 0;
        int suspiciousProcesses = 0;
        std::vector<Node> procNodes, netNodes;
        procNodes.reserve(500);
        netNodes.reserve(200);

        std::vector<Node> allNodes = idx.getAllNodes();
        for (const auto& node : allNodes) {
            switch (node.type) {
            case NodeType::PROCESS:
                procCount++;
                procNodes.push_back(node);
                if (node.metrics.count("behavioral_score") &&
                    node.metrics.at("behavioral_score") >= 0.65)
                    suspiciousProcesses++;
                break;
            case NodeType::NETWORK:
                netCount++;
                netNodes.push_back(node);
                break;
            case NodeType::FILE:
                fileCount++;
                break;
            case NodeType::REGISTRY:
                regCount++;
                break;
            default: break;
            }
        }

        uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        uint64_t oneHourAgo = now - (60 * 60 * 1000);

        int alertsLastHour = 0;
        int unresolvedAlerts = 0;
        for (const auto& alert : alerts) {
            if (alert.timestamp >= oneHourAgo) {
                alertsLastHour++;
            }
            std::string sev = toUpper(alert.severity);
            if (sev == "HIGH" || sev == "CRITICAL") {
                unresolvedAlerts++;
            }
        }

        

        std::set<uint16_t> uniquePorts;
        static const std::set<uint16_t> STANDARD_PORTS = { 80, 443, 53, 22, 21, 25, 110, 143, 3389, 8080, 8443 };
        for (const auto& node : netNodes) {
            size_t colonPos = node.name.find(':');
            if (colonPos != std::string::npos) {
                try {
                    uint16_t port = static_cast<uint16_t>(std::stoi(node.name.substr(colonPos + 1)));
                    if (STANDARD_PORTS.find(port) == STANDARD_PORTS.end()) {
                        uniquePorts.insert(port);
                    }
                }
                catch (...) {}
            }
        }
        int unusualPorts = static_cast<int>(uniquePorts.size());
        int secScore = calculateSecurityScore(alerts);
        if (!alerts.empty()) {
            uint64_t latestAlertTs = 0;
            for (const auto& alert : alerts) {
                if (alert.timestamp > latestAlertTs)
                    latestAlertTs = alert.timestamp;
            }
            uint64_t ageMs = now - latestAlertTs;
            if (ageMs > 40000) {  // 40 secondes sans alerte
                int decaySteps = static_cast<int>(ageMs / 40000);
                secScore = std::max(0, secScore - (decaySteps * 5));
            }
        }
        else {
           
            secScore = std::max(0, secScore - 5);
        }
        std::string secStatus = getSecurityStatus(secScore);

        // 🔧 FIX : compter correctement par sévérité dans m_recentAlerts.
        int threatsBlocked = 0;     // tout ce qui est >= MEDIUM
        int criticalCount = 0;     // strictement CRITICAL
        int highCount = 0;     // strictement HIGH
        for (size_t i = 0; i < alerts.size(); i++) {
            std::string sev = toUpper(alerts[i].severity);
            if (sev == "CRITICAL") {
                criticalCount++;
                threatsBlocked++;
            }
            else if (sev == "HIGH") {
                highCount++;
                threatsBlocked++;
            }
            else if (sev == "MEDIUM") {
                threatsBlocked++;
            }
        }

        json data;
        data["totalNodes"] = static_cast<int>(idx.getNodeCount());
        data["totalEdges"] = static_cast<int>(gs.getTotalEdgeCount());
        data["processNodes"] = procCount;
        data["networkNodes"] = netCount;
        data["fileNodes"] = fileCount;
        data["registryNodes"] = regCount;
        data["eventsProcessed"] = static_cast<int>(est.totalEventsProcessed);

        //  alertsGenerated = nombre d'alertes RÉELLEMENT présentes
        //    dans m_recentAlerts (= ce que la UI affiche en bas).
        //    Avant : utilisait est.totalAlertsGenerated qui n'est jamais
        //    incrémenté (compteur du CorrelationEngine, mais nos alertes
        //    viennent du FusionEngine).
        data["alertsGenerated"] = static_cast<int>(alerts.size());

        data["securityScore"] = secScore;
        data["securityStatus"] = secStatus;
        data["threatsBlockedToday"] = threatsBlocked;
        data["lastUpdated"] = nowIso8601();

        // 🔧 FIX : activeAlerts = total des alertes actuelles, pas
        //    seulement les "menaces" (sinon doublon avec criticalThreats).
        data["activeAlerts"] = static_cast<int>(alerts.size());

        // 🔧 FIX : criticalThreats = STRICTEMENT critical + high.
        //    Avant : c'était threatsBlocked qui inclut aussi MEDIUM,
        //    ce qui ne correspond pas au sens de "menace critique".
        data["criticalThreats"] = criticalCount + highCount;

        data["unresolvedAlerts"] = unresolvedAlerts;
        data["suspiciousProcesses"] = suspiciousProcesses;
        data["unusualPorts"] = unusualPorts;
        data["alertsLastHour"] = alertsLastHour;
        std::string response = okEnvelope(data);
      //  std::cout << "[IPC] Sending: " << response.substr(0, 200) << "..." << std::endl;
        return response;
    }

    // ==============================================================
    // get_recent_events
    // ==============================================================
    std::string handleGetRecentEvents(const json& request)
    {
        int count = 200;
        if (request.contains("count") && request["count"].is_number_integer()) {
            count = request["count"].get<int>();
        }
        if (count < 1)    count = 1;
        if (count > 5000) count = 5000;

        std::deque<std::shared_ptr<const SecurityEvent>> snapshot;
        {
            std::lock_guard<std::mutex> lock(m_eventsMutex);
            snapshot = m_recentEvents;
        }

        json arr = json::array();
        int take = count;
        if (take > static_cast<int>(snapshot.size())) {
            take = static_cast<int>(snapshot.size());
        }
        for (int i = 0; i < take; i++) {
            size_t pos = snapshot.size() - 1 - static_cast<size_t>(i);
            arr.push_back(eventToJson(*snapshot[pos]));  
        }
        return okEnvelope(arr);
    }

    // ==============================================================
    // get_process_tree
    // ==============================================================
    std::string handleGetProcessTree(const json& request)
    {
        std::string rootGuid;
        if (request.contains("root_guid") && request["root_guid"].is_string()) {
            rootGuid = request["root_guid"].get<std::string>();
        }
        if (rootGuid.empty()) {
            return errEnvelope("missing root_guid");
        }

        int maxDepth = 10;
        if (request.contains("max_depth") && request["max_depth"].is_number_integer()) {
            maxDepth = request["max_depth"].get<int>();
        }
        if (maxDepth < 1)  maxDepth = 1;
        if (maxDepth > 50) maxDepth = 50;

        json tree = buildProcessTreeJson(rootGuid, maxDepth, 0);
        return okEnvelope(tree);
    }

    // ==============================================================
    // Serialisation JSON  (camelCase = C# models)
    // ==============================================================

    static json alertToJson(const Alert& a)
    {
        json j;
        j["id"] = a.id;
        j["ruleName"] = a.rule_name;
        j["description"] = a.description;
        j["severity"] = mapSeverity(a.severity);
        j["mitreTactic"] = a.mitre_tactic;
        j["mitreTechnique"] = a.mitre_technique;
        j["score"] = a.score;
        j["timestamp"] = timestampToIso8601(a.timestamp);
        j["processGuid"] = a.process_guid;
        j["tags"] = a.tags;
        return j;
    }

    static json nodeToJson(const Node& n)
    {
        std::string typeStr;
        switch (n.type) {
        case NodeType::PROCESS:  typeStr = "Process";  break;
        case NodeType::NETWORK:  typeStr = "Network";  break;
        case NodeType::FILE:     typeStr = "File";     break;
        case NodeType::REGISTRY: typeStr = "Registry"; break;
        default:                 typeStr = "Unknown";  break;
        }

        json j;
        j["id"] = n.id;
        j["type"] = typeStr;
        j["name"] = n.name;
        auto pidIt = n.metrics.find("pid");
        j["pid"] = (pidIt != n.metrics.end()) ? static_cast<int>(pidIt->second) : 0;
        j["process_guid"] = n.process_guid;
        j["metrics"] = n.metrics;
        j["firstSeen"] = timestampToIso8601(n.firstSeen);
        j["lastSeen"] = timestampToIso8601(n.lastSeen);
        if (!n.tags.empty()) {
            j["tags"] = n.tags;
        }
        return j;
    }

    static json edgeToJson(const Edge& e)
    {
        json j;
        j["from"] = e.from;
        j["to"] = e.to;
        j["action"] = e.action;
        j["timestamp"] = timestampToIso8601(e.timestamp);
        j["confidence"] = e.confidence;
        return j;
    }

    static std::string eventTypeToString(EventType type) {
        switch (type) {
        case EventType::ProcessCreate: return "ProcessCreate";
        case EventType::ProcessTerminate: return "ProcessTerminate";
        case EventType::ProcessAccess: return "ProcessAccess";
        case EventType::ModuleLoad: return "ModuleLoad";
        case EventType::NetworkConnect: return "NetworkConnect";
        case EventType::NetworkTraffic: return "NetworkTraffic";
        case EventType::FileCreate: return "FileCreate";
        case EventType::FileRead: return "FileRead";
        case EventType::FileWrite: return "FileWrite";
        case EventType::FileDelete: return "FileDelete";
        case EventType::RegistryCreate: return "RegistryCreate";
        case EventType::RegistrySetValue: return "RegistrySetValue";
        case EventType::RegistryDelete: return "RegistryDelete";
        case EventType::RegistryRename: return "RegistryRename";

        case EventType::PrivilegeChange: return "PrivilegeChange";
        case EventType::GenericObjectOperation: return "GenericObjectOperation";
        default: return "Unknown";
        }
    }

    static std::string eventSourceToString(EventSource source) {
        switch (source) {
        case EventSource::SYSMON: return "SYSMON";
        case EventSource::ETW: return "KERNEL";
        case EventSource::WMI: return "WMI";
        default: return "UNKNOWN";
        }
    }
    static json eventToJson(const SecurityEvent& ev)
    {
        json j;
        j["source"] = eventSourceToString(ev.source);
        j["type"] = eventTypeToString(ev.type);
        j["timestampMs"] = ev.timestamp_ms;
        j["pid"] = ev.pid;
        j["ppid"] = ev.ppid;
        j["processGuid"] = ev.process_guid_str;
        j["parentGuid"] = ev.parent_guid_str;
        j["processName"] = ev.process_name_str;
        j["parentProcessName"] = ev.parent_process_name_str;
        j["commandLine"] = ev.command_line_str;
        j["imagePath"] = ev.image_path_str;
        j["user"] = wstringToString(ev.user);
        j["machineName"] = wstringToString(ev.machine_name);
        j["srcIp"] = ev.src_ip;
        j["dstIp"] = ev.dst_ip;
        j["dstPort"] = ev.dst_port;
        j["details"] = ev.details_str;
        j["attributes"] = ev.attributes;
        return j;
    }

    // ==============================================================
    // Arbre de processus (recursif)
    // ==============================================================

    json buildProcessTreeJson(
        const std::string& guid,
        int maxDepth,
        int currentDepth)
    {
        json tree;

        if (currentDepth > maxDepth || guid.empty()) {
            return tree;
        }

        const NodeIndex& idx = m_engine->getNodeIndex();
        auto nodeOpt = idx.getNode(guid);  // v13 — single lookup

        std::string processName = nodeOpt.has_value() ? nodeOpt->name : "unknown";
        int pidValue = 0;
        std::vector<std::string> tags;

        if (nodeOpt.has_value()) {
            auto pidIt = nodeOpt->metrics.find("pid");
            if (pidIt != nodeOpt->metrics.end())
                pidValue = static_cast<int>(pidIt->second);
            tags = idx.getTags(guid);
        }

        std::vector<Edge> edges = m_engine->getGraphStore().getEdgesFrom(guid);
        json children = json::array();

        for (size_t i = 0; i < edges.size(); i++) {
            if (edges[i].action == "SPAWNS" || edges[i].action == "CREATES") {
                json childTree = buildProcessTreeJson(
                    edges[i].to, maxDepth, currentDepth + 1);
                if (!childTree.is_null() && !childTree.empty()) {
                    children.push_back(childTree);
                }
            }
        }
        tree["processGuid"] = guid;
        tree["processName"] = processName;
        tree["pid"] = pidValue;

        tree["depth"] = currentDepth;
        tree["children"] = children;

        if (!tags.empty()) {
            tree["tags"] = tags;
        }

        if (currentDepth > 0) {
            std::vector<Edge> parentEdges =
                m_engine->getGraphStore().getEdgesTo(guid);
            for (size_t i = 0; i < parentEdges.size(); i++) {
                if (parentEdges[i].action == "SPAWNS" ||
                    parentEdges[i].action == "CREATES") {
                    tree["parentGuid"] = parentEdges[i].from;
                    break;
                }
            }
        }

        return tree;
    }

    // ==============================================================
    // Helpers
    // ==============================================================

    static int calculateSecurityScore(const std::vector<Alert>& alerts)
    {
        int score = 0;
        for (size_t i = 0; i < alerts.size(); i++) {
            std::string sev = toUpper(alerts[i].severity);
            if (sev == "CRITICAL")      score += 15;
            else if (sev == "HIGH")     score += 8;
            else if (sev == "MEDIUM")   score += 3;
            else if (sev == "LOW")      score += 1;
        }
        if (score > 100) score = 100;
        return score;
    }

    // 🔧 Surcharge pour FusionAlert (utilisée par handleGetGraphStats).
    static int calculateSecurityScore(const std::vector<FusionAlert>& alerts)
    {
        int score = 0;
        for (size_t i = 0; i < alerts.size(); i++) {
            std::string sev = toUpper(alerts[i].severity);
            if (sev == "CRITICAL")      score += 15;
            else if (sev == "HIGH")     score += 8;
            else if (sev == "MEDIUM")   score += 3;
            else if (sev == "LOW")      score += 1;
        }
        if (score > 100) score = 100;
        return score;
    }

    static std::string getSecurityStatus(int score)
    {
        if (score >= 80) return "Critical";
        if (score >= 50) return "High";
        if (score >= 20) return "Medium";
        return "Low";
    }

    static std::string mapSeverity(const std::string& severity)
    {
        std::string upper = toUpper(severity);
        if (upper == "CRITICAL") return "Critical";
        if (upper == "HIGH")     return "High";
        if (upper == "MEDIUM")   return "Medium";
        if (upper == "LOW")      return "Low";
        return severity;
    }

    static std::string toUpper(const std::string& s)
    {
        std::string result = s;
        for (size_t i = 0; i < result.size(); i++) {
            if (result[i] >= 'a' && result[i] <= 'z') {
                result[i] = static_cast<char>(result[i] - 'a' + 'A');
            }
        }
        return result;
    }

    static std::string timestampToIso8601(uint64_t epochMs)
    {
        if (epochMs == 0) return "";

        time_t seconds = static_cast<time_t>(epochMs / 1000);
        int millis = static_cast<int>(epochMs % 1000);

        struct tm tm_buf;
        memset(&tm_buf, 0, sizeof(tm_buf));
        gmtime_s(&tm_buf, &seconds);

        char buf[64];
        strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S", &tm_buf);

        char result[80];
        _snprintf_s(result, sizeof(result), _TRUNCATE,
            "%s.%03dZ", buf, millis);
        return std::string(result);
    }

    static std::string nowIso8601()
    {
        auto now = std::chrono::system_clock::now();
        uint64_t ms = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                now.time_since_epoch()).count());
        return timestampToIso8601(ms);
    }

    static std::string okEnvelope(const json& data)
    {
        json envelope;
        envelope["ok"] = true;
        envelope["data"] = data;
        return envelope.dump();
    }

    static std::string errEnvelope(const std::string& error)
    {
        json envelope;
        envelope["ok"] = false;
        envelope["error"] = error;
        return envelope.dump();
    }
};
