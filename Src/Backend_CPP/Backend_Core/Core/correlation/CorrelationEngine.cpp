#define NOMINMAX
#include "CorrelationEngine.h"
#include <algorithm>
#include <iomanip>
#include <sstream>
#include <fstream>
#include <codecvt>
#include <nlohmann/json.hpp>
#include "StringUtils.h"
#include "PersistentStore.h"

#include <iostream>
#include <random>
#include <shared_mutex>
#include <unordered_set>
#include <thread>
#include <chrono>
#include <filesystem>


using json = nlohmann::json;
static constexpr uint64_t ONE_WEEK_MS = 7ULL * 24ULL * 3600ULL * 1000ULL;
PersistentStore store;



// ========== CONSTRUCTEUR / DESTRUCTEUR ==========

CorrelationEngine::CorrelationEngine()
    : linker(graphStore, nodeIndex, tracker)
    , matcher(graphStore, nodeIndex)
    , window(1200)
    , minAlertScore(0.5)
    , running(true)
{
    startTime = std::chrono::steady_clock::now();

    std::cout << "[CorrelationEngine] Démarrage en mode synchrone" << std::endl;

    maintenanceThread = std::thread([this] {
        while (running.load(std::memory_order_acquire)) {
            for (uint64_t waited = 0;
                waited < AUTO_CLEANUP_INTERVAL_MS && running.load(std::memory_order_acquire);
                waited += 1000ULL) {
                std::this_thread::sleep_for(std::chrono::seconds(1));

                if (waited % 30000 == 0) {
                    uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::system_clock::now().time_since_epoch()).count();
                    window.cleanup(now);
                }
            }

            if (!running.load(std::memory_order_acquire)) break;

            try {
                cleanupOldData(10ULL * 60ULL * 1000ULL);
            }
            catch (const std::exception& e) {
                std::cerr << "[CorrelationEngine] Smart cleanup error: " << e.what() << std::endl;
            }
            catch (...) {
                std::cerr << "[CorrelationEngine] Smart cleanup unknown error" << std::endl;
            }
        }
        });
}


CorrelationEngine::~CorrelationEngine()
{
    running.store(false, std::memory_order_release);

    if (maintenanceThread.joinable()) {
        maintenanceThread.join();
    }

    {
        std::unique_lock<std::shared_mutex> globalLock(m_globalMutex);
        Alert al;
        while (pendingAlerts.try_dequeue(al)) {}
        matcher.clearAll();
    }
}



void CorrelationEngine::processEventDirect(const SecurityEvent& event)
{
    auto ptr = std::make_shared<SecurityEvent>(event);
    processEventInternal(ptr);
}


// Traitement interne (worker threads) 
void CorrelationEngine::processEventInternal(const std::shared_ptr<const SecurityEvent>& eventPtr)
{
    const SecurityEvent& event = *eventPtr;
    std::shared_lock<std::shared_mutex> globalLock(m_globalMutex);
    auto start = std::chrono::high_resolution_clock::now();
    //const uint64_t eventTime = event.timestamp_ms;//offline
    const uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    try {
        window.addEvent(eventPtr);
        linker.linkEvent(event);
      
        auto detections = matcher.runDetectionForEvent(eventPtr);
        if (detections.empty()) return;
        
        const std::string& processGuid = event.process_guid_str;  // v11
        BehavioralFeatures features;
        bool hasFeatures = false;
        double precomputedKillChainProgression = 0.0;

        for (const auto& detection : detections) {
            precomputedKillChainProgression =
                std::max(precomputedKillChainProgression, detection.score);
        }
        const std::optional<double> killChainHint =
            precomputedKillChainProgression > 0.0
            ? std::make_optional(precomputedKillChainProgression)
            : std::nullopt;
       
        if (!processGuid.empty() && !detections.empty()) {
            features = getCachedFeatures(processGuid, now, killChainHint);
            hasFeatures = true;
        }

        size_t generatedAlerts = 0;
        for (const auto& detection : detections) {
            if (detection.scenario_name.empty()) {
                continue;
            }

            double combinedScore = detection.score;

            if (hasFeatures) {
                if (features.graph_centrality > 0.5) {
                    combinedScore += 0.08;
                }
                if (features.kill_chain_progression > 0.5) {
                    combinedScore += 0.12;
                }
                if (features.event_burst_score > 0.7) {
                    combinedScore += 0.08;
                }
                if (features.beaconing_score > 0.65) {
                    combinedScore += 0.06;
                }
                if (features.process_access_risk > 0.4) {
                    combinedScore += 0.05;
                }
                if (features.module_load_risk > 0.4) {
                    combinedScore += 0.08;
                }
                if (features.persistence_abuse_score > 0.35) {
                    combinedScore += 0.06;
                }
                if (features.file_destruction_score > 0.45) {
                    combinedScore += 0.1;
                }
                if (features.lolbin_activity_score > 0.4) {
                    combinedScore += 0.10;
                }
                if (features.cross_domain_activity_score > 0.5) {
                    combinedScore += 0.08;
                }
                if (features.registry_tampering_score > 0.5) {
                    combinedScore += 0.06;
                }
            }

            combinedScore = std::min(1.0, combinedScore);

            if (combinedScore < minAlertScore) {
                continue;
            }

            Alert alert = generateAlert(
                detection.scenario_name,
                detection.description,
                detection.severity,
                detection.mitre_tactic,
                detection.mitre_technique,
                combinedScore,
                processGuid,
                detection.matching_events
		
);

            alert.metrics["scenario_score"] = detection.score;
            alert.metrics["combined_score"] = combinedScore;

            if (!processGuid.empty()) {
                if (hasFeatures) {
                    enrichAlertWithProcessContext(alert, processGuid, features);
                }
                else {
                    auto processTags = nodeIndex.getTags(processGuid);
                    alert.tags.insert(alert.tags.end(), processTags.begin(), processTags.end());
                    std::sort(alert.tags.begin(), alert.tags.end());
                    alert.tags.erase(std::unique(alert.tags.begin(), alert.tags.end()), alert.tags.end());
                }
            }

            pendingAlerts.enqueue(alert);
            ++generatedAlerts;

            std::shared_lock<std::shared_mutex> callbacksLock(callbacksMutex);
            for (const auto& callback : alertCallbacks) {
                try {
                    callback(alert);
                }
                catch (...) {
                }
            }
        }

        auto end = std::chrono::high_resolution_clock::now();
        auto processingTime = std::chrono::duration_cast<std::chrono::microseconds>(end - start).count();
        updateStats(static_cast<uint64_t>(processingTime), generatedAlerts);
    }
    catch (const std::exception& e) {
        std::cerr << "[CorrelationEngine] Error: " << e.what() << std::endl;
    }
    catch (...) {
        std::cerr << "[CorrelationEngine] Unknown error" << std::endl;
    }
}


// ========== CONSOMMATION DES ALERTES ==========
std::vector<Alert> CorrelationEngine::consumeAlerts()
{
    std::vector<Alert> result;
    Alert alert;

    // Utiliser token pour optimiser la dequeue (moodycamel)
    moodycamel::ConsumerToken token(pendingAlerts);

    while (pendingAlerts.try_dequeue(token, alert)) {
        // On récupère alert et on stocke dans l'historique sous lock
        result.push_back(alert);

        {
            std::unique_lock<std::shared_mutex> alertsLock(alertsMutex);
            alerts.push_back(alert);

           
           // Keep only the most recent 2000 alerts regardless of TTL
            if (alerts.size() > 2000) {
                alerts.erase(alerts.begin(), alerts.begin() + (alerts.size() - 2000));
            }
        }
    }

    return result;
}


// ========== RÉCUPÉRATION DES ALERTES (API publiques) ==========
std::vector<Alert> CorrelationEngine::getAlerts() const
{
    // Note : méthode non-const volontairement (elle peut muter l'historique)
    std::unique_lock<std::shared_mutex> alertsLock(alertsMutex);

    // S'assurer que la file d'alertes est vidée dans l'historique
     // consumeAlerts gère son propre lock pour alerts
    // consumeAlerts a déjà ajouté drained dans 'alerts', donc on peut renvoyer tout l'historique
    return alerts;
}

std::vector<Alert> CorrelationEngine::getAlertsForProcess(const std::string& process_guid)const
{
    std::unique_lock<std::shared_mutex> alertsLock(alertsMutex);
    // S'assurer que la file est drainée vers l'historique
   

    std::vector<Alert> result;
    for (const auto& alert : alerts) {
        if (alert.process_guid == process_guid) {
            result.push_back(alert);
        }
    }

    std::sort(result.begin(), result.end(),
        [](const Alert& a, const Alert& b) { return a.score > b.score; });

    return result;
}

std::vector<Alert> CorrelationEngine::getAlertsInTimeRange(uint64_t start, uint64_t end)const
{
    std::unique_lock<std::shared_mutex> alertsLock(alertsMutex);
   

    std::vector<Alert> result;
    for (const auto& alert : alerts) {
        if (alert.timestamp >= start && alert.timestamp <= end) {
            result.push_back(alert);
        }
    }

    return result;
}

//  CALLBACKS 
void CorrelationEngine::setAlertCallback(AlertCallback callback)
{
    std::unique_lock<std::shared_mutex> cbLock(callbacksMutex);
    alertCallbacks.push_back(callback);
}

void CorrelationEngine::clearAlertCallbacks()
{
    std::unique_lock<std::shared_mutex> cbLock(callbacksMutex);
    alertCallbacks.clear();
}

// FEATURE CACHE (getCachedFeatures) 

// Accès aux features via cache : on garde logique précédente mais on améliore cleanup et verrouillage
BehavioralFeatures CorrelationEngine::getProcessFeatures(const std::string& process_guid) 
{
    std::shared_lock<std::shared_mutex> globalLock(m_globalMutex);

    uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();

    return getCachedFeatures(process_guid, now);
}




BehavioralFeatures CorrelationEngine::getCachedFeatures(
    const std::string& processGuid,
    uint64_t now,
    std::optional<double> precomputedKillChainProgression)//v9
{
    if (graphStore.shouldRefreshMaxDegree(now)) {
        graphStore.refreshMaxDegree();
    }

    return metricsCalculator.computeFeaturesMutable(
        processGuid,
        nodeIndex,
        graphStore,
        window,
        matcher,
        now,
        precomputedKillChainProgression);
}


std::unordered_set<std::string> CorrelationEngine::collectPinnedNodes(uint64_t now, uint64_t hotRetentionMs) const
{
    std::unordered_set<std::string> pinned;

    const uint64_t alertCutoff =
        (now > hotRetentionMs * 48ULL) ? (now - hotRetentionMs * 48ULL) : 0;
    const uint64_t recentProcessCutoff =
        (now > hotRetentionMs * 6ULL) ? (now - hotRetentionMs * 6ULL) : 0;

    {
        std::shared_lock<std::shared_mutex> alertsLock(alertsMutex);

        for (const auto& alert : alerts) {
            if (alert.timestamp >= alertCutoff && !alert.process_guid.empty()) {
                pinned.insert(alert.process_guid);
            }

            for (const auto& ev : alert.evidence) {

                const std::string& srcGuid = ev.process_guid_str;  // v11
                if (!srcGuid.empty()) {
                    pinned.insert(srcGuid);
                }

               
               
                const std::string& targetGuid = ev.target_process_guid_str;  // v11
                if (!targetGuid.empty()) {
                    pinned.insert(targetGuid);
                }
            }
        }
    }

    auto nodeIds = nodeIndex.getAllNodeIds();
    for (const auto& id : nodeIds) {
        auto node = nodeIndex.getNode(id);
        if (!node) {
            continue;
        }

        if (node->type == NodeType::PROCESS && node->lastSeen >= recentProcessCutoff) {
            pinned.insert(id);
        }

        auto metricIt = node->metrics.find("behavioral_score");
        if (metricIt != node->metrics.end() && metricIt->second >= 0.65) {
            pinned.insert(id);
        }

        auto hasTag = [&](const std::string& tag) {
            return std::find(node->tags.begin(), node->tags.end(), tag) != node->tags.end();
            };

        if (hasTag("suspicious_parent") ||
            hasTag("masquerading") ||
            hasTag("hollow_candidate") ||
            hasTag("accesses_lsass") ||
            hasTag("accesses_winlogon") ||
            hasTag("high_process_access") ||
            hasTag("persistence_registry") ||
            hasTag("loads_unsigned_module") ||
            hasTag("loads_user_space_module") ||
            hasTag("writes_executable") ||
            hasTag("reads_sensitive_file") ||
            hasTag("writes_ransomware_extension") ||
            hasTag("deletes_file") ||
            hasTag("deletes_logs") ||
            hasTag("suspicious_start_time") ||
            hasTag("lateral_movement_candidate") ||
             hasTag("ppid_spoofed") ||
            hasTag("suspicious_ip")) {
            pinned.insert(id);
        }
    }

    std::vector<std::string> frontier(pinned.begin(), pinned.end());

    for (int depth = 0; depth < 2 && !frontier.empty(); ++depth) {
        std::vector<std::string> nextFrontier;

        for (const auto& id : frontier) {
            const auto incoming = graphStore.getEdgesTo(id);
            for (const auto& edge : incoming) {
                if (edge.action == "CREATES_PROCESS") {
                    if (pinned.insert(edge.from).second) {
                        nextFrontier.push_back(edge.from);
                    }
                }
            }

            const auto outgoing = graphStore.getEdgesFrom(id);
            for (const auto& edge : outgoing) {
                if (edge.action == "CREATES_PROCESS") {
                    if (pinned.insert(edge.to).second) {
                        nextFrontier.push_back(edge.to);
                    }
                }
            }
        }

        frontier.swap(nextFrontier);
    }

    return pinned;
}

double CorrelationEngine::computeSuspicionScore(const BehavioralFeatures& features) const
{
    const double weightedSum =
        0.08 * features.graph_centrality +
        0.04 * features.betweenness_centrality +
        0.03 * features.clustering_coefficient +
        0.07 * features.event_burst_score +
        0.05 * features.periodicity_score +
        0.04 * features.time_anomaly_score +
        0.08 * features.beaconing_score +
        0.12 * features.kill_chain_progression +
        0.04 * features.file_entropy_change +
        0.05 * features.network_diversity +
        0.08 * features.registry_tampering_score +
        0.12 * features.process_access_risk +
        0.08 * features.module_load_risk +
        0.08 * features.file_destruction_score +
        0.10 * features.persistence_abuse_score +
        0.10 * features.lolbin_activity_score +
        0.08 * features.cross_domain_activity_score;

    static constexpr double TOTAL_WEIGHT =
        0.08 + 0.04 + 0.03 + 0.07 + 0.05 + 0.04 + 0.08 + 0.12 +
        0.04 + 0.05 + 0.08 + 0.12 + 0.08 + 0.08 + 0.10 + 0.10 + 0.08;

    return std::clamp(weightedSum / TOTAL_WEIGHT, 0.0, 1.0);
}

void CorrelationEngine::enrichAlertWithProcessContext(
    Alert& alert,
    const std::string& processGuid,
    const BehavioralFeatures& features) const
{
    alert.metrics["behavioral_score"] = computeSuspicionScore(features);
    alert.metrics["graph_centrality"] = features.graph_centrality;
    alert.metrics["kill_chain_progression"] = features.kill_chain_progression;
    alert.metrics["event_burst_score"] = features.event_burst_score;
    alert.metrics["beaconing_score"] = features.beaconing_score;
    alert.metrics["registry_tampering_score"] = features.registry_tampering_score;
    alert.metrics["process_access_risk"] = features.process_access_risk;
    alert.metrics["module_load_risk"] = features.module_load_risk;
    alert.metrics["file_destruction_score"] = features.file_destruction_score;
    alert.metrics["persistence_abuse_score"] = features.persistence_abuse_score;
    alert.metrics["lolbin_activity_score"] = features.lolbin_activity_score;
    alert.metrics["cross_domain_activity_score"] = features.cross_domain_activity_score;
    alert.metrics["network_diversity"] = features.network_diversity;

    auto processTags = nodeIndex.getTags(processGuid);
    alert.tags.insert(alert.tags.end(), processTags.begin(), processTags.end());

    std::sort(alert.tags.begin(), alert.tags.end());
    alert.tags.erase(std::unique(alert.tags.begin(), alert.tags.end()), alert.tags.end());
}


// ========== UTILITAIRES ANALYTIQUES ==========

std::vector<std::string> CorrelationEngine::getSuspiciousProcesses(double threshold)
{
    std::shared_lock<std::shared_mutex> globalLock(m_globalMutex);

    std::vector<std::pair<std::string, double>> ranked;
    auto nodeIds = nodeIndex.getAllNodeIds();

    const uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();

    for (const auto& nodeId : nodeIds) {
        auto node = nodeIndex.getNode(nodeId);
        if (!node || node->type != NodeType::PROCESS) {
            continue;
        }

        auto features = getCachedFeatures(nodeId, now);
        double suspicion = computeSuspicionScore(features);

        if (nodeIndex.hasTag(nodeId, "suspicious_parent") ||
         
            nodeIndex.hasTag(nodeId, "masquerading") ||
            nodeIndex.hasTag(nodeId, "hollow_candidate") ||
            nodeIndex.hasTag(nodeId, "accesses_lsass") ||
            nodeIndex.hasTag(nodeId, "accesses_winlogon") ||
            nodeIndex.hasTag(nodeId, "high_process_access")) {
            suspicion = std::min(1.0, suspicion + 0.08);
        }

        if (nodeIndex.hasTag(nodeId, "persistence_registry") ||
            nodeIndex.hasTag(nodeId, "loads_unsigned_module") ||
            nodeIndex.hasTag(nodeId, "loads_user_space_module") ||
            nodeIndex.hasTag(nodeId, "writes_executable") ||
            nodeIndex.hasTag(nodeId, "reads_sensitive_file") ||
            nodeIndex.hasTag(nodeId, "deletes_logs") ||
            nodeIndex.hasTag(nodeId, "suspicious_start_time") ||
            nodeIndex.hasTag(nodeId, "lateral_movement_candidate") ||
            nodeIndex.hasTag(nodeId, "ppid_spoofed") ||
            nodeIndex.hasTag(nodeId, "suspicious_ip")) {
            suspicion = std::min(1.0, suspicion + 0.04);
        }

        if (suspicion >= threshold) {
            ranked.emplace_back(nodeId, suspicion);
        }
    }

    std::sort(
        ranked.begin(),
        ranked.end(),
        [](const auto& a, const auto& b) {
            return a.second > b.second;
        });

    std::vector<std::string> suspicious;
    suspicious.reserve(ranked.size());

    for (const auto& [guid, _] : ranked) {
        suspicious.push_back(guid);
    }

    return suspicious;
}


// ========== PROCESS TREE (réécriture) ==========
//
// Ancienne approche appelait graphQuery.findPaths(root, "", ...)
// -> échouait car findPaths attend une cible non vide.
// Ici on réalise une BFS descendante spécifiquement pour construire un "process tree" à partir de root.
// On utilise getEdgesFromRef pour éviter copies des vecteurs d'arêtes.
//
GraphQuery::Path CorrelationEngine::getProcessTree(const std::string& root_guid, int max_depth) const
{
    std::shared_lock<std::shared_mutex> globalLock(m_globalMutex);

    GraphQuery::Path resultPath;

    if (root_guid.empty()) return resultPath;

    // BFS descendant stockant parent info pour reconstruction
    std::queue<std::string> q;
    std::unordered_map<std::string, std::string> parent; // child -> parent
    std::unordered_map<std::string, int> depth; // depth per node

    q.push(root_guid);
    parent[root_guid] = "";
    depth[root_guid] = 0;

    while (!q.empty()) {
        auto cur = q.front(); q.pop();
        int curDepth = depth[cur];
        if (curDepth >= max_depth) continue;

       
        const auto& edges = graphStore.getEdgesFrom(cur);
        for (const auto& e : edges) {
            // On ne suit que les arêtes de type CREATES_PROCESS pour l'arbre des processus
            if (e.action != "CREATES_PROCESS") continue;

            if (parent.find(e.to) == parent.end()) { // non visité
                parent[e.to] = cur;
                depth[e.to] = curDepth + 1;
                q.push(e.to);
            }
        }
    }

    // Reconstruire un "chemin" du root au noeud le plus profond découvert (exemple simple)
    std::string deepest = root_guid;
    int maxFoundDepth = 0;
    for (const auto& [node, d] : depth) {
        if (d > maxFoundDepth) {
            maxFoundDepth = d;
            deepest = node;
        }
    }

    // Remonter de deepest à root
    std::vector<std::string> chain;
    std::string cur = deepest;
    while (!cur.empty()) {
        chain.push_back(cur);
        cur = parent[cur];
    }
    std::reverse(chain.begin(), chain.end());

    // Construire GraphQuery::Path résultat minimal : nodes + edges + confidence (approx)
    for (const auto& id : chain) {
        auto n = nodeIndex.getNode(id);
        if (n) resultPath.nodes.push_back(*n);
    }

    // Remplir edges list en interrogeant GraphStore pour chaque paire successive (on prend la dernière edge)
    for (size_t i = 0; i + 1 < chain.size(); ++i) {
        const auto& from = chain[i];
        const auto& to = chain[i + 1];

        const auto& edgesBetween = graphStore.getEdgesBetween(from, to);
        if (!edgesBetween.empty()) {
            // Prendre la plus récente
            resultPath.edges.push_back(edgesBetween.front());
        }
    }

    // Confidence approximative selon profondeur et recence
    uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    resultPath.confidence = calculatePathConfidence(resultPath, now);

    return resultPath;
}

// ========== GET PROCESS ANCESTRY  ==========
AncestryInfo CorrelationEngine::getProcessAncestry(const std::string& process_guid) const
{
    std::shared_lock<std::shared_mutex> globalLock(m_globalMutex);
    AncestryInfo result;

    std::set<std::string> suspicious_processes = {
        "powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe",
        "mshta.exe", "regsvr32.exe", "rundll32.exe", "schtasks.exe",
        "wmic.exe", "certutil.exe", "bitsadmin.exe", "powershell_ise.exe",
        "pwsh.exe", "python.exe", "perl.exe", "ruby.exe"
    };

    std::string current = process_guid;
    double rep_product = 1.0;
    result.depth = 0;
    result.has_suspicious_ancestor = false;

    const int MAX_DEPTH = 50;

    while (!current.empty() && result.depth < MAX_DEPTH) {
        auto node = nodeIndex.getNode(current);
        if (!node) break;

        result.lineage.push_back(current);

        std::string proc_name = node->name;
        std::transform(proc_name.begin(), proc_name.end(), proc_name.begin(), ::tolower);

        if (suspicious_processes.find(proc_name) != suspicious_processes.end()) {
            result.has_suspicious_ancestor = true;
        }

        auto rep = nodeIndex.getMetric(current, "behavioral_score");
        if (rep) {
            rep_product *= *rep;
        }

        // Utiliser getEdgesTo v9
        const auto& incoming = graphStore.getEdgesTo(current);
        std::string parentGuid;
        for (const auto& edge : incoming) {
            if (edge.action == "CREATES_PROCESS") {
                parentGuid = edge.from;
                break;
            }
        }

        
        if (parentGuid.empty()) {
            const auto& fromEdges = graphStore.getEdgesFromRef(current);//test007
            for (const auto& edge : fromEdges) {
                if (edge.action == "CREATES_PROCESS" && edge.to == current) {
                    parentGuid = edge.from;
                    break;
                }
            }
        }

        if (parentGuid.empty()) {
            break;
        }

        current = parentGuid;
        result.depth++;
    }

    result.parent_reputation = std::min(1.0, rep_product);
    return result;
}

// ========== CONFIGURATION ==========
void CorrelationEngine::setTimeWindow(uint64_t seconds)
{
    window.resize(seconds);
}

void CorrelationEngine::setMinAlertScore(double threshold)
{
    minAlertScore = std::max(0.0, std::min(1.0, threshold));
}

void CorrelationEngine::enableMLScoring(bool enable)
{
    std::cout << "[CorrelationEngine] ML Scoring " << (enable ? "activé" : "désactivé") << std::endl;
}

bool CorrelationEngine::loadScenarios(const std::string& filepath)//booli
{
   return matcher.loadScenarios(filepath);
   
}

void CorrelationEngine::cleanupOldData(uint64_t maxAgeMs)
{
    const uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();

    const uint64_t hotRetentionMs = std::max<uint64_t>(maxAgeMs, 5ULL * 60ULL * 1000ULL);
    const uint64_t warmRetentionMs = hotRetentionMs * 2ULL;
    const uint64_t lineageRetentionMs = hotRetentionMs * 4ULL;
    const uint64_t pinnedRetentionMs = hotRetentionMs * 8ULL;

    // ===== Phase 0 : Collecte SANS lock global =====
    // collectPinnedNodes() ne modifie rien → pas besoin de unique_lock
    auto pinnedNodes = collectPinnedNodes(now, hotRetentionMs);

    GraphStore::RetentionPolicy graphPolicy;
    NodeIndex::CleanupPolicy nodePolicy;
    std::unordered_set<std::string> protectedNodes;

    // ===== Phase 1 : Court — uniquement les écritures essentielles =====
    {
        std::unique_lock<std::shared_mutex> globalLock(m_globalMutex);

        window.cleanup(now);
        consumeAlerts();

        // Build policies — opérations légères (juste des assignations)
        graphPolicy.defaultTtlMs = hotRetentionMs;
        graphPolicy.pinnedNodeMinTtlMs = pinnedRetentionMs;
        graphPolicy.pinnedNodes = pinnedNodes;
        graphPolicy.ttlByAction["TRAFFIC_TO"] = warmRetentionMs;
        graphPolicy.ttlByAction["READS_FILE"] = warmRetentionMs;
        graphPolicy.ttlByAction["CONNECTS_TO"] = warmRetentionMs;
        graphPolicy.ttlByAction["WRITES_FILE"] = warmRetentionMs;
        graphPolicy.ttlByAction["DELETES_FILE"] = warmRetentionMs;
        graphPolicy.ttlByAction["CREATES_FILE"] = warmRetentionMs;
        graphPolicy.ttlByAction["LOADS_MODULE"] = warmRetentionMs;
        graphPolicy.ttlByAction["SETS_REGISTRY"] = warmRetentionMs;
        graphPolicy.ttlByAction["CREATES_REGISTRY"] = warmRetentionMs;
        graphPolicy.ttlByAction["DELETES_REGISTRY"] = warmRetentionMs;
        graphPolicy.ttlByAction["RENAMES_REGISTRY"] = warmRetentionMs;
        graphPolicy.ttlByAction["ACCESSES_PROCESS"] = warmRetentionMs;
        graphPolicy.ttlByAction["OPERATES_ON_PROCESS"] = warmRetentionMs;
        graphPolicy.ttlByAction["OPERATES_ON_FILE"] = warmRetentionMs;
        graphPolicy.ttlByAction["OPERATES_ON_REGISTRY"] = warmRetentionMs;
        graphPolicy.ttlByAction["OPERATES_ON_NETWORK"] = warmRetentionMs;
        graphPolicy.ttlByAction["OPERATES_ON_OBJECT"] = warmRetentionMs;
        graphPolicy.ttlByAction["CREATES_PROCESS"] = lineageRetentionMs;

        nodePolicy.defaultTtlMs = warmRetentionMs;
        nodePolicy.processTtlMs = lineageRetentionMs;
        nodePolicy.artifactTtlMs = warmRetentionMs;
        nodePolicy.pinnedNodeMinTtlMs = pinnedRetentionMs;
        nodePolicy.suspiciousNodeMinTtlMs = lineageRetentionMs;
        nodePolicy.suspiciousBehavioralScore = 0.65;
        nodePolicy.pinnedNodes = pinnedNodes;

        protectedNodes = pinnedNodes;

        graphStore.setCleaning(true);
    } // ← globalLock relâché ici — workers peuvent reprendre

    // ===== Phase 2 : Lourd — NO global lock =====
    try {
        graphStore.removeEdgesWithRetention(now, graphPolicy);
        nodeIndex.cleanupOldNodesSmart(now, nodePolicy, protectedNodes);
        nodeIndex.refreshCache();

        const uint64_t metricsCutoff =
            (now > warmRetentionMs) ? (now - warmRetentionMs) : 0;
        metricsCalculator.cleanupOldCache(metricsCutoff);
    }
    catch (...) {
        graphStore.setCleaning(false);
        throw;
    }

    // ===== Phase 3 : Court — alerts cleanup =====
    {
        std::unique_lock<std::shared_mutex> globalLock(m_globalMutex);
        graphStore.setCleaning(false);

        {
            std::unique_lock<std::shared_mutex> alertsLock(alertsMutex);
            const uint64_t alertCutoff =
                (now > pinnedRetentionMs) ? (now - pinnedRetentionMs) : 0;
            alerts.erase(
                std::remove_if(alerts.begin(), alerts.end(),
                    [alertCutoff](const Alert& a) { return a.timestamp < alertCutoff; }),
                alerts.end());
        }
    }

    m_hotStats.cacheVersion.fetch_add(1, std::memory_order_relaxed);

    std::cout << "[CorrelationEngine] Smart cleanup termine. hot="
        << hotRetentionMs / 1000 << "s warm=" << warmRetentionMs / 1000
        << "s lineage=" << lineageRetentionMs / 1000
        << "s pinned=" << pinnedRetentionMs / 1000 << "s" << std::endl;
}


// ========== STATS ==========

CorrelationEngine::Stats CorrelationEngine::getStats()
{
    auto now = std::chrono::steady_clock::now();
    auto uptime = std::chrono::duration_cast<std::chrono::milliseconds>(
        now - startTime).count();

    const uint64_t nowMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();

    const uint64_t eventsProcessed = m_totalEventsProcessed.load(std::memory_order_relaxed);
    const uint64_t alertsGenerated = m_totalAlertsGenerated.load(std::memory_order_relaxed);
    const size_t pendingAlertsCount = pendingAlerts.size_approx();
    const uint64_t currentVersion = m_hotStats.cacheVersion.load(std::memory_order_relaxed);

 
    {
        std::lock_guard<std::mutex> cacheLock(m_hotStats.cacheMutex);
        if (currentVersion == m_hotStats.lastCachedVersion &&
            m_hotStats.cached.cachedAtMs != 0 &&
            nowMs - m_hotStats.cached.cachedAtMs < HotStats::CACHE_TTL_MS) {

            Stats s;
            s.uptimeMs = uptime;
            s.totalEventsProcessed = m_hotStats.cached.eventsProcessed;
            s.totalAlertsGenerated = m_hotStats.cached.alertsGenerated;
            s.activeProcesses = m_hotStats.cached.activeProcesses;
            s.totalEdges = m_hotStats.cached.totalEdges;
            s.pendingEvents = 0;
            s.pendingAlerts = pendingAlertsCount;  // lock-free, toujours frais
            s.cacheHits = m_hotStats.cached.cacheHits;
            s.cacheMisses = m_hotStats.cached.cacheMisses;
            s.avgProcessingTimeMs = m_hotStats.cached.avgProcessingTimeMs;
            return s;
        }
    }

    // Cache miss — tout est O(1) via atomiques
    Stats currentStats;
    currentStats.uptimeMs = uptime;
    currentStats.totalEventsProcessed = static_cast<size_t>(eventsProcessed);
    currentStats.totalAlertsGenerated = static_cast<size_t>(alertsGenerated);
    currentStats.activeProcesses = nodeIndex.getNodeCount();        // atomic
    currentStats.totalEdges = graphStore.getTotalEdgeCount();       // atomic
    currentStats.pendingEvents = 0;
    currentStats.pendingAlerts = pendingAlertsCount;

    auto mcStats = metricsCalculator.getCacheStats();
    currentStats.cacheHits = mcStats.hits;
    currentStats.cacheMisses = mcStats.misses;

    const uint64_t totalProcessingTimeUs = m_totalProcessingTimeUs.load(std::memory_order_relaxed);
    if (currentStats.totalEventsProcessed > 0) {
        currentStats.avgProcessingTimeMs =
            static_cast<double>(totalProcessingTimeUs) /
            static_cast<double>(currentStats.totalEventsProcessed) / 1000.0;
    }

    // Mettre en cache
    {
        std::lock_guard<std::mutex> cacheLock(m_hotStats.cacheMutex);
        m_hotStats.cached.eventsProcessed = currentStats.totalEventsProcessed;
        m_hotStats.cached.alertsGenerated = currentStats.totalAlertsGenerated;
        m_hotStats.cached.activeProcesses = currentStats.activeProcesses;
        m_hotStats.cached.totalEdges = currentStats.totalEdges;
        m_hotStats.cached.pendingAlerts = pendingAlertsCount;
        m_hotStats.cached.cacheHits = currentStats.cacheHits;
        m_hotStats.cached.cacheMisses = currentStats.cacheMisses;
        m_hotStats.cached.avgProcessingTimeMs = currentStats.avgProcessingTimeMs;
        m_hotStats.cached.cachedAtMs = nowMs;
        m_hotStats.lastCachedVersion = currentVersion;
    }

    return currentStats;
}
//  SAUVEGARDE / RESTAURATION 
bool CorrelationEngine::saveState(const std::string& filepath) const
{
    std::shared_lock<std::shared_mutex> globalLock(m_globalMutex);
    try {
        std::string graphPath = filepath + ".graph.bin";
        
        store.saveSnapshot(graphPath, graphStore, nodeIndex);
        std::cout << "[CorrelationEngine] Graph saved to " << graphPath << std::endl;
        // 2. Sauvegarder les alertes et stats (format JSON léger)
        std::string metaPath = filepath + ".meta.json";
        std::ofstream file(metaPath);
        if (!file) return false;
        json j;
        j["stats"]["totalEvents"] =
            m_totalEventsProcessed.load(std::memory_order_relaxed);
        j["stats"]["totalAlerts"] =
            m_totalAlertsGenerated.load(std::memory_order_relaxed);
        auto mcStats = metricsCalculator.getCacheStats();
        j["stats"]["cacheHits"] = mcStats.hits;
        j["stats"]["cacheMisses"] = mcStats.misses;//v9

        j["alerts"] = json::array();
        {
            std::shared_lock<std::shared_mutex> alertsLock(alertsMutex);
            for (const auto& alert : alerts) {
                json a;
                a["id"] = alert.id;
                a["rule_name"] = alert.rule_name;
                a["description"] = alert.description;
                a["severity"] = alert.severity;
                a["mitre_tactic"] = alert.mitre_tactic;
                a["mitre_technique"] = alert.mitre_technique;
                a["score"] = alert.score;
                a["timestamp"] = alert.timestamp;
                a["process_guid"] = alert.process_guid;
                a["tags"] = alert.tags;
                j["alerts"].push_back(a);
            }
        }

       
        if (!file) return false;
        file << j.dump(4);
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "[CorrelationEngine] Save error: " << e.what() << std::endl;
        return false;
    }
}

bool CorrelationEngine::loadState(const std::string& filepath)
{
    std::unique_lock<std::shared_mutex> globalLock(m_globalMutex);
    try {
        std::string graphPath = filepath + ".graph.bin";
        if (std::filesystem::exists(graphPath)) {
            store.loadSnapshot(graphPath, graphStore, nodeIndex);
            std::cout << "[CorrelationEngine] Graph restored from " << graphPath << std::endl;
        }

        // 2. Restaurer les alertes et stats
        std::string metaPath = filepath + ".meta.json";
        std::ifstream file(metaPath);
        if (!file) {
            std::cerr << "[CorrelationEngine] No meta file found: " << metaPath << std::endl;
            return false;
        }

        json j;
        file >> j;

        if (j.contains("stats")) {
            m_totalEventsProcessed.store(
                j["stats"]["totalEvents"].get<uint64_t>(),
                std::memory_order_relaxed);
            m_totalAlertsGenerated.store(
                j["stats"]["totalAlerts"].get<uint64_t>(),
                std::memory_order_relaxed);
            m_totalProcessingTimeUs.store(0, std::memory_order_relaxed);
           /* if (j["stats"].contains("cacheHits")) {
                cacheHits.store(j["stats"]["cacheHits"], std::memory_order_relaxed);//v9
            }
            if (j["stats"].contains("cacheMisses")) {
                cacheMisses.store(j["stats"]["cacheMisses"], std::memory_order_relaxed);
            }*/
        }

        if (j.contains("alerts")) {
            std::unique_lock<std::shared_mutex> alertsLock(alertsMutex);
            alerts.clear();
            for (const auto& a : j["alerts"]) {
                Alert alert;
                alert.id = a["id"];
                alert.rule_name = a["rule_name"];
                alert.description = a["description"];
                alert.severity = a.value("severity", "MEDIUM");
                alert.mitre_tactic = a.value("mitre_tactic", "");
                alert.mitre_technique = a.value("mitre_technique", "");
                alert.score = a["score"];
                alert.timestamp = a["timestamp"];
                alert.process_guid = a["process_guid"];
                if (a.contains("tags")) alert.tags = a["tags"].get<std::vector<std::string>>();
                alerts.push_back(alert);
            }
        }

        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "[CorrelationEngine] Load error: " << e.what() << std::endl;
        return false;
    }
}

// ========== RESET ==========
void CorrelationEngine::reset()
{


    std::unique_lock<std::shared_mutex> globalLock(m_globalMutex);

    graphStore.clear();
    nodeIndex.clearAll();
    matcher.clearAll();
    window.clear();
    metricsCalculator.clearCache();

    {
        std::unique_lock<std::shared_mutex> alertsLock(alertsMutex);
        alerts.clear();
    }

 
 

    Alert al;
    while (pendingAlerts.try_dequeue(al)) {
    }

    m_totalEventsProcessed.store(0, std::memory_order_relaxed);
    m_totalAlertsGenerated.store(0, std::memory_order_relaxed);
    m_totalProcessingTimeUs.store(0, std::memory_order_relaxed);
   
    startTime = std::chrono::steady_clock::now();
}


//  HELPERS (alerte / stats) 
Alert CorrelationEngine::generateAlert(const std::string& rule_name,
    const std::string& description,
    const std::string& severity,
    const std::string& mitre_tactic,
    const std::string& mitre_technique,
    double score,
    const std::string& process_guid,
    const std::vector<SecurityEvent>& evidence
	)//mode offline dernier paramètre
{
    Alert alert;
    alert.id = generateAlertId();
    alert.rule_name = rule_name;
    alert.description = description;
    alert.severity = severity;
    alert.mitre_tactic = mitre_tactic;
    alert.mitre_technique = mitre_technique;
    alert.score = score;
    //alert.timestamp = event_timestamp;
    alert.timestamp = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    alert.process_guid = process_guid;
    alert.evidence = evidence;

    if (score >= 0.9) alert.tags.push_back("critical");
    else if (score >= 0.7) alert.tags.push_back("high");
    else if (score >= 0.5) alert.tags.push_back("medium");
    else alert.tags.push_back("low");

    return alert;
}

void CorrelationEngine::updateStats(uint64_t processingTimeUs, size_t generatedAlertCount)
{
    m_totalEventsProcessed.fetch_add(1, std::memory_order_relaxed);
    m_totalProcessingTimeUs.fetch_add(processingTimeUs, std::memory_order_relaxed);
    if (generatedAlertCount > 0) {
        m_totalAlertsGenerated.fetch_add(
            static_cast<uint64_t>(generatedAlertCount),
            std::memory_order_relaxed);
    }
    m_hotStats.cacheVersion.fetch_add(1, std::memory_order_relaxed);
}


std::string CorrelationEngine::generateAlertId() const
{
    static std::atomic<uint64_t> alertCounter{ 0 };
    auto now = std::chrono::system_clock::now();
    auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count();

    char buf[64];
    snprintf(buf, sizeof(buf), "ALERT_%llu_%llu",
        static_cast<unsigned long long>(now_ms),
        static_cast<unsigned long long>(alertCounter.fetch_add(1, std::memory_order_relaxed)));
    return std::string(buf);
}
    /*static std::atomic<uint64_t> alertCounter{0};
    std::stringstream ss;
    ss << "ALERT_OFFLINE_" << alertCounter.fetch_add(1);
    return ss.str();//offline mode*/ 



double CorrelationEngine::calculatePathConfidence(const GraphQuery::Path& path, uint64_t current_time) const
{
    if (path.nodes.empty() || path.edges.empty()) return 0.0;

    double confidence = 1.0;
    confidence *= std::pow(0.9, path.nodes.size() - 1);

    for (const auto& edge : path.edges) {
        double age_factor = 1.0 - std::min(1.0,
            (current_time - edge.timestamp) / static_cast<double>(ONE_WEEK_MS));
        confidence *= age_factor;
    }

    return std::max(0.0, std::min(1.0, confidence));
}

std::vector<std::string> CorrelationEngine::getAllProcessGuids() const
{
    std::unordered_set<std::string> guidSet;


    // 2. Récupérer depuis NodeIndex (au cas où)
    auto nodeIds = nodeIndex.getAllNodeIds();
    for (const auto& id : nodeIds) {
        guidSet.insert(id);
    }

    // Convertir en vector
    std::vector<std::string> guids(guidSet.begin(), guidSet.end());
    return guids;
}
/*void CorrelationEngine::updateMetrics()//mode offline
{

    std::shared_lock<std::shared_mutex> globalLock(m_globalMutex);

    metricsCalculator.updateMetrics(nodeIndex, graphStore, window, matcher);
}

*/