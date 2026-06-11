// test_features.cpp
// Test minimal pour CorrelationEngine + logs à chaque étape
//
// Usage : build & lancer. Observe la sortie console.
// NOTE: adapte les noms de champs si ton SecurityEvent diffère (timestamp_ms vs timestamp, etc.)

#include "correlation/CorrelationEngine.h"

#include <iostream>
#include <thread>
#include <chrono>
#include <string>
#include <vector>
#include <locale>
#include <codecvt>

using namespace std::chrono_literals;

static std::wstring s2w(const std::string& s) {
    // Simple helper: convert narrow to wide. Si tu as déjà wstringToString, tu as l'inverse.
    std::wstring_convert<std::codecvt_utf8_utf16<wchar_t>> conv;
    return conv.from_bytes(s);
}

int main()
{
    std::cout << "[TEST] Démarrage du test de CorrelationEngine" << std::endl;

    // Crée l'engine (constructeur démarre les workers)
    CorrelationEngine engine;
    std::cout << "[TEST] CorrelationEngine instancié" << std::endl;

    // Création d'un scénario :
    // powershell (parent) -> cmd (child) ; cmd écrit un exécutable ; cmd se connecte à IP suspecte

    // --- Event 1 : création de cmd (parent = powershell) ---
    SecurityEvent ev1;
    // Champs utilisés dans Linker.cpp : process_guid (wstring), parent_guid (wstring), process_name (wstring), timestamp_ms (uint64_t), type (EventType)
    ev1.process_guid = s2w("cmd-guid-001");           // ID du processus créé (actor)
    ev1.parent_guid = s2w("powershell-guid-000");     // ID du parent
    ev1.process_name = s2w("cmd.exe");
    ev1.timestamp_ms = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
    ev1.type = EventType::ProcessCreate;

    std::cout << "[TEST] Enqueue ProcessCreate (cmd) : process_guid=cmd-guid-001 parent=powershell-guid-000 timestamp="
        << ev1.timestamp_ms << std::endl;
    engine.processEvent(ev1);

    // petit délai d'intervalle entre événements (simulateur)
    std::this_thread::sleep_for(1ms);

    // --- Event 2 : cmd écrit un fichier exécutable (file create) ---
    SecurityEvent ev2;
    ev2.process_guid = s2w("cmd-guid-001");
    ev2.parent_guid = s2w(""); // pas nécessaire ici
    ev2.process_name = s2w("cmd.exe");
    ev2.timestamp_ms = ev1.timestamp_ms + 1000;
    ev2.type = EventType::FileCreate;
    // Linker cherche parfois dans event.details ou attributes["file_path"]
    ev2.details = s2w(R"(C:\Temp\payload.exe)");
    ev2.attributes["file_path"] = R"(C:\Temp\payload.exe)";

    std::cout << "[TEST] Enqueue FileCreate (cmd -> C:\\Temp\\payload.exe) timestamp=" << ev2.timestamp_ms << std::endl;
    engine.processEvent(ev2);

    std::this_thread::sleep_for(1ms);

    // --- Event 3 : cmd se connecte à IP suspecte ---
    SecurityEvent ev3;
    ev3.process_guid = s2w("cmd-guid-001");
    ev3.parent_guid = s2w("");
    ev3.process_name = s2w("cmd.exe");
    ev3.timestamp_ms = ev2.timestamp_ms + 1000;
    ev3.type = EventType::NetworkConnect;
    ev3.dst_ip = "185.199.108.153"; // correspond à SUSPICIOUS_IP_PREFIXES { "185.", ... }
    ev3.dst_port = 4444;

    std::cout << "[TEST] Enqueue NetworkConnect (cmd -> 185.199.108.153:4444) timestamp=" << ev3.timestamp_ms << std::endl;
    engine.processEvent(ev3);

    // Optionnel : Terminate event
    SecurityEvent ev4;
    ev4.process_guid = s2w("cmd-guid-001");
    ev4.parent_guid = s2w("");
    ev4.process_name = s2w("cmd.exe");
    ev4.timestamp_ms = ev3.timestamp_ms + 500;
    ev4.type = EventType::ProcessTerminate;
    std::cout << "[TEST] Enqueue ProcessTerminate (cmd) timestamp=" << ev4.timestamp_ms << std::endl;
    engine.processEvent(ev4);

    // --- Attendre que les workers traitent les événements ---
    std::cout << "[TEST] Waiting for engine to drain events..." << std::endl;
    engine.drain(5000); // timeout 5s
    std::cout << "[TEST] drain() returned" << std::endl;

    // --- Forcer une vidange des alertes produites et les afficher ---
    std::cout << "[TEST] Récupération des alertes produites (consumeAlerts())" << std::endl;
    auto alerts = engine.consumeAlerts();
    std::cout << "[TEST] Nombre d'alertes retournées par consumeAlerts(): " << alerts.size() << std::endl;
    for (size_t i = 0; i < alerts.size(); ++i) {
        const auto& a = alerts[i];
        std::cout << "  [ALERT " << i << "] id=" << a.id
            << " rule=" << a.rule_name
            << " score=" << a.score
            << " proc=" << a.process_guid
            << " ts=" << a.timestamp
            << " tags_count=" << a.tags.size()
            << " evidence=" << a.evidence.size()
            << std::endl;
    }

    // --- Stats globales ---
    std::cout << "[TEST] Global stats (getStats())" << std::endl;
    auto stats = engine.getStats();
    std::cout << "  totalEventsProcessed: " << stats.totalEventsProcessed << std::endl;
    std::cout << "  totalAlertsGenerated: " << stats.totalAlertsGenerated << std::endl;
    std::cout << "  activeProcesses: " << stats.activeProcesses << std::endl;
    std::cout << "  totalEdges: " << stats.totalEdges << std::endl;
    std::cout << "  pendingEvents: " << stats.pendingEvents << std::endl;
    std::cout << "  pendingAlerts: " << stats.pendingAlerts << std::endl;
    std::cout << "  cacheHits: " << stats.cacheHits << " cacheMisses: " << stats.cacheMisses << std::endl;

    // --- Obtenir les features calculées pour cmd-guid-001 ---
    std::cout << "[TEST] Récupération des features pour cmd-guid-001" << std::endl;
    auto features = engine.getProcessFeatures("cmd-guid-001");
    // On affiche les champs qui sont utilisés/attendus par CorrelationEngine :
    // graph_centrality, kill_chain_progression, event_burst_score (ils existent dans ton code)
    std::cout << "  features object retrieved (printing known fields):" << std::endl;
    std::cout << "    graph_centrality: " << features.graph_centrality << std::endl;
    std::cout << "    kill_chain_progression: " << features.kill_chain_progression << std::endl;
    std::cout << "    event_burst_score: " << features.event_burst_score << std::endl;
    // Optionnel / best-effort (si ces champs existent)
#if 0
// Si tu as d'autres champs (children_count, file_write_count...) tu peux les imprimer ici
    std::cout << "    children_count: " << features.children_count << std::endl;
    std::cout << "    file_write_count: " << features.file_write_count << std::endl;
    std::cout << "    network_connections: " << features.network_connections << std::endl;
#endif

    // --- Récupérer les chemins/process tree (exemple) ---
    std::cout << "[TEST] getProcessTree(powershell-guid-000, max_depth=5)" << std::endl;
    auto path = engine.getProcessTree("powershell-guid-000", 5);
    std::cout << "  path.nodes=" << path.nodes.size() << " path.edges=" << path.edges.size()
        << " confidence=" << path.confidence << std::endl;

    // --- Requête de voisins / suspicious processes ---
    std::cout << "[TEST] getSuspiciousProcesses(threshold=0.3)" << std::endl;
    auto suspects = engine.getSuspiciousProcesses(0.3);
    std::cout << "  suspects found: " << suspects.size() << std::endl;
    for (const auto& s : suspects) {
        std::cout << "    " << s << std::endl;
    }

    // --- Vérifier l'état du graphe (basic) via GraphQuery/GraphStore via engine API ---
    std::cout << "[TEST] Récupération d'un petit snapshot d'edges via graphStore (getAllNodeIds)" << std::endl;
    auto nodeIds = engine.getGraphStore().getAllNodeIds(); // si membre public ; sinon adapte via API existante
    std::cout << "  total node IDs in store: " << nodeIds.size() << std::endl;
    for (size_t i = 0; i < std::min<size_t>(nodeIds.size(), 10); ++i) {
        std::cout << "    node[" << i << "] = " << nodeIds[i] << std::endl;
    }

    std::cout << "[TEST] Test terminé." << std::endl;
    return 0;
}