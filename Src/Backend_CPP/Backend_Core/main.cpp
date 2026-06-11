
#define WIN32_LEAN_AND_MEAN

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <winsock2.h>
#include <windows.h>
#include <shlobj.h>

#include <algorithm>
#include <iostream>
#include <csignal>
#include <thread>
#include <atomic>
#include <fstream>
#include <mutex>
#include <iomanip>
#include <sstream>
#include <unordered_map>
#include <memory>
#include <vector>
#include <unordered_set>
#include <cctype>
#include <filesystem>
#include <tlhelp32.h>
#include "SecurityEvent.h"
#include "EventBus.h"
#include "StringUtils.h"
#include "SensorManager.h"
#include "EtwMonitor.h"
#include "ProcessTracker.h"
#include "FeatureExtractor.h"
#include "rule/RuleEngine.h"
#include "rule/AsyncRuleProcessor.h"
#include "intelligence/OnnxInference.h"
#include "intelligence/AsyncMlProcessor.h"
#include "correlation/CorrelationEngine.h"
#include "correlation/AsyncProcessor.h"
#include "FusionEngine/FusionEngine.h"
#include "ResponseEngine/ResponseEngine.h"
#include "Ipc/NamedPipeServer.h"
#include "Ipc/IpcCommandRouter.h"



namespace fs = std::filesystem;
// ========== GLOBALS ==========
EventBus       g_eventBus;
ProcessTracker g_processTracker;
FeatureExtractor g_featureExtractor;
RuleEngine     g_ruleEngine;
std::shared_ptr<CorrelationEngine> g_correlationEngine;
std::unique_ptr<AsyncCorrelationEngine> g_asyncEngine;
std::unique_ptr<AsyncRuleProcessor> g_asyncRuleProcessor;
std::unique_ptr<FusionEngine> g_fusionEngine;
std::unique_ptr<ResponseEngine> g_responseEngine;
std::shared_mutex g_correlationMutex;
std::unique_ptr<AsyncMlProcessor> g_asyncMlProcessor;
std::unique_ptr<OnnxInference> g_mlEngine;
std::mutex     g_displayMutex;
std::mutex     g_csvMutex;
std::atomic<bool> g_running{ true };
std::atomic<uint64_t> g_eventCounter{ 0 };
std::atomic<uint64_t> g_alertCounter{ 0 };
// ========== ASYNC ML PROCESSOR ==========


// ========== IPC GLOBALS ==========
std::unique_ptr<NamedPipeServer>   g_pipeServer;
std::unique_ptr<IpcCommandRouter>  g_ipcRouter;
std::deque<std::shared_ptr<const SecurityEvent>>  g_recentEvents;
std::mutex                         g_recentEventsMutex;
static constexpr size_t            MAX_RECENT_EVENTS = 5000;
std::deque<FusionAlert>           g_recentFusionAlerts;
std::mutex                         g_recentAlertsMutex;
static constexpr size_t            MAX_RECENT_ALERTS = 1000;

// ========== LOGGING ==========
std::ofstream g_logFile;
bool g_isService = false;

namespace {
constexpr bool kVerboseConsoleHotPathLogging =
#ifdef _DEBUG
    true;
#else
    false;
#endif

bool IsVerboseConsoleLoggingEnabled()
{
    return kVerboseConsoleHotPathLogging && !g_isService;
}
} // namespace

// ==========  CHEMIN DYNAMIQUE ==========
std::string GetExeDirectory() {
    char buffer[MAX_PATH];
    GetModuleFileNameA(NULL, buffer, MAX_PATH);
    std::string exePath(buffer);
    size_t lastSlash = exePath.find_last_of("\\/");
    if (lastSlash != std::string::npos) {
        return exePath.substr(0, lastSlash);
    }
    return exePath;
}

std::string GetConfigPath(const std::string& filename) {
    std::string exeDir = GetExeDirectory();

    // Chercher dans l'ordre :
    std::vector<std::string> searchPaths;

    // 1. Même dossier que l'EXE
    searchPaths.push_back(exeDir + "\\" + filename);

    // 2. Dossier Config/
    searchPaths.push_back(exeDir + "\\Config\\" + filename);

    // 3. Parent/Config/
    searchPaths.push_back(exeDir + "\\..\\Config\\" + filename);

    // 4. Structure de développement (5 niveaux)
    searchPaths.push_back(exeDir + "\\..\\..\\..\\..\\..\\x64\\Debug\\" + filename);
    searchPaths.push_back(exeDir + "\\..\\..\\..\\..\\..\\x64\\Debug\\Config\\" + filename);

    for (const auto& path : searchPaths) {
        if (fs::exists(path)) {
            return path;
        }
    }

   
    return exeDir + "\\" + filename;
}

void EnsureLogDirectoryExists() {
    std::string logDir = "C:\\ProgramData\\MyEDR\\logs";
    if (!fs::exists(logDir)) {
        fs::create_directories(logDir);
    }
}




void Log(const std::string& msg) {
    std::lock_guard<std::mutex> lock(g_displayMutex);
    if (g_isService) {
        if (!g_logFile.is_open()) {
            g_logFile.open("C:\\ProgramData\\MyEDR\\logs\\backend.log", std::ios::app);
        }
        auto now = std::chrono::system_clock::now();
        auto in_time_t = std::chrono::system_clock::to_time_t(now);
        std::tm tm_buf;
        localtime_s(&tm_buf, &in_time_t);
        g_logFile << std::put_time(&tm_buf, "%Y-%m-%d %H:%M:%S") << " [INFO] " << msg << "\n";
        g_logFile.flush();
    }
    else {
        std::cout << "[INFO] " << msg << "\n";
    }
}

// ========== FORMATER LE TYPE D'EVENT EN STRING ==========
std::string EventTypeToString(EventType type) {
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
    default: return "UNKNOWN";
    }
}

std::string SourceToString(EventSource source) {
    switch (source) {
    case EventSource::SYSMON: return "SYSMON";
    case EventSource::ETW: return "KERNEL";
    case EventSource::WMI: return "WMI";
    default: return "UNKNOWN";
    }
}

std::string FormatTime(uint64_t timestamp_ms) {
    auto time = std::chrono::system_clock::to_time_t(
        std::chrono::time_point<std::chrono::system_clock>(
            std::chrono::milliseconds(timestamp_ms)));
    std::tm tm;
    localtime_s(&tm, &time);
    char timeStr[32];
    strftime(timeStr, sizeof(timeStr), "%H:%M:%S", &tm);
    return std::string(timeStr);
}
// ========== PRE-WARM FEATURE CACHE ==========
void prewarmCorrelationCache(CorrelationEngine& engine)
{
    std::cout << "[Startup] Pre-warming features cache..." << std::endl;

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return;

    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);

    int count = 0;
    uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();

    if (Process32FirstW(hSnap, &pe)) {
        do {
            SecurityEvent ev;
            ev.type = EventType::ProcessCreate;
            ev.source = EventSource::ETW;
            ev.process_name = pe.szExeFile;
            ev.process_name_str = wstringToString(ev.process_name);
            ev.timestamp_ms = now;
            ev.pid = pe.th32ProcessID;
            ev.ppid = pe.th32ParentProcessID;
            ev.process_guid = L"prewarm-" + std::to_wstring(pe.th32ProcessID);
            ev.process_guid_str = wstringToString(ev.process_guid);

            ev.parent_guid = L"prewarm-" + std::to_wstring(pe.th32ParentProcessID);
            ev.parent_guid_str = wstringToString(ev.parent_guid);
            

            engine.processEventDirect(ev);
            count++;

        } while (Process32NextW(hSnap, &pe));
    }

    CloseHandle(hSnap);

  

    std::cout << "[Startup] Cache pre-warmed with " << count << " processes." << std::endl;
}
// ========== THREAD DE CONSOMMATION DES ALERTES (avec FusionEngine) ==========
void AlertConsumerThread() {
    std::vector<Alert> alerts;
    alerts.reserve(200);
    std::vector<FusionAlert> fusedAlerts;
    fusedAlerts.reserve(200);
    while (g_running) {
        alerts.clear();
        fusedAlerts.clear();
        // Drain ML results into FusionEngine
        if (g_asyncMlProcessor) {
            g_asyncMlProcessor->drainResults();
        }

        // 1. récupérer alertes
        size_t count = g_asyncEngine->popAlerts(alerts, 100);

        if (count > 0) {
            g_alertCounter += count;

            for (const auto& alert : alerts) {
                SecurityEvent refEvent;

                if (!alert.evidence.empty()) {
                    refEvent = alert.evidence[0];
                }
                else {
                    refEvent.timestamp_ms = alert.timestamp;
                    refEvent.process_guid = stringToWstring(alert.process_guid);
                }

                g_fusionEngine->onPatternAlert(alert, refEvent);
            }
        }

        // Récupérer les alertes fusionnées
        fusedAlerts = g_fusionEngine->consumeAlerts();

        if (!fusedAlerts.empty()) {
            // Stocker pour l'IPC
            g_alertCounter += fusedAlerts.size();
            {
                std::lock_guard<std::mutex> lock(g_recentAlertsMutex);
                for (const auto& alert : fusedAlerts) {
                    g_recentFusionAlerts.push_back(alert);
                    // pop_front with 
                    if (g_recentFusionAlerts.size() > MAX_RECENT_ALERTS)
                        g_recentFusionAlerts.pop_front(); 
                  
                }
            }

            if (g_responseEngine) {
                for (const auto& alert : fusedAlerts) {
                    g_responseEngine->onFusedAlert(alert);
                }
            }

            if (IsVerboseConsoleLoggingEnabled()) {
                std::lock_guard<std::mutex> lock(g_displayMutex);
                for (const auto& alert : fusedAlerts) {
                    std::cout << "\n" << std::string(60, '=') << "\n";
                    std::cout << "[F] FUSED ALERT !!!" << "\n";
                    std::cout << "  ID: " << alert.id << "\n";
                    std::cout << "  Rule: " << alert.rule_name << "\n";
                    std::cout << "  Severity: " << alert.severity << "\n";
                    std::cout << "  Final Score: " << alert.final_score << "\n";
                    std::cout << "  Process GUID: " << alert.process_guid << "\n";
                    std::cout << std::string(60, '=') << "\n";
                }
            }
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
 }

// ========== CALLBACK PRINCIPAL (avec RuleEngine et FusionEngine) ==========
void SimpleDisplayCallback(const std::shared_ptr<const SecurityEvent>& eventPtr){
    const SecurityEvent& ev = *eventPtr;
    if (!g_running.load()) return;
    g_eventCounter++;

    // Mise à jour du tracker
    g_processTracker.OnEventReceived(ev);
 

    // ========== RULE ENGINE (offloaded to AsyncRuleProcessor) ==========
    if (g_asyncRuleProcessor) {
        g_asyncRuleProcessor->pushEvent(eventPtr);
    }

    // ========== CORRELATION ENGINE ASYNCHRONE ==========
   // std::shared_lock lock(g_correlationMutex);
    if (g_asyncEngine) {
        g_asyncEngine->pushEvent(eventPtr);
    }

    
    // ========== ML INFERENCE (offloaded to dedicated AsyncMlProcessor) ==========
    if (g_asyncMlProcessor) {
        g_asyncMlProcessor->pushEvent(eventPtr);
    }
    // ========== STOCKAGE POUR IPC ==========
    {
        std::lock_guard<std::mutex> lock(g_recentEventsMutex);
        g_recentEvents.push_back(eventPtr);
        if (g_recentEvents.size() > MAX_RECENT_EVENTS)
            g_recentEvents.pop_front();               // V15 – O(1) for deque
    }

    // FILTRE RATE-LIMITING POUR REGISTRY (affichage seulement)
        // V15 – rate limiter using wall clock
    if (ev.type == EventType::RegistrySetValue) {
        static std::unordered_map<uint32_t, uint64_t> lastRegistryTime;
        static std::mutex rateMutex;
        uint64_t wallNow = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        {
            std::lock_guard<std::mutex> lock(rateMutex);
            uint64_t& last = lastRegistryTime[ev.pid];
            if (wallNow - last < 1000) return;
            last = wallNow;
        }
    }

    // Affichage standard (rate-limited)
    static std::atomic<uint64_t> lastDisplay{ 0 };//v15
    uint64_t wallNow = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    if (IsVerboseConsoleLoggingEnabled() && wallNow - lastDisplay > 100) {
        lastDisplay = wallNow;

        std::lock_guard<std::mutex> lock(g_displayMutex);

        std::string source = SourceToString(ev.source);
        std::string type = EventTypeToString(ev.type);
        std::string timestamp = FormatTime(ev.timestamp_ms);

        std::cout << "[" << source << " " << type << "][" << timestamp << "] ";

        switch (ev.type) {
        case EventType::ProcessCreate:
            std::cout << "PID:" << ev.pid << " | PPID:" << ev.ppid << "\n";
            std::cout << "  Image: " << ev.process_name_str << "\n";
            if (!ev.command_line.empty()) {
                std::cout << "  CommandLine: " << ev.command_line_str << "\n";//v11
            }
            if (ev.source == EventSource::SYSMON && !ev.details.empty()) {
                std::cout << "  " << ev.details_str << "\n";
            }
            break;

        case EventType::ProcessTerminate:
            std::cout << "PID:" << ev.pid;
            if (!ev.process_name.empty()) {
                std::cout << " | " << ev.process_name_str;//v11
            }
            std::cout << std::endl;
            break;

        case EventType::NetworkConnect:
            std::cout << "PID:" << ev.pid << " -> " << ev.dst_ip << ":" << ev.dst_port;
            if (!ev.details.empty()) {
                std::cout << " (" << ev.details_str << ")";//v11
            }
            std::cout << std::endl;
            break;

        case EventType::FileCreate:
        case EventType::FileRead:
        case EventType::FileWrite:
        case EventType::FileDelete:
            std::cout << "PID:" << ev.pid << std::endl;
            if (!ev.details.empty()) {
                std::cout << "  File: " << ev.details_str << "\n";//v11
            }
            break;

        default:
            std::cout << "PID:" << ev.pid << std::endl;
            break;
        }
    }
}

// ========== THREAD DE MONITORING ==========
void MonitoringThread() {
    auto lastCleanup = std::chrono::steady_clock::now();
    auto lastStats = std::chrono::steady_clock::now();

    while (g_running) {
        auto now = std::chrono::steady_clock::now();

        if (std::chrono::duration_cast<std::chrono::seconds>(now - lastCleanup).count() >= 30) {
            g_processTracker.CleanupOldProcesses(15);

         

            lastCleanup = now;
        }

        if (std::chrono::duration_cast<std::chrono::seconds>(now - lastStats).count() >= 10) {
            if (g_asyncEngine) {
                auto asyncStats = g_asyncEngine->getStats();
                auto fusionStats = g_fusionEngine->getStats();

                if (IsVerboseConsoleLoggingEnabled()) {
                    std::lock_guard<std::mutex> lock(g_displayMutex);
                    std::cout << "\n=== STATS === "
                        << "Events: " << g_eventCounter
                        << " | Alerts: " << g_alertCounter
                        << " | Queue in: " << asyncStats.input_queue_size
                        << " | Queue out: " << asyncStats.output_queue_size
                        << " | Workers: " << asyncStats.num_workers
                        << "\n";
                    std::cout << "  Fusion: Pending=" << fusionStats.pending_count
                        << " Emitted=" << fusionStats.alerts_emitted
                        << " Consumed=" << fusionStats.alerts_consumed
                        << "\n";
                }
            }

            lastStats = now;
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

// ========== SIGNAL HANDLER ==========
void SignalHandler(int signal) {
    std::cout << "\n[!] Signal reçu, arrêt en cours..." << std::endl;
    g_running = false;
}

// ========== INITIALISATION IPC ==========
bool InitializeIpc() {
    Log("Initialisation de l'IPC (Named Pipe)...");

    g_pipeServer = std::make_unique<NamedPipeServer>(L"\\\\.\\pipe\\MyEDR.Backend");
    g_ipcRouter = std::make_unique<IpcCommandRouter>(
        g_correlationEngine,
        g_processTracker,
        g_recentEvents,
        &g_running,
        g_recentEventsMutex,
        g_recentFusionAlerts,
        g_recentAlertsMutex,
        g_responseEngine.get()
    );

    g_pipeServer->setHandler([&](const std::string& req) {
        return g_ipcRouter->handle(req);
        });

    if (!g_pipeServer->start()) {
        Log("ERREUR: Impossible de démarrer le pipe server");
        return false;
    }

    Log("IPC initialisé avec succès");
    return true;
}

// ========== MAIN ==========
int main(int argc, char* argv[]) {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);

    bool runAsConsole = true;
    bool hideConsole = false;

    for (int i = 1; i < argc; i++) {
        std::string arg(argv[i]);
        if (arg == "--service") { runAsConsole = false; g_isService = true; }
        if (arg == "--hidden") { hideConsole = true; }
    }
    // ← APRÈS la boucle, pas dedans
    if (hideConsole) {
        HWND hwnd = GetConsoleWindow();
        if (hwnd) ShowWindow(hwnd, SW_HIDE);
    }

    if (runAsConsole) {
        if (!IsUserAnAdmin()) {
            std::cerr << "\n[ERREUR] L'EDR doit être lancé en tant qu'ADMINISTRATEUR.\n" << std::endl;
            system("pause");
            return 1;
        }
    }

 

    std::cout << "=== MySecurityAssistant EDR Starting ===\n" << std::endl;
    Log("Version avec FusionEngine + ML + IPC");

    signal(SIGINT, SignalHandler);

    SensorManager manager;
    std::thread monitor;
    std::thread alertConsumer;

    try {
        // ========== 1. CRÉER LE CORRELATION ENGINE ==========
        Log("[1/10] Création du CorrelationEngine...");
        g_correlationEngine = std::make_shared<CorrelationEngine>();

        // ========== 2. CHARGER LES SCÉNARIOS ==========
        std::string scenarioPath = GetConfigPath("scenario.json");
        if (!g_correlationEngine->loadScenarios(scenarioPath)) {
            Log("[WARN] Impossible de charger les scénarios depuis " + scenarioPath);
        }
        else {
            Log("[OK] Scénarios chargés depuis " + scenarioPath);
        }
        g_correlationEngine->setMinAlertScore(0.5);
        Log("[OK] CorrelationEngine configuré");
       // InitTrainingCSV();
        // ========== 3. CRÉER LE FUSION ENGINE ==========
        Log("[2/10] Initialisation du FusionEngine...");
        g_fusionEngine = std::make_unique<FusionEngine>();
        g_fusionEngine->initialize(g_correlationEngine, &g_ruleEngine);
        g_fusionEngine->setWeights(0.4, 0.4, 0.2);
        g_fusionEngine->setMinScoreThreshold(0.7);
        g_fusionEngine->setFusionWindowMs(1500);
        g_fusionEngine->setDebug(true);
        Log("[OK] FusionEngine initialisé");

		// ========== 4. CRÉER LE RESPONSE ENGINE ==========
        Log("[3/10] Initialisation du ResponseEngine...");
        g_responseEngine = std::make_unique<ResponseEngine>(
            &g_processTracker,
            &g_correlationEngine->getGraphStore(),
            &g_correlationEngine->getNodeIndex());
        ResponseEngine::Config responseConfig;
        responseConfig.enabled = true;
        responseConfig.dry_run = true;
        responseConfig.debug = true;
        responseConfig.strategy = ResponseStrategy::RootAndDescendants;
        responseConfig.min_final_score = 0.80;
        responseConfig.min_kill_chain_progression = 0.5;
        responseConfig.min_source_count = 2;
        g_responseEngine->setConfig(responseConfig);
        g_responseEngine->setLogger([](const std::string& message) {
            Log(message);
            });
        Log("[OK] ResponseEngine initialisé en dry-run avec whitelist de processus protégés");
       
        // ========== 5. INITIALISER LE MOTEUR ML (ONNX) ==========
        Log("[4/10] Initialisation du moteur ML...");
        std::string modelPathStr = GetConfigPath("apt_detector.onnx");
        std::wstring modelPath(modelPathStr.begin(), modelPathStr.end());
        g_mlEngine = std::make_unique<OnnxInference>(modelPath, 0.5f);
        if (!g_mlEngine || !g_mlEngine->IsLoaded()) {
            Log("[WARN] Impossible de charger le modèle ML - continuer sans ML");
        }
        else {
            Log("[OK] Moteur ML initialisé");
        }
        // ========== DÉMARRER L'ASYNC ML PROCESSOR ==========
        if (g_mlEngine && g_mlEngine->IsLoaded()) {
            AsyncMlProcessor::Config mlConfig;
            mlConfig.num_threads = 1;
            mlConfig.input_queue_size = 10000;
            mlConfig.poll_interval = std::chrono::milliseconds(100);

            g_asyncMlProcessor = std::make_unique<AsyncMlProcessor>(
                g_mlEngine.get(),
                &g_processTracker,
                &g_featureExtractor,
                g_correlationEngine,
                &g_fusionEngine,
                mlConfig
            );
            g_asyncMlProcessor->start();
            Log("[OK] AsyncMlProcessor démarré (1 dedicated ML thread)");
        }

        // ========== 5. CRÉER L'ASYNC PROCESSOR ==========
        Log("[5/10] Création de l'AsyncCorrelationEngine...");
        AsyncCorrelationEngine::Config asyncConfig;
        asyncConfig.input_queue_size = 10000;
        asyncConfig.output_queue_size = 10000;
        const unsigned int hardwareThreads =
            std::max(1u, std::thread::hardware_concurrency());
        asyncConfig.num_threads =
            static_cast<int>(std::max(1u, hardwareThreads / 4));
        asyncConfig.batch_size = 32;
        asyncConfig.enable_batch_processing = true;

        g_asyncEngine = std::make_unique<AsyncCorrelationEngine>(g_correlationEngine, asyncConfig);

        // ========== 6. EVENTBUS ==========
        Log("[6/10] Configuration de l'EventBus...");
        g_eventBus.RegisterEngine(SimpleDisplayCallback);
        g_eventBus.Start(3);
        Log("[OK] EventBus démarré avec 3 workers");

        // ========== 7. SENSORS ==========
        Log("[7/10] Configuration du SensorManager...");
        auto etwSensor = std::make_unique<EtwMonitor>();
        manager.AddSensor(std::move(etwSensor));
        manager.Initialize(&g_eventBus);
        Log("[OK] Capteurs configurés");

        // ========== 8. RULE ENGINE ==========
        Log("[8/10] Configuration du RuleEngine...");
        g_ruleEngine.Initialize(&g_processTracker);
        std::string rulesPath = GetConfigPath("rules.json");
        if (!g_ruleEngine.LoadRules(rulesPath)) {
            Log("[WARN] Impossible de charger les règles depuis " + rulesPath);
        }
        else {
            Log("[OK] Règles chargées depuis " + rulesPath);
        }
        {
            AsyncRuleProcessor::Config ruleCfg;
            ruleCfg.num_threads = 2;
            ruleCfg.queue_size = 10000;
            g_asyncRuleProcessor = std::make_unique<AsyncRuleProcessor>(
                &g_ruleEngine, g_fusionEngine.get(), ruleCfg);
            g_asyncRuleProcessor->start();
            Log("[OK] AsyncRuleProcessor démarré (2 threads)");
        }
        // ========== 9. IPC (Named Pipe) ==========
        Log("[9/10] Configuration de l'IPC...");
        if (!InitializeIpc()) {
            Log("[WARN] IPC non disponible - frontend ne pourra pas se connecter");
        }

        // ========== 10. DÉMARRER L'ASYNC ENGINE ==========
        Log("[10/10] Démarrage du moteur de corrélation asynchrone...");
        g_asyncEngine->start();
        Log("[OK] Moteur démarré avec " + std::to_string(asyncConfig.num_threads) + " workers");
        prewarmCorrelationCache(*g_correlationEngine);//v9


      
        // ========== 11. DÉMARRER LES CAPTEURS ==========
        std::cout << "\n[7] Démarrage des capteurs... (Appuyez sur Entrée pour arrêter)\n" << std::endl;
        manager.StartAll();
        Log("[OK] Capteurs démarrés");

        // ========== 12. THREADS DE MONITORING ==========
        monitor = std::thread(MonitoringThread);
        alertConsumer = std::thread(AlertConsumerThread);

        std::cout << "\n=== EDR EN FONCTIONNEMENT ===\n" << std::endl;
        std::cout << "  - Named Pipe: \\\\.\\pipe\\MyEDR.Backend" << std::endl;
        std::cout << "  - Frontend WPF peut se connecter" << std::endl;
        std::cout << "\nAppuyez sur ENTREE pour arrêter...\n" << std::endl;

        // ========== 13. MAIN LOOP ==========
        while (g_running) {
            if (!hideConsole && std::cin.peek() == '\n') {
                std::cin.get();
                g_running = false;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }

        // ========== 14. ARRÊT GRACIEUX ==========
        std::cout << "\n=== Arrêt en cours... ===" << std::endl;
        Log("Arrêt de l'EDR...");

        // 1. Stop sensors — stop producing new events
        manager.StopAll();
        Log("[OK] Capteurs arrêtés");

        // 2. Stop EventBus — no more callbacks into processors
        g_eventBus.Stop();
        Log("[OK] EventBus arrêté");

        // 3. IPC — no longer receiving new events
        if (g_pipeServer) {
            g_pipeServer->stop();
            Log("[OK] IPC arrêté");
        }

        // 4. NOW safe — EventBus workers are all stopped
        if (g_asyncMlProcessor) {
            g_asyncMlProcessor->stop();
            g_asyncMlProcessor.reset();
            Log("[OK] AsyncMlProcessor arrêté");
        }

        // Collect final stats before stopping Rule processor
        if (g_asyncEngine) {
            auto finalStats = g_asyncEngine->getStats();
            auto finalFusionStats = g_fusionEngine->getStats();
            std::vector<Alert> finalAlerts;
            g_asyncEngine->popAlerts(finalAlerts, 1000);
            g_alertCounter += finalAlerts.size();
        }

        if (g_asyncRuleProcessor) {
            g_asyncRuleProcessor->stop();
            g_asyncRuleProcessor.reset();
            Log("[OK] AsyncRuleProcessor arrêté");
        }

        // 5. Join monitoring threads
        if (monitor.joinable()) {
            monitor.join();
        }
        if (alertConsumer.joinable()) {
            alertConsumer.join();
        }

        // 6. ResponseEngine
        g_responseEngine.reset();
        Log("[OK] ResponseEngine arrêté");

        // 7. Correlation engine
        {
            std::unique_lock lock(g_correlationMutex);
            if (g_asyncEngine) {
                g_asyncEngine->stop();
                g_asyncEngine.reset();
            }
        }

       
        {
            std::string statePath = "C:\\ProgramData\\MyEDR\\state";
            std::filesystem::create_directories(std::filesystem::path(statePath).parent_path());
            if (g_correlationEngine->saveState(statePath)) {
                Log("[OK] État sauvegardé dans " + statePath);
            }
        } 
        // 8. FusionEngine last
        g_fusionEngine.reset();

        // Rapport final
        std::cout << "\n=== RAPPORT FINAL ===" << std::endl;
        std::cout << "Événements traités: " << g_eventCounter << std::endl;
        std::cout << "Alertes générées: " << g_alertCounter << std::endl;

        Log("EDR arrêté proprement");
    }
    catch (const std::exception& e) {
        std::cerr << "\n[ERREUR] " << e.what() << std::endl;
        Log("ERREUR FATALE: " + std::string(e.what()));
        g_running = false;
    }

    std::cout << "\n=== EDR Arrêté ===" << std::endl;
    return 0;
}
