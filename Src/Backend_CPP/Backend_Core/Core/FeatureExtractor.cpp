#pragma once
#define _CRT_SECURE_NO_WARNINGS
#include "FeatureExtractor.h"
#include "StringUtils.h"
#include <algorithm>
#include <chrono>
#include <ctime>
#include <unordered_set>
#include <cmath>
#include <map>

#define M_PI 3.14159265358979323846
 
#include "correlation/CorrelationEngine.h"

#undef min
#undef max

static std::wstring ToLower(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), ::towlower);
    return s;
}

static float CalculateEntropy(const std::wstring& s) {
    if (s.empty()) return 0.0f;

    std::map<wchar_t, int> counts;
    for (wchar_t c : s) {
        counts[c]++;
    }

    float entropy = 0.0f;
    for (const auto& [ch, count] : counts) {
        (void)ch;
        const float p = static_cast<float>(count) / static_cast<float>(s.length());
        entropy -= p * std::log2(p);
    }

    return std::min(entropy / 8.0f, 1.0f);
}

static float LogNormalize(float value, float scale = 10.0f) {
    return std::log1p(value) / std::log1p(scale);
}

static bool IsBrowser(const std::wstring& name) {
    static std::unordered_set<std::wstring> browsers = {
        L"chrome.exe", L"brave.exe", L"firefox.exe", L"msedge.exe", L"opera.exe"
    };
    return browsers.count(name) > 0;
}

static bool IsScriptEngine(const std::wstring& name) {
    static std::unordered_set<std::wstring> scripts = {
        L"powershell.exe", L"cmd.exe", L"wscript.exe", L"cscript.exe", L"python.exe", L"mshta.exe"
    };
    return scripts.count(name) > 0;
}

static bool IsSystemProcess(const std::wstring& name) {
    static std::unordered_set<std::wstring> sys = {
        L"svchost.exe", L"services.exe", L"lsass.exe", L"wininit.exe", L"csrss.exe", L"smss.exe"
    };
    return sys.count(name) > 0;
}

static bool IsOfficeApp(const std::wstring& name) {
    static std::unordered_set<std::wstring> office = {
        L"winword.exe", L"excel.exe", L"powerpnt.exe", L"outlook.exe"
    };
    return office.count(name) > 0;
}

std::vector<float> FeatureExtractor::Extract(
    const ProcessContext& ctx,
    uint64_t current_time_ms,
    CorrelationEngine* corrEngine)
{
    std::vector<float> features;
    features.reserve(73);

    // === Préparation commune ===
    std::wstring fullPath = ctx.imageName;
    const size_t pos = fullPath.find_last_of(L"\\/");
    const std::wstring fileName = (pos != std::wstring::npos) ? fullPath.substr(pos + 1) : fullPath;
    const std::wstring name = ToLower(fileName);
    const std::wstring path = ToLower(fullPath);
    const std::wstring cmd = ToLower(ctx.commandLine);
    std::string cmd_utf8 = wstringToString(ctx.commandLine);
    std::string image_utf8 = wstringToString(ctx.imageName);

    float age_sec = 0.0f;
    if (current_time_ms >= ctx.startTime) {
        age_sec = (current_time_ms - ctx.startTime) / 1000.0f;
    }

    // ============================================================
    // 0-3 : Compteurs principaux (log)
    // ============================================================
    features.push_back(LogNormalize((float)ctx.childCount, 50.0f));      // 0
    features.push_back(LogNormalize((float)ctx.networkCount, 100.0f));   // 1
    features.push_back(LogNormalize((float)ctx.fileCount, 100.0f));      // 2
    features.push_back(LogNormalize((float)ctx.registryCount, 200.0f));  // 3

    // ============================================================
    // 4-6 : Ratios globaux
    // ============================================================
    const float total_activity = (float)(ctx.networkCount + ctx.fileCount + ctx.registryCount) + 1.0f;
    features.push_back(ctx.networkCount / total_activity);   // 4
    features.push_back(ctx.fileCount / total_activity);      // 5
    features.push_back(ctx.registryCount / total_activity);  // 6

    // ============================================================
    // 7-9 : Temps / activité
    // ============================================================
    features.push_back(std::min(age_sec / 3600.0f, 1.0f));   // 7
    features.push_back(ctx.isAlive ? 1.0f : 0.0f);           // 8

    float activity_freq = 0.0f;
    if (age_sec > 1.0f) {
        activity_freq = std::min((float)ctx.history.size() / age_sec, 10.0f) / 10.0f;
    }
    features.push_back(activity_freq);                        // 9

    // ============================================================
    // 10-12 : Type de processus (sans IsOfficeApp)
    // ============================================================
    features.push_back(IsBrowser(name) ? 1.0f : 0.0f);                   // 10
    features.push_back(IsScriptEngine(name) ? 1.0f : 0.0f);              // 11
    features.push_back((ctx.pid == 4 || name == L"system" || IsSystemProcess(name)) ? 1.0f : 0.0f); // 12

    // ============================================================
    // 13-16 : Ligne de commande
    // ============================================================
    features.push_back(std::min((float)ctx.commandLine.length() / 1000.0f, 1.0f));  // 13
    features.push_back(CalculateEntropy(ctx.commandLine));                           // 14

    // Suspicious flags (sans sekurlsa/lsass)
    float suspicious_flags = 0.0f;
    int total_checks = 0;
    auto check_flag = [&](const std::wstring& pattern, float weight = 1.0f) {
        total_checks++;
        if (cmd.find(pattern) != std::wstring::npos) suspicious_flags += weight;
        };
    check_flag(L"-enc");
    check_flag(L"-encodedcommand");
    check_flag(L"http");
    check_flag(L"https://");
    check_flag(L"base64");
    check_flag(L"bypass", 2.0f);
    check_flag(L"hidden", 1.5f);
    check_flag(L"downloadstring", 2.0f);
    check_flag(L"invoke-expression", 2.0f);
    features.push_back(total_checks > 0 ? suspicious_flags / total_checks : 0.0f);  // 15

    // Arg count
    int arg_count = 0;
    bool in_space = true;
    for (wchar_t c : ctx.commandLine) {
        if (c == L' ') in_space = true;
        else if (in_space) {
            arg_count++;
            in_space = false;
        }
    }
    features.push_back(std::min((float)arg_count / 20.0f, 1.0f));  // 16

    // ============================================================
    // 17-23 : Chemin / contexte 
    // ============================================================
    bool is_crashpad = cmd_utf8.find("--type=crashpad-handler") != std::string::npos;
    bool has_prefetch_flag = cmd_utf8.find("/prefetch:") != std::string::npos;
    bool is_official_build = cmd_utf8.find("--annotation=IsOfficialBuild=1") != std::string::npos;

    features.push_back(is_crashpad ? 1.0f : 0.0f);                              // 17
    features.push_back(has_prefetch_flag ? 1.0f : 0.0f);                        // 18
    features.push_back(is_official_build ? 1.0f : 0.0f);                        // 19

    bool has_url = (cmd_utf8.find("http://") != std::string::npos ||
        cmd_utf8.find("https://") != std::string::npos);
    features.push_back(has_url ? 1.0f : 0.0f);                                  // 20

    int depth = 0;
    for (char c : image_utf8) {
        if (c == '\\' || c == '/') depth++;
    }
    features.push_back(std::min((float)depth / 10.0f, 1.0f));                   // 21

    bool is_system_dir = (image_utf8.find("\\System32\\") != std::string::npos ||
        image_utf8.find("\\SysWOW64\\") != std::string::npos);
    features.push_back(is_system_dir ? 1.0f : 0.0f);                            // 22

    bool has_sensitive_path = (image_utf8.find("\\AppData\\Local\\") != std::string::npos ||
        image_utf8.find("\\Temp\\") != std::string::npos);
    features.push_back(has_sensitive_path ? 1.0f : 0.0f);                       // 23

    // ============================================================
    // 24-27 : Temps ( current_time_ms, pas startTime)
    // ============================================================
    std::time_t tt_event = (std::time_t)(current_time_ms / 1000);
    std::tm* tm_event = std::gmtime(&tt_event);

    if (tm_event) {
        float hour = (float)tm_event->tm_hour;
        float minute = (float)tm_event->tm_min;
        float second = (float)tm_event->tm_sec;
        float time_of_day = hour + minute / 60.0f + second / 3600.0f;

        features.push_back(std::sin(2.0f * (float)M_PI * time_of_day / 24.0f));  // 24
        features.push_back(std::cos(2.0f * (float)M_PI * time_of_day / 24.0f));  // 25
    }
    else {
        features.push_back(0.0f);
        features.push_back(0.0f);
    }

    features.push_back(std::min(age_sec / 3600.0f, 1.0f));                       // 26

    // time_since_last_norm
    static std::unordered_map<std::string, uint64_t> lastEventTime;
    std::string guid_key = wstringToString(ctx.guid);
    uint64_t& last = lastEventTime[guid_key];

    float time_since_last_sec = 0.0f;
    if (last != 0 && current_time_ms > last) {
        time_since_last_sec = (current_time_ms - last) / 1000.0f;
    }
    last = current_time_ms;
    features.push_back(std::min(1.0f, time_since_last_sec / 10.0f));             // 27

    // ============================================================
    // Activité récente (5 dernières minutes) 
    // ============================================================
    const uint64_t fiveMinutesAgo = (current_time_ms > 300000) ? (current_time_ms - 300000) : 0;

    int recentNet = 0;
    int recentNetTraffic = 0;
    int recentFile = 0;
    int recentFileWriteDelete = 0;
    int recentReg = 0;
    int recentProcessAccess = 0;
    int recentModuleLoad = 0;
    int recentTotal = 0;

    for (const auto& ev : ctx.history) {
        if (ev.timestamp_ms < fiveMinutesAgo) continue;
        recentTotal++;

        switch (ev.type) {
        case EventType::NetworkConnect:
            recentNet++;
            break;
        case EventType::NetworkTraffic:
            recentNet++;
            recentNetTraffic++;
            break;
        case EventType::FileCreate:
        case EventType::FileRead:
        case EventType::FileWrite:
        case EventType::FileDelete:
            recentFile++;
            if (ev.type == EventType::FileWrite || ev.type == EventType::FileDelete) {
                recentFileWriteDelete++;
            }
            break;
        case EventType::RegistryCreate:
        case EventType::RegistrySetValue:
        case EventType::RegistryDelete:
        case EventType::RegistryRename:
            recentReg++;
            break;
        case EventType::ProcessAccess:
            recentProcessAccess++;
            break;
        case EventType::ModuleLoad:
            recentModuleLoad++;
            break;
        default:
            break;
        }
    }

    // ============================================================
    // 28-31 : Activité récente
    // ============================================================
    features.push_back(LogNormalize((float)recentNet, 50.0f));          // 28
    features.push_back(LogNormalize((float)recentFile, 50.0f));         // 29
    features.push_back(LogNormalize((float)recentReg, 50.0f));          // 30
    features.push_back(LogNormalize((float)recentTotal, 100.0f));       // 31

    // ============================================================
    // 32-40 : Compteurs détaillés (sans registry_rename_count_log)
    // ============================================================
    features.push_back(LogNormalize((float)ctx.networkTrafficCount, 100.0f));  // 32
    features.push_back(LogNormalize((float)ctx.fileReadCount, 100.0f));        // 33
    features.push_back(LogNormalize((float)ctx.fileWriteCount, 100.0f));       // 34
    features.push_back(LogNormalize((float)ctx.fileDeleteCount, 50.0f));       // 35
    features.push_back(LogNormalize((float)ctx.registryCreateCount, 50.0f));   // 36
    features.push_back(LogNormalize((float)ctx.registrySetCount, 50.0f));      // 37
    features.push_back(LogNormalize((float)ctx.registryDeleteCount, 50.0f));   // 38
    features.push_back(LogNormalize((float)ctx.moduleLoadCount, 100.0f));      // 39
    features.push_back(LogNormalize((float)ctx.processAccessCount, 50.0f));    // 40

    // ============================================================
    // 41-44 : Activité récente détaillée
    // ============================================================
    features.push_back(LogNormalize((float)recentNetTraffic, 100.0f));         // 41
    features.push_back(LogNormalize((float)recentFileWriteDelete, 100.0f));    // 42
    features.push_back(LogNormalize((float)recentProcessAccess, 50.0f));       // 43
    features.push_back(LogNormalize((float)recentModuleLoad, 100.0f));         // 44

    // ============================================================
    // 45-48 : Ratios détaillés + flag 
    // ============================================================
    const float total_file_ops = (float)(ctx.fileReadCount + ctx.fileWriteCount + ctx.fileDeleteCount) + 1.0f;
    const float total_registry_ops = (float)(ctx.registryCreateCount + ctx.registrySetCount + ctx.registryDeleteCount) + 1.0f;

    features.push_back(ctx.fileWriteCount / total_file_ops);                    // 45
    features.push_back(ctx.fileDeleteCount / total_file_ops);                   // 46
    features.push_back(ctx.registrySetCount / total_registry_ops);              // 47
    features.push_back(ctx.processAccessCount > 0 ? 1.0f : 0.0f);               // 48

    // ============================================================
    // 49-72 : Features de corrélation
    // ============================================================
    if (corrEngine && !ctx.guid.empty()) {
        const std::string guid = wstringToString(ctx.guid);
        BehavioralFeatures corr = corrEngine->getProcessFeatures(guid);
        AncestryInfo ancestry = corrEngine->getProcessAncestry(guid);
        auto alerts = corrEngine->getAlertsForProcess(guid);

        features.push_back((float)corr.graph_centrality);                       // 49
        features.push_back((float)corr.betweenness_centrality);                 // 50
        features.push_back((float)corr.clustering_coefficient);                 // 51
        features.push_back((float)corr.event_burst_score);                      // 52
        features.push_back((float)corr.periodicity_score);                      // 53
        features.push_back((float)corr.beaconing_score);                        // 54 ← valeur brute originale
        features.push_back((float)corr.kill_chain_progression);                 // 55
        features.push_back((float)corr.network_diversity);                      // 56
        features.push_back((float)corr.registry_tampering_score);               // 57
        features.push_back((float)corr.process_access_risk);                    // 58 ← valeur brute originale
        features.push_back((float)corr.module_load_risk);                       // 59 ← valeur brute originale
        features.push_back((float)corr.file_destruction_score);                 // 60 ← valeur brute originale
        features.push_back((float)corr.persistence_abuse_score);                // 61 ← valeur brute originale
        features.push_back((float)corr.lolbin_activity_score);                  // 62 ← valeur brute originale
        features.push_back((float)corr.cross_domain_activity_score);            // 63 ← valeur brute originale

        features.push_back(std::min(1.0f, (float)ancestry.depth / 10.0f));      // 64
        features.push_back(ancestry.has_suspicious_ancestor ? 1.0f : 0.0f);     // 65
        features.push_back((float)ancestry.parent_reputation);                   // 66

        features.push_back(LogNormalize((float)alerts.size(), 20.0f));           // 67

        float maxAlertScore = 0.0f;
        for (const auto& alert : alerts) {
            maxAlertScore = std::max(maxAlertScore, (float)alert.score);
        }
        features.push_back(maxAlertScore);                                       // 68

        // Parent info (gardé comme dans ton original)
        std::string parentGuid = wstringToString(ctx.parentGuid);
        std::string parentName = "";
        bool parentIsElevated = false;
        bool parentIsMalicious = false;

        if (corrEngine && !parentGuid.empty()) {
            auto parentNode = corrEngine->getNodeIndex().getNode(parentGuid);
            if (parentNode) {
                parentName = parentNode->name;
                auto elevated = corrEngine->getNodeIndex().getMetric(parentGuid, "is_elevated");
                parentIsElevated = elevated.has_value() && (*elevated > 0.5);
            }
            auto parentAlerts = corrEngine->getAlertsForProcess(parentGuid);
            parentIsMalicious = !parentAlerts.empty();
        }

        bool parent_is_shell = (parentName.find("cmd.exe") != std::string::npos ||
            parentName.find("powershell.exe") != std::string::npos ||
            parentName.find("wscript.exe") != std::string::npos ||
            parentName.find("cscript.exe") != std::string::npos ||
            parentName.find("mshta.exe") != std::string::npos);
        features.push_back(parent_is_shell ? 1.0f : 0.0f);                       // 69

        bool is_elevated = ctx.isElevated;
        features.push_back(is_elevated ? 1.0f : 0.0f);                           // 70

        bool integrity_changed = (is_elevated && !parentIsElevated);
        features.push_back(integrity_changed ? 1.0f : 0.0f);                     // 71

        features.push_back(parentIsMalicious ? 1.0f : 0.0f);
    }
    else {
        for (int i = 0; i < 24; i++) {
            features.push_back(0.0f);
        }
    }
    
    if (lastEventTime.size() > 10000) {
		uint64_t cutoff = current_time_ms - 420000;  
        for (auto it = lastEventTime.begin(); it != lastEventTime.end(); ) {
            if (it->second < cutoff) {
                it = lastEventTime.erase(it);
            }
            else {
                ++it;
            }
        }
    }

  

    return features;
}

std::vector<std::string> FeatureExtractor::GetFeatureNames()
{
    return {
        "child_count_log",              // 0
        "network_count_log",            // 1
        "file_count_log",               // 2
        "registry_count_log",           // 3
        "network_ratio",                // 4
        "file_ratio",                   // 5
        "registry_ratio",               // 6
        "age_normalized",               // 7
        "is_alive",                     // 8
        "activity_frequency",           // 9
        "is_browser",                   // 10
        "is_script_engine",             // 11
        "is_system_process",            // 12
        "cmdline_length_norm",          // 13
        "cmdline_entropy",              // 14
        "cmd_suspicious_score",         // 15
        "arg_count_norm",               // 16
        "is_crashpad",                  // 17
        "has_prefetch",                 // 18
        "is_official_build",            // 19
        "has_url",                      // 20
        "path_depth_norm",              // 21
        "is_system_dir",                // 22
        "has_sensitive_path",           // 23
        "hour_sin",                     // 24
        "hour_cos",                     // 25
        "time_since_start_norm",        // 26
        "time_since_last_norm",         // 27
        "recent_network_log",           // 28
        "recent_file_log",              // 29
        "recent_registry_log",          // 30
        "recent_total_log",             // 31
        "network_traffic_count_log",    // 32
        "file_read_count_log",          // 33
        "file_write_count_log",         // 34
        "file_delete_count_log",        // 35
        "registry_create_count_log",    // 36
        "registry_set_count_log",       // 37
        "registry_delete_count_log",    // 38
        "module_load_count_log",        // 39
        "process_access_count_log",     // 40
        "recent_network_traffic_log",   // 41
        "recent_file_write_delete_log", // 42
        "recent_process_access_log",    // 43
        "recent_module_load_log",       // 44
        "file_write_ratio",             // 45
        "file_delete_ratio",            // 46
        "registry_set_ratio",           // 47
        "has_process_access",           // 48
        "graph_centrality",             // 49
        "betweenness_centrality",       // 50
        "clustering_coefficient",       // 51
        "event_burst_score",            // 52
        "periodicity_score",            // 53
        "beaconing_score",              // 54
        "kill_chain_progression",       // 55
        "network_diversity",            // 56
        "registry_tampering_score",     // 57
        "process_access_risk",          // 58
        "module_load_risk",             // 59
        "file_destruction_score",       // 60
        "persistence_abuse_score",      // 61
        "lolbin_activity_score",        // 62
        "cross_domain_activity_score",  // 63
        "depth_normalized",             // 64
        "has_suspicious_ancestor",      // 65
        "parent_reputation",            // 66
        "alert_count_log",              // 67
        "max_alert_score",              // 68
        "parent_is_shell",              // 69
        "is_elevated",                  // 70
        "integrity_changed",            // 71
        "parent_is_malicious"           // 72
    };
}


void FeatureExtractor::SetNormalizationParams(const std::vector<float>& mins, const std::vector<float>& maxs)
{
    feature_mins_ = mins;
    feature_maxs_ = maxs;
    use_normalization_ = true;
}

void FeatureExtractor::Normalize(std::vector<float>& features)
{
    if (!use_normalization_ || features.size() != feature_mins_.size() || features.size() != feature_maxs_.size()) {
        return;
    }

    for (size_t i = 0; i < features.size(); i++) {
        const float range = feature_maxs_[i] - feature_mins_[i];
        if (range > 0) {
            features[i] = (features[i] - feature_mins_[i]) / range;
        }
        features[i] = std::max(0.0f, std::min(1.0f, features[i]));
    }
}
