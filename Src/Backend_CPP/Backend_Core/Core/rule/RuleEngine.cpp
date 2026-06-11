#include "RuleEngine.h"

#include <algorithm>
#include <cctype>
#include <iostream>
#include "StringUtils.h"
#include <unordered_set>
RuleEngine::RuleEngine() = default;

RuleEngine::~RuleEngine() {
    if (m_reloadThread.joinable()) {
        m_reloadRequested = false;
        m_reloadThread.join();
    }
}

void RuleEngine::Initialize(ProcessTracker* tracker) {
    m_tracker = tracker;
    m_matcher = std::make_unique<RuleMatcher>(tracker);
}

bool RuleEngine::LoadRules(const std::string& filepath) {
    auto rules = RuleLoader::LoadFromFile(filepath);
    if (!rules) {
        return false;
    }

    std::lock_guard<std::mutex> lock(m_rulesMutex);
    m_rules = *rules;
    m_configPath = filepath;

    std::cout << "[RuleEngine] " << m_rules.size()
              << " rules loaded from " << filepath << std::endl;
    return true;
}

std::vector<RuleVerdict> RuleEngine::EvaluateAll(const SecurityEvent& ev) {
    std::lock_guard<std::mutex> lock(m_rulesMutex);

    std::vector<RuleVerdict> verdicts;
    verdicts.reserve(m_rules.size());

    for (const auto& rule : m_rules) {
        if (!rule.enabled) {
            continue;
        }

        std::string evidence;
        if (!RuleApplies(ev, rule, evidence)) {
            continue;
        }

        RuleVerdict verdict;
        verdict.ruleId = rule.id;
        verdict.ruleName = rule.name;
        verdict.category = rule.category;
        verdict.family = rule.family;
        verdict.score = rule.score;
        verdict.severity = rule.severity;
        verdict.evidence = evidence.empty() ? ("Rule matched: " + rule.name) : evidence;
        verdict.tags = rule.tags;
        verdict.timestamp_ms = ev.timestamp_ms;
        verdicts.push_back(std::move(verdict));
    }

    std::sort(
        verdicts.begin(),
        verdicts.end(),
        [](const RuleVerdict& left, const RuleVerdict& right) {
            if (left.severity != right.severity) {
                return left.severity > right.severity;
            }
            if (left.score != right.score) {
                return left.score > right.score;
            }
            return left.ruleName < right.ruleName;
        });

    return verdicts;
}

std::optional<RuleVerdict> RuleEngine::Evaluate(const SecurityEvent& ev) {
    auto verdicts = EvaluateAll(ev);
    if (verdicts.empty()) {
        return std::nullopt;
    }

    return verdicts.front();
}
// ========== WHITELIST DES PROCESSUS SYSTÈME ==========
static const std::unordered_set<std::string> SYSTEM_WHITELIST = {
    "svchost.exe", "services.exe", "lsass.exe", "csrss.exe",
    "winlogon.exe", "smss.exe", "wininit.exe", "spoolsv.exe",
    "chrome.exe", "firefox.exe", "msedge.exe", "brave.exe",
    "discord.exe", "devenv.exe", "explorer.exe", "msmpeng.exe",
    "epicgameslauncher.exe", "nvcontainer.exe", "nvdisplay.container.exe",
    "taskhostw.exe", "sihost.exe", "ctfmon.exe", "runtimebroker.exe",
    "searchapp.exe", "startmenuexperiencehost.exe", "systemsettings.exe",
    "textinputhost.exe", "dwm.exe", "conhost.exe"
};

static bool IsWhitelistedProcess(const std::string& processName) {
    std::string lower = processName;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
    return SYSTEM_WHITELIST.find(lower) != SYSTEM_WHITELIST.end();
}



bool RuleEngine::RuleApplies(const SecurityEvent& ev, const RuleDefinition& rule, std::string& evidence) {
    std::string processName = wstringToString(ev.process_name);
    std::transform(processName.begin(), processName.end(), processName.begin(), ::tolower);

  
    static const std::unordered_set<std::string> CRITICAL_THREATS = {
        "mimikatz.exe", "cobaltstrike.exe", "metasploit.exe", "msfconsole.exe"
    };

    if (IsWhitelistedProcess(processName) &&
        CRITICAL_THREATS.find(processName) == CRITICAL_THREATS.end()) {
        return false;  
    }
  

    if (m_matcher == nullptr || rule.conditions.empty()) {
        return false;
    }

    std::string logic = rule.condition_logic.empty() ? "all" : rule.condition_logic;
    std::transform(
        logic.begin(),
        logic.end(),
        logic.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    const bool matchAny = (logic == "any");
    std::vector<std::string> matchedConditions;
    matchedConditions.reserve(rule.conditions.size());

    if (matchAny) {
        for (const auto& condition : rule.conditions) {
            std::string conditionEvidence;
            if (m_matcher->MatchCondition(ev, condition, &conditionEvidence)) {
                matchedConditions.push_back(std::move(conditionEvidence));
            }
        }

        if (matchedConditions.empty()) {
            return false;
        }
    }
    else {
        for (const auto& condition : rule.conditions) {
            std::string conditionEvidence;
            if (!m_matcher->MatchCondition(ev, condition, &conditionEvidence)) {
                return false;
            }
            matchedConditions.push_back(std::move(conditionEvidence));
        }
    }

    evidence.clear();
    for (std::size_t i = 0; i < matchedConditions.size(); ++i) {
        if (i != 0) {
            evidence += "; ";
        }
        evidence += matchedConditions[i];
    }

    return true;
}

void RuleEngine::HotReload() {
    if (m_configPath.empty()) {
        return;
    }

    LoadRules(m_configPath);
    std::cout << "[RuleEngine] Rules reloaded from " << m_configPath << std::endl;
}
