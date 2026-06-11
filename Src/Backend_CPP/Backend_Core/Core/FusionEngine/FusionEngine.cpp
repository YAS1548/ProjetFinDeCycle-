#include "FusionEngine.h"
#include "../StringUtils.h"
#include <chrono>
#include <iostream>
#include <algorithm>

#ifdef max
#undef max
#endif

#ifdef min
#undef min
#endif

// ================= CONSTRUCTOR / DESTRUCTOR =================

FusionEngine::FusionEngine() {
    m_sweeper = std::thread(&FusionEngine::sweeperLoop, this);
}

FusionEngine::~FusionEngine() {
    m_running = false;
    m_cv.notify_all();
    if (m_sweeper.joinable()) {
        m_sweeper.join();
    }
}

// ================= TIME =================

// Timestamp cohérent avec les events Sysmon / Unix epoch
uint64_t FusionEngine::nowMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
}

// ================= INIT =================

void FusionEngine::initialize(std::shared_ptr<CorrelationEngine> corrEngine,
    RuleEngine* ruleEngine)
{
    if (!corrEngine || !ruleEngine) {
        if (m_debug) {
            std::cerr << "[FUSION][INIT] Invalid engine pointers" << std::endl;
        }
        return;
    }

    std::lock_guard<std::mutex> lock(m_initMutex);

    if (m_initialized) {
        if (m_debug) {
            std::cout << "[FUSION][INIT] Already initialized" << std::endl;
        }
        return;
    }

    m_corrEngine = std::move(corrEngine);
    m_ruleEngine = ruleEngine;
    m_initialized = true;

    if (m_debug) {
        std::cout << "[FUSION][INIT] Initialized successfully" << std::endl;
    }
}

// ================= GUID NORMALIZATION =================

std::string FusionEngine::normalizeGuid(const std::wstring& wguid) {
    return wstringToString(wguid);
}

std::string FusionEngine::normalizeGuid(const std::string& guid) {
    return guid;
}

// ================= CONFIG =================

void FusionEngine::setFusionWindowMs(uint64_t ms) {
    m_fusionWindowMs = std::max<uint64_t>(100, ms);
}

void FusionEngine::setDebug(bool enabled) {
    m_debug = enabled;
}

void FusionEngine::setWeights(double rule, double pattern, double ml) {
    rule = std::max(0.0, rule);
    pattern = std::max(0.0, pattern);
    ml = std::max(0.0, ml);

    double total = rule + pattern + ml;
    if (total > 0.0) {
        m_ruleWeight = rule / total;
        m_patternWeight = pattern / total;
        m_mlWeight = ml / total;
    }
}

void FusionEngine::setMinScoreThreshold(double threshold) {
    m_minThreshold = std::max(0.0, std::min(1.0, threshold));
}

// ================= EVIDENCE =================

void FusionEngine::appendEvidenceUnique(PendingScores& p, const SecurityEvent& ev) {
    // V17 — cap evidence to prevent O(n) growth
    if (p.evidence.size() > 100) return;

    for (const auto& e : p.evidence) {
        if (e.timestamp_ms == ev.timestamp_ms && e.process_guid_str == ev.process_guid_str)
            return;
    }
    p.evidence.push_back(ev);
}



void FusionEngine::onRuleVerdict(const RuleVerdict& verdict, const SecurityEvent& event) {
    std::string guid = event.process_guid_str;
    auto& shard = m_shards[shardIndex(guid)];
    std::lock_guard<std::mutex> lock(shard.mutex);
    auto& p = shard.entries[guid];

    uint64_t ts = event.timestamp_ms > 0 ? event.timestamp_ms : nowMs();
    if (p.first_seen == 0) p.first_seen = ts;

    p.rule_score = std::max(p.rule_score, static_cast<double>(verdict.score));
    p.last_update = ts;
    p.has_rule = true;

    if (p.rule_name.empty()) p.rule_name = verdict.ruleName;
    if (p.rule_id.empty()) p.rule_id = verdict.ruleId;
    if (p.mitre_tactic.empty()) p.mitre_tactic = verdict.mitreTactic;
    if (p.mitre_technique.empty()) p.mitre_technique = verdict.mitreTechnique;
    appendEvidenceUnique(p, event);

    if (m_debug) {
        std::cout << "[FUSION] Rule verdict " << guid
            << " score=" << verdict.score << std::endl;
    }

    // tentative d'émission immédiate si la fenêtre est déjà atteinte
    fuseAndEmit(guid, shard);
}

void FusionEngine::onPatternAlert(const Alert& alert, const SecurityEvent& event) {
    std::string guid = normalizeGuid(alert.process_guid);
    auto& shard = m_shards[shardIndex(guid)];
    std::lock_guard<std::mutex> lock(shard.mutex);
    auto& p = shard.entries[guid];
    uint64_t ts = event.timestamp_ms > 0 ? event.timestamp_ms : nowMs();
    if (p.first_seen == 0) p.first_seen = ts;

    p.pattern_score = std::max(p.pattern_score, alert.score);
    p.last_update = ts;
    p.has_pattern = true;

    if (p.pattern_name.empty()) p.pattern_name = alert.rule_name;
    if (p.description.empty()) p.description = alert.description;
    if (p.mitre_tactic.empty()) p.mitre_tactic = alert.mitre_tactic;
    if (p.mitre_technique.empty()) p.mitre_technique = alert.mitre_technique;
    for (const auto& [key, value] : alert.metrics) {
        auto metricIt = p.metrics.find(key);
        if (metricIt == p.metrics.end()) {
            p.metrics.emplace(key, value);
        }
        else {
            metricIt->second = std::max(metricIt->second, value);
        }
    }
    for (auto& e : alert.evidence) {
        appendEvidenceUnique(p, e);
    }
    appendEvidenceUnique(p, event);

    if (m_debug) {
        std::cout << "[FUSION] Pattern alert " << guid
            << " score=" << alert.score << std::endl;
    }

    // tentative d'émission immédiate si la fenêtre est déjà atteinte
      fuseAndEmit(guid, shard);
}

void FusionEngine::onMLScore(const std::string& guid, double score, const SecurityEvent& event) {
    std::string normGuid = normalizeGuid(guid);
    auto& shard = m_shards[shardIndex(normGuid)];
    std::lock_guard<std::mutex> lock(shard.mutex);
    auto& p = shard.entries[normGuid];
    uint64_t ts = event.timestamp_ms > 0 ? event.timestamp_ms : nowMs();
    if (p.first_seen == 0) p.first_seen = ts;

    p.ml_score = std::max(p.ml_score, score);
    p.last_update = ts;
    p.has_ml = true;
    if (p.rule_name.empty()) {
        p.rule_name = "ML Detection"; 
    }
    if (m_debug) {
        /*std::string procName = wstringToString(event.process_name);
        std::cout << "[FUSION] ML score " << normGuid
                  << " (" << procName << ")"
                  << " score=" << score << std::endl;*/
    }

    
    fuseAndEmit(normGuid, shard);
}

// ================= CORE =================

bool FusionEngine::fuseAndEmit(const std::string& guid, Shard& shard) {
    auto it = shard.entries.find(guid);
    if (it == shard.entries.end()) return false;

    auto& p = it->second;
    uint64_t now = nowMs();

    // Attendre la fenêtre
    if (now - p.first_seen < m_fusionWindowMs) return false;

    double final = computeFinalScore(p.rule_score, p.pattern_score, p.ml_score);

    if (final < m_minThreshold) {
       // m_pending.erase(it);  // ← Supprimer si sous le seuil
        return true;
    }

    // ========== DÉDUPLICATION ==========
    std::string ruleKey = p.rule_name.empty() ? p.pattern_name : p.rule_name;
    auto& lastEmit = p.lastEmitTime[ruleKey];

    // Si déjà émis pour cette règle dans les 10 secondes → ignorer
    if (lastEmit > 0 && (now - lastEmit) < 10000) {
       /* if (m_debug) {
            std::cout << "[FUSION] Suppressed duplicate alert for " << ruleKey << std::endl;
        }*/
        
        return false;
    }
    lastEmit = now;
    // ===================================

    // Émettre l'alerte
    FusionAlert alert;
    static std::atomic<uint64_t> id{ 0 };

    alert.id = "FUSED_" + std::to_string(id.fetch_add(1));
    alert.final_score = final;
    alert.rule_score = p.rule_score;
    alert.pattern_score = p.pattern_score;
    alert.ml_score = p.ml_score;
    alert.timestamp = p.last_update;
    alert.process_guid = guid;
    alert.rule_name = !p.rule_name.empty() ? p.rule_name : p.pattern_name;
    alert.description = !p.description.empty() ? p.description : "Suspicious activity detected";
    alert.severity = determineSeverity(final);
    alert.evidence = std::move(p.evidence);
    alert.rule_id = p.rule_id;
    alert.mitre_tactic = p.mitre_tactic;
    alert.mitre_technique = p.mitre_technique;
    if (p.has_rule) alert.sources.push_back("rule");
    if (p.has_pattern) alert.sources.push_back("pattern");
    if (p.has_ml) alert.sources.push_back("ml");

    alert.metrics = p.metrics;
    alert.metrics["final_score"] = final;
    alert.metrics["rule_score"] = p.rule_score;
    alert.metrics["pattern_score"] = p.pattern_score;
    alert.metrics["ml_score"] = p.ml_score;
    alert.metrics["source_count"] = static_cast<double>(alert.sources.size());

    if (m_debug) {
        std::cout << "[FUSION] EMIT " << guid
            << " final=" << final
            << " (r=" << p.rule_score
            << " p=" << p.pattern_score
            << " m=" << p.ml_score << ")"
            << std::endl;
    }

    m_outputAlerts.enqueue(std::move(alert));
    m_emitted++;

    // ========== SUPPRIMER APRÈS ÉMISSION ==========
    //m_pending.erase(it);
    // ==============================================

    return true;
}

// ================= SWEEPER =================

void FusionEngine::sweeperLoop() {
    while (m_running) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        uint64_t now = nowMs();

        for (auto& shard : m_shards) {
            std::unique_lock<std::mutex> lock(shard.mutex, std::try_to_lock);
            if (!lock) continue;

            for (auto it = shard.entries.begin(); it != shard.entries.end(); ) {
                auto& p = it->second;
                uint64_t windowAge = now - p.first_seen;
                uint64_t age = now - p.last_update;

                if (windowAge >= m_fusionWindowMs) {
                    std::string guid = it->first;
                    bool removed = fuseAndEmit(guid, shard);
                    if (removed) {
                        it = shard.entries.erase(it);
                    }
                    else {
                        ++it;
                    }
                    continue;
                }

                if (age > m_ttlMs) {
                    it = shard.entries.erase(it);
                }
                else {
                    ++it;
                }
            }

            if (shard.entries.size() > MAX_PER_SHARD) {
                size_t toRemove = shard.entries.size() - MAX_PER_SHARD + (MAX_PER_SHARD / 10);
                std::vector<decltype(shard.entries.begin())> oldest;
                oldest.reserve(shard.entries.size());
                for (auto it2 = shard.entries.begin(); it2 != shard.entries.end(); ++it2) {
                    oldest.push_back(it2);
                }
                std::sort(oldest.begin(), oldest.end(),
                    [](const auto& a, const auto& b) {
                        return a->second.last_update < b->second.last_update;
                    });
                for (size_t i = 0; i < toRemove && i < oldest.size(); ++i) {
                    shard.entries.erase(oldest[i]);
                }
            }
        }
    }
}

// ================= SCORING =================

double FusionEngine::computeFinalScore(double r, double p, double m) const {
    double total = 0.0;
    double weightSum = 0.0;

    if (r > 0.0) { total += r * m_ruleWeight; weightSum += m_ruleWeight; }
    if (p > 0.0) { total += p * m_patternWeight; weightSum += m_patternWeight; }
    if (m > 0.0) { total += m * m_mlWeight; weightSum += m_mlWeight; }

    return weightSum > 0.0 ? total / weightSum : 0.0;
}

std::string FusionEngine::determineSeverity(double s) const {
    if (s >= 0.9) return "CRITICAL";
    if (s >= 0.7) return "HIGH";
    if (s >= 0.5) return "MEDIUM";
    return "LOW";
}

// ================= OUTPUT =================

std::vector<FusionAlert> FusionEngine::consumeAlerts() {
    std::vector<FusionAlert> out;
    FusionAlert a;
    moodycamel::ConsumerToken token(m_outputAlerts);

    while (m_outputAlerts.try_dequeue(token, a)) {
        out.push_back(std::move(a));
        m_consumed++;
    }

    return out;
}

// ================= STATS =================

FusionEngine::Stats FusionEngine::getStats() const {
    size_t total = 0;
    for (auto& shard : m_shards) {
        std::lock_guard<std::mutex> lock(shard.mutex);
        total += shard.entries.size();
    }
    return {
        total,
        m_emitted.load(),
        m_consumed.load()
    };
}
