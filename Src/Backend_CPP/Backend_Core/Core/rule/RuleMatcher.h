#pragma once
#include "SecurityEvent.h"
#include "ProcessTracker.h"
#include "RuleLoader.h"
#include <optional>
#include <regex>

class RuleMatcher {
public:
    RuleMatcher(ProcessTracker* tracker);
    bool MatchCondition(const SecurityEvent& ev, const RuleCondition& cond, std::string* evidence = nullptr) const;

private:
    ProcessTracker* m_tracker;

    bool MatchField(const SecurityEvent& ev, const std::string& field, std::string& outValue) const;
    std::optional<ProcessContext> GetProcessContext(const SecurityEvent& ev) const;
    std::optional<ProcessContext> GetParentContext(const SecurityEvent& ev) const;
    bool CompareEq(const std::string& actual, const std::string& expected, bool caseSensitive) const;
    bool CompareContains(const std::string& actual, const std::string& expected, bool caseSensitive) const;
    bool CompareStartsWith(const std::string& actual, const std::string& expected, bool caseSensitive) const;
    bool CompareEndsWith(const std::string& actual, const std::string& expected, bool caseSensitive) const;
    bool CompareRegex(const std::string& actual, const std::string& pattern, bool caseSensitive) const;
    bool CompareWildcard(const std::string& actual, const std::string& pattern, bool caseSensitive) const;
    bool CompareNumeric(const std::string& actual, const std::string& expected, const std::string& op) const;

    bool CompareValues(const std::string& actual, const RuleCondition& cond, std::string& matchedValue) const;
    mutable std::unordered_map<std::string, std::regex> m_regexCache;
    mutable std::shared_mutex m_cacheMutex;

    const std::regex& getOrCompile(const std::string& pattern, bool caseSensitive) const;
};
