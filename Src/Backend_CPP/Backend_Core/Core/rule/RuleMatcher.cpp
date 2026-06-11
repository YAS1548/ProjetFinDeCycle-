#include "RuleMatcher.h"

#include "../StringUtils.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <optional>
#include <sstream>
#include <unordered_map>

namespace {
std::string ToLowerCopy(std::string value)
{
    std::transform(
        value.begin(),
        value.end(),
        value.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return value;
}

std::string BoolToString(bool value)
{
    return value ? "true" : "false";
}

std::string EventTypeToString(EventType type)
{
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

std::string EventSourceToString(EventSource source)
{
    switch (source) {
    case EventSource::ETW: return "ETW";
    case EventSource::WMI: return "WMI";
    case EventSource::SYSMON: return "SYSMON";
    default: return "Unknown";
    }
}

std::string BaseNameFromPath(const std::string& path)
{
    const std::size_t pos = path.find_last_of("\\/");
    return (pos == std::string::npos) ? path : path.substr(pos + 1);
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
        case '?':
            regex += '.';
            break;
        case '.':
        case '\\':
        case '+':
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

std::optional<double> ParseDouble(const std::string& value)
{
    if (value.empty()) {
        return std::nullopt;
    }

    char* end = nullptr;
    const double parsed = std::strtod(value.c_str(), &end);
    if (end == value.c_str() || *end != '\0') {
        return std::nullopt;
    }

    return parsed;
}

std::optional<std::string> GetAttributeValue(
    const std::unordered_map<std::string, std::string>& attributes,
    const std::string& key)
{
    auto it = attributes.find(key);
    if (it == attributes.end()) {
        return std::nullopt;
    }

    return it->second;
}

std::string GetPrimaryObjectPath(const SecurityEvent& ev)
{
    if (!ev.details.empty()) {
        return wstringToString(ev.details);
    }

    static const char* kAttributeKeys[] = {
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

    for (const auto* key : kAttributeKeys) {
        auto value = GetAttributeValue(ev.attributes, key);
        if (value.has_value() && !value->empty()) {
            return *value;
        }
    }

    return {};
}

std::string GetIpScope(const std::string& ip)
{
    if (ip.empty()) {
        return {};
    }

    unsigned int a = 0;
    unsigned int b = 0;
    unsigned int c = 0;
    unsigned int d = 0;
    char tail = '\0';

    std::istringstream stream(ip);
    char dot1 = '\0';
    char dot2 = '\0';
    char dot3 = '\0';

    if ((stream >> a >> dot1 >> b >> dot2 >> c >> dot3 >> d) &&
        dot1 == '.' && dot2 == '.' && dot3 == '.' &&
        !(stream >> tail)) {
        if (a == 10 || a == 127) {
            return (a == 127) ? "loopback" : "private";
        }
        if (a == 192 && b == 168) {
            return "private";
        }
        if (a == 172 && b >= 16 && b <= 31) {
            return "private";
        }
        if (a == 169 && b == 254) {
            return "linklocal";
        }
        return "public";
    }

    return "invalid";
}
}

RuleMatcher::RuleMatcher(ProcessTracker* tracker)
    : m_tracker(tracker)
{
}

bool RuleMatcher::MatchCondition(const SecurityEvent& ev, const RuleCondition& cond, std::string* evidence) const
{
    std::string actualValue;
    if (!MatchField(ev, cond.field, actualValue)) {
        return false;
    }

    std::string matchedValue;
    if (!CompareValues(actualValue, cond, matchedValue)) {
        return false;
    }

    if (evidence != nullptr) {
        const std::string printableValue = matchedValue.empty() ? actualValue : matchedValue;
        *evidence = cond.field + " " + cond.op + " " + printableValue;
    }

    return true;
}

std::optional<ProcessContext> RuleMatcher::GetProcessContext(const SecurityEvent& ev) const
{
    if (m_tracker == nullptr) {
        return std::nullopt;
    }

    if (!ev.process_guid.empty()) {
        ProcessContext ctx = m_tracker->GetProcessInfoByGuid(ev.process_guid);
        if (ctx.pid != 0 || !ctx.guid.empty()) {
            return ctx;
        }
    }

    if (ev.pid != 0) {
        ProcessContext ctx = m_tracker->GetProcessInfo(ev.pid);
        if (ctx.pid != 0 || !ctx.guid.empty()) {
            return ctx;
        }
    }

    return std::nullopt;
}

std::optional<ProcessContext> RuleMatcher::GetParentContext(const SecurityEvent& ev) const
{
    if (m_tracker == nullptr) {
        return std::nullopt;
    }

    if (!ev.parent_guid.empty()) {
        ProcessContext ctx = m_tracker->GetProcessInfoByGuid(ev.parent_guid);
        if (ctx.pid != 0 || !ctx.guid.empty()) {
            return ctx;
        }
    }

    auto processCtx = GetProcessContext(ev);
    if (!processCtx.has_value()) {
        return std::nullopt;
    }

    if (processCtx->ppid == 0) {
        return std::nullopt;
    }

    ProcessContext parentCtx = m_tracker->GetProcessInfo(processCtx->ppid);
    if (parentCtx.pid != 0 || !parentCtx.guid.empty()) {
        return parentCtx;
    }

    return std::nullopt;
}

bool RuleMatcher::MatchField(const SecurityEvent& ev, const std::string& field, std::string& outValue) const
{
    const std::string normalizedField = ToLowerCopy(field);

    if (normalizedField == "process_name") {
        outValue = wstringToString(ev.process_name);
        return true;
    }

    if (normalizedField == "process_basename" || normalizedField == "image_name") {
        const std::string imagePath = !ev.image_path.empty()
            ? wstringToString(ev.image_path)
            : wstringToString(ev.process_name);
        outValue = BaseNameFromPath(imagePath);
        return true;
    }

    if (normalizedField == "command_line") {
        outValue = wstringToString(ev.command_line);
        return true;
    }

    if (normalizedField == "image_path") {
        outValue = wstringToString(ev.image_path);
        return true;
    }

    if (normalizedField == "user") {
        outValue = wstringToString(ev.user);
        return true;
    }

    if (normalizedField == "details" || normalizedField == "object" || normalizedField == "object_path") {
        outValue = GetPrimaryObjectPath(ev);
        return true;
    }

    if (normalizedField == "dst_ip") {
        outValue = ev.dst_ip;
        return true;
    }

    if (normalizedField == "src_ip") {
        outValue = ev.src_ip;
        return true;
    }

    if (normalizedField == "dst_ip_scope") {
        outValue = GetIpScope(ev.dst_ip);
        return true;
    }

    if (normalizedField == "src_ip_scope") {
        outValue = GetIpScope(ev.src_ip);
        return true;
    }

    if (normalizedField == "dst_port") {
        outValue = std::to_string(ev.dst_port);
        return true;
    }

    if (normalizedField == "src_port") {
        outValue = std::to_string(ev.src_port);
        return true;
    }

    if (normalizedField == "type") {
        outValue = EventTypeToString(ev.type);
        return true;
    }

    if (normalizedField == "source") {
        outValue = EventSourceToString(ev.source);
        return true;
    }

    if (normalizedField == "pid") {
        outValue = std::to_string(ev.pid);
        return true;
    }

    if (normalizedField == "ppid") {
        outValue = std::to_string(ev.ppid);
        return true;
    }

    if (normalizedField == "target_pid") {
        outValue = std::to_string(ev.target_pid);
        return true;
    }

    if (normalizedField == "process_guid") {
        outValue = wstringToString(ev.process_guid);
        return true;
    }

    if (normalizedField == "parent_guid") {
        outValue = wstringToString(ev.parent_guid);
        return true;
    }

    if (normalizedField == "target_process_guid") {
        outValue = wstringToString(ev.target_process_guid);
        return true;
    }

    if (normalizedField == "target_process_name") {
        outValue = wstringToString(ev.target_process_name);
        return true;
    }

    if (normalizedField == "is_elevated") {
        outValue = BoolToString(ev.isElevated);
        return true;
    }

    if (normalizedField == "integrity_level") {
        outValue = wstringToString(ev.integrityLevel);
        return true;
    }

    if (normalizedField == "session_id") {
        outValue = std::to_string(ev.sessionId);
        return true;
    }

    auto processCtx = GetProcessContext(ev);
    if (normalizedField == "sha256") {
        outValue = processCtx.has_value() ? wstringToString(processCtx->sha256) : "";
        return true;
    }

    if (normalizedField == "parent_name" || normalizedField == "parent_process_name") {
        if (processCtx.has_value() && !processCtx->parentName.empty()) {
            outValue = wstringToString(processCtx->parentName);
            return true;
        }

        auto parentCtx = GetParentContext(ev);
        outValue = parentCtx.has_value() ? wstringToString(parentCtx->imageName) : "";
        return true;
    }

    if (normalizedField == "parent_is_elevated") {
        auto parentCtx = GetParentContext(ev);
        outValue = BoolToString(parentCtx.has_value() && parentCtx->isElevated);
        return true;
    }

    if (normalizedField == "parent_is_suspicious") {
        auto parentCtx = GetParentContext(ev);
        outValue = BoolToString(parentCtx.has_value() && parentCtx->parentIsSuspicious);
        return true;
    }

    const std::string attrPrefix = "attributes.";
    if (normalizedField.rfind(attrPrefix, 0) == 0) {
        auto value = GetAttributeValue(ev.attributes, field.substr(attrPrefix.size()));
        if (!value.has_value()) {
            value = GetAttributeValue(ev.attributes, normalizedField.substr(attrPrefix.size()));
        }
        if (!value.has_value()) {
            return false;
        }
        outValue = *value;
        return true;
    }

    const std::string attrColonPrefix = "attr:";
    if (normalizedField.rfind(attrColonPrefix, 0) == 0) {
        auto value = GetAttributeValue(ev.attributes, field.substr(attrColonPrefix.size()));
        if (!value.has_value()) {
            value = GetAttributeValue(ev.attributes, normalizedField.substr(attrColonPrefix.size()));
        }
        if (!value.has_value()) {
            return false;
        }
        outValue = *value;
        return true;
    }

    auto directAttribute = GetAttributeValue(ev.attributes, field);
    if (!directAttribute.has_value()) {
        directAttribute = GetAttributeValue(ev.attributes, normalizedField);
    }

    if (directAttribute.has_value()) {
        outValue = *directAttribute;
        return true;
    }

    return false;
}

bool RuleMatcher::CompareEq(const std::string& actual, const std::string& expected, bool caseSensitive) const
{
    if (caseSensitive) {
        return actual == expected;
    }

    return ToLowerCopy(actual) == ToLowerCopy(expected);
}

bool RuleMatcher::CompareContains(const std::string& actual, const std::string& expected, bool caseSensitive) const
{
    if (caseSensitive) {
        return actual.find(expected) != std::string::npos;
    }

    const std::string actualLower = ToLowerCopy(actual);
    const std::string expectedLower = ToLowerCopy(expected);
    return actualLower.find(expectedLower) != std::string::npos;
}

bool RuleMatcher::CompareStartsWith(const std::string& actual, const std::string& expected, bool caseSensitive) const
{
    if (expected.size() > actual.size()) {
        return false;
    }

    if (caseSensitive) {
        return actual.compare(0, expected.size(), expected) == 0;
    }

    const std::string actualLower = ToLowerCopy(actual);
    const std::string expectedLower = ToLowerCopy(expected);
    return actualLower.compare(0, expectedLower.size(), expectedLower) == 0;
}

bool RuleMatcher::CompareEndsWith(const std::string& actual, const std::string& expected, bool caseSensitive) const
{
    if (expected.size() > actual.size()) {
        return false;
    }

    if (caseSensitive) {
        return actual.compare(actual.size() - expected.size(), expected.size(), expected) == 0;
    }

    const std::string actualLower = ToLowerCopy(actual);
    const std::string expectedLower = ToLowerCopy(expected);
    return actualLower.compare(actualLower.size() - expectedLower.size(), expectedLower.size(), expectedLower) == 0;
}

bool RuleMatcher::CompareRegex(const std::string& actual, const std::string& pattern, bool caseSensitive) const
{
    try {
        const std::regex& re = getOrCompile(pattern, caseSensitive);
        return std::regex_search(actual, re);
    }
    catch (...) {
        return false;
    }
}

bool RuleMatcher::CompareWildcard(const std::string& actual, const std::string& pattern, bool caseSensitive) const
{
    return CompareRegex(actual, WildcardToRegex(pattern), caseSensitive);
}

bool RuleMatcher::CompareNumeric(const std::string& actual, const std::string& expected, const std::string& op) const
{
    const auto actualValue = ParseDouble(actual);
    const auto expectedValue = ParseDouble(expected);

    if (!actualValue.has_value() || !expectedValue.has_value()) {
        return false;
    }

    if (op == "gt") {
        return *actualValue > *expectedValue;
    }
    if (op == "gte") {
        return *actualValue >= *expectedValue;
    }
    if (op == "lt") {
        return *actualValue < *expectedValue;
    }
    if (op == "lte") {
        return *actualValue <= *expectedValue;
    }

    return false;
}

bool RuleMatcher::CompareValues(const std::string& actual, const RuleCondition& cond, std::string& matchedValue) const
{
    std::vector<std::string> candidates = cond.values;
    if (candidates.empty() && !cond.value.empty()) {
        candidates.push_back(cond.value);
    }

    const std::string op = ToLowerCopy(cond.op);
    if (op == "exists") {
        return !actual.empty();
    }
    if (op == "not_exists") {
        return actual.empty();
    }

    if (candidates.empty()) {
        return false;
    }

    auto evaluateCandidate = [&](const std::string& candidate) {
        if (op == "eq" || op == "ieq" || op == "parent_eq") {
            return CompareEq(actual, candidate, op == "eq" ? cond.case_sensitive : false);
        }
        if (op == "contains" || op == "icontains") {
            return CompareContains(actual, candidate, op == "contains" ? cond.case_sensitive : false);
        }
        if (op == "starts_with") {
            return CompareStartsWith(actual, candidate, cond.case_sensitive);
        }
        if (op == "ends_with") {
            return CompareEndsWith(actual, candidate, cond.case_sensitive);
        }
        if (op == "regex" || op == "iregex") {
            return CompareRegex(actual, candidate, op == "regex" ? cond.case_sensitive : false);
        }
        if (op == "wildcard" || op == "iwildcard") {
            return CompareWildcard(actual, candidate, op == "wildcard" ? cond.case_sensitive : false);
        }
        if (op == "in" || op == "one_of") {
            return CompareEq(actual, candidate, cond.case_sensitive);
        }
        if (op == "gt" || op == "gte" || op == "lt" || op == "lte") {
            return CompareNumeric(actual, candidate, op);
        }
        return false;
    };

    if (op == "neq" || op == "not_eq") {
        for (const auto& candidate : candidates) {
            if (CompareEq(actual, candidate, cond.case_sensitive)) {
                matchedValue = candidate;
                return false;
            }
        }
        return true;
    }

    if (op == "not_contains") {
        for (const auto& candidate : candidates) {
            if (CompareContains(actual, candidate, cond.case_sensitive)) {
                matchedValue = candidate;
                return false;
            }
        }
        return true;
    }

    if (op == "not_regex") {
        for (const auto& candidate : candidates) {
            if (CompareRegex(actual, candidate, cond.case_sensitive)) {
                matchedValue = candidate;
                return false;
            }
        }
        return true;
    }

    if (op == "not_in") {
        for (const auto& candidate : candidates) {
            if (CompareEq(actual, candidate, cond.case_sensitive)) {
                matchedValue = candidate;
                return false;
            }
        }
        return true;
    }

    if (cond.match_all) {
        for (const auto& candidate : candidates) {
            if (!evaluateCandidate(candidate)) {
                return false;
            }
        }
        matchedValue = candidates.front();
        return true;
    }

    for  (const auto& candidate : candidates) {
        if (evaluateCandidate(candidate)) {
            matchedValue = candidate;
            return true;
        }
    }

    return false;
}
const std::regex& RuleMatcher::getOrCompile(const std::string& pattern, bool caseSensitive) const
{
   
    {
        std::shared_lock lock(m_cacheMutex);
        auto it = m_regexCache.find(pattern);
        if (it != m_regexCache.end()) {
            return it->second;
        }
    }
    auto flags = caseSensitive
        ? std::regex_constants::ECMAScript
        : std::regex_constants::ECMAScript | std::regex_constants::icase;

    std::unique_lock lock(m_cacheMutex);

    auto it = m_regexCache.find(pattern);
    if (it != m_regexCache.end()) {
        return it->second;
    }

    auto [newIt, _] = m_regexCache.emplace(pattern, std::regex{ pattern, flags });
    return newIt->second;
}
