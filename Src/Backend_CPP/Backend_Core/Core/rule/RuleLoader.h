#pragma once
#include <string>
#include <vector>
#include <optional>
#include <nlohmann/json.hpp>

using json = nlohmann::json;

struct RuleCondition {
    std::string field;
    std::string op{ "eq" };
    std::string value;
    std::vector<std::string> values;
    bool case_sensitive{ false };
    bool match_all{ false };
};

struct RuleDefinition {
    std::string id;
    std::string name;
    std::string description;
    std::string category;
    std::string family;
    float score{ 0.0f };
    int severity{ 0 };
    std::vector<RuleCondition> conditions;
    std::string condition_logic{ "all" };
    std::vector<std::string> tags;
    bool enabled{ true };
};

class RuleLoader {
public:
    static std::optional<std::vector<RuleDefinition>> LoadFromFile(const std::string& path);
};
