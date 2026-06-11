#include "RuleLoader.h"
#include <fstream>
#include <iostream>

namespace {
std::string JsonValueToString(const json& value)
{
    if (value.is_string()) {
        return value.get<std::string>();
    }

    if (value.is_boolean()) {
        return value.get<bool>() ? "true" : "false";
    }

    if (value.is_number_integer()) {
        return std::to_string(value.get<long long>());
    }

    if (value.is_number_unsigned()) {
        return std::to_string(value.get<unsigned long long>());
    }

    if (value.is_number_float()) {
        return std::to_string(value.get<double>());
    }

    return value.dump();
}
}

std::optional<std::vector<RuleDefinition>> RuleLoader::LoadFromFile(const std::string& path) {
    std::ifstream file(path);
    if (!file.is_open()) {
        std::cerr << "[RuleLoader] Erreur : impossible d'ouvrir " << path << std::endl;
        return std::nullopt;
    }

    try {
        json j;
        file >> j;

        if (!j.contains("rules") || !j["rules"].is_array()) {
            std::cerr << "[RuleLoader] Erreur : le JSON doit contenir un tableau 'rules'" << std::endl;
            return std::nullopt;
        }

        std::vector<RuleDefinition> rules;
        rules.reserve(j["rules"].size());

        for (const auto& item : j["rules"]) {
            RuleDefinition def;
            def.id = item.value("id", "");
            def.name = item.value("name", "");
            def.description = item.value("description", "");
            def.category = item.value("category", "");
            def.family = item.value("family", "");
            def.score = item.value("score", 0.0f);
            def.severity = item.value("severity", 0);
            def.enabled = item.value("enabled", true);
            def.condition_logic = item.value("condition_logic", "all");

            if (item.contains("tags") && item["tags"].is_array()) {
                def.tags = item["tags"].get<std::vector<std::string>>();
            }

            if (!item.contains("conditions") || !item["conditions"].is_array()) {
                std::cerr << "[RuleLoader] Warning : regle sans conditions ignoree: " << def.name << std::endl;
                continue;
            }

            def.conditions.reserve(item["conditions"].size());
            for (const auto& cond : item["conditions"]) {
                RuleCondition c;
                c.field = cond.value("field", "");
                c.op = cond.value("op", "eq");
                c.case_sensitive = cond.value("case_sensitive", false);
                c.match_all = cond.value("match_all", false);

                if (cond.contains("values") && cond["values"].is_array()) {
                    for (const auto& rawValue : cond["values"]) {
                        c.values.push_back(JsonValueToString(rawValue));
                    }
                }

                if (cond.contains("value")) {
                    if (cond["value"].is_array()) {
                        for (const auto& rawValue : cond["value"]) {
                            c.values.push_back(JsonValueToString(rawValue));
                        }
                    }
                    else {
                        c.value = JsonValueToString(cond["value"]);
                    }
                }

                if (c.values.empty() && !c.value.empty()) {
                    c.values.push_back(c.value);
                }

                def.conditions.push_back(c);
            }

            rules.push_back(def);
        }

        return rules;
    }
    catch (const std::exception& e) {
        std::cerr << "[RuleLoader] Erreur parsing JSON : " << e.what() << std::endl;
        return std::nullopt;
    }
}
