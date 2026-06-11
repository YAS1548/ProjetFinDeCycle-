#pragma once
#include "ProcessTracker.h"
#include <vector>
#include <string>
 class CorrelationEngine;
class FeatureExtractor {
public:
    // Extrait un vecteur de features à partir d'un processus
   

    //mode offline
    std::vector<float> Extract(
        const ProcessContext& ctx,
        uint64_t current_time_ms,
        CorrelationEngine* corrEngine);
   
    // --- Pour la normalisation (optionnel, à utiliser après collecte) ---
    void SetNormalizationParams(const std::vector<float>& mins, const std::vector<float>& maxs);
    void Normalize(std::vector<float>& features);

    // Retourne les noms des features (pour l'en-tête CSV)
    static std::vector<std::string> GetFeatureNames();

private:
    std::vector<float> feature_mins_;
    std::vector<float> feature_maxs_;
    bool use_normalization_ = false;
};
