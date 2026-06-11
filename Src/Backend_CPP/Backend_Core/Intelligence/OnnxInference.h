#pragma once

// ============================================================
// OnnxInference.h
//
// Classe responsable du chargement du modèle apt_detector.onnx
// et de l'inférence sur un vecteur de 73 features.
//
// Dépendance : Microsoft.ML.OnnxRuntime (NuGet)
// Include path : packages\Microsoft.ML.OnnxRuntime.x.xx\build\native\include
// ============================================================

#include <string>
#include <vector>
#include <memory>
#include <stdexcept>

// Headers ONNX Runtime
// Le chemin exact dépend de ta version NuGet installée
#include <onnxruntime_cxx_api.h>

// ============================================================
// Résultat d'une prédiction
// ============================================================
struct PredictionResult {
    float  score;        // Probabilité malveillant 
    int    label;        // 0 = bénin, 1 = malveillant
    bool   is_valid;     // false si l'inférence a échoué
};

// ============================================================
// Classe OnnxInference
// ============================================================
class OnnxInference {
public:

    // --------------------------------------------------------
    // Constructeur
    // modelPath : chemin absolu vers apt_detector.onnx
    // threshold : seuil de décision (défaut 0.5)
    //             si score >= threshold → label = 1 (malveillant)
    // --------------------------------------------------------
    explicit OnnxInference(const std::wstring& modelPath, float threshold = 0.5f);

    // Destructeur par défaut (smart pointers gèrent la mémoire)
    ~OnnxInference() = default;

    // Pas de copie (session ONNX non copiable)
    OnnxInference(const OnnxInference&) = delete;
    OnnxInference& operator=(const OnnxInference&) = delete;

    // --------------------------------------------------------
    // Predict
    // features : vecteur de 73 floats produit par FeatureExtractor
    // Retourne : PredictionResult avec score + label
    // --------------------------------------------------------
    PredictionResult Predict(const std::vector<float>& features);

    // --------------------------------------------------------
    // IsLoaded : vérifie que le modèle est chargé correctement
    // --------------------------------------------------------
    bool IsLoaded() const { return session_ != nullptr; }

    // --------------------------------------------------------
    // SetThreshold : modifier le seuil de décision à chaud
    // --------------------------------------------------------
    void SetThreshold(float threshold) { threshold_ = threshold; }

    // --------------------------------------------------------
    // GetThreshold
    // --------------------------------------------------------
    float GetThreshold() const { return threshold_; }

private:

    // Nombre de features attendu par le modèle
    static constexpr size_t FEATURE_COUNT = 73;

    // Environnement ONNX Runtime (1 par processus suffit)
    Ort::Env env_;

    // Options de session (threads, optimisations, etc.)
    Ort::SessionOptions session_options_;

    // Session d'inférence — contient le modèle chargé
    std::unique_ptr<Ort::Session> session_;

    // Allocateur mémoire ONNX (pour lire les noms des tenseurs)
    Ort::AllocatorWithDefaultOptions allocator_;

    // Noms des tenseurs d'entrée/sortie (lus depuis le modèle)
    std::string input_name_;   // ex: "float_input"
    std::string output_name_;  // ex: "probabilities" ou "label"

    // Seuil de décision
    float threshold_;
};