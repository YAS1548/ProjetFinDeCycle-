// ============================================================
// OnnxInference.cpp
//
// Implémentation du chargement ONNX et de l'inférence.
//
// Flow complet :
//   1. Constructeur → charge le .onnx, lit les noms des tenseurs
//   2. Predict()    → construit le tenseur d'entrée,
//                     lance l'inférence,
//                     extrait le score de probabilité
// ============================================================

#include "OnnxInference.h"
#include <iostream>
#include <cassert>

// ============================================================
// Constructeur
// ============================================================
OnnxInference::OnnxInference(const std::wstring& modelPath, float threshold)
    : env_(ORT_LOGGING_LEVEL_WARNING, "AptDetector")  
    , threshold_(threshold)
{
    try {
        // --------------------------------------------------------
        // 1. Configurer les options de session
        //    - SetIntraOpNumThreads(1) : 1 thread pour l'inférence
        //      car on tourne en temps réel sur des événements système
        //    - SetGraphOptimizationLevel : ENABLE_ALL optimise le
        //      graphe ONNX au chargement (plus rapide à l'exécution)
        // --------------------------------------------------------
        session_options_.SetIntraOpNumThreads(1);
        session_options_.SetGraphOptimizationLevel(
            GraphOptimizationLevel::ORT_ENABLE_ALL
        );

        // --------------------------------------------------------
        // 2. Charger le modèle .onnx depuis le disque
        //    Le modèle est compilé en mémoire à ce stade.
        //    Si le fichier n'existe pas → exception ici
        // --------------------------------------------------------
        session_ = std::make_unique<Ort::Session>(
            env_,
            modelPath.c_str(),
            session_options_
        );

        // --------------------------------------------------------
        // 3. Lire le nom du tenseur d'ENTRÉE
        //    Dans ton modèle exporté avec onnxmltools,
        //    le nom est "float_input" (défini dans XGboost-posWeight.py
        //    via FloatTensorType)
        //    On le lit dynamiquement pour éviter de hardcoder
        // --------------------------------------------------------
        {
            auto raw_name = session_->GetInputNameAllocated(0, allocator_);
            input_name_ = std::string(raw_name.get());
        }

        // --------------------------------------------------------
        // 4. Lire le nom du tenseur de SORTIE
        //    XGBoost ONNX exporte typiquement 2 sorties :
        //      - index 0 : "label"         → classe prédite (0 ou 1)
        //      - index 1 : "probabilities" → probabilités [p_bénin, p_malveillant]
        //    On veut les probabilités → index 1
        // --------------------------------------------------------
        {
            size_t output_count = session_->GetOutputCount();

            // Chercher "probabilities" parmi les sorties disponibles
            bool found = false;
            for (size_t i = 0; i < output_count; ++i) {
                auto raw_name = session_->GetOutputNameAllocated(i, allocator_);
                std::string nm = std::string(raw_name.get());

                if (nm == "probabilities" || nm.find("prob") != std::string::npos) {
                    output_name_ = nm;
                    found = true;
                    break;
                }
            }

            // Si pas trouvé "probabilities", prendre la dernière sortie
            // (comportement courant pour XGBoost ONNX)
            if (!found) {
                auto raw_name = session_->GetOutputNameAllocated(output_count - 1, allocator_);
                output_name_ = std::string(raw_name.get());
            }
        }

        std::cout << "[OnnxInference] Modèle chargé avec succès\n"
            << "  Input  : " << input_name_ << "\n"
            << "  Output : " << output_name_ << "\n"
            << "  Seuil  : " << threshold_ << "\n";
    }
    catch (const Ort::Exception& e) {
        // Erreur ONNX Runtime (fichier introuvable, modèle corrompu, etc.)
        std::cerr << "[OnnxInference] ERREUR chargement ONNX : " << e.what() << "\n";
        session_ = nullptr;  // IsLoaded() retournera false
    }
    catch (const std::exception& e) {
        std::cerr << "[OnnxInference] ERREUR : " << e.what() << "\n";
        session_ = nullptr;
    }
}

// ============================================================
// Predict
// ============================================================
PredictionResult OnnxInference::Predict(const std::vector<float>& features)
{
    // Résultat par défaut en cas d'échec
    PredictionResult result{ 0.0f, 0, false };

    // --------------------------------------------------------
    // Vérifications préalables
    // --------------------------------------------------------
    if (!IsLoaded()) {
        std::cerr << "[OnnxInference] Session non initialisée\n";
        return result;
    }

    if (features.size() != FEATURE_COUNT) {
        std::cerr << "[OnnxInference] Taille features incorrecte : "
            << features.size() << " (attendu " << FEATURE_COUNT << ")\n";
        return result;
    }

    try {
        // --------------------------------------------------------
        // 1. Définir la shape du tenseur d'entrée
        //    Shape : [1, 73]
        //      - 1   = batch size (on envoie 1 processus à la fois)
        //      - 73  = nombre de features
        // --------------------------------------------------------
        std::array<int64_t, 2> input_shape{ 1, static_cast<int64_t>(FEATURE_COUNT) };

        // --------------------------------------------------------
        // 2. Créer le tenseur d'entrée
        //    CreateTensor copie les données depuis features.data()
        //    vers un buffer géré par ONNX Runtime
        // --------------------------------------------------------
        Ort::MemoryInfo memory_info = Ort::MemoryInfo::CreateCpu(
            OrtArenaAllocator,
            OrtMemTypeDefault
        );

        Ort::Value input_tensor = Ort::Value::CreateTensor<float>(
            memory_info,
            const_cast<float*>(features.data()),  // données source
            features.size(),                       // nombre total d'éléments
            input_shape.data(),                    // shape [1, 73]
            input_shape.size()                     // nombre de dimensions
        );

        // --------------------------------------------------------
        // 3. Préparer les noms pour l'appel Run()
        //    ONNX Runtime attend des const char*
        // --------------------------------------------------------
        const char* input_names[] = { input_name_.c_str() };
        const char* output_names[] = { output_name_.c_str() };

        // --------------------------------------------------------
        // 4. Lancer l'inférence
        //    Run() retourne un vecteur de tenseurs de sortie
        //    (ici 1 seul tenseur : les probabilités)
        // --------------------------------------------------------
        auto output_tensors = session_->Run(
            Ort::RunOptions{ nullptr },  // options d'exécution (nullptr = défaut)
            input_names,                 // noms des entrées
            &input_tensor,               // tenseurs d'entrée
            1,                           // nombre d'entrées
            output_names,                // noms des sorties demandées
            1                            // nombre de sorties demandées
        );

        // --------------------------------------------------------
        // 5. Extraire le score de probabilité
        //
        //    Le tenseur "probabilities" pour XGBoost ONNX a
        //    deux formes possibles selon la version onnxmltools :
        //
        //    Forme A — tableau plat float [p_bénin, p_malveillant]
        //    Shape : [1, 2]
        //      data[0] = probabilité classe 0 (bénin)
        //      data[1] = probabilité classe 1 (malveillant) ← on veut ça
        //
        //    Forme B — Sequence of Maps (format dict ONNX)
        //    Dans ce cas, on utilise GetElement() pour extraire
        //
        //    On gère les deux cas ci-dessous.
        // --------------------------------------------------------

        auto& prob_tensor = output_tensors[0];
        auto  type_info = prob_tensor.GetTypeInfo();
        auto  type_enum = type_info.GetONNXType();

        float malicious_prob = 0.0f;

        if (type_enum == ONNX_TYPE_TENSOR) {
            // --- Forme A : tenseur float standard ---
            float* probs = prob_tensor.GetTensorMutableData<float>();
            auto   shape = prob_tensor.GetTensorTypeAndShapeInfo().GetShape();
            size_t n_cols = (shape.size() > 1) ? (size_t)shape[1] : (size_t)shape[0];

            if (n_cols >= 2) {
                // [p_bénin, p_malveillant] → on veut l'index 1
                malicious_prob = probs[1];
            }
            else {
                // 1 seule valeur : score direct
                malicious_prob = probs[0];
            }
        }
        else if (type_enum == ONNX_TYPE_SEQUENCE) {
            // --- Forme B : Sequence of Maps ---
            // Extraire le premier élément (batch[0])
            Ort::Value map_val = prob_tensor.GetValue(0, allocator_);

            // Extraire les clés (labels 0 et 1)
            Ort::Value keys = map_val.GetValue(0, allocator_);
            Ort::Value values = map_val.GetValue(1, allocator_);

            int64_t* key_data = keys.GetTensorMutableData<int64_t>();
            float* value_data = values.GetTensorMutableData<float>();
            size_t   n = keys.GetTensorTypeAndShapeInfo().GetElementCount();

            // Chercher la valeur associée à la clé 1 (malveillant)
            for (size_t i = 0; i < n; ++i) {
                if (key_data[i] == 1) {
                    malicious_prob = value_data[i];
                    break;
                }
            }
        }

        // --------------------------------------------------------
        // 6. Appliquer le seuil de décision et remplir le résultat
        // --------------------------------------------------------
        result.score = malicious_prob;
        result.label = (malicious_prob >= threshold_) ? 1 : 0;
        result.is_valid = true;
    }
    catch (const Ort::Exception& e) {
        std::cerr << "[OnnxInference] ERREUR inférence ONNX : " << e.what() << "\n";
    }
    catch (const std::exception& e) {
        std::cerr << "[OnnxInference] ERREUR : " << e.what() << "\n";
    }

    return result;
}