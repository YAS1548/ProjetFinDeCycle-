#include "SensorManager.h"
#include "EtwMonitor.h" 
#include <iostream>

SensorManager::SensorManager() {
    std::cout << "[SensorManager] Constructeur - m_sensors size: " << m_sensors.size() << std::endl;
}

SensorManager::~SensorManager()
{
   
    if (!m_stopping) {
        StopAll();
    }
    std::cout << "[SensorManager] Destructeur" << std::endl;
}

void SensorManager::Initialize(EventBus* eventBus) {
    std::cout << "[SensorManager] Initialize - m_sensors size avant: " << m_sensors.size() << std::endl;
    m_eventBus = eventBus;

    for (auto& sensor : m_sensors) {
        std::cout << "[SensorManager] Connexion d'un capteur à l'EventBus" << std::endl;
        sensor->ConnectToEventBus(m_eventBus);
    }

    std::cout << "[SensorManager] Initialize - m_sensors size après: " << m_sensors.size() << std::endl;
    std::cout << "[SensorManager] Initialisé avec EventBus" << std::endl;
}

void SensorManager::AddSensor(std::unique_ptr<IEventSource> sensor) {
    std::cout << "[SensorManager] AddSensor - début" << std::endl;
    std::cout << "[SensorManager] AddSensor - m_sensors size avant: " << m_sensors.size() << std::endl;

    if (m_eventBus) {
        std::cout << "[SensorManager] Connexion du nouveau capteur à l'EventBus" << std::endl;
        sensor->ConnectToEventBus(m_eventBus);
    }

    m_sensors.push_back(std::move(sensor));
    std::cout << "[SensorManager] AddSensor - m_sensors size après: " << m_sensors.size() << std::endl;
    std::cout << "[SensorManager] Capteur ajouté, total: " << m_sensors.size() << std::endl;
}

void SensorManager::StartAll() {
    std::cout << "[SensorManager] StartAll - m_sensors size: " << m_sensors.size() << std::endl;
    m_stopping.store(false);  
    std::cout << "[SensorManager] Démarrage de " << m_sensors.size() << " capteurs" << std::endl;

    for (auto& sensor : m_sensors) {
        std::cout << "[SensorManager] Démarrage d'un capteur..." << std::endl;
        if (!sensor->Start()) {
            std::cerr << "[SensorManager] Échec démarrage d'un capteur" << std::endl;
        }
        else {
            std::cout << "[SensorManager] Capteur démarré avec succès" << std::endl;
        }
    }
}

void SensorManager::StopAll() {
    std::cout << "[SensorManager] StopAll - m_sensors size: " << m_sensors.size() << std::endl;


    if (m_stopping.exchange(true)) {
        std::cout << "[SensorManager] StopAll - déjà arrêté" << std::endl;
        return;
    }

    std::cout << "[SensorManager] Arrêt des capteurs..." << std::endl;
    for (auto& sensor : m_sensors) {
        sensor->Stop();
    }
    std::cout << "[SensorManager] Tous les capteurs arrêtés" << std::endl;
}