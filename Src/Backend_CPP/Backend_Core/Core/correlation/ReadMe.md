1. NodeIndex.h / NodeIndex.cpp
Rôle : Maintient un index de tous les nœuds (entités) du graphe : processus, fichiers, clés de registre, connexions réseau.

Fonctionnalités :

Stockage des nœuds avec leur type (PROCESS, FILE, REGISTRY, NETWORK).

Recherche rapide par identifiant (GUID pour les processus, chemin pour les fichiers, etc.).

Gestion de métadonnées : firstSeen, lastSeen, tags, métriques.

Cache LRU pour les accès fréquents.

Index secondaires (par type, par tag, par intervalle de temps).

Pourquoi : Permet de retrouver instantanément un nœud sans parcourir tout le graphe.

2. GraphStore.h / GraphStore.cpp
Rôle : Stocke les arêtes (relations) entre les nœuds. Chaque arête représente une action (ex: PROCESS_CREATE, FILE_WRITE, NETWORK_CONNECT).

Fonctionnalités :

Indexation par source, destination, type d'action, timestamp.

Requêtes : obtenir les arêtes sortantes/entrantes d'un nœud, les arêtes entre deux nœuds, les arêtes dans une fenêtre temporelle.

Métadonnées agrégées (première/dernière occurrence, compteur).

Méthodes pour le nettoyage et les statistiques.

Pourquoi : Représente le graphe d'attaque et permet des requêtes complexes pour l'analyse de corrélation.

3. Linker.h / Linker.cpp
Rôle : Transforme un SecurityEvent entrant en relations (nœuds + arêtes) dans le graphe.

Fonctionnalités :

Crée ou met à jour le nœud acteur (toujours un processus) à partir du process_guid.

Selon le type d'événement, crée un nœud objet (fichier, registre, réseau) et une arête correspondante.

Gère la relation parent-enfant pour les créations de processus.

Ajoute des tags contextuels (ex: writes_to_sensitive_path) basés sur des règles simples.

Pourquoi : C'est le pont entre les événements bruts et la représentation graphe.

4. TemporalWindow.h / TemporalWindow.cpp
Rôle : Maintient une fenêtre glissante des événements récents pour chaque processus, avec plusieurs granularités temporelles.

Fonctionnalités :

Fenêtres hiérarchiques (1 seconde, 1 minute, 1 heure).

Indexation par processus GUID.

Agrégations temporelles : compter les événements par intervalle, détecter les bursts d'activité.

Statistiques en temps réel (taux d'événements).

Pourquoi : Permet de détecter des séquences d'événements rapprochés et des comportements anormaux.

5. PatternMatcher.h / PatternMatcher.cpp
Rôle : Détecte des scénarios d'attaque prédéfinis (règles) dans le flux d'événements.

Fonctionnalités :

Chargement de règles depuis un fichier JSON (scenarios.json).

Détection de séquences d'événements avec contraintes temporelles.

Conditions sur les noms de processus, lignes de commande, objets manipulés.

Calcul d'un score de menace pour chaque détection.

Mapping avec MITRE ATT&CK (tactiques/techniques).

Pourquoi : Identifie des comportements malveillants connus (ex: PowerShell avec commande encodée, download puis exécution).

6. MetricsCalculator.h / MetricsCalculator.cpp
Rôle : Calcule des métriques comportementales avancées pour chaque processus, à partir du graphe et des fenêtres temporelles.

Fonctionnalités :

Centralité dans le graphe (importance du nœud).

Coefficient de clustering (densité des connexions locales).

Score de burst (variation soudaine d'activité).

Score de périodicité (comportement régulier, typique des C2).

Progression dans la kill chain (basée sur les tactiques MITRE détectées).

Pourquoi : Ces métriques servent de features pour le Machine Learning et permettent de quantifier la suspicion d'un processus.

7. GraphQuery.h / GraphQuery.cpp
Rôle : Fournit une API pour interroger le graphe de manière flexible (chemins, voisinage, communautés).

Fonctionnalités :

Recherche de chemins entre deux nœuds (utile pour l'investigation).

Obtention des voisins avec filtres (type d'arête, fenêtre temporelle).

Détection de communautés (composantes connexes).

Statistiques globales du graphe.

Pourquoi : Utilisé par l'interface d'investigation et pour des analyses ponctuelles.

8. CorrelationEngine.h / CorrelationEngine.cpp
Rôle : Orchestre tous les composants précédents. C'est le point d'entrée principal pour le traitement d'un événement.

Fonctionnalités :

Appelle successivement : TemporalWindow::addEvent, Linker::linkEvent, PatternMatcher::runDetectionForEvent, MetricsCalculator::computeFeatures.

Gère la génération d'alertes (combinaison des scores).

Maintient un cache des features.

Fournit des méthodes pour récupérer les alertes, les métriques, l'arbre des processus.

Sauvegarde/restauration d'état (via PersistentStore).

Pourquoi : C'est le cerveau qui intègre tous les modules et expose les fonctionnalités de haut niveau.

9. PersistentStore.h / PersistentStore.cpp (optionnel)
Rôle : Sauvegarde et restauration de l'état du graphe et des index (pour reprise sur redémarrage).

Fonctionnalités :

Sérialisation des nœuds, arêtes et métriques dans un fichier binaire.

Sauvegardes incrémentales.

Compression (via zlib).

Pourquoi : Permet de ne pas perdre le contexte après un arrêt du service.

10. AsyncProcessor.h / AsyncProcessor.cpp (optionnel, si utilisé)
Rôle : Traite les événements de manière asynchrone avec plusieurs threads.

Fonctionnalités :

Files d'attente d'entrée/sortie (concurrent queues).

Pool de workers pour paralléliser le traitement.

Pourquoi : Améliore les performances sur des flux à très haut volume.

11. StringUtils.h
Rôle : Fonctions utilitaires de conversion (notamment wstringToString).

Pourquoi : Centralise les conversions pour éviter les duplications et les problèmes de dépréciation.

 Flux d'un événement à travers le Correlation Engine
Voici le cheminement d'un SecurityEvent depuis sa réception jusqu'à la génération d'alertes et de métriques.



   [Événement brut] (SecurityEvent)
         │
         ▼
┌─────────────────┐
│ TemporalWindow  │  ──► Stockage temporel
└─────────────────┘
         │
         ▼
┌─────────────────┐
│     Linker      │  ──► Mise à jour du graphe (NodeIndex + GraphStore)
└─────────────────┘
         │
         ▼
┌─────────────────┐
│ PatternMatcher  │  ──► Détection de patterns → DetectionResult
└─────────────────┘
         │
         ▼
┌─────────────────┐
│MetricsCalculator│  ──► Calcul des métriques → BehavioralFeatures
└─────────────────┘
         │
         ▼
┌─────────────────┐
│CorrelationEngine│ ──► Combinaison des scores → Alertes
└─────────────────┘
         │
         ├─────────────────────► [Alertes]
         │
         ▼
   [Features mises en cache] pour le ML

Détail des interactions :
TemporalWindow reçoit l'événement et le conserve dans des fenêtres de différentes tailles (1s, 1min, 1h). Cela permet ensuite de répondre à des questions comme "combien d'événements de ce type dans les 5 dernières minutes ?".

Linker utilise l'événement pour mettre à jour le graphe :

Il ajoute le processus acteur (avec son GUID) dans NodeIndex s'il n'existe pas.

Si l'événement concerne un objet (fichier, registre, réseau), il crée le nœud correspondant.

Il ajoute une arête dans GraphStore entre le processus et l'objet, avec le type d'action.

Pour une création de processus, il crée aussi l'arête parent → enfant.

PatternMatcher interroge TemporalWindow pour récupérer les événements récents du même processus et les compare aux scénarios chargés. S'il trouve une correspondance (ex: séquence "écriture fichier" puis "connexion réseau" en moins de 60s), il génère un objet DetectionResult avec un score.

MetricsCalculator utilise le GUID du processus pour interroger :

GraphStore : degré, voisins, centralité, clustering.

NodeIndex : tags, métriques héritées.

PatternMatcher : détections récentes pour estimer la progression dans la kill chain.

TemporalWindow : burst et périodicité.
Le résultat est un objet BehavioralFeatures contenant 10 métriques.

CorrelationEngine rassemble les détections et les features :

Il combine les scores (ex: si le ML donne 0.5 mais la corrélation 0.9, le score final sera élevé).

Il crée une alerte si le score dépasse un seuil.

Il met en cache les features pour les réutilisations ultérieures.

Il notifie les callbacks (ex: pour envoi au frontend).

Sorties principales :
Alertes : structures contenant le nom de la règle, le score, le processus impliqué, les événements preuves, et les métriques.

Features : vecteurs de 34 valeurs (23 de base + 11 de corrélation) utilisés par le ML.

Graphe : mis à jour en continu, disponible pour l'investigation.