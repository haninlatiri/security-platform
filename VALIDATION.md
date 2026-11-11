# Validation du prototype — 11 novembre 2026

## Livraison étendue

Pipeline complet vérifié : https://github.com/haninlatiri/security-platform/actions/runs/43012672942 (succès). Il inclut les tests de l’API, deux constructions/déploiements du benchmark, les trois outils sur chacun des profils, le calcul des métriques, le scan de Juice Shop et les artifacts. Les métriques par cas du benchmark sont dans results/evaluation : baseline TP=1, FP=0, FN=2, TN=3 ; enhanced TP=3, FP=2, FN=0, TN=1. Le test de l’endpoint /evaluation retourne les mêmes valeurs.

Le tableau de bord a passé un test Chrome headless avec des données synthétiques : connexion, affichage de l’historique et sélection du scan « Avant ». Les rendus desktop et mobile ont été générés. Les tests de l’API ont été exécutés sur Ubuntu : authentification, validation, immuabilité, chemins interdits, taille et métriques.

La présentation comporte 12 slides avec tables éditables. Le PowerPoint a passé les contrôles de structure, de géométrie et d’import Artifact Tool. Les diapositives ont été rendues et inspectées. Il n’a pas été ouvert dans PowerPoint natif.

Les données historiques ci-dessous décrivent la première version et ses limites de validation à cette date. La nouvelle version ajoute un benchmark versionné ; Juice Shop reste à sa révision de référence.

## Historique initial

Déploiement réel sur EC2 Ubuntu, API privée port 8001, services API et worker actifs. Cible Juice Shop commit `266448aba68cd8ba5915f526a128da4fa7bc3f9f`. Images scanners figées par digest dans le fichier privé `.env` sur EC2.

Tests réussis : disponibilité HTTP 200, accès non authentifié aux scans refusé HTTP 401, outil inconnu et liste vide refusés HTTP 422, création de scan HTTP 202. Corpus contrôlé : 5 vrais positifs, 0 faux positif, 0 faux négatif sur cinq cas positifs et cinq cas négatifs. Ces résultats ne mesurent pas l'efficacité sur Juice Shop.

| Profil | ID | Semgrep | Trivy | ZAP occurrences |
|---|---|---:|---:|---:|
| Référence | 9fb2cc9a-e5f4-499e-969e-3caabe97ba40 | 4 | 109 | 38 |
| Enrichi | 8a042f59-4ec3-40b6-b0c6-3f4b9b8bc165 | 7 | 109 | 37 |

Les trois outils terminent pour les deux profils. Comparaison API testée : trois alertes SAST supplémentaires, sur `routes/verify.ts:119`, `lib/insecurity.ts:41` et `scripts/package.mjs:122`. Leur validité et leur impact restent à examiner. Les différences ZAP proviennent de l'exploration variable et ne démontrent aucune correction. Les 109 résultats Trivy incluent les dépendances et les paquets de l'image ; ils ne sont pas tous distincts ni exploitables.

Un premier essai en échec est conservé dans l'historique pour traçabilité : fragments non parsables côté Semgrep et absence de lockfile côté Trivy. Correction documentée dans README : exclusions limitées et analyse de l'archive Docker exacte, sans socket Docker dans Trivy.

Limites de validation : tableau de bord servi mais non inspecté visuellement ; GitHub Actions fourni mais non exécuté, dépôt et runner non connectés ; aucune évaluation exhaustive de la vérité terrain Juice Shop. L'automatisation actuelle relance la cible fixée et ne déploie pas des modifications d'un dépôt cible.
