# Conception et évaluation d’une plateforme automatisée de détection de vulnérabilités web

Version de livraison : 11 novembre 2026. Dépôt : https://github.com/haninlatiri/security-platform

## 1. Problématique et objectifs

Une application peut contenir des défauts dans son propre code, une configuration HTTP insuffisante et des bibliothèques vulnérables. Un seul scanner ne couvre pas ces catégories. Le projet combine donc SAST, DAST et SCA dans une chaîne reproductible, conserve les preuves et permet d’évaluer l’apport de règles personnalisées.

Le livrable couvre deux cibles. OWASP Juice Shop sert de référence réaliste à une révision fixe. Le benchmark du dépôt fournit une petite application dont une modification du code déclenche réellement la construction, le déploiement et l’analyse. Il contient des cas vulnérables et des contrôles bénins explicitement déclarés pour mesurer les erreurs des règles.

Les choix réalisés sont Semgrep, OWASP ZAP baseline, Trivy, FastAPI, SQLite, Docker, GitHub Actions et AWS EC2. SonarQube, npm audit, crAPI et Roundcube restent des extensions possibles : le projet sélectionne un outil par famille plutôt que de prétendre les intégrer tous.

## 2. Architecture

```mermaid
flowchart TD
    Git[Commit sur main] --> Actions[GitHub Actions sur runner EC2]
    Actions --> Snapshot[Publication du code et du lockfile]
    Snapshot --> API[API FastAPI authentifiée]
    API --> Queue[File SQLite]
    Queue --> Worker[Worker séquentiel]
    Worker --> Build[Construction de la révision du benchmark]
    Build --> App[Conteneur temporaire isolé]
    App --> Validation[Validation comportementale locale]
    Validation --> Scans[Semgrep / Trivy / ZAP]
    Scans --> Reports[Rapports bruts et synthèses]
    Reports --> Artifacts[Artifacts GitHub pendant 30 jours]
    Reports --> Dashboard[Tableau de bord privé]
```

L’API et le worker sont deux services systemd distincts. L’API répond immédiatement avec HTTP 202 et un identifiant UUID. Le worker réclame une analyse via une transaction SQLite puis exécute les scanners successivement afin de limiter les ressources consommées sur une instance de 8 Gio de RAM. La file accepte au maximum cinq analyses en cours ou en attente.

Les états sont queued, running, completed et failed. Un arrêt du worker marque les analyses interrompues comme échouées au redémarrage. Les logs et rapports déjà produits restent disponibles. Une erreur de scanner ne devient jamais un résultat « zéro vulnérabilité ».

## 3. Reproductibilité et cohérence des révisions

Le pipeline transmet le SHA Git complet et exactement trois fichiers du benchmark : app.js, package.json et package-lock.json. L’API calcule leur empreinte SHA-256 et refuse tout remplacement du contenu pour une même révision. Elle limite le corps de requête à 2 Mo et refuse les noms de fichiers supplémentaires, notamment les chemins relatifs ou Dockerfile.

La plateforme utilise son propre Dockerfile, une image Node fixée par digest et `npm ci --ignore-scripts` pour installer les versions verrouillées. Le conteneur porte la révision Git. Le worker analyse le snapshot avec Semgrep, exporte l’image exacte pour Trivy et dirige ZAP vers le conteneur correspondant. L’identifiant d’image, le commit, l’empreinte de source et les digests des scanners figurent dans les métadonnées.

Les images publiques utilisées sont consignées dans config/images.lock.json. Le code de Juice Shop correspond à la révision OCI de son image. Les bases CVE évoluent et ZAP peut explorer des pages différentes : la reproductibilité du code et des outils ne garantit pas des résultats identiques si ces données ou l’exploration changent.

## 4. Analyses de sécurité

### SAST

Semgrep applique trois règles de référence : évaluation dynamique, exécution de commandes et propagation d’une entrée HTTP vers une réponse HTML. Le profil enrichi ajoute les règles sur jwt.decode, MD5 et la désactivation de la vérification TLS. Ces règles locales sont inspectables dans rules/. Il ne s’agit pas de toute la bibliothèque Semgrep.

Sur Juice Shop, les fragments pédagogiques non parsables de data/static/codefixes et la bibliothèque embarquée three.js sont exclus. Les exclusions et les fichiers ignorés limitent la couverture. Le rapport JSON conserve les emplacements, les règles et les éventuelles erreurs de parsing.

### DAST

ZAP baseline explore la cible pendant une durée limitée puis applique ses règles passives. Il observe notamment les réponses et en-têtes HTTP. Il ne réalise pas une campagne d’injection active, ne valide pas tous les parcours authentifiés et ne couvre pas toute la logique métier d’une SPA.

Les codes de sortie 1 et 2 indiquent des alertes dans ce script. Le worker les accepte si le rapport JSON attendu existe et est valide. Un rapport absent, un échec de parsing ou un autre code d’erreur conduit à un état failed.

### SCA

Trivy analyse une archive en lecture seule de l’image Docker réellement exécutée. Cela inclut les dépendances applicatives et les paquets du système. Aucun socket Docker n’est monté dans le scanner. Ce choix évite le faux sentiment de couverture d’un simple scan du dépôt Juice Shop, qui ne fournit pas de lockfile exploitable dans la version retenue.

Une CVE détectée établit qu’une version de composant correspond à une entrée de base de vulnérabilités. Elle ne démontre pas que les conditions d’exploitation sont réunies dans l’application.

## 5. Mécanisme complémentaire et validation

Les règles personnalisées signalent des usages que le profil de référence ne décrit pas. Deux exemples démontrent pourquoi le contexte compte : MD5 peut servir à dériver un mot de passe, mais aussi à afficher une somme de contrôle sans garantie de sécurité. jwt.decode peut fournir une identité acceptée sans vérification, ou précéder un jwt.verify qui rejette les jetons invalides.

Le benchmark comporte trois cas vulnérables : reflet HTML non échappé, empreinte MD5 non salée d’un mot de passe et identité lue depuis un JWT sans vérifier sa signature. Trois contrôles bénins couvrent une somme MD5 informative, un décodage suivi d’une vérification JWT et une empreinte SHA-256.

Le worker vérifie les comportements vulnérables avec des données de test locales. Il compare un hash connu, présente un jeton signé de manière invalide et vérifie le reflet d’un marqueur dans une réponse HTML. Le test de reflet n’exécute pas JavaScript dans un navigateur. Ces observations apparaissent dans behavioral-validation.json ; elles ne constituent pas une exploitation de systèmes externes.

## 6. Méthode et métriques

L’unité d’évaluation est le cas déclaré, et non le nombre brut d’alertes. Pour chaque plage de code annotée, le calcul détermine si au moins une règle l’a signalée. TP désigne un cas vulnérable signalé, FP un cas bénin signalé, FN un cas vulnérable manqué et TN un cas bénin non signalé.

- Précision = TP / (TP + FP).
- Rappel = TP / (TP + FN).
- F1 = 2 TP / (2 TP + FP + FN).
- Une valeur au dénominateur nul est non définie, jamais assimilée à 100 %.

| Profil | TP | FP | FN | TN | Précision | Rappel | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Référence | 1 | 0 | 2 | 3 | 100 % | 33,3 % | 0,50 |
| Enrichi | 3 | 2 | 0 | 1 | 60 % | 100 % | 0,75 |

Source : results/evaluation/metrics.json, exécution GitHub Actions 43012672942. Ce corpus a six cas seulement et vise les motifs conçus dans le projet. Il ne fournit pas une estimation générale des performances de Semgrep et ne mesure pas la précision de Trivy ou de ZAP. Il montre concrètement le gain de rappel et le coût en faux positifs des règles ajoutées.

## 7. Résultats et triage de Juice Shop

La première analyse enrichie vérifiée a produit 7 alertes Semgrep, 109 résultats Trivy et 38 occurrences ZAP. Les nouvelles analyses utilisent une règle XSS de référence supplémentaire ; leur nombre SAST peut différer. Les rapports bruts, le commit et les versions constituent la preuve de chaque exécution.

Le contexte du code a permis de trier trois alertes personnalisées :

| Emplacement | Observation | Décision dans le périmètre examiné |
|---|---|---|
| lib/insecurity.ts:41 | MD5 appelé par models/user.ts et routes/login.ts pour les mots de passe | Usage faible confirmé par lecture du code |
| routes/verify.ts:119 | jwt.decode suivi de jwt.verify avant validation du challenge | Faux positif de la règle simple pour cette fonction |
| scripts/package.mjs:122 | MD5 pour fichiers de checksum du paquet | Usage de packaging, hors défaut d’authentification confirmé |

Ce triage n’examine pas toutes les alertes et ne permet pas de calculer un rappel global sur Juice Shop. Les challenges ne sont pas une liste homogène de défauts détectables par les trois approches. Une couverture exhaustive exigerait une vérité terrain versionnée, une définition d’unité commune et une revue supplémentaire.

## 8. Centralisation et comparaison

Chaque scan conserve les JSON natifs, le HTML ZAP, les logs, les métadonnées d’exécution, une synthèse JSON et un rapport HTML normalisé. Le pipeline produit aussi les métriques JSON, les décisions par cas CSV et un rapport HTML d’évaluation. Le tableau de bord permet de suivre les états et télécharger les fichiers.

L’API de comparaison exige deux analyses complètes avec les mêmes outils, la même cible, le même commit et la même empreinte de snapshot. Elle compare les clés outil/règle/emplacement. Une alerte ajoutée ne devient pas automatiquement un vrai positif ; une alerte disparue ne prouve pas une correction. Les URL dynamiques de ZAP peuvent varier entre scans.

## 9. Déploiement et sécurité de fonctionnement

Le serveur de laboratoire utilise Ubuntu 24.04 LTS, Docker, Python et Git. L’API écoute sur 127.0.0.1:8001 et Juice Shop sur 127.0.0.1:3000. L’utilisateur accède au tableau de bord par tunnel SSH. GitHub Actions s’exécute sur un runner privé EC2 et appelle l’API locale avec X-API-Key, conservée dans GitHub Secrets.

Le benchmark ne reçoit aucun montage de données hôtes. Il fonctionne avec l’utilisateur node, sans capacités Linux, avec no-new-privileges, un système de fichiers en lecture seule et des limites de mémoire, CPU et processus. Le réseau du laboratoire permet aux scanners d’accéder à la cible. Les conteneurs temporaires du benchmark sont supprimés après analyse.

Le worker et le runner sont des composants privilégiés de confiance sur cette VM, car ils peuvent lancer Docker. Le dépôt doit rester privé et les workflows de contributions non fiables ne doivent pas s’exécuter sur ce runner. Cette architecture constitue un laboratoire pédagogique, pas un service multiutilisateur exposé à Internet.

## 10. Validation et limites

Les tests automatisés couvrent le refus des appels non authentifiés, la validation des outils, l’immuabilité des snapshots, le rejet de chemins et de corps trop volumineux, ainsi que le calcul de FP et FN. Le pipeline complet a été exécuté avec construction du benchmark, deux profils, calcul des métriques, analyse de Juice Shop et archivage GitHub.

Les limites à annoncer sont : corpus réduit, analyse ZAP passive, règles SAST locales peu nombreuses, bases CVE évolutives, absence de validation manuelle de chaque alerte et VM unique. Une disponibilité de production, une isolation hostile multiutilisateur, une politique de rétention automatique EC2 et l’intégration des trois applications envisagées ne sont pas revendiquées.

## 11. Références

- Semgrep CLI : https://semgrep.dev/docs/cli-reference
- ZAP baseline : https://www.zaproxy.org/docs/docker/baseline-scan/
- Trivy : https://trivy.dev/docs/latest/target/filesystem/
- Docker : https://docs.docker.com/engine/containers/run/
- GitHub runners : https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/add-runners
- GitHub Secrets : https://docs.github.com/en/rest/actions/secrets
