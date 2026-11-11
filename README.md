# Plateforme de détection de vulnérabilités web

Prototype pédagogique : FastAPI + worker SQLite + Semgrep (SAST) + ZAP baseline (DAST passif) + Trivy (SCA). Cible autorisée fixe : OWASP Juice Shop. Aucun endpoint ne reçoit une commande shell ou une URL arbitraire.

## Architecture et accès

GitHub Actions → API privée → file SQLite → worker séquentiel → conteneurs d'analyse → rapports JSON/HTML. L'API et le worker sont des services systemd distincts ; un redémarrage du worker marque explicitement les scans interrompus comme échoués. Maximum cinq scans en attente/en cours.

API : `127.0.0.1:8001`. Application cible : `127.0.0.1:3000`. Ne pas ouvrir ces ports dans le groupe de sécurité AWS. Le worker dispose de l'accès Docker et donc de privilèges élevés : environnement de laboratoire dédié, sans données réelles. Clé API générée dans `.env`, droits 600, jamais versionnée.

Sur Windows, ouvrir un tunnel (adapter clé et IP actuelle) :

```powershell
ssh -i "C:\Users\Hanin\Downloads\security-platform-key.pem" -N -L 8001:127.0.0.1:8001 -L 3000:127.0.0.1:3000 ubuntu@3.93.2.164
```

Consulter `http://localhost:8001/` pour le tableau de bord, `/docs` pour Swagger et `/health` pour la disponibilité. Sur EC2, afficher la clé uniquement dans son terminal privé :

```bash
cd ~/security-platform/platform
sed -n 's/^PLATFORM_API_KEY=//p' .env
```

Coller cette clé dans le tableau de bord, ou dans le bouton Authorize de Swagger (en-tête X-API-Key). Ne pas la transmettre dans le chat.

## Installation

Prérequis : Ubuntu, Python 3 avec venv, Docker, Git, conteneur `juice-shop` existant avec label OCI de révision Git et utilisateur `ubuntu` membre du groupe docker. Exécuter `bash deploy.sh` depuis un dossier sous `/home/ubuntu`. L'installation clone le code Juice Shop au commit indiqué par l'image déployée et fige les images des scanners par digest dans `.env`. Les bases CVE restent évolutives ; les rapports bruts sont conservés. Une mise à jour de la cible exige de mettre à jour ensemble code et image, puis de refaire la validation.

## API

- `GET /health` : état public, sans données sensibles.
- `POST /scans` : `{ "profile": "baseline", "tools": ["semgrep", "trivy", "zap"] }`, retourne HTTP 202 et un ID.
- `GET /scans` : historique des 100 dernières analyses.
- `GET /scans/{id}` : état et fichiers disponibles.
- `GET /scans/{id}/reports/{filename}` : téléchargement authentifié.
- `GET /compare?before=UUID&after=UUID` : différences d'alertes pour un même commit.

Le profil enhanced ajoute `rules/custom.yml`. Le profil baseline utilise seulement `rules/baseline.yml`. La configuration de base contient deux règles locales explicites, pas l'ensemble des règles de sécurité Semgrep. Les autres outils sont identiques entre profils.

Périmètre SAST : les fragments pédagogiques `data/static/codefixes/**` (parfois volontairement non parsables) et la bibliothèque embarquée `frontend/src/assets/private/three.js` sont exclus. Ces exclusions, ainsi que les fichiers ignorés par Semgrep, limitent la couverture et sont à mentionner dans l'évaluation.

Trivy analyse une archive en lecture seule de l'image Docker exacte de Juice Shop et ses dépendances installées (ainsi que les paquets système). Le dépôt cible ne contient pas de lockfile exploitable : scanner son seul code source donnerait zéro fichier de dépendances analysé. Le conteneur Trivy n'accède pas au socket Docker.

Rapports par scan : `semgrep.json`, `trivy.json`, `zap.json`, `zap.html`, logs, `progress.json`, `summary.json`, `report.html`. Un code ZAP 1 ou 2 représente des alertes et ne constitue pas une panne ; le rapport doit également exister et être valide. Toute erreur de scanner est signalée dans l'état final, jamais transformée en absence de vulnérabilités.

## CI/CD

Le workflow fourni nécessite un dépôt GitHub privé, un runner Linux dédié sur EC2 avec les labels `self-hosted`, `linux`, `security-lab`, et le secret de dépôt `PLATFORM_API_KEY`. Installer le runner depuis GitHub → Settings → Actions → Runners et suivre les commandes officielles dans le terminal de la VM. Le workflow est déclenché sur push vers main ou manuellement et archive les rapports 30 jours. Aucun runner n'est encore enregistré automatiquement et aucun dépôt n'est créé par ce prototype.

**Périmètre du workflow actuel :** les modifications du dépôt de la plateforme déclenchent une nouvelle analyse de la version Juice Shop fixée sur EC2. Il ne déploie pas automatiquement le code d'un dépôt cible modifié. Cette évolution nécessite un dépôt cible identifié, une politique de commits autorisés et un déploiement cohérent de la même révision pour SAST/SCA/DAST. Ne pas présenter cette fonction comme déjà livrée.

## Évaluation et démonstration

1. Montrer `/health`, les conteneurs et les services systemd.
2. Lancer baseline, attendre la fin et télécharger les rapports.
3. Lancer enhanced sur le même commit ; appeler `/compare`.
4. Examiner manuellement les nouvelles alertes avec le code source et documenter TP/FP.
5. Montrer les rapports bruts et les erreurs éventuelles, puis le workflow après configuration GitHub.

`fixtures/rules.js` est un corpus contrôlé avec cinq positifs et cinq négatifs annotés. Il sert uniquement à vérifier les motifs des règles. Il ne constitue pas une vérité terrain Juice Shop. Pour mesurer précision et rappel sur l'application : définir les vulnérabilités attendues pour un commit donné, associer chaque alerte à un cas, documenter les non-détections et les alertes hors corpus. Ne pas calculer des faux négatifs à partir du seul nombre de challenges Juice Shop.

Précision = TP/(TP+FP), rappel = TP/(TP+FN), F1 = 2PR/(P+R), valeur non définie si dénominateur nul. L'absence d'alerte n'établit pas l'absence de vulnérabilité. ZAP baseline ne couvre pas les injections actives, les parcours authentifiés ou toute la logique métier d'une SPA. Trivy détecte des dépendances vulnérables connues sans prouver leur exploitabilité. Les règles personnalisées signalent des usages à examiner.

## Exploitation

```bash
sudo systemctl status security-platform-api security-platform-worker
journalctl -u security-platform-worker -n 50 --no-pager
sudo systemctl restart security-platform-api security-platform-worker
```

Les rapports sont dans `data/reports/`. Pas de suppression automatique ; surveiller le stockage. SonarQube, npm audit, crAPI, Roundcube, HTTPS public et une évaluation complète sont hors de cette première version.

## Références

- https://www.zaproxy.org/docs/docker/baseline-scan/
- https://semgrep.dev/docs/cli-reference
- https://trivy.dev/docs/latest/target/filesystem/
