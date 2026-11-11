# Security Platform

Plateforme pédagogique de détection de vulnérabilités web : **Semgrep (SAST), OWASP ZAP baseline (DAST), Trivy (SCA)**, API FastAPI, worker SQLite, Docker, GitHub Actions et AWS EC2.

## Livrables

- [Rapport technique](deliverables/Rapport-technique.md) : conception, méthode d’évaluation, résultats et limites.
- [Guide de démonstration](deliverables/Guide-demonstration.md) : scénario, commandes et dépannage.
- [Présentation PowerPoint](deliverables/Presentation-projet-livraison.pptx) : support de soutenance.
- [Évaluation HTML](results/evaluation/evaluation.html), [métriques JSON](results/evaluation/metrics.json) et [décisions CSV](results/evaluation/cases.csv).
- [Validation](VALIDATION.md) et [pipeline](.github/workflows/security.yml).

## Fonctionnement

Un push vers main déclenche les tests de l’API puis publie un snapshot du benchmark identifié par le SHA Git. Le worker construit le conteneur correspondant, vérifie ses comportements, lance les analyses de référence et enrichies, puis le pipeline calcule les métriques et analyse Juice Shop. Les résultats bruts et synthèses sont archivés 30 jours dans les artifacts GitHub.

Le tableau de bord permet de lancer un scan, consulter son état, télécharger les rapports et comparer deux analyses. L’évaluation des six cas SAST contrôlés est accessible depuis le tableau de bord et l’API.

### Télécharger en PDF

Dans l’historique, le bouton `report.pdf` télécharge le rapport complet d’une analyse. Après sélection des scans Avant et Après, les boutons « Télécharger comparaison PDF » et « Télécharger évaluation PDF » exportent les résultats correspondants. Ces téléchargements exigent la clé API et fonctionnent aussi pour les analyses archivées avant l’ajout de cette fonctionnalité.

Routes : `/scans/{id}/reports/report.pdf`, `/compare.pdf?before=UUID&after=UUID` et `/evaluation.pdf?before=UUID&after=UUID`. Les nouveaux workflows collectent également le PDF de chaque analyse dans leurs artifacts.

### Cibles

| Cible | Usage | Déploiement |
|---|---|---|
| Juice Shop | Application de référence à un commit précis | Conteneur permanent, code aligné sur l’image |
| Benchmark du dépôt | Cas vulnérables et contrôles bénins | Conteneur temporaire reconstruit depuis le commit poussé |

Les modifications du benchmark déclenchent son déploiement automatique. Les modifications de la plateforme déclenchent aussi le workflow, mais la mise à jour des services FastAPI/worker reste une opération d’administration via SSH. Le pipeline ne modifie pas le code upstream de Juice Shop.

## Accès au laboratoire existant

Dans PowerShell Windows, remplacer l’adresse si EC2 a redémarré :

```powershell
ssh -i "C:\Users\Hanin\Downloads\security-platform-key.pem" -N -L 8001:127.0.0.1:8001 -L 3000:127.0.0.1:3000 ubuntu@ADRESSE_IP_ACTUELLE
```

- Tableau de bord : http://localhost:8001
- Swagger : http://localhost:8001/docs
- Disponibilité : http://localhost:8001/health
- Juice Shop : http://localhost:3000

Pour obtenir la clé API dans son terminal privé EC2 :

```bash
sed -n 's/^PLATFORM_API_KEY=//p' ~/security-platform/platform/.env
```

Ne pas partager cette valeur. La saisir dans le tableau de bord ou dans Authorize sur Swagger. L’en-tête attendu est X-API-Key. Aucune ouverture publique des ports 3000/8001 n’est nécessaire.

## Installation sur une nouvelle VM

Configuration de départ testée : Ubuntu 24.04 LTS, x86_64, 2 vCPU, 8 Gio RAM, 40 Gio gp3. Utilisateur `ubuntu`, compte AWS et accès GitHub configurés par le propriétaire.

```bash
sudo apt update
sudo apt install -y docker.io docker-compose-v2 git python3-venv
sudo systemctl enable --now docker
sudo usermod -aG docker ubuntu
```

Se reconnecter en SSH pour appliquer le groupe Docker, puis cloner le dépôt sous `/home/ubuntu/security-platform/platform` et exécuter :

```bash
python3 scripts/bootstrap.py
```

Le bootstrap crée le réseau et Juice Shop avec l’image verrouillée. deploy.sh crée le venv, génère la clé privée, clone la révision Juice Shop, télécharge les scanners figés et installe les deux services systemd. Les références publiques sont dans config/images.lock.json. Le script suppose Ubuntu, systemd et l’utilisateur ubuntu. Il ne crée pas automatiquement une instance AWS ni ses règles réseau.

L’installation existante conserve sa configuration `.env`. Pour une reproduction stricte, utiliser le lockfile et une nouvelle installation plutôt que mélanger une ancienne source et une nouvelle image. Les bases CVE restent évolutives.

## GitHub Actions

Installer un runner Linux x64 dédié au dépôt privé avec le label `security-lab`, le lancer comme service et enregistrer le Repository secret `PLATFORM_API_KEY` avec la valeur EC2. Le workflow appelle l’API locale depuis le runner. Ne pas activer son exécution sur du code de contributeurs non fiables.

Le workflow est déclenché sur push vers main ou manuellement. Les fichiers collectés sont sous :

```text
ci-reports/
  benchmark/baseline/
  benchmark/enhanced/
  evaluation/metrics.json
  evaluation/cases.csv
  evaluation/evaluation.html
  juice-shop/enhanced/
```

Chaque scan conserve semgrep.json, trivy.json, zap.json, zap.html, les logs, progress.json, summary.json et report.html. Le benchmark ajoute deployment.log et behavioral-validation.json. Les archives temporaires de ses images sont supprimées après analyse.

## API

| Méthode | Route | Fonction |
|---|---|---|
| GET | /health | Disponibilité publique |
| GET | /snapshots | Révisions benchmark disponibles |
| PUT | /snapshots/{sha} | Publication authentifiée de trois fichiers JSON |
| POST | /scans | Mise en file d’une analyse |
| GET | /scans | Historique des 100 dernières analyses |
| GET | /scans/{id} | État, métadonnées, fichiers |
| GET | /scans/{id}/reports/{filename} | Téléchargement authentifié |
| GET | /compare?before=UUID&after=UUID | Différence d’alertes sur une même version |
| GET | /evaluation?before=UUID&after=UUID | Métriques SAST sur le benchmark |

Exemple de requête de scan :

```json
{"target":"benchmark","revision":"SHA_GIT_COMPLET_40_CARACTERES","profile":"enhanced","tools":["semgrep","trivy","zap"]}
```

Pour Juice Shop, utiliser target=juice-shop et omettre revision. Le SHA benchmark doit avoir été publié avant le scan. Un snapshot existant est immuable et limité à 2 Mo. L’API ne reçoit ni URL de scan externe ni commande shell.

## Évaluation

Le corpus benchmark contient trois cas vulnérables et trois contrôles bénins. Le calcul est réalisé par cas et non par nombre d’alertes. Sur le corpus vérifié :

| Profil | TP | FP | FN | TN | Précision | Rappel | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Référence | 1 | 0 | 2 | 3 | 100 % | 33,3 % | 0,50 |
| Enrichi | 3 | 2 | 0 | 1 | 60 % | 100 % | 0,75 |

Ces mesures concernent uniquement le corpus SAST contrôlé. Elles ne décrivent pas l’efficacité générale de Semgrep ou la couverture globale de Juice Shop. Les alertes SCA et DAST ne constituent pas la même unité et ne s’additionnent pas en vulnérabilités confirmées.

La règle XSS de référence utilise le suivi de flux Semgrep. Les règles personnalisées MD5, jwt.decode et TLS restent des motifs à examiner. Un checksum MD5 informatif ou un décodage suivi de jwt.verify illustrent des faux positifs. Les exclusions SAST de Juice Shop concernent les fragments pédagogiques data/static/codefixes et la bibliothèque embarquée three.js. ZAP baseline est passif, sans authentification. Trivy lit une archive de l’image exacte, sans socket Docker monté.

## Tests et exploitation

```bash
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python scripts/check_rules.py
systemctl is-active security-platform-api security-platform-worker
journalctl -u security-platform-worker -n 50 --no-pager
```

L’API et le worker tournent dans `/home/ubuntu/security-platform/platform`. Les rapports persistants sont dans data/reports et les snapshots dans data/snapshots. Le redémarrage du worker marque ses analyses interrompues comme échouées. Il n’y a pas de purge automatique des rapports EC2 : surveiller le disque et sauvegarder les éléments utiles.

Le worker possède un accès Docker privilégié sur l’hôte. Utiliser une VM de laboratoire dédiée, des données fictives et un dépôt privé. Le benchmark n’a aucun montage de données hôtes et fonctionne sans privilèges, avec un système de fichiers en lecture seule et des limites de ressources. Cette version n’est pas un service multiutilisateur public.

## Références

- https://semgrep.dev/docs/cli-reference
- https://www.zaproxy.org/docs/docker/baseline-scan/
- https://trivy.dev/docs/latest/target/filesystem/
- https://docs.docker.com/engine/containers/run/
