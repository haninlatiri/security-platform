# Démonstration de soutenance

Durée indicative : 12 à 15 minutes. Préparer une exécution terminée avant la présentation et montrer ensuite un déclenchement en direct. Ne pas attendre les téléchargements initiaux pendant la soutenance.

## Préparation

1. Démarrer EC2 et vérifier l’IPv4 publique actuelle. Si SSH expire, mettre à jour la source « Mon IP » du groupe de sécurité.
2. Vérifier les services : `systemctl is-active security-platform-api security-platform-worker` et le runner dans GitHub Settings → Actions → Runners.
3. Ouvrir le tunnel depuis Windows, en adaptant l’IP :

```powershell
ssh -i "C:\Users\Hanin\Downloads\security-platform-key.pem" -N -L 8001:127.0.0.1:8001 -L 3000:127.0.0.1:3000 ubuntu@ADRESSE_IP_ACTUELLE
```

4. Ouvrir http://localhost:8001 et se connecter avec la clé API. Ne pas projeter le terminal au moment de l’afficher. Ouvrir Juice Shop sur http://localhost:3000.
5. Garder la présentation PowerPoint, le rapport d’évaluation HTML et une exécution GitHub verte accessibles en secours.

## 1. Présentation du problème (2 minutes)

Expliquer ce que chaque famille observe. Semgrep analyse le code, ZAP observe l’application qui répond et Trivy cherche les composants vulnérables connus. Une alerte ne signifie pas automatiquement une vulnérabilité exploitable.

## 2. Architecture et déploiement (2 minutes)

Montrer le tableau de bord et Swagger `/docs`. Expliquer que la clé API est exigée pour les scans et téléchargements. Montrer un scan benchmark terminé : commit, empreinte du snapshot et image. Expliquer comment les trois analyses portent sur une même version.

## 3. Automatisation après modification (3 minutes)

Dans benchmark/app.js, modifier uniquement le titre de la page d’accueil, sans toucher aux marqueurs CASE ni aux cas vulnérables. Committer et pousser sur main. Dans GitHub Actions, montrer le nouveau SHA, les tests et le lancement du benchmark. L’application de test est temporaire et son déploiement est automatique. Le conteneur disparaît à la fin du scan, mais les rapports restent archivés.

Ne pas annoncer que le pipeline remplace automatiquement le code de Juice Shop : il reconstruit le benchmark versionné et réanalyse Juice Shop à sa révision de référence.

## 4. Comparaison et métriques (3 minutes)

Dans le tableau de bord, choisir un scan benchmark baseline comme « Avant » et son enhanced de même révision comme « Après ». Afficher la comparaison puis « Évaluer le corpus SAST ». Expliquer la progression du rappel et les faux positifs. Utiliser les métriques de l’exécution choisie, pas des chiffres mémorisés si le code a changé.

Le corpus attendu contient trois cas vulnérables et trois contrôles bénins. Résultat de référence vérifié : baseline TP=1, FP=0, FN=2, TN=3 ; enhanced TP=3, FP=2, FN=0, TN=1. Les règles MD5 et jwt.decode augmentent la couverture mais manquent de contexte.

## 5. Rapports et validation (2 minutes)

Télécharger les artifacts GitHub puis ouvrir report.html et evaluation/evaluation.html. Montrer behavioral-validation.json : test de hash, JWT invalide accepté et reflet HTML. Montrer un exemple d’alerte Trivy et rappeler qu’une version vulnérable n’établit pas son exploitabilité.

## Questions fréquentes

- Pourquoi une API ? Pour dissocier le déclenchement du scan, suivre les tâches et centraliser les rapports.
- Pourquoi SQLite ? Une seule VM et un worker séquentiel suffisent au laboratoire.
- Pourquoi ne pas additionner les alertes ? Les outils comptent des objets et occurrences différents.
- Pourquoi des faux positifs ? Un motif local ne prouve pas l’usage complet de la donnée.
- Pourquoi pas un rappel global sur Juice Shop ? La vérité terrain exhaustive n’a pas été établie.
- Pourquoi ZAP passif ? Il donne un premier DAST reproductible et borné. Les injections actives et parcours authentifiés constituent une extension.
- Où sont les secrets ? Dans le fichier privé EC2 et GitHub Secrets, jamais dans Git.

## En cas de problème

| Symptôme | Vérification |
|---|---|
| SSH timeout | Instance démarrée, IP actuelle, source SSH « Mon IP » |
| Runner hors ligne | Service actions.runner et VM démarrés |
| HTTP 401 | Secret PLATFORM_API_KEY identique à la clé EC2 |
| Analyse failed | Détails du scan, deployment.log et logs du scanner |
| Dashboard inaccessible | Tunnel 8001 actif et service API actif |
| Démonstration sans réseau | PowerPoint et rapports HTML déjà téléchargés |
