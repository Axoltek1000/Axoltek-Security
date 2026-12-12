<!-- translation: lang=fr source=plugins/reporting-and-benchmark/skills/posture-drift-monitoring/SKILL.md source-sha256=970aca4fa0c6 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Suivi de la dérive de posture

Une évaluation est une photographie. La direction veut une tendance : progressons-nous, les corrections ont-elles fonctionné, quelque chose de nouveau est-il apparu ? Cette compétence compare une mission de **référence** à une mission **actuelle** et en expose la différence honnêtement.

## Règles d'honnêteté pour « corrigé »

- Les constats sont mis en correspondance sur `check_id` + `asset_key`, pas sur leurs intitulés.
- **Correction vérifiée** uniquement lorsque la *même vérification* a été relancée sur le *même actif* lors de l'exécution actuelle et a réussi. Un constat qui n'est simplement pas réapparu est **non retesté** : la vérification n'a peut-être pas été exécutée, l'hôte était peut-être éteint, ou la vérification a peut-être échoué. Ne le présentez jamais comme corrigé.
- Les décisions de l'analyste (`false_positive`, `risk_accepted`) sont listées à part et ne comptent jamais comme ouvertes ni comme corrigées.
- Les données de démonstration ne sont jamais comparées à des données réelles.
- Un constat potentiel écarté par une vérification authentifiée est clos comme faux positif par le système (motif `credentialed-check`). S'il réapparaît plus tard, il est rouvert automatiquement. La décision d'un analyste l'emporte toujours sur celle du système.

## Ce que montre la comparaison

- États des constats : correction vérifiée, non retesté, nouveau, persistant.
- Dérive de surface : ports ouverts ou fermés, nouveaux points de terminaison externes, évolutions du graphe d'attaque.
- Cycle de vie des constats (sauf avec `-NoTriage`) : états, délai moyen de correction, respect des délais cibles (SLA) et éléments en retard, à partir de `lifecycle/triage.json` (SLA par défaut : Critique 7 jours, Élevé 30, Moyen 90, Faible 180 ; KEV 14).
- Tendance de maturité : voir la limite connue ci-dessous.

Le masquage s'applique ici aussi : sauf si `reporting.credentialDisclosure` vaut `full`, les noms de comptes et les noms d'hôtes sont remplacés par des jetons.

## Réévaluation planifiée

Axoltek peut **générer** (jamais installer) une planification qui relance l'évaluation sans interface avec `tools/easy-run.ps1 -NonInteractive -ScanProfile Standard` : un XML du Planificateur de tâches Windows, un minuteur et un service systemd Linux, une ligne crontab ou un plist launchd macOS, avec une cadence `daily`, `weekly` ou `monthly`, un délai aléatoire et une durée maximale. L'exécution sans interface refuse de démarrer tant que la politique d'utilisation acceptable n'a pas été acceptée une première fois, s'exécute au Tier 1 (valeur par défaut de `easy-run.ps1`) et reste dans le périmètre de la mission : une planification n'élargit jamais les autorisations. Un déclencheur ponctuel distinct relance uniquement la découverte Tier 1 (profil Quick, `-Delta`) pour les actifs concernés par des CVE nouvellement ajoutées à la liste CISA KEV ; les actifs à ne jamais toucher automatiquement sont listés pour qu'une personne s'en charge. Le travail Tier 2 et Tier 3 exige toujours une approbation nominative.

Avant d'installer une planification, confirmez avec l'utilisateur que l'autorisation écrite couvre des tests répétés à ces dates et heures.

## Exécuter avec Axoltek

- **Interface graphique :** la carte `gui.card_deliverables` (« 04 · Livrables & hub exécutif » ; aide `deliverables`) contient `gui.deliv_baseline` « Comparaison de référence & validation ». Elle affiche pour l'instant la commande à exécuter (ci-dessous) ; elle ne lance pas elle-même la comparaison. La génération de planification n'a pas encore de bouton dans l'interface (le serveur local de l'interface propose un point d'accès `/api/schedule/generate`).
- **Ligne de commande** (PowerShell, depuis la racine du dépôt) :

  ```powershell
  # Compare two engagement folders (writes into the CURRENT folder's report/)
  ./tools/Compare-Engagement.ps1 -BaselineDir ./engagements/2026-Q3 -CurrentDir ./engagements/2026-Q4
  # Same, without touching lifecycle/triage.json
  ./tools/Compare-Engagement.ps1 -BaselineDir ./engagements/2026-Q3 -CurrentDir ./engagements/2026-Q4 -NoTriage
  # Lifecycle only (after $env:PYTHONPATH = 'tools')
  python -m axoltek.lifecycle.store update ./engagements/2026-Q4 --baseline ./engagements/2026-Q3
  python -m axoltek.lifecycle.store metrics ./engagements/2026-Q4
  ```

  Pour générer, à des fins de relecture, une définition de planification Windows hebdomadaire (rien n'est enregistré) :

  ```powershell
  python -c "from axoltek.drift.scheduler import generate_task_scheduler_xml; open('axoltek-reassess.xml', 'w', encoding='utf-16').write(generate_task_scheduler_xml(cadence='weekly', start_time='02:00:00'))"
  ```

  Le fichier est écrit en UTF-16, car le XML déclare cet encodage.

  Autres générateurs dans `axoltek.drift.scheduler` : `generate_systemd_timer`, `generate_crontab`, `generate_launchd_plist`, et `generate_kev_delta_rescan_trigger` pour la voie rapide KEV.
- **Où se trouvent les résultats :** `report/posture-delta.md`, `report/posture-delta.html` et `report/posture-delta.json` dans la mission actuelle, ainsi que `lifecycle/triage.json`. Un fichier de planification est écrit là où vous le redirigez ; relisez-le avant de l'enregistrer avec `schtasks`, `systemctl` ou `launchctl`.
- **Tier :** la comparaison elle-même n'en exige aucun (elle lit deux dossiers). Une réexécution planifiée est une évaluation Tier 1. Les revérifications authentifiées relèvent du Tier 2 et sont lancées par une personne depuis l'interface, avec des clés d'hôte approuvées et des identifiants que l'utilisateur saisit dans l'interface, jamais dans la conversation.
- **Vérifier le résultat :** la console affiche un résumé d'une ligne (`Fixed`, `NotRetested`, `New`, `Persistent`). Chaque élément « corrigé » a un retest réussi dans `assets/correlation-coverage.json` de l'exécution actuelle ; la section des notes liste toute entrée qui n'a pas pu être lue.
- **Limite connue :** la tendance de maturité lit `report/maturity.json`, que le générateur de rapport actuel n'écrit pas ; le côté actuel affiche donc « n/a » et la console indique « maturity not compared ». Citez plutôt la maturité depuis le `report/report-model.json` de chaque mission (`maturity_scorecard`), et précisez que la courbe de tendance n'est pas encore automatisée.

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers et noms de compétences restent en anglais. Le tableau ci-dessous donne le texte exact des libellés de l'interface.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Livrables (rapports) |
| `gui.deliv_baseline` | Baseline Diff & Validation | Comparaison de référence & validation |
<!-- labels:end -->
