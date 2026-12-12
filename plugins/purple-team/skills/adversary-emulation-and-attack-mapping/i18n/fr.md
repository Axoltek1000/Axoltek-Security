<!-- translation: lang=fr source=plugins/purple-team/skills/adversary-emulation-and-attack-mapping/SKILL.md source-sha256=245ab53f66c5 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Émulation d'adversaire et cartographie ATT&CK

Une mesure de sécurité ne vaut que par son comportement face à une technique réelle. Cette compétence purple team exécute des émulations convenues et non destructives de comportements d'adversaires connus, afin que l'équipe de défense (blue team) puisse prouver, technique par technique, que la télémétrie est collectée et que les détections se déclenchent. Elle donne aussi à toute la mission un langage commun en reliant chaque constat à MITRE ATT&CK.

**Prérequis :** le périmètre est validé ; la liste des techniques convenues, les hôtes et segments concernés et un contact côté blue team sont consignés dans `engagement/scope.md` ; vous travaillez sous `safety-ruleset`. Relier des constats à ATT&CK depuis le bureau relève du Tier 1. **Chaque exécution d'émulation relève du Tier 2** : approbation humaine explicite pour chaque exécution, liste de techniques convenue, blue team informée, exécution en laboratoire ou sur une cible au périmètre soigneusement défini, uniquement des tests atomiques non destructifs, avec nettoyage ensuite. Rançongiciels, effaceurs (wipers), impact réel sur les données, exfiltration d'identifiants et persistance laissée en place sont interdits à tous les niveaux : il s'agit de valider la détection et la réponse, jamais de mener une vraie attaque.

## Planifier l'émulation

- Choisissez les techniques à partir d'un profil fondé sur la menace (ce qui cible réellement l'administration publique néo-zélandaise), pas toute la matrice. Faites valider chaque technique ATT&CK par écrit au préalable.
- Confirmez le rayon d'impact : privilégiez un laboratoire ou une cible hors production explicitement incluse dans le périmètre ; prévoyez le retour arrière et le nettoyage de chaque étape avant de lancer quoi que ce soit.
- Informez les responsables de la blue team : ils doivent savoir qu'un exercice autorisé est en cours, même lorsque les alertes individuelles ne sont pas annoncées.

## Exécuter des émulations contrôlées et non destructives

- Outils exécutés par l'équipe, à titre d'exemple : MITRE CALDERA (émulation orchestrée et journalisée) et Atomic Red Team via Invoke-Atomic (petits tests atomiques, faciles à relire, par technique). Notez l'outil, sa version et les identifiants exacts des techniques exécutées.
- N'exécutez que des tests atomiques non destructifs ; lisez chacun avant de le lancer et écartez ceux qui endommagent des données, dégradent un service ou laissent une persistance.
- Les anciens kits offensifs comme PowerSploit sont archivés et ne sont plus maintenus : préférez des cadres d'émulation maintenus et contrôlés, dotés de routines de nettoyage.
- Nettoyez les artefacts après chaque exécution et vérifiez que la cible est revenue à son état de référence.

## Valider la détection et cartographier les résultats

- Pour chaque technique, travaillez avec `detection-and-logging-coverage` pour confirmer que la source de journaux l'a captée, que la détection s'est déclenchée et qu'elle a été traitée : c'est le véritable objectif.
- Reliez les résultats d'émulation et tous les autres constats de la mission aux tactiques et techniques ATT&CK, afin que les lacunes apparaissent sous forme de carte de couverture plutôt qu'en texte libre.

## Consigner les constats

Écrivez chaque constat dans `engagement/findings/` selon le schéma `risk-scoring` : quelle technique, où (hôte ou segment masqué, identifiant ATT&CK), preuve (journalisé ou non, alerte ou non, délai de détection), impact métier, remédiation (ajouter de la télémétrie, affiner la détection, durcir la mesure) et références (MITRE ATT&CK, NIST CSF 2.0 Détecter et Répondre, méthodologies PTES / OSSTMM). Traitez tout secret capté selon `safety-ruleset`.

## Exécuter avec Axoltek

Axoltek n'exécute ni CALDERA ni Atomic Red Team à votre place. Il fournit deux petits contrôles de détection intégrés de Tier 3, un plan de rejeu composé d'actions inoffensives clairement étiquetées, et un graphe d'attaque relié à ATT&CK dans le rapport. Axoltek classe ces contrôles intégrés en **Tier 3** (deux approbateurs différents, un ticket de changement et un plan de retour arrière), ce qui est plus strict que le Tier 2 demandé par cette compétence pour une émulation menée par l'équipe.

**Dans l'interface (lancez le tableau de bord avec `tools/easy-run.ps1 -Gui`) :**

1. Carte **« 02 · Niveau d'exécution & gouvernance »** (libellé `gui.card_tier`, aide `tier`) : choisissez Tier 3.
2. **« Tâches Tier-3 que vous approuvez (aucune approuvée par défaut) »** (libellé `gui.legend_t3` ; l'aide des deux listes de tâches est `tier.tasks`) : cochez uniquement ce qui a été convenu :
   - `T3-PURPLE-TELEMETRY-01` : une commande de découverte inoffensive (`whoami /groups`) sur l'ordinateur qui exécute Axoltek, plus une vérification que la journalisation locale et Defender/Sysmon fonctionnent. Elle affiche un identifiant de corrélation pour le SOC.
   - `T3-TELEMETRY-REPLAY-01` : rédige uniquement un **plan** de rejeu. Rien n'est exécuté à votre place.
3. **« Gouvernance à double approbation Tier-3 & registre d'audit »** (libellé `gui.tier3_heading`, aide `tier.tier3`) : deux approbateurs différents, le ticket de changement et le plan de retour arrière. La section `tier3Governance` de `scope.json` doit aussi être modifiée à la main au préalable.
4. La carte **« Outils de sécurité »** (libellé `gui.card_tools`, aide `tools`) peut installer MITRE CALDERA et Atomic Red Team. Ils sont proposés avec un avertissement d'usage autorisé ; leur exécution reste une étape menée par l'équipe, selon les règles Tier 2 de cette compétence.
5. Carte **« 04 · Livrables & hub exécutif »** (libellé `gui.card_deliverables`, aide `deliverables`) : le tableau de bord HTML affiche le graphe d'attaque et les identifiants ATT&CK de chaque constat.

**En ligne de commande :**

```powershell
# Tier 3 run of the built-in checks (all approval values explicit; 'ALL' is refused)
./tools/easy-run.ps1 -Tier 3 -NonInteractive -ChangeTicket "<ticket>" -AdminName "<approver 1>" `
  -CisoName "<approver 2>" -RollbackPlan "<how you stop and undo>" `
  -ApproveTier3Tasks "T3-PURPLE-TELEMETRY-01,T3-TELEMETRY-REPLAY-01"

# Replay plan helper (reads <engagement>/replay/replay-config.json if present)
python -m axoltek.replay --engagement ./engagement plan
python -m axoltek.replay --engagement ./engagement record-alert --run <run-id> --action test_account --by "<analyst>" --alert-id <SIEM-id>
python -m axoltek.replay --engagement ./engagement record-alert --run <run-id> --action dns_canary --by "<analyst>" --no-alert
python -m axoltek.replay --engagement ./engagement verify-cleanup --run <run-id> --output "NOT FOUND" --by "<analyst>"
python -m axoltek.replay --engagement ./engagement overdue

# Record what the SOC saw for a Tier 3 canary (re-runs nothing, sends no traffic)
./tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-PURPLE-TELEMETRY-01 -Tier 3 -EngagementDir ./engagement `
  -SiemAlertId <SIEM-id> -SiemAnalyst "<analyst>" -SiemObservedUtc <ISO-8601 UTC> -CorrelationId <id-from-run>
#   ...or -SiemNoAlert instead of -SiemAlertId when nothing fired (records a detection gap)

# Rebuild the report, attack graph and ATT&CK mapping
./tools/build-report.ps1 -EngagementDir ./engagement
```

Les actions de rejeu sont `test_account` (compte étiqueté avec une expiration ferme de 4 heures au plus, jamais ajouté à un groupe), `dns_canary` et `owned_endpoint` (uniquement des noms appartenant à l'organisation et listés dans `scope.inScopeDomains`) et `caller_identity` (20 appels au plus, espacés d'au moins 3 secondes). Pour `verify-cleanup`, `--output` est le texte exact affiché par la vérification finale du plan ; il n'est accepté que s'il vaut `NOT FOUND`.

**Où se trouvent les résultats (dossier de la mission) :**

- `replay/replay-plan-<run>.md` et `.json` : le plan à exécuter à la main pendant la fenêtre.
- `replay/replay-results.json` : identifiants d'alerte par action et vérification du nettoyage.
- `assets/tier23-validation-results.json` : les enregistrements et attestations des tâches Tier 3.
- `assets/attack-graph.json` : le graphe d'attaque construit avec le rapport.
- `report/` : les rapports générés.

**Comment vérifier le résultat (soyez honnête sur ce qui est prouvé) :**

- Un enregistrement de leurre indique `CANARY_EXECUTED_AWAITING_CONFIRMATION` tant que le résultat du SOC n'est pas consigné. Seule une attestation le fait passer à `TELEMETRY_VERIFIED` (alerte déclenchée) ou `GAP_CONFIRMED` (`-SiemNoAlert`). Un capteur local en fonctionnement **ne prouve pas** que le SIEM a alerté.
- La tâche de rejeu consigne toujours `NOT_EXECUTED`, car c'est l'opérateur qui l'exécute.
- Lancez `overdue` après chaque rejeu. Toute exécution listée a un compte de test expiré sans suppression vérifiée : nettoyez-le avant de clore la fenêtre.

## Garde-fous

- Aucune émulation sans approbation Tier 2 pour chaque exécution, liste de techniques convenue et plan de nettoyage testé. Arrêtez-vous et faites reconfirmer si l'exécution s'écarte de la liste approuvée.
- N'exécutez jamais de techniques destructives, de vrais rançongiciels ou effaceurs, d'exfiltration de données ni de persistance qui survive à l'exercice : prouver une lacune n'exige aucun impact.
- Restez sur les cibles du périmètre ; ne rebondissez pas pour montrer jusqu'où vous pouvez aller. Consignez chaque exécution dans `activity-log.md` ; faites remonter toute étape incertaine via `engagement-orchestrator`.

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers et noms de compétences restent en anglais. Le tableau ci-dessous donne le texte exact des libellés de l'interface.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Niveau d'exécution & gouvernance |
| `gui.legend_t3` | Tier-3 tasks you approve (none are approved by default) | Tâches Tier-3 que vous approuvez (aucune approuvée par défaut) |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | Gouvernance à double approbation Tier-3 & registre d'audit |
| `gui.card_tools` | Security Tools | Outils de sécurité |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
<!-- labels:end -->
