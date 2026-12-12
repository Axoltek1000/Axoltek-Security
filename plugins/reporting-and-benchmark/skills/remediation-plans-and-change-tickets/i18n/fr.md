<!-- translation: lang=fr source=plugins/reporting-and-benchmark/skills/remediation-plans-and-change-tickets/SKILL.md source-sha256=2c7affae17b9 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Plans de remédiation et tickets de changement

Trouver les problèmes n'est que la moitié du travail. Cette compétence décrit comment Axoltek transforme les constats en plan, puis en demandes de changement que votre équipe informatique peut approuver. **Axoltek n'applique jamais de correction de lui-même.** Tout ce qui figure ici est soit un conseil, soit un fichier qu'une personne doit relire, soit une demande qui attend l'approbation d'une personne nommée.

## Les trois niveaux

| Niveau | Ce que reçoit l'utilisateur | Qui agit |
|---|---|---|
| **Tier 1, guidé** | Des étapes en langage simple (« ouvrez Paramètres, activez ... ») par ordre de priorité | L'utilisateur, à la main |
| **Tier 2, assisté** | Une commande fixe issue du catalogue signé, avec un contrôle préalable, une simulation, un contrôle final et un retour arrière, présentée pour relecture | Une personne approuve, puis le circuit avec intervention humaine l'exécute |
| **Tier 3** | Comme le Tier 2, avec en plus une référence de ticket de changement et la validation du RSSI | Comité des changements |

Règles appliquées par l'outil :

- **Les commandes proviennent uniquement du catalogue** (`data/remediation-commands.json`), jamais d'un modèle d'IA. Un modèle local peut seulement reformuler les étapes Tier 1, et uniquement si `AXOLTEK_REMEDIATION_LLM=1` est défini et qu'un Ollama local fonctionne.
- **Le catalogue doit être signé.** S'il n'est pas signé ou si la signature échoue, l'exécution Tier 2 est refusée et seules les consignes Tier 1 sont proposées.
- **L'approbation est liée à la commande exacte.** Chaque demande conserve le SHA-256 de la liste exacte d'arguments, du retour arrière et du catalogue. Si l'un d'eux change après l'approbation, la commande ne s'exécute pas.
- **Les actifs à ne jamais toucher automatiquement** (contrôleurs de domaine, serveurs de sauvegarde, hyperviseurs, OT) sont toujours remontés au Tier 3 et exclus de toute automatisation.
- **Personnes nommées uniquement.** Les demandes et les approbations exigent un vrai nom ; les valeurs génériques comme « admin » sont refusées. L'approbateur doit confirmer avoir relu la commande et son retour arrière.

## Tickets de changement (relecture uniquement)

Pour chaque élément de remédiation, un ticket est construit avec : résumé, gravité, indicateur KEV (KEV en fait un changement d'urgence), CVE, actif, échéance issue du SLA, l'entrée du catalogue et le SHA-256 de son argv, plan de mise en œuvre, plan de test, plan de retour arrière, et des champs d'approbateurs vides (demandeur, approbateur technique, approbateur du changement ; plus le RSSI et la référence du ticket de changement pour le Tier 3). Chaque ticket porte la bannière **REVIEW-BEFORE-RUN**.

La sortie est au format CSV (pour un import en masse) et JSON pour **Jira**, **ServiceNow** ou **TheHive**. Axoltek n'appelle jamais ces systèmes ; l'utilisateur importe le fichier avec ses propres outils. Les cellules sont protégées contre l'injection de formules dans les tableurs.

## Exports de configuration (relecture uniquement)

À partir des éléments adossés au catalogue, Axoltek peut aussi écrire : un playbook **Ansible** (qui refuse de s'exécuter tant que `-e axoltek_review_ack=true` n'est pas passé après relecture), une base de registre **GPO / Intune** (texte `.reg` et JSON), des définitions **Azure Policy** (audit d'abord, refus ensuite), une **AWS SCP** et une liste d'approbation **WSUS**. Rien n'est poussé ni appliqué.

## Exécuter avec Axoltek

- **Interface graphique :** après une exécution (`gui.btn_run` ; aide `run.controls`), ouvrez `gui.deliv_remediation` « Plan de remédiation (Tier 1 & 2) » dans la carte `gui.card_deliverables` (aide `deliverables`). Les exports de tickets et de configuration, ainsi que les demandes d'approbation Tier 2, n'ont pas encore de bouton dans l'interface (le serveur local de l'interface propose les points d'accès `/api/remediation/catalogue`, `/api/remediation/approval-request` et `/api/remediation/approve`, que d'autres outils peuvent appeler).
- **Ligne de commande** (PowerShell, depuis la racine du dépôt, après `$env:PYTHONPATH = 'tools'`) :

  ```powershell
  # Rebuild the remediation plan together with the report
  python -m axoltek.report.cli render ./engagement
  # Inspect the command catalogue
  python -m axoltek.remediation list
  python -m axoltek.remediation validate
  # Is Tier 2 allowed? Prints the signature status; exit code 1 means Tier 1 only
  python -m axoltek.remediation verify --engagement ./engagement
  ```

  Pour exporter des tickets de changement, écrivez les éléments souhaités sous forme de liste JSON (chacun avec `id`, `title`, `asset`, `asset_os`, `entry_id`, `params`, `severity`, `kev`, `cve`, `finding_id`), puis lancez la commande `tickets`. Elle écrit seulement deux fichiers à relire (`tickets-<system>.csv` et `tickets-<system>.json`) et ne contacte jamais Jira, ServiceNow ni TheHive :

  ```powershell
  # Review-only change tickets: writes tickets-jira.csv and tickets-jira.json, sends nothing
  python -m axoltek.remediation tickets --items ./items.json --system jira --out-dir ./engagement/report
  ```

  Pour préremplir les champs des approbateurs, ajoutez `--approvers ./approvers.json` (un objet JSON avec `requester`, `technical_approver`, `change_approver`, `ciso_approver` et `change_ticket_ref`). Sans cette option, ils restent vides et sont remplis par des personnes.

  Utilisez `servicenow` ou `thehive` au lieu de `jira` pour les autres systèmes. Les exports de configuration se trouvent dans `axoltek.remediation.exporters` (`export_ansible`, `export_gpo_baseline`, `export_azure_policy`, `export_aws_scp`, `export_wsus`).
- **Où se trouvent les résultats :** `report/remediation-report.html` (plan), des scripts à relire par constat dans `assets/remediation/`, les demandes et approbations Tier 2 dans `approvals.json`, et tout fichier de ticket ou d'export là où vous l'écrivez (conservez-le sous `report/`).
- **Tier :** lire le plan et construire des tickets ne nécessite aucun tier. Exécuter une correction assistée relève du Tier 2 (Tier 3 pour les actifs à ne jamais toucher automatiquement) et exige toujours une approbation nominative dans la fenêtre autorisée.
- **Vérifier le résultat :** chaque ligne de ticket commence par `REVIEW-BEFORE-RUN` ; `python -m axoltek.remediation verify` indique si le Tier 2 est autorisé ; aucune demande dans `approvals.json` n'est marquée approuvée sans qu'une personne nommée l'ait approuvée ; après une correction, relancez l'évaluation et confirmez que le constat est passé à `retest_passed` (voir `posture-drift-monitoring`).

## Règles

- Ne collez jamais une commande générée dans un terminal à la place de l'utilisateur, et ne suggérez jamais de contourner la bannière de relecture ou l'acquittement Ansible.
- Incluez toujours le retour arrière. Une correction sans moyen testé de revenir en arrière n'est pas prête.
- Ne promettez pas qu'une correction clôt un constat tant qu'un nouveau test ne l'a pas montré.

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers et noms de compétences restent en anglais. Le tableau ci-dessous donne le texte exact des libellés de l'interface.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Lancer l'évaluation de sécurité |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Lancer, Arrêt d'urgence et Recommencer |
| `gui.deliv_remediation` | Remediation Plan (Tier 1 & 2) | Plan de remédiation (Tier 1 & 2) |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Livrables (rapports) |
<!-- labels:end -->
