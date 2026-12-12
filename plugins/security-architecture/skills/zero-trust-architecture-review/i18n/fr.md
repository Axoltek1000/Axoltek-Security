<!-- translation: lang=fr source=plugins/security-architecture/skills/zero-trust-architecture-review/SKILL.md source-sha256=60d6c23a98e3 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Revue d'architecture Zero Trust

Le Zero Trust remplace la confiance implicite accordée au réseau par une vérification continue, à chaque requête. Cette revue compare l'architecture réelle de l'organisation aux piliers du Zero Trust, attribue à chacun un niveau de maturité et met en évidence les endroits où une confiance large ou implicite permet encore à un attaquant de circuler librement une fois à l'intérieur. C'est une évaluation d'architecture, pas un inventaire des mesures : c'est la couverture qui compte.

**Prérequis :** le périmètre est validé ; l'architecture et la documentation concernées figurent dans `engagement/scope.md` ; vous travaillez sous `safety-ruleset` (la revue de conception et de configuration relève du Tier 1 ; tout test réel passe par sa propre compétence).

## Relier les mesures aux piliers

Évaluez chaque pilier du CISA ZTMM v2 (Identité, Appareils, Réseaux, Applications et charges de travail, Données) ainsi que les capacités transverses Visibilité et analyse, Automatisation et orchestration, et Gouvernance. Puisez les preuves dans `active-directory-review`, `entra-m365-review`, `internal-network-pentest` et `cloud-posture-review` plutôt que de les reconstituer.

- **Reconnaissez honnêtement les mesures compensatoires.** L'organisation exploite déjà des pare-feu et un courtier d'accès zero trust Zscaler. Reconnaissez-les là où ils imposent réellement un contrôle d'accès à chaque requête, mais évaluez la couverture effective (quels utilisateurs, applications et sites sont derrière) plutôt que de supposer que l'outil équivaut à un Zero Trust complet.

## Trouver les lacunes de confiance implicite

- Réseaux internes à plat où atteindre un segment implique de lui faire confiance.
- Accès large de type VPN qui donne à un appareil le réseau plutôt qu'une application.
- Appareils non gérés ou non attestés qui accèdent à des ressources sensibles.
- Applications et données sans autorisation propre une fois le périmètre franchi.

## Évaluer la maturité par pilier

Attribuez à chaque pilier un niveau de l'échelle ZTMM v2 (Traditional, Initial, Advanced, Optimal) avec une justification d'une ligne et la prochaine étape au meilleur effet de levier. Référez-vous à NIST SP 800-207 pour le modèle cible.

## Consigner les constats

Écrivez chaque constat dans `engagement/findings/` selon le schéma `risk-scoring` : quoi, où (pilier et périmètre concerné, masqué), preuve (observation de configuration ou de conception et compétence source), impact métier, remédiation (la mesure propre au pilier à ajouter ou renforcer) et références (NIST SP 800-207, CISA Zero Trust Maturity Model v2, NZISM, NIST CSF). Transmettez les niveaux par pilier à `maturity-benchmark` ; notez via `risk-scoring` ; ordonnez via `engagement-orchestrator`.

## Garde-fous

- Il s'agit d'une revue de conception et de configuration (Tier 1) ; elle n'exerce, ne contourne ni ne teste l'application d'aucune mesure. Lorsqu'une application est revendiquée sans être prouvée, consignez-la comme `candidate` (plausible), pas comme confirmée.
- Ne supposez pas qu'un outil déployé implique la couverture complète d'un pilier : évaluez l'écart entre la capacité sous licence et l'application réelle.
- Traitez selon `safety-ruleset` les détails d'architecture qui aideraient un attaquant, et consignez la revue dans `activity-log.md`.

## Exécuter avec Axoltek

Axoltek ne contient pas de calculateur de maturité Zero Trust : l'évaluation par pilier relève de votre jugement et se rédige à la main. Axoltek fournit des preuves pour plusieurs piliers.

| Pilier | Preuves qu'Axoltek peut produire |
|---|---|
| Réseaux | Tâche Tier 2 `T2-VLAN-ISOLATION-01` (SMB/RDP sont-ils joignables d'un segment à l'autre ?) et `T2-EGRESS-POSTURE-01` (les serveurs peuvent-ils joindre des catégories webhook, tunnel, paste ou API d'IA ? Utilise les noms de leurres de l'organisation elle-même et se limite à la résolution DNS, sauf si HTTPS est explicitement activé). |
| Appareils | Règles de durcissement authentifiées (pare-feu, chiffrement de disque, LAPS, signature SMB, paramètres SSH) ; voir `host-hardening-benchmark`. |
| Identité | Preuves d'identité issues de `active-directory-review` et `entra-m365-review`. |
| Visibilité | Prérequis de télémétrie (politique d'audit, journalisation PowerShell, Sysmon, taille des journaux, synchronisation de l'heure) lors d'une exécution normale. |

Les résultats d'une tâche de joignabilité sont honnêtes sur leurs limites : « INCONCLUSIVE » signifie que le test n'a pas pu distinguer un port bloqué d'un hôte éteint. Ne reconnaissez pas une segmentation sur la base d'un résultat non concluant.

**Dans l'interface.** Ouvrez l'interface (`easy-gui.bat` sous Windows, `./easy-gui.sh` sous Linux/macOS). Dans **« 02 · Niveau d'exécution & gouvernance »** (`gui.card_tier`, aide `tier`), choisissez Tier 2 et cochez `T2-VLAN-ISOLATION-01` sous **« Tâches Tier-2 que vous approuvez »** (`gui.legend_t2`, aide `tier.tasks`) ; appuyez ensuite sur **« Lancer l'évaluation de sécurité »** (`gui.btn_run`, aide `run.controls`). Lisez les résultats dans **« 04 · Livrables & hub exécutif »** (`gui.card_deliverables`, aide `deliverables`).

**En ligne de commande.** Lancez depuis la racine du dépôt. Avant les commandes `python -m axoltek...`, définissez `$env:PYTHONPATH='tools'` dans PowerShell ou `PYTHONPATH=tools` dans bash.

| Tâche | Commande |
|---|---|
| Exécution Tier 2 avec la tâche de segmentation approuvée | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 2 -AdminName "<approver name>" -ApproveTasks T2-VLAN-ISOLATION-01` |
| Tâche de sortie réseau (egress) dans une exécution (ligne de commande uniquement ; prévenez d'abord le SOC) | `./tools/runner/run-engagement.ps1 -EngagementDir <eng> -Execute -ApproveTask T2-EGRESS-POSTURE-01 -ApprovedBy "<approver name>" -SocDeconflictionTicket <ticket id>` |
| Test de posture de sortie seul (nécessite `<eng>/egress/egress-config.json` avec des noms de leurres appartenant à l'organisation et inclus dans le périmètre) | `python -m axoltek.egress --engagement <eng>` ; ajoutez `--https` pour ouvrir aussi une connexion TCP vers le leurre HTTPS de l'organisation (aucune donnée envoyée) |
| Reconstruire le rapport | `python -m axoltek.report.cli render <eng> --frameworks NIST-CSF-2.0` |

La tâche de sortie réseau n'est pas encore proposée dans l'interface, car elle exige un ticket de déconfliction SOC que le tableau de bord ne collecte pas. L'exécution la refuse sans ce ticket.

**Où se trouvent les résultats.** Enregistrements des tâches Tier 2 : `<eng>/assets/tier23-validation-results.json`. Résultat de sortie réseau : `<eng>/findings/egress-posture.json`. Contrôles de télémétrie : `<eng>/findings/telemetry-prereqs.json`. Durcissement : `<eng>/findings/f-harden-*.md`. Vos évaluations de piliers et constats : `<eng>/findings/`. Rapport : `<eng>/report/`.

**Niveau.** La revue d'architecture elle-même relève du Tier 1. Les tâches de joignabilité et de sortie réseau ainsi que la collecte authentifiée relèvent du Tier 2.

**Comment vérifier.** Chaque enregistrement de tâche a un `outcome` : `CONTROL_VERIFIED`, `GAP_CONFIRMED`, `INCONCLUSIVE` ou `NOT_EXECUTED`. Seul `CONTROL_VERIFIED` permet de reconnaître une mesure. Gardez les évaluations de piliers cohérentes avec ces résultats.

---

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers et noms de compétences restent en anglais. Le tableau ci-dessous donne le texte exact des libellés de l'interface.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Niveau d'exécution & gouvernance |
| `help.tier.title` | 02 · Execution Tier | 02 · Niveau d'exécution |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tâches Tier-2 que vous approuvez (aucune approuvée par défaut) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Approbation des tâches Tier 2 / Tier 3 |
| `gui.btn_run` | Run Security Assessment | Lancer l'évaluation de sécurité |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Lancer, Arrêt d'urgence et Recommencer |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Livrables (rapports) |
<!-- labels:end -->
