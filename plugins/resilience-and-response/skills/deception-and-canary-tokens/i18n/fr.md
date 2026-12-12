<!-- translation: lang=fr source=plugins/resilience-and-response/skills/deception-and-canary-tokens/SKILL.md source-sha256=ab34fa08c965 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Leurres et jetons canari

Un leurre que personne de légitime n'utilise jamais est l'une des alarmes les moins chères et les plus fiables qui soient : s'il est touché, quelque chose ne va pas. Les leurres sont aussi faciles à oublier, et un faux compte administrateur oublié est un risque réel. Cette compétence tient chaque leurre en laisse courte : planifié avec un responsable, approuvé, vérifié pour s'assurer qu'il alerte, et retiré à temps avec preuve à l'appui.

**Prérequis :** le périmètre est validé ; les emplacements des leurres sont indiqués dans `engagement/scope.md`, et vous travaillez sous `safety-ruleset`. Planifier, lire le registre et rechercher les expirations relève du Tier 1 (fichiers uniquement). Déployer un leurre dans un vrai annuaire, compte cloud, base de données ou partage de fichiers modifie l'environnement ; cela relève donc du Tier 3 : `scope.tier3Governance` activé et une approbation à double signature (deux personnes nommées et différentes) pour la tâche.

## Types de jetons

| Type | Ce que c'est | Alerte attendue |
|---|---|---|
| `canary_cloud_key` | une clé d'accès avec une limite qui refuse tout (AWS ou Azure) | toute utilisation de la clé dans CloudTrail ou les journaux de connexion |
| `honey_spn` | un compte de service avec un SPN que personne n'utilise | une demande de ticket Kerberos pour ce compte (événement 4769) |
| `decoy_tier0_account` | un faux compte d'apparence privilégiée auquel tout type de connexion est refusé | toute recherche ou tentative de connexion |
| `canary_file` | un fichier tentant ne contenant qu'un marqueur | un événement d'audit de lecture (4663 sous Windows) |
| `canary_db_row` | un faux enregistrement dans une vraie table | toute requête qui le renvoie |
| `decoy_url` | un chemin vers lequel aucun lien ne pointe | toute requête vers ce chemin |

Les paramètres sont vérifiés selon des motifs stricts avant d'entrer dans un plan, afin qu'une valeur malveillante ne puisse pas glisser de commandes supplémentaires. Les emplacements sur un hébergement public (dépôts publics, sites de type paste, index de paquets) sont refusés.

## Cycle de vie

1. **Planifier :** type, paramètres, responsable, approbateur, voie d'alerte, durée de vie (90 jours par défaut, plafond strict de 180 jours). Axoltek écrit un plan avec des étapes de déploiement, de surveillance, de vérification, de retrait et de vérification du retrait, à faire relire par une personne.
2. **Déployer (Tier 3) :** une personne exécute les étapes de déploiement, puis l'enregistre. L'enregistrement est refusé sans gouvernance Tier 3 et sans approbation valide à double signature.
3. **Vérifier :** déclenchez le leurre en toute sécurité, comme le décrit le plan, et consignez l'alerte comme preuve. Un leurre qui n'a pas alerté est un constat sur la détection, pas une réussite.
4. **Balayer :** tout ce qui a dépassé sa date d'expiration est marqué `expired`, avec des avertissements bien visibles. L'expiration ne peut jamais être prolongée sur place ; un leurre expiré ne peut plus être déployé ni vérifié.
5. **Retirer :** une personne exécute les étapes de retrait, puis confirme, preuve à l'appui, que l'objet n'existe plus.

Les secrets (matériel de clé canari, mots de passe des honey SPN) sont créés sur la propre machine de l'opérateur lorsqu'il exécute le plan, et ne sont jamais écrits dans le plan ni dans le registre. Ne demandez jamais à l'utilisateur de les coller dans la conversation.

## Consigner les constats

Consignez dans `engagement/findings/` (schéma `risk-scoring`) : les leurres qui n'ont pas alerté (lacune de détection), les leurres expirés encore présents et les leurres sans responsable. Références : techniques de leurre MITRE D3FEND, NIST CSF 2.0 DE.CM, CIS Control 13. Une alerte que vous avez vue se déclencher est confirmée ; « le SIEM devrait la détecter » reste `candidate`.

## Garde-fous

- Ne déployez jamais de leurre sans l'approbation Tier 3, ni dans un emplacement que le périmètre ne couvre pas. N'utilisez jamais le compte d'une vraie personne comme leurre.
- Chaque leurre a une date d'expiration, un responsable et une étape de retrait. Lancez le balayage à chaque point d'étape.
- Les leurres ne doivent accorder aucun accès réel. Une clé canari reçoit une limite qui refuse tout ; un compte leurre se voit refuser tout type de connexion via la stratégie de groupe Tier-0.
- La réponse automatique lorsqu'un leurre est touché est désactivée, sauf si une personne nommée l'a activée (voir `alerting-and-approved-auto-response`).
- À associer à `detection-and-logging-coverage` (l'alerte parvient-elle à une personne ?) et à `incident-response-readiness`.

## Exécuter avec Axoltek

**Via l'interface graphique.** Ouvrez l'interface (`easy-gui.bat` sous Windows, `./easy-gui.sh` sous Linux/macOS).

- Les tâches canari Tier 3 (par exemple les canaris d'identité, cloud, base de données et web) se choisissent dans **02 · Niveau d'exécution & gouvernance** (`gui.card_tier`, aide `tier.tier3`), qui demande l'approbation à deux personnes. Lorsqu'une telle tâche s'exécute, Axoltek planifie seulement le jeton leurre correspondant ; il ne le déploie jamais.
- Le panneau **LAN Tripwire (piège réseau)** (`dev28.trip_title`, aide `rf.tripwire`) de la carte **Outils Wi-Fi, réseau et radio** (`dev28.card_title`, aide `rf.v28`) arme des ports leurres sur l'appareil portable Axoltek appairé. Il se contente d'écouter et d'enregistrer qui se connecte.
- **Réponse automatique lorsqu'un leurre est touché** est affichée en lecture seule dans le panneau **Alertes et approbations** (`dev28.alert_title`, aide `rf.alerting`).

Il n'existe pas encore de carte de registre ; utilisez la ligne de commande.

**En ligne de commande.** Depuis le dossier `tools`. Notez que `--engagement` vient **avant** la commande :

| Tâche | Commande |
|---|---|
| Planifier un jeton | `python -m axoltek.deception --engagement ../engagement plan --type canary_file --params "{\"os\": \"linux\", \"path\": \"/srv/finance/old-credentials.txt\"}" --owner "<owner full name>" --approver "<approver full name>" --alert-route "siem:soc" --days 60` |
| Consigner qu'une personne l'a déployé (Tier 3) | `python -m axoltek.deception --engagement ../engagement deployed --id DC-XXXXXXXX --by "<name>" --task T3-IAM-CANARY-01` |
| Consigner que l'alerte s'est déclenchée | `python -m axoltek.deception --engagement ../engagement verify --id DC-XXXXXXXX --evidence alert-evidence.json --by "<name>"` |
| Trouver les jetons expirés | `python -m axoltek.deception --engagement ../engagement sweep` |
| Lancer le retrait, puis confirmer la disparition | `... retire --id DC-XXXXXXXX --by "<name>"`, puis `... confirm-retired --id DC-XXXXXXXX --evidence gone-evidence.json --by "<name>"` |
| Afficher le registre | `python -m axoltek.deception --engagement ../engagement status` |
| Résumer le jeton associé à une tâche Tier 3 | `python -m axoltek.deception --engagement ../engagement task-hook --task T3-CLOUD-CANARY-01` |

Types : `canary_cloud_key`, `honey_spn`, `decoy_tier0_account`, `canary_file`, `canary_db_row`, `decoy_url`. Dans `--params`, les chemins Windows nécessitent des barres obliques inverses doublées à l'intérieur du JSON. Les fichiers de preuve sont de petits objets JSON que vous écrivez (ce que vous avez fait, quand, ce que vous avez constaté). Le code de sortie 3 signifie qu'une étape du cycle de vie a été refusée ; la raison figure dans la sortie.

**Où se trouvent les résultats.** `engagement/deception/deception-register.json` (chaque jeton et son historique), `engagement/deception/plans/<id>.md` et `.json` (les étapes relues), et `engagement/deception/engagement-canary.json` (la valeur canari propre à la mission).

**Tier.** Tier 1 pour planifier, balayer et lire. Tier 3, avec une approbation à double signature, pour déployer.

**Comment vérifier.** `status` affiche chaque jeton comme `planned`, `deployed`, `verified`, `verification_failed`, `expired`, `retire_pending` ou `retired`. À la fin de la mission, chaque jeton doit être `retired` et `sweep` ne doit signaler aucun avertissement.

---

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers et noms de compétences restent en anglais. Le tableau ci-dessous donne le texte exact des libellés de l'interface.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Niveau d'exécution & gouvernance |
| `help.tier.tier3.title` | Tier 3 dual approval | Double approbation Tier 3 |
| `dev28.trip_title` | LAN Tripwire (network canary) | LAN Tripwire (piège réseau) |
| `help.rf.tripwire.title` | Network tripwire | Piège réseau |
| `dev28.card_title` | Wi-Fi, network & radio tools | Outils Wi-Fi, réseau et radio |
| `help.rf.v28.title` | Wi-Fi, network and radio tools | Outils Wi-Fi, réseau et radio |
| `dev28.alert_title` | Alerts and approvals | Alertes et approbations |
| `help.rf.alerting.title` | Alerts and approvals | Alertes et approbations |
<!-- labels:end -->
