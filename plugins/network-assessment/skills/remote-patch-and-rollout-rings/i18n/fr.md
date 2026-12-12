<!-- translation: lang=fr source=plugins/network-assessment/skills/remote-patch-and-rollout-rings/SKILL.md source-sha256=769266c94f31 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Correctifs à distance et anneaux de déploiement

Savoir ce qui manque, c'est la moitié du travail. L'autre moitié consiste à corriger sans
perturber l'activité : d'abord un petit groupe, attendre, vérifier, puis élargir, dans des
fenêtres de maintenance convenues, avec une possibilité de retour arrière. Cette compétence
construit ce plan. Elle ne l'exécute jamais.

**Prérequis :** périmètre validé, constats de correctifs disponibles (issus de
`patch-and-eol-review`, `vulnerability-scanning` ou `credentialed-host-collection`), et
travail sous `safety-ruleset`. La planification relève du Tier 1. Toute modification d'un
système relève du Tier 2 (Tier 3 pour les actifs à ne jamais toucher automatiquement) et passe
par le circuit d'approbation humaine.

## Mesurer

1. **Cet ordinateur :** niveau de correctifs du système local, nombre de jours depuis la
   dernière mise à jour, mises à jour en attente.
2. **Autres hôtes Windows :** la collecte authentifiée WinRM lit le build, le dernier
   correctif et les mises à jour Windows en attente (Windows Update est seulement
   *interrogé*, jamais utilisé pour installer). Tier 2 ; voir `credentialed-host-collection`.
   Les hôtes Linux communiquent les versions de leurs paquets de la même façon via SSH.

## Prioriser avec la voie rapide KEV

- Les CVE connues pour être exploitées (CISA KEV) sur des actifs du périmètre deviennent des
  éléments urgents avec un compte à rebours de SLA : 24 heures en cas d'utilisation connue par
  un rançongiciel, 48 heures pour un actif exposé à Internet, 7 jours en interne (le délai le
  plus court s'applique ; le propriétaire peut les modifier). Le compte à rebours démarre à la
  première détection de l'élément et persiste d'une exécution à l'autre.
- Une preuve de concept publique n'augmente jamais à elle seule la priorité.
- Les actifs à ne jamais toucher automatiquement (contrôleurs de domaine, serveurs de
  sauvegarde, hyperviseurs, OT) sont signalés sur chaque élément.

## Planifier le déploiement

- **Anneaux.** Les anneaux par défaut sont `pilot` (24 h d'observation, aucun échec toléré),
  `broad` (48 h d'observation, 95 % de réussite) et `prod`. Un actif rejoint un anneau par
  choix explicite, par étiquette, par classe d'actifs, ou à défaut le dernier anneau.
- **Fenêtres de maintenance.** Chaque anneau a une fenêtre (par défaut tous les jours à
  02:00 UTC pendant 3 heures). Un fuseau horaire manquant ou inconnu équivaut à une fenêtre
  fermée.
- **Décision par élément.**
  - `auto_eligible` uniquement si **toutes** ces conditions sont réunies : KEV ou critique, la
    classe d'actifs figure dans la liste d'autorisation de l'opérateur (vide par défaut, donc
    rien n'est éligible automatiquement tant que quelqu'un n'a pas nommé des classes à faible
    risque), la fenêtre est ouverte et l'actif n'est pas à ne jamais toucher automatiquement.
    Même dans ce cas, l'exécution passe uniquement par le runner Tier 2 avec une approbation de
    politique signée, jamais sur décision d'une IA.
  - `approval_required` : tout le reste ; une personne nommée approuve au Tier 2, ou au Tier 3
    avec un ticket de changement et une seconde validation pour les actifs à ne jamais toucher
    automatiquement.
  - `blocked` : la commande choisie dans le catalogue ne peut pas être utilisée en toute
    sécurité (catalogue non signé ou modifié, paramètre invalide, ou étape de retour arrière
    impossible à préparer) ; la raison est indiquée. Les éléments sans commande de catalogue
    reçoivent à la place des indications écrites tirées des avis de l'éditeur.
- **Chaque étape est rédigée à l'avance.** L'instantané ou point de restauration, la
  vérification préalable, l'essai à blanc, la commande, la vérification postérieure et le
  retour arrière proviennent du catalogue de remédiation signé. Une vérification postérieure en
  échec impose un retour arrière ; un anneau n'est promu qu'après sa durée d'observation et
  son taux de réussite.

## Consigner les constats et passer la main

Les écarts de correctifs restent des constats au format `risk-scoring`. Le plan de
déploiement est une annexe utilisée par le processus de changement du propriétaire : indiquez
l'anneau, la fenêtre et la personne qui approuve pour chaque élément, et précisez clairement
que rien n'a été installé. Confiez les changements approuvés à
`remediation-plans-and-change-tickets` ; faites la correspondance avec l'Essential Eight
« Patch Applications » et « Patch Operating Systems » et CIS Control 7.

## Garde-fous

- La planification ne modifie jamais un système. Installer, redémarrer ou revenir en arrière
  relève du Tier 2, avec une approbation nominative liée à la commande exacte ; les actifs à
  ne jamais toucher automatiquement exigent le Tier 3.
- Les approbations expirent (24 heures, 4 heures au Tier 3) et deviennent invalides si la
  commande ou le catalogue change après l'approbation.
- Un catalogue non signé ou modifié fournit toujours des indications écrites, mais tous les
  chemins d'exécution refusent.

## L'exécuter avec Axoltek

**Dans l'interface graphique.** Ouvrez l'interface graphique (`easy-gui.bat` sous Windows,
`./easy-gui.sh` sous Linux/macOS).

- **État des mises à jour et correctifs** (clé de libellé `gui.patch_title`, help id
  `patch`) : **Vérifier l'état de mes correctifs maintenant** (`gui.patch_check`) pour cet
  ordinateur.
- **Examiner l'intérieur de vos ordinateurs (contrôles authentifiés)** (`wiz.cw_title`, help
  id `cred.wizard`) pour les autres hôtes (Tier 2).
- **04 · Livrables & hub exécutif** (`gui.card_deliverables`, help id `deliverables`) :
  **Plan de remédiation (Tier 1 & 2)** (`gui.deliv_remediation`) affiche les étapes de
  correction.
- Il n'existe **pas encore de bouton dans l'interface graphique pour le plan d'anneaux**. Le
  serveur de l'interface graphique dispose d'un point d'accès en lecture seule pour celui-ci,
  mais aucune carte ne l'utilise ; utilisez la ligne de commande ci-dessous.

**En ligne de commande.** Exécutez depuis la racine du dépôt ; les modules `python -m`
s'exécutent depuis le dossier `tools`.

| Tâche | Commande |
|---|---|
| État des correctifs de cet ordinateur | `python -m axoltek.patch.os_patch --engagement ../engagement` |
| Hôtes Windows via WinRM (Tier 2, connexion depuis l'exécution de l'interface graphique) | `python -m axoltek.patch.remote_patch ../engagement --tier 2` |
| Actualiser CISA KEV et les autres renseignements sur les menaces | `./tools/Update-Utilities.ps1 -UpdateThreatIntel` |
| Éléments urgents KEV avec comptes à rebours de SLA (hors ligne) | `python -m axoltek.intel.kev_fastlane ../engagement` (ajoutez `--delta-only` pour les entrées KEV nouvellement ajoutées) |
| Prévisualiser le plan d'anneaux (affiche du JSON, n'écrit aucun fichier de plan) | `python -c "import json; from axoltek.patch.rings import plan_from_engagement; from axoltek.remediation.catalogue import load_catalogue; e='../engagement'; print(json.dumps(plan_from_engagement(e, catalogue=load_catalogue(engagement_dir=e), write=False), indent=2))"` |
| Lister les commandes de remédiation signées | `python -m axoltek.remediation list` |
| Vérifier la signature du catalogue | `python -m axoltek.remediation verify --engagement ../engagement` |

Pour modifier les anneaux, les fenêtres ou la liste d'autorisation des correctifs
automatiques, écrivez `patch/rings.json` dans le dossier de la mission, par exemple
`{"windows": [{"name": "default", "timezone": "Pacific/Auckland", "days": ["sat"], "start": "22:00", "duration_minutes": 240}], "auto_patch": {"allowed_asset_classes": []}}`.
Un fichier mal formé ramène aux valeurs par défaut sûres, et le plan l'indique.

**Où se trouvent les résultats (dossier de la mission).**

- `assets/patch-posture.json`, `assets/remote-patch-results.json`, `findings/F-PATCH-*.md`,
  `findings/f-patch-remote-*.md`.
- `intel/kev-emergency.json` (éléments urgents et comptes à rebours de SLA) et
  `intel/kev-version-checks.json`.
- `patch/rings.json` (vos réglages), `patch/remediation-map.json` (facultatif : quelle
  commande du catalogue corrige quelle CVE, choisie par une personne),
  `patch/rollout-plan.json` (uniquement lorsqu'un plan est enregistré) et
  `patch/rings-audit.jsonl` (journal chaîné par hachage). Remarque : une prévisualisation
  ajoute aussi une ligne `plan_generated` à ce journal.
- `approvals.json` : approbations Tier 2 et Tier 3.

**Tier.** Mesurer cet ordinateur, la voie KEV et la planification relèvent du Tier 1. La
collecte authentifiée relève du Tier 2. Appliquer un correctif, redémarrer ou revenir en
arrière relève du Tier 2 avec une approbation nominative, et du Tier 3 pour les actifs à ne
jamais toucher automatiquement. Ne demandez jamais à l'utilisateur de taper un mot de passe
dans la conversation.

**Comment vérifier.** Le plan commence par une bannière `REVIEW-BEFORE-RUN` et un résumé
(`auto_eligible`, `approval_required`, `blocked`, `never_auto_touch`). Vérifiez que chaque
actif à ne jamais toucher automatiquement affiche `required_tier: 3`, que `catalogue_signed`
vaut true avant que quiconque n'approuve un changement, et que `patch/rings-audit.jsonl`
consigne chaque plan.

---

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers
et noms de compétences restent en anglais. Le fichier `SKILL.md` en anglais fait foi.

## Libellés de l'interface graphique

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.patch_title` | Patch & Update Status | État des mises à jour et correctifs |
| `help.patch.title` | Patch & Update Status | État des mises à jour et correctifs |
| `gui.patch_check` | Check my patch status now | Vérifier l'état de mes correctifs maintenant |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Examiner l'intérieur de vos ordinateurs (contrôles authentifiés) |
| `help.cred.wizard.title` | Look inside your computers | Examiner l'intérieur de vos ordinateurs |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Livrables (rapports) |
| `gui.deliv_remediation` | Remediation Plan (Tier 1 & 2) | Plan de remédiation (Tier 1 & 2) |
<!-- labels:end -->
