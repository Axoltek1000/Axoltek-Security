<!-- translation: lang=fr source=plugins/network-assessment/skills/patch-and-eol-review/SKILL.md source-sha256=ee3b94141c51 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Revue des correctifs et des fins de vie

Les systèmes non corrigés et non pris en charge sont la faiblesse la plus systématiquement
exploitée dans tout parc informatique — non parce qu'ils sont subtils, mais parce qu'ils sont
partout et faciles à trouver. Cette compétence transforme les données brutes de versions en
une image claire de ce qui est en retard, de ce qui ne peut plus du tout être corrigé et de ce
qu'il faut traiter en premier.

**Prérequis :** périmètre validé, cibles présentes dans `engagement/scope.md`, résultats
d'analyse authentifiée et inventaire de `asset-discovery` disponibles, et travail sous
`safety-ruleset` (cette revue relève du Tier 1 : analyse en lecture seule).

## Établir l'état des correctifs

1. **Partez des données authentifiées.** Les analyses authentifiées de
   `vulnerability-scanning` et l'inventaire de `asset-discovery` fournissent les versions et
   niveaux de correctifs réellement installés — bien plus fiables que des estimations à
   distance.
2. **Comparez l'installé à l'actuel.** Pour chaque système d'exploitation et application
   majeure, comparez la version/le niveau de correctif installé à la référence actuelle prise
   en charge. Regroupez par cause racine : « mise à jour cumulative du mois manquante sur
   60 hôtes » est un seul constat avec un nombre d'éléments concernés.

## Identifier les fins de vie et ce qui n'est plus pris en charge

- **Systèmes, logiciels, micrologiciels et équipements.** Signalez tout ce qui a dépassé la fin
  de vie ou la fin de support de l'éditeur — cela ne reçoit plus de mises à jour de sécurité,
  donc aucun correctif ne fermera jamais ses vulnérabilités futures. Incluez les équipements
  réseau, les hyperviseurs et les équipements embarqués/OT, faciles à oublier.
- **Distinguez la fin de vie du simple retard.** Un système en retard mais pris en charge peut
  être corrigé ; un système en fin de vie doit être remplacé, isolé ou faire l'objet d'une
  acceptation du risque documentée. La remédiation diffère ; le constat doit donc préciser de
  quel cas il s'agit.

## Mesurer les délais et prioriser

- **Délai de correction par rapport au SLA.** Mesurez le délai de correction par rapport au
  SLA de l'organisation et aux délais de l'Essential Eight. Un retard systémique est un constat
  de processus, distinct de tout correctif manquant isolé.
- **Priorisez selon l'exposition et le KEV.** Classez selon l'exposition réelle (exposé à
  Internet ou segmenté) et selon que le correctif manquant traite une CVE du catalogue CISA
  KEV / activement exploitée — pas selon le seul CVSS. Une faille exploitée sur une machine en
  fin de vie exposée arrive en tête de liste.

## Confirmé ou potentiel, et fraîcheur des données

- **Indiquez le degré de certitude de chaque résultat.** Une version lue dans une bannière
  réseau est `potential` : le service peut avoir été corrigé par un rétroportage que la
  bannière n'indique pas. Une version lue en se connectant à l'hôte est
  `likely (credentialed version)` ou `confirmed (credentialed)`. Présentez-les ainsi ; ne
  présentez jamais une correspondance potentielle comme un correctif manquant confirmé.
- **Les résultats authentifiés remplacent les estimations antérieures.** Lorsqu'un contrôle
  authentifié trouve la même CVE sur le même hôte, le constat potentiel y est fusionné.
  Lorsque les données de l'éditeur montrent que le correctif est installé, le constat
  potentiel est supprimé et listé sous « Ruled out by credentialed check » (écarté par un
  contrôle authentifié). Les hôtes auxquels la connexion a échoué conservent leurs constats
  potentiels, avec une note expliquant pourquoi.
- **La fin de vie exige des versions authentifiées.** Axoltek ne produit de constats de fin de
  vie que pour les hôtes auxquels il s'est connecté (à partir des données endoflife.date). Les
  hôtes non authentifiés ne sont jamais marqués en fin de vie.
- **Vérifiez d'abord la fraîcheur des données.** Les conclusions sur les correctifs et les fins
  de vie ne sont à jour que dans la mesure où les données de vulnérabilité téléchargées le
  sont (MSRC pour Windows, OSV pour les distributions Linux, endoflife.date). Si les données
  manquent ou sont anciennes, dites-le dans le rapport au lieu d'affirmer que le parc est à
  jour.

## Consigner les constats

Écrivez chacun dans `engagement/findings/` selon le schéma de `risk-scoring` : quoi, où
(nombres d'éléments concernés masqués), preuve (référence de l'analyse, version, date de fin
de vie), impact métier, remédiation (mise à jour précise, chemin de mise à niveau,
remplacement ou isolement) et références aux référentiels (correspond à la maturité Essential
Eight « Patch Operating Systems » et « Patch Applications », à CIS Control 7 « Continuous
Vulnerability Management », aux correctifs du NZISM, aux fonctions Identify et Protect du NIST
CSF). Puisez les données dans `asset-discovery` et `vulnerability-scanning` ; notez via
`risk-scoring` ; ordonnancez via `engagement-orchestrator`.

## Garde-fous

- Cette revue est une analyse en lecture seule de données déjà collectées (Tier 1) ; elle ne
  corrige, ne modifie et ne redémarre rien. La remédiation relève du processus de changement
  de l'organisation.
- Ne vous fiez pas aux seules bannières de version à distance pour conclure à une fin de vie
  lorsque des données authentifiées existent — confirmez avant de déclarer un système non pris
  en charge.
- Traitez le détail des fins de vie et des écarts de correctifs (qui nomme des hôtes faibles
  précis) conformément à `safety-ruleset` ; consignez l'analyse dans `activity-log.md`.

## L'exécuter avec Axoltek

**Dans l'interface graphique.** Ouvrez l'interface graphique (`easy-gui.bat` sous Windows,
`./easy-gui.sh` sous Linux/macOS).

1. **Cet ordinateur.** Dans **État des mises à jour et correctifs** (clé de libellé
   `gui.patch_title`, help id `patch`), cliquez sur **Vérifier l'état de mes correctifs
   maintenant** (`gui.patch_check`). Cela lit le niveau de correctifs de cet ordinateur et les
   mises à jour en attente. En lecture seule : rien n'est installé.
2. **Autres ordinateurs (Tier 2).** Utilisez **Examiner l'intérieur de vos ordinateurs
   (contrôles authentifiés)** (`wiz.cw_title`, help id `cred.wizard`) ; voir
   `credentialed-host-collection`. Les hôtes Windows fournissent leur build, leur dernière
   mise à jour et les mises à jour en attente ; les hôtes Linux fournissent les versions des
   paquets.
3. **Données de vulnérabilité.** À l'étape 5 de cet assistant, **Données de vulnérabilité sur
   cet ordinateur** (`wiz.cw_vuln_title`, help id `vulndata`) indique l'âge des données MSRC,
   OSV et endoflife.date. **Télécharger les dernières données de vulnérabilité**
   (`wiz.cw_vuln_download`) les actualise ; **Vérifier à nouveau** (`wiz.cw_vuln_refresh`)
   relit l'état. Voir `vulnerability-content-and-correlation`.
4. **Revérifier sans contacter les hôtes.** Sous **Résultats des contrôles authentifiés**
   (`wiz.cw_res_title`, help id `cred.results`), **Revérifier avec les dernières données de
   vulnérabilité** (`wiz.cw_rematch_btn`) relance la correspondance hors ligne et le rapport.

**En ligne de commande.** Exécutez depuis la racine du dépôt ; les modules `python -m`
s'exécutent depuis le dossier `tools`.

| Tâche | Commande |
|---|---|
| État des correctifs de cet ordinateur | `python -m axoltek.patch.os_patch --engagement ../engagement` (option `--now YYYY-MM-DD`) |
| Télécharger les données de vulnérabilité (réseau, flux publics uniquement) | `./tools/Update-Utilities.ps1 -UpdateVulnContent` |
| Afficher la fraîcheur des données (sans réseau) | `python -m axoltek.intel.vuln_content_sync --status` |
| Vérification des fins de vie (hors ligne) | `python -m axoltek.intel.eol ../engagement` (ajoutez `--sync` pour télécharger d'abord les données endoflife.date) |
| Relancer toute la correspondance hors ligne et le rapport | `./tools/runner/run-engagement.ps1 -ScopePath engagement/scope.json -EngagementDir engagement -RematchOnly` |

**Où se trouvent les résultats (dossier de la mission).**

- `assets/patch-posture.json` et `findings/F-PATCH-*.md` : cet ordinateur.
- `assets/remote-patch-results.json` et `findings/f-patch-remote-*.md` : hôtes Windows joints
  via WinRM (identifiants de contrôle `credentialed-os-patch-age`,
  `credentialed-pending-updates`).
- `findings/f-eol-*.md` : fin du support de l'éditeur (identifiant de contrôle
  `credentialed-eol`).
- `assets/host-vuln-status.json` et `findings/f-vuln-cred-*.md` : correctifs manquants par
  hôte.
- Les données téléchargées elles-mêmes restent dans `data/intel-cache/` sur cet ordinateur,
  hors de la mission, et ne sont jamais livrées.

**Tier.** Lire cet ordinateur et analyser les données collectées relèvent du Tier 1. Se
connecter à d'autres hôtes relève du Tier 2, avec un enregistrement d'autorisation écrit. Ne
demandez jamais à l'utilisateur de taper un mot de passe ou une clé dans la conversation ;
l'interface graphique recueille les informations de connexion pour une seule exécution.

**Comment vérifier.** Chaque constat comporte une ligne `confidence` : vérifiez que les
constats potentiels ne sont pas décrits comme confirmés. Exécutez
`python -m axoltek.intel.vuln_content_sync --status` et citez les dates `as_of` dans le
rapport. La liste « Ruled out by credentialed check » du rapport explique chaque constat
potentiel qui a disparu.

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
| `wiz.cw_vuln_title` | Vulnerability data on this computer | Données de vulnérabilité sur cet ordinateur |
| `help.vulndata.title` | Vulnerability data | Données de vulnérabilité |
| `wiz.cw_vuln_download` | Download the latest vulnerability data | Télécharger les dernières données de vulnérabilité |
| `wiz.cw_vuln_refresh` | Check again | Vérifier à nouveau |
| `wiz.cw_res_title` | Credentialed results | Résultats des contrôles authentifiés |
| `help.cred.results.title` | Credentialed results | Résultats des contrôles authentifiés |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | Revérifier avec les dernières données de vulnérabilité |
<!-- labels:end -->
