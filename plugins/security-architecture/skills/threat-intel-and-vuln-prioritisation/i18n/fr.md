<!-- translation: lang=fr source=plugins/security-architecture/skills/threat-intel-and-vuln-prioritisation/SKILL.md source-sha256=02a7d90eaa27 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Renseignement sur la menace et priorisation des vulnérabilités

Un score de base CVSS indique la gravité théorique d'une faille ; il ne dit rien sur son exploitation réelle. Cette compétence enrichit les constats du parc avec du renseignement sur la menace (statut « exploitée connue » et probabilité d'exploitation) afin que l'organisation corrige d'abord ce qui compte, au lieu de courir après des CVSS élevés qu'aucun attaquant n'utilise.

**Prérequis :** le périmètre est validé et les constats de `vulnerability-scanning` et `patch-and-eol-review` sont disponibles dans `engagement/findings/`. Il s'agit d'une analyse en lecture seule de données déjà collectées (Tier 1) sous `safety-ruleset`.

## Enrichir les constats

1. **CISA KEV d'abord.** Tout ce qui figure au catalogue Known Exploited Vulnerabilities est exploité dans la nature : à corriger en priorité, quel que soit le CVSS.
2. **Ajouter EPSS.** Le système Exploit Prediction Scoring System de FIRST donne la probabilité qu'une CVE soit exploitée à court terme ; servez-vous-en pour classer la longue traîne qui n'est pas (encore) dans KEV.
3. **Les données de correctifs des éditeurs avant les suppositions NVD.** Lorsque les hôtes ont été lus avec authentification, utilisez les données de correctifs de l'éditeur : Microsoft Security Response Center (MSRC) pour Windows, les avis de distribution OSV.dev pour les paquets Linux (jamais NVD pour les paquets Linux : les distributions rétroportent les correctifs, et les plages de versions NVD donnent des faux positifs), et endoflife.date pour les produits qui ne reçoivent plus aucun correctif.
4. **Partage de renseignement facultatif.** MISP peut ingérer et corréler des IOC et du renseignement communautaire lorsque l'organisation participe à une communauté de partage. Outillage exécuté par l'équipe, à titre d'exemple.

## Peser le degré de certitude de chaque constat

Priorisez selon la solidité de la preuve autant que selon l'exploitation. Axoltek attribue à chaque constat CVE un niveau de confiance :

- **confirmé (authentifié)** (`confirmed (credentialed)`) : la version installée a été lue sur l'hôte et les données de l'éditeur indiquent qu'elle est vulnérable. Traitez-les en premier.
- **probable (version authentifiée)** (`likely (credentialed version)`) : la version a été lue sur l'hôte, mais la correspondance est moins exacte (par exemple une installation par utilisateur ou une correspondance de produit approximative).
- **potentiel (fondé sur la version)** (`potential (version-based)`) : déduit d'une simple bannière réseau. Ne le qualifiez jamais de confirmé. Une lecture authentifiée ultérieure le confirme (fusionné en un seul constat), l'écarte (listé dans l'annexe des constats écartés du rapport, pas supprimé) ou le laisse non résolu.

Une CVE listée dans KEV mais seulement « potentielle » reste urgente à *vérifier*, mais l'action est « confirmer sur l'hôte », pas « cet hôte est compromis ».

## Décider avec une logique de type SSVC

Combinez trois axes en une décision plutôt qu'en un seul chiffre :

- **Exploitation** : active (KEV) / EPSS élevé / aucune observée.
- **Exposition** : exposé à Internet, segmenté ou interne uniquement.
- **Impact métier** : criticité du système et des données concernés.

Traduisez la combinaison en **agir maintenant / planifier / reporter**. Une faille exploitée connue sur un système critique exposé appelle une action immédiate même avec un CVSS modéré ; un problème à CVSS élevé sur un hôte isolé, de faible valeur et à EPSS quasi nul peut être planifié ou reporté.

## Consigner les constats

Reportez l'enrichissement dans `engagement/findings/` selon le schéma `risk-scoring` : ajoutez à chaque constat concerné le statut KEV, le percentile EPSS, la décision de type SSVC et le raisonnement, en ajustant la gravité en conséquence. Références : CISA KEV, FIRST EPSS, SSVC, NIST CSF Identifier, CIS Control 7 « Continuous Vulnerability Management ». Cette compétence complète et alimente explicitement `risk-scoring` : elle modifie les gravités et l'ordre de traitement, elle ne crée pas un jeu de constats distinct. Ordonnez via `engagement-orchestrator`.

## Garde-fous

- Il s'agit uniquement d'analyser des constats existants (Tier 1) ; rien n'est analysé, sondé ni exploité pour confirmer l'exploitabilité.
- Le renseignement vieillit vite : notez la date de l'instantané KEV/EPSS pour qu'un enrichissement ancien ne soit jamais pris pour actuel. Un renseignement de plus de 7 jours ne doit pas être présenté comme à jour.
- L'existence d'une preuve de concept publique n'augmente jamais à elle seule la priorité et ne raccourcit pas une échéance ; fondez la décision sur KEV, EPSS, l'exposition et l'impact.
- Considérez comme sensible l'identité des systèmes porteurs de failles exploitées ; traitez-la selon `safety-ruleset` et consignez l'analyse dans `activity-log.md`.

## Exécuter avec Axoltek

L'essentiel se fait automatiquement : chaque construction du rapport enrichit chaque constat CVE avec le statut CISA KEV, le score EPSS et une décision de type SSVC tirés du cache de renseignement hors ligne (`data/intel-cache/`). Votre rôle est de garder les données à jour et de lire le résultat honnêtement.

**Dans l'interface.** Ouvrez l'interface (`easy-gui.bat` sous Windows, `./easy-gui.sh` sous Linux/macOS).

1. Regardez la pastille **INTEL** de la carte **« Défense contre les adversaires IA »** (`aad.title`, aide `aad`). FRESH = moins de 24 heures, STALE = jusqu'à 7 jours, NOT CURRENT = plus ancien. Si elle n'est pas FRESH, actualisez avant de vous fier au classement.
2. Dans l'assistant des contrôles authentifiés, l'étape 5 présente les données de vulnérabilité de cet ordinateur (`wiz.cw_vuln_title`, aide `vulndata`). Le bouton de téléchargement des dernières données (`wiz.cw_vuln_download`) récupère les données publiques MSRC, OSV et endoflife.date. Seules des données publiques sont téléchargées ; rien sur le réseau n'est envoyé.
3. Après un téléchargement, appuyez sur le bouton de nouvelle vérification avec les dernières données (`wiz.cw_rematch_btn`) dans les résultats authentifiés (aide `cred.results`). La correspondance est refaite hors ligne, sans nouvelle connexion.
4. Ouvrez le rapport depuis **« 04 · Livrables & hub exécutif »** (`gui.card_deliverables`, aide `deliverables`). Les constats affichent KEV, EPSS, la décision SSVC et le badge de confiance.

Il n'y a pas encore de bouton dans l'interface pour la voie rapide KEV ni pour les flux d'avis gouvernementaux ; utilisez la ligne de commande ci-dessous.

**En ligne de commande.** Lancez depuis la racine du dépôt. Avant les commandes `python -m axoltek...`, définissez `$env:PYTHONPATH='tools'` dans PowerShell ou `PYTHONPATH=tools` dans bash.

| Tâche | Commande |
|---|---|
| Actualiser KEV, la liste des sorties Tor et abuse.ch Feodo | `./tools/Update-Utilities.ps1 -UpdateThreatIntel` |
| Actualiser EPSS et l'index produits NVD | `./tools/Update-Utilities.ps1 -UpdateCveFeed` |
| Actualiser MSRC, OSV et endoflife.date | `./tools/Update-Utilities.ps1 -UpdateVulnContent` ou `python -m axoltek.intel.vuln_content_sync` |
| Afficher la fraîcheur des données de vulnérabilité (sans réseau) | `python -m axoltek.intel.vuln_content_sync --status` |
| Refaire la correspondance d'une mission hors ligne | `python -m axoltek.intel.host_vuln_match <eng> --rematch` |
| Liste d'urgence KEV avec échéances (hors ligne) | `python -m axoltek.intel.kev_fastlane <eng>` ; ajoutez `--delta-only` pour les CVE ajoutées depuis le dernier instantané KEV |
| Récupérer les avis gouvernementaux, puis les faire correspondre à l'inventaire | `python -m axoltek.intel.advisories --update`, puis `python -m axoltek.intel.advisories --engagement <eng>` |
| Reconstruire le rapport avec le nouvel enrichissement | `python -m axoltek.report.cli render <eng>` |

Les téléchargements sont explicites et nécessitent un accès Internet. La correspondance et la construction des rapports se font hors ligne.

**Où se trouvent les résultats.** Caches des flux : `data/intel-cache/` (à l'exécution uniquement, jamais livrés ; fraîcheur dans `data/intel-cache/manifest.json`). Par mission : `<eng>/assets/host-vuln-status.json` (statut par hôte et par CVE), `<eng>/findings/f-vuln-cred-*.md` (authentifiés), `<eng>/findings/f-vuln-*.md` (potentiels, fondés sur les bannières), `<eng>/findings/f-eol-*.md` (fin de vie), `<eng>/intel/kev-emergency.json` et `<eng>/intel/kev-version-checks.json` (voie rapide), `<eng>/intel/advisory-matches.json` (avis). La vue enrichie se trouve dans `<eng>/report/`.

**Niveau.** Tier 1. Télécharger des flux publics ne touche aucune cible ; toute la correspondance est locale.

**Comment vérifier.** `vuln_content_sync --status` et la pastille INTEL donnent l'âge de chaque flux. La voie rapide affiche `KEV emergency items: N` ; chaque élément a une échéance en heures (par défaut 24 h pour une entrée KEV liée à un rançongiciel, 48 h pour un actif exposé à Internet, 7 jours pour un actif interne). Dans le rapport, vérifiez que les constats listés dans KEV portent la marque KEV et que les constats « potentiels » ne sont pas présentés comme confirmés. Si un flux manque, indiquez que le contrôle associé n'a pas été évalué.

---

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers et noms de compétences restent en anglais. Le tableau ci-dessous donne le texte exact des libellés de l'interface.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `aad.title` | AI-Adversary Defence | Défense contre les adversaires IA |
| `help.aad.title` | AI-Adversary Defence | Défense contre les adversaires IA |
| `wiz.cw_vuln_title` | Vulnerability data on this computer | Données de vulnérabilité sur cet ordinateur |
| `help.vulndata.title` | Vulnerability data | Données de vulnérabilité |
| `wiz.cw_vuln_download` | Download the latest vulnerability data | Télécharger les dernières données de vulnérabilité |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | Revérifier avec les dernières données de vulnérabilité |
| `help.cred.results.title` | Credentialed results | Résultats des contrôles authentifiés |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Livrables (rapports) |
<!-- labels:end -->
