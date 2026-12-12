<!-- translation: lang=fr source=plugins/network-assessment/skills/asset-discovery/SKILL.md source-sha256=4ef245af7427 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Découverte des actifs

On ne peut pas évaluer, corriger ni défendre ce que l'on ne sait pas posséder. La découverte
établit la réalité du terrain — chaque hôte, service et interface exposée — dont dépendent
toutes les compétences suivantes. Un inventaire qui oublie discrètement un sous-réseau ou un
équipement oublié produit une évaluation fausse en toute confiance.

**Prérequis :** périmètre validé, plages et comptes cloud du périmètre listés dans
`engagement/scope.md`, et travail sous `safety-ruleset` (l'inventaire passif et la découverte
active à débit sûr relèvent du Tier 1 ; tout ce qui est intrusif relève du Tier 2).

## Commencer en passif — rapprocher les sources de référence

1. **Récupérez d'abord les référentiels qui font autorité.** Les baux DHCP, les zones DNS
   internes, les objets ordinateur d'Active Directory et la CMDB vous donnent la liste de ce
   qui « devrait exister » sans toucher un seul hôte.
2. **Ajoutez les inventaires cloud.** AWS Config / Resource Explorer, Azure Resource Graph,
   GCP Asset Inventory, ainsi que les registres SaaS et de conteneurs. Les actifs cloud sont
   ceux qui s'écartent le plus souvent de la CMDB sur site.
3. **Croisez les sources, ne faites confiance à aucune isolément.** Chaque référentiel se
   trompe dans un sens différent — le DHCP montre des appareils de passage, la CMDB des
   appareils déjà retirés. Les écarts entre les sources sont eux-mêmes des constats.

## Puis la découverte active — vérifier ce qui est réellement là

1. **Découverte d'hôtes à un débit approuvé.** Balayez les plages du périmètre pour trouver
   les hôtes actifs (sondes ICMP, ARP, TCP/UDP). Respectez l'intensité maximale et les
   périodes de gel des changements du fichier de périmètre.
2. **Analyse des ports et des services.** Énumérez les ports TCP/UDP ouverts et les services
   à l'écoute. Outils (utilisés par l'équipe, à titre d'exemple) : `nmap` pour une détection
   soigneuse des services/versions, `masscan` pour des balayages larges et peu détaillés à
   débit limité.
3. **Identifiez le système d'exploitation et les versions des services.** Relevez le
   produit, la version et le détail des bannières. Ces données alimentent directement
   `vulnerability-scanning` et `patch-and-eol-review` ; la précision compte donc plus que la
   vitesse.
4. **Traquez ce qui n'est pas géré.** Tout hôte actif absent d'AD, de la CMDB ou de
   l'inventaire cloud est un candidat appareil pirate, informatique fantôme ou appareil
   oublié — signalez-le. C'est là que se cache l'exposition réelle.

## Construire l'inventaire

Écrivez l'inventaire consolidé dans `engagement/assets/` : hôte, adresses découvertes
(masquées selon les exigences du périmètre), services ouverts et versions, empreinte du
système d'exploitation, source(s) de référence où il apparaît, et un indicateur
géré/non géré/inconnu. Indiquez honnêtement la couverture — quelles plages étaient
joignables, lesquelles ne l'étaient pas, et pourquoi.

## Consigner les constats

Écrivez chacun dans `engagement/findings/` selon le schéma de `risk-scoring` : quoi, où
(nombres masqués), preuve (quelles sources divergeaient, détail de l'analyse), impact métier,
remédiation (mettre sous gestion, retirer ou documenter) et références aux référentiels
(correspond à CIS Control 1 « Inventory of Enterprise Assets » et Control 2 « Inventory of
Software Assets », à la gestion des actifs du NZISM, à la fonction Identify du NIST CSF).
Transmettez le détail des versions et des fins de vie à `vulnerability-scanning` et
`patch-and-eol-review` ; les points d'entrée réseau non gérés à `internal-network-pentest`.
Coordonnez le périmètre via `engagement-orchestrator`.

## Garde-fous

- Maintenez la découverte active au débit approuvé ; réduisez immédiatement si un hôte ou un
  lien fragile peine. Les segments fragiles/OT sont analysés en douceur et uniquement avec une
  approbation (Tier 2).
- La collecte passive ne touche que des systèmes que vous êtes autorisé à interroger ; ne
  sortez pas des comptes ou des plages du périmètre.
- Consignez chaque balayage actif dans `activity-log.md` avec l'heure, la plage et le débit,
  afin que tout impact soit traçable.
- Signalez les lacunes de couverture comme des lacunes — ne présentez jamais un inventaire
  partiel comme complet.

## L'exécuter avec Axoltek

**Dans l'interface graphique.** Ouvrez l'interface graphique (`easy-gui.bat` sous Windows,
`./easy-gui.sh` sous Linux/macOS).

1. **01 · Périmètre & mission** (clé de libellé `gui.card_scope`, help id `scope`) : saisissez
   les plages du périmètre et appliquez l'autorisation. Axoltek n'élargit jamais le périmètre
   de lui-même. Les hôtes actifs trouvés hors du périmètre apparaissent sous
   **PROPOSITIONS DE PÉRIMÈTRE EN ATTENTE** (`gui.proposals_title`, help id
   `scope.proposals`) et ne sont pas analysés tant qu'une personne ne les a pas acceptés.
2. Choisissez un **Profil de vitesse d'analyse** (`gui.lbl_scan_profile`, help id
   `ai.profile`) : Quick, Standard (par défaut) ou Deep. Deep fournit le détail le plus
   complet des services et des versions.
3. Cliquez sur **Lancer l'évaluation de sécurité** (`gui.btn_run`, help id `run.controls`).
   L'arrêt d'urgence sur la même ligne interrompt toutes les analyses.
4. **Inventaire approfondi (facultatif, Tier 2).** La carte **Examiner l'intérieur de vos ordinateurs (contrôles authentifiés)** (`wiz.cw_title`, help id `cred.wizard`) se connecte aux hôtes Windows et Linux que le propriétaire a approuvés par
   écrit et lit les logiciels installés et les paramètres de sécurité. Elle n'est proposée
   comme utile que lorsque l'environnement en a besoin : un réseau domestique sans domaine
   reçoit à la place une simple note. Voir `credentialed-host-collection`.

**En ligne de commande.** Exécutez depuis la racine du dépôt ; les modules `python -m`
s'exécutent depuis le dossier `tools`.

| Tâche | Commande |
|---|---|
| Exécution Tier 1 guidée (découverte, analyse des services, constats, rapport) | `./tools/easy-run.ps1 -Tier 1 -ScanProfile Standard` |
| Prévisualiser sans analyser | `./tools/easy-run.ps1 -Tier 1 -PlanOnly` |
| Runner direct | `./tools/runner/run-engagement.ps1 -ScopePath engagement/scope.json -EngagementDir engagement -Execute` |
| Une seule commande contrôlée | `./tools/runner/Invoke-SafeScan.ps1 -Tool nmap -Target <ip> -ToolArgs @('-sV','-T3') -ScopePath engagement/scope.json -EngagementDir engagement` |
| Statuer sur les propositions de périmètre | `./tools/Resolve-ScopeProposal.ps1` |
| Classer l'environnement (hors ligne) | `python -m axoltek.discovery.environment_profile ../engagement` |
| Identifier routeurs, imprimantes, caméras, NAS (hors ligne) | `python -m axoltek.patch.device_fingerprint ../engagement` (option `--oui <file>`) |

**Où se trouvent les résultats (dossier de la mission).**

- `assets/inventory.json` : l'inventaire normalisé des hôtes et des services que lisent
  toutes les étapes suivantes.
- `assets/environment-profile.json` : domestique, domaine, cloud ou hybride, et pourquoi.
- `assets/software-inventory.json` et `assets/host-config.json` : uniquement après une
  exécution authentifiée ; les entrées issues de WinRM et de SSH sont fusionnées par adresse
  IP.
- `evidence/` : sortie brute des outils d'analyse (par exemple le XML de nmap) et
  `evidence/evidence-manifest.jsonl`.
- `scope-proposals.json`, `activity-log.md` et `findings/F-DEV-*.md` pour les équipements
  réseau.

**Tier.** L'inventaire passif et la découverte à débit sûr relèvent du Tier 1. Se connecter
aux hôtes (collecte authentifiée) relève du Tier 2 et nécessite un enregistrement
d'autorisation écrit dans `scope.json`. Ne demandez jamais à l'utilisateur de taper un mot de
passe, une clé ou une phrase secrète dans la conversation : l'assistant de l'interface
graphique recueille les informations de connexion pour une seule exécution et ne les
enregistre jamais.

**Comment vérifier.** Ouvrez `assets/inventory.json` et comparez le nombre d'hôtes avec les
sources de référence. Lisez `activity-log.md` pour chaque balayage (heure, plage, débit). Le
rapport liste les lacunes de couverture ; une plage injoignable doit apparaître comme une
lacune, jamais comme saine.

---

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers
et noms de compétences restent en anglais. Le fichier `SKILL.md` en anglais fait foi.

## Libellés de l'interface graphique

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Périmètre & mission |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Périmètre & mission |
| `gui.proposals_title` | PENDING SCOPE PROPOSALS | PROPOSITIONS DE PÉRIMÈTRE EN ATTENTE |
| `help.scope.proposals.title` | Pending Scope Proposals | Propositions de périmètre en attente |
| `gui.lbl_scan_profile` | Scan Speed Profile | Profil de vitesse d'analyse |
| `help.ai.profile.title` | Scan Speed Profile | Profil de vitesse d'analyse |
| `gui.btn_run` | Run Security Assessment | Lancer l'évaluation de sécurité |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Lancer, Arrêt d'urgence et Recommencer |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Examiner l'intérieur de vos ordinateurs (contrôles authentifiés) |
| `help.cred.wizard.title` | Look inside your computers | Examiner l'intérieur de vos ordinateurs |
<!-- labels:end -->
