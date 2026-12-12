<!-- translation: lang=fr source=plugins/assessment-tooling/skills/tool-installer/SKILL.md source-sha256=c18f91d172a1 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Installateur d'outils

Les compétences de ce guide citent des outils précis ; cette compétence les installe sur la
machine de l'évaluateur de façon reproductible. Elle est pilotée par les données :
`tools/tools.json` est l'inventaire unique, et les scripts d'installation le lisent afin que
la liste des outils et la logique d'installation ne divergent jamais.

**N'installez des outils que sur une machine que l'utilisateur contrôle et qu'il est autorisé
à utiliser pour l'évaluation.** Installer des outils de sécurité sur un appareil d'entreprise
peut en soi nécessiter une approbation et déclencher l'EDR — confirmez avant d'exécuter, et
privilégiez un poste dédié à l'évaluation.

## Ce qui s'installe automatiquement, et ce qui ne s'installe pas

- **Installable automatiquement :** tout outil marqué `cost: free` (open source ou gratuit)
  pour lequel une méthode de paquet existe sur le système d'exploitation.
- **Jamais installé automatiquement :** les outils commerciaux ou gratuits soumis à des
  conditions (Nessus, Qualys, Rapid7, Burp Pro, PingCastle, Purple Knight). L'installateur
  affiche à la place des indications et l'URL — l'utilisateur se les procure lui-même sous la
  licence appropriée.

## Comment l'exécuter

**Listez toujours d'abord, puis faites un essai à blanc, puis installez**, une catégorie à la
fois.

**Windows (PowerShell) :**
```powershell
cd "<repo>/tools"
./install.ps1 -List                       # see everything
./install.ps1 -Category core -DryRun       # preview exact commands
./install.ps1 -Category recon,cloud,identity
./install.ps1 -Category all -DryRun        # preview the full set
```

**Linux / macOS (bash, nécessite jq) :**
```bash
cd "<repo>/tools"
./install.sh --list
./install.sh --category core --dry-run
./install.sh --category recon,cloud,identity
```

L'installateur détecte automatiquement les gestionnaires de paquets (winget/scoop/choco/
pipx/modules PowerShell/go sous Windows ; apt/brew/pipx/snap sous Linux/macOS) et choisit le
premier disponible. S'il n'en trouve aucun, il demande à l'utilisateur d'en installer un
(scoop ou chocolatey sous Windows) puis de relancer — il ne termine jamais en silence sans
rien faire.

## Catégories (correspondant aux volets de l'évaluation)

`core` (nmap + socle) · `recon` · `vuln` · `web` · `cloud` · `container` · `identity` ·
`wireless` · `cred` · `phishing` · `emulation` · `detection` · `hardening` · `secrets` ·
`supplychain` · `dfir`. Utilisez `all` pour l'ensemble des outils gratuits.

N'installez que les catégories dont le périmètre de la mission a réellement besoin — ne
placez pas d'outils de cassage d'identifiants ou d'hameçonnage sur une machine qui ne s'en
servira pas.

## Garde-fous

- **Essai à blanc par défaut** en cas de doute. Montrez les commandes à l'utilisateur avant
  toute installation ; les installations modifient son système.
- Certains outils relèvent par nature du **Tier 2** (Hashcat, Gophish, CALDERA,
  aircrack-ng) ; les installer ne pose pas de problème, mais les *utiliser* contre
  l'environnement reste soumis à `safety-ruleset` et nécessite une approbation.
- Vérifiez les identifiants de paquets et les signatures pour tout ce qui est sensible ; le
  manifeste signale par une note les entrées qui exigent un téléchargement manuel
  (BloodHound, Gophish, Velociraptor) — récupérez-les depuis la publication officielle et
  vérifiez les signatures.
- Gardez `tools.json` comme source de vérité : pour ajouter ou corriger un outil, modifiez le
  manifeste, pas les scripts.
- Les entrées pip / pipx sans version épinglée (et les modules PowerShell sous Windows) sont
  refusées, sauf si l'opérateur passe `-AllowUnpinned` (`--allow-unpinned` sous Linux/macOS),
  ce qui accepte « la dernière version du registre public ». Ne le suggérez que si
  l'utilisateur comprend ce compromis.

## Les contrôles authentifiés ne nécessitent aucun outil supplémentaire

Les contrôles authentifiés des hôtes (se connecter à des ordinateurs Windows ou Linux pour
lire leur inventaire et leurs paramètres) sont sans agent et utilisent des clients déjà
présents sur l'ordinateur de l'évaluateur, et non des éléments de `tools.json` :

- **Cibles Windows :** le client Windows PowerShell / WinRM intégré.
- **Cibles Linux :** le client OpenSSH du système, version 8.0 ou ultérieure. Sous Windows,
  la fonctionnalité facultative intégrée `OpenSSH` le fournit. S'il manque, l'assistant de
  contrôles authentifiés l'indique en termes simples et montre comment l'ajouter.

N'installez jamais d'assistant de mot de passe pour « simplifier SSH », et ne demandez jamais
à l'utilisateur de taper ou de coller un mot de passe dans la conversation. Les informations
de connexion sont saisies par l'utilisateur uniquement dans l'assistant de l'interface
graphique. Cette collecte relève du Tier 2 et appartient aux compétences
`credentialed-host-collection` et `safety-ruleset`, pas à celle-ci.

## L'exécuter avec Axoltek

**Dans l'interface graphique.** Ouvrez l'interface graphique (`easy-gui.bat` sous Windows,
`./easy-gui.sh` sous Linux/macOS) et allez sur la carte **Outils de sécurité** (clé de
libellé `gui.card_tools`, help id `tools`).

1. Cliquez sur **Actualiser l'état** (`gui.tools_refresh`) pour voir quels outils sont
   installés.
2. **Install** n'apparaît que lorsque cet ordinateur peut réellement installer l'outil. Il
   affiche la commande exacte et le gestionnaire de paquets, et demande confirmation avant
   toute exécution.
3. Chaque outil dispose d'un bouton **i** avec les étapes manuelles pour ce système
   d'exploitation. Les outils payants renvoient uniquement vers leur site officiel.
4. Les outils marqués « authorized use only » sont des outils d'attaque Tier 2. Ne les
   installez que pour des missions que l'utilisateur est autorisé à mener.

La carte **Vérification préalable de l'environnement audité** (`gui.card_preflight`, help id
`preflight`) indique d'un coup d'œil si la chaîne d'outils de base est prête.

**En ligne de commande.**

| Tâche | Commande |
|---|---|
| Lister l'inventaire | `./tools/install.ps1 -List` / `./tools/install.sh --list` |
| Prévisualiser une catégorie | `./tools/install.ps1 -Category core -DryRun` / `./tools/install.sh --category core --dry-run` |
| Installer un outil par son identifiant | `./tools/install.ps1 -Tool nuclei -DryRun`, puis sans `-DryRun` / `./tools/install.sh --tool nuclei --dry-run` |
| Utiliser un autre dossier d'outils | `-ToolsHome <folder>` / `--tools-home <folder>` (doit se trouver hors du dépôt) |
| Installations apt / snap sous Linux | ajoutez `--allow-sudo` ; sans cela, la commande est seulement affichée à titre indicatif |
| Vérification de préparation en lecture seule | `./tools/check-prereqs.ps1` (ne modifie rien) |
| Installer les outils gratuits manquants pendant une exécution guidée | `./tools/easy-run.ps1 -Tier 1 -AutoInstall` |
| Rechercher des mises à jour d'outils et de modèles | `./tools/Update-Utilities.ps1 -Check`, puis `-UpdateTemplates` ou `-UpgradeTool <name>` |

Les données de vulnérabilité (MSRC, OSV, endoflife.date) ne sont pas une installation
d'outil. Elles sont actualisées depuis l'étape « Review & run » de l'assistant de contrôles
authentifiés ou avec `./tools/Update-Utilities.ps1 -UpdateVulnContent` ; voir la compétence
`vulnerability-content-and-correlation`.

**Où se trouvent les résultats.** Les installations modifient cet ordinateur, pas le dossier
de la mission. Les installations par gestionnaire de paquets vont là où ce gestionnaire les
place. Les clones git épinglés et les téléchargements de versions vérifiés vont dans
`~/.axoltek-tools` (binaires dans `~/.axoltek-tools/bin`, que les lanceurs ajoutent au
`PATH`). Rien n'est écrit dans le dépôt.

**Tier.** L'installation n'est pas une action d'évaluation et ne touche aucune cible ; elle
n'a donc pas d'étape de tier propre, mais elle modifie le système de l'utilisateur : montrez
toujours l'essai à blanc et obtenez d'abord un oui. *Utiliser* un outil Tier 2 (Hashcat,
Gophish, CALDERA, aircrack-ng) contre l'environnement reste soumis à `safety-ruleset`.

**Comment vérifier.** Cliquez sur **Actualiser l'état** dans la carte Outils de sécurité
(l'outil s'affiche comme « installed »), ou relancez `./tools/install.ps1 -List` ou
`./tools/check-prereqs.ps1`. Sous Windows, ouvrez un nouveau terminal pour que le `PATH` mis
à jour soit pris en compte. En mode liste ou catégorie, les deux installateurs renvoient 1 si
une installation a échoué. Avec `-Tool` / `--tool`, ils affichent une ligne
`AXOLTEK_RESULT {json}` et renvoient 0 (installé ou essai à blanc), 1 (échec), 2 (étapes
manuelles nécessaires, rien d'installé) ou 3 (refus, par exemple absence de version
épinglée). Considérez tout code non nul comme « non installé » et indiquez clairement à
l'utilisateur quel outil et pourquoi, au lieu d'affirmer que l'installation est terminée. Une
sortie 0 d'un essai à blanc signifie aussi que rien n'a encore été installé ; vérifiez le
champ `status` de la ligne de résultat.

---

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers
et noms de compétences restent en anglais. Le fichier `SKILL.md` en anglais fait foi.

## Libellés de l'interface graphique

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.card_tools` | Security Tools | Outils de sécurité |
| `help.tools.title` | Security Tools | Outils de sécurité |
| `gui.tools_refresh` | Refresh status | Actualiser l'état |
| `gui.card_preflight` | Audited Environment Pre-Flight | Vérification préalable de l'environnement audité |
| `help.preflight.title` | Environment pre-flight | Vérification préalable de l'environnement |
<!-- labels:end -->
