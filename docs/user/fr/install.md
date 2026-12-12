<!-- translation: lang=fr source=INSTALL.md source-sha256=94ba05be0626 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Installation

Deux éléments s'« installent » : les **compétences du playbook** (dans Claude Code) et les
**outils d'évaluation** (sur la machine de l'opérateur). Vous pouvez utiliser l'un sans l'autre,
mais c'est ensemble qu'ils offrent l'expérience complète.

## Usage normal : l'installateur et l'application

Installez Axoltek avec son installateur, ou double-cliquez sur `easy-gui.bat` (Windows) ou lancez `./easy-gui.sh` (macOS, Linux) dans le dossier d'Axoltek. Dans l'application, la carte **Outils de sécurité** installe les outils d'analyse avec **Installer** et affiche les étapes de chaque outil sous son bouton **i**, et l'étape 5 de l'assistant des vérifications authentifiées télécharge les données de vulnérabilités. Les sections marquées « Avancé » ci-dessous servent à installer et vérifier depuis une console.

La salle de crise, les neuf vérifications d'alerte et la propre vérification de sécurité d'Axoltek ne
demandent rien de plus : elles font partie de l'application (onglet **Console de défense**). L'**Assistant IA**
facultatif demande un serveur de modèles local (Ollama) et un modèle ; la carte **Assistant IA** de l'application
indique la taille de modèle adaptée à cet ordinateur et à votre politique d'IA, et l'installe avec votre confirmation.
Sans modèle, tout continue de fonctionner avec les textes intégrés en langage simple. Un téléphone ou une tablette
rejoint la salle de crise par le même réseau local via le service d'alerte (voir [Service d'alerte et approbations
par téléphone](../../GUIDE.md#alert-service-and-phone-approvals) dans le guide complet) ; aucune application n'est installée sur le téléphone.

## Avancé : Prérequis <!-- advanced -->

- **Claude Code** (CLI, application de bureau ou IDE) pour utiliser les compétences.
- **Windows PowerShell 5.1+** (7+ recommandé) — le shell principal des scripts.
  Les opérateurs Linux/macOS peuvent utiliser les équivalents `.sh` (qui nécessitent `jq`). Si
  Windows indique « running scripts is disabled on this system », exécutez une fois
  `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` (ou lancez un script avec
  `powershell -ExecutionPolicy Bypass -File <script>`), et appliquez `Unblock-File` aux scripts si
  le dépôt provient d'un ZIP téléchargé.
- **Python 3.11+** (testé avec 3.11, 3.12 et 3.13) pour l'interface graphique web (`easy-gui`) et
  le moteur de rapport. Le lanceur de l'interface graphique démarre avec Python 3.8+, mais le moteur
  de rapport n'est pas testé en dessous de 3.11. Sous Windows, installez-le depuis
  python.org ou avec `winget install Python.Python.3.12` ; l'alias `python` du Microsoft Store ne
  suffit pas.
- Un **gestionnaire de paquets** pour l'installation automatique des outils : winget (Win11), scoop
  ou chocolatey ; pip/git pour certains outils.
- Des **paquets Python** pour le moteur de rapport et les panneaux de confiance/renseignement de
  l'interface graphique (jinja2, jsonschema, cryptography ; verrouillés par hachage). Installez-les
  une fois, idéalement dans un environnement virtuel :

  ```powershell
  py -3.12 -m venv .venv            # optional; macOS/Linux: python3 -m venv .venv
  .venv\Scripts\Activate.ps1        # macOS/Linux: source .venv/bin/activate
  python -m pip install --require-hashes -r tools/axoltek/requirements.txt
  ```

  Les lanceurs (`easy-gui`, `check-prereqs`) utilisent le Python de l'environnement virtuel activé
  lorsqu'il y en a un, de sorte que l'interface graphique s'exécute avec l'interpréteur dans lequel
  vous avez installé les paquets.
- Exécutez `tools\check-prereqs.ps1` pour voir ce qui est présent et ce qui manque (il indique aussi
  si les paquets Python ci-dessus peuvent être importés).

### Facultatif : contrôles authentifiés (lire à l'intérieur de vos ordinateurs)

Nécessaire uniquement si vous voulez qu'Axoltek se connecte à des ordinateurs pour lire les
logiciels installés, les mises à jour et les paramètres (Tier 2 et plus, avec un enregistrement
d'autorisation écrite). Rien de plus n'est installé sur les ordinateurs vérifiés.

- **Ordinateurs Windows (WinRM) :** sur les ordinateurs vérifiés, WinRM doit être activé, de
  préférence avec un **écouteur HTTPS** (port 5986), ou être joignable **par nom avec Kerberos** à
  l'intérieur du domaine. Créez un **compte d'analyse dédié** disposant des droits d'administrateur
  local sur les seuls ordinateurs du périmètre (par exemple au moyen d'une stratégie de groupes
  restreints sur cette OU), **et non un compte Domain Admin** ; limitez les endroits depuis lesquels
  il peut se connecter et désactivez-le lorsque vous n'effectuez pas d'analyse. Axoltek ne modifie
  jamais TrustedHosts, les paramètres WinRM, le pare-feu ni les services, et n'utilise jamais
  CredSSP, Basic ni de connexions non chiffrées. Sur l'ordinateur qui exécute Axoltek, la connexion
  se fait avec Windows PowerShell 5.1 ou PowerShell 7.
- **Serveurs Linux / Unix (SSH) :** le **client OpenSSH, version 8.0 ou ultérieure**, sur
  l'ordinateur qui exécute Axoltek (Windows 10/11 : *Paramètres > Système > Fonctionnalités
  facultatives > Client OpenSSH* ; Linux : le paquet `openssh-client` ; macOS l'intègre déjà).
  Axoltek utilise uniquement ce client système, sans paquet Python supplémentaire. La connexion se
  fait **uniquement par clé** (votre agent SSH, un fichier de clé ou une clé d'analyse que
  l'interface graphique peut créer dans `~/.ssh/axoltek_scan_ed25519`) ; remettez la clé publique
  correspondante à l'administrateur du serveur. **sudo est facultatif et désactivé par défaut** ;
  s'il est utilisé, l'administrateur n'autorise que les cinq commandes en lecture seule indiquées
  par l'interface graphique.

Des instructions pas à pas se trouvent dans l'interface graphique et dans
[`docs/user/`](../README.md) ; le contrat technique est
[`docs/CREDENTIALED-DEPTH-DESIGN.md`](../../CREDENTIALED-DEPTH-DESIGN.md).

### Facultatif : données de vulnérabilité

Les données de vulnérabilité des éditeurs (Microsoft MSRC, OSV.dev pour les distributions Linux,
endoflife.date) ne sont **pas fournies** avec Axoltek. Téléchargez-les lorsque vous en avez besoin,
avec le bouton de données de vulnérabilité de l'interface graphique ou avec :

```powershell
tools\Update-Utilities.ps1 -UpdateVulnContent
```

Elles sont stockées dans `data/intel-cache/msrc/`, `data/intel-cache/osv/` et
`data/intel-cache/eol/` (ignorés par git, jamais inclus dans les exports ni dans les programmes
d'installation) et téléchargées en HTTPS uniquement depuis `api.msrc.microsoft.com`,
`osv-vulnerabilities.storage.googleapis.com` et `endoflife.date`. Si votre réseau utilise une liste
d'autorisation, autorisez ces hôtes. Après le téléchargement, la mise en correspondance fonctionne
hors ligne.

### Plateformes prises en charge

| Fonction | Windows | Linux | macOS |
|---|---|---|---|
| Interface graphique et moteur de rapport | Oui | Oui | Oui |
| Moteur d'exécution des évaluations (`easy-run`) | Oui (PowerShell 7 recommandé) | Oui (nécessite `pwsh`) | Oui (nécessite `pwsh`) |
| Appareil via USB série | Oui (intégré) | Nécessite le paquet facultatif `pyserial` (`pip install pyserial`) ; sans lui, la passerelle se rabat sur le point d'accès Wi-Fi d'appairage de l'appareil et affiche un avertissement | Comme Linux |
| Protection des secrets stockés | Windows DPAPI (par utilisateur) | Par phrase secrète | Par phrase secrète |
| Programme d'installation natif | `.exe` (Inno Setup) | `.deb` | `.pkg` |

Les variables d'environnement qui modifient le comportement sont présentées dans
[docs/CONFIGURATION.md](../../CONFIGURATION.md) ; aucune n'est nécessaire pour une utilisation
normale.

## 1. Installer le playbook (compétences)

Ajoutez ce dépôt comme marketplace de plugins Claude Code, puis installez d'abord le routeur et
ensuite les plugins dont vous avez besoin :

```
/plugin marketplace add <path-or-url-to-this-repo>

/plugin install security-router@axoltek
/plugin install assessment-orchestrator@axoltek
/plugin install assessment-tooling@axoltek
/plugin install network-assessment@axoltek
/plugin install identity-assessment@axoltek
/plugin install cloud-assessment@axoltek
/plugin install application-security@axoltek
/plugin install purple-team@axoltek
/plugin install security-architecture@axoltek
/plugin install resilience-and-response@axoltek
/plugin install reporting-and-benchmark@axoltek
/plugin install ai-adversary-defense@axoltek
```

Installez d'abord `security-router` — il oriente chaque tâche vers la bonne compétence et impose le
contrôle d'autorisation. Ajoutez le reste selon vos besoins (mission limitée aux identités ?
uniquement routeur + orchestrateur + identity-assessment + reporting).

## Avancé : 2. Installer les outils d'évaluation <!-- advanced -->

```powershell
cd <repo>
tools\install.ps1 -List
tools\install.ps1 -Category core -DryRun
tools\install.ps1 -Category core
```

Seuls les outils libres/open source s'installent automatiquement. Les outils commerciaux ou
gratuits mais propriétaires (Nessus, Burp Pro, PingCastle, Purple Knight) sont listés avec des
conseils — procurez-les vous-même sous la licence appropriée. *(Linux/macOS : `tools/install.sh`.)*

Comment les programmes d'installation choisissent (le bouton **Installer** de l'interface
graphique applique les mêmes règles) :

- Ordre sous Windows : winget (`--version` épinglée), une version officielle publiée sur GitHub
  (entrées `release` : téléchargée dans un dossier temporaire privé, la somme SHA-256 épinglée est
  vérifiée **avant** l'ouverture de l'archive et via le même descripteur de fichier verrouillé, seul
  le binaire nommé est extrait dans `~/.axoltek-tools/bin`, rien n'est exécuté), le programme
  d'installation officiel d'un éditeur (entrées `installer`), Scoop, Chocolatey (uniquement depuis
  une session Administrateur), pipx, pip, PowerShell Gallery, Go (`@vX.Y.Z` épinglé), git.
- **Nmap sous Windows** utilise le fichier officiel `nmap-7.993-setup.exe` de nmap.org (winget ne
  propose que Nmap 7.80, de 2019). Le programme d'installation vérifie la somme SHA-256 publiée dans
  le fichier d'empreintes de nmap.org **et** la signature Authenticode (*Nmap Software LLC*), puis
  ouvre la fenêtre du programme d'installation de Nmap. Cette fenêtre nécessite vos clics et
  l'**approbation d'un administrateur (UAC)** ; laissez **Npcap** coché. L'annulation de la demande
  d'autorisation ou du programme d'installation est signalée comme *cancelled*.
- **ZAP sous Windows** s'installe via winget (ZAP 2.17.0), qui demande l'approbation d'un
  administrateur et installe aussi l'environnement d'exécution Java 17 dont il a besoin ;
  l'interface graphique le signale avant de commencer. Sans droits d'administrateur, utilisez plutôt
  le bucket Extras de Scoop (`scoop bucket add extras; scoop install extras/zaproxy` ; nécessite
  Java 17 ou une version ultérieure). Axoltek n'ajoute jamais de bucket Scoop à votre place : tant
  que vous n'avez pas ajouté `extras` vous-même, le plan indique *Needs Scoop extras bucket* et
  affiche cette commande.
- Certains outils Python ne prennent pas encore en charge la version la plus récente de Python :
  `tools.json` indique la version de Python que pipx utilise pour eux
  (`pipx install --python 3.13 prowler==5.53.0`) ; installez donc cette version de Python
  (python.org) avant de les installer.
- `~/.axoltek-tools/bin` est ajouté à la fin du PATH de l'interface graphique, de `easy-run.ps1`,
  de `run-engagement.ps1` et de `check-prereqs.ps1`. Pour utiliser ces outils dans votre propre
  terminal, ajoutez-le vous-même, par exemple dans PowerShell :
  `$env:PATH += ";$HOME\.axoltek-tools\bin"` (ou ajoutez-le au PATH de votre utilisateur dans les
  Paramètres de Windows).
- Linux/macOS : apt / snap uniquement si vous êtes déjà root (jamais de demande sudo ; sinon, la
  commande exacte `sudo apt install ...` est affichée), Homebrew, pipx, pip, Go, git.
- Un outil peut faire passer certains gestionnaires en tête de cet ordre pour un système
  d'exploitation donné avec `"prefer"` dans `tools.json` (seuls les noms figurant dans l'ordre de ce
  système comptent ; tout le reste est ignoré). **Nikto et testssl.sh sous Linux** utilisent
  `"prefer": ["git"]` : le bouton **Installer** clone le tag amont épinglé (Nikto 2.6.1,
  testssl.sh 3.2.5) dans `~/.axoltek-tools/<tool>`, vérifie que le clone correspond exactement au
  commit épinglé (`git_commit` ; sinon le clone est supprimé, de sorte qu'un tag déplacé ou une
  branche du même nom ne puisse pas installer un autre code) et écrit un petit lanceur dans
  `~/.axoltek-tools/bin` (`nikto`, `testssl.sh`). L'identité des deux est vérifiée, si bien que
  l'interface graphique comme les moteurs d'analyse regardent d'abord dans ce dossier. Le paquet de
  la distribution (par exemple Nikto 2.1.5 de Debian) n'est utilisé que lorsque git n'est pas
  disponible. Rien de ce qui provient du clone n'est exécuté pendant l'installation. Les versions
  git ont besoin de leurs composants d'exécution : Perl avec `XML::Writer` pour Nikto (Debian /
  Ubuntu : `libxml-writer-perl`) et bash, OpenSSL et `hexdump` pour testssl.sh (`bsdextrautils`) ;
  le programme d'installation avertit lorsque l'un d'eux manque, et le panneau des outils indique
  alors que l'outil « does not start yet » au lieu de signaler un autre programme. Les lanceurs
  refusent de s'exécuter en tant que root tant que le clone appartient à un utilisateur normal. Le
  lanceur de Nikto épingle le dossier du programme de Nikto, de sorte que Nikto ne charge jamais de
  plugins depuis le dossier dans lequel il est lancé. macOS conserve Homebrew.
- **Sous Linux, Lynis s'installe uniquement à partir du paquet de la distribution** (`apt`), jamais
  depuis git : les audits de Lynis s'exécutent en tant que root, et un clone ou un lanceur
  appartenant à votre utilisateur pourrait être remplacé par n'importe quel processus s'exécutant
  sous votre identité. L'interface graphique ne s'exécute jamais en tant que root ; elle affiche
  donc *Needs apt* et la commande exacte, `sudo apt-get install -y lynis`
  (`install.sh --tool lynis --allow-sudo` l'exécute pour vous). Pour la version amont plus récente
  (Lynis 3.1.7), le guide **i** donne des étapes manuelles facultatives : en tant que root,
  `git clone --depth 1 --branch 3.1.7` dans un nouveau dossier `/opt/lynis` (un dossier que seul
  root peut modifier ; arrêtez-vous si le clonage échoue ou si le dossier existe déjà), vérifiez que
  seul root en est propriétaire et peut le modifier
  (`sudo find /opt/lynis ! -type l \( ! -user root -o -perm /022 \) -print` ne doit rien afficher),
  vérifiez que `git -C /opt/lynis rev-parse HEAD` affiche
  `2e99f92265760b73fd6b139868eb8d4116624030`, puis exécutez `./lynis audit system` en tant que root
  depuis ce dossier. Aucun lanceur n'est écrit pour Lynis. L'interface graphique détecte le paquet
  de la distribution (y compris dans `/usr/sbin`, que Debian n'inclut pas dans le `PATH` d'un
  utilisateur normal).
- **Les téléchargements en un clic des fichiers de versions officielles publiées sur GitHub sont
  réservés à Windows** (Nuclei, Subfinder, httpx, naabu, TruffleHog, Amass, et Gitleaks sous Linux).
  Sous macOS et Linux, **Installer** utilise Homebrew, apt, snap, pipx ou Go lorsqu'ils sont
  présents sur l'ordinateur, et la carte **Outils de sécurité** l'indique en haut. Pour ces outils,
  le bouton **i** affiche aussi les fichiers officiels exacts pour votre processeur (amd64 ou arm64)
  et une courte procédure : téléchargez l'archive et le fichier de sommes de contrôle de l'éditeur
  avec `curl`, vérifiez-la avec `sha256sum -c` (Linux) ou `shasum -a 256 -c` (macOS) à la fois par
  rapport à la somme SHA-256 épinglée et au fichier de sommes de contrôle de l'éditeur (les deux
  doivent afficher `OK`), extrayez uniquement le binaire et copiez-le dans `~/.local/bin`.
  Assurez-vous que `~/.local/bin` figure dans votre `PATH`.
- Un gestionnaire de paquets manquant n'est **jamais installé à votre place** : l'outil est signalé
  comme *Needs Go / Scoop* et le bouton **i** de l'interface graphique affiche les étapes manuelles.
- Un outil à la fois : `tools\install.ps1 -Tool nuclei` (ou `tools/install.sh --tool nuclei`)
  affiche `AXOLTEK_RESULT {...}` et se termine avec le code 0 si l'outil est installé, 1 en cas
  d'échec, 2 si rien n'a été installé, 3 en cas de refus par une règle de la chaîne
  d'approvisionnement.

Les étapes manuelles pour chaque outil et chaque système d'exploitation se trouvent dans
`tools/tool-install-guides.json`, ainsi que les méthodes d'installation dans `tools/tools.json`.
Installez uniquement depuis l'éditeur officiel ou l'identifiant de paquet exact indiqué, vérifiez
les sommes de contrôle ou les signatures, lisez les scripts avant de les exécuter, ne redirigez
jamais un téléchargement vers un shell, et évitez le mode Administrateur sauf si l'éditeur l'exige.

Les paquets provenant de registres ouverts (pip, pipx, PowerShell Gallery) ne s'installent que si
`tools.json` épingle leur version. Chaque entrée fournie winget, pip/pipx, PowerShell Gallery, Go,
git, de version publiée et de programme d'installation est épinglée (toutes les versions ont été
vérifiées par rapport aux versions officielles le 2026-11-27) : aucune installation ne demande donc
de confirmation supplémentaire. apt, snap, brew, Chocolatey et Scoop installent la version que
propose leur canal. Sous Linux, Nikto et testssl.sh s'installent d'abord à partir de leur tag git
épinglé, car les paquets apt sont plus anciens ; apt n'est utilisé qu'en dernier recours lorsque git
n'est pas disponible, ce que précisent les notes (i). Sous Linux, Lynis utilise uniquement le paquet
de la distribution (ses audits s'exécutent en tant que root) ; son tag git épinglé est une option
manuelle (i). Gophish ne publie pas de fichier officiel de sommes de contrôle : il n'est donc jamais
installé en un clic. Une entrée que vous ajoutez sans épinglage est refusée, sauf si vous passez
`-AllowUnpinned` (`install.ps1`) ou `--allow-unpinned` (`install.sh`, y compris en mode
`--category`) ; l'interface graphique vous demande alors de confirmer. Cette option accepte la
version la plus récente du registre.

Les versions épinglées constituent une base de référence vérifiée. Pour passer à une version plus
récente, consultez les notes de version de l'éditeur, prenez la nouvelle somme SHA-256 dans le
fichier de sommes de contrôle de l'éditeur (ou l'empreinte de l'élément fournie par l'API GitHub),
et mettez à jour `tools/tools.json` délibérément ; les tests de
`tools/axoltek/tests/test_tool_pins_and_platforms.py` vérifient que chaque entrée reste épinglée.

Les outils sont des logiciels tiers soumis à leurs propres licences (le champ `license` dans
`tools/tools.json` ; voir `THIRD-PARTY-NOTICES.md`, section 4). Axoltek ne les distribue pas ; vous
les installez auprès de leurs éditeurs et devez respecter leurs licences.

Privilégiez un **poste de travail dédié aux évaluations** — l'installation d'outils de sécurité sur
un appareil d'entreprise géré peut nécessiter une approbation et déclencher l'EDR.

**Gardez les données de mission hors des dossiers synchronisés.** Privilégiez un clone local, non
synchronisé et chiffré (par exemple `C:\work\security-playbook`). Si le clone se trouve dans
OneDrive (y compris le « Known Folder Move » de Windows pour Documents/Bureau), Dropbox, iCloud
Drive ou Google Drive, l'interface graphique conserve les missions dans un dossier privé propre à
l'utilisateur (`%LOCALAPPDATA%\Axoltek\engagements` sous Windows) et bloque toute exécution dont le
dossier de mission est synchronisé, avec une correction en un clic, **Utiliser un dossier local**.
Voir [docs/DATA-HANDLING.md](../../DATA-HANDLING.md).

## Avancé : 3. Vérifier <!-- advanced -->

```powershell
tools\check-prereqs.ps1
```

Suivez ensuite [QUICKSTART.md](quickstart.md) pour lancer votre première évaluation. Des guides de
l'utilisateur en langage simple se trouvent dans [`docs/user/`](../README.md).

### Vérifier un programme d'installation téléchargé

> **S'applique aux futures versions binaires.** La première version communautaire est fournie
> uniquement sous forme de code source : il n'existe pas encore de programmes d'installation
> précompilés ni de fichiers `SHA256SUMS-*` à télécharger. Si vous en avez besoin, générez vous-même
> un programme d'installation avec `tools/packaging/`.

Chaque version binaire est accompagnée d'un fichier de sommes de contrôle
(`SHA256SUMS-windows.txt`, `SHA256SUMS-deb.txt`, `SHA256SUMS-pkg.txt`). Vérifiez le fichier
téléchargé avant de l'exécuter :

```powershell
(Get-FileHash .\Axoltek-Setup-<version>.exe -Algorithm SHA256).Hash.ToLower()   # must match SHA256SUMS-windows.txt
Get-AuthenticodeSignature .\Axoltek-Setup-<version>.exe                          # Status must be Valid
```

```bash
sha256sum -c SHA256SUMS-deb.txt && gpg --verify SHA256SUMS-deb.txt.asc SHA256SUMS-deb.txt
shasum -a 256 -c SHA256SUMS-pkg.txt && pkgutil --check-signature Axoltek-<version>.pkg
```

N'exécutez pas un programme d'installation si sa somme de contrôle ou sa signature ne peut pas être
vérifiée.

## Remarques

- Ce dépôt est public. Gardez privé tout clone ou fork contenant des données de mission réelles
  (voir [SECURITY.md](../../../SECURITY.md)).
- Les données de mission en cours sous `engagement/` sont ignorées par git et ne doivent jamais être
  commitées. Les règles de conservation, de clôture et de destruction se trouvent dans
  [docs/DATA-HANDLING.md](../../DATA-HANDLING.md).
- Pour valider le dépôt lui-même (JSON + structure des compétences) en tant que mainteneur, les
  contrôles sont de simples `python -c "import json"` / greps sur le frontmatter — voir
  l'organisation des plugins dans le [guide complet](../../GUIDE.md#-repository-structure).
