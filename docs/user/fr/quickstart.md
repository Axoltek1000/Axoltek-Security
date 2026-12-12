<!-- translation: lang=fr source=QUICKSTART.md source-sha256=436b497b95b5 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Démarrage rapide — votre première évaluation

De zéro à un premier rapport. Voici le parcours guidé ; le [guide complet](../../GUIDE.md) est la
référence complète, et des guides de l'utilisateur en langage simple se trouvent dans
[`docs/user/`](../README.md). **N'exécutez aucune étape active sans autorisation** — l'étape 3 est
le contrôle qui l'impose.

L'usage normal ne demande ni console, ni fichier, ni commande. Double-cliquez sur `easy-gui.bat` (Windows) ou lancez `./easy-gui.sh` (macOS, Linux) : les approbations, les cibles, la fenêtre de test et les confirmations Tier 3 se saisissent toutes dans l'application. L'application s'ouvre par un lien de connexion privé (`http://127.0.0.1:PORT/?auth=...`) valable une seule fois et qui expire au bout de 5 minutes ; pour vous reconnecter (le navigateur a été fermé, ou le lien a déjà servi ou a expiré), double-cliquez de nouveau sur `easy-gui.bat` (ou lancez `./easy-gui.sh`) : l'application s'ouvre dans votre navigateur, déjà connectée. Les sections numérotées marquées « Avancé » ci-dessous décrivent le parcours en console pour les personnes qui pilotent Axoltek par script.

**Avant de commencer : où les données seront stockées.** Les données de la mission (analyses,
preuves, rapports) sont écrites dans le dossier de la mission. Si ce dépôt se trouve dans OneDrive
(y compris le « Known Folder Move » de Windows pour Documents/Bureau), Dropbox, iCloud Drive ou
Google Drive, l'interface graphique utilise à la place un dossier local privé
(`%LOCALAPPDATA%\Axoltek\engagements\...` sous Windows,
`~/Library/Application Support/Axoltek/engagements/...` sous macOS,
`~/.local/share/axoltek/engagements/...` sous Linux) et l'affiche sous la forme *Local: ...* dans
**Dossier de mission cible**. Si une exécution est bloquée avec le message
*Le dossier de la mission est synchronisé dans le cloud*, appuyez sur **Utiliser un dossier local** (un seul clic) ou, uniquement si le contrat
autorise ce cloud, passez outre en indiquant une justification qui sera enregistrée. Voir
[`docs/DATA-HANDLING.md`](../../DATA-HANDLING.md).

**Installer les outils d'analyse depuis l'interface graphique.** La carte **Outils de sécurité**
n'affiche **Installer** que lorsque cet ordinateur peut réellement installer l'outil (par
exemple via winget ou, lorsque l'outil en a une épinglée dans `tools/tools.json`, une version
officielle dont la somme de contrôle est vérifiée, ce qui est préféré à Scoop) ; la progression, le
résultat et un journal s'affichent sous l'outil, et l'outil est de nouveau détecté à la fin de
l'installation. Chaque outil dispose d'un bouton **i** avec des étapes à copier-coller pour votre
système d'exploitation, la source officielle, la licence de l'outil et une liste de contrôle de
sécurité de la chaîne d'approvisionnement. Axoltek n'installe jamais de gestionnaire de paquets à
votre place. Les binaires des versions publiées sont placés dans `~/.axoltek-tools/bin`, que les
scripts d'Axoltek ajoutent à leur PATH ; ajoutez-le à votre propre PATH si vous voulez exécuter ces
outils dans un terminal. Chaque entrée winget, pipx/pip, PowerShell Gallery, Go, git et de
téléchargement officiel est épinglée sur une version vérifiée : aucune installation ne demande donc
de confirmation supplémentaire « non épinglée » (apt, snap, brew, Chocolatey et Scoop installent la
version que propose leur canal). Sous Windows, **Nmap** s'installe à partir de son programme
d'installation officiel dont la signature est vérifiée : sa fenêtre nécessite vos clics et
l'approbation d'un administrateur (laissez Npcap coché), et **ZAP** (winget) demande aussi
l'approbation d'un administrateur ; l'interface graphique vous prévient avant ces deux
installations. Les téléchargements de versions en un clic sont **réservés à Windows** : sous macOS
et Linux, la carte l'indique, **Installer** utilise Homebrew, apt, snap, pipx ou Go, et le
bouton **i** donne des étapes de téléchargement avec vérification de la somme de contrôle (voir
`INSTALL.md`). Sous Linux, Nikto et testssl.sh s'installent d'abord à partir de leur tag git épinglé
(avec un lanceur dans `~/.axoltek-tools/bin`) ; apt n'est utilisé qu'en dernier recours lorsque git
n'est pas disponible. Sous Linux, Lynis s'installe uniquement à partir du paquet de la distribution,
car ses audits s'exécutent en tant que root : sans droits root, exécutez vous-même
`sudo apt-get install -y lynis` (le bouton **i** présente aussi une installation manuelle
facultative de la version plus récente, en tant que root, dans `/opt/lynis`).

---

## Usage normal : dans l'application

1. **01 Périmètre & mission** : acceptez la politique d'utilisation acceptable, ajoutez les réseaux ou ordinateurs à tester dans « Quoi tester » (ou acceptez-les dans « Propositions de périmètre en attente »), ajoutez ce qui ne doit jamais être touché, choisissez et confirmez la « Fenêtre de test », puis saisissez le nom de l'approbateur, cochez la case et appuyez sur **Appliquer l'autorisation**.
2. **Prêt à lancer ?** indique ce qui manque encore. Chaque élément a un bouton qui vous mène au bon endroit, et le bouton de démarrage reste désactivé tant que la liste n'est pas complète.
3. **02 Niveau d'exécution** : gardez le Tier 1 pour une première exécution. Pour le Tier 2, cochez chaque tâche que vous approuvez ; le Tier 3 demande trois confirmations nominatives dans l'application.
4. Appuyez sur **Lancer l'évaluation de sécurité**. Si l'évaluation demande avant une étape plus risquée, décidez dans **Approbations en attente** avec votre nom.
5. **04 Livrables** : ouvrez les rapports. **Comparer deux exécutions** montre ce qui a changé depuis une exécution précédente.

Les commandes pour d'autres ordinateurs, par exemple pour préparer un ordinateur Windows aux vérifications authentifiées, sont créées par l'application avec vos valeurs déjà remplies, prêtes à copier.

## Avancé : 0. Vérifier votre machine <!-- advanced -->

```powershell
tools\check-prereqs.ps1
```
Indique votre version de PowerShell, les gestionnaires de paquets, les outils installés et si les
paquets Python dont le moteur de rapport a besoin (jinja2, jsonschema, cryptography) peuvent être
importés. Installez un gestionnaire de paquets (scoop ou chocolatey) si vous n'en avez aucun, et
installez une fois les paquets Python (un environnement virtuel est facultatif mais recommandé) :

```powershell
python -m pip install --require-hashes -r tools/axoltek/requirements.txt
```

> **« running scripts is disabled on this system » ?** Par défaut, Windows bloque les scripts
> locaux non signés. Vous pouvez soit les autoriser pour votre seul utilisateur :
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, soit exécuter un seul script sans modifier
> la stratégie : `powershell -ExecutionPolicy Bypass -File tools\check-prereqs.ps1`.
> Si les fichiers proviennent d'un ZIP téléchargé, exécutez aussi une fois
> `Get-ChildItem -Recurse -Filter *.ps1 | Unblock-File` dans ce dossier.

## Avancé : 1. Installer les outils dont vous avez besoin <!-- advanced -->

```powershell
tools\install.ps1 -List                     # see the catalogue
tools\install.ps1 -Category core -DryRun     # preview (changes nothing)
tools\install.ps1 -Category core             # nmap + baseline
```
Ajoutez des catégories selon les besoins de votre périmètre (`recon`, `cloud`, `identity`, …).
Seuls les outils libres/open source s'installent automatiquement. *(Linux/macOS :
`tools/install.sh --list`.)*

## Avancé : 2. Obtenir l'autorisation et préparer la mission <!-- advanced -->

Confirmez que vous disposez d'une autorisation signée (voir la compétence
`scope-and-authorization`), puis :

```powershell
tools\new-engagement.ps1 -Name "Q3 internal posture assessment"
```
Cela crée `engagement/` avec `scope.json`, `scope.md`, `state.md`, des dossiers et un modèle de
constat vierge. **Modifiez maintenant `engagement\scope.json`** — remplacez chaque valeur d'exemple
par vos plages réelles et autorisées, dans le périmètre et hors périmètre, la fenêtre de temps, la
limite de débit et la politique de divulgation.

> `engagement/` est volontairement ignoré par git — ses données ne doivent jamais être commitées.
> Remplissez aussi le bloc « Data handling, retention & AI processing » de `scope.md`.

## Avancé : 3. Valider le périmètre (le contrôle de sécurité) <!-- advanced -->

```powershell
tools\Test-Scope.ps1 -ScopePath engagement\scope.json
```
Corrigez chaque **FAIL** avant d'aller plus loin (CIDR non valides, fenêtre de temps dans le passé,
ou mode de divulgation `values`/`full` sans approbateur nommé). Les avertissements sont donnés à
titre indicatif.

**Les cibles publiques exigent une preuve de propriété** (les plages privées ou domestiques, jamais) :

```powershell
tools\Test-Ownership.ps1 -ScopePath engagement\scope.json -NewToken   # adds ownership.token to scope.json
# publish ONE DNS TXT record:  axoltek-verify=<token>  at your domain (or _axoltek-verify.<domain>)
tools\Test-Ownership.ps1 -ScopePath engagement\scope.json -Verify     # checks only names listed in scope
```
La preuve est conservée en cache pendant 30 jours. Pour les contrôles hors bande de nuclei,
exécutez votre propre serveur interactsh
(`tools\runner\Start-Interactsh.ps1 -Domain oast.example.org -PublicIp <ip>` affiche le plan) et
ajoutez `"oast": {"server": "https://oast.example.org"}` à `scope.json` ; sans cela, le garde ajoute
`-ni` afin qu'aucun serveur de rappel tiers ne soit jamais utilisé.

## Avancé : 4. Planifier, puis lancer la reconnaissance en lecture seule <!-- advanced -->

```powershell
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement            # PLAN (dry-run)
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement -Execute    # RUN Tier 1
```
Chaque commande passe par le garde de périmètre, qui refuse les cibles hors périmètre, les options
destructrices, une fenêtre de temps expirée ou un fichier `STOP`. Les résultats sont placés dans
`engagement\assets\` ; chaque action est consignée dans `engagement\activity-log.md`.

> **Frein d'urgence :** déposez un fichier nommé `STOP` dans `engagement\` (ou appuyez sur
> **Arrêt d'urgence** dans l'interface graphique) pour tout arrêter. L'indicateur reste en place
> jusqu'à ce qu'une personne le supprime ; tant qu'il existe, les nouvelles exécutions sont
> refusées. Vérifiez que plus rien ne tourne, puis supprimez-le (ou utilisez
> **Effacer l'indicateur STOP** dans l'interface graphique).

### Raccourci : le lanceur guidé (`tools\easy-run.ps1`)

`easy-run.ps1` regroupe les étapes 2 à 7. Il ne génère un `scope.json` *proposé* que s'il n'en
existe aucun (il n'écrase jamais le vôtre). Chaque fois qu'il crée ou remplace `scope.json`
(génération ou `-ScopeTemplate`), il s'arrête avant d'exécuter quoi que ce soit, afin que vous
puissiez le relire et renseigner `authorizedBy` ; relancez-le ensuite sans `-ScopeTemplate`. Si un
`scope.json` existe déjà, la génération écrit sa suggestion dans `scope.proposed.json` ; comparez et
recopiez à la main ce que vous souhaitez reprendre. La synthèse par l'IA est **désactivée par
défaut** (`-AiProvider none` ; `auto` = Ollama local uniquement ; un fournisseur dans le cloud exige
aussi le consentement `scope.reporting.aiProcessing` et `-IAcknowledgeThirdPartyTransfer`).

Double-cliquer sur `easy-run.bat` (ou lancer `./easy-run.sh`) sans argument ouvre l'application Axoltek, et non ce lanceur en console : les approbations, les cibles, la liste « ne jamais toucher », la fenêtre de test et les confirmations de niveau 3 s'y saisissent toutes, et sa liste **Prêt à lancer ?** indique ce qui manque encore avec un bouton **Corriger**. Pour utiliser le lanceur en console décrit ici, ajoutez `--console` (par exemple `easy-run.bat --console -Tier 1`) ou tout paramètre du lanceur, comme `-Tier 2` (`tools\easy-run.bat` se comporte de même et reste disponible pour les anciens raccourcis). Si une exécution en console s'arrête sur un problème, la fenêtre reste ouverte pour que vous puissiez lire le message ; chaque refus affiche aussi une ligne `AXOLTEK-BLOCK: <rule-id>`, le même identifiant que celui de la liste de l'application.

Signification du code de sortie du lanceur (et de l'état affiché dans l'interface graphique) :

| Code de sortie | État dans l'interface graphique | Signification / étape suivante |
|---|---|---|
| `0` | `COMPLETED` | Exécution terminée. Lisez le résumé : les tâches refusées et les domaines non testés sont indiqués, pas masqués. |
| `2` | `FAILED` | Refusé par la politique avant toute exécution, par exemple parce que la mission a dépassé sa date de destruction `retention.json`. Clôturez-la avec `tools\new-engagement.ps1 -EngagementDir <dir> -Archive -ArchiveDestination <non-synced folder>` ; seule une personne peut repousser `destroyBy`, et uniquement si le contrat le permet. |
| `3` | `STOPPED` | Un indicateur `STOP` a interrompu l'exécution ; la synthèse par l'IA et la génération des rapports ont été ignorées. N'effacez l'indicateur qu'après avoir vérifié que plus rien ne tourne. |
| `4` | `NEEDS_REVIEW` (*SCOPE REVIEW NEEDED*) | `scope.json` a été créé ou remplacé (génération ou préréglage). Vérifiez les cibles, les exclusions et la fenêtre de temps, renseignez `authorizedBy`, puis relancez. |
| `5` | `FAILED` | Le dossier de la mission se trouve dans un dossier synchronisé dans le cloud (DOM-15). Utilisez un dossier de mission local (interface graphique : **Utiliser un dossier local** ; ligne de commande : `-EngagementDir` sous le dossier propre à l'utilisateur indiqué dans `docs/DATA-HANDLING.md`) ou passez `-AllowCloudSync "<reason, 10+ characters>"` si le contrat autorise ce cloud. Un dépôt synchronisé ne bloque pas à lui seul. |
| autre code non nul | `FAILED` | Un contrôle ou une étape a échoué ; le message indique lequel (par exemple un approbateur fictif ou des indicateurs Tier-3 manquants). |

Pendant une exécution, une tâche refusée par le garde de périmètre apparaît comme `DENIED` (code
de sortie du garde `2`) ; un outil qui s'est lui-même terminé avec le code 2 apparaît comme
`FAILED (tool exit 2)` (code de sortie du garde `10`), de sorte qu'une erreur d'utilisation n'est
jamais présentée comme un refus de la politique.

Les Tier 2 et 3 n'approuvent **que des tâches nommées**. Planifiez d'abord, puis transmettez les
identifiants de tâches confirmés par l'approbateur sous la forme d'une seule chaîne séparée par des
virgules (`ALL` est refusé ; un identifiant inconnu arrête l'exécution ; le mode interactif liste
les identifiants connus et vous les demande) :

```powershell
# Plan: executes and approves nothing, needs no -AdminName, writes the bannered
# report\posture-report.dryrun.html and keeps the last real report (not for Tier 3)
tools\easy-run.ps1 -Tier 2 -NonInteractive -PlanOnly

# Tier 2 with two approved tasks
tools\easy-run.ps1 -Tier 2 -NonInteractive -AdminName "Jane Smith" `
  -ApproveTasks "T2-VLAN-ISOLATION-01,T2-CRYPTO-CIPHERS-01"
```

Sans identifiant de tâche, rien de nouveau n'est approuvé et seules les tâches déjà approuvées et
encore valides dans `approvals.json` s'exécutent (Tier 2 : 24 h, Tier 3 : 4 h).

Le Tier 3 n'a aucune valeur par défaut. Transmettez explicitement chaque approbation —
l'administrateur et le RSSI doivent être deux personnes différentes — et nommez les tâches Tier-3 :

```powershell
tools\easy-run.ps1 -Tier 3 -NonInteractive -ChangeTicket "CHG-2026-4410" `
  -AdminName "Jane Smith" -CisoName "Alex Chen" `
  -RollbackPlan "Create engagement\STOP and revert the temporary canary allow-list" `
  -ApproveTier3Tasks "T3-HARDENING-FINAL-01"
```
Auparavant, une personne doit modifier `engagement\scope.json` et mettre
`tier3Governance.enabled`, `socNotified` et `isolatedOrHardenedTargetConfirmed` à `true` — le
lanceur se contente de les vérifier et refuse de continuer dans le cas contraire. Le registre
imprimable qu'il produit est un enregistrement d'approbation *déclaré par l'opérateur*, et non une
signature vérifiée ni un certificat de conformité ; il n'est écrit qu'une fois l'approbation Tier-3
acceptée par le moteur d'exécution (une approbation refusée ne laisse aucun enregistrement).

### Facultatif : télécharger les données de vulnérabilité (de préférence avant une exécution ; ensuite, tout fonctionne hors ligne)

Pour vous dire avec certitude s'il manque un correctif sur un ordinateur, Axoltek utilise les
données des éditeurs provenant de Microsoft (MSRC), d'OSV.dev (distributions Linux) et
d'endoflife.date. Elles ne sont pas fournies avec Axoltek ; vous les téléchargez quand vous le
décidez. Dans l'interface graphique, appuyez sur le bouton de téléchargement des données de
vulnérabilités (la ligne d'état indique l'ancienneté de chaque source). En ligne de commande :

```powershell
tools\Update-Utilities.ps1 -UpdateVulnContent
```
Les fichiers sont conservés dans `data\intel-cache\msrc\`, `osv\` et `eol\` sur cet ordinateur, et
ne sont jamais commités ni exportés. Seuls des fichiers complets sont téléchargés : aucune liste de
vos ordinateurs ou de vos logiciels n'est donc envoyée. Ensuite, la mise en correspondance
fonctionne **hors ligne**. Pour revérifier une analyse antérieure avec des données plus récentes
sans contacter aucun ordinateur, utilisez la revérification de l'interface graphique ou
`tools\runner\run-engagement.ps1 ... -RematchOnly`.

### Facultatif : examiner l'intérieur de vos ordinateurs (contrôles authentifiés, Tier 2 et plus)

Une analyse externe ne peut que deviner à partir des bannières de version. Avec un compte que vous
fournissez, Axoltek peut se connecter et **lire** les logiciels installés, les mises à jour et les
paramètres de sécurité. Il ne modifie rien, et chaque commande est consignée dans le journal des
preuves. Dans l'interface graphique, suivez les étapes des contrôles authentifiés (autorisation,
compte, identité des serveurs, sudo facultatif, vérification). Il vous faut :

1. **Une autorisation écrite** enregistrée comme enregistrement d'autorisation de la mission (qui a
   autorisé, la référence et l'empreinte SHA-256 du document signé, les dates de validité, les
   ordinateurs concernés). Modèle :
   [`docs/templates/authorization-credentialed-access.md`](../../templates/authorization-credentialed-access.md).
   Sans enregistrement valide, aucun ordinateur n'est contacté.
2. **Ordinateurs Windows :** WinRM activé, idéalement via **HTTPS** ou par nom avec **Kerberos**, et
   un **compte d'analyse dédié** disposant des droits d'administrateur local sur ces seuls
   ordinateurs (pas Domain Admin). Axoltek ne modifie jamais TrustedHosts ni les paramètres WinRM.
3. **Serveurs Linux :** le **client OpenSSH** sur cet ordinateur (Windows : *Paramètres > Système >
   Fonctionnalités facultatives > Client OpenSSH*), et une **clé** (votre agent SSH, un fichier de
   clé ou une clé d'analyse que l'interface graphique crée pour vous). Les mots de passe ne sont pas
   utilisés. Approuvez une fois l'empreinte de la clé d'hôte de chaque serveur ; si elle change par
   la suite, ce serveur est bloqué jusqu'à ce que vous la remplaciez délibérément.
   **sudo est désactivé par défaut** ; si vous l'activez, seules cinq commandes fixes en lecture
   seule sont utilisées.

Les mots de passe et les clés ne sont jamais stockés. Détails : section du guide complet
[Credentialed checks, vulnerability data and framework evidence](../../GUIDE.md#credentialed-checks-vulnerability-data-and-framework-evidence).

## 5. Aller plus loin (compétences)

Demandez à Claude de charger les compétences pertinentes pour le travail plus approfondi, qui
demande du discernement — par exemple *« utilisez le playbook de sécurité pour examiner notre
Active Directory »* — couvrant l'identité, le cloud, la sécurité applicative, le Wi-Fi, la
détection, etc. Toute action intrusive (exploitation, test d'identifiants, radiofréquences Wi-Fi)
attend votre approbation (Tier 2).

## 6. Consigner les constats

Copiez `engagement\findings\_TEMPLATE.md` dans un nouveau fichier par constat (par exemple
`F-0001-...md`) et remplissez-le. Évaluez chacun avec la compétence `risk-scoring`.

## Avancé : 7. Générer le rapport <!-- advanced -->

```powershell
tools\build-report.ps1 -EngagementDir engagement
```
Génère `engagement\report\posture-report.md` avec le décompte par gravité et le registre des
risques classés déjà rempli. Ajoutez `-Variant board,itadmin` (ou `regulator`, `insurer`, `all`)
pour obtenir des versions par public générées à partir des mêmes données (`report\variant-*.html`).
Complétez les sections rédigées (synthèse pour la direction, chemins d'attaque, évaluation de la
maturité, feuille de route) à l'aide des compétences `posture-report-generator` et
`maturity-benchmark`.

**Confirmé ou potentiel ?** Chaque constat de vulnérabilité porte un badge.
*Confirmé (authentifié)* signifie qu'Axoltek a lu les logiciels installés et que les
données de l'éditeur montrent qu'un correctif manque. *Potentiel (bannière de version)* n'est qu'une
supposition faite depuis l'extérieur. Lorsqu'un contrôle authentifié prouve que le correctif est
installé, le constat potentiel est déplacé dans l'annexe **« Écartés par le contrôle authentifié »** au lieu
de disparaître.

**Référentiels et dossier de preuves pour l'auditeur.** Choisissez les référentiels (par exemple
ISO 27001, SOC 2, PCI DSS, NZ Privacy Act) dans l'interface graphique ou dans `scope.json`
`reporting.frameworks`. Le rapport présente alors une vue des écarts par référentiel, et vous pouvez
générer un fichier zip pour votre auditeur :

```powershell
$env:PYTHONPATH = 'tools'
python -m axoltek.report.cli auditor-pack engagement --frameworks ISO-27001-2022,SOC2-TSC
```
Il s'agit d'une preuve d'alignement, et **non** d'une certification, d'une opinion d'audit ni d'une
déclaration d'applicabilité (Statement of Applicability).

Les profils d'organisation (`data/org-profiles.json` : home, small-office, smb, msp, enterprise,
regulated) suggèrent une profondeur d'analyse et des versions de rapport ; choisissez-en un dans
l'interface graphique ou exécutez `python -m axoltek.profiles recommend --help`. (Exécutez les
modules Python depuis la racine du dépôt après avoir défini `$env:PYTHONPATH='tools'` (PowerShell)
ou `PYTHONPATH=tools` (bash).) Le plugin **ai-adversary-defense** ajoute un contrôle de préparation
face aux adversaires IA, un dossier pour l'administrateur (`docs\templates\ADMIN-PACK.md`) et le
durcissement de vos propres outils d'IA.

## Avancé : 8. Évaluer la maturité et terminer <!-- advanced -->

Utilisez `maturity-benchmark` pour noter les domaines par rapport à NZISM / NZ PSR / CIS v8 /
Essential Eight / NIST CSF, et indiquez honnêtement ce qui a été testé et ce qui ne l'a pas été.
Conservez le rapport à son niveau de classification ; si le niveau de divulgation est supérieur à
`masked`, il est sensible — restreignez l'accès et ne le commitez jamais.

### Facultatif : alertes sur votre téléphone

```powershell
$env:PYTHONPATH = 'tools'                                      # from the repository root
python -m axoltek.alerting status --engagement engagement       # what is configured
python -m axoltek.alerting test-notify --engagement engagement  # send a test to each approver
python -m axoltek.alerting serve --engagement engagement        # listen on 127.0.0.1:8711
```
Le service d'alerte reste sur cet ordinateur, sauf si vous choisissez de l'ouvrir sur une adresse
du réseau local. Le confinement exige toujours l'approbation de **deux personnes différentes**,
chacune sur le lien de son propre téléphone, et il reste une simulation tant que `alerting.json` ne
définit pas `execution.live: true`. La seule action automatique est la réponse leurre, **à activer
explicitement** : lorsqu'un leurre enregistré est utilisé, ce leurre est désactivé et l'adresse IP
source externe est bloquée pendant 1 heure. Les comptes, hôtes et adresses internes réels ne sont
jamais touchés automatiquement. Les détails se trouvent dans le guide complet : [Alert service and phone
approvals](../../GUIDE.md#alert-service-and-phone-approvals).

### Facultatif : la salle de crise (décider ensemble quand quelque chose semble anormal)

Dans l'application, ouvrez l'onglet **Console de défense** :

1. **Vérifications d'alerte** : laissez les neuf vérifications activées et appuyez sur **Vérifier maintenant** après avoir
   importé des journaux. Un constat ouvre un incident dans la carte **Cellule de crise**.
2. **Cellule de crise** : choisissez l'incident, lisez la carte (ce qui se passe, la comparaison de tous les jours, ce
   que ferait l'approbation, les risques) et saisissez votre nom complet. Pour faire venir la deuxième personne
   approbatrice, choisissez-la sous **Envoyer le lien de la cellule de crise vers un téléphone** ; le lien part uniquement vers son propre canal
   d'alerte et ne fonctionne que sur son téléphone enregistré.
3. Chaque personne appuie sur **Approuver** ou **Refuser** sur son propre appareil. Rien ne s'exécute
   tant que deux personnes différentes sur deux appareils différents n'ont pas approuvé.
4. **Contrôle de sécurité d'Axoltek** : appuyez sur **Vérifier de nouveau** et corrigez tout ce qui est signalé comme problème ou
   à vérifier.
5. **Assistant IA** (facultatif) : cochez **Utiliser l'assistant IA dans la cellule de crise** si un modèle local est installé. Il explique et
   répond aux questions ; il n'approuve et n'exécute jamais rien.

Le guide en langage simple se trouve dans [`docs/user/en/user-guide.md`](user-guide.md) (« Cellule de crise »).

### Facultatif : l'appareil portable Axoltek

LAN Tripwire, New-Device Watch, les diagnostics réseau, WireGuard, le routeur de voyage, la voix
hors ligne, le spectre Sub-GHz, les télécommandes infrarouges et les modes USB sont expliqués pas à
pas, en 10 langues, dans le tutoriel de l'appareil :
[`docs/axoltek-tutorial`](../../axoltek-tutorial/README.md). Tout ce qui modifie l'état de
l'appareil ne fonctionne que par le câble USB. L'appareil et son micrologiciel sont propriétaires et
ne font pas partie de ce dépôt ; le micrologiciel n'est pas publié et n'est pas couvert par la
Apache License 2.0.

Chaque carte de l'interface graphique dispose d'un bouton **?** avec une aide en langage simple, et
les libellés, l'aide et les messages de l'interface graphique sont traduits dans les 10 langues
prises en charge. Certains textes apparaissent encore en anglais : les noms des outils et leurs
résultats, les invites de discussion avec l'IA, les captures d'écran des guides et le corps des
rapports dans les langues que le modèle local ne traduit pas.

---

### Le déroulement complet en un coup d'œil

```
check-prereqs → install → new-engagement → (edit scope) → Test-Scope
    → [download vulnerability data] → [credentialed checks, Tier 2+]
    → run-engagement (plan → execute) → [skills for deeper work]
    → record findings → build-report → [frameworks + auditor pack]
    → maturity-benchmark → close out
```

Voir [`examples/sample-engagement/`](../../../examples/sample-engagement/) pour un exemple complet
(fictif) de l'état final. Il est en lecture seule : l'interface graphique se contente d'ouvrir son
rapport, et ses enregistrements d'illustration ne sont acceptés par les outils qu'avec un
`-DemoMode` explicite. Ne lancez jamais une exécution réelle sur `examples/`.

## 9. Clôturer

Une fois le rapport remis, suivez la procédure de clôture décrite dans
[`docs/DATA-HANDLING.md`](../../DATA-HANDLING.md) : regroupez le dossier de la mission et calculez
son empreinte, remettez-le, détruisez la copie de travail (en commençant par les éléments
d'identification) et conservez un court procès-verbal de destruction.
