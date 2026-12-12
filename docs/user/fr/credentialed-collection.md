<!-- translation: lang=fr source=docs/user/en/credentialed-collection.md source-sha256=a27498b554ab status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Examiner l'intérieur de vos ordinateurs (contrôles authentifiés)

[Retour au sommaire du guide](index.md)

*Les captures d'écran sont en cours d'ajout. En attendant, les images de cette page peuvent ne pas s'afficher.*

<!-- section: what-it-is -->
## À quoi cela sert

Une analyse normale examine vos ordinateurs de l'extérieur. Elle ne peut que deviner quelles mises
à jour manquent, à partir des numéros de version que les programmes montrent aux visiteurs. Ces
suppositions sont marquées **Potentiel** dans le rapport.

Avec un contrôle authentifié, Axoltek se connecte à un ordinateur avec un compte que vous fournissez
et lit :

- les mises à jour et les programmes installés ;
- les paramètres de sécurité tels que l'antivirus, le chiffrement du disque, le pare-feu et le
  bureau à distance.

Le rapport peut alors indiquer avec certitude quels correctifs manquent (**Confirmé**),
et quelles suppositions antérieures étaient fausses (**Écarté**). Axoltek ne
modifie jamais rien sur les ordinateurs auxquels il se connecte. Chaque commande qu'il exécute est
consignée dans le journal des preuves.

<!-- section: before-you-start -->
## Avant de commencer

Il vous faut :

- **Une autorisation écrite** du propriétaire des ordinateurs. Axoltek refuse de se connecter à
  tout ordinateur qui n'est pas couvert par votre enregistrement d'autorisation.
- **Le Tier 2.** Choisissez le Tier 2 dans la carte **02 · Niveau d'exécution & gouvernance**. Au Tier 1, la carte
  affiche « Disponible au Tier 2 ».
- **Pour les ordinateurs Windows :** la gestion à distance de Windows (WinRM) doit être activée, de
  préférence avec une connexion HTTPS chiffrée. Votre administrateur informatique peut le faire au
  moyen d'une stratégie de groupe. Il vous faut aussi un compte d'analyse dédié disposant des droits
  d'administrateur local sur ces seuls ordinateurs, et non un compte d'administrateur du domaine.
- **Pour les serveurs Linux ou Unix :** le client OpenSSH sur l'ordinateur qui exécute Axoltek, et
  sur chaque serveur un compte d'analyse qui accepte la connexion par clé. Les mots de passe ne sont
  pas utilisés pour Linux.

Le [guide d'installation](install.md) présente les détails techniques destinés à votre
administrateur informatique.

Ouvrez la carte **Examiner l'intérieur de vos ordinateurs (contrôles authentifiés)**. Cinq onglets vous guident à travers les étapes :
**1 Autorisation**, **2 Informations de connexion**, **3 Identité du serveur**,
**4 Contrôles administrateur** et **5 Vérifier et lancer**.

![La carte des contrôles authentifiés et ses cinq onglets](../../../tools/axoltek/tutorial/img/fr/cred-overview.png)

**Les ordinateurs Windows hors domaine** (à domicile ou dans un petit bureau) peuvent aussi être vérifiés, via une connexion HTTPS chiffrée et avec un compte local sur chaque ordinateur. L'étape 2 explique comment.

<!-- section: step1-permission -->
## Étape 1 : choisir les ordinateurs auxquels se connecter

1. Cochez **Ordinateurs Windows**, **Serveurs Linux / Unix**, ou les deux. Ne cochez que ce que le
   propriétaire a autorisé par écrit.
2. Vos choix sont enregistrés dès que vous les modifiez. L'étiquette en haut de la carte devient verte lorsque l'autorisation enregistrée couvre tous les types d'ordinateurs cochés ; une note jaune signale quand les cases cochées et l'autorisation ne correspondent pas.

![Étape 1 : choix des ordinateurs Windows et des serveurs Linux](../../../tools/axoltek/tutorial/img/fr/cred-step1-permission.png)

<!-- section: step1-record -->
## Étape 1 (suite) : enregistrer l'autorisation écrite

Sous les cases à cocher se trouve **Autorisation écrite (enregistrement d'autorisation)**. Axoltek s'en sert pour décider à quels
ordinateurs il peut se connecter, et pendant combien de temps.

1. Appuyez sur **Ouvrir le modèle d'autorisation (faites-le relire par votre juriste)**. Remplissez le modèle, faites-le signer et conservez
   l'exemplaire signé.
2. Saisissez le nom, la fonction et l'organisation de la personne qui a donné l'autorisation.
3. Sous **Cette personne a donné son autorisation en tant que**, choisissez **Propriétaire de ces ordinateurs** ou
   **Une personne désignée par le propriétaire (délégation)**. Pour une délégation, saisissez aussi sa référence, par
   exemple un numéro de contrat.
4. Saisissez la **Référence du document signé** et la **Date de signature**.
5. Choisissez le document signé avec **Choisissez le document signé pour calculer son empreinte**. Le fichier reste sur votre
   ordinateur : la page calcule seulement son empreinte SHA-256, afin que toute modification
   ultérieure du document puisse être détectée.
6. Indiquez quand l'autorisation commence et quand elle se termine. Axoltek ne se connecte pas en
   dehors de ces dates.
7. Indiquez les ordinateurs Windows et les serveurs Linux couverts, une adresse ou une plage par
   ligne, par exemple `192.0.2.10` ou `192.0.2.0/24`. Saisissez le nom du compte d'analyse, jamais
   un mot de passe. Pour les ordinateurs Windows, choisissez aussi la **Méthode de connexion** :
   **HTTPS chiffré (recommandé)**, ou **Kerberos (domaine Windows)** ou
   **Negotiate (domaine Windows)** si les ordinateurs font partie d'un domaine Windows.
8. Si certains ordinateurs sont gérés par quelqu'un d'autre, comme un prestataire informatique ou un
   fournisseur de cloud, appuyez sur **Ajouter un système géré par un tiers** et enregistrez aussi son consentement.
9. Saisissez votre nom sous **Enregistré par (votre nom)** et appuyez sur **Enregistrer l'autorisation**.

S'il manque quelque chose, la page indique ce qu'il faut corriger en premier.

![Le formulaire d'autorisation écrite](../../../tools/axoltek/tutorial/img/fr/cred-step1-record.png)

<!-- section: step2-windows -->
## Étape 2 : informations de connexion pour les ordinateurs Windows

Choisissez d'abord **Ces ordinateurs font partie d'un domaine Windows** ou **Ces ordinateurs ne font partie d'aucun domaine (domicile / petit bureau)**. Votre choix est enregistré aussitôt. Les étapes ci-dessous concernent un domaine ; pour les ordinateurs hors domaine, voyez la section suivante.

1. Saisissez le **Nom du domaine Windows** (le nom complet avec ses points, par exemple corp.example.com), le **Compte de service** et le
   **Mot de passe du compte de service**.
2. Ouvrez **Ce qui sera lu** pour voir exactement ce qu'Axoltek lit : la version de Windows et
   ses mises à jour, la liste des programmes installés et les paramètres de sécurité.
3. Facultatif mais recommandé : saisissez l'adresse d'un ordinateur et appuyez sur
   **Tester sur un ordinateur**. Cela exécute un seul contrôle en lecture seule, sur cet ordinateur
   uniquement.

Le mot de passe n'est utilisé que pour cette exécution. Il n'est jamais enregistré, jamais écrit
dans un journal et jamais envoyé à un service d'IA. Par sécurité, le champ du mot de passe est vidé
après un test : saisissez-le de nouveau avant de lancer l'évaluation.

![Étape 2 : informations de connexion Windows](../../../tools/axoltek/tutorial/img/fr/cred-step2-windows.png)

<!-- section: step2-workgroup -->
## Ordinateurs Windows hors domaine <!-- gui-generated -->

Choisissez **Ces ordinateurs ne font partie d'aucun domaine (domicile / petit bureau)** pour les ordinateurs Windows qui sont dans un groupe de travail au lieu d'un domaine. Pour le vérifier, ouvrez **Paramètres > Système > Informations système** sur l'ordinateur et sélectionnez **Domaine ou groupe de travail**. La fenêtre qui s'ouvre affiche soit **Groupe de travail :** (souvent `WORKGROUP`), ce qui veut dire que l'ordinateur ne fait partie d'aucun domaine, soit **Domaine :**. Axoltek se connecte alors :

- avec un compte standard distinct qui existe sur chaque ordinateur (un compte local du groupe Utilisateurs de gestion à distance), jamais avec votre propre compte ;
- uniquement en HTTPS chiffré (port `5986`). Dans l'enregistrement d'autorisation (étape 1), choisissez **HTTPS chiffré (recommandé)** comme **Méthode de connexion** ;
- en vérifiant chaque certificat. Axoltek ne désactive jamais la vérification des certificats, ne modifie jamais la liste des hôtes de confiance (`TrustedHosts`) et ne modifie aucun paramètre sur aucun ordinateur.

La fenêtre d'Axoltek affiche aussi cette partie du guide : à l'étape 2, ouvrez **Comment faire confiance au certificat d'un ordinateur depuis cet ordinateur** et appuyez sur **Afficher les commandes de configuration et de nettoyage**. Sous ce bouton, **Créer les commandes** remplit pour vous l'adresse et le nom d'un ordinateur, pour que vous puissiez copier chaque bloc sans le modifier.

**1. Sur chaque ordinateur à vérifier**, exécutez ces commandes une fois, dans PowerShell ouvert avec **Exécuter en tant qu'administrateur**. Remplacez `192.0.2.14` par l'adresse de cet ordinateur, `192.0.2.50` par l'adresse de l'ordinateur qui exécute Axoltek et `PC-NAME` par le nom de cet ordinateur, puis collez tout le bloc en une fois (Ctrl+V) et appuyez sur Entrée. Le certificat doit indiquer l'adresse que vous taperez dans Axoltek. Les commandes enregistrent d'abord l'état actuel de la gestion à distance (dans le fichier `axoltek-winrm-before.xml` du dossier ProgramData), pour que le nettoyage puisse le rétablir. Elles remettent aussi le paramètre Windows de l'UAC à distance dans son état d'origine, car l'activation de la gestion à distance peut le modifier. Si la gestion à distance est déjà utilisée sur cet ordinateur, par exemple par un autre outil de gestion, demandez d'abord à la personne qui l'a mise en place : la configuration remplace tout écouteur HTTPS existant et retire l'écouteur non chiffré.

```powershell
# Write down how remote management is set up now, so the clean-up can put it back
$svc = Get-Service WinRM
$state = [ordered]@{
  StartType = [string]$svc.StartType
  Running   = ($svc.Status -eq "Running")
  Listeners = @(Get-ChildItem WSMan:\localhost\Listener -ErrorAction SilentlyContinue | ForEach-Object { $_.Keys -join ";" })
  HttpRules = @(Get-NetFirewallRule -Name "WINRM-HTTP-In-TCP*" -ErrorAction SilentlyContinue |
                Where-Object Enabled -eq "True" | ForEach-Object Name)
}

# Standard scanning account (not an administrator), member of Remote Management Users (S-1-5-32-580)
$pw = Read-Host -AsSecureString "Password for the scanning account"
New-LocalUser -Name "axoltek-scan" -Password $pw -Description "Axoltek read-only scan account"
Add-LocalGroupMember -SID "S-1-5-32-580" -Member "axoltek-scan"
Remove-Variable pw

# Turn on Windows Remote Management, then put remote UAC back exactly as it was
$uac = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
$uacBefore = (Get-ItemProperty -Path $uac -Name LocalAccountTokenFilterPolicy -ErrorAction SilentlyContinue).LocalAccountTokenFilterPolicy
Enable-PSRemoting -SkipNetworkProfileCheck -Force
if ($null -eq $uacBefore) { Remove-ItemProperty -Path $uac -Name LocalAccountTokenFilterPolicy -ErrorAction SilentlyContinue }
else { Set-ItemProperty -Path $uac -Name LocalAccountTokenFilterPolicy -Value $uacBefore }

# Certificate that names this computer's address and name; it can only identify this server
# (not a certificate authority, server authentication only), its private key cannot be exported
$cert = New-SelfSignedCertificate -CertStoreLocation Cert:\LocalMachine\My -Subject "CN=PC-NAME" `
  -TextExtension @("2.5.29.17={text}IPAddress=192.0.2.14&DNS=PC-NAME",
                   "2.5.29.19={critical}{text}ca=false",
                   "2.5.29.37={text}1.3.6.1.5.5.7.3.1") `
  -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddDays(30)
New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $cert.Thumbprint -Force

# No unencrypted listener (skip this if something else on this computer uses it), and switch off
# the built-in unencrypted remote management firewall rules that were not on before
Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains "Transport=HTTP" } |
  Remove-Item -Recurse -Force
Get-NetFirewallRule -Name "WINRM-HTTP-In-TCP*" -ErrorAction SilentlyContinue |
  Where-Object Name -notin $state.HttpRules | Disable-NetFirewallRule

# Port 5986 from the computer that runs Axoltek only
New-NetFirewallRule -DisplayName "Axoltek WinRM HTTPS" -Direction Inbound -Protocol TCP -LocalPort 5986 `
  -RemoteAddress 192.0.2.50 -Action Allow

# Save the earlier state and this certificate's thumbprint for the clean-up
$state.Thumbprint = $cert.Thumbprint
[pscustomobject]$state | Export-Clixml "$env:ProgramData\axoltek-winrm-before.xml"

# Public certificate only (no private key) for the computer that runs Axoltek; write down the thumbprint
Export-Certificate -Cert $cert -FilePath "$env:PUBLIC\PC-NAME-winrm.cer"
$cert.Thumbprint
```

`-SkipNetworkProfileCheck` permet d'activer la gestion à distance même quand Windows considère le réseau comme public. Sur un réseau public, Windows ouvre alors sa règle de pare-feu intégrée de gestion à distance (non chiffrée, port `5985`) aux autres ordinateurs du même réseau local. Les commandes retirent l'écouteur non chiffré et désactivent aussitôt ces règles intégrées (sauf si elles étaient déjà actives), de sorte que seul le port `5986` reste ouvert, pour l'ordinateur qui exécute Axoltek.

Le certificat est volontairement limité : il est marqué « pas une autorité de certification », il ne peut servir qu'à identifier un serveur, sa clé privée ne peut pas être exportée et il expire au bout de 30 jours. Pour créer plus tard un nouveau certificat, par exemple pour une nouvelle adresse, exécutez d'abord le nettoyage ci-dessous, puis de nouveau la configuration.

**2. Sur l'ordinateur qui exécute Axoltek**, copiez le fichier `.cer` du dossier Public de l'ordinateur vérifié (par exemple avec une clé USB) dans votre dossier **Téléchargements** ; la commande ci-dessous le cherche à cet endroit, modifiez donc le chemin si vous le placez ailleurs. Double-cliquez dessus, vérifiez dans l'onglet **Détails** que son empreinte numérique est celle affichée par la dernière commande, et notez l'empreinte pour le nettoyage. Importez-le ensuite pour votre propre compte utilisateur uniquement, dans une fenêtre PowerShell normale. Windows vous demande de confirmer :

```powershell
Import-Certificate -FilePath "$env:USERPROFILE\Downloads\PC-NAME-winrm.cer" -CertStoreLocation Cert:\CurrentUser\Root
```

Votre compte utilisateur fait ainsi confiance à ce seul certificat (`Cert:\CurrentUser\Root`, le magasin Autorités de certification racines de confiance). Windows vérifie les connexions HTTPS avec ce magasin ; un certificat qui se trouve seulement dans Personnes autorisées ne suffit pas. Le risque : un certificat de ce magasin peut normalement se porter garant d'autres certificats. S'il n'est pas limité, quiconque détient sa clé privée pourrait créer des certificats auxquels votre compte fait confiance pour n'importe quel ordinateur ou site web, et pas seulement pour cet ordinateur. Les commandes de configuration limitent ce certificat pour qu'il ne puisse pas se porter garant d'autres certificats et que sa clé privée ne puisse pas quitter cet ordinateur. N'importez pas un certificat créé d'une autre manière, et retirez-le à la fin de l'évaluation.

**3. Dans Axoltek, étape 2 :** tapez le nom de compte `axoltek-scan` (quand plusieurs ordinateurs ont le même nom de compte et le même mot de passe) ou `PC-NAME\axoltek-scan` (un seul ordinateur), puis le mot de passe, et appuyez sur **Tester sur un ordinateur**.

**Comptes administrateur.** Par défaut, Windows bloque les droits d'administrateur à distance des comptes locaux (UAC à distance) : un compte administrateur local est donc refusé avec « accès refusé ». N'utilisez pas non plus le compte Administrateur intégré : Windows ne lui applique pas ce blocage, il se connecterait donc avec tous les droits d'administrateur. Utilisez plutôt le compte d'analyse standard : il peut lire presque tout, et quelques paramètres, par exemple le chiffrement du disque, peuvent alors apparaître comme « non évalués ». Désactiver l'UAC à distance (`LocalAccountTokenFilterPolicy`) est une décision du propriétaire : cela affaiblit la protection de l'ordinateur, et Axoltek ne le modifie jamais.

**Une fois l'évaluation terminée**, annulez la configuration. Sur l'ordinateur vérifié, les commandes ne retirent que ce que la configuration a créé : elles trouvent l'écouteur HTTPS et le certificat grâce à l'empreinte enregistrée pendant la configuration, les autres certificats et écouteurs restent donc intacts. Elles remettent ensuite la gestion à distance dans son état d'avant. Si elle était désactivée, elles la désactivent de nouveau : la communication à distance PowerShell est désactivée, les règles de pare-feu intégrées de gestion à distance sont désactivées, et le service Gestion à distance de Windows est arrêté et remis à son type de démarrage précédent. Si elle était utilisée, elles la laissent active et rétablissent l'écouteur non chiffré s'il y en avait un. Sur l'ordinateur qui exécute Axoltek, remplacez `THUMBPRINT` par l'empreinte que vous avez notée.

```powershell
# On the checked computer (PowerShell as administrator)
$saved = "$env:ProgramData\axoltek-winrm-before.xml"
$state = Import-Clixml $saved
# Only the HTTPS listener and the certificate that the setup made (found by the saved thumbprint)
Get-WSManInstance -ResourceURI winrm/config/listener -Enumerate |
  Where-Object { $_.CertificateThumbprint -eq $state.Thumbprint } |
  ForEach-Object { Remove-WSManInstance -ResourceURI winrm/config/listener -SelectorSet @{ Address = $_.Address; Transport = $_.Transport } }
Remove-Item "Cert:\LocalMachine\My\$($state.Thumbprint)"
Remove-NetFirewallRule -DisplayName "Axoltek WinRM HTTPS"
Remove-Item "$env:PUBLIC\PC-NAME-winrm.cer"
Remove-LocalUser -Name "axoltek-scan"

# Put remote management back as it was before the setup
if ($state.Listeners -match "Transport=HTTP(;|$)") {
  # It was in use with an unencrypted listener: put that listener back
  New-Item -Path WSMan:\localhost\Listener -Transport HTTP -Address * -Force
}
if (-not ($state.Running -and $state.Listeners)) {
  # It was off: switch it off again
  Disable-PSRemoting -Force
  Get-NetFirewallRule -Name "WINRM-HTTP-In-TCP*" -ErrorAction SilentlyContinue |
    Where-Object Name -notin $state.HttpRules | Disable-NetFirewallRule
  Stop-Service WinRM
  Set-Service WinRM -StartupType $state.StartType
}
Remove-Item $saved

# On the computer that runs Axoltek (normal PowerShell): replace THUMBPRINT with the thumbprint you wrote down
Remove-Item Cert:\CurrentUser\Root\THUMBPRINT
Remove-Item "$env:USERPROFILE\Downloads\PC-NAME-winrm.cer"
```

<!-- section: step2-linux -->
## Étape 2 : informations de connexion pour les serveurs Linux

1. Saisissez le **Nom d'utilisateur sur les serveurs**.
2. Sous **Comment Axoltek doit-il se connecter ?**, choisissez une méthode :
   - **Utiliser mon agent SSH (recommandé).** Votre clé reste dans l'agent SSH. Choisissez la clé que l'agent doit
     utiliser.
   - **Utiliser un fichier de clé.** Choisissez une clé dans votre dossier .ssh. Seuls le nom de la clé et
     son empreinte sont affichés ; la clé privée n'est jamais lue par la page ni envoyée nulle part.
   - **Créer une clé d'analyse pour moi.** Voir la section suivante.
3. Appuyez sur **Actualiser les clés et l'état de l'agent** si vous venez d'ajouter une clé.
4. Testez un serveur avec **Tester sur un ordinateur**. Il faut pour cela que l'identité du serveur soit
   d'abord approuvée (étape 3).

![Étape 2 : choix de connexion Linux](../../../tools/axoltek/tutorial/img/fr/cred-step2-linux.png)

<!-- section: step2-create-key -->
## Créer une clé d'analyse

Si vous n'avez pas de clé, choisissez **Créer une clé d'analyse pour moi** et appuyez sur
**Créer la clé d'analyse**. Axoltek crée une nouvelle clé dans votre dossier .ssh. Il n'écrase jamais
une clé existante.

La page affiche ensuite :

- la **Clé publique (peut être partagée sans risque)** ;
- une **Ligne pour le fichier authorized_keys du serveur** prête à l'emploi. Cette ligne permet uniquement à la clé de se
  connecter depuis votre ordinateur, et bloque le transfert ainsi que les fonctions de terminal
  dont une analyse n'a pas besoin.

Appuyez sur **Copier** et envoyez la ligne à l'administrateur de votre serveur. Il l'ajoute,
sur une seule ligne, au fichier `.ssh/authorized_keys` du dossier personnel du compte d'analyse sur
chaque serveur. Lorsqu'il vous le confirme, revenez et appuyez sur **Tester sur un ordinateur**.

Cette clé d'analyse n'a pas de phrase secrète : toute personne capable de lire votre dossier
utilisateur pourrait donc s'en servir. Gardez votre ordinateur verrouillé et supprimez la clé à la
fin de l'évaluation.

![Création d'une clé d'analyse, avec la ligne destinée à l'administrateur du serveur](../../../tools/axoltek/tutorial/img/fr/cred-step2-create-key.png)

<!-- section: step3-identity -->
## Étape 3 : confirmer l'identité de vos serveurs

Cette étape garantit qu'Axoltek communique avec votre vrai serveur et non avec un imposteur.

1. Appuyez sur **Vérifier les serveurs**. Laissez le champ d'adresse vide pour utiliser les serveurs
   trouvés lors de la découverte.
2. Le tableau affiche chaque serveur, son **Empreinte d'identité** et un **État** :
   - **Nouveau** : vu pour la première fois ;
   - **Déjà de confiance** : vous l'avez déjà approuvé ;
   - **MODIFIÉ** : l'identité diffère de celle que vous avez approuvée (voir
     ci-dessous).
3. Si possible, demandez à votre administrateur d'exécuter cette commande sur le serveur et de
   comparer l'empreinte :

   ```
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
   ```

4. Cochez **Confiance** pour chaque serveur que vous reconnaissez, ou appuyez sur
   **Faire confiance à tous les nouveaux serveurs** et confirmez.
5. Appuyez sur **Enregistrer les serveurs de confiance**.

Les serveurs que vous n'approuvez pas sont ignorés, et le rapport le signale.

![Étape 3 : le tableau d'identité des serveurs](../../../tools/axoltek/tutorial/img/fr/cred-step3-hostkeys.png)

<!-- section: identity-changed -->
## Si l'identité d'un serveur a changé (MODIFIÉ)

Un serveur **MODIFIÉ** est bloqué. Axoltek ne s'y connecte pas. Une identité
modifiée peut signifier que le serveur a été reconstruit, ou que quelqu'un se fait passer pour
votre serveur.

Demandez d'abord à votre administrateur. Uniquement s'il confirme que le serveur a été reconstruit
ou que ses clés ont été renouvelées, appuyez sur **Remplacer l'identité de confiance** et confirmez. Le
remplacement est consigné dans le journal des preuves.

![Un serveur dont l'identité a changé, avec le bouton de remplacement de l'identité approuvée](../../../tools/axoltek/tutorial/img/fr/cred-step3-changed.png)

<!-- section: step4-admin -->
## Étape 4 : contrôles administrateur (facultatif)

Certains paramètres, comme les règles du pare-feu et les paramètres SSH effectivement appliqués, ne
peuvent être lus qu'avec des droits d'administrateur. Cette étape est **désactivée par défaut**, et
la laisser désactivée ne présente aucun risque : ces paramètres apparaissent comme « non évalués »
dans le rapport.

Si vous activez **Autoriser ces commandes administrateur en lecture seule (sudo)**, Axoltek demande à sudo d'exécuter uniquement les cinq
commandes en lecture seule indiquées sur la page, et rien d'autre. Votre administrateur doit d'abord
les autoriser : appuyez sur **Copier** à côté de la ligne destinée à votre administrateur,
et envoyez-la-lui. Elle autorise exactement ces commandes et rien de plus.

![Étape 4 : les contrôles administrateur facultatifs et leur liste de commandes](../../../tools/axoltek/tutorial/img/fr/cred-step4-sudo.png)

<!-- section: step5-review -->
## Étape 5 : vérifier et lancer

Le récapitulatif indique à quels ordinateurs Axoltek va se connecter, comment, et pendant combien
de temps l'autorisation est valable. Il affiche aussi **Données de vulnérabilité sur cet ordinateur** : l'ancienneté des
listes publiques de correctifs de sécurité. Si elles sont absentes ou anciennes, appuyez sur
**Télécharger les dernières données de vulnérabilité**. Voir [Données de vulnérabilité](vulnerability-content.md).

Lorsque tout vous semble correct, appuyez sur **Lancer l'évaluation** et confirmez. Les informations de connexion ne
sont utilisées que pour cette exécution et ne sont jamais enregistrées.

![Étape 5 : le récapitulatif, avec l'état des données de vulnérabilité](../../../tools/axoltek/tutorial/img/fr/cred-step5-review.png)

<!-- section: results -->
## Après l'exécution : résultats des contrôles authentifiés

Le panneau **Résultats des contrôles authentifiés** présente chaque ordinateur, la façon dont Axoltek s'y est
connecté, le résultat et **Que faire** lorsque la connexion n'a pas fonctionné. Par
exemple :

- « ...n'a pas pu être joint... » : vérifiez que l'ordinateur est allumé et que la connexion (WinRM
  pour Windows, SSH pour Linux) est autorisée par son pare-feu.
- « ...n'a pas accepté le nom ou le mot de passe du compte d'analyse » (Windows) ou « Le serveur
  n'a pas accepté la clé » (Linux) : vérifiez le nom du compte et le mot de passe, ou demandez à
  votre administrateur d'ajouter la clé publique.
- « L'identité de ce serveur n'a pas encore été approuvée... » : approuvez le serveur à l'étape 3,
  puis relancez.

**Revérifier avec les dernières données de vulnérabilité** compare les résultats enregistrés avec des données de vulnérabilité plus
récentes sans contacter aucun ordinateur. La page [Dépannage](troubleshooting.md) présente tous les
messages.

![Le panneau des résultats des contrôles authentifiés](../../../tools/axoltek/tutorial/img/fr/cred-results.png)

Pour les ordinateurs Windows hors domaine, vous pouvez aussi voir :

- « ...ne fait pas confiance au certificat... » : faites confiance au certificat de cet ordinateur comme décrit à l'étape 2, puis testez de nouveau.
- « ...n'indique pas l'adresse utilisée... » : tapez l'adresse indiquée par le certificat, ou demandez au propriétaire un nouveau certificat qui la contient.
- « L'ordinateur a refusé la connexion (accès refusé)... » : vérifiez le nom du compte et le mot de passe, et que le compte fait partie du groupe Utilisateurs de gestion à distance ; n'utilisez pas de compte administrateur local.

<!-- section: privacy -->
## Ce qui est conservé, et ce qui ne l'est pas

- **Conservé** dans le dossier de la mission : la liste des logiciels et des mises à jour installés,
  les paramètres lus, les identités de serveurs approuvées et un journal de toutes les commandes
  exécutées par Axoltek.
- **Jamais conservé :** les mots de passe et les clés privées. Ils ne sont jamais écrits sur le
  disque, dans les journaux ou dans les rapports, et ne sont jamais envoyés à un service d'IA.

Dans certains pays, la liste des logiciels peut constituer une donnée personnelle (par exemple sur
l'ordinateur d'un membre du personnel). Traitez le dossier de la mission comme confidentiel.

<!-- section: turn-off -->
## Désactiver la fonction

Décochez les types d'ordinateurs à l'étape 1 (la modification est enregistrée aussitôt). L'exécution
suivante vérifie tous les ordinateurs uniquement de l'extérieur. Demandez à votre administrateur de
supprimer le compte ou la clé d'analyse des serveurs à la fin de l'évaluation.
