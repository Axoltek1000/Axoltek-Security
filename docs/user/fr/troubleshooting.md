<!-- translation: lang=fr source=docs/user/en/troubleshooting.md source-sha256=d727dd9d2bce status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Dépannage

[Retour au sommaire du guide](index.md)

Repérez le problème que vous rencontrez, puis suivez les étapes. Si une carte affiche un message que
vous ne comprenez pas, appuyez d'abord sur son bouton **(i)**.

<!-- section: gui-wont-open -->
## La fenêtre ne s'ouvre pas

1. Vérifiez que Python est installé : voir le [guide d'installation](install.md).
2. Relancez `easy-gui.bat` (Windows) ou `./easy-gui.sh` (macOS et Linux) et lisez le message dans
   la fenêtre de console qui s'ouvre en même temps.
3. Si le navigateur affiche une page verrouillée, le lien de connexion a déjà été utilisé ou date de
   plus de 5 minutes. Appuyez sur Entrée dans la fenêtre de console et ouvrez le nouveau lien
   qu'elle affiche.
4. Si Windows indique que l'exécution de scripts est désactivée, suivez la remarque sur les
   autorisations des scripts dans le guide d'installation.
5. Si la console indique qu'Axoltek est déjà en cours d'exécution pour ce dossier, utilisez la
   fenêtre déjà ouverte au lieu de démarrer une seconde instance.

### Avancé : en ligne de commande <!-- advanced -->

Pour voir quels programmes auxiliaires manquent, exécutez ceci depuis le dossier Axoltek :

```powershell
tools\check-prereqs.ps1
```

<!-- section: cloud-synced -->
## « Le dossier de la mission est synchronisé dans le cloud »

Votre dossier de résultats se trouve dans un dossier qu'un service de cloud tel que OneDrive copie
sur Internet. Les résultats décrivent votre réseau : Axoltek s'arrête donc avant l'exécution.
Appuyez sur **Utiliser un dossier local (recommandé)**. N'utilisez **Avancé : passer outre avec une justification** que si votre
organisation a approuvé le stockage des résultats dans ce service de cloud.

<!-- section: stop-flag -->
## Une exécution ne démarre pas : indicateur STOP présent

Après un **Arrêt d'urgence**, un indicateur STOP bloque les nouvelles exécutions. Assurez-vous que
l'exécution précédente est réellement terminée, puis appuyez sur **Effacer l'indicateur STOP** dans la
carte **01 · Périmètre & mission**.

<!-- section: not-authorized -->
## Une exécution ne démarre pas : le périmètre n'est pas autorisé

Renseignez les noms de l'organisation et de l'approbateur dans **01 · Périmètre & mission**, cochez la case
de confirmation et appuyez sur **Appliquer l'autorisation**. Si l'**Assistant de configuration** s'ouvre à la
place, acceptez d'abord les règles d'utilisation acceptable.

<!-- section: tools-missing -->
## Un outil est manquant

Le journal d'exécution ou la carte **Vérification préalable de l'environnement audité** indique qu'un programme tel que nmap ou
nuclei est manquant. Ouvrez la carte **Outils de sécurité** et appuyez sur **Installer** à
côté de celui-ci, si ce bouton est affiché. Chaque outil dispose d'un bouton (i) avec les étapes
manuelles pour votre système d'exploitation.

<!-- section: cred-tier -->
## Les contrôles authentifiés indiquent « Disponible au Tier 2 »

Choisissez le **Tier 2** dans **02 · Niveau d'exécution & gouvernance**. Les contrôles authentifiés ne sont pas
disponibles au Tier 1.

<!-- section: cred-permission -->
## « Veuillez d'abord corriger ces points » lors de l'enregistrement de l'autorisation

La page indique chaque élément manquant, par exemple le nom de la personne qui a donné
l'autorisation, les dates, la référence du document signé ou au moins une adresse couverte.
Complétez-les et appuyez de nouveau sur **Enregistrer l'autorisation**. La date de fin doit être postérieure
à la date de début.

<!-- section: windows-signin -->
## Un ordinateur Windows n'a pas pu être vérifié

Le panneau **Résultats des contrôles authentifiés** affiche un message pour chaque ordinateur et ce qu'il faut faire.
Repérez le début du message :

- « L'ordinateur n'a pas pu être joint via la gestion à distance de Windows (WinRM)... » : vérifiez
  que l'ordinateur est allumé, que la gestion à distance de Windows est activée (votre
  administrateur peut l'activer au moyen d'une stratégie de groupe) et que son pare-feu l'autorise.
- « L'ordinateur n'a pas accepté le nom ou le mot de passe du compte d'analyse » : vérifiez le nom
  et le mot de passe du compte de service. Le compte doit disposer des droits d'administrateur local
  sur cet ordinateur.
- « La méthode de connexion n'est pas autorisée... » : choisissez HTTPS, Kerberos ou Negotiate
  comme **Méthode de connexion** Windows dans l'enregistrement de l'autorisation (voir l'étape 1 du
  guide des contrôles authentifiés). Axoltek n'utilise jamais de connexions non chiffrées.
- « Windows a refusé la connexion, car cet ordinateur devrait d'abord être ajouté à sa liste
  d'hôtes de confiance... » : choisissez la **Méthode de connexion** HTTPS ou Kerberos dans
  l'enregistrement de l'autorisation. Axoltek ne modifie jamais la liste des hôtes de confiance de
  Windows.
- « PowerShell est introuvable sur cet ordinateur d'analyse... » : installez PowerShell 7 sur
  l'ordinateur qui exécute Axoltek, puis réessayez. Windows inclut normalement déjà Windows
  PowerShell ; sous Windows, cela signifie donc généralement qu'il a été supprimé ou bloqué.
- « L'ordinateur a mis trop de temps à répondre... » : l'ordinateur est peut-être occupé.
  Réessayez plus tard, ou utilisez **Tester sur un ordinateur**.

<!-- section: linux-signin -->
## Un serveur Linux n'a pas pu être vérifié

Le panneau **Résultats des contrôles authentifiés** affiche un message pour chaque serveur. Repérez le début du
message :

- « Le serveur n'a pas pu être joint sur le port SSH » : vérifiez que le serveur est allumé et que
  SSH (port 22) est ouvert pour votre ordinateur.
- « Le serveur n'a pas accepté la clé... » : demandez à votre administrateur d'ajouter la clé
  publique de l'étape 2 au fichier `authorized_keys` du compte d'analyse, et vérifiez le nom
  d'utilisateur.
- Si vous avez choisi l'agent SSH, vérifiez que la clé y a bien été ajoutée :

  ```
  ssh-add -l
  ```

- « Le client OpenSSH est absent de cet ordinateur » : installez le client OpenSSH sur votre
  ordinateur (Windows : Paramètres, Système, Fonctionnalités facultatives).
- « L'identité de ce serveur n'a pas encore été approuvée... » : approuvez le serveur à l'étape 3
  des contrôles authentifiés, puis relancez.
- « Le serveur a mis trop de temps à répondre » : le serveur est peut-être occupé ou lent.
  Réessayez plus tard.

<!-- section: identity-changed -->
## L'identité d'un serveur a changé (MODIFIÉ)

Ne remplacez pas l'identité, sauf si votre administrateur confirme que le serveur a été reconstruit
ou que ses clés ont été renouvelées. Une identité modifiée peut aussi signifier que quelqu'un se
fait passer pour votre serveur. Lorsque votre administrateur le confirme, utilisez
**Remplacer l'identité de confiance** à l'étape 3.

<!-- section: sudo -->
## Les contrôles administrateur affichent « non évalué »

C'est normal lorsque les contrôles administrateur de l'étape 4 sont désactivés. S'ils sont activés
et échouent tout de même, demandez à votre administrateur d'ajouter exactement la ligne affichée à
l'étape 4, ou désactivez les contrôles administrateur.

<!-- section: vulndata -->
## Les données de vulnérabilité sont absentes ou obsolètes

Appuyez sur **Télécharger les dernières données de vulnérabilité** à l'étape 5 des contrôles authentifiés. Si le
téléchargement échoue, vérifiez votre connexion Internet, ou demandez à votre administrateur
informatique d'autoriser les sources de téléchargement indiquées dans le
[guide d'installation](install.md). Tant que les données ne sont pas téléchargées, les mises à jour
manquantes ne peuvent pas être confirmées, et le rapport le signale.

<!-- section: frameworks-empty -->
## La liste des référentiels est vide

Appuyez sur **Recharger la liste** dans **Référentiels dans le rapport**. Si elle reste vide, redémarrez la fenêtre
Axoltek.

<!-- section: pack -->
## Le dossier de preuves ne peut pas être généré

- Lancez d'abord une évaluation. Le dossier est généré à partir d'un rapport existant.
- Si vous avez coché **Signer le dossier avec ma clé d'opérateur**, vérifiez la phrase secrète.
- Le dossier est écrit dans le dossier `report` de la mission. Vérifiez qu'il y a suffisamment
  d'espace disque libre.

<!-- section: language -->
## Une partie du texte est encore en anglais

Les traductions sont des traductions automatiques qui attendent une relecture par des locuteurs
natifs, et les nouvelles fonctions peuvent afficher du texte en anglais jusqu'à ce que leur
traduction soit ajoutée. Les détails des constats dans les rapports (titres, descriptions et étapes
de correction) sont volontairement affichés en anglais, afin que chaque rapport et chaque version
par public utilisent la même formulation. C'est le texte anglais qui fait foi.

<!-- section: getting-help -->
## Obtenir plus d'aide

- Lisez le bouton (i) de la carte que vous utilisez.
- Le [démarrage rapide](quickstart.md) explique les mêmes étapes pour la ligne de commande.
- Pour signaler un problème de sécurité dans Axoltek lui-même, suivez la
  [politique de sécurité](../../../SECURITY.md).
