<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# BadUSB et outils USB

[Retour au sommaire du guide](index.md)

Langues: [English](../en/badusb-usb.md) · [Español](../es/badusb-usb.md) · [Français](../fr/badusb-usb.md) · [Deutsch](../de/badusb-usb.md) · [Italiano](../it/badusb-usb.md) · [Português](../pt/badusb-usb.md) · [日本語](../ja/badusb-usb.md) · [한국어](../ko/badusb-usb.md) · [简体中文](../zh-Hans/badusb-usb.md) · [繁體中文](../zh-Hant/badusb-usb.md)

Le menu 6 regroupe des listes de contrôle de sécurité USB et les outils pour partager la carte SD avec un ordinateur.

<!-- feature: usb-hidcards -->
## Fiches de contrôle de sécurité USB

**Où le trouver:** `6. [bU] BadUSB HID` > `1. Safe HID Verify`

<!-- section: what -->
### Ce que ça fait

Les éléments 1 à 4 (Safe HID Verify, Run DuckyScript, Check USB Lockout, Reset HID State) affichent une fiche sur les attaques par clavier USB : vérifiez que vos ordinateurs bloquent les claviers USB inconnus quand ils sont verrouillés. Sur ce micrologiciel, ils ne tapent rien.

<!-- section: when -->
### Quand l'utiliser

Lors de la révision des règles sur les périphériques USB.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Ils affichent seulement une fiche. La GUI demande une confirmation saisie car ils appartiennent à la famille des tests de frappe. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 6. BadUSB HID, mettez l'un des éléments 1 à 4 en surbrillance et pressez la molette.
2. Lisez la fiche et pressez la molette.

![Fiches de contrôle de sécurité USB: l'élément de menu, en surbrillance](../images/usb-hidcards-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

La fiche nomme le contrôle (par exemple « Win+R Lock-Screen Check ») et la règle à vérifier.

Le titre de la carte indique « GUIDANCE ONLY - not tested » : rien n'a été envoyé à un ordinateur, c'est donc une liste de contrôle, jamais une réussite.

<!-- section: next -->
### Que faire ensuite

Vérifiez la règle de contrôle des périphériques USB sur vos ordinateurs.

<!-- feature: usb-sddrive -->
## Lecteur SD par USB (session de test USB)

**Où le trouver:** `6. [bU] BadUSB HID` > `5. USB SD Drive`

<!-- section: what -->
### Ce que ça fait

Démarre une session de test USB : l'ordinateur voit la carte SD de l'appareil comme une clé USB (lecture seule ou lecture-écriture). Une carte MicroSD est nécessaire ; sans carte, la session ne peut pas démarrer (voir la ligne MicroSD de Settings > 16. Hardware Self-Test). La liaison USB de la GUI se coupe pendant la session et l'appareil redémarre ensuite.

<!-- section: when -->
### Quand l'utiliser

Pour copier des captures ou des journaux de la carte SD sans la GUI.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Cela change la connexion USB : il faut maintenir physiquement la molette 2 secondes, et ce n'est jamais lancé depuis le PC. En lecture-écriture, l'ordinateur peut modifier ou supprimer des fichiers. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 6. BadUSB HID, mettez 5. USB SD Drive en surbrillance et pressez la molette.
2. Tournez jusqu'à SD drive read-only (recommandé) et pressez la molette.
3. Maintenez la molette enfoncée 2 secondes pour confirmer (OK annule).
4. Copiez les fichiers, puis terminez la session sur l'appareil. Elle se termine seule après 15 minutes et l'appareil redémarre.

![Lecteur SD par USB (session de test USB): l'élément de menu, en surbrillance](../images/usb-sddrive-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

L'ordinateur affiche un nouveau lecteur. Après le redémarrage, l'appareil retrouve son port USB normal.

<!-- section: next -->
### Que faire ensuite

Reconnectez la GUI après le redémarrage.

<!-- feature: usb-info -->
## Mode et version USB

**Où le trouver:** `6. [bU] BadUSB HID` > `6. USB Mode / Build`

<!-- section: what -->
### Ce que ça fait

Explique quelle version du micrologiciel est en service (standard ou outils USB) et comment en changer.

<!-- section: when -->
### Quand l'utiliser

Quand l'appareil n'apparaît pas sur le PC comme prévu.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Simple information. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 6. BadUSB HID, mettez 6. USB Mode / Build en surbrillance et pressez la molette.
2. Tournez la molette pour faire défiler ; appuyez sur OK pour quitter.

![Mode et version USB: l'élément de menu, en surbrillance](../images/usb-info-menu.png)

![Mode et version USB: l'écran d'exécution pendant le travail](../images/usb-info-run.png)

<!-- section: result -->
### Ce que signifie le résultat

« USB MODE: DEFAULT BUILD » ou « TOOLS BUILD », avec les étapes de récupération.

<!-- section: next -->
### Que faire ensuite

Depuis la v2.9.5, si le PC ne voit pas l'appareil après que vous avez débranché puis rebranché le câble alors qu'il fonctionne sur batterie, la version par défaut peut se reconnecter d'elle-même au PC en quelques secondes (ce n'est pas encore confirmé sur le matériel). Si le PC ne voit toujours pas l'appareil, débranchez et rebranchez le câble, ou maintenez la molette en branchant le câble pour passer en mode de récupération.

---

Ce guide fait partie d'Axoltek et est publié sous licence Apache-2.0, comme le reste de la documentation (voir REUSE.toml). Les captures d'écran proviennent d'un appareil réel en mode confidentialité, si bien que les adresses, les noms de réseau et les codes sont masqués, et elles sont communes à toutes les langues.
