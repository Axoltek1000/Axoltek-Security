<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Prise en main

[Retour au sommaire du guide](index.md)

Langues: [English](../en/getting-started.md) · [Español](../es/getting-started.md) · [Français](../fr/getting-started.md) · [Deutsch](../de/getting-started.md) · [Italiano](../it/getting-started.md) · [Português](../pt/getting-started.md) · [日本語](../ja/getting-started.md) · [한국어](../ko/getting-started.md) · [简体中文](../zh-Hans/getting-started.md) · [繁體中文](../zh-Hant/getting-started.md)

Apprenez les commandes une fois : toutes les fonctions de l'appareil les utilisent de la même façon.

<!-- feature: start-controls -->
## Boutons, molette et BACK

<!-- section: what -->
### Ce que ça fait

L'appareil a une molette que l'on tourne et que l'on presse, et un bouton latéral séparé que les écrans appellent OK ou BACK. Tourner déplace la surbrillance, presser la molette ouvre ou lance l'élément en surbrillance, et BACK revient en arrière ou arrête.

Depuis le firmware v2.9.9, le bouton latéral est Retour (BACK) sur tous les écrans. BACK vous ramène toujours d'un pas en arrière et n'envoie, n'enregistre, ne supprime jamais rien et ne répond jamais YES ; une question de suppression commence toujours sur NO. Quand ce guide dit « appuyez sur OK pour revenir » ou « OK arrête », il s'agit de ce bouton latéral.

<!-- section: when -->
### Quand l'utiliser

Chaque fois que vous utilisez l'appareil sans le PC.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Se déplacer dans les menus ne lance jamais rien tout seul. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Dans le menu principal, tournez la molette pour mettre en surbrillance l'un des neuf modules (1. Wi-Fi à 9. Settings).
2. Pressez la molette pour ouvrir la liste du module. Le premier élément est en surbrillance.
3. Tournez la molette jusqu'à l'élément voulu et pressez-la pour le lancer.
4. Appuyez sur BACK pour fermer la liste, ou choisissez le dernier élément, [Back to Main].
5. Raccourci : appuyer sur OK dans le menu principal lance l'élément principal du module (Sub-GHz : 3. Capture Remote ; Settings : ouvre la liste).
6. Sur tout écran de fonction, maintenez la molette enfoncée environ une seconde pour le quitter.

![Boutons, molette et BACK: le menu principal](../images/start-controls-home.png)

<!-- section: result -->
### Ce que signifie le résultat

La ligne en surbrillance indique où vous êtes. Quand une fonction se termine, vous revenez à la liste d'où vous l'avez lancée.

<!-- section: next -->
### Que faire ensuite

Lisez la section suivante sur l'écran d'exécution, puis essayez Settings > 16. Hardware Self-Test.

<!-- feature: start-runscreen -->
## L'écran d'exécution (compte à rebours, arrêt, temps supplémentaire)

<!-- section: what -->
### Ce que ça fait

Chaque balayage, capture ou écoute ouvre le même écran d'exécution : le nom de la fonction, un compte à rebours comme « Listening 00:12/00:30 », une barre de progression, des lignes en direct et un pied de page. Le pied de page indique « BACK/Click=Stop Turn=+15s » (le temps que vous pouvez ajouter, qui dépend de l'élément) ou, quand la durée ne peut pas être prolongée, « BACK or Click = Stop ».

Chaque élément minuté affiche sa durée prévue. Les balayages (scan Wi-Fi, référence du réseau, Show LAN Devices, diagnostic réseau, autotest) peuvent se terminer avant la fin du temps ; cela compte comme terminé, pas comme arrêté. Les éléments de capture (capture IR, capture Sub-GHz, lecture NFC) s'arrêtent dès qu'ils ont capturé quelque chose. La GUI reste connectée pendant l'exécution et son bouton Stop fonctionne.

<!-- section: when -->
### Quand l'utiliser

Dès qu'une fonction dure plus d'un instant.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. L'écran d'exécution lui-même n'émet ni ne confirme jamais rien. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Lancez un balayage, par exemple Sub-GHz > 3. Capture Remote.
2. Suivez le compte à rebours. Tournez la molette d'un cran pour ajouter le temps indiqué dans le pied de page (par exemple « Turn=+15s »). Si le pied de page n'affiche pas « Turn= », la durée ne peut pas être prolongée.
3. Appuyez sur BACK ou sur la molette à tout moment pour arrêter. L'appareil s'arrête en une fraction de seconde.
4. Lisez la carte de fin et appuyez sur la molette ou sur OK pour continuer.

![L'écran d'exécution (compte à rebours, arrêt, temps supplémentaire): l'écran d'exécution pendant le travail](../images/start-runscreen-run.png)

<!-- section: result -->
### Ce que signifie le résultat

La carte de fin dit toujours l'une de quatre choses. DONE : quelque chose a été trouvé, ou un balayage s'est terminé plus tôt et est complet. NOTHING FOUND : la radio a écouté pendant (presque) toute la durée mais il n'y avait rien. ERROR : un composant manque ou ne fonctionne pas, avec la raison. STOPPED : vous l'avez arrêté plus tôt, le résultat est donc partiel.

<!-- section: next -->
### Que faire ensuite

Si vous obtenez ERROR, lancez Settings > 16. Hardware Self-Test. Si vous obtenez NOTHING FOUND, rapprochez-vous et réessayez, ou écoutez plus longtemps.

<!-- feature: start-btmode -->
## Mode Bluetooth

<!-- section: what -->
### Ce que ça fait

Le Bluetooth oblige l'appareil à redémarrer, car la voix et le Wi-Fi ne tiennent pas en mémoire à côté du Bluetooth. L'appareil redémarre en mode Bluetooth (environ 10 s), exécute l'élément Bluetooth et reste dans ce mode jusqu'à ce que vous en sortiez.

<!-- section: when -->
### Quand l'utiliser

Cela se fait tout seul quand vous choisissez 4. BLE & 2.4G > 1. BLE Device Scan, 2. Tracker/Skimmer ou 4. BadBLE HID Test, 7. Voice & Mic > 4. Pair BT Headset ou 9. Settings > 5. Pair BT Audio/Mic, ou quand la GUI lance la partie BLE de l'autotest.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Changer de mode n'est qu'un redémarrage ; rien n'est envoyé et rien ne démarre que vous n'ayez choisi. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Choisissez l'élément Bluetooth, par exemple 4. BLE & 2.4G > 1. BLE Device Scan.
2. L'écran affiche « Restarting into Bluetooth mode (~10 s) » et l'appareil redémarre.
3. L'en-tête affiche maintenant BT MODE et le scan démarre tout seul. BadBLE fait exception : il attend sur sa ligne avec « BT MODE READY / Not started automatically. / Press the wheel on it », et c'est vous qui pressez la molette.
4. Pour en sortir, appuyez sur BACK dans le menu BLE (ou choisissez-y [Back to Main]), laissez l'appareil inactif 5 minutes ou choisissez un élément Wi-Fi ou vocal. L'appareil redémarre en mode normal (environ 10 s).

![Mode Bluetooth : la carte de redémarrage](../images/start-btmode-restart.png)

![Mode Bluetooth : le menu BLE avec l'en-tête BT MODE](../images/start-btmode-header.png)

<!-- section: result -->
### Ce que signifie le résultat

Les résultats survivent au redémarrage et arrivent dans la GUI et le rapport. En mode Bluetooth, le mot d'activation et les commandes vocales sont désactivés, et le Wi-Fi peut être coupé : utilisez donc le câble USB pour la GUI. « BT MODE FAILED » signifie que le Bluetooth n'a pas démarré deux fois de suite et que l'appareil est revenu en mode normal.

<!-- section: next -->
### Que faire ensuite

Pour vérifier la radio Bluetooth elle-même, lancez Settings > 16. Hardware Self-Test pendant que l'appareil est en mode Bluetooth.

<!-- feature: start-pairing -->
## Appairer avec la GUI

**Où le trouver:** `9. [St] Settings/OS` > `4. GUI Pairing Code`

<!-- section: what -->
### Ce que ça fait

Relie la GUI de la plateforme Axoltek sur votre PC à l'appareil, pour que l'onglet Wireless puisse afficher les exécutions en direct, lancer des balayages et lire les résultats.

<!-- section: when -->
### Quand l'utiliser

La première fois que vous utilisez l'appareil avec un PC, ou après une réinitialisation d'usine.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Par câble USB, la GUI s'appaire sans code. Par Wi-Fi, il faut le code à 6 chiffres affiché sur l'appareil, et les mauvais codes sont bloqués. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Branchez l'appareil au PC avec un câble USB.
2. Dans la GUI, ouvrez l'onglet Wireless, choisissez le mode d'appairage Auto (ou USB Serial) et appuyez sur Verify & Pair.
3. Sans câble : connectez le PC au point d'accès Wi-Fi de l'appareil, Axoltek-Field-Pair, choisissez ce mode dans la GUI, puis sur l'appareil ouvrez 9. Settings > 4. GUI Pairing Code et saisissez le code à 6 chiffres dans la GUI.
4. Appuyez sur BACK sur l'appareil pour fermer l'écran du code.

![Appairer avec la GUI: l'élément de menu, en surbrillance](../images/start-pairing-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

La GUI indique que l'appareil est appairé et commence à afficher son écran et son état. Les modifications depuis la GUI, comme armer le piège réseau ou lancer des exécutions, nécessitent le câble USB.

Après un redémarrage vers ou depuis le mode Bluetooth, la GUI se réappaire toute seule par USB ; via le Wi-Fi, elle redemande le code.

Le mode confidentialité (privacy mode), activé depuis la GUI ou par le câble USB pour les captures d'écran, masque le code d'appairage, les adresses (192.168.x.x), les noms de réseau (WiFi-01), les adresses matérielles, les identifiants de cartes NFC, les noms Bluetooth et l'horloge. Il reste actif après un redémarrage en mode Bluetooth, mais pas après l'extinction de l'appareil.

<!-- section: next -->
### Que faire ensuite

Ouvrez la carte de la GUI « Exécutions en direct, autotest et analyse des captures » pour suivre les exécutions, et appuyez sur son bouton Guide de l'appareil pour ouvrir ce guide.

---

Ce guide fait partie d'Axoltek et est publié sous licence Apache-2.0, comme le reste de la documentation (voir REUSE.toml). Les captures d'écran proviennent d'un appareil réel en mode confidentialité, si bien que les adresses, les noms de réseau et les codes sont masqués, et elles sont communes à toutes les langues.
