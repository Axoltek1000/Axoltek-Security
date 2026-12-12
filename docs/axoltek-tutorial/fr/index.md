<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Guide de l'appareil Axoltek

Langues: [English](../en/index.md) · [Español](../es/index.md) · [Français](../fr/index.md) · [Deutsch](../de/index.md) · [Italiano](../it/index.md) · [Português](../pt/index.md) · [日本語](../ja/index.md) · [한국어](../ko/index.md) · [简体中文](../zh-Hans/index.md) · [繁體中文](../zh-Hant/index.md)

Ce guide explique simplement chaque fonction de l'appareil portable Axoltek (un LilyGO T-Embed CC1101 Plus sous Axoltek OS). Chaque fonction est décrite en six parties identiques : ce qu'elle fait, quand l'utiliser, si elle est sûre et légale, les boutons exacts à presser, ce que signifie le résultat et que faire ensuite.

## Avant de commencer

- Ne testez que du matériel, des réseaux et des cartes qui vous appartiennent ou pour lesquels vous avez une autorisation écrite.
- Les fonctions marquées ÉMET envoient des signaux radio, infrarouges ou Wi-Fi, qui sont réglementés. La région d'émission est verrouillée sur la Nouvelle-Zélande par défaut : 315 et 868 MHz y sont refusés. Pour changer de région, il faut le câble USB, le nom de la région tapé dans la GUI et un appui sur la molette de l'appareil.
- Chaque émission est vérifiée selon le type d'appareil : les chauffages ne sont jamais qu'ÉTEINTS en dehors de leur propre page de télécommande ; les portails, portes de garage, alarmes, serrures et véhicules sont refusés. L'envoi sans vous devant l'appareil (envoi sans surveillance ou programmé) n'est pas prévu.
- Les télécommandes enregistrées, les badges NFC et les télécommandes maison sont conservés dans le stockage maison de l'appareil. Si l'appareil n'a pas l'heure réseau, réglez son horloge depuis la GUI (elle utilise l'horloge de votre PC).
- Commencez par [Prise en main](getting-started.md) : elle explique la molette, le bouton BACK et l'écran d'exécution utilisé par tous les balayages.
- Les éléments Bluetooth redémarrent l'appareil en mode Bluetooth (environ 10 s ; l'en-tête affiche BT MODE et le mot d'activation est désactivé). Vous en sortez avec BACK dans le menu BLE, après 5 minutes d'inactivité ou en choisissant un élément Wi-Fi ou vocal. Voir [Mode Bluetooth](getting-started.md).
- Si un balayage ne trouve rien ou indique « défaut radio », lancez Settings > 16. Hardware Self-Test.

## Pages

1. [Prise en main](getting-started.md): Boutons, molette, BACK, l'écran d'exécution, le mode Bluetooth et l'appairage avec la GUI.
2. [Wi-Fi et outils réseau](wifi-network.md): Balayages Wi-Fi, écoute du trafic, test de portail captif et outils réseau.
3. [Radio Sub-GHz (télécommandes)](sub-ghz.md): Télécommandes : capturer, distinguer code fixe et code tournant, rejouer, spectre.
4. [Cartes et badges NFC (13,56 MHz)](nfc.md): Cartes d'accès et badges : lire, vérifier les clés, émuler.
5. [Bluetooth (BLE) et 2,4 GHz](ble-24ghz.md): Appareils Bluetooth, traceurs et dongles de clavier 2,4 GHz.
6. [Infrarouge](infrared.md): Télécommandes de téléviseur, de projecteur et de la maison : capturer, rejouer, Find my code, apprendre vos propres télécommandes, importer des fichiers, extinction universelle.
7. [BadUSB et outils USB](badusb-usb.md): Fiches de contrôle USB, session de test USB et informations sur la version USB.
8. [Voix et audio](voice-audio.md): Commandes vocales, mot d'activation, sonomètre et conseils d'IA.
9. [Parcours guidé](field-walk.md): Un parcours de cinq points de contrôle sur un site.
10. [Réglages et autotest du matériel](settings-selftest.md): Wi-Fi, IA, appairage, horloge, son, affichage, réinitialisation et autotest du matériel.
11. [La cellule de crise (pour les personnes qui décident)](war-room.md) : pour les deux personnes qui approuvent, sans connaissances en informatique : avis sur le téléphone, lire une carte, approuver, refuser ou attendre, et annuler.

---

Ce guide fait partie d'Axoltek et est publié sous licence Apache-2.0, comme le reste de la documentation (voir REUSE.toml). Les captures d'écran proviennent d'un appareil réel en mode confidentialité, si bien que les adresses, les noms de réseau et les codes sont masqués, et elles sont communes à toutes les langues.

L'appareil portable Axoltek et son micrologiciel sont propriétaires et ne font pas partie de ce dépôt. Le micrologiciel n'est pas publié et n'est pas couvert par la Apache License 2.0.
