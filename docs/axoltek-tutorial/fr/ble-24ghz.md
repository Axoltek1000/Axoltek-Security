<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Bluetooth (BLE) et 2,4 GHz

[Retour au sommaire du guide](index.md)

Langues: [English](../en/ble-24ghz.md) · [Español](../es/ble-24ghz.md) · [Français](../fr/ble-24ghz.md) · [Deutsch](../de/ble-24ghz.md) · [Italiano](../it/ble-24ghz.md) · [Português](../pt/ble-24ghz.md) · [日本語](../ja/ble-24ghz.md) · [한국어](../ko/ble-24ghz.md) · [简体中文](../zh-Hans/ble-24ghz.md) · [繁體中文](../zh-Hant/ble-24ghz.md)

Le menu 4 liste les appareils Bluetooth Low Energy proches, recherche les traceurs et contrôle les dongles de clavier sans fil. Les éléments Bluetooth redémarrent d'abord l'appareil en mode Bluetooth (voir [Mode Bluetooth](getting-started.md)).

<!-- feature: ble-scan -->
## Balayage des appareils BLE

**Où le trouver:** `4. [BL] BLE & 2.4G` > `1. BLE Device Scan`

<!-- section: what -->
### Ce que ça fait

Recherche des appareils Bluetooth Low Energy pendant 15 secondes et indique leur nombre, les traceurs, les possibles skimmers de carte et l'appareil le plus fort.

<!-- section: when -->
### Quand l'utiliser

Pour voir quels appareils Bluetooth sont autour, par exemple dans une salle de réunion.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Il ne fait qu'écouter, mais les noms et adresses des appareils peuvent être des données personnelles. Ne gardez que le nécessaire. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 4. BLE & 2.4G, mettez 1. BLE Device Scan en surbrillance et pressez la molette.
2. L'écran affiche « Restarting into Bluetooth mode (~10 s) » et l'appareil redémarre. L'en-tête affiche ensuite BT MODE et le scan se lance tout seul pendant 15 s (tournez pour +15 s, BACK pour arrêter). Les résultats survivent au redémarrage et arrivent dans la GUI.
3. Lisez la carte.

![Balayage des appareils BLE: l'élément de menu, en surbrillance](../images/ble-scan-menu.png)

![Balayage des appareils BLE: l'écran d'exécution pendant le travail](../images/ble-scan-run.png)

<!-- section: result -->
### Ce que signifie le résultat

« BLE devices: N ». Les traceurs affichés en orange méritent un coup d'œil. Sur les captures d'écran, les noms des appareils Bluetooth sont masqués. « No BLE advertisers » signifie que la radio fonctionnait et qu'il n'y avait rien à proximité. « The BLE radio did not start » est un défaut.

<!-- section: next -->
### Que faire ensuite

Utilisez 2. Tracker/Skimmer pour vous concentrer sur les traceurs. Pour quitter le mode Bluetooth : appuyez sur BACK dans ce menu, laissez l'appareil inactif 5 minutes ou choisissez n'importe quel élément Wi-Fi ou vocal ; l'appareil redémarre alors en mode normal.

<!-- feature: ble-tracker -->
## Recherche de traceurs et de skimmers

**Où le trouver:** `4. [BL] BLE & 2.4G` > `2. Tracker/Skimmer`

<!-- section: what -->
### Ce que ça fait

Un balayage Bluetooth de 30 secondes (en mode Bluetooth), centré sur les types de traceurs connus (comme les balises de type AirTag) et les appareils qui ressemblent à des skimmers.

<!-- section: when -->
### Quand l'utiliser

Si vous pensez être suivi ou qu'un terminal de paiement a été trafiqué.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Il ne fait qu'écouter. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 4. BLE & 2.4G, mettez 2. Tracker/Skimmer en surbrillance et pressez la molette.
2. Après le redémarrage en mode Bluetooth, déplacez-vous lentement pendant les 30 s ; tournez pour +30 s.
3. Lisez la carte.

![Recherche de traceurs et de skimmers: l'élément de menu, en surbrillance](../images/ble-tracker-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

« Trackers: » indique le type de traceur trouvé. Un signal fort qui vous suit partout est le signe d'alerte.

<!-- section: next -->
### Que faire ensuite

Fouillez votre sac et votre voiture ; pour un skimmer, prévenez le propriétaire du terminal. Pour quitter le mode Bluetooth : appuyez sur BACK dans ce menu, laissez l'appareil inactif 5 minutes ou choisissez n'importe quel élément Wi-Fi ou vocal ; l'appareil redémarre alors en mode normal.

<!-- feature: ble-mousejack -->
## Contrôle MouseJack nRF24

**Où le trouver:** `4. [BL] BLE & 2.4G` > `3. nRF24 MouseJack`

<!-- section: what -->
### Ce que ça fait

Balaie les canaux 2,4 GHz utilisés par de nombreux claviers et souris sans fil pour trouver des dongles qui pourraient accepter des frappes injectées.

<!-- section: when -->
### Quand l'utiliser

Pour vérifier vos propres claviers et souris sans fil.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Il ne fait que recevoir. Ne testez que vos propres claviers et souris. Cette partie nécessite le module nRF24 optionnel. Il n'a pas besoin du mode Bluetooth. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 4. BLE & 2.4G, mettez 3. nRF24 MouseJack en surbrillance et pressez la molette.
2. Utilisez le clavier ou la souris à proximité pendant le balayage.
3. Lisez la carte.

![Contrôle MouseJack nRF24: l'élément de menu, en surbrillance](../images/ble-mousejack-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

« RISK: HID Dongle Candidate! » signifie qu'un dongle peut-être vulnérable a été vu. ERROR avec « may not be fitted » signifie que cette carte n'a pas de module nRF24 : pas de verdict.

<!-- section: next -->
### Que faire ensuite

Mettez à jour le micrologiciel du dongle (par exemple Logitech Unifying) ou remplacez-le par un modèle Bluetooth.

<!-- feature: ble-badble -->
## Contrôle BadBLE HID

**Où le trouver:** `4. [BL] BLE & 2.4G` > `4. BadBLE HID Test`

<!-- section: what -->
### Ce que ça fait

Recherche pendant 20 s (tournez pour +10 s) les claviers Bluetooth et autres périphériques d'entrée à proximité avec lesquels un ordinateur pourrait s'appairer.

<!-- section: when -->
### Quand l'utiliser

Pour vérifier que vos ordinateurs ne s'appairent pas avec des claviers Bluetooth inconnus.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Sur ce micrologiciel, il ne fait que balayer. La GUI demande quand même une confirmation saisie, car il appartient à la famille des tests de frappe. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 4. BLE & 2.4G, mettez 4. BadBLE HID Test en surbrillance et pressez la molette. L'appareil redémarre en mode Bluetooth et revient sur cette ligne avec « BT MODE READY / Not started automatically. / Press the wheel on it » : le test ne démarre jamais tout seul, pressez donc à nouveau la molette pour le lancer.
2. Lisez la carte.

![Contrôle BadBLE HID: l'élément de menu, en surbrillance](../images/ble-badble-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

« WARN: Open BLE HID in range » signifie qu'un périphérique d'entrée Bluetooth s'annonce à proximité. « PASS: No Rogue BLE HID Found » est un bon résultat.

<!-- section: next -->
### Que faire ensuite

Assurez-vous que vos ordinateurs n'appairent un appareil Bluetooth qu'après l'accord d'un utilisateur. Pour quitter le mode Bluetooth : appuyez sur BACK dans ce menu, laissez l'appareil inactif 5 minutes ou choisissez n'importe quel élément Wi-Fi ou vocal ; l'appareil redémarre alors en mode normal.

---

Ce guide fait partie d'Axoltek et est publié sous licence Apache-2.0, comme le reste de la documentation (voir REUSE.toml). Les captures d'écran proviennent d'un appareil réel en mode confidentialité, si bien que les adresses, les noms de réseau et les codes sont masqués, et elles sont communes à toutes les langues.
