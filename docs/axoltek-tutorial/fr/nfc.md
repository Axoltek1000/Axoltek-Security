<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Cartes et badges NFC (13,56 MHz)

[Retour au sommaire du guide](index.md)

Langues: [English](../en/nfc.md) · [Español](../es/nfc.md) · [Français](../fr/nfc.md) · [Deutsch](../de/nfc.md) · [Italiano](../it/nfc.md) · [Português](../pt/nfc.md) · [日本語](../ja/nfc.md) · [한국어](../ko/nfc.md) · [简体中文](../zh-Hans/nfc.md) · [繁體中文](../zh-Hant/nfc.md)

Le menu 3 lit les cartes d'accès, cartes de transport et badges posés contre le dos de l'appareil, et indique s'ils sont faciles à cloner.

<!-- feature: nfc-capture -->
## Capturer un badge NFC

**Où le trouver:** `3. [NF] NFC 13.56M` > `1. Capture NFC Badge`

<!-- section: what -->
### Ce que ça fait

Recherche une carte 13,56 MHz pendant 15 secondes au maximum, lit son identifiant et son type (MIFARE Classic, DESFire EV1/EV2/EV3, NTAG...) et l'enregistre (8 emplacements) avec un verdict de sécurité. Il s'arrête dès qu'une carte est lue ; tourner la molette ajoute +15 s. Le lecteur ne fonctionne qu'avec les cartes et tags 13,56 MHz (MIFARE, DESFire, NTAG, ISO 14443), pas avec les cartes de proximité ou porte-clés 125 kHz.

<!-- section: when -->
### Quand l'utiliser

Pour vérifier la sécurité de votre propre carte d'accès ou de transport.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Il ne fait que lire. Ne lisez que vos propres cartes. Ne copiez jamais un badge professionnel. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 3. NFC, mettez 1. Capture NFC Badge en surbrillance et pressez la molette.
2. Posez la carte à plat contre le dos de l'appareil. Si rien n'est trouvé, déplacez-la lentement sur le dos et les bords.
3. Lisez la carte qui s'affiche ; pressez la molette ou OK.

![Capturer un badge NFC: l'élément de menu, en surbrillance](../images/nfc-capture-menu.png)

![Capturer un badge NFC: l'écran d'exécution pendant le travail](../images/nfc-capture-run.png)

<!-- section: result -->
### Ce que signifie le résultat

L'UID et le type s'affichent. Dans la liste des analyses de la GUI : CLONEABLE ou DEFAULT-KEYS est High (la carte peut être copiée), une MIFARE Classic sans clé d'usine est Medium et une DESFire EV2/EV3 est HARDENED (Low). « PN532 not detected » est un défaut du lecteur, pas un résultat vide. « NOTHING FOUND » après les 15 s complètes n'est pas un défaut : aucune carte 13,56 MHz n'était à portée. La carte explique pourquoi : « Only 13.56MHz cards; 125kHz fobs can't be read. Try slowly over the back and edges. » (cartes 13,56 MHz seulement ; les badges 125 kHz ne peuvent pas être lus ; passez lentement sur le dos et les bords). Beaucoup de badges d'immeuble et d'anciennes cartes de proximité fonctionnent en 125 kHz, que ce matériel ne peut pas lire du tout ; vérifiez le type de carte avec le lecteur NFC d'un téléphone. Sur les captures d'écran, l'identifiant de la carte (UID) est masqué.

<!-- section: next -->
### Que faire ensuite

Lancez ensuite 2. MIFARE Key Audit. Pour un résultat High, prévoyez un passage aux cartes DESFire EV2/EV3.

<!-- feature: nfc-keyaudit -->
## Audit des clés MIFARE

**Où le trouver:** `3. [NF] NFC 13.56M` > `2. MIFARE Key Audit`

<!-- section: what -->
### Ce que ça fait

Essaie les clés d'usine connues sur la dernière carte capturée.

<!-- section: when -->
### Quand l'utiliser

Après avoir capturé une carte MIFARE Classic.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Il ne fait que lire, sur votre propre carte. La clé n'est jamais envoyée au PC ni mise dans un rapport. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Capturez d'abord la carte (1. Capture NFC Badge).
2. Ouvrez 3. NFC, mettez 2. MIFARE Key Audit en surbrillance et pressez la molette.
3. Gardez la carte au dos de l'appareil jusqu'à l'apparition de la carte de résultat. Tournez la molette pour +15 s si vous avez besoin de plus de temps.

![Audit des clés MIFARE: l'élément de menu, en surbrillance](../images/nfc-keyaudit-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

« MIFARE KEY VULNERABLE! » en rouge signifie que la carte utilise encore une clé d'usine et peut être lue et copiée. « Default Keys Rejected » est un bon résultat. STOPPED ou un défaut du lecteur ne donnent aucun verdict.

La carte de refus affiche maintenant « KeyA sector-0 only: 4/4 rejected ». Seule la clé A du secteur 0 a été essayée avec 4 clés d'usine : cela ne prouve pas que tous les secteurs sont sûrs.

<!-- section: next -->
### Que faire ensuite

Demandez au fournisseur des cartes de changer les clés ou passez à DESFire EV2/EV3.

<!-- feature: nfc-saved -->
## Badges enregistrés : émuler ou cloner

**Où le trouver:** `3. [NF] NFC 13.56M` > `3. Saved Tags / Play`

<!-- section: what -->
### Ce que ça fait

Liste les cartes capturées. En choisir une fait passer l'appareil pour cette carte pendant 4 secondes ; la ligne après la liste écrit la première carte enregistrée sur une carte vierge.

<!-- section: when -->
### Quand l'utiliser

Pour tester, sur votre propre lecteur, s'il accepte un identifiant de carte copié.

<!-- section: safe -->
### Est-ce sûr et légal ?

> **ÉMET.** Il agit sur un autre équipement (émulation et écriture de carte). Utilisez-le uniquement avec votre propre lecteur et vos cartes. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 3. NFC, mettez 3. Saved Tags / Play en surbrillance et pressez la molette.
2. Tournez jusqu'à un badge enregistré et pressez la molette, puis présentez le dos de l'appareil à votre lecteur dans les 4 secondes.
3. Pour cloner, choisissez la ligne qui suit les badges et posez une carte vierge ou « magique » au dos.
4. Choisissez la dernière ligne pour quitter. Attention : [Clear Saved NFC Tags] supprime tous les tags enregistrés d'un coup, sans confirmation.

![Badges enregistrés : émuler ou cloner: l'élément de menu, en surbrillance](../images/nfc-saved-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

« NFC READER POLLED! » signifie que le lecteur a dialogué avec l'appareil. Si votre porte ou votre lecteur l'a accepté, le système ne se fie qu'à l'identifiant de la carte. « NFC TAGS CLEARED » signifie que la ligne Clear a vidé la liste.

<!-- section: next -->
### Que faire ensuite

Notez un constat High et prévoyez des cartes plus sûres (DESFire EV2/EV3) et de meilleurs réglages du lecteur.

<!-- feature: nfc-reset -->
## Réinitialiser le bus PN532

**Où le trouver:** `3. [NF] NFC 13.56M` > `4. Reset PN532 Bus`

<!-- section: what -->
### Ce que ça fait

Redémarre la liaison avec le lecteur NFC et la jauge de batterie.

<!-- section: when -->
### Quand l'utiliser

Quand les lectures NFC indiquent que le lecteur manque ou échouent sans cesse.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Il ne fait que redémarrer la liaison. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 3. NFC, mettez 4. Reset PN532 Bus en surbrillance et pressez la molette.
2. Lisez la carte et pressez la molette.

![Réinitialiser le bus PN532: l'élément de menu, en surbrillance](../images/nfc-reset-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

« PN532 (0x24): ONLINE » signifie que le lecteur est revenu. STANDBY signifie qu'il ne répond toujours pas.

<!-- section: next -->
### Que faire ensuite

S'il reste sur STANDBY, remettez le module en place et lancez Settings > 16. Hardware Self-Test.

---

Ce guide fait partie d'Axoltek et est publié sous licence Apache-2.0, comme le reste de la documentation (voir REUSE.toml). Les captures d'écran proviennent d'un appareil réel en mode confidentialité, si bien que les adresses, les noms de réseau et les codes sont masqués, et elles sont communes à toutes les langues.
