<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Voix et audio

[Retour au sommaire du guide](index.md)

Langues: [English](../en/voice-audio.md) · [Español](../es/voice-audio.md) · [Français](../fr/voice-audio.md) · [Deutsch](../de/voice-audio.md) · [Italiano](../it/voice-audio.md) · [Português](../pt/voice-audio.md) · [日本語](../ja/voice-audio.md) · [한국어](../ko/voice-audio.md) · [简体中文](../zh-Hans/voice-audio.md) · [繁體中文](../zh-Hant/voice-audio.md)

Le menu 7 couvre le micro, le haut-parleur, les commandes vocales hors ligne et l'assistant d'IA.

<!-- feature: voice-ollama -->
## Demander à Ollama (conseil d'IA)

**Où le trouver:** `7. [Au] Voice & Mic` > `1. Ask Ollama Voice`

<!-- section: what -->
### Ce que ça fait

Envoie un court résumé des derniers balayages à votre serveur d'IA Ollama local et affiche un conseil de sécurité d'une ligne. Sans Wi-Fi ni Ollama, il affiche à la place un conseil intégré.

<!-- section: when -->
### Quand l'utiliser

Pour une piste rapide en langage simple après un balayage.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Seuls des décomptes (nombres) et des fréquences sont envoyés, et uniquement à l'adresse Ollama que vous avez définie. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Définissez d'abord le serveur : 9. Settings > 2. Set Ollama IP/Host, et connectez un Wi-Fi.
2. Ouvrez 7. Voice & Mic, mettez 1. Ask Ollama Voice en surbrillance et pressez la molette.
3. Attendez jusqu'à 60 s (cette durée ne peut pas être prolongée) et lisez la carte. La GUI reste réactive pendant ce temps.

![Demander à Ollama (conseil d'IA): l'élément de menu, en surbrillance](../images/voice-ollama-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

« OLLAMA AI RESPONSE » affiche le conseil de l'IA. « ON-DEVICE AI ADVISOR » signifie que le serveur n'a pas été joint et qu'un conseil intégré est affiché.

<!-- section: next -->
### Que faire ensuite

Prenez le conseil comme une piste ; vérifiez-le avec le rapport complet.

<!-- feature: voice-dbmeter -->
## Sonomètre (dB)

**Où le trouver:** `7. [Au] Voice & Mic` > `2. Acoustic dB Meter`

<!-- section: what -->
### Ce que ça fait

Mesure le niveau sonore pendant 30 secondes (tournez la molette pour +30 s) et affiche la moyenne, le minimum, le maximum et si de la voix a été entendue.

<!-- section: when -->
### Quand l'utiliser

Pour vérifier qu'une pièce est assez calme pour des conversations confidentielles, ou pour tester le micro.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Rien n'est enregistré ni envoyé ; seuls des niveaux sont mesurés. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 7. Voice & Mic, mettez 2. Acoustic dB Meter en surbrillance et pressez la molette.
2. Suivez le niveau en direct. Tournez pour +30 s ; BACK arrête.
3. Lisez la carte.

![Sonomètre (dB): l'élément de menu, en surbrillance](../images/voice-dbmeter-menu.png)

![Sonomètre (dB): l'écran d'exécution pendant le travail](../images/voice-dbmeter-run.png)

<!-- section: result -->
### Ce que signifie le résultat

« Average: N dB SPL » et « Voice / Conversation: ACTIVE » ou « Quiet Room ». « Mic returns silence » est un défaut du micro.

L'appareil affiche maintenant « Leq N dB(A) uncal. » avec Lmin et Lmax : une moyenne pondérée A de l'énergie sonore sur toute la mesure. Le micro n'est pas étalonné : comparez les mesures entre elles, pas avec un sonomètre.

<!-- section: next -->
### Que faire ensuite

Si les conversations s'entendent dans les zones publiques, ajoutez un masquage sonore ou déplacez les réunions.

<!-- feature: voice-fox -->
## Tonalité de chasse au signal (fox-hunt)

**Où le trouver:** `7. [Au] Voice & Mic` > `3. RF Fox-Hunt Tone`

<!-- section: what -->
### Ce que ça fait

Active une tonalité qui monte quand le signal Sub-GHz se renforce, pour vous guider vers un émetteur caché.

<!-- section: when -->
### Quand l'utiliser

Pour localiser un émetteur repéré dans la vue du spectre.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Il ne fait que recevoir sur la bande actuelle. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Réglez d'abord la bande (2. Sub-GHz > 1. Cycle Band).
2. Ouvrez 7. Voice & Mic, mettez 3. RF Fox-Hunt Tone en surbrillance et pressez la molette pour l'activer.
3. Déplacez-vous ; plus le son est aigu, plus vous êtes près.
4. Choisissez à nouveau l'élément pour le désactiver.

![Tonalité de chasse au signal (fox-hunt): l'élément de menu, en surbrillance](../images/voice-fox-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

« RF FOX-HUNT TONE: ON » avec la bande et le niveau de signal actuel.

<!-- section: next -->
### Que faire ensuite

Une fois trouvé, capturez le signal avec 2. Sub-GHz > 3. Capture Remote.

<!-- feature: voice-bt -->
## Appairer un casque Bluetooth

**Où le trouver:** `7. [Au] Voice & Mic` > `4. Pair BT Headset`

<!-- section: what -->
### Ce que ça fait

Recherche des appareils audio Bluetooth. La puce de l'appareil ne gère que le Bluetooth Low Energy, donc les casques classiques ne peuvent pas se connecter ; l'écran l'indique.

<!-- section: when -->
### Quand l'utiliser

Seulement pour confirmer cette limite.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 7. Voice & Mic, mettez 4. Pair BT Headset en surbrillance et pressez la molette.
2. Choisissez la ligne de recherche : l'appareil redémarre en mode Bluetooth (environ 10 s). Choisissez ensuite n'importe quelle ligne de casque et lisez le message.
3. Choisissez la dernière ligne pour quitter.

![Appairer un casque Bluetooth: l'élément de menu, en surbrillance](../images/voice-bt-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

« BT AUDIO UNAVAILABLE » : utilisez le haut-parleur intégré. Le message est le même en mode Bluetooth.

<!-- section: next -->
### Que faire ensuite

Quittez le mode Bluetooth avec BACK dans le menu BLE, après 5 minutes d'inactivité ou avec n'importe quel élément Wi-Fi ou vocal (par exemple 5. Voice Commands) ; l'appareil redémarre alors en mode normal.

<!-- feature: voice-commands -->
## Commandes vocales

**Où le trouver:** `7. [Au] Voice & Mic` > `5. Voice Commands`

<!-- section: what -->
### Ce que ça fait

Reconnaît sur l'appareil de courtes commandes en anglais, sans Internet : dites « Hi ESP », puis une commande comme « scan network », « battery status », « start canary » ou « volume up ». Une commande ouvre le même écran que le menu.

<!-- section: when -->
### Quand l'utiliser

Pour une utilisation mains libres sur le terrain.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. La parole est traitée sur l'appareil. Les commandes qui modifient quelque chose (canary on/off, volume) attendent que vous tourniez jusqu'à YES et pressiez la molette ; la voix n'émet jamais. En mode Bluetooth, les commandes vocales sont désactivées ; choisir 5. Voice Commands redémarre d'abord l'appareil en mode normal. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 7. Voice & Mic, mettez 5. Voice Commands en surbrillance et pressez la molette.
2. Dites « Hi ESP », attendez le bip, puis dites la commande. Vous pouvez aussi presser la molette pour parler sans le mot d'activation.
3. Pour une commande qui modifie un réglage, tournez jusqu'à YES et pressez la molette dans les 15 secondes.
4. Appuyez sur OK (ou maintenez la molette) pour quitter.

![Commandes vocales: l'élément de menu, en surbrillance](../images/voice-commands-menu.png)

![Commandes vocales: l'écran d'exécution pendant le travail](../images/voice-commands-run.png)

<!-- section: result -->
### Ce que signifie le résultat

« Heard: » affiche la commande et « Result: » ce qui s'est passé. « scan network » ouvre l'écran d'exécution du balayage Wi-Fi. « Unavailable » signifie que les modèles vocaux ne sont pas installés.

<!-- section: next -->
### Que faire ensuite

Activez 6. Wake Word On/Off pour utiliser la voix sans ouvrir cet écran.

<!-- feature: voice-wake -->
## Activer ou désactiver le mot d'activation

**Où le trouver:** `7. [Au] Voice & Mic` > `6. Wake Word On/Off`

<!-- section: what -->
### Ce que ça fait

Active ou désactive l'écoute en arrière-plan de « Hi ESP ». Activée, les commandes vocales fonctionnent aussi depuis le menu principal, et le réglage est conservé après un redémarrage.

<!-- section: when -->
### Quand l'utiliser

Si vous voulez la commande vocale en permanence.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Elle consomme un peu plus de batterie. Les autres fonctions du micro la mettent en pause pendant qu'elles tournent. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 7. Voice & Mic, mettez 6. Wake Word On/Off en surbrillance et pressez la molette.
2. Lisez la carte (WAKE WORD: ON ou OFF).

![Activer ou désactiver le mot d'activation: l'élément de menu, en surbrillance](../images/voice-wake-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

ON : dites « Hi ESP » puis une commande à tout moment. OFF : le micro est libéré. En mode Bluetooth, le mot d'activation est toujours désactivé ; il revient quand l'appareil redémarre en mode normal.

<!-- section: next -->
### Que faire ensuite

Désactivez-la quand vous n'en avez pas besoin, pour économiser la batterie.

---

Ce guide fait partie d'Axoltek et est publié sous licence Apache-2.0, comme le reste de la documentation (voir REUSE.toml). Les captures d'écran proviennent d'un appareil réel en mode confidentialité, si bien que les adresses, les noms de réseau et les codes sont masqués, et elles sont communes à toutes les langues.
