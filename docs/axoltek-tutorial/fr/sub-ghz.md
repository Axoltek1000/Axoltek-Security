<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Radio Sub-GHz (télécommandes)

[Retour au sommaire du guide](index.md)

Langues: [English](../en/sub-ghz.md) · [Español](../es/sub-ghz.md) · [Français](../fr/sub-ghz.md) · [Deutsch](../de/sub-ghz.md) · [Italiano](../it/sub-ghz.md) · [Português](../pt/sub-ghz.md) · [日本語](../ja/sub-ghz.md) · [한국어](../ko/sub-ghz.md) · [简体中文](../zh-Hans/sub-ghz.md) · [繁體中文](../zh-Hant/sub-ghz.md)

Le menu 2 travaille avec les télécommandes radio des portails, portes de garage, alarmes et prises (315, 433,92, 868 et 915 MHz). Il peut vous dire si une télécommande est facile à copier.

<!-- feature: subghz-band -->
## Changer de bande

**Où le trouver:** `2. [Sb] Sub-GHz RF` > `1. Cycle Band (NZ/AU)`

<!-- section: what -->
### Ce que ça fait

Passe la radio Sub-GHz à la bande suivante : 433,92, 315, 868,35 et 915 MHz, et affiche le niveau de bruit de cette bande.

<!-- section: when -->
### Quand l'utiliser

Avant de capturer une télécommande qui utilise une autre bande. En Nouvelle-Zélande et en Australie, la plupart des télécommandes utilisent 433,92 MHz.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Il règle seulement le récepteur. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 2. Sub-GHz, mettez 1. Cycle Band (NZ/AU) en surbrillance et pressez la molette.
2. Recommencez jusqu'à ce que la carte affiche la bande voulue.
3. Appuyez sur la molette ou sur OK pour fermer la carte.

![Changer de bande: l'élément de menu, en surbrillance](../images/subghz-band-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

Un « Live Noise Floor » d'environ -100 dBm indique une bande calme. « RADIO FAULT: CC1101 missing » en rouge signifie que le module radio ne fonctionne pas.

Le bruit de fond s'affiche comme une plage (« Noise floor A..B dBm (4x) ») tirée de quatre mesures stabilisées. « RSSI floor stuck » signifie que la radio ne reçoit pas vraiment : lancez l'autotest.

<!-- section: next -->
### Que faire ensuite

Vous ne connaissez pas la bande ? Utilisez 2. Freq Hopper Sweep en appuyant sur la télécommande.

<!-- feature: subghz-hopper -->
## Balayage de fréquences

**Où le trouver:** `2. [Sb] Sub-GHz RF` > `2. Freq Hopper Sweep`

<!-- section: what -->
### Ce que ça fait

Écoute à tour de rôle 315, 433,92, 868 et 915 MHz (1 seconde sur chaque bande, 2 passes : 8 secondes en tout) et indique le signal le plus fort.

<!-- section: when -->
### Quand l'utiliser

Pour trouver la bande d'une télécommande : continuez d'appuyer sur la télécommande pendant le balayage.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Il ne fait que recevoir. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 2. Sub-GHz, mettez 2. Freq Hopper Sweep en surbrillance et pressez la molette.
2. Continuez d'appuyer sur le bouton de la télécommande près de l'appareil pendant le balayage.
3. Lisez la carte de fin.

![Balayage de fréquences: l'élément de menu, en surbrillance](../images/subghz-hopper-menu.png)

![Balayage de fréquences: l'écran d'exécution pendant le travail](../images/subghz-hopper-run.png)

<!-- section: result -->
### Ce que signifie le résultat

« Strongest: X MHz » avec un pic au-dessus de -82 dBm signifie qu'un signal a été trouvé là. « No carrier » signifie que rien de fort n'a été entendu. « CC1101 RSSI floor stuck » est un défaut radio, pas une bande calme.

Le balayage écoute 1 seconde sur chacune des 4 bandes, deux fois. Maintenez le bouton de la télécommande enfoncé pendant tout le balayage : un appui bref passe facilement inaperçu.

<!-- section: next -->
### Que faire ensuite

Passez sur la fréquence la plus forte, puis capturez.

<!-- feature: subghz-capture -->
## Capturer une télécommande et vérifier si elle peut être copiée

**Où le trouver:** `2. [Sb] Sub-GHz RF` > `3. Capture Remote`

<!-- section: what -->
### Ce que ça fait

Écoute pendant 30 secondes au plus jusqu'à 3 appuis sur le même bouton d'une télécommande radio (il attend que vous relâchiez entre deux appuis, pour qu'un appui long ne compte jamais deux fois), les compare et vous dit si la télécommande utilise un code fixe (facile à copier) ou un code tournant (qui change à chaque appui). Seul un code FIXED (appuis identiques) est enregistré comme rejouable dans la liste de 8 emplacements. Un code ROLLING ou UNKNOWN est conservé uniquement comme preuve et n'est jamais rejoué. Un appui unique n'est jamais enregistré comme rejouable. Une télécommande infrarouge est capturée dès son premier appui.

<!-- section: when -->
### Quand l'utiliser

Pour vérifier la sécurité de la télécommande de votre propre portail, garage, alarme ou prise.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Il ne fait que recevoir. Ne capturez que vos propres télécommandes. Ne capturez ni ne rejouez jamais une clé de voiture. Les télécommandes à code tournant sont seulement capturées et classées, jamais rejouées. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Choisissez d'abord la bonne bande (1. Cycle Band).
2. Ouvrez 2. Sub-GHz, mettez 3. Capture Remote en surbrillance et pressez la molette (ou appuyez sur OK dans le menu principal quand Sub-GHz est en surbrillance).
3. Tenez la télécommande près de l'appareil et appuyez jusqu'à 3 fois sur le MÊME bouton, à environ 1 seconde d'intervalle, en relâchant entre deux appuis (l'écran affiche « Press 1/3 » et « Release the button »). Tournez la molette pour +30 s si vous avez besoin de plus de temps.
4. Lisez la carte : « FIXED CODE SAVED! » signifie qu'il a été enregistré comme rejouable ; « EVIDENCE ONLY: ... » (« Kept as evidence only - rolling/unknown: no replay ») signifie qu'il a été enregistré mais ne sera jamais rejoué. Appuyez sur la molette pour la fermer.
5. Dans la GUI, appuyez sur Charger les analyses dans « Analyse des captures et constats » pour voir le verdict. Le bouton de la GUI « Classer une télécommande (3 appuis) » fait les trois appuis en une seule exécution.

![Capturer une télécommande et vérifier si elle peut être copiée: l'élément de menu, en surbrillance](../images/subghz-capture-menu.png)

![Capturer une télécommande et vérifier si elle peut être copiée: l'écran d'exécution pendant le travail](../images/subghz-capture-run.png)

<!-- section: result -->
### Ce que signifie le résultat

FIXED (High) : le même code à chaque appui, donc quiconque l'enregistre une fois peut le rejouer. ROLLING (Low) : le code change à chaque appui, ce qui résiste à un simple rejeu. UNKNOWN (Info) : les appuis ne concordaient pas proprement ; capturez à nouveau plus près de l'antenne. « 1 press: press 2-3 times » signifie qu'un seul appui a été entendu : relancez et appuyez plus de fois. « Nothing in 30 s » signifie que la radio a fonctionné mais n'a rien entendu. Les codes ROLLING et UNKNOWN sont conservés uniquement comme preuve (leurs timings bruts ne sont pas stockés) et l'appareil ne les rejoue jamais.

L'étiquette du code indique ce qui a été décodé : « OOK PT2262/EV1527 » n'est utilisée que pour une trame complète de 24 ou 25 bits ; les autres trames complètes sont « OOK fixed-length (N-bit frame) » ; une trame courte ou cassée est « Unknown OOK (partial N bits) » et compte comme UNKNOWN.

<!-- section: next -->
### Que faire ensuite

Pour une télécommande FIXED, remplacez le récepteur par un modèle à code tournant ou mettez à jour son micrologiciel. Utilisez Enregistrer les constats dans la GUI pour mettre le verdict dans le rapport.

<!-- feature: subghz-saved -->
## Télécommandes enregistrées (rejouer)

**Où le trouver:** `2. [Sb] Sub-GHz RF` > `4. Saved Remotes (Play)`

<!-- section: what -->
### Ce que ça fait

Liste les télécommandes que vous avez capturées (radio et infrarouge partagent une seule liste de 8 emplacements). Choisissez-en une pour la rejouer (une copie propre) ou la supprimer. Seuls les codes FIXED et les codes infrarouges complets peuvent être rejoués. Les entrées radio marquées [?] ne peuvent pas être rejouées : un code tournant affiche « ROLLING: never replayed », et un code non vérifié (par exemple enregistré par un ancien micrologiciel) affiche « UNKNOWN: re-capture to verify ».

<!-- section: when -->
### Quand l'utiliser

Pour prouver, sur votre propre matériel, qu'une télécommande à code fixe peut être copiée.

<!-- section: safe -->
### Est-ce sûr et légal ?

> **ÉMET.** Il émet. Ne rejouez que vers votre propre matériel. Les télécommandes à code tournant et les télécommandes non vérifiées ne sont jamais rejouées. La région d'émission est verrouillée sur la Nouvelle-Zélande par défaut, et l'appareil refuse les bandes interdites dans cette région (315 et 868 MHz en Nouvelle-Zélande). Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 2. Sub-GHz, mettez 4. Saved Remotes (Play) en surbrillance et pressez la molette.
2. Tournez jusqu'à une télécommande enregistrée (RF ou IR avec son code) et appuyez sur la molette : une carte s'ouvre avec Play, Delete et Back (« Play (locked) » pour une entrée qui ne peut pas être rejouée).
3. Choisissez Play : une trame est envoyée tout de suite. Sur la carte de résultat, appuyez sur la molette pour revenir à la carte Play / Delete / Back, ou sur OK pour quitter.
4. Pour supprimer une seule entrée, choisissez Delete : « DELETE REMOTE N? » (Click = Yes, OK = No). [Clear All Remotes] supprime toutes les entrées IR et Sub-GHz, mais seulement après « Delete all N remotes? » (Click = Yes, OK = No). Enregistrez d'abord vos constats.

![Télécommandes enregistrées (rejouer): l'élément de menu, en surbrillance](../images/subghz-saved-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

« SINGLE-FRAME PLAY TX! » signifie que le signal a été envoyé : une trame propre et la pause que la télécommande laisse entre deux trames, envoyées 5 fois comme un bouton maintenu, sur la fréquence exacte de la capture. Les entrées IR affichent la carte infrarouge avec le changement de porteuse (voir Infrarouge). « PLAY FAILED » signifie que rien n'a été envoyé (par exemple la bande est bloquée ou la radio est absente). « NOT PLAYABLE » avec « Kept as evidence only - rolling/unknown: no replay » signifie que l'entrée est un code tournant ou non vérifié : capturez-la à nouveau avec 2-3 appuis. « REMOTES CLEARED » signifie que Clear All Remotes a vidé toute la liste. Dans la GUI, le panneau « Télécommandes enregistrées sur l'appareil » liste les mêmes entrées avec un bouton Supprimer pour chacune (rejeu seulement pour les entrées rejouables, avec la confirmation tapée).

<!-- section: next -->
### Que faire ensuite

Si votre récepteur a réagi à la copie, notez-le comme constat et prévoyez un passage au code tournant.

<!-- feature: subghz-universal -->
## Télécommande universelle

**Où le trouver:** `2. [Sb] Sub-GHz RF` > `5. Universal Remote`

<!-- section: what -->
### Ce que ça fait

Envoie les codes marche/arrêt de 9 marques de téléviseurs et de projecteurs en infrarouge (LG/Vizio, Samsung, Sony, Panasonic, Philips RC5 et RC6, TCL/Hisense Roku, Toshiba et projecteur Epson, chacune avec son propre protocole et sa porteuse), puis une courte rafale à 433,92 MHz, avec une progression et un arrêt. Les climatiseurs, pompes à chaleur, appareils de chauffage, ventilateurs et autres appareils domotiques ne font pas partie de cet envoi en série : pour eux, utilisez 3. Capture Remote puis Teach & test dans le menu Infrarouge.

<!-- section: when -->
### Quand l'utiliser

Pour vérifier, sur vos propres écrans, s'ils réagissent à une télécommande générique.

<!-- section: safe -->
### Est-ce sûr et légal ?

> **ÉMET.** Il émet dès que vous pressez la molette. Il peut éteindre les écrans proches ; prévenez les gens avant. La rafale à 433,92 MHz passe d'abord le contrôle de région. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Orientez le côté gauche de l'appareil (là où se trouve la LED IR) vers votre téléviseur ou projecteur, à 1-2 m.
2. Ouvrez 2. Sub-GHz, mettez 5. Universal Remote en surbrillance et pressez la molette.
3. Suivez la progression ; appuyez sur BACK pour arrêter à tout moment.
4. Lisez la carte et pressez la molette.

![Télécommande universelle: l'élément de menu, en surbrillance](../images/subghz-universal-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

« IR codes sent: N/9 brands » et « 433.92MHz burst: SENT », « blocked: <raison> » (les règles de la région l'ont empêché) ou « no CC1101 ».

Après l'envoi, l'appareil demande « DID THE TARGET REACT? ». Choisissez YES seulement si vous avez vu l'écran réagir ; ce n'est qu'alors que le test est enregistré comme résultat.

<!-- section: next -->
### Que faire ensuite

S'il ne s'est rien passé, vérifiez la LED infrarouge sur le côté gauche du boîtier avec l'appareil photo d'un téléphone (on voit un éclair violet).

<!-- feature: subghz-spectrum -->
## Vue du spectre

**Où le trouver:** `2. [Sb] Sub-GHz RF` > `6. Spectrum View`

<!-- section: what -->
### Ce que ça fait

Montre l'occupation d'une bande radio, sous forme d'histogramme en direct et de cascade défilante avec un marqueur.

<!-- section: when -->
### Quand l'utiliser

Pour voir si une télécommande, un capteur ou une alarme émet, ou pour trouver un canal calme.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Réception seule ; il n'émet jamais. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 2. Sub-GHz, mettez 6. Spectrum View en surbrillance et pressez la molette.
2. Pressez la molette pour changer de bande prédéfinie. Tournez la molette pour déplacer le marqueur.
3. Appuyez sur OK (ou maintenez la molette) pour quitter.

![Vue du spectre: l'élément de menu, en surbrillance](../images/subghz-spectrum-menu.png)

![Vue du spectre: l'écran d'exécution pendant le travail](../images/subghz-spectrum-run.png)

<!-- section: result -->
### Ce que signifie le résultat

Les pics sont des émetteurs actifs. Une ligne plate peut simplement signifier une bande calme ; appuyez sur une télécommande à proximité pour vérifier que la vue fonctionne. « CC1101 not detected » signifie que le module radio est absent.

<!-- section: next -->
### Que faire ensuite

Capturez le signal vu avec 3. Capture Remote.

---

Ce guide fait partie d'Axoltek et est publié sous licence Apache-2.0, comme le reste de la documentation (voir REUSE.toml). Les captures d'écran proviennent d'un appareil réel en mode confidentialité, si bien que les adresses, les noms de réseau et les codes sont masqués, et elles sont communes à toutes les langues.
