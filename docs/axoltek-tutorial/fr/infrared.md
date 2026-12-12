<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Infrarouge

[Retour au sommaire du guide](index.md)

Langues: [English](../en/infrared.md) · [Español](../es/infrared.md) · [Français](../fr/infrared.md) · [Deutsch](../de/infrared.md) · [Italiano](../it/infrared.md) · [Português](../pt/infrared.md) · [日本語](../ja/infrared.md) · [한국어](../ko/infrared.md) · [简体中文](../zh-Hans/infrared.md) · [繁體中文](../zh-Hant/infrared.md)

Le menu 5 travaille avec les télécommandes de téléviseurs, projecteurs, ventilateurs, lumières et pompes à chaleur (climatiseurs). L'infrarouge n'a aucune sécurité : tout code copié fonctionne. La LED IR et le récepteur IR se trouvent tous deux sur le côté gauche du boîtier : orientez donc toujours le côté gauche (« LEFT side IR window ») vers la télécommande ou l'appareil. Depuis le micrologiciel v2.9.8, 2. Universal Remote ouvre le choix de catégorie UNIVERSAL REMOTE : envois en série marche/arrêt et Find my brand par catégorie (TV, projecteur, barre de son, décodeur, pompe à chaleur ARRÊT seulement, ventilateur, lumière LED, purificateur), Learn or capture et My remotes. Depuis la v2.9.7, 5. Home Remotes est la télécommande de tous les jours pour vos propres appareils et 6. Rooms les classe par pièce.

<!-- feature: ir-capture -->
## Capturer une télécommande infrarouge

**Où le trouver:** `5. [IR] Infrared` > `1. Capture IR Remote`

<!-- section: what -->
### Ce que ça fait

Écoute jusqu'à 20 secondes un appui sur une télécommande infrarouge (il s'arrête dès qu'un code est capturé ; tourner la molette ajoute +20 s) et l'enregistre avec une mesure matérielle à 1 µs. Il décode NEC, Samsung, Sony (12, 15 ou 20 bits), Panasonic, Philips RC5/RC6, LG, Sharp et JVC, et depuis la v2.9.6 aussi RCA, Midea24, RC6-6-32 (Windows Media Center) et Symphony ; tout le reste est conservé en timing brut. Les longs codes de pompe à chaleur ou de climatiseur qui arrivent en plusieurs parties sont réunis en une seule trame complète (jusqu'à 4 parties). Il note aussi si la télécommande répète le code tant que le bouton est maintenu, puis l'enregistre.

<!-- section: when -->
### Quand l'utiliser

Pour copier la télécommande de votre téléviseur, projecteur ou climatiseur, ou voir quel matériel se commande en infrarouge.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Il ne fait que recevoir. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 5. Infrared, mettez 1. Capture IR Remote en surbrillance et pressez la molette.
2. L'écran indique « Aim at LEFT side IR window » : pointez la télécommande, de près, vers le côté gauche de l'appareil et appuyez une fois sur un bouton.
3. Lisez la carte.

![Capturer une télécommande infrarouge: l'élément de menu, en surbrillance](../images/ir-capture-menu.png)

![Capturer une télécommande infrarouge: l'écran d'exécution pendant le travail](../images/ir-capture-run.png)

<!-- section: result -->
### Ce que signifie le résultat

« IR SAVED TO REMOTE LIST! » avec le protocole, l'adresse et la commande (ou le nombre de fronts bruts), le nombre de répétitions entendues et le nombre de trames qu'une relecture envoie. Tout code IR peut être copié (Info), ce qui ne compte que pour les équipements de sécurité. « Frame incomplete: retry » signifie que l'appareil a attrapé un long code en cours de route : appuyez à nouveau sur le bouton. « IR receiver stuck LOW » est une panne, souvent due au soleil ou à une lampe. « RMT ... busy » signifie que le matériel de réception n'a pas pu démarrer ; lancez l'autotest.

La carte propose aussi **Apprentissage et test** : appuyez sur la molette puis 2 fois de plus sur le même bouton de la télécommande. L'appareil compare les captures (même code décodé, ou timings bruts dans la tolérance) et affiche TEACH: CONSISTENT ou TEACH: INCONSISTENT. La capture n'émet rien.

<!-- section: next -->
### Que faire ensuite

Rejouez-le depuis 3. Saved Remotes (Play) pour vérifier qu'il fonctionne. Pour garder une télécommande entière (toutes les touches, avec un nom), utilisez plutôt Learn a remote dans les télécommandes maison.

Pour trouver un rejeu qui fonctionne vraiment sur votre TV ou appareil, utilisez Apprentissage et test (voir Télécommandes IR enregistrées).

<!-- feature: ir-universal -->
## Universal Remote (envois en série marche/arrêt par catégorie, trouver la marque, apprendre, vos télécommandes)

**Où le trouver:** `5. [IR] Infrared` > `2. Universal Remote`

<!-- section: what -->
### Ce que ça fait

Depuis le firmware v2.9.8, 2. Universal Remote ouvre l'écran UNIVERSAL REMOTE : une télécommande préprogrammée classée par catégorie, avec environ 1 070 jeux de codes issus de la table propre d'Axoltek et de collections sous licence libre (les fichiers NOTICE et PROVENANCE accompagnent le code source). Les catégories sont TV, Projector, Soundbar / AV, Set-top box, Heat pump / AC (OFF), Fan, LED light et Air purifier, puis Learn or capture et My remotes. Chaque catégorie propose :

- **Power sweep** : un appui envoie le code marche/arrêt de chaque marque dans l'ordre de popularité en Nouvelle-Zélande (TV : environ 300 codes), avec la marque à l'écran. Pour les pompes à chaleur et les climatiseurs, c'est un **OFF sweep** : seul le code ARRÊT de chaque marque est envoyé.
- **TV power sweep (quick)** (TV seulement) : l'ancien envoi en série de 9 marques, suivi d'une salve à 433,92 MHz.
- **Find my brand** : choisissez la marque (ou « I don't know the brand ») et essayez ses jeux de codes, un appui à la fois.
- **Brand list A-Z** : la même chose, avec les marques par ordre alphabétique.

Learn or capture copie votre propre télécommande touche par touche ; My remotes liste chaque télécommande trouvée, apprise ou installée. Une pompe à chaleur / un climatiseur trouvé par l'envoi en série ARRÊT ne contient que son code ARRÊT ; pour le contrôle complet (mode, température, ventilation), utilisez Heat pump / AC > Full remote set-up (voir la section pompe à chaleur / clim ci-dessous).

<!-- section: when -->
### Quand l'utiliser

Pour allumer ou éteindre une TV, un projecteur, une barre de son, un décodeur, un ventilateur, une lampe LED ou un purificateur quand vous ne savez pas quel code il utilise (par exemple dans un logement où vous êtes de passage), pour éteindre une pompe à chaleur, ou pour montrer qu'un équipement infrarouge obéit à n'importe quelle télécommande en ligne de vue.

<!-- section: safe -->
### Est-ce sûr et légal ?

> **ÉMET.** Les envois en série, Find my brand, les envois de test et vos télécommandes émettent en infrarouge (l'envoi en série TV rapide envoie aussi une salve à 433,92 MHz). Un envoi en série ne démarre que par un appui sur la molette de l'appareil, puis envoie un code par marque avec une courte pause ; OK l'arrête aussitôt. Tout autre envoi demande son propre appui sur la molette. La GUI peut seulement ouvrir la carte de démarrage d'un envoi en série (avec la confirmation TRANSMIT tapée) ; elle peut parcourir les listes mais jamais lancer un envoi en série ni un envoi, et l'appareil affiche alors « Press the wheel on device ». Chaque code est vérifié selon le type d'appareil : les pompes à chaleur et les climatiseurs ne reçoivent que leur code ARRÊT, les appareils de chauffage ne font jamais partie d'un envoi en série, et les portails, portes de garage, alarmes, serrures et véhicules sont refusés. Le bouton Universal Remote de la GUI (avec la confirmation tapée) n'ouvre lui aussi que la carte de démarrage de l'envoi en série TV rapide ; l'envoi en série démarre à l'appui sur la molette de l'appareil. Utilisez-le seulement sur votre propre équipement ou avec l'accord du propriétaire. Lisez les règles dans [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction d'émission.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 5. Infrared, surlignez 2. Universal Remote et appuyez sur la molette. La liste UNIVERSAL REMOTE s'ouvre (tourner pour se déplacer, appuyer sur la molette pour ouvrir, OK pour revenir).
2. Choisissez la catégorie, par exemple TV, puis Power sweep (Heat pump / AC : OFF sweep).
3. Visez l'appareil avec le côté gauche du boîtier, à 1-3 m, et appuyez sur la molette sur la carte de démarrage. Le code de chaque marque est envoyé tour à tour, avec son nom à l'écran.
4. Dès que l'appareil réagit, appuyez sur la molette (« it reacted »). OK arrête plutôt l'envoi en série.
5. Si vous avez arrêté avec OK ou si l'envoi en série est terminé, répondez à « DID IT REACT? » : tournez sur YES et appuyez sur la molette seulement s'il a réagi. NO est sélectionné d'abord.
6. Sur « WHICH ONE? », l'appareil affiche le code juste avant l'arrêt. Appuyez sur la molette pour le renvoyer ; tournez pour aller à un code précédent ou suivant. Chaque envoi est un appui.
7. Quand l'appareil réagit, répondez YES : la télécommande complète de la marque est enregistrée (« REMOTE BOUND ») et apparaît dans My remotes. NO affiche le code précédent.
8. Find my brand ou Brand list A-Z : choisissez la marque ; chaque jeu de codes a sa propre carte SEND (appuyez sur la molette), puis répondez à DID IT REACT?.
9. Learn or capture : choisissez le type et capturez chaque touche de votre propre télécommande, dirigée vers la fenêtre IR du côté GAUCHE. My remotes : ouvrez une télécommande et appuyez sur la molette sur une touche pour l'envoyer.

![Universal Remote : l'entrée du menu, surlignée](../images/ir-universal-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

« REMOTE BOUND ... Saved as <id> » : le jeu de codes de cette marque a fonctionné et la télécommande complète est enregistrée. « NO REACTION ... Nothing was saved. » : aucun code n'a fait réagir l'appareil ; essayez Find my brand, une autre visée ou Learn or capture. « Not sent: <raison> » signifie que le contrôle d'émission a refusé ce code et que rien n'a été envoyé. Une télécommande trouvée est enregistrée pour le rapport comme constat Info qui nomme la marque : l'infrarouge n'a pas de mot de passe, donc toute personne en ligne de vue (même à travers une fenêtre) peut contrôler cet appareil.

<!-- section: next -->
### Que faire ensuite

Utilisez la télécommande enregistrée depuis My remotes ou Home Remotes. Dans le panneau Home remotes de la GUI, Universal sweep prépare l'envoi en série d'une catégorie sur l'appareil (TRANSMIT tapé, par le câble USB) ; c'est toujours vous qui appuyez sur la molette de l'appareil. Gardez les équipements infrarouges hors de vue des fenêtres. Si rien ne réagit, vérifiez la LED IR du côté gauche du boîtier avec l'appareil photo d'un téléphone.

<!-- feature: ir-home-files -->
## Importer et exporter des fichiers de télécommande (GUI)

**Où le trouver:** la GUI de la plateforme, panneau Home remotes (Find my code, import, télécommandes installées), avec l'appareil branché en USB.

<!-- section: what -->
### Ce que ça fait

Lit des fichiers de codes de télécommande depuis votre propre ordinateur, les vérifie et les installe sur l'appareil comme télécommandes maison. Formats : Flipper .ir, Pronto Hex, LIRC (raw), IRDB CSV et Climate JSON. Dans les fichiers Flipper, il lit NEC, NECext, Samsung32, SIRC, RC5, RC6, RCA, Pioneer et les codes raw ; les autres protocoles sont ignorés avec un avertissement, jamais devinés. L'appareil sait aussi émettre les nouveaux protocoles NECext, RC6-6-32 (Windows Media Center), RCA, Pioneer, Denon, Symphony, Midea24 et LEGO Power Functions. Le même panneau liste les télécommandes de l'appareil, en exporte une en fichier Flipper .ir et en supprime une.

Les packs de bibliothèque signés (fichiers .axopack) sont une autre façon d'ajouter des codes de télécommande : le mainteneur les construit et les signe avec l'outil de packs de la plateforme (voir les notes pour développeurs dans [docs/CHANGELOG.md](../../CHANGELOG.md)). Tant que le mainteneur n'a pas créé de clé de publication, l'appareil refuse tous les packs. Un pack ne contient jamais de classes d'appareils de chauffage ou de sécurité (radiateurs, alarmes, portails, serrures, etc.).

<!-- section: when -->
### Quand l'utiliser

Pour réutiliser un fichier de télécommande que vous avez déjà, sauvegarder une télécommande apprise sur l'appareil, ou faire le tri dans les télécommandes de l'appareil.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Vérifier et installer un fichier ne fait que téléverser des codes par le câble USB ; rien n'est envoyé à aucun appareil. L'envoi reste sur l'appareil, un appui sur la molette par envoi. Les fichiers IRDB CSV ont leur propre licence restrictive : n'importez qu'un fichier obtenu vous-même, pour vos propres appareils, après avoir lu l'avis. Les télécommandes issues de fichiers IRDB ou d'origine inconnue restent sur votre ordinateur et l'appareil et sont exclues de tout paquet partagé. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Branchez l'appareil avec le câble USB et ouvrez le panneau Home remotes dans la GUI.
2. Dans l'import de fichier, choisissez le format, le type d'appareil, la provenance du fichier et un nom, puis choisissez le fichier de codes (512 Ko au maximum).
3. Pour un fichier IRDB CSV, lisez l'avis de licence et cochez la case confirmant que vous avez obtenu le fichier vous-même et ne l'utiliserez que sur vos appareils.
4. Appuyez sur le bouton de vérification du fichier. Pour chaque télécommande prête, appuyez sur le bouton d'installation sur l'appareil.
5. Dans la liste des télécommandes de l'appareil, appuyez sur le bouton de chargement de la liste. Export .ir enregistre une télécommande dans un fichier ; le bouton de suppression l'efface après confirmation.

<!-- section: result -->
### Ce que signifie le résultat

Après la vérification, vous voyez combien de télécommandes sont prêtes et combien de codes ont été ignorés. Une fois installée, la télécommande apparaît dans HOME REMOTES sur l'appareil. Un fichier de plus de 512 Ko n'est pas lu. En v2.9.9, les fichiers de pompe à chaleur / clim (Climate JSON) sont toujours stockés pour l'apprentissage seulement et ne peuvent pas être envoyés ; pour le contrôle complet de la pompe à chaleur, utilisez Heat pump / AC > Full remote set-up sur l'appareil.

<!-- section: next -->
### Que faire ensuite

Sur l'appareil, ouvrez 5. Infrared > 5. Home Remotes et choisissez la télécommande par son nom pour envoyer ses touches (un appui sur la molette par envoi).

<!-- feature: ir-home-remotes -->
## Home Remotes (télécommandes du quotidien, gros boutons, testeur, visée et portée)

**Où le trouver:** `5. [IR] Infrared` > `5. Home Remotes`

<!-- section: what -->
### Ce que ça fait

Depuis le micrologiciel v2.9.7, 5. Home Remotes fait de l'appareil la télécommande de tous les jours pour les appareils que vous avez configurés (avec Find my code, Learn a remote ou un import depuis la GUI). La liste HOME REMOTES contient :

- **Vos télécommandes par nom.** Chacune ouvre une page de télécommande plein écran : 12 boutons par page (marche/arrêt, volume, sourdine, chaînes, entrée, flèches et OK, chiffres, guide, lecture / pause / arrêt, retour / avance rapide) ; la dernière case est Options.
- **By type** : TV, Sound / AV / players (barre de son, ampli AV, DVD / Blu-ray, consoles, PC multimédia), Projector / screen, Set-top box / media (décodeur Freeview, lecteur Roku, Windows MCE / Kodi), Lights, Fans, Heaters, Heat pumps / AC, Other.
- **Big buttons: ON / OFF** : une télécommande à gros caractères et fort contraste avec 4 à 7 gros boutons par appareil (par exemple Power, Vol +, Vol -, Ch +, Ch -, Mute sur un téléviseur) et MORE pour tous les boutons.
- **Remote tester** : vérifie si une télécommande fonctionne. Il ne fait que recevoir et n'enregistre jamais rien.
- **Aim helper** : essaie une touche sans risque (Mute, Info, ...) de 6 façons au plus (telle qu'apprise, envoyée 2 ou 3 fois, porteuse 38, 36 ou 40 kHz) et garde celle à laquelle votre appareil réagit.
- **Range test (1/3/5 m)** : 10 envois d'une touche sans risque à 1, 3 ou 5 m ; le taux de réussite est conservé pour le rapport.
- **Set up remotes** : l'écran de 2. Universal Remote (le choix de catégorie UNIVERSAL REMOTE : envois en série, Find my brand, Learn or capture, My remotes).

Selon le type : sur un projecteur, l'arrêt est le bouton « Off x2 » (envoyé deux fois, à 1,5 s d'intervalle) et la mise en marche est refusée pendant 90 secondes ensuite (refroidissement de la lampe) ; les écrans motorisés ont Scr down, Scr up et Scr stop ; les lumières LED ont marche, arrêt, luminosité et couleurs, et les modes clignotants ou stroboscopiques ne sont jamais envoyés. Une télécommande de pompe à chaleur / clim apprise n'envoie que son ARRÊT ; une télécommande préprogrammée (Heat pump / AC > Full remote set-up, voir plus bas) ouvre son propre écran de télécommande de pompe à chaleur.

<!-- section: when -->
### Quand l'utiliser

Tous les jours, comme télécommande de votre propre téléviseur, barre de son, projecteur, décodeur ou lumières LED ; Big buttons pour les membres de la famille qui préfèrent de gros boutons clairs ; le testeur quand une télécommande semble morte ; l'aide à la visée et le test de portée avant de compter sur l'appareil depuis l'autre bout de la pièce.

<!-- section: safe -->
### Est-ce sûr et légal ?

> **ÉMET.** Chaque bouton émet en infrarouge, et chaque envoi est un appui sur la molette de l'appareil lui-même. Maintenir la molette ne répète que Vol, Ch, les flèches et la luminosité (environ 3 par seconde, 10 envois au plus) et s'arrête quand vous relâchez. La GUI, les commandes vocales et la commande à distance ne peuvent pas appuyer à votre place : les pages de télécommande refusent la sélection, la rotation et le retour à distance, et lancer 5. Home Remotes ou 6. Rooms depuis la GUI n'ouvre rien et n'envoie rien. Rien n'est envoyé par minuterie ni programmation. Chaque envoi passe le contrôle par type d'appareil : un bouton d'appareil de chauffage qui pourrait l'ALLUMER affiche d'abord un avertissement rouge HEATER WARNING et ne se répète jamais ; portails, portes de garage, alarmes, serrures et véhicules sont refusés. Le testeur ne fait que recevoir. Utilisez-le uniquement sur votre propre matériel. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 5. Infrared, sélectionnez 5. Home Remotes et appuyez sur la molette. La liste HOME REMOTES s'ouvre (tourner pour se déplacer, appuyer sur la molette pour ouvrir, OK pour revenir).
2. Choisissez une télécommande par son nom, ou By type, puis le type, puis la télécommande. Sa page s'ouvre : tournez la molette pour passer d'un bouton à l'autre, appuyez sur la molette pour envoyer une fois le bouton sélectionné, appuyez sur OK pour revenir.
3. Pour changer vite le volume, la chaîne, les flèches ou la luminosité, gardez la molette appuyée sur ce bouton : après une demi-seconde, il renvoie environ 3 fois par seconde, 10 envois au plus, jusqu'à ce que vous relâchiez.
4. Big buttons : choisissez « Big buttons: OFF » dans la liste pour l'activer (le réglage est mémorisé). Les télécommandes s'ouvrent alors avec 4 à 7 gros boutons ; MORE montre tous les boutons.
5. Options (la dernière case d'une page complète) : All buttons / Big buttons, Room, Aim helper, Range test (1/3/5 m) ou Button list / delete pour cette télécommande.
6. Remote tester : choisissez-le, visez le côté GAUCHE de l'appareil avec votre propre télécommande et appuyez sur n'importe quel bouton. La carte montre le code reçu et s'il appartient à l'une de vos télécommandes. Appuyez sur OK pour arrêter.
7. Aim helper : choisissez la télécommande, orientez le côté GAUCHE de l'appareil vers l'appareil visé, appuyez sur la molette sur chaque carte AIM pour envoyer une fois la touche de test et répondez à DID IT REACT? (YES seulement s'il a réagi).
8. Range test : placez-vous à 1, 3 ou 5 m de l'appareil, choisissez la télécommande et la distance, puis appuyez sur la molette sur chacune des 10 cartes RANGE et répondez à DID IT REACT? après chaque envoi. Recommencez pour les autres distances. Pour une pompe à chaleur, éteignez-la d'abord : le test envoie son bouton ARRÊT.
9. Set up remotes ouvre le même écran que 2. Universal Remote (le choix de catégorie UNIVERSAL REMOTE : envois en série, Find my brand, Learn or capture, My remotes).

![Home Remotes: l'élément de menu, en surbrillance](../images/ir-home-remotes-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

Le bas d'écran affiche « Sent: <bouton> » (avec « x N » après un bouton maintenu). « NOT SENT » avec une raison signifie que le contrôle d'émission a refusé cet envoi. « OFF sent twice. Cooling down » suit l'arrêt d'un projecteur ; « Cooling down: wait N s » signifie que la mise en marche est encore refusée. Une pompe à chaleur / clim affiche « Learned remote: OFF only ».

Aim helper : « AIM SAVED » signifie que chaque envoi suivant de cette télécommande utilise la variante ; « NO VARIANT WORKED » signifie que rien n'a été modifié. Range test : « RANGE 3 m: 9/10 » avec RELIABLE (9 ou 10 réactions), PARTIAL (5 à 8) ou UNRELIABLE (moins de 5). Un test arrêté avant 10 envois est NOT EVALUATED. Chaque résultat est enregistré pour le rapport en Info (une mesure de l'appareil, pas une faiblesse de votre maison) et listé dans le panneau Home remotes de la GUI, au test de portée infrarouge. Remote tester : « REMOTE WORKS: N HEARD » avec le protocole et le code ; « Nothing heard yet » : vérifiez les piles et la visée de la télécommande.

<!-- section: next -->
### Que faire ensuite

Mettez chaque télécommande dans une pièce (Options > Room, ou dans la GUI) et utilisez 6. Rooms. Faites le test de portée à 1, 3 et 5 m vers votre téléviseur et l'unité intérieure de votre pompe à chaleur. Une télécommande de pompe à chaleur apprise se teste avec son bouton ARRÊT ; une préprogrammée se vérifie avec « Send OFF now » sur son propre écran de télécommande, à 1, 3 et 5 m. Gardez le matériel commandé par infrarouge hors de vue des fenêtres.

<!-- feature: ir-heat-pump -->
## Télécommande pompe à chaleur / climatiseur (préprogrammée, toutes les grandes marques)

**Où le trouver:** `5. [IR] Infrared` > `2. Universal Remote`

<!-- section: what -->
### Ce que ça fait

Depuis le firmware v2.9.9, l'appareil est une télécommande complète pour les pompes à chaleur et climatiseurs de toutes les grandes marques, sans apprentissage de touches. Il connaît les protocoles de télécommande de 22 marques dans l'ordre NZ (Panasonic, Mitsubishi Electric, Daikin, Fujitsu, Samsung, LG, Toshiba, Hitachi, Mitsubishi Heavy, Midea, Haier, Gree, Carrier, Kelvinator, Hisense, TCL, Electrolux, Sharp, Hyundai, Teco et d'autres), avec plusieurs familles de modèles par marque. La configuration est un test ARRÊT par famille : l'appareil envoie l'ARRÊT de cette famille et vous répondez si l'unité s'est arrêtée. La télécommande enregistrée affiche alors l'état complet : marche, mode (auto, froid, chauffage, déshumidification, ventilation seule), consigne 16-31 C dans les limites de l'unité, vitesse de ventilation, balayage, silencieux / puissant / éco quand l'unité les a, et la minuterie d'arrêt de l'unité. Dans l'appareil, le firmware propriétaire produit les trames avec la bibliothèque IRremoteESP8266 (v2.9.0, LGPL-2.1), utilise sa numérotation des protocoles et les envoie par l'émetteur infrarouge normal de l'appareil. Le catalogue de pompes à chaleur que le générateur de paquets de la plateforme envoie à l'appareil ne contient que des données de protocole (numéros de protocole et de modèle, limites de température) et aucun code de la bibliothèque.

<!-- section: when -->
### Quand l'utiliser

Quand vous voulez régler la pompe à chaleur depuis l'autre bout de la pièce, ou que la télécommande d'origine est perdue ou cassée. L'infrarouge est à sens unique : l'unité ne répond jamais, l'écran montre donc le dernier état envoyé (marqué « ~ » pour les unités dont la télécommande envoie des codes à bascule).

<!-- section: safe -->
### Est-ce sûr et légal ?

> **ÉMET.** Chaque envoi est une pression de la molette sur l'appareil, sur une carte OFF TEST ou sur la ligne SEND. Modifier un réglage n'envoie jamais rien. La GUI peut seulement préparer un état ou ouvrir la configuration ; elle ne peut pas appuyer à votre place, et une sélection à distance sur SEND est refusée. Il n'y a ni minuterie de mise en marche ni programmation : seulement la minuterie d'arrêt de l'unité. Les envois en série et les scènes restent ARRÊT seulement, et les appareils de chauffage restent ARRÊT seulement (une pompe à chaleur n'est pas un appareil de chauffage). Utilisez-le uniquement sur votre propre équipement. Lisez les règles dans [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction d'émission.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 5. Infrared, sélectionnez 2. Universal Remote et appuyez sur la molette. Choisissez Heat pump / AC, puis Full remote set-up.
2. Choisissez la marque (ordre NZ). Une marque marquée « (learn only) » n'a pas de codes intégrés : utilisez Learn a remote ou l'envoi en série ARRÊT.
3. Choisissez « Try each in order » (recommandé) ou le modèle imprimé sur votre propre télécommande. Allumez la pompe à chaleur avec sa propre télécommande et dirigez le côté GAUCHE de l'appareil vers l'unité intérieure.
4. Sur chaque carte OFF TEST, appuyez une fois sur la molette : l'appareil envoie l'ARRÊT de cette famille. Répondez à DID IT TURN OFF? sur l'appareil (NO par défaut). NO affiche la famille suivante ; YES enregistre la télécommande et l'ouvre.
5. Sur l'écran de la télécommande, tournez la molette vers un réglage (Power, Mode, Temp, Fan, Swing, Quiet, Powerful, Econo, Off timer) et appuyez pour le modifier. Rien n'est envoyé pendant les réglages ; la première ligne affiche SEND* s'il reste des changements non envoyés.
6. Sélectionnez SEND et appuyez sur la molette : tout l'état est envoyé une fois. « Send OFF now » envoie ARRÊT tout de suite. OK pour revenir.
7. Plus tard, ouvrez-la depuis 5. Home Remotes (par nom, ou By type > Heat pumps / AC). Dans le panneau Home remotes de la GUI vous pouvez préparer un état : il apparaît sur l'appareil et n'est envoyé que lorsque vous appuyez sur la molette sur SEND.

<!-- section: result -->
### Ce que signifie le résultat

« SENT » avec l'état (par exemple « ON Heat 21C ») signifie que la trame est partie ; « Unit state saved » signifie que l'appareil la retient comme état supposé, « State assumed (toggle) » signale les unités à codes à bascule. « NOT SENT » avec une raison signifie que le contrôle d'émission l'a refusé. « NONE TURNED IT OFF » signifie qu'aucune famille de cette marque n'a fonctionné : rien n'a été enregistré. La ligne de minuterie affiche une note quand l'unité a besoin de l'heure (synchronisez d'abord l'horloge de l'appareil depuis le PC).

<!-- section: next -->
### Que faire ensuite

Placez la pompe à chaleur dans une pièce (Options dans Home Remotes ou dans la GUI) et vérifiez la portée depuis votre place avec « Send OFF now ». Si aucune famille ne fonctionne, utilisez Learn a remote : les touches apprises d'une pompe à chaleur restent ARRÊT seulement.

<!-- feature: ir-rooms -->
## Pièces

**Où le trouver:** `5. [IR] Infrared` > `6. Rooms`

<!-- section: what -->
### Ce que ça fait

6. Rooms classe vos télécommandes par pièce : Lounge, Bedroom, Kids room, Garage, Kitchen, Dining room, Office et Outdoor (et toute pièce venant d'un import de la GUI), chacune avec son nombre de télécommandes, puis « No room » et « How to put one in a room ». Choisissez une pièce pour voir ses télécommandes, puis une télécommande pour ouvrir sa page, la même que dans 5. Home Remotes. La pièce est enregistrée avec chaque télécommande dans le stockage maison de l'appareil.

<!-- section: when -->
### Quand l'utiliser

Quand vous avez plusieurs télécommandes et que vous les rangez par pièce, par exemple le téléviseur, la barre de son et le projecteur du salon ensemble.

<!-- section: safe -->
### Est-ce sûr et légal ?

> **ÉMET.** Les pages de télécommande ouvertes depuis une pièce émettent en infrarouge exactement comme dans 5. Home Remotes : un appui sur la molette par envoi, rien n'est envoyé tout seul, les mêmes contrôles par type d'appareil. Choisir ou changer une pièce n'envoie rien. Utilisez-le uniquement sur votre propre matériel. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Mettre une télécommande dans une pièce : ouvrez-la dans 5. Home Remotes, choisissez la case Options, puis Room, et choisissez la pièce (ou No room). « ROOM SAVED » le confirme.
2. Ouvrez 5. Infrared, sélectionnez 6. Rooms et appuyez sur la molette.
3. Choisissez une pièce, puis une télécommande. Envoyez ses boutons comme dans Home Remotes (un appui sur la molette par envoi) ; OK revient.
4. Depuis la GUI (appareil branché en USB) : panneau Home remotes > Remotes on the device > Load list. Chaque télécommande a une liste de pièces ; la changer enregistre la pièce sur l'appareil.

![Pièces: l'élément de menu, en surbrillance](../images/ir-rooms-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

Chaque pièce indique combien de télécommandes elle contient, par exemple « Lounge (3) ». « No remotes here yet. » signifie que la pièce est vide. « Home storage not ready. » signifie que le stockage maison n'est pas monté (voir 9. Settings et les informations Home dans la GUI) ; vos télécommandes ne sont pas perdues.

<!-- section: next -->
### Que faire ensuite

Les noms de pièces restent sur votre appareil et dans vos propres sauvegardes ; ils sont masqués dans les rapports publics. Ouvrez chaque jour les télécommandes que vous utilisez le plus depuis leur pièce.

<!-- feature: ir-saved -->
## Télécommandes infrarouges enregistrées (rejouer)

**Où le trouver:** `5. [IR] Infrared` > `3. Saved Remotes (Play)`

<!-- section: what -->
### Ce que ça fait

Envoie un code infrarouge capturé comme le fait la télécommande d'origine : même protocole, même fréquence porteuse et même timing, répété comme un vrai appui. La liste est partagée avec les télécommandes Sub-GHz enregistrées.

<!-- section: when -->
### Quand l'utiliser

Pour montrer qu'un code infrarouge copié fonctionne sur votre propre matériel.

<!-- section: safe -->
### Est-ce sûr et légal ?

> **ÉMET.** Il émet en infrarouge. Utilisez-le sur votre propre matériel. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 5. Infrared, sélectionnez 3. Saved Remotes (Play) et appuyez sur la molette.
2. Tournez jusqu'à une entrée IR et appuyez sur la molette : une carte s'ouvre avec Play, Delete et Back. Choisissez Play pour l'envoyer.
3. Si l'appareil n'a pas réagi, tournez la molette pour choisir une autre porteuse (36, 38, 40 ou 56 kHz) et appuyez sur la molette pour renvoyer.
4. Appuyez sur OK pour revenir à la liste. Pour supprimer une seule entrée, ouvrez-la et choisissez Delete : « DELETE REMOTE N? » (Click = Yes, OK = No). [Clear All Remotes] supprime toutes les entrées IR et Sub-GHz (la liste est partagée), mais seulement après « Delete all N remotes? » (Click = Yes, OK = No).

**Apprentissage et test** (depuis la carte de capture de 1. Capture IR Remote) :

5. Appuyez sur la molette sur la carte de résultat, puis 2 fois de plus sur le même bouton de la télécommande.
6. Appuyez sur la molette pour lancer le test, orientez le côté gauche de l'appareil vers l'équipement à 1-2 m (la distance testée) et appuyez sur la molette sur la carte SEND pour envoyer une variante.
7. Répondez à DID THE DEVICE RESPOND? sur l'appareil : YES enregistre la variante qui fonctionne avec la télécommande, NO propose la suivante. OK arrête.

![Télécommandes infrarouges enregistrées (rejouer): l'élément de menu, en surbrillance](../images/ir-saved-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

« IR SENT » affiche le protocole, la porteuse utilisée et le nombre de trames envoyées. « IR PLAY FAILED » indique pourquoi rien n'a été envoyé. Si un code brut ne fonctionne qu'avec une porteuse, c'est celle de votre télécommande. Un code brut qui n'a pu être enregistré qu'en partie affiche « RAW frame truncated » (marqué [!] dans la liste, « Play (locked) » sur sa carte) et n'est pas envoyé : capturez-le à nouveau. Le panneau de la GUI « Télécommandes enregistrées sur l'appareil » liste les mêmes entrées, avec un bouton Supprimer pour chacune.

Apprentissage et test essaie les variantes dans cet ordre : le protocole décodé, les timings bruts, les porteuses 38, 36, 40 et 56 kHz, 1, 2 ou 3 répétitions et (codes bruts seulement) une compensation du récepteur de 0, 60 ou 120 µs. Chaque envoi demande un appui sur la molette de l'appareil ; la GUI affiche seulement les consignes et peut annuler. YES enregistre la variante (marquée [T] dans la liste) et consigne « rejouable (sans code tournant ni authentification) » : Info pour une TV, High si l'IR commande une porte, un portail ou une alarme. Si aucune variante ne fonctionne, rien n'est enregistré et le résultat le dit.

<!-- section: next -->
### Que faire ensuite

L'infrarouge ne peut pas être sécurisé ; protégez autrement le matériel sensible (masquez le récepteur, désactivez la commande infrarouge).

<!-- feature: ir-projector -->
## Tester l'infrarouge d'un projecteur

**Où le trouver:** `5. [IR] Infrared` > `4. Test Projector IR`

<!-- section: what -->
### Ce que ça fait

Envoie un code de mise en marche Epson/BenQ et un code Sony à un projecteur ou à un écran.

<!-- section: when -->
### Quand l'utiliser

Pour vérifier si les projecteurs des salles de réunion peuvent être éteints depuis la salle.

<!-- section: safe -->
### Est-ce sûr et légal ?

> **ÉMET.** Il émet dès que vous pressez la molette. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Orientez le côté gauche de l'appareil (là où se trouve la LED IR) vers le projecteur, à 1-2 m.
2. Ouvrez 5. Infrared, mettez 4. Test Projector IR en surbrillance et pressez la molette.
3. Lisez la carte.

![Tester l'infrarouge d'un projecteur: l'élément de menu, en surbrillance](../images/ir-projector-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

Si le projecteur a réagi, n'importe qui dans la salle peut le commander.

Après l'envoi, l'appareil demande « DID THE TARGET REACT? ». Choisissez YES seulement si vous avez vu le projecteur réagir ; c'est seulement alors que le test est enregistré comme résultat.

<!-- section: next -->
### Que faire ensuite

Désactivez la commande infrarouge dans les réglages du projecteur si c'est important.

---

Ce guide fait partie d'Axoltek et est publié sous licence Apache-2.0, comme le reste de la documentation (voir REUSE.toml). Les captures d'écran proviennent d'un appareil réel en mode confidentialité, si bien que les adresses, les noms de réseau et les codes sont masqués, et elles sont communes à toutes les langues.
