<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Réglages et autotest du matériel

[Retour au sommaire du guide](index.md)

Langues: [English](../en/settings-selftest.md) · [Español](../es/settings-selftest.md) · [Français](../fr/settings-selftest.md) · [Deutsch](../de/settings-selftest.md) · [Italiano](../it/settings-selftest.md) · [Português](../pt/settings-selftest.md) · [日本語](../ja/settings-selftest.md) · [한국어](../ko/settings-selftest.md) · [简体中文](../zh-Hans/settings-selftest.md) · [繁體中文](../zh-Hant/settings-selftest.md)

Le menu 9 regroupe les réglages de l'appareil. Appuyez sur OK dans le menu principal quand Settings est en surbrillance pour ouvrir directement cette liste.

<!-- feature: settings-wifi -->
## Se connecter au Wi-Fi

**Où le trouver:** `9. [St] Settings/OS` > `1. Connect Local WiFi`

<!-- section: what -->
### Ce que ça fait

Recherche les réseaux, vous laisse en choisir un et saisir son mot de passe avec la molette, puis l'enregistre.

<!-- section: when -->
### Quand l'utiliser

Avant d'utiliser les outils réseau, l'heure NTP, la radio Internet ou Ollama.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Le mot de passe est stocké sur l'appareil et n'apparaît jamais dans les captures d'écran. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 9. Settings, mettez 1. Connect Local WiFi en surbrillance et pressez la molette.
2. Tournez jusqu'à votre réseau et pressez la molette.
3. Saisissez le mot de passe : tournez jusqu'à chaque caractère et pressez la molette. Appuyez sur OK (ou choisissez [SAVE]) pour enregistrer.

![Se connecter au Wi-Fi: l'élément de menu, en surbrillance](../images/settings-wifi-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

L'appareil rejoint le réseau ; la barre d'état indique qu'il est connecté. Vous pouvez aussi envoyer les informations Wi-Fi depuis la GUI.

<!-- section: next -->
### Que faire ensuite

Choisissez le fuseau horaire (7. Time Zone) pour que l'horloge se synchronise.

<!-- feature: settings-ai -->
## Connexion IA (hôte Ollama, clé API, fournisseurs)

**Où le trouver:** `9. [St] Settings/OS` > `2. Set Ollama IP/Host`

<!-- section: what -->
### Ce que ça fait

2. Set Ollama IP/Host et 3. Set LLM API Key se saisissent avec la molette. 10. Add LLM / Voice explique que les fournisseurs cloud s'ajoutent depuis la GUI.

<!-- section: when -->
### Quand l'utiliser

Pour utiliser le conseil d'IA ou les fournisseurs de voix.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Les clés restent sur l'appareil et n'apparaissent pas dans les captures d'écran. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 9. Settings, mettez 2. Set Ollama IP/Host en surbrillance et pressez la molette.
2. Saisissez l'adresse et le port (par exemple 192.168.x.x:11434, avec l'adresse de votre serveur) et appuyez sur OK pour enregistrer.
3. Pour une clé, utilisez 3. Set LLM API Key de la même façon, ou collez-la dans la GUI.

![Connexion IA (hôte Ollama, clé API, fournisseurs): l'élément de menu, en surbrillance](../images/settings-ai-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

La valeur enregistrée est utilisée par 7. Voice & Mic > 1. Ask Ollama Voice.

<!-- section: next -->
### Que faire ensuite

Testez-la avec 1. Ask Ollama Voice.

<!-- feature: settings-pairing -->
## Code d'appairage de la GUI

**Où le trouver:** `9. [St] Settings/OS` > `4. GUI Pairing Code`

<!-- section: what -->
### Ce que ça fait

Affiche le code à 6 chiffres dont la GUI a besoin pour s'appairer par Wi-Fi, et peut en créer un nouveau.

<!-- section: when -->
### Quand l'utiliser

Pour un appairage par le point d'accès Wi-Fi, ou pour couper un PC qui connaissait l'ancien code.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Un nouveau code ferme aussi toutes les sessions Wi-Fi existantes. Cet écran n'est jamais capturé pour les images. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 9. Settings, mettez 4. GUI Pairing Code en surbrillance et pressez la molette.
2. Saisissez le code dans la GUI.
3. Pour un nouveau code, tournez jusqu'à New PIN et pressez la molette. Appuyez sur BACK pour quitter.

![Code d'appairage de la GUI: l'élément de menu, en surbrillance](../images/settings-pairing-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

La GUI indique que l'appareil est appairé.

<!-- section: next -->
### Que faire ensuite

Voir Prise en main > Appairer avec la GUI.

<!-- feature: settings-bt -->
## Appairer un audio ou un micro Bluetooth

**Où le trouver:** `9. [St] Settings/OS` > `5. Pair BT Audio/Mic`

<!-- section: what -->
### Ce que ça fait

Le même écran audio Bluetooth que Voice & Mic > 4 : l'audio Bluetooth classique n'est pas géré par cette puce. Sa recherche redémarre l'appareil en mode Bluetooth (environ 10 s).

<!-- section: when -->
### Quand l'utiliser

Seulement pour confirmer la limite.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 9. Settings, mettez 5. Pair BT Audio/Mic en surbrillance et pressez la molette.
2. Lisez le message et choisissez la dernière ligne pour quitter.

![Appairer un audio ou un micro Bluetooth: l'élément de menu, en surbrillance](../images/settings-bt-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

« BT AUDIO UNAVAILABLE ».

<!-- section: next -->
### Que faire ensuite

Utilisez le haut-parleur et le micro intégrés. Quittez le mode Bluetooth avec BACK dans le menu BLE, après 5 minutes d'inactivité ou avec n'importe quel élément Wi-Fi ou vocal.

<!-- feature: settings-clock -->
## Horloge, minuterie et fuseau horaire

**Où le trouver:** `9. [St] Settings/OS` > `6. Set Clock & Timer`

<!-- section: what -->
### Ce que ça fait

6. Set Clock & Timer règle le jour, l'heure et une minuterie (désactivée, 5, 15, 30 ou 60 minutes). 7. Time Zone choisit votre fuseau et synchronise l'heure par Wi-Fi.

<!-- section: when -->
### Quand l'utiliser

Après la première utilisation, ou quand l'horloge est fausse.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 9. Settings, mettez 7. Time Zone en surbrillance et pressez la molette ; tournez jusqu'à votre fuseau et pressez la molette.
2. Pour régler l'heure à la main, ouvrez 6. Set Clock & Timer : tournez jusqu'à un champ, pressez pour le modifier, tournez pour changer la valeur, puis pressez à nouveau.
3. Choisissez Save & Exit (ou appuyez sur OK) pour enregistrer.

![Horloge, minuterie et fuseau horaire: l'élément de menu, en surbrillance](../images/settings-clock-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

« TIME ZONE SET » avec « Synced » si le Wi-Fi était disponible ; sinon le fuseau est enregistré et se synchronisera plus tard.

Pas d'heure réseau ? Avec l'appareil branché par le câble USB, ouvrez dans la GUI le panneau « Bases de Home Assist (stockage, horloge, région d'émission) » et appuyez sur « Synchroniser l'horloge de l'appareil avec ce PC » : l'appareil prend l'horloge du PC (« Horloge de l'appareil réglée depuis ce PC. »).

<!-- section: next -->
### Que faire ensuite

Rien d'autre ; les journaux et les points de contrôle portent maintenant la bonne heure.

<!-- feature: settings-radio -->
## Radio Internet et volume de l'appareil

**Où le trouver:** `9. [St] Settings/OS` > `8. Internet Radio`

<!-- section: what -->
### Ce que ça fait

8. Internet Radio diffuse une station sur le haut-parleur intégré (Wi-Fi nécessaire). 9. Device Volume règle le volume des bips, de la voix et de la radio.

<!-- section: when -->
### Quand l'utiliser

Pour un fond sonore, ou pour rendre les bips plus forts ou plus discrets.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 9. Settings, mettez 9. Device Volume en surbrillance, pressez la molette, tournez pour régler le niveau et pressez la molette pour enregistrer.
2. Pour la radio, ouvrez 8. Internet Radio, tournez jusqu'à une station et pressez la molette ; choisissez Stop pour arrêter. OK augmente le volume.

![Radio Internet et volume de l'appareil: l'élément de menu, en surbrillance](../images/settings-radio-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

« VOLUME SAVED » avec le niveau (0 à 21). « RADIO START FAILED » signifie pas de Wi-Fi ou station injoignable.

<!-- section: next -->
### Que faire ensuite

Rien d'autre.

<!-- feature: settings-display -->
## Rotation de l'écran et luminosité

**Où le trouver:** `9. [St] Settings/OS` > `11. Rotate Screen 180`

<!-- section: what -->
### Ce que ça fait

11. Rotate Screen 180 retourne l'affichage. 12. Brightness/Stealth passe par 100 %, 65 %, 35 % et Stealth (anneau LED éteint).

<!-- section: when -->
### Quand l'utiliser

Pour une utilisation de la main gauche, ou pour rester discret.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 9. Settings, mettez 11. Rotate Screen 180 ou 12. Brightness/Stealth en surbrillance et pressez la molette.
2. Pressez à nouveau pour continuer à changer.

![Rotation de l'écran et luminosité: l'élément de menu, en surbrillance](../images/settings-display-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

La carte confirme le nouveau mode ; il est enregistré et conservé après un redémarrage.

<!-- section: next -->
### Que faire ensuite

Rien d'autre.

<!-- feature: settings-clear -->
## Effacer les captures

**Où le trouver:** `9. [St] Settings/OS` > `13. Clear Captures`

<!-- section: what -->
### Ce que ça fait

Efface toutes les télécommandes enregistrées, les badges NFC et le journal du parcours, y compris les copies conservées dans le stockage maison de l'appareil. Les réglages Wi-Fi et IA sont conservés.

<!-- section: when -->
### Quand l'utiliser

Après un test, pour qu'aucun signal capturé ne reste sur l'appareil.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Il demande d'abord, avec NO sélectionné. (Dans les listes enregistrées, [Clear All Remotes] demande aussi d'abord, « Delete all N remotes? » ; la ligne [Clear Saved NFC Tags] ne demande rien : elle efface immédiatement.) Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 9. Settings, mettez 13. Clear Captures en surbrillance et pressez la molette.
2. Tournez jusqu'à YES et pressez la molette pour effacer, ou pressez la molette sur NO pour annuler.

![Effacer les captures: l'élément de menu, en surbrillance](../images/settings-clear-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

« CAPTURE VAULT CLEARED! » : les listes enregistrées sont vides. « VAULT NOT FULLY CLEARED » signifie que les copies du stockage maison n'ont pas pu être supprimées ; une réinitialisation d'usine (Factory Reset) les efface.

<!-- section: next -->
### Que faire ensuite

Avant d'effacer, enregistrez dans le rapport les constats dont vous avez besoin.

<!-- feature: settings-protected -->
## Réinitialisation d'usine et extinction

**Où le trouver:** `9. [St] Settings/OS` > `14. Factory Reset`

<!-- section: what -->
### Ce que ça fait

14. Factory Reset efface tous les réglages, les clés, le code d'appairage et les captures, puis redémarre l'appareil. 15. Power Off Device l'éteint.

<!-- section: when -->
### Quand l'utiliser

Avant de confier l'appareil à quelqu'un d'autre (réinitialisation), ou pour économiser la batterie (extinction).

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Les deux sont protégés : ils ne se choisissent que sur l'appareil lui-même, jamais depuis le PC ni par la voix. La réinitialisation demande d'abord, avec NO sélectionné. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 9. Settings et mettez 14. Factory Reset ou 15. Power Off Device en surbrillance.
2. Pressez la molette. Pour la réinitialisation, tournez jusqu'à YES et pressez la molette pour confirmer.

![Réinitialisation d'usine et extinction: l'élément de menu, en surbrillance](../images/settings-protected-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

Après une réinitialisation, l'appareil redémarre avec les réglages par défaut et un nouveau code d'appairage.

<!-- section: next -->
### Que faire ensuite

Appairez à nouveau la GUI et réglez le Wi-Fi et le fuseau horaire.

<!-- feature: settings-selftest -->
## Autotest du matériel

**Où le trouver:** `9. [St] Settings/OS` > `16. Hardware Self-Test`

<!-- section: what -->
### Ce que ça fait

Vérifie 9 composants : radio Sub-GHz CC1101 (identifiant de la puce et test de bruit en direct), lecteur NFC PN532, récepteur infrarouge, module nRF24 2,4 GHz, carte MicroSD, micro, boucle de test du haut-parleur, RAM interne et radio BLE. Chacun obtient PASS ou FAIL avec un correctif. La ligne infrarouge vérifie aussi que le matériel de temporisation utilisé pour la capture et la relecture IR peut démarrer.

<!-- section: when -->
### Quand l'utiliser

Avant une visite sur site, après une chute, ou quand un balayage signale un défaut ou ne trouve jamais rien.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Il ne fait que lire le matériel et n'émet jamais. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 9. Settings, mettez 16. Hardware Self-Test en surbrillance et pressez la molette.
2. Patientez jusqu'à 20 s environ pendant la vérification de chaque composant ; le test peut finir plus tôt. La GUI reste réactive et peut aussi lancer l'autotest en mode Bluetooth.
3. Lisez la carte de synthèse. Dans la GUI, le panneau Autotest du matériel affiche chaque ligne.

![Autotest du matériel: l'élément de menu, en surbrillance](../images/settings-selftest-menu.png)

![Autotest du matériel: l'écran d'exécution pendant le travail](../images/settings-selftest-run.png)

![Autotest du matériel: la carte de résumé](../images/settings-selftest-done.png)

<!-- section: result -->
### Ce que signifie le résultat

« SELF-TEST: N/M OK », où M est le nombre de composants réellement vérifiés (une ligne BLE ignorée n'est pas comptée). Chaque composant en échec est listé avec son correctif, par exemple « Reseat the CC1101 module » ou, pour le nRF24, « Module not fitted on this board revision ».

Le test émet maintenant un bref bip de 1 kHz et l'écoute avec le micro, et demande au lecteur NFC sa version de firmware. Un haut-parleur coupé est indiqué « not tested », pas comme réussi.

Ligne BLE : en mode normal, la radio BLE n'est pas sondée. La ligne indique le dernier démarrage en mode Bluetooth depuis la mise sous tension, ou « Not checked: BLE runs in BT mode only » (ignorée, pas un échec). Correctif : lancez un scan BLE (l'appareil redémarre en mode Bluetooth), puis lancez l'autotest dans ce mode.

Ligne MicroSD : sans carte, elle affiche FAIL avec un correctif. C'est normal si vous n'avez pas de carte ; cela ne concerne que le lecteur SD USB et la journalisation.

<!-- section: next -->
### Que faire ensuite

Réparez les composants en échec avant de vous fier aux balayages qui en dépendent. L'absence de nRF24 ne concerne que le contrôle MouseJack.

---

Ce guide fait partie d'Axoltek et est publié sous licence Apache-2.0, comme le reste de la documentation (voir REUSE.toml). Les captures d'écran proviennent d'un appareil réel en mode confidentialité, si bien que les adresses, les noms de réseau et les codes sont masqués, et elles sont communes à toutes les langues.
