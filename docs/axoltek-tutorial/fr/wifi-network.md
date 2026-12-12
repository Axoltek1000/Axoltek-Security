<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Wi-Fi et outils réseau

[Retour au sommaire du guide](index.md)

Langues: [English](../en/wifi-network.md) · [Español](../es/wifi-network.md) · [Français](../fr/wifi-network.md) · [Deutsch](../de/wifi-network.md) · [Italiano](../it/wifi-network.md) · [Português](../pt/wifi-network.md) · [日本語](../ja/wifi-network.md) · [한국어](../ko/wifi-network.md) · [简体中文](../zh-Hans/wifi-network.md) · [繁體中文](../zh-Hant/wifi-network.md)

Le menu 1 examine le Wi-Fi autour de vous et, une fois l'appareil connecté à votre propre réseau, surveille ce réseau pour repérer les intrus.

En mode Bluetooth, choisir un élément Wi-Fi redémarre d'abord l'appareil en mode normal (environ 10 s). Les outils LAN, le diagnostic réseau et WireGuard attendent ensuite jusqu'à 20 s que le Wi-Fi enregistré se connecte.

<!-- feature: wifi-scan -->
## Balayer et inspecter les points d'accès

**Où le trouver:** `1. [Wi] Wi-Fi/Network` > `1. Scan & Inspect APs`

<!-- section: what -->
### Ce que ça fait

Liste les réseaux Wi-Fi autour de vous (trois passes, actives et passives, jusqu'à 12 s environ) et note chacun : ouvert, ancien WEP/WPA, WPA2 seul, masqué ou signal fort qui déborde à l'extérieur.

<!-- section: when -->
### Quand l'utiliser

Pour vérifier la sécurité de votre propre Wi-Fi ou voir ce qu'une personne extérieure voit depuis la rue.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Il écoute seulement les annonces des réseaux ; il ne se connecte jamais. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 1. Wi-Fi, mettez 1. Scan & Inspect APs en surbrillance et pressez la molette.
2. Attendez la fin du balayage (jusqu'à 12 s environ ; il se termine dès que les passes sont faites).
3. Tournez la molette pour parcourir les réseaux, les plus à risque d'abord.
4. Appuyez sur la molette ou sur OK pour quitter.

![Balayer et inspecter les points d'accès: l'élément de menu, en surbrillance](../images/wifi-scan-menu.png)

![Balayer et inspecter les points d'accès: la liste des réseaux (noms masqués)](../images/wifi-scan-run.png)

<!-- section: result -->
### Ce que signifie le résultat

Chaque carte affiche la gravité (CRIT, HIGH, MED, LOW ou PASS), le canal et le signal, la faiblesse (WEAK) et le correctif (FIX), par exemple « Enable WPA3-SAE/PMF ». Sur les captures d'écran, les noms de réseau sont masqués sous la forme WiFi-01.

<!-- section: next -->
### Que faire ensuite

Corrigez d'abord le réseau le plus faible sur votre routeur. La commande vocale « scan network » lance ce même balayage.

<!-- feature: wifi-sniff -->
## Écoute des sondes et EAPOL

**Où le trouver:** `1. [Wi] Wi-Fi/Network` > `2. Probe/EAPOL Sniff`

<!-- section: what -->
### Ce que ça fait

Écoute le trafic Wi-Fi pendant 120 secondes et compte les requêtes de sonde (téléphones qui cherchent des réseaux connus), les échanges EAPOL (appareils qui se connectent) et les trames de désauthentification.

<!-- section: when -->
### Quand l'utiliser

Pour voir à quel point les appareils autour de vous sont bavards, ou si quelqu'un déconnecte des appareils du Wi-Fi.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Il ne fait que recevoir, mais il compte aussi les trames des téléphones des passants. Ne collectez que ce dont le test a besoin. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 1. Wi-Fi, mettez 2. Probe/EAPOL Sniff en surbrillance et pressez la molette.
2. Suivez le compte à rebours (120 s). Tournez la molette pour +60 s, ou appuyez sur BACK pour arrêter plus tôt.
3. La ligne 2 indique s'il saute entre les canaux 1 à 13 ou s'il est bloqué sur un canal (par exemple quand l'appareil est connecté à un Wi-Fi).
4. Lisez la carte de fin et appuyez sur la molette ou sur OK.

![Écoute des sondes et EAPOL: l'élément de menu, en surbrillance](../images/wifi-sniff-menu.png)

![Écoute des sondes et EAPOL: l'écran d'exécution pendant le travail](../images/wifi-sniff-run.png)

<!-- section: result -->
### Ce que signifie le résultat

Nombre de sondes, EAPOL, désauthentifications et balises. Zéro trame, même pas de balise, signifie un endroit très calme ou un défaut de réception Wi-Fi. Des trames de désauthentification en rouge signifient qu'un réseau est peut-être attaqué.

<!-- section: next -->
### Que faire ensuite

Si vous voyez des trames de désauthentification sur votre propre réseau, activez les Protected Management Frames (802.11w) sur le routeur.

<!-- feature: wifi-portal -->
## Test de sensibilisation par portail captif

**Où le trouver:** `1. [Wi] Wi-Fi/Network` > `3. Captive Portal AP`

<!-- section: what -->
### Ce que ça fait

Démarre un faux point d'accès Wi-Fi invité avec une page de connexion, pour vérifier si des personnes rejoignent des réseaux inconnus. Il compte les visites et les acceptations ; il ne demande ni ne garde jamais de mot de passe.

<!-- section: when -->
### Quand l'utiliser

Uniquement lors d'un exercice planifié de sensibilisation du personnel, dans vos propres locaux et avec autorisation.

<!-- section: safe -->
### Est-ce sûr et légal ?

> **ÉMET.** Il émet un réseau Wi-Fi que de vraies personnes peuvent rejoindre. Utilisez-le uniquement avec consentement et éteignez-le juste après. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 1. Wi-Fi, mettez 3. Captive Portal AP en surbrillance et pressez la molette. Une liste de réglages s'ouvre ; rien n'est encore émis.
2. Facultatif : tournez jusqu'à 2. Tpl et pressez pour changer la présentation de la page.
3. Tournez jusqu'à 1. [START Captive Portal] et pressez la molette pour le démarrer. Attention : choisir 3. Preset, 4. CloneAP ou 5. Custom SSID démarre aussi le point d'accès avec ce nom.
4. À la fin, choisissez 1. [STOP Portal AP], puis 6. [Back to Menu].

![Test de sensibilisation par portail captif: l'élément de menu, en surbrillance](../images/wifi-portal-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

L'en-tête affiche PORTAL ON avec V (visites) et C (personnes ayant accepté). Des chiffres élevés signifient que le personnel a besoin d'une sensibilisation.

<!-- section: next -->
### Que faire ensuite

Arrêtez le portail, supprimez les comptes dont vous n'avez pas besoin et informez le personnel des risques des Wi-Fi inconnus.

<!-- feature: wifi-wids -->
## Contrôle WIDS des désauthentifications

**Où le trouver:** `1. [Wi] Wi-Fi/Network` > `4. Deauth WIDS Check`

<!-- section: what -->
### Ce que ça fait

Une écoute de 60 secondes comme celle des sondes et EAPOL, centrée sur les attaques par désauthentification (un détecteur d'intrusion sans fil simple).

<!-- section: when -->
### Quand l'utiliser

Quand le Wi-Fi se coupe sans cesse sans raison claire.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Il ne fait que recevoir ; l'appareil n'envoie jamais de trame de désauthentification. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 1. Wi-Fi, mettez 4. Deauth WIDS Check en surbrillance et pressez la molette.
2. Laissez-le tourner 60 s (tournez pour +30 s, BACK pour arrêter).
3. Lisez la carte de fin.

![Contrôle WIDS des désauthentifications: l'élément de menu, en surbrillance](../images/wifi-wids-menu.png)

![Contrôle WIDS des désauthentifications: l'écran d'exécution pendant le travail](../images/wifi-wids-run.png)

<!-- section: result -->
### Ce que signifie le résultat

« Deauth/WIDS Alerts » supérieur à zéro (en rouge) signifie que des trames de désauthentification ont été vues à proximité.

<!-- section: next -->
### Que faire ensuite

Recommencez près du point d'accès ; si les alertes continuent, activez 802.11w sur le routeur et prévenez le responsable du réseau.

<!-- feature: wifi-tripwire -->
## Piège réseau (LAN tripwire)

**Où le trouver:** `1. [Wi] Wi-Fi/Network` > `5. LAN Tripwire`

<!-- section: what -->
### Ce que ça fait

Ouvre des ports de service leurres (comme SSH, SMB ou RDP) sur l'adresse de l'appareil dans votre réseau. Personne ne devrait jamais s'y connecter, donc toute connexion est une alarme.

<!-- section: when -->
### Quand l'utiliser

Comme capteur d'alerte précoce bon marché sur le réseau de la maison ou du bureau.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Il écoute uniquement sur l'appareil lui-même et ne se connecte jamais vers l'extérieur. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Connectez d'abord votre Wi-Fi : 9. Settings > 1. Connect Local WiFi.
2. Ouvrez 1. Wi-Fi, mettez 5. LAN Tripwire en surbrillance et pressez la molette.
3. Pressez la molette pour l'armer ou le désarmer. Tournez la molette pour faire défiler les alertes.
4. Appuyez sur OK/BACK (ou maintenez la molette) pour quitter ; le piège continue en arrière-plan. En mode Bluetooth, l'appareil redémarre d'abord en mode normal et attend le Wi-Fi enregistré.

![Piège réseau (LAN tripwire): l'élément de menu, en surbrillance](../images/wifi-tripwire-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

Chaque alerte affiche l'heure, l'adresse du visiteur et le port, ainsi que les premiers octets envoyés (« peek »). Toute alerte signifie que quelque chose explore votre réseau.

<!-- section: next -->
### Que faire ensuite

Retrouvez l'appareil à cette adresse. Le service d'alerte de la GUI peut envoyer ces alertes sur votre téléphone.

<!-- feature: wifi-baseline -->
## Enregistrer la référence du réseau

**Où le trouver:** `1. [Wi] Wi-Fi/Network` > `6. Set LAN Baseline`

<!-- section: what -->
### Ce que ça fait

Parcourt doucement votre réseau (environ 17 requêtes par seconde, pendant 45 s au maximum) et enregistre la liste des appareils présents. Le balayage peut se terminer plus tôt ; cela compte comme terminé. La surveillance des nouveaux appareils s'y compare.

<!-- section: when -->
### Quand l'utiliser

Une fois, quand vous savez que tous les appareils du réseau sont à vous.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Il demande seulement « qui est là » ; il ne se connecte jamais aux appareils et ne les balaie pas. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Connectez d'abord votre Wi-Fi (9. Settings > 1).
2. Ouvrez 1. Wi-Fi, mettez 6. Set LAN Baseline en surbrillance et pressez la molette.
3. Pressez la molette pour parcourir et enregistrer. Cela remplace toute ancienne référence.
4. Attendez la barre de progression, puis appuyez sur OK/BACK pour quitter (OK pendant le parcours l'annule).

![Enregistrer la référence du réseau: l'élément de menu, en surbrillance](../images/wifi-baseline-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

« Saved baseline: N devs » est le nombre d'appareils enregistrés.

<!-- section: next -->
### Que faire ensuite

Activez 7. New-Device Watch.

<!-- feature: wifi-watch -->
## Surveillance des nouveaux appareils

**Où le trouver:** `1. [Wi] Wi-Fi/Network` > `7. New-Device Watch`

<!-- section: what -->
### Ce que ça fait

Toutes les quelques minutes (10 par défaut), il parcourt le réseau et signale les nouveaux appareils, un changement d'adresse du routeur (signe d'usurpation ARP), des réponses DNS qui semblent détournées et les changements de portail captif.

<!-- section: when -->
### Quand l'utiliser

À la maison ou dans un petit bureau où vous savez quels appareils doivent être là.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Même parcours doux que la référence ; il ne balaie jamais les ports. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Enregistrez d'abord une référence (6. Set LAN Baseline).
2. Ouvrez 1. Wi-Fi, mettez 7. New-Device Watch en surbrillance et pressez la molette.
3. Pressez la molette pour activer ou désactiver la surveillance. Tournez pour faire défiler les alertes.
4. Appuyez sur OK/BACK pour quitter ; la surveillance continue.

![Surveillance des nouveaux appareils: l'élément de menu, en surbrillance](../images/wifi-watch-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

« Base » et « Now » montrent combien d'appareils étaient attendus et combien sont vus. DNS:HIJACK? ou Net:PORTAL en rouge demandent votre attention. Les téléphones à adresse aléatoire peuvent paraître nouveaux chaque jour.

<!-- section: next -->
### Que faire ensuite

Vérifiez les appareils inconnus dans 8. Show LAN Devices et sur votre routeur.

<!-- feature: wifi-devices -->
## Afficher les appareils du réseau

**Où le trouver:** `1. [Wi] Wi-Fi/Network` > `8. Show LAN Devices`

<!-- section: what -->
### Ce que ça fait

Liste les appareils trouvés sur votre réseau avec leur adresse et leur identifiant matériel. Son balayage dure jusqu'à 45 s et peut se terminer plus tôt (terminé). Sur les captures d'écran, les adresses et les identifiants matériels sont masqués.

<!-- section: when -->
### Quand l'utiliser

Pour voir ce qui est sur votre réseau en ce moment.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Liste en lecture seule ; presser la molette lance le même parcours doux que la référence. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 1. Wi-Fi, mettez 8. Show LAN Devices en surbrillance et pressez la molette.
2. Tournez pour faire défiler. Pressez la molette pour parcourir à nouveau.
3. Appuyez sur OK/BACK pour quitter.

![Afficher les appareils du réseau: l'élément de menu, en surbrillance](../images/wifi-devices-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

Un * rouge marque un appareil absent de la référence. Un r marque une adresse aléatoire (privée), courante sur les téléphones. Le routeur apparaît en vert.

<!-- section: next -->
### Que faire ensuite

Identifiez chaque appareil marqué *. Si l'un est inconnu, changez le mot de passe Wi-Fi.

<!-- feature: wifi-diag -->
## Diagnostic réseau

**Où le trouver:** `1. [Wi] Wi-Fi/Network` > `9. Net Diagnostics`

<!-- section: what -->
### Ce que ça fait

Un testeur réseau de poche : détails du lien Wi-Fi, IP/passerelle/DNS, ping, résolution DNS, test d'un port TCP, latence et débit. Une exécution dure 50 s au maximum ; la GUI reste réactive et peut l'arrêter.

<!-- section: when -->
### Quand l'utiliser

Quand « Internet est lent » ou qu'un appareil n'arrive pas à joindre un serveur.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Chaque test ne vise qu'une cible, à votre demande. Ce n'est pas un scanner de ports. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Connectez d'abord un Wi-Fi (9. Settings > 1).
2. Ouvrez 1. Wi-Fi, mettez 9. Net Diagnostics en surbrillance et pressez la molette.
3. Tournez jusqu'à un test et pressez la molette pour le lancer. Utilisez Target> et Port> pour changer ce qui est testé.
4. Appuyez sur OK/BACK (ou choisissez [Back]) pour quitter.

![Diagnostic réseau: l'élément de menu, en surbrillance](../images/wifi-diag-menu.png)

![Diagnostic réseau: l'écran d'exécution pendant le travail](../images/wifi-diag-run.png)

<!-- section: result -->
### Ce que signifie le résultat

PING OK ou PING FAILED, DNS OK ou DNS FAILED, et les temps. Un ping de la passerelle qui échoue désigne le Wi-Fi ; un ping qui marche avec un DNS en échec désigne le DNS.

<!-- section: next -->
### Que faire ensuite

Corrigez la première couche qui échoue (Wi-Fi, puis routeur, puis DNS, puis serveur).

<!-- feature: wifi-wireguard -->
## VPN WireGuard

**Où le trouver:** `1. [Wi] Wi-Fi/Network` > `10. WireGuard VPN`

<!-- section: what -->
### Ce que ça fait

Connecte l'appareil à votre propre serveur VPN WireGuard, pour que son trafic passe par votre VPN sur les réseaux non fiables.

<!-- section: when -->
### Quand l'utiliser

Sur un Wi-Fi public, ou pour joindre votre réseau domestique depuis l'extérieur.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Les clés ne se chargent que par câble USB depuis la GUI et ne sont jamais affichées ni renvoyées. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Chargez les réglages VPN depuis la GUI par USB (onglet Wireless > WireGuard VPN).
2. Sur l'appareil, ouvrez 1. Wi-Fi > 10. WireGuard VPN.
3. Choisissez Connect VPN et pressez la molette. Status / Details affiche l'état.
4. Choisissez Disconnect VPN à la fin ; OK/BACK quitte.

![VPN WireGuard: l'élément de menu, en surbrillance](../images/wifi-wireguard-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

Le titre affiche UP une fois connecté, READY quand c'est configuré mais éteint, et NO CFG si aucun réglage n'est chargé.

<!-- section: next -->
### Que faire ensuite

N'activez Auto-connect que si vous voulez le VPN chaque fois que l'appareil rejoint un Wi-Fi.

<!-- feature: wifi-travel -->
## Routeur de voyage

**Où le trouver:** `1. [Wi] Wi-Fi/Network` > `11. Travel Router`

<!-- section: what -->
### Ce que ça fait

Partage le Wi-Fi rejoint par l'appareil (par exemple celui d'un hôtel) sous la forme de son propre point d'accès protégé, pour que votre ordinateur et votre téléphone ne voient que l'appareil. Il s'éteint après une minuterie (60 minutes par défaut).

<!-- section: when -->
### Quand l'utiliser

En voyage, pour garder vos appareils hors d'un réseau partagé.

<!-- section: safe -->
### Est-ce sûr et légal ?

> **ÉMET.** Il émet un point d'accès Wi-Fi. Utilisez-le uniquement pour vos propres appareils. Le mot de passe n'est affiché que sur l'écran de l'appareil. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Connectez d'abord le Wi-Fi amont (9. Settings > 1).
2. Ouvrez 1. Wi-Fi, mettez 11. Travel Router en surbrillance et pressez la molette.
3. Choisissez Start Hotspot. Choisissez Show SSID + Password pour lire les informations sur l'appareil.
4. Choisissez Stop Hotspot à la fin. [Back] le laisse tourner en arrière-plan.

![Routeur de voyage: l'élément de menu, en surbrillance](../images/wifi-travel-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

La ligne d'état indique le nombre de clients connectés et quand il s'éteindra. Pendant ce temps, le point d'accès d'appairage de l'appareil est coupé : utilisez le câble USB pour la GUI.

<!-- section: next -->
### Que faire ensuite

Arrêtez le point d'accès en partant. Utilisez New Password avant de le partager avec un nouveau groupe.

---

Ce guide fait partie d'Axoltek et est publié sous licence Apache-2.0, comme le reste de la documentation (voir REUSE.toml). Les captures d'écran proviennent d'un appareil réel en mode confidentialité, si bien que les adresses, les noms de réseau et les codes sont masqués, et elles sont communes à toutes les langues.
