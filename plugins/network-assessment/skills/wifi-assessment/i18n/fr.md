<!-- translation: lang=fr source=plugins/network-assessment/skills/wifi-assessment/SKILL.md source-sha256=6eb95f26e225 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Évaluation WiFi

Le sans-fil prolonge le réseau au-delà des murs du bâtiment, et c'est souvent la partie la
moins encadrée du parc. Un SSID faible, un réseau invité plat ou un point d'accès pirate
peuvent donner à un attaquant installé sur le parking le même accès qu'une personne assise à
un bureau. Cette compétence vérifie à la fois la posture de sécurité et l'adéquation réelle de
la couverture.

**Prérequis :** périmètre validé, SSID, sites et bandes de fréquences du périmètre listés dans
`engagement/scope.md`, et travail sous `safety-ruleset` (le relevé passif et la revue de
configuration relèvent du Tier 1 ; toute attaque radio active relève du Tier 2).

## Relevé de site — couverture et radio

- **Cartographiez le signal et la couverture.** Parcourez les sites et relevez la puissance
  du signal, les zones mortes et la propagation excessive au-delà de l'emprise du bâtiment.
  Les trous de couverture posent un problème de disponibilité et de sécurité ; les fuites, un
  problème d'exposition.
- **Notez l'état radio.** Le chevauchement des canaux, les interférences et la contention
  co-canal affectent à la fois la fiabilité et la faisabilité des attaques.

## Revue du chiffrement et de l'authentification

- **Norme de chiffrement.** WPA3 de préférence ; WPA2 acceptable avec réserves ; WEP/WPA ou
  des SSID d'entreprise ouverts sont des constats en eux-mêmes. Signalez les modes de
  transition qui rétrogradent silencieusement vers l'option la plus faible.
- **Modèle d'authentification.** 802.1X/EAP avec une identité par utilisateur l'emporte sur
  une PSK partagée ; une PSK partagée qui ne change jamais et que tout le monde connaît est une
  faiblesse systémique. Vérifiez la méthode EAP et la validation des certificats lorsque
  802.1X est utilisé.
- **Protection des trames de gestion (802.11w).** Vérifiez qu'elle est activée — son absence
  facilite grandement la désauthentification et l'exposition aux jumeaux maléfiques
  (evil twin).

## Point d'accès pirate, jumeau maléfique et séparation

- **Exposition aux points d'accès pirates et aux jumeaux maléfiques.** Détectez les points
  d'accès non autorisés branchés sur le réseau filaire de l'entreprise et les SSID qui usurpent
  le réseau de l'entreprise. Évaluez si le WIDS/WIPS les détecterait et alerterait réellement.
- **Séparation des SSID.** Invités, entreprise, OT et IoT doivent être des réseaux isolés, et
  non de simples SSID différents partageant un VLAN. Vérifiez l'isolation des invités (blocage
  entre clients, aucune route vers l'interne) et que l'OT/IoT ne peut pas atteindre le réseau
  de l'entreprise.

## Consigner les constats

Écrivez chacun dans `engagement/findings/` selon le schéma de `risk-scoring` : quoi, où
(site/SSID, masqués selon les exigences du périmètre), preuve (mesures du relevé, export de
configuration, résultats de détection), impact métier, remédiation (passer à WPA3/802.1X,
activer 802.11w, isoler les SSID, ajuster le WIPS) et références aux référentiels (correspond
au chapitre sans fil du NZISM, à CIS Control 12 « Network Infrastructure Management », aux
mesures connexes de l'Essential Eight). Transmettez les défauts de séparation à
`internal-network-pentest` ; notez via `risk-scoring` ; ordonnancez via
`engagement-orchestrator`.

## Garde-fous

- La désauthentification, la capture de poignées de main (handshakes) et la simulation de
  jumeau maléfique/point d'accès pirate relèvent du Tier 2 — elles perturbent de vrais
  utilisateurs et nécessitent une approbation explicite, une durée limitée et des précautions
  pour ne pas affecter les voisins ou des SSID hors périmètre.
- Droit des radiocommunications : n'effectuez des tests de désauthentification ou de jumeau
  maléfique que dans un environnement blindé ou isolé, ou là où aucune station tierce ne peut
  être affectée, et vérifiez d'abord les règles radio locales (NZ : Radiocommunications Act
  1989 et les General User Radio Licences ; voir `docs/LEGAL.md`). Préférez des contrôles
  passifs (par exemple vérifier que les Protected Management Frames sont obligatoires) à
  l'envoi de trames de désauthentification.
- Tout élément capturé (par ex. une poignée de main PSK) n'est traité que dans des conditions
  autorisées, hors ligne et dans le périmètre ; le cassage se fait sur des systèmes isolés
  approuvés, et l'élément est détruit après la mission. Ne ciblez jamais de réseaux hors
  périmètre.
- Aucun brouillage ni déni de service, quel que soit le tier. Consignez chaque action radio
  active dans `activity-log.md` avec l'heure, le lieu et le SSID.

## L'exécuter avec Axoltek

Sans appareil Axoltek, cette compétence relève de la **méthodologie uniquement, sans
automatisation intégrée** : réalisez le relevé et la revue de configuration à la main et
rédigez les constats selon le schéma de `risk-scoring`.

Avec un appareil Axoltek appairé à cet ordinateur, l'onglet de l'interface graphique
**02 · Sécurité sans fil et physique (appareil Axoltek, domaine 13)** (clé de libellé
`gui.tab_wireless`) aide pour les parties passives :

1. **Appareil Axoltek · appairage et mode autonome** (`gui.rf_card_device`, help id
   `rf.device`) : appairez l'appareil et vérifiez qu'il est connecté.
2. **Quel type de lieu vérifiez-vous ?** (`gui.facility_q`, help id `rf.guided`) et la
   **LISTE DE CONTRÔLE DE LA VISITE SUR SITE** (`gui.rf_fieldwalk_hdr`, help id
   `rf.fieldwalk`) guident la visite du site.
3. **Analyse des captures et constats** (`dev29.an_title`, help id `rf.analyses`) fonctionne
   uniquement en réception. Elle transforme ce que l'appareil a capté en constats que vous
   relisez avant leur enregistrement.

La configuration de l'appareil, les règles radio et tout ce qui émet sont traités par la
compétence `axoltek-device-and-rf-assessment` ; lisez-la avant toute étape radio active.

**En ligne de commande.** Aucun collecteur sans fil en ligne de commande. Utilisez
l'interface graphique.

**Où se trouvent les résultats (dossier de la mission).** Les constats sans fil sont écrits
sous `findings/DOM13-*.md` et apparaissent dans la section sans fil et physique du rapport. Le
score sans fil affiche « Not evaluated » (non évalué) tant qu'aucun véritable contrôle n'a été
effectué : ne présentez jamais cela comme une réussite.

**Tier.** Le relevé passif, l'écoute et la revue de configuration relèvent du Tier 1. Les
tests de désauthentification, de capture de poignées de main et de jumeau maléfique relèvent
du Tier 2, exigent un environnement blindé ou isolé et doivent respecter la note sur le droit
des radiocommunications ci-dessus et `docs/LEGAL.md`. Ne demandez jamais à l'utilisateur de
taper une phrase secrète Wi-Fi ou tout autre mot de passe dans la conversation.

**Comment vérifier.** Ouvrez les constats `DOM13-*` et vérifiez que chacun nomme le site ou le
SSID (masqué selon les exigences du périmètre) et la preuve. Confirmez que `activity-log.md`
liste chaque action radio active avec l'heure, le lieu et le SSID.

---

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers
et noms de compétences restent en anglais. Le fichier `SKILL.md` en anglais fait foi.

## Libellés de l'interface graphique

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.tab_wireless` | 02 · Wireless & physical security (Axoltek device, domain 13) | 02 · Sécurité sans fil et physique (appareil Axoltek, domaine 13) |
| `gui.rf_card_device` | Axoltek device · pairing & standalone mode | Appareil Axoltek · appairage et mode autonome |
| `help.rf.device.title` | Axoltek handheld device | Appareil portable Axoltek |
| `gui.facility_q` | What kind of place are you checking? | Quel type de lieu vérifiez-vous ? |
| `help.rf.guided.title` | Guided walkthrough | Parcours guidé |
| `gui.rf_fieldwalk_hdr` | ON-DEVICE FIELD WALK CHECKLIST (5 CHECKPOINTS) | LISTE DE CONTRÔLE DE LA VISITE SUR SITE (5 POINTS DE CONTRÔLE) |
| `help.rf.fieldwalk.title` | Walk-around checklist | Liste de contrôle du tour du site |
| `dev29.an_title` | Capture analysis and findings | Analyse des captures et constats |
| `help.rf.analyses.title` | Capture analysis and findings | Analyse des captures et constats |
<!-- labels:end -->
