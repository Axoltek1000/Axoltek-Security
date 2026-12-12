<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Parcours guidé

[Retour au sommaire du guide](index.md)

Langues: [English](../en/field-walk.md) · [Español](../es/field-walk.md) · [Français](../fr/field-walk.md) · [Deutsch](../de/field-walk.md) · [Italiano](../it/field-walk.md) · [Português](../pt/field-walk.md) · [日本語](../ja/field-walk.md) · [한국어](../ko/field-walk.md) · [简体中文](../zh-Hans/field-walk.md) · [繁體中文](../zh-Hant/field-walk.md)

Le menu 8 enregistre des mesures radio à cinq points de contrôle pendant que vous faites le tour d'un site.

<!-- feature: walk-checkpoints -->
## Marquer les points de contrôle et passer au suivant

**Où le trouver:** `8. [Wk] Field Walk` > `1. Mark Checkpoint`

<!-- section: what -->
### Ce que ça fait

Un parcours en cinq étapes (limite de la rue, accueil, postes de travail, portail/garage, salle des serveurs). Marquer un point enregistre les niveaux de signal Wi-Fi et Sub-GHz à cet endroit.

<!-- section: when -->
### Quand l'utiliser

Lors d'un tour d'un site, pour voir jusqu'où les signaux débordent.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Il enregistre seulement des niveaux de signal. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Allez au point de contrôle affiché comme actif (commencez par 1. Street Boundary).
2. Ouvrez 8. Field Walk, mettez 1. Mark Checkpoint en surbrillance et pressez la molette.
3. La mesure dure 5 s (tournez pour +5 s). Lisez la carte ; elle indique le point suivant. Utilisez 2. Next Checkpoint pour en sauter un. En mode Bluetooth, Mark Checkpoint a besoin du Wi-Fi : l'appareil redémarre donc d'abord en mode normal.

![Marquer les points de contrôle et passer au suivant: l'élément de menu, en surbrillance](../images/walk-checkpoints-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

« CHECKPOINT LOGGED! » avec le pic Wi-Fi et le niveau Sub-GHz. Un Wi-Fi fort à la limite de la rue signifie que votre réseau est audible de l'extérieur.

La valeur Wi-Fi est la mesure la plus forte d'un point d'accès relevée en direct à cet endroit pendant 5 secondes : le réseau choisi dans le scan Wi-Fi, sinon le premier de la liste. « Target AP not heard here » signifie qu'il n'a pas été reçu à ce point.

<!-- section: next -->
### Que faire ensuite

Marquez les cinq, puis lisez 4. Walk Summary.

<!-- feature: walk-summary -->
## Résumé et remise à zéro du parcours

**Où le trouver:** `8. [Wk] Field Walk` > `4. Walk Summary`

<!-- section: what -->
### Ce que ça fait

Affiche le nombre de points de contrôle faits et les mesures clés. 3. Reset Walk Log efface les cinq pour recommencer.

<!-- section: when -->
### Quand l'utiliser

À la fin d'un parcours, ou avant un nouveau.

<!-- section: safe -->
### Est-ce sûr et légal ?

**N'émet pas.** Oui. Lisez les règles de [docs/LEGAL.md](../../LEGAL.md) (section 3) avant d'utiliser une fonction qui émet.

<!-- section: steps -->
### Pas à pas

1. Ouvrez 8. Field Walk, mettez 4. Walk Summary en surbrillance et pressez la molette.
2. Pour recommencer, choisissez plutôt 3. Reset Walk Log.

![Résumé et remise à zéro du parcours: l'élément de menu, en surbrillance](../images/walk-summary-menu.png)

<!-- section: result -->
### Ce que signifie le résultat

« Completed: N of 5 Checkpoints » avec les mesures Wi-Fi de la rue et Sub-GHz du portail. La GUI lit le même journal pour le rapport du domaine 13.

<!-- section: next -->
### Que faire ensuite

Enregistrez les constats sans fil depuis la GUI.

---

Ce guide fait partie d'Axoltek et est publié sous licence Apache-2.0, comme le reste de la documentation (voir REUSE.toml). Les captures d'écran proviennent d'un appareil réel en mode confidentialité, si bien que les adresses, les noms de réseau et les codes sont masqués, et elles sont communes à toutes les langues.
