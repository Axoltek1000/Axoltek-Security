<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Geführter Rundgang

[Zurück zum Inhaltsverzeichnis](index.md)

Sprachen: [English](../en/field-walk.md) · [Español](../es/field-walk.md) · [Français](../fr/field-walk.md) · [Deutsch](../de/field-walk.md) · [Italiano](../it/field-walk.md) · [Português](../pt/field-walk.md) · [日本語](../ja/field-walk.md) · [한국어](../ko/field-walk.md) · [简体中文](../zh-Hans/field-walk.md) · [繁體中文](../zh-Hant/field-walk.md)

Menü 8 speichert Funkmesswerte an fünf Kontrollpunkten, während Sie ein Gelände abgehen.

<!-- feature: walk-checkpoints -->
## Kontrollpunkte markieren und weitergehen

**Wo zu finden:** `8. [Wk] Field Walk` > `1. Mark Checkpoint`

<!-- section: what -->
### Was es tut

Ein Rundgang in fünf Schritten (Straßengrenze, Empfang, Arbeitsplätze, Tor/Garage, Serverraum). Beim Markieren eines Punkts werden dort WLAN- und Sub-GHz-Signalpegel gespeichert.

<!-- section: when -->
### Wann man es nutzt

Bei einem Rundgang über ein Gelände, um zu sehen, wie weit Signale nach außen dringen.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Es speichert nur Signalpegel. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Gehen Sie zum als aktiv angezeigten Kontrollpunkt (beginnen Sie mit 1. Street Boundary).
2. Öffnen Sie 8. Field Walk, markieren Sie 1. Mark Checkpoint und drücken Sie das Rad.
3. Die Messung dauert 5 s (drehen für +5 s). Lesen Sie die Karte; sie nennt den nächsten Punkt. Mit 2. Next Checkpoint überspringen Sie einen. Im Bluetooth-Modus braucht Mark Checkpoint WLAN, daher startet das Gerät zuerst im Normalmodus neu.

![Kontrollpunkte markieren und weitergehen: der Menüeintrag, hervorgehoben](../images/walk-checkpoints-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„CHECKPOINT LOGGED!“ mit WLAN-Spitze und Sub-GHz-Pegel. Starkes WLAN an der Straßengrenze bedeutet, dass Ihr Netz draußen empfangbar ist.

Der WLAN-Wert ist der stärkste Messwert eines Access Points, 5 Sekunden lang live an dieser Stelle gemessen: das im WLAN-Scan gewählte Netz, sonst das erste der Liste. „Target AP not heard here“ heißt, dass es hier nicht empfangen wurde.

<!-- section: next -->
### Wie es weitergeht

Markieren Sie alle fünf und lesen Sie dann 4. Walk Summary.

<!-- feature: walk-summary -->
## Rundgang-Zusammenfassung und Zurücksetzen

**Wo zu finden:** `8. [Wk] Field Walk` > `4. Walk Summary`

<!-- section: what -->
### Was es tut

Zeigt, wie viele Kontrollpunkte erledigt sind, und die wichtigsten Messwerte. 3. Reset Walk Log löscht alle fünf für einen Neubeginn.

<!-- section: when -->
### Wann man es nutzt

Am Ende eines Rundgangs oder vor einem neuen.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 8. Field Walk, markieren Sie 4. Walk Summary und drücken Sie das Rad.
2. Für einen Neubeginn wählen Sie stattdessen 3. Reset Walk Log.

![Rundgang-Zusammenfassung und Zurücksetzen: der Menüeintrag, hervorgehoben](../images/walk-summary-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„Completed: N of 5 Checkpoints“ mit den WLAN-Werten an der Straße und den Sub-GHz-Werten am Tor. Die GUI liest dasselbe Protokoll für den Bericht zu Domäne 13.

<!-- section: next -->
### Wie es weitergeht

Übernehmen Sie die Funkbefunde aus der GUI.

---

Diese Anleitung ist Teil von Axoltek und steht wie die übrige Dokumentation unter der Lizenz Apache-2.0 (siehe REUSE.toml). Die Bildschirmfotos stammen von einem echten Gerät im Datenschutzmodus, daher sind Adressen, Netzwerknamen und Codes maskiert; sie gelten für alle Sprachen.
