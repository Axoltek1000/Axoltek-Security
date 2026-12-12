<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# BadUSB und USB-Werkzeuge

[Zurück zum Inhaltsverzeichnis](index.md)

Sprachen: [English](../en/badusb-usb.md) · [Español](../es/badusb-usb.md) · [Français](../fr/badusb-usb.md) · [Deutsch](../de/badusb-usb.md) · [Italiano](../it/badusb-usb.md) · [Português](../pt/badusb-usb.md) · [日本語](../ja/badusb-usb.md) · [한국어](../ko/badusb-usb.md) · [简体中文](../zh-Hans/badusb-usb.md) · [繁體中文](../zh-Hant/badusb-usb.md)

Menü 6 enthält USB-Sicherheitschecklisten und die Werkzeuge, um die SD-Karte mit einem Computer zu teilen.

<!-- feature: usb-hidcards -->
## USB-Sicherheits-Prüfkarten

**Wo zu finden:** `6. [bU] BadUSB HID` > `1. Safe HID Verify`

<!-- section: what -->
### Was es tut

Die Einträge 1 bis 4 (Safe HID Verify, Run DuckyScript, Check USB Lockout, Reset HID State) zeigen eine Prüfkarte zu Angriffen mit USB-Tastaturen: Prüfen Sie, dass Ihre Computer im gesperrten Zustand unbekannte USB-Tastaturen blockieren. Mit dieser Firmware tippen sie nichts.

<!-- section: when -->
### Wann man es nutzt

Beim Überprüfen der Richtlinien für USB-Geräte.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Sie zeigen nur eine Karte. Die GUI fragt nach einer getippten Bestätigung, weil sie zur Familie der Tastatureingabe-Tests gehören. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 6. BadUSB HID, markieren Sie einen der Einträge 1-4 und drücken Sie das Rad.
2. Lesen Sie die Karte und drücken Sie das Rad.

![USB-Sicherheits-Prüfkarten: der Menüeintrag, hervorgehoben](../images/usb-hidcards-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

Die Karte nennt die Prüfung (zum Beispiel „Win+R Lock-Screen Check“) und die zu prüfende Richtlinie.

Der Kartentitel lautet „GUIDANCE ONLY - not tested“: Es wurde nichts an einen Computer gesendet; es ist eine Checkliste, nie ein bestandener Test.

<!-- section: next -->
### Wie es weitergeht

Prüfen Sie die USB-Gerätesteuerung auf Ihren Computern.

<!-- feature: usb-sddrive -->
## USB-SD-Laufwerk (USB-Testsitzung)

**Wo zu finden:** `6. [bU] BadUSB HID` > `5. USB SD Drive`

<!-- section: what -->
### Was es tut

Startet eine USB-Testsitzung: Der Computer sieht die SD-Karte des Geräts als USB-Laufwerk (nur lesen oder lesen und schreiben). Dafür ist eine MicroSD-Karte nötig; ohne Karte kann die Sitzung nicht starten (siehe die MicroSD-Zeile von Settings > 16. Hardware Self-Test). Die USB-Verbindung der GUI trennt sich während der Sitzung, und das Gerät startet danach neu.

<!-- section: when -->
### Wann man es nutzt

Um Aufnahmen oder Protokolle ohne die GUI von der SD-Karte zu kopieren.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Es ändert die USB-Verbindung, deshalb braucht es ein 2-sekündiges Halten des Rads und wird nie vom PC gestartet. Bei Lesen und Schreiben kann der Computer Dateien ändern oder löschen. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 6. BadUSB HID, markieren Sie 5. USB SD Drive und drücken Sie das Rad.
2. Drehen Sie zu SD drive read-only (empfohlen) und drücken Sie das Rad.
3. Halten Sie das Rad 2 Sekunden gedrückt, um zu bestätigen (OK bricht ab).
4. Kopieren Sie die Dateien und beenden Sie die Sitzung am Gerät. Sie endet nach 15 Minuten von selbst, und das Gerät startet neu.

![USB-SD-Laufwerk (USB-Testsitzung): der Menüeintrag, hervorgehoben](../images/usb-sddrive-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

Der Computer zeigt ein neues Laufwerk. Nach dem Neustart ist das Gerät wieder an seinem normalen USB-Port.

<!-- section: next -->
### Wie es weitergeht

Verbinden Sie die GUI nach dem Neustart erneut.

<!-- feature: usb-info -->
## USB-Modus und Version

**Wo zu finden:** `6. [bU] BadUSB HID` > `6. USB Mode / Build`

<!-- section: what -->
### Was es tut

Erklärt, welche Firmware-Version läuft (Standard oder USB-Tools) und wie man wechselt.

<!-- section: when -->
### Wann man es nutzt

Wenn das Gerät nicht wie erwartet am PC erscheint.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Nur Information. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 6. BadUSB HID, markieren Sie 6. USB Mode / Build und drücken Sie das Rad.
2. Drehen Sie das Rad zum Blättern; drücken Sie OK zum Beenden.

![USB-Modus und Version: der Menüeintrag, hervorgehoben](../images/usb-info-menu.png)

![USB-Modus und Version: der Laufbildschirm während der Arbeit](../images/usb-info-run.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„USB MODE: DEFAULT BUILD“ oder „TOOLS BUILD“ mit den Schritten zur Wiederherstellung.

<!-- section: next -->
### Wie es weitergeht

Seit v2.9.5 kann sich der Standard-Build nach einigen Sekunden von selbst wieder mit dem PC verbinden, wenn der PC das Gerät nicht sieht, nachdem Sie das Kabel im Akkubetrieb ab- und wieder angesteckt haben (das ist auf der Hardware noch nicht bestätigt). Sieht der PC das Gerät weiterhin nicht, stecken Sie das Kabel ab und wieder an, oder halten Sie beim Einstecken des Kabels das Rad gedrückt, um in den Wiederherstellungsmodus zu kommen.

---

Diese Anleitung ist Teil von Axoltek und steht wie die übrige Dokumentation unter der Lizenz Apache-2.0 (siehe REUSE.toml). Die Bildschirmfotos stammen von einem echten Gerät im Datenschutzmodus, daher sind Adressen, Netzwerknamen und Codes maskiert; sie gelten für alle Sprachen.
