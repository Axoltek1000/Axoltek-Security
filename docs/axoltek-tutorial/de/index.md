<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Axoltek-Geräteanleitung

Sprachen: [English](../en/index.md) · [Español](../es/index.md) · [Français](../fr/index.md) · [Deutsch](../de/index.md) · [Italiano](../it/index.md) · [Português](../pt/index.md) · [日本語](../ja/index.md) · [한국어](../ko/index.md) · [简体中文](../zh-Hans/index.md) · [繁體中文](../zh-Hant/index.md)

Diese Anleitung erklärt in einfacher Sprache jede Funktion des Axoltek-Handgeräts (ein LilyGO T-Embed CC1101 Plus mit Axoltek OS). Jede Funktion hat dieselben sechs Teile: was sie tut, wann man sie nutzt, ob sie sicher und erlaubt ist, die genauen Tastendrücke, was das Ergebnis bedeutet und wie es weitergeht.

## Bevor Sie beginnen

- Testen Sie nur Geräte, Netze und Karten, die Ihnen gehören oder für die Sie eine schriftliche Erlaubnis haben.
- Funktionen mit dem Hinweis SENDET strahlen Funk-, Infrarot- oder WLAN-Signale aus. Diese sind reguliert. Die Senderegion ist ab Werk auf Neuseeland festgelegt: 315 und 868 MHz werden dort verweigert. Um die Region zu ändern, brauchen Sie das USB-Kabel, den in der GUI eingetippten Regionsnamen und einen Druck auf das Rad am Gerät.
- Jedes Senden wird nach Gerätetyp geprüft: Heizgeräte werden außerhalb ihrer eigenen Fernbedienungsseite immer nur AUSgeschaltet; Tore, Garagentore, Alarmanlagen, Schlösser und Fahrzeuge werden verweigert. Senden ohne Sie am Gerät (unbeaufsichtigtes oder zeitgesteuertes Senden) ist nicht eingebaut.
- Gespeicherte Fernbedienungen, NFC-Tags und Heim-Fernbedienungen liegen im Heimspeicher des Geräts. Hat das Gerät keine Netzwerkzeit, stellen Sie seine Uhr über die GUI (sie nutzt die Uhr Ihres PCs).
- Beginnen Sie mit [Erste Schritte](getting-started.md): Dort werden das Rad, die BACK-Taste und der Laufbildschirm erklärt, den jeder Scan nutzt.
- Bluetooth-Einträge starten das Gerät im Bluetooth-Modus neu (etwa 10 s; die Kopfzeile zeigt BT MODE, das Aktivierungswort ist aus). Sie verlassen ihn mit BACK im BLE-Menü, nach 5 Minuten ohne Bedienung oder indem Sie einen WLAN- oder Sprach-Eintrag wählen. Siehe [Bluetooth-Modus](getting-started.md).
- Wenn ein Scan nichts findet oder „Funkfehler“ meldet, starten Sie Settings > 16. Hardware Self-Test.

## Seiten

1. [Erste Schritte](getting-started.md): Tasten, Rad, BACK, der Laufbildschirm, der Bluetooth-Modus und die Kopplung mit der GUI.
2. [WLAN und Netzwerkwerkzeuge](wifi-network.md): WLAN-Scans, Mithören, der Captive-Portal-Test und die Netzwerkwerkzeuge.
3. [Sub-GHz-Funk (Fernbedienungen)](sub-ghz.md): Fernbedienungen: aufnehmen, festen und wechselnden Code unterscheiden, wiederholen, Spektrum.
4. [NFC-Karten und -Tags (13,56 MHz)](nfc.md): Zutrittskarten und Tags: lesen, Schlüssel prüfen, emulieren.
5. [Bluetooth (BLE) und 2,4 GHz](ble-24ghz.md): Bluetooth-Geräte, Tracker und 2,4-GHz-Tastaturempfänger.
6. [Infrarot](infrared.md): TV-, Beamer- und Heim-Fernbedienungen: aufnehmen, wiederholen, Find my code, eigene Fernbedienungen anlernen, Dateien importieren, Universal-Ausschalten.
7. [BadUSB und USB-Werkzeuge](badusb-usb.md): USB-Prüfkarten, die USB-Testsitzung und Infos zur USB-Version.
8. [Sprache und Audio](voice-audio.md): Sprachbefehle, Aktivierungswort, Schallpegelmesser und KI-Tipps.
9. [Geführter Rundgang](field-walk.md): Ein Rundgang mit fünf Kontrollpunkten über ein Gelände.
10. [Einstellungen und Hardware-Selbsttest](settings-selftest.md): WLAN, KI, Kopplung, Uhr, Ton, Anzeige, Zurücksetzen und der Hardware-Selbsttest.
11. [Der Krisenraum (für die Personen, die entscheiden)](war-room.md): Für die zwei freigebenden Personen, ohne Computerkenntnisse: Nachrichten auf dem Telefon, eine Karte lesen, Zustimmen, Ablehnen oder Warten, und Rückgängigmachen.

---

Diese Anleitung ist Teil von Axoltek und steht wie die übrige Dokumentation unter der Lizenz Apache-2.0 (siehe REUSE.toml). Die Bildschirmfotos stammen von einem echten Gerät im Datenschutzmodus, daher sind Adressen, Netzwerknamen und Codes maskiert; sie gelten für alle Sprachen.

Das Axoltek-Handgerät und seine Firmware sind proprietär und nicht Teil dieses Repositorys. Die Firmware ist unveröffentlicht und fällt nicht unter die Apache License 2.0.
