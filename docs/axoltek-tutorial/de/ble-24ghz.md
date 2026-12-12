<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Bluetooth (BLE) und 2,4 GHz

[Zurück zum Inhaltsverzeichnis](index.md)

Sprachen: [English](../en/ble-24ghz.md) · [Español](../es/ble-24ghz.md) · [Français](../fr/ble-24ghz.md) · [Deutsch](../de/ble-24ghz.md) · [Italiano](../it/ble-24ghz.md) · [Português](../pt/ble-24ghz.md) · [日本語](../ja/ble-24ghz.md) · [한국어](../ko/ble-24ghz.md) · [简体中文](../zh-Hans/ble-24ghz.md) · [繁體中文](../zh-Hant/ble-24ghz.md)

Menü 4 listet Bluetooth-Low-Energy-Geräte in der Nähe, sucht nach Trackern und prüft Funkempfänger von Tastaturen. Die Bluetooth-Einträge starten das Gerät zuerst im Bluetooth-Modus neu (siehe [Bluetooth-Modus](getting-started.md)).

<!-- feature: ble-scan -->
## BLE-Gerätescan

**Wo zu finden:** `4. [BL] BLE & 2.4G` > `1. BLE Device Scan`

<!-- section: what -->
### Was es tut

Sucht 15 Sekunden lang nach Bluetooth-Low-Energy-Geräten und meldet ihre Anzahl, Tracker, mögliche Kartenskimmer und das stärkste Gerät.

<!-- section: when -->
### Wann man es nutzt

Um zu sehen, welche Bluetooth-Geräte in der Nähe sind, zum Beispiel in einem Besprechungsraum.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Es hört nur, aber Gerätenamen und -adressen können personenbezogene Daten sein. Behalten Sie nur, was Sie brauchen. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 4. BLE & 2.4G, markieren Sie 1. BLE Device Scan und drücken Sie das Rad.
2. Der Bildschirm zeigt „Restarting into Bluetooth mode (~10 s)“, und das Gerät startet neu. Danach zeigt die Kopfzeile BT MODE, und der Scan läuft von selbst 15 s lang (drehen für +15 s, BACK zum Stoppen). Die Ergebnisse überstehen den Neustart und kommen in der GUI an.
3. Lesen Sie die Karte.

![BLE-Gerätescan: der Menüeintrag, hervorgehoben](../images/ble-scan-menu.png)

![BLE-Gerätescan: der Laufbildschirm während der Arbeit](../images/ble-scan-run.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„BLE devices: N“. Gelb markierte Tracker verdienen einen Blick. Auf den Bildschirmfotos sind die Namen der Bluetooth-Geräte maskiert. „No BLE advertisers“ bedeutet, dass der Funk lief und nichts in der Nähe war. „The BLE radio did not start“ ist ein Fehler.

<!-- section: next -->
### Wie es weitergeht

Nutzen Sie 2. Tracker/Skimmer, um sich auf Tracker zu konzentrieren. So verlassen Sie den Bluetooth-Modus: Drücken Sie BACK in diesem Menü, lassen Sie das Gerät 5 Minuten unbenutzt oder wählen Sie einen beliebigen WLAN- oder Sprach-Eintrag; das Gerät startet dann im Normalmodus neu.

<!-- feature: ble-tracker -->
## Tracker- und Skimmer-Suche

**Wo zu finden:** `4. [BL] BLE & 2.4G` > `2. Tracker/Skimmer`

<!-- section: what -->
### Was es tut

Ein 30-Sekunden-Bluetooth-Scan (im Bluetooth-Modus), ausgerichtet auf bekannte Tracker-Typen (etwa AirTag-ähnliche Anhänger) und skimmer-ähnliche Geräte.

<!-- section: when -->
### Wann man es nutzt

Wenn Sie vermuten, verfolgt zu werden, oder dass ein Kartenterminal manipuliert wurde.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Es hört nur. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 4. BLE & 2.4G, markieren Sie 2. Tracker/Skimmer und drücken Sie das Rad.
2. Bewegen Sie sich nach dem Neustart in den Bluetooth-Modus während der 30 s langsam umher; drehen für +30 s.
3. Lesen Sie die Karte.

![Tracker- und Skimmer-Suche: der Menüeintrag, hervorgehoben](../images/ble-tracker-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„Trackers:“ nennt den gefundenen Tracker-Typ. Ein starkes Signal, das Ihnen überallhin folgt, ist das Warnzeichen.

<!-- section: next -->
### Wie es weitergeht

Durchsuchen Sie Tasche und Auto; bei Skimmern informieren Sie den Betreiber des Terminals. So verlassen Sie den Bluetooth-Modus: Drücken Sie BACK in diesem Menü, lassen Sie das Gerät 5 Minuten unbenutzt oder wählen Sie einen beliebigen WLAN- oder Sprach-Eintrag; das Gerät startet dann im Normalmodus neu.

<!-- feature: ble-mousejack -->
## nRF24-MouseJack-Prüfung

**Wo zu finden:** `4. [BL] BLE & 2.4G` > `3. nRF24 MouseJack`

<!-- section: what -->
### Was es tut

Durchsucht die 2,4-GHz-Kanäle vieler Funktastaturen und -mäuse nach Empfängern, die eingeschleuste Tastatureingaben annehmen könnten.

<!-- section: when -->
### Wann man es nutzt

Um Ihre eigenen Funktastaturen und -mäuse zu prüfen.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Es empfängt nur. Testen Sie nur eigene Tastaturen und Mäuse. Dieser Teil braucht das optionale nRF24-Modul. Es braucht den Bluetooth-Modus nicht. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 4. BLE & 2.4G, markieren Sie 3. nRF24 MouseJack und drücken Sie das Rad.
2. Benutzen Sie während des Suchlaufs Tastatur oder Maus in der Nähe.
3. Lesen Sie die Karte.

![nRF24-MouseJack-Prüfung: der Menüeintrag, hervorgehoben](../images/ble-mousejack-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„RISK: HID Dongle Candidate!“ bedeutet, dass ein möglicherweise verwundbarer Empfänger gesehen wurde. ERROR mit „may not be fitted“ bedeutet, dass diese Platine kein nRF24-Modul hat; es gibt keine Bewertung.

<!-- section: next -->
### Wie es weitergeht

Aktualisieren Sie die Firmware des Empfängers (zum Beispiel Logitech Unifying) oder ersetzen Sie ihn durch ein Bluetooth-Modell.

<!-- feature: ble-badble -->
## BadBLE-HID-Prüfung

**Wo zu finden:** `4. [BL] BLE & 2.4G` > `4. BadBLE HID Test`

<!-- section: what -->
### Was es tut

Sucht 20 s lang (drehen für +10 s) nach Bluetooth-Tastaturen und anderen Eingabegeräten in der Nähe, mit denen sich ein Computer koppeln könnte.

<!-- section: when -->
### Wann man es nutzt

Um zu prüfen, dass Ihre Computer sich nicht mit unbekannten Bluetooth-Tastaturen koppeln.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Mit dieser Firmware scannt es nur. Die GUI fragt trotzdem nach einer getippten Bestätigung, weil es zur Familie der Tastatureingabe-Tests gehört. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 4. BLE & 2.4G, markieren Sie 4. BadBLE HID Test und drücken Sie das Rad. Das Gerät startet im Bluetooth-Modus neu und landet wieder auf dieser Zeile mit „BT MODE READY / Not started automatically. / Press the wheel on it“: Der Test startet nie von selbst, drücken Sie also erneut das Rad, um ihn auszuführen.
2. Lesen Sie die Karte.

![BadBLE-HID-Prüfung: der Menüeintrag, hervorgehoben](../images/ble-badble-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„WARN: Open BLE HID in range“ bedeutet, dass ein Bluetooth-Eingabegerät in der Nähe sendet. „PASS: No Rogue BLE HID Found“ ist gut.

<!-- section: next -->
### Wie es weitergeht

Sorgen Sie dafür, dass Ihre Computer Bluetooth-Geräte nur nach Zustimmung eines Benutzers koppeln. So verlassen Sie den Bluetooth-Modus: Drücken Sie BACK in diesem Menü, lassen Sie das Gerät 5 Minuten unbenutzt oder wählen Sie einen beliebigen WLAN- oder Sprach-Eintrag; das Gerät startet dann im Normalmodus neu.

---

Diese Anleitung ist Teil von Axoltek und steht wie die übrige Dokumentation unter der Lizenz Apache-2.0 (siehe REUSE.toml). Die Bildschirmfotos stammen von einem echten Gerät im Datenschutzmodus, daher sind Adressen, Netzwerknamen und Codes maskiert; sie gelten für alle Sprachen.
