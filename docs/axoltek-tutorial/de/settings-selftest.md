<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Einstellungen und Hardware-Selbsttest

[Zurück zum Inhaltsverzeichnis](index.md)

Sprachen: [English](../en/settings-selftest.md) · [Español](../es/settings-selftest.md) · [Français](../fr/settings-selftest.md) · [Deutsch](../de/settings-selftest.md) · [Italiano](../it/settings-selftest.md) · [Português](../pt/settings-selftest.md) · [日本語](../ja/settings-selftest.md) · [한국어](../ko/settings-selftest.md) · [简体中文](../zh-Hans/settings-selftest.md) · [繁體中文](../zh-Hant/settings-selftest.md)

Menü 9 enthält die Geräteeinstellungen. Drücken Sie OK im Hauptmenü, während Settings hervorgehoben ist, um diese Liste direkt zu öffnen.

<!-- feature: settings-wifi -->
## Mit dem WLAN verbinden

**Wo zu finden:** `9. [St] Settings/OS` > `1. Connect Local WiFi`

<!-- section: what -->
### Was es tut

Sucht nach Netzen, lässt Sie eines wählen und sein Passwort mit dem Rad eingeben und speichert es.

<!-- section: when -->
### Wann man es nutzt

Vor der Nutzung der Netzwerkwerkzeuge, der NTP-Zeit, des Internetradios oder von Ollama.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Das Passwort wird auf dem Gerät gespeichert und erscheint nie auf Bildschirmfotos. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 9. Settings, markieren Sie 1. Connect Local WiFi und drücken Sie das Rad.
2. Drehen Sie zu Ihrem Netz und drücken Sie das Rad.
3. Geben Sie das Passwort ein: Drehen Sie zu jedem Zeichen und drücken Sie das Rad. Drücken Sie OK (oder wählen Sie [SAVE]) zum Speichern.

![Mit dem WLAN verbinden: der Menüeintrag, hervorgehoben](../images/settings-wifi-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

Das Gerät verbindet sich mit dem Netz; die Statusleiste zeigt die Verbindung. Sie können die WLAN-Daten auch aus der GUI senden.

<!-- section: next -->
### Wie es weitergeht

Stellen Sie die Zeitzone ein (7. Time Zone), damit die Uhr synchronisiert.

<!-- feature: settings-ai -->
## KI-Verbindung (Ollama-Host, API-Schlüssel, Anbieter)

**Wo zu finden:** `9. [St] Settings/OS` > `2. Set Ollama IP/Host`

<!-- section: what -->
### Was es tut

2. Set Ollama IP/Host und 3. Set LLM API Key werden mit dem Rad eingegeben. 10. Add LLM / Voice erklärt, dass Cloud-Anbieter aus der GUI hinzugefügt werden.

<!-- section: when -->
### Wann man es nutzt

Um den KI-Tipp oder Sprachanbieter zu nutzen.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Schlüssel bleiben auf dem Gerät und erscheinen nicht auf Bildschirmfotos. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 9. Settings, markieren Sie 2. Set Ollama IP/Host und drücken Sie das Rad.
2. Geben Sie Adresse und Port ein (zum Beispiel 192.168.x.x:11434, mit der Adresse Ihres Servers) und drücken Sie OK zum Speichern.
3. Für einen Schlüssel nutzen Sie 3. Set LLM API Key genauso oder fügen ihn in der GUI ein.

![KI-Verbindung (Ollama-Host, API-Schlüssel, Anbieter): der Menüeintrag, hervorgehoben](../images/settings-ai-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

Der gespeicherte Wert wird von 7. Voice & Mic > 1. Ask Ollama Voice genutzt.

<!-- section: next -->
### Wie es weitergeht

Testen Sie ihn mit 1. Ask Ollama Voice.

<!-- feature: settings-pairing -->
## GUI-Kopplungscode

**Wo zu finden:** `9. [St] Settings/OS` > `4. GUI Pairing Code`

<!-- section: what -->
### Was es tut

Zeigt den 6-stelligen Code, den die GUI zum Koppeln über WLAN braucht, und kann einen neuen erzeugen.

<!-- section: when -->
### Wann man es nutzt

Beim Koppeln über den WLAN-Hotspot oder um einen PC auszusperren, der den alten Code kannte.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Ein neuer Code beendet auch alle bestehenden WLAN-Sitzungen. Dieser Bildschirm wird nie für Bildschirmfotos aufgenommen. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 9. Settings, markieren Sie 4. GUI Pairing Code und drücken Sie das Rad.
2. Tippen Sie den Code in die GUI.
3. Für einen neuen Code drehen Sie zu New PIN und drücken das Rad. Drücken Sie BACK zum Beenden.

![GUI-Kopplungscode: der Menüeintrag, hervorgehoben](../images/settings-pairing-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

Die GUI zeigt das Gerät als gekoppelt.

<!-- section: next -->
### Wie es weitergeht

Siehe Erste Schritte > Mit der GUI koppeln.

<!-- feature: settings-bt -->
## Bluetooth-Audio oder -Mikrofon koppeln

**Wo zu finden:** `9. [St] Settings/OS` > `5. Pair BT Audio/Mic`

<!-- section: what -->
### Was es tut

Derselbe Bluetooth-Audio-Bildschirm wie Voice & Mic > 4: Klassisches Bluetooth-Audio unterstützt dieser Chip nicht. Seine Suche startet das Gerät im Bluetooth-Modus neu (etwa 10 s).

<!-- section: when -->
### Wann man es nutzt

Nur um die Einschränkung zu bestätigen.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 9. Settings, markieren Sie 5. Pair BT Audio/Mic und drücken Sie das Rad.
2. Lesen Sie die Meldung und wählen Sie die letzte Zeile zum Beenden.

![Bluetooth-Audio oder -Mikrofon koppeln: der Menüeintrag, hervorgehoben](../images/settings-bt-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„BT AUDIO UNAVAILABLE“.

<!-- section: next -->
### Wie es weitergeht

Nutzen Sie den eingebauten Lautsprecher und das eingebaute Mikrofon. Den Bluetooth-Modus verlassen Sie mit BACK im BLE-Menü, nach 5 Minuten ohne Bedienung oder mit einem beliebigen WLAN- oder Sprach-Eintrag.

<!-- feature: settings-clock -->
## Uhr, Timer und Zeitzone

**Wo zu finden:** `9. [St] Settings/OS` > `6. Set Clock & Timer`

<!-- section: what -->
### Was es tut

6. Set Clock & Timer stellt Tag und Uhrzeit sowie einen Countdown-Timer ein (aus, 5, 15, 30 oder 60 Minuten). 7. Time Zone wählt Ihre Zone und synchronisiert die Zeit über WLAN.

<!-- section: when -->
### Wann man es nutzt

Nach der ersten Nutzung oder wenn die Uhr falsch geht.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 9. Settings, markieren Sie 7. Time Zone und drücken Sie das Rad; drehen Sie zu Ihrer Zone und drücken Sie das Rad.
2. Für die manuelle Zeit öffnen Sie 6. Set Clock & Timer: Drehen Sie zu einem Feld, drücken Sie zum Bearbeiten, drehen Sie zum Ändern und drücken Sie erneut.
3. Wählen Sie Save & Exit (oder drücken Sie OK) zum Speichern.

![Uhr, Timer und Zeitzone: der Menüeintrag, hervorgehoben](../images/settings-clock-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„TIME ZONE SET“ mit „Synced“, wenn WLAN verfügbar war; sonst wird die Zone gespeichert und später synchronisiert.

Keine Netzwerkzeit? Öffnen Sie bei per USB-Kabel verbundenem Gerät in der GUI das Feld „Home-Assist-Grundlagen (Speicher, Uhr, Senderegion)“ und drücken Sie „Geräteuhr mit diesem PC abgleichen“: Das Gerät übernimmt die Uhr des PCs („Geräteuhr von diesem PC gestellt.“).

<!-- section: next -->
### Wie es weitergeht

Nichts weiter; Protokolle und Kontrollpunkte tragen nun die richtige Zeit.

<!-- feature: settings-radio -->
## Internetradio und Gerätelautstärke

**Wo zu finden:** `9. [St] Settings/OS` > `8. Internet Radio`

<!-- section: what -->
### Was es tut

8. Internet Radio spielt einen Sender über den eingebauten Lautsprecher (WLAN nötig). 9. Device Volume stellt die Lautstärke für Pieptöne, Sprache und Radio ein.

<!-- section: when -->
### Wann man es nutzt

Für Hintergrundton oder um Pieptöne lauter oder leiser zu machen.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 9. Settings, markieren Sie 9. Device Volume, drücken Sie das Rad, drehen Sie zur gewünschten Stufe und drücken Sie das Rad zum Speichern.
2. Für Radio öffnen Sie 8. Internet Radio, drehen Sie zu einem Sender und drücken Sie das Rad; Stop beendet die Wiedergabe. OK erhöht die Lautstärke.

![Internetradio und Gerätelautstärke: der Menüeintrag, hervorgehoben](../images/settings-radio-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„VOLUME SAVED“ mit der Stufe (0-21). „RADIO START FAILED“ bedeutet kein WLAN oder Sender nicht erreichbar.

<!-- section: next -->
### Wie es weitergeht

Nichts weiter.

<!-- feature: settings-display -->
## Bildschirmdrehung und Helligkeit

**Wo zu finden:** `9. [St] Settings/OS` > `11. Rotate Screen 180`

<!-- section: what -->
### Was es tut

11. Rotate Screen 180 stellt die Anzeige auf den Kopf. 12. Brightness/Stealth wechselt zwischen 100 %, 65 %, 35 % und Stealth (LED-Ring aus).

<!-- section: when -->
### Wann man es nutzt

Für Linkshänder oder um unauffällig zu bleiben.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 9. Settings, markieren Sie 11. Rotate Screen 180 oder 12. Brightness/Stealth und drücken Sie das Rad.
2. Drücken Sie erneut, um weiterzuschalten.

![Bildschirmdrehung und Helligkeit: der Menüeintrag, hervorgehoben](../images/settings-display-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

Die Karte bestätigt den neuen Modus; er wird gespeichert und bleibt nach einem Neustart erhalten.

<!-- section: next -->
### Wie es weitergeht

Nichts weiter.

<!-- feature: settings-clear -->
## Aufnahmen löschen

**Wo zu finden:** `9. [St] Settings/OS` > `13. Clear Captures`

<!-- section: what -->
### Was es tut

Löscht alle gespeicherten Fernbedienungen, NFC-Tags und das Protokoll des Rundgangs, einschließlich der Kopien im Heimspeicher des Geräts. WLAN- und KI-Einstellungen bleiben erhalten.

<!-- section: when -->
### Wann man es nutzt

Nach einem Test, damit keine aufgenommenen Signale auf dem Gerät bleiben.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Es fragt zuerst nach, mit NO vorausgewählt. (In den gespeicherten Listen fragt auch [Clear All Remotes] zuerst nach, „Delete all N remotes?“; die Zeile [Clear Saved NFC Tags] fragt nicht nach: Sie löscht sofort.) Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 9. Settings, markieren Sie 13. Clear Captures und drücken Sie das Rad.
2. Drehen Sie zu YES und drücken Sie das Rad zum Löschen, oder drücken Sie das Rad auf NO zum Abbrechen.

![Aufnahmen löschen: der Menüeintrag, hervorgehoben](../images/settings-clear-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„CAPTURE VAULT CLEARED!“: Die gespeicherten Listen sind leer. „VAULT NOT FULLY CLEARED“ bedeutet, dass die Kopien im Heimspeicher nicht entfernt werden konnten; ein Werksreset (Factory Reset) löscht sie.

<!-- section: next -->
### Wie es weitergeht

Übernehmen Sie benötigte Befunde vor dem Löschen in den Bericht.

<!-- feature: settings-protected -->
## Werksreset und Ausschalten

**Wo zu finden:** `9. [St] Settings/OS` > `14. Factory Reset`

<!-- section: what -->
### Was es tut

14. Factory Reset löscht alle Einstellungen, Schlüssel, den Kopplungscode und die Aufnahmen und startet das Gerät neu. 15. Power Off Device schaltet es aus.

<!-- section: when -->
### Wann man es nutzt

Bevor Sie das Gerät weitergeben (Reset) oder um Akku zu sparen (Ausschalten).

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Beide sind geschützt: Sie lassen sich nur am Gerät selbst wählen, nie vom PC oder per Sprache. Der Reset fragt zuerst nach, mit NO vorausgewählt. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 9. Settings und markieren Sie 14. Factory Reset oder 15. Power Off Device.
2. Drücken Sie das Rad. Beim Reset drehen Sie zu YES und drücken das Rad zur Bestätigung.

![Werksreset und Ausschalten: der Menüeintrag, hervorgehoben](../images/settings-protected-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

Nach einem Reset startet das Gerät mit Standardeinstellungen und einem neuen Kopplungscode.

<!-- section: next -->
### Wie es weitergeht

Koppeln Sie die GUI erneut und stellen Sie WLAN und Zeitzone ein.

<!-- feature: settings-selftest -->
## Hardware-Selbsttest

**Wo zu finden:** `9. [St] Settings/OS` > `16. Hardware Self-Test`

<!-- section: what -->
### Was es tut

Prüft 9 Bauteile: Sub-GHz-Funk CC1101 (Chip-Kennung und ein Live-Rauschtest), NFC-Leser PN532, Infrarot-Empfänger, 2,4-GHz-nRF24-Modul, MicroSD-Karte, Mikrofon, Lautsprecher-Loopback, internen RAM und BLE-Funk. Jedes erhält PASS oder FAIL mit einer Abhilfe. Die Infrarot-Zeile prüft außerdem, ob die Timing-Hardware für IR-Aufnahme und -Wiedergabe starten kann.

<!-- section: when -->
### Wann man es nutzt

Vor einem Einsatz vor Ort, nach einem Sturz oder wenn ein Scan einen Fehler meldet oder nie etwas findet.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Er liest nur die Hardware aus und sendet nie. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 9. Settings, markieren Sie 16. Hardware Self-Test und drücken Sie das Rad.
2. Warten Sie bis zu etwa 20 s, während jedes Bauteil geprüft wird; der Test kann früher fertig sein. Die GUI reagiert weiter und kann den Selbsttest auch im Bluetooth-Modus ausführen.
3. Lesen Sie die Zusammenfassung. In der GUI zeigt das Feld Hardware-Selbsttest jede Zeile.

![Hardware-Selbsttest: der Menüeintrag, hervorgehoben](../images/settings-selftest-menu.png)

![Hardware-Selbsttest: der Laufbildschirm während der Arbeit](../images/settings-selftest-run.png)

![Hardware-Selbsttest: die Zusammenfassungskarte](../images/settings-selftest-done.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„SELF-TEST: N/M OK“, wobei M die Zahl der tatsächlich geprüften Bauteile ist (eine übersprungene BLE-Zeile zählt nicht mit). Jedes fehlerhafte Bauteil wird mit Abhilfe aufgeführt, zum Beispiel „Reseat the CC1101 module“ oder beim nRF24 „Module not fitted on this board revision“.

Der Test spielt jetzt einen kurzen 1-kHz-Ton und hört ihn mit dem Mikrofon ab und fragt den NFC-Leser nach seiner Firmware-Version. Ein stummgeschalteter Lautsprecher wird als „not tested“ gemeldet, nicht als bestanden.

BLE-Zeile: Im Normalmodus wird der BLE-Funk nicht geprüft. Die Zeile meldet den letzten Start im Bluetooth-Modus seit dem Einschalten oder „Not checked: BLE runs in BT mode only“ (übersprungen, kein Fehler). Abhilfe: Starten Sie einen BLE-Scan (das Gerät startet im Bluetooth-Modus neu) und führen Sie dort den Selbsttest aus.

MicroSD-Zeile: Ohne eingesetzte Karte zeigt sie FAIL mit einer Abhilfe. Das ist zu erwarten, wenn Sie keine Karte haben; es betrifft nur das USB-SD-Laufwerk und die Protokollierung.

<!-- section: next -->
### Wie es weitergeht

Beheben Sie fehlerhafte Bauteile, bevor Sie Scans vertrauen, die davon abhängen. Ein fehlendes nRF24 betrifft nur die MouseJack-Prüfung.

---

Diese Anleitung ist Teil von Axoltek und steht wie die übrige Dokumentation unter der Lizenz Apache-2.0 (siehe REUSE.toml). Die Bildschirmfotos stammen von einem echten Gerät im Datenschutzmodus, daher sind Adressen, Netzwerknamen und Codes maskiert; sie gelten für alle Sprachen.
