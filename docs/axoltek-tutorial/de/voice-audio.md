<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Sprache und Audio

[Zurück zum Inhaltsverzeichnis](index.md)

Sprachen: [English](../en/voice-audio.md) · [Español](../es/voice-audio.md) · [Français](../fr/voice-audio.md) · [Deutsch](../de/voice-audio.md) · [Italiano](../it/voice-audio.md) · [Português](../pt/voice-audio.md) · [日本語](../ja/voice-audio.md) · [한국어](../ko/voice-audio.md) · [简体中文](../zh-Hans/voice-audio.md) · [繁體中文](../zh-Hant/voice-audio.md)

Menü 7 umfasst Mikrofon, Lautsprecher, Offline-Sprachbefehle und den KI-Helfer.

<!-- feature: voice-ollama -->
## Ollama fragen (KI-Tipp)

**Wo zu finden:** `7. [Au] Voice & Mic` > `1. Ask Ollama Voice`

<!-- section: what -->
### Was es tut

Schickt eine kurze Zusammenfassung der letzten Scans an Ihren lokalen Ollama-KI-Server und zeigt einen einzeiligen Sicherheitstipp. Ohne WLAN oder Ollama zeigt es stattdessen einen eingebauten Tipp.

<!-- section: when -->
### Wann man es nutzt

Für einen schnellen Hinweis in einfacher Sprache nach einem Scan.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Es werden nur Zahlen und Frequenzen gesendet, und nur an die von Ihnen eingestellte Ollama-Adresse. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Stellen Sie zuerst den Server ein: 9. Settings > 2. Set Ollama IP/Host, und verbinden Sie sich mit dem WLAN.
2. Öffnen Sie 7. Voice & Mic, markieren Sie 1. Ask Ollama Voice und drücken Sie das Rad.
3. Warten Sie bis zu 60 s (diese Zeit lässt sich nicht verlängern) und lesen Sie die Karte. Die GUI reagiert in der Zwischenzeit weiter.

![Ollama fragen (KI-Tipp): der Menüeintrag, hervorgehoben](../images/voice-ollama-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„OLLAMA AI RESPONSE“ zeigt den Tipp der KI. „ON-DEVICE AI ADVISOR“ bedeutet, dass der Server nicht erreicht wurde und ein eingebauter Tipp angezeigt wird.

<!-- section: next -->
### Wie es weitergeht

Nehmen Sie den Tipp als Hinweis und prüfen Sie ihn am vollständigen Bericht.

<!-- feature: voice-dbmeter -->
## Schallpegelmesser (dB)

**Wo zu finden:** `7. [Au] Voice & Mic` > `2. Acoustic dB Meter`

<!-- section: what -->
### Was es tut

Misst 30 Sekunden lang (drehen Sie das Rad für +30 s) den Schallpegel und zeigt Mittelwert, Minimum und Maximum sowie, ob Sprache zu hören war.

<!-- section: when -->
### Wann man es nutzt

Um zu prüfen, ob ein Raum für vertrauliche Gespräche leise genug ist, oder um das Mikrofon zu testen.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Es wird nichts aufgezeichnet oder gesendet; nur Pegel werden gemessen. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 7. Voice & Mic, markieren Sie 2. Acoustic dB Meter und drücken Sie das Rad.
2. Beobachten Sie den Live-Pegel. Drehen für +30 s; BACK stoppt.
3. Lesen Sie die Karte.

![Schallpegelmesser (dB): der Menüeintrag, hervorgehoben](../images/voice-dbmeter-menu.png)

![Schallpegelmesser (dB): der Laufbildschirm während der Arbeit](../images/voice-dbmeter-run.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„Average: N dB SPL“ und „Voice / Conversation: ACTIVE“ oder „Quiet Room“. „Mic returns silence“ ist ein Mikrofonfehler.

Der Messer zeigt jetzt „Leq N dB(A) uncal.“ mit Lmin und Lmax: einen A-bewerteten Mittelwert der Schallenergie über die ganze Messung. Das Mikrofon ist nicht kalibriert; vergleichen Sie Werte untereinander, nicht mit einem Schallpegelmesser.

<!-- section: next -->
### Wie es weitergeht

Wenn Gespräche in öffentliche Bereiche dringen, setzen Sie Schallmaskierung ein oder verlegen Sie Besprechungen.

<!-- feature: voice-fox -->
## Fuchsjagd-Ton (Peilton)

**Wo zu finden:** `7. [Au] Voice & Mic` > `3. RF Fox-Hunt Tone`

<!-- section: what -->
### Was es tut

Schaltet einen Ton ein, dessen Höhe steigt, je stärker das Sub-GHz-Signal wird, damit Sie zu einem versteckten Sender gehen können.

<!-- section: when -->
### Wann man es nutzt

Um einen Sender zu finden, den Sie in der Spektrumansicht gesehen haben.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Es empfängt nur auf dem aktuellen Band. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Stellen Sie zuerst das Band ein (2. Sub-GHz > 1. Cycle Band).
2. Öffnen Sie 7. Voice & Mic, markieren Sie 3. RF Fox-Hunt Tone und drücken Sie das Rad, um ihn einzuschalten.
3. Gehen Sie umher; je höher der Ton, desto näher sind Sie.
4. Wählen Sie den Eintrag erneut, um ihn auszuschalten.

![Fuchsjagd-Ton (Peilton): der Menüeintrag, hervorgehoben](../images/voice-fox-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„RF FOX-HUNT TONE: ON“ mit Band und aktuellem Signalpegel.

<!-- section: next -->
### Wie es weitergeht

Ist der Sender gefunden, nehmen Sie das Signal mit 2. Sub-GHz > 3. Capture Remote auf.

<!-- feature: voice-bt -->
## Bluetooth-Kopfhörer koppeln

**Wo zu finden:** `7. [Au] Voice & Mic` > `4. Pair BT Headset`

<!-- section: what -->
### Was es tut

Sucht nach Bluetooth-Audiogeräten. Der Chip des Geräts unterstützt nur Bluetooth Low Energy, daher können klassische Kopfhörer sich nicht verbinden; der Bildschirm sagt das.

<!-- section: when -->
### Wann man es nutzt

Nur um diese Einschränkung zu bestätigen.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 7. Voice & Mic, markieren Sie 4. Pair BT Headset und drücken Sie das Rad.
2. Wählen Sie die Suchzeile: Das Gerät startet im Bluetooth-Modus neu (etwa 10 s). Wählen Sie dann eine beliebige Kopfhörerzeile und lesen Sie die Meldung.
3. Wählen Sie die letzte Zeile zum Beenden.

![Bluetooth-Kopfhörer koppeln: der Menüeintrag, hervorgehoben](../images/voice-bt-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„BT AUDIO UNAVAILABLE“: Nutzen Sie den eingebauten Lautsprecher. Im Bluetooth-Modus lautet die Meldung genauso.

<!-- section: next -->
### Wie es weitergeht

Verlassen Sie den Bluetooth-Modus mit BACK im BLE-Menü, nach 5 Minuten ohne Bedienung oder mit einem beliebigen WLAN- oder Sprach-Eintrag (zum Beispiel 5. Voice Commands); das Gerät startet dann im Normalmodus neu.

<!-- feature: voice-commands -->
## Sprachbefehle

**Wo zu finden:** `7. [Au] Voice & Mic` > `5. Voice Commands`

<!-- section: what -->
### Was es tut

Erkennt kurze gesprochene englische Befehle direkt auf dem Gerät, ohne Internet: Sagen Sie „Hi ESP“ und dann einen Befehl wie „scan network“, „battery status“, „start canary“ oder „volume up“. Ein Befehl öffnet denselben Bildschirm wie das Menü.

<!-- section: when -->
### Wann man es nutzt

Für freihändige Bedienung im Einsatz.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Die Sprache wird auf dem Gerät verarbeitet. Befehle, die etwas ändern (Canary an/aus, Lautstärke), warten, bis Sie zu YES drehen und das Rad drücken; Sprache sendet nie. Im Bluetooth-Modus sind Sprachbefehle aus; wenn Sie 5. Voice Commands wählen, startet das Gerät zuerst im Normalmodus neu. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 7. Voice & Mic, markieren Sie 5. Voice Commands und drücken Sie das Rad.
2. Sagen Sie „Hi ESP“, warten Sie auf den Piepton und sagen Sie den Befehl. Oder drücken Sie das Rad, um ohne Aktivierungswort zu sprechen.
3. Bei einem Befehl, der eine Einstellung ändert, drehen Sie innerhalb von 15 Sekunden zu YES und drücken das Rad.
4. Drücken Sie OK (oder halten Sie das Rad), um zu beenden.

![Sprachbefehle: der Menüeintrag, hervorgehoben](../images/voice-commands-menu.png)

![Sprachbefehle: der Laufbildschirm während der Arbeit](../images/voice-commands-run.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„Heard:“ zeigt den Befehl und „Result:“, was passiert ist. „scan network“ öffnet den Laufbildschirm des WLAN-Scans. „Unavailable“ bedeutet, dass die Sprachmodelle nicht installiert sind.

<!-- section: next -->
### Wie es weitergeht

Schalten Sie 6. Wake Word On/Off ein, um Sprache zu nutzen, ohne diesen Bildschirm zu öffnen.

<!-- feature: voice-wake -->
## Aktivierungswort ein/aus

**Wo zu finden:** `7. [Au] Voice & Mic` > `6. Wake Word On/Off`

<!-- section: what -->
### Was es tut

Schaltet das Mithören im Hintergrund auf „Hi ESP“ ein oder aus. Eingeschaltet funktionieren Sprachbefehle auch im Hauptmenü, und die Einstellung bleibt nach einem Neustart erhalten.

<!-- section: when -->
### Wann man es nutzt

Wenn Sie ständig per Sprache steuern möchten.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Es verbraucht etwas mehr Akku. Andere Mikrofonfunktionen pausieren es, solange sie laufen. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 7. Voice & Mic, markieren Sie 6. Wake Word On/Off und drücken Sie das Rad.
2. Lesen Sie die Karte (WAKE WORD: ON oder OFF).

![Aktivierungswort ein/aus: der Menüeintrag, hervorgehoben](../images/voice-wake-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

ON: Sagen Sie jederzeit „Hi ESP“ und dann einen Befehl. OFF: Das Mikrofon wird freigegeben. Im Bluetooth-Modus ist das Aktivierungswort immer aus; es kommt zurück, wenn das Gerät im Normalmodus neu startet.

<!-- section: next -->
### Wie es weitergeht

Schalten Sie es aus, wenn Sie es nicht brauchen, um Akku zu sparen.

---

Diese Anleitung ist Teil von Axoltek und steht wie die übrige Dokumentation unter der Lizenz Apache-2.0 (siehe REUSE.toml). Die Bildschirmfotos stammen von einem echten Gerät im Datenschutzmodus, daher sind Adressen, Netzwerknamen und Codes maskiert; sie gelten für alle Sprachen.
