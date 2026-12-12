<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Erste Schritte

[Zurück zum Inhaltsverzeichnis](index.md)

Sprachen: [English](../en/getting-started.md) · [Español](../es/getting-started.md) · [Français](../fr/getting-started.md) · [Deutsch](../de/getting-started.md) · [Italiano](../it/getting-started.md) · [Português](../pt/getting-started.md) · [日本語](../ja/getting-started.md) · [한국어](../ko/getting-started.md) · [简体中文](../zh-Hans/getting-started.md) · [繁體中文](../zh-Hant/getting-started.md)

Lernen Sie die Bedienung einmal: Alle Funktionen des Geräts nutzen sie auf dieselbe Weise.

<!-- feature: start-controls -->
## Tasten, Rad und BACK

<!-- section: what -->
### Was es tut

Das Gerät hat ein Rad zum Drehen und Drücken und eine separate Seitentaste, die auf den Bildschirmen OK oder BACK heißt. Drehen bewegt die Markierung, Drücken des Rads öffnet oder startet den markierten Eintrag, und BACK geht zurück oder stoppt.

Seit Firmware v2.9.9 ist die Seitentaste auf jedem Bildschirm die Zurück-Taste (BACK). BACK geht immer genau einen Schritt zurück und sendet, speichert oder löscht nie etwas und antwortet nie mit YES; eine Löschfrage steht immer zuerst auf NO. Wo diese Anleitung „OK drücken, um zurückzugehen“ oder „OK stoppt“ sagt, ist diese Seitentaste gemeint.

<!-- section: when -->
### Wann man es nutzt

Immer, wenn Sie das Gerät ohne PC benutzen.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Das Bewegen durch die Menüs startet nie etwas von selbst. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Drehen Sie im Hauptmenü das Rad, um eines der neun Module (1. Wi-Fi bis 9. Settings) zu markieren.
2. Drücken Sie das Rad, um die Liste des Moduls zu öffnen. Der erste Eintrag ist markiert.
3. Drehen Sie das Rad zum gewünschten Eintrag und drücken Sie es, um ihn zu starten.
4. Drücken Sie BACK, um die Liste zu schließen, oder wählen Sie den letzten Eintrag [Back to Main].
5. Abkürzung: OK im Hauptmenü startet den Haupteintrag des Moduls (Sub-GHz: 3. Capture Remote; Settings: öffnet die Liste).
6. Auf jedem Funktionsbildschirm halten Sie das Rad etwa eine Sekunde gedrückt, um ihn zu verlassen.

![Tasten, Rad und BACK: das Hauptmenü](../images/start-controls-home.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

Die markierte Zeile zeigt, wo Sie sind. Wenn eine Funktion endet, kehren Sie zur Liste zurück, aus der Sie sie gestartet haben.

<!-- section: next -->
### Wie es weitergeht

Lesen Sie den nächsten Abschnitt über den Laufbildschirm und probieren Sie dann Settings > 16. Hardware Self-Test.

<!-- feature: start-runscreen -->
## Der Laufbildschirm (Countdown, Stopp, mehr Zeit)

<!-- section: what -->
### Was es tut

Jeder Scan, jede Aufnahme und jedes Mithören öffnet denselben Laufbildschirm: Name der Funktion, ein Countdown wie „Listening 00:12/00:30“, ein Fortschrittsbalken, Live-Zeilen und eine Fußzeile. Die Fußzeile lautet „BACK/Click=Stop Turn=+15s“ (die Zeit, die Sie hinzufügen können; sie hängt vom Eintrag ab) oder, wenn sich die Zeit nicht verlängern lässt, „BACK or Click = Stop“.

Jeder zeitgesteuerte Eintrag zeigt seine erwartete Dauer. Durchläufe (WLAN-Scan, LAN-Grundbestand, Show LAN Devices, Netzwerkdiagnose, Selbsttest) können vor Ablauf der Zeit fertig sein; das gilt als abgeschlossen, nicht als gestoppt. Aufnahme-Einträge (IR-Aufnahme, Sub-GHz-Aufnahme, NFC-Lesen) stoppen, sobald sie etwas aufgenommen haben. Die GUI bleibt während eines Laufs verbunden, und ihr Stopp-Knopf funktioniert.

<!-- section: when -->
### Wann man es nutzt

Immer, wenn eine Funktion länger als einen Moment dauert.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Der Laufbildschirm selbst sendet nie etwas und bestätigt nichts. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Starten Sie einen beliebigen Scan, zum Beispiel Sub-GHz > 3. Capture Remote.
2. Beobachten Sie den Countdown. Drehen Sie das Rad um eine Raste, um die in der Fußzeile angezeigte Zeit hinzuzufügen (zum Beispiel „Turn=+15s“). Steht in der Fußzeile kein „Turn=“, lässt sich die Zeit nicht verlängern.
3. Drücken Sie jederzeit BACK oder das Rad, um zu stoppen. Das Gerät hält in Sekundenbruchteilen an.
4. Lesen Sie die Abschlusskarte und drücken Sie das Rad oder OK, um weiterzumachen.

![Der Laufbildschirm (Countdown, Stopp, mehr Zeit): der Laufbildschirm während der Arbeit](../images/start-runscreen-run.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

Die Abschlusskarte sagt immer eines von vier Dingen. DONE: Etwas wurde gefunden, oder ein Durchlauf war früher fertig und ist abgeschlossen. NOTHING FOUND: Der Funk hat (fast) die ganze Zeit mitgehört, aber es war nichts da. ERROR: Ein Bauteil fehlt oder funktioniert nicht, mit Begründung. STOPPED: Sie haben vorzeitig gestoppt, das Ergebnis ist unvollständig.

<!-- section: next -->
### Wie es weitergeht

Bei ERROR starten Sie Settings > 16. Hardware Self-Test. Bei NOTHING FOUND gehen Sie näher heran und versuchen es erneut oder hören länger mit.

<!-- feature: start-btmode -->
## Bluetooth-Modus

<!-- section: what -->
### Was es tut

Für Bluetooth muss das Gerät neu starten, weil Sprache und WLAN neben Bluetooth nicht in den Speicher passen. Das Gerät startet im Bluetooth-Modus neu (etwa 10 s), führt den Bluetooth-Eintrag aus und bleibt in diesem Modus, bis Sie ihn verlassen.

<!-- section: when -->
### Wann man es nutzt

Das passiert von selbst, wenn Sie 4. BLE & 2.4G > 1. BLE Device Scan, 2. Tracker/Skimmer oder 4. BadBLE HID Test, 7. Voice & Mic > 4. Pair BT Headset oder 9. Settings > 5. Pair BT Audio/Mic wählen, oder wenn die GUI den BLE-Teil des Selbsttests ausführt.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Der Moduswechsel ist nur ein Neustart; nichts wird gesendet, und nichts startet, was Sie nicht gewählt haben. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Wählen Sie den Bluetooth-Eintrag, zum Beispiel 4. BLE & 2.4G > 1. BLE Device Scan.
2. Der Bildschirm zeigt „Restarting into Bluetooth mode (~10 s)“, und das Gerät startet neu.
3. Die Kopfzeile zeigt jetzt BT MODE, und der Scan startet von selbst. Ausnahme ist BadBLE: Es wartet auf seiner Zeile mit „BT MODE READY / Not started automatically. / Press the wheel on it“, und Sie drücken das Rad selbst.
4. Zum Verlassen drücken Sie BACK im BLE-Menü (oder wählen dort [Back to Main]), lassen das Gerät 5 Minuten unbenutzt oder wählen einen WLAN- oder Sprach-Eintrag. Das Gerät startet im Normalmodus neu (etwa 10 s).

![Bluetooth-Modus: die Neustart-Karte](../images/start-btmode-restart.png)

![Bluetooth-Modus: das BLE-Menü mit der Kopfzeile BT MODE](../images/start-btmode-header.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

Die Ergebnisse überstehen den Neustart und kommen in der GUI und im Bericht an. Im Bluetooth-Modus sind Aktivierungswort und Sprachbefehle aus, und WLAN kann aus sein; nutzen Sie für die GUI daher das USB-Kabel. „BT MODE FAILED“ bedeutet, dass Bluetooth zweimal hintereinander nicht startete und das Gerät in den Normalmodus zurückgekehrt ist.

<!-- section: next -->
### Wie es weitergeht

Um den Bluetooth-Funk selbst zu prüfen, führen Sie Settings > 16. Hardware Self-Test aus, während das Gerät im Bluetooth-Modus ist.

<!-- feature: start-pairing -->
## Mit der GUI koppeln

**Wo zu finden:** `9. [St] Settings/OS` > `4. GUI Pairing Code`

<!-- section: what -->
### Was es tut

Verbindet die Axoltek-Plattform-GUI auf Ihrem PC mit dem Gerät, damit der Reiter Wireless Live-Läufe zeigen, Scans starten und Ergebnisse lesen kann.

<!-- section: when -->
### Wann man es nutzt

Beim ersten Einsatz des Geräts mit einem PC oder nach einem Werksreset.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Über das USB-Kabel koppelt die GUI ohne Code. Über WLAN braucht sie den 6-stelligen Code vom Gerät, und falsche Codes werden gesperrt. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Verbinden Sie das Gerät per USB-Kabel mit dem PC.
2. Öffnen Sie in der GUI den Reiter Wireless, wählen Sie den Kopplungsmodus Auto (oder USB Serial) und drücken Sie Verify & Pair.
3. Ohne Kabel: Verbinden Sie den PC mit dem WLAN-Hotspot des Geräts, Axoltek-Field-Pair, wählen Sie diesen Modus in der GUI, öffnen Sie am Gerät 9. Settings > 4. GUI Pairing Code und tippen Sie den 6-stelligen Code in die GUI.
4. Drücken Sie am Gerät BACK, um den Code-Bildschirm zu schließen.

![Mit der GUI koppeln: der Menüeintrag, hervorgehoben](../images/start-pairing-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

Die GUI zeigt das Gerät als gekoppelt und beginnt, seinen Bildschirm und Status anzuzeigen. Änderungen aus der GUI, etwa das Scharfschalten der Netzwerkfalle oder das Starten von Läufen, brauchen das USB-Kabel.

Nach einem Neustart in den Bluetooth-Modus oder zurück koppelt sich die GUI über USB von selbst neu; über WLAN fragt sie erneut nach dem Code.

Der Datenschutzmodus (Privacy mode), den Sie für Bildschirmfotos in der GUI oder über das USB-Kabel einschalten, maskiert den Kopplungscode, Adressen (192.168.x.x), Netzwerknamen (WiFi-01), Hardware-Adressen, NFC-Kartenkennungen, Bluetooth-Namen und die Uhr. Er bleibt bei einem Neustart in den Bluetooth-Modus aktiv, aber nicht nach dem Ausschalten des Geräts.

<!-- section: next -->
### Wie es weitergeht

Öffnen Sie in der GUI die Karte „Live-Läufe, Selbsttest und Aufnahme-Analyse“, um Läufe zu verfolgen, und drücken Sie dort Geräteanleitung, um diese Anleitung zu öffnen.

---

Diese Anleitung ist Teil von Axoltek und steht wie die übrige Dokumentation unter der Lizenz Apache-2.0 (siehe REUSE.toml). Die Bildschirmfotos stammen von einem echten Gerät im Datenschutzmodus, daher sind Adressen, Netzwerknamen und Codes maskiert; sie gelten für alle Sprachen.
