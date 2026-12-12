<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# NFC-Karten und -Tags (13,56 MHz)

[Zurück zum Inhaltsverzeichnis](index.md)

Sprachen: [English](../en/nfc.md) · [Español](../es/nfc.md) · [Français](../fr/nfc.md) · [Deutsch](../de/nfc.md) · [Italiano](../it/nfc.md) · [Português](../pt/nfc.md) · [日本語](../ja/nfc.md) · [한국어](../ko/nfc.md) · [简体中文](../zh-Hans/nfc.md) · [繁體中文](../zh-Hant/nfc.md)

Menü 3 liest Zutritts- und Fahrkarten sowie Tags, die an die Rückseite des Geräts gehalten werden, und sagt, wie leicht sie sich klonen lassen.

<!-- feature: nfc-capture -->
## NFC-Karte aufnehmen

**Wo zu finden:** `3. [NF] NFC 13.56M` > `1. Capture NFC Badge`

<!-- section: what -->
### Was es tut

Sucht bis zu 15 Sekunden lang nach einer 13,56-MHz-Karte, liest Kennung und Typ (MIFARE Classic, DESFire EV1/EV2/EV3, NTAG...) und speichert sie (8 Plätze) mit einer Sicherheitsbewertung. Es stoppt, sobald eine Karte gelesen ist; Drehen des Rads gibt +15 s. Der Leser arbeitet nur mit 13,56-MHz-Karten und -Tags (MIFARE, DESFire, NTAG, ISO 14443), nicht mit 125-kHz-Proximity-Karten oder Schlüsselanhängern.

<!-- section: when -->
### Wann man es nutzt

Um zu prüfen, wie sicher Ihre eigene Zutritts- oder Fahrkarte ist.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Es liest nur. Lesen Sie nur eigene Karten. Kopieren Sie nie einen Firmenausweis. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 3. NFC, markieren Sie 1. Capture NFC Badge und drücken Sie das Rad.
2. Halten Sie die Karte flach an die Rückseite des Geräts. Wird nichts gefunden, bewegen Sie sie langsam über Rückseite und Kanten.
3. Lesen Sie die erscheinende Karte; drücken Sie das Rad oder OK.

![NFC-Karte aufnehmen: der Menüeintrag, hervorgehoben](../images/nfc-capture-menu.png)

![NFC-Karte aufnehmen: der Laufbildschirm während der Arbeit](../images/nfc-capture-run.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

UID und Typ werden angezeigt. In der Analyseliste der GUI: CLONEABLE oder DEFAULT-KEYS ist High (die Karte ist kopierbar), MIFARE Classic ohne Standardschlüssel ist Medium, DESFire EV2/EV3 ist HARDENED (Low). „PN532 not detected“ ist ein Leserfehler, kein leeres Ergebnis. „NOTHING FOUND“ nach den vollen 15 s ist kein Fehler: Es war keine 13,56-MHz-Karte in Reichweite. Die Karte nennt den Grund: „Only 13.56MHz cards; 125kHz fobs can't be read. Try slowly over the back and edges.“ (nur 13,56-MHz-Karten; 125-kHz-Anhänger lassen sich nicht lesen; langsam über Rückseite und Kanten führen). Viele Gebäude-Schlüsselanhänger und ältere Proximity-Karten arbeiten mit 125 kHz, die diese Hardware gar nicht lesen kann; prüfen Sie den Kartentyp mit dem NFC-Leser eines Telefons. Auf den Bildschirmfotos ist die Kartenkennung (UID) maskiert.

<!-- section: next -->
### Wie es weitergeht

Führen Sie danach 2. MIFARE Key Audit aus. Bei High planen Sie den Wechsel zu DESFire-EV2/EV3-Karten.

<!-- feature: nfc-keyaudit -->
## MIFARE-Schlüsselprüfung

**Wo zu finden:** `3. [NF] NFC 13.56M` > `2. MIFARE Key Audit`

<!-- section: what -->
### Was es tut

Probiert die bekannten Werksschlüssel an der zuletzt aufgenommenen Karte.

<!-- section: when -->
### Wann man es nutzt

Nach dem Aufnehmen einer MIFARE-Classic-Karte.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Es liest nur, an Ihrer eigenen Karte. Der Schlüssel selbst wird nie an den PC geschickt oder in einen Bericht geschrieben. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Nehmen Sie zuerst die Karte auf (1. Capture NFC Badge).
2. Öffnen Sie 3. NFC, markieren Sie 2. MIFARE Key Audit und drücken Sie das Rad.
3. Halten Sie die Karte an der Rückseite, bis die Ergebniskarte erscheint. Drehen Sie das Rad für +15 s, wenn Sie mehr Zeit brauchen.

![MIFARE-Schlüsselprüfung: der Menüeintrag, hervorgehoben](../images/nfc-keyaudit-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„MIFARE KEY VULNERABLE!“ in Rot bedeutet, dass die Karte noch einen Werksschlüssel nutzt und gelesen und kopiert werden kann. „Default Keys Rejected“ ist gut. STOPPED oder ein Leserfehler liefern keine Bewertung.

Die Ablehnungskarte zeigt jetzt „KeyA sector-0 only: 4/4 rejected“. Nur Schlüssel A von Sektor 0 wurde mit 4 Werksschlüsseln getestet; das beweist nicht, dass alle Sektoren sicher sind.

<!-- section: next -->
### Wie es weitergeht

Bitten Sie den Kartenlieferanten, die Schlüssel zu ändern, oder wechseln Sie zu DESFire EV2/EV3.

<!-- feature: nfc-saved -->
## Gespeicherte Tags: emulieren oder klonen

**Wo zu finden:** `3. [NF] NFC 13.56M` > `3. Saved Tags / Play`

<!-- section: what -->
### Was es tut

Listet die aufgenommenen Karten. Wählen Sie eine, gibt sich das Gerät 4 Sekunden lang als diese Karte aus; die Zeile nach der Liste schreibt die erste gespeicherte Karte auf eine Rohkarte.

<!-- section: when -->
### Wann man es nutzt

Um an Ihrem eigenen Leser zu prüfen, ob er eine kopierte Kartenkennung akzeptiert.

<!-- section: safe -->
### Ist es sicher und erlaubt?

> **SENDET.** Es wirkt auf andere Geräte (Kartenemulation und -beschreibung). Nutzen Sie es nur mit eigenem Leser und eigenen Karten. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 3. NFC, markieren Sie 3. Saved Tags / Play und drücken Sie das Rad.
2. Drehen Sie zu einem gespeicherten Tag und drücken Sie das Rad; halten Sie dann die Geräterückseite innerhalb von 4 Sekunden an Ihren Leser.
3. Zum Klonen wählen Sie die Zeile nach den Tags und halten eine Roh- oder „Magic“-Karte an die Rückseite.
4. Wählen Sie die letzte Zeile zum Beenden. Vorsicht: [Clear Saved NFC Tags] löscht alle gespeicherten Tags auf einmal, ohne Rückfrage.

![Gespeicherte Tags: emulieren oder klonen: der Menüeintrag, hervorgehoben](../images/nfc-saved-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„NFC READER POLLED!“ bedeutet, dass der Leser mit dem Gerät kommuniziert hat. Hat Ihre Tür oder Ihr Leser es akzeptiert, vertraut das System allein der Kartenkennung. „NFC TAGS CLEARED“ bedeutet, dass die Clear-Zeile die Liste geleert hat.

<!-- section: next -->
### Wie es weitergeht

Halten Sie einen High-Befund fest und planen Sie stärkere Karten (DESFire EV2/EV3) und bessere Lesereinstellungen.

<!-- feature: nfc-reset -->
## PN532-Bus zurücksetzen

**Wo zu finden:** `3. [NF] NFC 13.56M` > `4. Reset PN532 Bus`

<!-- section: what -->
### Was es tut

Startet die Verbindung zum NFC-Leser und zur Akkuanzeige neu.

<!-- section: when -->
### Wann man es nutzt

Wenn NFC-Lesungen melden, dass der Leser fehlt, oder immer wieder scheitern.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Es startet nur die Verbindung neu. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 3. NFC, markieren Sie 4. Reset PN532 Bus und drücken Sie das Rad.
2. Lesen Sie die Karte und drücken Sie das Rad.

![PN532-Bus zurücksetzen: der Menüeintrag, hervorgehoben](../images/nfc-reset-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„PN532 (0x24): ONLINE“ bedeutet, dass der Leser wieder da ist. STANDBY bedeutet, dass er weiterhin nicht antwortet.

<!-- section: next -->
### Wie es weitergeht

Bleibt er auf STANDBY, setzen Sie das Modul neu ein und starten Sie Settings > 16. Hardware Self-Test.

---

Diese Anleitung ist Teil von Axoltek und steht wie die übrige Dokumentation unter der Lizenz Apache-2.0 (siehe REUSE.toml). Die Bildschirmfotos stammen von einem echten Gerät im Datenschutzmodus, daher sind Adressen, Netzwerknamen und Codes maskiert; sie gelten für alle Sprachen.
