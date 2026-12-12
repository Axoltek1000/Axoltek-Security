<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Sub-GHz-Funk (Fernbedienungen)

[Zurück zum Inhaltsverzeichnis](index.md)

Sprachen: [English](../en/sub-ghz.md) · [Español](../es/sub-ghz.md) · [Français](../fr/sub-ghz.md) · [Deutsch](../de/sub-ghz.md) · [Italiano](../it/sub-ghz.md) · [Português](../pt/sub-ghz.md) · [日本語](../ja/sub-ghz.md) · [한국어](../ko/sub-ghz.md) · [简体中文](../zh-Hans/sub-ghz.md) · [繁體中文](../zh-Hant/sub-ghz.md)

Menü 2 arbeitet mit Funkfernbedienungen für Tore, Garagen, Alarmanlagen und Steckdosen (315, 433,92, 868 und 915 MHz). Es sagt Ihnen, ob eine Fernbedienung leicht zu kopieren ist.

<!-- feature: subghz-band -->
## Band wechseln

**Wo zu finden:** `2. [Sb] Sub-GHz RF` > `1. Cycle Band (NZ/AU)`

<!-- section: what -->
### Was es tut

Schaltet den Sub-GHz-Funk auf das nächste Band: 433,92, 315, 868,35 und 915 MHz, und zeigt dort den Rauschpegel.

<!-- section: when -->
### Wann man es nutzt

Bevor Sie eine Fernbedienung auf einem anderen Band aufnehmen. In Neuseeland und Australien nutzen die meisten Fernbedienungen 433,92 MHz.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Es stimmt nur den Empfänger ab. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 2. Sub-GHz, markieren Sie 1. Cycle Band (NZ/AU) und drücken Sie das Rad.
2. Wiederholen Sie, bis die Karte das gewünschte Band zeigt.
3. Drücken Sie das Rad oder OK, um die Karte zu schließen.

![Band wechseln: der Menüeintrag, hervorgehoben](../images/subghz-band-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

Ein „Live Noise Floor“ um -100 dBm ist ein ruhiges Band. „RADIO FAULT: CC1101 missing“ in Rot bedeutet, dass das Funkmodul nicht funktioniert.

Das Grundrauschen wird als Bereich („Noise floor A..B dBm (4x)“) aus vier eingeschwungenen Messungen angezeigt. „RSSI floor stuck“ heißt, dass das Funkmodul nicht wirklich empfängt: führen Sie den Selbsttest aus.

<!-- section: next -->
### Wie es weitergeht

Band unbekannt? Nutzen Sie 2. Freq Hopper Sweep, während Sie die Fernbedienung drücken.

<!-- feature: subghz-hopper -->
## Frequenzsuchlauf

**Wo zu finden:** `2. [Sb] Sub-GHz RF` > `2. Freq Hopper Sweep`

<!-- section: what -->
### Was es tut

Hört nacheinander auf 315, 433,92, 868 und 915 MHz (1 Sekunde pro Band, 2 Durchgänge: insgesamt 8 Sekunden) und meldet das stärkste Signal.

<!-- section: when -->
### Wann man es nutzt

Um das Band einer Fernbedienung zu finden: Drücken Sie sie während des Suchlaufs immer wieder.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Es empfängt nur. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 2. Sub-GHz, markieren Sie 2. Freq Hopper Sweep und drücken Sie das Rad.
2. Drücken Sie während des Suchlaufs immer wieder die Taste der Fernbedienung nahe am Gerät.
3. Lesen Sie die Abschlusskarte.

![Frequenzsuchlauf: der Menüeintrag, hervorgehoben](../images/subghz-hopper-menu.png)

![Frequenzsuchlauf: der Laufbildschirm während der Arbeit](../images/subghz-hopper-run.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„Strongest: X MHz“ mit einer Spitze über -82 dBm bedeutet, dass dort ein Signal gefunden wurde. „No carrier“ bedeutet, dass nichts Starkes zu hören war. „CC1101 RSSI floor stuck“ ist ein Funkfehler, kein ruhiges Band.

Der Durchlauf hört auf jedem der 4 Bänder 1 Sekunde, zweimal. Halten Sie die Fernbedienungstaste während des ganzen Durchlaufs gedrückt: ein kurzer Druck wird leicht verpasst.

<!-- section: next -->
### Wie es weitergeht

Stellen Sie das Band auf die stärkste Frequenz und nehmen Sie dann auf.

<!-- feature: subghz-capture -->
## Fernbedienung aufnehmen und prüfen, ob sie kopierbar ist

**Wo zu finden:** `2. [Sb] Sub-GHz RF` > `3. Capture Remote`

<!-- section: what -->
### Was es tut

Hört bis zu 30 Sekunden lang auf bis zu 3 Drücke derselben Taste einer Funk-Fernbedienung (zwischen den Drücken wartet es, bis Sie loslassen, damit ein langer Druck nie doppelt zählt), vergleicht sie und zeigt, ob die Fernbedienung einen festen Code (leicht kopierbar) oder einen Wechselcode (ändert sich bei jedem Druck) nutzt. Nur ein FIXED-Code (identische Drücke) wird abspielbar in der Liste mit 8 Plätzen gespeichert. Ein ROLLING- oder UNKNOWN-Code wird nur als Nachweis aufbewahrt und nie abgespielt. Ein einzelner Druck wird nie als abspielbar gespeichert. Eine Infrarot-Fernbedienung wird schon beim ersten Druck aufgenommen.

<!-- section: when -->
### Wann man es nutzt

Um zu prüfen, wie sicher die Fernbedienung Ihres eigenen Tors, Ihrer Garage, Alarmanlage oder Steckdose ist.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Es empfängt nur. Nehmen Sie nur eigene Fernbedienungen auf. Nehmen Sie nie einen Autoschlüssel auf und senden Sie ihn nie erneut. Fernbedienungen mit Wechselcode werden nur aufgenommen und eingeordnet, nie abgespielt. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Stellen Sie zuerst das richtige Band ein (1. Cycle Band).
2. Öffnen Sie 2. Sub-GHz, markieren Sie 3. Capture Remote und drücken Sie das Rad (oder drücken Sie OK im Hauptmenü, während Sub-GHz markiert ist).
3. Halten Sie die Fernbedienung nahe ans Gerät und drücken Sie DIESELBE Taste bis zu 3-mal im Abstand von etwa 1 Sekunde; lassen Sie dazwischen los (der Bildschirm zeigt „Press 1/3“ und „Release the button“). Drehen Sie das Rad für +30 s, wenn Sie mehr Zeit brauchen.
4. Lesen Sie die Karte: „FIXED CODE SAVED!“ bedeutet, dass der Code abspielbar gespeichert wurde; „EVIDENCE ONLY: ...“ („Kept as evidence only - rolling/unknown: no replay“) bedeutet, dass er aufgezeichnet wurde, aber nie abgespielt wird. Drücken Sie das Rad, um die Karte zu schließen.
5. Drücken Sie in der GUI unter „Aufnahme-Analyse und Befunde“ auf Analysen laden, um die Bewertung zu sehen. Die GUI-Schaltfläche „Fernbedienung einstufen (3-mal drücken)“ erledigt alle drei Drücke in einem Lauf.

![Fernbedienung aufnehmen und prüfen, ob sie kopierbar ist: der Menüeintrag, hervorgehoben](../images/subghz-capture-menu.png)

![Fernbedienung aufnehmen und prüfen, ob sie kopierbar ist: der Laufbildschirm während der Arbeit](../images/subghz-capture-run.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

FIXED (High): bei jedem Druck derselbe Code, wer ihn einmal aufzeichnet, kann ihn wiederholen. ROLLING (Low): Der Code ändert sich bei jedem Druck und widersteht einfachem Wiederholen. UNKNOWN (Info): Die Drücke passten nicht sauber zusammen; nehmen Sie näher an der Antenne erneut auf. „1 press: press 2-3 times“ bedeutet, dass nur ein Druck gehört wurde: Starten Sie erneut und drücken Sie öfter. „Nothing in 30 s“ bedeutet, dass der Funk funktionierte, aber nichts hörte. ROLLING- und UNKNOWN-Codes werden nur als Nachweis aufbewahrt (ihre Roh-Timings werden nicht gespeichert), und das Gerät spielt sie nie ab.

Die Code-Bezeichnung zeigt, was dekodiert wurde: „OOK PT2262/EV1527“ steht nur für einen vollständigen Frame mit 24 oder 25 Bit; andere vollständige Frames heißen „OOK fixed-length (N-bit frame)“; ein kurzer oder beschädigter Frame heißt „Unknown OOK (partial N bits)“ und zählt als UNKNOWN.

<!-- section: next -->
### Wie es weitergeht

Ersetzen Sie bei einer FIXED-Fernbedienung den Empfänger durch ein Wechselcode-Modell oder aktualisieren Sie seine Firmware. Mit Befunde übernehmen in der GUI kommt die Bewertung in den Bericht.

<!-- feature: subghz-saved -->
## Gespeicherte Fernbedienungen (abspielen)

**Wo zu finden:** `2. [Sb] Sub-GHz RF` > `4. Saved Remotes (Play)`

<!-- section: what -->
### Was es tut

Listet die aufgenommenen Fernbedienungen (Funk und Infrarot teilen sich eine Liste mit 8 Plätzen). Wählen Sie eine aus, um sie abzuspielen (eine saubere Kopie) oder zu löschen. Nur FIXED-Codes und vollständige Infrarot-Codes lassen sich abspielen. Mit [?] markierte Funk-Einträge lassen sich nicht abspielen: Ein Wechselcode zeigt „ROLLING: never replayed“, ein ungeprüfter (zum Beispiel von älterer Firmware gespeicherter) zeigt „UNKNOWN: re-capture to verify“.

<!-- section: when -->
### Wann man es nutzt

Um an eigenen Geräten zu zeigen, dass eine Festcode-Fernbedienung kopiert werden kann.

<!-- section: safe -->
### Ist es sicher und erlaubt?

> **SENDET.** Es sendet. Senden Sie aufgezeichnete Signale nur an Ihre eigenen Geräte erneut. Fernbedienungen mit Wechselcode und ungeprüfte Fernbedienungen werden nie abgespielt. Die Senderegion ist ab Werk auf Neuseeland festgelegt, und das Gerät verweigert Bänder, die in dieser Region nicht erlaubt sind (315 und 868 MHz in Neuseeland). Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 2. Sub-GHz, markieren Sie 4. Saved Remotes (Play) und drücken Sie das Rad.
2. Drehen Sie zu einer gespeicherten Fernbedienung (RF oder IR mit ihrem Code) und drücken Sie das Rad: Eine Karte mit Play, Delete und Back öffnet sich („Play (locked)“ bei einem Eintrag, der nicht abgespielt werden kann).
3. Wählen Sie Play: Ein Frame wird sofort gesendet. Drücken Sie auf der Ergebniskarte das Rad, um zur Karte Play / Delete / Back zurückzukehren, oder OK zum Beenden.
4. Um einen einzelnen Eintrag zu entfernen, wählen Sie Delete: „DELETE REMOTE N?“ (Click = Yes, OK = No). [Clear All Remotes] entfernt alle IR- und Sub-GHz-Einträge, aber erst nach „Delete all N remotes?“ (Click = Yes, OK = No). Übernehmen Sie Ihre Befunde vorher.

![Gespeicherte Fernbedienungen (abspielen): der Menüeintrag, hervorgehoben](../images/subghz-saved-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„SINGLE-FRAME PLAY TX!“ bedeutet, dass gesendet wurde: ein sauberer Frame und die Pause, die die Fernbedienung zwischen Frames lässt, 5-mal wie eine gehaltene Taste, auf der exakten Frequenz der Aufnahme. IR-Einträge zeigen die Infrarot-Karte mit Trägerwechsel (siehe Infrarot). „PLAY FAILED“ bedeutet, dass nichts gesendet wurde (zum Beispiel ist das Band gesperrt oder das Funkmodul fehlt). „NOT PLAYABLE“ mit „Kept as evidence only - rolling/unknown: no replay“ bedeutet, dass der Eintrag ein Wechselcode oder ein ungeprüfter Code ist: Nehmen Sie ihn mit 2-3 Drücken erneut auf. „REMOTES CLEARED“ bedeutet, dass Clear All Remotes die ganze Liste geleert hat. In der GUI listet das Feld „Gespeicherte Fernbedienungen auf dem Gerät“ dieselben Einträge mit einer Schaltfläche Löschen für jeden (Abspielen nur bei abspielbaren Einträgen, mit der getippten Bestätigung).

<!-- section: next -->
### Wie es weitergeht

Hat Ihr Empfänger auf die Kopie reagiert, halten Sie das als Befund fest und planen Sie den Umstieg auf Wechselcode.

<!-- feature: subghz-universal -->
## Universalfernbedienung

**Wo zu finden:** `2. [Sb] Sub-GHz RF` > `5. Universal Remote`

<!-- section: what -->
### Was es tut

Sendet Ein-/Aus-Codes für 9 TV- und Projektormarken per Infrarot (LG/Vizio, Samsung, Sony, Panasonic, Philips RC5 und RC6, TCL/Hisense Roku, Toshiba und Epson-Projektor, jede mit eigenem Protokoll und Träger), danach einen kurzen 433,92-MHz-Burst, mit Fortschritt und Stopp. Klimaanlagen, Wärmepumpen, Heizgeräte, Ventilatoren und andere Smart-Home-Geräte sind in diesem Lauf nicht enthalten: Nutzen Sie für diese 3. Capture Remote und Teach & test im Infrarot-Menü.

<!-- section: when -->
### Wann man es nutzt

Um an eigenen Bildschirmen zu prüfen, ob sie auf eine generische Fernbedienung reagieren.

<!-- section: safe -->
### Ist es sicher und erlaubt?

> **SENDET.** Es sendet, sobald Sie das Rad drücken. Bildschirme in der Nähe können ausgehen; warnen Sie die Leute vorher. Der 433,92-MHz-Burst durchläuft zuerst die Regionsprüfung. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Richten Sie die linke Seite des Geräts (dort sitzt die IR-LED) aus 1-2 m Entfernung auf Ihren Fernseher oder Beamer.
2. Öffnen Sie 2. Sub-GHz, markieren Sie 5. Universal Remote und drücken Sie das Rad.
3. Verfolgen Sie den Fortschritt; drücken Sie jederzeit BACK zum Stoppen.
4. Lesen Sie die Karte und drücken Sie das Rad.

![Universalfernbedienung: der Menüeintrag, hervorgehoben](../images/subghz-universal-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„IR codes sent: N/9 brands“ und „433.92MHz burst: SENT“, „blocked: <Grund>“ (die Regionsregeln haben es verhindert) oder „no CC1101“.

Nach dem Senden fragt das Gerät „DID THE TARGET REACT?“. Wählen Sie YES nur, wenn Sie gesehen haben, dass der Bildschirm reagiert hat; nur dann wird der Test als Ergebnis gespeichert.

<!-- section: next -->
### Wie es weitergeht

Wenn nichts passiert ist, prüfen Sie die Infrarot-LED an der linken Gehäuseseite mit einer Handykamera (sie zeigt ein violettes Aufblitzen).

<!-- feature: subghz-spectrum -->
## Spektrumansicht

**Wo zu finden:** `2. [Sb] Sub-GHz RF` > `6. Spectrum View`

<!-- section: what -->
### Was es tut

Zeigt, wie belegt ein Funkband ist, als Live-Balkendiagramm und laufender Wasserfall mit Markierung.

<!-- section: when -->
### Wann man es nutzt

Um zu sehen, ob eine Fernbedienung, ein Sensor oder eine Alarmanlage sendet, oder um einen ruhigen Kanal zu finden.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Ja. Nur Empfang; es sendet nie. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 2. Sub-GHz, markieren Sie 6. Spectrum View und drücken Sie das Rad.
2. Drücken Sie das Rad, um die Bandvorgabe zu wechseln. Drehen Sie das Rad, um die Markierung zu bewegen.
3. Drücken Sie OK (oder halten Sie das Rad), um zu beenden.

![Spektrumansicht: der Menüeintrag, hervorgehoben](../images/subghz-spectrum-menu.png)

![Spektrumansicht: der Laufbildschirm während der Arbeit](../images/subghz-spectrum-run.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

Spitzen sind aktive Sender. Eine flache Linie kann einfach ein ruhiges Band sein; drücken Sie eine Fernbedienung in der Nähe, um die Ansicht zu prüfen. „CC1101 not detected“ bedeutet, dass das Funkmodul fehlt.

<!-- section: next -->
### Wie es weitergeht

Nehmen Sie das gesehene Signal mit 3. Capture Remote auf.

---

Diese Anleitung ist Teil von Axoltek und steht wie die übrige Dokumentation unter der Lizenz Apache-2.0 (siehe REUSE.toml). Die Bildschirmfotos stammen von einem echten Gerät im Datenschutzmodus, daher sind Adressen, Netzwerknamen und Codes maskiert; sie gelten für alle Sprachen.
