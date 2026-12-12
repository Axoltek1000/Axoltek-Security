<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Infrarot

[Zurück zum Inhaltsverzeichnis](index.md)

Sprachen: [English](../en/infrared.md) · [Español](../es/infrared.md) · [Français](../fr/infrared.md) · [Deutsch](../de/infrared.md) · [Italiano](../it/infrared.md) · [Português](../pt/infrared.md) · [日本語](../ja/infrared.md) · [한국어](../ko/infrared.md) · [简体中文](../zh-Hans/infrared.md) · [繁體中文](../zh-Hant/infrared.md)

Menü 5 arbeitet mit Fernbedienungen von Fernsehern, Beamern, Ventilatoren, Leuchten und Wärmepumpen (Klimaanlagen). Infrarot hat keinerlei Schutz: Jeder kopierte Code funktioniert. Die IR-LED und der IR-Empfänger sitzen beide an der linken Seite des Gehäuses; richten Sie also immer die linke Seite („LEFT side IR window“) auf die Fernbedienung oder das Gerät. Seit Firmware v2.9.8 öffnet 2. Universal Remote die Kategorieauswahl UNIVERSAL REMOTE: Power sweeps und Find my brand je Kategorie (TV, Beamer, Soundbar, Set-Top-Box, Wärmepumpe nur AUS, Ventilator, LED-Licht, Luftreiniger), Learn or capture und My remotes. Seit v2.9.7 ist 5. Home Remotes die Alltagsfernbedienung für Ihre eigenen Geräte, und 6. Rooms listet sie nach Raum.

<!-- feature: ir-capture -->
## IR-Fernbedienung aufnehmen

**Wo zu finden:** `5. [IR] Infrared` > `1. Capture IR Remote`

<!-- section: what -->
### Was es tut

Wartet bis zu 20 Sekunden auf einen Tastendruck einer Infrarot-Fernbedienung (es stoppt, sobald ein Code aufgenommen ist; Drehen des Rads gibt +20 s) und zeichnet ihn mit 1-µs-Hardware-Timing auf. Erkannt werden NEC, Samsung, Sony (12, 15 oder 20 Bit), Panasonic, Philips RC5/RC6, LG, Sharp und JVC, seit v2.9.6 auch RCA, Midea24, RC6-6-32 (Windows Media Center) und Symphony; alles andere wird als Roh-Timing gespeichert. Lange Codes von Wärmepumpen und Klimaanlagen, die in mehreren Teilen ankommen, werden zu einem ganzen Frame zusammengefügt (bis zu 4 Teile). Es merkt sich auch, ob die Fernbedienung den Code bei gehaltener Taste wiederholt, und speichert ihn dann.

<!-- section: when -->
### Wann man es nutzt

Um die Fernbedienung Ihres eigenen Fernsehers, Beamers oder Ihrer Klimaanlage zu kopieren, oder um zu sehen, welche Geräte per IR steuerbar sind.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Es empfängt nur. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 5. Infrared, markieren Sie 1. Capture IR Remote und drücken Sie das Rad.
2. Der Bildschirm zeigt „Aim at LEFT side IR window“: Richten Sie die Fernbedienung aus kurzer Entfernung auf die linke Seite des Geräts und drücken Sie eine Taste einmal.
3. Lesen Sie die Karte.

![IR-Fernbedienung aufnehmen: der Menüeintrag, hervorgehoben](../images/ir-capture-menu.png)

![IR-Fernbedienung aufnehmen: der Laufbildschirm während der Arbeit](../images/ir-capture-run.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„IR SAVED TO REMOTE LIST!“ mit Protokoll, Adresse und Befehl (oder der Zahl der Roh-Flanken), wie viele Wiederholungen gehört wurden und wie viele Frames eine Wiedergabe sendet. Jeder IR-Code lässt sich kopieren (Info), was nur bei Sicherheitsgeräten zählt. „Frame incomplete: retry“ bedeutet, dass das Gerät einen langen Code mittendrin erwischt hat: Drücken Sie die Taste noch einmal. „IR receiver stuck LOW“ ist ein Fehler, oft durch Sonnenlicht oder eine Lampe. „RMT ... busy“ bedeutet, dass die Empfänger-Hardware nicht starten konnte; führen Sie den Selbsttest aus.

Die Karte bietet außerdem **Anlernen & Testen**: Drücken Sie das Rad und danach 2 weitere Male dieselbe Fernbedienungstaste. Das Gerät vergleicht die Aufnahmen (gleicher dekodierter Code oder Rohzeiten innerhalb der Toleranz) und zeigt TEACH: CONSISTENT oder TEACH: INCONSISTENT. Das Aufnehmen sendet nichts.

<!-- section: next -->
### Wie es weitergeht

Spielen Sie ihn über 3. Saved Remotes (Play) ab, um zu prüfen, ob er funktioniert. Um eine ganze Fernbedienung zu behalten (jede Taste, mit Namen), nutzen Sie stattdessen Learn a remote in den Heim-Fernbedienungen.

Um eine Wiedergabe zu finden, die an Ihrem Fernseher oder Gerät wirklich funktioniert, verwenden Sie Anlernen & Testen (siehe Gespeicherte IR-Fernbedienungen).

<!-- feature: ir-universal -->
## Universal Remote (Ein/Aus-Läufe nach Kategorie, Marke finden, Anlernen, Ihre Fernbedienungen)

**Wo zu finden:** `5. [IR] Infrared` > `2. Universal Remote`

<!-- section: what -->
### Was es tut

Seit Firmware v2.9.8 öffnet 2. Universal Remote den Bildschirm UNIVERSAL REMOTE: eine vorprogrammierte Fernbedienung nach Kategorien, mit rund 1.070 Codesätzen aus Axolteks eigener Tabelle und offen lizenzierten Sammlungen (die Dateien NOTICE und PROVENANCE liegen dem Quellcode bei). Die Kategorien sind TV, Projector, Soundbar / AV, Set-top box, Heat pump / AC (OFF), Fan, LED light und Air purifier, danach Learn or capture und My remotes. Jede Kategorie bietet:

- **Power sweep**: Ein Druck sendet den Ein/Aus-Code jeder Marke in der Reihenfolge ihrer Beliebtheit in Neuseeland (TV: rund 300 Codes), mit der Marke auf dem Bildschirm. Bei Wärmepumpen und Klimaanlagen ist es ein **OFF sweep**: Es wird immer nur der AUS-Code jeder Marke gesendet.
- **TV power sweep (quick)** (nur TV): der alte Lauf mit 9 Marken, danach ein 433,92-MHz-Burst.
- **Find my brand**: Marke wählen (oder „I don't know the brand“) und ihre Codesätze mit je einem Druck ausprobieren.
- **Brand list A-Z**: dasselbe, mit den Marken in alphabetischer Reihenfolge.

Learn or capture kopiert Ihre eigene Fernbedienung Taste für Taste; My remotes listet jede gefundene, angelernte oder installierte Fernbedienung. Eine beim AUS-Sweep gefundene Wärmepumpe/Klimaanlage enthält nur ihren AUS-Code; für die volle Steuerung (Modus, Temperatur, Lüfter) nutzen Sie Heat pump / AC > Full remote set-up (siehe den Abschnitt zur Wärmepumpen-/Klimaanlagen-Fernbedienung unten).

<!-- section: when -->
### Wann man es nutzt

Um ein TV-Gerät, einen Projektor, eine Soundbar, eine Set-top-Box, einen Ventilator, ein LED-Licht oder einen Luftreiniger ein- oder auszuschalten, wenn Sie den Code nicht kennen (zum Beispiel in einem Haushalt, den Sie besuchen), um eine Wärmepumpe auszuschalten, oder um zu zeigen, dass Infrarotgeräte jeder Fernbedienung in Sichtlinie gehorchen.

<!-- section: safe -->
### Ist es sicher und erlaubt?

> **SENDET.** Läufe, Find my brand, Testsendungen und Ihre Fernbedienungen senden Infrarot (der schnelle TV-Lauf zusätzlich einen 433,92-MHz-Burst). Ein Lauf startet nur mit einem Druck auf das Rad am Gerät und sendet dann einen Code pro Marke mit kurzer Pause; OK hält ihn sofort an. Jede andere Sendung braucht ihren eigenen Raddruck. Die GUI kann nur die Startkarte eines Laufs öffnen (mit der getippten TRANSMIT-Bestätigung); sie kann durch die Listen blättern, aber nie einen Lauf oder eine Sendung starten, und das Gerät zeigt dann „Press the wheel on device“. Jeder Code wird nach Gerätetyp geprüft: Wärmepumpen und Klimaanlagen erhalten nur ihren AUS-Code, Heizgeräte werden nie durchlaufen, und Tore, Garagentore, Alarmanlagen, Schlösser und Fahrzeuge werden abgelehnt. Auch die Universal-Remote-Schaltfläche der GUI (mit der getippten Bestätigung) öffnet nur die Startkarte des schnellen TV-Laufs; er beginnt erst mit dem Druck auf das Rad am Gerät. Nutzen Sie es nur an eigenen Geräten oder mit Erlaubnis des Besitzers. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 5. Infrared, markieren Sie 2. Universal Remote und drücken Sie das Rad. Die Liste UNIVERSAL REMOTE öffnet sich (drehen = bewegen, Rad drücken = öffnen, OK = zurück).
2. Wählen Sie die Kategorie, zum Beispiel TV, dann Power sweep (Heat pump / AC: OFF sweep).
3. Richten Sie die linke Seite des Geräts aus 1-3 m auf das Gerät und drücken Sie auf der Startkarte das Rad. Der Code jeder Marke wird nacheinander mit ihrem Namen auf dem Bildschirm gesendet.
4. Sobald das Gerät reagiert, drücken Sie das Rad („it reacted“). OK hält den Lauf stattdessen an.
5. Wenn Sie mit OK angehalten haben oder der Lauf zu Ende ist, beantworten Sie „DID IT REACT?“: Drehen Sie auf YES und drücken Sie das Rad nur, wenn es reagiert hat. NO ist vorausgewählt.
6. Bei „WHICH ONE?“ zeigt das Gerät den Code direkt vor dem Anhalten. Drücken Sie das Rad, um ihn erneut zu senden; drehen Sie für einen früheren oder späteren Code. Jede Sendung ist ein Druck.
7. Wenn das Gerät reagiert, antworten Sie YES: Die ganze Fernbedienung der Marke wird gespeichert („REMOTE BOUND“) und erscheint in My remotes. NO zeigt den Code davor.
8. Find my brand oder Brand list A-Z: Wählen Sie die Marke; jeder Codesatz hat eine eigene SEND-Karte (Rad drücken), danach beantworten Sie DID IT REACT?.
9. Learn or capture: Wählen Sie den Typ und erfassen Sie jede Taste Ihrer eigenen Fernbedienung, gerichtet auf das IR-Fenster an der LINKEN Seite. My remotes: Öffnen Sie eine Fernbedienung und drücken Sie auf einer Taste das Rad, um sie zu senden.

![Universal Remote: der Menüpunkt, markiert](../images/ir-universal-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„REMOTE BOUND ... Saved as <id>“: Der Codesatz dieser Marke hat funktioniert und die ganze Fernbedienung ist gespeichert. „NO REACTION ... Nothing was saved.“: Kein Code hat eine Reaktion ausgelöst; versuchen Sie Find my brand, eine andere Ausrichtung oder Learn or capture. „Not sent: <Grund>“ bedeutet, dass die Sendeprüfung diesen Code abgelehnt hat und nichts gesendet wurde. Eine gefundene Fernbedienung wird für den Bericht als Info-Befund mit der Marke gespeichert: Infrarot hat kein Passwort, also kann jeder in Sichtlinie (auch durch ein Fenster) dieses Gerät steuern.

<!-- section: next -->
### Wie es weitergeht

Nutzen Sie die gespeicherte Fernbedienung über My remotes oder Home Remotes. Im Bereich „Home remotes“ der GUI bereitet „Universal sweep“ den Lauf einer Kategorie am Gerät vor (getipptes TRANSMIT, über das USB-Kabel); das Rad drücken Sie trotzdem am Gerät. Halten Sie infrarotgesteuerte Geräte außer Sicht von Fenstern. Wenn gar nichts reagiert, prüfen Sie die IR-LED an der linken Gehäuseseite mit einer Handykamera.

<!-- feature: ir-home-files -->
## Fernbedienungsdateien importieren und exportieren (GUI)

**Wo zu finden:** die Plattform-GUI, Panel Home remotes (Find my code, Import, installierte Fernbedienungen), mit dem Gerät am USB-Kabel.

<!-- section: what -->
### Was es tut

Liest Fernbedienungs-Codedateien von Ihrem eigenen Computer, prüft sie und installiert sie als Heim-Fernbedienungen auf dem Gerät. Formate: Flipper .ir, Pronto Hex, LIRC (raw), IRDB CSV und Climate JSON. Aus Flipper-Dateien liest es NEC, NECext, Samsung32, SIRC, RC5, RC6, RCA, Pioneer und Raw-Codes; andere Protokolle werden mit einer Warnung übersprungen, nie geraten. Das Gerät kann außerdem die neuen Protokolle NECext, RC6-6-32 (Windows Media Center), RCA, Pioneer, Denon, Symphony, Midea24 und LEGO Power Functions senden. Dasselbe Panel listet die Fernbedienungen auf dem Gerät, exportiert eine als Flipper-.ir-Datei und löscht eine.

Signierte Bibliothekspakete (.axopack-Dateien) sind ein weiterer Weg, Fernbedienungscodes hinzuzufügen: Der Maintainer erstellt und signiert sie mit dem Paketwerkzeug der Plattform (siehe die Entwicklerhinweise in [docs/CHANGELOG.md](../../CHANGELOG.md)). Solange der Maintainer keinen Release-Schlüssel erstellt hat, verweigert das Gerät jedes Paket. Ein Paket enthält nie Heiz- oder Sicherheitsgeräteklassen (Heizgeräte, Alarmanlagen, Tore, Schlösser und Ähnliches).

<!-- section: when -->
### Wann man es nutzt

Um eine vorhandene Fernbedienungsdatei wiederzuverwenden, eine auf dem Gerät gelernte Fernbedienung zu sichern oder die Fernbedienungen auf dem Gerät aufzuräumen.

<!-- section: safe -->
### Ist es sicher und erlaubt?

**Sendet nicht.** Prüfen und Installieren einer Datei lädt nur Codes über das USB-Kabel hoch; an kein Gerät wird etwas gesendet. Gesendet wird nur am Gerät, ein Raddruck pro Sendung. IRDB-CSV-Dateien haben eine eigene, einschränkende Lizenz: Importieren Sie nur eine Datei, die Sie selbst beschafft haben, für Ihre eigenen Geräte, nachdem Sie den Hinweis gelesen haben. Fernbedienungen aus IRDB-Dateien oder Dateien unbekannter Herkunft bleiben auf Ihrem Computer und dem Gerät und sind von jedem geteilten Paket ausgeschlossen. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Schließen Sie das Gerät mit dem USB-Kabel an und öffnen Sie in der GUI das Panel Home remotes.
2. Wählen Sie beim Dateiimport das Format, den Gerätetyp, die Herkunft der Datei und einen Namen, und wählen Sie dann die Codedatei (höchstens 512 KB).
3. Bei einer IRDB-CSV-Datei lesen Sie den Lizenzhinweis und setzen das Häkchen, das bestätigt, dass Sie die Datei selbst beschafft haben und nur für eigene Geräte nutzen.
4. Drücken Sie die Schaltfläche zum Prüfen der Datei. Drücken Sie für jede bereite Fernbedienung die Schaltfläche zum Installieren auf dem Gerät.
5. Drücken Sie in der Liste der Fernbedienungen auf dem Gerät die Schaltfläche zum Laden der Liste. Export .ir speichert eine Fernbedienung als Datei; die Löschen-Schaltfläche entfernt sie nach einer Bestätigung.

<!-- section: result -->
### Was das Ergebnis bedeutet

Nach der Prüfung sehen Sie, wie viele Fernbedienungen bereit sind und wie viele Codes übersprungen wurden. Nach der Installation erscheint die Fernbedienung unter HOME REMOTES auf dem Gerät. Eine Datei über 512 KB wird nicht gelesen. Wärmepumpen-/Klima-Dateien (Climate JSON) werden auch in v2.9.9 nur zum Lernen gespeichert und können nicht gesendet werden; für die volle Wärmepumpen-Steuerung nutzen Sie am Gerät Heat pump / AC > Full remote set-up.

<!-- section: next -->
### Wie es weitergeht

Öffnen Sie am Gerät 5. Infrared > 5. Home Remotes und wählen Sie die Fernbedienung nach Namen, um ihre Tasten zu senden (ein Raddruck pro Sendung).

<!-- feature: ir-home-remotes -->
## Home Remotes (Alltagsfernbedienungen, große Tasten, Tester, Ausrichten und Reichweite)

**Wo zu finden:** `5. [IR] Infrared` > `5. Home Remotes`

<!-- section: what -->
### Was es tut

Seit Firmware v2.9.7 macht 5. Home Remotes das Gerät zur Alltagsfernbedienung für die Geräte, die Sie eingerichtet haben (mit Find my code, Learn a remote oder einem GUI-Import). Die Liste HOME REMOTES enthält:

- **Ihre Fernbedienungen nach Name.** Jede öffnet eine Fernbedienungsseite im Vollbild: 12 Tasten pro Seite (Ein/Aus, Lautstärke, Stumm, Kanäle, Eingang, Pfeile und OK, Ziffern, Guide, Play / Pause / Stop, Rücklauf / Vorlauf); die letzte Kachel ist Options.
- **By type**: TV, Sound / AV / players (Soundbar, AV-Receiver, DVD / Blu-ray, Konsolen, Medien-PCs), Projector / screen, Set-top box / media (Freeview-Box, Roku-Player, Windows MCE / Kodi), Lights, Fans, Heaters, Heat pumps / AC, Other.
- **Big buttons: ON / OFF**: eine kontrastreiche Fernbedienung mit großer Schrift und 4 bis 7 großen Tasten pro Gerät (zum Beispiel Power, Vol +, Vol -, Ch +, Ch -, Mute beim Fernseher) und MORE für alle Tasten.
- **Remote tester**: prüft, ob eine Fernbedienung funktioniert. Er empfängt nur und speichert nie.
- **Aim helper**: probiert eine harmlose Taste (Mute, Info, ...) auf bis zu 6 Arten (wie gelernt, 2x oder 3x gesendet, Träger 38, 36 oder 40 kHz) und behält die, auf die Ihr Gerät reagiert.
- **Range test (1/3/5 m)**: 10 Sendungen einer harmlosen Taste aus 1, 3 oder 5 m; die Erfolgsquote wird für den Bericht gespeichert.
- **Set up remotes**: der Bildschirm von 2. Universal Remote (die Kategorieauswahl UNIVERSAL REMOTE: Power sweeps, Find my brand, Learn or capture, My remotes).

Je nach Typ: Beim Projektor ist Aus die Taste „Off x2“ (zweimal gesendet, 1,5 s Abstand), und Ein wird danach 90 Sekunden lang verweigert (Abkühlen der Lampe); motorisierte Leinwände haben Scr down, Scr up und Scr stop; LED-Leuchten haben Ein, Aus, Helligkeit und Farben, Blink- oder Stroboskop-Modi werden nie gesendet. Eine angelernte Wärmepumpen- / Klimaanlagen-Fernbedienung sendet nur ihr AUS; eine vorprogrammierte (Heat pump / AC > Full remote set-up, siehe unten) öffnet ihren eigenen Wärmepumpen-Fernbedienungsbildschirm.

<!-- section: when -->
### Wann man es nutzt

Jeden Tag als Fernbedienung für Ihren eigenen Fernseher, Ihre Soundbar, Ihren Projektor, Ihre Set-Top-Box oder LED-Leuchten; Big buttons für Familienmitglieder, die große, klare Tasten bevorzugen; den Tester, wenn eine Fernbedienung tot scheint; Ausrichthilfe und Reichweitentest, bevor Sie sich quer durch den Raum auf das Gerät verlassen.

<!-- section: safe -->
### Ist es sicher und erlaubt?

> **SENDET.** Jede Taste sendet Infrarot, und jede Sendung ist ein Druck auf das Rad am Gerät selbst. Gedrückt halten wiederholt nur Vol, Ch, die Pfeile und die Helligkeit (etwa 3 pro Sekunde, höchstens 10 Sendungen) und stoppt beim Loslassen. GUI, Sprachbefehle und Fernsteuerung können nicht für Sie drücken: Die Fernbedienungsseiten verweigern entferntes Auswählen, Drehen und Zurück, und 5. Home Remotes oder 6. Rooms aus der GUI zu starten öffnet nichts und sendet nichts. Nichts wird per Timer oder Zeitplan gesendet. Jede Sendung durchläuft die Prüfung nach Gerätetyp: Eine Heizgeräte-Taste, die es EINschalten könnte, zeigt zuerst eine rote HEATER WARNING und wiederholt nie; Tore, Garagentore, Alarmanlagen, Schlösser und Fahrzeuge werden verweigert. Der Tester empfängt nur. Nutzen Sie es nur an eigenen Geräten. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 5. Infrared, markieren Sie 5. Home Remotes und drücken Sie das Rad. Die Liste HOME REMOTES öffnet sich (drehen zum Bewegen, Rad drücken zum Öffnen, OK für zurück).
2. Wählen Sie eine Fernbedienung nach Namen oder By type, dann den Typ, dann die Fernbedienung. Ihre Fernbedienungsseite öffnet sich: Rad drehen, um zwischen Tasten zu wechseln, Rad drücken, um die markierte Taste einmal zu senden, OK für zurück.
3. Um Lautstärke, Kanal, Pfeile oder Helligkeit schnell zu ändern, halten Sie das Rad auf dieser Taste gedrückt: Nach einer halben Sekunde sendet es etwa 3-mal pro Sekunde erneut, höchstens 10 Sendungen, bis Sie loslassen.
4. Big buttons: Wählen Sie „Big buttons: OFF“ in der Liste, um es EIN zu schalten (wird gespeichert). Fernbedienungen öffnen dann mit 4 bis 7 großen Tasten; MORE zeigt alle Tasten.
5. Options (letzte Kachel einer vollen Fernbedienungsseite): All buttons / Big buttons, Room, Aim helper, Range test (1/3/5 m) oder Button list / delete für diese Fernbedienung.
6. Remote tester: Wählen Sie ihn, richten Sie Ihre eigene Fernbedienung auf die LINKE Seite des Geräts und drücken Sie eine beliebige Taste. Die Karte zeigt den gehörten Code und ob er zu einer Ihrer Fernbedienungen gehört. OK beendet.
7. Aim helper: Wählen Sie die Fernbedienung, richten Sie die LINKE Seite des Geräts auf das Gerät, drücken Sie auf jeder AIM-Karte das Rad, um die Testtaste einmal zu senden, und beantworten Sie DID IT REACT? (YES nur, wenn es reagiert hat).
8. Range test: Stellen Sie sich 1, 3 oder 5 m vom Gerät entfernt auf, wählen Sie Fernbedienung und Entfernung, drücken Sie dann auf jeder der 10 RANGE-Karten das Rad und beantworten Sie nach jeder Sendung DID IT REACT?. Wiederholen Sie es für die anderen Entfernungen. Bei einer Wärmepumpe schalten Sie sie zuerst aus: Der Test sendet ihre AUS-Taste.
9. Set up remotes öffnet denselben Bildschirm wie 2. Universal Remote (die Kategorieauswahl UNIVERSAL REMOTE: Power sweeps, Find my brand, Learn or capture, My remotes).

![Home Remotes: der Menüeintrag, hervorgehoben](../images/ir-home-remotes-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

Die Fußzeile zeigt „Sent: <Taste>“ (mit „x N“ nach einer gehaltenen Taste). „NOT SENT“ mit Grund heißt, dass die Sendeprüfung diese Sendung verweigert hat. „OFF sent twice. Cooling down“ folgt auf Projektor-Aus; „Cooling down: wait N s“ heißt, dass Ein noch verweigert wird. Eine Wärmepumpe / Klimaanlage zeigt „Learned remote: OFF only“.

Aim helper: „AIM SAVED“ heißt, dass jede weitere Sendung dieser Fernbedienung die Variante nutzt; „NO VARIANT WORKED“ heißt, dass nichts geändert wurde. Range test: „RANGE 3 m: 9/10“ mit RELIABLE (9 oder 10 reagiert), PARTIAL (5 bis 8) oder UNRELIABLE (weniger als 5). Ein Test, der vor 10 Sendungen beendet wurde, ist NOT EVALUATED. Jedes Ergebnis wird als Info für den Bericht gespeichert (eine Messung des Geräts, keine Schwachstelle Ihres Zuhauses) und in der GUI im Home-remotes-Bereich unter dem Infrarot-Reichweitentest gelistet. Remote tester: „REMOTE WORKS: N HEARD“ mit Protokoll und Code; „Nothing heard yet“ heißt: Batterien und Ausrichtung der Fernbedienung prüfen.

<!-- section: next -->
### Wie es weitergeht

Ordnen Sie jede Fernbedienung einem Raum zu (Options > Room oder in der GUI) und nutzen Sie 6. Rooms. Führen Sie den Reichweitentest bei 1, 3 und 5 m zu Ihrem Fernseher und zum Innengerät Ihrer Wärmepumpe durch. Eine angelernte Wärmepumpen-Fernbedienung wird mit ihrer AUS-Taste getestet; eine vorprogrammierte prüfen Sie mit „Send OFF now“ auf ihrem eigenen Fernbedienungsbildschirm aus 1, 3 und 5 m. Halten Sie infrarotgesteuerte Geräte außer Sicht von Fenstern.

<!-- feature: ir-heat-pump -->
## Wärmepumpen- / Klimaanlagen-Fernbedienung (vorprogrammiert, alle großen Marken)

**Wo zu finden:** `5. [IR] Infrared` > `2. Universal Remote`

<!-- section: what -->
### Was es tut

Seit Firmware v2.9.9 ist das Gerät eine vollständige Fernbedienung für Wärmepumpen und Klimaanlagen aller großen Marken, ohne dass Tasten angelernt werden müssen. Es kennt die Fernbedienungsprotokolle von 22 Marken in NZ-Reihenfolge (Panasonic, Mitsubishi Electric, Daikin, Fujitsu, Samsung, LG, Toshiba, Hitachi, Mitsubishi Heavy, Midea, Haier, Gree, Carrier, Kelvinator, Hisense, TCL, Electrolux, Sharp, Hyundai, Teco und weitere), mit mehreren Modellfamilien pro Marke. Die Einrichtung ist ein AUS-Test pro Familie: Das Gerät sendet das AUS dieser Familie und Sie antworten, ob sich die Anlage ausgeschaltet hat. Die gespeicherte Fernbedienung zeigt dann den vollständigen Zustand: Ein/Aus, Modus (Automatik, Kühlen, Heizen, Entfeuchten, nur Lüfter), Solltemperatur 16-31 C innerhalb der Grenzen der Anlage, Lüfterstufe, Lamellen, Leise / Power / Sparbetrieb, wo vorhanden, und den eigenen Ausschalt-Timer der Anlage. Im Gerät erzeugt die proprietäre Firmware die Signale mit der Bibliothek IRremoteESP8266 (v2.9.0, LGPL-2.1) und verwendet deren Protokollnummerierung; gesendet wird über den normalen Infrarotsender des Geräts. Der Wärmepumpen-Katalog, den der Paket-Builder der Plattform an das Gerät schickt, enthält nur Protokolldaten (Protokoll- und Modellnummern, Temperaturgrenzen) und keinen Bibliothekscode.

<!-- section: when -->
### Wann man es nutzt

Wenn Sie die Wärmepumpe quer durch den Raum einstellen möchten oder die Originalfernbedienung verloren oder defekt ist. Infrarot ist einseitig: Die Anlage meldet nichts zurück, daher zeigt der Bildschirm den Zustand, den das Gerät zuletzt gesendet hat (mit „~“ markiert bei Anlagen, deren Fernbedienung Umschaltcodes sendet).

<!-- section: safe -->
### Ist es sicher und erlaubt?

> **SENDET.** Jede Sendung ist ein Druck auf das Rad am Gerät, auf einer OFF TEST-Karte oder in der SEND-Zeile. Das Ändern einer Einstellung sendet nie etwas. Die GUI kann nur einen Zustand vorbereiten oder die Einrichtung öffnen; sie kann nicht für Sie drücken, und ein entferntes Auswählen auf SEND wird verweigert. Es gibt keinen Einschalt-Timer und keinen Zeitplan: nur den eigenen Ausschalt-Timer der Anlage. Durchläufe und Szenen bleiben nur AUS, Heizgeräte bleiben nur AUS (eine Wärmepumpe ist kein Heizgerät). Nutzen Sie es nur an eigenen Geräten. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 5. Infrared, markieren Sie 2. Universal Remote und drücken Sie das Rad. Wählen Sie Heat pump / AC, dann Full remote set-up.
2. Wählen Sie die Marke (NZ-Reihenfolge). Eine mit „(learn only)“ markierte Marke hat keine eingebauten Codes: Nutzen Sie stattdessen Learn a remote oder den OFF-Durchlauf.
3. Wählen Sie „Try each in order“ (empfohlen) oder das Fernbedienungsmodell, das auf Ihrer eigenen Fernbedienung steht. Schalten Sie die Wärmepumpe mit ihrer eigenen Fernbedienung EIN und richten Sie die LINKE Seite des Geräts auf das Innengerät.
4. Drücken Sie auf jeder OFF TEST-Karte einmal das Rad: Das Gerät sendet das AUS dieser Familie. Beantworten Sie DID IT TURN OFF? am Gerät (NO ist voreingestellt). NO zeigt die nächste Familie; YES speichert die Fernbedienung und öffnet sie.
5. Drehen Sie auf dem Wärmepumpen-Bildschirm das Rad zu einer Einstellung (Power, Mode, Temp, Fan, Swing, Quiet, Powerful, Econo, Off timer) und drücken Sie das Rad, um sie zu ändern. Beim Ändern wird nichts gesendet; die oberste Zeile zeigt SEND*, wenn ungesendete Änderungen da sind.
6. Markieren Sie SEND und drücken Sie das Rad: Der ganze Zustand wird einmal gesendet. „Send OFF now“ sendet sofort AUS. Mit OK geht es zurück.
7. Später öffnen Sie sie unter 5. Home Remotes (nach Name oder By type > Heat pumps / AC). Im GUI-Bereich Home remotes können Sie einen Zustand vorbereiten: Er erscheint am Gerät und wird erst gesendet, wenn Sie das Rad auf SEND drücken.

<!-- section: result -->
### Was das Ergebnis bedeutet

„SENT“ mit dem Zustand (zum Beispiel „ON Heat 21C“) heißt, das Signal hat das Gerät verlassen; „Unit state saved“ heißt, das Gerät merkt sich das als angenommenen Zustand, „State assumed (toggle)“ kennzeichnet Anlagen mit Umschaltcodes. „NOT SENT“ mit Grund heißt, die Sendeprüfung hat abgelehnt. „NONE TURNED IT OFF“ heißt, keine Familie dieser Marke hat funktioniert: Es wurde nichts gespeichert. Die Timer-Zeile zeigt einen Hinweis, wenn die Anlage die Uhrzeit braucht (zuerst die Geräteuhr vom PC synchronisieren).

<!-- section: next -->
### Wie es weitergeht

Ordnen Sie die Wärmepumpe einem Raum zu (Optionen in Home Remotes oder in der GUI) und prüfen Sie mit „Send OFF now“ die Reichweite von Ihrem Platz aus. Funktioniert keine Familie, nutzen Sie Learn a remote: Angelernte Wärmepumpen-Tasten funktionieren weiterhin nur als AUS.

<!-- feature: ir-rooms -->
## Räume

**Wo zu finden:** `5. [IR] Infrared` > `6. Rooms`

<!-- section: what -->
### Was es tut

6. Rooms listet Ihre Fernbedienungen nach Raum: Lounge, Bedroom, Kids room, Garage, Kitchen, Dining room, Office und Outdoor (und Räume aus einem GUI-Import), jeweils mit der Anzahl der Fernbedienungen, dann „No room“ und „How to put one in a room“. Wählen Sie einen Raum, um seine Fernbedienungen zu sehen, dann eine Fernbedienung, um ihre Seite zu öffnen, dieselbe Seite wie in 5. Home Remotes. Der Raum wird mit jeder Fernbedienung im Heimspeicher des Geräts gespeichert.

<!-- section: when -->
### Wann man es nutzt

Wenn Sie mehrere Fernbedienungen haben und sie nach Raum denken, zum Beispiel Fernseher, Soundbar und Projektor im Wohnzimmer zusammen.

<!-- section: safe -->
### Ist es sicher und erlaubt?

> **SENDET.** Die aus einem Raum geöffneten Fernbedienungsseiten senden Infrarot genau wie in 5. Home Remotes: ein Raddruck pro Sendung, nichts von selbst, dieselben Prüfungen nach Gerätetyp. Einen Raum wählen oder ändern sendet nichts. Nutzen Sie es nur an eigenen Geräten. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Fernbedienung einem Raum zuordnen: Öffnen Sie sie in 5. Home Remotes, wählen Sie die Kachel Options, dann Room, und wählen Sie den Raum (oder No room). „ROOM SAVED“ bestätigt es.
2. Öffnen Sie 5. Infrared, markieren Sie 6. Rooms und drücken Sie das Rad.
3. Wählen Sie einen Raum, dann eine Fernbedienung. Senden Sie ihre Tasten wie in Home Remotes (ein Raddruck pro Sendung); OK geht zurück.
4. In der GUI (Gerät am USB-Kabel): Bereich Home remotes > Remotes on the device > Load list. Jede Fernbedienung hat eine Raum-Auswahl; eine Änderung speichert den Raum auf dem Gerät.

![Räume: der Menüeintrag, hervorgehoben](../images/ir-rooms-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

Jeder Raum zeigt, wie viele Fernbedienungen er hat, zum Beispiel „Lounge (3)“. „No remotes here yet.“ heißt, dass der Raum leer ist. „Home storage not ready.“ heißt, dass der Heimspeicher nicht eingebunden ist (siehe 9. Settings und die Home-Info in der GUI); Ihre Fernbedienungen sind nicht verloren.

<!-- section: next -->
### Wie es weitergeht

Raumnamen bleiben auf Ihrem Gerät und in Ihren eigenen Sicherungen; in öffentlichen Berichten werden sie maskiert. Öffnen Sie die meistgenutzten Fernbedienungen täglich über ihren Raum.

<!-- feature: ir-saved -->
## Gespeicherte IR-Fernbedienungen (abspielen)

**Wo zu finden:** `5. [IR] Infrared` > `3. Saved Remotes (Play)`

<!-- section: what -->
### Was es tut

Sendet einen aufgenommenen Infrarot-Code so wie die Original-Fernbedienung: gleiches Protokoll, gleiche Trägerfrequenz und gleiches Timing, wiederholt wie ein echter Tastendruck. Die Liste wird mit den gespeicherten Sub-GHz-Fernbedienungen geteilt.

<!-- section: when -->
### Wann man es nutzt

Um zu zeigen, dass ein kopierter IR-Code an Ihrem eigenen Gerät funktioniert.

<!-- section: safe -->
### Ist es sicher und erlaubt?

> **SENDET.** Es sendet Infrarot. Nutzen Sie es an eigenen Geräten. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Öffnen Sie 5. Infrared, markieren Sie 3. Saved Remotes (Play) und drücken Sie das Rad.
2. Drehen Sie zu einem IR-Eintrag und drücken Sie das Rad: Eine Karte mit Play, Delete und Back öffnet sich. Wählen Sie Play, um ihn zu senden.
3. Hat das Gerät nicht reagiert, drehen Sie das Rad, um einen anderen Träger zu wählen (36, 38, 40 oder 56 kHz), und drücken Sie das Rad, um erneut zu senden.
4. Drücken Sie OK, um zur Liste zurückzukehren. Um einen einzelnen Eintrag zu entfernen, öffnen Sie ihn und wählen Delete: „DELETE REMOTE N?“ (Click = Yes, OK = No). [Clear All Remotes] entfernt alle IR- und Sub-GHz-Einträge (die Liste wird geteilt), aber erst nach „Delete all N remotes?“ (Click = Yes, OK = No).

**Anlernen & Testen** (von der Aufnahmekarte von 1. Capture IR Remote):

5. Drücken Sie auf der Ergebniskarte das Rad und danach 2 weitere Male dieselbe Fernbedienungstaste.
6. Drücken Sie das Rad, um den Test zu starten, richten Sie die linke Seite des Geräts aus 1-2 m Entfernung (der getesteten Distanz) auf das Zielgerät und drücken Sie das Rad auf der Karte SEND, um eine Variante zu senden.
7. Beantworten Sie DID THE DEVICE RESPOND? am Gerät: YES speichert die funktionierende Variante mit der Fernbedienung, NO bietet die nächste an. OK beendet.

![Gespeicherte IR-Fernbedienungen (abspielen): der Menüeintrag, hervorgehoben](../images/ir-saved-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

„IR SENT“ zeigt das Protokoll, den verwendeten Träger und wie viele Frames gesendet wurden. „IR PLAY FAILED“ zeigt, warum nichts gesendet wurde. Funktioniert ein Roh-Code nur mit einem Träger, ist das der Träger Ihrer Fernbedienung. Ein Roh-Code, der nur teilweise gespeichert werden konnte, zeigt „RAW frame truncated“ (in der Liste mit [!] markiert, „Play (locked)“ auf seiner Karte) und wird nicht gesendet: Nehmen Sie ihn erneut auf. Das GUI-Feld „Gespeicherte Fernbedienungen auf dem Gerät“ listet dieselben Einträge, mit einer Schaltfläche Löschen für jeden.

Anlernen & Testen probiert die Varianten in dieser Reihenfolge: das dekodierte Protokoll, die Rohzeiten, Trägerfrequenzen 38, 36, 40 und 56 kHz, 1, 2 oder 3 Wiederholungen und (nur Rohcodes) Empfängerkompensation 0, 60 oder 120 µs. Jedes Senden erfordert einen Druck auf das Rad am Gerät; die GUI zeigt nur die Hinweise und kann abbrechen. YES speichert die Variante (in der Liste mit [T] markiert) und protokolliert „wiederholbar (kein Rolling-Code, keine Authentifizierung)“: Info bei einem Fernseher, High, wenn IR eine Tür, ein Tor oder eine Alarmanlage steuert. Funktioniert keine Variante, wird nichts gespeichert und das Ergebnis sagt das.

<!-- section: next -->
### Wie es weitergeht

Infrarot lässt sich nicht absichern; schützen Sie sicherheitsrelevante Geräte anders (Empfänger abdecken, IR-Steuerung abschalten).

<!-- feature: ir-projector -->
## Beamer-IR testen

**Wo zu finden:** `5. [IR] Infrared` > `4. Test Projector IR`

<!-- section: what -->
### Was es tut

Sendet einen Epson/BenQ-Einschaltcode und einen Sony-Code an einen Beamer oder Bildschirm.

<!-- section: when -->
### Wann man es nutzt

Um zu prüfen, ob Beamer in Besprechungsräumen aus dem Raum heraus abgeschaltet werden können.

<!-- section: safe -->
### Ist es sicher und erlaubt?

> **SENDET.** Es sendet, sobald Sie das Rad drücken. Lesen Sie die Regeln in [docs/LEGAL.md](../../LEGAL.md) (Abschnitt 3), bevor Sie eine Sendefunktion nutzen.

<!-- section: steps -->
### Schritt für Schritt

1. Richten Sie die linke Seite des Geräts (dort sitzt die IR-LED) aus 1-2 m Entfernung auf den Beamer.
2. Öffnen Sie 5. Infrared, markieren Sie 4. Test Projector IR und drücken Sie das Rad.
3. Lesen Sie die Karte.

![Beamer-IR testen: der Menüeintrag, hervorgehoben](../images/ir-projector-menu.png)

<!-- section: result -->
### Was das Ergebnis bedeutet

Hat der Beamer reagiert, kann jeder im Raum ihn steuern.

Nach dem Senden fragt das Gerät „DID THE TARGET REACT?“. Wählen Sie YES nur, wenn Sie den Projektor reagieren sahen; nur dann wird der Test als Ergebnis gespeichert.

<!-- section: next -->
### Wie es weitergeht

Schalten Sie die IR-Steuerung in den Beamer-Einstellungen ab, falls das wichtig ist.

---

Diese Anleitung ist Teil von Axoltek und steht wie die übrige Dokumentation unter der Lizenz Apache-2.0 (siehe REUSE.toml). Die Bildschirmfotos stammen von einem echten Gerät im Datenschutzmodus, daher sind Adressen, Netzwerknamen und Codes maskiert; sie gelten für alle Sprachen.
