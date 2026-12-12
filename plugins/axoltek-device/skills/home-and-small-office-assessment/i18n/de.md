<!-- translation: lang=de source=plugins/axoltek-device/skills/home-and-small-office-assessment/SKILL.md source-sha256=22dc27fe1604 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Bewertung für Zuhause und kleine Büros (Home and small-office assessment)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Hier gibt es zwei Aufgaben:

1. **Eine Sicherheitsprüfung im passenden Umfang für ein Zuhause oder ein kleines Büro.** Kurz, Stufe 1 (Tier 1; nur lesend), in Alltagssprache erklärt, mit wenigen klaren Korrekturen statt einer langen technischen Liste.
2. **Smart Home Assist.** Das Axoltek-Handgerät kann als Fernbedienung für den eigenen Fernseher, Projektor, Ventilator, die Beleuchtung und die Wärmepumpe der Person dienen. Dieser Skill erklärt, wie das funktioniert, und vor allem die Sicherheitsregeln rund um das Senden von Signalen.

**Voraussetzungen:** `scope-and-authorization` ist bestanden (die Person besitzt das Zuhause oder Büro oder hat eine schriftliche Erlaubnis), und Sie arbeiten nach `safety-ruleset`. Fragen Sie niemals nach Details zu den Menschen, die dort wohnen oder arbeiten, und speichern Sie keine. Verwenden Sie in allem, was Sie schreiben (Befunde, Beispiele, Tests, Dokumentation), allgemeine Namen wie „Home 1“, „Wohnzimmer“, „TV 1“; niemals echte Namen, Adressen, Netzwerknamen oder eine Beschreibung eines Haushalts.

## Teil 1: die Prüfung für Zuhause oder kleines Büro

### Schritt 1: das Profil wählen

Verwenden Sie `tools/axoltek/profiles.py` (`recommend_profile(seats, ...)`) mit `data/org-profiles.json` und bestätigen Sie die Wahl mit der Person:

| Profil | Wann | Berichtsversionen | Rahmenwerke | Scan |
|---|---|---|---|---|
| `home` | Ein Haushalt | `home-plain-language`, `it-admin-monday` | NIST CSF 2.0 | Quick |
| `small-office` | Etwa 1–20 Arbeitsplätze | `executive`, `it-admin-monday` | NIST CSF 2.0, ASD Essential Eight, CIS Controls v8 | Quick |

Bei beiden Profilen sind alle externen Konnektoren ausgeschaltet (kein SIEM, EDR, Ticketsystem oder Benachrichtigungen), und sie bleiben standardmäßig auf Stufe 1. Automatisches Patchen ist auf Arbeitsplatzrechner und Laptops innerhalb eines genehmigten Zeitfensters beschränkt; Eindämmung und Täuschung (Deception) sind nicht verfügbar.

### Schritt 2: die Prüfungen ausführen (an die Fach-Skills weiterleiten)

| Bereich | Weiterleiten an | Zuhause | Kleines Büro |
|---|---|---|---|
| Was im Netzwerk ist (einschließlich Smart-Home-Geräten) | `asset-discovery` | Ja | Ja |
| WLAN- und Router-Einstellungen | `wifi-assessment`; mit dem Gerät `axoltek-device-and-rf-assessment` | Ja | Ja |
| Bekannte Schwachstellen und fehlende Updates | `vulnerability-scanning`, `patch-and-eol-review` | Ja | Ja |
| Smart-TVs, Kameras, Steckdosen und andere IoT-Geräte | `ot-ics-and-iot-security` (IoT-Teil) | Ja | Ja |
| E-Mail-Domain (SPF, DKIM, DMARC) | `email-and-domain-security` | Wenn der Haushalt eine Domain besitzt | Ja |
| Offengelegte Geheimnisse und Passwörter | `secrets-and-exposure-scanning`, `password-and-credential-audit` | Ja | Ja |
| Genutzte KI-Werkzeuge und Agenten | `ai-llm-and-agentic-posture` | Ja | Ja |
| Microsoft 365- / Google-Konten | `entra-m365-review` | Optional | Ja |
| Was das Internet sehen kann | `external-exposure-and-ddos-resilience` | Optional | Ja |
| Backups und Ransomware | `backup-and-ransomware-resilience` | Optional | Ja |
| Externe IT-Helfer und Apps | `third-party-and-saas-risk` | Nein | Ja |

Alles, was nicht geprüft wurde, wird als **„Not assessed“** (nicht bewertet) gemeldet, niemals als bestanden.

### Schritt 3: in einfachen Worten berichten

Erstellen Sie für einen Haushalt die Version `home-plain-language` und für ein kleines Büro `executive`, jeweils mit `it-admin-monday` für die Person, die die Korrekturen umsetzt (`report-cli-and-variants`, `posture-report-generator`). Beginnen Sie mit den drei bis fünf wichtigsten Korrekturen, sagen Sie, wie lange jede dauert, und vermeiden Sie Fachjargon. Hat die Person das Gerät verwendet, enthält der Bericht außerdem den Abschnitt Smart Home Assist (Teil 2, Schritt 5).

## Teil 2: Smart Home Assist (Heimfernbedienungen)

Die Firmware des Geräts ist proprietär und nicht in diesem Repository (sie ist unveröffentlicht und nicht von der Apache License 2.0 erfasst). Alles Folgende ist die offene Plattformseite in `tools/axoltek/home/` und die Seite `docs/axoltek-tutorial/<lang>/infrared.md` der Geräteanleitung (deutsch: `docs/axoltek-tutorial/de/infrared.md`). Die PC-Seite sendet nie ein Signal: Sie prüft, bereitet vor und lädt über USB hoch, und **jedes Senden ist ein physischer Druck auf das Rad am Gerät**.

### Schritt 1: die Sicherheitsregeln (sagen Sie sie der Person immer)

Diese Regeln werden auf dem Gerät durchgesetzt und auf dem PC durch `home/txgate.py` (`policy`, `pair_gate`), `home/region.py` und `home/raw_policy.py` gespiegelt. Bieten Sie niemals einen Weg an, sie zu umgehen, und beschreiben Sie niemals eine Umgehung.

- **Niemals: Sicherheit und Zugang.** Alarmanlagen, Geräte für den Personenschutz (Life Safety), Tore, Garagentore, Schlösser und Fahrzeuge senden nie und werden nie gekoppelt. Ihre Fernbedienungen sind als Sicherheit eingestuft, und ihre Rohsignale werden nie gespeichert oder weitergegeben.
- **Heizgeräte: von überall außer der Geräteseite nur AUS.** Über die GUI, Szenen, Durchläufe und jeden anderen Weg können Heizgeräte, Gasöfen, Heizdecken, Kochgeräte, Wasserkocher, Wäschetrockner und Bügeleisen nur **ausgeschaltet** werden, mit einem geprüften eigenen AUS-Code. Zum Einschalten braucht es einen physischen Druck auf das Rad auf der eigenen Seite dieses Geräts am Handgerät, durch jemanden, der das Gerät sehen kann. Warmwasserbereiter, Ladestationen für Elektrofahrzeuge und Pumpen brauchen diesen physischen Druck für jedes Senden.
- **Wärmepumpen / Klimaanlagen** bilden die Klasse „climate“: der volle Zustand (Modus, Solltemperatur 16–31 °C) nur über den Bildschirm der Wärmepumpen-Fernbedienung am Gerät mit einem physischen Druck. Durchläufe und Szenen bleiben nur AUS. Es gibt keinen Einschalt-Timer und keinen Zeitplan; nur den eigenen Ausschalt-Timer des Geräts.
- **Drücken zum Senden.** In dieser Version gibt es kein Senden über Zeitpläne, LAN, MQTT, Home Assistant, Web-Fernbedienung oder Repeater. Ein in der GUI eingegebenes Senden braucht eine getippte Bestätigung.
- **Das Koppeln mit Funkempfängern** ist in diesem Build ausgeschaltet, und selbst wenn es aktiviert ist, nur für Klimageräte, Ventilatoren, Licht, Steckdosen, Jalousien und Türklingeln, nach einer Warnung, einer getippten Bestätigung und der PROG- bzw. Lerntaste am Gerät.
- **Senderegion.** Sub-GHz-Sendungen werden gegen die Bandliste der Region geprüft (zum Beispiel werden 315 MHz in Neuseeland abgelehnt). Die Region wird nur über das USB-Kabel geändert: Namen der Region eintippen, dann das Rad am Gerät drücken. Eine Region, die vom Heimatland abweicht, erscheint im Bericht als Punkt mit Schweregrad Medium.
- Verwenden Sie es nur mit den eigenen Geräten der Person. Lesen Sie vor dem ersten Senden gemeinsam mit der Person `docs/LEGAL.md` (Abschnitt 3).

### Schritt 2: eine Fernbedienung hinzufügen

Im Bereich **„Heimfernbedienungen (Code finden, Import, installierte Fernbedienungen)“** der GUI, mit dem Gerät an USB:

- **„Meinen Code finden“:** Wählen Sie Gerät und Marke (oder „Ich kenne die Marke nicht“) und klicken Sie auf **„Am Gerät starten“**. Das Gerät zeigt jeweils einen Kandidaten; die Person drückt das Rad, um ihn zu senden, und antwortet am Gerät mit YES oder NO. Es geht nie von selbst weiter. YES speichert die ganze Fernbedienung.
- **„Codes aus einer Datei importieren“:** Wählen Sie **„Format“**, **„Geräteart“**, **„Herkunft der Datei“** und **„Name“**, wählen Sie die Code-Datei (höchstens 512 KB), klicken Sie auf **„Datei prüfen“** und dann auf **„Auf dem Gerät installieren“**. Prüfen und Installieren senden nie etwas. Klima-JSON-Dateien werden nur zum Lernen gespeichert; verwenden Sie stattdessen die Wärmepumpen-Fernbedienung am Gerät.
- **Wärmepumpe / Klimaanlage:** am Gerät `5. Infrared > 2. Universal Remote > Heat pump / AC > Full remote set-up`: Wählen Sie die Marke, dann einen AUS-Test pro Modellfamilie. Funktioniert keiner, verwenden Sie „Learn a remote“ (gelernte Wärmepumpen-Tasten bleiben nur AUS).
- **Räume und Reichweite:** Ordnen Sie eine Fernbedienung einem Raum zu (Wohnzimmer, Schlafzimmer, Büro usw.) und prüfen Sie mit dem **„Infrarot-Reichweitentest (1, 3 und 5 m)“**, ob sie von dort, wo die Person sitzt, ankommt.

### Schritt 3: Lizenzen und Herkunft der Codes

`home/bundle.py` entscheidet, was weitergegeben oder mitgeliefert werden darf:

- **IRDB CSV** hat eine eigene, einschränkende Lizenz: Die Person muss „Ich habe diese Datei selbst beschafft und nutze sie nur für meine eigenen Geräte.“ anhaken. IRDB-Daten werden nie mitgeliefert, exportiert oder weitergegeben.
- Dateien unbekannter Herkunft („user import“) bleiben nur auf dem PC und dem Gerät der Person. Codes, die die Person am Gerät gelernt hat, gelten als ihre eigenen.
- Die mitgelieferte Bibliothek der Universalfernbedienung in `tools/axoltek/home/data/universal/` listet Quelle und Lizenz jedes Satzes in `PROVENANCE.csv` und `NOTICE.txt`.

### Schritt 4: Werkzeuge für Maintainer (nie etwas herunterladen)

- `python -m axoltek.home.libdata --check` führt die Release-Prüfungen der mitgelieferten Bibliothek aus.
- `python -m axoltek.home.libbuild --out <dir> ...` erstellt die Bibliothek aus lokalen git-Klonen des Maintainers neu; Quellen werden als nicht vertrauenswürdige Daten gelesen, und `--exclude-licence GPL-3.0-only` ergibt einen Build nur mit freizügigen Lizenzen.
- `python -m axoltek.home.pack verify <file.axopack>` prüft ein signiertes Bibliothekspaket (`build` und `keygen` sind nur für Maintainer; der private Schlüssel bleibt offline). Das Gerät lehnt jedes Paket ab, bis der Maintainer einen Release-Schlüssel erstellt hat, und ein Paket enthält nie Geräteklassen für Heizung oder Sicherheit.
- `python -m axoltek.home.menu_manifest` prüft, ob die Menütabellen des Geräts mit `home/menu_manifest.json` übereinstimmen.

### Schritt 5: was in den Bericht gelangt

`home/report_log.py` führt Zeilen in `<engagement>/assets/home-assist-log.jsonl`: Änderungen der Region, Kopplungen, abgelehnte Sendungen (nur Anzahl), Speicherzustand des Geräts und eine nicht gestellte Geräteuhr. Jede Zeile läuft zuerst durch `raw_policy.sanitize_record()`, sodass nie Zeitdaten von Rohsignalen in das Protokoll oder den Bericht gelangen. Das Berichtsmodell zeigt sie als Abschnitt Smart Home Assist. Urteile des Geräts zu Aufnahmen laufen über `axoltek-device-and-rf-assessment`.

## Ausführen mit Axoltek

- **Weg über die GUI:** Auswahl des Organisationsprofils (`home` oder `small-office`), dann der normale Ablauf aus Scan und Bericht; für Smart Home Assist der Bereich **„Heimfernbedienungen“** im Funk-Tab (`home.title`).
- **Geräteanleitung:** `docs/axoltek-tutorial/<lang>/infrared.md` (Code finden, Import, Heimfernbedienungen, Wärmepumpe / Klimaanlage, Räume).
- **Ausgaben:** die Befunde und der Bericht des Engagements; `assets/home-assist-log.jsonl`.
- **Stufe:** Die Prüfung ist Stufe 1. Jedes Senden ist eine Handlung der Person am Gerät und wird nie automatisiert.
- **Rechtliches:** `docs/LEGAL.md` Abschnitt 3 (Funk und Senden) und Abschnitt 9 (Lizenz für Gerät und Firmware).

**Sprache.** Antworten Sie in der Sprache, in der die Person schreibt. Verwenden Sie die Formulierungen dieser Datei und die genauen GUI-Beschriftungen aus der Tabelle unten. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

## GUI-Beschriftungen

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `home.title` | Home remotes (Find my code, import, installed remotes) | Heimfernbedienungen (Code finden, Import, installierte Fernbedienungen) |
<!-- labels:end -->
