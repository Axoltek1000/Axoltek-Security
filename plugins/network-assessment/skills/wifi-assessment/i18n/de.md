<!-- translation: lang=de source=plugins/network-assessment/skills/wifi-assessment/SKILL.md source-sha256=6eb95f26e225 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# WLAN-Bewertung

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

Funknetze reichen über die Gebäudewände hinaus und sind oft der am wenigsten geregelte Teil der Umgebung. Eine schwache SSID, ein flaches Gastnetz oder ein nicht autorisierter Access Point kann einem Angreifer auf dem Parkplatz dieselbe Reichweite geben wie jemandem am Schreibtisch. Dieser Skill prüft sowohl die Sicherheitslage als auch, ob die Abdeckung wirklich ausreicht.

**Voraussetzungen:** Die Umfangsprüfung ist bestanden, die SSIDs, Standorte und Frequenzbänder im Umfang stehen in `engagement/scope.md`, und Sie arbeiten nach dem `safety-ruleset` (passive Begehung und Konfigurationsprüfung sind Tier 1; jeder aktive Funkangriff ist Tier 2).

## Standortbegehung — Abdeckung und Funk

- **Signal und Abdeckung kartieren.** Gehen Sie die Standorte ab und notieren Sie Signalstärke, Funklöcher und Abstrahlung über die Gebäudegrenzen hinaus. Lücken sind ein Verfügbarkeits- und Sicherheitsthema; Abstrahlung nach außen ist ein Thema der Angriffsfläche.
- **Funkqualität notieren.** Kanalüberlappung, Störungen und Gleichkanal-Konkurrenz beeinflussen sowohl die Zuverlässigkeit als auch die Durchführbarkeit von Angriffen.

## Prüfung von Verschlüsselung und Authentifizierung

- **Verschlüsselungsstandard.** WPA3 ist zu bevorzugen; WPA2 ist mit Einschränkungen akzeptabel; WEP/WPA oder offene Unternehmens-SSIDs sind für sich bereits Befunde. Markieren Sie Übergangsmodi, die unbemerkt auf die schwächere Option zurückfallen.
- **Authentifizierungsmodell.** 802.1X/EAP mit Identität pro Benutzer ist besser als ein gemeinsamer PSK; ein gemeinsamer PSK, der nie gewechselt wird und im ganzen Unternehmen bekannt ist, ist eine systemische Schwäche. Prüfen Sie bei 802.1X die EAP-Methode und die Zertifikatsprüfung.
- **Schutz der Management-Frames (802.11w).** Prüfen Sie, ob er aktiviert ist — ohne ihn sind Deauthentifizierung und „Evil Twin“-Angriffe viel leichter.

## Nicht autorisierte APs, Evil Twin und Trennung

- **Gefährdung durch nicht autorisierte APs und Evil Twins.** Erkennen Sie nicht autorisierte APs am Unternehmensnetz und SSIDs, die das Unternehmensnetz nachahmen. Beurteilen Sie, ob WIDS/WIPS diese tatsächlich erkennen und melden würden.
- **Trennung der SSIDs.** Gast-, Unternehmens-, OT- und IoT-Netze müssen getrennte Netze sein, nicht nur verschiedene SSIDs im selben VLAN. Prüfen Sie die Gast-Isolierung (Client-zu-Client-Sperre, keine Route ins interne Netz) und dass OT/IoT das Unternehmensnetz nicht erreichen kann.

## Befunde erfassen

Schreiben Sie jeden Befund nach `engagement/findings/` im Schema von `risk-scoring`: was, wo (Standort/SSID, maskiert wie im Umfang verlangt), Nachweis (Messwerte der Begehung, Konfigurationsexport, Erkennungsergebnisse), geschäftliche Auswirkung, Behebung (Umstieg auf WPA3/802.1X, 802.11w aktivieren, SSIDs isolieren, WIPS abstimmen) und Bezüge zu Rahmenwerken (NZISM-Funknetze, CIS Control 12 „Network Infrastructure Management“, angrenzende Essential Eight-Maßnahmen). Geben Sie Trennungsfehler an `internal-network-pentest` weiter; bewerten Sie über `risk-scoring`; legen Sie die Reihenfolge über `engagement-orchestrator` fest.

## Schutzregeln

- Deauthentifizierung, Handshake-Mitschnitt und Simulation von Evil Twins/nicht autorisierten APs sind Tier 2 — sie stören echte Benutzer und brauchen eine ausdrückliche Genehmigung, ein festes Zeitfenster und Sorgfalt, damit Nachbarn oder SSIDs außerhalb des Umfangs nicht betroffen sind.
- Funkrecht: Führen Sie Deauthentifizierungs- oder Evil-Twin-Tests nur in einer abgeschirmten oder isolierten Umgebung durch oder dort, wo keine fremden Stationen betroffen sein können, und klären Sie vorher die örtlichen Funkvorschriften (NZ: Radiocommunications Act 1989 und die General User Radio Licences; siehe `docs/LEGAL.md`). Bevorzugen Sie passive Prüfungen (zum Beispiel die Prüfung, ob Protected Management Frames verpflichtend sind) gegenüber dem Senden von Deauthentifizierungs-Frames.
- Mitgeschnittenes Material (z. B. ein PSK-Handshake) wird nur unter autorisierten, offline und im Umfang liegenden Bedingungen behandelt; Knacken erfolgt nur auf genehmigten isolierten Systemen, und das Material wird nach dem Auftrag vernichtet. Greifen Sie niemals Netze außerhalb des Umfangs an.
- Kein Jamming und kein Denial-of-Service, in keinem Tier. Protokollieren Sie jede aktive Funkaktion in `activity-log.md` mit Uhrzeit, Ort und SSID.

## Mit Axoltek ausführen

Ohne Axoltek-Gerät ist dieser Skill **nur Methodik, ohne eingebaute Automatisierung**: Führen Sie Begehung und Konfigurationsprüfung von Hand durch und schreiben Sie die Befunde im Schema von `risk-scoring`.

Mit einem Axoltek-Gerät, das mit diesem Computer gekoppelt ist, hilft der GUI-Reiter **02 · Funk- & physische Sicherheit (Axoltek-Gerät, Bereich 13)** (Label-Schlüssel `gui.tab_wireless`) bei den passiven Teilen:

1. **Axoltek-Gerät · Kopplung & Einzelbetrieb** (`gui.rf_card_device`, Hilfe-ID `rf.device`): Koppeln Sie das Gerät und prüfen Sie, ob es verbunden ist.
2. **Was für einen Ort prüfen Sie?** (`gui.facility_q`, Hilfe-ID `rf.guided`) und die **Rundgang-Checkliste am Gerät** (`gui.rf_fieldwalk_hdr`, Hilfe-ID `rf.fieldwalk`) führen Sie durch die Begehung.
3. **Aufnahme-Analyse und Befunde** (`dev29.an_title`, Hilfe-ID `rf.analyses`) arbeitet nur empfangend. Daraus wird, was das Gerät gehört hat, zu Befunden, die Sie prüfen, bevor sie gespeichert werden.

Einrichtung des Geräts, Funkvorschriften und alles, was sendet, behandelt der Skill `axoltek-device-and-rf-assessment`; lesen Sie ihn vor jedem aktiven Funkschritt.

**CLI.** Es gibt keinen Kommandozeilen-Sammler für Funknetze. Verwenden Sie die GUI.

**Wo die Ergebnisse landen (Auftragsordner).** WLAN-Befunde werden als `findings/DOM13-*.md` geschrieben und erscheinen im Abschnitt zu Funk und physischer Sicherheit des Berichts. Die WLAN-Bewertung zeigt „Nicht bewertet“, bis eine echte Prüfung gelaufen ist: Stellen Sie das niemals als „bestanden“ dar.

**Tier.** Passive Begehung, Mithören und Konfigurationsprüfung sind Tier 1. Deauthentifizierung, Handshake-Mitschnitt und Evil-Twin-Tests sind Tier 2, brauchen eine abgeschirmte oder isolierte Umgebung und müssen den Hinweis zum Funkrecht oben und `docs/LEGAL.md` einhalten. Bitten Sie den Benutzer niemals, eine WLAN-Passphrase oder ein anderes Passwort in den Chat einzugeben.

**So prüfen Sie das Ergebnis.** Öffnen Sie die `DOM13-*`-Befunde und prüfen Sie, dass jeder den Standort oder die SSID (maskiert wie im Umfang verlangt) und den Nachweis nennt. Bestätigen Sie, dass `activity-log.md` jede aktive Funkaktion mit Uhrzeit, Ort und SSID aufführt.

## GUI-Beschriftungen

Die folgende Tabelle zeigt die genauen Beschriftungen, die die Axoltek-Oberfläche auf Deutsch anzeigt.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.tab_wireless` | 02 · Wireless & physical security (Axoltek device, domain 13) | 02 · Funk- & physische Sicherheit (Axoltek-Gerät, Bereich 13) |
| `gui.rf_card_device` | Axoltek device · pairing & standalone mode | Axoltek-Gerät · Kopplung & Einzelbetrieb |
| `help.rf.device.title` | Axoltek handheld device | Axoltek-Handgerät |
| `gui.facility_q` | What kind of place are you checking? | Was für einen Ort prüfen Sie? |
| `help.rf.guided.title` | Guided walkthrough | Geführter Rundgang |
| `gui.rf_fieldwalk_hdr` | ON-DEVICE FIELD WALK CHECKLIST (5 CHECKPOINTS) | RUNDGANG-CHECKLISTE AM GERÄT (5 KONTROLLPUNKTE) |
| `help.rf.fieldwalk.title` | Walk-around checklist | Rundgang-Checkliste |
| `dev29.an_title` | Capture analysis and findings | Aufnahme-Analyse und Befunde |
| `help.rf.analyses.title` | Capture analysis and findings | Aufnahme-Analyse und Befunde |
<!-- labels:end -->
