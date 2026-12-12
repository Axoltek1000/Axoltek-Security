<!-- translation: lang=de source=plugins/reporting-and-benchmark/skills/maturity-benchmark/SKILL.md source-sha256=38bbe455a1bb status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Reifegrad-Benchmark (Maturity Benchmark)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Eine Liste von Befunden sagt Ihnen, was kaputt ist. Ein Benchmark sagt der Leitung, **wo die Organisation im Vergleich zu einem anerkannten Standard steht und was nötig ist, um die Lücke zu schließen** – etwas, auf das eine Führungskraft reagieren und das sie über die Zeit verfolgen kann.

## Rahmenwerke für die Zuordnung

Verwenden Sie die Rahmenwerke, die für die Organisation relevant sind. Für eine neuseeländische Behörde beginnen Sie mit den ersten beiden:

- **NZISM** (NZ Information Security Manual) – die Grundlage für Kontrollen der Informationssicherheit in der neuseeländischen Verwaltung.
- **NZ PSR** (Protective Security Requirements) – Vorgaben zu Governance, personeller, physischer und Informationssicherheit.
- **CIS Controls v8** – 18 Kontrollen, gut für eine konkrete, priorisierte technische Grundlinie (Implementation Groups IG1–IG3).
- **ASD Essential Eight** – acht Maßnahmen mit einem Reifegradmodell von 0–3; eine hervorragende, klare und für die Geschäftsleitung lesbare Übersicht (Patchen, MFA, Anwendungskontrolle, Einschränkung von Administratorrechten, Härtung von Makros/Office, Backups).
- **NIST CSF 2.0** – sechs Funktionen (Govern, Identify, Protect, Detect, Respond, Recover) für eine Darstellung auf Managementebene.

Ordnen Sie jeden Befund mindestens einer Kontroll-ID in den verwendeten Rahmenwerken zu (festgehalten in `framework_refs` des Befunds). Auch das Fehlen zählt: Eine vom Standard geforderte Kontrolle, für die Sie keinen Nachweis gefunden haben, ist selbst eine Lücke.

### Lückenansichten pro Rahmenwerk (Hinweise auf Übereinstimmung, keine Zertifizierung)

Neben dem Reifegrad pro Bereich kann Axoltek Befunde und Prüfergebnisse den Kontrollen eines Rahmenwerks zuordnen und für jedes eine **Lückenansicht** anzeigen. Die genauen Schlüssel der Rahmenwerke sind:

| Schlüssel | Rahmenwerk |
|---|---|
| `ISO-27001-2022` | ISO/IEC 27001:2022 (Anhang A plus Abschnitte 4–10) |
| `SOC2-TSC` | SOC 2 Trust Services Criteria |
| `PCI-DSS-4.0.1` | PCI DSS v4.0.1 |
| `NIST-CSF-2.0` | NIST CSF 2.0 (auch der „Hub“, über den andere Rahmenwerke verknüpft sind) |
| `NZ-Privacy-Act-2020` | NZ Privacy Act 2020 (die Datenschutzgrundsätze wurden von `NZISM-NZPA` hierher verschoben) |
| `GDPR` | EU-DSGVO (GDPR) |
| `MX-LFPDPPP-2025` | Mexiko LFPDPPP 2025 |
| `NZISM-NZPA` | NZISM |
| `HIPAA-Security` | HIPAA Security Rule |
| `ASD-Essential-Eight` | ASD Essential Eight |
| `CIS-Controls-v8` | CIS Controls v8 |
| `NZ-PSR` | NZ Protective Security Requirements |

Jede Kontrollzeile erhält genau einen Status. Erklären Sie ihn der Person in einfachen Worten:

- **Gap observed** (Lücke festgestellt): Ein Befund oder eine fehlgeschlagene Prüfung verweist direkt auf diese Kontrolle.
- **No gap observed in tested scope** (keine Lücke im geprüften Umfang): Die zugeordneten Prüfungen liefen und waren erfolgreich. Das bedeutet nicht, dass die Kontrolle für die ganze Organisation „erfüllt“ ist.
- **Technical evidence only** (nur technischer Nachweis): Ein Teil der Kontrolle ist technisch prüfbar, und dieser Teil war erfolgreich. Der Rest braucht Menschen, Richtlinien oder Unterlagen.
- **No finding recorded (coverage unknown)** (kein Befund festgehalten, Abdeckung unbekannt): Prüfungen sind zugeordnet, aber es gibt keinen Beleg, dass sie gelaufen sind.
- **Not assessed** (nicht bewertet): Nichts in diesem Lauf hat sie geprüft.
- **Outside technical scan, organisation to evidence** (außerhalb des technischen Scans, Nachweis durch die Organisation): Ein Scanner kann sie nicht prüfen (zum Beispiel eine Richtlinie oder ein physisches Schloss).
- **Not evaluated: no in-scope host is tagged as cardholder data environment** (nur PCI): Kein Host im Scope ist als Teil der Karteninhaber-Datenumgebung markiert (`scope.json` `reporting.cde`).

Ehrlichkeitsregeln, die das Werkzeug durchsetzt und die Sie auch in Ihren eigenen Worten einhalten müssen:

- Nur **direkte** Nachweise setzen einen Status. Zeilen „Possibly related (via NIST CSF hub)“ (möglicherweise verwandt, über den NIST CSF-Hub) werden zur Einordnung gezeigt und ändern nie einen Status.
- Es gibt **keinen Compliance-Prozentsatz**. Die einzige Zahl ist die *technische Abdeckung*: der Anteil der technisch prüfbaren Kontrollen, die tatsächlich geprüft wurden.
- Schreiben Sie niemals „konform“, „zertifiziert“, „Attestierung“, „SOC 2-Bericht“, „ASV-Scan“ oder „SoA“. Eine Lückenansicht ist ein Hinweis auf Übereinstimmung, kein Audit, keine Zertifizierung und kein Compliance-Urteil. PCI-Ansichten sagen außerdem, dass sie weder ein ASV-Scan noch eine QSA-Bewertung sind.
- Titel von Kontrollen und Regeltexte sind derzeit englische Daten. Übersetzte Titel sind pro Kontrolle in den Datendateien geplant; bis dahin zeigt der Bericht den englischen Titel neben der übersetzten Oberfläche.

## Reifegrad pro Bereich

Bewerten Sie jeden Bereich auf einer einfachen, vertretbaren Skala von 0–5 (oder verwenden Sie die Skala 0–3 der Essential Eight, wo sie passt). Behalten Sie die Bewertungsregeln im Bericht, damit die Werte nachvollziehbar sind:

| Stufe | Bedeutung |
|---|---|
| 0 | Fehlend – Kontrolle nicht vorhanden. |
| 1 | Initial – ad hoc, uneinheitlich, nicht dokumentiert. |
| 2 | Im Aufbau – teilweise eingeführt, Lücken bleiben. |
| 3 | Definiert – umgesetzt und dokumentiert im größten Teil der Umgebung. |
| 4 | Gesteuert – einheitlich durchgesetzt, gemessen, Ausnahmen werden verfolgt. |
| 5 | Optimiert – laufend verbessert, getestet (z. B. Red/Purple Team), automatisiert. |

Vorgeschlagene Bereiche: Identität & Zugriff, Netzwerk & Segmentierung, Schwachstellen- & Patch-Management, Endpunkte & Geräte, Cloud & SaaS, externe Angriffsfläche & DDoS-/Bot-Resilienz, Protokollierung/Erkennung & Reaktion, Backup & Wiederherstellung, Governance & Richtlinien. Leiten Sie den Wert jedes Bereichs aus seinen Befunden ab (ein kritischer Befund begrenzt den Bereich nach unten) und aus positiven Nachweisen funktionierender Kontrollen.

## Ergebnis

1. **Übersicht (Scorecard)** – eine Tabelle Bereich × aktuelle Stufe × Zielstufe, plus die Zeile Essential Eight 0–3 und die Abdeckung der CIS-IGs. Das ist der Benchmark, den die Leitung Quartal für Quartal verfolgt.
2. **Wichtigste Lücken auf dem Weg zum Unternehmensniveau** – die konkreten, priorisierten Schritte, die die schwächsten Bereiche anheben, verknüpft mit den belegenden Befunden und einer Kontrolle des Rahmenwerks. Formulieren Sie zum Beispiel: „Um Identität von 2→3 zu bringen, tun Sie X, Y, Z.“
3. **Wie gut aussieht** – eine kurze Beschreibung des Zielzustands pro schwachem Bereich, damit das Team das Ziel kennt und nicht nur den nächsten Schritt.

## Regeln

- Seien Sie ehrlich zur Abdeckung: Bewerten Sie nur Bereiche, die das Engagement tatsächlich untersucht hat; kennzeichnen Sie den Rest als „nicht bewertet“ und deuten Sie keinen Wert an, den Sie nicht belegen können.
- Ein Benchmark ist eine Momentaufnahme – versehen Sie ihn mit Datum und halten Sie den abgebildeten Scope fest, damit die nächste Bewertung ein fairer Vergleich ist.
- Verknüpfen Sie jede empfohlene Verbesserung mit einer Kontrolle und einem Befund; vermeiden Sie allgemeine Ratschläge, die das Team nicht auf Nachweise zurückführen kann.
- Ergebnisse mit Anmeldung (Stufe 2, Tier 2; erfasst mit einer WinRM- oder SSH-Anmeldung) gelten als stärkerer Nachweis als Vermutungen aus Bannern. Ein als *bestätigt (mit Anmeldung)* markierter Befund kann einen Bereich begrenzen; ein *potenzieller* Treffer (aus dem Versionsbanner) sollte als „möglich“ beschrieben werden, bis er bestätigt oder ausgeschlossen ist.

## Ausführen mit Axoltek

- **GUI:** Die Reifegrad-Übersicht ist Teil jedes Berichts. Starten Sie die Bewertung (`gui.btn_run`, „Sicherheitsbewertung starten“; Hilfe-ID `run.controls`) und öffnen Sie dann die Karte `gui.card_deliverables` („04 · Ergebnisse & Executive-Hub“; Hilfe-ID `deliverables`). Um festzulegen, welche Rahmenwerke eine Lückenansicht erhalten, verwenden Sie in derselben Karte den Abschnitt `wiz.fw_title` („Rahmenwerke im Bericht“; Hilfe-ID `frameworks`), haken die Rahmenwerke an, klicken auf `wiz.fw_save` („Auswahl der Rahmenwerke speichern“) und starten den Bericht oder erstellen ihn neu. Die Auswahl wird in `scope.json` als `reporting.frameworks` gespeichert. Sobald der Scope unterschrieben ist, ändert die GUI ihn nicht mehr; wählen Sie die Rahmenwerke vor dem Unterschreiben oder übergeben Sie `--frameworks` auf der Befehlszeile.
- **CLI** (PowerShell, aus dem Stammverzeichnis des Repositorys, nach `$env:PYTHONPATH = 'tools'`):

  ```powershell
  # Rebuild the report with gap views for chosen frameworks (keys from the table above)
  python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,NIST-CSF-2.0,ASD-Essential-Eight
  # Or the PowerShell wrapper (uses scope.json reporting.frameworks)
  ./tools/build-report.ps1 -EngagementDir ./engagement
  # Facts only, no HTML: writes report/report-model.json
  python -m axoltek.report.cli model ./engagement
  ```

  Ein unbekannter Rahmenwerk-Schlüssel beendet den Befehl mit Exit-Code 2 und nennt den Schlüssel.
- **Wo die Ergebnisse landen:** `report/posture-report.html` und `.md` (Übersicht, Zeile Essential Eight, eine Lückenansicht pro Rahmenwerk) sowie `report/report-model.json` (`maturity_scorecard`, `gap_views`, `selected_frameworks`).
- **Stufe:** keine nötig. Die Bewertung liest nur Dateien, die bereits im Auftragsordner liegen, und kontaktiert nie ein Ziel.
- **Ergebnis prüfen:** Öffnen Sie `report/report-model.json` und bestätigen Sie, dass Bereiche, die der Lauf nicht geprüft hat, einen leeren Wert (null, „Not assessed“) haben, dass jede Lückenansicht die Kennzeichnung „Alignment indicator, not certification“ (Hinweis auf Übereinstimmung, keine Zertifizierung) trägt und dass `selected_frameworks` auflistet, was Sie angefordert haben.
- **Bekannte Einschränkung:** `tools/Compare-Engagement.ps1` liest den Reifegrad noch aus `report/maturity.json`, das der aktuelle Berichtsgenerator nicht schreibt. Bis das behoben ist, zeigt die Reifegrad-Zeile im Quartalsvergleich „n/a“; zitieren Sie den Reifegrad stattdessen aus `report/report-model.json`.

**Sprache.** Antworten Sie in der Sprache, in der die Person schreibt. Verwenden Sie die Formulierungen dieser Datei und die genauen GUI-Beschriftungen aus der Tabelle unten. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

## GUI-Beschriftungen

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Sicherheitsbewertung starten |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Starten, Notaus und Neu beginnen |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Ergebnisse (Berichte) |
| `wiz.fw_title` | Frameworks in the report | Rahmenwerke im Bericht |
| `help.frameworks.title` | Frameworks in the report | Rahmenwerke im Bericht |
| `wiz.fw_save` | Save framework choice | Auswahl der Rahmenwerke speichern |
<!-- labels:end -->
