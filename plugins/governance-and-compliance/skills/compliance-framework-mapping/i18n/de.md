<!-- translation: lang=de source=plugins/governance-and-compliance/skills/compliance-framework-mapping/SKILL.md source-sha256=30ac705fe684 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Zuordnung zu Compliance-Rahmenwerken (Compliance Framework Mapping)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Dieser Skill erklärt in einfachen Worten, auf welche Kontrollen eines Rahmenwerks sich ein Befund bezieht und zu welchen Kontrollen ein Scan schlicht nichts sagen kann. Er gibt nie ein Urteil „bestanden“ oder „nicht bestanden“ zu einem Rahmenwerk ab und sagt nie, dass eine Kontrolle erfüllt ist. Nur eine akkreditierte Prüfstelle (und bei PCI DSS ein QSA oder ASV) kann ein solches Urteil abgeben.

Jede Ausgabe trägt die Kennzeichnung **„Alignment indicator, not certification“** (Hinweis auf Übereinstimmung, keine Zertifizierung). Behalten Sie diese Formulierung bei, wenn Sie Ergebnisse für die Person zusammenfassen.

## Was Sie ehrlich sagen können

- „Diese Befunde beziehen sich auf diese Kontrollen“ (eine Zuordnung).
- „Für diese Kontrolle hat die Bewertung eine Lücke festgestellt“ oder „in dem, was sie geprüft hat, keine Lücke festgestellt“.
- „Ein Scan kann diese Kontrolle nicht prüfen; Ihre Organisation muss dafür Nachweise vorlegen.“
- „Diese Kontrolle wurde in diesem Engagement nicht bewertet.“

## Was Sie niemals sagen dürfen

- „Konform“, „bestanden“, „erfüllt“, „zertifiziert“, „attestiert“, „auditbereit“, „SOC 2-Bericht“, „Erklärung zur Anwendbarkeit“ (Statement of Applicability), „ASV-Scan“ oder „QSA-Bewertung“.
- Einen Compliance-Prozentsatz. Die Lückenansicht enthält eine Kennzahl zur **technischen Abdeckung**: den Anteil der technisch prüfbaren Kontrollen, die tatsächlich geprüft wurden. Nennen Sie sie immer mit ihrer Bezeichnung und erklären Sie, dass sie keine Bewertungsnote ist.

## Die mitgelieferten Rahmenwerke

Die Kataloge liegen in `data/controls/` (Schema `axoltek.control-catalog/2`, bzw. `/1` für CIS v8, Essential Eight, NZ PSR und die KI-Kataloge). Jeder enthält Kontroll-IDs plus **eigene Kurztitel von Axoltek** (höchstens 90 Zeichen). Es wird kein Text von ISO, AICPA, PCI SSC oder CIS mitgeliefert. Braucht die Person den offiziellen Wortlaut, muss sie ihre eigene lizenzierte Ausgabe des Standards lesen.

| Schlüssel des Rahmenwerks (genau so verwenden) | Was es ist | Hinweise |
|---|---|---|
| `ISO-27001-2022` | ISO/IEC 27001:2022, alle 93 Kontrollen aus Anhang A plus Abschnitte 4–10 | Abschnitte sind nur Verweise (ein Scan kann sie nicht prüfen) |
| `SOC2-TSC` | AICPA SOC 2 Trust Services Criteria (2017, Points of Focus überarbeitet 2022) | Nachweise zur Bereitschaft, niemals ein SOC 2-Bericht |
| `PCI-DSS-4.0.1` | PCI DSS v4.0.1 | Viele Kontrollen gelten nur für die Karteninhaber-Datenumgebung (siehe unten). Einige Anforderungsnummern sind mit *(reference to be verified)* (Verweis noch zu prüfen) markiert |
| `NIST-CSF-2.0` | NIST Cybersecurity Framework 2.0 | Der **Hub**, auf den alle anderen Kataloge verweisen |
| `NZ-Privacy-Act-2020` | NZ Privacy Act 2020: IPP1–13, IPP3A und die Meldepflichten aus Teil 6 | IDs der Meldepflichten tragen `ref_status: "verify"`, bis die Abschnittsnummern bestätigt sind |
| `GDPR` | Artikel der EU-DSGVO (GDPR) zu Sicherheit, Rechenschaft, Datenschutzverletzungen und Übermittlungen | Art. 32(1)(d) ist nur `partial`: Ein Engagement ist ein einzelner Test, kein regelmäßiger Prozess |
| `MX-LFPDPPP-2025` | Mexiko LFPDPPP (DOF 2025-03-20), IDs nach Grundsätzen | Artikelnummern sind noch zu prüfen. Nennen Sie immer das DOF-Datum, weil das Gesetz von 2010 denselben Namen trägt |
| `NZISM-NZPA`, `NZ-PSR`, `HIPAA-Security`, `ASD-Essential-Eight`, `CIS-Controls-v8` | Weitere Rahmenwerke mit Lückenansicht | CIS-Zeilen enthalten nur Nummern und unsere eigenen Kurznamen |

`ISO-IEC-42001-2023`, `NIST-AI-RMF-1.0`, `OWASP-LLM-Top10-2025`, `OWASP-Agentic-Threats`, `MITRE-ATLAS` und `Google-SAIF` sind Kataloge zur KI-Governance; verwenden Sie dafür den Skill `ai-governance-admin-pack`.

**Übersetzungen.** Titel von Kontrollen sind derzeit englische Daten. Eine Titeltabelle pro Sprache ist für die Katalogdateien in einer späteren Version geplant. Bis dahin übersetzen Sie die Erklärung für die Person, behalten aber Kontroll-IDs und Schlüssel der Rahmenwerke auf Englisch.

## So funktioniert die Zuordnung

1. **Zuordnung von Prüfungen zu Kontrollen** (`data/check-control-map.json`, Schema `axoltek.check-control-map/2`). Jede Prüf-ID (exakt oder als Muster wie `vuln-osv-*`) listet pro Rahmenwerk die Kontrollen, für die sie einen Nachweis liefert, entweder als `direct` oder als `supporting`. Jeder Eintrag ist NIST CSF 2.0 zugeordnet sowie ISO, SOC 2 und PCI oder nennt einen ehrlichen Grund `na`.
2. **Nur direkte Nachweise setzen einen Status.** Zuordnungen mit `supporting` und Kontrollen, die nur „possibly related (via NIST CSF hub)“ (möglicherweise verwandt, über den NIST CSF-Hub) sind, werden zur Einordnung gezeigt und ändern nie einen Status.
3. **Nicht zugeordnete Befunde werden als nicht zugeordnet aufgeführt.** Das Werkzeug rät nie eine Kontrolle.

### Status in der Lückenansicht (einer pro Kontrolle, die erste passende Regel gilt)

| Status | Bedeutung in einfachen Worten |
|---|---|
| `not_assessable` | Ein Scan kann das nicht prüfen (Richtlinien, Menschen, Verträge). Die Organisation muss Nachweise vorlegen. |
| `out_of_cde_scope` | Nur PCI: gilt für die Karteninhaber-Datenumgebung, und kein Host im Scope ist als Teil davon markiert. |
| `gap_observed` | Ein (noch offener) Befund oder eine fehlgeschlagene Prüfung ist dieser Kontrolle direkt zugeordnet. |
| `partial_evidence` | Eine Prüfung war erfolgreich, aber ein Scan kann nur einen Teil dieser Kontrolle abdecken. |
| `no_gap_observed` | Jede direkt zugeordnete Prüfung, die lief, war erfolgreich. Das ist **nicht** „konform“: Es gilt nur für das, was geprüft wurde. |
| `coverage_unknown` | Prüfungen sind zugeordnet, aber keine davon hat ein Ergebnis hinterlassen. |
| `not_assessed` | Keine direkte Zuordnung, oder die zugeordneten Prüfungen sind mit Fehler abgebrochen oder wurden übersprungen. |

### PCI DSS: Karteninhaber-Datenumgebung (CDE)

Als nur-CDE markierte Kontrollen zeigen `out_of_cde_scope`, sofern die Scope-Datei Hosts im Scope nicht als CDE markiert. Fragen Sie die Person, welche Hosts Kartendaten speichern, verarbeiten oder übertragen, und lassen Sie sie das dann in `scope.json` unter `reporting.cde.hosts` (IP-Adressen) oder `reporting.cde.cidrs` eintragen. Ein CDE-Host zählt nur, wenn er auch im Scope ist. Raten Sie niemals, welche Hosts zur CDE gehören.

## Ausführen mit Axoltek

**Weg über die GUI.** Öffnen Sie die GUI (`easy-gui.bat` unter Windows, `./easy-gui.sh` unter Linux/macOS), wählen Sie das Engagement und gehen Sie zur Karte **„04 · Ergebnisse & Executive-Hub“** (Beschriftungsschlüssel `gui.card_deliverables`, Hilfe-ID `deliverables`). In **„Rahmenwerke im Bericht“** (`wiz.fw_title`, Hilfe-ID `frameworks`):

1. Haken Sie die Rahmenwerke an, nach denen die Person arbeitet. Die Liste zeigt die Version jedes Katalogs und wie viele Kontrollen ein Scan prüfen kann.
2. Klicken Sie auf **„Auswahl der Rahmenwerke speichern“** (`wiz.fw_save`). Das schreibt nur `reporting.frameworks` in die `scope.json` des Engagements.
3. Erstellen Sie den Bericht wie gewohnt. Er enthält nun pro gewähltem Rahmenwerk einen Abschnitt mit Lückenansicht.

Speichert die Person nichts, verwendet der Bericht den Standard aus ihrem Organisationsprofil (`data/org-profiles.json`) oder zeigt keine Abschnitte zu Rahmenwerken.

**CLI.** Aus dem Ordner `tools/` ausführen (er ist die Import-Wurzel für Python) oder `PYTHONPATH=tools` vom Stammverzeichnis des Repositorys aus setzen.

| Aufgabe | Befehl |
|---|---|
| Bericht mit Lückenansichten für gewählte Rahmenwerke | `python -m axoltek.report.cli render <engagement> --frameworks ISO-27001-2022,SOC2-TSC,PCI-DSS-4.0.1` |
| Dasselbe in einer anderen Sprache | `--lang de` ergänzen (en, es, fr, de, it, pt, ja, ko, zh-Hans, zh-Hant) |
| Zusätzlich eine Ansicht für Geschäftsleitung oder Aufsicht | `--variant board` oder `--variant regulator` ergänzen |
| Für Maintainer: neue Zuordnungen zur Prüfung vorschlagen | `python -m axoltek.governance.suggest_mappings --framework PCI-DSS-4.0.1 --out review.csv --only-new` |

Schlüssel für `--frameworks` müssen genau zu einem geladenen Katalog passen (Tabelle oben); alles andere wird abgelehnt. `suggest_mappings` schreibt nur eine CSV-Datei zur Prüfung mit Kandidaten, die über den NIST CSF-Hub gefunden wurden. Es bearbeitet nie `data/check-control-map.json`: Eine Person prüft jede Zeile und bearbeitet die Zuordnungstabelle von Hand.

**Wo die Ergebnisse landen.** Die Lückenansichten stehen in `<engagement>/report/posture-report.html` und `.md` (und in allen Versionsdateien). Die Auswahl der Rahmenwerke steht in `scope.json`.

**Stufe.** Stufe 1 (Tier 1). Es werden nur lokale Dateien gelesen (Kataloge, Zuordnungstabelle, Berichtsmodell und Prüfergebnisse). Es berührt nie das Netzwerk oder ein Ziel.

**So prüfen Sie das Ergebnis.** Öffnen Sie den Abschnitt zu den Rahmenwerken im Bericht und bestätigen Sie: Die Kennzeichnung „Alignment indicator, not certification“ ist vorhanden; Kontrollen, die ein Scan nicht prüfen kann, zeigen `not_assessable`; die Abdeckungskennzahl hat ihre Bezeichnung; und eine Liste „Findings not mapped to a framework control“ (Befunde ohne Zuordnung zu einer Kontrolle) erscheint, falls ein Befund keine Zuordnung hat.

## Regeln

- Die Zuordnung ist eine Orientierung in Axoltek-eigenen Worten. Sagen Sie das immer, wenn Ergebnisse an Kunden, Prüfer oder die Geschäftsleitung gehen.
- Kopieren Sie niemals Text aus einem Standard in einen Befund, eine Zuordnung, einen Katalog oder eine Chat-Antwort, auch nicht aus einer lizenzierten Ausgabe der Person. Nennen Sie stattdessen die Kontroll-ID.
- Gehen Sie ehrlich mit *(reference to be verified)* um: Sagen Sie der Person, dass sich die ID noch ändern kann.
- Für ein formelles Urteil verweisen Sie die Person an eine akkreditierte Stelle (Zertifizierungsstelle für ISO 27001, eine Wirtschaftsprüfungsgesellschaft (CPA) für SOC 2, einen QSA oder ASV für PCI DSS oder eine Fachanwältin bzw. einen Fachanwalt für Datenschutzrecht).
- Um die Nachweise an einen Prüfer zu übergeben, verwenden Sie den Skill `auditor-evidence-pack`.
- Für Datenschutzanfragen zu den Engagement-Daten selbst verwenden Sie den Skill `privacy-dsar-pii-retention`.

Mehr Details: `docs/COMPLIANCE.md` und `docs/COMPLIANCE-AND-CERTIFICATIONS.md`.

**Sprache.** Antworten Sie in der Sprache, in der die Person schreibt. Verwenden Sie die Formulierungen dieser Datei und die genauen GUI-Beschriftungen aus der Tabelle unten. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

## GUI-Beschriftungen

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Ergebnisse (Berichte) |
| `wiz.fw_title` | Frameworks in the report | Rahmenwerke im Bericht |
| `help.frameworks.title` | Frameworks in the report | Rahmenwerke im Bericht |
| `wiz.fw_save` | Save framework choice | Auswahl der Rahmenwerke speichern |
<!-- labels:end -->
