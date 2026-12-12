<!-- translation: lang=de source=plugins/purple-team/skills/detection-and-logging-coverage/SKILL.md source-sha256=c1f18898290f status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Abdeckung von Erkennung und Protokollierung (Detection and Logging Coverage)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Prävention versagt irgendwann; die eigentliche Frage ist daher, ob die Umgebung den Angreifer sieht, sobald er drin ist. Dieser Skill misst die Erkennung ehrlich: welche Protokollquellen vorhanden sind, welche fehlen, ob SIEM/EDR sie tatsächlich aufnimmt und darauf alarmiert, und wie viel der ATT&CK-Matrix wirklich abgedeckt ist – nicht nur lizenziert.

**Voraussetzungen:** Die Scope-Prüfung ist bestanden; Protokollquellen, SIEM/EDR-Mandanten und Erkennungs-Repositorys im Scope sind in `engagement/scope.md` benannt, und Sie arbeiten nach `safety-ruleset`. Die Prüfung von Protokollierungskonfiguration, Pipelines und Erkennungsinhalten ist Stufe 1 (Tier 1; nur lesend, autonom). Das Erzeugen echter Telemetrie zum Testen einer Erkennung ist eingreifend und gehört zu `adversary-emulation-and-attack-mapping` unter Stufe 2 (Tier 2; ausdrückliche menschliche Freigabe). Niemals Protokollierung abschalten, Protokolle löschen oder destruktive bzw. abfließende Aktionen ausführen (auf jeder Stufe verboten).

## Protokollquellen erfassen und Lücken finden

- Erfassen Sie die Quellen nach Bereich: Endgeräte (EDR, Sysmon, PowerShell/Script-Block), Active Directory und Identität (Sicherheitsprotokolle der DCs, Entra-Anmelde-/Überwachungsprotokolle), Cloud (Audit von Control Plane und Data Plane) und Netzwerk (Firewall, DNS, Proxy, NetFlow).
- Bestätigen Sie für jede Quelle, dass sie aktiviert, weitergeleitet, geparst und für einen sinnvollen Zeitraum aufbewahrt wird. Eine Quelle, die nur lokal protokolliert und nie im SIEM ankommt, ist ein blinder Fleck.
- Markieren Sie die klassischen Lücken: keine Befehlszeilen-/Prozessprotokollierung, PowerShell-Protokollierung aus, DNS und Proxy nicht erfasst, Cloud-Audit-Trails deaktiviert oder mit kurzer Aufbewahrung.

## SIEM/EDR und die Qualität der Erkennungsregeln bewerten

- Bestätigen Sie, dass die Daten wirklich ankommen und abfragbar sind; prüfen Sie das Parsen, damit Felder nutzbar sind und keine Rohdaten-Blobs. Fehlerhaftes Parsen hebelt gute Regeln unbemerkt aus.
- Prüfen Sie die Erkennungsinhalte auf Abdeckung und Qualität: Sind Regeln auf ATT&CK-Techniken abgebildet, gegen Fehlalarme abgestimmt und melden sie an eine überwachte Warteschlange?
- Unterscheiden Sie „es gibt eine Regel“ von „die Regel würde auslösen und bearbeitet werden“. Alarmmüdigkeit und unbeobachtete Warteschlangen sind eigene Befunde.

## Abdeckung gegenüber ATT&CK bewerten

- Erstellen Sie eine Abdeckungs-Heatmap über die für die Umgebung relevanten ATT&CK-Taktiken/-Techniken und gewichten Sie nach wahrscheinlichem Angreiferverhalten statt nach reiner Anzahl.
- Vom Team betriebene Beispielwerkzeuge: Sigma / sigma-cli (portable, prüfbare Erkennungsregeln), MITRE ATT&CK Navigator (Abdeckungs-Heatmaps), DeTT&CT (Bewertung von Datenquellen und Erkennung), Wazuh (offenes SIEM/XDR für Referenztelemetrie). Halten Sie Werkzeug + Version fest; diese Werkzeuge unterstützen die Prüfung, sie greifen nichts an.
- Kombinieren Sie mit `adversary-emulation-and-attack-mapping`: Emulieren Sie eine Technik und bestätigen Sie dann hier, ob die Protokollquelle sie erfasst hat und die Erkennung ausgelöst hat.

## Befunde festhalten

Schreiben Sie jeden Befund im Schema von `risk-scoring` nach `engagement/findings/`: was, wo (maskierte Anzahl von Quellen/Hosts, Mandant), Nachweis (Konfigurationsauszug, Abdeckungswert oder Werkzeug-ID plus Ihre Notiz), geschäftliche Auswirkung (was ein Angreifer unbemerkt tun könnte), Behebung (Quelle aktivieren, Weiterleitung/Parsen reparieren, Erkennung ergänzen oder abstimmen) und Framework-Bezüge (MITRE-ATT&CK-Technik-IDs, NIST CSF 2.0 Detect, CIS Controls 8 „Audit Log Management“ und 13 „Network Monitoring and Defense“, NZISM Ereignisprotokollierung und Auditierung).

## Ausführen mit Axoltek

Axoltek hilft auf drei Arten: Beim Erstellen des Berichts schreibt es Entwürfe von Erkennungsregeln für jeden Befund, es bietet ein Stufe-3-Canary, das prüft, ob ein harmloser Befehl protokolliert und alarmiert wird, und es bildet Befunde auf die von Ihnen gewählten Frameworks ab. Es verbindet sich nicht mit Ihrem SIEM oder EDR und setzt niemals eine Regel produktiv.

**Weg über die GUI (Dashboard starten mit `tools/easy-run.ps1 -Gui`):**

1. Karte **„04 · Ergebnisse & Executive-Hub“** (Beschriftung `gui.card_deliverables`, Hilfe `deliverables`) → **„Technischer Markdown-Bericht“** (Beschriftung `gui.deliv_md`): enthält die erzeugten Sigma- und SIEM-Erkennungsregeln neben den Befunden.
2. **„Frameworks in the report“** (Beschriftung `wiz.fw_title`, Hilfe `frameworks`): Wählen Sie die Frameworks, auf die die Befunde abgebildet werden. Das zeigt, wie Befunde mit Kontrollen zusammenhängen. Es ist keine Zertifizierung, kein Audit und kein Compliance-Urteil.
3. **„Auditor evidence pack“** (Beschriftung `wiz.pack_title`, Hilfe `auditorpack`): ein Zip-Archiv für Ihren Prüfer mit Scope, Methode, abgebildeten Befunden und manipulationssicheren Fingerabdrücken der Nachweise.
4. Um zu testen, ob die Protokollierung durchgängig funktioniert, verwenden Sie die Stufe-3-Aufgabe `T3-PURPLE-TELEMETRY-01` (Karte **„02 · Ausführungsstufe & Governance“**, Hilfe `tier.tasks`). Dieser Schritt gehört zu `adversary-emulation-and-attack-mapping`.
5. Karte **„Sicherheitstools“** (Beschriftung `gui.card_tools`, Hilfe `tools`) kann die oben genannten Prüfwerkzeuge installieren (sigma-cli, ATT&CK Navigator, DeTT&CT, Wazuh).

**CLI:**

```powershell
# Build the report; this also writes the detection rules and the attack graph
./tools/build-report.ps1 -EngagementDir ./engagement
python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,PCI-DSS-4.0.1

# Auditor evidence pack for the mapped findings
python -m axoltek.report.cli auditor-pack ./engagement --frameworks ISO-27001-2022 --lang en
```

Das eingebaute Regelpaket „Agentic Intrusion“ und das Fingerprinting von KI-Scannern in Protokollen werden in `detection-as-code-and-sigma` behandelt.

**Wo die Ergebnisse landen (Auftragsordner):**

- `assets/detections/sigma/<finding-id>.yml`: eine portable Sigma-Regel pro Befund.
- `assets/detections/sentinel/<finding-id>.kql` und `assets/detections/splunk/<finding-id>.spl`: dieselbe Regel als Abfrage für Microsoft Sentinel und Splunk.
- `assets/remediation/`: Korrekturskripte, die vor der Ausführung geprüft werden müssen (werden nie automatisch ausgeführt).
- `report/auditor-evidence-pack.zip`: das Prüferpaket (Standardpfad).

**Stufe:** Berichte, Regeln und Paket zu erstellen ist Stufe 1 (kein Ziel wird berührt). Das Erzeugen echter Telemetrie ist in Axoltek Stufe 3.

**So prüfen Sie das Ergebnis:**

- Zählen Sie die Dateien in `assets/detections/sigma/`: Es sollte eine pro Befund sein.
- Behandeln Sie jede erzeugte Regel als **Entwurf**. Lesen Sie sie, testen Sie sie in einem nicht produktiven SIEM-Arbeitsbereich und stimmen Sie sie ab, bevor jemand sie einsetzt. Eine erzeugte Regel ist kein Beleg dafür, dass Abdeckung besteht.
- Melden Sie Abdeckung nur für Regeln, die eingesetzt wurden, bei einem Test ausgelöst haben und eine überwachte Warteschlange erreicht haben.

## Schutzregeln

- Durchgehend nur lesend: Prüfen Sie Konfiguration und Inhalte; schalten Sie während der Bewertung niemals Protokollierung ab, löschen Sie keine Protokolle und ändern Sie keine Erkennungsregeln in der Produktion.
- Exportieren Sie keine Rohprotokolle nach außen; arbeiten Sie vor Ort oder mit vereinbarten maskierten Stichproben, und behandeln Sie erfasste Geheimnisse gemäß `safety-ruleset` (maskieren, niemals einfügen).
- Das Erzeugen von Testtelemetrie ist Stufe 2 – übergeben Sie es an `adversary-emulation-and-attack-mapping`. Protokollieren Sie jede Aktion in `activity-log.md`; eskalieren Sie unklare Schritte über `engagement-orchestrator`.

**Sprache.** Antworten Sie in der Sprache, in der die Person schreibt. Verwenden Sie die Formulierungen dieser Datei und die genauen GUI-Beschriftungen aus der Tabelle unten. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

## GUI-Beschriftungen

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `gui.deliv_md` | Technical Markdown Report | Technischer Markdown-Bericht |
| `wiz.fw_title` | Frameworks in the report | Rahmenwerke im Bericht |
| `wiz.pack_title` | Findings pack for an auditor | Befundpaket für Prüfer |
| `gui.card_tools` | Security Tools | Sicherheitstools |
<!-- labels:end -->
