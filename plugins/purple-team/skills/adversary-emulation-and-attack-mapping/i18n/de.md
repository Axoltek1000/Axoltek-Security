<!-- translation: lang=de source=plugins/purple-team/skills/adversary-emulation-and-attack-mapping/SKILL.md source-sha256=245ab53f66c5 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Angreiferemulation und Angriffs-Mapping (Adversary Emulation and Attack Mapping)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Eine Kontrolle (Sicherheitsmaßnahme) ist nur so gut wie ihr Verhalten gegenüber einer echten Angriffstechnik. Dieser Purple-Team-Skill führt vereinbarte, nicht-destruktive Emulationen bekannter Angreiferverhaltensweisen durch, damit das Blue Team – Technik für Technik – belegen kann, dass Telemetrie erfasst wird und Erkennungen auslösen. Zugleich gibt er dem gesamten Auftrag eine gemeinsame Sprache, indem er Befunde auf MITRE ATT&CK abbildet.

**Voraussetzungen:** Die Scope-Prüfung ist bestanden; eine vereinbarte Technikliste, die Hosts/Segmente im Scope und eine Ansprechperson im Blue Team sind in `engagement/scope.md` festgehalten, und Sie arbeiten nach `safety-ruleset`. Das Abbilden von Befunden auf ATT&CK am Schreibtisch ist Stufe 1 (Tier 1). **Jeder Emulationslauf ist Stufe 2 (Tier 2)** – ausdrückliche menschliche Freigabe pro Lauf, eine vereinbarte Technikliste, ein informiertes Blue Team, Ausführung in einem Labor oder auf einem sorgfältig abgegrenzten Ziel, nur nicht-destruktive Atomics und anschließende Bereinigung. Ransomware, Wiper, echte Auswirkungen auf Daten, das Abziehen von Zugangsdaten und zurückgelassene Persistenz sind auf jeder Stufe **verboten** – es geht um die Validierung von Erkennung und Reaktion, niemals um einen echten Angriff.

## Die Emulation planen

- Wählen Sie Techniken aus einem bedrohungsorientierten Profil (was Behörden in Neuseeland tatsächlich angreift), nicht die ganze Matrix. Vereinbaren Sie jede ATT&CK-Technik vorher schriftlich.
- Klären Sie den möglichen Schadensradius: Bevorzugen Sie ein Labor oder ein ausdrücklich abgegrenztes Nicht-Produktivziel; legen Sie für jeden Schritt Rücknahme und Bereinigung fest, bevor Sie etwas ausführen.
- Informieren Sie das Blue Team über den Umfang (es sollte wissen, dass eine autorisierte Übung läuft – auch bei einer Übung „Reaktion testen“, in der einzelne Alarme nicht angekündigt werden).

## Kontrollierte, nicht-destruktive Emulationen durchführen

- Vom Team betriebene Beispielwerkzeuge: MITRE CALDERA (orchestrierte, protokollierte Emulation) und Atomic Red Team über Invoke-Atomic (kleine, prüfbare Atomics pro Technik). Halten Sie Werkzeug + Version und die genauen ausgeführten Technik-IDs fest.
- Führen Sie nur nicht-destruktive Atomics aus; lesen Sie jedes vor der Ausführung und überspringen Sie alle, die Daten beschädigen, den Betrieb beeinträchtigen oder Persistenz hinterlassen.
- Hinweis: Ältere Offensiv-Toolkits wie PowerSploit sind archiviert und werden nicht mehr gepflegt – bevorzugen Sie gepflegte, kontrollierte Emulations-Frameworks mit Bereinigungsroutinen.
- Bereinigen Sie Artefakte nach jedem Lauf und bestätigen Sie, dass das Ziel wieder dem Ausgangszustand entspricht.

## Erkennung validieren und Ergebnisse abbilden

- Bestätigen Sie für jede Technik gemeinsam mit `detection-and-logging-coverage`, dass die Protokollquelle sie erfasst hat und die Erkennung ausgelöst und bearbeitet wurde – das ist das eigentliche Ziel.
- Bilden Sie sowohl die Emulationsergebnisse als auch alle anderen Befunde des Auftrags auf ATT&CK-Taktiken und -Techniken ab, sodass Lücken als Abdeckungs-Heatmap und nicht als Fließtext dargestellt werden.

## Befunde festhalten

Schreiben Sie jeden Befund im Schema von `risk-scoring` nach `engagement/findings/`: welche Technik, wo (maskierter Host/maskiertes Segment, ATT&CK-ID), Nachweis (wurde sie protokolliert, gab es einen Alarm, Zeit bis zur Erkennung), geschäftliche Auswirkung, Behebung (Telemetrie ergänzen, Erkennung abstimmen, Kontrolle härten) und Framework-Bezüge (MITRE ATT&CK, NIST CSF 2.0 Detect und Respond, Methodik PTES / OSSTMM). Behandeln Sie jedes erfasste Geheimnis gemäß `safety-ruleset`.

## Ausführen mit Axoltek

Axoltek führt CALDERA oder Atomic Red Team nicht für Sie aus. Es bietet zwei kleine, eingebaute Erkennungsprüfungen der Stufe 3 (Tier 3), einen Replay-Plan mit klar gekennzeichneten harmlosen Aktionen und einen auf ATT&CK abgebildeten Angriffsgraphen im Bericht. Axoltek behandelt diese eingebauten Prüfungen als **Stufe 3** (zwei verschiedene Genehmigende, ein Change-Ticket und ein Rücknahmeplan) – das ist strenger als die Stufe 2, die dieser Skill für eine vom Team betriebene Emulation verlangt.

**Weg über die GUI (Dashboard starten mit `tools/easy-run.ps1 -Gui`):**

1. Karte **„02 · Ausführungsstufe & Governance“** (Beschriftung `gui.card_tier`, Hilfe `tier`): Wählen Sie Stufe 3.
2. **„Stufe-3-Aufgaben, die Sie genehmigen (standardmäßig ist keine genehmigt)“** (Beschriftung `gui.legend_t3`; die Hilfe zu beiden Aufgabenlisten ist `tier.tasks`): Haken Sie nur an, was vereinbart wurde:
   - `T3-PURPLE-TELEMETRY-01`: ein harmloser Erkundungsbefehl (`whoami /groups`) auf dem Computer, auf dem Axoltek läuft, plus eine Prüfung, ob die lokale Protokollierung und Defender/Sysmon laufen. Es gibt eine Korrelations-ID für das SOC aus.
   - `T3-TELEMETRY-REPLAY-01`: schreibt nur einen Replay-**Plan**. Es wird nichts für Sie ausgeführt.
3. **„Stufe-3-Governance mit doppelter Genehmigung & Audit-Nachweis“** (Beschriftung `gui.tier3_heading`, Hilfe `tier.tier3`): zwei verschiedene Genehmigende, das Change-Ticket und der Rücknahmeplan. Zusätzlich muss `tier3Governance` in `scope.json` vorher von Hand bearbeitet werden.
4. Karte **„Sicherheitstools“** (Beschriftung `gui.card_tools`, Hilfe `tools`) kann MITRE CALDERA und Atomic Red Team installieren. Sie werden mit einem Hinweis zur autorisierten Nutzung angeboten; ihre Ausführung bleibt ein vom Team betriebener Schritt nach den Stufe-2-Regeln dieses Skills.
5. Karte **„04 · Ergebnisse & Executive-Hub“** (Beschriftung `gui.card_deliverables`, Hilfe `deliverables`): Das HTML-Dashboard zeigt den Angriffsgraphen und die ATT&CK-IDs bei jedem Befund.

**CLI:**

```powershell
# Tier 3 run of the built-in checks (all approval values explicit; 'ALL' is refused)
./tools/easy-run.ps1 -Tier 3 -NonInteractive -ChangeTicket "<ticket>" -AdminName "<approver 1>" `
  -CisoName "<approver 2>" -RollbackPlan "<how you stop and undo>" `
  -ApproveTier3Tasks "T3-PURPLE-TELEMETRY-01,T3-TELEMETRY-REPLAY-01"

# Replay plan helper (reads <engagement>/replay/replay-config.json if present)
python -m axoltek.replay --engagement ./engagement plan
python -m axoltek.replay --engagement ./engagement record-alert --run <run-id> --action test_account --by "<analyst>" --alert-id <SIEM-id>
python -m axoltek.replay --engagement ./engagement record-alert --run <run-id> --action dns_canary --by "<analyst>" --no-alert
python -m axoltek.replay --engagement ./engagement verify-cleanup --run <run-id> --output "NOT FOUND" --by "<analyst>"
python -m axoltek.replay --engagement ./engagement overdue

# Record what the SOC saw for a Tier 3 canary (re-runs nothing, sends no traffic)
./tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-PURPLE-TELEMETRY-01 -Tier 3 -EngagementDir ./engagement `
  -SiemAlertId <SIEM-id> -SiemAnalyst "<analyst>" -SiemObservedUtc <ISO-8601 UTC> -CorrelationId <id-from-run>
#   ...or -SiemNoAlert instead of -SiemAlertId when nothing fired (records a detection gap)

# Rebuild the report, attack graph and ATT&CK mapping
./tools/build-report.ps1 -EngagementDir ./engagement
```

Die Replay-Aktionen sind `test_account` (gekennzeichnetes Konto mit fester Ablaufzeit von höchstens 4 Stunden, wird nie einer Gruppe hinzugefügt), `dns_canary` und `owned_endpoint` (nur Namen der Organisation aus `scope.inScopeDomains`) sowie `caller_identity` (höchstens 20 Aufrufe im Abstand von mindestens 3 Sekunden). Bei `verify-cleanup` ist `--output` der genaue Text, den die Nachprüfung des Plans ausgegeben hat; er wird nur akzeptiert, wenn er `NOT FOUND` lautet.

**Wo die Ergebnisse landen (Auftragsordner):**

- `replay/replay-plan-<run>.md` und `.json`: der Plan, den Sie im Zeitfenster von Hand ausführen.
- `replay/replay-results.json`: Alarm-IDs pro Aktion und die Bereinigungsprüfung.
- `assets/tier23-validation-results.json`: die Aufzeichnungen und Bestätigungen der Stufe-3-Aufgaben.
- `assets/attack-graph.json`: der mit dem Bericht erstellte Angriffsgraph.
- `report/`: die erzeugten Berichte.

**So prüfen Sie das Ergebnis (bleiben Sie ehrlich, was tatsächlich belegt ist):**

- Ein Canary-Eintrag lautet `CANARY_EXECUTED_AWAITING_CONFIRMATION`, bis das SOC-Ergebnis erfasst ist. Erst eine Bestätigung macht daraus `TELEMETRY_VERIFIED` (Alarm ausgelöst) oder `GAP_CONFIRMED` (`-SiemNoAlert`). Ein laufender lokaler Sensor ist **kein** Beleg dafür, dass das SIEM alarmiert hat.
- Die Replay-Aufgabe erfasst immer `NOT_EXECUTED`, weil der Operator sie selbst ausführt.
- Führen Sie nach jedem Replay `overdue` aus. Jeder dort aufgeführte Lauf hat ein Testkonto, das abgelaufen ist, ohne dass seine Löschung bestätigt wurde: Bereinigen Sie es, bevor Sie das Zeitfenster schließen.

## Schutzregeln

- Keine Emulation ohne Stufe-2-Freigabe pro Lauf, eine vereinbarte Technikliste und einen getesteten Bereinigungsplan. Halten Sie an und holen Sie eine neue Bestätigung ein, wenn der Lauf von der genehmigten Liste abweicht.
- Führen Sie niemals destruktive Techniken, echte Ransomware/Wiper, Datenabfluss oder Persistenz aus, die die Übung überdauert – der Nachweis einer Lücke erfordert keinen Schaden.
- Bleiben Sie bei Zielen im Scope; springen Sie nicht weiter, um Reichweite zu zeigen. Protokollieren Sie jeden Lauf in `activity-log.md`; eskalieren Sie unklare Schritte über `engagement-orchestrator`.

**Sprache.** Antworten Sie in der Sprache, in der die Person schreibt. Verwenden Sie die Formulierungen dieser Datei und die genauen GUI-Beschriftungen aus der Tabelle unten. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

## GUI-Beschriftungen

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Ausführungsstufe & Governance |
| `gui.legend_t3` | Tier-3 tasks you approve (none are approved by default) | Stufe-3-Aufgaben, die Sie genehmigen (standardmäßig ist keine genehmigt) |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | Stufe-3-Governance mit doppelter Genehmigung & Audit-Nachweis |
| `gui.card_tools` | Security Tools | Sicherheitstools |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
<!-- labels:end -->
