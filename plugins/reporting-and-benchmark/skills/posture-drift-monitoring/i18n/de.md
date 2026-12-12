<!-- translation: lang=de source=plugins/reporting-and-benchmark/skills/posture-drift-monitoring/SKILL.md source-sha256=970aca4fa0c6 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Überwachung der Sicherheitslage über die Zeit (Posture Drift Monitoring)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Eine Bewertung ist eine Momentaufnahme. Die Leitung möchte einen Trend sehen: Werden wir besser, haben die Korrekturen gewirkt, ist etwas Neues aufgetaucht? Dieser Skill vergleicht ein **Baseline**-Engagement mit einem **aktuellen** und benennt den Unterschied ehrlich.

## Die Ehrlichkeitsregeln für „behoben“

- Befunde werden über `check_id` + `asset_key` abgeglichen, nicht über Titel.
- **Nachweislich behoben** nur dann, wenn *dieselbe Prüfung* im aktuellen Lauf erneut auf *demselben Asset* lief und bestanden wurde. Ein Befund, der einfach nicht mehr auftaucht, ist **nicht erneut getestet**: Die Prüfung ist vielleicht nicht gelaufen, der Host war vielleicht ausgeschaltet oder die Prüfung ist fehlgeschlagen. Melden Sie ihn niemals als behoben.
- Entscheidungen von Analysten (`false_positive`, `risk_accepted`) werden gesondert aufgeführt und zählen nie als offen oder behoben.
- Demodaten werden nie mit echten Daten verglichen.
- Ein potenzieller Befund, den eine Prüfung mit Anmeldung ausgeschlossen hat, wird vom System als Fehlalarm geschlossen (Grund `credentialed-check`). Taucht er später wieder auf, wird er automatisch wieder geöffnet. Die eigene Entscheidung eines Analysten hat immer Vorrang vor dem System.

## Was der Vergleich zeigt

- Zustände der Befunde: nachweislich behoben, nicht erneut getestet, neu, fortbestehend.
- Veränderung der Angriffsfläche: neue oder geschlossene Ports, neue externe Endpunkte, Änderungen im Angriffsgraphen.
- Lebenszyklus der Befunde (außer mit `-NoTriage`): Zustände, durchschnittliche Behebungszeit, SLA-Einhaltung und überfällige Punkte aus `lifecycle/triage.json` (Standard-SLAs: Critical 7 Tage, High 30, Medium 90, Low 180; KEV 14).
- Reifegrad-Trend: siehe die bekannte Einschränkung unten.

Auch hier wird maskiert: Sofern `reporting.credentialDisclosure` nicht `full` ist, werden Kontonamen und Hostnamen durch Tokens ersetzt.

## Geplante Neubewertung

Axoltek kann einen Zeitplan **erzeugen** (nie installieren), der die Bewertung ohne Bedienoberfläche mit `tools/easy-run.ps1 -NonInteractive -ScanProfile Standard` erneut ausführt: eine XML-Datei für die Windows-Aufgabenplanung, einen systemd-Timer und -Dienst unter Linux, eine crontab-Zeile oder eine launchd-plist unter macOS, mit dem Rhythmus `daily`, `weekly` oder `monthly`, zufälliger Verzögerung und einem Zeitlimit. Der Lauf ohne Bedienoberfläche startet erst, wenn die Nutzungsrichtlinie (Acceptable Use Policy) einmal akzeptiert wurde, läuft auf Stufe 1 (Tier 1; Standard von `easy-run.ps1`) und bleibt im Scope des Engagements: Ein Zeitplan erweitert nie die Berechtigung. Ein separater einmaliger Auslöser führt nur die Erkennung der Stufe 1 (Profil Quick, `-Delta`) für die Assets erneut aus, die von neu in die CISA-KEV-Liste aufgenommenen CVEs betroffen sind; Assets, die nie automatisch berührt werden dürfen, werden stattdessen für eine Person aufgelistet. Arbeiten der Stufen 2 und 3 brauchen weiterhin eine namentliche Genehmigung.

Bevor Sie einen Zeitplan installieren, bestätigen Sie mit der Person, dass die schriftliche Autorisierung wiederholte Tests an diesen Tagen und zu diesen Uhrzeiten abdeckt.

## Ausführen mit Axoltek

- **GUI:** Die Karte `gui.card_deliverables` („04 · Ergebnisse & Executive-Hub“; Hilfe-ID `deliverables`) enthält `gui.deliv_baseline` „Baseline-Diff & Validierung“. Dort wird derzeit der auszuführende Befehl angezeigt (siehe unten); der Vergleich selbst wird dort nicht ausgeführt. Für das Erzeugen von Zeitplänen gibt es noch keine Schaltfläche in der GUI (der lokale GUI-Server hat einen Endpunkt `/api/schedule/generate`).
- **CLI** (PowerShell, aus dem Stammverzeichnis des Repositorys):

  ```powershell
  # Compare two engagement folders (writes into the CURRENT folder's report/)
  ./tools/Compare-Engagement.ps1 -BaselineDir ./engagements/2026-Q3 -CurrentDir ./engagements/2026-Q4
  # Same, without touching lifecycle/triage.json
  ./tools/Compare-Engagement.ps1 -BaselineDir ./engagements/2026-Q3 -CurrentDir ./engagements/2026-Q4 -NoTriage
  # Lifecycle only (after $env:PYTHONPATH = 'tools')
  python -m axoltek.lifecycle.store update ./engagements/2026-Q4 --baseline ./engagements/2026-Q3
  python -m axoltek.lifecycle.store metrics ./engagements/2026-Q4
  ```

  So erzeugen Sie eine wöchentliche Zeitplan-Definition für Windows zur Durchsicht (nichts wird registriert):

  ```powershell
  python -c "from axoltek.drift.scheduler import generate_task_scheduler_xml; open('axoltek-reassess.xml', 'w', encoding='utf-16').write(generate_task_scheduler_xml(cadence='weekly', start_time='02:00:00'))"
  ```

  Die Datei wird als UTF-16 geschrieben, weil die XML-Datei diese Kodierung angibt.

  Weitere Generatoren in `axoltek.drift.scheduler`: `generate_systemd_timer`, `generate_crontab`, `generate_launchd_plist` und `generate_kev_delta_rescan_trigger` für die KEV-Schnellspur.
- **Wo die Ergebnisse landen:** `report/posture-delta.md`, `report/posture-delta.html` und `report/posture-delta.json` im aktuellen Engagement sowie `lifecycle/triage.json`. Eine Zeitplandatei landet dort, wohin Sie sie umleiten; sehen Sie sie durch, bevor Sie sie mit `schtasks`, `systemctl` oder `launchctl` registrieren.
- **Stufe:** Der Vergleich selbst braucht keine (er liest zwei Ordner). Ein geplanter erneuter Lauf ist eine Bewertung der Stufe 1. Erneute Prüfungen mit Anmeldung sind Stufe 2 und werden von einer Person in der GUI ausgeführt, mit freigegebenen Host-Keys und einer Anmeldung, die die Person dort eingibt, niemals im Chat.
- **Ergebnis prüfen:** Die Konsole gibt eine einzeilige Zusammenfassung aus (`Fixed`, `NotRetested`, `New`, `Persistent`). Jeder „behobene“ Punkt hat einen bestandenen erneuten Test in `assets/correlation-coverage.json` des aktuellen Laufs; der Abschnitt mit Hinweisen listet alle Eingaben, die nicht gelesen werden konnten.
- **Bekannte Einschränkung:** Der Reifegrad-Trend liest `report/maturity.json`, das der aktuelle Berichtsgenerator nicht schreibt; daher zeigt die aktuelle Seite „n/a“ und die Konsole meldet „maturity not compared“. Zitieren Sie den Reifegrad stattdessen aus `report/report-model.json` (`maturity_scorecard`) jedes Engagements und sagen Sie, dass die Trendlinie noch nicht automatisiert ist.

**Sprache.** Antworten Sie in der Sprache, in der die Person schreibt. Verwenden Sie die Formulierungen dieser Datei und die genauen GUI-Beschriftungen aus der Tabelle unten. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

## GUI-Beschriftungen

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Ergebnisse (Berichte) |
| `gui.deliv_baseline` | Baseline Diff & Validation | Baseline-Diff & Validierung |
<!-- labels:end -->
