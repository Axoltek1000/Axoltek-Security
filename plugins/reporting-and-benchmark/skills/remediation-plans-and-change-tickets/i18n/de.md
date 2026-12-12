<!-- translation: lang=de source=plugins/reporting-and-benchmark/skills/remediation-plans-and-change-tickets/SKILL.md source-sha256=2c7affae17b9 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Maßnahmenpläne und Change-Tickets (Remediation Plans and Change Tickets)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Probleme zu finden ist die halbe Arbeit. Dieser Skill beschreibt, wie Axoltek aus Befunden einen Plan macht und daraus Änderungsanträge, die Ihr IT-Team genehmigen kann. **Axoltek wendet niemals selbstständig eine Korrektur an.** Alles hier ist entweder ein Ratschlag, eine Datei zur Durchsicht durch einen Menschen oder ein Antrag, der auf die Genehmigung einer namentlich genannten Person wartet.

## Die drei Ebenen

| Ebene | Was die Person erhält | Wer handelt |
|---|---|---|
| **Stufe 1 (Tier 1), angeleitet** | Schritte in einfacher Sprache („Öffnen Sie die Einstellungen, schalten Sie … ein“) nach Priorität geordnet | Die Person selbst, von Hand |
| **Stufe 2 (Tier 2), unterstützt** | Ein fester Befehl aus dem signierten Katalog, mit Vorab-Prüfung, Probelauf, Nachprüfung und Rollback, zur Durchsicht angezeigt | Eine Person genehmigt, dann führt der Weg mit menschlicher Kontrolle (Human in the Loop) ihn aus |
| **Stufe 3 (Tier 3)** | Wie Stufe 2, plus Referenz auf ein Change-Ticket und Freigabe durch den CISO | Change-Board |

Regeln, die das Werkzeug durchsetzt:

- **Befehle kommen nur aus dem Katalog** (`data/remediation-commands.json`), nie von einem KI-Modell. Ein lokales Modell darf nur die Schritte der Stufe 1 umformulieren, und nur wenn `AXOLTEK_REMEDIATION_LLM=1` gesetzt ist und ein lokales Ollama läuft.
- **Der Katalog muss signiert sein.** Ist er nicht signiert oder schlägt die Signaturprüfung fehl, wird die Ausführung auf Stufe 2 abgelehnt und nur die Anleitung der Stufe 1 angeboten.
- **Die Genehmigung ist an den genauen Befehl gebunden.** Jeder Antrag speichert den SHA-256 der genauen Argumentliste, des Rollbacks und des Katalogs. Ändert sich nach der Genehmigung etwas davon, wird er nicht ausgeführt.
- **Assets, die nie automatisch berührt werden dürfen** (Domänencontroller, Backup-Server, Hypervisoren, OT), werden immer auf Stufe 3 angehoben und von jeder Automatisierung ausgeschlossen.
- **Nur namentlich genannte Personen.** Anträge und Genehmigungen brauchen einen echten Namen; Platzhalter wie „admin“ werden abgelehnt. Die genehmigende Person muss bestätigen, dass sie den Befehl und seinen Rollback geprüft hat.

## Change-Tickets (nur zur Durchsicht)

Für jeden Behebungspunkt wird ein Ticket erstellt mit: Zusammenfassung, Schweregrad, KEV-Kennzeichen (KEV macht daraus einen Notfall-Change), CVE, Asset, Fälligkeitsdatum gemäß SLA, Katalogeintrag und dessen argv-SHA-256, Umsetzungsplan, Testplan, Rollback-Plan und leeren Feldern für Genehmigende (Antragsteller, technische Genehmigung, Change-Genehmigung; für Stufe 3 zusätzlich CISO und Referenz auf das Change-Ticket). Jedes Ticket trägt das Banner **REVIEW-BEFORE-RUN** (vor dem Ausführen prüfen).

Die Ausgabe erfolgt als CSV (für den Massenimport) und JSON für **Jira**, **ServiceNow** oder **TheHive**. Axoltek ruft diese Systeme nie auf; die Person importiert die Datei mit ihren eigenen Werkzeugen. Zellen sind gegen das Einschleusen von Tabellenformeln geschützt.

## Konfigurationsexporte (nur zur Durchsicht)

Aus Punkten mit Katalogbezug kann Axoltek außerdem schreiben: ein **Ansible**-Playbook (verweigert die Ausführung, bis nach der Durchsicht `-e axoltek_review_ack=true` übergeben wird), eine Registry-Baseline für **GPO / Intune** (`.reg`-Text und JSON), **Azure Policy**-Definitionen (zuerst Audit, später Deny), eine **AWS SCP** und eine Genehmigungsliste für **WSUS**. Nichts wird verteilt oder angewendet.

## Ausführen mit Axoltek

- **GUI:** Öffnen Sie nach einem Lauf (`gui.btn_run`; Hilfe-ID `run.controls`) `gui.deliv_remediation` „Maßnahmenplan (Tier 1 & 2)“ in der Karte `gui.card_deliverables` (Hilfe-ID `deliverables`). Für Ticket- und Konfigurationsexporte sowie Genehmigungsanträge der Stufe 2 gibt es noch keine Schaltfläche in der GUI (der lokale GUI-Server hat die Endpunkte `/api/remediation/catalogue`, `/api/remediation/approval-request` und `/api/remediation/approve`, die andere Werkzeuge aufrufen können).
- **CLI** (PowerShell, aus dem Stammverzeichnis des Repositorys, nach `$env:PYTHONPATH = 'tools'`):

  ```powershell
  # Rebuild the remediation plan together with the report
  python -m axoltek.report.cli render ./engagement
  # Inspect the command catalogue
  python -m axoltek.remediation list
  python -m axoltek.remediation validate
  # Is Tier 2 allowed? Prints the signature status; exit code 1 means Tier 1 only
  python -m axoltek.remediation verify --engagement ./engagement
  ```

  Um Change-Tickets zu exportieren, schreiben Sie die gewünschten Punkte als JSON-Liste (jeder mit `id`, `title`, `asset`, `asset_os`, `entry_id`, `params`, `severity`, `kev`, `cve`, `finding_id`) und führen dann den Befehl `tickets` aus. Er schreibt nur zwei Dateien zur Durchsicht (`tickets-<system>.csv` und `tickets-<system>.json`) und kontaktiert nie Jira, ServiceNow oder TheHive:

  ```powershell
  # Review-only change tickets: writes tickets-jira.csv and tickets-jira.json, sends nothing
  python -m axoltek.remediation tickets --items ./items.json --system jira --out-dir ./engagement/report
  ```

  Um die Felder für Genehmigende vorab auszufüllen, ergänzen Sie `--approvers ./approvers.json` (ein JSON-Objekt mit `requester`, `technical_approver`, `change_approver`, `ciso_approver` und `change_ticket_ref`). Ohne diese Angabe bleiben die Felder leer und werden von Menschen ausgefüllt.

  Verwenden Sie `servicenow` oder `thehive` statt `jira` für die anderen Systeme. Die Konfigurationsexporte liegen in `axoltek.remediation.exporters` (`export_ansible`, `export_gpo_baseline`, `export_azure_policy`, `export_aws_scp`, `export_wsus`).
- **Wo die Ergebnisse landen:** `report/remediation-report.html` (Plan), Skripte nur zur Durchsicht pro Befund in `assets/remediation/`, Anträge und Genehmigungen der Stufe 2 in `approvals.json` und jede Ticket- oder Exportdatei dort, wohin Sie sie schreiben (bewahren Sie sie unter `report/` auf).
- **Stufe:** Den Plan zu lesen und Tickets zu erstellen braucht keine Stufe. Eine unterstützte Korrektur auszuführen ist Stufe 2 (Stufe 3 für Assets, die nie automatisch berührt werden dürfen) und braucht immer eine namentliche Genehmigung innerhalb des autorisierten Zeitfensters.
- **Ergebnis prüfen:** Jede Ticketzeile beginnt mit `REVIEW-BEFORE-RUN`; `python -m axoltek.remediation verify` sagt, ob Stufe 2 erlaubt ist; kein Antrag in `approvals.json` ist als genehmigt markiert, wenn ihn nicht eine namentlich genannte Person genehmigt hat; führen Sie nach einer Korrektur die Bewertung erneut aus und bestätigen Sie, dass der Befund nach `retest_passed` gewechselt ist (siehe `posture-drift-monitoring`).

## Regeln

- Fügen Sie niemals einen erzeugten Befehl für die Person in ein Terminal ein, und schlagen Sie niemals vor, das Prüfbanner oder die Ansible-Bestätigung zu umgehen.
- Fügen Sie immer den Rollback bei. Eine Korrektur ohne getesteten Rückweg ist nicht bereit.
- Versprechen Sie nicht, dass eine Korrektur einen Befund schließt, bevor ein erneuter Test es zeigt.

**Sprache.** Antworten Sie in der Sprache, in der die Person schreibt. Verwenden Sie die Formulierungen dieser Datei und die genauen GUI-Beschriftungen aus der Tabelle unten. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

## GUI-Beschriftungen

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Sicherheitsbewertung starten |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Starten, Notaus und Neu beginnen |
| `gui.deliv_remediation` | Remediation Plan (Tier 1 & 2) | Maßnahmenplan (Stufe 1 & 2) |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Ergebnisse (Berichte) |
<!-- labels:end -->
