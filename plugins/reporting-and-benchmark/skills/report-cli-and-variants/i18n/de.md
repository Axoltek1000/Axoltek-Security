<!-- translation: lang=de source=plugins/reporting-and-benchmark/skills/report-cli-and-variants/SKILL.md source-sha256=c7dc16b27bc8 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Berichts-CLI und Versionen für Zielgruppen (Report CLI and Audience Versions)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Jeder Axoltek-Lauf endet mit einem Bericht, aber oft brauchen Sie ihn erneut: in einer anderen Sprache, für andere Leser, mit anderen Rahmenwerken oder nachdem ein Analyst einen Befund geändert hat. Das Neuerstellen ist sicher und schnell, weil es nur den Auftragsordner liest. Es kontaktiert nie ein Ziel und braucht daher weder eine Stufe noch eine neue Erlaubnis.

Verwenden Sie `posture-report-generator` für das, was ein guter Bericht aussagen muss. Verwenden Sie diesen Skill dafür, **wie die Dateien erzeugt werden**.

## Was Sie erstellen können

| Ausgabe | Wofür sie gedacht ist | Datei im Auftragsordner |
|---|---|---|
| Bericht zur Sicherheitslage | Das vollständige Ergebnis: Zusammenfassung für die Leitung, Risikoregister, Angriffspfade, Reifegrad, Fahrplan, Abdeckung | `report/posture-report.html`, `report/posture-report.md` |
| Maßnahmenplan | Schritte in einfacher Sprache nach Priorität (Stufe 1 angeleitet, Stufe 2 unterstützt, vor dem Ausführen prüfen) | `report/remediation-report.html` |
| Faktenmodell | Jede Zahl, die der Bericht zeigt, als JSON; andere Werkzeuge lesen es | `report/report-model.json` |
| Version `board` | Eine Seite für die Geschäftsleitung: die wenigen Dinge, die zählen | `report/variant-board.html` |
| Version `regulator` | Für eine Aufsichtsbehörde oder einen Prüfer; wählt Rahmenwerke aus `reporting.jurisdictions` und `reporting.sectors` in `scope.json` | `report/variant-regulator.html` |
| Version `insurer` | Antworten auf übliche Fragen von Cyberversicherern | `report/variant-insurer.html` |
| Version `itadmin` | Eine Aufgabenliste für Montagmorgen für die IT-Administration | `report/variant-itadmin.html`, `report/variant-itadmin.md` |
| Version `auditor` | Die HTML-Startseite für das Nachweispaket für Prüfer | `report/variant-auditor.html` |

Alle Versionen werden aus demselben Faktenmodell erstellt, daher stimmen ihre Zahlen immer mit dem Hauptbericht überein. Die GUI bietet Geschäftsleitung, Aufsicht/Prüfer, Versicherer und IT-Administration an; die Startseite `auditor` wird auf der Befehlszeile erstellt.

## Sprachen

Berichtstext kann in `en`, `es`, `fr`, `de`, `it`, `pt`, `ja`, `ko`, `zh-Hans` und `zh-Hant` erzeugt werden. Überschriften, Beschriftungen und Banner stammen aus dem geprüften Textkatalog. Kontroll-IDs, Zuordnungen zu Rahmenwerken, Befehle und Dateinamen bleiben auf Englisch. Titel von Kontrollen der Rahmenwerke sind vorerst englische Daten (Titel pro Sprache sind in den Kontrolldatendateien geplant); ein übersetzter Bericht kann daher einen englischen Kontrolltitel neben übersetzten Überschriften zeigen. Sagen Sie der Leserin, dass das so vorgesehen ist.

## Maskierung (wer Namen sehen kann)

Sofern `scope.json` `reporting.credentialDisclosure` nicht auf `full` setzt, werden im Engagement gefundene Kontonamen, WLAN-Netzwerknamen und Hostnamen in jeder Berichtsdatei und jeder Version durch stabile Tokens wie `ACCT-01`, `SSID-01` und `HOST-01` ersetzt. Die Zuordnungstabelle der Tokens wird nach `assets/report-mask-map.json` geschrieben, außerhalb von `report/`, damit sie nicht versehentlich weitergegeben wird. Sie bleibt bei der bewertenden Person. Wechseln Sie nicht auf `full`, nur damit ein Bericht „leichter zu lesen“ ist; das braucht die in `posture-report-generator` beschriebene Genehmigung.

## Ausführen mit Axoltek

- **GUI:**
  - Der Bericht wird am Ende eines Laufs automatisch erstellt (`gui.btn_run`, „Sicherheitsbewertung starten“; Hilfe-ID `run.controls`), in der Sprache, die im Sprachmenü der GUI gewählt ist.
  - Öffnen Sie die Dateien in der Karte `gui.card_deliverables` („04 · Ergebnisse & Executive-Hub“; Hilfe-ID `deliverables`).
  - Erstellen Sie Versionen für Leser in der Karte „Abwehr KI-gestützter Angreifer“ (`aad.title`), Abschnitt `aad.var_title` „Berichtsversionen für Zielgruppen“ (Hilfe-ID `aad.variants`): Haken Sie `aad.var_board`, `aad.var_regulator`, `aad.var_insurer` oder `aad.var_itadmin` an und klicken Sie dann auf `aad.var_build`. Dafür muss zuerst ein fertiger Bericht vorliegen.
  - Wählen Sie die Lückenansichten der Rahmenwerke in `wiz.fw_title` „Rahmenwerke im Bericht“ (Hilfe-ID `frameworks`) und erstellen Sie den Bericht dann neu.
- **CLI** (PowerShell, aus dem Stammverzeichnis des Repositorys, nach `$env:PYTHONPATH = 'tools'`):

  ```powershell
  # Full rebuild in Spanish, plus board and IT-admin versions
  python -m axoltek.report.cli render ./engagement --lang es --variant board,itadmin
  # Every version at once
  python -m axoltek.report.cli render ./engagement --variant all
  # Gap views for chosen frameworks (exact keys; an unknown key stops with exit code 2)
  python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,PCI-DSS-4.0.1
  # Rebuild without updating the finding lifecycle (safe for a quick look)
  python -m axoltek.report.cli render ./engagement --no-lifecycle-write
  # Facts only
  python -m axoltek.report.cli model ./engagement
  # The PowerShell wrapper used by the runner (adds the dry-run file names)
  ./tools/build-report.ps1 -EngagementDir ./engagement -Lang fr -Variant board
  ./tools/build-report.ps1 -EngagementDir ./engagement -DryRun
  ```

  Für einen deutschen Bericht verwenden Sie `--lang de` bzw. `-Lang de`. `--demo-mode` (oder `-DemoMode`) ist nur für die mitgelieferten Beispieldaten gedacht; es fügt das Banner DEMO DATA hinzu. Verwenden Sie es nie bei einem echten Engagement.
- **Wo die Ergebnisse landen:** siehe die Tabelle oben. Ein Probelauf schreibt nur `report/posture-report.dryrun.md` und `.dryrun.html` und ersetzt nie den echten Bericht. Die Details der Befunde (Titel, Beschreibungen, Schritte zur Behebung) bleiben in jeder Sprache auf Englisch, und jeder übersetzte Bericht weist am Anfang darauf hin; sagen Sie dem Leser, dass das so vorgesehen ist.
- **Stufe:** keine nötig. Das Neuerstellen liest nur den Auftragsordner.
- **Ergebnis prüfen:**
  1. Der Befehl gibt pro geschriebener Datei eine Zeile aus; öffnen Sie jede davon.
  2. Die Anzahl der Befunde in der Zusammenfassung für die Leitung entspricht dem Risikoregister in `report/report-model.json`.
  3. Durchsuchen Sie eine weitergegebene Kopie nach einem echten Host- oder Kontonamen aus dem Engagement; bei aktiver Maskierung sollten Sie nur Tokens finden.
  4. Bereiche, die der Lauf nicht getestet hat, lauten „Not assessed“; Lückenansichten tragen „Alignment indicator, not certification“ (Hinweis auf Übereinstimmung, keine Zertifizierung).

## Regeln

- Neu erstellen, nicht von Hand bearbeiten. Ist eine Zahl falsch, korrigieren Sie die Befunddatei oder den Analystenstatus und erstellen Sie dann neu, damit das Faktenmodell und jede Version übereinstimmen.
- Geben Sie die kürzeste Version weiter, die die Frage der Leser beantwortet. Die Geschäftsleitung braucht keine Hostnamen; die IT-Administration schon.
- Jeder Bericht enthält sensible Details über das Netzwerk. Checken Sie Berichte niemals in git ein und fügen Sie Berichtsinhalte niemals in einen Chat mit einem Cloud-Dienst ein, sofern die Person nicht zugestimmt hat.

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
| `aad.title` | AI-Adversary Defence | Abwehr KI-gestützter Angreifer |
| `aad.var_title` | Audience versions of the report | Berichtsversionen für Zielgruppen |
| `help.aad.variants.title` | Report versions for different readers | Berichtsversionen für verschiedene Leser |
| `aad.var_board` | Board | Geschäftsleitung |
| `aad.var_regulator` | Regulator / auditor | Aufsicht / Prüfer |
| `aad.var_insurer` | Insurer | Versicherer |
| `aad.var_itadmin` | IT admin | IT-Administration |
| `aad.var_build` | Build selected versions | Ausgewählte Versionen erstellen |
| `wiz.fw_title` | Frameworks in the report | Rahmenwerke im Bericht |
<!-- labels:end -->
