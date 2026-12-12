<!-- translation: lang=de source=plugins/reporting-and-benchmark/skills/posture-report-generator/SKILL.md source-sha256=60b288f2917d status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Bericht zur Sicherheitslage erstellen (Posture Report Generator)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Dieser Skill erstellt das Ergebnis, um das es im ganzen Engagement geht: einen Bericht, den eine Ministerin, ein Geschäftsführer oder ein Aufsichtsgremium in fünf Minuten lesen und nach dem eine Systemtechnikerin Zeile für Zeile handeln kann. Verwenden Sie die Vorlage in `templates/report-template.md`.

**Eingaben:** bewertete Befunde (`engagement/findings/`, gemäß `risk-scoring`), die Übersicht aus `maturity-benchmark`, die Abdeckungsmatrix aus `engagement-orchestrator` und die Scope-Datei.

## Aufbau des Berichts

1. **Zusammenfassung für die Leitung (1 Seite, nicht technisch).** Die Gesamtlage in einfacher Sprache, die Kernzahl (z. B. „3 Critical, 9 High“), die Reifegrad-Übersicht auf einen Blick, die 3–5 wichtigsten Punkte und die ehrlich beantwortete Frage in einem Satz: „Sind wir in Ordnung?“ Kein Fachjargon.
2. **Risikoregister.** Jeder Befund als Zeile, sortiert von Critical bis Low, mit Schweregrad, betroffenen Assets (Anzahl, maskiert), geschäftlicher Auswirkung sowie verantwortlicher Person und Aufwand für die Behebung. Das ist die operative Aufgabenliste.
3. **Erzählungen zu Angriffspfaden.** Die 2–4 wichtigsten Ketten als Geschichte erzählt („ein ungepatchtes Edge-Gerät → ein wiederverwendetes lokales Administratorkonto → Übernahme der Domäne“), weil Ketten die Leitung weit besser überzeugen als eine flache Liste.
4. **Reifegrad-Übersicht und Benchmark.** Aus `maturity-benchmark`: Werte pro Bereich, Essential Eight 0–3, Abdeckung der Rahmenwerke, Zielzustand.
5. **Priorisierter Fahrplan zur Behebung.** Gruppiert in **Jetzt (0–30 Tage)**, **Als Nächstes (1–3 Monate)** und **Später (3–12 Monate)**, jeder Punkt verknüpft mit Befunden und einer Kontrolle aus einem Rahmenwerk, mit grobem Aufwand. Schnelle Erfolge (Quick Wins) werden hervorgehoben.
6. **Aussage zu Scope und Abdeckung.** Was im Scope war, was getestet wurde und – genauso wichtig – was **nicht** getestet wurde, damit niemand eine Abdeckung herausliest, die nicht erreicht wurde.
7. **Anhänge.** Details pro Befund, Methodik, Werkzeuge und Versionen, ein (bereinigtes) Nachweisverzeichnis mit dem SHA-256 jeder Datei, zum Zeitpunkt des Berichts erneut geprüft (siehe „Evidence handling“ in `engagement-orchestrator`), und ein Hinweis zum Umgang mit Daten: wo die Engagement-Daten gespeichert sind, die Aufbewahrungsdauer und das Vernichtungsdatum (`docs/DATA-HANDLING.md`).

## Berichtsvertrag (was `tools/build-report.ps1` erzeugt)

Schreiben oder prüfen Sie einen Bericht nach diesen Regeln, ganz gleich, ob Sie ihn mit `tools/build-report.ps1` oder von Hand erstellen:

- **Nicht bewertet heißt ohne Wert.** Ein Bereich ohne Nachweis in diesem Lauf ist **Not assessed** (nicht bewertet): Sein Wert ist leer (null; nicht 0 und nicht der Zielwert), er erhält keine Stufe der Essential Eight, und der Gesamtreifegrad ist der Durchschnitt nur der bewerteten Bereiche (ebenfalls „Not assessed“, wenn keiner bewertet wurde). Der Abschnitt zur Abdeckung listet jeden nicht bewerteten Bereich.
- **Maßgebliche Quelle für den Reifegrad.** `report/report-model.json` (`maturity_scorecard`) enthält das Reifegrad-Ergebnis des echten Laufs. Zitieren Sie den Reifegrad daraus, nicht aus einer Neuberechnung. `tools/Compare-Engagement.ps1` sucht noch nach `report/maturity.json`, das der aktuelle Berichtsgenerator nicht schreibt; ein Vergleich zeigt den Reifegrad daher als „n/a“, bis diese Lücke geschlossen ist. Sagen Sie das, statt einen Trend zu erfinden.
- **Bestätigt oder potenziell.** Die `confidence` eines Befunds ist `confirmed (credentialed)`, `likely (credentialed version)` oder `potential` (eine Vermutung aus dem Versionsbanner). Der Bericht zeigt für jede Stufe ein Abzeichen. Bestätigt eine Prüfung mit Anmeldung einen potenziellen Treffer, werden beide zu einem Befund zusammengeführt. Zeigt eine maßgebliche Quelle (zum Beispiel die Update-Daten von Microsoft oder die Paketdatenbank unter Linux), dass die Korrektur installiert ist, wird der potenzielle Befund mit Quelle und Datenstand nach „Ruled out by credentialed check“ (durch Prüfung mit Anmeldung ausgeschlossen) verschoben. Stellen Sie einen potenziellen Befund niemals als bestätigt dar.
- **Zusammenfassung der Prüfungen mit Anmeldung.** Wenn eine Erfassung mit Anmeldung lief, listet der Bericht die geprüften Hosts, die fehlgeschlagenen Hosts (und warum: Anmeldung fehlgeschlagen, Host-Key stimmt nicht überein, Zeitüberschreitung), die Zahl der zusammengeführten und ausgeschlossenen Befunde sowie das Datum jeder Quelle für Schwachstellendaten.
- **Lückenansichten pro Rahmenwerk.** Für jedes Rahmenwerk in `scope.json` `reporting.frameworks` (oder `--frameworks`) fügt der Bericht eine Lückenansicht hinzu (siehe `maturity-benchmark`). Sie trägt immer die Kennzeichnung „Alignment indicator, not certification“ (Hinweis auf Übereinstimmung, keine Zertifizierung) und hat keinen Compliance-Prozentsatz.
- **Status von Befunden.** `candidate` = rohes Werkzeugsignal oder Heuristik, die auf Prüfung durch einen Analysten wartet; `validated` = deterministische, nur lesende Beobachtung; `confirmed` = vom Analysten bestätigt. Die Automatisierung schreibt nur `candidate` oder `validated`; Befunde mit `candidate` zählen im vorläufigen Reifegrad nur halb und werden in der Zusammenfassung für die Leitung als „wartet auf Prüfung durch Analysten“ gezählt.
- **Risikokontext pro Befund.** Jeder Befund zeigt seinen CVSS-Wert mit `cvss_version` (oder „n/a“), KEV, EPSS und SSVC sowie CVE-IDs und die Begründung des Schweregrads, sofern vorhanden, mit den Schlüsseln aus `risk-scoring` (`kev`, `epss`, `ssvc_decision` mit `ssvc` als älterem Alias, `cve`, `severity_rationale`; siehe `tools/templates/finding.template.md`). Fehlende Werte erscheinen als „not checked“ / „not assessed“ (nicht geprüft / nicht bewertet), nie als angenommener Wert.
- **KI-Erzählung nur mit Herkunftsnachweis.** `assets/llm-attack-narrative.md` wird nur eingebettet, wenn sein Herkunftsdatensatz (`llm-attack-narrative.provenance.json`) existiert, sein SHA-256 übereinstimmt und er nicht älter ist als die Korrelationsausgabe dieses Laufs. Andernfalls sagt der Bericht, warum er nicht eingebettet wurde. Eingebetteter Text ist als KI-generiert gekennzeichnet und wird wie alle anderen Daten HTML-kodiert.
- **Probeläufe ersetzen nie das Ergebnis.** `-DryRun` schreibt `report/posture-report.dryrun.md` / `.dryrun.html` mit dem Banner „DRY RUN“ und berührt nie den echten Bericht oder `report/maturity.json`.
- **Demodaten tragen ein Banner.** Datensätze mit `synthetic: true` werden verworfen, sofern das Engagement keine Demo ist (`scope.demoMode` / `-DemoMode`); ein Demo-Bericht trägt in jedem Format das Banner **DEMO DATA - NOT AN ASSESSMENT**.

## Zwei Zielgruppen, ein Dokument

- Beginnen Sie mit der Ebene für die Leitung; verlagern Sie Tiefe in die Anhänge. Eine Leserin sollte nach Abschnitt 1 aufhören können und den Stand der Dinge kennen.
- Übersetzen Sie jeden technischen Befund in geschäftliche Auswirkung – „Übernahme der Domäne möglich“, nicht nur „Kerberoast-fähiges Dienstkonto mit schwachem Passwort“.
- Geben Sie der Leitung **einen Benchmark und eine Entwicklungsrichtung**, nicht nur Probleme: wo wir stehen, wo Unternehmensniveau liegt und der kürzeste Weg dazwischen.

## Offenlegung von Zugangsdaten und Einstufung

Halten Sie die Offenlegungsrichtlinie des Engagements ein (`scope.reporting.credentialDisclosure`, siehe `password-and-credential-audit`):

- **masked** (Standard): nirgends Klartext; Geheimnisse werden nur als Typ/Präfix angezeigt.
- **values**: Schwache Passwort-*Werte* mit Häufigkeit und Privilegienkontext dürfen im Hauptteil erscheinen, nie mit bestimmten Benutzernamen verknüpft. Gut geeignet, um intern die Messlatte anzuheben („sogar Administratoren haben `Password1` verwendet“), ohne zu einer Anmeldeliste zu werden.
- **full**: Mit Identitäten verknüpfter Klartext gehört AUSSCHLIESSLICH in einen separaten, verschlüsselten Anhang zur Behebung (nicht in den Hauptbericht), erfordert `disclosureApprovedBy` und wird nach den Zurücksetzungen vernichtet.

Versehen Sie jede Seite mit der Einstufung (`scope.reporting.classification`, z. B. IN CONFIDENCE). Jeder Bericht oberhalb von `masked` ist sensibel: Kennzeichnen Sie ihn, beschränken Sie den Zugriff und denken Sie daran, dass er niemals in git eingecheckt werden darf (die `.gitignore` schließt Berichte aus).

## Qualitätsmaßstab vor der Auslieferung

- Jeder Critical- und High-Befund hat einen Nachweis, eine konkrete Korrektur und eine für die verantwortliche Person umsetzbare Maßnahme.
- Schweregrade sind konsistent mit `risk-scoring`; nichts mit `candidate` oder `validated` wird als `confirmed` ausgegeben.
- Die Aussage zur Abdeckung ist ehrlich und stimmt mit der Matrix des Orchestrators überein.
- Material zu Zugangsdaten erscheint nur so, wie die Offenlegungsrichtlinie es erlaubt; nichts oberhalb von `masked` ohne gesetzte Richtlinie, und mit Identitäten verknüpfter Klartext nur im verschlüsselten Anhang. Niemals ein Geheimnis im Chat oder in git.
- Die Zahlen stimmen überein: Die Anzahl in der Zusammenfassung für die Leitung entspricht dem Register.
- Aussagen entsprechen den Nachweisen: Eine Kontrolle oder ein Canary wird nur dann als verifiziert gemeldet, wenn der Nachweis es zeigt (bei einem Erkennungs-Canary eine Bestätigung des Blue Teams mit Alarm-ID, Analyst und Uhrzeit). Nicht getestete Bereiche lauten „Not assessed“ und werden nicht bewertet. Ein Genehmigungsdatensatz der Stufe 3 (Tier 3) wird als vom Betreiber erklärt beschrieben, nie als Zertifikat oder Compliance-Zertifizierung.
- Von der KI geschriebene Erzählungen sind als KI-generiert gekennzeichnet, von einem Menschen geprüft und werden als Daten behandelt (sie können eingeschleusten Text aus Scan-Ausgaben enthalten).

Bieten Sie den Bericht in dem Format an, das die Person braucht. Für ein ausgefeiltes Word-, PDF- oder PowerPoint-Ergebnis übergeben Sie das fertige Markdown an den passenden Dokument-Skill (`docx` / `pdf` / `pptx`). Behalten Sie die Markdown-Hauptfassung in `engagement/report/`.

## Versionen für andere Leser und das Nachweispaket für Prüfer

- **Versionen für Zielgruppen** werden aus denselben Fakten wie der Hauptbericht erstellt: `board` (eine Seite), `regulator` (wählt Rahmenwerke aus `reporting.jurisdictions` und `reporting.sectors`), `insurer` (Antworten auf Fragebögen), `itadmin` (eine Aufgabenliste für Montag, auch als Markdown) und `auditor` (die HTML-Startseite für das Paket). Details siehe `report-cli-and-variants`.
- **Nachweispaket für Prüfer** (`axoltek.auditor-pack/2`): ein ZIP mit dem Datensatz zu Scope und Erlaubnis, Methodik, Einschränkungen, einer Nachweismatrix der Kontrollen, Bereitschaftsblättern, Befunden, Fingerabdrücken der Nachweise und einer Seite zur Chain of Custody. Es ist manipulationserkennend (jede Datei hat einen SHA-256 im Manifest), aber kein Prüfurteil. Nachweisdateien werden weggelassen, sofern sie nicht angefordert werden, weil sie personenbezogene Daten enthalten können. Der Skill `auditor-evidence-pack` behandelt Erstellen, Signieren und Übergeben.

## Ausführen mit Axoltek

- **GUI:** Klicken Sie auf `gui.btn_run` („Sicherheitsbewertung starten“; Hilfe-ID `run.controls`). Der Bericht wird am Ende jedes echten Laufs erstellt, in der Sprache, die im Sprachmenü der GUI gewählt ist. Öffnen Sie dann die Karte `gui.card_deliverables` („04 · Ergebnisse & Executive-Hub“; Hilfe-ID `deliverables`): `gui.deliv_html` (interaktives Dashboard), `gui.deliv_md` (technischer Markdown-Bericht) und `gui.deliv_remediation` (Maßnahmenplan). In derselben Karte:
  - `wiz.fw_title` „Rahmenwerke im Bericht“ (Hilfe-ID `frameworks`) wählt die Lückenansichten.
  - `wiz.pack_title` „Nachweispaket für Prüfer“ (Hilfe-ID `auditorpack`) erstellt das Paket: Wählen Sie die Sprache, haken Sie `wiz.pack_evidence` nur an, wenn der Prüfer die Nachweisdateien braucht, signieren Sie optional mit Ihrem Betreiberschlüssel und klicken Sie dann auf `wiz.pack_build` und `wiz.pack_download`.
  - In der Karte „Abwehr KI-gestützter Angreifer“ (`aad.title`) erstellt der Abschnitt `aad.var_title` „Berichtsversionen für Zielgruppen“ (Hilfe-ID `aad.variants`) mit `aad.var_build` die Versionen für Geschäftsleitung, Aufsicht/Prüfer, Versicherer und IT-Administration.
- **CLI** (PowerShell, aus dem Stammverzeichnis des Repositorys, nach `$env:PYTHONPATH = 'tools'`):

  ```powershell
  # Full report (same as the GUI run's last step)
  ./tools/build-report.ps1 -EngagementDir ./engagement -Lang en
  # Plan-only preview that never replaces the real report
  ./tools/build-report.ps1 -EngagementDir ./engagement -DryRun
  # Python entry point, with versions for other readers and chosen frameworks
  python -m axoltek.report.cli render ./engagement --lang en --variant board,itadmin --frameworks ISO-27001-2022,SOC2-TSC
  # Auditor evidence pack (evidence files are left out unless you add --include-evidence)
  python -m axoltek.report.cli auditor-pack ./engagement --lang en
  ```

  Für einen deutschen Bericht verwenden Sie `-Lang de` bzw. `--lang de`.

- **Wo die Ergebnisse landen** (im Auftragsordner): `report/posture-report.html`, `report/posture-report.md`, `report/remediation-report.html`, `report/report-model.json`, `report/variant-<name>.html` (plus `report/variant-itadmin.md`), `report/auditor-evidence-pack.zip` und `assets/attack-graph.json`. Ein Probelauf schreibt nur `report/posture-report.dryrun.md` und `.dryrun.html`. Die Maskierungstabelle für Identitäten liegt in `assets/report-mask-map.json`, außerhalb von `report/`, damit sie nicht versehentlich weitergegeben wird.
- **Stufe:** keine nötig. Das Erstellen eines Berichts liest nur den Auftragsordner und kontaktiert nie ein Ziel. Die angezeigten Ergebnisse mit Anmeldung wurden zuvor auf Stufe 2 erfasst.
- **Ergebnis prüfen:** Die Anzahl in der Zusammenfassung für die Leitung entspricht dem Risikoregister; nicht getestete Bereiche lauten „Not assessed“; kein Befund mit `potential` trägt ein Abzeichen „bestätigt“; ein Demo-Engagement trägt das Banner DEMO DATA; beim Paket gibt der Befehl eine Zeile „Pack SHA-256“ aus. Ein Paket prüfen Sie erneut mit:

  ```powershell
  python -c "import sys; from axoltek.report.auditor_pack import verify_pack; r = verify_pack(sys.argv[1]); print(r['ok'], r['pack_sha256_ok'], r['signature'])" ./engagement/report/auditor-evidence-pack.zip
  ```

  `True True absent` bedeutet, dass jede Datei übereinstimmt und das Paket nicht signiert ist.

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
| `gui.deliv_html` | Interactive HTML Dashboard | Interaktives HTML-Dashboard |
| `gui.deliv_md` | Technical Markdown Report | Technischer Markdown-Bericht |
| `gui.deliv_remediation` | Remediation Plan (Tier 1 & 2) | Maßnahmenplan (Stufe 1 & 2) |
| `wiz.fw_title` | Frameworks in the report | Rahmenwerke im Bericht |
| `help.frameworks.title` | Frameworks in the report | Rahmenwerke im Bericht |
| `wiz.pack_title` | Findings pack for an auditor | Befundpaket für Prüfer |
| `help.auditorpack.title` | Auditor evidence pack | Nachweispaket für Prüfer |
| `wiz.pack_evidence` | Include the evidence files | Nachweisdateien einschließen |
| `wiz.pack_build` | Build auditor evidence pack | Nachweispaket für Prüfer erstellen |
| `wiz.pack_download` | Download the pack | Paket herunterladen |
| `aad.title` | AI-Adversary Defence | Abwehr KI-gestützter Angreifer |
| `aad.var_title` | Audience versions of the report | Berichtsversionen für Zielgruppen |
| `help.aad.variants.title` | Report versions for different readers | Berichtsversionen für verschiedene Leser |
| `aad.var_build` | Build selected versions | Ausgewählte Versionen erstellen |
<!-- labels:end -->
