<!-- translation: lang=de source=plugins/resilience-and-response/skills/backup-and-ransomware-resilience/SKILL.md source-sha256=65c4762fe0c4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Backup- und Ransomware-Resilienz (Backup and Ransomware Resilience)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Das einzige ehrliche Maß für Ransomware-Resilienz ist, ob die Behörde schnell genug aus Kopien wiederherstellen kann, die der Angreifer nicht erreicht. Dieser Skill bewertet diese Wiederherstellungsfähigkeit, indem er Backup-Design, Abdeckung und – am wichtigsten – Nachweise prüft, dass Wiederherstellungen tatsächlich getestet wurden. Ein Backup, das nie wiederhergestellt wurde, ist eine Hoffnung, keine Kontrolle.

**Voraussetzungen:** Die Scope-Prüfung ist bestanden; Backup-Systeme im Scope, das Inventar kritischer Systeme und Aufzeichnungen über Wiederherstellungstests sind in `engagement/scope.md` benannt, und Sie arbeiten nach `safety-ruleset`. Backup-Konfiguration, Dokumentation und Nachweise zu Wiederherstellungstests zu prüfen ist Stufe 1 (Tier 1; nur lesend, autonom). **Resilienz wird AUSSCHLIESSLICH durch Prüfung bewertet.** Ransomware zu simulieren, echte Daten zu verschlüsseln oder zu löschen, Test-Malware einzusetzen oder ein zerstörerisches Ereignis in der Umgebung auszulösen ist auf jeder Stufe **verboten** – ohne Ausnahme.

## Backup-Design nach 3-2-1-1-0 bewerten

Prüfen Sie das Design, belegt durch Konfiguration und Dokumentation:

- **3 Kopien, 2 Medien, 1 extern** – mindestens drei Kopien der Daten auf zwei verschiedenen Medientypen, davon eine an einem anderen Standort. Bestätigen Sie das anhand der Konfiguration, nicht anhand der Herstellerbroschüre.
- **1 offline/unveränderlich** – mindestens eine Kopie physisch getrennt oder unveränderlich (WORM / Object Lock), sodass ein Angreifer mit Domänenzugriff sie nicht verschlüsseln oder löschen kann.
- **0 Wiederherstellungsfehler** – Wiederherstellungen wurden getestet und laufen fehlerfrei durch. Das ist die wichtigste Zahl und diejenige, die am häufigsten fehlt.

## Abdeckung, Ziele und Schutz des Backup-Systems bewerten

- **Abdeckung.** Bestätigen Sie, dass Backups tatsächlich die kritischen Systeme und Daten enthalten, von denen der Betrieb abhängt – Identität, Schlüsselanwendungen, Datenbanken, Konfiguration und Cloud-Daten –, nicht nur die einfachen Dateiserver.
- **RPO/RTO im Vergleich zum Bedarf.** Vergleichen Sie die Ziele für Wiederherstellungspunkt und Wiederherstellungszeit mit der erklärten Toleranz des Betriebs. Ein RPO von 24 Stunden bei einem System, das keine Stunde verlieren darf, ist ein Befund, wie gut die Backups ansonsten auch sein mögen.
- **Das Backup-System selbst schützen.** Backups sind ein Hauptziel von Ransomware: Prüfen Sie getrennte Zugangsdaten, dass die Backup-Infrastruktur nicht Mitglied derselben AD-Domäne ist, die sie schützt, MFA an Backup-Konsolen und eingeschränkte Netzwerkerreichbarkeit. Angreifer löschen Backups, bevor sie verschlüsseln.

## Getestete Wiederherstellungen bewerten (der entscheidende Nachweis)

- Verlangen Sie Nachweise tatsächlich durchgeführter Wiederherstellungen: Datum, Umfang, wer sie durchgeführt hat, benötigte Zeit und ob das RTO eingehalten wurde. Bevorzugen Sie isolierte Übungen zur Wiederherstellung ganzer Systeme gegenüber Stichproben einzelner Dateien.
- Bestätigen Sie, dass das getestete Verfahren zu dem passt, was der IR-Plan annimmt – das hängt direkt mit `incident-response-readiness` zusammen, wo die Wiederherstellung eine Phase des Lebenszyklus ist.
- Vom Team durchgeführter, beispielhafter Ansatz: Prüfen Sie Berichte des Backup-Produkts, Einstellungen zu Unveränderlichkeit und Object Lock sowie Aufzeichnungen von Wiederherstellungsübungen. Kein Werkzeug zündet oder verschlüsselt etwas; Schlussfolgerungen zur Resilienz stammen aus Konfiguration und Nachweisen.

## Befunde festhalten

Schreiben Sie jeden Befund im Schema von `risk-scoring` nach `engagement/findings/`: was, wo (maskierter Verweis auf System/Repository), Nachweis (Konfigurationsauszug, Unveränderlichkeitseinstellung oder Aufzeichnung eines Wiederherstellungstests – niemals Ausgaben eines simulierten Angriffs), geschäftliche Auswirkung (nicht wiederherstellbare Daten, RTO-Überschreitung, Backups, die ein Eindringling löschen kann), Behebung und Framework-Bezüge – ASD Essential Eight „Regular Backups“ (Reifegrad 0–3); NIST CSF 2.0 Recover; CIS Control 11 (Data Recovery); NZISM; NZ PSR. Fassen Sie Duplikate nach Grundursache zusammen und kennzeichnen Sie nicht bestätigte Punkte als `candidate` (plausibel).

## Schutzregeln

- Simulieren Sie niemals Ransomware, verschlüsseln oder löschen Sie keine echten Daten und lösen Sie kein zerstörerisches Ereignis aus (auf jeder Stufe verboten). Resilienz wird nach Design, Konfiguration und Nachweisen von Wiederherstellungstests beurteilt – hier wird nichts gezündet.
- Durchgehend nur lesend: Starten Sie während der Bewertung keine Wiederherstellungen, die die Produktion überschreiben, ändern Sie keine Backup-Zeitpläne und keine Aufbewahrung.
- Exportieren Sie keine Backup-Daten nach außen; arbeiten Sie mit Berichten und vereinbarten maskierten Stichproben, und behandeln Sie erfasste Geheimnisse gemäß `safety-ruleset`. Protokollieren Sie Prüfschritte in `activity-log.md`.
- Verweist für die Wiederherstellungsphase auf `incident-response-readiness`; bewerten Sie über `risk-scoring`, vergleichen Sie über `maturity-benchmark` und berichten Sie an `engagement-orchestrator`.

## Ausführen mit Axoltek

**Nur Methodik, keine eingebaute Automatisierung für die Backup-Prüfung selbst.** Heute liest kein Axoltek-Collector Backup-Produkte, Einstellungen zu Unveränderlichkeit oder Object Lock oder Aufzeichnungen von Wiederherstellungstests. Die Stufe-2-Prüfungen mit Anmeldedaten (`credentialed-host-collection`) lesen Update- und Sicherheitseinstellungen auf Windows- und Linux-Computern; sie untersuchen keine Backup-Jobs. Führen Sie diese Prüfung mit den obigen Schritten von Hand durch und nutzen Sie Axoltek dann, um die Ergebnisse festzuhalten, zuzuordnen und zu übergeben.

**Nachweise beschaffen.** Bitten Sie die Person, die Backup-Konsole selbst zu öffnen und die Berichte zu Jobs, Abdeckung, Unveränderlichkeit und Wiederherstellungsübungen in eine Datei zu exportieren. Bitten Sie sie niemals, ein Passwort für die Backup-Konsole oder ein Dienstkonto zu teilen, und tippen Sie niemals eines in einen Befehl. Wenn ein Bericht Geheimnisse oder personenbezogene Daten zeigt, maskieren Sie sie, bevor sie in `engagement/evidence/` gelangen.

**Weg über die GUI.** Öffnen Sie die GUI (`easy-gui.bat` unter Windows, `./easy-gui.sh` unter Linux/macOS) und gehen Sie zur Karte **„04 · Ergebnisse & Executive-Hub“** (Beschriftungsschlüssel `gui.card_deliverables`, Hilfe-ID `deliverables`).

1. Haken Sie unter **„Frameworks in the report“** (`wiz.fw_title`, Hilfe-ID `frameworks`) die Frameworks an, die Backups abdecken, zum Beispiel ASD Essential Eight (Regular backups), NIST CSF 2.0 (Recover) und CIS Controls v8 (Control 11), und drücken Sie dann **„Save framework choice“** (`wiz.fw_save`). Damit werden Befunde Kontrollen zugeordnet. Es ist weder eine Zertifizierung noch ein Compliance-Urteil.
2. Drücken Sie unter **„Auditor evidence pack“** (`wiz.pack_title`, Hilfe-ID `auditorpack`) auf **„Build auditor evidence pack“** (`wiz.pack_build`), um einem Prüfer Ihre Nachweise zu Wiederherstellungstests mit manipulationssicheren Fingerabdrücken zu übergeben. Haken Sie **„Include the evidence files“** nur an, wenn der Prüfer sie braucht und Sie sie teilen dürfen.

**CLI.** Aus dem Ordner `tools` ausführen:

| Aufgabe | Befehl |
|---|---|
| Bericht mit Backup-Frameworks | `python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,NIST-CSF-2.0,CIS-Controls-v8` |
| Version für Geschäftsleitung oder Versicherer | ergänzen Sie `--variant board` oder `--variant insurer` (Versicherer fragen nach getesteten Wiederherstellungen) |
| Prüferpaket | `python -m axoltek.report.cli auditor-pack ../engagement --frameworks ASD-Essential-Eight,NIST-CSF-2.0 --lang en` |
| Checkliste zur Protokollaufbewahrung (gemeinsam mit IR) | `python -m axoltek.response dfir --engagement ../engagement --os windows,linux` |

**Wo die Ergebnisse landen.** Ihre Befunde kommen nach `engagement/findings/`, unterstützende Exporte nach `engagement/evidence/`. Der Bericht wird nach `engagement/report/posture-report.html` (und `.md`) geschrieben, das Paket nach `engagement/report/auditor-evidence-pack.zip`, die Aufbewahrungs-Checkliste nach `engagement/response/log-retention-assessment.json`.

**Stufe.** Stufe 1: nur Prüfung von Konfiguration und Dokumenten. Hier wird nichts wiederhergestellt, verschlüsselt, gelöscht oder als Angriff simuliert.

**So prüfen Sie das Ergebnis.** Öffnen Sie den Bericht und prüfen Sie, dass jeder Backup-Befund mit seiner Zuordnung zu Essential Eight / CSF / CIS und der richtigen Sicherheit erscheint (eine Wiederherstellung, für die Sie einen Nachweis gesehen haben, ist bestätigt; eine Behauptung ohne Wiederherstellungsnachweis bleibt `candidate`). Öffnen Sie das Nachweispaket und bestätigen Sie, dass sein Manifest die von Ihnen hinzugefügten Dateien zu Wiederherstellungstests auflistet.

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
| `wiz.pack_title` | Findings pack for an auditor | Befundpaket für Prüfer |
| `help.auditorpack.title` | Auditor evidence pack | Nachweispaket für Prüfer |
| `wiz.pack_build` | Build auditor evidence pack | Nachweispaket für Prüfer erstellen |
<!-- labels:end -->
