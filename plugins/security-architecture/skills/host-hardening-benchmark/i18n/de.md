<!-- translation: lang=de source=plugins/security-architecture/skills/host-hardening-benchmark/SKILL.md source-sha256=fd8f0caa4d72 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Benchmark zur Host-Härtung (Host Hardening Benchmark)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Gepatcht und unterstützt ist nicht dasselbe wie gehärtet. Ein vollständig gepatchter Host kann dennoch mit unsicheren Voreinstellungen laufen – unnötige Dienste, schwache Protokolle, weitreichende lokale Administratorrechte, dürftige Protokollierung. Dieser Skill misst die Konfiguration an anerkannten Benchmarks und macht aus der Lücke bewertete Befunde. Er ergänzt `patch-and-eol-review` (das den Versionsstand abdeckt, nicht die Einstellungen).

**Voraussetzungen:** Die Scope-Prüfung ist bestanden, Zielhosts und Baselines stehen in `engagement/scope.md`, Zugriff mit Anmeldedaten oder eine exportierte Konfiguration ist verfügbar, und Sie arbeiten nach `safety-ruleset`. Eine Konfiguration zu bewerten, die die Organisation bereits exportiert hat, und bereits gesammelte Nachweise neu auszuwerten, ist Stufe 1 (Tier 1). Sich an Hosts anzumelden, um ihre Einstellungen zu lesen (die WinRM/SSH-Erfassung mit Anmeldedaten von Axoltek), ist **Stufe 2 (Tier 2)**: Dafür sind der schriftliche Autorisierungsnachweis und ein genehmigter Stufe-2-Lauf nötig (siehe `credentialed-host-collection`). Alles, was eine Einstellung ändert, liegt außerhalb dieses Skills.

## Gegen einen Benchmark bewerten

1. **Wählen Sie pro Plattform die maßgebliche Baseline.** CIS Benchmarks oder DISA STIGs für Betriebssystem/Rolle; das eigene Golden Image der Organisation, sofern vorhanden. Halten Sie fest, gegen welchen Benchmark, welche Version und welches Profil (z. B. CIS Level 1 oder Level 2) Sie bewertet haben.
2. **Führen Sie die Bewertung nur lesend durch.** Werkzeuge (vom Team betrieben, Beispiele): CIS-CAT (Lite kostenlos / Pro mit Mitgliedschaft), Lynis für Unix/Linux, OpenSCAP mit SCAP-Inhalten sowie das Microsoft Security Compliance Toolkit + Policy Analyzer, um Windows-GPOs mit den Microsoft-Baselines zu vergleichen.
3. **Berichten Sie einen Benchmark-Wert, nicht nur eine Liste mit bestanden/nicht bestanden.** Prozentualer Erfüllungsgrad des Benchmarks pro Hostklasse, mit den nicht erfüllten Kontrollen nach Grundursache gruppiert.

## Nach den üblichen schwachen Einstellungen suchen

- Unnötige Dienste und veraltete Protokolle aktiviert (SMBv1, TLS 1.0/1.1, LLMNR/NBT-NS).
- Übermäßige oder unverwaltete lokale Administratorrechte; keine Verwaltung lokaler Admin-Passwörter nach Art von LAPS.
- Dürftige oder fehlende Protokollierungs-/Überwachungsrichtlinie; keine Protokollierung von Befehlszeilen/PowerShell.
- Bildschirmsperre und Leerlauf-Timeout nicht erzwungen; Secure Boot / Measured Boot deaktiviert.
- Härtungslücken bei Anwendungen und Betriebssystem: uneingeschränkte Script-Hosts und Office-Makros, die nicht blockiert oder nicht auf vertrauenswürdige/signierte Quellen beschränkt sind.

## Befunde festhalten

Schreiben Sie jeden Befund im Schema von `risk-scoring` nach `engagement/findings/`: was, wo (maskierte Anzahlen je Hostklasse), Nachweis (ID der Benchmark-Kontrolle + gemessener Wert), geschäftliche Auswirkung, Behebung (die konkrete Einstellungsänderung oder anzuwendende Baseline) und Framework-Bezüge (entspricht CIS Benchmarks und CIS Control 4 „Secure Configuration“, DISA STIGs, ASD Essential Eight „User Application Hardening“ / „Configure Microsoft Office Macro Settings“ / Härtung des Betriebssystems, NZISM Systemhärtung, NIST CSF Protect). Geben Sie die Konformitätswerte an `maturity-benchmark` weiter; bewerten Sie über `risk-scoring`.

## Schutzregeln

- Dieser Skill bewertet nur die Konfiguration; er wendet keine Einstellung an, nimmt keine zurück und testet nicht ihre Wirkung. Gesammelte Nachweise auszuwerten ist Stufe 1; sie durch Anmeldung an Hosts zu sammeln ist Stufe 2. Die Behebung läuft über den Change-Prozess der Organisation auf deren eigener Baseline.
- Bevorzugen Sie lokales Lesen mit Anmeldedaten gegenüber Rückschlüssen aus der Ferne; vermerken Sie, wo eine Einstellung nicht bestätigt werden konnte, statt zu raten.
- Die Benchmark-Ausgabe nennt konkrete schwache Hosts – behandeln Sie sie gemäß `safety-ruleset` und protokollieren Sie jeden Scan-Lauf in `activity-log.md`.

## Ausführen mit Axoltek

Axoltek bringt eigene, nur lesende Härtungsregeln mit (21 für Windows, 16 für Linux, in Axolteks eigener Formulierung) in `data/hardening/windows.json` und `data/hardening/linux.json`. Sie werden über die Einstellungen ausgewertet, die die Collectors mit Anmeldedaten lesen. Benchmark-Verweise in den Regeln (`refs`) sind reine Kennungen und werden ungeprüft ausgeliefert: Befunde zeigen sie als „(unverified cross-reference)“ an, bis jemand sie gegen eine lizenzierte Ausgabe des Benchmarks geprüft hat. Stellen Sie das Ergebnis nicht als CIS-CAT-Wert oder als zertifiziertes Benchmark-Ergebnis dar.

**Weg über die GUI.** Öffnen Sie die GUI (`easy-gui.bat` unter Windows, `./easy-gui.sh` unter Linux/macOS).

1. **„02 · Ausführungsstufe & Governance“** (`gui.card_tier`, Hilfe-ID `tier`): Wählen Sie Stufe 2. Die Anmeldung an Hosts ist eine Aktion der Stufe 2.
2. **„Look inside your computers (credentialed checks)“** (`wiz.cw_title`, Hilfe-ID `cred.wizard`): Folgen Sie den fünf Schritten. Schritt 1 hält die schriftliche Erlaubnis fest (`cred.permission`, `cred.authrecord`). Schritt 2 legt die Windows-Tiefe (`cred.windows_depth`) und die Linux-Anmeldung (`cred.linux`) fest. Schritt 3 bittet die Person, den Identitäts-Fingerabdruck (Host-Key-Fingerabdruck) jedes Linux-Servers zu bestätigen (`cred.hostkeys`). Schritt 4 ist die optionale, standardmäßig ausgeschaltete sudo-Positivliste (Allowlist) (`cred.sudo`). Schritt 5 prüft den Lauf (`cred.review`).
3. Drücken Sie **„Sicherheitsbewertung starten“** (`gui.btn_run`, Hilfe-ID `run.controls`).
4. Lesen Sie das Ergebnis pro Computer unter **„Credentialed results“** (`wiz.cw_res_title`, Hilfe-ID `cred.results`). **„Re-check with latest vulnerability data“** (`wiz.cw_rematch_btn`) führt die Härtungsregeln offline erneut aus, ohne neue Anmeldung.

Anmeldedaten werden nur in die Felder der GUI eingegeben. Bitten Sie die Person niemals, ein Passwort, einen Schlüssel oder eine Passphrase in den Chat einzugeben oder einzufügen. Für Linux wird die schlüsselbasierte Anmeldung bevorzugt; eine Passwortoption gibt es dort gar nicht.

**CLI.** Vom Stammverzeichnis des Repositorys ausführen. Setzen Sie vor den Befehlen `python -m axoltek...` in PowerShell `$env:PYTHONPATH='tools'` bzw. in bash `PYTHONPATH=tools`.

| Aufgabe | Befehl |
|---|---|
| Einstellungen während eines Stufe-2-Laufs erfassen | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 2 -AdminName "<approver name>"` (ein ausführender Stufe-2-Lauf schaltet die Collectors mit Anmeldedaten ein; die Anmeldedaten kommen aus Umgebungsvariablen, die der Operator in seiner eigenen Shell setzt, niemals aus dem Chat oder der Befehlszeile) |
| Regeln offline neu auswerten (kein Kontakt zum Ziel) | `python -m axoltek.patch.hardening_rules <eng>` |
| Einen anderen Regelordner verwenden | `python -m axoltek.patch.hardening_rules <eng> --rules-dir <folder>` |
| Nur die Regeldateien prüfen | `python -m axoltek.patch.hardening_rules --validate-only` |
| Alles offline neu abgleichen (Schwachstellen, Supportende, Härtung); die Runner-Variante erstellt auch den Bericht neu | `./tools/runner/run-engagement.ps1 -EngagementDir <eng> -ScopePath <eng>/scope.json -RematchOnly` oder `python -m axoltek.intel.host_vuln_match <eng> --rematch` |
| Bericht erzeugen | `python -m axoltek.report.cli render <eng>` |

**Wo die Ergebnisse landen.** Erfasste Einstellungen: `<eng>/assets/host-config.json`. Jeder entfernte Befehl, den der Collector ausgeführt hat: `<eng>/evidence/credentialed/<run_id>/commands.jsonl`. Ein gruppierter Befund pro nicht erfüllter Regel: `<eng>/findings/f-harden-NN-*.md` (`F-HARDEN-NN`, `confidence: confirmed (credentialed)`). Ein Ergebnis pro Regel, auch für bestandene: `<eng>/evidence/check-results.jsonl`. Der Bericht zeigt sie im Arbeitsbereich Endgeräte in `<eng>/report/`.

**Stufe.** Die Erfassung ist Stufe 2 (schriftliche Autorisierung, genehmigter Lauf, Host-Key-Freigabe für Linux, sudo nur mit doppelter Zustimmung). Die Regelauswertung ist Stufe 1 und offline.

**So prüfen Sie das Ergebnis.** Der Befehl gibt `hardening: N finding(s)` aus. Öffnen Sie `evidence/check-results.jsonl` und bestätigen Sie, dass jede Regel ein Ergebnis hat. Eine Regel zeigt `not_evaluated`, wenn die Einstellung nicht gelesen werden konnte: Melden Sie das als „nicht geprüft“, niemals als bestanden. Fehlt ein Host in `host-config.json`, ist seine Anmeldung fehlgeschlagen; der Grund steht unter **„Credentialed results“**.

---

**Sprache.** Antworten Sie in der Sprache, in der die Person schreibt. Verwenden Sie die Formulierungen dieser Datei und die genauen GUI-Beschriftungen aus der Tabelle unten. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

## GUI-Beschriftungen

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Ausführungsstufe & Governance |
| `help.tier.title` | 02 · Execution Tier | 02 · Ausführungsstufe |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Ihre Computer von innen prüfen (Prüfungen mit Anmeldung) |
| `help.cred.wizard.title` | Look inside your computers | Ihre Computer von innen prüfen |
| `gui.btn_run` | Run Security Assessment | Sicherheitsbewertung starten |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Starten, Notaus und Neu beginnen |
| `wiz.cw_res_title` | Credentialed results | Ergebnisse der Prüfungen mit Anmeldung |
| `help.cred.results.title` | Credentialed results | Ergebnisse der Prüfungen mit Anmeldung |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | Mit den neuesten Schwachstellendaten erneut prüfen |
<!-- labels:end -->
