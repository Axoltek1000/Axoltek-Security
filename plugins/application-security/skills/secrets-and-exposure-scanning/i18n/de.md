<!-- translation: lang=de source=plugins/application-security/skills/secrets-and-exposure-scanning/SKILL.md source-sha256=fc4147f7ca04 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Suche nach Geheimnissen und offengelegten Zugangsdaten

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

Ein einziger eingecheckter AWS-Schlüssel oder ein Datenbankpasswort kann jede andere Kontrolle aushebeln. Geheimnisse gelangen in die Git-Historie, in vergessene Konfigurationsdateien, CI-Protokolle und eingebaute Container-Schichten, und sie bleiben bestehen, lange nachdem die sichtbare Datei „korrigiert“ wurde. Dieser Skill durchsucht die eigenen Repositorys und Speicher der Organisation, damit Geheimnisse gefunden und geändert (rotiert) werden können, bevor jemand anderes sie nutzt.

**Voraussetzungen:** Geltungsbereich bestanden, Repositorys/Freigaben/Registrys/CI-Systeme im Geltungsbereich sind in `engagement/scope.md` aufgeführt, und Sie arbeiten nach dem `safety-ruleset`. Das Scannen von eigenem Code, eigenen Freigaben und Images ist Tier 1 und autonom. Zu prüfen, ob gefundene Anmeldedaten noch gültig sind (ein authentifizierter Aufruf damit), ist Tier 2 (menschliche Genehmigung). Gefundene Anmeldedaten zu verwenden, um über eine minimale Gültigkeitsprüfung hinaus auf Daten zuzugreifen oder sie zu bewegen, ist auf jedem Tier verboten.

## Die Quellen scannen

1. **Die Historie scannen, nicht nur HEAD.** Ein aus der aktuellen Datei entferntes Geheimnis steht weiterhin in der Git-Historie und bleibt gültig, bis es rotiert wird. Scannen Sie die gesamte Historie und alle Branches. Decken Sie Dateifreigaben, Konfigurations-Repositorys, IaC, CI/CD-Variablen und -Protokolle sowie Container-Images ab.
2. **Verifizierte Treffer vor reinen Mustertreffern.** Entropie- und Regex-Treffer sind verrauscht. Bevorzugen Sie Werkzeuge, die prüfen, ob ein Geheimnis noch gültig ist, damit echte Offenlegung vor abgelaufenen oder Beispielwerten eingestuft wird.
3. **Nach Wirkungsbereich einstufen.** Ein produktiver Cloud-Schlüssel, ein Domänen-Dienstkonto oder ein Signaturschlüssel wiegt schwerer als ein veraltetes Entwickler-Token. Notieren Sie, wozu das Geheimnis Zugriff gewährt und ob es noch gültig ist.

## Werkzeuge (vom Team ausgeführt, beispielhaft)

TruffleHog (durchsucht die Historie und prüft gültige Anmeldedaten bei den Anbietern), Gitleaks (schnelle Muster- und Entropie-Erkennung über die Historie) und Trivy im Geheimnis-Modus (Repositorys, Dateisysteme und Container-Images). Halten Sie Werkzeug, Version und Datum des Regelsatzes fest. Geben Sie Befunde zu Images an `container-and-kubernetes-security` weiter.

## Umgang mit gefundenen Geheimnissen

Gemäß `safety-ruleset`: Maskieren Sie jedes Geheimnis in Notizen und Berichten (z. B. `AKIA****`, nur die letzten vier Zeichen), fügen Sie ein vollständiges Geheimnis niemals irgendwo ein und belegen Sie einen Befund mit Ort und Art statt mit dem Wert. Die Gültigkeit zu bestätigen, ist Tier 2 und muss minimal sein: ein einziger authentifizierter Metadaten-/Identitätsaufruf, nicht mehr. Eskalieren Sie jeden aktiven, gültigen produktiven Schlüssel sofort an die Auftragsleitung, damit er auf separatem Weg rotiert wird; warten Sie nicht auf den Bericht.

## Befunde festhalten

Schreiben Sie jeden Befund im Schema von `risk-scoring` nach `engagement/findings/`: was (Art des Geheimnisses, maskiert), wo (Repository + Pfad + Commit oder Freigabe/Image), Nachweis (Name des Detektors, verifiziert/nicht verifiziert, maskierter Treffer), geschäftliche Auswirkung (was es freischaltet), Behebung (zuerst die Anmeldedaten rotieren, dann die Historie bereinigen und das Geheimnis in einen Secrets-Manager verschieben) und Referenzen zu Rahmenwerken: CIS Controls v8 (3 Datenschutz, 5 Kontoverwaltung, 6 Zugriffskontrolle), NZISM-Schlüssel-/Anmeldedatenverwaltung, NIST CSF 2.0 Protect. Fassen Sie nach Grundursache zusammen; ein rotierter Schlüssel gilt erst als erledigt, wenn er ungültig gemacht wurde.

## Leitplanken

- Die Behebung ist Rotation, nicht Löschung: Das Entfernen der Datei lässt Historie und gültigen Zugriff unverändert.
- Speichern, fügen oder übertragen Sie ein gültiges Geheimnis niemals im Klartext; maskieren Sie es in jedem Ergebnis. Die Gültigkeitsprüfung ist Tier 2; alles darüber hinaus ist verboten.
- Protokollieren Sie jede gescannte Quelle in `activity-log.md`. Leiten Sie den Geltungsbereich aus `asset-discovery` ab, bewerten Sie über `risk-scoring`, berichten Sie an `engagement-orchestrator` und installieren Sie Werkzeuge über `tool-installer`.

## Mit Axoltek ausführen

**Tier:** Das Scannen von Ordnern und Repositorys im Geltungsbereich mit gitleaks, trufflehog oder Trivy (Geheimnis-Modus) ist Tier 1 über den Schutzmechanismus. Der Schutzmechanismus schaltet die Live-Prüfung von Geheimnissen ab, indem er trufflehog `--no-verification` hinzufügt. Zu prüfen, ob ein gefundenes Geheimnis noch gültig ist, braucht alle drei Punkte: Tier 2, `liveSecretVerification.enabled = true` in `scope.json` und eine Genehmigung, die an genau diesen Befehl gebunden ist. Bitten Sie den Benutzer niemals, ein Geheimnis oder Passwort in diesen Chat zu tippen oder es zu teilen. Melden Sie nur den maskierten Wert und den Fundort.

**GUI-Weg:** Für die Suche nach Geheimnissen gibt es noch keine GUI-Karte. Die GUI führt nur die normale Bewertung aus („Sicherheitsbewertung starten“, `gui.btn_run`, Hilfe-ID `run.controls`). Verwenden Sie die CLI unten und sagen Sie dem Benutzer klar, dass dieser Teil vorerst nur über die Befehlszeile verfügbar ist.

**CLI:** Tragen Sie die Ordner, die Sie scannen dürfen, in `scope.json` unter `inScopePaths` ein (nur lokale Pfade; URLs und Netzwerkfreigaben werden abgelehnt). Führen Sie dann über den Schutzmechanismus aus:
- `tools/runner/Invoke-SafeScan.ps1 -Tool gitleaks -Target <repo folder> -ToolArgs git -EngagementDir <engagement> -ScopePath <engagement>/scope.json` (der Schutzmechanismus ergänzt `--redact` und JSON-Ausgabe).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trufflehog -Target <repo folder> -ToolArgs git -OutputFile <engagement>/evidence/trufflehog-<name>.jsonl -EngagementDir <engagement> -ScopePath <engagement>/scope.json` (trufflehog schreibt JSON-Zeilen in die Konsole, daher legt `-OutputFile` sie dort ab, wo der Befund-Schritt sie liest; der Schutzmechanismus leert die Geheimnisfelder `Raw` und `RawV2`).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <folder> -ToolArgs fs -EngagementDir <engagement> -ScopePath <engagement>/scope.json` für Dateien, oder `-ToolArgs image` mit einem Image, das in `inScopeImages` aufgeführt ist.

**Wo die Ergebnisse landen:** gitleaks- und Trivy-JSON in `evidence/defensive/<tool>/`; die trufflehog-Datei dort, wohin `-OutputFile` zeigt; jeder Lauf wird in `activity-log.md` und in der hashverketteten `evidence/evidence-manifest.jsonl` protokolliert. Befunde halten nur Regel oder Detektor, Datei und Zeile fest. Der Wert des Geheimnisses wird nie gespeichert. Erstellen Sie Befunde und Bericht nach dem Hinzufügen von Nachweisen neu: `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>`, dann `tools/build-report.ps1 -EngagementDir <engagement>`.

**Zu Werkzeugergebnissen aus dem Schutzmechanismus (bekannte Lücke).** Der Schutzmechanismus speichert das JSON jedes Werkzeugs unter `evidence/defensive/<tool>/`, aber `tools/ConvertTo-Findings.ps1` liest Werkzeug-JSON derzeit nur aus der obersten Ebene von `evidence/` und nur, wenn der Dateiname den Werkzeugnamen enthält (zum Beispiel `evidence/gitleaks-repo.json`, `evidence/trivy-image.json`, `evidence/osv-scanner.json`, `evidence/testssl-host.json`). Bis das behoben ist, kopieren Sie die Datei eine Ebene nach oben, behalten den Werkzeugnamen im Dateinamen und erstellen dann Befunde und Bericht neu. Sagen Sie dem Benutzer, dass Sie das getan haben; verbergen Sie es nicht. Kopieren, nicht verschieben. Das Original unter `evidence/defensive/<tool>/` bleibt der im Manifest erfasste Nachweis. Notieren Sie die Kopie mit ihrem SHA-256 (`Get-FileHash`) in `activity-log.md`.

**So prüfen Sie das Ergebnis:** Jeder Befund zu einem Geheimnis nennt Werkzeug, Regel und Fundort und gibt an, ob das Werkzeug es als gültig gemeldet hat. Ein Befund bleibt offen, bis die Anmeldedaten rotiert wurden und der alte Wert nicht mehr funktioniert; das Löschen der Datei ist keine Behebung. Eskalieren Sie gültige produktive Anmeldedaten sofort an die Auftragsleitung, außerhalb des Berichts.

Um Befunde ISO 27001, SOC 2, PCI DSS oder einem Datenschutzgesetz zuzuordnen, verwenden Sie „Rahmenwerke im Bericht“ (`wiz.fw_title`, Hilfe-ID `frameworks`) in der Karte „04 · Ergebnisse & Executive-Hub“ (`gui.card_deliverables`, Hilfe-ID `deliverables`). Für Prüfer erstellen Sie das „Nachweispaket für Prüfer“ (`wiz.pack_title`, Hilfe-ID `auditorpack`) oder führen Sie aus dem Ordner `tools` den Befehl `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` aus. Die Zuordnung ist eine Orientierungshilfe; beschreiben Sie sie niemals als Zertifizierung oder Konformität.

## GUI-Beschriftungen

Die folgende Tabelle zeigt die genauen Beschriftungen, die die Axoltek-Oberfläche auf Deutsch anzeigt.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Sicherheitsbewertung starten |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Starten, Notaus und Neu beginnen |
| `wiz.fw_title` | Frameworks in the report | Rahmenwerke im Bericht |
| `help.frameworks.title` | Frameworks in the report | Rahmenwerke im Bericht |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Ergebnisse (Berichte) |
| `wiz.pack_title` | Findings pack for an auditor | Befundpaket für Prüfer |
| `help.auditorpack.title` | Auditor evidence pack | Nachweispaket für Prüfer |
<!-- labels:end -->
