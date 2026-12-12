<!-- translation: lang=de source=plugins/application-security/skills/software-supply-chain-review/SKILL.md source-sha256=1386717a8f78 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Prüfung der Software-Lieferkette

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

Der meiste Code, den die Organisation ausführt, wurde von anderen geschrieben. Log4Shell hat gezeigt, wie eine einzige tief verborgene transitive Abhängigkeit zu einem systemischen Risiko für jeden Dienst wird, der sie einbindet. Dieser Skill inventarisiert, wovon die Anwendungen der Organisation tatsächlich abhängen, gleicht diese Komponenten mit bekannten Schwachstellen ab und prüft, wie Software gebaut wird, damit eine kompromittierte oder ungepatchte Abhängigkeit gefunden wird, bevor sie ausgenutzt wird. Es ist eine rein lesende Analyse.

**Voraussetzungen:** Geltungsbereich bestanden, Repositorys/Artefakte/Build-Systeme im Geltungsbereich sind in `engagement/scope.md` aufgeführt, und Sie arbeiten nach dem `safety-ruleset`. SBOMs erzeugen, CVEs abgleichen und die Pipeline-Konfiguration prüfen sind alle rein lesend und Tier 1. Hier gibt es keinen eingreifenden Schritt; alles, was einen Build verändern oder eine Komponente ausnutzen würde, liegt außerhalb dieses Skills (Tier 2/3 an anderer Stelle).

## Das Inventar erstellen

1. **Eine SBOM erzeugen.** Erstellen Sie pro Anwendung/Image eine Stückliste (Bill of Materials) im Format CycloneDX oder SPDX, damit Sie eine vollständige Komponentenliste haben, direkt und transitiv, mit Versionen und Lizenzen. Was Sie nicht inventarisiert haben, können Sie nicht bewerten.
2. **Bekannte Schwachstellen abgleichen.** Gleichen Sie die SBOM mit Schwachstellendatenbanken ab, um Komponenten mit veröffentlichten CVEs sichtbar zu machen. Priorisieren Sie nach CISA KEV, Erreichbarkeit und Exposition, nicht nach dem reinen CVSS-Wert.
3. **Die transitive Tiefe nachverfolgen.** Die riskanteste Abhängigkeit ist meist eine, die die Entwickler nie direkt gewählt haben. Bilden Sie den Abhängigkeitsbaum ab, damit eine Komponente der Log4j-Klasse, die drei Ebenen tiefer eingebunden wird, sichtbar und zuordenbar ist.
4. **Ungesunde Komponenten markieren.** Veraltete, nicht gepflegte, aufgegebene Pakete oder Pakete mit nur einer betreuenden Person sowie Namen nahe an Typosquatting sind ein Lieferkettenrisiko, auch ohne aktuelle CVE.

## Integrität von Build und Pipeline prüfen

Bewerten Sie auf Prüfungsebene die Herkunft (Provenance) gemäß SLSA: Gibt es einen überprüfbaren Build-Prozess, werden Artefakte von einer vertrauenswürdigen, manipulationsresistenten Pipeline erzeugt, sind Abhängigkeiten festgelegt und auf Integrität geprüft, und lässt sich jedes Artefakt zu seiner Quelle zurückverfolgen? Notieren Sie die aktuelle SLSA-Stufe und die Lücke zur nächsten.

## Werkzeuge (vom Team ausgeführt, beispielhaft)

Syft (erzeugt CycloneDX-/SPDX-SBOMs), Grype und OWASP Dependency-Check (gleichen bekannte verwundbare Komponenten ab), Trivy (SBOM + Schwachstellen + Konfiguration) und OWASP Dependency-Track (laufende SBOM-Überwachung). Halten Sie Werkzeug, Version und Datum des Advisory-Feeds fest. Alles rein lesend.

## Befunde festhalten

Schreiben Sie jeden Befund im Schema von `risk-scoring` nach `engagement/findings/`: was (Komponente + Version), wo (welche Anwendung/welches Image/welcher Dienst, direkt oder transitiv), Nachweis (CVE-ID und SBOM-Pfad oder Wartungsstatus), geschäftliche Auswirkung, Behebung (auf die korrigierte Version aktualisieren, aufgegebenes Paket ersetzen, festlegen und prüfen) und Referenzen zu Rahmenwerken: SLSA-Build-Stufen, NTIA-/EO-14028-Leitfaden zu den Mindestelementen einer SBOM, CIS Controls v8 (16 Sicherheit von Anwendungssoftware, 2 Inventar der Software-Assets), NZISM, NIST CSF 2.0. Fassen Sie nach Grundursache zusammen; eine verwundbare Komponente in 12 Diensten ist ein Befund mit Anzahl der Betroffenen.

## Leitplanken

- Nur rein lesende Analyse: inventarisieren und bewerten, niemals einen Build verändern oder direkt aktualisieren, um eine Behebung zu „beweisen“.
- SBOMs listen Komponenten auf; behandeln Sie gefundene eingebettete Geheimnisse als Angelegenheit für `secrets-and-exposure-scanning` und maskieren Sie sie.
- Protokollieren Sie analysierte Artefakte in `activity-log.md`. Leiten Sie den Geltungsbereich aus `asset-discovery` ab, stimmen Sie Image-/Laufzeitprobleme mit `container-and-kubernetes-security` ab, bewerten Sie über `risk-scoring`, berichten Sie an `engagement-orchestrator` und installieren Sie Werkzeuge über `tool-installer`.

## Mit Axoltek ausführen

**Tier:** Tier 1. OSV-Scanner und Trivy laufen über den Schutzmechanismus gegen lokale Ordner und Images im Geltungsbereich; an ein Build-System wird nichts gesendet. SBOM-Erzeugung mit Syft, Abgleich mit Grype und Dependency-Track sind **nur Methodik**: Axoltek führt sie in der Karte „Sicherheitstools“ auf, führt sie aber nicht aus und wertet sie nicht aus. Die Prüfung der SLSA-Herkunft ist nur Methodik.

**GUI-Weg:** Noch keine eigene Karte. Die Karte „Sicherheitstools“ (`gui.card_tools`, Hilfe-ID `tools`) zeigt, ob OSV-Scanner, Trivy, Syft und Grype installiert sind. Führen Sie die Scans mit der CLI unten aus und sagen Sie dem Benutzer, dass dieser Teil vorerst nur über die Befehlszeile verfügbar ist.

**CLI:** Tragen Sie die Ordner in `scope.json` unter `inScopePaths` ein (und Images unter `inScopeImages`), dann:
- `tools/runner/Invoke-SafeScan.ps1 -Tool osv-scanner -Target <repo folder> -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <repo folder> -ToolArgs fs -EngagementDir <engagement> -ScopePath <engagement>/scope.json` (oder `-ToolArgs image`, oder `-ToolArgs sbom` für eine vorhandene SBOM-Datei).

**Wo die Ergebnisse landen:** JSON in `evidence/defensive/osv-scanner/` und `evidence/defensive/trivy/`; Befunde in `findings/`; der Bericht in `report/posture-report.html`. Erstellen Sie Befunde und Bericht nach dem Hinzufügen von Nachweisen neu: `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>`, dann `tools/build-report.ps1 -EngagementDir <engagement>`.

**Zu Werkzeugergebnissen aus dem Schutzmechanismus (bekannte Lücke).** Der Schutzmechanismus speichert das JSON jedes Werkzeugs unter `evidence/defensive/<tool>/`, aber `tools/ConvertTo-Findings.ps1` liest Werkzeug-JSON derzeit nur aus der obersten Ebene von `evidence/` und nur, wenn der Dateiname den Werkzeugnamen enthält (zum Beispiel `evidence/gitleaks-repo.json`, `evidence/trivy-image.json`, `evidence/osv-scanner.json`, `evidence/testssl-host.json`). Bis das behoben ist, kopieren Sie die Datei eine Ebene nach oben, behalten den Werkzeugnamen im Dateinamen und erstellen dann Befunde und Bericht neu. Sagen Sie dem Benutzer, dass Sie das getan haben; verbergen Sie es nicht. Kopieren, nicht verschieben. Das Original unter `evidence/defensive/<tool>/` bleibt der im Manifest erfasste Nachweis. Notieren Sie die Kopie mit ihrem SHA-256 (`Get-FileHash`) in `activity-log.md`.

**So prüfen Sie das Ergebnis:** OSV-Scanner liefert einen Befund pro Advisory (die 30 schwerwiegendsten pro Datei); Trivy macht aus kritischen und hohen Schwachstellen Befunde und führt den Rest als Abdeckungshinweis auf. Beide beginnen als `candidate`, weil sie deklarierte Versionen abgleichen, nicht erreichbaren Code. Verwechseln Sie sie nicht mit den Host-Prüfungen mit Anmeldung von Axoltek, die ein fehlendes Betriebssystem-Update als bestätigt markieren können (siehe `vulnerability-content-and-correlation` in network-assessment). Abhängigkeitsbefunde aus diesem Skill sind für sich allein niemals „bestätigt“.

Um Befunde ISO 27001, SOC 2, PCI DSS oder einem Datenschutzgesetz zuzuordnen, verwenden Sie „Rahmenwerke im Bericht“ (`wiz.fw_title`, Hilfe-ID `frameworks`) in der Karte „04 · Ergebnisse & Executive-Hub“ (`gui.card_deliverables`, Hilfe-ID `deliverables`). Für Prüfer erstellen Sie das „Nachweispaket für Prüfer“ (`wiz.pack_title`, Hilfe-ID `auditorpack`) oder führen Sie aus dem Ordner `tools` den Befehl `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` aus. Die Zuordnung ist eine Orientierungshilfe; beschreiben Sie sie niemals als Zertifizierung oder Konformität.

## GUI-Beschriftungen

Die folgende Tabelle zeigt die genauen Beschriftungen, die die Axoltek-Oberfläche auf Deutsch anzeigt.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_tools` | Security Tools | Sicherheitstools |
| `wiz.fw_title` | Frameworks in the report | Rahmenwerke im Bericht |
| `help.frameworks.title` | Frameworks in the report | Rahmenwerke im Bericht |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Ergebnisse (Berichte) |
| `wiz.pack_title` | Findings pack for an auditor | Befundpaket für Prüfer |
| `help.auditorpack.title` | Auditor evidence pack | Nachweispaket für Prüfer |
<!-- labels:end -->
