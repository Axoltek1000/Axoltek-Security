<!-- translation: lang=de source=plugins/application-security/skills/cicd-and-iac-security-review/SKILL.md source-sha256=129b9f7eea06 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Sicherheitsprüfung von CI/CD-Pipelines, IaC und Entwicklungsumgebungen

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

Moderne Angreifer zielen auf Entwicklungs-Pipelines und Entwickler-Arbeitsplätze, weil eine einzige kompromittierte GitHub Action, eine vergiftete Terraform-State-Datei oder ein gestohlenes `.kube/config`-Token die volle administrative Kontrolle über die produktive Cloud-Infrastruktur verschafft.

**Voraussetzungen:** `scope-and-authorization` ist bestanden, und Sie arbeiten nach dem `safety-ruleset`.

## Tier 1 — Autonome, rein lesende Prüfung von Pipelines, IaC und Arbeitsplätzen
1. **Sicherheitslage von CI/CD-Workflows und Pipelines (OWASP CI/CD Top 10):**
   - Prüfen Sie die Definitionen in `.github/workflows/*.yml`, `.gitlab-ci.yml`, `azure-pipelines.yml` und `Jenkinsfile`.
   - Markieren Sie `pull_request_target`-Workflows, die nicht vertrauenswürdigen Fork-Code auschecken (`actions/checkout` mit dem Head-Ref des PR) oder nicht vertrauenswürdige Eingaben direkt an `run:`-Shell-Blöcke übergeben (Befehlsinjektion).
   - Markieren Sie GitHub Actions von Dritten, die an veränderliche Tags (`@main`, `@v3`) statt an unveränderliche, vollständige 40-stellige Commit-SHAs gebunden sind.
   - Prüfen Sie, dass `permissions:`-Blöcke in Workflows das Prinzip der geringsten Rechte durchsetzen (standardmäßig `contents: read` statt eines `GITHUB_TOKEN` mit Schreibrechten für alles).
   - Prüfen Sie selbst gehostete Runner: Markieren Sie dauerhafte selbst gehostete Runner, die von öffentlichen und privaten Repositorys gemeinsam genutzt werden.
2. **Statische Sicherheitslage von Infrastructure-as-Code (IaC) (`trivy config` / `checkov` / `semgrep`):**
   - Scannen Sie Terraform (`.tf`), Bicep, ARM, CloudFormation, Dockerfile und Kubernetes-YAML-Manifeste auf öffentliche Speicher-Buckets, IAM-Richtlinien mit Platzhaltern, unverschlüsselte Datenträger, fehlende Netzwerkrichtlinien und Container, die als `root` laufen (`privileged: true`).
   - Prüfen Sie, dass Terraform-State-Backends (`terraform.tfstate`) in verschlüsseltem Remote-Speicher mit State-Sperre liegen und niemals in Git eingecheckt oder für alle Entwickler lesbar sind.
3. **Hygiene von Anmeldedaten auf Entwickler-Endgeräten:**
   - Prüfen Sie die Sicherheitslage lokaler Entwicklungsumgebungen (rein lesende Prüfung der Metadaten): Erkennen Sie Klartext-Anmeldedaten in `~/.aws/credentials`, `~/.azure/`, `~/.config/gcloud/`, `~/.kube/config`, `~/.npmrc`, `~/.pypirc`, `.env`-Dateien oder unverschlüsselte private SSH-Schlüssel (`id_rsa`, `id_ed25519` ohne Passphrase).

## Tier 2 — Vom Bediener genehmigte Validierung der Pipeline
Erfordert die ausdrückliche Genehmigung des Bedieners in `approvals.json`:
1. **Prüfung von Branch-Schutz und Maskierung von Geheimnissen:**
   - Fragen Sie die API-Einstellungen des Repositorys ab (rein lesendes Token), um verpflichtende Pull-Request-Reviews, signierte Commits, Statusprüfungen und Freigabeschritte der Umgebung auf produktiven Bereitstellungs-Branches zu prüfen.

## Tier 3 — Stark eingeschränkte Prüfung von Pipeline-Telemetrie und Canary
Erfordert die doppelte Freigabe durch Admin + CISO, eine Benachrichtigung des SOC und ein Änderungsfenster:
1. **Prüfung von Canary-Geheimnissen und CI/CD-Honeytokens:**
   - Lösen Sie in einem isolierten Test-Workflow einen harmlosen Lesezugriff auf ein Canary-Token aus, um zu prüfen, dass Alarme von SIEM/GitGuardian/Defender innerhalb der vereinbarten Zeit (SLA) ausgelöst werden.

## Referenzen zu Rahmenwerken
- **OWASP Top 10 CI/CD Security Risks:** CICD-SEC-1 (Insufficient Flow Control), CICD-SEC-2 (Inadequate Identity & Access Management), CICD-SEC-4 (Poisoned Pipeline Execution - PPE), CICD-SEC-6 (Insufficient Credential Hygiene), CICD-SEC-8 (Ungoverned Usage of 3rd Party Services)
- **SLSA (Supply-chain Levels for Software Artifacts) v1.0 & NIST SSDF (SP 800-218)**
- **CIS Software Supply Chain Security Guide v1.0**

## Mit Axoltek ausführen

**Tier:** Tier 1 für das statische Lesen. Zwei Teile sind automatisiert:
1. Der Scanner für KI-Agentenkonfigurationen liest Repositorys auf riskante Agenten- und Editor-Einstellungen (zum Beispiel `.claude/settings*.json`, MCP-Konfigurationen, `.vscode/tasks.json`, `.github/copilot*`, Devcontainer- und Compose-Dateien). Er analysiert nur Dateien und führt nie etwas aus, das er liest.
2. Der Trivy-Modus `config` prüft Terraform, CloudFormation, Dockerfiles, Kubernetes-YAML und Helm über den Schutzmechanismus.

Die Workflow-Prüfung (`pull_request_target`, nicht festgelegte Actions, `permissions:`), Checkov, Semgrep und Prüfungen des Branch-Schutzes sind **nur Methodik**. `T2-APPSEC-SCAN-01` meldet nuclei-Webergebnisse; es prüft keine Pipelines. `T3-APPSEC-CANARY-01` plant nur ein Honeytoken in `deception/`. Es bleibt `NOT_EXECUTED`, bis der Bediener es platziert und das Ergebnis des SOC festhält.

**GUI-Weg:** Für Repository-Scans gibt es noch keine Karte. Der Scan der Agentenkonfigurationen läuft während einer normalen Bewertung („Sicherheitsbewertung starten“, `gui.btn_run`, Hilfe-ID `run.controls`), wenn `scope.json` Ordner unter `aiConfigScan.paths` aufführt oder dieser Computer im Geltungsbereich liegt. Der Scan liest die in `aiConfigScan.paths` aufgeführten Ordner. Er liest außerdem die benutzerbezogenen Agentenkonfigurationen dieses Computers, wenn `aiConfigScan.userProfile` auf `true` steht, oder, wenn diese Einstellung fehlt, immer dann, wenn dieser Computer selbst im Geltungsbereich liegt. Setzen Sie `aiConfigScan.userProfile` auf `false`, um sie zu überspringen. Andernfalls verwenden Sie die CLI.

**CLI** (Python aus dem Ordner `tools` ausführen):
- `python -m axoltek.aiconfig.scanner --engagement <engagement> --path <repo folder>` (`--path` für jedes Repository wiederholen; `--user-profile` ergänzen, um auch die benutzerbezogenen Agentenkonfigurationen dieses Computers zu lesen).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <repo folder> -ToolArgs config -EngagementDir <engagement> -ScopePath <engagement>/scope.json` (Ordner in `inScopePaths` aufgeführt).

**Wo die Ergebnisse landen:** `findings/ai-config-scan.json` für den Scan der Agentenkonfigurationen (Klartext-Anmeldedaten erscheinen nur als Schlüsselname und kurzer Fingerabdruck); Trivy-JSON in `evidence/defensive/trivy/`; der Bericht in `report/posture-report.html`. Erstellen Sie Befunde und Bericht nach dem Hinzufügen von Nachweisen neu: `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>`, dann `tools/build-report.ps1 -EngagementDir <engagement>`.

**Zu Werkzeugergebnissen aus dem Schutzmechanismus (bekannte Lücke).** Der Schutzmechanismus speichert das JSON jedes Werkzeugs unter `evidence/defensive/<tool>/`, aber `tools/ConvertTo-Findings.ps1` liest Werkzeug-JSON derzeit nur aus der obersten Ebene von `evidence/` und nur, wenn der Dateiname den Werkzeugnamen enthält (zum Beispiel `evidence/gitleaks-repo.json`, `evidence/trivy-image.json`, `evidence/osv-scanner.json`, `evidence/testssl-host.json`). Bis das behoben ist, kopieren Sie die Datei eine Ebene nach oben, behalten den Werkzeugnamen im Dateinamen und erstellen dann Befunde und Bericht neu. Sagen Sie dem Benutzer, dass Sie das getan haben; verbergen Sie es nicht. Kopieren, nicht verschieben. Das Original unter `evidence/defensive/<tool>/` bleibt der im Manifest erfasste Nachweis. Notieren Sie die Kopie mit ihrem SHA-256 (`Get-FileHash`) in `activity-log.md`.

**So prüfen Sie das Ergebnis:** Öffnen Sie `findings/ai-config-scan.json`. Jeder Eintrag nennt den Pfad, das Problem und eine kurze geschwärzte Nachweiszeile. Ein Ordner, der nicht aufgeführt war, wurde nicht gescannt, und das Laufprotokoll sagt „not assessed“. Geben Sie das weiter, statt eine vollständige Abdeckung anzudeuten.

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
