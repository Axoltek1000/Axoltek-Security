<!-- translation: lang=de source=plugins/application-security/skills/container-and-kubernetes-security/SKILL.md source-sha256=e747d3bd4405 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Sicherheit von Containern und Kubernetes

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

Die Prüfung der Cloud-Sicherheitslage endet an der Steuerungsebene; auf der Container- und Kubernetes-Ebene laufen die Workloads der Organisation tatsächlich, und dort entstehen eigene Schwachstellen: ein privilegierter Pod, eine RBAC-Rolle mit Platzhaltern, ein flaches Pod-Netzwerk, ein in ein Image eingebautes Geheimnis. Dieser Skill prüft eigene Images und Cluster gegen anerkannte Benchmarks, damit diese Laufzeitlücken sichtbar werden, bevor ein Angreifer sie als Sprungbrett nutzt. Es ist eine rein lesende Prüfung, kein Angriff auf den Cluster.

**Voraussetzungen:** Geltungsbereich bestanden, Registrys/Cluster/Namespaces im Geltungsbereich sind in `engagement/scope.md` aufgeführt, und Sie arbeiten nach dem `safety-ruleset`. Eine rein lesende Prüfung über ein Audit-Konto mit minimalen Rechten (Image-Scans, `get`/`list` von Cluster-Objekten, Benchmark-Prüfungen) ist Tier 1 und autonom. Eine Test-Workload bereitstellen, eine Ressource ändern oder eine Fehlkonfiguration ausnutzen ist Tier 2 (menschliche Genehmigung). DoS, zerstörerische Aktionen und Datenabfluss sind auf jedem Tier verboten.

## Die Images prüfen

1. **Schwachstellen und Fehlkonfigurationen.** Scannen Sie Images auf CVEs in Betriebssystem und Bibliotheken sowie auf schlechte Praktiken: Ausführung als root, keine festgelegten Digests, übergroße Basis-Images, eingebettete Geheimnisse. Geben Sie die Tiefe der Abhängigkeiten an `software-supply-chain-review` weiter.
2. **IaC.** Prüfen Sie Dockerfiles, Kubernetes-Manifeste und Helm-Charts als Code: `securityContext` mit minimalen Rechten, entfernte Capabilities, schreibgeschütztes Root-Dateisystem, Ressourcenlimits.

## Den Cluster prüfen

1. **RBAC mit minimalen Rechten.** Zählen Sie Rollen und Bindungen mit Platzhalter-Verben oder -Ressourcen auf, eine Ausbreitung von `cluster-admin` und Dienstkonten mit mehr Rechten als nötig.
2. **Gefährliche Pod-Einstellungen.** Markieren Sie `privileged`-Container, `hostPath`, `hostNetwork`/`hostPID` und erlaubte Rechteausweitung; setzen Sie dies über Pod Security Standards / Admission Control durch.
3. **Netzwerkrichtlinien.** Bestätigen Sie eine standardmäßige Ablehnung (Default-Deny) zwischen Namespaces statt eines flachen, vollständig erreichbaren Pod-Netzwerks.
4. **Geheimnisse und Admission Control.** Prüfen Sie, wie Geheimnisse gespeichert und eingebunden werden (externer Secrets-Manager oder einfache Kubernetes Secrets), die etcd-Verschlüsselung und dass ein Admission Controller (z. B. OPA/Gatekeeper, Kyverno) Richtlinien durchsetzt.

## Werkzeuge (vom Team ausgeführt, rein lesend, beispielhaft)

Trivy (Scans von Images, IaC, Kubernetes, KBOM und Geheimnissen; ersetzt das veraltete kube-hunter), kube-bench (Prüfungen nach dem CIS Kubernetes Benchmark) und Falco (Laufzeiterkennung, als Überwachung). Halten Sie Werkzeug, Version und Benchmark-Version fest. Bewerten Sie gegen die CIS Kubernetes und CIS Docker Benchmarks und den NSA/CISA Kubernetes Hardening Guide.

## Befunde festhalten

Schreiben Sie jeden Befund im Schema von `risk-scoring` nach `engagement/findings/`: was, wo (maskierter Cluster/Namespace/Image), Nachweis (Manifestpfad oder `kubectl`-/API-Abfrage + welche Benchmark-Prüfung fehlschlug), geschäftliche Auswirkung, Behebung (konkrete Änderung an Manifest, RBAC oder Richtlinie) und Referenzen zu Rahmenwerken: Kontroll-IDs der CIS Kubernetes/Docker Benchmarks, NSA/CISA Kubernetes Hardening Guide, CIS Controls v8 (4 Sichere Konfiguration, 6 Zugriffskontrolle), NZISM, NIST CSF 2.0. Fassen Sie nach Grundursache zusammen (ein schlechtes Basis-Image in 30 Pods ist ein Befund mit Anzahl der Betroffenen); markieren Sie nicht verifizierte Treffer als `candidate` (plausibel), bis sie bestätigt sind.

## Leitplanken

- Standardmäßig rein lesend: Stellen Sie niemals einen Beweis-Pod bereit, ändern Sie kein RBAC und nutzen Sie keine Fehlkonfiguration aus, um eine Auswirkung zu zeigen; halten Sie für Tier 2 an und bevorzugen Sie rein lesende Nachweise.
- Kopieren Sie niemals echte Daten aus einem Container oder Volume heraus, um eine Offenlegung zu beweisen (verboten); beschreiben Sie sie anhand der Konfiguration.
- Maskieren Sie jedes gefundene Geheimnis und übergeben Sie es an `secrets-and-exposure-scanning`. Behandeln Sie Audit-Anmeldedaten gemäß `safety-ruleset` und fügen Sie sie niemals ein.
- Protokollieren Sie jeden berührten Cluster und jede Registry in `activity-log.md`. Verweisen Sie für die umgebende Cloud-Steuerungsebene auf `cloud-posture-review`, bewerten Sie über `risk-scoring`, berichten Sie an `engagement-orchestrator` und installieren Sie Werkzeuge über `tool-installer`.

## Mit Axoltek ausführen

**Tier:** Das Scannen von Images und IaC-Ordnern im Geltungsbereich mit Trivy ist Tier 1 über den Schutzmechanismus. `T2-K8S-BENCH-01` ist eine Tier-2-Aufgabe, führt aber noch keinen Benchmark aus: Sie vermerkt nur, ob kubescape oder Trivy installiert ist, und hält `TOOL_MISSING` oder `NOT_EXECUTED` fest, niemals ein Bestanden oder Nicht bestanden. kube-bench, kubescape-Cluster-Scans, RBAC-Prüfung und Falco sind vorerst **nur Methodik**. `T3-K8S-CANARY-01` (Tier 3) hat keinen automatischen Test: Der Bediener führt den genehmigten Test aus und hält das Ergebnis des SOC fest.

**GUI-Weg:** für den Tier-2-Datensatz: Wählen Sie in der Karte „02 · Ausführungsstufe & Governance“ (Label-Schlüssel `gui.card_tier`, Hilfe-ID `tier`) „Kontrollierte aktive Validierung“ (`gui.tier2_desc`) und haken Sie dann unter „Stufe-2-Aufgaben, die Sie genehmigen (standardmäßig ist keine genehmigt)“ (`gui.legend_t2`, Hilfe-ID `tier.tasks`) `T2-K8S-BENCH-01` an. Drücken Sie „Sicherheitsbewertung starten“ (`gui.btn_run`, Hilfe-ID `run.controls`). Für Image- und IaC-Scans gibt es noch keine Karte; verwenden Sie die CLI unten.

**CLI:**
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <image reference> -ToolArgs image -EngagementDir <engagement> -ScopePath <engagement>/scope.json` (tragen Sie das Image zuerst in `scope.json` unter `inScopeImages` ein).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <manifests folder> -ToolArgs config -EngagementDir <engagement> -ScopePath <engagement>/scope.json` für Dockerfiles, Kubernetes-YAML und Helm-Charts (Ordner in `inScopePaths` aufgeführt).
- Tier 2: `tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-K8S-BENCH-01"`.

**Wo die Ergebnisse landen:** Trivy-JSON in `evidence/defensive/trivy/`; Tier-2-/Tier-3-Datensätze in `assets/tier23-validation-results.json`; Befunde in `findings/`; der Bericht in `report/posture-report.html`. Erstellen Sie Befunde und Bericht nach dem Hinzufügen von Nachweisen neu: `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>`, dann `tools/build-report.ps1 -EngagementDir <engagement>`.

**Zu Werkzeugergebnissen aus dem Schutzmechanismus (bekannte Lücke).** Der Schutzmechanismus speichert das JSON jedes Werkzeugs unter `evidence/defensive/<tool>/`, aber `tools/ConvertTo-Findings.ps1` liest Werkzeug-JSON derzeit nur aus der obersten Ebene von `evidence/` und nur, wenn der Dateiname den Werkzeugnamen enthält (zum Beispiel `evidence/gitleaks-repo.json`, `evidence/trivy-image.json`, `evidence/osv-scanner.json`, `evidence/testssl-host.json`). Bis das behoben ist, kopieren Sie die Datei eine Ebene nach oben, behalten den Werkzeugnamen im Dateinamen und erstellen dann Befunde und Bericht neu. Sagen Sie dem Benutzer, dass Sie das getan haben; verbergen Sie es nicht. Kopieren, nicht verschieben. Das Original unter `evidence/defensive/<tool>/` bleibt der im Manifest erfasste Nachweis. Notieren Sie die Kopie mit ihrem SHA-256 (`Get-FileHash`) in `activity-log.md`.

**So prüfen Sie das Ergebnis:** Trivy-Befunde zeigen das Image oder die Datei und die Prüf-ID. Ein Ergebnis `NOT_EXECUTED` oder `TOOL_MISSING` für `T2-K8S-BENCH-01` bedeutet, dass der Cluster **nicht bewertet** wurde. Sagen Sie das deutlich und melden Sie den Cluster nicht als gehärtet.

Um Befunde ISO 27001, SOC 2, PCI DSS oder einem Datenschutzgesetz zuzuordnen, verwenden Sie „Rahmenwerke im Bericht“ (`wiz.fw_title`, Hilfe-ID `frameworks`) in der Karte „04 · Ergebnisse & Executive-Hub“ (`gui.card_deliverables`, Hilfe-ID `deliverables`). Für Prüfer erstellen Sie das „Nachweispaket für Prüfer“ (`wiz.pack_title`, Hilfe-ID `auditorpack`) oder führen Sie aus dem Ordner `tools` den Befehl `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` aus. Die Zuordnung ist eine Orientierungshilfe; beschreiben Sie sie niemals als Zertifizierung oder Konformität.

## GUI-Beschriftungen

Die folgende Tabelle zeigt die genauen Beschriftungen, die die Axoltek-Oberfläche auf Deutsch anzeigt.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Ausführungsstufe & Governance |
| `help.tier.title` | 02 · Execution Tier | 02 · Ausführungsstufe |
| `gui.tier2_desc` | Controlled Active Validation | Kontrollierte aktive Validierung |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Stufe-2-Aufgaben, die Sie genehmigen (standardmäßig ist keine genehmigt) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Aufgabenfreigabe für Stufe 2 / Stufe 3 |
| `gui.btn_run` | Run Security Assessment | Sicherheitsbewertung starten |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Starten, Notaus und Neu beginnen |
| `wiz.fw_title` | Frameworks in the report | Rahmenwerke im Bericht |
| `help.frameworks.title` | Frameworks in the report | Rahmenwerke im Bericht |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Ergebnisse (Berichte) |
| `wiz.pack_title` | Findings pack for an auditor | Befundpaket für Prüfer |
| `help.auditorpack.title` | Auditor evidence pack | Nachweispaket für Prüfer |
<!-- labels:end -->
