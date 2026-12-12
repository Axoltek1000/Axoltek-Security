<!-- translation: lang=de source=plugins/identity-assessment/skills/non-human-identity-and-oauth-review/SKILL.md source-sha256=8912c7cdb344 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Prüfung nicht-menschlicher Identitäten (NHI) und OAuth-Zustimmungen

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Wo eine GUI-Beschriftung hier nur über ihren Schlüssel genannt wird, steht der genaue Text in der Tabelle „GUI-Beschriftungen“ am Ende.

In modernen Großunternehmen und im Mittelstand übertreffen nicht-menschliche Identitäten (Dienstkonten, Entra-App-Registrierungen, AWS-IAM-Rollen, Kubernetes-Dienstkonten, CI/CD-Tokens und OAuth-Integrationen) die Zahl der menschlichen Beschäftigten um das 10- bis 50-Fache. Weil NHIs keine interaktive MFA nutzen können und ihre Anmeldedaten selten gewechselt werden, sind sie der wichtigste Weg für Persistenz und Rechteausweitung bei Angriffen auf Cloud- und Hybridumgebungen (etwa in den Kampagnen von Midnight Blizzard und Scattered Spider).

**Voraussetzungen:** `scope-and-authorization` ist bestanden, und Sie arbeiten nach dem `safety-ruleset`.

## Tier 1 — Autonomes, rein lesendes Inventar von NHIs und OAuth
1. **OAuth-App-Zustimmungen in Entra ID / Microsoft 365 und Google Workspace:**
   - Ermitteln Sie alle Unternehmensanwendungen (`ServicePrincipal`) und `OAuth2PermissionGrants`.
   - Markieren Sie riskante delegierte oder Anwendungsberechtigungen, die nicht verifizierten oder fremden Herausgebern erteilt wurden: `Mail.ReadWrite`, `Mail.Send`, `Files.ReadWrite.All`, `Directory.ReadWrite.All`, `RoleManagement.ReadWrite.Directory` und `AppRoleAssignment.ReadWrite.All`.
   - Prüfen Sie, ob die **Benutzerzustimmung** deaktiviert oder auf verifizierte Herausgeber mit Genehmigung über den Admin-Workflow beschränkt ist (`CIS M365 5.1.5`).
2. **Hygiene der Anmeldedaten von Dienstprinzipalen und App-Registrierungen:**
   - Ermitteln Sie App-Registrierungen und Dienstprinzipale mit aktiven Kennwort-Anmeldedaten (geheime Clientschlüssel) oder Zertifikaten mit einer Laufzeit über 365 Tagen, oder mit mehreren überlappenden Geheimnissen, die nie gewechselt werden.
   - Markieren Sie jeden Dienstprinzipal, dem Tier-0-Verzeichnisrollen zugewiesen sind (`Global Administrator`, `Application Administrator`, `Cloud Application Administrator`, `Privileged Role Administrator`).
3. **Lokale AD-Dienstkonten:**
   - Ermitteln Sie interaktive Benutzerkonten, die als Dienstkonten verwendet werden (`servicePrincipalName` gesetzt + `DONT_EXPIRE_PASSWORD`). Empfehlen Sie die Umstellung auf **Group Managed Service Accounts (gMSA)** oder **Delegated Managed Service Accounts (dMSA)**.
4. **Föderation von Workload-Identitäten in der Cloud (AWS / Azure / GCP):**
   - Prüfen Sie statische IAM-Benutzerzugriffsschlüssel (`AKIA...`), JSON-Schlüssel von GCP-Dienstkonten und Azure-Speicherkontoschlüssel. Empfehlen Sie, statische Geheimnisse durch kurzlebige **OIDC Workload Identity Federation** für GitHub Actions, GitLab CI und AKS/EKS/GKE-Pods zu ersetzen.

## Tier 2 — Vom Operator genehmigte Prüfung von Tokens und Berechtigungsbereichen
Erfordert die ausdrückliche Genehmigung des Operators in `approvals.json`:
1. **Prüfung ruhender und überprivilegierter NHIs:**
   - Gleichen Sie Anmelde- und Aktivitätsprotokolle (Anmeldungen von Entra-Dienstprinzipalen, AWS IAM Access Advisor, GCP Policy Analyzer) mit den erteilten Berechtigungen ab, um ungenutzte hochprivilegierte Berechtigungen zu finden, die widerrufen werden können.

## Tier 3 — Stark eingeschränkte Prüfung der Erkennung von Identitätsbedrohungen (ITDR)
Erfordert die doppelte Freigabe durch Admin + CISO, eine Benachrichtigung des SOC und ein Änderungsfenster:
1. **Prüfung der Alarme zu OAuth-Zustimmung und Token-Wiederverwendung:**
   - Registrieren Sie eine harmlose Testanwendung in einem Nicht-Produktiv- bzw. Canary-Mandanten oder simulieren Sie eine auffällige Token-Anfrage eines Dienstprinzipals aus einem unerwarteten ASN, um zu prüfen, ob Microsoft Defender for Cloud Apps bzw. das SIEM sofort einen Alarm hoher Schwere auslöst (`MITRE T1528`, `T1098.001`).

## Referenzen zu Rahmenwerken
- **MITRE ATT&CK:** `T1528` (Steal Application Access Token), `T1550.001` (Use Alternate Authentication Material: Application Access Token), `T1098.001` (Additional Cloud Credentials)
- **OWASP Non-Human Identities Top 10 (2025):** NHI1 (Improper Offboarding), NHI2 (Secret Leakage), NHI3 (Vulnerable Third-Party NHI), NHI5 (Overprivileged NHI)
- **CIS Controls v8 & CISA SCuBA:** Control 5.2, 5.3, 6.8; CISA MS.AAD.5.1v1

## Mit Axoltek ausführen

Seien Sie gegenüber dem Benutzer ehrlich zur Abdeckung. Axoltek automatisiert derzeit nur den lokalen Teil dieser Prüfung. **Dienstprinzipale, App-Registrierungen, geheime Clientschlüssel, OAuth-Zustimmungen, Google Workspace, Cloud-Zugriffsschlüssel und Workload-Föderation sind nur Methodik**: Prüfen Sie sie von Hand mit rein lesenden Werkzeugen und erfassen Sie Ihre eigenen Befunde.

**Was automatisiert ist.**

- **Tier 1, rein lesend:** Phase 3b jedes vollständigen Laufs (`tools/Invoke-ExpandedDiscovery.ps1`, Modul 2) zählt Benutzerkonten mit SPNs (Dienstkonten, die zu gMSA oder dMSA werden sollten) und zählt gMSAs. Dafür muss der Bewertungs-PC Mitglied der Domäne sein und die Domäne in `engagement/scope.json` unter `identityScope.adDomains` stehen. Siehe `active-directory-review`.
- **Tier 2, `T2-NHI-OAUTH-01`:** verwendet diese Verzeichnisnachweise erneut. Es wird nichts Neues gesendet. `GAP_CONFIRMED` bedeutet, dass Benutzerkonten mit SPNs existieren; `CONTROL_VERIFIED` bedeutet, dass keine gefunden wurden — **nur für diese eine Prüfung**. Die Zusammenfassung sagt, dass Dienstprinzipale und OAuth-Zustimmungen nicht bewertet wurden; wiederholen Sie das im Bericht.
- **Tier 3, `T3-NHI-CANARY-01`:** nur ein Plan, als `NOT_EXECUTED` erfasst; es wird nichts gesendet. Der Operator führt die Canary-Anmeldung der Workload-Identität in einem genehmigten Änderungsfenster durch und protokolliert dann, was das SIEM getan hat (siehe CLI unten).
- **Geheimnisse in Code und Konfiguration:** Siehe `secrets-and-exposure-scanning` für geleakte Schlüssel und geheime Clientschlüssel in Repositorys.

**Geheimnisse bleiben aus dem Chat heraus.** Bitten Sie den Benutzer niemals, einen geheimen Clientschlüssel, Zugriffsschlüssel, ein Token oder Passwort in den Chat einzugeben, und schreiben Sie so etwas niemals in eine Befehlszeile. Erfassen Sie von einem Geheimnis nur ID, Eigentümer und Ablaufdatum, maskiert nach dem `safety-ruleset`.

**GUI-Weg** (`python tools/gui_server.py` oder `easy-gui.bat` / `easy-gui.sh`):

1. Karte `gui.card_scope` („01 · Geltungsbereich & Auftrag“, Hilfe `scope`): Richten Sie den Auftrag ein und autorisieren Sie ihn (`gui.btn_apply_auth`, Hilfe `scope.authorize`).
2. Karte `gui.card_tier` („02 · Ausführungsstufe & Governance“, Hilfe `tier`): Wählen Sie Tier 2 und haken Sie unter `gui.legend_t2` (Hilfe `tier.tasks`) `T2-NHI-OAUTH-01` an. Für Tier 3 befindet sich die doppelte Genehmigung unter `gui.tier3_heading` (Hilfe `tier.tier3`), wo `T3-NHI-CANARY-01` angehakt werden kann.
3. Klicken Sie auf `gui.btn_run` („Sicherheitsbewertung starten“) und lesen Sie die Karte `gui.card_deliverables` (Hilfe `deliverables`).

**CLI** (aus dem Stammverzeichnis des Repositorys):

```
# Tier 2 run with the approved NHI task
tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-NHI-OAUTH-01"

# After the operator ran the Tier-3 canary by hand: record the SIEM result
tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-NHI-CANARY-01 -Tier 3 -SiemAlertId "<SIEM case ID>" -SiemAnalyst "<analyst name>" -SiemObservedUtc "<ISO 8601 UTC time>"
#   ...or, if no alert fired:
tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-NHI-CANARY-01 -Tier 3 -SiemNoAlert -SiemAnalyst "<analyst name>" -SiemObservedUtc "<ISO 8601 UTC time>"
```

Die Python-Module laufen aus dem Ordner `tools` (sie sind nicht als Paket installiert), daher liegt der Auftragsordner eine Ebene höher:

```
cd tools

# Re-render the report with framework views
python -m axoltek.report.cli render ../engagement --frameworks CIS-Controls-v8,ISO-27001-2022
```

Die Bestätigung (Attestation) wird verweigert, solange die Tier-3-Aufgabe nicht zuerst ausgeführt wurde, und eine bestehende Bestätigung wird nie stillschweigend überschrieben.

**Wo die Ergebnisse landen** (im Auftragsordner):

| Datei | Inhalt |
|---|---|
| `assets/ad-identity-posture.json` | Benutzerkonten mit SPNs und Anzahl der gMSAs |
| `assets/tier23-validation-results.json` | Ergebnisse und Bestätigungen von `T2-NHI-OAUTH-01` und `T3-NHI-CANARY-01` |
| `findings/F-*.md` | „Dienstkonten verwenden Benutzerkonten mit SPNs statt gMSA“ und verwandte Identitätsbefunde |
| `report/posture-report.html` | Der Bericht |

**Bestätigt oder potenziell.** Ein SPN auf einem Benutzerkonto ist eine bestätigte Tatsache; ob dessen Passwort schwach ist, ist nicht bekannt, es sei denn, ein genehmigter Test hat es gezeigt. `TELEMETRY_VERIFIED` entsteht nur aus einer Bestätigung durch den Operator, nie allein aus einer Abfrage.

**Rahmenwerke und Nachweise.** Wählen Sie die Rahmenwerke in `wiz.fw_title` (Rahmenwerke im Bericht, Hilfe `frameworks`) und erstellen Sie die Übergabe an Auditoren in `wiz.pack_title` (Nachweispaket für Auditoren, Hilfe `auditorpack`) oder im Ordner `tools` mit `python -m axoltek.report.cli auditor-pack ../engagement`.

**So prüfen Sie das Ergebnis.** Suchen Sie in `assets/tier23-validation-results.json` nach `T2-NHI-OAUTH-01`. Ist das Ergebnis `NOT_EXECUTED`, wurde das Verzeichnis nicht gelesen: Korrigieren Sie `identityScope.adDomains` und starten Sie erneut. Achten Sie darauf, dass der Bericht klar sagt, welche NHI-Bereiche von Hand geprüft wurden und welche gar nicht.

## GUI-Beschriftungen

Die folgende Tabelle zeigt die genauen Beschriftungen, die die Axoltek-Oberfläche auf Deutsch anzeigt.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Geltungsbereich & Auftrag |
| `gui.btn_apply_auth` | Apply Authorization | Autorisierung anwenden |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Ausführungsstufe & Governance |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Stufe-2-Aufgaben, die Sie genehmigen (standardmäßig ist keine genehmigt) |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | Stufe-3-Governance mit doppelter Genehmigung & Audit-Nachweis |
| `gui.btn_run` | Run Security Assessment | Sicherheitsbewertung starten |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `wiz.fw_title` | Frameworks in the report | Rahmenwerke im Bericht |
| `wiz.pack_title` | Findings pack for an auditor | Befundpaket für Prüfer |
<!-- labels:end -->
