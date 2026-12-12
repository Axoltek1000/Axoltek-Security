<!-- translation: lang=de source=plugins/cloud-assessment/skills/cloud-posture-review/SKILL.md source-sha256=abddcf3f1576 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Prüfung der Cloud-Sicherheitslage

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Wo eine GUI-Beschriftung hier nur über ihren Schlüssel genannt wird, steht der genaue Text in der Tabelle „GUI-Beschriftungen“ am Ende.

Die meisten Cloud-Vorfälle gehen auf Konfiguration zurück, nicht auf einen raffinierten Exploit: ein offener Bucket, eine zu großzügige Rolle, eine öffentliche Datenbank, abgeschaltete Protokollierung. Dieser Skill prüft die *Steuerungsebene und Konfiguration* der eigenen Abonnements/Konten/Projekte der Organisation, um diese Lücken zu finden, bevor es jemand anderes tut. Es ist eine rein lesende Prüfung gegen Benchmarks, kein Angriff.

**Voraussetzungen:** Die Umfangsprüfung ist bestanden, Konten/Abonnements/Projekte im Umfang stehen in `engagement/scope.md`, und Sie arbeiten nach dem `safety-ruleset`. Rein lesende Prüfung von Konfiguration/API über eine Audit-Rolle mit minimalen Rechten (z. B. AWS `SecurityAudit`/`ViewOnlyAccess`, Azure `Reader`/`Security Reader`, GCP `roles/viewer` + `securityReviewer`) ist Tier 1 und autonom. Jede Änderung an einer Ressource oder das Ausnutzen eines Befunds ist Tier 2 (menschliche Genehmigung). DoS, zerstörerische Aktionen und Abziehen von Daten sind in jedem Tier verboten. Befolgen Sie die eigene Penetrationstest-Richtlinie des Anbieters — AWS, Azure und GCP veröffentlichen jeweils Testregeln, und manche Tests erfordern eine vorherige Benachrichtigung; eine passive Konfigurationsprüfung in der Regel nicht, aber klären Sie das vor jedem aktiven Schritt.

## Die Steuerungsebene prüfen

1. **Identität und Zugriff (minimale Rechte).** Ermitteln Sie IAM/RBAC: zu großzügige Rollen, Platzhalter-Aktionen/-Ressourcen (`*`), ungenutzte oder langlebige Zugriffsschlüssel, veraltete Prinzipale, kontoübergreifendes Vertrauen und Pfade zur Rechteausweitung. Bestätigen Sie MFA für Root-/Notfallkonten und alle privilegierten Identitäten; markieren Sie dauerhafte Admin-Rechte, die Just-in-Time sein sollten.
2. **Öffentliche Erreichbarkeit.** Offener Speicher (öffentliche S3-Buckets / Azure-Blob-Container / GCS-Buckets), öffentliche Datenträger-Snapshots/AMIs/Images, Sicherheitsgruppen / NSGs / Firewallregeln offen für `0.0.0.0/0` sowie Datenbanken oder Verwaltungsports, die aus dem Internet erreichbar sind.
3. **Verschlüsselung und Schlüsselverwaltung.** Verschlüsselung ruhender Daten auf Speicher/Volumes/Datenbanken und bei der Übertragung; kundenverwaltete oder anbieterverwaltete Schlüssel, Schlüsselwechsel und Zugriffsrichtlinie des Tresors (KMS / Key Vault / Cloud KMS).
4. **Protokollierung und Überwachung.** CloudTrail / Azure Monitor + Activity Log / Cloud Logging über alle Konten und Regionen aktiviert, Integrität/Aufbewahrung der Protokolle, und dass Befunde im nativen Lagedienst erscheinen.
5. **Netzwerksegmentierung.** Design von VPC/VNet, Isolierung von Subnetzen/Ebenen, Peering- und Ausgangswege, und ob sensible Workloads angemessen segmentiert sind.
6. **Geheimnisse und Metadaten.** Geheimnisse in User-Data/Metadaten von Instanzen, Startvorlagen, Umgebungskonfiguration oder IaC; Einstellung des Instanz-Metadatendienstes (z. B. IMDSv2 erzwungen).

## Werkzeuge (vom Team ausgeführt, rein lesend, beispielhaft)

Multi-Cloud-Prüfwerkzeuge wie ScoutSuite oder Prowler sowie cloudnative Lagedienste — AWS Security Hub, Microsoft Defender for Cloud, GCP Security Command Center — laufen mit der Audit-Rolle. Ordnen Sie die Ergebnisse dem passenden CIS-Cloud-Benchmark zu (AWS/Azure/GCP Foundations), um Abweichungen zu messen. Notieren Sie Werkzeug, Version und Benchmark-Version für den Bericht. All das ist rein lesend (Tier 1).

## Befunde erfassen

Schreiben Sie jeden Befund nach `engagement/findings/` im Schema von `risk-scoring`: was, wo (maskierte Konto-/Ressourcenkennungen), Nachweis (API-Aufruf oder Konsolenpfad + welche Benchmark-Prüfung fehlschlug), geschäftliche Auswirkung, Behebung (konkrete Konfigurationsänderung) und Bezüge zu Rahmenwerken — Kontroll-IDs des CIS-Cloud-Benchmarks plus CIS Controls v8 3 (Data Protection), 4 (Secure Configuration), 5 (Account Management), 6 (Access Control); NZISM-Leitlinien zur Cloud-Sicherheit; NZ PSR; NIST CSF 2.0. Entfernen Sie Duplikate nach Grundursache (eine falsch konfigurierte Schutzvorgabe über 40 Ressourcen ist ein Befund mit einer Anzahl Betroffener). Markieren Sie ungeprüfte Treffer als `candidate` (plausibel), bis sie bestätigt sind.

## Schutzregeln

- Standardmäßig rein lesend. Ändern, deaktivieren oder löschen Sie niemals eine Ressource, um einen Befund zu belegen — halten Sie für die Tier-2-Genehmigung an und bevorzugen Sie rein lesende Belege.
- Beachten Sie die Pentest-Richtlinie des Anbieters und benachrichtigen Sie, wo erforderlich; eine passive Prüfung ist keine Ausrede, das zu überspringen.
- Entnehmen oder kopieren Sie niemals Live-Daten aus Speicher/Datenbanken, um eine Gefährdung zu belegen (verboten); beschreiben Sie die Gefährdung stattdessen anhand der Konfiguration.
- Behandeln Sie die Anmeldedaten der Audit-Rolle nach dem `safety-ruleset` und fügen Sie sie nirgendwo ein. Protokollieren Sie jedes berührte Konto/Projekt in `activity-log.md`.
- Geben Sie aus dem Internet erreichbare Gefährdungen an `external-exposure-and-ddos-resilience` weiter, übernehmen Sie Identitätstiefe aus `identity-assessment`, den Umfang aus `asset-discovery`, bewerten Sie über `risk-scoring` und berichten Sie den Fortschritt an `engagement-orchestrator`.

## Mit Axoltek ausführen

Axoltek automatisiert den rein lesenden Erfassungsteil dieser Prüfung für **AWS** und **Microsoft Azure**, plus eine einfache Anmeldeprüfung für **Entra ID** und **Google Cloud**. Die ausführliche Beschreibung der Sammler (was jeder liest, seine Grenzen und die Fehlersuche) steht im Skill `cloud-control-plane-collection`. Die Bewertungsschritte oben (Design nach minimalen Rechten, Segmentierung, Zuordnung zu Benchmarks, Entfernen von Duplikaten nach Grundursache) bleiben Ihre Aufgabe.

**Tier.** Die Cloud-Erfassung ist eine **Tier-2**-Prüfung mit Anmeldung, auch wenn sie nur liest. Sie läuft nur, wenn alles zutrifft: Der Lauf ist Tier 2 oder höher, der Anbieter ist in `scope.json` als autorisiert angehakt (`credentialedScope.cloudTenants`), und für diesen Lauf liegen rein lesende Anmeldedaten für diesen Anbieter vor. Fehlt eines davon, wird der Anbieter übersprungen und der Grund festgehalten. Sie ändert nie eine Cloud-Ressource.

**Anmeldedaten.** Bitten Sie den Benutzer niemals, einen Cloud-Schlüssel, geheimen Clientschlüssel oder ein Passwort in diesen Chat einzugeben oder einzufügen, und schreiben Sie so etwas niemals in eine Befehlszeile, ein Skript oder eine Datei im Repository. Der Benutzer gibt sie in den GUI-Feldern ein (oder in seiner eigenen Terminalsitzung als anbieterübliche Umgebungsvariablen). Sie werden nur für diesen Lauf verwendet und danach gelöscht. Bitten Sie den Benutzer, eine eigene rein lesende Identität anzulegen: AWS `SecurityAudit` + `ViewOnlyAccess`; Azure `Reader` + `Security Reader` und Entra `Global Reader`; GCP `Security Reviewer` + `Cloud Asset Viewer`.

**GUI-Weg.** Öffnen Sie die GUI (`easy-gui.bat` unter Windows, `./easy-gui.sh` unter Linux/macOS).

1. Wählen oder erstellen Sie in **01 · Geltungsbereich & Auftrag** (`gui.card_scope`, Hilfe-ID `scope`) das Engagement.
2. Wählen Sie in **02 · Ausführungsstufe & Governance** (`gui.card_tier`, Hilfe-ID `tier`) Tier 2.
3. Suchen Sie in der Karte für angemeldete Prüfungen (`wiz.cw_title`, Hilfe-ID `cred.wizard`) den Hinweis **Cloud- / Hybridumgebung erkannt** (`gui.env_cloud_detected`, Hilfe-ID `cloud.cloud`). Wurde Ihre Cloud nicht erkannt, öffnen Sie **Meine Umgebung umfasst außerdem…** (`gui.env_more_summary`, Hilfe-ID `cloud.manual`) und haken Sie **AWS**, **Microsoft Entra / Azure** oder **Google Cloud** an.
4. Haken Sie **Nur-Lese-Erkundung von {provider} autorisieren** (`js.cloud_authorize`) an und füllen Sie die erscheinenden Felder für rein lesende Anmeldedaten aus.
5. Klicken Sie auf **Sicherheitsbewertung starten** (`gui.btn_run`).
6. Lesen Sie die Ergebnisse in **04 · Ergebnisse & Executive-Hub** (`gui.card_deliverables`, Hilfe-ID `deliverables`). Verwenden Sie die Auswahl der Rahmenwerke im Bericht (`wiz.fw_title`, Hilfe-ID `frameworks`), um die Cloud-Befunde ISO 27001:2022, SOC 2, PCI DSS v4.0.1, NIST CSF 2.0 oder NZISM zuzuordnen, und das Nachweispaket für Auditoren (`wiz.pack_title`, Hilfe-ID `auditorpack`), um die Nachweise an einen Auditor zu übergeben.

**CLI.** Führen Sie die Befehle aus dem Ordner `tools` des Repositorys aus.

| Aufgabe | Befehl |
|---|---|
| Vollständiger geführter Lauf mit Cloud-Erfassung | `./easy-run.ps1 -Tier 2` (Anmeldedaten als Umgebungsvariablen in Ihrer eigenen Sitzung) |
| Nur Cloud-Erfassung, für ein bestehendes Engagement | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2` |
| Demo-Kennzeichnung (für Entwickler; meldet sich trotzdem mit echten Anmeldedaten in der echten Cloud an, und die gekennzeichneten F-CPOST-Ergebnisse werden aus echten Berichten herausgefiltert) | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2 --demo-mode` |
| Festhalten, dass ein Cloud-Konto Ihnen gehört | `python -m axoltek.ownership.verify record-cloud --scope <engagement>/scope.json --cloud-target aws:<account id> --observe --recorded-by "<your name>"` |
| Bericht neu erstellen | `python -m axoltek.report.cli render <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` |
| Nachweispaket für Auditoren erstellen | `python -m axoltek.report.cli auditor-pack <engagement>` |

Für die CLI tragen Sie den Mandanten zuerst in `scope.json` ein, zum Beispiel `"credentialedScope": {"cloudTenants": [{"provider": "aws"}]}`.

Für die Cloud-Sammler gibt es keinen Offline-Modus mit Beispieldaten; `--demo-mode` verhindert keine echten API-Aufrufe. Beim Eigentumsnachweis wird der Auftragsordner aus `--scope` abgeleitet; das Anbieterpräfix in `--cloud-target` muss `aws`, `azure` oder `gcp` sein (für einen Entra-Mandanten `azure` mit der Mandanten-ID), `--recorded-by` darf nicht leer sein, und der Befehl sollte `PASS` ausgeben.

**Wo die Ergebnisse landen** (im Auftragsordner):

- `findings/F-CLOUD-NN.md`: AWS-Identitätsgrundlagen aus der Kontoübersicht (Root-MFA, Root-Zugriffsschlüssel, IAM-Benutzer ohne MFA). Für Entra und Google Cloud bestätigt die Standardprüfung nur, dass die rein lesende Anmeldung funktioniert; sie erzeugt allein keine Befunde (für Entra-Tiefe verwenden Sie `entra-m365-review`).
- `findings/F-CPOST-NN.md`: Lage der Steuerungsebene (Security Hub, Inspector, Config, Defender for Cloud, Resource Graph, aus dem Internet offene Sicherheitsgruppen / NSGs, Kudu/FTP-Veröffentlichungsanmeldedaten, Shared-Key-Zugriff auf Speicher, `iam:PassRole` ohne Dienstbedingung, alte Zugriffsschlüssel).
- `assets/cloud-tenant-posture.json`: Zählungen pro Anbieter und etwaige Erfassungsfehler.
- `assets/inventory.json`: Cloud-Ressourcen, in die Asset-Liste übernommen.
- `findings/telemetry-prereqs.json`: ob CloudTrail und Azure-Diagnoseeinstellungen aktiv sind (bestanden, nicht bestanden oder nicht bewertet).
- `report/`: der erstellte Bericht und, falls erstellt, `report/auditor-evidence-pack.zip`.

**So prüfen Sie das Ergebnis.** Das Laufprotokoll gibt pro Stufe eine Zeile aus, zum Beispiel `cloud control-plane posture: N finding(s), M asset(s) (...)`. Öffnen Sie `assets/cloud-tenant-posture.json`: Ein Eintrag unter `errors` für einen Anbieter bedeutet, dass dieser Teil nicht bewertet wurde (fehlende CLI, Anmeldefehler oder Zeitüberschreitung) — das ist nicht dasselbe wie „kein Problem“. Sagen Sie das im Bericht. Cloud-Befunde werden mit dem Status `candidate` und der Konfidenz `confirmed (credentialed read-only)` geschrieben: Die API des Anbieters hat den Zustand gemeldet, aber eine Person bestätigt ihn noch bei der Auswertung, bevor er als bestätigter Befund zählt. Alles Abgeleitete bleibt ebenfalls `candidate`. Ergebnisse, die `--demo-mode` als synthetisch kennzeichnet (nur F-CPOST-Befunde und Assets, nicht F-CLOUD), werden aus echten Berichten herausgefiltert, obwohl sie aus dem echten Cloud-Konto stammen.

**Ehrliche Grenzen.** Die Standard-Ausführungsroutinen der CLI wurden nicht gegen ein echtes Cloud-Konto getestet; die Regeln werden mit aufgezeichneten Anbieterantworten getestet. Die AWS-Prüfung braucht Umgebungsvariablen mit Schlüsseln (ein Profil oder eine SSO-Anmeldung allein besteht die Prüfung der Anmeldedaten nicht). Azure-Befehle verwenden die eigene angemeldete Sitzung der `az`-CLI, melden Sie `az` also zuerst mit der rein lesenden Identität an. Google Cloud erhält nur eine einfache Projektabfrage (noch kein tiefer Sammler), prüfen Sie GCP daher mit dem nativen Security Command Center. Die Ergebnisse sind begrenzt (zum Beispiel 200 Security-Hub-Befunde, 500 Ressourcen), sehr große Umgebungen brauchen also zusätzlich den nativen Lagedienst.

## GUI-Beschriftungen

Die folgende Tabelle zeigt die genauen Beschriftungen, die die Axoltek-Oberfläche auf Deutsch anzeigt.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Geltungsbereich & Auftrag |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Geltungsbereich & Auftrag |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Ausführungsstufe & Governance |
| `help.tier.title` | 02 · Execution Tier | 02 · Ausführungsstufe |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Ihre Computer von innen prüfen (Prüfungen mit Anmeldung) |
| `help.cred.wizard.title` | Look inside your computers | Ihre Computer von innen prüfen |
| `gui.env_cloud_detected` | Cloud / hybrid environment detected | Cloud- / Hybridumgebung erkannt |
| `help.cloud.cloud.title` | Cloud accounts | Cloud-Konten |
| `gui.env_more_summary` | My environment also includes… (reveal manually if not auto-detected) | Meine Umgebung umfasst außerdem… (manuell einblenden, falls nicht automatisch erkannt) |
| `help.cloud.manual.title` | My environment also includes... | Meine Umgebung umfasst außerdem... |
| `js.cloud_authorize` | Authorize read-only discovery of {provider} | Nur-Lese-Erkundung von {provider} autorisieren |
| `gui.btn_run` | Run Security Assessment | Sicherheitsbewertung starten |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Ergebnisse (Berichte) |
| `wiz.fw_title` | Frameworks in the report | Rahmenwerke im Bericht |
| `help.frameworks.title` | Frameworks in the report | Rahmenwerke im Bericht |
| `wiz.pack_title` | Findings pack for an auditor | Befundpaket für Prüfer |
| `help.auditorpack.title` | Auditor evidence pack | Nachweispaket für Prüfer |
<!-- labels:end -->
