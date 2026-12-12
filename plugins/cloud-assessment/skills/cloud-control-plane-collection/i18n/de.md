<!-- translation: lang=de source=plugins/cloud-assessment/skills/cloud-control-plane-collection/SKILL.md source-sha256=d420f20f504e status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Erfassung über die Cloud-Steuerungsebene

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

Cloud-Adressen ändern sich ständig und liegen hinter NAT, daher ist das Scannen von Cloud-IP-Bereichen langsam und verfehlt den Großteil des Bildes. Axoltek fragt stattdessen die eigene Verwaltungs-API des Cloud-Anbieters mit einer **rein lesenden** Identität, was konfiguriert ist. Dieser Skill steuert diese Collectors. `cloud-posture-review` ist die umfassendere Methode (worauf zu achten ist und wie es zu bewerten ist); dieser Skill ist der Begleiter dazu: „wie man das Werkzeug ausführt und seine Ausgabe liest“.

**Voraussetzungen:** Geltungsbereich bestanden, die Cloud-Konten oder Abonnements sind in `engagement/scope.md` aufgeführt, und Sie arbeiten nach dem `safety-ruleset`. Die Erfassung ist eine **Tier-2**-Prüfung mit Anmeldung: Sie liest nur, meldet sich aber in der Cloud des Kunden an, daher genehmigt sie ein Mensch. Sie erstellt, ändert oder löscht niemals etwas. Einen Befund auszunutzen oder eine Ressource zu ändern, liegt außerhalb dieses Skills.

## Was die Collectors lesen

Jeder Befehl durchläuft vor der Ausführung eine Positivliste rein lesender Befehle (nur die Verben `get`, `list`, `describe`, `show`, `query`); alles, was wie ein Schreibzugriff aussieht, wird abgelehnt.

| Anbieter | Rein lesende Quellen | Ergebnis |
|---|---|---|
| AWS | `sts get-caller-identity`, aktive Security-Hub-Befunde, aktive Inspector2-Befunde, nicht konforme Config-Regeln, EC2-Instanzen und Sicherheitsgruppen, IAM-Autorisierungsdetails, der neueste IAM-Anmeldedatenbericht (wird vom Werkzeug nie erzeugt), CloudTrail-Trails und Ereignisselektoren | `findings/F-CPOST-NN.md`, Cloud-Assets, Telemetrieprüfungen |
| AWS | `iam get-account-summary` | `findings/F-CLOUD-NN.md` (Root-MFA, Root-Zugriffsschlüssel, IAM-Benutzer ohne MFA) |
| Azure („Microsoft Entra / Azure“ anhaken) | `account show`, Bewertungen von Defender for Cloud, Resource Graph (Ressourcen, NSGs, Web-Apps, Speicherkonten), Diagnoseeinstellungen des Abonnements | `findings/F-CPOST-NN.md`, Cloud-Assets, Telemetrieprüfungen |
| Entra ID, Google Cloud | jeweils ein Anmeldetest | bestätigt nur den Zugriff; aus dem Test allein entstehen keine Befunde |

Auf diese Daten angewendete Regeln der Steuerungsebene:

- Azure App Service mit erlaubten SCM/Kudu- oder FTP-Basic-Veröffentlichungsanmeldedaten.
- Azure Storage, bei dem der Zugriff per gemeinsam genutztem Schlüssel nicht deaktiviert ist.
- AWS-IAM-Richtlinien, die `iam:PassRole` ohne eine `iam:PassedToService`-Bedingung erlauben.
- AWS-Zugriffsschlüssel, die älter als 90 Tage sind, sowie jeder Root-Zugriffsschlüssel.
- Sicherheitsgruppen / NSGs, die auf Verwaltungs- oder Datenbankports (SSH, RDP, SMB, SQL und ähnliche) für `0.0.0.0/0` offen sind; angezeigt sowohl als Befund als auch beim Asset.

Voraussetzungen für Telemetrie (als Prüfungen geschrieben, `pass` / `fail` / `not_assessed`): `D0-AWS-CLOUDTRAIL-MULTIREGION`, `D0-AWS-CLOUDTRAIL-DATA-EVENTS`, `D0-AZ-ACTIVITY-LOG-DIAG` und `D0-ENTRA-DIAG-SETTINGS` (immer `not_assessed`, weil die erlaubten Leseverben sie nicht auslesen können).

## Anmeldedaten: sicherer Umgang

- **Bitten Sie den Benutzer niemals, einen Schlüssel, ein Client-Geheimnis oder ein Passwort in diesen Chat zu tippen oder einzufügen.** Setzen Sie so etwas niemals in eine Befehlszeile, ein Skript, `scope.json` oder eine Datei im Repository. Bietet der Benutzer im Chat eines an, sagen Sie ihm, er soll das nicht tun, und empfehlen Sie, es zu ändern (zu rotieren).
- Fordern Sie eine eigene, rein lesende Identität an: AWS `SecurityAudit` + `ViewOnlyAccess`; Azure `Reader` + `Security Reader`, Entra `Global Reader`; GCP `Security Reviewer` + `Cloud Asset Viewer`. Niemals eine Besitzer- oder Administratoridentität.
- In der GUI werden die Felder für Anmeldedaten zur Laufzeit ausgefüllt, als anbieterübliche Umgebungsvariablen an den Lauf übergeben, nie gespeichert und am Ende des Laufs geleert.
- `scope.json` speichert nur, *welche* Anbieter autorisiert sind (`credentialedScope.cloudTenants`), niemals ein Geheimnis.

## Mit Axoltek ausführen

**GUI-Weg.** Öffnen Sie die GUI (`easy-gui.bat` unter Windows, `./easy-gui.sh` unter Linux/macOS).

1. **01 · Geltungsbereich & Auftrag** (`gui.card_scope`, Hilfe-ID `scope`): Wählen Sie den Auftrag.
2. **02 · Ausführungsstufe & Governance** (`gui.card_tier`, Hilfe-ID `tier`): Wählen Sie Tier 2. Unterhalb von Tier 2 überspringen sich die Collectors selbst.
3. **Ihre Computer von innen prüfen (Prüfungen mit Anmeldung)** (`wiz.cw_title`, Hilfe-ID `cred.wizard`): Der Bereich **Cloud- / Hybridumgebung erkannt** (`gui.env_cloud_detected`, Hilfe-ID `cloud.cloud`) listet erkannte Clouds auf. Fehlt Ihre, öffnen Sie **Meine Umgebung umfasst außerdem…** (`gui.env_more_summary`, Hilfe-ID `cloud.manual`) und haken Sie **AWS**, **Microsoft Entra / Azure** oder **Google Cloud** an.
4. Haken Sie **Nur-Lese-Erkundung von {provider} autorisieren** (`js.cloud_authorize`) an. Damit wird die Autorisierung in `scope.json` festgehalten. Füllen Sie die erscheinenden Felder für die rein lesenden Anmeldedaten aus (AWS-Schlüssel-ID, Geheimnis und optional Region; Azure-Client-ID, Mandanten-ID und Geheimnis; oder den Pfad zu einer GCP-Dienstkonto-Schlüsseldatei).
5. Drücken Sie **Sicherheitsbewertung starten** (`gui.btn_run`).
6. Prüfen Sie die Ergebnisse in **04 · Ergebnisse & Executive-Hub** (`gui.card_deliverables`, Hilfe-ID `deliverables`); ordnen Sie Befunde mit **Rahmenwerke im Bericht** (`wiz.fw_title`, Hilfe-ID `frameworks`) zu und übergeben Sie Nachweise mit **Nachweispaket für Prüfer** (`wiz.pack_title`, Hilfe-ID `auditorpack`).

**CLI.** Aus dem Ordner `tools` ausführen. Fügen Sie zuerst die Autorisierung zu `scope.json` hinzu, zum Beispiel `"credentialedScope": {"cloudTenants": [{"provider": "aws"}]}` (Anbieter: `aws`; `azure` oder `entra`, die beide den Azure-Defender-/Resource-Graph-Collector ausführen, wobei `entra` zusätzlich den Entra-Anmeldetest ausführt; `gcp`. Das GUI-Häkchen „Microsoft Entra / Azure“ schreibt `entra`). Setzen Sie die anbieterüblichen Umgebungsvariablen in Ihrer eigenen Terminalsitzung (nicht in einer Datei und nicht im Chat). Melden Sie für Azure außerdem die `az`-CLI mit der rein lesenden Identität an, weil die Azure-Befehle die eigene Sitzung der CLI verwenden.

| Aufgabe | Befehl |
|---|---|
| Vollständiger geführter Lauf | `./easy-run.ps1 -Tier 2` |
| Nur Collectors, bestehender Auftrag | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2` |
| Demo-Kennzeichnung (für Entwickler; meldet sich trotzdem mit echten Anmeldedaten in der echten Cloud an, und die gekennzeichneten F-CPOST-Ergebnisse werden aus echten Berichten herausgefiltert) | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2 --demo-mode` |
| Festhalten, dass das Cloud-Konto Ihnen gehört | `python -m axoltek.ownership.verify record-cloud --scope <engagement>/scope.json --cloud-target aws:<account id> --observe --recorded-by "<your name>"` |
| Bericht neu erstellen | `python -m axoltek.report.cli render <engagement>` |
| Hinweise auf vergessene Portale aus einem gespeicherten Certificate-Transparency-Export (offline; nur verifizierte Domains) | `python -m axoltek.cloud.ct_portals <engagement> --ct-export <file>` |

Für die Cloud-Collectors gibt es keinen Offline-Modus mit Beispieldaten; `--demo-mode` stoppt keine echten API-Aufrufe. Für den Eigentumsnachweis wird der Auftragsordner aus `--scope` übernommen; das Anbieterpräfix in `--cloud-target` muss `aws`, `azure` oder `gcp` sein (verwenden Sie `azure` mit der Mandanten-ID für einen Entra-Mandanten), `--recorded-by` darf nicht leer sein, und der Befehl sollte `PASS` ausgeben.

Der Runner ruft dasselbe Modul in seiner Korrelationsphase auf, nur bei einem echten Lauf ab Tier 2 und nur, wenn eine Umgebungsvariable mit Cloud-Anmeldedaten vorhanden ist.

**Wo die Ergebnisse landen** (im Auftragsordner):

- `findings/F-CLOUD-NN.md` und `findings/F-CPOST-NN.md`: Befunde im Berichtsschema, mit maskierten Konto- und Ressourcenkennungen.
- `assets/cloud-tenant-posture.json`: pro Anbieter das Konto (maskiert), Zählwerte und `errors`.
- `assets/inventory.json`: Cloud-Ressourcen, in die Asset-Liste eingefügt.
- `findings/telemetry-prereqs.json`: die D-0-Telemetrieprüfungen, zusammengeführt mit den Host-Prüfungen, die andere Phasen schreiben (jeder Erzeuger ersetzt nur seine eigenen Prüf-IDs).
- `assets/cloud-posture.json`: eine separate, ältere Tier-1-Prüfung, die nur Cloud-CLI-Sitzungen betrachtet, die auf diesem Computer bereits angemeldet sind, für IDs aus `cloudScope` in `scope.json`. Verwechseln Sie die beiden nicht.

**So prüfen Sie das Ergebnis.**

1. Der Lauf gibt `cloud IAM posture: ...` und `cloud control-plane posture: N finding(s), M asset(s) (...)` aus. Ein Hinweis wie `needs Tier 2+; skipped`, `no authorized AWS/Azure tenants in scope; skipped` oder `skipped (no creds)` sagt Ihnen genau, welche Voraussetzung nicht erfüllt war.
2. Öffnen Sie `assets/cloud-tenant-posture.json`. Jeder `errors`-Eintrag (CLI nicht installiert, Anmeldung fehlgeschlagen, Zeitüberschreitung, nicht lesbare Ausgabe) bedeutet, dass diese Quelle **nicht bewertet** wurde. Melden Sie das als Abdeckungslücke, niemals als „keine Befunde“.
3. Cloud-Befunde werden mit dem Status `candidate` und der Sicherheit `confirmed (credentialed read-only)` geschrieben: Die API des Anbieters hat den Zustand gemeldet, aber ein Mensch bestätigt ihn noch in der Triage, bevor er als bestätigter Befund zählt. Alles, was Sie über die Daten hinaus ableiten, bleibt ebenfalls `candidate`, bis ein Mensch es bestätigt.
4. Mit `synthetic` gekennzeichnete Befunde oder Assets stammen aus `--demo-mode` und dürfen niemals in einem echten Bericht erscheinen. Beachten Sie, dass `--demo-mode` nur die F-CPOST-Befunde, -Assets und -Telemetrieprüfungen kennzeichnet; F-CLOUD-Befunde werden von `--demo-mode` nicht gekennzeichnet, und jeder Lauf (Demo oder nicht) fragt das echte Cloud-Konto ab.

## Portal-Erkennung über Certificate Transparency (gesperrter Platzhalter)

`axoltek.cloud.ct_portals` wandelt Einträge aus Certificate Transparency in eine Liste von Hinweisen auf vergessene Portale um. Es kontaktiert selbst nie ein CT-Log: Es hat keinen Netzwerk-Client und keine GUI-Schaltfläche. Führen Sie es mit `python -m axoltek.cloud.ct_portals <engagement> --ct-export <file>` aus; die Datei ist eine JSON-Liste von CT-Einträgen, die Sie vorher gespeichert haben (zum Beispiel ein von Hand gespeicherter Export einer CT-Suchwebsite), jeweils mit `hostname`, `common_name`, `name_value` und optional `first_seen` und `issuer`. Es funktioniert nur für Domains mit gültigem Eigentumsnachweis (jünger als 30 Tage, erstellt mit dem aktuellen Auftrags-Token), verwirft jeden Hostnamen außerhalb der verifizierten Domain und schreibt `assets/ct-portal-candidates.json` mit dem Status `assessed` oder `not_assessed`. Ohne `--ct-export` oder ohne Nachweis ist jede Domain `not_assessed`. Kandidaten sind Hinweise, die ein Mensch prüft und bewusst in den Geltungsbereich aufnimmt; nichts scannt sie. Den Export selbst beschaffen Sie über die manuelle CT-Erkennung, wie in `external-exposure-and-ddos-resilience` beschrieben.

## Ehrliche Grenzen

- Die standardmäßigen CLI-Ausführungskomponenten wurden nicht gegen ein echtes Cloud-Konto validiert. Die Regeln sind mit aufgezeichneten Anbieterantworten per Unit-Test geprüft.
- AWS braucht Umgebungsvariablen mit Schlüsseln; ein Profil oder eine SSO-Anmeldung allein besteht die Anmeldedaten-Prüfung nicht.
- Google Cloud und Entra erhalten nur einen Anmeldetest. Nutzen Sie für die Tiefe die nativen Dienste zur Sicherheitslage (Security Command Center, Entra ID Protection) und `entra-m365-review`.
- Die Ergebnisse sind begrenzt (200 Security-Hub-Befunde, 100 Inspector-Befunde, 500 Ressourcen, 40 Web-Apps, 10 Trails). Große Umgebungen brauchen zusätzlich die native Konsole.

## Leitplanken

- Immer rein lesend. Schlagen Sie niemals einen schreibenden Befehl vor, um einen Befund zu „beweisen“.
- Anmeldedaten nur über die GUI-Felder oder die eigene Terminalsitzung des Benutzers, niemals über diesen Chat; protokollieren Sie die berührten Konten in `activity-log.md`.
- Beachten Sie die Penetrationstest-Richtlinie jedes Anbieters.
- Geben Sie aus dem Internet offene Regeln an `external-exposure-and-ddos-resilience` weiter, die Identitätstiefe an `entra-m365-review` und `non-human-identity-and-oauth-review`, bewerten Sie mit `risk-scoring` und melden Sie den Fortschritt an `engagement-orchestrator`.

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
