<!-- translation: lang=de source=plugins/identity-assessment/skills/active-directory-review/SKILL.md source-sha256=453035bd4400 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Active-Directory-Prüfung

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Wo eine GUI-Beschriftung hier nur über ihren Schlüssel genannt wird, steht der genaue Text in der Tabelle „GUI-Beschriftungen“ am Ende.

Active Directory ist das Kronjuwel: Es authentifiziert Benutzer und vergibt die Rechte, denen alles andere vertraut. Ein einziges überprivilegiertes Konto oder eine falsch konfigurierte ACL kann einem Angreifer die ganze Domäne in die Hand geben. Diese Prüfung findet solche Pfade aus Verteidigersicht und verbindet jeden mit der Behebung, bevor jemand mit feindlicher Absicht sie zuerst findet.

**Voraussetzungen:** Die Umfangsprüfung ist bestanden, die Zieldomänen/-gesamtstrukturen stehen in `engagement/scope.md`, und Sie arbeiten nach dem `safety-ruleset`. Rein lesende Aufzählung mit einem Konto mit minimalen Rechten ist Tier 1 (autonom). Jeder Test von Anmeldedaten, jedes Password Spraying und jede tatsächliche Prüfung einer Rechteausweitung ist Tier 2 (ausdrückliche menschliche Genehmigung, ohne Kontosperren auszulösen, rein lesende Belege bevorzugt). Zerstörerische Aktionen, DoS oder Abziehen von Daten sind in jedem Tier verboten. Stimmen Sie sich für den Kontext auf Host-Ebene mit `internal-network-pentest` ab.

## Hygiene privilegierter Gruppen und Admin-Ebenen

- Ermitteln Sie die Mitglieder von Domain Admins, Enterprise Admins, Schema Admins, Administrators und Account/Backup Operators. Markieren Sie überzählige, ruhende und persönliche Konten, denen Rechte entzogen werden könnten. Behebung: Tier-0-Gruppen nahezu leer halten und Just-in-Time nutzen.
- Verfolgen Sie verschachtelte Gruppen — eine harmlos wirkende Gruppe, die in Domain Admins verschachtelt ist, ist ein versteckter Pfad.
- Prüfen Sie die Admin-Ebenen: Tier-0-Admins (Kontrolle über Domäne/DC) müssen eigene Konten und eine **saubere Quelle** (Privileged Access Workstations) verwenden und dürfen sich nie an Tier-1/2-Hosts anmelden, auf denen Anmeldedaten abgegriffen werden können. Behebung: Anmeldebeschränkungen und Authentication Policy Silos erzwingen.

## Konten, Dienstkonten und Kerberos-Gefährdung

- Ermitteln Sie veraltete/ruhende Konten (keine Anmeldung seit über 90 Tagen), deaktivierte, aber privilegierte und verwaiste Konten (kein Eigentümer/ausgeschiedene Person). Behebung: deaktivieren, dann entfernen.
- Prüfen Sie Dienstkonten: Konten mit SPNs sind für Kerberoasting anfällig, Konten mit „Kerberos-Vorauthentifizierung nicht erforderlich“ für AS-REP-Roasting. Das eigentliche Risiko sind schwache oder alte Passwörter auf diesen Konten. Behebung: Group Managed Service Accounts (gMSA), lange zufällige Passwörter, unnötige SPNs und Ausnahmen von der Vorauthentifizierung entfernen.
- Delegierung: Markieren Sie **uneingeschränkte** Delegierung (höchstes Risiko), prüfen Sie eingeschränkte und ressourcenbasierte eingeschränkte Delegierung (RBCD) auf zu weit gefasste Ziele. Behebung: uneingeschränkte Delegierung entfernen; Tier-0-Konten als sensibel/nicht delegierbar kennzeichnen.

## ACLs, GPOs und lokale Administratoren

- Suchen Sie nach gefährlichen Objekt-ACLs (GenericAll/WriteDACL/WriteOwner) auf privilegierten Benutzern, Gruppen und OUs, mit denen ein Konto mit geringen Rechten Berechtigungen umschreiben kann — ein häufiger, unauffälliger Eskalationspfad. Behebung: auf minimale Rechte zurücksetzen, AdminSDHolder prüfen.
- Prüfen Sie die Sicherheit der GPOs: wer verknüpfte GPOs bearbeiten darf und welche GPOs schwache Einstellungen oder Passwörter verteilen. Behebung: Bearbeitungsrechte einschränken, eingebettete Geheimnisse entfernen.
- Bestätigen Sie, dass LAPS (oder Windows LAPS) die lokalen Admin-Passwörter pro Host zufällig setzt und der Lesezugriff eingeschränkt ist. Behebung: LAPS einführen; gemeinsame lokale Admin-Passwörter abschaffen.

Beschreiben Sie Eskalationspfade auf der Ebene von Fehlkonfiguration und Behebung, nicht als einsatzfähige Angriffswerkzeuge. Rein lesende Graph-/Konfigurationswerkzeuge, die das Team mit Autorisierung ausführt, sind beispielhaft: BloodHound/SharpHound für Angriffspfad-Graphen, PingCastle und Purple Knight für bewertete Lageprüfungen. Notieren Sie Werkzeug und Version. Einen Pfad durch tatsächliche Eskalation zu bestätigen ist Tier 2.

## Befunde erfassen

Schreiben Sie jeden Befund nach `engagement/findings/` im Schema von `risk-scoring`: was, wo (maskierte Anzahl von Konten/Hosts), Nachweis (Aufzählungsausgabe oder Werkzeug-ID plus Ihr Vermerk), geschäftliche Auswirkung, Behebung (konkrete Konfigurationsänderung) und Bezüge zu Rahmenwerken (Essential Eight „Restrict administrative privileges“ und „Multi-factor authentication“, CIS Controls 5 & 6, NZISM-Zugriffskontrolle, NZ PSR, NIST CSF 2.0 Protect). Behandeln Sie entdeckte Anmeldedaten nach dem `safety-ruleset`: maskieren, niemals einfügen.

## Mit Axoltek ausführen

Axoltek automatisiert einen Teil dieser Prüfung. Sagen Sie dem Benutzer klar, was abgedeckt ist und was nicht.

**Was automatisch läuft (Tier 1, rein lesend).** Phase 3b jedes vollständigen Laufs (`tools/Invoke-ExpandedDiscovery.ps1`, Modul 2) liest das Verzeichnis über LDAP: ruhende Konten, Passwörter, die nie ablaufen, Konten mit „Kennwort nicht erforderlich“, Benutzerkonten mit SPNs (Kerberoasting-anfällig), uneingeschränkte Delegierung, veraltete Konten mit `adminCount=1`, Computer ohne LAPS, AD-CS-ESC1-Vorlagen, nicht standardmäßige DCSync-Rechte, Tier-0-Konten außerhalb von Protected Users und die Nutzung von gMSA. Es läuft **als der Windows-Benutzer, der am Bewertungs-PC angemeldet ist**, und nur, wenn:

- der Bewertungs-PC Mitglied der Domäne ist, und
- diese Domäne in `engagement/scope.json` unter `identityScope.adDomains` steht (zum Beispiel `"identityScope": { "adDomains": ["corp.example.test"] }`). Die GUI füllt diese Liste derzeit nicht, tragen Sie sie also von Hand in `scope.json` ein. Eine nicht aufgeführte Domäne wird übersprungen, und das Laufprotokoll meldet „not in scope“.

Das Lesen der Registrierung auf Domänencontrollern (LDAP-Signierung, Kanalbindung, NTLM-Überwachung) braucht zusätzlich `identityScope.readDcRegistry: true` in `scope.json`, weil Domänencontroller ohne ausdrückliche Zustimmung nie berührt werden.

**Was Tier 2 braucht.** Das Lesen von Einstellungen auf Mitgliedscomputern (LAPS im Einsatz, Mitglieder der lokalen Administratoren, WDigest, LSA-Schutz, LM/NTLMv1, SMB-Signierung, Druckwarteschlange auf einem DC) ist eine Windows-Prüfung mit Anmeldung über WinRM. Das ist Tier 2: Der Operator schaltet sie in der GUI ein und gibt die Daten des Dienstkontos nur in der GUI ein. **Bitten Sie den Benutzer niemals, ein Passwort, ein Geheimnis oder einen Hash in den Chat einzugeben.** Wenn er damit beginnt, halten Sie ihn auf und verweisen Sie ihn auf das GUI-Feld. Verwenden Sie ein eigenes Dienstkonto mit lokalen Administratorrechten in der OU im Umfang (nicht Domain Admin) und deaktivieren Sie es, wenn der Scan beendet ist.

**GUI-Weg** (`python tools/gui_server.py` oder `easy-gui.bat` / `easy-gui.sh`):

1. Karte `gui.card_scope` („01 · Geltungsbereich & Auftrag“, Hilfe `scope`): Richten Sie den Auftrag ein und autorisieren Sie ihn (`gui.btn_apply_auth`, Hilfe `scope.authorize`).
2. Karte `wiz.cw_title` (angemeldete Prüfungen, Hilfe `cred.wizard`): Haken Sie `wiz.cw_domain_label` (Windows-Domäne, Hilfe `cloud.domain`) an, füllen Sie `wiz.cw_2a_title` (Windows-Computer, Hilfe `cred.windows_depth`) aus und verwenden Sie vor dem vollständigen Lauf den Test an einem Computer.
3. Karte `gui.card_tier` („02 · Ausführungsstufe & Governance“, Hilfe `tier`): Wählen Sie Tier 2 für die Host-Prüfungen mit Anmeldung. Haken Sie unter `gui.legend_t2` (Hilfe `tier.tasks`) `T2-CRED-AUDIT-01` nur an, wenn die genehmigende Person der lokalen Prüfung der Anmeldedaten-Lage zugestimmt hat. Der Tier-3-ITDR-Canary `T3-IAM-CANARY-01` (unter `gui.tier3_heading`, Hilfe `tier.tier3`) ist nur ein Plan: Es wird nichts gesendet; der Operator löst den Canary aus und protokolliert das SIEM-Ergebnis.
4. Klicken Sie auf `gui.btn_run` („Sicherheitsbewertung starten“).
5. Lesen Sie die Ergebnisse in der Karte `gui.card_deliverables` (Hilfe `deliverables`) und in `wiz.cw_res_title` (Ergebnisse der angemeldeten Prüfungen, Hilfe `cred.results`).

**CLI** (aus dem Stammverzeichnis des Repositorys):

```
# Tier 1 run (directory reads happen in Phase 3b)
tools/easy-run.ps1 -Tier 1

# Tier 2 run with the approved local credential-posture task
tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-CRED-AUDIT-01"

# Directory reads on their own (same scope rules)
tools/Invoke-ExpandedDiscovery.ps1 -EngagementDir ./engagement -ScopePath ./engagement/scope.json
```

Die Python-Module laufen aus dem Ordner `tools` (sie sind nicht als Paket installiert), daher liegt der Auftragsordner eine Ebene höher:

```
cd tools

# Re-check the Windows hardening rules against host settings already collected (offline)
python -m axoltek.patch.hardening_rules ../engagement

# Re-render the report with identity-relevant framework views
python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,CIS-Controls-v8,ISO-27001-2022
```

Die Host-Erfassung mit Anmeldung (WinRM) läuft nur über die GUI oder den Runner, weil das Passwort nie auf einer Befehlszeile übergeben werden darf.

**Wo die Ergebnisse landen** (im Auftragsordner):

| Datei | Inhalt |
|---|---|
| `assets/ad-identity-posture.json` | Verzeichnis-Zählungen und maskierte Stichproben; `queryErrors` und `skippedReason` sagen, was nicht bewertet wurde |
| `assets/host-config.json` | Über WinRM gelesene Einstellungen pro Host (Tier 2) |
| `assets/tier23-validation-results.json` | Ergebnisse der Tier-2/3-Aufgaben (`GAP_CONFIRMED`, `CONTROL_VERIFIED`, `NOT_EXECUTED`) |
| `findings/F-*.md` | AD-Befunde (Kerberoasting-Gefährdung, ruhende Konten, nie ablaufende Passwörter, uneingeschränkte Delegierung, ESC1, DCSync, Protected Users, LDAP-Signierung) und `F-HARDEN-*`-Host-Regeln wie `AXH-WIN-009` (LAPS), `AXH-WIN-013` (zusätzliche lokale Admins), `AXH-WIN-014` (WDigest), `AXH-WIN-015` (LSA-Schutz), `AXH-WIN-016` (LM/NTLMv1) |
| `report/posture-report.html` | Der Bericht, mit Lückenansichten pro Rahmenwerk |

**Bestätigt oder potenziell.** Eine direkt aus dem Verzeichnis gelesene Anzahl (zum Beispiel „12 Konten mit uneingeschränkter Delegierung“) ist eine bestätigte Tatsache. „Kerberoasting-anfällig“ bedeutet, dass das Konto offline angegriffen werden *könnte*; Axoltek knackt nichts, behaupten Sie also nicht, ein Passwort sei schwach, es sei denn, ein genehmigter Tier-2-Test hat das gezeigt. Eine `null`-Anzahl oder ein Eintrag in `queryErrors` bedeutet „nicht bewertet“, niemals „sauber“.

**Rahmenwerke und Nachweise.** Wählen Sie die Rahmenwerke in `wiz.fw_title` (Rahmenwerke im Bericht, Hilfe `frameworks`). Um die Ergebnisse an einen Auditor zu übergeben, erstellen Sie das Paket in `wiz.pack_title` (Nachweispaket für Auditoren, Hilfe `auditorpack`) oder führen Sie im Ordner `tools` `python -m axoltek.report.cli auditor-pack ../engagement --frameworks ISO-27001-2022` aus.

**So prüfen Sie das Ergebnis.** Öffnen Sie `assets/ad-identity-posture.json` und bestätigen Sie, dass `domainJoined` `true` ist und `skippedReason` leer ist. Wurde die Domäne übersprungen, korrigieren Sie `identityScope.adDomains` und starten Sie erneut. Jeder Befund nennt seine Nachweisdatei; prüfen Sie stichprobenartig eine Anzahl gegen „Active Directory-Benutzer und -Computer“ oder PingCastle, bevor Sie sie berichten.

## Schutzregeln

- Standardmäßig rein lesende Aufzählung mit einem Konto mit minimalen Rechten; ändern Sie während der Prüfung niemals AD-Objekte, GPOs oder Gruppenmitgliedschaften.
- Kein Password Spraying und kein Test von Anmeldedaten ohne Tier-2-Genehmigung und einen Plan, der keine Kontosperren auslöst (Sperrschwellen beachten; stark drosseln).
- Ziehen Sie niemals die Verzeichnisdatenbank oder Anmeldematerial ab. Protokollieren Sie jede Aktion in `activity-log.md`; eskalieren Sie unsichere Schritte über `engagement-orchestrator`.

## GUI-Beschriftungen

Die folgende Tabelle zeigt die genauen Beschriftungen, die die Axoltek-Oberfläche auf Deutsch anzeigt.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Geltungsbereich & Auftrag |
| `gui.btn_apply_auth` | Apply Authorization | Autorisierung anwenden |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Ihre Computer von innen prüfen (Prüfungen mit Anmeldung) |
| `wiz.cw_domain_label` | Windows domain | Windows-Domäne |
| `wiz.cw_2a_title` | Windows computers | Windows-Computer |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Ausführungsstufe & Governance |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Stufe-2-Aufgaben, die Sie genehmigen (standardmäßig ist keine genehmigt) |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | Stufe-3-Governance mit doppelter Genehmigung & Audit-Nachweis |
| `gui.btn_run` | Run Security Assessment | Sicherheitsbewertung starten |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `wiz.cw_res_title` | Credentialed results | Ergebnisse der Prüfungen mit Anmeldung |
| `wiz.fw_title` | Frameworks in the report | Rahmenwerke im Bericht |
| `wiz.pack_title` | Findings pack for an auditor | Befundpaket für Prüfer |
<!-- labels:end -->
