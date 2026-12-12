<!-- translation: lang=de source=plugins/identity-assessment/skills/entra-m365-review/SKILL.md source-sha256=e196fae17374 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Prüfung von Entra ID / Microsoft 365

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Wo eine GUI-Beschriftung hier nur über ihren Schlüssel genannt wird, steht der genaue Text in der Tabelle „GUI-Beschriftungen“ am Ende.

Die Cloud-Identität ist das Kronjuwel eines modernen Mandanten: Entra ID vermittelt den Zugriff auf Postfächer, Dateien und jede SaaS-Anwendung hinter Single Sign-on. Ein einziger dauerhafter Global Admin, ein ungeschützter Legacy-Authentifizierungsweg oder eine unzulässige OAuth-Zustimmung kann den Mandanten unbemerkt übernehmen. Diese Prüfung findet solche Lücken aus Verteidigersicht und verbindet jede mit der Behebung.

**Voraussetzungen:** Die Umfangsprüfung ist bestanden, die Zielmandanten stehen in `engagement/scope.md`, und Sie arbeiten nach dem `safety-ruleset`. Rein lesende Prüfung über Microsoft Graph und Admin-Portale mit einer Leserolle mit minimalen Rechten ist Tier 1 (autonom). Jede Richtlinienänderung, Rollenaktivierung und jeder Test von Anmeldedaten/MFA ist Tier 2 (ausdrückliche menschliche Genehmigung, ohne Kontosperren auszulösen, rein lesende Belege bevorzugt). Zerstörerische Aktionen, DoS oder Abziehen von Daten sind in jedem Tier verboten. Hybride Mandanten wirken mit der lokalen Umgebung zusammen — kombinieren Sie mit `active-directory-review`.

## Privilegierte Rollen und bedingter Zugriff

- Prüfen Sie die Zuweisungen privilegierter Rollen: Zählen Sie die Global Admins (Ziel: eine kleine, namentlich bekannte Gruppe) und prüfen Sie, ob Rollen **dauerhaft** oder über PIM **berechtigt** sind, mit Genehmigung und Aktivierungsgrenzen. Behebung: dauerhafte Admin-Rechte auf berechtigt/JIT umstellen, MFA bei der Aktivierung verlangen, zwei bis vier Global Admins beibehalten.
- Bewerten Sie die Abdeckung durch bedingten Zugriff (Conditional Access) auf Lücken: MFA überall erforderlich (nicht nur für einige Apps), Legacy-Authentifizierung blockiert, Anforderungen an Gerätekonformität bzw. verwaltete Geräte, risikobasierte Anmelderichtlinien und keine versehentlichen Ausnahmen für „alle Benutzer“. Behebung: Richtlinien im reinen Berichtsmodus oder ohne Zuweisung schließen; prüfen, dass es keine Abdeckungslücken gibt.
- Bestätigen Sie Sicherheitsstandards oder eigenen bedingten Zugriff — ein Mandant ohne beides ist gefährdet. Behebung: Ohne eigenen bedingten Zugriff die Sicherheitsstandards aktivieren.

## Authentifizierungsmethoden, Notfallzugang und Legacy-Authentifizierung

- Prüfen Sie die registrierten MFA- und passwortlosen Methoden; drängen Sie auf phishing-resistente Methoden (FIDO2/Passkeys, Windows Hello, zertifikatsbasiert) und weg von SMS/Anruf. Behebung: Die Richtlinie für Authentifizierungsmethoden so einstellen, dass phishing-resistente Faktoren bevorzugt werden.
- Prüfen Sie, dass Notfallzugriffskonten („Break Glass“) existieren, von bedingtem Zugriff ausgenommen sind, der sie aussperren könnte, lange eindeutige Anmeldedaten verwenden und überwacht werden. Behebung: zwei reine Cloud-Notfallkonten, Alarm bei ihrer Nutzung.
- Erkennen Sie Legacy-Authentifizierungsprotokolle (IMAP/POP/SMTP AUTH, ältere Office-Versionen). Sie umgehen MFA. Behebung: Legacy-Authentifizierung per bedingtem Zugriff blockieren und die Protokolle deaktivieren.

## Gäste, Apps, Zustimmung und hybride Synchronisierung

- Prüfen Sie Gast-/externen Zugriff (B2B) und mandantenübergreifende Einstellungen — zu weit gefasste Rechte zum Einladen von Gästen und veraltete Gäste. Behebung: einschränken, wer einladen darf, Einstellungen für externe Zusammenarbeit prüfen, veraltete Gäste ablaufen lassen.
- Prüfen Sie App-Registrierungen und Dienstprinzipale sowie OAuth-Zustimmungen auf das Risiko unzulässiger Zustimmung (überberechtigte oder nicht verifizierte Apps mit delegierten oder Anwendungsberechtigungen). Behebung: Administratorzustimmung für riskante Berechtigungsbereiche verlangen, Benutzerzustimmung einschränken.
- Prüfen Sie die Gefährdung über Entra Connect / Cloud Sync: Der Synchronisierungsserver ist ein Tier-0-Asset; prüfen Sie Kennwort-Hash-Synchronisierung oder Passthrough-Authentifizierung, und dass ein lokaler Admin nicht in die Cloud wechseln kann. Behebung: den Synchronisierungshost härten und als Tier 0 schützen.

Beispielhafte rein lesende Werkzeuge, die das Team mit Autorisierung ausführt: Microsoft Secure Score, Maester, ScubaGear (CISA-SCuBA-Baselines) und rein lesende Graph-Abfragen. Notieren Sie Werkzeug und Version. Eine Rolle tatsächlich zu aktivieren oder Anmeldedaten zu testen ist Tier 2.

## Befunde erfassen

Schreiben Sie jeden Befund nach `engagement/findings/` im Schema von `risk-scoring`: was, wo (maskierte Konto-/App-Kennungen), Nachweis (Portal-/Graph-Ausgabe oder Werkzeug-ID plus Ihr Vermerk), geschäftliche Auswirkung, Behebung (konkrete Einstellung) und Bezüge zu Rahmenwerken (Essential Eight „Multi-factor authentication“ und „Restrict administrative privileges“, CIS Controls 5 & 6, NZISM, NZ PSR, NIST CSF 2.0 Protect/Detect). Neuseeländische Behörden sollten sich zusätzlich an den einschlägigen Härtungs-Baselines für Microsoft 365 ausrichten. Behandeln Sie entdeckte Anmeldedaten nach dem `safety-ruleset`: maskieren, niemals einfügen.

## Mit Axoltek ausführen

Seien Sie gegenüber dem Benutzer ehrlich zur Abdeckung: **Der größte Teil dieser Prüfung ist derzeit nur Methodik.** Axoltek liest noch keinen bedingten Zugriff, kein PIM, keine Authentifizierungsmethoden, Gäste, OAuth-Zustimmungen, Anmeldungen mit Legacy-Authentifizierung, Notfallkonten oder Einstellungen von Entra Connect. Führen Sie diese Prüfungen von Hand mit den oben genannten rein lesenden Werkzeugen durch und erfassen Sie sie selbst als Befunde.

**Was Axoltek automatisiert (Tier 2, rein lesend).** Der Cloud-Sammler (`axoltek.cloud.cloud_posture`) läuft in Phase 5 eines Tier-2-Laufs, wenn Microsoft Entra / Azure im Umfang des Auftrags autorisiert ist und Leser-Zugangsdaten vorliegen. Er:

- führt eine rein lesende Abfrage aus, um zu bestätigen, dass der Lesezugriff funktioniert, und wendet zwei Einstiegsregeln an (keine Sicherheitsstandards und keine MFA über bedingten Zugriff; mehr als fünf Global Administrators), aber nur, wenn diese Signale verfügbar sind;
- liest Azure-Abonnementressourcen über Resource Graph und Defender for Cloud (zum Beispiel Shared-Key-Zugriff auf Speicher, Basic-Veröffentlichungsanmeldedaten von Web-Apps, offene Admin-Ports);
- verzeichnet „Entra ID sign-in and audit logs exported by a diagnostic setting“ (`D0-ENTRA-DIAG-SETTINGS`) als **nicht bewertet**, weil die rein lesende Positivliste dies nicht lesen kann. Prüfen Sie das im Entra Admin Center.

Der Sammler verwendet die Azure CLI (`az`). Stellen Sie sicher, dass `az` installiert ist und dass der Operator in seinem eigenen Terminal beim autorisierten Mandanten angemeldet ist, nur mit einer Leserolle.

**Anmeldedaten bleiben aus dem Chat heraus.** Der geheime Clientschlüssel der App-Registrierung wird nur in der GUI eingegeben. Er wird für diesen einen Lauf übergeben und nie gespeichert. **Bitten Sie den Benutzer niemals, ein Geheimnis, Passwort oder Token in den Chat einzugeben**, und schreiben Sie so etwas niemals in eine Befehlszeile. Wenn der Benutzer beginnt, eines zu teilen, halten Sie ihn auf und verweisen Sie ihn auf das GUI-Feld.

**GUI-Weg** (`python tools/gui_server.py` oder `easy-gui.bat` / `easy-gui.sh`):

1. Karte `gui.card_scope` („01 · Geltungsbereich & Auftrag“, Hilfe `scope`): Richten Sie den Auftrag ein und autorisieren Sie ihn (`gui.btn_apply_auth`, Hilfe `scope.authorize`).
2. Karte `wiz.cw_title` (angemeldete Prüfungen, Hilfe `cred.wizard`): Erscheint `gui.env_cloud_detected` („Cloud- / Hybridumgebung erkannt“, Hilfe `cloud.cloud`) nicht, öffnen Sie `gui.env_more_summary` (Hilfe `cloud.manual`) und haken Sie `gui.env_opt_entra` („Microsoft Entra / Azure“) an. Haken Sie „Nur-Lese-Erkundung von Microsoft Entra / Azure autorisieren“ an und füllen Sie Azure Client ID, Azure Tenant ID und Azure Client Secret für eine App-Registrierung **nur mit Leserechten** aus.
3. Karte `gui.card_tier` („02 · Ausführungsstufe & Governance“, Hilfe `tier`): Wählen Sie Tier 2.
4. Klicken Sie auf `gui.btn_run` („Sicherheitsbewertung starten“) und lesen Sie die Karte `gui.card_deliverables` (Hilfe `deliverables`).

Führen Sie bei hybriden Mandanten zusätzlich `active-directory-review` aus; der Entra-Connect-Server ist ein Tier-0-Asset.

**CLI** (aus dem Ordner `tools`, weil die Python-Module nicht als Paket installiert sind, der Auftragsordner liegt also eine Ebene höher; läuft nur bei Tier 2+, wenn der Mandant in `scope.json` unter `credentialedScope.cloudTenants` autorisiert ist und Leser-Zugangsdaten in der Prozessumgebung vorhanden sind, die die GUI für einen Lauf setzt):

```
cd tools

python -m axoltek.cloud.cloud_posture ../engagement --tier 2

# Re-render the report with identity-relevant framework views
python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,CIS-Controls-v8,ISO-27001-2022
```

Liegen keine Leser-Zugangsdaten vor, gibt das Modul einen Hinweis „skipped“ aus und schreibt nichts. Das ist sicher und erwartet.

**Wo die Ergebnisse landen** (im Auftragsordner):

| Datei | Inhalt |
|---|---|
| `assets/cloud-tenant-posture.json` | Vereinheitlichte Ergebnisse der Steuerungsebene, mit Herkunftsvermerk |
| `findings/F-CLOUD-*.md` | Einstiegsregeln zur Identität (Basis-MFA, Anzahl der Global Admins), wenn Signale vorhanden sind |
| `findings/F-CPOST-*.md` | Befunde zur Azure-Steuerungsebene |
| `findings/telemetry-prereqs.json` | Voraussetzungen für die Protokollierung, einschließlich der nicht bewerteten Entra-Diagnoseeinstellung |
| `report/posture-report.html` | Der Bericht, mit Lückenansichten pro Rahmenwerk |

**Bestätigt oder potenziell.** Eine aus dem Mandanten gelesene Einstellung ist eine bestätigte Tatsache. Eine Prüfung, die der Sammler nicht lesen konnte, ist „nicht bewertet“, niemals „bestanden“. Manuell hinzugefügte Befunde müssen angeben, welches Werkzeug in welcher Version den Nachweis erzeugt hat.

**Rahmenwerke und Nachweise.** Wählen Sie die Rahmenwerke in `wiz.fw_title` (Rahmenwerke im Bericht, Hilfe `frameworks`). Erstellen Sie die Übergabe an Auditoren in `wiz.pack_title` (Nachweispaket für Auditoren, Hilfe `auditorpack`) oder im Ordner `tools` mit `python -m axoltek.report.cli auditor-pack ../engagement --frameworks ISO-27001-2022`.

**So prüfen Sie das Ergebnis.** Öffnen Sie `assets/cloud-tenant-posture.json` und bestätigen Sie, dass der Entra-/Azure-Mandant ohne Fehlervermerk erscheint. Meldet das Laufprotokoll „no authorized cloud tenants in scope“ oder „no credentials in environment“, korrigieren Sie die Autorisierung oder die Leser-Zugangsdaten und starten Sie erneut.

## Schutzregeln

- Standardmäßig rein lesende Prüfung mit einer Leserolle mit minimalen Rechten; ändern Sie während der Prüfung niemals Richtlinien für bedingten Zugriff, Rollen oder Mandanteneinstellungen.
- Kein Test von Anmeldedaten oder MFA und kein Password Spraying ohne Tier-2-Genehmigung und einen Plan, der keine Kontosperren auslöst (Smart Lockout beachten; drosseln).
- Ziehen Sie niemals Mandantendaten oder Tokens ab. Protokollieren Sie jede Aktion in `activity-log.md`; eskalieren Sie unsichere Schritte über `engagement-orchestrator`.

## GUI-Beschriftungen

Die folgende Tabelle zeigt die genauen Beschriftungen, die die Axoltek-Oberfläche auf Deutsch anzeigt.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Geltungsbereich & Auftrag |
| `gui.btn_apply_auth` | Apply Authorization | Autorisierung anwenden |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Ihre Computer von innen prüfen (Prüfungen mit Anmeldung) |
| `gui.env_cloud_detected` | Cloud / hybrid environment detected | Cloud- / Hybridumgebung erkannt |
| `gui.env_more_summary` | My environment also includes… (reveal manually if not auto-detected) | Meine Umgebung umfasst außerdem… (manuell einblenden, falls nicht automatisch erkannt) |
| `gui.env_opt_entra` | Microsoft Entra / Azure | Microsoft Entra / Azure |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Ausführungsstufe & Governance |
| `gui.btn_run` | Run Security Assessment | Sicherheitsbewertung starten |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `wiz.fw_title` | Frameworks in the report | Rahmenwerke im Bericht |
| `wiz.pack_title` | Findings pack for an auditor | Befundpaket für Prüfer |
<!-- labels:end -->
