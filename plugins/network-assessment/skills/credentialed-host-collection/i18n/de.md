<!-- translation: lang=de source=plugins/network-assessment/skills/credentialed-host-collection/SKILL.md source-sha256=39be4bd30fc7 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Erfassung mit Anmeldung am Host

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Texte der Assistenten-Schritte (Schlüssel `wiz.cw_*`) stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Ein Scan von außen errät Versionen aus Bannern. Die Anmeldung an einem Host liest, was wirklich installiert ist, welche Patches vorhanden sind und wie er konfiguriert ist. So werden „potenzielle“ Befunde zu bestätigten, Fehlalarme werden ausgeschlossen, und Härtungsprüfungen werden überhaupt erst möglich. Es ist zugleich das Sensibelste, was Axoltek tut, deshalb ist jeder Schritt abgesichert, rein lesend und protokolliert.

**Voraussetzungen:** Die Prüfung des Geltungsbereichs ist bestanden, die Hosts stehen in `engagement/scope.json`, der Lauf ist **Stufe 2 (Tier 2)**, ein schriftlicher Erlaubnisnachweis deckt jeden Host ab, und Sie arbeiten nach dem `safety-ruleset`. Auf einem Ziel wird nie etwas verändert: Jeder Befehl ist rein lesend und im Nachweisprotokoll aufgeführt.

## Goldene Regeln für das Gespräch

- **Fragen Sie im Chat niemals nach einem Passwort, privaten Schlüssel oder einer Passphrase**, und schreiben Sie so etwas niemals in eine Befehlszeile, eine Datei oder einen Befund. Der Benutzer gibt Windows-Anmeldedaten nur im GUI-Assistenten ein. Sie werden für einen Lauf verwendet und nie gespeichert.
- **Linux verwendet nur Schlüssel.** Einen SSH-Agenten (empfohlen) oder eine Schlüsseldatei. Eine Passwort-Option für Linux gibt es bewusst nicht.
- **Sagen Sie dem Benutzer, was gelesen wird.** Der Assistent listet jede Abfrage und jeden Befehl auf. Nichts außerhalb dieser Liste wird ausgeführt.
- **Erklären Sie Ablehnungen verständlich.** Lehnt die Sperre ab (kein Erlaubnisnachweis, abgelaufenes Zeitfenster, Host nicht abgedeckt, falsche Anmeldemethode, nicht vertrauenswürdige Serveridentität, STOP-Flag), wurde nichts kontaktiert. Helfen Sie, die Ursache zu beheben; suchen Sie keinen Weg darum herum.

## Die Erfassung planen

1. **Zuerst die schriftliche Erlaubnis einholen.** Füllen Sie den Erlaubnisnachweis aus: wer die Erlaubnis erteilt hat, als Eigentümer oder per Delegation (mit Verweis auf die Delegation), Verweis auf das unterschriebene Dokument, Datum und SHA-256-Fingerabdruck, Start- und Enddatum, die abgedeckten Windows- und Linux-Hostbereiche, den Namen des Scan-Kontos (niemals sein Passwort) und die Anmeldemethode. Systeme, die jemand anderes betreibt (ein IT-Dienstleister, ein Cloud-Unternehmen, das private Gerät einer Mitarbeiterin oder eines Mitarbeiters), brauchen auch die Einwilligung dieser Partei.
2. **Ein eigenes Konto mit minimalen Rechten verwenden.** Ein rein lesendes Scan-Konto pro Plattform, kein persönliches Konto und kein Domänen-Admin-Konto.
3. **Windows (WinRM).** Wählen Sie verschlüsseltes HTTPS (empfohlen), Kerberos oder Negotiate. Axoltek verwendet niemals Basic, unverschlüsseltes WinRM, CredSSP oder Änderungen an TrustedHosts. Pro Host laufen drei rein lesende Abfragen: Patchstand, installierte Software (Deinstallations-Registrierungsschlüssel, Hotfix-IDs) und Sicherheitseinstellungen (Virenschutz, Festplattenverschlüsselung, Firewall, Remotedesktop, PowerShell-Protokollierung, lokale Administratoren). Das Passwort erreicht den lokalen PowerShell-Prozess über die Standardeingabe, niemals über seine Befehlszeile.
4. **Linux/Unix (SSH).** Axoltek verwendet den OpenSSH-Client des Systems mit genau einem Schlüssel: dem Agentenschlüssel, den Sie wählen, oder einer Schlüsseldatei. Der Assistent kann einen Scan-Schlüssel erstellen und liefert die `authorized_keys`-Zeile (auf diesen Computer beschränkt) für die Serveradministration. Es laufen nur rein lesende Befehle aus der Positivliste (Allowlist).
5. **Die Identität jedes Servers bestätigen.** Prüfen Sie vor jeder Linux-Anmeldung die Server und vergleichen Sie jeden Host-Key-Fingerabdruck mit dem, was die Administration auf dem Server sieht. Nur vertrauenswürdige Server werden kontaktiert. Ein Server, dessen Identität sich geändert hat, wird sofort gestoppt und kann ohne ausdrücklichen Austausch nicht wieder als vertrauenswürdig gelten.
6. **Administrator-Prüfungen sind optional.** Einige Linux-Einstellungen (wirksame SSH-Einstellungen, Firewall-Regeln, Audit-Regeln) brauchen sudo. Sie laufen nur, wenn der Geltungsbereich sudo erlaubt **und** der Lauf es einschaltet, und dann nur die aufgeführten rein lesenden Befehle über `sudo -n`. Es ausgeschaltet zu lassen ist sicher: Diese Einstellungen erscheinen dann als „nicht bewertet“.

## Die Ergebnisse lesen

- **Pro Host:** Jeder Computer zeigt, wie er erreicht wurde (WinRM, SSH, SSH+sudo), und ein Ergebnis: `ok`, `auth_failed`, `hostkey_mismatch`, `timeout`, `error` oder `not_attempted`, mit einem verständlichen Hinweis „Was zu tun ist“.
- **Wofür die Daten genutzt werden:** `vulnerability-content-and-correlation` gleicht das Software-Inventar mit Herstellerdaten ab; `patch-and-eol-review` nutzt Patchstand und End-of-Life; Härtungsregeln bewerten die gesammelten Einstellungen. Die Sammler selbst schreiben keine Befunde.
- **Fehlende Fakten sind kein „bestanden“.** Eine Einstellung, die nicht gelesen werden konnte, ist „nicht bewertet“, niemals „konform“. Berichten Sie die Abdeckung ehrlich, einschließlich der Hosts, an denen die Anmeldung fehlschlug.

## Befunde erfassen

Befunde stammen aus den Abgleichern, im Schema von `risk-scoring`: `f-vuln-cred-*` (fehlende Fixes), `f-eol-*` (Ende des Supports), `f-patch-remote-*` (Alter der Windows-Patches und wartende Updates) und `f-harden-*` (einer pro nicht erfüllter Härtungsregel), jeweils mit `confidence: confirmed (credentialed)` oder `likely (credentialed version)`. Bezüge zu Rahmenwerken umfassen CIS Control 4 „Secure Configuration“ und Control 7 „Continuous Vulnerability Management“, Patching nach Essential Eight, NZISM und die für den Bericht gewählten Rahmenwerke. Bewerten Sie über `risk-scoring`; legen Sie die Reihenfolge über `engagement-orchestrator` fest.

## Schutzregeln

- Nur Stufe 2 (Tier 2). Stufe, Erlaubnisnachweis, Zugehörigkeit zum Geltungsbereich, Testzeitfenster, Aufbewahrung, Ausschlüsse, das STOP-Flag und (bei SSH) die vertrauenswürdigen Serveridentitäten werden vor jedem Host und jedem Befehl erneut geprüft. Jeder Fehler stoppt vor dem Kontakt.
- Immer rein lesend. Keine Installation, keine Dienständerung, kein Neustart, kein Schreibzugriff auf irgendeinem Ziel.
- Geheimnisse bleiben aus dem Protokoll heraus: Enthält eine aufgezeichnete Ausgabe jemals eines, wird diese Nachweisdatei durch `[redacted: secret detected]` ersetzt.
- Systeme außerhalb des Geltungsbereichs und „niemals berühren“-Systeme bleiben unberührt. Protokollieren Sie den Lauf in `activity-log.md`.

## Mit Axoltek ausführen

**GUI-Weg.** Öffnen Sie die GUI (`easy-gui.bat` unter Windows, `./easy-gui.sh` unter Linux/macOS).

1. Wählen Sie in **02 · Ausführungsstufe & Governance** (Label-Schlüssel `gui.card_tier`, Hilfe-ID `tier`) **Stufe 2**.
2. Öffnen Sie die Karte **Ihre Computer von innen prüfen (Prüfungen mit Anmeldung)** (`wiz.cw_title`, Hilfe-ID `cred.wizard`) und folgen Sie ihren fünf Schritten:
   - **Schritt 1 von 5: Erlaubnis** (`wiz.cw_s1_title`, Hilfe-ID `cred.permission`): Haken Sie die erlaubten Arten von Computern an, füllen Sie dann **Schriftliche Erlaubnis (Autorisierungsnachweis)** aus (`wiz.cw_auth_legend`, Hilfe-ID `cred.authrecord`) und klicken Sie auf **Erlaubnisnachweis speichern** (`wiz.cw_auth_save`).
   - **Schritt 2 von 5: Anmeldedaten** (`wiz.cw_s2_title`): **Windows-Computer** (`wiz.cw_2a_title`, Hilfe-ID `cred.windows_depth`; Domänen-Hilfe-ID `cloud.domain`) und **Linux-/Unix-Server** (`wiz.cw_2b_title`, Hilfe-ID `cred.linux`). Verwenden Sie zuerst **An einem Computer testen** (`wiz.cw_test_btn`). Aus Sicherheitsgründen wird das Windows-Passwortfeld nach einem Test geleert.
   - **Schritt 3 von 5: Identität Ihrer Server bestätigen** (`wiz.cw_s3_title`, Hilfe-ID `cred.hostkeys`): **Server prüfen** (`wiz.cw_ks_btn`), Fingerabdrücke vergleichen, dann **Vertrauenswürdige Server speichern** (`wiz.cw_pins_save`).
   - **Schritt 4 von 5: Administratorprüfungen (optional)** (`wiz.cw_s4_title`, Hilfe-ID `cred.sudo`).
   - **Schritt 5 von 5: Prüfen & ausführen** (`wiz.cw_s5_title`, Hilfe-ID `cred.review`): Prüfen Sie die Schwachstellendaten (Hilfe-ID `vulndata`) und klicken Sie dann auf **Sicherheitsbewertung starten** (`gui.btn_run`, Hilfe-ID `run.controls`).
3. Lesen Sie **Ergebnisse der Prüfungen mit Anmeldung** (`wiz.cw_res_title`, Hilfe-ID `cred.results`).

**CLI.** Der empfohlene Weg ist die GUI. Ein Lauf über die Kommandozeile ist `./tools/easy-run.ps1 -Tier 2`. Er startet die Sammler nur bei einem tatsächlich ausgeführten Lauf der Stufe 2 oder 3 und nur, wenn die in `docs/CONFIGURATION.md` beschriebenen Anmeldevariablen für einen Lauf gesetzt sind. Der Benutzer setzt diese Variablen in seinem eigenen Terminal; setzen, lesen oder geben Sie sie niemals für den Benutzer aus. Linux braucht `AXOLTEK_SSH_USER` plus `AXOLTEK_SSH_KEY` (Pfad zu einer Schlüsseldatei) oder `AXOLTEK_SSH_AGENT=1` mit `AXOLTEK_SSH_AGENT_PUB`; eine Linux-Passwortvariable gibt es nicht. Einzelne Schritte laufen aus dem Ordner `tools`:

| Aufgabe | Befehl |
|---|---|
| Nur Linux-Erfassung | `python -m axoltek.patch.linux_ssh ../engagement --tier 2` |
| Nur Windows-Erfassung (Anmeldung über den GUI-Laufweg gesetzt) | `python -m axoltek.patch.remote_patch ../engagement --tier 2` |
| Härtungsregeln auf gesammelte Einstellungen anwenden (offline) | `python -m axoltek.patch.hardening_rules ../engagement` |
| Nur die Dateien mit Härtungsregeln prüfen | `python -m axoltek.patch.hardening_rules --validate-only` |

**Wo die Ergebnisse landen (Auftragsordner).**

- `assets/software-inventory.json` und `assets/host-config.json` (über die IP-Adresse aus WinRM und SSH zusammengeführt) sowie `assets/remote-patch-results.json` (Windows).
- `credentialed/ssh-host-keys.json` (vertrauenswürdige Serveridentitäten), mit Schnappschüssen in `evidence/credentialed/pins/`.
- `evidence/credentialed/<run_id>/commands.jsonl`: jeder ausgeführte Befehl, pro Host.
- `evidence/check-results.jsonl`: positiver Nachweis für bestandene Prüfungen.
- `scope.json`: der Erlaubnisnachweis und welche Plattformen erlaubt sind.

**Stufe (Tier).** Stufe 2 für jede Anmeldung. Die Offline-Bewertung der Härtung ist Stufe 1.

**So prüfen Sie das Ergebnis.** In **Ergebnisse der Prüfungen mit Anmeldung** sollte jeder Host im Geltungsbereich `ok` oder einen Grund zeigen. Öffnen Sie `evidence/credentialed/<run_id>/commands.jsonl` und bestätigen Sie, dass nur aufgeführte, rein lesende Befehle liefen. Prüfen Sie, dass keine Datei im Auftragsordner das Passwort enthält.

## GUI-Beschriftungen

Die folgende Tabelle zeigt die genauen Beschriftungen, die die Axoltek-Oberfläche auf Deutsch anzeigt.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Ausführungsstufe & Governance |
| `help.tier.title` | 02 · Execution Tier | 02 · Ausführungsstufe |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Ihre Computer von innen prüfen (Prüfungen mit Anmeldung) |
| `help.cred.wizard.title` | Look inside your computers | Ihre Computer von innen prüfen |
| `wiz.cw_s1_title` | Step 1 of 5: Permission | Schritt 1 von 5: Erlaubnis |
| `help.cred.permission.title` | Permission | Erlaubnis |
| `wiz.cw_auth_legend` | Written permission (authorization record) | Schriftliche Erlaubnis (Autorisierungsnachweis) |
| `help.cred.authrecord.title` | Written permission record | Schriftlicher Erlaubnisnachweis |
| `wiz.cw_auth_save` | Save the permission record | Erlaubnisnachweis speichern |
| `wiz.cw_s2_title` | Step 2 of 5: Sign-in details | Schritt 2 von 5: Anmeldedaten |
| `wiz.cw_2a_title` | Windows computers | Windows-Computer |
| `help.cred.windows_depth.title` | Windows sign-in | Windows-Anmeldung |
| `help.cloud.domain.title` | Windows domain login | Anmeldung an der Windows-Domäne |
| `wiz.cw_2b_title` | Linux / Unix servers | Linux-/Unix-Server |
| `help.cred.linux.title` | Linux sign-in | Linux-Anmeldung |
| `wiz.cw_test_btn` | Test on one computer | An einem Computer testen |
| `wiz.cw_s3_title` | Step 3 of 5: Confirm your servers' identity | Schritt 3 von 5: Identität Ihrer Server bestätigen |
| `help.cred.hostkeys.title` | Server identity | Serveridentität |
| `wiz.cw_ks_btn` | Check servers | Server prüfen |
| `wiz.cw_pins_save` | Save trusted servers | Vertrauenswürdige Server speichern |
| `wiz.cw_s4_title` | Step 4 of 5: Administrator checks (optional) | Schritt 4 von 5: Administratorprüfungen (optional) |
| `help.cred.sudo.title` | Administrator checks (sudo) | Administratorprüfungen (sudo) |
| `wiz.cw_s5_title` | Step 5 of 5: Review & run | Schritt 5 von 5: Prüfen & ausführen |
| `help.cred.review.title` | Review before you run | Vor dem Start prüfen |
| `help.vulndata.title` | Vulnerability data | Schwachstellendaten |
| `gui.btn_run` | Run Security Assessment | Sicherheitsbewertung starten |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Starten, Notaus und Neu beginnen |
| `wiz.cw_res_title` | Credentialed results | Ergebnisse der Prüfungen mit Anmeldung |
| `help.cred.results.title` | Credentialed results | Ergebnisse der Prüfungen mit Anmeldung |
<!-- labels:end -->
