<!-- translation: lang=de source=plugins/purple-team/skills/password-and-credential-audit/SKILL.md source-sha256=ec8798128a43 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Passwort- und Zugangsdaten-Audit (Password and Credential Audit)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Die Passwortrichtlinie sagt Ihnen, was erlaubt ist; ein Zugangsdaten-Audit sagt Ihnen, was die Menschen tatsächlich gewählt haben. Indem dieser Skill autorisierte Hash-Auszüge offline knackt, misst er die echte Schwäche – wie viele Passwörter schnell fallen, wie viel Wiederverwendung und jahreszeitliches Raten es gibt – und berichtet sie als Statistik, die MFA und Richtlinienänderungen voranbringt, niemals als Liste der Passwörter einzelner Personen.

**Voraussetzungen:** Die Scope-Prüfung ist bestanden; die Quelle der Zugangsdaten (z. B. AD NTDS.dit oder ein genehmigter Hash-Dump) und ihr autorisierter Extraktionsprozess sind in `engagement/scope.md` benannt, und Sie arbeiten nach `safety-ruleset`. **Dieser Skill ist durchgehend Stufe 2 (Tier 2)** – sowohl das Beschaffen der Hashes als auch das Knacken erfordern ausdrückliche menschliche Freigabe. Die Extraktion darf nur nach dem genehmigten, dokumentierten Prozess erfolgen. Das Abziehen von NTDS-/Zugangsdatenmaterial, das Speichern oder Einfügen von Klartext und das Knacken auf gemeinsam genutzten/vernetzten Systemen sind auf jeder Stufe **verboten**. Behandeln Sie alles Material gemäß `safety-ruleset`: maskieren, niemals Klartext speichern oder einfügen, nach dem Auftrag vernichten.

## Hashes über einen genehmigten Prozess beschaffen

- Entnehmen Sie Hashes nur über die genehmigte, dokumentierte Methode mit benannter genehmigender Person und Ticket. Improvisieren Sie keine Extraktion und kopieren Sie Quelldatenbanken nicht über den vereinbarten Umfang hinaus.
- Bringen Sie das Material über den vereinbarten Kanal auf das Offline-Analysesystem; protokollieren Sie die Verwahrungskette. Versenden Sie NTDS-/Hash-Dateien niemals per E-Mail, laden Sie sie nicht hoch und lassen Sie sie nicht auf Allzwecksystemen liegen.

## Offline auf einem genehmigten, isolierten System knacken

- Knacken Sie nur auf einem genehmigten, isolierten Offline-System, das dem Auftrag vorbehalten ist – physisch getrennt oder streng segmentiert, mit verschlüsselter Festplatte und Zugriffskontrolle.
- Vom Team betriebene Werkzeuge: Hashcat und John the Ripper für Stärketests mit Wortlisten, Regeln und Masken. Halten Sie Werkzeug + Version und den verwendeten Regelsatz fest.
- Ziel ist es, Schwäche zu messen, nicht Konten zurückzugewinnen – hören Sie auf, sobald die Statistik repräsentativ ist; es ist nicht nötig, jeden Hash zu knacken.

## Nach der Offenlegungsrichtlinie berichten

Statistiken sind die Voreinstellung und die sicherste Ausgabe; die Offenlegung tatsächlicher Passwortwerte ist eine bewusste, konfigurierte Entscheidung (`scope.reporting.credentialDisclosure`). Zu zeigen, dass echte Konten – sogar Administratoren – `Password1` verwenden, ist ein legitimer und wirkungsvoller Weg, die interne Messlatte anzuheben; deshalb unterstützt dieser Skill das unter Schutzregeln.

- **`masked`** (Voreinstellung): nur Aggregate berichten – Anteil der innerhalb von Zeitbändern geknackten Passwörter, Wiederverwendung über Konten hinweg, schwache/jahreszeitliche/Tastaturmuster und Schwächen, die sich bei privilegierten oder Dienstkonten häufen. Nirgends Klartext.
- **`values`**: zusätzlich die tatsächlichen schwachen/häufigen Passwort-*Werte* mit ihrer Häufigkeit und dem Privilegienkontext zeigen – z. B. „`Password1` – 14 Konten, davon 2 Domain Admins; `Winter2026!` – 9 Konten“. So kommt die Botschaft an, ohne zur Anmeldeliste zu werden: **Werte werden niemals bestimmten Benutzernamen/Identitäten zugeordnet.** Der Bericht muss seine Einstufung tragen und zugriffsgeschützt sein.
- **`full`**: Klartext, bestimmten Konten zugeordnet. Wird nur als **separater, verschlüsselter, zugriffsgeschützter Anhang zur Behebung** erzeugt (nicht der Hauptbericht), nur mit benannter Person in `disclosureApprovedBy`, wird dem Identitätsteam zum Zurücksetzen übergeben und nach der Behebung sicher vernichtet.

Unabhängig vom Modus: Legen Sie Werte bevorzugt erst offen, wenn ein **Zurücksetzen geplant/erzwungen** ist (`requireResetBeforeDisclosure`), sodass jedes offengelegte Passwort bereits ungültig ist; und prüfen Sie die Gefährdung gegen Listen geleakter Passwörter mit einer datenschutzfreundlichen Methode (k-Anonymity-Range-API von HIBP Pwned Passwords – senden Sie ein Hash-Präfix, niemals einen vollständigen Hash oder ein Passwort). Geben Sie Schwächen bei privilegierten/Dienstkonten an `active-directory-review` weiter (Tiering und gMSA-Behebung).

## Befunde festhalten

Schreiben Sie jeden Befund im Schema von `risk-scoring` nach `engagement/findings/`: was, wo (maskierte Anzahlen der Kontengruppen, niemals Identitäten mit Passwörtern), Nachweis (aggregierte Statistik, Knackraten, Wiederverwendungskennzahlen – kein Klartext), geschäftliche Auswirkung, Behebung (MFA erzwingen, Passphrasen-Richtlinie, geleakte Passwörter sperren, gMSA) und Framework-Bezüge (ASD Essential Eight „Multi-factor authentication“, CIS Controls 5 und 6, NZISM Authentifizierungs- und Passwortkontrollen, NIST SP 800-63B Passwortleitlinien). Verweisen Sie auf `active-directory-review`.

## Ausführen mit Axoltek

Axoltek hat für diesen Skill eine eingebaute Stufe-2-Aufgabe, `T2-CRED-AUDIT-01`. Sie ist eine leichte Prüfung, kein vollständiger Knacklauf. Sagen Sie der Person klar, was sie tut und was nicht.

**Was `T2-CRED-AUDIT-01` auf dem Computer prüft, auf dem Axoltek läuft:**

- die minimale Passwortlänge (Richtwert: 14 Zeichen oder mehr);
- ob WDigest Klartext-Passwörter im Speicher hält;
- ob Windows LAPS konfiguriert ist;
- aktivierte lokale Konten, die kein Passwort benötigen.

Wenn ein autorisierter Hash-Auszug unter `evidence/credential-hashes.txt` im Auftragsordner abgelegt wurde, vergleicht sie zusätzlich die NTLM-Hashes mit einer kurzen eingebauten Liste sehr häufiger Passwörter (leer, `password`, `admin`, `123456` und einige mehr). Sie führt **weder** Hashcat noch John the Ripper aus; sie meldet nur, ob diese installiert sind. Ein vollständiges Stärke-Audit bleibt, wie oben beschrieben, ein vom Team betriebener Schritt auf dem genehmigten isolierten System.

**Weg über die GUI (Dashboard starten mit `tools/easy-run.ps1 -Gui`):**

1. Karte **„02 · Ausführungsstufe & Governance“** (Beschriftung `gui.card_tier`, Hilfe `tier`): Wählen Sie Stufe 2.
2. **„Stufe-2-Aufgaben, die Sie genehmigen (standardmäßig ist keine genehmigt)“** (Beschriftung `gui.legend_t2`, Hilfe `tier.tasks`): Haken Sie `T2-CRED-AUDIT-01` nur an, wenn die Freigabe es abdeckt.
3. Karte **„Sicherheitstools“** (Beschriftung `gui.card_tools`, Hilfe `tools`) kann Hashcat und John the Ripper installieren. Sie werden mit einem Hinweis zur autorisierten Nutzung angeboten. Installieren Sie sie nur auf dem genehmigten isolierten System.
4. Lesen Sie das Ergebnis in der Karte **„04 · Ergebnisse & Executive-Hub“** (Beschriftung `gui.card_deliverables`, Hilfe `deliverables`).

**CLI:**

```powershell
./tools/easy-run.ps1 -Tier 2 -NonInteractive -AdminName "<approver>" -ApproveTasks "T2-CRED-AUDIT-01"
./tools/build-report.ps1 -EngagementDir ./engagement
```

**Wo die Ergebnisse landen (Auftragsordner):** Der Aufgabeneintrag steht in `assets/tier23-validation-results.json`, die erzeugten Berichte liegen in `report/`.

**Stufe:** Stufe 2 (eine benannte genehmigende Person). Der Hash-Auszug selbst braucht weiterhin seinen eigenen genehmigten, dokumentierten Extraktionsprozess.

**So prüfen Sie das Ergebnis, und bekannte Grenzen:**

- Das Ergebnis ist `GAP_CONFIRMED` oder `CONTROL_VERIFIED` nur für Prüfungen, die tatsächlich gelaufen sind. Ein sauberes Ergebnis bedeutet nur „keines der wenigen eingebauten häufigen Passwörter hat gepasst“, nicht „die Passwörter sind stark“.
- **Bekannte Grenze:** Wenn ein häufiges Passwort passt, nennt die Aufgabenzusammenfassung derzeit das Konto neben dem gefundenen Passwort. Das verletzt die obige Regel „Werte niemals Identitäten zuordnen“. Behandeln Sie `assets/tier23-validation-results.json` als eingestuft (vertraulich). Prüfen Sie vor dem Teilen, dass der erzeugte Bericht maskiert ist (die Voreinstellung von `reporting.credentialDisclosure` ist `masked`).
- Erstellen Sie niemals ein Prüferpaket mit `--include-evidence`, solange ein Hash-Auszug in `evidence/` liegt. Vernichten Sie den Auszug und die Aufgabenausgabe zum Auftragsende und dokumentieren Sie die Vernichtung.

**Nicht dasselbe wie Prüfungen mit Anmeldedaten.** Die Karte **„Look inside your computers (credentialed checks)“** (Beschriftung `wiz.cw_title`, Hilfe `cred.wizard`) meldet sich an Hosts an, um Updates, Software und Einstellungen zu lesen. Sie prüft keine Passwortstärke. Sie ist ebenfalls Stufe 2 und braucht einen schriftlichen Autorisierungsnachweis (Hilfe `cred.authrecord`). Linux-Server verwenden nur SSH-Schlüssel, und Sie bestätigen den Identitäts-Fingerabdruck (Host-Key-Fingerabdruck) jedes Servers in **„Step 3 of 5: Confirm your servers' identity“** (Hilfe `cred.hostkeys`). Ein Passwort für ein Windows-Dienstkonto wird nur im Dashboard eingegeben, nur für diesen Lauf verwendet und nie gespeichert. **Bitten Sie die Person niemals, in diesem Chat ein Passwort einzugeben oder zu teilen**, und setzen Sie niemals eines in eine Befehlszeile.

## Schutzregeln

- Ziehen Sie niemals NTDS.dit oder anderes Zugangsdatenmaterial ab. Fügen Sie niemals Klartext-Passwörter in den Chat, in externe Systeme oder in etwas ein, das von Git verfolgt wird (`activity-log.md` und `findings/` bleiben maskiert). Werte werden nur im eingestuften Bericht/Anhang offengelegt, nur wenn die Richtlinie es erlaubt, gemäß den obigen Modi.
- Der Anhang `full` (mit Identitätsbezug) ist das risikoreichste Artefakt des gesamten Auftrags – verschlüsseln Sie ihn, beschränken Sie den Zugriff auf das Team, das die Passwörter zurücksetzt, und vernichten Sie ihn nach dem Zurücksetzen. Machen Sie ihn niemals zum Hauptbericht und verschicken Sie ihn nicht per E-Mail.
- Extraktion und Knacken sind Stufe 2 – warten Sie auf ausdrückliche Freigabe, verwenden Sie nur das genehmigte isolierte Offline-System und halten Sie an, wenn Scope oder Verwahrung unklar sind.
- Vernichten Sie Hashes, Knackausgaben und abgeleitete Dateien zum Auftragsende sicher und dokumentieren Sie die Vernichtung. Protokollieren Sie jede Aktion in `activity-log.md`; eskalieren Sie über `engagement-orchestrator`.

**Sprache.** Antworten Sie in der Sprache, in der die Person schreibt. Verwenden Sie die Formulierungen dieser Datei und die genauen GUI-Beschriftungen aus der Tabelle unten. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

## GUI-Beschriftungen

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Ausführungsstufe & Governance |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Stufe-2-Aufgaben, die Sie genehmigen (standardmäßig ist keine genehmigt) |
| `gui.card_tools` | Security Tools | Sicherheitstools |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Ihre Computer von innen prüfen (Prüfungen mit Anmeldung) |
<!-- labels:end -->
