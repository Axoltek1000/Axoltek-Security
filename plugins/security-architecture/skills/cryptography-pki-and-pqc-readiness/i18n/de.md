<!-- translation: lang=de source=plugins/security-architecture/skills/cryptography-pki-and-pqc-readiness/SKILL.md source-sha256=d506f9386a84 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Krypto-Agilität, interne PKI und Bereitschaft für Post-Quanten-Kryptografie (PQC)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch. Die genauen Beschriftungen der Oberfläche stehen in der Tabelle „GUI-Beschriftungen“ am Ende.

Angreifer sammeln aktiv nach dem Prinzip **„Harvest Now, Decrypt Later“ (HNDL; jetzt abgreifen, später entschlüsseln)** langlebiges geistiges Eigentum, Staatsgeheimnisse, Finanzunterlagen und Gesundheitsdaten, während interne Angreifer routinemäßig falsch konfigurierte Vorlagen der Active Directory Certificate Services (ADCS) ausnutzen, um in Sekunden vom Domänenbenutzer zum Domain Admin aufzusteigen.

**Voraussetzungen:** `scope-and-authorization` ist bestanden, und Sie arbeiten nach `safety-ruleset`.

## Stufe 1 (Tier 1) – Autonomes, nur lesendes Krypto- und PKI-Audit
1. **Transportschicht- und Cipher-Hygiene (TLS / SSH / SMB):**
   - Prüfen Sie externe und interne Endpunkte auf veraltete Protokolle: SSLv2/v3, TLS 1.0, TLS 1.1, SSHv1 sowie unverschlüsseltes SMB/HTTP/Telnet/FTP.
   - Markieren Sie schwache Cipher-Suites (RC4, 3DES, NULL, EXPORT, CBC-Modus ohne EtM, RSA-Schlüsselaustausch ohne Forward Secrecy) und schwache DH-Gruppen (< 2048 Bit).
   - Prüfen Sie Zertifikatsgültigkeit, Schlüssellängen (markieren Sie RSA < 2048 Bit oder ECC < P-256), schwache Signatur-Hashes (MD5, SHA-1) sowie Wildcard- und selbstsignierte Zertifikate auf Produktivdiensten.
2. **Hygiene von ADCS und interner PKI:**
   - Untersuchen Sie nur lesend per LDAP die Zertifikatvorlagen unter `CN=Configuration,DC=...` (`pKIExtendedKeyUsage`, `msPKI-Certificate-Name-Flag`, `msPKI-Enrollment-Flag`), um die klassischen Schwachstellen **ESC1–ESC8** zu finden:
     - **ESC1:** Vorlage für Client-Authentifizierung, bei der Benutzer mit geringen Rechten einen beliebigen `SubjectAltName` angeben können (`ENROLLEE_SUPPLIES_SUBJECT`) – das ermöglicht sofortiges Auftreten als Domain Admin.
     - **ESC2 / ESC3:** Vorlagen mit EKU „Any Purpose“ oder „Certificate Request Agent“, die Standardbenutzern offenstehen.
     - **ESC4:** Zu weit gefasste ACLs (`WriteOwner`, `WriteDacl`, `WriteProperty`) auf Zertifikatvorlagen-Objekten.
     - **ESC8:** Web-Registrierung über unverschlüsseltes HTTP (`/certsrv/`), anfällig für NTLM-Relay (`MITRE T1557.001`).
3. **Inventar und Bereitschaft für Post-Quanten-Kryptografie (CBOM):**
   - Erstellen Sie eine kryptografische Stückliste (Cryptographic Bill of Materials, CBOM), die Systeme ausweist, die zum Schutz von Daten mit einer Vertraulichkeitsdauer von > 5 Jahren auf quantenanfällige asymmetrische Verfahren (RSA, ECDH, ECDSA, Ed25519) angewiesen sind.
   - Prüfen Sie, ob externe Web-Gateways, CDNs, VPNs und moderne TLS-Stacks hybriden Post-Quanten-Schlüsselaustausch unterstützen (z. B. `X25519MLKEM768` / `X25519Kyber768` gemäß NIST FIPS 203).

## Stufe 2 (Tier 2) – Vom Operator genehmigte tiefe Prüfung von Ciphers und Vorlagen
Erfordert die ausdrückliche Freigabe durch den Operator in `approvals.json`:
1. **Vollständige Auflistung von TLS/SSH-Handshakes (`testssl.sh` / `nmap --script ssl-enum-ciphers`):**
   - Führen Sie eine kontrollierte Cipher-Auflistung gegen Gateways und Application Load Balancer im Scope durch, um eine strikte Cipher-Reihenfolge für TLS 1.2/1.3 und die Durchsetzung von HSTS zu bestätigen.

## Stufe 3 (Tier 3) – Streng beschränkte abschließende Härtung und Prüfung der PKI-Telemetrie
Erfordert doppelte Freigabe durch Admin + CISO, Benachrichtigung des SOC und ein Änderungsfenster:
1. **Prüfung der Erkennung von Auffälligkeiten bei ADCS-Registrierung und Zertifikaten:**
   - Fordern Sie ein harmloses Testzertifikat ohne privilegierte SANs an und prüfen Sie, ob das SIEM bei den Windows-Ereignis-IDs `4886` / `4887` (Zertifikatsdienste haben eine Anforderung erhalten/genehmigt und ein Zertifikat ausgestellt) alarmiert, wenn auffällige SANs oder EKUs vorkommen.

## Framework-Bezüge
- **NIST-Standards für Post-Quanten-Kryptografie:** FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), FIPS 205 (`SLH-DSA`), NIST SP 800-52r2, CNSA 2.0
- **NZISM:** Kapitel 17 (Kryptografie – zugelassene Algorithmen, TLS und Zertifikatsverwaltung)
- **CIS Controls v8 & ISO 27001:** CIS 3.10 (sensible Daten nur verschlüsselt übertragen), ISO/IEC 27001:2022 A.8.24 (geregelter, dokumentierter Einsatz von Kryptografie)
- **MITRE ATT&CK:** `T1649` (Steal or Forge Authentication Certificates), `T1557` (Adversary-in-the-Middle)

## Ausführen mit Axoltek

Die Automatisierung ist hier nur teilweise vorhanden. Sagen Sie der Person klar, was wirklich gemessen wurde.

| Prüfung | Was Axoltek heute tut |
|---|---|
| Veraltetes TLS 1.0/1.1 und SMB-Verschlüsselung | Wird aus den Windows-Einstellungen **des Bewertungscomputers selbst** gelesen (Stufe 1). Ein Host außerhalb des Scopes wird als Abdeckungslücke gemeldet, nicht als Befund beim Kunden. |
| TLS-/Cipher-Scan von Endpunkten im Scope | Läuft nicht automatisch. Wenn das Team testssl.sh über den abgesicherten Wrapper `tools/runner/Invoke-SafeScan.ps1` ausführt und dessen JSON als `<eng>/evidence/*testssl*.json` speichert, importiert der Befundschritt es (ab Schweregrad Low, höchstens 40 pro Datei). |
| Einstellungen entfernter Hosts (SMBv1, SMB-Signierung, NTLMv1/LM, WDigest, SSH-Passwort- und Root-Anmeldung, unverschlüsselte Fernzugriffsdienste) | Abgedeckt durch die Härtungsregeln mit Anmeldedaten; siehe `host-hardening-benchmark` und `credentialed-host-collection`. |
| Prüfung der ADCS-Vorlagen ESC1–ESC8 | Nicht gemessen. Der Bericht führt sie als „Not assessed“ (nicht bewertet). Führen Sie sie von Hand mit nur lesendem LDAP durch, wie oben beschrieben. |
| Hybrider Post-Quanten-Schlüsselaustausch (ML-KEM) | Nicht gemessen. Der Bericht führt ihn als „Not assessed“. |
| Stufe-2-Aufgabe `T2-CRYPTO-CIPHERS-01` | Liest die gesammelte Datei zur Krypto-Lage erneut und hält ein Urteil fest. Sie listet trotz ihres Titels **keine** Ciphers selbst auf. |
| Stufe-3-Aufgabe `T3-CRYPTO-CANARY-01` | Erfasst „Not executed“: Es gibt kein automatisiertes Canary. Der Operator führt die genehmigte Registrierung durch und erfasst das SIEM-Ergebnis. |

**Weg über die GUI.** Öffnen Sie die GUI (`easy-gui.bat` unter Windows, `./easy-gui.sh` unter Linux/macOS).

1. Ein normaler Lauf der Stufe 1 erfasst die lokale Krypto-Lage. Drücken Sie **„Sicherheitsbewertung starten“** (`gui.btn_run`, Hilfe-ID `run.controls`).
2. Für die Stufe-2-Aufgabe: Wählen Sie in **„02 · Ausführungsstufe & Governance“** (`gui.card_tier`, Hilfe-ID `tier`) Stufe 2 und haken Sie `T2-CRYPTO-CIPHERS-01` unter **„Stufe-2-Aufgaben, die Sie genehmigen“** (`gui.legend_t2`, Hilfe-ID `tier.tasks`) an.
3. Öffnen Sie die Befunde in **„04 · Ergebnisse & Executive-Hub“** (`gui.card_deliverables`, Hilfe-ID `deliverables`). Krypto-Befunde gehören zum Arbeitsbereich `crypto`; die „Not assessed“-Punkte erscheinen in der Liste der Abdeckungslücken.

**CLI.** Vom Stammverzeichnis des Repositorys ausführen. Setzen Sie vor den Befehlen `python -m axoltek...` in PowerShell `$env:PYTHONPATH='tools'` bzw. in bash `PYTHONPATH=tools`.

| Aufgabe | Befehl |
|---|---|
| Lauf der Stufe 1 (enthält das Modul zur Krypto-Lage) | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 1` |
| Stufe 2 mit genehmigter Krypto-Aufgabe | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 2 -AdminName "<approver name>" -ApproveTasks T2-CRYPTO-CIPHERS-01` |
| Bericht neu erstellen | `python -m axoltek.report.cli render <eng>` |

**Wo die Ergebnisse landen.** `<eng>/assets/crypto-pqc-posture.json` (gemessene Werte; `null` bedeutet nicht bewertet). Aufzeichnungen der Aufgaben der Stufen 2 und 3: `<eng>/assets/tier23-validation-results.json`. Befunde: `<eng>/findings/`. Bericht: `<eng>/report/`.

**Stufe.** Das Lesen der lokalen Lage ist Stufe 1. Aktives Cipher-Scannen anderer Systeme und die Krypto-Aufgabe sind Stufe 2. Das ADCS-Registrierungs-Canary ist Stufe 3 und manuell.

**So prüfen Sie das Ergebnis.** Öffnen Sie `crypto-pqc-posture.json` und prüfen Sie jeden Wert: `true`/`false` wurde gemessen, `null` nicht. Bestätigen Sie, dass jedes `null` im Bericht als „Not assessed“ erscheint und nie als bestanden. Beschreiben Sie PQC-Bereitschaft oder ADCS-Hygiene niemals als geprüft, es sei denn, das Team hat dies von Hand getan und den Nachweis festgehalten.

---

**Sprache.** Antworten Sie in der Sprache, in der die Person schreibt. Verwenden Sie die Formulierungen dieser Datei und die genauen GUI-Beschriftungen aus der Tabelle unten. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

## GUI-Beschriftungen

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Sicherheitsbewertung starten |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Starten, Notaus und Neu beginnen |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Ausführungsstufe & Governance |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Stufe-2-Aufgaben, die Sie genehmigen (standardmäßig ist keine genehmigt) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Aufgabenfreigabe für Stufe 2 / Stufe 3 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Ergebnisse (Berichte) |
<!-- labels:end -->
