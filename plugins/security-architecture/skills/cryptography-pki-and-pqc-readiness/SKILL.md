---
name: cryptography-pki-and-pqc-readiness
description: >-
  Use to evaluate enterprise cryptographic posture, internal PKI / Active Directory
  Certificate Services (ADCS ESC1-ESC8), TLS/SSH cipher suites, and Post-Quantum
  Cryptography (PQC) readiness against NIST FIPS 203/204/205 (ML-KEM, ML-DSA), CNSA 2.0,
  and NZISM cryptographic standards across Tiers 1 to 3.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Cryptographic Agility, Internal PKI & Post-Quantum (PQC) Readiness

Adversaries actively execute **Harvest-Now, Decrypt-Later (HNDL)** collection against long-lived intellectual property, state secrets, financial records, and healthcare data, while internal attackers routinely exploit misconfigured Active Directory Certificate Services (ADCS) templates to escalate from domain user to Domain Admin in seconds.

**Preconditions:** `scope-and-authorization` passed and operating under `safety-ruleset`.

## Tier 1 — Autonomous Read-Only Cryptographic & PKI Audit
1. **Transport Layer & Cipher Hygiene (TLS / SSH / SMB):**
   - Audit external and internal endpoints for deprecated protocols: SSLv2/v3, TLS 1.0, TLS 1.1, SSHv1, and unencrypted SMB/HTTP/Telnet/FTP.
   - Flag weak cipher suites (RC4, 3DES, NULL, EXPORT, CBC-mode ciphers without EtM, non-forward-secret RSA key exchange) and weak DH groups (< 2048-bit).
   - Check certificate validity, key lengths (flag RSA < 2048-bit or ECC < P-256), weak signature hashes (MD5, SHA-1), and wildcard/self-signed certificates on production services.
2. **Active Directory Certificate Services (ADCS) & Internal PKI Hygiene:**
   - Perform read-only LDAP inspection of `CN=Configuration,DC=...` certificate templates (`pKIExtendedKeyUsage`, `msPKI-Certificate-Name-Flag`, `msPKI-Enrollment-Flag`) to identify classic **ESC1–ESC8** exposures:
     - **ESC1:** Client Authentication template allowing low-privilege users to specify an arbitrary `SubjectAltName` (`ENROLLEE_SUPPLIES_SUBJECT`), enabling instant Domain Admin impersonation.
     - **ESC2 / ESC3:** Any Purpose EKU or Certificate Request Agent templates open to standard users.
     - **ESC4:** Permissive ACLs (`WriteOwner`, `WriteDacl`, `WriteProperty`) on certificate template objects.
     - **ESC8:** Plaintext HTTP Web Enrollment (`/certsrv/`) vulnerable to NTLM relay (`MITRE T1557.001`).
3. **Post-Quantum Cryptography (PQC) Inventory & Readiness (CBOM):**
   - Build a Cryptographic Bill of Materials (CBOM) identifying systems dependent on quantum-vulnerable asymmetric algorithms (RSA, ECDH, ECDSA, Ed25519) for protecting data with a confidentiality shelf-life > 5 years.
   - Check whether external web gateways, CDNs, VPNs, and modern TLS stacks support hybrid Post-Quantum key exchange (e.g., `X25519MLKEM768` / `X25519Kyber768` per NIST FIPS 203).

## Tier 2 — Operator-Approved Deep Cipher & Template Validation
Requires explicit operator approval in `approvals.json`:
1. **Full TLS/SSH Handshake Enumeration (`testssl.sh` / `nmap --script ssl-enum-ciphers`):**
   - Run controlled cipher enumeration against in-scope gateways and application load balancers to verify strict TLS 1.2/1.3 cipher ordering and HSTS enforcement.

## Tier 3 — Heavily Restricted Final Hardening & PKI Telemetry Verification
Requires dual Admin + CISO sign-off, SOC notification, and change window:
1. **ADCS Enrollment & Certificate Anomaly Detection Verification:**
   - Request a benign test certificate without privileged SANs and verify SIEM alerts on Windows Event IDs `4886` / `4887` (Certificate Services received/approved request and issued certificate) when anomalous SANs or EKUs are present.

## Framework References
- **NIST Post-Quantum Cryptography Standards:** FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), FIPS 205 (`SLH-DSA`), NIST SP 800-52r2, CNSA 2.0
- **NZISM:** Chapter 17 (Cryptography — Approved Algorithms, TLS, and Certificate Management)
- **CIS Controls v8 & ISO 27001:** CIS 3.10 (Encrypt Sensitive Data in Transit), ISO/IEC 27001:2022 A.8.24 (Use of Cryptography)
- **MITRE ATT&CK:** `T1649` (Steal or Forge Authentication Certificates), `T1557` (Adversary-in-the-Middle)

## Run it with Axoltek

Automation here is partial. Be clear with the user about what was really measured.

| Check | What Axoltek does today |
|---|---|
| Legacy TLS 1.0/1.1 and SMB encryption | Read from the **assessment computer's own** Windows settings (Tier 1). A host outside the scope is reported as a coverage gap, not a client finding. |
| TLS/cipher scan of in-scope endpoints | Not run automatically. If the team runs testssl.sh through the guarded wrapper `tools/runner/Invoke-SafeScan.ps1` and saves its JSON as `<eng>/evidence/*testssl*.json`, the findings step imports it (Low severity and above, at most 40 per file). |
| Remote host settings (SMBv1, SMB signing, NTLMv1/LM, WDigest, SSH password and root sign-in, cleartext remote-access services) | Covered by the credentialed hardening rules; see `host-hardening-benchmark` and `credentialed-host-collection`. |
| ADCS ESC1-ESC8 template review | Not measured. The report lists it as "Not assessed". Do it by hand with read-only LDAP as described above. |
| Post-quantum hybrid key exchange (ML-KEM) | Not measured. The report lists it as "Not assessed". |
| Tier 2 task `T2-CRYPTO-CIPHERS-01` | Re-reads the collected crypto posture file and records a verdict. It does **not** enumerate ciphers itself, despite its title. |
| Tier 3 task `T3-CRYPTO-CANARY-01` | Records "Not executed": there is no automated canary. The operator does the approved enrollment and records the SIEM result. |

**GUI path.** Open the GUI (`easy-gui.bat` on Windows, `./easy-gui.sh` on Linux/macOS).

1. A normal Tier 1 run collects the local crypto posture. Press **Run Security
   Assessment** (`gui.btn_run`, help id `run.controls`).
2. For the Tier 2 task: in **02 · Execution Tier & Governance** (`gui.card_tier`, help
   id `tier`) choose Tier 2 and tick `T2-CRYPTO-CIPHERS-01` under **Tier-2 tasks you
   approve** (`gui.legend_t2`, help id `tier.tasks`).
3. Open the findings in **04 · Deliverables & Executive Hub** (`gui.card_deliverables`,
   help id `deliverables`). Crypto findings use the `crypto` workstream; the "Not
   assessed" items appear in the coverage-gap list.

**CLI.** Run from the repository root. Before the `python -m axoltek...` commands, set
`$env:PYTHONPATH='tools'` in PowerShell or `PYTHONPATH=tools` in bash.

| Task | Command |
|---|---|
| Tier 1 run (includes the crypto posture module) | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 1` |
| Tier 2 with the crypto task approved | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 2 -AdminName "<approver name>" -ApproveTasks T2-CRYPTO-CIPHERS-01` |
| Rebuild the report | `python -m axoltek.report.cli render <eng>` |

**Where things land.** `<eng>/assets/crypto-pqc-posture.json` (measured values; `null`
means not assessed). Tier 2 and 3 task records: `<eng>/assets/tier23-validation-results.json`.
Findings: `<eng>/findings/`. Report: `<eng>/report/`.

**Tier.** Local posture reading is Tier 1. Active cipher scanning of other systems and
the crypto task are Tier 2. The ADCS enrollment canary is Tier 3 and manual.

**How to verify.** Open `crypto-pqc-posture.json` and check each value: `true`/`false`
was measured, `null` was not. Confirm every `null` shows as "Not assessed" in the report
and never as a pass. Never describe PQC readiness or ADCS hygiene as checked unless the
team did it by hand and recorded the evidence.

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
