# Example Organisation (SAMPLE) — Executive Security Posture Assessment


- **Engagement ID:** `SAMPLE-ENG-0001`
- **Authorized By:** SAMPLE - J. Director, CISO
- **Generated:** 2026-12-11
- **Evidence Head:** `Chain verified`

---

## Executive Findings Summary

| Severity | Count |
|:---|:---:|
| **Urgent - fix now** | 0 |
| **Important - fix soon** | 14 |
| **Worth fixing** | 7 |
| **Minor - tidy up** | 0 |
| **Total** | 21 |


---

## Summary for leaders (example narrative)

_Written by AI (sample / none (hand-written example)). Its citations were checked against the findings; have a person review it before relying on it._

The sample organisation&#39;s biggest risk is how easily one stolen password could lead to control of the whole network. Three fixes would remove most of that risk.

The same local administrator password is used on many servers, so one compromised server can unlock the others.

Service accounts can be attacked offline to recover their passwords without anyone noticing.

An end-of-life server that still offers a service to the network can no longer be patched and should be replaced or isolated.

> **Insight**: Recommended first step: give every server a unique local administrator password (for example with Windows LAPS) this week.

---

## Common Understanding (Plain English)

This section explains the key issues in everyday language - no technical jargon. For each one: what we found, why it matters to you, and what to do about it. The detailed technical write-up is below.

### Important - fix soon: Local administrator password reused across servers enables domain compromise

**What this means:** Full Active Directory compromise — attacker could control all systems, data, and identities. This is the single highest risk in the estate.

**What to do:** Deploy Windows LAPS (unique local admin password per host); restrict tier-0 logon; enforce authentication policy silos for Domain Admins.
### Important - fix soon: CRITICAL: Unconstrained Kerberos delegation configured on domain accounts (1 accounts)

**What this means:** Catastrophic Active Directory forest takeover from a single compromised host.

**What to do:** Remove unconstrained delegation immediately from all non-Domain Controller accounts; convert required delegations to Resource-Based Constrained Delegation (RBCD) and enable &#39;Account is sensitive and cannot be delegated&#39; on all Tier-0/privileged accounts.
### Important - fix soon: Weak and reused passwords widespread, including privileged accounts

**What this means:** Predictable/reused passwords — especially on admin accounts — make password spraying and credential stuffing highly likely to succeed, undermining every other control. Seeing that even Domain Admins used &#34;Password1&#34; is the clearest possible case for MFA + a passphrase policy.

**What to do:** Enforce phishing-resistant MFA on all accounts (priority: privileged); move to long passphrases; block breached passwords (e.g. Azure AD Password Protection / on-prem agent); use gMSA for service accounts; force reset of all cracked accounts (done/scheduled).
### Important - fix soon: Frontier AI, LLM inference &amp; agentic MCP attack surface lacks authentication and input/output guardrails

**What this means:** Autonomous AI agents or unauthenticated LLM/vector endpoints can be weaponized to bypass traditional RBAC, leak proprietary intellectual property, or execute unauthorized actions across connected SaaS and code repositories.

**What to do:** Bind local inference servers (Ollama :11434, vLLM :8000, Qdrant :6333) strictly to 127.0.0.1 or front them with an authenticating API gateway; enforce human-in-the-loop approval for all state-changing MCP/agent tool calls; preserve document-level ACLs in vector databases; deploy runtime AI guardrails (Llama Guard / NeMo Guardrails / Promptfoo CI red-teaming).
### Important - fix soon: Database &amp; in-memory data listeners exposed to untrusted network segments (2 listener(s))

**What this means:** Direct unauthorized access to customer PII, financial records, or application session caches, bypassing application-layer access controls.

**What to do:** Bind local database listeners strictly to 127.0.0.1 or isolate database servers inside a dedicated DB VLAN reachable only from authorized application tier IPs; enforce TLS 1.2/1.3 encryption in transit, Transparent Data Encryption (TDE) at rest, disable xp_cmdshell, and require strong authentication (Redis ACLs / Entra Managed Identity).
### Important - fix soon: End-of-life Windows Server 2012 R2 running an internet-reachable service

**What this means:** Permanent, growing exposure — the risk only increases with time. Cannot be remediated by patching; needs replacement or isolation.

**What to do:** Migrate the service to a supported OS; if not immediately possible, isolate the host in a restricted segment with strict allow-listing and heightened monitoring, and record a time-boxed risk acceptance.
### Important - fix soon: Email anti-spoofing deficiency: domain corp.example.internal lacks enforcing DMARC policy

**What this means:** Enables high-credibility executive impersonation, wire-fraud redirection, and brand reputational damage.

**What to do:** Publish an enforcing DMARC TXT record at &#39;_dmarc.corp.example.internal&#39; progressing from &#39;v=DMARC1; p=quarantine; rua=mailto:dmarc-rua@corp.example.internal&#39; to &#39;p=reject&#39;; ensure SPF and DKIM signing are aligned across all authorized sending relays (M365, Google Workspace, CRM).
### Important - fix soon: [Tier-2 2. Identity (AD &amp; Entra)] Password policy &amp; offline credential resilience validation

**What this means:** Gaps confirmed during Tier-2 validation or Purple-Team canary testing indicate that active controls or SIEM/EDR detection rules require tuning.

**What to do:** Enforce 14+ character passphrases via Fine-Grained Password Policy, deploy Entra Password Protection banned-password lists, and require FIDO2 MFA.
### Important - fix soon: [Tier-2 3. Non-Human Identities (NHI) &amp; OAuth] Non-Human Identity (NHI), Service Principal &amp; OAuth consent scope validation

**What this means:** Gaps confirmed during Tier-2 validation or Purple-Team canary testing indicate that active controls or SIEM/EDR detection rules require tuning.

**What to do:** Migrate legacy service accounts to gMSA/dMSA, replace static cloud keys with OIDC Workload Identity Federation, and disable user OAuth app consent.
### Important - fix soon: [Tier-2 4. Databases &amp; DSPM] Safe read-only database listener handshake &amp; unauthenticated access check

**What this means:** Gaps confirmed during Tier-2 validation or Purple-Team canary testing indicate that active controls or SIEM/EDR detection rules require tuning.

**What to do:** Bind local databases to 127.0.0.1, restrict network DBs to dedicated database VLANs with mTLS/TLS 1.3, and require Redis ACLs / Entra authentication.
*...and more, listed in the technical section below.*

### Checked from the inside

2 of 3 computers were checked from the inside; 0 are missing security updates; 1 earlier warnings were ruled out.

---

## This week&#39;s advisories: does it affect you?

_Not assessed: no advisory matches were produced for this engagement (intel/advisory-matches.json). Update the threat-intelligence feeds and re-run matching to fill this section._

---

## Would an automated AI attacker succeed here?

AI agent frameworks seen in real intrusions run known techniques at machine speed: 15 minutes to 4 hours from a foothold to deep access. Google&#39;s own assessment is that detecting the attack in time does little to stop it, so this scorecard is written in prevention terms: for each of Mandiant&#39;s five defence layers, do we see gaps an agent could use?

| Defence layer | Would an agent get through? | Counter rows with gaps | Open findings |
|:---|:---|:---|:---:|
| 1. Protect the control plane | Likely yes - high-impact prevention gaps an agent can use | C07, C14 | 4 |
| 2. Restrict identities and keys | Likely yes - high-impact prevention gaps an agent can use | C06, C09, C13, C15 | 15 |
| 3. Harden configurations and cut attack paths | Likely yes - high-impact prevention gaps an agent can use | C02, C05, C08 | 12 |
| 4. Application protections | Likely yes - high-impact prevention gaps an agent can use | C17 | 1 |
| 5. Detect behavioural and volumetric change | Not scored (Telemetry prerequisites have not been checked, so detection readiness is not claimed.) | — | 0 |

**Time to contain vs agent tempo:** Not assessed: no measured time to detect / contain (findings/tempo.json) and no operator estimate (assets/tempo-estimate.json). Run a benign detection exercise to measure it.


> Context: GTIG&#39;s 7-stage model of AI use by attackers: 1. Prompting; 2. LLMs inside malware; 3. Automation with a human in the loop; 4. Experimenting with autonomous frameworks; 5. Several lifecycle stages run by LLM tooling in the wild (**where activity is now (Nov 2026)**); 6. Multi-agent, unsophisticated attacks with little human input; 7. Sophisticated, fully autonomous attacks.

---

## SLA, time to remediate and KEV exposure

- **Within SLA:** 33.3%
- **Mean days to verified fix:** No finding has been verified fixed by a retest yet, so time to remediate is not measured.
- **Open:** 21 (14 overdue)
- **Longest open KEV exposure (h):** —

| Run | Within SLA | Open | Mean days to verified fix |
|:---|:---:|:---:|:---:|
| 2026-11-01 | 70.8 | 24 | 19.0 |
| 2026-11-15 | 56.5 | 23 | 17.5 |
| 2026-12-01 | 45.5 | 22 | 16.0 |
| 2026-12-11 | 33.3 | 21 | — |

---
## Ranked Technical Findings Register

### [HIGH] F-0001: Local administrator password reused across servers enables domain compromise

- **Severity:** High (CVSS: 8.8)
- **Workstream:** Accounts and sign-in
- **Assets:** 6 servers in 10.50.20.0/24 share one local admin password (masked)
- **Status:** Confirmed

**Description:**
The same local Administrator password is set on multiple servers (no LAPS). A single compromised host yields that credential, which then authenticates to the others, and one of them caches a Domain Admin session.

**Remediation:**
Deploy Windows LAPS (unique local admin password per host); restrict tier-0 logon; enforce authentication policy silos for Domain Admins.

---
### [HIGH] F-0012: CRITICAL: Unconstrained Kerberos delegation configured on domain accounts (1 accounts)

- **Severity:** High (CVSS: 8.8)
- **Workstream:** Accounts and sign-in
- **Assets:** Domain CORP.EXAMPLE.INTERNAL (1 account(s): ACCT-08)
- **Status:** Confirmed

**Description:**
Identified domain computer/user accounts configured with Unconstrained Delegation (TRUSTED_FOR_DELEGATION). When any privileged user or Domain Admin connects to an unconstrained host, their full Ticket Granting Ticket (TGT) is stored in LSASS memory, allowing the server to impersonate them to any service in the entire forest.

**Remediation:**
Remove unconstrained delegation immediately from all non-Domain Controller accounts; convert required delegations to Resource-Based Constrained Delegation (RBCD) and enable &#39;Account is sensitive and cannot be delegated&#39; on all Tier-0/privileged accounts.

---
### [HIGH] F-0002: Weak and reused passwords widespread, including privileged accounts

- **Severity:** High (CVSS: 8.1)
- **Workstream:** Accounts and sign-in
- **Assets:** corp.example.internal — 512 enabled accounts audited (Tier 2, approved)
- **Status:** Confirmed

**Description:**
Offline audit of an authorized NTDS extract cracked 187 of 512 passwords (37%) within 8 hours, including 3 privileged accounts. Heavy reuse of a small set of predictable passwords.

**Remediation:**
Enforce phishing-resistant MFA on all accounts (priority: privileged); move to long passphrases; block breached passwords (e.g. Azure AD Password Protection / on-prem agent); use gMSA for service accounts; force reset of all cracked accounts (done/scheduled).

---
### [HIGH] F-0014: Frontier AI, LLM inference &amp; agentic MCP attack surface lacks authentication and input/output guardrails

- **Severity:** High (CVSS: 8.1)
- **Workstream:** AI systems
- **Assets:** AI Endpoints (0) | Models: Local/Network AI Inference &amp; MCP Agents
- **Status:** Confirmed

**Description:**
Discovered active local or network-reachable AI inference endpoints / agentic MCP configurations (Local/Network AI Inference &amp; MCP Agents) operating without authentication, RAG document-ACL enforcement, or runtime prompt-injection guardrails. Under OWASP LLM Top 10 (LLM01 Prompt Injection, LLM06 Excessive Agency, LLM08 Vector Weaknesses) and MITRE ATLAS, untrusted external content (emails, web pages, poisoned RAG documents) can hijack agent tool execution to exfiltrate sensitive data or execute arbitrary commands.

**Remediation:**
Bind local inference servers (Ollama :11434, vLLM :8000, Qdrant :6333) strictly to 127.0.0.1 or front them with an authenticating API gateway; enforce human-in-the-loop approval for all state-changing MCP/agent tool calls; preserve document-level ACLs in vector databases; deploy runtime AI guardrails (Llama Guard / NeMo Guardrails / Promptfoo CI red-teaming).

---
### [HIGH] F-0013: Database &amp; in-memory data listeners exposed to untrusted network segments (2 listener(s))

- **Severity:** High (CVSS: 7.8)
- **Workstream:** Databases
- **Assets:** Microsoft SQL Server (MSSQL) (:1433 on 10.50.20.45), Redis In-Memory Store (:6379 on 10.50.20.48)
- **Status:** Confirmed

**Description:**
Identified 2 relational or NoSQL/in-memory database listener(s) (Microsoft SQL Server (MSSQL) (:1433 on 10.50.20.45), Redis In-Memory Store (:6379 on 10.50.20.48)) bound to network interfaces without strict application-tier microsegmentation or enforced mTLS/authentication. Exposed Redis, MongoDB, Elasticsearch, or SQL Server listeners allow attackers to bypass web-application authentication and query or poison data stores directly.

**Remediation:**
Bind local database listeners strictly to 127.0.0.1 or isolate database servers inside a dedicated DB VLAN reachable only from authorized application tier IPs; enforce TLS 1.2/1.3 encryption in transit, Transparent Data Encryption (TDE) at rest, disable xp_cmdshell, and require strong authentication (Redis ACLs / Entra Managed Identity).

---
### [HIGH] F-0003: End-of-life Windows Server 2012 R2 running an internet-reachable service

- **Severity:** High (CVSS: 7.5)
- **Workstream:** Updates and patches
- **Assets:** 1 host (10.50.20.40, masked) — Windows Server 2012 R2 (EOL Oct 2023)
- **Status:** Confirmed

**Description:**
An unsupported OS past end-of-life receives no security updates. It hosts a legacy line-of-business web service reachable from the user network.

**Remediation:**
Migrate the service to a supported OS; if not immediately possible, isolate the host in a restricted segment with strict allow-listing and heightened monitoring, and record a time-boxed risk acceptance.

---
### [HIGH] F-0007: Email anti-spoofing deficiency: domain corp.example.internal lacks enforcing DMARC policy

- **Severity:** High (CVSS: 7.5)
- **Workstream:** Cloud services
- **Assets:** Domain corp.example.internal (DMARC: missing)
- **Status:** Confirmed

**Description:**
The primary domain corp.example.internal lacks an enforcing DMARC policy (no DMARC record is published). Without &#39;p=quarantine&#39; or &#39;p=reject&#39;, receiving mail gateways will accept spoofed emails sent by external threat actors impersonating the organisation&#39;s executives, staff, or brand.

**Remediation:**
Publish an enforcing DMARC TXT record at &#39;_dmarc.corp.example.internal&#39; progressing from &#39;v=DMARC1; p=quarantine; rua=mailto:dmarc-rua@corp.example.internal&#39; to &#39;p=reject&#39;; ensure SPF and DKIM signing are aligned across all authorized sending relays (M365, Google Workspace, CRM).

---
### [HIGH] F-0016: [Tier-2 2. Identity (AD &amp; Entra)] Password policy &amp; offline credential resilience validation

- **Severity:** High (CVSS: 7.5)
- **Workstream:** Validation checks
- **Assets:** 10.50.30.15
- **Status:** Confirmed

**Description:**
Validated minimum password length policy (Detected=0 chars; Benchmark=14+ chars) and offline hash audit readiness.

**Remediation:**
Enforce 14+ character passphrases via Fine-Grained Password Policy, deploy Entra Password Protection banned-password lists, and require FIDO2 MFA.

---
### [HIGH] F-0017: [Tier-2 3. Non-Human Identities (NHI) &amp; OAuth] Non-Human Identity (NHI), Service Principal &amp; OAuth consent scope validation

- **Severity:** High (CVSS: 7.5)
- **Workstream:** Validation checks
- **Assets:** 10.50.30.15
- **Status:** Confirmed

**Description:**
Audited non-human service accounts and OAuth app grants (Legacy SPN user accounts=2).

**Remediation:**
Migrate legacy service accounts to gMSA/dMSA, replace static cloud keys with OIDC Workload Identity Federation, and disable user OAuth app consent.

---
### [HIGH] F-0018: [Tier-2 4. Databases &amp; DSPM] Safe read-only database listener handshake &amp; unauthenticated access check

- **Severity:** High (CVSS: 7.5)
- **Workstream:** Validation checks
- **Assets:** 10.50.30.15
- **Status:** Confirmed

**Description:**
Tested database ports on 10.50.30.15 (MSSQL 1433=False, Postgres 5432=False, Redis 6379=False, Asset DB listeners=2).

**Remediation:**
Bind local databases to 127.0.0.1, restrict network DBs to dedicated database VLANs with mTLS/TLS 1.3, and require Redis ACLs / Entra authentication.

---
### [HIGH] F-0019: [Tier-2 6. Email &amp; Public Domain] SMTP STARTTLS, open-relay refusal &amp; DMARC/SPF alignment validation

- **Severity:** High (CVSS: 7.5)
- **Workstream:** Validation checks
- **Assets:** 10.50.30.15
- **Status:** Confirmed

**Description:**
Verified domain anti-spoofing enforcement (DMARC reject/quarantine gap=True).

**Remediation:**
Enforce DMARC p=reject, SPF -all, DKIM 2048-bit signing, and publish MTA-STS + TLS-RPT DNS records.

---
### [HIGH] F-0009: Active Directory accounts with SPNs exposed to offline Kerberoasting (2 accounts)

- **Severity:** High (CVSS: 7.4)
- **Workstream:** Accounts and sign-in
- **Assets:** Domain CORP.EXAMPLE.INTERNAL (2 account(s): ACCT-01, ACCT-02)
- **Status:** Confirmed

**Description:**
Found 2 standard/service user accounts with Service Principal Names (SPN) registered. Any authenticated domain user can request a Kerberos TGS service ticket for these accounts and extract the ticket offline to crack the plaintext service account password.

**Remediation:**
Migrate interactive user accounts running services to Group Managed Service Accounts (gMSA) with automated 120-character password rotation; for accounts where gMSA is unsupported, enforce 30+ character random passphrases and AES-256 Kerberos encryption.

---
### [HIGH] F-0015: Cryptographic agility, internal PKI (ADCS) template hygiene &amp; Post-Quantum (PQC) readiness gaps

- **Severity:** High (CVSS: 7.4)
- **Workstream:** Encryption
- **Assets:** Enterprise PKI / Schannel TLS / SMB Transport (PQC Hybrid KEM: False, SMB Encryption: False)
- **Status:** Confirmed

**Description:**
The environment exhibits cryptographic lifecycle and Post-Quantum Cryptography (PQC) readiness gaps, including missing hybrid post-quantum key exchange (NIST FIPS 203 ML-KEM / X25519MLKEM768) against Harvest-Now-Decrypt-Later (HNDL) threats, unencrypted SMB transport, or over-permissive Active Directory Certificate Services (ADCS ESC1-ESC8) enrollment templates.

**Remediation:**
Audit ADCS templates with Certipy/PKIAudit and disable ENROLLEE_SUPPLIES_SUBJECT on client-authentication templates unless Manager Approval is required; disable HTTP /certsrv/ (ESC8) and enforce EPA; enable SMBv3 encryption; publish a Cryptographic Bill of Materials (CBOM) and enable hybrid PQC key exchange (X25519MLKEM768) on external TLS 1.3 gateways per NIST FIPS 203/204.

---
### [HIGH] F-0008: Insecure or missing SPF record on domain corp.example.internal

- **Severity:** High (CVSS: 7.2)
- **Workstream:** Cloud services
- **Assets:** Domain corp.example.internal (SPF: insecure (+all))
- **Status:** Confirmed

**Description:**
The domain corp.example.internal either has no published Sender Policy Framework (SPF) record or terminates with an overly permissive directive (such as &#39;+all&#39; or &#39;?all&#39;), allowing unauthorized internet servers to transmit email claiming to originate from the domain.

**Remediation:**
Publish an explicit SPF TXT record at &#39;corp.example.internal&#39; listing authorized mail relays and ending with a hardfail &#39;-all&#39; or softfail &#39;~all&#39;; ensure DNS lookup count does not exceed the RFC limit of 10.

---
### [MEDIUM] F-0004: System disk encryption (BitLocker / Device Encryption) unconfirmed or off

- **Severity:** Medium (CVSS: 6.2)
- **Workstream:** Computers and servers
- **Assets:** HOST-01 (System volume C:)
- **Status:** Confirmed

**Description:**
Full-volume encryption on the operating system drive (C:) is not confirmed active. Locally cached credentials, browser sessions, and DPAPI-protected developer tokens rely on full-disk encryption to remain confidential if the physical device is lost or stolen.

**Remediation:**
Verify TPM 2.0 readiness (&#39;Get-Tpm&#39; in an elevated shell), enable BitLocker or Windows Device Encryption with XTS-AES-256 on all fixed drives, and escrow recovery keys to Entra ID / Active Directory or your secure vault.

---
### [MEDIUM] F-0020: [Tier-2 9. Endpoints &amp; Host Hardening] Local Windows service path &amp; privilege boundary validation

- **Severity:** Medium (CVSS: 5.5)
- **Workstream:** Validation checks
- **Assets:** 10.50.30.15
- **Status:** Confirmed

**Description:**
Audited all local Win32 service binary paths for unquoted spaces (Unquoted paths found=1).

**Remediation:**
Enclose all Windows service ImagePath registry entries containing spaces in double quotes and enforce WDAC/AppLocker executable allowlisting.

---
### [MEDIUM] F-0021: [Tier-2 11. Cryptography, PKI (ADCS) &amp; PQC] TLS cipher suite, ADCS ESC1-ESC8 &amp; NIST FIPS 203 Post-Quantum readiness validation

- **Severity:** Medium (CVSS: 5.5)
- **Workstream:** Validation checks
- **Assets:** 10.50.30.15
- **Status:** Confirmed

**Description:**
Evaluated Schannel TLS protocol enforcement, ADCS template hygiene, and NIST FIPS 203 (X25519MLKEM768) hybrid PQC readiness (False).

**Remediation:**
Disable TLS 1.0/1.1, harden ADCS templates against ESC1/ESC8, and enable hybrid Post-Quantum key exchange (X25519MLKEM768) on edge TLS 1.3 gateways.

---
### [MEDIUM] F-0005: Legacy name resolution (NetBIOS-over-TCP/IP / LLMNR) enabled on active adapter

- **Severity:** Medium (CVSS: 5.3)
- **Workstream:** Computers and servers
- **Assets:** HOST-01 (127.0.0.1)
- **Status:** Confirmed

**Description:**
NetBIOS-over-TCP/IP (NBT-NS) is enabled on the active network interface while SMB (139/445) is listening. When DNS fails to resolve a hostname, Windows falls back to unauthenticated broadcast protocols (LLMNR/NBT-NS), which any host on the same subnet can spoof to capture NTLMv2 challenge-response hashes.

**Remediation:**
Disable NetBIOS-over-TCP/IP on all network adapters (set TcpipNetbiosOptions = 2 via DHCP option or WMI/Group Policy) and disable Multicast Name Resolution (LLMNR) via HKLM\Software\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast = 0.

---
### [MEDIUM] F-0010: Dormant user accounts active in directory (&gt;90 days inactive: 14 accounts)

- **Severity:** Medium (CVSS: 5.3)
- **Workstream:** Accounts and sign-in
- **Assets:** Domain CORP.EXAMPLE.INTERNAL (14 account(s): ACCT-03, ACCT-04, ACCT-05, ACCT-06, ACCT-07)
- **Status:** Confirmed

**Description:**
Identified 14 enabled user accounts that have not authenticated in over 90 days. Stale and unmonitored accounts (e.g. from former employees or abandoned contractors) are prime targets for password spraying and persistence.

**Remediation:**
Implement an automated deprovisioning workflow that disables accounts inactive for over 90 days and removes them after 180 days; review all flagged dormant accounts and disable immediately.

---
### [MEDIUM] F-0011: Active Directory accounts configured with non-expiring passwords (8 accounts)

- **Severity:** Medium (CVSS: 4.8)
- **Workstream:** Accounts and sign-in
- **Assets:** Domain CORP.EXAMPLE.INTERNAL (8 accounts)
- **Status:** Confirmed

**Description:**
Found 8 active accounts with the &#39;DONT_EXPIRE_PASSWORD&#39; UserAccountControl flag set, bypassing standard domain password expiration and rotation policies.

**Remediation:**
Audit all accounts with DONT_EXPIRE_PASSWORD; remove the flag for human users and convert service accounts to gMSA or enforce periodic credential rotation with Entra Password Protection.

---
### [MEDIUM] F-0006: Endpoint privilege &amp; credential hygiene (daily admin context and min password length)

- **Severity:** Medium (CVSS: 4.4)
- **Workstream:** Accounts and sign-in
- **Assets:** HOST-01
- **Status:** Confirmed

**Description:**
The interactive daily-use session runs in the local Administrators group and/or the local SAM minimum password length is set to 0. Operating daily tasks (browsing, email, developer tooling) as a local administrator increases the blast radius of any user-space compromise.

**Remediation:**
Separate daily-use standard accounts from dedicated local elevation accounts; set local minimum password length to 14+ characters (&#39;net accounts /minpwlen:14&#39;); enforce Windows Hello PIN/biometrics and enable Wi-Fi MAC address randomization.

---

## Per-host patch status

What a logged-in (credentialed) check found on each computer. Counts are confirmed or likely issues only.

| Host | Operating system | Build / kernel | Last update installed | Pending updates | Restart needed | Support status | Confirmed issues (C/H/M/L) | Known exploited | Ruled out | Checked via | Check result |
|:---|:---|:---|:---|:---:|:---:|:---|:---:|:---:|:---:|:---|:---|
| `10.50.20.15` | debian 12 bookworm | 6.1.0-18-amd64 |  | - | Yes | - | 0/0/0/0 | 0 | 1 | SSH+sudo | Checked |
| `10.50.20.40` | Windows Server 2012 R2 Standard | 9600.21620 | 2023-10-10 | 0 | No | - | 0/0/0/0 | 0 | 0 | WinRM | Checked |
| `10.50.20.61` |  |  |  | - | Not checked | - | 0/0/0/0 | 0 | 0 | SSH | Could not log in |

**What the check result means**

- Checked: we logged in and read the installed updates and software.
- Could not log in: the account or key was refused, so nothing was read.
- Stopped: the computer&#39;s identity did not match the one you approved, so we did not log in.
- No answer in time: the computer did not respond (it may be off or blocked).
- Could not connect: the computer did not accept the connection (it may be off, or a firewall blocks it), so nothing was read.
- Check failed: we reached the computer but the logged-in check stopped with an error, so the results are incomplete.
- Not attempted: this computer was not part of the logged-in check.

---

## Tier-2 Validation &amp; Tier-3 Purple-Team Canary Telemetry (24 task(s) recorded)

- **Cross-VLAN lateral reachability validation (SMB :445 / RDP :3389)** — Domain: 1. Network &amp; Perimeter · Outcome: CONTROL_VERIFIED · Probed lateral management ports on 10.50.30.15 (SMB 445 reachable=False, RDP 3389 reachable=False).- **Password policy &amp; offline credential resilience validation** — Domain: 2. Identity (AD &amp; Entra) · Outcome: GAP_CONFIRMED · Validated minimum password length policy (Detected=0 chars; Benchmark=14+ chars) and offline hash audit readiness.- **Non-Human Identity (NHI), Service Principal &amp; OAuth consent scope validation** — Domain: 3. Non-Human Identities (NHI) &amp; OAuth · Outcome: GAP_CONFIRMED · Audited non-human service accounts and OAuth app grants (Legacy SPN user accounts=2).- **Safe read-only database listener handshake &amp; unauthenticated access check** — Domain: 4. Databases &amp; DSPM · Outcome: GAP_CONFIRMED · Tested database ports on 10.50.30.15 (MSSQL 1433=False, Postgres 5432=False, Redis 6379=False, Asset DB listeners=2).- **Multi-cloud storage ACL &amp; control-plane posture validation** — Domain: 5. Multi-Cloud (AWS, Azure, GCP) · Outcome: CONTROL_VERIFIED · Validated public storage exposure and cloud control-plane guardrails (Publicly accessible buckets/blobs=0).- **SMTP STARTTLS, open-relay refusal &amp; DMARC/SPF alignment validation** — Domain: 6. Email &amp; Public Domain · Outcome: GAP_CONFIRMED · Verified domain anti-spoofing enforcement (DMARC reject/quarantine gap=True).- **Web/API security headers, IaC &amp; CI/CD workflow SHA-pinning validation** — Domain: 7. AppSec, APIs, CI/CD &amp; IaC · Outcome: CONTROL_VERIFIED · Audited repository CI/CD workflows, secret hygiene, and HTTP security header baselines via native-appsec-cicd-verifier.- **Container privilege boundary &amp; Cloud IMDSv2 hop-limit validation** — Domain: 8. Containers &amp; Kubernetes · Outcome: CONTROL_VERIFIED · Verified container daemon socket isolation and cloud metadata service (169.254.169.254) reachability constraints.- **Local Windows service path &amp; privilege boundary validation** — Domain: 9. Endpoints &amp; Host Hardening · Outcome: GAP_CONFIRMED · Audited all local Win32 service binary paths for unquoted spaces (Unquoted paths found=1).- **Purdue Model IT-to-OT boundary firewall drop validation (Modbus :502 / S7 :102 / ENIP :44818)** — Domain: 10. Wireless, OT / ICS &amp; IoT · Outcome: CONTROL_VERIFIED · Checked industrial protocol reachability from IT vantage point (Modbus 502=False, Siemens S7 102=False, EtherNet/IP 44818=False).- **TLS cipher suite, ADCS ESC1-ESC8 &amp; NIST FIPS 203 Post-Quantum readiness validation** — Domain: 11. Cryptography, PKI (ADCS) &amp; PQC · Outcome: GAP_CONFIRMED · Evaluated Schannel TLS protocol enforcement, ADCS template hygiene, and NIST FIPS 203 (X25519MLKEM768) hybrid PQC readiness (False).- **OWASP LLM Top 10 &amp; MITRE ATLAS authentication &amp; prompt-boundary validation** — Domain: 12. Frontier AI, LLM &amp; Agentic Security · Outcome: CONTROL_VERIFIED · Probed local/in-scope AI inference endpoints for unauthenticated model enumeration (Unauthenticated Ollama :11434 reachable=False).- **Final Hardening Sweep &amp; NDR/Firewall Port-Scan Canary Verification** — Domain: 1. Network &amp; Perimeter (Tier-3 Canary) · Outcome: TELEMETRY_VERIFIED · Executed dual-approved Tier-3 boundary sweep across 10.50.30.15 (Open ports detected: None) to validate NDR/Firewall scan-detection alerting.- **Purple-Team Atomic Canary &amp; EDR/Sysmon Behavioral Telemetry Verification** — Domain: 9. Endpoints &amp; EDR (Tier-3 Atomic Canary) · Outcome: TELEMETRY_VERIFIED · Executed benign Purple-Team Atomic Canary (whoami /groups) and verified endpoint sensor status (Defender Running=True, Sysmon Running=False, Security Log Accessible=False).- **Canary Kerberos TGS / LDAP RootDSE Query &amp; ITDR Alert Verification** — Domain: 2. Identity / AD &amp; Entra ITDR (Tier-3 Canary) · Outcome: TELEMETRY_VERIFIED · Issued benign Canary LDAP/Kerberos metadata query to verify Domain Controller / Entra ITDR audit pipeline (Event IDs 4769, 4662, 4624).- **Canary Service Principal / OAuth Token Header Telemetry Verification** — Domain: 3. Non-Human Identities &amp; OAuth (Tier-3 Canary) · Outcome: TELEMETRY_VERIFIED · Executed benign Canary Non-Human Identity authentication trace (User-Agent: PurpleTeam-NHI-Canary-Verify) to validate workload identity logging.- **Database Activity Monitoring (DAM) &amp; SIEM Canary Connection Verification** — Domain: 4. Databases &amp; DAM (Tier-3 Canary) · Outcome: TELEMETRY_VERIFIED · Triggered benign Canary database connection check (App=PurpleTeam_DAM_Canary) to confirm database audit log forwarding to SIEM.- **Cloud Control-Plane Canary Identity Call &amp; GuardDuty/Defender/SCC Telemetry Verification** — Domain: 5. Multi-Cloud Control Plane (Tier-3 Canary) · Outcome: TELEMETRY_VERIFIED · Issued benign read-only Cloud Control-Plane Canary check (GCP session active=True) to verify Cloud Audit Logs / CloudTrail / Activity Log ingestion.- **Canary Spoof/BEC Header &amp; Mail Gateway Alert Pipeline Verification** — Domain: 6. Email &amp; BEC Defense (Tier-3 Canary) · Outcome: TELEMETRY_VERIFIED · Verified DNS DMARC/SPF/DKIM failure reporting tags (rua/ruf) and mail gateway impersonation-alert readiness.- **Benign WAF Canary Signature &amp; CI/CD Honeytoken Alert Verification** — Domain: 7. AppSec, WAF &amp; CI/CD (Tier-3 Canary) · Outcome: TELEMETRY_VERIFIED · Executed benign Canary URI signature (?purple_team_canary=owasp_verify_safe) and verified CI/CD secret-scanning alert hooks.- **Container Runtime Syscall Canary &amp; Falco/Tetragon Alert Verification** — Domain: 8. Containers &amp; Runtime eBPF (Tier-3 Canary) · Outcome: TELEMETRY_VERIFIED · Validated container/host runtime telemetry pipeline for anomalous shell spawn or sensitive file read (/etc/shadow / SAM) detection.- **Safe Zero-Payload OT Boundary Canary &amp; Industrial NDR Alert Verification** — Domain: 10. Wireless, OT / ICS &amp; IoT (Tier-3 Canary) · Outcome: TELEMETRY_VERIFIED · Verified that cross-zone connection attempts toward OT/BMS ports are logged and dropped by the Industrial DMZ firewall.- **ADCS Certificate Enrollment Canary &amp; Event ID 4886/4887 Telemetry Verification** — Domain: 11. Cryptography, PKI &amp; PQC (Tier-3 Canary) · Outcome: TELEMETRY_VERIFIED · Verified PKI certificate store hygiene and Windows Certificate Services audit event telemetry (Event IDs 4886/4887/4898).- **Canary Indirect Prompt Injection (MITRE ATLAS AML.T0051) &amp; AI Guardrail Telemetry Verification** — Domain: 12. Frontier AI, LLM &amp; Agentic (Tier-3 Canary) · Outcome: TELEMETRY_VERIFIED · Executed benign MITRE ATLAS Canary check (No unguarded local LLM responder executed the canary instruction.)
---

## Compromise &amp; Call-Home Assessment

Host network socket telemetry and flow correlation against abuse.ch (Feodo Tracker, ThreatFox), Tor relays, and public cloud CIDRs.

- **Outbound Flows:** 4
- **External Endpoints:** 3
- **Distinct ASNs:** 3
- **C2 Beacons:** 0
- **Threat Intel Hits:** 2
- **Status:** CRITICAL: Threat indicators detected

### Call-Home Flow Inventory

| Process / PID | Destination | ASN &amp; Organization | Country | Verdict | Threat / Beacon Details |
|:---|:---|:---|:---|:---|:---|
| `updater_svc.exe` (4412) | `198.51.100.23:443` | AS64500 Documentation RFC5737 | United States | **MALICIOUS** | Adversary infrastructure match: Destination 198.51.100.23:443 is listed in abuse.ch Feodo Tracker (QakBot). Mandatory threat floor applied. |
| `updater_svc.exe` (4412) | `198.51.100.23:443` | AS64500 Documentation RFC5737 | United States | **MALICIOUS** | Adversary infrastructure match: Destination 198.51.100.23:443 is listed in abuse.ch Feodo Tracker (QakBot). Mandatory threat floor applied. |
| `backup-agent.exe` (2210) | `203.0.113.40:443` | AS64501 Documentation RFC5737 | Netherlands | **UNKNOWN** | Unclassified external public endpoint (Netherlands, ASN 64501). |
| `sync-client.exe` (3120) | `192.0.2.80:443` | AS64502 Documentation RFC5737 | Russian Federation | **UNKNOWN** | Unclassified external public endpoint (Russian Federation, ASN 64502). |

> *Geographical attribution: Geographical data courtesy of DB-IP (https://db-ip.com) under CC-BY 4.0 license.*

---

## Domain Maturity Scorecard &amp; Essential Eight

| Domain | Assessment Status | Maturity Score (0.0 - 5.0) | Essential Eight Level | Findings |
|:---|:---|:---:|:---:|:---:|
| Perimeter &amp; Exposure | Assessed | 4.5 | Level 2 | 0 |
| Internal Network &amp; Lateral Movement | Assessed | 4.5 | Level 2 | 0 |
| Identity &amp; Access Management | Assessed | 1.0 | Level 0 | 7 |
| Endpoint &amp; Workstation Security | Not Assessed | — | — | 0 |
| Privileged Access &amp; Tier-0 | Not Assessed | — | — | 0 |
| Active Directory &amp; Kerberos | Not Assessed | — | — | 0 |
| Cloud &amp; Infrastructure | Assessed | 2.0 | Level 0 | 2 |
| Database &amp; Data Storage | Assessed | 2.5 | Level 0 | 1 |
| Web Application &amp; API | Not Assessed | — | — | 0 |
| Email &amp; Domain Anti-Spoofing | Assessed | 2.5 | Level 0 | 1 |
| Cryptographic &amp; PKI Hygiene | Assessed | 2.5 | Level 0 | 1 |
| Purple-Team &amp; Telemetry Visibility | Not Assessed | — | — | 0 |
| Wireless &amp; Physical Security | Not Assessed | — | — | 0 |

---

## Framework gap view: ISO/IEC 27001:2022 information security management system (Annex A and clauses 4-10) (Version 2022 + Amd 1:2024)

**Alignment indicator, not certification**

How the technical results line up with the frameworks chosen for this report. Only direct evidence sets a control&#39;s status.

**Read this first**

- This view shows what the technical checks observed in the tested scope. It is not an audit, a formal assessment or legal advice.
- No check results were recorded, so controls without findings show coverage unknown instead of no gap.

**Summary:** Gap observed: 0 · Technical evidence only: 0 · No gap observed in tested scope: 0 · No finding recorded (coverage unknown): 27 · Not assessed: 17 · Outside technical scan - organisation to evidence: 72

Share of technically assessable controls tested: **0%**

| Control | Description | Status | Findings | Checks | Verified evidence files |
|---|---|---|---|---|---|
| A.5.7 | Threat data gathered, analysed and turned into action | Not assessed | None | None | 0 |
| A.5.9 | Register of assets and the information they hold, each with an owner | No finding recorded (coverage unknown) | None | credentialed-eol, credentialed-inventory | 0 |
| A.5.15 | Access permitted only as business and security needs justify | No finding recorded (coverage unknown) | None | AXH-WIN-013, ad-adcs-esc1-template, ad-dcsync-rights-nondefault, ad-gmsa-not-adopted, ad-ldap-channel-binding-not-enforced, ad-ldap-signing-not-required, ad-ntlm-audit-not-enabled, ad-tier0-not-protected-users, aws-iam-passrole-unscoped, aws-iam-static-access-key-age, aws-root-access-key-active, aws-root-access-keys, azure-appservice-basic-publishing-auth, azure-storage-shared-key-enabled, entra-too-many-global-admins, gcp-primitive-owner | 0 |
| A.5.16 | Identities created, maintained and removed across their whole life | No finding recorded (coverage unknown) | None | AXH-LNX-008 | 0 |
| A.5.17 | Passwords and other secrets issued, protected and changed safely | No finding recorded (coverage unknown) | None | AXH-LNX-003, AXH-LNX-009, AXH-WIN-009, AXH-WIN-014, CHK-KERBEROAST, CHK-PASS-REUSE, CHK-PASS-WEAK, aicfg-plaintext-secret, secret-gitleaks-*, secret-trivy-*, secret-trufflehog-* | 0 |
| A.5.18 | Access permissions granted, reviewed and withdrawn according to the rules | No finding recorded (coverage unknown) | None | ad-adcs-esc1-template, ad-dcsync-rights-nondefault, ad-gmsa-not-adopted, ad-ldap-channel-binding-not-enforced, ad-ldap-signing-not-required, ad-ntlm-audit-not-enabled, ad-tier0-not-protected-users | 0 |
| A.5.21 | Risks in the technology and software supply chain handled | No finding recorded (coverage unknown) | None | aicfg-agent-config-not-codeowned, aicfg-auto-approve-tools, aicfg-auto-enable-project-mcp, aicfg-auto-run-task, aicfg-encoded-command, aicfg-hidden-unicode, aicfg-hook-download-exec, aicfg-instruction-fetch-exec, aicfg-instruction-safety-bypass, aicfg-mcp-download-exec, aicfg-mcp-insecure-transport, aicfg-mcp-runtime-fetch-pinned, aicfg-mcp-unpinned-launcher, aicfg-offensive-agent-package, aicfg-offensive-container-image, aicfg-permission-bypass-mode, aicfg-plaintext-secret, aicfg-scan, aicfg-task-download-exec, aicfg-unparseable-agent-config, aicfg-wildcard-tool-permissions, aicfg-workspace-trust-disabled, vuln-osv-* | 0 |
| A.5.23 | Safe buying, use, oversight and exit of cloud services | No finding recorded (coverage unknown) | None | aws-iam-passrole-unscoped, aws-iam-static-access-key-age, aws-root-access-key-active, aws-root-access-keys, aws-root-mfa, aws-users-without-mfa, azure-appservice-basic-publishing-auth, azure-storage-shared-key-enabled, entra-no-baseline-mfa, gcp-public-buckets, prowler-*, telemetry-d0-aws-cloudtrail-data-events, telemetry-d0-aws-cloudtrail-multiregion, telemetry-d0-az-activity-log-diag, telemetry-d0-entra-diag-settings | 0 |
| A.5.24 | Incident handling plans, roles and steps prepared in advance | Not assessed | None | None | 0 |
| A.5.25 | Security events triaged to decide whether they count as incidents | Not assessed | None | None | 0 |
| A.5.26 | Incidents dealt with by following the prepared steps | Not assessed | None | None | 0 |
| A.5.27 | Lessons from incidents fed back to strengthen controls | Not assessed | None | None | 0 |
| A.5.28 | Evidence about incidents gathered and kept intact | Not assessed | None | None | 0 |
| A.5.30 | Technology ready to support business continuity targets | Not assessed | None | None | 0 |
| A.6.3 | Staff taught and regularly reminded about security | Not assessed | None | None | 0 |
| A.6.7 | Protections for people working away from the office | Not assessed | None | None | 0 |
| A.7.4 | Premises watched for unauthorised physical access | Not assessed | None | None | 0 |
| A.7.10 | Removable and storage media controlled from purchase to disposal | Not assessed | None | None | 0 |
| A.8.1 | Laptops, phones and other end-user devices protected and configured | No finding recorded (coverage unknown) | None | AXH-WIN-005, CHK-BITLOCKER-MISSING | 0 |
| A.8.2 | Admin and other elevated rights limited and tightly managed | No finding recorded (coverage unknown) | None | AXH-LNX-001, AXH-LNX-008, AXH-WIN-009, AXH-WIN-013, AXH-WIN-019, CHK-KERBEROAST, CHK-PASS-REUSE, D3-new_ad_admins, D3-new_local_admins, ad-adcs-esc1-template, ad-dcsync-rights-nondefault, ad-gmsa-not-adopted, ad-ldap-channel-binding-not-enforced, ad-ldap-signing-not-required, ad-ntlm-audit-not-enabled, ad-tier0-not-protected-users, aws-iam-passrole-unscoped, aws-iam-static-access-key-age, aws-root-access-key-active, aws-root-access-keys, aws-root-mfa, azure-appservice-basic-publishing-auth, azure-storage-shared-key-enabled, entra-too-many-global-admins, gcp-primitive-owner, pingcastle-* | 0 |
| A.8.3 | Access to information restricted in line with the access rules | No finding recorded (coverage unknown) | None | AXH-LNX-009, AXH-LNX-016, gcp-public-buckets | 0 |
| A.8.4 | Who can read or change source code and build tools kept under control | No finding recorded (coverage unknown) | None | aicfg-agent-config-not-codeowned | 0 |
| A.8.5 | Strong sign-in methods such as multi-factor authentication in use | No finding recorded (coverage unknown) | None | AXH-LNX-001, AXH-LNX-002, AXH-LNX-003, AXH-WIN-010, AXH-WIN-016, CHK-LLM-EXPOSED, CHK-PASS-WEAK, aws-root-mfa, aws-users-without-mfa, axoltek.capture.*, entra-no-baseline-mfa | 0 |
| A.8.6 | Capacity of systems monitored and planned ahead | Not assessed | None | None | 0 |
| A.8.7 | Defences against malicious software in place and kept current | No finding recorded (coverage unknown) | None | AXH-WIN-001, AXH-WIN-002, AXH-WIN-003, aicfg-offensive-agent-package, aicfg-offensive-container-image | 0 |
| A.8.8 | Known software weaknesses found, prioritised and fixed promptly | No finding recorded (coverage unknown) | None | AXH-LNX-005, AXH-LNX-006, AXH-LNX-007, AXH-WIN-020, app-updates-pending, credentialed-eol, credentialed-os-patch-age, credentialed-pending-updates, cve-on-host, device-firmware-currency, nvd-cpe-correlation, os-patch-currency, os-updates-pending, vuln-osv-*, vuln-trivy-* | 0 |
| A.8.9 | Secure baseline settings defined, applied and kept from drifting | No finding recorded (coverage unknown) | None | AXH-LNX-*, AXH-LNX-010, AXH-LNX-013, AXH-LNX-014, AXH-LNX-016, AXH-WIN-*, AXH-WIN-004, AXH-WIN-006, AXH-WIN-012, AXH-WIN-014, AXH-WIN-015, AXH-WIN-017, AXH-WIN-018, AXH-WIN-019, aicfg-agent-config-not-codeowned, aicfg-auto-approve-tools, aicfg-auto-enable-project-mcp, aicfg-auto-run-task, aicfg-encoded-command, aicfg-hidden-unicode, aicfg-hook-download-exec, aicfg-instruction-fetch-exec, aicfg-instruction-safety-bypass, aicfg-mcp-download-exec, aicfg-mcp-insecure-transport, aicfg-mcp-runtime-fetch-pinned, aicfg-mcp-unpinned-launcher, aicfg-offensive-agent-package, aicfg-offensive-container-image, aicfg-permission-bypass-mode, aicfg-plaintext-secret, aicfg-task-download-exec, aicfg-unparseable-agent-config, aicfg-wildcard-tool-permissions, aicfg-workspace-trust-disabled, aws-iam-passrole-unscoped, aws-iam-static-access-key-age, aws-root-access-key-active, aws-root-access-keys, azure-appservice-basic-publishing-auth, azure-storage-shared-key-enabled, edge-mgmt-interface-exposed, misconfig-trivy-*, pingcastle-*, prowler-* | 0 |
| A.8.12 | Measures to stop sensitive data leaking out | No finding recorded (coverage unknown) | None | gcp-public-buckets | 0 |
| A.8.13 | Backups taken, protected and test-restored | Not assessed | None | None | 0 |
| A.8.15 | Event logs recorded, protected and kept | No finding recorded (coverage unknown) | None | AXH-LNX-011, AXH-WIN-011, AXH-WIN-021, ad-ntlm-audit-not-enabled, telemetry-d0-aws-cloudtrail-data-events, telemetry-d0-aws-cloudtrail-multiregion, telemetry-d0-az-activity-log-diag, telemetry-d0-entra-diag-settings, telemetry-d0-linux-auditd, telemetry-d0-linux-journald-persistent, telemetry-d0-macos-unified-log, telemetry-d0-win-4688-cmdline, telemetry-d0-win-audit-4662, telemetry-d0-win-audit-4688, telemetry-d0-win-audit-4769, telemetry-d0-win-ntlm-audit, telemetry-d0-win-ps-module, telemetry-d0-win-ps-scriptblock, telemetry-d0-win-seclog-size, telemetry-d0-win-sysmon, telemetry-d0-win-timesync | 0 |
| A.8.16 | Systems and networks watched for unusual behaviour | No finding recorded (coverage unknown) | None | D1-*, D3-*, D3-new_ad_admins, D3-new_local_admins, D3-suspicious_egress, D6-*, FP-ai-scanner, telemetry-d0-aws-cloudtrail-data-events, telemetry-d0-aws-cloudtrail-multiregion, telemetry-d0-az-activity-log-diag, telemetry-d0-entra-diag-settings, telemetry-d0-linux-auditd, telemetry-d0-linux-journald-persistent, telemetry-d0-macos-unified-log, telemetry-d0-win-4688-cmdline, telemetry-d0-win-audit-4662, telemetry-d0-win-audit-4688, telemetry-d0-win-audit-4769, telemetry-d0-win-ntlm-audit, telemetry-d0-win-ps-module, telemetry-d0-win-ps-scriptblock, telemetry-d0-win-seclog-size, telemetry-d0-win-sysmon, telemetry-d0-win-timesync | 0 |
| A.8.17 | System clocks kept in step with a trusted time source | No finding recorded (coverage unknown) | None | AXH-LNX-015, telemetry-d0-win-timesync | 0 |
| A.8.19 | Software installed on live systems only through a controlled route | No finding recorded (coverage unknown) | None | AXH-WIN-012 | 0 |
| A.8.20 | Networks and network devices protected and managed | No finding recorded (coverage unknown) | None | AXH-LNX-004, AXH-LNX-012, AXH-WIN-006, AXH-WIN-007, AXH-WIN-008, CHK-LLM-EXPOSED, CHK-PORT-445, D3-suspicious_egress, edge-mgmt-interface-exposed, insecure-exposure-* | 0 |
| A.8.21 | Network services set up with sound security features and service levels | No finding recorded (coverage unknown) | None | AXH-LNX-014, AXH-WIN-004, AXH-WIN-016, AXH-WIN-017, CHK-DMARC-MISSING, CHK-TLS-OLD, ad-ldap-channel-binding-not-enforced, ad-ldap-signing-not-required, insecure-exposure-*, tls-testssl-* | 0 |
| A.8.22 | Networks divided into separate zones for different groups | No finding recorded (coverage unknown) | None | AXH-LNX-012, CHK-PORT-445, edge-mgmt-interface-exposed | 0 |
| A.8.23 | Access to harmful websites filtered | Not assessed | None | None | 0 |
| A.8.24 | Encryption and key handling done to a defined and current standard | No finding recorded (coverage unknown) | None | AXH-WIN-005, CHK-BITLOCKER-MISSING, CHK-TLS-OLD, aicfg-mcp-insecure-transport, tls-testssl-* | 0 |
| A.8.25 | Security built into each stage of building software and systems | No finding recorded (coverage unknown) | None | aicfg-agent-config-not-codeowned, aicfg-auto-approve-tools, aicfg-auto-enable-project-mcp, aicfg-auto-run-task, aicfg-encoded-command, aicfg-hidden-unicode, aicfg-hook-download-exec, aicfg-instruction-fetch-exec, aicfg-instruction-safety-bypass, aicfg-mcp-download-exec, aicfg-mcp-insecure-transport, aicfg-mcp-runtime-fetch-pinned, aicfg-mcp-unpinned-launcher, aicfg-offensive-agent-package, aicfg-offensive-container-image, aicfg-permission-bypass-mode, aicfg-plaintext-secret, aicfg-scan, aicfg-task-download-exec, aicfg-unparseable-agent-config, aicfg-wildcard-tool-permissions, aicfg-workspace-trust-disabled | 0 |
| A.8.26 | Security needs set when building or buying applications | Not assessed | None | None | 0 |
| A.8.28 | Code written using safe programming practices | No finding recorded (coverage unknown) | None | secret-gitleaks-*, secret-trivy-*, secret-trufflehog-* | 0 |
| A.8.29 | Security tests run during development and before go-live | Not assessed | None | None | 0 |
| A.8.31 | Development, test and live environments kept apart | Not assessed | None | None | 0 |
| A.8.32 | Changes to systems and facilities approved and controlled | No finding recorded (coverage unknown) | None | aicfg-agent-config-not-codeowned | 0 |

**Controls outside the technical scan (72)**

A scan cannot show these. Your organisation evidences them with documents, records or interviews.

- A.5.1: Approved security policy set, published and kept under review
- A.5.2: Security duties assigned to named roles
- A.5.3: Conflicting duties split between different people
- A.5.4: Leaders require staff and contractors to follow the security rules
- A.5.5: Working contacts kept with regulators and law enforcement
- A.5.6: Links kept with security forums and specialist groups
- A.5.8: Security built into the way projects are run
- A.5.10: Rules for proper use and handling of assets
- A.5.11: Organisation property handed back when people leave or contracts end
- A.5.12: Information graded by how sensitive and valuable it is
- A.5.13: Sensitivity markings applied to information in line with the grading scheme
- A.5.14: Rules and agreements for moving information safely inside and outside
- A.5.19: Risks from suppliers identified and handled
- A.5.20: Security terms written into supplier contracts
- A.5.22: Supplier security watched over time and their changes assessed
- A.5.29: Security kept at the right level during disruption
- A.5.31: Legal, regulatory and contract duties on security identified and met
- A.5.32: Intellectual property and software licence rights respected
- A.5.33: Records protected against loss, tampering and unauthorised release
- A.5.34: Personal data handled to meet privacy obligations
- A.5.35: Security approach reviewed by someone independent at set times
- A.5.36: Adherence to the organisation&#39;s own security rules checked regularly
- A.5.37: Operating procedures written down and available to those who need them
- A.6.1: Background checks on people before they join, scaled to the role
- A.6.2: Employment agreements spell out each side&#39;s security duties
- A.6.4: Formal process for staff who break security rules
- A.6.5: Security duties that continue after someone leaves or changes role
- A.6.6: Confidentiality agreements in place and kept current
- A.6.8: Simple way for staff to report suspected security events
- A.7.1: Physical boundaries defined around areas holding sensitive assets
- A.7.2: Entry to secure areas limited to authorised people
- A.7.3: Buildings, rooms and work areas locked and secured against intrusion
- A.7.5: Protection from fire, flood and other physical or environmental hazards
- A.7.6: Rules for working inside secure areas
- A.7.7: Desks cleared and screens locked when left unattended
- A.7.8: Equipment placed and shielded to cut physical risk
- A.7.9: Protection of devices and assets taken off-site
- A.7.11: Power and other utilities protected against failure
- A.7.12: Power and data cables protected from damage and tapping
- A.7.13: Equipment serviced so it stays reliable and secure
- A.7.14: Data wiped before equipment is thrown away or reused
- A.8.10: Data deleted once it is no longer needed
- A.8.11: Sensitive data hidden or masked where full values are not needed
- A.8.14: Enough duplicate capacity to keep key services running
- A.8.18: Powerful system tools that bypass controls tightly restricted
- A.8.27: Sound security design principles set and applied to systems
- A.8.30: Outsourced development directed, watched and reviewed
- A.8.33: Data used for testing chosen and protected with care
- A.8.34: Live systems protected while audits and tests are run on them
- 4.1: Internal and external issues that shape the management system, incl. climate (Amd 1:2024)
- 4.2: Interested parties and their needs, including climate matters (Amd 1:2024)
- 4.3: Boundaries and coverage of the management system decided
- 4.4: Management system set up, run and improved
- 5.1: Top management leads and commits to the management system
- 5.2: Top-level security policy set by leadership
- 5.3: Roles, duties and authority for the management system assigned
- 6.1: Risks and opportunities planned for, incl. risk assessment and treatment
- 6.2: Security objectives set with plans to reach them
- 6.3: Changes to the management system planned before they are made
- 7.1: Resources for the management system provided
- 7.2: People doing the work are competent
- 7.3: People know the policy and their part in it
- 7.4: Internal and external communication about security planned
- 7.5: Documented information created, controlled and kept
- 8.1: Day-to-day operation planned and controlled
- 8.2: Risk assessments carried out at set intervals and on change
- 8.3: Risk treatment plan put into effect
- 9.1: Performance measured, monitored and evaluated
- 9.2: Internal audits of the management system
- 9.3: Leadership reviews the management system at set times
- 10.1: Ongoing improvement of the management system
- 10.2: Nonconformities corrected and their causes addressed

**Findings not mapped to a framework control:** F-0001, F-0002, F-0003, F-0004, F-0005, F-0006, F-0007, F-0008, F-0009, F-0010, F-0011, F-0012, F-0013, F-0014, F-0015, F-0016, F-0017, F-0018, F-0019, F-0020, F-0021

**Points in this reference list still to be checked**

- Control titles are Axoltek paraphrases; read the purchased standard for the actual control wording.
- nature, assessable and hub_refs are Axoltek judgement, not ISO/IEC 27002 attributes or an official NIST mapping; review before relying on them.
- Clauses 4.1-10.2 are management-system requirements that no technical scan can evidence; they appear as pointers for the organisation to evidence.
- Amendment 1:2024 (climate action) changes clauses 4.1 and 4.2 only; confirm the edition your certification body audits against.
- Only ISO/IEC 27001:2022 numbering is used; 2013 edition Annex A numbers are not mapped.

_Source and attribution: ISO/IEC 27001:2022 and ISO/IEC 27001:2022/Amd 1:2024 (c) ISO and IEC, all rights reserved. Annex A control and clause numbers are referenced for interoperability only; titles are Axoltek&#39;s own paraphrases and no ISO text is reproduced. No ISO or IEC endorsement is implied. Obtain the standards from ISO or your national standards body._

---

## Framework gap view: NIST Cybersecurity Framework 2.0 (Version 2.0)

**Alignment indicator, not certification**

How the technical results line up with the frameworks chosen for this report. Only direct evidence sets a control&#39;s status.

**Read this first**

- This view shows what the technical checks observed in the tested scope. It is not an audit, a formal assessment or legal advice.
- No check results were recorded, so controls without findings show coverage unknown instead of no gap.

**Summary:** Gap observed: 0 · Technical evidence only: 0 · No gap observed in tested scope: 0 · No finding recorded (coverage unknown): 21 · Not assessed: 19 · Outside technical scan - organisation to evidence: 66

Share of technically assessable controls tested: **0%**

| Control | Description | Status | Findings | Checks | Verified evidence files |
|---|---|---|---|---|---|
| GV.SC-07 | Supplier and third-party risks identified, assessed, responded to and monitored | No finding recorded (coverage unknown) | None | aicfg-agent-config-not-codeowned, aicfg-auto-approve-tools, aicfg-auto-enable-project-mcp, aicfg-auto-run-task, aicfg-encoded-command, aicfg-hidden-unicode, aicfg-hook-download-exec, aicfg-instruction-fetch-exec, aicfg-instruction-safety-bypass, aicfg-mcp-download-exec, aicfg-mcp-insecure-transport, aicfg-mcp-runtime-fetch-pinned, aicfg-mcp-unpinned-launcher, aicfg-offensive-agent-package, aicfg-offensive-container-image, aicfg-permission-bypass-mode, aicfg-plaintext-secret, aicfg-scan, aicfg-task-download-exec, aicfg-unparseable-agent-config, aicfg-wildcard-tool-permissions, aicfg-workspace-trust-disabled, vuln-osv-* | 0 |
| ID.AM-01 | Hardware inventories maintained and tracked | No finding recorded (coverage unknown) | None | credentialed-inventory | 0 |
| ID.AM-02 | Software, operating systems, and platforms inventoried | No finding recorded (coverage unknown) | None | credentialed-eol, credentialed-inventory | 0 |
| ID.AM-03 | Authorised network communications and data flows documented | Not assessed | None | None | 0 |
| ID.AM-04 | Inventories of services provided by suppliers maintained | Not assessed | None | None | 0 |
| ID.AM-07 | Inventories of designated data types and their metadata maintained | Not assessed | None | None | 0 |
| ID.AM-08 | Systems, software, services and data managed across their whole life cycle | Not assessed | None | None | 0 |
| ID.RA-01 | Asset vulnerabilities identified and documented | No finding recorded (coverage unknown) | None | app-updates-pending, credentialed-os-patch-age, credentialed-pending-updates, cve-on-host, nvd-cpe-correlation, os-patch-currency, os-updates-pending, vuln-osv-*, vuln-trivy-* | 0 |
| ID.RA-02 | Cyber threat intelligence received from sharing forums and sources | Not assessed | None | None | 0 |
| ID.RA-08 | Processes for receiving, analysing and responding to vulnerability disclosures established | Not assessed | None | None | 0 |
| ID.RA-09 | Authenticity and integrity of hardware and software checked before use | Not assessed | None | None | 0 |
| ID.IM-02 | Improvements identified from security tests and exercises | Not assessed | None | None | 0 |
| PR.AA-01 | Identities and credentials managed for authorized entities | No finding recorded (coverage unknown) | None | AXH-LNX-003, AXH-LNX-008, AXH-LNX-009, AXH-WIN-009, AXH-WIN-014, AXH-WIN-015, CHK-KERBEROAST, CHK-PASS-REUSE, CHK-PASS-WEAK, ad-adcs-esc1-template, ad-dcsync-rights-nondefault, ad-gmsa-not-adopted, ad-ldap-channel-binding-not-enforced, ad-ldap-signing-not-required, ad-ntlm-audit-not-enabled, ad-tier0-not-protected-users, aicfg-plaintext-secret, secret-gitleaks-*, secret-trivy-*, secret-trufflehog-* | 0 |
| PR.AA-03 | Users, services and hardware authenticated | No finding recorded (coverage unknown) | None | AXH-LNX-001, AXH-LNX-002, AXH-LNX-003, AXH-WIN-010, AXH-WIN-016, CHK-LLM-EXPOSED, CHK-PASS-WEAK, aws-root-mfa, aws-users-without-mfa, axoltek.capture.*, entra-no-baseline-mfa | 0 |
| PR.AA-04 | Identity claims passed between systems are protected and checked | Not assessed | None | None | 0 |
| PR.AA-05 | Least privilege access permissions enforced | No finding recorded (coverage unknown) | None | AXH-LNX-001, AXH-LNX-008, AXH-LNX-016, AXH-WIN-009, AXH-WIN-013, AXH-WIN-019, CHK-KERBEROAST, CHK-PASS-REUSE, D3-new_ad_admins, D3-new_local_admins, ad-adcs-esc1-template, ad-dcsync-rights-nondefault, ad-gmsa-not-adopted, ad-ldap-channel-binding-not-enforced, ad-ldap-signing-not-required, ad-ntlm-audit-not-enabled, ad-tier0-not-protected-users, aicfg-auto-approve-tools, aicfg-permission-bypass-mode, aicfg-wildcard-tool-permissions, aws-iam-passrole-unscoped, aws-iam-static-access-key-age, aws-root-access-key-active, aws-root-access-keys, aws-root-mfa, azure-appservice-basic-publishing-auth, azure-storage-shared-key-enabled, entra-too-many-global-admins, gcp-primitive-owner, gcp-public-buckets, pingcastle-* | 0 |
| PR.AT-01 | Staff given awareness and training to do general tasks with security risks in mind | Not assessed | None | None | 0 |
| PR.DS-01 | Stored data kept confidential, intact and available | No finding recorded (coverage unknown) | None | AXH-LNX-009, AXH-WIN-005, CHK-BITLOCKER-MISSING, aicfg-plaintext-secret, gcp-public-buckets, secret-gitleaks-*, secret-trivy-*, secret-trufflehog-* | 0 |
| PR.DS-02 | Data moving between systems kept confidential, intact and available | No finding recorded (coverage unknown) | None | AXH-LNX-014, AXH-WIN-004, AXH-WIN-016, AXH-WIN-017, CHK-DMARC-MISSING, CHK-TLS-OLD, ad-ldap-channel-binding-not-enforced, ad-ldap-signing-not-required, aicfg-mcp-insecure-transport, tls-testssl-* | 0 |
| PR.DS-10 | Data being processed kept confidential, intact and available | Not assessed | None | None | 0 |
| PR.DS-11 | Backups of data created, protected, maintained and tested | Not assessed | None | None | 0 |
| PR.PS-01 | Configuration baselines applied and maintained | No finding recorded (coverage unknown) | None | AXH-LNX-*, AXH-LNX-010, AXH-LNX-012, AXH-LNX-013, AXH-LNX-014, AXH-LNX-016, AXH-WIN-*, AXH-WIN-004, AXH-WIN-006, AXH-WIN-012, AXH-WIN-014, AXH-WIN-015, AXH-WIN-017, AXH-WIN-018, AXH-WIN-019, CHK-DMARC-MISSING, CHK-PORT-445, aicfg-agent-config-not-codeowned, aicfg-auto-approve-tools, aicfg-auto-enable-project-mcp, aicfg-auto-run-task, aicfg-encoded-command, aicfg-hidden-unicode, aicfg-hook-download-exec, aicfg-instruction-fetch-exec, aicfg-instruction-safety-bypass, aicfg-mcp-download-exec, aicfg-mcp-insecure-transport, aicfg-mcp-runtime-fetch-pinned, aicfg-mcp-unpinned-launcher, aicfg-offensive-agent-package, aicfg-offensive-container-image, aicfg-permission-bypass-mode, aicfg-plaintext-secret, aicfg-task-download-exec, aicfg-unparseable-agent-config, aicfg-wildcard-tool-permissions, aicfg-workspace-trust-disabled, aws-iam-passrole-unscoped, aws-iam-static-access-key-age, aws-root-access-key-active, aws-root-access-keys, azure-appservice-basic-publishing-auth, azure-storage-shared-key-enabled, edge-mgmt-interface-exposed, insecure-exposure-*, misconfig-trivy-*, pingcastle-*, prowler-* | 0 |
| PR.PS-02 | Software maintained, replaced and removed commensurate with risk | No finding recorded (coverage unknown) | None | AXH-LNX-005, AXH-LNX-006, AXH-LNX-007, AXH-WIN-012, AXH-WIN-020, app-updates-pending, credentialed-eol, credentialed-os-patch-age, credentialed-pending-updates, cve-on-host, device-firmware-currency, nvd-cpe-correlation, os-patch-currency, os-updates-pending, vuln-osv-*, vuln-trivy-* | 0 |
| PR.PS-03 | Hardware maintained, replaced and removed in line with risk | No finding recorded (coverage unknown) | None | device-firmware-currency | 0 |
| PR.PS-04 | Log records generated and made available for continuous monitoring | No finding recorded (coverage unknown) | None | AXH-LNX-011, AXH-LNX-015, AXH-WIN-011, AXH-WIN-021, ad-ntlm-audit-not-enabled, axoltek.home.*, telemetry-d0-aws-cloudtrail-data-events, telemetry-d0-aws-cloudtrail-multiregion, telemetry-d0-az-activity-log-diag, telemetry-d0-entra-diag-settings, telemetry-d0-linux-auditd, telemetry-d0-linux-journald-persistent, telemetry-d0-macos-unified-log, telemetry-d0-win-4688-cmdline, telemetry-d0-win-audit-4662, telemetry-d0-win-audit-4688, telemetry-d0-win-audit-4769, telemetry-d0-win-ntlm-audit, telemetry-d0-win-ps-module, telemetry-d0-win-ps-scriptblock, telemetry-d0-win-seclog-size, telemetry-d0-win-sysmon, telemetry-d0-win-timesync | 0 |
| PR.PS-05 | Installation and running of unauthorised software prevented | No finding recorded (coverage unknown) | None | AXH-WIN-001, AXH-WIN-002, AXH-WIN-003 | 0 |
| PR.PS-06 | Secure software development practices built in and monitored | No finding recorded (coverage unknown) | None | aicfg-agent-config-not-codeowned, aicfg-auto-approve-tools, aicfg-auto-enable-project-mcp, aicfg-auto-run-task, aicfg-encoded-command, aicfg-hidden-unicode, aicfg-hook-download-exec, aicfg-instruction-fetch-exec, aicfg-instruction-safety-bypass, aicfg-mcp-download-exec, aicfg-mcp-insecure-transport, aicfg-mcp-runtime-fetch-pinned, aicfg-mcp-unpinned-launcher, aicfg-offensive-agent-package, aicfg-offensive-container-image, aicfg-permission-bypass-mode, aicfg-plaintext-secret, aicfg-scan, aicfg-task-download-exec, aicfg-unparseable-agent-config, aicfg-wildcard-tool-permissions, aicfg-workspace-trust-disabled | 0 |
| PR.IR-01 | Networks and environments protected from unauthorised logical access | No finding recorded (coverage unknown) | None | AXH-LNX-004, AXH-LNX-012, AXH-WIN-006, AXH-WIN-007, AXH-WIN-008, CHK-LLM-EXPOSED, CHK-PORT-445, edge-mgmt-interface-exposed, insecure-exposure-* | 0 |
| PR.IR-03 | Resilience mechanisms meet needs in normal and adverse conditions | Not assessed | None | None | 0 |
| DE.CM-01 | Networks and network services watched for possible adverse events | No finding recorded (coverage unknown) | None | D3-suspicious_egress, FP-ai-scanner, telemetry-d0-aws-cloudtrail-data-events, telemetry-d0-aws-cloudtrail-multiregion, telemetry-d0-az-activity-log-diag, telemetry-d0-entra-diag-settings, telemetry-d0-linux-auditd, telemetry-d0-linux-journald-persistent, telemetry-d0-macos-unified-log, telemetry-d0-win-4688-cmdline, telemetry-d0-win-audit-4662, telemetry-d0-win-audit-4688, telemetry-d0-win-audit-4769, telemetry-d0-win-ntlm-audit, telemetry-d0-win-ps-module, telemetry-d0-win-ps-scriptblock, telemetry-d0-win-seclog-size, telemetry-d0-win-sysmon, telemetry-d0-win-timesync | 0 |
| DE.CM-03 | Personnel activity and technology use monitored for adverse events | No finding recorded (coverage unknown) | None | D3-*, D3-new_ad_admins, D3-new_local_admins, telemetry-d0-aws-cloudtrail-data-events, telemetry-d0-aws-cloudtrail-multiregion, telemetry-d0-az-activity-log-diag, telemetry-d0-entra-diag-settings, telemetry-d0-linux-auditd, telemetry-d0-linux-journald-persistent, telemetry-d0-macos-unified-log, telemetry-d0-win-4688-cmdline, telemetry-d0-win-audit-4662, telemetry-d0-win-audit-4688, telemetry-d0-win-audit-4769, telemetry-d0-win-ntlm-audit, telemetry-d0-win-ps-module, telemetry-d0-win-ps-scriptblock, telemetry-d0-win-seclog-size, telemetry-d0-win-sysmon, telemetry-d0-win-timesync | 0 |
| DE.CM-06 | External service provider activity monitored for adverse events | No finding recorded (coverage unknown) | None | D6-* | 0 |
| DE.CM-09 | Hardware, software, runtime environments and their data monitored for adverse events | No finding recorded (coverage unknown) | None | AXH-LNX-011, AXH-WIN-001, AXH-WIN-002, AXH-WIN-003, AXH-WIN-011, D1-*, D3-*, D3-new_ad_admins, D3-new_local_admins, D3-suspicious_egress, aicfg-offensive-agent-package, aicfg-offensive-container-image, telemetry-d0-aws-cloudtrail-data-events, telemetry-d0-aws-cloudtrail-multiregion, telemetry-d0-az-activity-log-diag, telemetry-d0-entra-diag-settings, telemetry-d0-linux-auditd, telemetry-d0-linux-journald-persistent, telemetry-d0-macos-unified-log, telemetry-d0-win-4688-cmdline, telemetry-d0-win-audit-4662, telemetry-d0-win-audit-4688, telemetry-d0-win-audit-4769, telemetry-d0-win-ntlm-audit, telemetry-d0-win-ps-module, telemetry-d0-win-ps-scriptblock, telemetry-d0-win-seclog-size, telemetry-d0-win-sysmon, telemetry-d0-win-timesync | 0 |
| DE.AE-02 | Potentially adverse cybersecurity events analyzed | No finding recorded (coverage unknown) | None | D1-*, D3-*, D3-new_ad_admins, D3-new_local_admins, D3-suspicious_egress, D6-*, FP-ai-scanner | 0 |
| DE.AE-03 | Information from multiple sources correlated | Not assessed | None | None | 0 |
| DE.AE-06 | Information on adverse events given to authorised staff and tools | Not assessed | None | None | 0 |
| DE.AE-07 | Threat intelligence and other context used in event analysis | Not assessed | None | None | 0 |
| RS.MA-01 | Incident response plans executed when events detected | Not assessed | None | None | 0 |
| RS.AN-07 | Incident data and metadata collected with integrity and provenance kept | Not assessed | None | None | 0 |
| RC.RP-03 | Integrity of backups and restore assets checked before use | Not assessed | None | None | 0 |

**Controls outside the technical scan (66)**

A scan cannot show these. Your organisation evidences them with documents, records or interviews.

- GV.OC-01: Mission and stakeholder cybersecurity dependencies understood
- GV.OC-02: Needs and expectations of internal and external stakeholders understood
- GV.OC-03: Legal, regulatory and contractual cybersecurity obligations understood and managed
- GV.OC-04: Critical objectives and services that others rely on are understood
- GV.OC-05: Outcomes, capabilities and services the organisation depends on are understood
- GV.RM-01: Risk management objectives established and agreed
- GV.RM-02: Risk appetite and tolerance statements set, communicated and kept current
- GV.RM-03: Cybersecurity risk activities built into enterprise risk management
- GV.RM-04: Strategic direction on risk response options set and communicated
- GV.RM-05: Communication paths for cybersecurity risk set up, including with suppliers
- GV.RM-06: A standard way to calculate, record, categorise and rank risks is in use
- GV.RM-07: Strategic opportunities (positive risks) described and included in risk talks
- GV.RR-01: Leadership is accountable for cyber risk and promotes a risk-aware culture
- GV.RR-02: Cybersecurity roles, responsibilities and authorities set, shared and enforced
- GV.RR-03: Enough resources allocated in line with risk strategy and policy
- GV.RR-04: Cybersecurity included in human resources practices
- GV.PO-01: Organizational cybersecurity policies established and communicated
- GV.PO-02: Cybersecurity policy reviewed and updated as needs, threats and technology change
- GV.OV-01: Results of the risk strategy reviewed to inform and adjust direction
- GV.OV-02: Risk strategy reviewed and adjusted so it covers organisational needs and risks
- GV.OV-03: Performance of cyber risk management evaluated and reviewed for changes
- GV.SC-01: Supply chain risk programme, strategy and objectives set and agreed
- GV.SC-02: Supply chain security roles for suppliers, customers and partners set and coordinated
- GV.SC-03: Supply chain risk management built into wider cyber and enterprise risk processes
- GV.SC-04: Suppliers known and ranked by how critical they are
- GV.SC-05: Supply chain security requirements set and written into supplier agreements
- GV.SC-06: Due diligence and planning done before entering supplier relationships
- GV.SC-08: Relevant suppliers included in incident planning, response and recovery
- GV.SC-09: Supply chain security built into and monitored across the product lifecycle
- GV.SC-10: Supply chain plans cover what happens after an agreement or partnership ends
- ID.AM-05: Assets prioritised by classification, criticality and business impact
- ID.RA-03: Internal and external threats to the organisation identified and recorded
- ID.RA-04: Likely impact and likelihood of threats exploiting weaknesses recorded
- ID.RA-05: Threats, weaknesses, likelihood and impact used to rank risk responses
- ID.RA-06: Risk responses chosen, ranked, planned, tracked and communicated
- ID.RA-07: Changes and exceptions managed, risk-assessed, recorded and tracked
- ID.RA-10: Critical suppliers assessed before they are taken on
- ID.IM-01: Improvements identified from evaluations
- ID.IM-03: Improvements identified from running operational processes
- ID.IM-04: Incident response and other cyber plans set, shared, maintained and improved
- PR.AA-02: Identities verified and bound to credentials before issuance
- PR.AA-06: Physical access to assets managed, monitored and enforced by risk
- PR.AT-02: People in specialised roles given training suited to those roles
- PR.IR-02: Technology assets protected from environmental threats
- PR.IR-04: Enough resource capacity kept to ensure availability
- DE.CM-02: Physical environment monitored for possible adverse events
- DE.AE-04: Estimated impact and scope of adverse events understood
- DE.AE-08: Incidents declared when adverse events meet set criteria
- RS.MA-02: Reported incidents sorted and confirmed as genuine
- RS.MA-03: Incidents classified and ranked by urgency
- RS.MA-04: Incidents handed up the chain when warranted
- RS.MA-05: Criteria for starting incident recovery applied
- RS.AN-03: Analysis done to find what happened and the root cause
- RS.AN-06: Investigation actions recorded with integrity and provenance kept
- RS.AN-08: Size of an incident estimated and validated
- RS.CO-02: Internal and external stakeholders notified of incidents
- RS.CO-03: Information shared with designated internal and external stakeholders
- RS.MI-01: Spread of an incident stopped
- RS.MI-02: Cause of an incident removed from the environment
- RC.RP-01: Recovery plans executed to restore affected systems
- RC.RP-02: Recovery actions chosen, scoped, prioritised and carried out
- RC.RP-04: Critical functions and risk considered when setting post-incident norms
- RC.RP-05: Restored assets verified and normal operation confirmed
- RC.RP-06: End of recovery declared on set criteria and records completed
- RC.CO-03: Recovery progress shared with designated stakeholders
- RC.CO-04: Public updates on recovery shared through approved channels and messages

**Findings not mapped to a framework control:** F-0001, F-0002, F-0003, F-0004, F-0005, F-0006, F-0007, F-0008, F-0009, F-0010, F-0011, F-0012, F-0013, F-0014, F-0015, F-0016, F-0017, F-0018, F-0019, F-0020, F-0021

_Source and attribution: NIST Cybersecurity Framework 2.0 (NIST CSWP 29), U.S. Government work, public domain. Subcategory IDs referenced; titles are Axoltek&#39;s own short paraphrases. No NIST endorsement is implied._

---

## Framework gap view: Center for Internet Security (CIS) Controls Version 8 (Version 8.0)

**Alignment indicator, not certification**

How the technical results line up with the frameworks chosen for this report. Only direct evidence sets a control&#39;s status.

**Read this first**

- This view shows what the technical checks observed in the tested scope. It is not an audit, a formal assessment or legal advice.
- No check results were recorded, so controls without findings show coverage unknown instead of no gap.

**Summary:** Gap observed: 0 · Technical evidence only: 0 · No gap observed in tested scope: 0 · No finding recorded (coverage unknown): 12 · Not assessed: 1 · Outside technical scan - organisation to evidence: 0

Share of technically assessable controls tested: **0%**

| Control | Description | Status | Findings | Checks | Verified evidence files |
|---|---|---|---|---|---|
| CIS-1 | Track and govern hardware devices across the estate | No finding recorded (coverage unknown) | None | credentialed-inventory, device-firmware-currency | 0 |
| CIS-2 | Track and govern installed software and applications | No finding recorded (coverage unknown) | None | AXH-WIN-012, aicfg-agent-config-not-codeowned, aicfg-auto-approve-tools, aicfg-auto-enable-project-mcp, aicfg-auto-run-task, aicfg-encoded-command, aicfg-hidden-unicode, aicfg-hook-download-exec, aicfg-instruction-fetch-exec, aicfg-instruction-safety-bypass, aicfg-mcp-download-exec, aicfg-mcp-insecure-transport, aicfg-mcp-runtime-fetch-pinned, aicfg-mcp-unpinned-launcher, aicfg-offensive-agent-package, aicfg-offensive-container-image, aicfg-permission-bypass-mode, aicfg-plaintext-secret, aicfg-scan, aicfg-task-download-exec, aicfg-unparseable-agent-config, aicfg-wildcard-tool-permissions, aicfg-workspace-trust-disabled, credentialed-eol, credentialed-inventory, vuln-osv-* | 0 |
| CIS-3 | Classify, protect, and control sensitive data | No finding recorded (coverage unknown) | None | AXH-LNX-009, AXH-LNX-016, AXH-WIN-005, CHK-BITLOCKER-MISSING, CHK-TLS-OLD, gcp-public-buckets, secret-gitleaks-*, secret-trivy-*, secret-trufflehog-*, tls-testssl-* | 0 |
| CIS-4 | Apply and maintain hardened configurations on devices and software | No finding recorded (coverage unknown) | None | AXH-LNX-*, AXH-LNX-001, AXH-LNX-004, AXH-LNX-010, AXH-LNX-012, AXH-LNX-013, AXH-LNX-014, AXH-LNX-016, AXH-WIN-*, AXH-WIN-004, AXH-WIN-006, AXH-WIN-007, AXH-WIN-008, AXH-WIN-010, AXH-WIN-012, AXH-WIN-014, AXH-WIN-015, AXH-WIN-016, AXH-WIN-017, AXH-WIN-018, AXH-WIN-019, CHK-LLM-EXPOSED, CHK-PORT-445, aws-iam-passrole-unscoped, aws-iam-static-access-key-age, aws-root-access-key-active, aws-root-access-keys, azure-appservice-basic-publishing-auth, azure-storage-shared-key-enabled, edge-mgmt-interface-exposed, insecure-exposure-*, misconfig-trivy-*, pingcastle-*, prowler-* | 0 |
| CIS-5 | Manage user and service accounts across their lifecycle | No finding recorded (coverage unknown) | None | AXH-LNX-001, AXH-LNX-003, AXH-LNX-008, AXH-WIN-009, AXH-WIN-013, AXH-WIN-019, CHK-KERBEROAST, CHK-PASS-REUSE, CHK-PASS-WEAK, D3-new_ad_admins, D3-new_local_admins, ad-adcs-esc1-template, ad-dcsync-rights-nondefault, ad-gmsa-not-adopted, ad-ldap-channel-binding-not-enforced, ad-ldap-signing-not-required, ad-ntlm-audit-not-enabled, ad-tier0-not-protected-users, entra-too-many-global-admins, pingcastle-* | 0 |
| CIS-6 | Enforce least-privilege access and strong authentication | No finding recorded (coverage unknown) | None | AXH-LNX-002, AXH-WIN-013, CHK-KERBEROAST, CHK-PASS-REUSE, ad-adcs-esc1-template, ad-dcsync-rights-nondefault, ad-gmsa-not-adopted, ad-ldap-channel-binding-not-enforced, ad-ldap-signing-not-required, ad-ntlm-audit-not-enabled, ad-tier0-not-protected-users, aws-iam-passrole-unscoped, aws-iam-static-access-key-age, aws-root-access-key-active, aws-root-access-keys, aws-root-mfa, aws-users-without-mfa, azure-appservice-basic-publishing-auth, azure-storage-shared-key-enabled, entra-no-baseline-mfa, gcp-primitive-owner | 0 |
| CIS-7 | Continuously identify and remediate security vulnerabilities | No finding recorded (coverage unknown) | None | AXH-LNX-005, AXH-LNX-006, AXH-LNX-007, AXH-WIN-020, app-updates-pending, credentialed-os-patch-age, credentialed-pending-updates, cve-on-host, device-firmware-currency, nvd-cpe-correlation, os-patch-currency, os-updates-pending, vuln-osv-*, vuln-trivy-* | 0 |
| CIS-8 | Collect, retain, and review security audit logs | No finding recorded (coverage unknown) | None | AXH-LNX-011, AXH-LNX-015, AXH-WIN-011, AXH-WIN-021, D1-*, telemetry-d0-aws-cloudtrail-data-events, telemetry-d0-aws-cloudtrail-multiregion, telemetry-d0-az-activity-log-diag, telemetry-d0-entra-diag-settings, telemetry-d0-linux-auditd, telemetry-d0-linux-journald-persistent, telemetry-d0-macos-unified-log, telemetry-d0-win-4688-cmdline, telemetry-d0-win-audit-4662, telemetry-d0-win-audit-4688, telemetry-d0-win-audit-4769, telemetry-d0-win-ntlm-audit, telemetry-d0-win-ps-module, telemetry-d0-win-ps-scriptblock, telemetry-d0-win-seclog-size, telemetry-d0-win-sysmon, telemetry-d0-win-timesync | 0 |
| CIS-9 | Harden email handling and web browser protections | No finding recorded (coverage unknown) | None | CHK-DMARC-MISSING | 0 |
| CIS-10 | Deploy and maintain anti-malware and endpoint defences | No finding recorded (coverage unknown) | None | AXH-WIN-001, AXH-WIN-002, AXH-WIN-003 | 0 |
| CIS-11 | Maintain tested backups and data recovery procedures | Not assessed | None | None | 0 |
| CIS-12 | Harden, segment, and manage network infrastructure | No finding recorded (coverage unknown) | None | AXH-LNX-004, AXH-LNX-012, AXH-WIN-007, AXH-WIN-008, CHK-PORT-445, edge-mgmt-interface-exposed, insecure-exposure-* | 0 |
| CIS-13 | Monitor network traffic and operate defensive alerting | No finding recorded (coverage unknown) | None | D3-*, D3-suspicious_egress, FP-ai-scanner | 0 |

**Findings not mapped to a framework control:** F-0001, F-0002, F-0003, F-0004, F-0005, F-0006, F-0007, F-0008, F-0009, F-0010, F-0011, F-0012, F-0013, F-0014, F-0015, F-0016, F-0017, F-0018, F-0019, F-0020, F-0021

_Source and attribution: CIS Controls(R) v8 (c) Center for Internet Security, Inc. Control numbers are referenced for interoperability only; titles are Axoltek&#39;s own short paraphrases and no CIS text or safeguard wording is reproduced. CIS Controls is a registered trademark of CIS; no endorsement is implied._

---

## Attack Surface &amp; Exposure Graph Summary

- **Total Nodes:** 69
- **Deterministic Edges:** 30
- **AI Hypothesis Edges:** 36
- **Artifact:** Embedded SVG available at assets/attack-graph.svg and in HTML report.

---

## Detection-as-Code &amp; SIEM Deliverables

Total Sigma rules and SIEM queries generated: **21 rules (KQL + SPL)**.

| Finding ID | Rule Title | Sigma Rule Path | Sentinel KQL | Splunk SPL |
|:---|:---|:---|:---|:---|
| `F-0001` | Detect Local administrator password reused across servers enables domain compromise (F-0001) | `assets/detections/sigma/f-0001.yml` | `assets/detections/sentinel/f-0001.kql` | `assets/detections/splunk/f-0001.spl` |
| `F-0012` | Detect CRITICAL: Unconstrained Kerberos delegation configured on domain accounts (1 accounts) (F-0012) | `assets/detections/sigma/f-0012.yml` | `assets/detections/sentinel/f-0012.kql` | `assets/detections/splunk/f-0012.spl` |
| `F-0002` | Detect Weak and reused passwords widespread, including privileged accounts (F-0002) | `assets/detections/sigma/f-0002.yml` | `assets/detections/sentinel/f-0002.kql` | `assets/detections/splunk/f-0002.spl` |
| `F-0014` | Detect Frontier AI, LLM inference &amp; agentic MCP attack surface lacks authentication and input/output guardrails (F-0014) | `assets/detections/sigma/f-0014.yml` | `assets/detections/sentinel/f-0014.kql` | `assets/detections/splunk/f-0014.spl` |
| `F-0013` | Detect Database &amp; in-memory data listeners exposed to untrusted network segments (2 listener(s)) (F-0013) | `assets/detections/sigma/f-0013.yml` | `assets/detections/sentinel/f-0013.kql` | `assets/detections/splunk/f-0013.spl` |
| `F-0003` | Detect End-of-life Windows Server 2012 R2 running an internet-reachable service (F-0003) | `assets/detections/sigma/f-0003.yml` | `assets/detections/sentinel/f-0003.kql` | `assets/detections/splunk/f-0003.spl` |
| `F-0007` | Detect Email anti-spoofing deficiency: domain corp.example.internal lacks enforcing DMARC policy (F-0007) | `assets/detections/sigma/f-0007.yml` | `assets/detections/sentinel/f-0007.kql` | `assets/detections/splunk/f-0007.spl` |
| `F-0016` | Detect [Tier-2 2. Identity (AD &amp; Entra)] Password policy &amp; offline credential resilience validation (F-0016) | `assets/detections/sigma/f-0016.yml` | `assets/detections/sentinel/f-0016.kql` | `assets/detections/splunk/f-0016.spl` |
| `F-0017` | Detect [Tier-2 3. Non-Human Identities (NHI) &amp; OAuth] Non-Human Identity (NHI), Service Principal &amp; OAuth consent scope validation (F-0017) | `assets/detections/sigma/f-0017.yml` | `assets/detections/sentinel/f-0017.kql` | `assets/detections/splunk/f-0017.spl` |
| `F-0018` | Detect [Tier-2 4. Databases &amp; DSPM] Safe read-only database listener handshake &amp; unauthenticated access check (F-0018) | `assets/detections/sigma/f-0018.yml` | `assets/detections/sentinel/f-0018.kql` | `assets/detections/splunk/f-0018.spl` |
| `F-0019` | Detect [Tier-2 6. Email &amp; Public Domain] SMTP STARTTLS, open-relay refusal &amp; DMARC/SPF alignment validation (F-0019) | `assets/detections/sigma/f-0019.yml` | `assets/detections/sentinel/f-0019.kql` | `assets/detections/splunk/f-0019.spl` |
| `F-0009` | Detect Active Directory accounts with SPNs exposed to offline Kerberoasting (2 accounts) (F-0009) | `assets/detections/sigma/f-0009.yml` | `assets/detections/sentinel/f-0009.kql` | `assets/detections/splunk/f-0009.spl` |
| `F-0015` | Detect Cryptographic agility, internal PKI (ADCS) template hygiene &amp; Post-Quantum (PQC) readiness gaps (F-0015) | `assets/detections/sigma/f-0015.yml` | `assets/detections/sentinel/f-0015.kql` | `assets/detections/splunk/f-0015.spl` |
| `F-0008` | Detect Insecure or missing SPF record on domain corp.example.internal (F-0008) | `assets/detections/sigma/f-0008.yml` | `assets/detections/sentinel/f-0008.kql` | `assets/detections/splunk/f-0008.spl` |
| `F-0004` | Detect System disk encryption (BitLocker / Device Encryption) unconfirmed or off (F-0004) | `assets/detections/sigma/f-0004.yml` | `assets/detections/sentinel/f-0004.kql` | `assets/detections/splunk/f-0004.spl` |
| `F-0020` | Detect [Tier-2 9. Endpoints &amp; Host Hardening] Local Windows service path &amp; privilege boundary validation (F-0020) | `assets/detections/sigma/f-0020.yml` | `assets/detections/sentinel/f-0020.kql` | `assets/detections/splunk/f-0020.spl` |
| `F-0021` | Detect [Tier-2 11. Cryptography, PKI (ADCS) &amp; PQC] TLS cipher suite, ADCS ESC1-ESC8 &amp; NIST FIPS 203 Post-Quantum readiness validation (F-0021) | `assets/detections/sigma/f-0021.yml` | `assets/detections/sentinel/f-0021.kql` | `assets/detections/splunk/f-0021.spl` |
| `F-0005` | Detect Legacy name resolution (NetBIOS-over-TCP/IP / LLMNR) enabled on active adapter (F-0005) | `assets/detections/sigma/f-0005.yml` | `assets/detections/sentinel/f-0005.kql` | `assets/detections/splunk/f-0005.spl` |
| `F-0010` | Detect Dormant user accounts active in directory (&gt;90 days inactive: 14 accounts) (F-0010) | `assets/detections/sigma/f-0010.yml` | `assets/detections/sentinel/f-0010.kql` | `assets/detections/splunk/f-0010.spl` |
| `F-0011` | Detect Active Directory accounts configured with non-expiring passwords (8 accounts) (F-0011) | `assets/detections/sigma/f-0011.yml` | `assets/detections/sentinel/f-0011.kql` | `assets/detections/splunk/f-0011.spl` |
| `F-0006` | Detect Endpoint privilege &amp; credential hygiene (daily admin context and min password length) (F-0006) | `assets/detections/sigma/f-0006.yml` | `assets/detections/sentinel/f-0006.kql` | `assets/detections/splunk/f-0006.spl` |

> **Remediation Note (Safety Invariant 5): Hardening scripts in assets/remediation/ are labeled REVIEW-BEFORE-RUN and must be manually inspected and tested before execution.**

---

## Ruled out by credentialed check

These were flagged by version banner only. A logged-in check showed the vendor has already fixed them on this computer (distributions often fix older version numbers).

| Host | CVE | What the banner suggested | Installed version | Fixed in | Source and data date |
|:---|:---|:---|:---|:---|:---|
| `10.50.20.15` | `CVE-2024-6387` | OpenSSH version banner on 10.50.20.15 suggests CVE-2024-6387 (regreSSHion) (F-0022) | `1:9.2p1-2+deb12u3` | `1:9.2p1-2+deb12u3` | osv:Debian:12 · DSA-5724-1 (2026-11-01) |

---

## Adaptive defence

Adaptive defence was not switched on for this run, so there is nothing to show here.

---
## Evidence Integrity Statement

This assessment adheres to append-only cryptographic logging. All underlying tool executions, command line records, and raw outputs are indexed in evidence/evidence-manifest.jsonl.

- **Total Evidence Artifacts:** 0
- **Chain Head SHA-256:** `Manifest initialized`
---

**Based on Axoltek (axoltek.net) - Apache-2.0 - https://github.com/axoltek/axoltek**

Copyright (C) 2026 Axoltek (axoltek.net) and contributors. Licensed under the Apache License 2.0 (Apache-2.0). Provided as is, with NO WARRANTY. Source code: https://github.com/axoltek/axoltek

Point-in-time assessment. This report is not legal advice and not a certification or attestation.
Framework references: ISO/IEC 27001:2022 and ISO/IEC 27001:2022/Amd 1:2024 (c) ISO and IEC, all rights reserved. Annex A control and clause numbers are referenced for interoperability only; titles are Axoltek&#39;s own paraphrases and no ISO text is reproduced. No ISO or IEC endorsement is implied. Obtain the standards from ISO or your national standards body. · NIST Cybersecurity Framework 2.0 (NIST CSWP 29), U.S. Government work, public domain. Subcategory IDs referenced; titles are Axoltek&#39;s own short paraphrases. No NIST endorsement is implied. · CIS Controls(R) v8 (c) Center for Internet Security, Inc. Control numbers are referenced for interoperability only; titles are Axoltek&#39;s own short paraphrases and no CIS text or safeguard wording is reproduced. CIS Controls is a registered trademark of CIS; no endorsement is implied.
Data sources: This product uses data from the NVD API but is not endorsed or certified by the NVD. · See EPSS at https://www.first.org/epss · (c) The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. ATT&CK(R) is a registered trademark of The MITRE Corporation.