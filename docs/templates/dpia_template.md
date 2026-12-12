<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Data Protection Impact Assessment (DPIA) Template

> **Regulatory Reference:** EU GDPR Article 35 / NZ Privacy Act 2020 (privacy impact assessment practice)  
> **Target Process:** Security posture assessment with Axoltek, including optional signed-in (credentialed) checks and local AI assist

> [!NOTE]
> **Legal Disclaimer:** This is a working template, not legal advice. Have your privacy officer or lawyer
> review it. Delete the parts that do not apply to your engagement and add anything that does.

---

## 1. Project Context & Processing Description

- **Project Title:** Technical security assessment with Axoltek
- **Scope of Assessment:** Only the IP ranges, computers, domains and cloud tenants recorded in the signed `scope.json`. Signed-in checks additionally need the `authorization` record (see `docs/LEGAL.md` section 10) and cover only the computers it lists.
- **Nature of Processing:** Automated network scanning, configuration checks, optional signed-in reading of installed software, updates and security settings, matching against public vulnerability data, and optional local AI summaries.
- **Data Minimisation:** No browsing of personal files or user home folders. Signed-in checks run a fixed list of read-only commands. Only the account names a check needs are kept in results (see section 2).

---

## 2. Personal Data Categories

Tick the categories that apply to this engagement.

| Category | Examples | Source | Tick |
|---|---|---|---|
| Network identifiers | IP and MAC addresses, host names | Network scan | [ ] |
| Account and directory data | User names, group memberships, email addresses | Directory / cloud checks | [ ] |
| **Computer names that identify a person** | `JSMITH-LT` | Signed-in checks, scans | [ ] |
| **Local administrator names (Windows)** | Non-default members of the local Administrators group (at most 100 per computer) | Signed-in checks | [ ] |
| **Extra root accounts (Linux)** | Names of accounts other than `root` with user id 0 | Signed-in checks | [ ] |
| **Raw account list (Linux evidence)** | Every account name and any full name in the account description field, kept in the raw evidence file of the account-list command | Signed-in checks | [ ] |
| **Per-user software** | Programs installed for one Windows user | Signed-in checks | [ ] |
| Installed software and update levels | Package lists, installed updates | Signed-in checks | [ ] |
| Authoriser details | Name, role, organisation and contact of the person who authorised signed-in checks | `scope.json` authorization record | [ ] |
| Credential material | Password hashes, tokens (password audits only) | Credential audit | [ ] |

Special-category (sensitive) data is not collected on purpose. If it is found, record that it exists and where; do not copy it.

---

## 3. Assessment of Necessity & Proportionality

- **Lawful Basis:** Usually legitimate interests (GDPR Art. 6(1)(f)) of the client in securing its systems, or a legal obligation to secure them (Art. 6(1)(c)) where one applies. Under the NZ Privacy Act 2020, collection must be for a lawful purpose connected with the client's functions (IPP 1). Confirm the basis with your privacy officer.
- **Necessity:** Signed-in checks give definite answers (installed or not, patched or not) where network scans can only guess. Use them only where that accuracy is needed.
- **Proportionality:**
  - Tier-1 checks are read-only.
  - Tier-2 and Tier-3 actions need explicit human approval and signed policy files.
  - Signed-in checks use a dedicated read-only account and refuse to run for any computer not listed in the authorisation record.
  - AI summaries are off by default; `auto` uses only a local model. A cloud AI provider needs scope consent and an explicit acknowledgement.
- **Notice to individuals:** Staff whose names are collected indirectly may need to be told (NZ IPP 3A, added by the Privacy Amendment Act 2025 and in force since 1 May 2026, exceptions to verify; GDPR Art. 14). Record who gives any notice: ______________________

---

## 4. Data Leaving the Assessment Workstation

| Channel | Default | What leaves | Decision for this engagement |
|---|---|---|---|
| Vulnerability feed downloads (Microsoft MSRC, OSV.dev, endoflife.date) | Used when the operator updates vulnerability data | **Bulk downloads only.** No package names, computer names or software lists are sent. The feed services learn the workstation's IP address, that the Microsoft monthly documents were downloaded, and which Linux distribution families are used (for example "Debian" or "Ubuntu"); release filtering is done on the workstation. | [ ] Allowed [ ] Not allowed (use pre-downloaded data) |
| Per-package or per-computer vulnerability lookups | **Does not exist** in this version | Would reveal the client's software list. Must stay off unless the client agrees in writing and this DPIA is updated. | Not used |
| Cloud AI synthesis | Off | Redacted findings | [ ] Allowed (provider: ________) [ ] Not allowed |
| Alert channels (ntfy, Teams, Slack, SMTP, webhook) | Off | Alert text | [ ] Allowed [ ] Not allowed |

---

## 5. Privacy Risk Identification & Mitigation Strategy

| Identified Risk | Inherent Severity | Mitigating Technical Controls | Residual Risk |
|---|---|---|---|
| **Unauthorised data disclosure** | High | Local processing; no telemetry to the project; outbound channels are opt-in and listed in section 4. | Low |
| **Exposure of live credentials** | High | Sign-in passwords and keys are never written to scope, evidence, findings or reports; collected output that contains one is replaced with `[redacted: secret detected]`; reports mask identities (`report-mask-map.json`). | Low |
| **Signed-in access beyond authorisation** | High | The authorisation record gate refuses missing, expired, placeholder or incomplete records and any computer it does not list; the record's hash is written to the evidence chain at each run start. | Low (the tool cannot check the authorisation is genuine) |
| **Over-collection of staff identities** | Medium | Fixed read-only command list; only extra root accounts and non-default administrator names kept in results; masking on by default in reports and the auditor pack. Raw Linux account-list output is still kept in evidence. | Medium: keep raw evidence out of shared packs |
| **Client software list revealed to feed providers** | Medium | Bulk downloads and local matching only; full product lists, never only the client's products. | Low |
| **Over-retention of assessment data** | Medium | `retention.json` destroy-by date; archive-and-destroy close-out (`docs/DATA-HANDLING.md` section 4); `tools/Invoke-RetentionEnforcement.ps1` deletes expired data and writes a destruction record. | Low |
| **Secrets or hostile text in collected output** | Medium | Output from computers is treated as untrusted: size-capped, strictly parsed, never placed into another command; output containing a secret is replaced with `[redacted: secret detected]`. | Low |
| **Signing in to an impostor computer (Linux)** | Medium | Each computer's SSH host key is approved by the operator before the first check; a changed key blocks that computer. | Low |
| **Service disruption** | High | Rate limits, timeouts and per-host caps; signed-in checks are read-only and run one computer at a time by default. | Low |
| **AI widening its own scope** | Critical | Safety Invariant 1: AI cannot grant or widen authorisation; only a human edits `scope.json`. | Low |

---

## 6. Retention

| Data | Retention for this engagement |
|---|---|
| Raw evidence, including `evidence/credentialed/` | ______ days after report delivery (default 90) |
| Inventory and settings (`assets/`) | ______ days after report delivery (default 90) |
| Authorisation record copies (`evidence/credentialed/<run_id>/authorization-record.json`) | With the raw evidence |
| SSH host-key approvals (`credentialed/ssh-host-keys.json`) | With the engagement |
| Vulnerability feed caches (`data/intel-cache/`) | Public data, not engagement data; replaced on each update |
| Sign-in account and scan key | Disabled / removed on: __________ |
| Final report and auditor pack | As agreed with the client: __________ |

---

## 7. DPO and Stakeholder Sign-Off

- **Lead Assessor:** `_____________________________` Date: `__________`
- **Information Security Manager (CISO):** `_____________________________` Date: `__________`
- **Data Protection Officer (DPO) / Privacy Officer:** `_____________________________` Date: `__________`
