---
name: non-human-identity-and-oauth-review
description: >-
  Use to audit Non-Human Identities (NHI), service principals, workload identities,
  API keys, and third-party OAuth application consent grants across Active Directory,
  Entra ID / M365, Google Workspace, AWS IAM, and GitHub/GitLab. Covers illicit consent
  grant detection, long-lived client secrets, workload federation (OIDC), and gMSA
  adoption across Tiers 1 to 3.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Non-Human Identity (NHI) & OAuth Consent Posture Review

In modern Fortune 500 and mid-market enterprises, Non-Human Identities (service accounts, Entra App Registrations, AWS IAM roles, Kubernetes service accounts, CI/CD tokens, and OAuth integrations) outnumber human employees by 10x to 50x. Because NHIs cannot use interactive MFA and rarely rotate credentials, they are the primary persistence and privilege-escalation vector in cloud and hybrid breaches (such as Midnight Blizzard and Scattered Spider campaigns).

**Preconditions:** `scope-and-authorization` passed and operating under `safety-ruleset`.

## Tier 1 — Autonomous Read-Only NHI & OAuth Inventory
1. **Entra ID / M365 & Google Workspace OAuth App Consent Grants:**
   - Enumerate all Enterprise Applications (`ServicePrincipal`) and `OAuth2PermissionGrants`.
   - Flag high-risk delegated or application permissions granted to unverified or third-party publishers: `Mail.ReadWrite`, `Mail.Send`, `Files.ReadWrite.All`, `Directory.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`, and `AppRoleAssignment.ReadWrite.All`.
   - Confirm whether **User Consent** is disabled or restricted to verified publishers with admin workflow approval (`CIS M365 5.1.5`).
2. **Service Principal & App Registration Credential Hygiene:**
   - Identify App Registrations and Service Principals holding active password credentials (client secrets) or certificates with expiration > 365 days, or multiple overlapping secrets that are never rotated.
   - Flag any Service Principal assigned Tier-0 directory roles (`Global Administrator`, `Application Administrator`, `Cloud Application Administrator`, `Privileged Role Administrator`).
3. **On-Premises AD Service Accounts:**
   - Identify interactive user accounts used as service accounts (`servicePrincipalName` populated + `DONT_EXPIRE_PASSWORD`). Recommend migration to **Group Managed Service Accounts (gMSA)** or **Delegated Managed Service Accounts (dMSA)**.
4. **Cloud Workload Identity Federation (AWS / Azure / GCP):**
   - Audit static IAM user access keys (`AKIA...`), GCP service account JSON keys, and Azure storage account keys. Recommend replacing static secrets with short-lived **OIDC Workload Identity Federation** for GitHub Actions, GitLab CI, and AKS/EKS/GKE pods.

## Tier 2 — Operator-Approved Token & Scope Validation
Requires explicit operator approval in `approvals.json`:
1. **Dormant & Over-Privileged NHI Verification:**
   - Correlate sign-in and activity logs (Entra Service Principal sign-ins, AWS IAM Access Advisor, GCP Policy Analyzer) against granted permissions to identify unused high-privilege grants ready for revocation.

## Tier 3 — Heavily Restricted Identity Threat Detection (ITDR) Verification
Requires dual Admin + CISO sign-off, SOC notification, and change window:
1. **OAuth Consent & Token Replay Alert Verification:**
   - Register a benign test application in a non-production/canary tenant or simulate an anomalous service-principal token request from an unexpected ASN to verify Microsoft Defender for Cloud Apps / SIEM triggers an immediate high-severity alert (`MITRE T1528`, `T1098.001`).

## Framework References
- **MITRE ATT&CK:** `T1528` (Steal Application Access Token), `T1550.001` (Use Alternate Authentication Material: Application Access Token), `T1098.001` (Additional Cloud Credentials)
- **OWASP Non-Human Identities Top 10 (2025):** NHI1 (Improper Offboarding), NHI2 (Secret Leakage), NHI3 (Vulnerable Third-Party NHI), NHI5 (Overprivileged NHI)
- **CIS Controls v8 & CISA SCuBA:** Control 5.2, 5.3, 6.8; CISA MS.AAD.5.1v1

## Run it with Axoltek

Be honest with the user about coverage. Axoltek automates only the on-premises part of this
review today. **Service principals, app registrations, client secrets, OAuth consent grants,
Google Workspace, cloud access keys and workload federation are methodology only**: review them by
hand with read-only tools and record your own findings.

**What is automated.**

- **Tier 1, read-only:** Phase 3b of every full run (`tools/Invoke-ExpandedDiscovery.ps1`,
  Module 2) counts user accounts that carry SPNs (service accounts that should become gMSA or
  dMSA) and counts gMSAs. This needs the assessment PC to be domain-joined and the domain listed
  in `engagement/scope.json` under `identityScope.adDomains`. See `active-directory-review`.
- **Tier 2, `T2-NHI-OAUTH-01`:** re-uses that directory evidence. It sends nothing new.
  `GAP_CONFIRMED` means SPN-bearing user accounts exist; `CONTROL_VERIFIED` means none were found
  **for that one check only**. Its summary states that service principals and OAuth consent grants
  were not assessed; repeat that in the report.
- **Tier 3, `T3-NHI-CANARY-01`:** a plan only, recorded as `NOT_EXECUTED`; nothing is sent. The
  operator performs the canary workload-identity sign-in in an approved change window, then
  records what the SIEM did (see the CLI below).
- **Secrets in code and config:** see `secrets-and-exposure-scanning` for leaked keys and
  client secrets in repositories.

**Secrets stay out of the chat.** Never ask the user to type a client secret, access key, token
or password into the chat, and never put one on a command line. Record a secret's ID, owner and
expiry date only, masked per `safety-ruleset`.

**GUI path** (`python tools/gui_server.py`, or `easy-gui.bat` / `easy-gui.sh`):

1. Card `gui.card_scope` ("01 · Scope & Engagement", help `scope`): set up and authorize the
   engagement (`gui.btn_apply_auth`, help `scope.authorize`).
2. Card `gui.card_tier` ("02 · Execution Tier & Governance", help `tier`): choose Tier 2 and,
   under `gui.legend_t2` (help `tier.tasks`), tick `T2-NHI-OAUTH-01`. For Tier 3, the dual
   approval sits under `gui.tier3_heading` (help `tier.tier3`), where `T3-NHI-CANARY-01` can be
   ticked.
3. Press `gui.btn_run` ("Run Security Assessment") and read card `gui.card_deliverables`
   (help `deliverables`).

**CLI** (from the repo root):

```
# Tier 2 run with the approved NHI task
tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-NHI-OAUTH-01"

# After the operator ran the Tier-3 canary by hand: record the SIEM result
tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-NHI-CANARY-01 -Tier 3 -SiemAlertId "<SIEM case ID>" -SiemAnalyst "<analyst name>" -SiemObservedUtc "<ISO 8601 UTC time>"
#   ...or, if no alert fired:
tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-NHI-CANARY-01 -Tier 3 -SiemNoAlert -SiemAnalyst "<analyst name>" -SiemObservedUtc "<ISO 8601 UTC time>"
```

The Python modules run from the `tools` folder (they are not installed as a package), so the
engagement folder is one level up:

```
cd tools

# Re-render the report with framework views
python -m axoltek.report.cli render ../engagement --frameworks CIS-Controls-v8,ISO-27001-2022
```

Attestation is refused unless the Tier-3 task was run first, and an existing attestation is never
overwritten silently.

**Where the output lands** (inside the engagement folder):

| File | What it holds |
|---|---|
| `assets/ad-identity-posture.json` | SPN-bearing user accounts and gMSA count |
| `assets/tier23-validation-results.json` | `T2-NHI-OAUTH-01` and `T3-NHI-CANARY-01` outcomes and attestations |
| `findings/F-*.md` | "Service accounts use SPN-bearing user accounts instead of gMSA" and related identity findings |
| `report/posture-report.html` | The report |

**Confirmed versus potential.** An SPN on a user account is a confirmed fact; whether its
password is weak is not known unless an approved test showed it. `TELEMETRY_VERIFIED` comes only
from an operator attestation, never from a probe on its own.

**Frameworks and evidence.** Pick frameworks in `wiz.fw_title` ("Frameworks in the report", help
`frameworks`) and build the auditor hand-over in `wiz.pack_title` ("Auditor evidence pack", help
`auditorpack`) or, from the `tools` folder, with
`python -m axoltek.report.cli auditor-pack ../engagement`.

**How to check the result.** In `assets/tier23-validation-results.json`, find `T2-NHI-OAUTH-01`.
If its outcome is `NOT_EXECUTED`, the directory was not read: fix `identityScope.adDomains` and
run again. Make sure the report says plainly which NHI areas were reviewed by hand and which were
not reviewed at all.

**Language.** If the user writes in another language, reply in that language. If `i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names and skill names stay in English.
