---
name: entra-m365-review
description: >-
  Use to review an owned Entra ID (Azure AD) / Microsoft 365 tenant for identity
  and access weaknesses — privileged roles and PIM, Conditional Access coverage,
  MFA and phishing-resistant methods, guest/app/consent risk, legacy auth,
  break-glass accounts, and hybrid sync exposure. Read-only Graph review is the
  default; any change or credential test is gated. Requires
  scope-and-authorization; obeys safety-ruleset.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Entra ID / M365 Review

Cloud identity is the crown jewel of a modern tenant: Entra ID brokers access to
mailboxes, files, and every SaaS app behind single sign-on. A single standing
Global Admin, an unguarded legacy-auth path, or an illicit OAuth grant can quietly
own the tenant. This review finds those gaps defensively and pairs each with the fix.

**Preconditions:** scope passed, target tenant(s) are in `engagement/scope.md`, and
you operate under `safety-ruleset`. Read-only review via Microsoft Graph and admin
portals with a least-privilege reader role is Tier 1 (autonomous). Any policy change,
role activation, or credential/MFA test is Tier 2 (explicit human approval,
lockout-safe, read-only proof preferred). Destructive action, DoS, or data
exfiltration is Prohibited at every tier. Hybrid tenants interplay with on-prem — pair
with `active-directory-review`.

## Privileged roles and Conditional Access

- Review privileged role assignments: count Global Admins (target a small,
  named set), and check whether roles are **standing** or **eligible** via PIM with
  approval and activation limits. Fix: move standing admin to eligible/JIT, require
  MFA on activation, keep two-to-four Global Admins.
- Assess Conditional Access coverage for gaps: MFA required everywhere (not just
  some apps), legacy authentication blocked, device compliance / managed-device
  requirements, risk-based sign-in policies, and no accidental "all users" excludes.
  Fix: close report-only or unassigned policies; verify no coverage holes.
- Confirm security defaults vs custom CA — a tenant on neither is exposed. Fix: if
  not using custom CA, enable security defaults.

## Authentication methods, break-glass, and legacy auth

- Review registered MFA/passwordless methods; push toward phishing-resistant
  (FIDO2/passkeys, Windows Hello, certificate-based) and away from SMS/voice. Fix:
  set the Authentication Methods policy to prefer phishing-resistant factors.
- Verify break-glass / emergency-access accounts exist, are excluded from CA that
  could lock them out, use long unique credentials, and are monitored. Fix: two
  cloud-only break-glass accounts, alert on their use.
- Detect legacy authentication protocols (IMAP/POP/SMTP AUTH, older Office). These
  bypass MFA. Fix: block legacy auth via CA and disable the protocols.

## Guests, apps, consent, and hybrid sync

- Review guest/external (B2B) access and cross-tenant settings — over-broad guest
  invite rights and stale guests. Fix: restrict who can invite, review external
  collaboration settings, expire stale guests.
- Review app registrations and service principals, and OAuth consent grants for
  illicit-consent risk (over-permissioned or unverified apps with delegated/app
  permissions). Fix: require admin consent for risky scopes, restrict user consent.
- Review Entra Connect / cloud sync exposure: the sync server is a tier-0 asset;
  check password-hash-sync vs pass-through, and that on-prem admin can't pivot to
  cloud. Fix: harden and tier-0-protect the sync host.

Illustrative read-only tooling the team runs under authorization: Microsoft Secure
Score, Maester, ScubaGear (CISA SCuBA baselines), and Graph read-only queries.
Record tool + version. Actually activating a role or testing a credential is Tier 2.

## Record findings

Write each into `engagement/findings/` in the `risk-scoring` schema: what, where
(masked account/app identifiers), evidence (portal/Graph output or tool ID plus your
note), business impact, remediation (specific setting), and framework refs (Essential
Eight "Multi-factor authentication" and "Restrict administrative privileges", CIS
Controls 5 & 6, NZISM, NZ PSR, NIST CSF 2.0 Protect/Detect). NZ agencies should also
align to relevant M365 hardening baselines. Handle any discovered credential per
`safety-ruleset`: mask, never paste.

## Run it with Axoltek

Be honest with the user about coverage: **most of this review is methodology only today.**
Axoltek does not yet read Conditional Access, PIM, authentication methods, guests, OAuth consent
grants, legacy-auth sign-ins, break-glass accounts or Entra Connect settings. Do those checks by
hand with the read-only tools named above, and record them as findings yourself.

**What Axoltek does automate (Tier 2, read-only).** The cloud collector
(`axoltek.cloud.cloud_posture`) runs in Phase 5 of a Tier-2 run when Microsoft Entra / Azure is
authorized in the engagement scope and reader details are supplied. It:

- runs one read-only probe to confirm the reader access works, and applies two starter rules
  (no Security Defaults and no Conditional Access MFA; more than five Global Administrators)
  only when those signals are available;
- reads Azure subscription resources through Resource Graph and Defender for Cloud (for example
  storage shared-key access, web-app basic publishing credentials, open admin ports);
- records "Entra ID sign-in and audit logs exported by a diagnostic setting"
  (`D0-ENTRA-DIAG-SETTINGS`) as **not assessed**, because the read-only allow-list cannot read it.
  Check it in the Entra admin centre.

The collector uses the Azure CLI (`az`). Make sure `az` is installed and signed in, by the
operator in their own terminal, to the authorized tenant with a reader role only.

**Credentials stay out of the chat.** The app registration's client secret is typed into the GUI
only. It is passed to the run for that run and never stored. **Never ask the user to type a
secret, password or token into the chat**, and never put one on a command line. If the user starts
to share one, stop them and point them to the GUI field.

**GUI path** (`python tools/gui_server.py`, or `easy-gui.bat` / `easy-gui.sh`):

1. Card `gui.card_scope` ("01 · Scope & Engagement", help `scope`): set up and authorize the
   engagement (`gui.btn_apply_auth`, help `scope.authorize`).
2. Card `wiz.cw_title` ("Look inside your computers (credentialed checks)", help `cred.wizard`):
   if `gui.env_cloud_detected` ("Cloud / hybrid environment detected", help `cloud.cloud`) does
   not appear, open `gui.env_more_summary` (help `cloud.manual`) and tick `gui.env_opt_entra`
   ("Microsoft Entra / Azure"). Tick "Authorize read-only discovery of Microsoft Entra / Azure"
   and fill Azure Client ID, Azure Tenant ID and Azure Client Secret for a **reader-only** app
   registration.
3. Card `gui.card_tier` ("02 · Execution Tier & Governance", help `tier`): choose Tier 2.
4. Press `gui.btn_run` ("Run Security Assessment") and read card `gui.card_deliverables`
   (help `deliverables`).

For hybrid tenants, also run `active-directory-review`; the Entra Connect server is a tier-0 asset.

**CLI** (from the `tools` folder, because the Python modules are not installed as a package, so
the engagement folder is one level up; runs only when Tier 2+, the tenant is authorized in
`scope.json` under `credentialedScope.cloudTenants`, and reader details are present in the
process environment, which the GUI sets for one run):

```
cd tools

python -m axoltek.cloud.cloud_posture ../engagement --tier 2

# Re-render the report with identity-relevant framework views
python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,CIS-Controls-v8,ISO-27001-2022
```

If no reader details are present, the module prints a "skipped" note and writes nothing. That is
safe and expected.

**Where the output lands** (inside the engagement folder):

| File | What it holds |
|---|---|
| `assets/cloud-tenant-posture.json` | Normalized control-plane results, stamped with provenance |
| `findings/F-CLOUD-*.md` | Starter identity rules (baseline MFA, Global Admin count) when signals exist |
| `findings/F-CPOST-*.md` | Azure control-plane findings |
| `findings/telemetry-prereqs.json` | Logging prerequisites, including the not-assessed Entra diagnostic setting |
| `report/posture-report.html` | The report, with framework gap views |

**Confirmed versus potential.** A setting read from the tenant is a confirmed fact. A check the
collector could not read is "not assessed", never "passed". Manual findings you add must say
which tool and version produced the evidence.

**Frameworks and evidence.** Pick frameworks in `wiz.fw_title` ("Frameworks in the report", help
`frameworks`). Build the auditor hand-over in `wiz.pack_title` ("Auditor evidence pack", help
`auditorpack`) or, from the `tools` folder, with
`python -m axoltek.report.cli auditor-pack ../engagement --frameworks ISO-27001-2022`.

**How to check the result.** Open `assets/cloud-tenant-posture.json` and confirm the Entra/Azure
tenant appears without an error note. If the run log says "no authorized cloud tenants in scope"
or "no credentials in environment", fix the authorization or the reader details and run again.

## Guardrails

- Default to read-only review with a least-privilege reader; never change CA
  policies, roles, or tenant settings during review.
- No credential or MFA testing, and no password spraying, without Tier 2 approval
  and a lockout-safe plan (respect Smart Lockout; throttle).
- Never exfiltrate tenant data or tokens. Log every action in `activity-log.md`;
  escalate uncertain steps via `engagement-orchestrator`.

**Language.** If the user writes in another language, reply in that language. If `i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names and skill names stay in English.
