---
name: active-directory-review
description: >-
  Use to review an owned on-prem Active Directory for account-administration and
  privilege-escalation weaknesses — privileged group hygiene, admin tiering,
  stale and service accounts, Kerberos/delegation exposure, LAPS, and object ACL
  and GPO misconfiguration. Read-only enumeration with least-privilege accounts
  is the default; escalation and credential testing are gated. Requires
  scope-and-authorization; obeys safety-ruleset.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Active Directory Review

Active Directory is the crown jewel: it authenticates users and grants the rights
that everything else trusts. One over-privileged account or misconfigured ACL can
hand an attacker the whole domain. This review finds those paths defensively and
pairs each with the fix, before anyone hostile finds them first.

**Preconditions:** scope passed, target domains/forests are in `engagement/scope.md`,
and you operate under `safety-ruleset`. Read-only enumeration with a least-privilege
account is Tier 1 (autonomous). Any credential testing, password spraying, or actual
privilege-escalation validation is Tier 2 (explicit human approval, lockout-safe,
read-only proof preferred). Destructive action, DoS, or data exfiltration is Prohibited
at every tier. Coordinate with `internal-network-pentest` for host-level context.

## Privileged group and admin-tier hygiene

- Enumerate membership of Domain Admins, Enterprise Admins, Schema Admins,
  Administrators, and Account/Backup Operators. Flag excess, dormant, and human
  accounts that could be de-privileged. Fix: keep tier-0 groups near-empty and
  just-in-time.
- Chase nested groups — a benign group nested into Domain Admins is a hidden path.
- Check admin tiering: tier-0 (domain/DC control) admins must use dedicated
  accounts and a **clean source** (privileged access workstations), never logging
  into tier-1/2 hosts where credentials can be harvested. Fix: enforce logon
  restrictions and authentication policy silos.

## Accounts, service accounts, and Kerberos exposure

- Identify stale/dormant accounts (no logon > 90 days), disabled-but-privileged,
  and orphaned accounts (no owner/leaver). Fix: disable, then remove.
- Review service accounts: those with SPNs are Kerberoastable, and accounts with
  "do not require pre-auth" are AS-REP roastable. Weak or old passwords on these
  are the real risk. Fix: use group Managed Service Accounts (gMSA), long random
  passwords, and remove needless SPNs / pre-auth exemptions.
- Delegation: flag **unconstrained** delegation (highest risk), review constrained
  and resource-based constrained delegation (RBCD) for over-broad targets. Fix:
  remove unconstrained delegation; mark tier-0 accounts sensitive/non-delegable.

## ACLs, GPO, and local admin

- Look for dangerous object ACLs (GenericAll/WriteDACL/WriteOwner) on privileged
  users, groups, and OUs that let a low-priv account rewrite rights — a common,
  quiet escalation path. Fix: reset to least-privilege, audit AdminSDHolder.
- Review GPO security: who can edit linked GPOs, and GPOs pushing weak settings or
  passwords. Fix: restrict edit rights, remove embedded secrets.
- Confirm LAPS (or Windows LAPS) randomizes local admin passwords per host and read
  access is restricted. Fix: deploy LAPS; kill shared local-admin passwords.

Describe escalation paths at the misconfiguration-and-remediation level, not as
weaponized tooling. Read-only graph/config tooling the team runs under authorization
is illustrative: BloodHound/SharpHound for attack-path graphing, PingCastle and
Purple Knight for scored posture checks. Record tool + version. Validating a path by
actually escalating is Tier 2.

## Record findings

Write each into `engagement/findings/` in the `risk-scoring` schema: what, where
(masked account/host counts), evidence (enumeration output or tool ID plus your
note), business impact, remediation (specific config change), and framework refs
(Essential Eight "Restrict administrative privileges" and "Multi-factor
authentication", CIS Controls 5 & 6, NZISM access control, NZ PSR, NIST CSF 2.0
Protect). Handle any discovered credential per `safety-ruleset`: mask, never paste.

## Run it with Axoltek

Axoltek automates part of this review. Tell the user plainly what is covered and what is not.

**What runs automatically (Tier 1, read-only).** Phase 3b of every full run
(`tools/Invoke-ExpandedDiscovery.ps1`, Module 2) reads the directory over LDAP: dormant accounts,
passwords that never expire, "password not required" accounts, user accounts with SPNs
(Kerberoastable), unconstrained delegation, stale `adminCount=1` accounts, computers without LAPS,
AD CS ESC1 templates, non-default DCSync rights, tier-0 accounts outside Protected Users, and gMSA
use. It runs **as the Windows user signed in on the assessment PC**, and only when:

- the assessment PC is joined to the domain, and
- that domain is listed in `engagement/scope.json` under `identityScope.adDomains`
  (for example `"identityScope": { "adDomains": ["corp.example.test"] }`). The GUI does not fill
  this list today, so add it to `scope.json` by hand. A domain that is not listed is skipped and
  the run log says "not in scope".

Domain controller registry reads (LDAP signing, channel binding, NTLM audit) also need
`identityScope.readDcRegistry: true` in `scope.json`, because domain controllers are never touched
without an explicit opt-in.

**What needs Tier 2.** Reading settings on member computers (LAPS in use, local administrator
membership, WDigest, LSA protection, LM/NTLMv1, SMB signing, Print Spooler on a DC) is a
credentialed Windows check over WinRM. It is Tier 2: the operator turns it on in the GUI and types
the service-account details into the GUI only. **Never ask the user to type a password, secret or
hash into the chat.** If they start to, stop them and point them to the GUI box. Use a dedicated
service account with local administrator rights on the in-scope OU (not Domain Admin), and
disable it when the scan is finished.

**GUI path** (`python tools/gui_server.py`, or `easy-gui.bat` / `easy-gui.sh`):

1. Card `gui.card_scope` ("01 · Scope & Engagement", help `scope`): set up and authorize the
   engagement (`gui.btn_apply_auth`, help `scope.authorize`).
2. Card `wiz.cw_title` ("Look inside your computers (credentialed checks)", help `cred.wizard`):
   tick `wiz.cw_domain_label` ("Windows domain", help `cloud.domain`), fill
   `wiz.cw_2a_title` ("Windows computers", help `cred.windows_depth`), then use
   "Test on one computer" before the full run.
3. Card `gui.card_tier` ("02 · Execution Tier & Governance", help `tier`): choose Tier 2 for the
   credentialed host checks. Under `gui.legend_t2` (help `tier.tasks`) tick
   `T2-CRED-AUDIT-01` only if the approver agreed to the local credential-posture check.
   The Tier-3 ITDR canary `T3-IAM-CANARY-01` (under `gui.tier3_heading`, help `tier.tier3`)
   is a plan only: nothing is sent; the operator triggers the canary and records the SIEM result.
4. Press `gui.btn_run` ("Run Security Assessment").
5. Read the results in card `gui.card_deliverables` (help `deliverables`) and
   `wiz.cw_res_title` ("Credentialed results", help `cred.results`).

**CLI** (from the repo root):

```
# Tier 1 run (directory reads happen in Phase 3b)
tools/easy-run.ps1 -Tier 1

# Tier 2 run with the approved local credential-posture task
tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-CRED-AUDIT-01"

# Directory reads on their own (same scope rules)
tools/Invoke-ExpandedDiscovery.ps1 -EngagementDir ./engagement -ScopePath ./engagement/scope.json
```

The Python modules run from the `tools` folder (they are not installed as a package), so the
engagement folder is one level up:

```
cd tools

# Re-check the Windows hardening rules against host settings already collected (offline)
python -m axoltek.patch.hardening_rules ../engagement

# Re-render the report with identity-relevant framework views
python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,CIS-Controls-v8,ISO-27001-2022
```

Credentialed host collection (WinRM) runs only through the GUI or the runner, because the
password must never be passed on a command line.

**Where the output lands** (inside the engagement folder):

| File | What it holds |
|---|---|
| `assets/ad-identity-posture.json` | Directory counts and masked samples; `queryErrors` and `skippedReason` say what was not assessed |
| `assets/host-config.json` | Per-host settings read over WinRM (Tier 2) |
| `assets/tier23-validation-results.json` | Tier-2/3 task outcomes (`GAP_CONFIRMED`, `CONTROL_VERIFIED`, `NOT_EXECUTED`) |
| `findings/F-*.md` | AD findings (Kerberoasting exposure, dormant accounts, non-expiring passwords, unconstrained delegation, ESC1, DCSync, Protected Users, LDAP signing) and `F-HARDEN-*` host rules such as `AXH-WIN-009` (LAPS), `AXH-WIN-013` (extra local admins), `AXH-WIN-014` (WDigest), `AXH-WIN-015` (LSA protection), `AXH-WIN-016` (LM/NTLMv1) |
| `report/posture-report.html` | The report, with framework gap views |

**Confirmed versus potential.** A count read straight from the directory (for example "12
accounts with unconstrained delegation") is a confirmed fact. "Kerberoastable" means the account
*could* be attacked offline; Axoltek does not crack anything, so do not claim a password is weak
unless an approved Tier-2 test showed it. A `null` count or an entry in `queryErrors` means
"not assessed", never "clean".

**Frameworks and evidence.** Pick frameworks in `wiz.fw_title` ("Frameworks in the report", help
`frameworks`). To hand the results to an auditor, build the pack in `wiz.pack_title` ("Auditor
evidence pack", help `auditorpack`) or run, from the `tools` folder,
`python -m axoltek.report.cli auditor-pack ../engagement --frameworks ISO-27001-2022`.

**How to check the result.** Open `assets/ad-identity-posture.json` and confirm `domainJoined` is
`true` and `skippedReason` is empty. If the domain was skipped, fix `identityScope.adDomains` and
run again. Each finding names its evidence file; spot-check one count against Active Directory
Users and Computers or PingCastle before you report it.

## Guardrails

- Default to read-only enumeration with a least-privilege account; never modify AD
  objects, GPOs, or group membership during review.
- No password spraying or credential testing without Tier 2 approval and a
  lockout-safe plan (respect account lockout thresholds; throttle hard).
- Never exfiltrate the directory database or credential material. Log every action
  in `activity-log.md`; escalate uncertain steps via `engagement-orchestrator`.

**Language.** If the user writes in another language, reply in that language. If `i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names and skill names stay in English.
