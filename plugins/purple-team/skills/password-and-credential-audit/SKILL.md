---
name: password-and-credential-audit
description: >-
  Use to quantify real-world credential weakness in an owned environment by
  auditing password strength against authorized hash extracts — reporting weakness
  statistics, and (only if the disclosure policy allows) the weak password values
  under guardrails. Extraction and cracking both need approval and isolated
  handling. Gated end to end. Requires scope-and-authorization; obeys safety-ruleset.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Password and Credential Audit

Password policy tells you what is allowed; a credential audit tells you what people
actually chose. By cracking authorized hash extracts offline, this skill measures
the true weakness — how many passwords fall quickly, how much reuse and seasonal
guessing exists — and reports it as statistics that drive MFA and policy change,
never as a list of anyone's password.

**Preconditions:** scope passed, the credential source (e.g. AD NTDS.dit or an
approved hash dump) and its authorized extraction process are named in
`engagement/scope.md`, and you operate under `safety-ruleset`. **This skill is
Tier 2 throughout** — both obtaining the hashes and cracking them need explicit
human approval. Extraction must follow the approved, documented process only.
Exfiltrating NTDS/credential material, storing or pasting plaintext, or cracking on
shared/networked systems is Prohibited at every tier. Handle all material per
`safety-ruleset`: mask, never store or paste plaintext, destroy after the engagement.

## Obtain hashes under an approved process

- Take hashes only via the approved, documented method with a named approver and
  ticket. Do not improvise extraction or copy source databases beyond agreed scope.
- Move material to the offline analysis system through the agreed channel; log
  custody. Never email, upload, or leave NTDS/hash files on general-purpose systems.

## Crack offline on an approved isolated system

- Crack only on an approved, isolated, offline system dedicated to the engagement —
  air-gapped or strictly segmented, disk-encrypted, access-controlled.
- Team-run tooling: Hashcat and John the Ripper for strength testing against
  wordlists, rules, and masks. Record tool + version and the ruleset used.
- The goal is measuring weakness, not recovering accounts — stop once statistics are
  representative; there is no need to crack every hash.

## Report by the disclosure policy

Statistics are the default and the safest output; disclosure of actual password
values is a deliberate, configured choice (`scope.reporting.credentialDisclosure`).
Showing that real accounts — even admins — use `Password1` is a legitimate and
powerful way to raise the internal bar, so this skill supports it under guardrails.

- **`masked`** (default): report aggregates only — percentage cracked within time
  bands, reuse across accounts, weak/seasonal/keyboard patterns, and weakness
  concentrated in privileged or service accounts. No plaintext anywhere.
- **`values`**: additionally show the actual weak/common password *values* with
  their frequency and privilege context — e.g. "`Password1` — 14 accounts, incl. 2
  Domain Admins; `Winter2026!` — 9 accounts". This makes the point land without
  becoming a login list: **values are never paired with specific usernames/
  identities.** The report must carry its classification and be access-controlled.
- **`full`**: plaintext mapped to specific accounts. Only ever produced as a
  **separate, encrypted, access-controlled remediation annex** (not the main
  report), only with `disclosureApprovedBy` named, delivered to the identity team
  to drive resets, and securely destroyed after remediation.

Regardless of mode: prefer disclosing values only once a **reset is scheduled/forced**
(`requireResetBeforeDisclosure`) so any exposed password is already dead; and check
exposure against breached-password lists with a privacy-preserving method (HIBP Pwned
Passwords k-anonymity range API — send a hash prefix, never a full hash or password).
Feed privileged/service-account weakness to `active-directory-review` for tiering and
gMSA remediation.

## Record findings

Write each into `engagement/findings/` in the `risk-scoring` schema: what, where
(masked account-population counts, never identities-with-passwords), evidence
(aggregate stats, crack rates, reuse metrics — no plaintext), business impact,
remediation (enforce MFA, passphrase policy, block breached passwords, gMSA), and
framework refs (ASD Essential Eight "Multi-factor authentication", CIS Controls 5
and 6, NZISM authentication and password controls, NIST SP 800-63B password
guidance). Cross-link `active-directory-review`.

## Run it with Axoltek

Axoltek has one built-in Tier 2 task for this skill, `T2-CRED-AUDIT-01`. It is a
light check, not a full cracking run. Be clear with the user about what it does and
does not do.

**What `T2-CRED-AUDIT-01` checks, on the computer running Axoltek:**

- the minimum password length (benchmark: 14 characters or more);
- whether WDigest keeps clear-text passwords in memory;
- whether Windows LAPS is configured;
- enabled local accounts that do not require a password.

If an authorised hash extract has been placed at `evidence/credential-hashes.txt` in
the engagement folder, it also compares the NTLM hashes with a short built-in list of
very common passwords (blank, `password`, `admin`, `123456` and a few more). It does
**not** run Hashcat or John the Ripper; it only reports whether they are installed.
A full strength audit stays a team-run step on the approved isolated system, as above.

**GUI path (start the dashboard with `tools/easy-run.ps1 -Gui`):**

1. Card **"02 · Execution Tier & Governance"** (label `gui.card_tier`, help `tier`):
   choose Tier 2.
2. **"Tier-2 tasks you approve (none are approved by default)"** (label
   `gui.legend_t2`, help `tier.tasks`): tick `T2-CRED-AUDIT-01` only when the approval
   covers it.
3. Card **"Security Tools"** (label `gui.card_tools`, help `tools`) can install Hashcat
   and John the Ripper. They are offered with an authorised-use warning. Install them
   only on the approved isolated system.
4. Read the result in card **"04 · Deliverables & Executive Hub"** (label
   `gui.card_deliverables`, help `deliverables`).

**CLI:**

```powershell
./tools/easy-run.ps1 -Tier 2 -NonInteractive -AdminName "<approver>" -ApproveTasks "T2-CRED-AUDIT-01"
./tools/build-report.ps1 -EngagementDir ./engagement
```

**Where the outputs land (engagement folder):** the task record is in
`assets/tier23-validation-results.json`, and the rendered reports are in `report/`.

**Tier:** Tier 2 (one named approver). The hash extract itself still needs its own
approved, documented extraction process.

**How to check the result, and known limits:**

- The outcome is `GAP_CONFIRMED` or `CONTROL_VERIFIED` only for checks that actually
  ran. A clean result means only "none of the few built-in common passwords matched",
  not "passwords are strong".
- **Known limit:** when a common password matches, the task summary currently names
  the account next to the matched password. That breaks the "never pair values with
  identities" rule above. Treat `assets/tier23-validation-results.json` as
  classified. Before sharing, check that the rendered report is masked (the default
  `reporting.credentialDisclosure` is `masked`).
- Never build an auditor evidence pack with `--include-evidence` while a hash extract is
  in `evidence/`. Destroy the extract and the task output at engagement close, and
  record the destruction.

**Not the same as credentialed checks.** The card **"Look inside your computers
(credentialed checks)"** (label `wiz.cw_title`, help `cred.wizard`) signs in to hosts to
read updates, software and settings. It does not audit password strength. It is also
Tier 2 and needs a written authorization record (help `cred.authrecord`). Linux servers
use SSH keys only, and you approve each server's identity fingerprint in **"Step 3 of 5:
Confirm your servers' identity"** (help `cred.hostkeys`). A Windows service-account
password is typed only into the dashboard, used for that run only and never saved.
**Never ask the user to type or share a password in this chat**, and never put one on a
command line.

## Guardrails

- Never exfiltrate NTDS.dit or any credential material. Never paste plaintext
  passwords into chat, into any external system, or into anything git-tracked (the
  `activity-log.md` and `findings/` stay masked). Disclosure of values happens only
  inside the classified report/annex, only when the policy allows it, per the modes
  above.
- The `full` (identity-linked) annex is the highest-risk artefact in the whole
  engagement — encrypt it, restrict access to the reset team, and destroy it after
  resets. Never make it the main report or email it around.
- Extraction and cracking are Tier 2 — pause for explicit approval, use only the
  approved isolated offline system, and stop if scope or custody is unclear.
- Securely destroy hashes, crack output, and derived files at engagement close and
  record the destruction. Log every action in `activity-log.md`; escalate via
  `engagement-orchestrator`.

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
