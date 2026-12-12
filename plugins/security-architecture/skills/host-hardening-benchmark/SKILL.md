---
name: host-hardening-benchmark
description: >-
  Use to assess how far OS, endpoint, and server configuration is hardened against
  recognised benchmarks — the configuration drift that patching and EOL review do
  not catch. Covers benchmark scoring, common weak settings, and feeding Essential
  Eight application/OS hardening and macro maturity. Read-only benchmark scanning of
  owned systems. Requires scope-and-authorization; obeys safety-ruleset.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Host Hardening Benchmark

Patched-and-supported is not the same as hardened. A fully-patched host can still
ship insecure defaults — needless services, weak protocols, broad local admin, thin
logging. This skill measures configuration against recognised benchmarks and turns
the gap into scored findings, complementing `patch-and-eol-review` (which covers
version currency, not settings).

**Preconditions:** scope passed, target hosts and baselines are in
`engagement/scope.md`, credentialed access or exported configuration is available,
and you are operating under `safety-ruleset`. Scoring configuration the agency has
already exported, and re-evaluating evidence already collected, is Tier 1. Signing in
to hosts to read their settings (Axoltek's WinRM/SSH credentialed collection) is
**Tier 2**: it needs the written authorization record and an approved Tier-2 run (see
`credentialed-host-collection`). Anything that changes a setting is out of scope for
this skill.

## Score against a benchmark

1. **Pick the authoritative baseline per platform.** CIS Benchmarks or DISA STIGs
   for the OS/role; the agency's own gold image where one exists. Record which
   benchmark, version, and profile (e.g. CIS Level 1 vs Level 2) you scored against.
2. **Run the assessment read-only.** Tooling (team-run, illustrative): CIS-CAT
   (Lite free / Pro with membership), Lynis for Unix/Linux, OpenSCAP with SCAP
   content, and the Microsoft Security Compliance Toolkit + Policy Analyzer to
   compare Windows GPO against Microsoft baselines.
3. **Report a benchmark score, not just a pass/fail list.** Percentage conformance
   per host class, with the failed controls grouped by root cause.

## Look for the common weak settings

- Unneeded services and legacy protocols enabled (SMBv1, TLS 1.0/1.1, LLMNR/NBT-NS).
- Excessive or unmanaged local administrator rights; no LAPS-style local-admin
  password management.
- Thin or absent logging/audit policy; no command-line/PowerShell logging.
- Screen-lock and idle timeout not enforced; Secure Boot / measured boot disabled.
- Application and OS hardening gaps: unrestricted script hosts, and Office macros
  not blocked or not restricted to trusted/signed sources.

## Record findings

Write each into `engagement/findings/` in the `risk-scoring` schema: what, where
(masked host-class counts), evidence (benchmark control ID + measured value),
business impact, remediation (the specific setting change or baseline to apply),
and framework refs (maps to CIS Benchmarks and CIS Control 4 "Secure Configuration",
DISA STIGs, ASD Essential Eight "User Application Hardening" / "Configure Microsoft
Office Macro Settings" / OS hardening, NZISM system hardening, NIST CSF Protect).
Feed the conformance scores to `maturity-benchmark`; score via `risk-scoring`.

## Guardrails

- This skill assesses configuration only; it does not apply, revert, or test the
  effect of any setting. Evaluating collected evidence is Tier 1; collecting it by
  signing in to hosts is Tier 2. Remediation runs through the agency's change
  process on its own baseline.
- Prefer credentialed local reads over remote inference; note where a setting could
  not be confirmed rather than guessing.
- Benchmark output names specific weak hosts — handle it per `safety-ruleset` and
  log every scan run in `activity-log.md`.

## Run it with Axoltek

Axoltek ships its own read-only hardening rules (21 Windows, 16 Linux, Axoltek's own
wording) in `data/hardening/windows.json` and `data/hardening/linux.json`. They are
evaluated over the settings the credentialed collectors read. Benchmark references in
the rules (`refs`) are identifiers only and ship as unverified: findings show them as
"(unverified cross-reference)" until someone checks them against a licensed copy of the
benchmark. Do not present the result as a CIS-CAT score or a certified benchmark result.

**GUI path.** Open the GUI (`easy-gui.bat` on Windows, `./easy-gui.sh` on Linux/macOS).

1. **02 · Execution Tier & Governance** (`gui.card_tier`, help id `tier`): choose Tier 2.
   Signing in to hosts is a Tier 2 action.
2. **Look inside your computers (credentialed checks)** (`wiz.cw_title`, help id
   `cred.wizard`): follow the five steps. Step 1 records the written permission
   (`cred.permission`, `cred.authrecord`). Step 2 sets Windows depth (`cred.windows_depth`)
   and Linux sign-in (`cred.linux`). Step 3 asks the user to confirm each Linux server's
   identity fingerprint (`cred.hostkeys`). Step 4 is the optional, off-by-default sudo
   allow-list (`cred.sudo`). Step 5 reviews the run (`cred.review`).
3. Press **Run Security Assessment** (`gui.btn_run`, help id `run.controls`).
4. Read the per-computer outcome under **Credentialed results** (`wiz.cw_res_title`,
   help id `cred.results`). **Re-check with latest vulnerability data**
   (`wiz.cw_rematch_btn`) re-runs the hardening rules offline, with no new sign-in.

Sign-in details are typed into the GUI fields only. Never ask the user to type or paste
a password, key or passphrase into the chat. For Linux, key-based sign-in is preferred
and there is no password option at all.

**CLI.** Run from the repository root. Before the `python -m axoltek...` commands, set
`$env:PYTHONPATH='tools'` in PowerShell or `PYTHONPATH=tools` in bash.

| Task | Command |
|---|---|
| Collect settings during a Tier 2 run | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 2 -AdminName "<approver name>"` (a Tier 2 execute run turns the credentialed collectors on; sign-in details come from environment variables the operator sets in their own shell, never from the chat or the command line) |
| Re-evaluate the rules offline (no target contact) | `python -m axoltek.patch.hardening_rules <eng>` |
| Use a different rule folder | `python -m axoltek.patch.hardening_rules <eng> --rules-dir <folder>` |
| Check the rule files only | `python -m axoltek.patch.hardening_rules --validate-only` |
| Offline re-match of everything (vulnerabilities, end of life, hardening); the runner form also rebuilds the report | `./tools/runner/run-engagement.ps1 -EngagementDir <eng> -ScopePath <eng>/scope.json -RematchOnly` or `python -m axoltek.intel.host_vuln_match <eng> --rematch` |
| Render the report | `python -m axoltek.report.cli render <eng>` |

**Where things land.** Collected settings: `<eng>/assets/host-config.json`. Every remote
command the collector ran: `<eng>/evidence/credentialed/<run_id>/commands.jsonl`. One
grouped finding per failed rule: `<eng>/findings/f-harden-NN-*.md` (`F-HARDEN-NN`,
`confidence: confirmed (credentialed)`). One result per rule, including passes:
`<eng>/evidence/check-results.jsonl`. The report shows them under the endpoint
workstream in `<eng>/report/`.

**Tier.** Collection is Tier 2 (written authorization, approved run, host-key approval
for Linux, sudo only with the double opt-in). Rule evaluation is Tier 1 and offline.

**How to verify.** The command prints `hardening: N finding(s)`. Open
`evidence/check-results.jsonl` and confirm every rule has a result. A rule shows
`not_evaluated` when the setting could not be read: report that as "not checked", never
as a pass. If a host is missing from `host-config.json`, its sign-in failed; the reason
is in **Credentialed results**.

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
