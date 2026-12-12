---
name: credentialed-host-collection
description: >-
  Use to plan and run agentless, read-only credentialed collection on owned Windows
  (WinRM) and Linux/Unix (SSH) hosts with Axoltek: installed software, patch level and
  security settings for vulnerability matching and hardening checks. Covers the written
  authorization record, SSH key or agent sign-in, server identity (host-key) approval in
  the GUI, the optional sudo allow-list, and reading the results. Credentialed collection
  is Tier 2. Never collects passwords in chat. Requires scope-and-authorization; obeys
  safety-ruleset.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Credentialed Host Collection

Scanning from the outside guesses versions from banners. Signing in to a host reads what
is really installed, which patches are present and how it is configured. That turns
"potential" findings into confirmed ones, rules out false alarms, and makes hardening
checks possible at all. It is also the most sensitive thing Axoltek does, so every step
is gated, read-only and recorded.

**Preconditions:** scope passed, the hosts are in `engagement/scope.json`, the run is at
**Tier 2**, a written authorization record covers every host, and you are operating under
`safety-ruleset`. Nothing on a target is ever changed: every command is read-only and
listed in the evidence log.

## Golden rules for the conversation

- **Never ask for a password, private key or passphrase in the chat**, and never put one
  on a command line, in a file or in a finding. The user types Windows sign-in details
  only into the GUI wizard. They are used for one run and never saved.
- **Linux uses keys only.** An SSH agent (recommended) or a key file. There is no password
  option for Linux, by design.
- **Tell the user what will be read.** The wizard lists every probe and command. Nothing
  outside that list runs.
- **Explain refusals plainly.** If the gate refuses (no authorization record, expired
  window, host not covered, wrong sign-in method, untrusted server identity, STOP flag),
  nothing was contacted. Help fix the cause; do not look for a way around it.

## Plan the collection

1. **Get written permission first.** Fill in the authorization record: who gave
   permission, as owner or delegated (with the delegation reference), the signed
   document reference, date and SHA-256 fingerprint, start and end dates, the Windows and
   Linux host ranges covered, the scanning account name (never its password) and the
   sign-in method. Systems run by someone else (an IT provider, a cloud company, a
   staff member's own device) need that party's consent too.
2. **Use a dedicated least-privilege account.** A read-only scanning account per platform,
   not a personal or domain admin account.
3. **Windows (WinRM).** Choose encrypted HTTPS (recommended), Kerberos or Negotiate.
   Axoltek never uses Basic, unencrypted WinRM, CredSSP or TrustedHosts changes. Three
   read-only probes run per host: patch level, installed software (uninstall registry
   keys, hotfix ids) and security settings (antivirus, disk encryption, firewall, remote
   desktop, PowerShell logging, local administrators). The password reaches the local
   PowerShell process on standard input, never on its command line.
4. **Linux/Unix (SSH).** Axoltek uses the system OpenSSH client with exactly one key: the
   agent key you pick, or a key file. The wizard can create a scanning key and gives the
   `authorized_keys` line (restricted to this computer) for the server administrator.
   Only allow-listed read-only commands run.
5. **Approve each server's identity.** Before any Linux sign-in, check the servers and
   compare each identity fingerprint with what the administrator sees on the server.
   Only trusted servers are contacted. A server whose identity changed is stopped
   immediately and cannot be trusted again without an explicit replacement.
6. **Administrator checks are optional.** Some Linux settings (effective SSH settings,
   firewall rules, audit rules) need sudo. They run only when the scope allows sudo
   **and** the run turns it on, and only the listed read-only commands via `sudo -n`.
   Leaving it off is safe: those settings show as "not evaluated".

## Read the results

- **Per host:** each computer shows how it was reached (WinRM, SSH, SSH+sudo) and a result:
  `ok`, `auth_failed`, `hostkey_mismatch`, `timeout`, `error` or `not_attempted`, with a
  plain "What to do" hint.
- **What the data feeds:** `vulnerability-content-and-correlation` matches the software
  inventory to vendor data; `patch-and-eol-review` uses patch level and end-of-life;
  hardening rules evaluate the collected settings. The collectors write no findings of
  their own.
- **Missing facts are not passes.** A setting that could not be read is "not evaluated",
  never "compliant". Report coverage honestly, including hosts that failed to sign in.

## Record findings

Findings come from the matchers, in the `risk-scoring` schema: `f-vuln-cred-*`
(missing fixes), `f-eol-*` (end of support), `f-patch-remote-*` (Windows patch age and
waiting updates) and `f-harden-*` (one per failed hardening rule), each with
`confidence: confirmed (credentialed)` or `likely (credentialed version)`. Framework refs
include CIS Control 4 "Secure Configuration" and Control 7 "Continuous Vulnerability
Management", Essential Eight patching, NZISM, and the frameworks chosen for the report.
Score via `risk-scoring`; sequence via `engagement-orchestrator`.

## Guardrails

- Tier 2 only. The tier, the authorization record, scope membership, the testing window,
  retention, exclusions, the STOP flag and (for SSH) the trusted server identities are
  checked again before each host and each command. Any failure stops before contact.
- Read-only always. No install, no service change, no reboot, no write on any target.
- Secrets stay out of the record: if a recorded output ever contains one, that evidence
  file is replaced with `[redacted: secret detected]`.
- Out-of-scope and never-touch systems stay untouched. Log the run in `activity-log.md`.

## Run it with Axoltek

**GUI path.** Open the GUI (`easy-gui.bat` on Windows, `./easy-gui.sh` on Linux/macOS).

1. In **02 · Execution Tier & Governance** (label key `gui.card_tier`, help id `tier`)
   choose Tier 2.
2. Open **Look inside your computers (credentialed checks)** (`wiz.cw_title`, help id
   `cred.wizard`) and follow its five steps:
   - **Step 1 of 5: Permission** (`wiz.cw_s1_title`, help id `cred.permission`): tick the
     kinds of computers allowed, then complete **Written permission (authorization
     record)** (`wiz.cw_auth_legend`, help id `cred.authrecord`) and press **Save the
     permission record** (`wiz.cw_auth_save`).
   - **Step 2 of 5: Sign-in details** (`wiz.cw_s2_title`): **Windows computers**
     (`wiz.cw_2a_title`, help id `cred.windows_depth`; domain help id `cloud.domain`) and
     **Linux / Unix servers** (`wiz.cw_2b_title`, help id `cred.linux`). Use **Test on one
     computer** (`wiz.cw_test_btn`) first. For safety the Windows password box is emptied
     after a test.
   - **Step 3 of 5: Confirm your servers' identity** (`wiz.cw_s3_title`, help id
     `cred.hostkeys`): **Check servers** (`wiz.cw_ks_btn`), compare fingerprints, then
     **Save trusted servers** (`wiz.cw_pins_save`).
   - **Step 4 of 5: Administrator checks (optional)**
     (`wiz.cw_s4_title`, help id `cred.sudo`).
   - **Step 5 of 5: Review & run** (`wiz.cw_s5_title`, help id `cred.review`): check the
     vulnerability data (help id `vulndata`), then press **Run Security Assessment**
     (`gui.btn_run`, help id `run.controls`).
3. Read **Credentialed results** (`wiz.cw_res_title`, help id `cred.results`).

**CLI.** The GUI is the recommended path. A command-line run is
`./tools/easy-run.ps1 -Tier 2`. It starts the collectors only on a Tier 2 or 3 run that
executes, and only when the one-run sign-in variables described in
`docs/CONFIGURATION.md` are set. The user sets those variables in their own terminal;
never set, read or echo them for the user. Linux needs `AXOLTEK_SSH_USER` plus
`AXOLTEK_SSH_KEY` (a key file path) or `AXOLTEK_SSH_AGENT=1` with `AXOLTEK_SSH_AGENT_PUB`;
no Linux password variable exists. Single steps run from the `tools` folder:

| Task | Command |
|---|---|
| Linux collection only | `python -m axoltek.patch.linux_ssh ../engagement --tier 2` |
| Windows collection only (sign-in set by the GUI run path) | `python -m axoltek.patch.remote_patch ../engagement --tier 2` |
| Evaluate hardening rules on collected settings (offline) | `python -m axoltek.patch.hardening_rules ../engagement` |
| Check the hardening rule files only | `python -m axoltek.patch.hardening_rules --validate-only` |

**Where outputs land (engagement folder).**

- `assets/software-inventory.json` and `assets/host-config.json` (merged by IP address
  across WinRM and SSH), and `assets/remote-patch-results.json` (Windows).
- `credentialed/ssh-host-keys.json` (trusted server identities), with snapshots in
  `evidence/credentialed/pins/`.
- `evidence/credentialed/<run_id>/commands.jsonl`: every command run, per host.
- `evidence/check-results.jsonl`: positive evidence for checks that passed.
- `scope.json`: the authorization record and which platforms are allowed.

**Tier.** Tier 2 for any sign-in. The offline hardening evaluation is Tier 1.

**How to verify.** In **Credentialed results**, every in-scope host should show `ok` or a
reason. Open `evidence/credentialed/<run_id>/commands.jsonl` and confirm only listed
read-only commands ran. Check that no file in the engagement contains the password.

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
