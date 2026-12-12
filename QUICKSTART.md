# Quickstart — your first assessment

From zero to a first report. This is the guided path; the [full guide](docs/GUIDE.md) is the
full reference, and plain-language user guides are in [`docs/user/`](docs/user/README.md). **Do not run any active step without authorization** — step 3 is the
gate that enforces this.

Normal use needs no console, no files and no commands. Double-click `easy-gui.bat` (Windows) or start `./easy-gui.sh` (macOS, Linux): approvals, targets, the testing window and Tier 3 confirmations are all entered in the app. The app opens through a private sign-in link (`http://127.0.0.1:PORT/?auth=...`) that works once and expires after 5 minutes. To sign in again (the browser was closed, or the link was used or expired), double-click `easy-gui.bat` (or start `./easy-gui.sh`) again: the app opens in your browser, signed in. The numbered sections marked Advanced below are the console walkthrough for people who script Axoltek.

**Before you start: where the data will live.** Engagement data (scans, evidence,
reports) is written to the engagement folder. If this repository is inside OneDrive
(including Windows "Known Folder Move" of Documents/Desktop), Dropbox, iCloud Drive or
Google Drive, the GUI uses a private local folder instead
(`%LOCALAPPDATA%\Axoltek\engagements\...` on Windows,
`~/Library/Application Support/Axoltek/engagements/...` on macOS,
`~/.local/share/axoltek/engagements/...` on Linux) and shows it as *Local: ...* in
**Target Engagement Folder**. If a run is blocked with *Engagement folder is
cloud-synced*, press **Use a local folder** (one click) or, only if the contract
allows that cloud, override with a recorded reason. See
[`docs/DATA-HANDLING.md`](docs/DATA-HANDLING.md).

**Installing scanning tools from the GUI.** The **Security Tools** card shows
**Install** only when this computer can really install the tool (for example through
winget or, when the tool has one pinned in `tools/tools.json`, a checksum-verified official
release, which is preferred over Scoop); progress, the result and a log appear
under the tool, and the tool is detected again when it finishes. Every tool has an
**i** button with copy-paste steps for your operating system, the official source, the
tool's licence and a supply-chain safety checklist. Axoltek never installs a package
manager for you. Release binaries go to `~/.axoltek-tools/bin`, which Axoltek's own scripts
add to their PATH; add it to your own PATH if you want to run those tools in a terminal.
Every winget, pipx/pip, PowerShell Gallery, Go, git and official-download entry is pinned
to a reviewed version, so no install asks for an extra "unpinned" confirmation (apt, snap,
brew, Chocolatey and Scoop install the version their channel carries). On Windows, **Nmap** installs from its official, signature-checked installer:
its window needs your clicks and administrator approval (keep Npcap ticked), and **ZAP**
(winget) also asks for administrator approval; the GUI warns you before both. One-click
release downloads are **Windows-only**: on macOS and Linux the card says so, **Install**
uses Homebrew, apt, snap, pipx or Go, and the **i** button gives checksum-verified download
steps (see `INSTALL.md`). On Linux, Nikto and testssl.sh install from their pinned
git tag first (with a launcher in `~/.axoltek-tools/bin`); apt is only the fallback when git
is not available. Lynis on Linux installs only from the distribution package, because its
audits run as root: without root, run `sudo apt-get install -y lynis` yourself (the **i** button
also shows an optional manual install of the newer release as root into `/opt/lynis`).

---

## Normal use: in the app

1. **01 Scope & Engagement**: accept the acceptable-use policy, add the networks or computers to test under "What to test" (or accept them under "Pending scope proposals"), add anything that must never be touched, choose and confirm the "Testing window", then type the approver's name, tick the box and press **Apply Authorization**.
2. **Ready to run?** lists what is still missing. Each item has a button that takes you to the right place, and the start button stays off until the list is complete.
3. **02 Execution Tier**: keep Tier 1 for a first run. For Tier 2, tick each task you approve; Tier 3 needs three named confirmations in the app.
4. Press **Run Security Assessment**. If the assessment asks before a riskier step, decide under **Approvals waiting** with your name.
5. **04 Deliverables**: open the reports. **Compare two runs** shows what changed since an earlier run.

Commands for other computers, for example to prepare a Windows computer for credentialed checks, are made by the app with your values filled in, ready to copy.

## Advanced: 0. Check your machine <!-- advanced -->

```powershell
tools\check-prereqs.ps1
```
Reports your PowerShell version, package managers, which tools are installed and whether
the Python packages the report engine needs (jinja2, jsonschema, cryptography) import.
Install a package manager (scoop or chocolatey) if you have none, and install the Python
packages once (a virtual environment is optional but recommended):

```powershell
python -m pip install --require-hashes -r tools/axoltek/requirements.txt
```

> **"running scripts is disabled on this system"?** Windows blocks unsigned local
> scripts by default. Either allow them for your user only:
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, or run a single script
> without changing policy: `powershell -ExecutionPolicy Bypass -File tools\check-prereqs.ps1`.
> If the files came from a downloaded ZIP, also run
> `Get-ChildItem -Recurse -Filter *.ps1 | Unblock-File` once in this folder.

## Advanced: 1. Install the tools you need <!-- advanced -->

```powershell
tools\install.ps1 -List                     # see the catalogue
tools\install.ps1 -Category core -DryRun     # preview (changes nothing)
tools\install.ps1 -Category core             # nmap + baseline
```
Add categories as your scope needs them (`recon`, `cloud`, `identity`, …). Only
free/open-source tools auto-install. *(Linux/macOS: `tools/install.sh --list`.)*

## Advanced: 2. Get authorization and scaffold the engagement <!-- advanced -->

Confirm you have signed authorization (see the `scope-and-authorization` skill), then:

```powershell
tools\new-engagement.ps1 -Name "Q3 internal posture assessment"
```
This creates `engagement/` with `scope.json`, `scope.md`, `state.md`, folders, and a
blank finding template. **Now edit `engagement\scope.json`** — replace every example
value with your real, authorized in/out-of-scope ranges, window, rate cap, and
disclosure policy.

> `engagement/` is git-ignored on purpose — its data must never be committed.
> Fill in the "Data handling, retention & AI processing" block of `scope.md` too.

## Advanced: 3. Validate the scope (the safety gate) <!-- advanced -->

```powershell
tools\Test-Scope.ps1 -ScopePath engagement\scope.json
```
Fix every **FAIL** before going further (invalid CIDRs, a window in the past, or a
`values`/`full` disclosure mode without a named approver). Warnings are advisory.

**Public targets need ownership proof** (private / home ranges never do):

```powershell
tools\Test-Ownership.ps1 -ScopePath engagement\scope.json -NewToken   # adds ownership.token to scope.json
# publish ONE DNS TXT record:  axoltek-verify=<token>  at your domain (or _axoltek-verify.<domain>)
tools\Test-Ownership.ps1 -ScopePath engagement\scope.json -Verify     # checks only names listed in scope
```
Proof is cached for 30 days. For nuclei out-of-band checks, run your own interactsh
server (`tools\runner\Start-Interactsh.ps1 -Domain oast.example.org -PublicIp <ip>` prints
the plan) and add `"oast": {"server": "https://oast.example.org"}` to `scope.json`;
without it the guard adds `-ni` so no third-party callback server is ever used.

## Advanced: 4. Plan, then run the read-only recon <!-- advanced -->

```powershell
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement            # PLAN (dry-run)
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement -Execute    # RUN Tier 1
```
Every command passes through the scope guard, which refuses out-of-scope targets,
destructive flags, an expired window, or a `STOP` file. Results land in
`engagement\assets\`; every action is logged to `engagement\activity-log.md`.

> **Emergency brake:** drop a file named `STOP` in `engagement\` (or press
> **Emergency Stop** in the GUI) to halt everything. The flag stays until a human
> removes it; while it exists, new runs are refused. Confirm nothing is still running,
> then delete it (or use **Clear STOP flag** in the GUI).

### Shortcut: the guided launcher (`tools\easy-run.ps1`)

`easy-run.ps1` wraps steps 2–7. It only grounds a *proposed* `scope.json` when none
exists (it never overwrites yours). Whenever it creates or replaces `scope.json` (grounding
or `-ScopeTemplate`) it stops before running anything, so you can review it and fill in
`authorizedBy`; then run it again without `-ScopeTemplate`. If a `scope.json` already
exists, grounding writes its suggestion to `scope.proposed.json` instead; compare and
copy across by hand anything you want. AI synthesis is **off by default**
(`-AiProvider none`; `auto` = local Ollama only; a cloud provider also needs
`scope.reporting.aiProcessing` consent and `-IAcknowledgeThirdPartyTransfer`).

Double-clicking `easy-run.bat` (or running `./easy-run.sh`) with no arguments opens the Axoltek app, not this console launcher: approvals, targets, the never-touch list, the testing window and the Tier 3 confirmations are all entered there, and its **Ready to run?** list shows anything still missing with a **Fix** button. To use the console launcher described here, pass `--console` (for example `easy-run.bat --console -Tier 1`) or any launcher parameter such as `-Tier 2` (`tools\easy-run.bat` behaves the same and is kept for older shortcuts). If a console run stops with a problem, the window stays open so you can read the message; each refusal also prints an `AXOLTEK-BLOCK: <rule-id>` line, the same id the app's checklist uses.

What the launcher's exit code (and the GUI status) means:

| Exit code | GUI status | Meaning / next step |
|---|---|---|
| `0` | `COMPLETED` | Run finished. Read the summary: denied tasks and untested areas are listed, not hidden. |
| `2` | `FAILED` | Refused by policy before anything ran, for example the engagement is past its `retention.json` destroy-by date. Close it out with `tools\new-engagement.ps1 -EngagementDir <dir> -Archive -ArchiveDestination <non-synced folder>`; only a human may move `destroyBy`, and only if the contract allows it. |
| `3` | `STOPPED` | A `STOP` flag halted the run; AI synthesis and reporting were skipped. Clear the flag only after confirming nothing is still running. |
| `4` | `NEEDS_REVIEW` (*SCOPE REVIEW NEEDED*) | `scope.json` was created or replaced (grounding or preset). Review targets, exclusions and window, set `authorizedBy`, then run again. |
| `5` | `FAILED` | The engagement folder is inside a cloud-synced folder (DOM-15). Use a local engagement folder (GUI: **Use a local folder**; command line: `-EngagementDir` under the per-user folder from `docs/DATA-HANDLING.md`) or pass `-AllowCloudSync "<reason, 10+ characters>"` if the contract allows that cloud. A synced repository alone does not block. |
| other non-zero | `FAILED` | A gate or step failed; the message says which (for example a placeholder approver or missing Tier-3 flags). |

Inside a run, a task the scope guard refuses is listed as `DENIED` (guard exit `2`); a
tool that itself exited 2 is listed as `FAILED (tool exit 2)` (guard exit `10`), so a
usage error is never reported as a policy denial.

Tier 2 and 3 approve **named tasks only**. Plan first, then pass the task IDs the
approver confirmed as one comma-separated string (`ALL` is refused; an unknown ID
stops the run; interactive mode lists the known IDs and asks):

```powershell
# Plan: executes and approves nothing, needs no -AdminName, writes the bannered
# report\posture-report.dryrun.html and keeps the last real report (not for Tier 3)
tools\easy-run.ps1 -Tier 2 -NonInteractive -PlanOnly

# Tier 2 with two approved tasks
tools\easy-run.ps1 -Tier 2 -NonInteractive -AdminName "Jane Smith" `
  -ApproveTasks "T2-VLAN-ISOLATION-01,T2-CRYPTO-CIPHERS-01"
```

With no task IDs, nothing new is approved and only tasks already approved and still
unexpired in `approvals.json` run (Tier 2: 24 h, Tier 3: 4 h).

Tier 3 has no defaults. Pass every approval explicitly — the administrator and CISO must
be different people — and name the Tier-3 tasks:

```powershell
tools\easy-run.ps1 -Tier 3 -NonInteractive -ChangeTicket "CHG-2026-4410" `
  -AdminName "Jane Smith" -CisoName "Alex Chen" `
  -RollbackPlan "Create engagement\STOP and revert the temporary canary allow-list" `
  -ApproveTier3Tasks "T3-HARDENING-FINAL-01"
```
Before that, a human must edit `engagement\scope.json` and set
`tier3Governance.enabled`, `socNotified` and `isolatedOrHardenedTargetConfirmed` to
`true` — the launcher only checks them and fails closed otherwise. The printable
record it writes is an *operator-declared* approval record, not a verified signature or
a compliance certificate, and it is written only after the runner has accepted the
Tier-3 approval (a refused approval leaves no record).

### Optional: download vulnerability data (best before a run; then it works offline)

To tell you for certain whether a computer is missing a fix, Axoltek uses vendor data from
Microsoft (MSRC), OSV.dev (Linux distributions) and endoflife.date. It is not shipped with
Axoltek; you download it when you choose. In the GUI, press the vulnerability data download
button (the status line shows how old each source is). On the command line:

```powershell
tools\Update-Utilities.ps1 -UpdateVulnContent
```
The files are kept in `data\intel-cache\msrc\`, `osv\` and `eol\` on this computer and are never committed or exported. Only
bulk files are downloaded, so no list of your computers or software is sent. After that,
matching runs **offline**. To re-check an earlier scan against newer data without contacting
any computer, use the GUI's re-check or `tools\runner\run-engagement.ps1 ... -RematchOnly`.

### Optional: look inside your computers (credentialed checks, Tier 2+)

An outside scan can only guess from version banners. With an account you provide, Axoltek can
sign in and **read** installed software, updates and security settings. It changes nothing, and
every command is listed in the evidence log. In the GUI, follow the credentialed checks steps
(permission, account, server identity, optional sudo, review). You need:

1. **Written permission** recorded as the engagement's authorization record (who authorised,
   the signed document's reference and SHA-256, valid dates, which computers). Template:
   [`docs/templates/authorization-credentialed-access.md`](docs/templates/authorization-credentialed-access.md).
   Without a valid record, nothing is contacted.
2. **Windows computers:** WinRM switched on, ideally over **HTTPS** or by name with
   **Kerberos**, and a **dedicated scanning account** with local administrator rights on just
   those computers (not Domain Admin). Axoltek never changes TrustedHosts or WinRM settings.
3. **Linux servers:** the **OpenSSH client** on this computer (Windows: *Settings > System >
   Optional features > OpenSSH Client*), and a **key** (your SSH agent, a key file, or a scan key
   the GUI creates for you). Passwords are not used. Approve each server's identity fingerprint
   once; if it later changes, that server is blocked until you replace it on purpose.
   **sudo is off by default**; if you turn it on, only five fixed read-only commands are used.

Passwords and keys are never stored. Details: the full guide, section
[Credentialed checks, vulnerability data and framework evidence](docs/GUIDE.md#credentialed-checks-vulnerability-data-and-framework-evidence).

## 5. Go deeper (skills)

Ask Claude to load the relevant skills for the deeper, judgement-based work — e.g.
*"use the security playbook to review our Active Directory"* — covering identity,
cloud, appsec, WiFi, detection, etc. Anything intrusive (exploitation, credential
testing, WiFi RF) pauses for your approval (Tier 2).

## 6. Record findings

Copy `engagement\findings\_TEMPLATE.md` to a new file per finding (e.g.
`F-0001-...md`) and fill it in. Score each with the `risk-scoring` skill.

## Advanced: 7. Build the report <!-- advanced -->

```powershell
tools\build-report.ps1 -EngagementDir engagement
```
Generates `engagement\report\posture-report.md` with the severity counts and the
ranked risk register filled in. Add `-Variant board,itadmin` (or `regulator`, `insurer`,
`all`) for audience versions built from the same data (`report\variant-*.html`). Complete the narrative sections (executive summary,
attack paths, maturity benchmark, roadmap) using the `posture-report-generator` and
`maturity-benchmark` skills.

**Confirmed or potential?** Each vulnerability finding carries a badge. *Confirmed
(credentialed)* means Axoltek read the installed software and the vendor data shows a fix is
missing. *Potential (version banner)* is only a guess from the outside. When a credentialed check
proves the fix is installed, the potential finding moves to the **"Ruled out by credentialed
check"** appendix instead of disappearing.

**Frameworks and the auditor evidence pack.** Choose frameworks (for example ISO 27001, SOC 2,
PCI DSS, NZ Privacy Act) in the GUI or in `scope.json` `reporting.frameworks`. The report then
shows a gap view per framework, and you can build a zip for your auditor:

```powershell
$env:PYTHONPATH = 'tools'
python -m axoltek.report.cli auditor-pack engagement --frameworks ISO-27001-2022,SOC2-TSC
```
This is alignment evidence, **not** a certification, audit opinion or Statement of
Applicability.

Organisation profiles (`data/org-profiles.json`: home, small-office, smb, msp, enterprise,
regulated) suggest scan depth and report versions; pick one in the GUI or run
`python -m axoltek.profiles recommend --help`. (Run the Python modules from the repository root with `$env:PYTHONPATH='tools'` (PowerShell) or `PYTHONPATH=tools` (bash) set first.) The **ai-adversary-defense** plugin adds an
AI-adversary readiness check, an admin pack (`docs\templates\ADMIN-PACK.md`) and hardening
for your own AI tools.

## Advanced: 8. Benchmark and finish <!-- advanced -->

Use `maturity-benchmark` to score domains against NZISM / NZ PSR / CIS v8 / Essential
Eight / NIST CSF, and state honestly what was and was not tested. Keep the report at
its classification; if disclosure is above `masked`, it is sensitive — restrict access
and never commit it.

### Optional: alerts on your phone

```powershell
$env:PYTHONPATH = 'tools'                                      # from the repository root
python -m axoltek.alerting status --engagement engagement       # what is configured
python -m axoltek.alerting test-notify --engagement engagement  # send a test to each approver
python -m axoltek.alerting serve --engagement engagement        # listen on 127.0.0.1:8711
```
The alert service stays on this computer unless you opt in to a LAN address. Containment always
needs **two different people** to approve on their own phone links, and it is a dry run until
`alerting.json` sets `execution.live: true`. The only automatic action is the **opt-in** decoy
response: when a registered decoy is used, that decoy is disabled and the external source IP is
blocked for 1 hour. Real accounts, hosts and internal addresses are never touched automatically.
Details are in the full guide: [Alert service and phone approvals](docs/GUIDE.md#alert-service-and-phone-approvals).

### Optional: the war room (deciding together when something looks wrong)

In the app, open the **Defence console** tab:

1. **Warning checks**: leave the nine checks on and press **Check now** after importing logs. A finding opens an
   incident in the **War room** card.
2. **War room**: pick the incident, read the card (what is happening, the everyday comparison, what approving would
   do, the risks), and type your full name. To bring in the second approver, choose them under **Send war-room link
   to a phone**; the link goes only to their own alert channel and works only on their enrolled phone.
3. Each of you presses **Approve (Go)** or **Reject (No-Go)** on your own device. Nothing runs until two different
   people on two different devices have approved.
4. **Axoltek's own safety check**: press **Check again** and fix anything marked Problem or Needs a look.
5. **AI helper** (optional): tick **Use the AI helper in the war room** if a local model is installed. It explains
   and answers questions; it never approves or runs anything.

The plain-language guide is in [`docs/user/en/user-guide.md`](docs/user/en/user-guide.md) ("War room").

### Optional: Axoltek handheld device

LAN Tripwire, New-Device Watch, net diagnostics, WireGuard, travel router, offline voice, Sub-GHz
spectrum, infrared remotes and USB modes are explained step by step, in 10 languages, in the device
tutorial: [`docs/axoltek-tutorial`](docs/axoltek-tutorial/README.md). Anything that changes the
device's state works only over the USB cable. The device and its firmware are proprietary and are
not part of this repository; the firmware is unpublished and is not covered by the Apache License 2.0.

Every GUI card has a **?** button with plain-language help, and the GUI's labels, help
and messages are translated into all 10 supported languages. Some text still appears in English:
tool names and their output, AI chat prompts, guide screenshots, and report body text in languages
the local model does not translate.

---

### The whole flow at a glance

```
check-prereqs → install → new-engagement → (edit scope) → Test-Scope
    → [download vulnerability data] → [credentialed checks, Tier 2+]
    → run-engagement (plan → execute) → [skills for deeper work]
    → record findings → build-report → [frameworks + auditor pack]
    → maturity-benchmark → close out
```

See [`examples/sample-engagement/`](examples/sample-engagement/) for a completed
(fake) example of what the end state looks like. It is read-only: the GUI only opens
its report, and its illustrative records are only accepted by the tools with an
explicit `-DemoMode`. Never point a real run at `examples/`.

## 9. Close out

When the report is delivered, follow the close-out procedure in
[`docs/DATA-HANDLING.md`](docs/DATA-HANDLING.md): bundle and hash the engagement
folder, hand it over, destroy the working copy (credential material first), and keep a
short destruction record.
