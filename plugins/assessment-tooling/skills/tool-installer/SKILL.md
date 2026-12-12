---
name: tool-installer
description: >-
  Use to install or inventory the free / open-source tools the assessment skills
  reference (nmap, nuclei, ScoutSuite, Prowler, Trivy, ScubaGear, Maester,
  BloodHound CE, Hashcat, and more). Reads tools/tools.json and runs the
  cross-platform installer (install.ps1 on Windows, install.sh on Linux/macOS).
  FOSS-only auto-install; commercial tools are listed with guidance. Always
  dry-run first.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Tool Installer

The playbook's skills name specific tools; this skill gets them onto the assessor's
machine reproducibly. It is data-driven: `tools/tools.json` is the single inventory,
and the installer scripts read it so the tool list and the install logic never drift
apart.

**Only install tools onto a machine the user controls and is authorized to use for
assessment.** Installing security tooling on a corporate device may itself need
approval and may trigger EDR — confirm before running, and prefer a dedicated
assessment workstation.

## What auto-installs, what does not

- **Auto-installable:** every tool flagged `cost: free` (open source or free) with a
  package method available for the OS.
- **Never auto-installed:** commercial or freeware-with-terms tools (Nessus, Qualys,
  Rapid7, Burp Pro, PingCastle, Purple Knight). The installer prints guidance and the
  URL instead — the user obtains these under the right licence themselves.

## How to run it

Always **list first, then dry-run, then install** a category at a time.

**Windows (PowerShell):**
```powershell
cd "<repo>/tools"
./install.ps1 -List                       # see everything
./install.ps1 -Category core -DryRun       # preview exact commands
./install.ps1 -Category recon,cloud,identity
./install.ps1 -Category all -DryRun        # preview the full set
```

**Linux / macOS (bash, needs jq):**
```bash
cd "<repo>/tools"
./install.sh --list
./install.sh --category core --dry-run
./install.sh --category recon,cloud,identity
```

The installer auto-detects package managers (winget/scoop/choco/pipx/PowerShell
modules/go on Windows; apt/brew/pipx/snap on Linux/macOS) and picks the first
available. If none are present it tells the user to install one (scoop or chocolatey
on Windows) and re-run — it never silently no-ops.

## Categories (match the assessment workstreams)

`core` (nmap + baseline) · `recon` · `vuln` · `web` · `cloud` · `container` ·
`identity` · `wireless` · `cred` · `phishing` · `emulation` · `detection` ·
`hardening` · `secrets` · `supplychain` · `dfir`. Use `all` for the full free set.

Install only the categories the engagement scope actually needs — don't put
credential-cracking or phishing tooling on a machine that won't use it.

## Guardrails

- **Dry-run by default** when unsure. Show the user the commands before running any
  install; installs change their system.
- Some tools are **Tier 2** by nature (Hashcat, Gophish, CALDERA, aircrack-ng);
  installing them is fine, but *using* them against the environment stays gated by
  `safety-ruleset` and needs approval.
- Verify package IDs and signatures for anything sensitive; the manifest marks
  entries needing manual download (BloodHound, Gophish, Velociraptor) with a note —
  fetch those from the official release and check signatures.
- Keep `tools.json` the source of truth: to add or correct a tool, edit the manifest,
  not the scripts.
- Unpinned pip / pipx entries (and PowerShell-module entries on Windows) are refused unless the operator passes `-AllowUnpinned`
  (`--allow-unpinned` on Linux/macOS), which accepts "newest release from the public
  registry". Only suggest it when the user understands that trade-off.

## Credentialed checks need no extra tools

The credentialed host checks (signing in to Windows or Linux computers to read their
inventory and settings) are agentless and use clients that are already on the
assessor's computer, not anything from `tools.json`:

- **Windows targets:** the built-in Windows PowerShell / WinRM client.
- **Linux targets:** the system OpenSSH client, version 8.0 or newer. On Windows the
  built-in `OpenSSH` optional feature provides it. If it is missing, the credentialed
  wizard says so in plain words and shows how to add it.

Never install a password helper to "make SSH easier", and never ask the user to type or
paste a password into the chat. Sign-in details are entered by the user in the GUI
wizard only. That collection is Tier 2 and belongs to the `credentialed-host-collection`
and `safety-ruleset` skills, not this one.

## Run it with Axoltek

**GUI path.** Open the GUI (`easy-gui.bat` on Windows, `./easy-gui.sh` on Linux/macOS)
and go to the **Security Tools** card (label key `gui.card_tools`, help id `tools`).

1. Press **Refresh status** (`gui.tools_refresh`) to see which tools are installed.
2. **Install** appears only when this computer can really install that tool. It shows
   the exact command and package manager and asks before running anything.
3. Every tool has an **i** button with manual steps for this operating system. Paid
   tools only link to their official site.
4. Tools marked "authorized use only" are Tier 2 attack tools. Install them only for
   engagements the user is authorized to run.

The **Audited Environment Pre-Flight** card (`gui.card_preflight`, help id `preflight`)
shows at a glance whether the core toolchain is ready.

**CLI.**

| Task | Command |
|---|---|
| List the inventory | `./tools/install.ps1 -List` / `./tools/install.sh --list` |
| Preview a category | `./tools/install.ps1 -Category core -DryRun` / `./tools/install.sh --category core --dry-run` |
| Install one tool by id | `./tools/install.ps1 -Tool nuclei -DryRun`, then without `-DryRun` / `./tools/install.sh --tool nuclei --dry-run` |
| Use another tools folder | `-ToolsHome <folder>` / `--tools-home <folder>` (must be outside the repository) |
| apt / snap installs on Linux | add `--allow-sudo`; without it the command is printed as guidance only |
| Read-only readiness check | `./tools/check-prereqs.ps1` (changes nothing) |
| Install missing free tools during a guided run | `./tools/easy-run.ps1 -Tier 1 -AutoInstall` |
| Check for tool and template updates | `./tools/Update-Utilities.ps1 -Check`, then `-UpdateTemplates` or `-UpgradeTool <name>` |

Vulnerability data (MSRC, OSV, endoflife.date) is not a tool install. It is refreshed
from the credentialed wizard's "Review & run" step or with
`./tools/Update-Utilities.ps1 -UpdateVulnContent`; see the
`vulnerability-content-and-correlation` skill.

**Where things land.** Installs change this computer, not the engagement folder.
Package-manager installs go where that manager puts them. Pinned git clones and
verified release downloads go to `~/.axoltek-tools` (release binaries in
`~/.axoltek-tools/bin`, which the launchers add to `PATH`). Nothing is written inside
the repository.

**Tier.** Installing is not an assessment action and touches no target, so it has no
tier gate of its own, but it changes the user's system: always show the dry run and get
a yes first. *Using* a Tier 2 tool (Hashcat, Gophish, CALDERA, aircrack-ng) against the
environment stays gated by `safety-ruleset`.

**How to verify.** Press **Refresh status** in the Security Tools card (the tool shows
"installed"), or re-run `./tools/install.ps1 -List` or `./tools/check-prereqs.ps1`. On
Windows, open a new terminal so an updated `PATH` is picked up. In list or category
mode both installers exit 1 if any install failed. With `-Tool` / `--tool` they print
one `AXOLTEK_RESULT {json}` line and exit 0 (installed or dry run), 1 (failed), 2
(manual steps needed, nothing installed) or 3 (refused, for example no version pin).
Treat any non-zero code as "not installed" and tell the user plainly which tool and
why, instead of saying the setup is complete. Exit 0 from a dry run also means nothing
was installed yet; check the `status` field in the result line.

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
