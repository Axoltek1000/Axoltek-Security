---
name: report-cli-and-variants
description: >-
  Use to build or rebuild an Axoltek report from an engagement folder without
  re-scanning: the full posture report in any of the 10 supported languages, the
  shorter versions for a board, a regulator or auditor, a cyber insurer or an IT
  admin, the framework gap views, and the identity masking that keeps account
  names and hostnames out of shared copies. Covers the GUI buttons, the
  build-report.ps1 wrapper and python -m axoltek.report.cli, where each file lands,
  and how to check it before you share it.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Report CLI and Audience Versions

Every Axoltek run ends with a report, but you often need it again: in another
language, for a different reader, with other frameworks, or after an analyst changed
a finding. Rebuilding is safe and quick because it only reads the engagement folder.
It never contacts a target, so it needs no tier and no new permission.

Use `posture-report-generator` for what a good report must say. Use this skill for
**how to produce the files**.

## What you can build

| Output | What it is for | File in the engagement folder |
|---|---|---|
| Posture report | The full deliverable: executive summary, risk register, attack paths, maturity, roadmap, coverage | `report/posture-report.html`, `report/posture-report.md` |
| Remediation plan | Plain-language steps in priority order (Tier 1 guided, Tier 2 assisted, review before run) | `report/remediation-report.html` |
| Facts model | Every number the report shows, as JSON; other tools read it | `report/report-model.json` |
| `board` version | One page for directors: the few things that matter | `report/variant-board.html` |
| `regulator` version | For a regulator or auditor; picks frameworks from `reporting.jurisdictions` and `reporting.sectors` in `scope.json` | `report/variant-regulator.html` |
| `insurer` version | Answers to common cyber-insurance questions | `report/variant-insurer.html` |
| `itadmin` version | A Monday-morning to-do list for the IT admin | `report/variant-itadmin.html`, `report/variant-itadmin.md` |
| `auditor` version | The HTML front page for the auditor evidence pack | `report/variant-auditor.html` |

All versions are built from the same facts model, so their numbers always agree with
the main report. The GUI offers board, regulator/auditor, insurer and IT admin; the
`auditor` front page is built on the command line.

## Languages

Report text can be produced in `en`, `es`, `fr`, `de`, `it`, `pt`, `ja`, `ko`,
`zh-Hans` and `zh-Hant`. Headings, labels and banners come from the reviewed string
catalogue. Control ids, framework attributions, commands and file names stay in
English. Framework control titles are English data for now (per-locale titles are
planned in the control data files), so a translated report can show an English
control title next to translated headings; tell the reader this is expected.

## Masking (who can see names)

Unless `scope.json` sets `reporting.credentialDisclosure` to `full`, account names,
Wi-Fi network names and hostnames found during the engagement are replaced by stable
tokens such as `ACCT-01`, `SSID-01` and `HOST-01` in every report file and every
version. The token map is written to `assets/report-mask-map.json`, outside
`report/`, so it is not shared by accident. Keep it with the assessor. Do not switch
to `full` just to make a report "easier to read"; that needs the approval described in
`posture-report-generator`.

## Run it with Axoltek

- **GUI:**
  - The report is built automatically at the end of a run (`gui.btn_run`, "Run
    Security Assessment"; help id `run.controls`) in the language picked in the GUI's
    language menu.
  - Open the files in the card `gui.card_deliverables` ("04 · Deliverables &
    Executive Hub"; help id `deliverables`).
  - Build reader versions in the "AI-Adversary Defence" card (`aad.title`), section
    `aad.var_title` "Audience versions of the report" (help id `aad.variants`): tick
    `aad.var_board`, `aad.var_regulator`, `aad.var_insurer` or `aad.var_itadmin`,
    then press `aad.var_build`. This needs a finished report first.
  - Choose framework gap views in `wiz.fw_title` "Frameworks in the report" (help
    id `frameworks`), then rebuild.
- **CLI** (PowerShell, from the repository root, after `$env:PYTHONPATH = 'tools'`):

  ```powershell
  # Full rebuild in Spanish, plus board and IT-admin versions
  python -m axoltek.report.cli render ./engagement --lang es --variant board,itadmin
  # Every version at once
  python -m axoltek.report.cli render ./engagement --variant all
  # Gap views for chosen frameworks (exact keys; an unknown key stops with exit code 2)
  python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,PCI-DSS-4.0.1
  # Rebuild without updating the finding lifecycle (safe for a quick look)
  python -m axoltek.report.cli render ./engagement --no-lifecycle-write
  # Facts only
  python -m axoltek.report.cli model ./engagement
  # The PowerShell wrapper used by the runner (adds the dry-run file names)
  ./tools/build-report.ps1 -EngagementDir ./engagement -Lang fr -Variant board
  ./tools/build-report.ps1 -EngagementDir ./engagement -DryRun
  ```

  `--demo-mode` (or `-DemoMode`) is only for the shipped sample data; it adds the
  DEMO DATA banner. Never use it on a real engagement.
- **Where the results land:** see the table above. A dry run writes only
  `report/posture-report.dryrun.md` and `.dryrun.html` and never replaces the real
  report. Finding details (titles, descriptions, fix steps) stay in English in every
  language, and each translated report says so near the top; tell the reader this is
  expected.
- **Tier:** none needed. Rebuilding reads the engagement folder only.
- **Check the result:**
  1. The command prints one line per file it wrote; open each one.
  2. The executive-summary finding count equals the risk register in
     `report/report-model.json`.
  3. Search a shared copy for a real hostname or account name from the engagement;
     with masking on you should find only tokens.
  4. Domains the run did not test say "Not assessed"; gap views say "Alignment
     indicator, not certification".

## Rules

- Rebuild, do not hand-edit. If a number is wrong, fix the finding file or the
  analyst state, then rebuild, so the facts model and every version stay in step.
- Share the shortest version that answers the reader's question. The board does not
  need hostnames; the IT admin does.
- Every report contains sensitive details about the network. Never commit reports to
  git and never paste report contents into a chat with a cloud service unless the
  user has agreed.

**Language.** If the user writes in another language, reply in that language. If `i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names and skill names stay in English.
