---
name: posture-drift-monitoring
description: >-
  Use to compare two Axoltek engagements (a baseline and a later re-assessment)
  and report what really changed: findings verified fixed, not re-tested, new or
  still open, analyst decisions, port and exposure drift, and finding lifecycle
  metrics (time to fix, SLA, overdue). Also covers generating a schedule for
  regular headless re-assessments and a one-off re-scan when a newly
  known-exploited CVE hits the inventory. Built on Compare-Engagement.ps1 and the
  drift comparator and scheduler.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Posture Drift Monitoring

One assessment is a snapshot. Leadership wants a trend: are we getting better, did the
fixes work, did anything new appear? This skill compares a **baseline** engagement
with a **current** one and states the difference honestly.

## The honesty rules for "fixed"

- Findings are matched on `check_id` + `asset_key`, not on titles.
- **Verified fixed** only when the *same check* re-ran on the *same asset* in the
  current run and passed. A finding that simply did not show up again is **not
  re-tested**: the check may not have run, the host may have been off, or the check
  may have failed. Never report it as fixed.
- Analyst decisions (`false_positive`, `risk_accepted`) are listed on their own and
  never count as open or fixed.
- Demo data is never compared with real data.
- A potential finding ruled out by a credentialed check is closed as a false
  positive by the system (reason `credentialed-check`). If it shows up again later,
  it is reopened automatically. An analyst's own decision always wins over the
  system.

## What the comparison shows

- Finding states: verified fixed, not re-tested, new, persistent.
- Surface drift: new or closed ports, new external endpoints, attack-graph changes.
- Finding lifecycle (unless `-NoTriage`): states, mean time to fix, SLA compliance
  and overdue items, from `lifecycle/triage.json` (default SLAs: Critical 7 days,
  High 30, Medium 90, Low 180; KEV 14).
- Maturity trend: see the known limit below.

Masking applies here too: unless `reporting.credentialDisclosure` is `full`, account
names and hostnames are replaced by tokens.

## Scheduled re-assessment

Axoltek can **generate** (never install) a schedule that re-runs the assessment
headless with `tools/easy-run.ps1 -NonInteractive -ScanProfile Standard`: a Windows
Task Scheduler XML, a Linux systemd timer and service, a crontab line, or a macOS
launchd plist, with `daily`, `weekly` or `monthly` cadence, random delay and a time
limit. The headless run refuses to start until the acceptable-use policy has been
accepted once, runs at Tier 1 (the `easy-run.ps1` default) and stays inside the
engagement's scope: a schedule never widens permission. A separate one-off trigger
re-runs only Tier 1 discovery (Quick profile, `-Delta`) for the assets hit by CVEs
newly added to the CISA KEV list; never-auto-touch assets are listed for a person
instead. Tier 2 and Tier 3 work still needs a named approval.

Before installing a schedule, confirm with the user that the written authorisation
covers repeated testing on those dates and times.

## Run it with Axoltek

- **GUI:** the card `gui.card_deliverables` ("04 · Deliverables & Executive Hub";
  help id `deliverables`) has `gui.deliv_baseline` "Baseline Diff & Validation". It
  currently shows the command to run (below); it does not run the comparison itself.
  Schedule generation has no GUI button yet (the local GUI server has a
  `/api/schedule/generate` endpoint).
- **CLI** (PowerShell, from the repository root):

  ```powershell
  # Compare two engagement folders (writes into the CURRENT folder's report/)
  ./tools/Compare-Engagement.ps1 -BaselineDir ./engagements/2026-Q3 -CurrentDir ./engagements/2026-Q4
  # Same, without touching lifecycle/triage.json
  ./tools/Compare-Engagement.ps1 -BaselineDir ./engagements/2026-Q3 -CurrentDir ./engagements/2026-Q4 -NoTriage
  # Lifecycle only (after $env:PYTHONPATH = 'tools')
  python -m axoltek.lifecycle.store update ./engagements/2026-Q4 --baseline ./engagements/2026-Q3
  python -m axoltek.lifecycle.store metrics ./engagements/2026-Q4
  ```

  To generate a weekly Windows schedule definition for review (nothing is
  registered):

  ```powershell
  python -c "from axoltek.drift.scheduler import generate_task_scheduler_xml; open('axoltek-reassess.xml', 'w', encoding='utf-16').write(generate_task_scheduler_xml(cadence='weekly', start_time='02:00:00'))"
  ```

  The file is written as UTF-16 because the XML declares that encoding.

  Other generators in `axoltek.drift.scheduler`: `generate_systemd_timer`,
  `generate_crontab`, `generate_launchd_plist`, and
  `generate_kev_delta_rescan_trigger` for the KEV fast lane.
- **Where the results land:** `report/posture-delta.md`, `report/posture-delta.html`
  and `report/posture-delta.json` in the current engagement, plus
  `lifecycle/triage.json`. A schedule file lands wherever you redirect it; review it
  before registering it with `schtasks`, `systemctl` or `launchctl`.
- **Tier:** the comparison itself needs none (it reads two folders). A scheduled
  re-run is a Tier 1 assessment. Credentialed re-checks are Tier 2 and are run by a
  person from the GUI, with approved host keys and a login the user enters there,
  never in chat.
- **Check the result:** the console prints a one-line summary (`Fixed`,
  `NotRetested`, `New`, `Persistent`). Every "fixed" item has a passing re-test in
  `assets/correlation-coverage.json` of the current run; the notes section lists any
  input that could not be read.
- **Known limit:** the maturity trend reads `report/maturity.json`, which the current
  report builder does not write, so the current side shows "n/a" and the console
  says "maturity not compared". Quote maturity from each engagement's
  `report/report-model.json` (`maturity_scorecard`) instead, and say the trend line is
  not automated yet.

**Language.** If the user writes in another language, reply in that language. If `i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names and skill names stay in English.
