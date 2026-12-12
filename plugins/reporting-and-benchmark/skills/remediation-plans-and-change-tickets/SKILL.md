---
name: remediation-plans-and-change-tickets
description: >-
  Use to turn findings into a fix plan people can act on: the plain-language
  remediation report (Tier 1 guided steps, Tier 2 assisted fixes that are reviewed
  before anything runs), the signed remediation command catalogue, review-only
  change tickets for Jira, ServiceNow or TheHive, and review-only exports (Ansible,
  GPO/Intune registry baseline, Azure Policy, AWS SCP, WSUS approvals). Explains
  approvals, rollback, never-auto-touch assets and how to check that nothing was
  applied automatically.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Remediation Plans and Change Tickets

Finding problems is half the job. This skill covers how Axoltek turns findings into
a plan, and into change requests your IT team can approve. **Axoltek never applies a
fix by itself.** Everything here is either advice, a file for a person to review, or
a request that waits for a named human approval.

## The three levels

| Level | What the user gets | Who acts |
|---|---|---|
| **Tier 1, guided** | Plain-language steps ("open Settings, turn on ...") in priority order | The user, by hand |
| **Tier 2, assisted** | A fixed command from the signed catalogue, with a pre-check, a dry run, a post-check and a rollback, shown for review | A person approves, then the human-in-the-loop path runs it |
| **Tier 3** | Same as Tier 2, plus a change ticket reference and CISO sign-off | Change board |

Rules the tool enforces:

- **Commands come only from the catalogue** (`data/remediation-commands.json`),
  never from an AI model. A local model may only reword the Tier 1 steps, and only
  when `AXOLTEK_REMEDIATION_LLM=1` is set and a local Ollama is running.
- **The catalogue must be signed.** If it is unsigned or the signature fails, Tier 2
  execution is refused and only Tier 1 guidance is offered.
- **Approval is bound to the exact command.** Each request stores the SHA-256 of the
  exact argument list, the rollback and the catalogue. If any of them changes after
  approval, it will not run.
- **Never-auto-touch assets** (domain controllers, backup servers, hypervisors, OT)
  are always lifted to Tier 3 and excluded from any automation.
- **Named people only.** Requests and approvals need a real name; placeholders such
  as "admin" are refused. The approver must confirm they reviewed the command and its
  rollback.

## Change tickets (review-only)

For each remediation item a ticket is built with: summary, severity, KEV flag
(KEV turns it into an emergency change), CVE, asset, due date from the SLA, the
catalogue entry and its argv SHA-256, implementation plan, test plan, rollback plan,
and blank approver fields (requester, technical approver, change approver; plus CISO
and change ticket reference for Tier 3). Every ticket carries the
**REVIEW-BEFORE-RUN** banner.

Output is CSV (for bulk import) and JSON for **Jira**, **ServiceNow** or **TheHive**.
Axoltek never calls those systems; the user imports the file with their own tools.
Cells are protected against spreadsheet formula injection.

## Configuration exports (review-only)

From catalogue-backed items Axoltek can also write: an **Ansible** playbook (refuses to
run until `-e axoltek_review_ack=true` is passed after review), a **GPO / Intune**
registry baseline (`.reg` text and JSON), **Azure Policy** definitions (audit first,
deny later), an **AWS SCP** and a **WSUS** approval list. Nothing is pushed or
applied.

## Run it with Axoltek

- **GUI:** after a run (`gui.btn_run`; help id `run.controls`), open
  `gui.deliv_remediation` "Remediation Plan (Tier 1 & 2)" in the card
  `gui.card_deliverables` (help id `deliverables`). Ticket and configuration exports,
  and Tier 2 approval requests, have no GUI button yet (the local GUI server has the
  endpoints `/api/remediation/catalogue`, `/api/remediation/approval-request` and
  `/api/remediation/approve`, which other tools can call).
- **CLI** (PowerShell, from the repository root, after `$env:PYTHONPATH = 'tools'`):

  ```powershell
  # Rebuild the remediation plan together with the report
  python -m axoltek.report.cli render ./engagement
  # Inspect the command catalogue
  python -m axoltek.remediation list
  python -m axoltek.remediation validate
  # Is Tier 2 allowed? Prints the signature status; exit code 1 means Tier 1 only
  python -m axoltek.remediation verify --engagement ./engagement
  ```

  To export change tickets, write the items you want as a JSON list (each with `id`, `title`, `asset`, `asset_os`, `entry_id`, `params`, `severity`, `kev`, `cve`, `finding_id`), then run the `tickets` command. It only writes two files for review (`tickets-<system>.csv` and `tickets-<system>.json`) and never contacts Jira, ServiceNow or TheHive:

  ```powershell
  # Review-only change tickets: writes tickets-jira.csv and tickets-jira.json, sends nothing
  python -m axoltek.remediation tickets --items ./items.json --system jira --out-dir ./engagement/report
  ```

  To fill in the approver fields, add `--approvers ./approvers.json` (a JSON object with `requester`, `technical_approver`, `change_approver`, `ciso_approver` and `change_ticket_ref`). Without it they stay blank for people to fill in.

  Use `servicenow` or `thehive` instead of `jira` for the other systems. The
  configuration exports live in `axoltek.remediation.exporters` (`export_ansible`,
  `export_gpo_baseline`, `export_azure_policy`, `export_aws_scp`, `export_wsus`).
- **Where the results land:** `report/remediation-report.html` (plan), review-only
  scripts per finding in `assets/remediation/`, Tier 2 requests and approvals in
  `approvals.json`, and any ticket or export file wherever you write it (keep it under
  `report/`).
- **Tier:** reading the plan and building tickets needs no tier. Running an assisted
  fix is Tier 2 (Tier 3 for never-auto-touch assets) and always needs a named
  approval inside the authorised window.
- **Check the result:** every ticket row starts with `REVIEW-BEFORE-RUN`;
  `python -m axoltek.remediation verify` says whether Tier 2 is allowed; no request
  in `approvals.json` is marked approved unless a named person approved it; after a
  fix, re-run the assessment and confirm the finding moved to `retest_passed` (see
  `posture-drift-monitoring`).

## Rules

- Never paste a generated command into a terminal for the user, and never suggest
  bypassing the review banner or the Ansible acknowledgement.
- Always include the rollback. A fix without a tested way back is not ready.
- Do not promise a fix closes a finding until a re-test shows it.

**Language.** If the user writes in another language, reply in that language. If `i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names and skill names stay in English.
