---
name: remote-patch-and-rollout-rings
description: >-
  Use to turn patch findings into a review-only, staged patch rollout plan with Axoltek:
  measure patch posture (this computer, and other hosts over credentialed WinRM), rank
  known-exploited (KEV) gaps with SLA clocks, assign assets to pilot / broad / prod rings
  with maintenance windows, and see which items need a named approval, which are blocked
  and which are never-auto-touch (domain controllers, backup, hypervisors, OT). Produces a
  plan only; nothing is installed without the Tier 2 human approval path. Requires
  scope-and-authorization; obeys safety-ruleset.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Remote Patch and Rollout Rings

Knowing what is missing is half the job. The other half is patching it without breaking
the business: small group first, wait, check, then widen, inside agreed maintenance
windows, with a way back. This skill builds that plan. It never runs it.

**Preconditions:** scope passed, patch findings exist (from `patch-and-eol-review`,
`vulnerability-scanning` or `credentialed-host-collection`), and you are operating under
`safety-ruleset`. Planning is Tier 1. Any change to a system is Tier 2 (Tier 3 for
never-auto-touch assets) and goes through the human approval path.

## Measure

1. **This computer:** local OS patch level, days since the last update, waiting updates.
2. **Other Windows hosts:** credentialed WinRM collection reads build, last hotfix and
   waiting Windows Updates (Windows Update is only *searched*, never installed). Tier 2;
   see `credentialed-host-collection`. Linux hosts report package versions the same way
   over SSH.

## Prioritise with the KEV fast lane

- Known-exploited (CISA KEV) CVEs on in-scope assets become emergency items with an SLA
  clock: 24 hours with known ransomware use, 48 hours internet-facing, 7 days internal
  (the shortest applies; the owner can change them). The clock starts when the item is
  first seen and survives re-runs.
- A public proof of concept never raises priority on its own.
- Never-auto-touch assets (domain controllers, backup servers, hypervisors, OT) are
  flagged on every item.

## Plan the rollout

- **Rings.** Default rings are `pilot` (24 h soak, no failures allowed), `broad` (48 h
  soak, 95% success) and `prod`. An asset joins a ring by explicit choice, by tag, by
  asset class, or else the last ring.
- **Maintenance windows.** Each ring has a window (default every day 02:00 UTC for 3
  hours). A missing or unknown time zone counts as a closed window.
- **Decision per item.**
  - `auto_eligible` only when **all** hold: KEV or critical, the asset class is in the
    operator's allow-list (empty by default, so nothing is auto-eligible until someone
    names low-risk classes), the window is open, and the asset is not never-auto-touch.
    Even then it runs only through the Tier 2 runner with a signed policy approval, never
    on an AI decision.
  - `approval_required`: everything else; a named person approves at Tier 2, or Tier 3
    with a change ticket and a second sign-off for never-auto-touch assets.
  - `blocked`: the chosen catalogue command cannot be used safely (the catalogue is
    unsigned or altered, a parameter is invalid, or the rollback step cannot be
    prepared); the reason is listed. Items with no catalogue command get written
    vendor-advisory guidance instead.
- **Every step is pre-written.** Snapshot or restore point, pre-check, dry run, command,
  post-check and rollback come from the signed remediation catalogue. A failed post-check
  means roll back; a ring is promoted only after its soak time and success rate.

## Record findings and hand over

Patch gaps stay findings in `risk-scoring` form. The rollout plan is an appendix the
owner's change process uses: name the ring, window and approver for each item, and state
plainly that nothing was installed. Hand approved changes to
`remediation-plans-and-change-tickets`; map to Essential Eight "Patch Applications" and
"Patch Operating Systems" and CIS Control 7.

## Guardrails

- Planning never changes a system. Installing, rebooting or rolling back is Tier 2 with a
  named approval bound to the exact command; never-auto-touch assets need Tier 3.
- Approvals expire (24 hours, 4 hours at Tier 3) and break if the command or catalogue
  changes after approval.
- An unsigned or altered catalogue still gives written guidance but every execution path
  refuses.

## Run it with Axoltek

**GUI path.** Open the GUI (`easy-gui.bat` on Windows, `./easy-gui.sh` on Linux/macOS).

- **Patch & Update Status** (label key `gui.patch_title`, help id `patch`): **Check my patch
  status now** (`gui.patch_check`) for this computer.
- **Look inside your computers (credentialed checks)** (`wiz.cw_title`, help id
  `cred.wizard`) for other hosts (Tier 2).
- **04 · Deliverables & Executive Hub** (`gui.card_deliverables`, help id `deliverables`):
  **Remediation Plan (Tier 1 & 2)** (`gui.deliv_remediation`) shows the fix steps.
- There is **no GUI button for the ring plan yet**. The GUI server has a read-only
  endpoint for it, but no card uses it; use the CLI below.

**CLI.** Run from the repository root; `python -m` modules run from the `tools` folder.

| Task | Command |
|---|---|
| This computer's patch posture | `python -m axoltek.patch.os_patch --engagement ../engagement` |
| Windows hosts over WinRM (Tier 2, sign-in from the GUI run path) | `python -m axoltek.patch.remote_patch ../engagement --tier 2` |
| Refresh CISA KEV and other threat intel | `./tools/Update-Utilities.ps1 -UpdateThreatIntel` |
| KEV emergency items with SLA clocks (offline) | `python -m axoltek.intel.kev_fastlane ../engagement` (add `--delta-only` for newly added KEV entries) |
| Preview the ring plan (prints JSON, writes no plan file) | `python -c "import json; from axoltek.patch.rings import plan_from_engagement; from axoltek.remediation.catalogue import load_catalogue; e='../engagement'; print(json.dumps(plan_from_engagement(e, catalogue=load_catalogue(engagement_dir=e), write=False), indent=2))"` |
| List the signed remediation commands | `python -m axoltek.remediation list` |
| Check the catalogue signature | `python -m axoltek.remediation verify --engagement ../engagement` |

To change rings, windows or the auto-patch allow-list, write `patch/rings.json` in the
engagement folder, for example
`{"windows": [{"name": "default", "timezone": "Pacific/Auckland", "days": ["sat"], "start": "22:00", "duration_minutes": 240}], "auto_patch": {"allowed_asset_classes": []}}`.
A malformed file falls back to the safe defaults and the plan says so.

**Where outputs land (engagement folder).**

- `assets/patch-posture.json`, `assets/remote-patch-results.json`, `findings/F-PATCH-*.md`,
  `findings/f-patch-remote-*.md`.
- `intel/kev-emergency.json` (emergency items and SLA clocks) and
  `intel/kev-version-checks.json`.
- `patch/rings.json` (your settings), `patch/remediation-map.json` (optional: which
  catalogue command fixes which CVE, chosen by a person), `patch/rollout-plan.json` (only
  when a plan is saved) and `patch/rings-audit.jsonl` (hash-chained log). Note: a preview
  also appends one `plan_generated` line to this log.
- `approvals.json`: Tier 2 and Tier 3 approvals.

**Tier.** Measuring this computer, the KEV lane and planning are Tier 1. Credentialed
collection is Tier 2. Running any patch, reboot or rollback is Tier 2 with a named
approval, Tier 3 for never-auto-touch assets. Never ask the user to type a password into
the chat.

**How to verify.** The plan starts with a `REVIEW-BEFORE-RUN` banner and a summary
(`auto_eligible`, `approval_required`, `blocked`, `never_auto_touch`). Check that every
never-auto-touch asset shows `required_tier: 3`, that `catalogue_signed` is true before
anyone approves a change, and that `patch/rings-audit.jsonl` records each plan.

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
