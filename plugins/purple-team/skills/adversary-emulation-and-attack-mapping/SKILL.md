---
name: adversary-emulation-and-attack-mapping
description: >-
  Use to safely emulate realistic adversary techniques in an owned environment —
  mapped to MITRE ATT&CK — to validate that controls, logging, and detections
  actually work, and to map every engagement finding to ATT&CK. Framed as
  validating detection and response, not attacking. Emulation runs are gated.
  Requires scope-and-authorization; obeys safety-ruleset.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Adversary Emulation and Attack Mapping

A control is only as good as its behaviour under a real technique. This purple-team
skill runs agreed, non-destructive emulations of known adversary behaviours so the
blue team can prove — technique by technique — that telemetry is captured and
detections fire. It also gives the whole engagement a shared language by mapping
findings to MITRE ATT&CK.

**Preconditions:** scope passed, an agreed technique list, in-scope hosts/segments,
and a blue-team point of contact are recorded in `engagement/scope.md`, and you
operate under `safety-ruleset`. Mapping findings to ATT&CK from the desk is Tier 1.
**Every emulation run is Tier 2** — explicit human approval per run, an agreed
technique list, blue team informed, executed in a lab or carefully scoped target,
non-destructive atomics only, with cleanup after. Ransomware, wipers, real data
impact, credential exfiltration, and persistence left in place are Prohibited
at every tier — this is validation of detection and response, never a real attack.

## Plan the emulation

- Select techniques from a threat-informed profile (what actually targets NZ
  government), not the whole matrix. Agree each ATT&CK technique in writing first.
- Confirm blast radius: prefer a lab or an explicitly scoped, non-production target;
  identify rollback and cleanup for every step before running anything.
- Inform the blue team's scope (they should know an authorised exercise is running,
  even in a "test their response" exercise where individual alerts are unannounced).

## Run controlled, non-destructive emulations

- Team-run, illustrative tooling: MITRE CALDERA (orchestrated, logged emulation)
  and Atomic Red Team via Invoke-Atomic (small, reviewable, per-technique atomics).
  Record tool + version and the exact technique IDs executed.
- Run only non-destructive atomics; read each one before running it, and skip any
  that damage data, degrade service, or leave persistence.
- Note: legacy offensive kits such as PowerSploit are archived and unmaintained —
  prefer maintained, controlled emulation frameworks with cleanup routines.
- Clean up artefacts after each run and confirm the target is restored to baseline.

## Validate detection and map results

- For each technique, work with `detection-and-logging-coverage` to confirm the log
  source captured it and the detection fired and was triaged — the actual objective.
- Map both emulation outcomes and all other engagement findings to ATT&CK tactics
  and techniques so gaps are expressed as a coverage heatmap, not prose.

## Record findings

Write each into `engagement/findings/` in the `risk-scoring` schema: what technique,
where (masked host/segment, ATT&CK ID), evidence (was it logged, did it alert, time
to detect), business impact, remediation (add telemetry, tune detection, harden
control), and framework refs (MITRE ATT&CK, NIST CSF 2.0 Detect and Respond,
PTES / OSSTMM methodology). Treat any captured secret per `safety-ruleset`.

## Run it with Axoltek

Axoltek does not run CALDERA or Atomic Red Team for you. It gives you two small,
built-in Tier 3 detection checks, a replay plan of clearly labelled harmless actions,
and an ATT&CK-mapped attack graph in the report. Axoltek treats these built-in checks
as **Tier 3** (two different approvers, a change ticket and a rollback plan), which is
stricter than the Tier 2 this skill asks for a team-run emulation.

**GUI path (start the dashboard with `tools/easy-run.ps1 -Gui`):**

1. Card **"02 · Execution Tier & Governance"** (label `gui.card_tier`, help `tier`):
   choose Tier 3.
2. **"Tier-3 tasks you approve (none are approved by default)"** (label
   `gui.legend_t3`; the help for both task lists is `tier.tasks`): tick only what was
   agreed:
   - `T3-PURPLE-TELEMETRY-01`: a harmless discovery command (`whoami /groups`) on the
     computer running Axoltek, plus a check that local logging and Defender/Sysmon are
     running. It prints a correlation ID for the SOC.
   - `T3-TELEMETRY-REPLAY-01`: writes a replay **plan** only. Nothing is run for you.
3. **"Tier-3 Dual-Approval Governance & Audit Record"** (label `gui.tier3_heading`,
   help `tier.tier3`): two different approvers, the change ticket and the rollback
   plan. `scope.json` `tier3Governance` must also be edited by hand first.
4. Card **"Security Tools"** (label `gui.card_tools`, help `tools`) can install
   MITRE CALDERA and Atomic Red Team. They are offered with an authorised-use warning;
   running them stays a team-run step under this skill's Tier 2 rules.
5. Card **"04 · Deliverables & Executive Hub"** (label `gui.card_deliverables`, help
   `deliverables`): the HTML dashboard shows the attack graph and the ATT&CK IDs on
   each finding.

**CLI:**

```powershell
# Tier 3 run of the built-in checks (all approval values explicit; 'ALL' is refused)
./tools/easy-run.ps1 -Tier 3 -NonInteractive -ChangeTicket "<ticket>" -AdminName "<approver 1>" `
  -CisoName "<approver 2>" -RollbackPlan "<how you stop and undo>" `
  -ApproveTier3Tasks "T3-PURPLE-TELEMETRY-01,T3-TELEMETRY-REPLAY-01"

# Replay plan helper (reads <engagement>/replay/replay-config.json if present)
python -m axoltek.replay --engagement ./engagement plan
python -m axoltek.replay --engagement ./engagement record-alert --run <run-id> --action test_account --by "<analyst>" --alert-id <SIEM-id>
python -m axoltek.replay --engagement ./engagement record-alert --run <run-id> --action dns_canary --by "<analyst>" --no-alert
python -m axoltek.replay --engagement ./engagement verify-cleanup --run <run-id> --output "NOT FOUND" --by "<analyst>"
python -m axoltek.replay --engagement ./engagement overdue

# Record what the SOC saw for a Tier 3 canary (re-runs nothing, sends no traffic)
./tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-PURPLE-TELEMETRY-01 -Tier 3 -EngagementDir ./engagement `
  -SiemAlertId <SIEM-id> -SiemAnalyst "<analyst>" -SiemObservedUtc <ISO-8601 UTC> -CorrelationId <id-from-run>
#   ...or -SiemNoAlert instead of -SiemAlertId when nothing fired (records a detection gap)

# Rebuild the report, attack graph and ATT&CK mapping
./tools/build-report.ps1 -EngagementDir ./engagement
```

The replay actions are `test_account` (labelled account with a hard expiry of at most
4 hours, never added to a group), `dns_canary` and `owned_endpoint` (org-owned names in
`scope.inScopeDomains` only) and `caller_identity` (at most 20 calls, at least 3 seconds
apart). For `verify-cleanup`, `--output` is the exact text the plan's post-check printed;
it is accepted only when that text is `NOT FOUND`.

**Where the outputs land (engagement folder):**

- `replay/replay-plan-<run>.md` and `.json`: the plan to run by hand in the window.
- `replay/replay-results.json`: alert IDs per action and the cleanup check.
- `assets/tier23-validation-results.json`: the Tier 3 task records and attestations.
- `assets/attack-graph.json`: the attack graph built with the report.
- `report/`: the rendered reports.

**How to check the result (be honest about what is proven):**

- A canary record says `CANARY_EXECUTED_AWAITING_CONFIRMATION` until the SOC result
  is recorded. Only an attestation turns it into `TELEMETRY_VERIFIED` (alert fired) or
  `GAP_CONFIRMED` (`-SiemNoAlert`). A running local sensor is **not** proof the SIEM
  alerted.
- The replay task always records `NOT_EXECUTED`, because the operator runs it.
- Run `overdue` after every replay. Any run listed there has a test account past its
  expiry without a verified deletion: clean it up before you close the window.

## Guardrails

- No emulation without per-run Tier 2 approval, an agreed technique list, and a
  tested cleanup plan. Stop and re-confirm if the run drifts from the approved list.
- Never run destructive techniques, real ransomware/wipers, data exfiltration, or
  persistence that outlives the exercise — proving a gap does not require impact.
- Stay on in-scope targets; do not pivot to show reach. Log every run in
  `activity-log.md`; escalate uncertain steps via `engagement-orchestrator`.

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
