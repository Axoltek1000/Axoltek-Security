---
name: zero-trust-architecture-review
description: >-
  Use to assess Zero Trust maturity across the architecture pillars — identity,
  devices, networks, applications and workloads, and data — crediting existing
  controls where they genuinely apply and identifying implicit-trust gaps. Produces
  a per-pillar maturity level. Design and configuration review of the agency's own
  environment. Requires scope-and-authorization; obeys safety-ruleset.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Zero Trust Architecture Review

Zero Trust replaces implicit network trust with continuous, per-request verification.
This review maps the agency's real architecture against the Zero Trust pillars, gives
each a maturity level, and surfaces where broad or implicit trust still lets an
attacker move freely once inside. It is an architecture assessment, not a control
inventory — coverage is what matters.

**Preconditions:** scope passed, in-scope architecture and documentation are in
`engagement/scope.md`, and you are operating under `safety-ruleset` (design and
configuration review is Tier 1; any live testing runs under its own skill).

## Map controls to the pillars

Assess each CISA ZTMM v2 pillar — Identity, Devices, Networks, Applications &
Workloads, Data — plus the cross-cutting capabilities Visibility & Analytics,
Automation & Orchestration, and Governance. Draw the underlying evidence from
`active-directory-review`, `entra-m365-review`, `internal-network-pentest`, and
`cloud-posture-review` rather than re-deriving it.

- **Credit compensating controls honestly.** The agency already runs firewalls and a
  Zscaler zero-trust access broker. Credit these where they genuinely enforce
  per-request access — but assess actual coverage (which users, apps, and locations
  are behind them) rather than assuming the tool equals full Zero Trust.

## Find the implicit-trust gaps

- Flat internal networks where reaching a segment implies trust in it.
- VPN-style broad access that grants a device the network rather than an application.
- Unmanaged or unattested devices reaching sensitive resources.
- Applications and data lacking their own authorization once the perimeter is crossed.

## Rate maturity per pillar

Assign each pillar a level on the ZTMM v2 scale — Traditional, Initial, Advanced,
Optimal — with a one-line justification and the single highest-leverage next step.
Reference NIST SP 800-207 for the target-state model.

## Record findings

Write each into `engagement/findings/` in the `risk-scoring` schema: what, where
(pillar and affected scope, masked), evidence (config/design observation and its
source skill), business impact, remediation (the pillar-specific control to add or
tighten), and framework refs (maps to NIST SP 800-207, CISA Zero Trust Maturity
Model v2, NZISM, NIST CSF). Feed the per-pillar levels to `maturity-benchmark`;
score via `risk-scoring`; sequence via `engagement-orchestrator`.

## Guardrails

- This is design and configuration review (Tier 1); it does not exercise, bypass, or
  test the enforcement of any control. Where enforcement is claimed but unproven,
  record it as `candidate` (plausible), not confirmed.
- Do not assume a deployed tool implies full pillar coverage — assess the gap between
  licensed capability and actual enforcement.
- Handle architecture detail that would aid an attacker per `safety-ruleset`, and log
  the review in `activity-log.md`.

## Run it with Axoltek

There is no Zero Trust maturity calculator in Axoltek: the per-pillar rating is your
judgement, written by hand. Axoltek supplies evidence for several pillars.

| Pillar | Evidence Axoltek can produce |
|---|---|
| Networks | Tier 2 task `T2-VLAN-ISOLATION-01` (can SMB/RDP be reached across a segment?) and `T2-EGRESS-POSTURE-01` (can servers reach webhook, tunnel, paste or AI-API categories? Uses the organisation's own canary names and only resolves DNS unless HTTPS is opted in). |
| Devices | Credentialed hardening rules (firewall, disk encryption, LAPS, SMB signing, SSH settings); see `host-hardening-benchmark`. |
| Identity | Identity evidence from `active-directory-review` and `entra-m365-review`. |
| Visibility | Telemetry prerequisites (audit policy, PowerShell logging, Sysmon, log size, time sync) from a normal run. |

Results of a reachability task are honest about limits: "INCONCLUSIVE" means the test
could not tell a blocked port from a host that is down. Do not credit segmentation from
an inconclusive result.

**GUI path.** Open the GUI (`easy-gui.bat` on Windows, `./easy-gui.sh` on Linux/macOS).
In **02 · Execution Tier & Governance** (`gui.card_tier`, help id `tier`) choose Tier 2
and tick `T2-VLAN-ISOLATION-01` under **Tier-2 tasks you approve** (`gui.legend_t2`,
help id `tier.tasks`); then press **Run Security Assessment** (`gui.btn_run`, help id
`run.controls`). Read the results in **04 · Deliverables & Executive Hub**
(`gui.card_deliverables`, help id `deliverables`).

**CLI.** Run from the repository root. Before the `python -m axoltek...` commands, set
`$env:PYTHONPATH='tools'` in PowerShell or `PYTHONPATH=tools` in bash.

| Task | Command |
|---|---|
| Tier 2 run with the segmentation task approved | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 2 -AdminName "<approver name>" -ApproveTasks T2-VLAN-ISOLATION-01` |
| Egress task inside a run (command line only; tell the SOC first) | `./tools/runner/run-engagement.ps1 -EngagementDir <eng> -Execute -ApproveTask T2-EGRESS-POSTURE-01 -ApprovedBy "<approver name>" -SocDeconflictionTicket <ticket id>` |
| Egress posture test on its own (needs `<eng>/egress/egress-config.json` with organisation-owned canary names in scope) | `python -m axoltek.egress --engagement <eng>`; add `--https` to also open a TCP connection to the organisation's own HTTPS canary (no data sent) |
| Rebuild the report | `python -m axoltek.report.cli render <eng> --frameworks NIST-CSF-2.0` |

The egress task is not offered in the GUI yet, because it needs a SOC deconfliction
ticket that the dashboard does not collect. The run refuses it without one.

**Where things land.** Tier 2 task records: `<eng>/assets/tier23-validation-results.json`.
Egress result: `<eng>/findings/egress-posture.json`. Telemetry checks:
`<eng>/findings/telemetry-prereqs.json`. Hardening: `<eng>/findings/f-harden-*.md`.
Your pillar ratings and findings: `<eng>/findings/`. Report: `<eng>/report/`.

**Tier.** The architecture review itself is Tier 1. The reachability and egress tasks
and credentialed collection are Tier 2.

**How to verify.** Each task record has an `outcome`: `CONTROL_VERIFIED`,
`GAP_CONFIRMED`, `INCONCLUSIVE` or `NOT_EXECUTED`. Only `CONTROL_VERIFIED` supports
crediting a control. Keep the pillar ratings consistent with those outcomes.

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
