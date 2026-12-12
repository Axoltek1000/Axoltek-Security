---
name: incident-response-readiness
description: >-
  Use to assess an owned organisation's ability to detect, respond to, and
  recover from a security incident, measured against the NIST SP 800-61 IR
  lifecycle. Covers IR plan and playbook currency, roles/on-call/escalation,
  SOC/MDR arrangements, forensic readiness and evidence handling, tabletop
  cadence, and integration with detection coverage. Largely a documentation and
  process review; any live hunt on production is coordinated and scoped.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Incident Response Readiness

An incident is not the time to discover the plan is out of date and nobody knows
who to call. This skill assesses whether the agency could actually run an
incident end to end — detect it, decide, contain it, recover, and learn —
against the NIST SP 800-61 lifecycle: prepare; detect and analyse; contain,
eradicate and recover; and post-incident activity.

**Preconditions:** scope passed, in-scope IR documentation, SOC/MDR contracts,
and case/DFIR tooling named in `engagement/scope.md`, and you operate under
`safety-ruleset`. Reviewing plans, playbooks, contracts, and exercise records is
Tier 1 (read-only, autonomous). Any live threat hunt or DFIR collection on
production is intrusive, coordinated with the blue team, and belongs to Tier 2
(explicit human approval). No disabling of controls, no evidence destruction,
and nothing that simulates a real incident or destructive action (Prohibited
at every tier).

## Assess preparation

- **Plan and playbooks.** Confirm an IR plan exists, is current (reviewed within
  a sane window), and is backed by scenario playbooks — ransomware, business
  email compromise, data breach, cloud account compromise. A plan that names no
  concrete steps is aspirational, not operational.
- **Roles and escalation.** Who is the incident commander? Are on-call rotas,
  escalation paths, out-of-band contacts, and decision authority (isolate, take
  systems offline, notify) defined and reachable? Check legal, comms, privacy,
  and executive notification are wired in, including NZ breach-notification and
  reporting obligations.
- **SOC/MDR arrangements.** Whether monitoring is in-house, managed, or hybrid;
  hours of coverage; response SLAs; and the handoff between the provider and the
  agency. Confirm the contract grants the actions the playbooks assume.

## Assess detection, analysis, and forensic readiness

- Confirm the pathway from alert to triaged incident works — this is where this
  skill leans on `detection-and-logging-coverage` for whether the signal even
  exists to detect the incident in the first place.
- **Forensic readiness.** Are the log sources, retention, and access needed to
  investigate available before an incident? Is there a documented, sound
  evidence-handling and chain-of-custody process so findings survive scrutiny?
- Team-run, illustrative tooling: Velociraptor (endpoint DFIR and hunting),
  TheHive with Cortex (case management and observable analysis — note TheHive 5
  is commercial, Cortex is OSS), Wazuh (open SIEM/XDR for reference telemetry).
  Record tool and version; these support review and coordinated hunts, they do
  not attack or simulate an incident.

## Assess recovery and post-incident learning

- Recovery integrates with `backup-and-ransomware-resilience`: the IR plan must
  point at tested restore procedures, not just assume backups work.
- **Tabletop cadence.** Are exercises run on a regular cadence, do they involve
  decision-makers as well as responders, and are lessons tracked to closure?
- Confirm a genuine post-incident (lessons-learned) step feeds fixes back into
  detections, playbooks, and controls — the loop that turns one incident into
  fewer future ones.

## Record findings

Write each into `engagement/findings/` in the `risk-scoring` schema: what, where
(masked system/team/contract reference), evidence (plan excerpt, exercise
record, or coordinated-hunt note — never simulated-incident output), business
impact (slower detection, botched recovery, unmet obligations), remediation, and
framework refs — NIST SP 800-61 lifecycle phase; NIST CSF 2.0 Respond and
Recover; CIS Control 17 (Incident Response Management); NZISM; NZ PSR.
De-duplicate by root cause and mark unverified items as `candidate` (plausible).

## Guardrails

- Review by default. Nothing here simulates a real incident, deploys real
  ransomware, or takes destructive action (Prohibited at every tier) — readiness is
  judged from documentation, process, and coordinated review.
- Any live hunt or DFIR collection on production is Tier 2, coordinated with the
  blue team and logged in `activity-log.md`; treat any captured secrets or
  personal data per `safety-ruleset` (mask, never paste).
- Pair with `detection-and-logging-coverage` for the detection side and
  `backup-and-ransomware-resilience` for recovery; score via `risk-scoring`,
  benchmark via `maturity-benchmark`, and report to `engagement-orchestrator`.

## Run it with Axoltek

The readiness review (plan, roles, SOC/MDR contract, tabletop records) is **methodology
only**: read the documents and record findings. Axoltek adds four helpers that turn the
paper plan into something you can test. Each has its own skill with the details:
`containment-and-dfir`, `compromise-assessment`, `deception-and-canary-tokens` and
`alerting-and-approved-auto-response`.

**GUI path.** Open the GUI (`easy-gui.bat` on Windows, `./easy-gui.sh` on Linux/macOS).

- **Alerts and approvals** (`dev28.alert_title`, help id `rf.alerting`), a panel inside the
  **Wi-Fi, network & radio tools** card (`dev28.card_title`, help id `rf.v28`). Press
  **Refresh** to see whether the alert service runs, how many approvers are set up, and
  which containment requests are waiting for two approvers. A missing second approver is a
  readiness finding in itself.
- **04 · Deliverables & Executive Hub** (`gui.card_deliverables`, help id `deliverables`):
  under **Frameworks in the report** (`wiz.fw_title`, help id `frameworks`) choose NIST CSF
  2.0, CIS Controls v8 or NZISM to map IR findings, and build the **Auditor evidence pack**
  (`wiz.pack_title`, help id `auditorpack`) for plan and exercise evidence. Mapping only,
  never a compliance verdict.

There is no dedicated IR card yet; use the CLI below for the rest.

**CLI.** Run from the `tools` folder (the engagement folder sits next to it):

| Task | Command |
|---|---|
| Forensic-readiness pack and log-retention checklist | `python -m axoltek.response dfir --engagement ../engagement --os windows,linux` |
| Which containment runbooks exist (does the plan cover them?) | `python -m axoltek.response runbooks` |
| Breach-notification clocks for a tabletop | `python -m axoltek.response timers --facts facts.json --regimes nz,au,gdpr` |
| Is the alerting set up safely? | `python -m axoltek.alerting status --engagement ../engagement` |
| Is the alert audit trail intact? | `python -m axoltek.alerting verify --engagement ../engagement` |

`facts.json` holds only dates you supply, for example
`{"aware_at": "2026-01-10T09:00:00Z"}`. The timer output is a planning aid labelled
"verify with legal counsel"; it is not legal advice and does not decide whether a breach
is notifiable. Templates for each regime are in `docs/templates/`.

**Where things land.** `engagement/response/dfir-triage-pack.json` and `.md` (the
Velociraptor artifact list and volatile-first collection order),
`engagement/response/log-retention-assessment.json` (retention checks to answer),
your findings in `engagement/findings/`, the report in `engagement/report/`.

**Tier.** Reviewing documents and generating the DFIR pack, runbook list and timers is
Tier 1: they only write files in the engagement folder and touch no system. Running a
live hunt or Velociraptor collection on production is Tier 2, coordinated with the blue
team. Any containment action is Tier 3 with two named human approvers (see
`containment-and-dfir`). Never ask the user for SOC, EDR or SIEM passwords in chat;
credentialed collection uses the GUI wizard only (`credentialed-host-collection`).

**How to verify.** Open `dfir-triage-pack.md` and walk the client's plan against it: can
they actually collect each artifact, and do the log-retention answers meet what an
investigation needs? A retention check you could not confirm stays `candidate`, not
confirmed. `alerting verify` must report `"ok": true`.

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
