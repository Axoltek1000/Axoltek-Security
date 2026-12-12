---
name: phishing-and-social-engineering-readiness
description: >-
  Use to assess the human layer of an owned organisation via authorized
  phishing-simulation and awareness measurement — campaign design, ethics and
  staff wellbeing, click/report/submit rates, and using results to drive training
  not punishment. Nothing is sent to real staff without approval. Gated.
  Requires scope-and-authorization; obeys safety-ruleset.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Phishing and Social Engineering Readiness

Phishing is the top real-world initial-access vector for government, so the human
layer needs measuring like any other control. This skill runs authorized phishing
simulations and awareness measurement to learn how people respond — how many click,
how many report, how fast — and turns that into better training and process, treating
staff as the organisation's defence rather than its target.

**Preconditions:** scope passed, the target population, exclusions, and sign-offs
are recorded in `engagement/scope.md`, and you operate under `safety-ruleset`.
Designing campaigns and analysing aggregate results is preparatory. **Sending
anything to real staff is Tier 2** — explicit approval before launch, with exec, HR,
and comms sign-off (and union/works-council awareness where relevant). Landing pages
must never capture real passwords — collect only the click/submit event, never store
credentials (Prohibited). No punitive targeting of named individuals; report in aggregate.

## Design the campaign ethically

- Secure sign-off first: exec sponsor, HR, and internal comms must approve scope,
  timing, and messaging; make union/works-council aware where relevant.
- Design scenarios at realistic difficulty tied to real threats, and avoid harmful
  lures (redundancies, bonuses, bereavement, health) that damage trust and wellbeing.
- Agree the wellbeing plan up front: no shaming, results kept private, and a clear
  message that the exercise measures the system, not individual worth.

## Run authorized simulations safely

- Team-run tooling: Gophish for authorized campaign delivery and event tracking.
  Record tool + version and the scenario used.
- Landing pages capture the behavioural event only — page visit, link click, and
  "would have submitted" — and must not accept, transmit, or store any real
  credential. Strip and discard anything typed into a field.
- Keep training immediate: on click, redirect to a short, supportive teachable page
  rather than a dead end.

## Measure and drive training, not punishment

- Measure click rate, report rate (the metric that matters most — are people using
  the report button), and simulated credential-submit rate, plus time-to-report.
- Report at team/aggregate level; never rank or name individuals. Use results to
  target awareness training, tune the report workflow, and justify technical controls
  (MFA, mail filtering) rather than to discipline anyone.

## Record findings

Write each into `engagement/findings/` in the `risk-scoring` schema: what, where
(aggregate population and department bands, no named individuals), evidence
(click/report/submit rates, time-to-report — never captured credentials), business
impact (initial-access likelihood), remediation (awareness training, report-button
adoption, MFA and mail filtering), and framework refs (NIST CSF 2.0 Protect —
awareness and training, CIS Control 14 "Security Awareness and Skills Training",
NZISM personnel security, NZ PSR).

## Run it with Axoltek

Methodology only, no built-in automation. Axoltek does not send, track or score
phishing campaigns, and it has no Tier 2 task for this skill.

What it does offer:

- Card **"Security Tools"** (label `gui.card_tools`, help `tools`; start the dashboard
  with `tools/easy-run.ps1 -Gui`) can install Gophish. It is offered with an
  authorised-use warning. Running a campaign stays a team-run Tier 2 step with the
  sign-offs above.
- Record the campaign results by hand as aggregate findings in `engagement/findings/`
  (no names, no captured credentials). Then rebuild the report with
  `./tools/build-report.ps1 -EngagementDir ./engagement`; the rendered reports land in
  `report/`.
- To check that email spoofing protection works (SPF, DKIM, DMARC), which lowers the
  chance of real phishing landing, use `email-and-domain-security`. Axoltek's Tier 2
  task `T2-EMAIL-SPOOFCHECK-01` belongs to that skill.

**How to check the result:** the report shows your aggregate findings exactly as you
recorded them. Axoltek does not verify campaign numbers, so state where they came from
(tool, version, campaign dates) in the evidence field.

## Guardrails

- Send nothing to real staff without Tier 2 approval and exec/HR/comms sign-off;
  respect agreed exclusions and timing.
- Never capture, transmit, or store real credentials — record the event only; no
  harmful or deceptive lures that harm wellbeing.
- No punitive or individual-level reporting; aggregate only. Log every campaign in
  `activity-log.md`; escalate uncertain steps via `engagement-orchestrator`.

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
