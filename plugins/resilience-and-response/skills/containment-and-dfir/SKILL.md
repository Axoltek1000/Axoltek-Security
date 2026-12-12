---
name: containment-and-dfir
description: >-
  Use when an owned organisation needs to prepare or document incident containment and
  forensics: render reviewed containment runbooks (disable an account, revoke sessions,
  disable a cloud key, EDR isolate, block an egress category) behind two-person and
  Tier-3 gates, build a DFIR triage pack (Velociraptor artifact list, volatile-first
  order, log-retention checks), keep chain-of-custody records, and compute
  breach-notification planning clocks (NZ, AU, GDPR). Writes plans and decision records
  only; never runs a containment step itself.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Containment and DFIR

When something is wrong, people act fast and break things: they isolate the domain
controller, wipe the evidence, or miss a legal deadline. This skill gives the responders
reviewed, parameterised steps, a forensic collection plan and the notification clocks, and
keeps a record of who decided what. It prepares and documents; humans carry out the steps.

**Preconditions:** scope passed, the incident or exercise named in `engagement/scope.md`,
and you operate under `safety-ruleset`. Generating plans, triage packs, custody records
and timers is Tier 1 (files in the engagement folder only). Running a Velociraptor
collection on production is Tier 2, coordinated with the blue team. Carrying out any
containment step is Tier 3.

## Containment runbooks and their gates

Runbooks cover: disable an AD account, disable an Entra account, revoke Entra sessions,
disable an AWS access key, isolate a device in Defender, CrowdStrike or SentinelOne, and
block an egress category. A containment request is a small JSON file written **by a
human**. It is checked against these gates, in code:

1. **Never triggered by AI output.** The request origin must be `human` or `operator`.
   You, the assistant, are an AI: you may explain the format or show the sample, but the
   person fills in the target, signals, ticket and approvals and saves the file. Never
   write `"origin": "human"` on their behalf and never invent approver names.
2. **Never-touch assets are refused**, whatever the approvals say: domain controllers,
   backup servers, hypervisors, OT, and anything in `scope.neverTouchAssets`. Isolating
   these can do more damage than the attacker.
3. **Evidence:** at least two independent signals from different detectors, or a named
   human trigger.
4. **Tier 3 governance:** `scope.tier3Governance` enabled, SOC notified, a real change
   ticket.
5. **Two-person rule:** two different named approvers, each approval at most 4 hours old.
6. **Explicit ask:** without `--execute` the result is always a dry run.

Even when every gate passes, Axoltek only writes an execution package bound to a SHA-256.
It never runs a command or calls an API; a person dispatches it.

## DFIR triage and chain of custody

- The triage pack lists Velociraptor artifacts per operating system in RFC 3227
  volatile-first order (memory and network state before disk). The operator runs them in
  their own Velociraptor server; Axoltek collects nothing. Artifact names follow the
  Velociraptor reference; check them against your server version.
- The log-retention checklist asks whether the logs an investigation needs exist, are
  kept long enough and cannot be altered.
- Every hand-over of evidence is a custody event (from, to, purpose, UTC time, storage,
  optional SHA-256) appended to the hash-chained evidence manifest.

## Breach-notification clocks

From dates the user supplies (`aware_at`, `suspected_at`, `believed_at`, and what has
already been notified), Axoltek computes planning clocks for the NZ Privacy Act 2020
(s 114, as soon as practicable; internal 72 h target shown as guidance), the Australian
NDB scheme (30-day assessment, then as soon as practicable) and GDPR (72 h to the
authority). Every result is labelled "verify with legal counsel". It does not decide
whether a breach is notifiable. Templates are in `docs/templates/`.

## Record findings

Gaps found while preparing (no runbook owner, no second approver, logs not retained, no
custody process) go into `engagement/findings/` in the `risk-scoring` schema, with NIST SP
800-61 phase, NIST CSF 2.0 Respond/Recover, CIS Control 17 and NZISM refs. A gap you
confirmed by trying the process is confirmed; one taken from an interview alone is
`candidate`.

## Guardrails

- Never carry out a containment step from this skill, and never pass `--execute` unless
  the user asks for an execution package and the approvals are theirs.
- Never touch the never-touch asset class. Never destroy or alter evidence.
- Never ask for EDR, SIEM, cloud or directory passwords in chat. Approver names and
  ticket numbers are entered by the user.
- Treat breach clocks as planning aids; tell the user to confirm with legal counsel.
- Pair with `incident-response-readiness`, `compromise-assessment` and
  `alerting-and-approved-auto-response` (approval links for the same packages).

## Run it with Axoltek

**GUI path.** Open the GUI (`easy-gui.bat` on Windows, `./easy-gui.sh` on Linux/macOS).
The **Alerts and approvals** panel (`dev28.alert_title`, help id `rf.alerting`) in the
**Wi-Fi, network & radio tools** card (`dev28.card_title`, help id `rf.v28`) lists
containment requests waiting for two approvers. Approval links go only to each approver's
own phone and are never shown in the GUI. There is no GUI button that starts containment,
by design. Runbooks, DFIR packs, custody and timers use the CLI.

**CLI.** Run from the `tools` folder (the engagement folder sits next to it):

| Task | Command |
|---|---|
| List runbooks and their parameters | `python -m axoltek.response runbooks` |
| Check a human-written request (dry run) | `python -m axoltek.response contain --engagement ../engagement --request request.json` |
| Ask for an execution package (all gates must pass) | add `--execute` |
| Build the DFIR triage pack | `python -m axoltek.response dfir --engagement ../engagement --os windows,linux` |
| Add retention facts you already know | add `--retention retention-facts.json` |
| Record a custody hand-over | `python -m axoltek.response custody --engagement ../engagement --path evidence/disk-01.e01 --from "<collector full name>" --to "<receiver full name>" --purpose "Forensic analysis" --storage "Locked evidence safe" --sha256 <hash>` |
| Breach clocks | `python -m axoltek.response timers --facts facts.json --regimes nz,au,gdpr` |

A sample request with made-up values is at
`tools/axoltek/tests/fixtures/respond/containment-request.sample.json`. Custody needs real,
named people (placeholders are refused). `--path` is always a path relative to, and
inside, the engagement folder (for evidence kept elsewhere, use a placeholder path such as
`evidence/offsite/disk-01.e01` that names it). When the file is not in the folder, give
`--sha256` as 64 lowercase hex characters. Exit code 3 means the request or custody record
was refused; the JSON output says why.

**Where things land.** `engagement/response/runbooks/<runbook>-<time>.md` (the rendered
steps), `engagement/response/decisions/decision-<time>.json` (every decision, refused or
not), `engagement/response/approved/<runbook>-<time>.json` (only when every gate passed),
`engagement/response/dfir-triage-pack.json` and `.md`,
`engagement/response/log-retention-assessment.json`, `engagement/response/custody-log.jsonl`
and custody entries in `engagement/evidence/evidence-manifest.jsonl`. Timers print to the
screen only.

**Tier.** Tier 1 to generate and record. Tier 2 to run a Velociraptor collection.
Tier 3, with two named approvers, to carry out any containment step.

**How to verify.** Read the `decision` field: `DRY_RUN`, `REFUSED` or
`EXECUTION_PACKAGE_APPROVED`, with `gate_failures` and `hard_refusals` listing every
reason. A request against a never-touch asset must come back `REFUSED`. Open the rendered runbook and check its
pre-check, rollback and post-check steps before anyone uses it.

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
