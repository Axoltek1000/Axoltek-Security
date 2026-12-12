---
name: maturity-benchmark
description: >-
  Use to turn a set of findings into a maturity benchmark that answers "how are
  we doing and what are we missing to reach enterprise-grade?" Maps findings and
  controls to NZISM, the NZ Protective Security Requirements (PSR), CIS Controls
  v8, the ASD Essential Eight maturity model, and NIST CSF 2.0, and produces a
  per-domain maturity score plus a prioritised gap list. For NZ government
  agencies especially.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Maturity Benchmark

A finding list tells you what is broken. A benchmark tells leadership **where the
organisation sits against a recognised standard and what closing the gap
requires** — the thing an executive can act on and track over time.

## Frameworks to map against

Use the frameworks relevant to the organisation. For a NZ government agency, lead
with the first two:

- **NZISM** (NZ Information Security Manual) — the baseline for NZ government
  information security controls.
- **NZ PSR** (Protective Security Requirements) — governance, personnel, physical
  and information security mandate.
- **CIS Controls v8** — 18 controls, good for a concrete, prioritised technical
  baseline (Implementation Groups IG1–IG3).
- **ASD Essential Eight** — eight mitigations with a 0–3 maturity model; an
  excellent, blunt, board-legible scorecard (patching, MFA, app control, admin
  restriction, macro/office hardening, backups).
- **NIST CSF 2.0** — six functions (Govern, Identify, Protect, Detect, Respond,
  Recover) for a management-level narrative.

Map every finding to at least one control ID in the frameworks in use (record it
in the finding's `framework_refs`). Absence matters too: a control the standard
requires that you found no evidence of is itself a gap.

### Framework gap views (alignment indicators, not certification)

Besides the domain maturity score, Axoltek can map findings and check results to the
controls of a framework and show a **gap view** for each one. The exact framework
keys are:

| Key | Framework |
|---|---|
| `ISO-27001-2022` | ISO/IEC 27001:2022 (Annex A plus clauses 4-10) |
| `SOC2-TSC` | SOC 2 Trust Services Criteria |
| `PCI-DSS-4.0.1` | PCI DSS v4.0.1 |
| `NIST-CSF-2.0` | NIST CSF 2.0 (also the "hub" other frameworks link through) |
| `NZ-Privacy-Act-2020` | NZ Privacy Act 2020 (the privacy principles moved here from `NZISM-NZPA`) |
| `GDPR` | EU GDPR |
| `MX-LFPDPPP-2025` | Mexico LFPDPPP 2025 |
| `NZISM-NZPA` | NZISM |
| `HIPAA-Security` | HIPAA Security Rule |
| `ASD-Essential-Eight` | ASD Essential Eight |
| `CIS-Controls-v8` | CIS Controls v8 |
| `NZ-PSR` | NZ Protective Security Requirements |

Each control row gets exactly one status. Explain them to the user in plain words:

- **Gap observed**: a finding or a failed check points straight at this control.
- **No gap observed in tested scope**: the mapped checks ran and passed. It does
  not mean the control is "met" for the whole organisation.
- **Technical evidence only**: part of the control can be tested, and that part
  passed. The rest needs people, policy or paperwork.
- **No finding recorded (coverage unknown)**: checks are mapped, but there is no
  record that they ran.
- **Not assessed**: nothing in this run tested it.
- **Outside technical scan, organisation to evidence**: a scanner cannot test it
  (for example a policy or a physical lock).
- **Not evaluated: no in-scope host is tagged as cardholder data environment**
  (PCI only): no in-scope host is tagged as part of the cardholder data
  environment (`scope.json` `reporting.cde`).

Honesty rules the tool enforces, and that you must keep in your own words:

- Only **direct** evidence sets a status. "Possibly related (via NIST CSF hub)" rows
  are shown for context and never change a status.
- There is **no compliance percentage**. The only number is the *technical
  coverage*: the share of technically testable controls that were actually tested.
- Never write "compliant", "certified", "attestation", "SOC 2 report", "ASV scan"
  or "SoA". A gap view is an alignment indicator, not an audit, a certification or a
  compliance verdict. PCI views also say they are not an ASV scan or a QSA
  assessment.
- Control titles and rule texts are English data today. Translated titles are
  planned per control in the data files; until then the report shows the English
  title next to the translated chrome.

## Domain maturity scoring

Score each domain on a simple, defensible 0–5 scale (or reuse Essential Eight
0–3 where it fits). Keep the rubric in the report so scores are reproducible:

| Level | Meaning |
|---|---|
| 0 | Absent — control not present. |
| 1 | Initial — ad hoc, inconsistent, undocumented. |
| 2 | Developing — partially deployed, gaps remain. |
| 3 | Defined — implemented and documented across most of the estate. |
| 4 | Managed — consistently enforced, measured, exceptions tracked. |
| 5 | Optimised — continuously improved, tested (e.g. red/purple team), automated. |

Suggested domains: Identity & Access, Network & Segmentation, Vulnerability &
Patch Mgmt, Endpoint & Device, Cloud & SaaS, External Exposure & DDoS/Bot
resilience, Logging/Detection & Response, Backup & Recovery, Governance & Policy.
Derive each domain's score from its findings (a Critical caps the domain low) and
from positive evidence of controls that are working.

## Output

1. **Scorecard** — a table of domain × current level × target level, plus the
   Essential Eight 0–3 row and CIS IG coverage. This is the benchmark leadership
   tracks quarter over quarter.
2. **Top gaps to reach enterprise-grade** — the specific, prioritised moves that
   raise the lowest domains, tied to the findings that evidence them and to a
   framework control. Frame as "to move Identity from 2→3, do X, Y, Z."
3. **What good looks like** — a short target-state statement per weak domain so
   the team knows the destination, not just the next step.

## Rules

- Be honest about coverage: only score domains the engagement actually assessed;
  mark the rest "not assessed", don't imply a score you can't back.
- A benchmark is a snapshot in time — date it and record the scope it reflects so
  the next assessment is a fair comparison.
- Tie every recommended improvement to a control and a finding; avoid generic
  advice the team can't trace back to evidence.
- Credentialed results (Tier 2, collected with a WinRM or SSH login) count as
  stronger evidence than banner guesses. A finding marked *confirmed
  (credentialed)* can cap a domain; a *potential* (version-banner) match should be
  described as "possible" until it is confirmed or ruled out.

## Run it with Axoltek

- **GUI:** the maturity scorecard is part of every report. Run the assessment
  (`gui.btn_run`, "Run Security Assessment"; help id `run.controls`), then open the
  card `gui.card_deliverables` ("04 · Deliverables & Executive Hub"; help id
  `deliverables`). To choose which frameworks get a gap view, use the section
  `wiz.fw_title` ("Frameworks in the report"; help id `frameworks`) in the same
  card, tick the frameworks, press `wiz.fw_save` ("Save framework choice"), and run
  or rebuild the report. The choice is saved to `scope.json` as
  `reporting.frameworks`. Once the scope has been signed the GUI will not change it;
  choose frameworks before signing, or pass `--frameworks` on the command line.
- **CLI** (PowerShell, from the repository root, after `$env:PYTHONPATH = 'tools'`):

  ```powershell
  # Rebuild the report with gap views for chosen frameworks (keys from the table above)
  python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,NIST-CSF-2.0,ASD-Essential-Eight
  # Or the PowerShell wrapper (uses scope.json reporting.frameworks)
  ./tools/build-report.ps1 -EngagementDir ./engagement
  # Facts only, no HTML: writes report/report-model.json
  python -m axoltek.report.cli model ./engagement
  ```

  An unknown framework key stops the command with exit code 2 and names the key.
- **Where the results land:** `report/posture-report.html` and `.md` (scorecard,
  Essential Eight row, one gap view per framework), and `report/report-model.json`
  (`maturity_scorecard`, `gap_views`, `selected_frameworks`).
- **Tier:** none needed. Scoring only reads files already in the engagement folder
  and never contacts a target.
- **Check the result:** open `report/report-model.json` and confirm that domains the
  run did not test have a null score ("Not assessed"), that each gap view carries the
  "Alignment indicator, not certification" label, and that `selected_frameworks`
  lists what you asked for.
- **Known limit:** `tools/Compare-Engagement.ps1` still reads maturity from
  `report/maturity.json`, which the current report builder does not write. Until
  that is fixed, the quarter-over-quarter maturity line in a comparison shows "n/a";
  quote maturity from `report/report-model.json` instead.

**Language.** If the user writes in another language, reply in that language. If `i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names and skill names stay in English.
