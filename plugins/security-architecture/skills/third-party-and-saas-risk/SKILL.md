---
name: third-party-and-saas-risk
description: >-
  Use to assess supply-chain-of-vendors and connected-SaaS risk — the vendors,
  SaaS products, and tenant integrations that hold or reach the agency's data.
  Covers inventory, OAuth and service-principal connections, vendor security posture
  and attestations, data residency, and concentration risk. Governance and document
  review only — no active testing of third-party systems.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Third-Party and SaaS Risk

An agency's security is only as strong as the weakest vendor holding its data or
plugged into its tenant. This is an increasingly audited area for government, and the
weak link is often a small connected SaaS app or an over-scoped integration nobody
owns. This skill builds the picture of that external attack surface and assesses how
well each dependency is governed.

**Preconditions:** scope passed, in-scope vendors/SaaS/integrations are noted in
`engagement/scope.md`, and contracts, attestations, and tenant exports are available.
This is governance and document review (Tier 1) under `safety-ruleset` — it does not
touch any third-party system.

## Inventory vendors, SaaS, and integrations

- List vendors, SaaS products, and integrations, and the data each holds or accesses
  (classification, personal data, whether it is agency-critical).
- Enumerate OAuth application grants and service-principal connections into the
  tenant — draw these from `entra-m365-review`, flagging over-scoped, unused, or
  unattributed consents.

## Assess vendor security posture

- **Attestations over questionnaires.** Prefer a current SOC 2 Type II or ISO 27001
  certificate; use structured questionnaires (e.g. SIG) where none exists. Note the
  scope and date — an expired or narrowly-scoped attestation is a gap.
- **Contract and obligations.** Check for security clauses, breach-notification
  timeframes, right-to-audit, and sub-processor disclosure.
- **Data residency and sovereignty.** Confirm where NZ government data is stored and
  processed against sovereignty and NZ PSR expectations.

## Assess concentration and dependency risk

Identify critical single points of failure — one vendor underpinning many services,
or a shared upstream provider several vendors depend on. Concentration is a finding
in its own right, separate from any single vendor's posture.

## Record findings

Write each into `engagement/findings/` in the `risk-scoring` schema: what, where
(vendor/integration and data held), evidence (attestation reference, consent record,
contract clause), business impact, remediation (revoke/right-scope a consent, obtain
an attestation, add a contract clause, reduce a dependency), and framework refs (maps
to NIST CSF Govern — Cyber Supply Chain Risk Management, NIST SP 800-161, NZISM and
NZ PSR supplier requirements, CIS Control 15 "Service Provider Management"). Score via
`risk-scoring`; sequence via `engagement-orchestrator`.

## Guardrails

- Never actively test, scan, or probe a third party's systems without that party's
  own authorization — it is out of scope here and belongs to a separate, permissioned
  engagement. This skill reviews documents, contracts, and the agency's own tenant.
- Base posture calls on evidence (attestations, contracts), not vendor marketing.
- Handle vendor lists and data-holding detail per `safety-ruleset`; log the review in
  `activity-log.md`.

## Run it with Axoltek

**Methodology only, no built-in automation.** Axoltek does not collect vendor
attestations, review contracts or inventory connected SaaS. Do this review by hand and
write the results as findings yourself. Two parts of the platform help:

- **Tenant-side OAuth and service-principal evidence** comes from
  `entra-m365-review` and `non-human-identity-and-oauth-review`. Note the limit: the
  Tier 2 task `T2-NHI-OAUTH-01` only counts legacy service accounts from Active
  Directory. It records that service principals and OAuth consent grants were **not**
  assessed, so never present it as a consent review.
- **Framework mapping in the report.** Findings you write map to controls through the
  report's framework choice. Useful frameworks here are `ISO-27001-2022` (supplier
  relationships), `SOC2-TSC` and `NIST-CSF-2.0` (Govern, supply-chain risk).

**GUI path.** In **04 · Deliverables & Executive Hub** (`gui.card_deliverables`, help id
`deliverables`), open **Frameworks in the report** (`wiz.fw_title`, help id
`frameworks`), tick the frameworks and press **Save framework choice** (`wiz.fw_save`).
The mapping shows how findings relate to controls. It is not a certification or an
audit opinion.

**CLI.** Run from the repository root. Before the `python -m axoltek...` commands, set
`$env:PYTHONPATH='tools'` in PowerShell or `PYTHONPATH=tools` in bash.

| Task | Command |
|---|---|
| Render the report with chosen frameworks | `python -m axoltek.report.cli render <eng> --frameworks ISO-27001-2022,SOC2-TSC` |

**Where things land.** Write each vendor finding as a Markdown file in
`<eng>/findings/` using the `risk-scoring` schema; keep contracts and attestations
outside the engagement folder unless the client allows them in, and reference them by
name and date. The report is built into `<eng>/report/`.

**Tier.** Tier 1: document and contract review plus the agency's own tenant data. No
third-party system is ever contacted.

**How to verify.** Rebuild the report and check that every vendor finding appears with
its evidence reference and the date of the attestation it relies on. Any vendor without
current evidence should read as a gap, not as "compliant".

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
