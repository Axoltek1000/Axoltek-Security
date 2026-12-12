---
name: ai-governance-admin-pack
description: >-
  Use when the user needs governance documents for AI-era threats: AI acceptable
  use, AI agent / MCP governance, secrets and API keys, privileged access (PAW,
  FIDO2), egress, vulnerability SLA in hours, PoC handling, MSP/RMM access,
  vulnerability disclosure (security.txt); AI-era tabletop exercises; incident
  comms (staff, customers, regulator, board, media); deepfake callback protocol;
  help-desk identity verification; ClickFix endpoint controls; or an AI-governance
  control crosswalk (NIST AI RMF, ISO/IEC 42001, OWASP LLM / Agentic, MITRE ATLAS,
  Google SAIF, NZ PSR). Produces fill-in documents, never a certification.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# AI governance admin pack

Fill-in templates live in `docs/templates/` (index: `docs/templates/ADMIN-PACK.md`).
This skill helps the user pick, tailor and track them. It writes documents only; it
never changes systems.

## Rules

- **Alignment, not certification.** Every document and crosswalk you produce must
  say so. Never tell the user they are "compliant" or "certified".
- Templates are plain-language starting points. Recommend legal / privacy / HR review
  before adoption, and say so for regulator and customer notifications.
- Fill placeholders (`[[...]]`) only with facts the user gives you. Leave unknowns
  as placeholders and list them at the end; never invent names, numbers or deadlines.
- Notification deadlines are legal duties: point to the breach-clock templates and
  tell the user to confirm with counsel.

## Choosing templates by org profile

Use `tools/axoltek/profiles.py` (`get_profile(id)["adminPack"]`):

| Profile | Start with |
|---|---|
| home | AI acceptable use, secrets, deepfake callback |
| small-office | + MSP/RMM access, ClickFix checklist |
| smb, msp, enterprise, regulated | The whole pack: `policies/`, `tabletops/`, `comms/` |

## Mapping gaps to documents

| Finding / gap | Template |
|---|---|
| Wildcard MCP tools, unpinned MCP servers, agent hooks in repos (C14) | `policies/ai-agent-mcp-governance.md`, tabletop 3 |
| Leaked AI or cloud keys, no spend caps (C13) | `policies/secrets-and-api-key-management.md`, tabletop 2 |
| Slow patching of KEV / edge devices (C02, C03) | `policies/vulnerability-sla-policy.md`, `policies/poc-handling-policy.md`, tabletop 4 |
| Admins without phishing-resistant MFA (C06, C08) | `policies/privileged-access.md`, tabletop 1 |
| Help-desk resets on caller say-so, deepfake risk (C15) | `comms/helpdesk-identity-verification.md`, `comms/deepfake-callback-protocol.md`, tabletop 5 |
| ClickFix / paste-command lures (C15) | `comms/clickfix-endpoint-controls-checklist.md` |
| Unrestricted server egress, AI API use by unknown processes (C10, C12) | `policies/egress-policy.md` |
| Third-party / RMM access (C06) | `policies/msp-rmm-third-party-access.md` |
| Backups reachable and untested (C19) | tabletop 6 |
| No disclosure channel | `policies/vulnerability-disclosure-policy.md`, `policies/security.txt.sample` |
| Slow time to contain (C16) | tabletop 1 and `tabletops/README.md` scoring |

## Control crosswalk

Use `tools/axoltek/governance/crosswalk.py`:
`controls_for_counter("C14")`, `controls_for_check("F-INJECTION-PROBE")`,
`build_ai_compliance_rows(report_model)`. Catalogues are in `data/controls/`; each
control has a `confidence` (`high`, `medium`, `unverified`). Show `medium` and
`unverified` mappings with that label.

## Running tabletops

Follow `docs/templates/tabletops/README.md`: RACI, inject timing, 0-2 scoring,
time-to-detect / decide / contain. Tabletops are discussion only; they never touch
live systems.

## Frameworks and the auditor evidence pack

The AI-governance catalogues (NIST AI RMF, ISO/IEC 42001, OWASP LLM Top 10, OWASP
Agentic Threats, MITRE ATLAS, Google SAIF, NZ PSR) feed the report's AI compliance
rows through `build_ai_compliance_rows`. Apart from NZ PSR, they are **not** keys
for the report's framework gap views. Only the general frameworks can be chosen
there (for example ISO-27001-2022, SOC2-TSC, PCI-DSS-4.0.1, NIST-CSF-2.0, NZ-PSR,
GDPR). If the user asks for an "ISO 42001 gap view", explain this and offer the AI
compliance rows plus the matching policy templates instead.

When an auditor asks for proof, point the user to the auditor evidence pack. It
holds the scope and permission record, how the checks were done, findings mapped
to the chosen frameworks, and fingerprints of the evidence files so later changes
can be detected. It is a tamper-evident hand-over, **not an audit opinion or a
certification**. Evidence files (which can hold personal data) are left out by
default; add them with `--include-evidence` (and the permission document with
`--include-authorization-doc`) only when the auditor needs them and the user is
allowed to share them.

## Run it with Axoltek

**Tier:** Tier 1. Choosing and filling templates and running tabletops never touch
live systems. No GUI card fills templates for you: that part is **methodology
only, no built-in automation** (the templates are in `docs/templates/`).

**GUI path** (start the GUI with `tools/easy-run.ps1`):

| What | Card > label | Help id (`data-help`) |
|---|---|---|
| Organisation profile (decides which templates to start with) | AI-Adversary Defence > Organisation profile | `aad.profile` |
| Which frameworks the report maps findings to | 04 · Deliverables & Executive Hub > Frameworks in the report | `frameworks` |
| Build the auditor pack | 04 · Deliverables & Executive Hub > Frameworks in the report > Auditor evidence pack | `auditorpack` |
| Board and regulator versions of the report | AI-Adversary Defence > Audience versions of the report | `aad.variants` |

**CLI** (from the repository root, after `$env:PYTHONPATH='tools'` in PowerShell
or `PYTHONPATH=tools` in bash):

```
python -m axoltek.profiles show small-office
python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,NZ-PSR
python -m axoltek.report.cli auditor-pack ./engagement --frameworks ISO-27001-2022 --lang en
python -m axoltek.governance.suggest_mappings --framework ISO-27001-2022 --only-new
```

`suggest_mappings` only proposes candidate mappings for a person to review; it never
changes the check map by itself.

**Where results land:** filled documents go wherever the user keeps policies
(suggest a folder outside the engagement, because policies outlive it). The AI
compliance rows are in `report/posture-report.html`; the pack is
`report/auditor-evidence-pack.zip`; the profile choice is `org-profile.json` in the
engagement folder (never in `scope.json`).

**How to check:** search each filled document for leftover `[[...]]` placeholders
and list them for the user. In the report, check that every `medium` or
`unverified` mapping carries that label. The template and crosswalk tests run with
`python -m pytest tools/axoltek/tests/test_govern_admin_pack.py tools/axoltek/tests/test_govern_crosswalk.py -q`.

**Language.** If the user writes in another language, reply in that language. If `i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names and skill names stay in English.
