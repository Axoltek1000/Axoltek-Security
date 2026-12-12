---
name: compliance-framework-mapping
description: >-
  Use when someone wants to know how assessment findings relate to a framework
  they follow: ISO/IEC 27001:2022, SOC 2 Trust Services Criteria, PCI DSS v4.0.1,
  NIST CSF 2.0, NZ Privacy Act 2020, GDPR, Mexico LFPDPPP (DOF 2025-03-20), NZISM,
  HIPAA Security, Essential Eight, CIS v8 or NZ PSR. Covers choosing frameworks,
  the check-to-control map, per-framework gap views with honest statuses, the
  NIST CSF hub, PCI cardholder-data scope, and reviewing new mappings. Mapping
  only: never a certification, attestation, audit opinion or compliance verdict.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Compliance Framework Mapping

This skill explains, in plain words, which framework controls a finding relates to,
and which controls a scan simply cannot say anything about. It never gives a
pass or fail verdict on a framework, and never says a control is met. Only an
accredited auditor (and, for PCI DSS, a QSA or ASV) can give that kind of opinion.

Every output carries the label **"Alignment indicator, not certification"**. Keep that
wording when you summarise results for the user.

## What you can honestly say

- "These findings relate to these controls" (a mapping).
- "For this control, the assessment observed a gap" or "observed no gap in what it
  tested".
- "A scan cannot test this control; your organisation has to show evidence for it."
- "This control was not assessed in this engagement."

## What you must never say

- "Compliant", "passed", "met", "certified", "attested", "audit-ready", "SOC 2
  report", "Statement of Applicability", "ASV scan" or "QSA assessment".
- A compliance percentage. The gap view has a **technical coverage** figure: the
  share of technically testable controls that were actually tested. Always give it
  with its label, and explain that it is not a score.

## The frameworks in the box

The catalogues live in `data/controls/` (schema `axoltek.control-catalog/2`, or `/1` for CIS v8, Essential Eight, NZ PSR and
the AI catalogues). Each
holds control IDs plus **Axoltek's own short titles** (at most 90 characters). No
text from ISO, AICPA, PCI SSC or CIS is shipped. If the user needs the official
wording, they must read their own licensed copy of the standard.

| Framework key (use exactly) | What it is | Notes |
|---|---|---|
| `ISO-27001-2022` | ISO/IEC 27001:2022, all 93 Annex A controls plus clauses 4-10 | Clauses are pointers only (a scan cannot test them) |
| `SOC2-TSC` | AICPA SOC 2 Trust Services Criteria (2017, points of focus revised 2022) | Readiness evidence, never a SOC 2 report |
| `PCI-DSS-4.0.1` | PCI DSS v4.0.1 | Many controls only apply to the cardholder data environment (see below). Some requirement numbers are marked *(reference to be verified)* |
| `NIST-CSF-2.0` | NIST Cybersecurity Framework 2.0 | The **hub** all other catalogues point to |
| `NZ-Privacy-Act-2020` | NZ Privacy Act 2020: IPP1-13, IPP3A and Part 6 breach duties | Breach-duty IDs carry `ref_status: "verify"` until section numbers are confirmed |
| `GDPR` | EU GDPR security, accountability, breach and transfer articles | Art. 32(1)(d) is only `partial`: one engagement is one test, not a regular process |
| `MX-LFPDPPP-2025` | Mexico LFPDPPP (DOF 2025-03-20), principle-based IDs | Article numbers still to be verified. Always cite the DOF date, because the 2010 law has the same name |
| `NZISM-NZPA`, `NZ-PSR`, `HIPAA-Security`, `ASD-Essential-Eight`, `CIS-Controls-v8` | Other frameworks with a gap view | CIS rows ship numbers and our own short names only |

`ISO-IEC-42001-2023`, `NIST-AI-RMF-1.0`, `OWASP-LLM-Top10-2025`, `OWASP-Agentic-Threats`,
`MITRE-ATLAS` and `Google-SAIF` are AI-governance catalogues; use the
`ai-governance-admin-pack` skill for those.

**Translations.** Control titles are English data today. A per-locale title map is
planned for the catalogue files in a later release. Until then, translate the
explanation for the user but keep control IDs and framework keys in English.

## How the mapping works

1. **Check-to-control map** (`data/check-control-map.json`, schema
   `axoltek.check-control-map/2`). Each check ID (exact, or a glob such as
   `vuln-osv-*`) lists the controls it gives evidence for, per framework, as either
   `direct` or `supporting`. Every entry maps to NIST CSF 2.0, and to ISO, SOC 2 and
   PCI or gives an honest `na` reason.
2. **Only direct evidence sets a status.** `supporting` mappings, and controls that
   are only "possibly related (via NIST CSF hub)", are shown for context and never
   change a status.
3. **Unmapped findings are listed as unmapped.** The tool never guesses a control.

### Gap-view statuses (one per control, first rule that matches)

| Status | Plain meaning |
|---|---|
| `not_assessable` | A scan cannot test this (policies, people, contracts). The organisation must show evidence. |
| `out_of_cde_scope` | PCI only: applies to the cardholder data environment, and no in-scope host is tagged as part of it. |
| `gap_observed` | A finding (still open) or a failed check maps directly to this control. |
| `partial_evidence` | A check passed, but a scan can only cover part of this control. |
| `no_gap_observed` | Every directly mapped check that ran passed. This is **not** "compliant": it only covers what was tested. |
| `coverage_unknown` | Checks are mapped, but none of them left a result record. |
| `not_assessed` | No direct mapping, or the mapped checks errored or were skipped. |

### PCI DSS: cardholder data environment (CDE)

Controls marked CDE-only show `out_of_cde_scope` unless the scope file tags in-scope
hosts as CDE. Ask the user which hosts store, process or transmit card data, then have
them record that in `scope.json` under `reporting.cde.hosts` (IP addresses) or
`reporting.cde.cidrs`. A CDE host only counts if it is also in scope. Never guess
which hosts are CDE.

## Run it with Axoltek

**GUI path.** Open the GUI (`easy-gui.bat` on Windows, `./easy-gui.sh` on
Linux/macOS), choose the engagement, and go to the **Deliverables** card (label key
`gui.card_deliverables`, help id `deliverables`). In **Frameworks in the report**
(`wiz.fw_title`, help id `frameworks`):

1. Tick the frameworks the user follows. The list shows each catalogue's version and
   how many controls a scan can test.
2. Press **Save framework choice** (`wiz.fw_save`). This only writes
   `reporting.frameworks` in the engagement's `scope.json`.
3. Generate the report as usual. It now has a gap-view section per chosen framework.

If the user saves nothing, the report uses the default from their organisation
profile (`data/org-profiles.json`), or shows no framework sections.

**CLI.** Run from the `tools/` folder (it is the Python import root), or set
`PYTHONPATH=tools` from the repository root.

| Task | Command |
|---|---|
| Report with gap views for chosen frameworks | `python -m axoltek.report.cli render <engagement> --frameworks ISO-27001-2022,SOC2-TSC,PCI-DSS-4.0.1` |
| Same, in another language | add `--lang de` (en, es, fr, de, it, pt, ja, ko, zh-Hans, zh-Hant) |
| Board or regulator view as well | add `--variant board` or `--variant regulator` |
| Maintainer: suggest new mappings for review | `python -m axoltek.governance.suggest_mappings --framework PCI-DSS-4.0.1 --out review.csv --only-new` |

`--frameworks` keys must match a loaded catalogue exactly (the table above); anything
else is refused. `suggest_mappings` only writes a review CSV of candidates found
through the NIST CSF hub. It never edits `data/check-control-map.json`: a person
reviews each row and edits the map by hand.

**Where things land.** The gap views are inside `<engagement>/report/posture-report.html`
and `.md` (and in any variant files). The framework choice is in `scope.json`.

**Tier.** Tier 1. This reads local files only (catalogues, the map, the report model
and check results). It never touches the network or a target.

**How to check the result.** Open the report's framework section and confirm: the
"Alignment indicator, not certification" label is there; controls a scan cannot test
show `not_assessable`; the coverage figure has its label; and a "Findings not mapped to a framework control"
list appears if any finding has no mapping.

## Rules

- Mapping is guidance in Axoltek's own words. Say so whenever results go to a
  customer, auditor or board.
- Never copy text from a standard into a finding, a mapping, a catalogue or a chat
  answer, even from a licensed copy the user holds. Cite the control ID instead.
- Treat *(reference to be verified)* honestly: tell the user the ID may still change.
- For a formal opinion, point the user to an accredited auditor (ISO 27001
  certification body, a CPA firm for SOC 2, a QSA or ASV for PCI DSS, or a privacy
  lawyer for privacy laws).
- To hand the evidence to an auditor, use the `auditor-evidence-pack` skill.
- For privacy requests about the engagement data itself, use the
  `privacy-dsar-pii-retention` skill.

More detail: [docs/COMPLIANCE.md](../../../../docs/COMPLIANCE.md) and
[docs/COMPLIANCE-AND-CERTIFICATIONS.md](../../../../docs/COMPLIANCE-AND-CERTIFICATIONS.md).

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
