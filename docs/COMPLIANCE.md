<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Axoltek: framework mapping, gap views and the auditor evidence pack

> [!IMPORTANT]
> **Not a certification.** Axoltek assists assessment; it is not a certification and it does not make
> any organisation compliant. It **maps** what its technical checks observed to framework controls, gives
> **evidence for** your own audit or assessment, and shows your **readiness**. It does not confer NIST,
> ISO/IEC 27001, SOC 2, PCI DSS, HIPAA, GDPR, NZ Privacy Act, LFPDPPP, NZISM, Essential Eight or any other
> certification, attestation, audit opinion or legal determination. See
> [`COMPLIANCE-AND-CERTIFICATIONS.md`](COMPLIANCE-AND-CERTIFICATIONS.md) for which schemes can and cannot
> apply to this tool, and section 8 below for authorised use and the warranty disclaimer.

> **Document version:** 2.0 (2026-11-28; rewritten around the control catalogues, check map v2, gap views
> and evidence pack v2)  
> **Audience:** people who run Axoltek and the auditors or advisers they hand results to  
> **Jurisdictions covered by catalogues:** international standards, the United States, the European Union,
> New Zealand, Australia and Mexico

> [!NOTE]
> **Not legal advice.** This document explains what the tool does. It is not legal advice. Have local
> privacy and technology counsel review how you use it in your jurisdiction.

---

## 1. The short version

1. You pick the frameworks you care about (for example ISO/IEC 27001:2022, SOC 2 and PCI DSS v4.0.1).
2. Axoltek runs its technical checks and records, for every check, whether it **passed, failed or could
   not run** (`evidence/check-results.jsonl`).
3. A **check-to-control map** says which framework controls each check gives direct evidence for.
4. The report shows a **gap view** per framework: one row per control, with a plain status such as
   *Gap observed*, *No gap observed in tested scope* or *Outside technical scan - organisation to evidence*.
5. The **auditor evidence pack** bundles the matrix, readiness sheets, findings, methodology, limitations
   and hash-verified evidence into one zip you can hand to an auditor.

Most controls in every management-system standard are about policies, people, contracts and physical
security. **No scan can show those.** Axoltek labels them honestly as outside technical scan instead of
guessing.

### 1.1 Trust model (unchanged)

- **Local by default.** Checks, matching and reports run on your machine. Optional outbound paths are all
  off unless you turn them on: cloud AI write-ups (consent-gated: `reporting.aiProcessing` plus
  `-IAcknowledgeThirdPartyTransfer`), alert channels (ntfy, Teams, Slack, SMTP, webhook) and feed
  downloads (threat intelligence and vulnerability content).
- **Vulnerability content is downloaded in bulk and matched locally.** Microsoft security updates (MSRC),
  OSV.dev ecosystem files and endoflife.date are fetched as whole files into `data/intel-cache/`. Axoltek
  does not send your package list to those services.
- **Human authorisation gates.** Scans are bounded by a human-edited `scope.json`, tier approvals and a
  Tier-2 policy file. Logging in to your computers (credentialed checks) also needs an **authorisation
  record** in `scope.json` (who authorised it, on what basis, which hosts, valid from and to). The record's
  SHA-256 is written to the evidence chain at the start of each run. The gates record what you declare;
  they cannot prove the authorisation is genuine.
- **Tamper-evident audit trail.** An append-only, SHA-256 hash-chained evidence manifest records probe runs,
  credentialed commands and their captured output. Hash chaining makes changes detectable; it does not make
  the file impossible to change.
- **Retention gate.** Past the `destroyBy` date the launcher, runner and scope guards refuse to run until the
  engagement is closed out. Destruction is a documented manual procedure; see
  [`DATA-HANDLING.md`](DATA-HANDLING.md). Engagement data at rest relies on your full-disk encryption.

---

## 2. Control catalogues

Every framework is a JSON file in `data/controls/` using the schema `axoltek.control-catalog/2`
(`data/controls/control-catalog.schema.json`). Older `axoltek.control-catalog/1` files still load.

### 2.1 What is in each catalogue

Counts are live entries in this release (deprecated entries left out). "Scan / partial / no" is the
`assessable` mix explained in 2.3.

| Framework key | File | What it covers | Entries | Scan / partial / no |
|---|---|---|---|---|
| `NIST-CSF-2.0` | `nist-csf-2.0.json` | All CSF 2.0 subcategories (6 functions, 22 categories); also the hub every other catalogue points to | 106 | 9 / 31 / 66 |
| `ISO-27001-2022` | `iso-27001-2022.json` | All 93 Annex A controls plus 23 pointers to the management-system clauses 4.1 to 10.2 | 116 | 10 / 34 / 72 |
| `SOC2-TSC` | `soc2-tsc.json` | All 61 Trust Services Criteria: 33 common criteria plus availability, confidentiality, processing integrity and privacy | 61 | 5 / 14 / 42 |
| `PCI-DSS-4.0.1` | `pci-dss-4.0.1.json` | The 12 principal requirements, all 63 sub-requirements and the defined requirements a technical scan can say something about | 122 | 11 / 82 / 29 |
| `NZ-Privacy-Act-2020` | `nz-privacy-act-2020.json` | IPP 1 to 13, IPP 3A and the three Part 6 privacy-breach duties | 17 | 0 / 3 / 14 |
| `GDPR` | `gdpr.json` | 24 security-relevant articles and paragraphs (selected, not the whole regulation) | 24 | 0 / 7 / 17 |
| `MX-LFPDPPP-2025` | `mx-lfpdppp-2025.json` | Nine principle-level duties of the 2025 Mexican private-sector data protection law | 9 | 0 / 2 / 7 |
| `HIPAA-Security` | `hipaa-security.json` | Every standard and named implementation specification in the HIPAA Security Rule | 63 | 4 / 23 / 36 |
| `NZISM-NZPA` | `nzism.json` | Selected NZISM v3.9 sections relevant to a technical assessment (not the full manual) | 49 | 21 / 19 / 9 |
| `NZ-PSR`, `CIS-Controls-v8`, `ASD-Essential-Eight`, AI frameworks | `nz-psr.json`, `cis-v8.json`, `essential-eight.json`, `iso-iec-42001.json`, `nist-ai-rmf.json`, `owasp-*.json`, `mitre-atlas.json`, `google-saif.json` | Earlier catalogues, unchanged in format (schema v1) | varies | all partial (v1 default) |

Gap views are offered for: `ISO-27001-2022`, `SOC2-TSC`, `PCI-DSS-4.0.1`, `NIST-CSF-2.0`,
`NZ-Privacy-Act-2020`, `GDPR`, `MX-LFPDPPP-2025`, `NZISM-NZPA`, `HIPAA-Security`, `ASD-Essential-Eight`,
`CIS-Controls-v8` and `NZ-PSR`.

### 2.2 IDs plus our own words, never standard text

ISO, the AICPA and the PCI Security Standards Council keep all rights in their standards. The catalogues
therefore carry:

- the **official identifier** of each control (for example `A.8.8`, `CC7.1`, `6.3.3`);
- a **short title in Axoltek's own words**: at most 90 characters, one phrase, no requirement wording, no
  "shall / should / must", no points of focus, no testing procedures, no guidance text;
- Axoltek's own judgement fields (`nature`, `assessable`, `hub_refs`, `confidence`), which are **not** the
  standard's own attributes and not an official NIST mapping.

To read what a control actually requires, use your licensed copy of the standard. Two tests keep this rule:
`test_no_verbatim_standard_text.py` (length, wording and quoting rules on every catalogue, the check map,
the hardening rules, this document's tables and the skills) and an optional maintainer-only comparison
against a licensed title list that is never committed. Contributors must not paste text from any standard,
including from a copy they are licensed to read (see [`CONTRIBUTING.md`](../CONTRIBUTING.md)).

**Titles are English data.** Control titles and the hardening rule texts are stored as English in the JSON
files, like finding text, and are not interface strings. Each control and each hardening rule may carry
an optional `i18n` map from language code (de, es, fr, it, pt, ja, ko, zh-Hans, zh-Hant) to translated
texts, for example `"i18n": {"es": {"title": "..."}}`. Controls translate only `title`. Hardening rules
may also translate `what`, `why`, `fix` and `verify`, with the same length limits as English. The
catalogue schema and the rule validator already accept this field, but no catalogue or rule file fills it
yet; the translation pass will fill it. Until a reviewed translation exists the English title is shown. In the evidence pack the English title is always kept next
to any translated one, and control IDs are never translated.

**References still to be confirmed.** Rows whose reference could not be checked against the current
official text carry `ref_status: "verify"` and show *(reference to be verified)* in reports and the pack.
In this release that applies to 47 PCI DSS defined-requirement numbers, 13 NZISM sections, IPP 3A and the
Part 6 rows of the NZ Privacy Act, and every Mexico row.

### 2.3 Can a scan say anything about this control? (`assessable` and `nature`)

| `assessable` | Meaning | What the gap view can show |
|---|---|---|
| `scan` | A technical check can give direct evidence either way | Any status, including *No gap observed in tested scope* |
| `partial` | A check gives part of the picture; the rest needs documents, interviews or observation | At best *Technical evidence only* |
| `no` | Policy, people, contract, physical or management-system matter | Always *Outside technical scan - organisation to evidence* |

`nature` says what kind of control it is: `technical`, `organisational`, `people`, `physical` or
`legal-process`. Both fields are Axoltek's judgement; your auditor may see it differently.

---

## 3. Check-to-control map v2

`data/check-control-map.json` (schema `axoltek.check-control-map/2`, 135 entries) says which controls each
Axoltek check gives evidence for.

- **Keys** are exact check ids (for example `cve-on-host`, `credentialed-eol`, `AXH-WIN-007`) or patterns
  (`AXH-LNX-*`, `prowler-*`). An exact key wins, then the longest matching pattern.
- **`controls`** = direct evidence. Only direct evidence can change a control's status.
- **`supporting`** = shown as related context; never changes a status. Privacy laws (NZ Privacy Act, GDPR,
  LFPDPPP) are only ever listed here, because a scan never shows that a privacy duty is met.
- **`na`** = a written reason why a framework does not apply to that check.
- Every entry must list NIST CSF 2.0 controls and, for ISO 27001, SOC 2 and PCI DSS, either controls or an
  `na` reason. A validator rejects unknown ids, deprecated ids, duplicates and direct mappings onto
  `assessable: "no"` controls.
- **No invented mappings.** A finding whose check is not in the map is listed as *Findings not mapped to a
  framework control*. Earlier versions guessed a fallback control; that is gone.
- Hardening rules (`data/hardening/windows.json`, 21 rules; `data/hardening/linux.json`, 16 rules) use our
  own logic and wording. Where they mention a CIS Benchmark or Microsoft security baseline item it is by ID
  only, marked `verified: false`.
- Maintainers can list candidate mappings for review with
  `python -m axoltek.governance.suggest_mappings --framework PCI-DSS-4.0.1 --out review.csv`. It writes a
  CSV for a person to check and never edits the map.

---

## 4. Gap views

A gap view is one table per selected framework, in the technical part of the posture report (HTML and
Markdown) and in the evidence pack. Each row is one control with a status. The rules run in this order and
the first that fits wins:

| # | Status shown | Code in the data | When |
|---|---|---|---|
| 1 | Outside technical scan - organisation to evidence | `not_assessable` | The control is `assessable: "no"` |
| 2 | Not evaluated: no in-scope host is tagged as cardholder data environment | `out_of_cde_scope` | PCI DSS rows that only apply to the cardholder data environment (CDE) when no in-scope host is tagged CDE |
| 3 | Gap observed | `gap_observed` | A current finding comes from a check mapped directly to the control, or its latest direct check result failed |
| 4 | Technical evidence only | `partial_evidence` | `assessable: "partial"` and at least one direct check passed |
| 5 | No gap observed in tested scope | `no_gap_observed` | `assessable: "scan"`, at least one direct check passed and none failed or errored |
| 6 | No finding recorded (coverage unknown) | `coverage_unknown` | Direct checks are mapped but nothing recorded whether they ran |
| 7 | Not assessed | `not_assessed` | Anything else (no direct mapping, or only errors, skips or not-applicable results) |

The codes appear in `report-model.json` (`gap_views`, schema `axoltek.gap-view/1`) and in the pack's
matrix JSON, so a script reads the same value in every language. The matrix CSV and HTML show the label in
the pack's language.

Rules that keep it honest (all covered by tests):

- **Only direct evidence sets a status.** Related checks found through the NIST CSF hub appear as
  *Possibly related (via NIST CSF hub)* and never change a row. PCI DSS turns this hub inheritance off.
- **No compliance percentage.** The only number is *Share of technically assessable controls tested*: rows
  with a technical result divided by rows marked `scan` or `partial`. It measures test coverage, not how
  secure or how ready you are.
- **"No finding" is not "no gap".** Without a recorded pass, a quiet control reads *coverage unknown*, not
  *no gap*.
- Findings that were retested and passed, closed as false positives or ruled out by a credentialed check
  do not count as gaps.
- Every gap view carries the label *Alignment indicator, not certification*, the framework's attribution
  line and its catalogue caveats. PCI DSS views also say that this is not a scan by a PCI SSC Approved
  Scanning Vendor and not a QSA assessment, ROC or SAQ.
- Report wording never claims a pass, an approval or a certificate; a lint test
  (`test_overclaim_lint.py`) checks the code, the translations, the data files and these docs in all
  10 languages.

The older domain-level table in the executive summary stays as a quick overview. Its labels are now
*Strong indicators*, *Some gaps* and *Significant gaps*, and it is an indicator for prioritising work, not a
per-control result.

### 4.1 Choosing frameworks

- **In the GUI (coming in the next GUI update):** you will be able to tick frameworks where you choose
  report deliverables; the choice will be saved in `scope.json`.
- **In `scope.json`:** `"reporting": {"frameworks": ["ISO-27001-2022", "PCI-DSS-4.0.1"]}`. An empty list
  means none.
- **On the command line:** `python -m axoltek.report.cli render <engagement> --frameworks ISO-27001-2022,SOC2-TSC`
  overrides the scope. An unknown key is an error.
- **Default:** if nothing is chosen, the organisation profile's frameworks are used, otherwise the report
  shows no gap view. The evidence pack falls back further, to ISO/IEC 27001, SOC 2, PCI DSS and NIST CSF,
  so an auditor always gets a matrix; pass `--frameworks` to the pack to choose yourself.
- **Cardholder data environment:** list CDE hosts or ranges in `"reporting": {"cde": {"hosts": [...],
  "cidrs": [...]}}`. A CDE host must also be in scope to count.
- **Regulator variant:** `reporting.jurisdictions` (`NZ`, `EU`, `MX`, `AU`, `US`) and `reporting.sectors`
  (`health`, `payment-cards`) choose which privacy and sector frameworks the regulator-facing report shows.

---

## 5. Auditor evidence pack v2

The pack (schema `axoltek.auditor-pack/2`) is a zip, optionally also written as a folder, built with
`python -m axoltek.report.cli auditor-pack <engagement>`. It is the same content an auditor
would otherwise ask you for piece by piece.

| Part | What it holds |
|---|---|
| `README.html` / `README.md` | What the pack is and is not, language notice |
| `00-pack-manifest.json` | Every file with its SHA-256, catalogue and check-map versions and hashes, feed snapshot dates, masking mode, the engagement's evidence-chain head and one pack hash |
| `00-pack-manifest.json.sig` | Optional Ed25519 signature of the manifest (`--sign --signing-key`) |
| `01-scope-and-authorization/` | Masked summary of the authorisation record and its SHA-256, scope summary, window, tiers, credentialed scope; the signed authorisation document only with `--include-authorization-doc` |
| `02-methodology` | Collectors and their versions, checks run, feeds with licence and snapshot date, AI use and translation statements |
| `03-limitations.md` | Controls outside technical scan, credential coverage, feed age, and the not-ASV / not-QSA / not-CPA statements |
| `04-control-evidence-matrix` (CSV, JSON, HTML) | One row per framework control: status, basis, checks, findings, highest severity, evidence file and its verification result. CSV and JSON keep codes for nature, testability and status (`nature`, `assessable`, `status`) and add their labels in the pack language (`nature_label`, `assessable_label`, `status_label`); the HTML shows the labels |
| `05-readiness/<framework>` (CSV, HTML) | Readiness sheet with blank columns for your organisation to fill in. *Nature* and *Testable by a technical scan* are shown in the pack language; the CSV also keeps both codes in *Nature (code)* and *Testable (code)* |
| `06-findings.csv`, `06-unmapped-findings.csv` | All findings, and the ones that map to no control |
| `07-evidence-verification.json` | Each evidence file re-hashed and the hash chain walked: VERIFIED, MISSING, TAMPERED or REJECTED |
| `08-chain-of-custody` | Who generated the pack and when, the hashes, and a blank hand-over log |
| `09-attributions-and-notices.md` | Framework and data-source attributions and the licence notice |
| `report-model.json` | The report's data, masked |
| `evidence/` | Only with `--include-evidence`: copies of verified evidence files, masked unless you chose full disclosure |

Things to know:

- **The readiness sheet is laid out like a Statement of Applicability but it is not one.** Applicability,
  justification and implementation status are blank on purpose: your organisation decides them.
- **Signature trust.** A valid signature only identifies the signer when the auditor checks it against a
  public key fingerprint you gave them separately. Without that it shows the pack was not changed, not who
  made it.
- **Masking.** In masked mode names, addresses and identities are replaced, and the raw evidence manifest
  is left out (a masked view and the chain-check result are included instead).
- **Safety.** Every path is confined to the engagement folder, CSV cells that could run as spreadsheet
  formulas are escaped, HTML pages run no scripts, and the zip is deterministic (sorted entries, fixed
  timestamps).
- **Languages.** `--lang` selects the language of the README, banners and headings. In this release these
  texts are still English in every language until the translation pass. Control IDs, attributions and the
  licence line always stay English, and the matrix keeps the English title column.
- Verification for auditors: `axoltek.report.auditor_pack.verify_pack(<zip>, public_key)`.

---

## 6. Framework notes

Each note says what Axoltek can show and what it cannot. "Maps to" always means *the check gives evidence
relevant to the control*, never that the control is met.

### 6.1 NIST Cybersecurity Framework 2.0 (hub)

All 106 subcategories. Every other catalogue points its controls at CSF subcategories (`hub_refs`), which
is how related evidence is suggested across frameworks. These links are Axoltek's judgement; NIST
publishes its own informative references, which we have not copied. NIST content is a US government work.

### 6.2 ISO/IEC 27001:2022 (all of Annex A)

- All 93 Annex A controls: organisational (`A.5.1` to `A.5.37`), people (`A.6.1` to `A.6.8`), physical
  (`A.7.1` to `A.7.14`) and technological (`A.8.1` to `A.8.34`).
- Clauses 4.1 to 10.2 (context, leadership, planning, support, operation, performance evaluation,
  improvement) appear as **pointers** with `assessable: "no"`: a scan cannot evidence a management system.
- Strongest technical evidence: vulnerability management, configuration, malware protection, logging,
  network security, cryptography in transit and secure authentication (mostly in `A.8`).
- Only 2022 numbering is used. Amendment 1:2024 changes clauses 4.1 and 4.2 only.
- An accredited certification body audits your ISMS, not Axoltek. The pack gives it technical evidence and
  a readiness sheet to start your own applicability review.

### 6.3 SOC 2 (all 61 Trust Services Criteria)

- 33 common criteria (`CC1.1` to `CC9.2`) plus availability (`A1.x`), confidentiality (`C1.x`), processing
  integrity (`PI1.x`) and privacy (`P1.x` to `P8.x`).
- Points of focus are not included; an auditor applies them.
- Technical evidence mainly supports logical access, boundary protection, vulnerability detection,
  monitoring and change of system components (`CC6`, `CC7`, `CC8`). Governance criteria (`CC1` to `CC5`)
  and most privacy criteria are outside technical scan.
- Axoltek is not a hosted service, so it is not itself in scope for a SOC 2 examination. Only a licensed
  CPA firm can issue a SOC 2 attestation, and only about a service organisation.

### 6.4 PCI DSS v4.0.1

- The 12 principal requirements, all 63 sub-requirements (for example `6.3`, `11.3`) and the defined
  requirements a technical scan can say something about (for example `6.3.3`, `8.3.6`, `11.3.1`).
- Readiness evidence is strongest for requirements 1, 2, 5, 6, 8, 10 and 11 (network controls, secure
  configuration, malware protection, vulnerabilities and patching, authentication, logging and testing).
  Requirement 9 (physical) is entirely outside technical scan, and most of requirement 12 is too.
- **Cardholder data environment.** 30 requirements apply only to the CDE. They are evaluated only on hosts
  you tag as CDE in `reporting.cde`; with no tagged host they show *Not evaluated*.
- PCI turns off hub inheritance: card-data scope is never inferred from other frameworks.
- **What this is not:**
  - not a scan by a PCI SSC Approved Scanning Vendor (ASV); external quarterly vulnerability scans for
    requirement 11.3.2 need an ASV;
  - not an assessment by a Qualified Security Assessor (QSA), and not a Report on Compliance (ROC) or a
    Self-Assessment Questionnaire (SAQ);
  - customised-approach requirements are not evaluated.
- Requirements that were future-dated in v4.0 became mandatory on 31 March 2025.
- 47 defined-requirement numbers are marked *(reference to be verified)* until a maintainer has checked them
  against a licensed copy of v4.0.1. Titles are Axoltek paraphrases.

### 6.5 NZ Privacy Act 2020 (New Zealand)

- Information privacy principles IPP 1 to IPP 13, IPP 3A, and three Part 6 duties for notifiable privacy
  breaches: assess the breach, notify the Privacy Commissioner, notify affected people.
- **IPP 3A** (telling people when you collect their information from someone else) was added by the
  Privacy Amendment Act 2025. Its commencement (reported as 1 May 2026) and final wording are marked to be
  verified. Part 6 IDs are deliberately section-free until the section numbers are confirmed.
- Only IPP 5 (storage and security), IPP 9 (not keeping information longer than needed) and IPP 12 (sending
  information overseas, for example to cloud AI) have any technical evidence, and only partial. All other
  principles need organisational evidence.
- The `NZPA-IPP-5` and `NZPA-IPP-10` entries in the NZISM catalogue are deprecated for one release in
  favour of this catalogue.
- How Axoltek itself helps with your privacy duties when you run assessments: collection limited to the
  signed scope (IPP 1), token-protected loopback GUI and full-disk encryption guidance (IPP 5), the
  retention gate and destruction record (IPP 9), masking in reports (IPP 11), cloud AI off by default
  (IPP 12). The breach procedure template is
  [`templates/nz_privacy_act_breach_procedure.md`](templates/nz_privacy_act_breach_procedure.md).

### 6.6 GDPR (EU 2016/679)

- 24 security-relevant articles and paragraphs, including Art. 5(1)(f), 5(2), 24, 25, 28, 29, 30,
  32(1)(a) to (d), 32(2), 32(4), 33, 34, 35, 37, 44 and 46. Selected articles only; this is not a full GDPR
  assessment.
- Art. 32(1)(d) (regularly testing security) is `partial`: one engagement is one test, and your regular
  process must be shown by your organisation.
- Software is never a controller or processor; the organisation running Axoltek is. Axoltek helps through
  masking by default, local processing, the DSAR erasure manager (`axoltek.compliance.dsar`) and templates:
  [Article 30 record](templates/gdpr_art30_record.md), [DPIA](templates/dpia_template.md),
  [consultant-client DPA](templates/consultant_client_dpa.md) and
  [breach notification](templates/gdpr_breach_notification.md). Optional cloud AI and alert channels are
  transfers the controller must assess under Chapter V.

### 6.7 Mexico: LFPDPPP (DOF 2025-03-20)

- Mexico's private-sector personal data law was **replaced** by a new law with the **same name**, published
  in the Diario Oficial de la Federación on 20 March 2025 and in force from 21 March 2025. Always cite it as
  *LFPDPPP (DOF 2025-03-20)*. Supervision moved from the INAI to the Secretaría Anticorrupción y Buen
  Gobierno.
- The catalogue has nine principle-level IDs: `MX-PRINCIPLES`, `MX-PRIVACY-NOTICE`, `MX-SEC-MEASURES`,
  `MX-BREACH-NOTICE`, `MX-CONFIDENTIALITY`, `MX-PROCESSOR`, `MX-TRANSFERS`, `MX-ARCO` and
  `MX-RETENTION-BLOCKING`.
- **Article numbers are not verified yet.** Every row shows *(reference to be verified)*. References to the
  2010 law are kept for orientation only and are labelled as repealed. Whether the 2011 regulations still
  apply, and the effect of a later reform published on 14 November 2025, are open questions for counsel.
- Only security measures and confidentiality have partial technical evidence. The public-sector general law
  (LGPDPPSO) is out of scope.

### 6.8 HIPAA Security Rule (45 CFR Part 164, Subpart C)

- Every standard and named implementation specification in 164.308, 164.310, 164.312, 164.314 and 164.316.
- Citations follow the rule as last amended in January 2013. HHS proposed changes in January 2025; check
  whether a final rule has changed numbering or the required / addressable split.
- Technical evidence supports your risk analysis (164.308(a)(1)(ii)(A)), access control, audit controls and
  transmission security. Most of the rule needs policies, contracts and records.
- Axoltek does not encrypt engagement data at rest itself; run it on a full-disk-encrypted machine, and keep
  cloud AI and alert channels off in PHI environments. See
  [`templates/hipaa_baa_note.md`](templates/hipaa_baa_note.md).

### 6.9 Other catalogues

- **NZISM (v3.9):** selected sections with their real NZISM section numbers. IDs used before this release
  with a different meaning (for example the old TLS and disk-encryption IDs) still resolve and are recorded
  in the catalogue's `id_migration` list. 13 sections are marked to be verified against the v3.9 table of
  contents. The NZISM is written for New Zealand government agencies; for others it is a reference baseline.
- **ASD Essential Eight:** checks that **indicate likely maturity gaps**. Not an ASD Essential Eight
  assessment and not a maturity level determination.
- **CIS Controls v8, NZ PSR, ISO/IEC 42001, NIST AI RMF, OWASP LLM Top 10, OWASP agentic threats, MITRE
  ATLAS, Google SAIF:** unchanged schema v1 catalogues with own-words titles; every control defaults to
  `partial`.

---

## 7. Templates

All in `docs/templates/`:

1. GDPR Article 30 record: [`gdpr_art30_record.md`](templates/gdpr_art30_record.md)
2. DPIA: [`dpia_template.md`](templates/dpia_template.md)
3. Consultant-client DPA: [`consultant_client_dpa.md`](templates/consultant_client_dpa.md)
4. GDPR breach notification: [`gdpr_breach_notification.md`](templates/gdpr_breach_notification.md)
5. HIPAA business associate guidance: [`hipaa_baa_note.md`](templates/hipaa_baa_note.md)
6. NZ Privacy Act breach procedure: [`nz_privacy_act_breach_procedure.md`](templates/nz_privacy_act_breach_procedure.md)
7. Australian notifiable data breach: [`au_ndb_breach_notification.md`](templates/au_ndb_breach_notification.md)
8. Authorisation for credentialed access (the signed letter behind the authorisation record):
   [`authorization-credentialed-access.md`](templates/authorization-credentialed-access.md)

---

## 8. Scope, authorised use and limitations

> [!IMPORTANT]
> **Axoltek assists assessment; it is not a certification and it does not make any organisation compliant.**
> Running Axoltek produces technical evidence, a gap view and recommendations. It does **not** confer NIST,
> ISO/IEC 27001, SOC 2, PCI DSS, HIPAA, GDPR, NZ Privacy Act, LFPDPPP, NZISM, Essential Eight or any other
> certification, attestation, audit opinion or legal determination. Formal certification requires an
> accredited auditor and your organisation's own control environment.
>
> This applies equally to the gap views, the domain-level alignment table and the evidence pack: they show
> what the technical checks observed in the tested scope, to help you prioritise and prepare.

**Authorised use only.** Axoltek is a dual-use security tool for systems you **own or are explicitly
authorised in writing to test**. Every engagement is bounded by a signed scope and tier policy, and
credentialed checks also need the authorisation record. You are responsible for holding proper
authorisation. Unauthorised scanning, credential use or access may be unlawful (for example the NZ Crimes
Act 1961 ss 249 to 252, the US Computer Fraud and Abuse Act, the UK Computer Misuse Act 1990). Do not point
this tool at infrastructure you do not control or lack permission to test.

**No warranty.** The software is provided "as is", without warranty or liability of any kind, to the fullest extent
permitted by law. See sections 7 (Disclaimer of Warranty) and 8 (Limitation of Liability) of the Apache License 2.0
([`LICENSE`](../LICENSE)) and the project status and known limitations in [`DISCLAIMER.md`](../DISCLAIMER.md).

**Third-party data.** Framework IDs belong to their publishers (attributions are in each catalogue and in
the pack). Vulnerability feed data keeps its own licence and terms; see
[`THIRD-PARTY-NOTICES.md`](../THIRD-PARTY-NOTICES.md).

**Device firmware is not part of this release.** The Axoltek handheld device firmware is proprietary, is
**not in this repository**, is unpublished and is not licensed under the Apache License 2.0. Nothing in this
document applies to the device.

**Data handling.** For what data the tool reads, caches and destroys, how credentialed inventory is treated
as personal information, and how to run a data subject access request erasure, see
[`DATA-HANDLING.md`](DATA-HANDLING.md).
