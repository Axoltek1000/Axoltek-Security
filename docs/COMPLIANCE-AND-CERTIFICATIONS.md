<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Compliance, certifications and security seals: the honest position

> **Short version.** Axoltek is a free, locally run security assessment tool. It is **not**
> certified, accredited or approved under ISO/IEC 27001, SOC 2, HIPAA, PCI DSS, NZISM, Essential
> Eight, FedRAMP, Common Criteria, FIPS 140-3, Cyber Essentials or any other scheme, and most of
> those schemes **cannot** certify a piece of software like this at all. What Axoltek does is
> help **your organisation** collect evidence and find gaps on the way to your own
> certification or audit. Not legal advice; see [`LEGAL.md`](LEGAL.md).

---

## 1. Can this tool be "certified"? Scheme by scheme

| Scheme | What it certifies, and who grants it | Status for Axoltek | What Axoltek can do for you |
|---|---|---|---|
| **ISO/IEC 27001** | An **organisation's** information security management system (ISMS), audited by a certification body accredited by a national accreditation body (in NZ/AU: JAS-ANZ). Products are never ISO 27001 certified. | Not applicable to the software. The project has no ISMS certificate. | Technical evidence and gap findings mapped to Annex A control IDs; auditor pack. |
| **SOC 2** | An **attestation report** by a licensed CPA firm on a **service organisation's** controls (AICPA Trust Services Criteria). | Not applicable: Axoltek is not a hosted service. No SOC 2 report exists. A hosted commercial offering would need its own audit. | Evidence for your own CC-series controls (risk assessment, monitoring, vulnerability management). |
| **HIPAA** | There is **no** official HIPAA certification for software or companies. Covered entities and business associates must comply. | Not certified (no such thing exists). Axoltek is not a Business Associate because the project never receives PHI. | Supports your Security Rule risk analysis (45 CFR 164.308(a)(1)); see [`templates/hipaa_baa_note.md`](templates/hipaa_baa_note.md). |
| **PCI DSS v4.0.1** | Applies to **entities** that store, process or transmit card data. Compliance is validated by a Qualified Security Assessor (QSA, Report on Compliance) or by a Self-Assessment Questionnaire (SAQ); external quarterly scans for requirement 11.3.2 must be done by a PCI SSC **Approved Scanning Vendor (ASV)**. Software can be listed under the PCI Secure Software Framework only if it handles payments. | Not applicable; no listing. Axoltek is **not** an ASV, not a QSA, and its output is not a ROC, SAQ or Attestation of Compliance. | A PCI DSS v4.0.1 gap view and readiness sheet: evidence for requirements such as secure configuration, vulnerability management, authentication, logging and internal testing. Cardholder-data-environment rows are only evaluated on hosts you tag as CDE. |
| **NZISM / NZ PSR** | Agencies apply the NZISM. GCSB/NCSC evaluates some products for government use. | No evaluation held. | Findings mapped to NZISM and PSR IDs. |
| **ASD Essential Eight** | Maturity assessed against ASD's Essential Eight Assessment Process Guide, with evidence, usually by an assessor. | Not an ASD assessment tool. | Indicates likely maturity gaps. Not a maturity determination. |
| **Cyber Essentials (UK)** | Certifies an **organisation** through IASME. | Not applicable. | Checks that relate to its five control themes. |
| **FedRAMP / IRAP / StateRAMP** | Authorise **cloud services** for government use. | Not applicable (not a cloud service). | None. |
| **CMMC** | Certifies U.S. defence suppliers. | Not applicable. | Evidence for NIST SP 800-171 practices. |
| **Common Criteria (ISO/IEC 15408)** | Product evaluation by an accredited lab under a national scheme. | Not evaluated. Would need a sponsor, a lab and a Protection Profile. | None. |
| **FIPS 140-3 (CMVP)** | Validates **cryptographic modules**. | Axoltek has no validated module. It uses the Python `cryptography` library (OpenSSL). Only OpenSSL builds with an active CMVP certificate, run in FIPS mode, are validated. | None. |
| **CSA STAR** | Cloud service providers. | Not applicable. | None. |
| **GDPR / NZ Privacy Act 2020** | No product certification is required. GDPR Article 42 certification schemes certify **processing operations**. | Not certified. | Templates (Article 30 record, DPIA, DPA, breach procedures) and privacy-by-default settings. Gap views list each principle; most are marked "outside technical scan" because a scan cannot show a privacy duty is met. |
| **Mexico: LFPDPPP (DOF 2025-03-20)** | No product certification exists. The 2025 law replaced the 2010 law of the same name; the organisation that handles the personal data (the *responsable*) must comply. Supervision moved from the INAI to the Secretaría Anticorrupción y Buen Gobierno. | Not certified (no such scheme for software). | A principle-level readiness view (nine duties). Article numbers are not yet verified against the official text and are shown as *(reference to be verified)*; ask Mexican counsel. |

**Rule for the whole project:** never say Axoltek, a report or a user is "compliant",
"certified" or "approved" because of Axoltek. Use "aligned with", "maps to", "evidence for",
"readiness".

---

## 2. What the project does today (secure development)

Measured against NIST SP 800-218 **Secure Software Development Framework (SSDF)** practices,
in plain terms. "Achieved" means it exists in the repository now; it does **not** mean any
third party has checked it.

| Practice | Status | Evidence |
|---|---|---|
| Automated tests on every push (Windows, Linux, macOS; Python 3.11 and 3.12) | Achieved | `.github/workflows/ci.yml`, `tools/tests/Invoke-TestPipeline.ps1` |
| Least-privilege CI token (`contents: read`) | Achieved | `ci.yml` |
| Python runtime dependencies pinned with hashes | Achieved | `tools/axoltek/requirements.txt` |
| Pre-publication leak and secret scan | Achieved | `tools/Export-PublicRelease.ps1 -AuditOnly` |
| Coordinated vulnerability disclosure policy with targets and safe harbour | Achieved | [`../SECURITY.md`](../SECURITY.md), [`security.txt`](security.txt) |
| GitHub Actions pinned by commit SHA, plus Dependabot | Achieved | `.github/workflows/ci.yml`, `.github/dependabot.yml` |
| Licence and attribution inventory; SPDX headers; REUSE-compliant release export | Achieved (REUSE lint not yet in CI) | `LICENSE`, `NOTICE`, `THIRD-PARTY-NOTICES.md` |
| Threat modelling for network-facing components | Partly (alert service) | `THREAT-MODEL-alert-service.md` |
| Safety gates: scope, tiers, approvals, kill switch, untrusted-data rule | Achieved | `SECURITY.md`, `scopes/`, `tools/runner/` |
| Signed policy files (Ed25519) for Tier-2 policy | Achieved for the policy file; enforcement on every scan path to be re-verified | `tools/axoltek/trust/` |
| Contributor provenance (CLA + DCO sign-off) | Achieved (process); bot not yet enabled | `CONTRIBUTING.md`, `CLA.md` |

## 3. Roadmap (not achieved yet)

| Item | Why it matters | Status |
|---|---|---|
| OpenSSF Scorecard workflow | Public supply-chain score | Roadmap |
| OpenSSF Best Practices badge (self-assessment) | Community trust signal | Roadmap |
| CycloneDX or SPDX SBOM attached to each release | Lets users see every component | Roadmap |
| Build provenance (`actions/attest-build-provenance`, SLSA Build L2-style) | Proves where release files were built | Roadmap |
| Signed release archives and installers (Sigstore / GitHub attestations; Authenticode for Windows) | Users can verify downloads | Roadmap |
| CodeQL and dependency review in CI | Finds bugs and vulnerable dependencies | Roadmap |
| `reuse lint` in CI and in the export script | Keeps licence headers complete | Roadmap |
| OWASP ASVS Level 2 self-assessment of the local GUI and alert service | Web security baseline | Roadmap |
| OWASP SAMM self-assessment | Maturity of the development process | Roadmap |
| Independent penetration test | Third-party assurance | Needs a third party |

## 4. What only a third party can provide

- A penetration test or code audit by an independent firm.
- Common Criteria or FIPS 140-3 evaluation (accredited lab, long and costly).
- SOC 2 report for any hosted commercial service (CPA firm).
- ISO 27001 certificate for the organisation behind a commercial offering (accredited
  certification body).

## 5. How Axoltek helps your organisation prepare

Control catalogues in `data/controls/` (official IDs plus short titles in Axoltek's own words; never the
standard's text). Gap views and readiness sheets are available for every row except the last (AI references):

| Catalogue | Coverage |
|---|---|
| ISO/IEC 27001:2022 | All 93 Annex A controls, plus pointers to clauses 4 to 10 |
| SOC 2 Trust Services Criteria | All 61 criteria (common criteria, availability, confidentiality, processing integrity, privacy) |
| PCI DSS v4.0.1 | 12 principal requirements, all 63 sub-requirements and the defined requirements a scan can say something about (122 entries) |
| NIST Cybersecurity Framework 2.0 | All 106 subcategories; the hub other catalogues link to |
| NZ Privacy Act 2020 | IPP 1 to 13, IPP 3A and the Part 6 privacy-breach duties |
| GDPR | 24 selected security-relevant articles and paragraphs |
| Mexico LFPDPPP (DOF 2025-03-20) | Nine principle-level duties (references to be verified) |
| NZISM v3.9 | Selected sections relevant to a technical assessment |
| HIPAA Security Rule | Every standard and named implementation specification |
| ASD Essential Eight | The eight strategies (indicates likely maturity gaps only) |
| CIS Controls v8, NZ PSR | Control-level IDs |
| ISO/IEC 42001, NIST AI RMF, OWASP LLM Top 10, OWASP agentic threats, MITRE ATLAS, Google SAIF | AI governance and AI security references (no gap view) |

- Each gap view shows a plain status per control (for example *Gap observed* or *Outside technical scan -
  organisation to evidence*) and never a compliance percentage.
- The auditor evidence pack bundles the control evidence matrix, readiness sheets, findings, methodology,
  limitations and hash-verified (tamper-evident) evidence. A readiness sheet looks like a Statement of
  Applicability but is not one: your organisation fills in applicability and status.
- Templates: GDPR Article 30 record, DPIA, consultant-client DPA, HIPAA guidance, NZ and Australian breach
  procedures, authorisation for credentialed access, AI-governance admin pack.
- Reports that state "alignment indicator, not a certification or attestation".

See [`COMPLIANCE.md`](COMPLIANCE.md) for how the catalogues, gap views and evidence pack work, framework by
framework.

## 6. EU Cyber Resilience Act (CRA)

The CRA (Regulation (EU) 2024/2847) applies to "products with digital elements" made available
on the EU market in the course of a **commercial activity**. Free and open-source software
developed and supplied outside a commercial activity is excluded, and organisations that
support open source on a sustained basis may be "open-source software stewards" with lighter
duties.

- The **community edition** is free and open-source software under the Apache License 2.0
  (`Apache-2.0`). The project does not sell it, and it is a pre-release that has not been used
  commercially (see [`../DISCLAIMER.md`](../DISCLAIMER.md)).
- Apache-2.0 lets **anyone** build a commercial offering on Axoltek. Whoever does so (a paid product,
  paid support tied to the product, a hosted service) may become a CRA **manufacturer** for what they
  supply. Duties would then include: secure-by-design requirements, an SBOM, a vulnerability-handling
  process, reporting actively exploited vulnerabilities and severe incidents through ENISA's single
  reporting platform from **11 September 2026**, and CE marking and full obligations from
  **11 December 2027**.
- If the Axoltek project itself later offers paid support or other paid services, whether that
  makes it a manufacturer or an open-source software steward depends on how they are offered; get
  legal advice before anyone offers Axoltek commercially in the EU.

## 7. AI regulation

- **EU AI Act** (Regulation (EU) 2024/1689) Article 50 transparency duties apply from
  2 August 2026. Reports label AI-written and machine-translated text (see [`LEGAL.md`](LEGAL.md)
  section 5).
- The model "rule sets" in the platform are **project-defined filters**, not government or EU
  approvals.
