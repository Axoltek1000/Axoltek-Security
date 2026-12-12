---
name: risk-scoring
description: >-
  Use to score every security finding consistently onto a Critical / High /
  Medium / Low scale and to record it in a common finding schema. Combines
  versioned CVSS vectors, KEV / EPSS exploitation data and an SSVC-style
  decision with business context (exposure, data
  sensitivity, exploitability, compensating controls) so ratings are comparable
  across the whole engagement. Load before writing findings and before the final
  report.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Risk Scoring

Consistency is the whole point: the same weakness must get the same rating no
matter which workstream or which session found it. Score every finding the same
way, and record it in the same schema, so the final report ranks a single,
comparable list.

## How to rate: technical severity × business context

**1. Technical severity (start with CVSS).** Score the vulnerability with **one**
CVSS version per engagement and record which one. Use CVSS v3.1 by default (most
vendor advisories and NVD data still publish it); use v4.0 only if the whole
engagement uses v4.0. Never mix versions in one register, because the same vector
gives different numbers. Rules:

- Record the **vector string** and `cvss_version`; the score is computed from the
  vector with the official FIRST calculator (or code that reproduces it), never typed
  in by hand or guessed from a severity word.
- Where a vendor or NVD vector exists for the CVE, use it and cite the source.
  Otherwise write your own vector and explain any metric you are unsure of.
- If you cannot build a vector (e.g. a configuration or process gap), write
  `cvss: n/a (not scored)` and `cvss_version: n/a`, and rate the finding with the
  definitions in step 3. Do not default to 5.0.

The base score gives a defensible starting band:

| CVSS base | Starting band |
|---|---|
| 9.0–10.0 | Critical |
| 7.0–8.9 | High |
| 4.0–6.9 | Medium |
| 0.1–3.9 | Low |

**2. Adjust for business context** (move up or down one band, justify in the
finding):

- **Exposure** — internet-facing or reachable by any staff member → up; isolated
  in a segmented management VLAN reachable by few → down.
- **Data / function sensitivity** — touches personal data, financial systems,
  authoritative land/records data, or a system of national significance → up.
- **Exploitability now** — public exploit exists, no auth required, it is in the
  CISA Known Exploited Vulnerabilities catalogue (KEV), or its EPSS probability is
  high → up. Record the KEV status, EPSS score/percentile and the date of the
  snapshot (see `threat-intel-and-vuln-prioritisation`); threat intel goes stale.
- **Compensating controls** — genuinely mitigated by segmentation, MFA, WAF,
  Zscaler zero-trust brokering, EDR, monitoring that would catch it → down (state
  the control and how you verified it actually applies).
- **Attack-path chaining** — a Medium that is the pivot in a Critical attack path
  is reported at the path's severity, cross-referenced.

**3. Sanity check against definitions:**

- **Critical** — trivially exploitable, high impact, likely to lead to domain/
  tenant/data compromise; fix now (emergency change).
- **High** — serious, exploitable with modest effort or conditions; fix in days.
- **Medium** — real weakness, needs a chain or conditions; fix in weeks.
- **Low** — minor / defence-in-depth / hardening; fix opportunistically.
- **Info** — no direct risk; noted for awareness.

**4. Decide the response with SSVC-style logic** (for CVE-based findings): combine
exploitation status (active / PoC / none), exposure and mission impact into an
`ssvc_decision` of **Act**, **Attend**, **Track\*** or **Track** (write `not assessed`
when you have not made one). The decision drives the remediation timeline; the
severity band drives the ranking. Older findings that use the key `ssvc` are still
read by `build-report.ps1` (legacy alias); write `ssvc_decision` in new findings.

Any final severity that differs from the CVSS starting band needs a written
rationale naming the business-context factor that moved it. Put it in
`severity_rationale` (one line), which the report renders next to the risk context.

## Finding schema (one file per finding in `engagement/findings/`)

This is the same contract as `tools/templates/finding.template.md`, which
`tools/ConvertTo-Findings.ps1` writes and `tools/build-report.ps1` renders. Use these
key names exactly; a key the report does not know is not rendered. Each value stays
on one line.

```
id:            F-0001
title:         (short, specific — "Domain admins reused for service accounts")
severity:      Critical | High | Medium | Low | Info
severity_rationale: one line on why this severity (CVSS base, exposure, KEV/EPSS, SSVC decision, compensating controls)
cvss:          score + vector with version prefix (e.g. 8.8  (CVSS:3.1/AV:N/...) or 9.3  (CVSS:4.0/AV:N/...)), or "n/a (not scored)" — never guess a score from severity
cvss_version:  3.1 | 4.0 | n/a   (one version for the whole engagement)
cve:           CVE IDs, comma-separated (e.g. CVE-2024-3400), or "n/a (no CVE)"
workstream:    network | identity | cloud | wifi | exposure | patch | appsec | detection | host | database | ai | crypto | validation
assets:        (hosts / accounts / tenants affected — masked as needed)
status:        candidate | validated | confirmed | false-positive | risk-accepted | informational
check_id:      stable check identifier (with asset_key, the de-duplication and retest key)
asset_key:     the one asset this finding is about
kev:           yes | no + KEV catalog snapshot date (e.g. "yes (CISA KEV, added 2026-05-01; snapshot 2026-10-30)", "no (snapshot 2026-10-30)"), "not checked", or "n/a (no CVE)"
epss:          probability / percentile + snapshot date and source (e.g. "0.42 / 97th pct (FIRST.org, 2026-10-30)"), or "not checked"
ssvc_decision: Act | Attend | Track* | Track | not assessed   (the legacy key "ssvc" is still read by build-report)
description:   what it is
evidence:      pointer to engagement/evidence/… (sanitized, secrets masked)
attack_path:   how it could be abused, and what it chains with
mitre_attack:  ATT&CK technique IDs
business_impact: what it means for the agency in plain language
remediation:   concrete fix, owner-ready
detection_engineering: telemetry / detection to spot exploitation while fixing
verification_steps: safe, read-only check that confirms the fix
owner:         Platform | Network | Identity | Cloud | Endpoint | AppSec | SOC
effort:        Low | Medium | High
framework_refs: NZISM / PSR / CIS v8 / Essential Eight / NIST CSF (see maturity-benchmark)
confidence:    confirmed (credentialed) | likely (credentialed version) | potential   (CVE, end-of-life and hardening findings)
match_source:  nvd-banner | msrc | osv:<Ecosystem> | nvd-credentialed | endoflife.date | hardening-rules | winrm-patch
related_cves:  other CVE IDs fixed by the same update, comma-separated (the primary stays in cve)
installed_version: version found on the host, or n/a
fixed_version: version or KB that fixes it, "none (no vendor fix yet)", or n/a
kb:            KB number (Windows), or n/a
```

### Confirmed vs potential (credentialed checks)

How sure we are that a weakness exists is separate from how bad it is. Keep both:

- **potential**: matched from a version banner seen over the network (`nvd-banner`).
  Backports and vendor patches often fool banners, so treat it as "possible".
- **likely (credentialed version)**: the exact installed version was read with a
  login, but the advisory data could not say for certain.
- **confirmed (credentialed)**: an authoritative source (Microsoft update data,
  the distribution's package advisories via OSV, endoflife.date, or a hardening
  rule) and the installed version agree.

Credentialed collection (WinRM or SSH with a login) is **Tier 2**. It needs the
signed authorisation, an SSH host key approved in the GUI before first contact, and
a login the user enters only in the GUI or in environment variables on their own
computer (Linux uses SSH keys, never passwords). Never ask the user for a password,
key or token in chat.

When a credentialed check confirms a potential finding, the report merges them into
one finding. When authoritative data shows the fix is already installed, the
potential finding is ruled out and listed separately with its source and data date.
Do not raise severity because a finding became confirmed, and do not lower it because
it is only potential: confidence changes the wording and the urgency of retesting,
not the CVSS vector.

A missing package fix with **no vendor fix yet** is still a finding (rate it by its
worst CVE; the remediation is mitigation and monitoring).

### Feed freshness

KEV, EPSS, Microsoft update data, OSV advisories and endoflife.date are snapshots.
Always write the snapshot date into `kev` and `epss`, and say how old the data was
when the report was built. A KEV status from data older than a few days can be
wrong: refresh the data before you rely on "no (not in KEV)".

## Rules

- Keep the status honest. **candidate** = raw tool signal or heuristic awaiting
  analyst validation; **validated** = a deterministic read-only observation;
  **confirmed** = an analyst has confirmed it and described the exploit/observation
  path. Automation writes only `candidate` or `validated`; only an analyst writes
  `confirmed`. Never promote a finding to raise its severity. Automated scanner
  hits, heuristics, and anything the evidence marks "unconfirmed" start as
  `candidate`. Synthetic / demo data (`synthetic: true`) is never a finding in a
  real report.
- Every Critical/High needs evidence and a concrete, owner-ready remediation — a
  finding the team cannot act on is only half a finding.
- De-duplicate: the same root cause across 40 hosts is one finding with an
  affected-count, not 40 findings. Keep every affected asset listed (or counted with
  a pointer to the full list) so de-duplication never hides a host from remediation.

## Run it with Axoltek

- **GUI:** scoring happens automatically during a run (`gui.btn_run`, "Run Security
  Assessment"; help id `run.controls`). Keep the vulnerability data fresh in the
  section `wiz.cw_vuln_title` "Vulnerability data on this computer" (help id
  `vulndata`). Credentialed results appear under `wiz.cw_res_title` "Credentialed
  results" (help id `cred.results`). Read the scored list in the card
  `gui.card_deliverables` (help id `deliverables`).
- **CLI** (PowerShell, from the repository root, after `$env:PYTHONPATH = 'tools'`):

  ```powershell
  # Rebuild the facts model (adds KEV, EPSS and SSVC to each finding) without rendering HTML
  python -m axoltek.report.cli model ./engagement
  # Compute a CVSS v3.1 score from a vector instead of typing it in
  python -c "from axoltek.report.cvss import calculate_cvss31; print(calculate_cvss31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'))"
  # Record an analyst decision (risk accepted or false positive needs a name)
  python -m axoltek.lifecycle.store set-state ./engagement <fingerprint> risk_accepted --by "<name>" --note "<why>"
  python -m axoltek.lifecycle.store metrics ./engagement
  ```

  The CVSS helper prints `(base score, severity, impact, exploitability)`, for
  example `(9.8, 'Critical', 5.87, 3.89)`.
- **Where the results land:** finding files in `findings/` (one per finding),
  enriched facts in `report/report-model.json` (`in_cisa_kev`, `epss_score`,
  `epss_percentile`, `confidence_badge`, `disproved_findings`), and analyst states,
  SLA due dates and time-to-fix in `lifecycle/triage.json`.
- **Tier:** scoring itself needs none (it only reads files). The credentialed
  evidence behind a *confirmed* finding was collected at Tier 2.
- **Check the result:** every Critical/High in `report/report-model.json` has
  evidence and a remediation; `kev` and `epss` carry a snapshot date; no finding with
  `confidence: potential` is described as confirmed; `lifecycle.store metrics`
  shows the overdue count you expect.

**Language.** If the user writes in another language, reply in that language. If `i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names and skill names stay in English.
