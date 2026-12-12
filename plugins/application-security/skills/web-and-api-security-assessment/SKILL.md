---
name: web-and-api-security-assessment
description: >-
  Use to plan and run an authorized security assessment of the agency's own web
  applications and APIs — unauthenticated and authenticated DAST against the
  OWASP Top 10 and OWASP API Security Top 10, TLS posture, and business-logic
  testing, following OWASP WSTG methodology. Covers test design, non-destructive
  proof, triage, and remediation. Requires scope-and-authorization; obeys
  safety-ruleset.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Web and API Security Assessment

Web apps and APIs are the agency's most exposed attack surface, and for a data
and geospatial organisation the APIs *are* the product — bulk data endpoints,
map/tile services, and integration feeds carry more risk than any single UI.
This skill tests owned applications and services for the classes attackers
actually use, then hands each gap to remediation. It is authorized, internal
testing, not opportunistic hacking.

**Preconditions:** scope passed, in-scope apps/APIs and their environments (prefer
test/staging that mirrors prod) listed in `engagement/scope.md`, and you are
operating under `safety-ruleset`. Passive review, spidering, TLS inspection, and
safe-mode DAST are Tier 1. Active fuzzing/injection against live apps is Tier 2
(human approval) — prefer non-destructive, read-only proof; never submit
destructive payloads and never exfiltrate data. DoS and destructive actions are
Prohibited at every tier.

## Design the assessment

1. **Map first.** Follow OWASP WSTG: enumerate endpoints, methods, parameters,
   auth flows, and roles. For APIs, pull the OpenAPI/Swagger spec and GraphQL
   schema; untested endpoints are the ones that get breached.
2. **Test both authenticated and unauthenticated.** Run unauth to see what an
   anonymous attacker reaches, then authenticated with least-privilege test
   accounts across roles to expose access-control flaws (a low-priv user reaching
   high-priv data).
3. **Cover the Top 10s.** OWASP Top 10 — injection, broken access control,
   security misconfiguration, SSRF, crypto failures. OWASP API Security Top 10 —
   especially BOLA/broken object-level authorization (swap an object ID, confirm
   another tenant's record is returned), broken authentication, and broken
   object-property-level authorization.
4. **Check TLS and business logic.** Validate TLS versions, ciphers, cert chain,
   and HSTS. Then test logic flaws tooling misses: workflow bypass, mass
   assignment, rate-limit and quota abuse on data-export endpoints.

## Tooling (team-run, illustrative)

OWASP ZAP (spider + safe-mode active scan), Nikto (server misconfig), nuclei
(templated checks), and testssl.sh (TLS posture). Burp Suite is commercial —
note licensing before relying on it. Record tool + version + ruleset/template
date for the report. Tune out noise; scanner output is a lead list, not findings.

## Record findings

Write each into `engagement/findings/` in the `risk-scoring` schema: what, where
(masked endpoint/host), evidence (request/response excerpt with any sensitive
data masked, plus your validation note), business impact, remediation (specific
control — parameterised queries, object-level authz check, header/config change),
and framework refs — OWASP Top 10 and API Security Top 10 IDs, OWASP WSTG test
IDs, CIS Controls v8 (16 Application Software Security), NZISM, NIST CSF 2.0.
De-duplicate by root cause; mark unverified hits as `candidate` (plausible) until confirmed.

## Guardrails

- Active injection/fuzzing is Tier 2 — pause for approval, prefer test/staging,
  and prove read-only (retrieve one record, don't alter or dump the table).
- Never submit destructive payloads (DROP, mass DELETE, stored-XSS to real
  users) and never exfiltrate data to demonstrate a finding (Prohibited).
- Watch for degradation; back off if an app struggles. Log every test session in
  `activity-log.md`.
- Draw scope from `asset-discovery`, coordinate infra issues with
  `vulnerability-scanning`, score via `risk-scoring`, report to
  `engagement-orchestrator`, and install tools via `tool-installer`.

## Run it with Axoltek

**Tier:** The built-in web check is a nuclei exposure scan of every in-scope host that
answers on a web or TLS port. By default it is Tier 1 and runs automatically, with the
guard always removing the `dos`, `intrusive`, `fuzz` and `brute` template tags and
refusing templates that send exploit payloads. The runner can instead queue it as Tier 2
(`-NucleiTier 2` on `tools/runner/run-engagement.ps1`), one `T2-NUCLEI-<host>` task per
host that runs only after a person approves it. `T2-APPSEC-SCAN-01` is a Tier 2 summary
task: it counts what nuclei found. It does not run ZAP, Nikto or any authenticated
testing. Authenticated DAST, business-logic tests and BOLA/IDOR checks are
**methodology only**; Axoltek has no built-in automation for them.

**GUI path:** fill in the card "01 · Scope & Engagement" (`gui.card_scope`, help id
`scope`), then press "Run Security Assessment" (`gui.btn_run`, help id `run.controls`).
The Tier 1 web scan runs as part of the normal assessment. For the Tier 2 summary task:
In the card "02 · Execution Tier & Governance" (label key `gui.card_tier`, help id `tier`) choose "Controlled Active Validation" (`gui.tier2_desc`), then under "Tier-2 tasks you approve (none are approved by default)" (`gui.legend_t2`, help id `tier.tasks`) tick `T2-APPSEC-SCAN-01`. Press "Run Security Assessment" (`gui.btn_run`, help id `run.controls`).

**CLI:** `tools/easy-run.ps1` runs the same assessment. For Tier 2 add
`-Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-APPSEC-SCAN-01"`.
TLS posture can be checked through the guard (Tier 1):
`tools/runner/Invoke-SafeScan.ps1 -Tool testssl.sh -Target <in-scope host> -EngagementDir <engagement> -ScopePath <engagement>/scope.json`.
Adding `--phone-out` raises it to Tier 2 (it contacts third-party CRL/OCSP servers). `-ToolArgs --phone-out` needs `-Tier 2 -TaskId <task id>` and an approval for that task in `<engagement>/approvals.json`. Without them the guard refuses the run. Public (internet-facing) targets need an ownership record first
(`tools/Test-Ownership.ps1`).

**Where results land:** nuclei output in `evidence/nuclei_<host>.jsonl`; testssl.sh JSON
in `evidence/defensive/testssl.sh/`; Tier 2 results in
`assets/tier23-validation-results.json`; findings in `findings/`; the report in
`report/posture-report.html`. Rebuild findings and the report after adding evidence: `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>` then `tools/build-report.ps1 -EngagementDir <engagement>`.

**About guard-run tool results (known gap).** The guard saves each tool's JSON under `evidence/defensive/<tool>/`, but `tools/ConvertTo-Findings.ps1` currently reads tool JSON only from the top of `evidence/`, and only when the file name contains the tool name (for example `evidence/gitleaks-repo.json`, `evidence/trivy-image.json`, `evidence/osv-scanner.json`, `evidence/testssl-host.json`). Until that is fixed, copy the file up one level, keep the tool name in its name, and then rebuild the findings and report. Tell the user you did this; do not hide it. Copy, do not move. The original under `evidence/defensive/<tool>/` stays the manifested evidence. Note the copy, with its SHA-256 (`Get-FileHash`), in `activity-log.md`.

**How to check:** each web finding in the report names its nuclei template or testssl
check. Scanner hits start as `candidate`; confirm each one by hand (one read-only request)
before you call it confirmed. If no host exposed a web port, the report says the web scan
did not run. That means "not assessed", not "secure". Say so to the user.
A `CONTROL_VERIFIED` result for `T2-APPSEC-SCAN-01` only means no nuclei lines were
found in any `evidence/nuclei_*.jsonl`. It shows the same result when nuclei never ran,
and it counts every host's file, not just the target. Before you call a host verified,
check that `evidence/nuclei_<host>.jsonl` exists for it. If it does not, report the host
as not assessed.

To map findings to ISO 27001, SOC 2, PCI DSS or a privacy law, use "Frameworks in the report" (`wiz.fw_title`, help id `frameworks`) in the card "04 · Deliverables & Executive Hub" (`gui.card_deliverables`, help id `deliverables`). For an auditor, build the "Auditor evidence pack" (`wiz.pack_title`, help id `auditorpack`) or run `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` from the `tools` folder. The mapping is guidance; never describe it as certification or compliance.

**Language.** If the user writes in another language, reply in that language. If `i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names and skill names stay in English.
