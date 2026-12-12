---
name: software-supply-chain-review
description: >-
  Use to assess third-party and dependency risk in the agency's own software via
  SBOMs — generating a CycloneDX/SPDX inventory, matching known-vulnerable
  components, tracing transitive dependencies, flagging abandoned packages, and
  reviewing build/pipeline integrity against SLSA. Read-only analysis. Requires
  scope-and-authorization; obeys safety-ruleset.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Software Supply Chain Review

Most code the agency runs was written by someone else. Log4Shell showed how one
buried transitive dependency becomes systemic risk across every service that
pulls it in. This skill inventories what the agency's applications actually
depend on, matches those components against known vulnerabilities, and reviews
how software is built — so a compromised or unpatched dependency is found before
it is exploited. It is read-only analysis.

**Preconditions:** scope passed, in-scope repos/artefacts/build systems listed in
`engagement/scope.md`, and you are operating under `safety-ruleset`. Generating
SBOMs, matching CVEs, and reviewing pipeline configuration are all read-only and
Tier 1. There is no intrusive step here; anything that would modify a build or
exploit a component is out of scope for this skill (Tier 2/3 elsewhere).

## Build the inventory

1. **Generate an SBOM.** Produce a CycloneDX or SPDX bill of materials per
   application/image so you have a complete component list — direct and
   transitive — with versions and licences. You cannot assess what you have not
   inventoried.
2. **Match known vulnerabilities.** Cross-reference the SBOM against vulnerability
   databases to surface components with published CVEs. Prioritise by CISA KEV,
   reachability, and exposure — not raw CVSS.
3. **Trace transitive depth.** The riskiest dependency is usually one the
   developers never chose directly. Map the dependency tree so a Log4j-class
   component pulled in three levels down is visible and attributable.
4. **Flag unhealthy components.** Outdated, unmaintained, abandoned, or
   single-maintainer packages, and typosquat-adjacent names, are supply-chain
   risk even without a current CVE.

## Review build and pipeline integrity

At a review level, assess provenance against SLSA: is there a verifiable build
process, are artefacts produced by a trusted, tamper-resistant pipeline, are
dependencies pinned and integrity-checked, and can each artefact be traced to its
source? Note the current SLSA level and the gap to the next.

## Tooling (team-run, illustrative)

Syft (generate CycloneDX/SPDX SBOMs), Grype and OWASP Dependency-Check (match
known-vulnerable components), Trivy (SBOM + vuln + config), and OWASP
Dependency-Track (continuous SBOM monitoring). Record tool + version + advisory
feed date. All read-only.

## Record findings

Write each into `engagement/findings/` in the `risk-scoring` schema: what
(component + version), where (which app/image/service, direct or transitive),
evidence (CVE ID and SBOM path, or maintenance status), business impact,
remediation (upgrade to fixed version, replace abandoned package, pin and verify),
and framework refs — SLSA build levels, NTIA/EO 14028 SBOM minimum-elements
guidance, CIS Controls v8 (16 Application Software Security, 2 Software Asset
Inventory), NZISM, NIST CSF 2.0. De-duplicate by root cause; one vulnerable
component across 12 services is one finding with an affected-count.

## Guardrails

- Read-only analysis only — inventory and assess, never modify a build or upgrade
  in place to "prove" a fix.
- SBOMs list components; treat any embedded secrets found as a `secrets-and-
  exposure-scanning` matter and mask them.
- Log artefacts analysed in `activity-log.md`. Draw scope from `asset-discovery`,
  coordinate image/runtime issues with `container-and-kubernetes-security`, score
  via `risk-scoring`, report to `engagement-orchestrator`, install tools via
  `tool-installer`.

## Run it with Axoltek

**Tier:** Tier 1. OSV-Scanner and Trivy run through the guard against local, in-scope
folders and images; nothing is sent to a build system. SBOM generation with Syft,
Grype matching and Dependency-Track are **methodology only**: Axoltek lists them in the
"Security Tools" card but does not run or parse them. SLSA provenance review is
methodology only.

**GUI path:** no dedicated card yet. The "Security Tools" card (`gui.card_tools`, help
id `tools`) shows whether OSV-Scanner, Trivy, Syft and Grype are installed. Run the scans
with the CLI below and tell the user this part is command-line only for now.

**CLI:** list the folders in `scope.json` `inScopePaths` (and images in
`inScopeImages`), then:
- `tools/runner/Invoke-SafeScan.ps1 -Tool osv-scanner -Target <repo folder> -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <repo folder> -ToolArgs fs -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  (or `-ToolArgs image`, or `-ToolArgs sbom` for an existing SBOM file).

**Where results land:** JSON in `evidence/defensive/osv-scanner/` and
`evidence/defensive/trivy/`; findings in `findings/`; the report in
`report/posture-report.html`. Rebuild findings and the report after adding evidence: `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>` then `tools/build-report.ps1 -EngagementDir <engagement>`.

**About guard-run tool results (known gap).** The guard saves each tool's JSON under `evidence/defensive/<tool>/`, but `tools/ConvertTo-Findings.ps1` currently reads tool JSON only from the top of `evidence/`, and only when the file name contains the tool name (for example `evidence/gitleaks-repo.json`, `evidence/trivy-image.json`, `evidence/osv-scanner.json`, `evidence/testssl-host.json`). Until that is fixed, copy the file up one level, keep the tool name in its name, and then rebuild the findings and report. Tell the user you did this; do not hide it. Copy, do not move. The original under `evidence/defensive/<tool>/` stays the manifested evidence. Note the copy, with its SHA-256 (`Get-FileHash`), in `activity-log.md`.

**How to check:** OSV-Scanner gives one finding per advisory (the 30 most severe per
file); Trivy turns Critical and High vulnerabilities into findings and lists the rest as
a coverage note. Both start as `candidate`, because they match declared versions, not
code that is reachable. Do not confuse them with Axoltek's signed-in host checks, which
can mark a missing operating-system update as confirmed (see
`vulnerability-content-and-correlation` in network-assessment). Dependency findings from
this skill are never "confirmed" on their own.

To map findings to ISO 27001, SOC 2, PCI DSS or a privacy law, use "Frameworks in the report" (`wiz.fw_title`, help id `frameworks`) in the card "04 · Deliverables & Executive Hub" (`gui.card_deliverables`, help id `deliverables`). For an auditor, build the "Auditor evidence pack" (`wiz.pack_title`, help id `auditorpack`) or run `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` from the `tools` folder. The mapping is guidance; never describe it as certification or compliance.

**Language.** If the user writes in another language, reply in that language. If `i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names and skill names stay in English.
