---
name: cicd-and-iac-security-review
description: >-
  Use to assess the security posture of CI/CD pipelines (GitHub Actions, GitLab CI,
  Azure DevOps, Jenkins), Infrastructure-as-Code templates (Terraform, Bicep, CloudFormation,
  Helm, Kubernetes manifests), and developer workstation hygiene. Covers OWASP Top 10
  CI/CD Security Risks, unpinned actions, runner isolation, Checkov/Trivy/Semgrep
  scanning, and developer token protection across Tiers 1 to 3.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# CI/CD Pipeline, IaC & Developer Environment Security Review

Modern attackers target engineering pipelines and developer workstations because a single compromised GitHub Action, poisoning of a Terraform state file, or stolen `.kube/config` token grants full administrative control over production cloud infrastructure.

**Preconditions:** `scope-and-authorization` passed and operating under `safety-ruleset`.

## Tier 1 — Autonomous Read-Only Pipeline, IaC & Workstation Audit
1. **CI/CD Workflow & Pipeline Posture (OWASP CI/CD Top 10):**
   - Inspect `.github/workflows/*.yml`, `.gitlab-ci.yml`, `azure-pipelines.yml`, and `Jenkinsfile` definitions.
   - Flag `pull_request_target` workflows that check out untrusted fork code (`actions/checkout` with PR head ref) or pass untrusted inputs directly into `run:` shell blocks (command injection).
   - Flag third-party GitHub Actions pinned to mutable tags (`@main`, `@v3`) instead of immutable full-length 40-character commit SHAs.
   - Verify `permissions:` blocks in workflows enforce least privilege (`contents: read` by default, rather than write-all `GITHUB_TOKEN`).
   - Audit self-hosted runners: flag persistent self-hosted runners shared across public and private repositories.
2. **Infrastructure-as-Code (IaC) Static Posture (`trivy config` / `checkov` / `semgrep`):**
   - Scan Terraform (`.tf`), Bicep, ARM, CloudFormation, Dockerfile, and Kubernetes YAML manifests for public storage buckets, wildcard IAM policies, unencrypted disks, missing network policies, and containers running as `root` (`privileged: true`).
   - Verify Terraform state backends (`terraform.tfstate`) are stored in encrypted remote storage with state locking, never committed to Git or readable by general developers.
3. **Developer Endpoint Credential Hygiene:**
   - Audit local developer environment posture (read-only metadata check): detect plaintext credentials stored in `~/.aws/credentials`, `~/.azure/`, `~/.config/gcloud/`, `~/.kube/config`, `~/.npmrc`, `~/.pypirc`, `.env` files, or unencrypted SSH private keys (`id_rsa`, `id_ed25519` without passphrase).

## Tier 2 — Operator-Approved Pipeline Validation
Requires explicit operator approval in `approvals.json`:
1. **Branch Protection & Secret Masking Verification:**
   - Query repository API settings (read-only token) to verify required pull-request reviews, signed commits, status checks, and environment approval gates on production deployment branches.

## Tier 3 — Heavily Restricted Pipeline Telemetry & Canary Verification
Requires dual Admin + CISO sign-off, SOC notification, and change window:
1. **Canary Secret & CI/CD Honeytoken Verification:**
   - Trigger a benign canary token read in an isolated test workflow to verify SIEM/GitGuardian/Defender alerts fire within SLA.

## Framework References
- **OWASP Top 10 CI/CD Security Risks:** CICD-SEC-1 (Insufficient Flow Control), CICD-SEC-2 (Inadequate Identity & Access Management), CICD-SEC-4 (Poisoned Pipeline Execution - PPE), CICD-SEC-6 (Insufficient Credential Hygiene), CICD-SEC-8 (Ungoverned Usage of 3rd Party Services)
- **SLSA (Supply-chain Levels for Software Artifacts) v1.0 & NIST SSDF (SP 800-218)**
- **CIS Software Supply Chain Security Guide v1.0**

## Run it with Axoltek

**Tier:** Tier 1 for static reading. Two pieces are automated:
1. The AI agent-config scanner reads repositories for risky agent and editor settings
   (for example `.claude/settings*.json`, MCP configs, `.vscode/tasks.json`, `.github/copilot*`,
   devcontainer and compose files). It only parses files and never runs anything it reads.
2. Trivy `config` mode checks Terraform, CloudFormation, Dockerfiles, Kubernetes YAML and
   Helm through the guard.

Workflow review (`pull_request_target`, unpinned actions, `permissions:`), Checkov,
Semgrep and branch-protection checks are **methodology only**. `T2-APPSEC-SCAN-01`
reports nuclei web results; it does not review pipelines. `T3-APPSEC-CANARY-01` only plans
a honeytoken in `deception/`. It stays `NOT_EXECUTED` until the operator plants it and
records the SOC result.

**GUI path:** no card for repository scans yet. The agent-config scan runs during a
normal assessment ("Run Security Assessment", `gui.btn_run`, help id `run.controls`) when
`scope.json` lists folders under `aiConfigScan.paths` or this computer is in scope. The
scan reads folders listed in `aiConfigScan.paths`. It also reads this computer's per-user
agent configs when `aiConfigScan.userProfile` is `true`, or, if that setting is left out,
whenever this computer is itself in scope. Set `aiConfigScan.userProfile` to `false` to
skip them. Otherwise use the CLI.

**CLI** (run Python from the `tools` folder):
- `python -m axoltek.aiconfig.scanner --engagement <engagement> --path <repo folder>`
  (repeat `--path` per repository; add `--user-profile` to also read this computer's
  per-user agent configs).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <repo folder> -ToolArgs config -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  (folder listed in `inScopePaths`).

**Where results land:** `findings/ai-config-scan.json` for the agent-config scan (plain-text
credentials appear only as a key name and a short fingerprint); Trivy JSON in
`evidence/defensive/trivy/`; the report in `report/posture-report.html`. Rebuild findings and the report after adding evidence: `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>` then `tools/build-report.ps1 -EngagementDir <engagement>`.

**About guard-run tool results (known gap).** The guard saves each tool's JSON under `evidence/defensive/<tool>/`, but `tools/ConvertTo-Findings.ps1` currently reads tool JSON only from the top of `evidence/`, and only when the file name contains the tool name (for example `evidence/gitleaks-repo.json`, `evidence/trivy-image.json`, `evidence/osv-scanner.json`, `evidence/testssl-host.json`). Until that is fixed, copy the file up one level, keep the tool name in its name, and then rebuild the findings and report. Tell the user you did this; do not hide it. Copy, do not move. The original under `evidence/defensive/<tool>/` stays the manifested evidence. Note the copy, with its SHA-256 (`Get-FileHash`), in `activity-log.md`.

**How to check:** open `findings/ai-config-scan.json`. Each item gives the path, the issue
and a short redacted evidence line. A folder that was not listed was not scanned, and
the run log says "not assessed". Pass that on rather than implying full coverage.

To map findings to ISO 27001, SOC 2, PCI DSS or a privacy law, use "Frameworks in the report" (`wiz.fw_title`, help id `frameworks`) in the card "04 · Deliverables & Executive Hub" (`gui.card_deliverables`, help id `deliverables`). For an auditor, build the "Auditor evidence pack" (`wiz.pack_title`, help id `auditorpack`) or run `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` from the `tools` folder. The mapping is guidance; never describe it as certification or compliance.

**Language.** If the user writes in another language, reply in that language. If `i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names and skill names stay in English.
