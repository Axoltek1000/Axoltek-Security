---
name: secrets-and-exposure-scanning
description: >-
  Use to find leaked secrets — credentials, API keys, tokens, private keys — in
  the agency's own code repositories, file shares, config, CI/CD, and container
  images. Covers full git-history scanning, prioritising verified live secrets,
  safe handling of anything discovered, and rotation as remediation. Requires
  scope-and-authorization; obeys safety-ruleset.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Secrets and Exposure Scanning

A single committed AWS key or database password can undo every other control.
Secrets leak into git history, forgotten config files, CI logs, and baked
container layers, and they persist long after the visible file is "fixed". This
skill sweeps the agency's own repositories and stores to find them so they can
be rotated before someone else uses them.

**Preconditions:** scope passed, in-scope repos/shares/registries/CI systems
listed in `engagement/scope.md`, and you are operating under `safety-ruleset`.
Scanning owned code, shares, and images is Tier 1 and autonomous. Validating that
a discovered credential is live (making an authenticated call with it) is Tier 2
(human approval). Using a discovered credential to access or move data beyond a
minimal liveness check is Prohibited at every tier.

## Scan the sources

1. **Scan history, not just HEAD.** A secret removed from the current file is
   still in the git history and still valid until rotated. Scan full history and
   all branches. Cover file shares, config repos, IaC, CI/CD variables and logs,
   and container images.
2. **Prioritise verified over pattern-matched.** Entropy and regex hits are
   noisy. Prefer tools that verify a secret is live so you rank real exposure
   ahead of expired or example values.
3. **Classify by blast radius.** A production cloud key, a domain service
   account, or a signing key outranks a stale dev token. Note where the secret
   grants access and whether it is still valid.

## Tooling (team-run, illustrative)

TruffleHog (scans history and verifies live credentials against providers),
Gitleaks (fast pattern + entropy detection across history), and Trivy in secret
mode (repos, filesystems, and container images). Record tool + version + ruleset
date. Feed image findings to `container-and-kubernetes-security`.

## Handling discovered secrets

Per `safety-ruleset`: mask every secret in notes and reports (e.g. `AKIA****`,
last four only), never paste a full secret anywhere, and prove a finding with the
location and type rather than the value. Confirming liveness is Tier 2 and must be
minimal — one authenticated metadata/identity call, nothing more. Escalate any
active, valid production key immediately to the engagement lead for out-of-band
rotation; do not wait for the report.

## Record findings

Write each into `engagement/findings/` in the `risk-scoring` schema: what (secret
type, masked), where (repo + path + commit, or share/image), evidence (detector
name, verified/unverified, masked match), business impact (what it unlocks),
remediation (rotate the credential first, then purge history and move it into a
secrets manager), and framework refs — CIS Controls v8 (3 Data Protection, 5
Account Management, 6 Access Control), NZISM key/credential management, NIST CSF
2.0 Protect. De-duplicate by root cause; a rotated key is only closed once
invalidated.

## Guardrails

- Rotation, not deletion, is the fix — removing the file leaves history and live
  access intact.
- Never store, paste, or transmit a live secret in cleartext; mask in every
  artefact. Liveness validation is Tier 2; anything beyond it is Prohibited.
- Log every source scanned in `activity-log.md`. Draw scope from `asset-discovery`,
  score via `risk-scoring`, report to `engagement-orchestrator`, and install tools
  via `tool-installer`.

## Run it with Axoltek

**Tier:** Scanning in-scope folders and repositories with gitleaks, trufflehog or Trivy
(secret mode) is Tier 1 through the guard. The guard turns live secret checking off by
adding `--no-verification` to trufflehog. Checking whether a found secret is still live
needs all three: Tier 2, `liveSecretVerification.enabled = true` in `scope.json`, and an
approval bound to the exact command. Never ask the user to type or share a secret or a
password in this chat. Report only the masked value and where it was found.

**GUI path:** there is no GUI card for secret scanning yet. The GUI runs the normal
assessment only ("Run Security Assessment", `gui.btn_run`, help id `run.controls`). Use
the CLI below, and tell the user plainly that this part is command-line only for now.

**CLI:** list the folders you may scan in `scope.json` under `inScopePaths` (local paths
only; URLs and network shares are refused). Then run through the guard:
- `tools/runner/Invoke-SafeScan.ps1 -Tool gitleaks -Target <repo folder> -ToolArgs git -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  (the guard adds `--redact` and JSON output).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trufflehog -Target <repo folder> -ToolArgs git -OutputFile <engagement>/evidence/trufflehog-<name>.jsonl -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  (trufflehog writes JSON lines to the console, so `-OutputFile` puts them where the
  findings step reads them; the guard blanks the `Raw` and `RawV2` secret fields).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <folder> -ToolArgs fs -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  for files, or `-ToolArgs image` with an image listed in `inScopeImages`.

**Where results land:** gitleaks and Trivy JSON in `evidence/defensive/<tool>/`; the
trufflehog file where `-OutputFile` points; every run is logged in `activity-log.md` and
the hash-chained `evidence/evidence-manifest.jsonl`. Findings record only the rule or
detector, file and line. The secret value is never stored. Rebuild findings and the report after adding evidence: `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>` then `tools/build-report.ps1 -EngagementDir <engagement>`.

**About guard-run tool results (known gap).** The guard saves each tool's JSON under `evidence/defensive/<tool>/`, but `tools/ConvertTo-Findings.ps1` currently reads tool JSON only from the top of `evidence/`, and only when the file name contains the tool name (for example `evidence/gitleaks-repo.json`, `evidence/trivy-image.json`, `evidence/osv-scanner.json`, `evidence/testssl-host.json`). Until that is fixed, copy the file up one level, keep the tool name in its name, and then rebuild the findings and report. Tell the user you did this; do not hide it. Copy, do not move. The original under `evidence/defensive/<tool>/` stays the manifested evidence. Note the copy, with its SHA-256 (`Get-FileHash`), in `activity-log.md`.

**How to check:** each secret finding names the tool, rule and location, and says whether
the tool reported it as live. A finding stays open until the credential has been rotated
and the old value no longer works; deleting the file is not a fix. Escalate any live
production credential to the engagement lead at once, outside the report.

To map findings to ISO 27001, SOC 2, PCI DSS or a privacy law, use "Frameworks in the report" (`wiz.fw_title`, help id `frameworks`) in the card "04 · Deliverables & Executive Hub" (`gui.card_deliverables`, help id `deliverables`). For an auditor, build the "Auditor evidence pack" (`wiz.pack_title`, help id `auditorpack`) or run `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` from the `tools` folder. The mapping is guidance; never describe it as certification or compliance.

**Language.** If the user writes in another language, reply in that language. If `i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names and skill names stay in English.
