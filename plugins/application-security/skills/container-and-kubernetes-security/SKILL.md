---
name: container-and-kubernetes-security
description: >-
  Use to assess the agency's own container images and Kubernetes clusters — the
  workload and runtime layer cloud-posture-review does not reach. Covers image
  vulns and misconfig, IaC (Dockerfile/manifests/Helm), RBAC least-privilege,
  privileged pods, network policy, secrets, admission control, and the CIS
  Kubernetes/Docker benchmarks. Read-only cluster review. Requires
  scope-and-authorization; obeys safety-ruleset.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Container and Kubernetes Security

Cloud posture review stops at the control plane; the container and Kubernetes
layer is where the agency's workloads actually run, and it fails in its own ways
— a privileged pod, a wildcard RBAC role, a flat pod network, a secret baked
into an image. This skill reviews owned images and clusters against recognised
benchmarks so those runtime gaps surface before an attacker pivots through them.
It is a read-only review, not an attack on the cluster.

**Preconditions:** scope passed, in-scope registries/clusters/namespaces listed in
`engagement/scope.md`, and you are operating under `safety-ruleset`. Read-only
review through a least-privilege audit account (image scanning, `get`/`list` of
cluster objects, benchmark checks) is Tier 1 and autonomous. Deploying a test
workload, changing a resource, or exploiting a misconfiguration is Tier 2 (human
approval). DoS, destructive actions, and data exfiltration are Prohibited
at every tier.

## Review the images

1. **Vulnerabilities and misconfig.** Scan images for OS/library CVEs and for bad
   practice — running as root, no pinned digests, oversized base images, embedded
   secrets. Feed dependency depth to `software-supply-chain-review`.
2. **IaC.** Review Dockerfiles, Kubernetes manifests, and Helm charts as code:
   least-privilege `securityContext`, dropped capabilities, read-only root
   filesystem, resource limits.

## Review the cluster

1. **RBAC least privilege.** Enumerate roles/bindings for wildcard verbs or
   resources, `cluster-admin` sprawl, and service accounts with more than they
   need.
2. **Dangerous pod posture.** Flag `privileged` containers, `hostPath`,
   `hostNetwork`/`hostPID`, and allow-privilege-escalation; enforce via Pod
   Security Standards / admission control.
3. **Network policy.** Confirm default-deny between namespaces rather than a flat,
   fully-reachable pod network.
4. **Secrets and admission control.** Check how secrets are stored and mounted
   (external secrets manager vs plain Kubernetes Secrets), etcd encryption, and
   that an admission controller (e.g. OPA/Gatekeeper, Kyverno) enforces policy.

## Tooling (team-run, read-only, illustrative)

Trivy (image, IaC, Kubernetes, KBOM, and secret scanning — it supersedes the
deprecated kube-hunter), kube-bench (CIS Kubernetes Benchmark checks), and Falco
(runtime detection, in a monitoring capacity). Record tool + version + benchmark
version. Assess against the CIS Kubernetes and CIS Docker Benchmarks and the
NSA/CISA Kubernetes Hardening Guide.

## Record findings

Write each into `engagement/findings/` in the `risk-scoring` schema: what, where
(masked cluster/namespace/image), evidence (manifest path or `kubectl`/API read +
which benchmark check failed), business impact, remediation (specific manifest,
RBAC, or policy change), and framework refs — CIS Kubernetes/Docker Benchmark
control IDs, NSA/CISA Kubernetes Hardening Guide, CIS Controls v8 (4 Secure
Configuration, 6 Access Control), NZISM, NIST CSF 2.0. De-duplicate by root cause
(one bad base image across 30 pods is one finding with an affected-count); mark
unverified hits as `candidate` (plausible) until confirmed.

## Guardrails

- Read-only by default — never deploy a proof pod, change RBAC, or exploit a
  misconfiguration to demonstrate impact; pause for Tier 2 and prefer read-only
  proof.
- Never copy live data out of a container or volume to prove exposure (Prohibited);
  describe it from configuration.
- Mask any secret found and hand it to `secrets-and-exposure-scanning`. Treat
  audit credentials per `safety-ruleset` and never paste them.
- Log every cluster/registry touched in `activity-log.md`. Cross-link
  `cloud-posture-review` for the surrounding cloud control plane, score via
  `risk-scoring`, report to `engagement-orchestrator`, install tools via
  `tool-installer`.

## Run it with Axoltek

**Tier:** Scanning in-scope images and IaC folders with Trivy is Tier 1 through the guard.
`T2-K8S-BENCH-01` is a Tier 2 task, but it does not run a benchmark yet: it only notes
whether kubescape or Trivy is installed and records `TOOL_MISSING` or `NOT_EXECUTED`,
never a pass or fail. kube-bench, kubescape cluster scans, RBAC review and Falco are
**methodology only** for now. `T3-K8S-CANARY-01` (Tier 3) has no automatic probe: the
operator runs the approved test and records the SOC result.

**GUI path:** for the Tier 2 record: In the card "02 · Execution Tier & Governance" (label key `gui.card_tier`, help id `tier`) choose "Controlled Active Validation" (`gui.tier2_desc`), then under "Tier-2 tasks you approve (none are approved by default)" (`gui.legend_t2`, help id `tier.tasks`) tick `T2-K8S-BENCH-01`. Press "Run Security Assessment" (`gui.btn_run`, help id `run.controls`). Image and
IaC scans have no card yet; use the CLI below.

**CLI:**
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <image reference> -ToolArgs image -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  (list the image in `scope.json` `inScopeImages` first).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <manifests folder> -ToolArgs config -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  for Dockerfiles, Kubernetes YAML and Helm charts (folder listed in `inScopePaths`).
- Tier 2: `tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-K8S-BENCH-01"`.

**Where results land:** Trivy JSON in `evidence/defensive/trivy/`; Tier 2/3 records in
`assets/tier23-validation-results.json`; findings in `findings/`; the report in
`report/posture-report.html`. Rebuild findings and the report after adding evidence: `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>` then `tools/build-report.ps1 -EngagementDir <engagement>`.

**About guard-run tool results (known gap).** The guard saves each tool's JSON under `evidence/defensive/<tool>/`, but `tools/ConvertTo-Findings.ps1` currently reads tool JSON only from the top of `evidence/`, and only when the file name contains the tool name (for example `evidence/gitleaks-repo.json`, `evidence/trivy-image.json`, `evidence/osv-scanner.json`, `evidence/testssl-host.json`). Until that is fixed, copy the file up one level, keep the tool name in its name, and then rebuild the findings and report. Tell the user you did this; do not hide it. Copy, do not move. The original under `evidence/defensive/<tool>/` stays the manifested evidence. Note the copy, with its SHA-256 (`Get-FileHash`), in `activity-log.md`.

**How to check:** Trivy findings show the image or file and the check ID. A
`NOT_EXECUTED` or `TOOL_MISSING` result for `T2-K8S-BENCH-01` means the cluster was
**not assessed**. Say that clearly and do not report the cluster as hardened.

To map findings to ISO 27001, SOC 2, PCI DSS or a privacy law, use "Frameworks in the report" (`wiz.fw_title`, help id `frameworks`) in the card "04 · Deliverables & Executive Hub" (`gui.card_deliverables`, help id `deliverables`). For an auditor, build the "Auditor evidence pack" (`wiz.pack_title`, help id `auditorpack`) or run `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` from the `tools` folder. The mapping is guidance; never describe it as certification or compliance.

**Language.** If the user writes in another language, reply in that language. If `i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names and skill names stay in English.
