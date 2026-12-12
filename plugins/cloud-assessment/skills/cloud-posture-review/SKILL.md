---
name: cloud-posture-review
description: >-
  Use to plan and run an authorized posture review of owned AWS/Azure/GCP IaaS —
  a read-only sweep for misconfiguration and public exposure across IAM/RBAC,
  storage, networking, encryption, logging, and secrets, measured against CIS
  cloud benchmarks. Covers least-privilege audit access, control-plane config
  review, drift detection, and safe read-only tooling. Requires
  scope-and-authorization; obeys safety-ruleset.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Cloud Posture Review

Most cloud breaches trace back to configuration, not a clever exploit: an open
bucket, an over-permissive role, a public database, logging switched off. This
skill reviews the *control plane and configuration* of the agency's own
subscriptions/accounts/projects to find those gaps before someone else does. It
is a read-only benchmark review, not an attack.

**Preconditions:** scope passed, in-scope accounts/subscriptions/projects listed
in `engagement/scope.md`, and you are operating under `safety-ruleset`. Read-only
config/API review through a least-privilege audit role (e.g. AWS
`SecurityAudit`/`ViewOnlyAccess`, Azure `Reader`/`Security Reader`, GCP
`roles/viewer` + `securityReviewer`) is Tier 1 and autonomous. Any change to a
resource, or exploiting a finding, is Tier 2 (human approval). DoS, destructive
actions, and data exfiltration are Prohibited at every tier. Follow the provider's
own penetration-testing policy — AWS, Azure, and GCP each publish testing rules
and some tests require prior notification; passive config review generally does
not, but confirm before any active step.

## Review the control plane

1. **Identity and access (least privilege).** Enumerate IAM/RBAC: over-permissive
   roles, wildcard (`*`) actions/resources, unused or long-lived access keys, stale
   principals, cross-account trust, and privilege-escalation paths. Confirm MFA on
   root/break-glass and all privileged identities; flag standing admin that should
   be just-in-time.
2. **Public exposure.** Open storage (public S3 buckets / Azure blob containers /
   GCS buckets), public disk snapshots/AMIs/images, security groups / NSGs /
   firewall rules open to `0.0.0.0/0`, and databases or management ports reachable
   from the internet.
3. **Encryption and key management.** Encryption at rest on storage/volumes/DBs and
   in transit; customer-managed vs provider-managed keys, key rotation, and vault
   access policy (KMS / Key Vault / Cloud KMS).
4. **Logging and monitoring.** CloudTrail / Azure Monitor + Activity Log / Cloud
   Logging enabled across accounts and regions, log integrity/retention, and that
   findings surface in the native posture service.
5. **Network segmentation.** VPC/VNet design, subnet/tier isolation, peering and
   egress paths, and whether sensitive workloads are appropriately segmented.
6. **Secrets and metadata.** Secrets embedded in instance user-data/metadata,
   launch templates, environment config, or IaC; instance metadata service posture
   (e.g. IMDSv2 enforced).

## Tooling (team-run, read-only, illustrative)

Multi-cloud auditors such as ScoutSuite or Prowler, and cloud-native posture
services — AWS Security Hub, Microsoft Defender for Cloud, GCP Security Command
Center — run against the audit role. Map results to the relevant CIS cloud
benchmark (AWS/Azure/GCP Foundations) to measure drift. Record tool + version +
benchmark version for the report. All of this is read-only (Tier 1).

## Record findings

Write each into `engagement/findings/` in the `risk-scoring` schema: what, where
(masked account/resource identifiers), evidence (API call or console path + which
benchmark check failed), business impact, remediation (specific config change),
and framework refs — CIS cloud benchmark control IDs plus CIS Controls v8 3 (Data
Protection), 4 (Secure Configuration), 5 (Account Management), 6 (Access Control);
NZISM cloud-security guidance; NZ PSR; NIST CSF 2.0. De-duplicate by root cause
(one misconfigured guardrail across 40 resources is one finding with an
affected-count). Mark unverified hits as `candidate` (plausible) until confirmed.

## Guardrails

- Read-only by default. Never modify, disable, or delete a resource to demonstrate
  a finding — pause for Tier 2 approval and prefer read-only proof.
- Honour the provider's pentest policy and notify where required; passive review is
  not an excuse to skip it.
- Never extract or copy live data from storage/DBs to prove exposure (Prohibited);
  describe the exposure from configuration instead.
- Treat audit-role credentials per `safety-ruleset` and never paste them anywhere.
  Log every account/project touched in `activity-log.md`.
- Feed internet-facing exposures to `external-exposure-and-ddos-resilience`, take
  identity depth from `identity-assessment`, draw scope from `asset-discovery`,
  score via `risk-scoring`, and report progress to `engagement-orchestrator`.

## Run it with Axoltek

Axoltek automates the read-only collection part of this review for **AWS** and
**Microsoft Azure**, plus a basic sign-in probe for **Entra ID** and **Google Cloud**.
The detailed walk-through of the collectors (what each one reads, its limits and how
to troubleshoot it) is in the `cloud-control-plane-collection` skill. The judgement
steps above (least-privilege design, segmentation, benchmark mapping, root-cause
de-duplication) remain yours.

**Tier.** Cloud collection is a **Tier 2** credentialed check, even though it only
reads. It runs only when all of these are true: the run is Tier 2 or higher, the
provider is ticked as authorized in `scope.json` (`credentialedScope.cloudTenants`),
and a read-only credential for that provider is present for this run. If any one is
missing, that provider is skipped and the reason is recorded. It never changes a
cloud resource.

**Credentials.** Never ask the user to type or paste a cloud key, client secret or
password into this chat, and never put one in a command line, script or file in the
repository. The user enters it in the GUI fields (or in their own terminal session as
provider-standard environment variables). It is used for that run only and cleared
afterwards. Ask the user to create a dedicated read-only identity: AWS `SecurityAudit`
+ `ViewOnlyAccess`; Azure `Reader` + `Security Reader` and Entra `Global Reader`;
GCP `Security Reviewer` + `Cloud Asset Viewer`.

**GUI path.** Open the GUI (`easy-gui.bat` on Windows, `./easy-gui.sh` on
Linux/macOS).

1. In **01 · Scope & Engagement** (`gui.card_scope`, help id `scope`) pick or create
   the engagement.
2. In **02 · Execution Tier & Governance** (`gui.card_tier`, help id `tier`) choose
   Tier 2.
3. In **Look inside your computers (credentialed checks)** (`wiz.cw_title`, help id
   `cred.wizard`) find **Cloud / hybrid environment detected**
   (`gui.env_cloud_detected`, help id `cloud.cloud`). If your cloud was not detected,
   open **My environment also includes…** (`gui.env_more_summary`, help id
   `cloud.manual`) and tick **AWS**, **Microsoft Entra / Azure** or **Google Cloud**.
4. Tick **Authorize read-only discovery of {provider}** (`js.cloud_authorize`) and fill
   in the read-only credential fields that appear.
5. Press **Run Security Assessment** (`gui.btn_run`).
6. Read the results in **04 · Deliverables & Executive Hub** (`gui.card_deliverables`,
   help id `deliverables`). Use **Frameworks in the report** (`wiz.fw_title`, help id
   `frameworks`) to map the cloud findings to ISO 27001:2022, SOC 2, PCI DSS v4.0.1,
   NIST CSF 2.0 or NZISM, and **Auditor evidence pack** (`wiz.pack_title`, help id
   `auditorpack`) to hand the evidence to an auditor.

**CLI.** Run from the `tools` folder of the repository.

| Task | Command |
|---|---|
| Full guided run with cloud collection | `./easy-run.ps1 -Tier 2` (credentials as environment variables in your own session) |
| Cloud collection only, on an existing engagement | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2` |
| Demo stamping (developer use; still signs in to the real cloud with real credentials, and the stamped F-CPOST results are filtered out of real reports) | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2 --demo-mode` |
| Record that a cloud account is yours | `python -m axoltek.ownership.verify record-cloud --scope <engagement>/scope.json --cloud-target aws:<account id> --observe --recorded-by "<your name>"` |
| Rebuild the report | `python -m axoltek.report.cli render <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` |
| Build the auditor evidence pack | `python -m axoltek.report.cli auditor-pack <engagement>` |

For the CLI, add the tenant to `scope.json` first, for example
`"credentialedScope": {"cloudTenants": [{"provider": "aws"}]}`.

There is no offline sample-data mode for the cloud collectors; `--demo-mode` does not
stop real API calls. For the ownership record, the engagement folder is taken from
`--scope`; the provider prefix in `--cloud-target` must be `aws`, `azure` or `gcp`
(use `azure` with the tenant ID for an Entra tenant), `--recorded-by` must not be empty,
and the command should print `PASS`.

**Where outputs land** (inside the engagement folder):

- `findings/F-CLOUD-NN.md`: AWS identity basics from the account summary (root MFA,
  root access keys, IAM users without MFA). For Entra and Google Cloud the default probe
  only confirms that the read-only sign-in works; it does not produce findings on its
  own (use `entra-m365-review` for Entra depth).
- `findings/F-CPOST-NN.md`: control-plane posture (Security Hub, Inspector, Config,
  Defender for Cloud, Resource Graph, internet-open security groups / NSGs, Kudu/FTP
  publishing credentials, storage shared-key access, `iam:PassRole` without a service
  condition, old access keys).
- `assets/cloud-tenant-posture.json`: per-provider counts and any collection errors.
- `assets/inventory.json`: cloud resources merged into the asset list.
- `findings/telemetry-prereqs.json`: whether CloudTrail and Azure diagnostic settings
  are on (pass, fail or not assessed).
- `report/`: the rendered report and, if built, `report/auditor-evidence-pack.zip`.

**How to verify.** The run log prints one line per stage, for example
`cloud control-plane posture: N finding(s), M asset(s) (...)`. Open
`assets/cloud-tenant-posture.json`: an `errors` entry for a provider means that part was
not assessed (missing CLI, sign-in failure or timeout), which is not the same as
"no issue". Say so in the report. Cloud findings are written with status `candidate` and confidence `confirmed
(credentialed read-only)`: the provider's API reported the condition, but a human still
confirms it in triage before it counts as a confirmed finding. Anything inferred
also stays `candidate`. Results stamped synthetic by `--demo-mode` (F-CPOST findings and
assets only, not F-CLOUD) are filtered out of real reports, even though they came from
the real cloud account.

**Honest limits.** The default CLI executors were not tested against a live cloud
account; the rules are tested with recorded provider answers. The AWS check needs key
environment variables (a profile or SSO sign-in alone does not pass the credential
gate). Azure commands use the `az` CLI's own signed-in session, so sign `az` in to the
read-only identity first. Google Cloud only gets a basic project probe (no deep
collector yet), so review GCP with its native Security Command Center.
Results are capped (for example 200 Security Hub findings, 500 resources), so very large
estates need the native posture service as well.

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
