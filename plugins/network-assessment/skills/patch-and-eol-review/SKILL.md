---
name: patch-and-eol-review
description: >-
  Use to build the patch-status and lifecycle picture of an owned estate — current
  patch levels, end-of-life and unsupported OS/software/firmware/appliances, patch
  latency against SLA, and prioritisation by exposure and known-exploited status.
  Mostly read-only analysis of existing scan and inventory data. Requires
  scope-and-authorization; obeys safety-ruleset.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Patch and EOL Review

Unpatched and unsupported systems are the most reliably exploited weakness in any
estate — not because they are subtle, but because they are everywhere and easy to
find. This skill turns the raw version data into a clear picture of what is behind,
what can no longer be fixed at all, and what to remediate first.

**Preconditions:** scope passed, targets are in `engagement/scope.md`, authenticated
scan results and the `asset-discovery` inventory are available, and you are operating
under `safety-ruleset` (this review is Tier 1, read-only analysis).

## Build the patch-status picture

1. **Start from credentialed data.** Authenticated scans from `vulnerability-scanning`
   plus the `asset-discovery` inventory give real installed versions and patch
   levels — far more reliable than remote guesses.
2. **Establish current vs installed.** For each OS and major application, compare
   the installed version/patch level against the current supported baseline.
   Group by root cause: "missing this month's cumulative update on 60 hosts" is one
   finding with an affected-count.

## Identify end-of-life and unsupported

- **OS, software, firmware, and appliances.** Flag anything past vendor
  end-of-life or end-of-support — it no longer receives security updates, so no
  patch will ever close its future vulnerabilities. Include network gear, hypervisors,
  and embedded/OT appliances, which are easy to forget.
- **Distinguish EOL from merely behind.** A behind-but-supported system can be
  patched; an EOL system needs replacement, isolation, or a documented risk
  acceptance. The remediation differs, so the finding must say which.

## Measure latency and prioritise

- **Patch latency vs SLA.** Measure time-to-patch against the agency's SLA and the
  Essential Eight windows. Systemic latency is a process finding, distinct from any
  single missing patch.
- **Prioritise by exposure + KEV.** Rank by real exposure (internet-facing vs
  segmented) and whether the missing patch addresses a CISA KEV / actively exploited
  CVE — not CVSS alone. An exploited flaw on an exposed EOL box is the top of the list.

## Confirmed vs potential, and how current the data is

- **Say how sure each result is.** A version read from a network banner is
  `potential`: the service may be patched by a backport the banner does not show. A
  version read by signing in to the host is `likely (credentialed version)` or
  `confirmed (credentialed)`. Report them that way; never present a potential match as a
  confirmed missing patch.
- **Credentialed results replace earlier guesses.** When a credentialed check finds the
  same CVE on the same host, the potential finding is merged into it. When the vendor data
  shows the fix is installed, the potential finding is removed and listed under "Ruled out
  by credentialed check". Hosts that could not be signed in to keep their potential
  findings, with a note saying why.
- **EOL needs credentialed versions.** Axoltek only makes end-of-life findings for hosts
  it signed in to (from endoflife.date data). Unauthenticated hosts are never marked EOL.
- **Check data freshness first.** Patch and EOL calls are only as current as the
  downloaded vulnerability data (MSRC for Windows, OSV for Linux distributions,
  endoflife.date). If the data is missing or old, say so in the report instead of
  claiming the estate is current.

## Record findings

Write each into `engagement/findings/` in the `risk-scoring` schema: what, where
(masked affected-counts), evidence (scan reference, version, EOL date), business
impact, remediation (specific update, upgrade path, replacement, or isolation), and
framework refs (maps to Essential Eight "Patch Operating Systems" and "Patch
Applications" maturity, CIS Control 7 "Continuous Vulnerability Management", NZISM
patching, NIST CSF Identify and Protect). Draw inputs from `asset-discovery` and
`vulnerability-scanning`; score via `risk-scoring`; sequence via `engagement-orchestrator`.

## Guardrails

- This review is read-only analysis of already-collected data (Tier 1); it does not
  patch, change, or reboot anything. Remediation is the agency's change process.
- Do not trust remote version banners alone for EOL calls where credentialed data
  exists — confirm before declaring a system unsupported.
- Keep EOL and patch-gap detail (which name specific weak hosts) handled per
  `safety-ruleset`; log the analysis run in `activity-log.md`.

## Run it with Axoltek

**GUI path.** Open the GUI (`easy-gui.bat` on Windows, `./easy-gui.sh` on Linux/macOS).

1. **This computer.** In **Patch & Update Status** (label key `gui.patch_title`, help id
   `patch`) press **Check my patch status now** (`gui.patch_check`). It reads this
   computer's own patch level and waiting updates. Read-only, nothing is installed.
2. **Other computers (Tier 2).** Use **Look inside your computers (credentialed checks)**
   (`wiz.cw_title`, help id `cred.wizard`); see `credentialed-host-collection`. Windows
   hosts give their build, last update and waiting updates; Linux hosts give package
   versions.
3. **Vulnerability data.** In step 5 of that wizard, **Vulnerability data on this
   computer** (`wiz.cw_vuln_title`, help id `vulndata`) shows how old the MSRC, OSV and
   endoflife.date data is. **Download the latest vulnerability data**
   (`wiz.cw_vuln_download`) refreshes it; **Check again** (`wiz.cw_vuln_refresh`) re-reads
   the status. See `vulnerability-content-and-correlation`.
4. **Re-check without contacting hosts.** Under **Credentialed results**
   (`wiz.cw_res_title`, help id `cred.results`), **Re-check with latest vulnerability
   data** (`wiz.cw_rematch_btn`) re-runs the offline matching and the report.

**CLI.** Run from the repository root; `python -m` modules run from the `tools` folder.

| Task | Command |
|---|---|
| This computer's patch posture | `python -m axoltek.patch.os_patch --engagement ../engagement` (optional `--now YYYY-MM-DD`) |
| Download vulnerability data (network, public feeds only) | `./tools/Update-Utilities.ps1 -UpdateVulnContent` |
| Show data freshness (no network) | `python -m axoltek.intel.vuln_content_sync --status` |
| End-of-life check (offline) | `python -m axoltek.intel.eol ../engagement` (add `--sync` to download endoflife.date data first) |
| Re-run all offline matching and the report | `./tools/runner/run-engagement.ps1 -ScopePath engagement/scope.json -EngagementDir engagement -RematchOnly` |

**Where outputs land (engagement folder).**

- `assets/patch-posture.json` and `findings/F-PATCH-*.md`: this computer.
- `assets/remote-patch-results.json` and `findings/f-patch-remote-*.md`: Windows hosts
  reached over WinRM (check ids `credentialed-os-patch-age`, `credentialed-pending-updates`).
- `findings/f-eol-*.md`: end of vendor support (check id `credentialed-eol`).
- `assets/host-vuln-status.json` and `findings/f-vuln-cred-*.md`: missing fixes per host.
- The downloaded data itself stays in `data/intel-cache/` on this computer, outside the
  engagement, and is never shipped.

**Tier.** Reading this computer and analysing collected data are Tier 1. Signing in to
other hosts is Tier 2 with a written authorization record. Never ask the user to type a
password or key into the chat; the GUI collects sign-in details for one run only.

**How to verify.** Each finding has a `confidence` line: check that potential findings
are not described as confirmed. Run `python -m axoltek.intel.vuln_content_sync --status`
and quote the `as_of` dates in the report. The report's "Ruled out by credentialed check"
list explains every potential finding that disappeared.

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
