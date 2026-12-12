---
name: asset-discovery
description: >-
  Use to build an honest, complete inventory of an owned environment before deeper
  testing — passive inventory from DHCP/DNS/AD/CMDB and cloud asset stores, then
  authorized active host discovery and port/service scanning at approved rates.
  Covers surfacing unmanaged, rogue, and shadow-IT devices and fingerprinting
  OS/service versions to feed later skills. Requires scope-and-authorization;
  obeys safety-ruleset.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Asset Discovery

You cannot assess, patch, or defend what you do not know you own. Discovery
establishes the ground truth — every host, service, and exposed interface —
that every later skill depends on. An inventory that quietly misses a subnet
or a forgotten appliance produces an assessment that is confidently wrong.

**Preconditions:** scope passed, in-scope ranges and cloud accounts are listed in
`engagement/scope.md`, and you are operating under `safety-ruleset` (passive
inventory and safe-rate active discovery are Tier 1; anything intrusive is Tier 2).

## Start passive — reconcile the sources of record

1. **Pull the authoritative stores first.** DHCP leases, internal DNS zones,
   Active Directory computer objects, and the CMDB give you the "should exist"
   list without touching a single host.
2. **Add the cloud inventories.** AWS Config / Resource Explorer, Azure Resource
   Graph, GCP Asset Inventory, plus any SaaS and container registries. Cloud
   assets are the most likely to drift from the on-prem CMDB.
3. **Cross-reference, don't trust any single source.** Each store lies in a
   different direction — DHCP shows transient devices, the CMDB shows
   decommissioned ones. The gaps between sources are themselves findings.

## Then active discovery — verify what is really there

1. **Host discovery at an approved rate.** Sweep in-scope ranges for live hosts
   (ICMP, ARP, TCP/UDP probes). Respect the max intensity and change-freeze
   windows in the scope file.
2. **Port and service scanning.** Enumerate open TCP/UDP ports and the listening
   services. Tooling (team-run, illustrative): `nmap` for careful service/version
   detection, `masscan` for wide low-detail sweeps at a throttled rate.
3. **Fingerprint OS and service versions.** Capture product, version, and banner
   detail. This feeds `vulnerability-scanning` and `patch-and-eol-review` directly,
   so accuracy matters more than speed.
4. **Hunt the unmanaged.** Any live host absent from AD/CMDB/cloud inventory is a
   candidate rogue, shadow-IT, or forgotten device — flag it. These are where
   real exposure hides.

## Build the inventory

Write the consolidated inventory into `engagement/assets/`: host, discovered
addresses (masked as scope requires), open services and versions, OS fingerprint,
which source(s) of record it appeared in, and a managed/unmanaged/unknown flag.
Note coverage honestly — which ranges were reachable, which were not, and why.

## Record findings

Write each into `engagement/findings/` in the `risk-scoring` schema: what, where
(masked counts), evidence (which sources disagreed, scan detail), business impact,
remediation (bring under management, decommission, or document), and framework refs
(maps to CIS Control 1 "Inventory of Enterprise Assets" and Control 2 "Inventory of
Software Assets", NZISM asset management, NIST CSF Identify). Hand version and EOL
detail to `vulnerability-scanning` and `patch-and-eol-review`; unmanaged network
footholds to `internal-network-pentest`. Coordinate scope via `engagement-orchestrator`.

## Guardrails

- Keep active discovery at the approved rate; back off immediately if a fragile
  host or link struggles. Fragile/OT segments are scanned gently and only with
  approval (Tier 2).
- Passive collection only touches systems you are authorized to query; do not
  reach outside the scoped accounts or ranges.
- Log every active sweep in `activity-log.md` with time, range, and rate so any
  impact is traceable.
- Report coverage gaps as gaps — never present a partial inventory as complete.

## Run it with Axoltek

**GUI path.** Open the GUI (`easy-gui.bat` on Windows, `./easy-gui.sh` on Linux/macOS).

1. **01 · Scope & Engagement** (label key `gui.card_scope`, help id `scope`): enter the
   in-scope ranges and apply the authorization. Axoltek never widens the scope by itself.
   Live hosts it finds outside the scope appear under **Pending scope proposals**
   (`gui.proposals_title`, help id `scope.proposals`) and are not scanned until a person
   accepts them.
2. Pick a **Scan Speed Profile** (`gui.lbl_scan_profile`, help id `ai.profile`): Quick,
   Standard (default) or Deep. Deep gives the most complete service and version detail.
3. Press **Run Security Assessment** (`gui.btn_run`, help id `run.controls`). The
   emergency stop on the same row halts every scan.
4. **Deeper inventory (optional, Tier 2).** The card **Look inside your computers
   (credentialed checks)** (`wiz.cw_title`, help id `cred.wizard`) signs in to Windows
   and Linux hosts the owner has approved in writing and reads the installed software and
   security settings. It only appears as useful when the environment needs it: a home
   network without a domain gets a plain note instead. See `credentialed-host-collection`.

**CLI.** Run from the repository root; `python -m` modules run from the `tools` folder.

| Task | Command |
|---|---|
| Guided Tier 1 run (discovery, service scan, findings, report) | `./tools/easy-run.ps1 -Tier 1 -ScanProfile Standard` |
| Preview without scanning | `./tools/easy-run.ps1 -Tier 1 -PlanOnly` |
| Runner directly | `./tools/runner/run-engagement.ps1 -ScopePath engagement/scope.json -EngagementDir engagement -Execute` |
| One guarded command | `./tools/runner/Invoke-SafeScan.ps1 -Tool nmap -Target <ip> -ToolArgs @('-sV','-T3') -ScopePath engagement/scope.json -EngagementDir engagement` |
| Decide scope proposals | `./tools/Resolve-ScopeProposal.ps1` |
| Classify the environment (offline) | `python -m axoltek.discovery.environment_profile ../engagement` |
| Fingerprint routers, printers, cameras, NAS (offline) | `python -m axoltek.patch.device_fingerprint ../engagement` (optional `--oui <file>`) |

**Where outputs land (engagement folder).**

- `assets/inventory.json`: the normalised host and service inventory every later step reads.
- `assets/environment-profile.json`: home, domain, cloud or hybrid, and why.
- `assets/software-inventory.json` and `assets/host-config.json`: only after a credentialed
  run; entries from WinRM and SSH merge by IP address.
- `evidence/`: raw scanner output (for example nmap XML) and `evidence/evidence-manifest.jsonl`.
- `scope-proposals.json`, `activity-log.md`, and `findings/F-DEV-*.md` for network devices.

**Tier.** Passive inventory and safe-rate discovery are Tier 1. Signing in to hosts
(credentialed collection) is Tier 2 and needs a written authorization record in
`scope.json`. Never ask the user to type a password, key or passphrase into the chat: the
GUI wizard collects sign-in details for one run only and never saves them.

**How to verify.** Open `assets/inventory.json` and compare the host count with the
sources of record. Read `activity-log.md` for every sweep (time, range, rate). The report
lists coverage gaps; a range that was unreachable must show as a gap, never as clean.

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
