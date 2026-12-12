---
name: threat-intel-and-vuln-prioritisation
description: >-
  Use to upgrade vulnerability prioritisation from CVSS-only to exploit-likelihood-
  aware, enriching findings with threat intelligence so remediation effort goes where
  attackers actually are. Covers CISA KEV and EPSS enrichment, an SSVC-style act/
  schedule/defer decision, and how this refines risk-scoring severities. Read-only
  analysis of existing findings. Complements and feeds risk-scoring.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Threat Intel and Vulnerability Prioritisation

A CVSS base score says how bad a flaw could be in theory; it says nothing about
whether anyone is exploiting it. This skill enriches the estate's findings with
threat intelligence — known-exploited status and probability of exploitation — so
the agency patches what matters first instead of chasing high CVSS numbers that no
attacker touches.

**Preconditions:** scope passed, and findings from `vulnerability-scanning` and
`patch-and-eol-review` are available in `engagement/findings/`. This is read-only
analysis of already-collected data (Tier 1) under `safety-ruleset`.

## Enrich the findings

1. **CISA KEV first.** Anything in the Known Exploited Vulnerabilities catalogue is
   being exploited in the wild — treat it as patch-first regardless of CVSS.
2. **Add EPSS.** FIRST's Exploit Prediction Scoring System gives a probability that a
   CVE will be exploited in the near term; use it to rank the long tail that is not
   (yet) in KEV.
3. **Vendor fix data before NVD guesses.** Where hosts were read with credentials,
   use the vendor's own fix data: Microsoft Security Response Center (MSRC) for
   Windows, OSV.dev distribution advisories for Linux packages (never NVD for Linux
   packages: distributions backport fixes, so NVD version ranges give false
   positives), and endoflife.date for products that no longer get fixes at all.
4. **Optional intel sharing.** MISP can ingest and correlate IOCs and community
   intel where the agency participates in a sharing community. Tooling here is
   team-run and illustrative.

## Weigh how sure each finding is

Prioritise on evidence strength as well as exploitation. Axoltek labels each CVE
finding with its confidence:

- **confirmed (credentialed)**: the installed version was read on the host and the
  vendor data says it is vulnerable. Act on these first.
- **likely (credentialed version)**: the version was read on the host, but the match
  is less exact (for example a per-user install or a loose product mapping).
- **potential (version-based)**: guessed from a network banner only. Never call it
  confirmed. A later credentialed read either confirms it (merged into one finding),
  rules it out (listed in the report's ruled-out appendix, not deleted) or leaves it
  unresolved.

A KEV-listed CVE that is only "potential" is still urgent to *check*, but the action
is "confirm on the host", not "this host is compromised".

## Decide with SSVC-style logic

Combine three axes into a decision, not a single number:

- **Exploitation** — active (KEV) / high EPSS / none observed.
- **Exposure** — internet-facing vs segmented vs internal-only.
- **Business impact** — criticality of the affected system and data.

Map the combination to **act now / schedule / defer**. A known-exploited flaw on an
exposed critical system is act-now even at moderate CVSS; a high-CVSS issue on an
isolated, low-value host with near-zero EPSS can be scheduled or deferred.

## Record findings

Write the enrichment back into `engagement/findings/` in the `risk-scoring` schema:
add KEV status, EPSS percentile, the SSVC-style decision, and the reasoning to each
affected finding, adjusting severity accordingly. Framework refs: CISA KEV, FIRST
EPSS, SSVC, NIST CSF Identify, CIS Control 7 "Continuous Vulnerability Management".
This skill explicitly complements and feeds `risk-scoring` — it changes severities
and sequencing, it does not create a separate finding set. Sequence via
`engagement-orchestrator`.

## Guardrails

- This is analysis of existing findings only (Tier 1); it does not scan, probe, or
  exploit anything to confirm exploitability.
- Threat intel ages fast — record the KEV/EPSS snapshot date so a stale enrichment is
  never mistaken for current. Intel older than 7 days must not be described as current.
- The existence of a public proof of concept never raises priority or shortens a
  deadline on its own; base the decision on KEV, EPSS, exposure and impact.
- Treat which specific systems carry exploited flaws as sensitive; handle per
  `safety-ruleset` and log the analysis run in `activity-log.md`.

## Run it with Axoltek

Most of this happens automatically: every report build enriches each CVE finding with
CISA KEV status, the EPSS score and an SSVC-style decision from the offline intel cache
(`data/intel-cache/`). Your job is to keep the data fresh and read the result honestly.

**GUI path.** Open the GUI (`easy-gui.bat` on Windows, `./easy-gui.sh` on Linux/macOS).

1. Check the **INTEL** pill on the **AI-Adversary Defence** card (`aad.title`, help id
   `aad`). FRESH = under 24 hours, STALE = up to 7 days, NOT CURRENT = older. When it is
   not FRESH, refresh before you rely on the ranking.
2. In the credentialed wizard, step 5 shows **Vulnerability data on this computer**
   (`wiz.cw_vuln_title`, help id `vulndata`). **Download the latest vulnerability data**
   (`wiz.cw_vuln_download`) fetches the public MSRC, OSV and endoflife.date data. Only
   public data is downloaded; nothing about the network is sent.
3. After a download, press **Re-check with latest vulnerability data**
   (`wiz.cw_rematch_btn`) under **Credentialed results** (help id `cred.results`). It
   re-matches offline with no new sign-in.
4. Open the report from **04 · Deliverables & Executive Hub** (`gui.card_deliverables`,
   help id `deliverables`). Findings show KEV, EPSS, the SSVC decision and the confidence
   badge.

There is no GUI button for the KEV fast lane or the government advisory feeds yet; use
the CLI below.

**CLI.** Run from the repository root. Before the `python -m axoltek...` commands, set
`$env:PYTHONPATH='tools'` in PowerShell or `PYTHONPATH=tools` in bash.

| Task | Command |
|---|---|
| Refresh KEV, Tor exit list and abuse.ch Feodo | `./tools/Update-Utilities.ps1 -UpdateThreatIntel` |
| Refresh EPSS and the NVD product index | `./tools/Update-Utilities.ps1 -UpdateCveFeed` |
| Refresh MSRC, OSV and endoflife.date | `./tools/Update-Utilities.ps1 -UpdateVulnContent` or `python -m axoltek.intel.vuln_content_sync` |
| Show vulnerability-data freshness (no network) | `python -m axoltek.intel.vuln_content_sync --status` |
| Re-match an engagement offline | `python -m axoltek.intel.host_vuln_match <eng> --rematch` |
| KEV emergency list with deadlines (offline) | `python -m axoltek.intel.kev_fastlane <eng>`; add `--delta-only` for CVEs added since the last KEV snapshot |
| Fetch government advisories, then match them to the inventory | `python -m axoltek.intel.advisories --update`, then `python -m axoltek.intel.advisories --engagement <eng>` |
| Rebuild the report with the new enrichment | `python -m axoltek.report.cli render <eng>` |

Downloads are explicit and need internet access. Matching and report builds are offline.

**Where things land.** Feed caches: `data/intel-cache/` (runtime only, never shipped,
freshness in `data/intel-cache/manifest.json`). Per engagement:
`<eng>/assets/host-vuln-status.json` (per-host, per-CVE status),
`<eng>/findings/f-vuln-cred-*.md` (credentialed), `<eng>/findings/f-vuln-*.md`
(potential, banner-based), `<eng>/findings/f-eol-*.md` (end of life),
`<eng>/intel/kev-emergency.json` and `<eng>/intel/kev-version-checks.json` (fast lane),
`<eng>/intel/advisory-matches.json` (advisories). The enriched view is in
`<eng>/report/`.

**Tier.** Tier 1. Downloading public feeds touches no target; all matching is local.

**How to verify.** `vuln_content_sync --status` and the INTEL pill give each feed's
age. The fast lane prints `KEV emergency items: N`; each item has a deadline in hours
(24 h for ransomware-linked KEV, 48 h internet-facing, 7 days internal by default). In
the report, check that KEV-listed findings carry the KEV mark and that "potential"
findings are not described as confirmed. If a feed is missing, say the related check
was not assessed.

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
