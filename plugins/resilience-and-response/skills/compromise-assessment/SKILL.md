---
name: compromise-assessment
description: >-
  Use to check whether owned systems already show signs of compromise: outbound
  call-home and beaconing connections, unexpected persistence, suspicious egress to
  webhook/tunnel/OAST/LLM-API services, leftovers after a late patch of a known
  exploited flaw (post-patch hunt), and LLMjacking spend anomalies. Works from
  read-only telemetry and exported logs (Zeek, Suricata, Windows DNS, EVTX, Entra,
  M365, CloudTrail, Azure Activity); never attacks, cleans up or contains anything.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Compromise Assessment

A clean vulnerability scan does not prove nobody is already inside. This skill looks for
what an intruder leaves behind: programs calling home on a regular beat, new services and
scheduled tasks, new administrators, new SSH keys, web shells, and cloud or AI accounts
spending money nobody approved. The output is a set of leads with honest confidence, not a
verdict that a system is "clean" or "owned".

**Preconditions:** scope passed, in-scope hosts and log sources named in
`engagement/scope.md`, and you operate under `safety-ruleset`. Collecting read-only
telemetry on the computer running Axoltek and importing logs that an administrator has
exported is Tier 1. Collecting from other computers is Tier 2 and goes only through the
credentialed wizard or a fixed, hash-pinned collector bundle. Removing malware, killing
processes, blocking traffic or disabling accounts is containment, not assessment: hand it
to `containment-and-dfir` (Tier 3, two approvers).

## Collect telemetry

- **This computer.** Live sockets and the process behind each (path, SHA-256, signature),
  persistence (services, Run keys, scheduled tasks), and the DNS cache.
- **Other computers.** Use `credentialed-host-collection` (Tier 2). The user types their
  own sign-in details into the GUI wizard; Linux uses SSH keys only and the user approves
  each host-key fingerprint in the GUI before the first connection. A changed key blocks
  the host until someone checks why. Never ask for a password in chat and never put one on
  a command line.
- **Network and identity logs.** Import exports rather than reaching into systems:
  Zeek `conn.log`, Suricata `eve.json`, Windows DNS logs, Windows EVTX saved as XML or
  JSON, Entra sign-in exports, Microsoft 365 Unified Audit Log, AWS CloudTrail and Azure
  Activity logs. File content is treated as untrusted data; XML with DOCTYPE/ENTITY
  declarations is refused. Identifiers can be masked with stable tokens before storage.

## Analyse

- **Flow classification.** Each outbound flow is labelled MALICIOUS, SUSPICIOUS, UNKNOWN
  or LEGITIMATE. A hit on threat intelligence (abuse.ch, Tor exit list) sets a MALICIOUS
  floor that no other signal can lower. Unsigned binaries in temp folders and odd parent
  processes raise suspicion.
- **Beaconing.** Regular connections with low jitter (standard deviation divided by mean
  interval below about 0.15) look automated. Many update agents beacon too, so check the
  process and destination before calling it hostile.
- **Egress categories.** Destinations are sorted into webhook, OAST, tunnel and LLM-API
  services, the channels an AI-assisted intruder uses to exfiltrate or take orders.
- **Post-patch hunt.** After a known-exploited (KEV) flaw is patched late, look between
  the disclosure date and the patch for new web-root scripts, new local or AD admins, new
  tasks, services and `authorized_keys`, and suspicious egress. Each check reports
  `pass`, `fail` or `not_assessed`, so missing data shows as "Not assessed", never as a pass.
- **LLM spend.** From provider usage exports (OpenAI, Anthropic, Azure OpenAI, Bedrock,
  LiteLLM): spend spikes, new keys, new models, new regions and key churn. Billing APIs are
  deliberately not called.

**Feeds matter.** The classifier and egress lists use the local intel cache. Check its
freshness first (`intel-feed-management`); stale feeds mean fewer hits, which is not the
same as fewer threats. Say so in the report when the cache is old.

## Record findings

Write each into `engagement/findings/` in the `risk-scoring` schema: what, where (masked
host and process), evidence (flow record, hash, persistence entry, log line reference),
business impact, remediation, and framework refs (MITRE ATT&CK technique, NIST CSF 2.0
Detect DE.CM / DE.AE, CIS Control 13). Confidence is explicit:

- **Confirmed** only when a human has checked the evidence, for example the hash is known
  malware, the persistence entry has no business owner, or the admin was never approved.
- **Potential** (`candidate`) for everything else, including a MALICIOUS classifier label
  that nobody has looked at yet and beacons that may be legitimate updaters.

If you find signs of an active intrusion, stop and tell the user plainly. Move to the IR
plan (`incident-response-readiness`) and `containment-and-dfir`; start the breach clocks
there.

## Guardrails

- Read-only. Never delete files, kill processes, block addresses or disable accounts from
  this skill. Containment is Tier 3 with two named human approvers.
- Never run the collector in demo mode for a real engagement, and never present built-in
  example flows as results.
- Never paste raw logs, tokens, API keys or personal data into chat; mask per
  `safety-ruleset`. Log each step in `activity-log.md`.
- Pair with `detection-and-logging-coverage` (could they have seen it?),
  `threat-intel-and-vuln-prioritisation` (KEV), `attack-graph-and-tempo` (how fast it
  moved), and report to `engagement-orchestrator`.

## Run it with Axoltek

**GUI path.** Open the GUI (`easy-gui.bat` on Windows, `./easy-gui.sh` on Linux/macOS).
A normal run with **Run Security Assessment** (`gui.btn_run`), followed in the
**Execution Stepper & Live Status** card (`gui.card_stepper`, help id `stepper`), collects
call-home telemetry from the Windows computer running Axoltek during the host audit phase.
The report then shows the outbound-flows section and the flows in the attack graph. For
other computers, use **Look inside your computers (credentialed checks)**
(`wiz.cw_title`, help id `cred.wizard`, Tier 2).

There is no dedicated compromise card yet. The GUI has a read-only data endpoint for
flows, but when no telemetry file exists it returns built-in example flows: never quote
those as findings. Use the report or the files below.

**CLI.**

| Task | Command |
|---|---|
| Collect this computer's telemetry (Windows, PowerShell 7) | `pwsh -File tools/runner/Invoke-CompromiseCollector.ps1 -EngagementDir ./engagement` (never add `-DemoMode` for real work) |
| Rebuild the report with the flows | `python -m axoltek.report.cli render ../engagement` (from the `tools` folder) |

The post-patch hunt and LLM-spend analysis have no command of their own yet; call the
Python functions from the `tools` folder:

```
python -c "from axoltek.compromise import post_patch_hunt as h; b=h.load_collection('hunt-bundle.json'); assert b, 'hunt-bundle.json missing or empty'; print(h.write_hunt(h.run_post_patch_hunt(b, '2026-01-15', cve='CVE-YYYY-NNNNN'), '../engagement'))"
python -c "from axoltek.compromise import llm_spend as s; r=s.analyse_spend(s.import_usage('usage-export.csv')); print(s.write_spend_findings(r, '../engagement'))"
```

`hunt-bundle.json` holds the data you collected from each computer: either one object per
host (a single object or a list) or `{"hosts": [...]}`. Each host object has `hostname`,
`collected_at`, `web_root_files`, `local_admins` and/or `ad_admins`, `scheduled_tasks` and
`services` (or a `persistence` snapshot), `authorized_keys`, `connections` and `dns_cache`.
Any field you leave out makes that check `not_assessed`. Replace `2026-01-15` with the
date the weakness was made public and `CVE-YYYY-NNNNN` with its CVE number.

`hunt_for_kev_items` runs the hunt for every KEV item in `engagement/intel/kev-emergency.json`
that is marked patched, and only proposes state updates.

**Where things land.** `engagement/assets/call-home-telemetry.json` and
`engagement/assets/persistence-inventory.json` (with `"synthetic": false` for real data),
hash-chained entries in `engagement/evidence/evidence-manifest.jsonl`,
`engagement/findings/post-patch-hunt.json`, `engagement/findings/llm-spend-anomalies.json`,
and the report in `engagement/report/`.

**Tier.** Tier 1 for this computer and for imported logs. Tier 2 for collection from other
computers (credentialed wizard, host-key approval, no passwords in chat). Containment is
not part of this skill.

**How to verify.** Check `"synthetic": false` in the telemetry file. In the report, the
outbound-flows counts should match the file. Every hunt check should be `pass`, `fail` or
`not_assessed`; report each `not_assessed` honestly as a gap in what was looked at. Do not report
`summary.verdict: clean` as an all-clear when `summary.not_assessed` is above 0: say how
many checks could not be assessed and why (usually the data was not collected).

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
