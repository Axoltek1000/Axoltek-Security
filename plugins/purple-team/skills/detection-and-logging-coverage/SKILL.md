---
name: detection-and-logging-coverage
description: >-
  Use to assess whether the blue team can actually see and detect attacks across
  an owned environment — log source completeness and gaps, SIEM/EDR coverage,
  detection rule quality, and coverage scored against MITRE ATT&CK. Mostly a
  read-only review of logging config, pipelines, and detection content. Requires
  scope-and-authorization; obeys safety-ruleset.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Detection and Logging Coverage

Prevention eventually fails, so the real question is whether the environment can
see the attacker once they are inside. This skill measures detection honestly:
which log sources exist, which are missing, whether the SIEM/EDR actually ingests
and alerts on them, and how much of the ATT&CK matrix is genuinely covered — not
just licensed.

**Preconditions:** scope passed, in-scope log sources, SIEM/EDR tenants, and
detection repos are named in `engagement/scope.md`, and you operate under
`safety-ruleset`. Reviewing logging config, pipelines, and detection content is
Tier 1 (read-only, autonomous). Generating live telemetry to test a detection is
intrusive and belongs to `adversary-emulation-and-attack-mapping` under Tier 2
(explicit human approval). No disabling of logging, no log deletion, no
destructive or exfiltration actions ever (Prohibited at every tier).

## Inventory log sources and find the gaps

- Enumerate sources by domain: endpoints (EDR, Sysmon, PowerShell/script-block),
  Active Directory and identity (DC security logs, Entra sign-in/audit), cloud
  (control-plane and data-plane audit), and network (firewall, DNS, proxy, NetFlow).
- For each, confirm it is enabled, forwarded, parsed, and retained for a useful
  window. A source that logs locally but never reaches the SIEM is a blind spot.
- Flag the classic gaps: no command-line/process logging, PowerShell logging off,
  DNS and proxy not captured, cloud audit trails disabled or short-retention.

## Assess SIEM/EDR and detection rule quality

- Confirm ingestion actually lands and is queryable; check parsing so fields are
  usable, not raw blobs. Broken parsing silently defeats good rules.
- Review detection content for coverage and quality: are rules mapped to ATT&CK
  techniques, tuned against false positives, and alerting to a monitored queue?
- Distinguish "a rule exists" from "the rule would fire and be triaged." Alert
  fatigue and unmonitored queues are findings in their own right.

## Score coverage against ATT&CK

- Build a coverage heatmap across ATT&CK tactics/techniques relevant to the
  environment, weighting by likely adversary behaviour rather than raw count.
- Team-run, illustrative tooling: Sigma / sigma-cli (portable, reviewable detection
  rules), MITRE ATT&CK Navigator (coverage heatmaps), DeTT&CT (data-source and
  detection scoring), Wazuh (open SIEM/XDR for reference telemetry). Record tool +
  version; these support the review, they do not attack anything.
- Pair with `adversary-emulation-and-attack-mapping`: emulate a technique, then
  confirm here whether the log source captured it and the detection fired.

## Record findings

Write each into `engagement/findings/` in the `risk-scoring` schema: what, where
(masked source/host counts, tenant), evidence (config excerpt, coverage score, or
tool ID plus your note), business impact (what an attacker could do unseen),
remediation (enable source, fix forwarding/parsing, add or tune detection), and
framework refs (MITRE ATT&CK technique IDs, NIST CSF 2.0 Detect, CIS Controls 8
"Audit Log Management" and 13 "Network Monitoring and Defense", NZISM event logging
and auditing).

## Run it with Axoltek

Axoltek helps in three ways: it writes draft detection rules for every finding when it
builds the report, it has a Tier 3 canary that checks whether a harmless command is
logged and alerted, and it maps findings to the frameworks you choose. It does not
connect to your SIEM or EDR and never deploys a rule.

**GUI path (start the dashboard with `tools/easy-run.ps1 -Gui`):**

1. Card **"04 · Deliverables & Executive Hub"** (label `gui.card_deliverables`, help
   `deliverables`) → **"Technical Markdown Report"** (label `gui.deliv_md`): includes
   the generated Sigma and SIEM detection rules next to the findings.
2. **"Frameworks in the report"** (label `wiz.fw_title`, help `frameworks`): choose
   the frameworks the findings are mapped to. This shows how findings relate to
   controls. It is not a certification, an audit or a compliance verdict.
3. **"Auditor evidence pack"** (label `wiz.pack_title`, help `auditorpack`): a zip for
   your auditor with the scope, the method, the mapped findings and tamper-evident
   fingerprints of the evidence.
4. To test that logging really works end to end, use the Tier 3 task
   `T3-PURPLE-TELEMETRY-01` (card **"02 · Execution Tier & Governance"**, help
   `tier.tasks`). That step belongs to `adversary-emulation-and-attack-mapping`.
5. Card **"Security Tools"** (label `gui.card_tools`, help `tools`) can install the
   review tools named above (sigma-cli, ATT&CK Navigator, DeTT&CT, Wazuh).

**CLI:**

```powershell
# Build the report; this also writes the detection rules and the attack graph
./tools/build-report.ps1 -EngagementDir ./engagement
python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,PCI-DSS-4.0.1

# Auditor evidence pack for the mapped findings
python -m axoltek.report.cli auditor-pack ./engagement --frameworks ISO-27001-2022 --lang en
```

The built-in Agentic Intrusion rule pack and the AI-scanner log fingerprinting are
covered by `detection-as-code-and-sigma`.

**Where the outputs land (engagement folder):**

- `assets/detections/sigma/<finding-id>.yml`: one portable Sigma rule per finding.
- `assets/detections/sentinel/<finding-id>.kql` and
  `assets/detections/splunk/<finding-id>.spl`: the same rule as Microsoft Sentinel and
  Splunk queries.
- `assets/remediation/`: review-before-run fix scripts (never run automatically).
- `report/auditor-evidence-pack.zip`: the auditor pack (default path).

**Tier:** building reports, rules and the pack is Tier 1 (nothing touches a target).
Generating live telemetry is Tier 3 in Axoltek.

**How to check the result:**

- Count the files in `assets/detections/sigma/`: there should be one per finding.
- Treat every generated rule as a **draft**. Read it, test it in a non-production
  SIEM workspace and tune it before anyone deploys it. A generated rule is not proof
  that coverage exists.
- Report coverage only for rules that were deployed, fired on a test and reached a
  monitored queue.

## Guardrails

- Read-only throughout: review configuration and content; never disable logging,
  delete logs, or modify detection rules in production during the assessment.
- Do not export raw logs off-site; work in place or with agreed masked samples,
  and treat any captured secrets per `safety-ruleset` (mask, never paste).
- Generating test telemetry is Tier 2 — hand it to
  `adversary-emulation-and-attack-mapping`. Log every action in `activity-log.md`;
  escalate uncertain steps via `engagement-orchestrator`.

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
