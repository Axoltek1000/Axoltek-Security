---
name: backup-and-ransomware-resilience
description: >-
  Use to assess whether an owned organisation could actually recover from a
  ransomware or destructive attack — judged by the 3-2-1-1-0 rule, immutable and
  air-gapped copies, backup coverage of critical systems, RPO/RTO fit, protection
  of the backup system itself, and above all evidence of tested restores. Assessed
  by configuration, documentation, and restore-test evidence review only; never
  by simulating ransomware or encrypting real data.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Backup and Ransomware Resilience

The only honest measure of ransomware resilience is whether the agency can
restore, quickly enough, from copies the attacker cannot reach. This skill
assesses that recovery capability by reviewing backup design, coverage, and —
most importantly — evidence that restores have actually been tested. A backup
that has never been restored is a hope, not a control.

**Preconditions:** scope passed, in-scope backup systems, critical-system
inventory, and restore-test records named in `engagement/scope.md`, and you
operate under `safety-ruleset`. Reviewing backup configuration, documentation,
and restore-test evidence is Tier 1 (read-only, autonomous). **Resilience is
assessed by review ONLY.** Simulating ransomware, encrypting or deleting real
data, deploying test malware, or triggering a destructive event against the
environment is Prohibited at every tier — no exceptions.

## Assess backup design against 3-2-1-1-0

Review the design, evidenced by configuration and documentation:

- **3 copies, 2 media, 1 offsite** — at least three copies of data, on two
  different media types, with one held offsite. Confirm this from config, not
  from the vendor brochure.
- **1 offline/immutable** — at least one copy air-gapped or immutable (WORM /
  object-lock), so an attacker with domain access cannot encrypt or delete it.
- **0 restore errors** — restores have been tested and complete cleanly. This is
  the number that matters most and the one most often missing.

## Assess coverage, objectives, and protection of the backup system

- **Coverage.** Confirm backups actually include the critical systems and data
  the business depends on — identity, key applications, databases, configuration,
  and cloud data — not just the easy file servers.
- **RPO/RTO vs need.** Compare recovery-point and recovery-time objectives with
  the business's stated tolerance. A 24-hour RPO on a system that cannot lose an
  hour is a finding, however good the backups otherwise are.
- **Protect the backup system itself.** Backups are a prime ransomware target:
  check separate credentials, that the backup infrastructure is not domain-joined
  to the same AD it protects, MFA on backup consoles, and restricted network
  reach. Attackers delete backups before encrypting.

## Assess tested restores (the decisive evidence)

- Require evidence of restores actually performed: dates, scope, who ran them,
  time taken, and whether they met RTO. Prefer isolated full-system recovery
  drills over single-file spot checks.
- Confirm the tested procedure matches what the IR plan assumes — this links
  directly to `incident-response-readiness`, where recovery is a lifecycle phase.
- Team-run, illustrative approach: review backup-product reports, immutability
  and object-lock settings, and restore-drill records. No tool detonates or
  encrypts anything; resilience conclusions come from config and evidence.

## Record findings

Write each into `engagement/findings/` in the `risk-scoring` schema: what, where
(masked system/repository reference), evidence (config excerpt, immutability
setting, or restore-test record — never simulated-attack output), business impact
(unrecoverable data, RTO breach, backups deletable by an intruder), remediation,
and framework refs — ASD Essential Eight "Regular Backups" (maturity level 0-3);
NIST CSF 2.0 Recover; CIS Control 11 (Data Recovery); NZISM; NZ PSR. De-duplicate
by root cause and mark unverified items as `candidate` (plausible).

## Guardrails

- Never simulate ransomware, encrypt or delete real data, or trigger a
  destructive event (Prohibited at every tier). Resilience is judged by design, config,
  and restore-test evidence — nothing here detonates anything.
- Read-only throughout: do not initiate restores that overwrite production, alter
  backup schedules, or change retention during the assessment.
- Do not export backup data off-site; work from reports and agreed masked samples,
  and treat any captured secrets per `safety-ruleset`. Log review steps in
  `activity-log.md`.
- Links to `incident-response-readiness` for the recovery phase; score via
  `risk-scoring`, benchmark via `maturity-benchmark`, and report to
  `engagement-orchestrator`.

## Run it with Axoltek

**Methodology only, no built-in automation for the backup review itself.** No Axoltek
collector reads backup products, immutability or object-lock settings, or restore-test
records today. The Tier 2 credentialed checks (`credentialed-host-collection`) read update
and security settings on Windows and Linux computers; they do not inspect backup jobs.
Do this review by hand with the steps above, then use Axoltek to record, map and hand over
the results.

**Getting the evidence.** Ask the user to open the backup console themselves and export
the job, coverage, immutability and restore-drill reports to a file. Never ask them to
share a backup-console or service-account password, and never type one into a command.
If a report shows secrets or personal data, mask them before they go into
`engagement/evidence/`.

**GUI path.** Open the GUI (`easy-gui.bat` on Windows, `./easy-gui.sh` on Linux/macOS)
and go to the **04 · Deliverables & Executive Hub** card (label key
`gui.card_deliverables`, help id `deliverables`).

1. Under **Frameworks in the report** (`wiz.fw_title`, help id `frameworks`), tick the
   frameworks that cover backups, for example ASD Essential Eight (Regular backups),
   NIST CSF 2.0 (Recover) and CIS Controls v8 (Control 11), then press
   **Save framework choice** (`wiz.fw_save`). This maps findings to controls. It is not a
   certification or a compliance verdict.
2. Under **Auditor evidence pack** (`wiz.pack_title`, help id `auditorpack`), press
   **Build auditor evidence pack** (`wiz.pack_build`) to give an auditor your restore-test
   evidence with tamper-evident fingerprints. Tick **Include the evidence files** only if
   the auditor needs them and you are allowed to share them.

**CLI.** Run from the `tools` folder:

| Task | Command |
|---|---|
| Report with backup frameworks | `python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,NIST-CSF-2.0,CIS-Controls-v8` |
| Board or insurer version | add `--variant board` or `--variant insurer` (insurers ask about tested restores) |
| Auditor evidence pack | `python -m axoltek.report.cli auditor-pack ../engagement --frameworks ASD-Essential-Eight,NIST-CSF-2.0 --lang en` |
| Log retention checklist (shared with IR) | `python -m axoltek.response dfir --engagement ../engagement --os windows,linux` |

**Where things land.** Your findings go in `engagement/findings/`, supporting exports in
`engagement/evidence/`. The report is written to `engagement/report/posture-report.html`
(and `.md`), the pack to `engagement/report/auditor-evidence-pack.zip`, the retention
checklist to `engagement/response/log-retention-assessment.json`.

**Tier.** Tier 1: review of configuration and documents only. Nothing here restores,
encrypts, deletes or simulates an attack.

**How to verify.** Open the report and check that each backup finding appears with its
Essential Eight / CSF / CIS mapping and the right confidence (a restore you saw evidence
for is confirmed; a claim with no restore record stays `candidate`). Open the evidence
pack and confirm its manifest lists the restore-test files you added.

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
