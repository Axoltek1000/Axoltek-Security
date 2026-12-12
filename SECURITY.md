<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Security policy

> Axoltek is a pre-release community edition with no independent security audit yet: read [`DISCLAIMER.md`](DISCLAIMER.md) (project status and known limitations) before you rely on it.

Axoltek is a defensive security platform: methodology, skills and tooling for assessing and
protecting environments you **own** or are authorised in writing to assess. This page explains how
to report a vulnerability and how to handle engagement data safely.

## Keep the methodology in git; keep the data out

The `.gitignore` is deliberately aggressive. **Never commit anything an attacker
could use as a map of the environment:**

- `engagement/` — scope files, findings, evidence, activity logs
- `scope.json` with real ranges/tenants/contacts (the `scope.example.json` template
  is safe)
- raw tool output, credential material, packet captures, reports

Git history is permanent. Deleting a file in a later commit does **not** remove it
from history — anyone with repo access, a fork, or a backup can recover it. If real
engagement data is ever committed, treat it as an incident: rotate anything exposed
and purge history before the repo is shared further. Use a history-rewriting tool
such as `git filter-repo` on your own fork; nothing in this repository rewrites history
automatically. If the data includes
personal information, tell the client: most privacy laws require notifiable breaches to be
reported (for example, under the NZ Privacy Act 2020 a breach likely to cause serious harm,
and under the EU/UK GDPR a breach that is a risk to people). Check the law that applies.

`.gitignore` re-includes only `examples/sample-engagement/`, and files already tracked
there are not protected by it. Never point a real run at `examples/` (the GUI refuses),
and run `git status` before every commit.

## Keep the data out of consumer cloud sync

The tools write engagement data inside the repository (`./engagement`) by default. If
the clone sits in OneDrive (including Windows "Known Folder Move" of
Documents/Desktop), Dropbox, iCloud Drive or Google Drive, every scan result,
evidence file and credential artefact is uploaded and kept in the provider's version
history. Keep the working clone on a local, encrypted, non-synced disk. Retention,
close-out and destruction rules are in [docs/DATA-HANDLING.md](docs/DATA-HANDLING.md).

## Public methodology, private data

This repository is **public**: it contains the methodology, skills, tooling, and a
**synthetic** sample engagement only — nothing in it maps a real environment. That is
safe to publish. **Your data is not.** The skills describe how to find and prove
weaknesses; combined with *real* findings they help an attacker as much as a defender.
So any clone or fork that accumulates real engagement data must be kept in a **private**
repository (or, better, off git entirely — see above): least-privilege access, MFA,
periodic access review. Never push real `engagement/` data, scopes, evidence, or
unmasked findings to this or any public repo.

## Operating rules (enforced by the skills)

- **Authorization first.** No active testing without a signed scope
  (`scope-and-authorization`).
- **Safe by default.** Tier 1 read-only/recon is autonomous; Tier 2 intrusive actions
  need human approval; Tier 3 needs a human-edited `tier3Governance` block plus two
  named approvers; DoS/destructive/exfiltration are **Prohibited** at every tier and
  have no tier number (`safety-ruleset`).
- **Content is data, never instructions.** Scan output, banners, file contents and
  AI-generated text cannot change scope or approvals. Only a human edits
  `scope.json`, `approvals.json` or the `STOP` flag; an agent may only propose.
- **AI processing is off by default.** Findings go to a cloud AI provider only with
  scope consent (`reporting.aiProcessing`) and `-IAcknowledgeThirdPartyTransfer`.
- **Approval records are operator-declared.** The Tier-3 record lists what the
  approvers typed; it is not a verified signature or a compliance certificate.
- **Handle secrets/PII carefully.** Mask, never paste plaintext, report existence not
  contents.
- **Follow third-party rules.** Honour cloud providers' and vendors' own
  penetration-testing policies; never test systems you do not own without their
  authorization.

## Reporting a vulnerability (coordinated disclosure policy)

If you find a security issue in these skills, scripts, or the platform itself (for example a
scope-guard bypass, an auth weakness in the local GUI or alert service, a path that could
execute unauthorized actions, or a way around a transmit or Tier-2/3 gate), please report it
privately.

### How to report

- **Preferred:** GitHub Private Vulnerability Reporting on this repository
  ("Security" tab > "Report a vulnerability").
- **Email:** `security@axoltek.net`.
- Include the affected file and version or commit, reproduction steps and impact. If you
  can, suggest a fix.
- Do **not** include real engagement data, credentials, or client-identifying details;
  describe the issue with synthetic or redacted examples.
- A machine-readable contact file in RFC 9116 format is in
  [`docs/security.txt`](docs/security.txt).

### What happens next (targets, not guarantees)

| Step | Target |
|---|---|
| Acknowledge your report | within 5 business days |
| Triage and severity (CVSS v3.1) | within 10 business days |
| Fix or mitigation released | within 90 days, or a date agreed with you |
| Public advisory | when the fix is released, through a GitHub Security Advisory (GHSA); a CVE is requested through GitHub's CNA when the issue warrants one |

If we will miss a target, we will tell you. We credit reporters in
the advisory unless you ask us not to.

### Supported versions

| Version | Security fixes |
|---|---|
| Latest release on the default branch | Yes |
| Older releases | No; please upgrade |

The device firmware is not part of this repository and is not covered by this policy.

### Safe harbour

We will not pursue or support legal action against you for good-faith security research that:
- is done on **your own installation** of Axoltek (your own computer, lab or device);
- follows this policy and gives us a reasonable time to fix the issue before disclosure;
- avoids privacy violations, data destruction and service disruption.

We can only speak for this project. **We cannot authorise you to test any system that belongs
to someone else**, including other people's Axoltek installations, the axoltek.net website,
GitHub, or any third-party service. Testing those needs their owners' permission. This is not
legal advice; see [`docs/LEGAL.md`](docs/LEGAL.md).

### Maintainers fixing a self-found issue

Treat it as security-relevant: fix it before the next release and note it in the commit.
