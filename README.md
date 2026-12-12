<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

<p align="center">
  <strong>English</strong> ·
  <a href="docs/i18n/es/README.md">Español</a> ·
  <a href="docs/i18n/fr/README.md">Français</a> ·
  <a href="docs/i18n/de/README.md">Deutsch</a> ·
  <a href="docs/i18n/it/README.md">Italiano</a> ·
  <a href="docs/i18n/pt/README.md">Português</a> ·
  <a href="docs/i18n/ja/README.md">日本語</a> ·
  <a href="docs/i18n/ko/README.md">한국어</a> ·
  <a href="docs/i18n/zh-Hans/README.md">简体中文</a> ·
  <a href="docs/i18n/zh-Hant/README.md">繁體中文</a>
</p>

<p align="center">
  <img src="docs/assets/brand/hero-banner.webp" alt="The Axoltek axolotl emblem glowing at the centre of a protective shield, linked by circuit lines to a server, laptop, router, phone, tablet and smart speaker, while red shards break apart at the shield's edge" width="100%">
</p>

# Axoltek

<p align="center">Find it. Contain it with people in charge. Undo what can be undone.</p>

<p align="center">🌐 <a href="https://www.axoltek.net">www.axoltek.net</a></p>

Axoltek is a local-first security platform for the networks, computers and cloud accounts you own or are
authorised to assess. It checks your security posture, watches for known attack patterns, and when something
looks wrong it asks two people before any high-impact action. It runs on your own computer, explains itself in
plain language, and keeps a tamper-evident record of what was decided and done.

<p align="center">Local-first · Human-in-the-loop · Two-person approvals · 10 languages · Apache-2.0</p>

> [!IMPORTANT]
> **Project status: pre-release community edition.** Axoltek has not yet been used in production or
> commercially, and it has not had an independent security audit or penetration test. Try it in a lab or
> another non-critical environment first, and use it alongside your existing security tools, not instead of
> them. Live actions stay in dry run until you switch them on, and approving one is your decision. Before you
> rely on Axoltek, read [`DISCLAIMER.md`](DISCLAIMER.md), including its
> [known limitations](DISCLAIMER.md#known-limitations).

<p align="center">
  <a href="docs/assets/brand/teaser.mp4"><img src="docs/assets/brand/teaser-preview.webp" alt="Animated preview of the Axoltek teaser video. Select it to open the 10-second video." width="720"></a>
  <br>
  <sub>10-second teaser (no audio)</sub>
</p>

## See a sample report

<p align="center">
  <a href="docs/samples/axoltek-sample-posture-report.html"><img src="docs/samples/sample-report-preview.webp" alt="Top of a sample Axoltek security report: key numbers such as a risk score of 81 out of 100 and the number of high and medium findings, and a ring chart of findings by severity" width="720"></a>
</p>

This is what a finished Axoltek report looks like. It was made from a made-up organisation, so every name, address and finding in it is invented. It shows key numbers and charts for leaders, a world map of internet-facing services, how an attacker could chain the problems together, a roadmap for fixing them, and the full technical detail.

<p align="center">
  <a href="docs/samples/axoltek-sample-posture-report.pdf"><strong>⬇ Download the sample report (PDF)</strong></a><br>
  <sub>About 2 MB · fictional data for demonstration only</sub>
</p>

You can also [open the sample report as HTML](docs/samples/axoltek-sample-posture-report.html). GitHub shows HTML files as code, so download it and open it in your web browser.

---

## Why Axoltek

The axolotl regrows what it loses. Axoltek is built around the same idea: a problem is found, it is contained
only when people approve, and most changes can be put back; the card says when one cannot. Software does the
watching and the paperwork. People make the decisions.

For depth on every feature, command and safety rule, read the [full guide](docs/GUIDE.md),
[`QUICKSTART.md`](QUICKSTART.md) and the user guides in [`docs/user/`](docs/user/README.md).

## Key features

<p align="center">
  <img src="docs/assets/brand/capabilities-grid.webp" alt="Nine illustrated tiles, each showing the axolotl mascot: a glowing AI brain inside a small house-shaped computer; two hands turning two keys at once; a phone, smart speaker and watch under a dome on a home network; a radar sweep finding a red point on a network map; a threat sealed inside a glass cube; the axolotl regrowing its arm; a chain of sealed glass blocks; a hand reaching for a decoy treasure chest; and speech bubbles in many colours" width="100%">
</p>

| | | |
|---|---|---|
| **1. Local AI that fits your hardware.** The app reads this computer's memory and graphics hardware and suggests an open-model size that fits, within your AI policy. | **2. People approve.** High-impact actions need two different named people, each on their own enrolled device. | **3. Approve from your phone or tablet.** Each approver enrols their own phone or tablet through a one-time link sent to their own alert channel. Live actions also need a code from that phone's authenticator app. The phone uses its browser, an authenticator app and an alert app such as ntfy: there is no Axoltek app to install. |
| **4. Live detection.** Nine warning checks (D1-D9) look through imported logs and incoming alerts for known attack patterns. | **5. Containment.** Code-built plans act through connectors such as Microsoft Entra ID, Microsoft Defender, AWS IAM, Active Directory, OPNsense and host firewalls. Dry run by default. Live mode currently needs Windows, where the connector secrets vault runs. | **6. Undo and restore.** Steps that can be undone have their own undo, and the card says plainly when a step cannot be undone. Every block has an end time. A rollback is a new plan that two people approve. |
| **7. Tamper-evident record.** Incident threads, runs and audit logs are hash-chained and sealed on this computer. When a record no longer matches its seal, the war room stops updates and says so. This detects changes; it cannot stop someone with the same computer account from making them. | **8. Decoys and tripwires.** Axoltek suggests where a decoy would catch an intruder early. Two people approve it and a person places it. | **9. Plain language, 10 languages.** Cards come with help in plain words. The app, its help text and the report chrome come in 10 languages. |

## How the war room works

<p align="center">
  <img src="docs/assets/brand/war-room-story.webp" alt="Four panels: the axolotl spots a red alert on a network map on a desk monitor; a person weighs three choices shown as a shield, a lock and an undo arrow; a second person approves on a tablet from the sofa; both people watch the threat sealed in a hexagon next to a chain of sealed record blocks" width="100%">
</p>

1. **Signal.** A warning check finds a known attack pattern in the logs or alerts it was given. It proposes
   containment only when two independent sources agree; otherwise it watches or gives advice.
2. **Proposal.** Axoltek opens an incident and shows a decision card in plain words: what is happening, what
   approving would do, the risk of acting and of waiting, and whether it can be undone. The plan is built by code
   from a fixed map. The optional local AI can reword the card, but it never chooses the action.
3. **Second approval.** The first person approves on their device. Nothing runs until a second, different person
   approves on a second, different device, such as their own enrolled phone or tablet.
4. **Run and check.** Each step is checked before and after it runs. If a step fails, its own undo runs once (where
   one exists and is safe to run on its own) and the card goes back to the people. Everything is written to the
   hash-chained record.

## What it does well

- **Posture scanning and reports.** Read-only discovery across 12 domains, from network and identity to cloud and
  AI services, with stricter tiers behind human approval. Reports in HTML (dark or light), print-to-PDF and Markdown.
- **Credentialed checks.** With an account you provide and a written authorisation record, it reads installed
  software, updates and settings on Windows (WinRM) and Linux (OpenSSH) computers, and changes nothing.
- **Offline vulnerability matching.** Download vulnerability data once (Microsoft, OSV.dev, endoflife.date), then
  match it on your own computer, so a finding can say Confirmed instead of Potential.
- **Guided remediation.** Fix guidance for every finding, a signed command catalogue, and review-before-run
  exports. Nothing is applied on its own: running a fix stays on the human-approved path.
- **Compliance mapping and evidence packs.** Findings map to frameworks such as ISO/IEC 27001, SOC 2, PCI DSS,
  NIST CSF 2.0 and CIS Controls v8, and an auditor evidence pack bundles the evidence. This supports your
  readiness work; it is not an audit.
- **Offline-ready data.** Threat catalogues and downloaded vulnerability data keep working without an internet
  connection.
- **GUI-first.** After start-up, normal use needs no file editing, no environment variables and no console.
- **Privacy.** No telemetry is sent to the project. Cloud AI is off by default.

## Security by design

- **AI never authorises.** The AI may suggest or reword. It cannot grant scope, approve, or run anything.
- **Human gates.** Intrusive checks need a named person's approval; the strictest tier and live containment need
  two different people.
- **Fail closed.** A missing, unreadable or tampered setting or record means "no": live mode falls back to dry
  run, and a record that no longer matches its seal stops war-room updates.
- **One narrow automatic action.** Only if you opt in: when someone uses a registered decoy, Axoltek can disable
  that decoy and briefly block the outside address that used it. Every other action waits for people.
- **No telemetry.** Axoltek sends nothing to the project. Besides the systems you scan and the connectors you set
  up, data leaves your computer only through channels you switch on: cloud AI (off by default), your own alert
  channels (for example ntfy), and downloads of threat-intelligence, vulnerability data and AI models.
- **Strict Content Security Policy.** The app and reports load no outside scripts, fonts or CDNs.
- **Emergency Stop.** One button halts a run and refuses new ones until a person clears it.

How to report a vulnerability: [`SECURITY.md`](SECURITY.md).

## Quick start

Use Axoltek only on systems you own or have written permission to assess.

You need Python 3.11 or later. See [`INSTALL.md`](INSTALL.md) for the one-time setup.

**Windows:** double-click `easy-gui.bat`.

**macOS / Linux:**

```bash
bash easy-gui.sh
```

The app opens in your browser through a private sign-in link that works once. Everything else (scope, approvers,
testing window, approvals) happens in the app. Phones and tablets reach Axoltek at an address you set up in the
app. By default the alert service listens only on this computer; read the
[known limitations](DISCLAIMER.md#known-limitations) before you make it reachable from a phone.

Posture scanning and reports run on Windows, macOS and Linux. Live containment currently needs Windows, because
the connector secrets vault is Windows-only.

- Installing and checking the tools: [`INSTALL.md`](INSTALL.md)
- Your first assessment, step by step: [`QUICKSTART.md`](QUICKSTART.md)
- Plain-language user guides: [`docs/user/`](docs/user/README.md)
- The full guide (architecture, scope presets, safety model, console use): [`docs/GUIDE.md`](docs/GUIDE.md)

## Compliance

Axoltek helps your organisation collect evidence and find gaps on the way to your own audit. It maps findings to
framework controls and bundles evidence for an auditor. It is not an audit opinion, an attestation or a
certification, and using it does not make anyone meet a standard. The honest position, scheme by scheme:
[`docs/COMPLIANCE-AND-CERTIFICATIONS.md`](docs/COMPLIANCE-AND-CERTIFICATIONS.md).

## Licensing at a glance

Axoltek's own code, documentation and data are licensed under the [Apache License 2.0](LICENSE)
(`Apache-2.0`).

| Topic | What applies |
|---|---|
| Using, changing and sharing the code | Allowed for any purpose, including commercial use, free of charge, under the [Apache License 2.0](LICENSE) |
| When you share copies or changed versions | Include [`LICENSE`](LICENSE), keep the copyright, patent, trademark and attribution notices and the [`NOTICE`](NOTICE) file, and mark the files you changed |
| The Axoltek name, logo and mascot | Reserved: they are trademarks of Axoltek, and all rights in them are reserved. The Apache License grants no right to use them (section 6), except to describe where the work comes from and to reproduce the `NOTICE` file. See [`TRADEMARKS.md`](TRADEMARKS.md) |
| Brand media (banner, illustrations, teaser video, logo files) | Reserved (all rights reserved): [`LICENSES/LicenseRef-Axoltek-Brand-Assets.txt`](LICENSES/LicenseRef-Axoltek-Brand-Assets.txt). You may show them unmodified in an unmodified copy of this repository, or in news, reviews, education or research, and you may show and share the logo as unmodified Axoltek renders it in the app and in its reports. For anything else ask `brand@axoltek.net` |
| Third-party components and data | Each keeps its own licence: [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) |
| Axoltek handheld device firmware | Not in this repository and not covered by the Apache License 2.0: it is proprietary and unpublished |

Axoltek is provided "AS IS", without warranty, under sections 7 and 8 of the licence; see
[`DISCLAIMER.md`](DISCLAIMER.md). For enterprise use, support or partnership questions, see
[`SUPPORT.md`](SUPPORT.md) (`licensing@axoltek.net`).

*This summary is not legal advice; [`LICENSE`](LICENSE) prevails.*

## Contributing

Contributions are welcome, and the official repository is curated by the Axoltek maintainers.

- Pull requests are merged only by maintainers, at their discretion; they may decline or close any pull request.
- Open an issue first for new features, new dependencies, changes to a safety gate or other large changes. Small
  fixes, docs and translations can go straight to a pull request.
- Contributions come in under the Apache License 2.0 and a short, light
  [Contributor License Agreement](CLA.md) (version 2.0): you keep the copyright in your work and give Axoltek a
  broad licence to use it, including in future releases. Accept it by ticking the box in the pull-request template.
  Every commit also needs a DCO `Signed-off-by:` line.
- Automated or unattended pull requests (mirror syncs, bot refactors, unattended AI agents) are closed without
  review. The project's own Dependabot updates are the only exception.
- You may fork the repository under the Apache License 2.0. If you distribute or publish a modified version, it
  must use its own name and remove or replace the brand media. No fork, mirror or sync is an official source of Axoltek, and changes come back only through a normal,
  reviewed pull request.

Help with the [known limitations](DISCLAIMER.md#known-limitations) is especially welcome. Read
[`CONTRIBUTING.md`](CONTRIBUTING.md), [`GOVERNANCE.md`](GOVERNANCE.md) and the
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md). Questions and help: [`SUPPORT.md`](SUPPORT.md).

## Security

Please report vulnerabilities privately, through GitHub private vulnerability reporting or
`security@axoltek.net`, never in a public issue. Details and response targets: [`SECURITY.md`](SECURITY.md).

## Translations

English is the authoritative text. The other nine languages are machine-translated and not yet reviewed by native
speakers; corrections are very welcome. Only the English [`LICENSE`](LICENSE), [`NOTICE`](NOTICE),
[`CLA.md`](CLA.md), [`TRADEMARKS.md`](TRADEMARKS.md), [`DISCLAIMER.md`](DISCLAIMER.md) and the licence texts in
[`LICENSES/`](LICENSES/) are binding; translated summaries are for convenience, and if they differ, the English
text prevails. How to help: [`docs/i18n/TRANSLATING.md`](docs/i18n/TRANSLATING.md).

## Trademarks

Axoltek(TM), the logo and the axolotl mascot are unregistered trademarks of Axoltek. The Apache License 2.0
grants no trademark rights. You may fork this repository; if you distribute a modified version, mark the files you
changed, give it a different, non-confusing name, remove or replace the brand media, and keep the
[`NOTICE`](NOTICE) file. Other product names are trademarks of their owners, used only to say what Axoltek works
with; no affiliation or endorsement is implied. See [`TRADEMARKS.md`](TRADEMARKS.md).

---

<p align="center"><sub>© 2026 Axoltek (axoltek.net) and contributors · <a href="https://www.axoltek.net">www.axoltek.net</a> · Licensed under the <a href="LICENSE">Apache License 2.0</a>. Provided "AS IS", without warranty; see <a href="DISCLAIMER.md">DISCLAIMER.md</a>. Nothing here is legal advice.</sub></p>
