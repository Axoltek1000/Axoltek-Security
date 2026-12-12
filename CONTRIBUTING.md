<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Contributing to Axoltek

We welcome contributions to the Axoltek Autonomous Security Suite. Because this is a
security tool, every contribution must follow the safety invariants, pass the automated
tests, and come with clear licensing.

---

## 0. How contributions are accepted (maintainer-gated)

The official repository is curated by the Axoltek maintainers (the code owners listed in
[`.github/CODEOWNERS`](.github/CODEOWNERS)). How decisions are made is in [`GOVERNANCE.md`](GOVERNANCE.md).

- **Pull requests are welcome, and only maintainers merge them**, at their discretion. Maintainers may decline or
  close any pull request, and they do not have to give reasons.
- **Talk first about big changes.** For a new feature, a new dependency, a change to a safety gate or any large
  change, open an issue or a discussion before you write the code. Small fixes, documentation and translations can
  go straight to a pull request.
- **No automatic merging.** Contributors cannot enable auto-merge or trigger a merge queue. Every merge is a
  maintainer's decision after review and green CI.
- **No unattended automation.** Automated or bot-generated pull requests are closed without review. This includes
  mirror or fork syncs, mass refactors, dependency bots other than the project's own Dependabot configuration
  (`.github/dependabot.yml`), and AI agents that open pull requests unattended. AI-assisted work that a person has
  reviewed and submits under their own name is fine (see section 1).
- **Maintainers may rewrite.** To keep the history clean, maintainers may edit, squash, split or re-commit accepted
  work. Your credit is kept with a `Co-authored-by:` trailer, and your CLA acceptance and DCO sign-off still apply.
- **Forks.** You may fork or mirror the repository under the Apache License 2.0 (see [`LICENSE`](LICENSE)). If you
  distribute or publish a modified version, it must use its own name and remove or replace the brand media
  ([`TRADEMARKS.md`](TRADEMARKS.md)). No fork, mirror or sync is an official source of Axoltek. Changes from a fork
  come back upstream only through a normal, reviewed pull request.

---

## 1. Licensing of your contribution: Apache-2.0, a light CLA and DCO sign-off

Axoltek is licensed under the **Apache License 2.0** (`Apache-2.0`; see [`LICENSE`](LICENSE) and
[`NOTICE`](NOTICE)). Anyone may use, change and share it, including for commercial purposes.
Before you start, please read [`DISCLAIMER.md`](DISCLAIMER.md): it lists the project's status and
known limitations, many of which are good places to help.

Two things are needed for each contribution:

1. **Contributor License Agreement (CLA), version 2.0.** Read [`CLA.md`](CLA.md); it is short.
   **You keep the copyright in your work.** You give Axoltek a broad, permanent licence to use it,
   including the right to sublicense it and to release it under other terms in **future**
   releases.
   *Why we ask for this:* it keeps the project's options open, for example if a future release
   ever needs different terms to stay sustainable. *What it does not do:* it cannot take anything
   back. Once your contribution has been released under Apache-2.0, it always stays available
   under Apache-2.0, to you and to everyone else.
   Accept the CLA in one of the ways in CLA.md section 6: tick the CLA box in the pull-request
   template, sign through a CLA bot if one is enabled later, or, for a contribution sent by email,
   write "I accept the Axoltek CLA (CLA.md, version 2.0)". If you contribute as part of your job,
   you need your employer's written permission (CLA section 4(3)); an organisation may also accept
   the CLA for its staff by emailing `licensing@axoltek.net`. A maintainer records your acceptance
   before merging, and text offered in an issue is used only after CLA acceptance.
   Contributions without CLA acceptance cannot be merged.
2. **Developer Certificate of Origin (DCO) sign-off.** Every commit must carry a
   `Signed-off-by:` line, which certifies the [Developer Certificate of Origin 1.1](https://developercertificate.org/)
   (that you wrote the change or have the right to submit it under the project licence):

   ```
   git commit -s -m "Fix scope guard edge case"
   ```

   Use a name and email you are comfortable making public. The DCO is the record of where the
   code came from; the CLA is the licence. Both are needed.

**Headers.** New source, template and script files need the two-line SPDX header used in the
rest of the repository, in the comment syntax of the file type:

```
SPDX-License-Identifier: Apache-2.0
SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
```

**Third-party material.** Do not paste code, icons, rules, control text or documentation from
other projects or standards unless its licence allows it and you add it to
[`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) in the same pull request. Framework
catalogues (`data/controls/`) hold IDs and short **own-words** titles only, never the
standard's text (ISO, AICPA, CIS and similar texts are copyrighted).

**Framework catalogue and hardening rule contributions** (`data/controls/*.json`,
`data/check-control-map.json`, `data/hardening/*.json`, and compliance tables in `docs/`):

- **Never copy text from a standard**, including from a licensed copy you hold. ISO, PCI SSC and
  AICPA licence agreements bind the person who downloaded the document, so pasting from your copy
  can breach your own licence as well as copyright. This covers requirement text, "shall" or
  "should" sentences, points of focus, guidance, testing procedures, attribute tables and CIS
  Benchmark recommendation text.
- Use the **identifier** plus a short title **in your own words**: at most 90 characters, one
  phrase, no full stop, no quotation marks, and no words such as "shall", "should", "must", "the
  organization", "the entity", "points of focus" or "testing procedure". Do not just reorder the
  official title.
- Hardening rules use Axoltek's own logic and wording. CIS Benchmark and Microsoft Security
  Baseline cross-references are IDs only, with `verified: false` until a maintainer checks them.
- Translations of titles are translations of **our** paraphrases, never of the standard's text.
  Do not translate the CIS Controls short names.
- Mark an article or section number you could not confirm against the official source with
  `ref_status: "verify"`; do not guess.
- Never describe mapped results as "compliant", "certified", "met" or "passed audit".
- The automated tests (`test_no_verbatim_standard_text.py`, `test_overclaim_lint.py`) check part
  of this, but they cannot catch everything. The pull-request checkbox is your confirmation.

**AI-assisted contributions** are welcome if you have reviewed and understood every line, you
take responsibility for it under the DCO, and no third-party code was reproduced. Say in the
pull request that AI tools were used.

---

## 2. Safety invariants and development rules

All code contributions must follow the project safety architecture:

1. **Safety Invariant 1 (No AI authorization):** AI must never grant, widen, or forge
   assessment scope. Operations go through the policy gates (`scope.json`, `approvals.json`,
   `t2-policy.json`); only a human edits them.
2. **Safety Invariant 5 (Review-before-run remediation):** Remediation scripts are never
   applied automatically in customer environments and carry the `REVIEW-BEFORE-RUN` banner.
   The **only** automatic response is the documented decoy auto-response carve-out in the
   alert service (`tools/axoltek/alerting/auto_response.py`): it can only disable the decoy
   object named in the decoy register, or block an external source IP for a short, capped,
   self-expiring time after deny-list checks, through a fixed executor map, with every action
   logged. Do not widen it.
3. **Safety Invariant 7 (Hypothesis segregation):** Inferences, heuristics and AI attack paths
   are flagged `is_hypothesis=True` and never mixed with deterministic evidence.
4. **Safety Invariant 9 (Egress only through consented, documented channels):** No telemetry
   is ever sent to the project. Engagement data, credentials or client data may leave the
   operator's machine **only** through these explicit, opt-in, documented channels:
   cloud AI synthesis (off by default; needs scope consent `reporting.aiProcessing` and
   `-IAcknowledgeThirdPartyTransfer`), alert channels the operator configures (ntfy, Microsoft
   Teams, Slack, SMTP, webhook), and threat-intelligence feed updates (which download data and
   send no engagement data). Threat catalogues must keep working offline. A new egress path
   needs the same consent gate and a documentation update.
5. **Safety Invariant 10 (Strict CSP and zero CDNs):** Reports, SVGs and web assets must not
   reference external script CDNs or web-font services (including Google Fonts), and this
   includes the sample files under `examples/`.
6. **Radio transmit features** (device control) must stay behind a confirmation gate and must
   be documented in the radio table in [`docs/LEGAL.md`](docs/LEGAL.md).
7. **No compliance overclaims:** never write that the tool or a report makes anyone
   "compliant" or "certified". Use "alignment", "evidence", "readiness". See
   [`docs/COMPLIANCE-AND-CERTIFICATIONS.md`](docs/COMPLIANCE-AND-CERTIFICATIONS.md).

---

## 3. Pull request and verification process

1. **Format and lint:** All Python and PowerShell files must parse cleanly:
   ```powershell
   pwsh -File tools/tests/Invoke-TestPipeline.ps1 -Phases 1
   ```
2. **Full test pipeline:** Every pull request must pass all phases:
   ```powershell
   pwsh -File tools/tests/Invoke-TestPipeline.ps1
   ```
   For a quick Python-only loop, run pytest from the repository root. `pyproject.toml` sets
   `pythonpath = tools` and the test folder, so no `PYTHONPATH` is needed:
   ```bash
   uv run --no-project --with-requirements tools/axoltek/requirements.txt python -m pytest -q
   ```
   Optional lint (not yet blocking): `uvx ruff check tools`.
3. **Leak scan:** Run `tools/Export-PublicRelease.ps1 -AuditOnly` to check that your branch
   adds no private IPs, API tokens or personal paths. CI runs the same gate (generic rules only).
4. **Licence check:** confirm new files have SPDX headers and any third-party material is
   listed in `THIRD-PARTY-NOTICES.md`. To check REUSE compliance, export the release tree and
   lint it: `pwsh tools/Export-PublicRelease.ps1 -Destination <dir> -Force`, then `reuse lint` in `<dir>`.
5. **Conduct:** follow the [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

### What CI checks on your pull request

Every pull request, including one from a fork, runs the same checks automatically. The exact jobs are in
[`.github/workflows/ci.yml`](.github/workflows/ci.yml) and
[`.github/workflows/security.yml`](.github/workflows/security.yml):

- **Test suite** (`ci.yml`): the local test pipeline (`tools/tests/Invoke-TestPipeline.ps1`) on Windows, Linux
  and macOS with Python 3.11, 3.12 and 3.13, after a hash-locked install and a `pip-audit` scan of the pinned
  dependencies.
- **GUI end-to-end** (`ci.yml`): pipeline Phase 13 (the GUI scenarios against simulated hosts on the runner's
  loopback only) in all 10 languages on Linux, with the layout checks, and in English on Windows, including the
  Windows-only flows (all against fakes).
- **War room (responsive)** and **Sample report (privacy scan)** (`ci.yml`): the war-room layout test at every
  width, and a rebuild of the fictional sample report with its privacy scan. When any `ci.yml` check fails, open
  the run and download its `evidence-<job>` artifact (logs, GUI test results, war-room screenshots or the
  rebuilt sample files).
- **Release hygiene** (`ci.yml`): the leak gate, `tools/Export-PublicRelease.ps1 -AuditOnly` (generic rules).
- **Workflow safety** (`security.yml`): `tools/ci/check_workflows.py` checks every workflow file: read-only
  top-level permissions and no job-level write access except `security-events` (CodeQL), no privileged
  trigger (`pull_request_target`, `workflow_run`, `issue_comment`), every action pinned to a full commit SHA
  with a `# vX.Y.Z` comment, `persist-credentials: false` on every checkout, pull-request text (title, branch
  name, body, ...) only through `env:` values or `if:` conditions and never inside a script or action input, no
  repository secrets (`secrets: inherit` included) and a `timeout-minutes` on every job. On a pull request the
  check runs twice: with the pull request's copy of the checker and with the **target branch's** copy, so a
  change that relaxes a rule cannot also rely on it. The test suite runs the same check
  (`tools/axoltek/tests/test_ci_workflow_safety.py`), so you can run it locally:
  `python tools/ci/check_workflows.py`.
- **Dependency review** (`security.yml`): fails if the pull request adds or changes a dependency with a known
  vulnerability of moderate severity or worse, or under a licence that is not on the Apache-2.0-compatible
  allow-list in the workflow (GPL, AGPL, LGPL, SSPL and similar licences are refused).
- **CodeQL** (`security.yml`): static security analysis of the Python, JavaScript/TypeScript and GitHub Actions
  code (`security-extended` queries). It also runs weekly on `main`. Findings appear as annotations on the pull
  request.

How this works for outside contributors:

- **Your first runs need a maintainer's approval.** GitHub does not start workflows for a pull request from a
  new outside contributor until a maintainer approves the run. A maintainer reads the changes to `.github/` and
  to the scripts CI runs before approving, because the run executes your copy of them. Waiting for approval is
  normal; you do not need to ping.
- **Fork runs are sandboxed.** They use `pull_request` (never `pull_request_target`), a read-only token and no
  repository secrets. A change that only works with secrets or write access will not pass.
- **Green CI is necessary but not sufficient.** The checks catch known classes of problems; they cannot judge
  whether a change is safe, honest or wanted. A maintainer still reviews every pull request against the
  maintainer checklist in the pull-request template, with extra care for installers, workflows, network code,
  key and trust code (`tools/axoltek/trust/`), remediation command maps and new dependencies. Changes to those
  areas take longer to review.
- **Do not weaken a check to make it pass.** Changes to `.github/`, `tools/ci/` or the tests that relax a rule
  need a separate, explained pull request.

Report security problems privately as described in [`SECURITY.md`](SECURITY.md), not in a
public issue or pull request.

---

## 4. Where things go

- **New user-facing strings:** add the English text to `CATALOG` in `tools/axoltek/i18n.py`
  (GUI and report chrome) or, for report-lane strings, to `tools/axoltek/locales/en.json`. Keep the
  inline English default in the HTML (`data-i18n` attributes) identical to the catalog text. Other
  languages fall back to English until `tools/axoltek/locales/<lang>.json` is translated.
- **Configuration:** every `AXOLTEK_*` environment variable is listed in
  [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md). Add a row when you add one.
- **Versions:** the platform version is the `VERSION` file, mirrored by `axoltek.__version__`
  (a test checks they match) and the top numbered heading of `docs/CHANGELOG.md`. Plugin manifests
  under `plugins/` carry their own, independent versions: bump a plugin's version when its skills change.
- **Code map:** see "Code map" and "Known limitations and roadmap" in
  [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) before changing `tools/gui_server.py`.

---

## 5. Translations

English is the authoritative text. Translated front pages live in `docs/i18n/<lang>/`, and the app's strings in
`tools/axoltek/locales/<lang>.json`. To correct a translation, use the **Translation correction** issue form or send a
small pull request. Native-speaker review is especially welcome. Legal texts (`LICENSE`, `NOTICE`,
`CLA.md`, `TRADEMARKS.md`, `DISCLAIMER.md` and the licence texts in `LICENSES/`) are never translated as
binding text. Layout, glossary and rules:
[`docs/i18n/TRANSLATING.md`](docs/i18n/TRANSLATING.md).
