<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

## What this changes

<!-- Short description. Link the issue if there is one. Say how you tested it. -->

## Contributor checklist

- [ ] I have read and accept the [Contributor License Agreement](../CLA.md) (version 2.0) for this contribution: I keep my copyright, my contribution is released under Apache-2.0, and Axoltek may also offer it under other terms in future releases. If I contribute as part of my job, I have my employer's written permission (CLA section 4(3)).
- [ ] Every commit has a `Signed-off-by:` line (DCO 1.1, `git commit -s`).
- [ ] The test pipeline passes on my machine (`pwsh -File tools/tests/Invoke-TestPipeline.ps1`), or I explain below which phases I could not run.
- [ ] No secrets, credentials, real engagement data, personal data (names, emails, usernames, device names) or private IPs (ran `tools/Export-PublicRelease.ps1 -AuditOnly`).
- [ ] New source/template/script files have the SPDX header, and REUSE metadata is complete (`reuse lint` on an exported tree; see CONTRIBUTING section 3).
- [ ] Any third-party code, icons, rules or text is allowed by its licence and listed in `THIRD-PARTY-NOTICES.md`. Any new dependency uses a licence compatible with Apache-2.0 and was discussed in an issue first.
- [ ] No text copied from any standard (ISO, AICPA/SOC 2, PCI DSS, CIS, NIST or others), **including from a licensed copy I hold**: framework catalogues and hardening rules use IDs plus own-words titles only (CONTRIBUTING section 1).
- [ ] No new "compliant"/"certified" claims; radio transmit features stay gated and documented.
- [ ] AI tools were used for this change: yes / no (if yes, I reviewed every line).
- [ ] This PR was opened by me, not by an unattended bot or sync job (CONTRIBUTING section 0).
- [ ] I understand maintainers may decline or close this PR at their discretion, and may squash or re-commit accepted work with credit kept ([GOVERNANCE.md](../GOVERNANCE.md)).

## Maintainer review (maintainers tick these; contributors can leave them)

Green CI is necessary but not sufficient: the checks cannot tell whether a change is honest. Before approving a
first-time contributor's workflow run, read the diff of `.github/` and of every script CI runs (`tools/tests/`,
`tools/ci/`, `tools/Export-PublicRelease.ps1`), because the run executes the pull request's own copy of them.

- [ ] **Installers and packaging** (`tools/install.sh`, `tools/install*.ps1`, `easy-*.ps1/.sh/.bat`, `tools/packaging/`): downloads, URLs, checksums, elevation (sudo or admin), PATH or start-up changes.
- [ ] **CI** (`.github/` incl. workflows, CODEOWNERS, `dependabot.yml`; `tools/ci/`; the tests and scripts CI runs): new actions pinned to a full commit SHA, no `pull_request_target` / `workflow_run` / `issue_comment`, no secrets, no write permissions at the top level, no `curl | sh` or unpinned downloads, no test or check made weaker (skipped, deleted, `|| true`, `continue-on-error`, exit code ignored) in the same pull request as the change it would hide.
- [ ] **Network**: any new or changed code that opens a connection (HTTP, sockets, DNS, cloud AI, alert channels, feed updates). It must be opt-in and documented (CONTRIBUTING, Safety Invariant 9).
- [ ] **Keys and trust** (`tools/axoltek/trust/`, `tools/axoltek/guard/`, `tools/axoltek/gate/`, scope and approval policy files, `tools/aup-policy.json`).
- [ ] **Remediation and command maps** (`data/remediation-commands.json` and its schema, `tools/runner/`, `tools/axoltek/alerting/auto_response.py`): commands come from the fixed map, never from AI output.
- [ ] **New or changed dependencies**: still hash-locked, licence compatible with Apache-2.0, Dependency review green, and really needed.
- [ ] **Evidence**: for any failed check, the log and uploaded artifacts (screenshots, reports) were read. A failure is not re-run away without knowing why it failed.
- [ ] **CLA recorded** in a PR comment (contributor, "CLA 2.0", date), as CLA.md section 6 requires, unless a CLA bot has recorded it.
