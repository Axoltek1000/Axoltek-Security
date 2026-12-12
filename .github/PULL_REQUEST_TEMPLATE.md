<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

## What this changes

<!-- Short description. Link the issue if there is one. -->

## Checklist

- [ ] I have read and accept the [Contributor License Agreement](../CLA.md) (version 2.0) for this contribution: I keep my copyright, my contribution is released under Apache-2.0, and Axoltek may also offer it under other terms in future releases. If I contribute as part of my job, I have my employer's written permission (CLA section 4(3)).
- [ ] Every commit has a `Signed-off-by:` line (DCO 1.1, `git commit -s`).
- [ ] New source/template/script files have the SPDX header.
- [ ] Any third-party code, icons, rules or text is allowed by its licence and listed in `THIRD-PARTY-NOTICES.md`.
- [ ] No text copied from any standard (ISO, AICPA/SOC 2, PCI DSS, CIS, NIST or others), **including from a licensed copy I hold**: framework catalogues and hardening rules use IDs plus own-words titles only (CONTRIBUTING section 1).
- [ ] REUSE metadata is complete for new files (`reuse lint` on an exported tree; see CONTRIBUTING section 3).
- [ ] No real engagement data, credentials, personal data or private IPs (ran `tools/Export-PublicRelease.ps1 -AuditOnly`).
- [ ] The test pipeline passes (`pwsh -File tools/tests/Invoke-TestPipeline.ps1`).
- [ ] No new "compliant"/"certified" claims; radio transmit features stay gated and documented.
- [ ] AI tools were used for this change: yes / no (if yes, I reviewed every line).
- [ ] This PR was opened by me, not by an unattended bot or sync job (CONTRIBUTING section 0).
- [ ] I understand maintainers may decline or close this PR at their discretion, and may squash or re-commit accepted work with credit kept ([GOVERNANCE.md](../GOVERNANCE.md)).

<!-- Maintainers: before merging, record the CLA acceptance in a PR comment (contributor, "CLA 2.0", date), as CLA.md section 6 requires, unless a CLA bot has recorded it. -->

