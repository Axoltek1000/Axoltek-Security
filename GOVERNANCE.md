<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Governance

This page explains who decides what goes into Axoltek, how changes are merged and released, and how decisions are
recorded. It is a description of how the project works, not a contract. Nothing here is legal advice.

---

## 1. Decision model

Axoltek is a **maintainer-led** project. Axoltek (axoltek.net), the copyright holder named in [`NOTICE`](NOTICE), is the **maintainer of record** and has the final say on:

- what is merged into the official repository and what is declined;
- the roadmap, the safety invariants and the release schedule;
- the licence terms of the official releases (see section 6);
- the Axoltek name, logo and brand media (see [`TRADEMARKS.md`](TRADEMARKS.md)).

Day-to-day decisions are made by the **maintainers**: the members of the `@axoltek/maintainers` team named in
[`.github/CODEOWNERS`](.github/CODEOWNERS). Maintainers aim for agreement in the open, in issues and pull requests.
When they do not agree, the maintainer of record decides.

Contributors are welcome to propose anything. A proposal is accepted when a maintainer merges it, not when it is
opened, discussed or approved by other contributors. See [`CONTRIBUTING.md`](CONTRIBUTING.md) section 0.

## 2. Who can merge and push

| Action | Who |
|---|---|
| Open issues, discussions and pull requests | Anyone who follows the [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) |
| Review and comment | Anyone |
| Approve a pull request for merge | Maintainers (Code Owners) |
| Merge into `main` or `release/**` | Maintainers only |
| Push to `main` or `release/**` directly | Nobody; changes arrive through pull requests that pass CI |
| Create release tags and GitHub releases | Maintainers only |
| Change branch protection, repository settings, `.github/`, `LICENSES/`, `REUSE.toml` | Maintainers only (Code Owners review) |

Bots do not merge. The project's own Dependabot configuration may open update pull requests; a maintainer reviews and
merges them like any other change. Automated pull requests from anywhere else are closed (see
[`CONTRIBUTING.md`](CONTRIBUTING.md) section 0).

## 3. Branch protection expectations

The official repository is expected to run with these settings on `main` (and on `release/**` where used):

- **Protected branch:** no direct pushes, no force-pushes, no branch deletion.
- **Required reviews:** at least one approving review from a **Code Owner** who is not the author. While only one
  maintainer can review, the maintainer of record may merge their own pull request after CI passes, and the merge
  is recorded in the pull request.
- **Required status checks:** the CI workflow ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) must pass
  before merge.
- **Linear history:** squash or rebase merges only; no merge commits.
- **No auto-merge:** the repository setting "Allow auto-merge" stays off, and no workflow merges on its own.
- **Stale approvals dismissed** when new commits are pushed.
- **Signed commits or tags** from maintainers where the hosting settings allow it.

These are expectations for the maintainers, written down so contributors know what to expect. If a setting differs
at any time, the rule in this file is still how maintainers work.

## 4. Release process

1. Releases are cut **from `main` only**, after CI passes on the release commit.
2. The version is the [`VERSION`](VERSION) file. At release time the `## Unreleased` section of
   [`docs/CHANGELOG.md`](docs/CHANGELOG.md) is renamed to that version.
3. A maintainer creates a **signed tag** (`vX.Y.Z`) and the GitHub release. Only maintainers tag releases.
4. Release notes list user-visible changes, security fixes (after disclosure; see [`SECURITY.md`](SECURITY.md))
   and any licence or notice changes.
5. Installers and downloads are published only from the official repository's releases. Anything else, including a
   fork's release, is not an official Axoltek release.

## 5. How decisions are recorded

- **Issues and pull requests** hold the discussion and the outcome of everyday decisions.
- **Design and architecture decisions** are written down in `docs/` (for example
  [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and the design documents next to it). A decision that changes a
  safety invariant, the threat model or the licensing posture must be recorded there, with the reason.
- **Security decisions** follow [`SECURITY.md`](SECURITY.md); details may stay private until a fix is released.

## 6. Licensing and licence changes

- The code, documentation and data that Axoltek wrote are licensed under the **Apache License 2.0**
  ([`LICENSE`](LICENSE), [`NOTICE`](NOTICE)). Commercial use is allowed; no separate commercial licence is needed.
  Enterprise, support and partnership enquiries go to `licensing@axoltek.net` (see [`SUPPORT.md`](SUPPORT.md)).
- The project moved from the PolyForm Noncommercial License 1.0.0 to Apache-2.0 on 2026-12-11 (owner decision,
  recorded in [`docs/LEGAL.md`](docs/LEGAL.md) section 7). The earlier commercial licence offer was retired.
- The light [Contributor License Agreement](CLA.md) (version 2.0) lets Axoltek choose the terms of **future**
  releases. Code that has already been released under Apache-2.0 stays available under Apache-2.0; nobody can take
  that back.
- Brand media are not covered by the code licence: see [`TRADEMARKS.md`](TRADEMARKS.md) and
  `LICENSES/LicenseRef-Axoltek-Brand-Assets.txt`. The handheld device firmware is proprietary, unpublished and not
  part of this repository.
- Project status, the warranty position and the known limitations are in [`DISCLAIMER.md`](DISCLAIMER.md).

## 7. Conduct

Everyone taking part follows the [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md). Reports go to `conduct@axoltek.net`.
The maintainers enforce it using the enforcement guidelines in that file.

## 8. Trademarks

The Axoltek name, logo and mascot are governed by [`TRADEMARKS.md`](TRADEMARKS.md). Brand enquiries:
`brand@axoltek.net`.

## 9. Changes to this document

Maintainers change this file through a normal pull request. Significant changes are noted in
[`docs/CHANGELOG.md`](docs/CHANGELOG.md).
