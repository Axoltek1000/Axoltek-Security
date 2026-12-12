<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Axoltek user guide

Step-by-step, plain-language guides for the Axoltek window (the GUI), for people who are not
security specialists. Choose your language:

- [English](en/index.md)
- [Español](es/index.md)
- [Français](fr/index.md)
- [Deutsch](de/index.md)
- [Italiano](it/index.md)
- [Português](pt/index.md)
- [日本語](ja/index.md)
- [한국어](ko/index.md)
- [简体中文](zh-Hans/index.md)
- [繁體中文](zh-Hant/index.md)

## About the translations

English is the original language of this guide. The other nine languages are **machine
translations made with AI**. They have not yet been reviewed by native speakers, and they may
contain mistakes. When a translation and the English text disagree, **the English text is the
reference**. Each translated page says at the top which English page it was translated from and
whether it has been reviewed.

Legal texts (the [Apache License 2.0](../../LICENSE), the [NOTICE](../../NOTICE) file, the [legal notes](../LEGAL.md), the
contributor agreement and the trademark guidelines) are only in English, and only the English versions are binding.
Project status and known limitations: [DISCLAIMER.md](../../DISCLAIMER.md).

The installation guide and the quick start are in the repository root: [INSTALL.md](../../INSTALL.md)
and [QUICKSTART.md](../../QUICKSTART.md). Each language folder also has
translated copies of them (`install.md`, `quickstart.md`).

## Pages

| Page | What it covers |
|---|---|
| `index.md` | Start here: what Axoltek is, the safety rules, and the list of pages. |
| `user-guide.md` | From the first start to your first report. |
| `credentialed-collection.md` | Letting Axoltek sign in to your computers to read updates and settings. |
| `vulnerability-content.md` | The public vulnerability data, and confirmed versus potential findings. |
| `compliance-frameworks.md` | Mapping findings to ISO 27001, SOC 2, PCI DSS and privacy laws. |
| `auditor-evidence-pack.md` | The zip file for your auditor. |
| `reports.md` | Which report to open and how to read it. |
| `troubleshooting.md` | What to do when something does not work. |

## For translators and maintainers

- Every language folder has the same pages, with the same hidden section markers
  (`<!-- section: id -->`) in the same order. Commands in code blocks, file names, links and
  addresses are never translated.
- A translated page starts with one header line, for example:

  ```
  <!-- translation: lang=fr source=docs/user/en/user-guide.md source-sha256=0123456789ab status=machine reviewed-by= -->
  ```

  The next two lines are the same two SPDX licence comment lines as the English page.

  `source-sha256` is the first 12 hex characters of the SHA-256 of the English source page, read
  as UTF-8 text with line endings normalised to LF. `status` must match the language's entry in
  `tools/axoltek/locales/_meta/REVIEW-STATUS.json`. When the English page changes, the test reports
  the page as stale and prints the new header.
- Relative links keep pointing at the same file from the language folder. For example, a link
  to `../../../INSTALL.md` stays as it is (or points to the translated `install.md`), and a link
  in the translated quick start to `docs/LEGAL.md` becomes `../../LEGAL.md`.
- Screenshots live in `tools/axoltek/tutorial/img/<lang>/` and are listed in `SHOTS.json`. A
  translated page points to the images of its own language.
- `_i18n_ramp.json` lists the languages and screenshots that are still pending.
- `tools/axoltek/tests/test_user_docs_i18n.py` checks all of the above.
