<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Translating Axoltek

Axoltek is used in 10 languages: English (`en`), Spanish (`es`), French (`fr`), German (`de`), Italian (`it`),
Portuguese (`pt`), Japanese (`ja`), Korean (`ko`), Simplified Chinese (`zh-Hans`) and Traditional Chinese
(`zh-Hant`). This page explains where translations live, how to correct them, and which words to keep the same.

## 1. English is authoritative

The English text is the source of truth. Translations start as **machine translations** and are improved by people;
the review state of each language is in `tools/axoltek/locales/_meta/REVIEW-STATUS.json`. If a translation and the
English text differ, the English text applies. Native-speaker review is very welcome.

## 2. Where translations live

**Front page and governance summaries** (this folder):

```
docs/i18n/
  TRANSLATING.md            this file (English only)
  <lang>/README.md          translated front page
  <lang>/CONTRIBUTING.md    short summary of CONTRIBUTING.md
  <lang>/SECURITY.md        short summary of SECURITY.md
```

`<lang>` is one of `es fr de it pt ja ko zh-Hans zh-Hant`. The `CONTRIBUTING.md` and `SECURITY.md` files are
**summaries** that link to the English originals, not full translations.

**The app and reports** (pointers only; see [`CONTRIBUTING.md`](../../CONTRIBUTING.md) section 5 for the rules):

- English source strings: `CATALOG` in `tools/axoltek/i18n.py` (and `tools/axoltek/locales/en.json` for report text).
- Translations: `tools/axoltek/locales/<lang>.json`.
- Shared glossary and review status: `tools/axoltek/locales/_meta/`.

**Other translated material:** plain-language user guides in [`docs/user/`](../user/README.md) and the device
tutorial in [`docs/axoltek-tutorial/`](../axoltek-tutorial/README.md).

## 3. Every translated page starts with a notice

Each file under `docs/i18n/<lang>/` begins (after its SPDX header) with a short notice in that language, meaning:

> This is a machine-assisted translation for convenience. The English version is authoritative. Licence, CLA and
> trademark terms apply only in English. Spot a mistake? Please suggest a correction.

The notice links to the English original and to this page (`docs/i18n/TRANSLATING.md`), which explains how to open a **Translation correction** issue.

## 4. How to propose a correction

- **Small fix:** open a **Translation correction** issue (language, file, current text, suggested text), or send a
  small pull request that changes only the translated text.
- **Bigger change** (a new language, a full re-translation, new pages): open an issue first, as for any large change
  (see [`CONTRIBUTING.md`](../../CONTRIBUTING.md) section 0).
- Translation pull requests follow the same rules as other contributions: acceptance of the light CLA (version 2.0)
  and a DCO `Signed-off-by:` line on every commit. Machine-translated pull requests are welcome only when a person has read and checked every
  line and says so.
- Keep the meaning. Do not add claims the English text does not make, and do not soften safety warnings.

## 5. Legal texts are never translated as binding text

`LICENSE` (the Apache License 2.0), `NOTICE`, `CLA.md`, `TRADEMARKS.md`, `DISCLAIMER.md` and the licence texts in `LICENSES/` are
legal texts: they are kept in English only, and only the English text is binding. A translated page may **summarise** them in plain words and link to the English original,
with a clear statement that the English text applies. Never publish a translated copy that looks like a licence.

Words that would overstate what Axoltek does stay out of every language: translate "maps to", "supports",
"aligned with" and "readiness" as they are, never as words that say a target passed an audit or meets a standard,
and never describe a report as an audit opinion. The overclaim rules in [`CONTRIBUTING.md`](../../CONTRIBUTING.md)
section 2 apply in every language.

## 6. Glossary

**Keep in English** (do not translate; you may add a short explanation in brackets the first time):

| Term | Note |
|---|---|
| Axoltek | Product and brand name |
| Apache License 2.0 | Licence name; keep it in English with the version number (`Apache-2.0` as an identifier) |
| CLA | Contributor License Agreement |
| DCO | Developer Certificate of Origin; keep `Signed-off-by:` exactly |
| HITL | Human-in-the-loop |
| CODE OWNERS | GitHub feature name (`CODEOWNERS` file) |

**Translate consistently** (pick one wording per language, matching the app text in `tools/axoltek/locales/<lang>.json`,
and record it in `tools/axoltek/locales/_meta/_glossary.json`):

| English | Meaning to keep |
|---|---|
| war room | The shared incident screen where people decide together |
| two-person approval | Two different named people must approve before an action runs |
| decoy | A fake account, file or credential placed to catch an intruder |
| containment | A step that limits an attacker, such as blocking an address or disabling an account |
| undo | Reversing a containment step |
| tamper-evident record | A hash-chained log where changes are detected, not prevented |

Also keep code, file names, commands, environment variables, task IDs (for example `T2-...-01`), detector IDs (`D1` to
`D9`) and email addresses exactly as they are.
