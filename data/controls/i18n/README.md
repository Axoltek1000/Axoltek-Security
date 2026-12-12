<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Translated control titles

This folder holds the display text of control catalogue entries in the other GUI languages. The
English catalogues in `data/controls/*.json` stay the reference and are never edited for a translation.

```
data/controls/i18n/<lang>/<catalogue-file-stem>.json
{
  "_comment": "optional, ignored",
  "A.5.1": {"title": "...", "assess_note": "..."}
}
```

- `<lang>` is one of `de es fr it pt ja ko zh-Hans zh-Hant`. One file per language and catalogue, so
  translators of different languages never edit the same file.
- Keys are the canonical control IDs of that catalogue (not aliases). IDs are never translated.
- `title` is required, `assess_note` only when the English control has one. One line each.
- Only catalogues with `"title_policy": "own-words-paraphrase"` may be translated. Official short names
  of other publishers (if any catalogue uses `"official-short-name-unmodified"`) stay untranslated.
- A missing file, entry or field shows the English text. Reports, gap views and the auditor evidence
  pack read these files through `axoltek.governance.crosswalk.localized_title`.
- `axoltek.governance.crosswalk.validate_control_sidecars` (run by the test suite) rejects unknown
  languages, unknown catalogues, IDs that are not in the catalogue and malformed text.
- The strings still to translate are listed by `python -m axoltek.i18n_tools data-strings` (run from `tools/`).
