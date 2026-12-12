<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Translated hardening rule text

This folder holds the display text of the hardening rules in the other GUI languages. The English rule
files `data/hardening/windows.json` and `linux.json` stay the reference and are never edited for a
translation.

```
data/hardening/i18n/<lang>/<windows|linux>.json
{
  "_comment": "optional, ignored",
  "AXH-WIN-001": {"title": "...", "what": "...", "why": "...", "fix": "...", "verify": "..."}
}
```

- `<lang>` is one of `de es fr it pt ja ko zh-Hans zh-Hant`. One file per language and platform.
- Keys are rule IDs of the matching English file. IDs, commands (for example `Get-MpComputerStatus`),
  setting names and file paths in the text stay exactly as in English.
- Every field is optional and falls back to English on its own. One line each.
- Findings written to an engagement stay English. When a report is rendered in another language,
  `axoltek.patch.hardening_rules.localize_finding` shows this text instead (the host count, evidence
  and identifiers are unchanged).
- `axoltek.patch.hardening_rules.validate_rule_sidecars` (run by the test suite and by
  `python -m axoltek.patch.hardening_rules --validate-only`) rejects unknown languages, files, rule IDs
  and fields, and malformed text.
