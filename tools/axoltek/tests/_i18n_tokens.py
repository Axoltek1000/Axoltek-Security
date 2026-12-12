# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Shared i18n checking helpers for the test suite (a plain module, not a test: pytest does not collect it).

What must survive a translation unchanged:
  * {placeholders}            -> placeholders()
  * untranslatable tokens      -> tokens(): URLs, domains, paths, file names, dotted versions, identifiers with
                                 _ @ < or a leading ./, plus the CODE list of commands / package / product names
  * HTML tags                  -> html_tags(): the multiset of opening / closing tag names
  * do-not-translate terms     -> dnt_terms_in(): glossary terms (locales/_meta/_glossary.json "dnt")

Used by test_tool_guide_i18n.py (tool install guides) and test_i18n_parity_strict.py (every locale key).
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Iterable, List, Set

TOOLS = Path(__file__).resolve().parents[2]
LOCALES = TOOLS / "axoltek" / "locales"
# Translation metadata (glossary, known gaps, identical-ok list, review status). Kept in a sub-folder on purpose:
# several tests and callers glob locales/*.json and treat every file found there as a language.
META = LOCALES / "_meta"
LANGS = ["de", "es", "fr", "it", "pt", "ja", "ko", "zh-Hans", "zh-Hant"]

PH = re.compile(r"\{[a-z_]+\}")
# Domains, paths, file names, dotted versions; anything with _ @ < or a leading ./ (must survive translation).
TOK = re.compile(r"(?:\./)?[A-Za-z0-9][A-Za-z0-9_+-]*(?:[./][A-Za-z0-9_<>+-]+)+|[A-Za-z0-9-]*_[A-Za-z0-9_<>.-]*|@[a-z]+|<[a-z]+>")
# Commands, package and product names that have no dot or slash but must also stay as written.
CODE = ["Initialize-SCuBA", "openscap-scanner", "libopenscap8", "certipy-ad", "certipy", "bloodhound-cli", "kube-bench",
        "sigma plugin list", "./lynis audit system", "go install", "kubectl", "pwsh", "oscap", "httpx", "naabu", "zaproxy",
        "SharpHound", "AzureHound", "Npcap", "WSL2", "Docker Desktop", "Policy Analyzer", "LGPO", "SCAP Workbench",
        "Eclipse Temurin 17", "Java 17", "PowerShell 5.1", "PowerShell 7", "REST", "SYN", "PGP", "GPG", "MSI", "OK",
        "Authenticode", "Nmap Software LLC", "Strawberry Perl", "Git Bash", "WSL", "Helm", "README", "/Applications", "PATH"]

# An HTML tag name after "<" or "</" (attributes ignored). "<username>"-style angle placeholders count as tags too,
# which is what we want: they must survive unchanged either way.
_TAG = re.compile(r"<\s*(/?)\s*([A-Za-z][A-Za-z0-9-]*)")


def placeholders(s: str) -> List[str]:
    """Sorted list (a multiset) of {placeholder} names in s."""
    return sorted(PH.findall(s))


def tokens(s: str) -> Set[str]:
    """Untranslatable tokens in s (placeholders removed first)."""
    s = PH.sub("", s)
    found = {t.rstrip(".") for t in TOK.findall(s)}
    found |= {c for c in CODE if re.search(r"(?<![\w.-])" + re.escape(c) + r"(?![\w-])", s)}
    return found


def html_tags(s: str) -> Counter:
    """Multiset of HTML tags in s, e.g. Counter({'b': 1, '/b': 1})."""
    return Counter(slash + name.lower() for slash, name in _TAG.findall(s))


def _term_re(term: str) -> "re.Pattern[str]":
    # Whole-term match: "SSH" must not match inside "OpenSSH", "CIS" not inside "CISA".
    return re.compile(r"(?<![A-Za-z0-9])" + re.escape(term) + r"(?![A-Za-z0-9])")


def dnt_terms_in(s: str, terms: Iterable[str]) -> Set[str]:
    """The glossary do-not-translate terms that occur (as whole terms, case-sensitive) in s."""
    return {t for t in terms if _term_re(t).search(s)}


def load_json(path: Path, encoding: str = "utf-8-sig"):
    """Parse a test-only metadata file (BOM tolerated: nothing in the product reads these)."""
    return json.loads(path.read_text(encoding=encoding))


def load_locale_raw(lang: str) -> dict:
    """The locale file exactly as written (NOT axoltek.i18n.load_catalog, which fills gaps with English).

    Parsed with plain "utf-8", the encoding axoltek.i18n.load_catalog uses for non-English locales: a UTF-8 BOM
    makes load_catalog fail inside its bare except and silently serve English, so the test must reject it too.
    """
    return load_json(LOCALES / f"{lang}.json", encoding="utf-8")
