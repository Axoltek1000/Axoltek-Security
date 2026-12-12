# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Who may be named as a human approver: one rule for the GUI, the readiness checklist and the editors.

A sign-off, attestation or scope decision must carry the typed name of a real person. Names that are
sample values shipped in presets or the dashboard (``PLACEHOLDER_APPROVERS``), template markers
(``REPLACE ...``, ``TODO``, ``<name>``) and punctuation-only values are refused everywhere (fail closed).

``approver_key`` is the "same person" key used for separation of duties (identical to
``axoltek.response.governance.person_key`` and the PowerShell guards): NFKC-normalise, casefold, then drop
everything that is not a letter or digit, so "Jane.Doe" == "jane  doe". An EMPTY key is not a name.
"""
from __future__ import annotations

import json
import re
import unicodedata
from functools import lru_cache
from pathlib import Path
from typing import Any, FrozenSet, Optional

# Governance values that must never be accepted as a human sign-off (FIX-3 / UX-02).
PLACEHOLDER_APPROVERS = frozenset({
    "company director 1", "company director 2 / ciso", "chg-prod-9841", "operator sign-off",
    "security administrator", "chg-gui-001", "chief information security officer",
    "ciso / designated authority",
})

# Generic roles and test values that are not a person's name (compared by approver_key, so "Admin." and
# "ADMIN" are refused too). "operator" was the old default in the approval fields.
GENERIC_APPROVER_KEYS = frozenset({
    "operator", "admin", "administrator", "root", "user", "test", "tester", "testuser", "name", "fullname",
    "yourname", "approver", "me", "someone", "anonymous", "na", "none", "null", "unknown", "sample", "example",
    "janedoe", "johndoe", "erikamustermann", "maxmustermann",
})

# The app's own example texts in the name fields (every locale): typing the example back is not a name.
EXAMPLE_NAME_KEYS = ("gui.ph_approver", "gui.ph_decider", "gui.ph_t3admin", "gui.ph_t3ciso", "t3a.ph_name",
                     "scope.ph_actor")
_EXAMPLE_PREFIX_RE = re.compile(
    r"^\s*(e\.\s?g\.|z\.\s?B\.|p\.\s?ej\.,?|p\.\s?ex\.|p\.\s?es\.|ad\s+es\.|ex\.:?|例如|例|예)\s*[:：]?\s*",
    re.IGNORECASE)
_LOCALES_DIR = Path(__file__).resolve().parents[1] / "locales"

# Template markers (Test-Scope.ps1 $placeholder, gui_server DECIDER_PLACEHOLDER_RE, easy-run.ps1 '^REPLACE').
TEMPLATE_MARKER_RE = re.compile(r"^\s*(REPLACE|EXAMPLE|TODO|TBD|CHANGEME|<)", re.IGNORECASE)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
MAX_NAME_LEN = 120


def approver_key(name: Any) -> str:
    """Same-person key: NFKC, casefold, letters and digits only (an empty key is not a name)."""
    text = unicodedata.normalize("NFKC", str(name or "")).casefold()
    return "".join(ch for ch in unicodedata.normalize("NFKC", text) if ch.isalnum())


# Cyrillic and Greek letters that look like Latin ones (after casefold), for the "same person" comparison:
# "Аlice" with a Cyrillic А must not count as a second, different person from "Alice".
_CONFUSABLE_TO_LATIN = str.maketrans({
    "а": "a", "в": "b", "е": "e", "ё": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p", "с": "c",
    "т": "t", "у": "y", "х": "x", "ѕ": "s", "і": "i", "ї": "i", "ј": "j", "ԁ": "d", "ӏ": "l", "ԛ": "q",
    "ԝ": "w", "һ": "h", "ь": "b", "г": "r", "п": "n", "и": "u", "з": "3", "ч": "4",
    "α": "a", "β": "b", "ε": "e", "η": "n", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t",
    "υ": "u", "χ": "x", "γ": "y", "ω": "w", "μ": "u", "ϲ": "c", "ϳ": "j", "ς": "c", "σ": "o", "ζ": "z",
})
#: Scripts whose letters are easily confused with each other; a name mixing them is refused.
_CONFUSABLE_SCRIPTS = ("LATIN", "CYRILLIC", "GREEK")


def confusable_skeleton(name: Any) -> str:
    """approver_key with look-alike Cyrillic/Greek letters folded to Latin (a small UTS #39-style skeleton)."""
    return approver_key(name).translate(_CONFUSABLE_TO_LATIN)


def mixes_confusable_scripts(name: Any) -> bool:
    """True when the letters of ``name`` come from more than one of Latin / Cyrillic / Greek."""
    seen = set()
    for ch in unicodedata.normalize("NFKC", str(name or "")):
        if not ch.isalpha():
            continue
        try:
            first = unicodedata.name(ch).split(" ", 1)[0]
        except ValueError:
            continue
        if first in _CONFUSABLE_SCRIPTS:
            seen.add(first)
            if len(seen) > 1:
                return True
    return False


def same_approver(a: Any, b: Any) -> bool:
    """Same person: identical approver_key, or identical once look-alike letters are folded."""
    return approver_key(a) == approver_key(b) or confusable_skeleton(a) == confusable_skeleton(b)


def _example_variants(text: str):
    t = str(text or "").strip()
    if not t:
        return
    yield t
    rest = _EXAMPLE_PREFIX_RE.sub("", t, count=1).strip()
    yield rest
    yield re.split(r"[(（]", rest, maxsplit=1)[0].strip()


@lru_cache(maxsize=1)
def example_name_keys() -> FrozenSet[str]:
    """approver_key of every example text the app shows in a name field, in every shipped locale."""
    texts = []
    try:
        from axoltek.i18n import CATALOG   # English source strings
        texts.extend(CATALOG.get(k, "") for k in EXAMPLE_NAME_KEYS)
    except Exception:   # pragma: no cover - the locale files below still cover English
        pass
    try:
        files = sorted(_LOCALES_DIR.glob("*.json"))
    except OSError:   # pragma: no cover
        files = []
    for f in files:
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            texts.extend(str(data.get(k) or "") for k in EXAMPLE_NAME_KEYS)
    keys = set()
    for t in texts:
        for v in _example_variants(t):
            k = approver_key(v)
            if k:
                keys.add(k)
    return frozenset(keys)


def approver_issue(name: Any) -> Optional[str]:
    """None when ``name`` can stand as a typed human name; otherwise a short reason code:
    ``empty`` | ``placeholder`` | ``invalid`` (control characters, too long, or no letters/digits)."""
    s = str(name or "").strip()
    if not s:
        return "empty"
    if len(s) > MAX_NAME_LEN or _CONTROL_RE.search(s):
        return "invalid"
    if mixes_confusable_scripts(s):   # e.g. a Cyrillic "А" inside a Latin name
        return "invalid"
    if s.lower() in PLACEHOLDER_APPROVERS or TEMPLATE_MARKER_RE.match(s) or s.endswith("(Operator)"):
        return "placeholder"
    key = approver_key(s)
    if not key:
        return "invalid"
    if len(key) < 2:
        return "placeholder"
    refused = GENERIC_APPROVER_KEYS | {approver_key(p) for p in PLACEHOLDER_APPROVERS} | example_name_keys()
    if any(approver_key(v) in refused for v in _example_variants(s)):   # also "e.g. Jane Doe", "Operator (x)"
        return "placeholder"
    return None


def is_valid_approver(name: Any) -> bool:
    return approver_issue(name) is None
