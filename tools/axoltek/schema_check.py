# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Runtime JSON-Schema enforcement (Milestone 3 Wave E, docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md 3.7 / 7.3).

The shipped schemas ``data/scope.schema.json`` and ``data/findings.schema.json`` describe the files that pass
between the PowerShell runners, the GUI and the Python modules. Until now they were documentation only; this
module makes them binding at run time:

* :func:`check` validates one document and returns plain issues ``(path, code, message_key)``;
* :func:`enforce` raises :class:`SchemaError` when there is any issue (fail closed).

Only the keywords the two schemas use are accepted (the same set the PowerShell twin
``tools/lib/AxoltekSchema.psm1`` supports). A schema that uses any other keyword is refused
(``schema_unsupported``) so that a future schema change can never silently stop being enforced. A missing or
unreadable schema is refused too (``schema_missing``): nothing runs on an unchecked file.

Issue messages are message keys (``schema.issue.<code>``) and JSON pointers only; a document's values never
appear in an issue (they may be hostile or secret).
"""

from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

#: Schema name -> file under ``<repo>/data``.
SCHEMA_FILES: Mapping[str, str] = {"scope": "scope.schema.json", "findings": "findings.schema.json"}
#: Issue codes (``schema.issue.<code>``).
ISSUE_CODES = ("type", "required", "additional", "enum", "pattern", "range", "length", "items", "format",
               "const", "unique")
#: The only JSON-Schema keywords this checker (and its PowerShell twin) accepts.
SUPPORTED_KEYWORDS = frozenset({
    "type", "properties", "required", "additionalProperties", "items", "enum", "const", "pattern", "minimum",
    "maximum", "minItems", "maxItems", "minLength", "maxLength", "uniqueItems", "format", "$schema", "$id",
    "title", "description"})
#: ``format`` values that are checked; any other format value is refused like an unknown keyword.
SUPPORTED_FORMATS = frozenset({"date-time"})
MAX_ISSUES = 50
MESSAGE_KEYS: Tuple[str, ...] = tuple(
    ["schema.scope.invalid", "schema.findings.skipped", "schema.schema_missing", "schema.schema_unsupported"]
    + ["schema.issue." + c for c in ISSUE_CODES])

#: jsonschema validator name -> issue code
_CODE_OF = {"type": "type", "required": "required", "additionalProperties": "additional", "enum": "enum",
            "pattern": "pattern", "minimum": "range", "maximum": "range", "exclusiveMinimum": "range",
            "exclusiveMaximum": "range", "minLength": "length", "maxLength": "length", "minItems": "items",
            "maxItems": "items", "format": "format", "const": "const", "uniqueItems": "unique"}

_DATA_DIR = Path(__file__).resolve().parents[2] / "data"
_CACHE: Dict[str, Tuple[float, Dict[str, Any]]] = {}
_CACHE_LOCK = threading.Lock()

# RFC 3339 date-time (the JSON-Schema "date-time" format); the PowerShell twin uses the same pattern and checks.
_DATE_TIME = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(\.\d+)?([Zz]|([+-])(\d{2}):(\d{2}))$")


@dataclass(frozen=True)
class SchemaIssue:
    path: str          # JSON pointer of the offending value, e.g. "/inScopeCidrs/2" ("" = the whole document)
    code: str          # one of ISSUE_CODES
    message_key: str   # schema.issue.<code>

    def to_dict(self) -> Dict[str, str]:
        return {"path": self.path, "code": self.code, "message_key": self.message_key}


class SchemaError(ValueError):
    """A document (or a schema) that cannot be accepted. ``code`` is ``invalid`` (the document has issues),
    ``schema_missing`` or ``schema_unsupported``."""

    def __init__(self, schema_name: str, issues: Tuple[SchemaIssue, ...] = (), code: str = "invalid"):
        self.schema_name = str(schema_name)
        self.issues: Tuple[SchemaIssue, ...] = tuple(issues)
        self.code = code
        super().__init__(f"{self.schema_name}: {code} ({len(self.issues)} issue(s))")

    @property
    def message_key(self) -> str:
        if self.code in ("schema_missing", "schema_unsupported"):
            return "schema." + self.code
        return "schema.scope.invalid" if self.schema_name == "scope" else "schema.findings.skipped"

    def first(self, n: int = 5) -> List[Dict[str, str]]:
        return [i.to_dict() for i in self.issues[:n]]


def is_date_time(value: str) -> bool:
    """True for an RFC 3339 date-time with a real calendar date and a zone (``Z`` or ``+hh:mm``)."""
    m = _DATE_TIME.fullmatch(value) if isinstance(value, str) else None
    if not m:
        return False
    try:
        datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)),
                 int(m.group(6)), tzinfo=timezone.utc)
        if m.group(9):
            oh, om = int(m.group(10)), int(m.group(11))
            if oh > 23 or om > 59:
                return False
            timedelta(hours=oh, minutes=om)
    except ValueError:
        return False
    return True


def _unsupported(schema: Any, where: str = "") -> Optional[str]:
    """The first unsupported keyword (as a pointer into the schema), or None."""
    if isinstance(schema, bool):
        return None
    if not isinstance(schema, Mapping):
        return where or "/"
    for k, v in schema.items():
        if k not in SUPPORTED_KEYWORDS:
            return f"{where}/{k}"
        if k == "properties":
            if not isinstance(v, Mapping):
                return f"{where}/properties"
            for name, sub in v.items():
                bad = _unsupported(sub, f"{where}/properties/{name}")
                if bad:
                    return bad
        elif k in ("items", "additionalProperties") and not isinstance(v, bool):
            bad = _unsupported(v, f"{where}/{k}")
            if bad:
                return bad
        elif k == "format" and v not in SUPPORTED_FORMATS:
            return f"{where}/format"
    return None


def load_schema(name: str) -> Mapping[str, Any]:
    """The parsed schema ``name`` (``"scope"`` or ``"findings"``). RAISES :class:`SchemaError` with code
    ``schema_missing`` (unknown name, absent or unreadable file) or ``schema_unsupported``."""
    fname = SCHEMA_FILES.get(name) if isinstance(name, str) else None
    if fname is None:
        raise SchemaError(str(name), code="schema_missing")
    p = _DATA_DIR / fname
    try:
        mtime = p.stat().st_mtime
    except OSError:
        raise SchemaError(name, code="schema_missing") from None
    with _CACHE_LOCK:
        hit = _CACHE.get(name)
        if hit is not None and hit[0] == mtime:
            return hit[1]
    try:
        doc = json.loads(p.read_text(encoding="utf-8-sig"))
    except Exception:
        raise SchemaError(name, code="schema_missing") from None
    if not isinstance(doc, dict):
        raise SchemaError(name, code="schema_missing")
    if _unsupported(doc) is not None:
        raise SchemaError(name, code="schema_unsupported")
    with _CACHE_LOCK:
        _CACHE[name] = (mtime, doc)
    return doc


def _pointer(parts: Any) -> str:
    return "".join("/" + str(p).replace("~", "~0").replace("/", "~1") for p in parts)


def _validator(schema: Mapping[str, Any]) -> Any:
    from jsonschema import Draft202012Validator, FormatChecker
    fc = FormatChecker(formats=())
    # "format" applies to strings only (a number in a date-time field is a "type" issue, not a "format" one).
    fc.checks("date-time")(lambda v: not isinstance(v, str) or is_date_time(v))
    return Draft202012Validator(schema, format_checker=fc)


def check_with(doc: Any, schema: Mapping[str, Any], *, limit: int = MAX_ISSUES) -> Tuple[SchemaIssue, ...]:
    """Issues of ``doc`` against an already-loaded ``schema`` (sorted by path, then code; at most ``limit``)."""
    if _unsupported(schema) is not None:
        raise SchemaError("custom", code="schema_unsupported")
    found = set()
    for err in _validator(schema).iter_errors(doc):
        code = _CODE_OF.get(str(err.validator))
        if code is None:
            continue
        found.add((_pointer(err.absolute_path), code))
    out = sorted(found)[: max(0, int(limit))]
    return tuple(SchemaIssue(p, c, "schema.issue." + c) for p, c in out)


def check(doc: Any, name: str) -> Tuple[SchemaIssue, ...]:
    """Issues of ``doc`` against the shipped schema ``name`` (at most 50). RAISES :class:`SchemaError`
    (``schema_missing`` / ``schema_unsupported``) when the schema itself cannot be used."""
    return check_with(doc, load_schema(name))


def enforce(doc: Any, name: str) -> None:
    """RAISES :class:`SchemaError` (code ``invalid``) when ``doc`` has any issue, or when the schema cannot be used."""
    issues = check(doc, name)
    if issues:
        raise SchemaError(name, issues)


def audit_violation(eng: Any, name: str, issues: Tuple[SchemaIssue, ...], now: Any = None) -> None:
    """Record ``schema_violation`` in the engagement audit log (counts, pointers and codes only). Never raises."""
    try:
        from axoltek.alerting import audit
        audit.append(eng, "schema_violation", {"schema": str(name), "issues": len(issues),
                                               "first": [[i.path[:200], i.code] for i in issues[:5]]}, now=now)
    except Exception:
        pass


__all__ = ["SchemaIssue", "SchemaError", "SCHEMA_FILES", "ISSUE_CODES", "SUPPORTED_KEYWORDS", "MESSAGE_KEYS",
           "MAX_ISSUES", "load_schema", "check", "check_with", "enforce", "is_date_time", "audit_violation"]
