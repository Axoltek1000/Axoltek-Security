# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Minimal local Sigma matcher (detection content validation, roadmap D-1).

Evaluates Sigma rules (as dictionaries) against event dictionaries entirely offline so every
rule in the Agentic Intrusion pack can be proven by a positive and a negative fixture.

Supported:
  * detection search identifiers that are mappings (AND of fields) or lists of mappings (OR);
  * field values that are scalars or lists (OR, or AND with ``|all``); ``null`` = field absent;
  * modifiers: ``contains``, ``startswith``, ``endswith``, ``re``, ``all``, ``cidr``,
    ``windash``, ``gt``/``gte``/``lt``/``lte`` (numeric), ``exists``;
  * plain values with ``*`` / ``?`` wildcards (case-insensitive, Sigma default);
  * conditions: identifiers, ``and``, ``or``, ``not``, parentheses, ``1 of x*``,
    ``all of x*``, ``1 of them``, ``all of them``;
  * Sigma v2 correlation rules: ``event_count``, ``value_count`` and ``temporal`` with
    ``group-by``, ``timespan`` and ``condition`` (gt/gte/lt/lte/eq).

Fields are looked up on the event itself and then in ``event["fields"]`` (the D-2 normalised
event shape), with dotted-path support (``userIdentity.type``) and a case-insensitive fallback.
The matcher only compares data; it never executes anything found in an event.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence

_MISSING = object()


class SigmaMatchError(ValueError):
    """Raised for rules that use unsupported syntax."""


# ---------------------------------------------------------------------------
# Field access
# ---------------------------------------------------------------------------

def _lookup(container: Any, key: str) -> Any:
    if not isinstance(container, dict):
        return _MISSING
    if key in container:
        return container[key]
    low = key.lower()
    for k, v in container.items():
        if isinstance(k, str) and k.lower() == low:
            return v
    if "." in key:
        head, _, tail = key.partition(".")
        sub = _lookup(container, head)
        if sub is not _MISSING:
            return _lookup(sub, tail)
    return _MISSING


def get_field(event: Dict[str, Any], field: str) -> Any:
    """Return the value of *field* from an event (top level first, then ``fields``)."""
    val = _lookup(event, field)
    if val is _MISSING and isinstance(event.get("fields"), dict):
        val = _lookup(event["fields"], field)
    return val


# ---------------------------------------------------------------------------
# Value matching
# ---------------------------------------------------------------------------

def _to_str(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def _wildcard_match(value: str, pattern: str) -> bool:
    if "*" in pattern or "?" in pattern:
        # fnmatch treats [] as classes; escape them so they stay literal.
        safe = pattern.replace("[", "[[]")
        return fnmatch.fnmatchcase(value.lower(), safe.lower())
    return value.lower() == pattern.lower()


def _windash_variants(pattern: str) -> List[str]:
    out = {pattern}
    for a, b in (("-", "/"), ("/", "-")):
        if pattern.startswith(a):
            out.add(b + pattern[1:])
        out.add(pattern.replace(" " + a, " " + b))
    return list(out)


def _num(v: Any) -> Optional[float]:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _match_one(actual: Any, expected: Any, mods: Sequence[str]) -> bool:
    if expected is None:
        return actual is _MISSING or actual is None or actual == ""
    if actual is _MISSING or actual is None:
        return False
    if isinstance(actual, (list, tuple)):
        return any(_match_one(a, expected, mods) for a in actual)
    for numeric in ("gt", "gte", "lt", "lte"):
        if numeric in mods:
            a, e = _num(actual), _num(expected)
            if a is None or e is None:
                return False
            return {"gt": a > e, "gte": a >= e, "lt": a < e, "lte": a <= e}[numeric]
    if "cidr" in mods:
        try:
            return ipaddress.ip_address(_to_str(actual).strip()) in ipaddress.ip_network(
                _to_str(expected), strict=False)
        except ValueError:
            return False
    a_str = _to_str(actual)
    e_str = _to_str(expected)
    if "re" in mods:
        flags = re.IGNORECASE if "i" in mods else 0
        return re.search(e_str, a_str, flags) is not None
    patterns = _windash_variants(e_str) if "windash" in mods else [e_str]
    for pat in patterns:
        if "contains" in mods:
            pat = f"*{pat}*"
        elif "startswith" in mods:
            pat = f"{pat}*"
        elif "endswith" in mods:
            pat = f"*{pat}"
        if isinstance(expected, (int, float)) and not isinstance(expected, bool) and not mods:
            a = _num(actual)
            if a is not None and a == float(expected):
                return True
            continue
        if _wildcard_match(a_str, pat):
            return True
    return False


def _match_field(event: Dict[str, Any], key: str, expected: Any) -> bool:
    field, *mods = key.split("|")
    mods = [m.lower() for m in mods]
    actual = get_field(event, field)
    if "exists" in mods:
        want = bool(expected) if not isinstance(expected, str) else expected.lower() == "true"
        present = actual is not _MISSING and actual is not None
        return present == want
    if isinstance(expected, list):
        if not expected:
            return False
        if "all" in mods:
            return all(_match_one(actual, e, mods) for e in expected)
        return any(_match_one(actual, e, mods) for e in expected)
    return _match_one(actual, expected, mods)


def match_search(event: Dict[str, Any], search: Any) -> bool:
    """Evaluate one detection search identifier against an event."""
    if isinstance(search, dict):
        return all(_match_field(event, k, v) for k, v in search.items())
    if isinstance(search, list):
        if all(isinstance(s, dict) for s in search):
            return any(match_search(event, s) for s in search)
        # keyword list: any value appears anywhere in the event text
        blob = _to_str(event).lower()
        return any(_to_str(s).lower() in blob for s in search)
    raise SigmaMatchError(f"unsupported search type: {type(search).__name__}")


# ---------------------------------------------------------------------------
# Condition parsing
# ---------------------------------------------------------------------------

_TOKEN_RE = re.compile(r"\(|\)|[A-Za-z0-9_*]+")


def _tokenize(cond: str) -> List[str]:
    if "|" in cond:
        raise SigmaMatchError("legacy aggregation conditions are not supported; use a correlation rule")
    return _TOKEN_RE.findall(cond)


class _CondParser:
    def __init__(self, tokens: List[str], searches: Dict[str, Any], event: Dict[str, Any]):
        self.t = tokens
        self.i = 0
        self.s = searches
        self.e = event

    def _peek(self) -> Optional[str]:
        return self.t[self.i] if self.i < len(self.t) else None

    def _next(self) -> str:
        tok = self._peek()
        if tok is None:
            raise SigmaMatchError("unexpected end of condition")
        self.i += 1
        return tok

    def parse(self) -> bool:
        val = self._or()
        if self._peek() is not None:
            raise SigmaMatchError(f"unexpected token: {self._peek()}")
        return val

    def _or(self) -> bool:
        val = self._and()
        while self._peek() and self._peek().lower() == "or":
            self._next()
            rhs = self._and()
            val = val or rhs
        return val

    def _and(self) -> bool:
        val = self._not()
        while self._peek() and self._peek().lower() == "and":
            self._next()
            rhs = self._not()
            val = val and rhs
        return val

    def _not(self) -> bool:
        if self._peek() and self._peek().lower() == "not":
            self._next()
            return not self._not()
        return self._atom()

    def _names(self, pattern: str) -> List[str]:
        if pattern == "them":
            return [k for k in self.s if not k.startswith("_")]
        return [k for k in self.s if fnmatch.fnmatchcase(k, pattern)]

    def _atom(self) -> bool:
        tok = self._next()
        if tok == "(":
            val = self._or()
            if self._next() != ")":
                raise SigmaMatchError("missing ')'")
            return val
        low = tok.lower()
        if (low == "all" or low.isdigit()) and self._peek() and self._peek().lower() == "of":
            self._next()
            names = self._names(self._next())
            if not names:
                raise SigmaMatchError("quantifier matched no search identifiers")
            hits = sum(1 for n in names if match_search(self.e, self.s[n]))
            return hits == len(names) if low == "all" else hits >= int(low)
        if tok not in self.s:
            raise SigmaMatchError(f"unknown search identifier: {tok}")
        return match_search(self.e, self.s[tok])


def match_event(rule: Dict[str, Any], event: Dict[str, Any]) -> bool:
    """Return True when a (non-correlation) Sigma rule matches *event*."""
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise SigmaMatchError("rule has no detection block")
    cond = detection.get("condition")
    if isinstance(cond, list):
        conds = cond
    else:
        conds = [cond]
    searches = {k: v for k, v in detection.items() if k not in ("condition", "timeframe")}
    for c in conds:
        if not isinstance(c, str):
            raise SigmaMatchError("condition must be a string")
        if _CondParser(_tokenize(c), searches, event).parse():
            return True
    return False


# ---------------------------------------------------------------------------
# Correlation rules
# ---------------------------------------------------------------------------

_SPAN_RE = re.compile(r"^(\d+)\s*([smhd])$")


def parse_timespan(span: str) -> float:
    m = _SPAN_RE.match(str(span).strip().lower())
    if not m:
        raise SigmaMatchError(f"invalid timespan: {span}")
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def event_epoch(event: Dict[str, Any]) -> Optional[float]:
    """Best-effort event timestamp in epoch seconds."""
    for key in ("timestamp", "@timestamp", "TimeCreated", "eventTime", "createdDateTime",
                "CreationTime", "eventTimestamp", "time", "ts"):
        v = get_field(event, key)
        if v is _MISSING or v in (None, ""):
            continue
        if isinstance(v, dict):
            v = v.get("SystemTime") or v.get("value")
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return float(v) / (1000.0 if v > 1e11 else 1.0)
        s = str(v).strip()
        if s.isdigit():
            n = float(s)
            return n / (1000.0 if n > 1e11 else 1.0)
        try:
            s2 = s.replace("Z", "+00:00")
            if re.search(r"\.\d{7,}", s2):
                s2 = re.sub(r"(\.\d{6})\d+", r"\1", s2)
            dt = datetime.fromisoformat(s2)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            continue
    return None


def _cmp(value: float, cond: Dict[str, Any]) -> bool:
    ok = True
    for op, target in cond.items():
        if op == "field":
            continue
        t = float(target)
        ok = ok and {"gt": value > t, "gte": value >= t, "lt": value < t,
                     "lte": value <= t, "eq": value == t}.get(op, False)
    return ok


def evaluate_correlation(
    correlation_rule: Dict[str, Any],
    base_rules: Dict[str, Dict[str, Any]],
    events: Iterable[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Evaluate a Sigma v2 correlation rule over *events*.

    *base_rules* maps rule ``name`` (and ``id``) to the referenced base rule. Returns one
    alert dict per group/window that satisfies the condition (empty list = no match).
    """
    corr = correlation_rule.get("correlation") or {}
    ctype = str(corr.get("type", "")).lower()
    refs = corr.get("rules") or []
    if isinstance(refs, str):
        refs = [refs]
    group_by = corr.get("group-by") or []
    if isinstance(group_by, str):
        group_by = [group_by]
    span = parse_timespan(corr.get("timespan", "5m"))
    cond = corr.get("condition") or {}
    if not isinstance(cond, dict):
        raise SigmaMatchError("correlation condition must be a mapping")

    resolved = []
    for ref in refs:
        rule = base_rules.get(ref)
        if rule is None:
            raise SigmaMatchError(f"correlation references unknown rule: {ref}")
        resolved.append((ref, rule))

    hits: List[tuple] = []  # (epoch, ref, event)
    for ev in events:
        ts = event_epoch(ev)
        if ts is None:
            continue
        for ref, rule in resolved:
            if match_event(rule, ev):
                hits.append((ts, ref, ev))
    hits.sort(key=lambda h: h[0])

    groups: Dict[tuple, List[tuple]] = {}
    for h in hits:
        key = tuple(_to_str(get_field(h[2], g)) if get_field(h[2], g) is not _MISSING else ""
                    for g in group_by)
        groups.setdefault(key, []).append(h)

    alerts: List[Dict[str, Any]] = []
    for key, items in groups.items():
        start = 0
        best: Optional[Dict[str, Any]] = None
        for end in range(len(items)):
            while items[end][0] - items[start][0] > span:
                start += 1
            window = items[start:end + 1]
            if ctype == "event_count":
                value = float(len(window))
            elif ctype == "value_count":
                fld = cond.get("field")
                if not fld:
                    raise SigmaMatchError("value_count needs condition.field")
                vals = {_to_str(get_field(w[2], fld)).lower() for w in window
                        if get_field(w[2], fld) is not _MISSING}
                value = float(len(vals))
            elif ctype == "temporal":
                value = float(len({w[1] for w in window}))
                if not cond:
                    cond = {"gte": len(resolved)}
            else:
                raise SigmaMatchError(f"unsupported correlation type: {ctype}")
            if _cmp(value, cond):
                best = {
                    "group": dict(zip(group_by, key)),
                    "value": value,
                    "first_epoch": window[0][0],
                    "last_epoch": window[-1][0],
                    "event_count": len(window),
                }
        if best is not None:
            alerts.append(best)
    return alerts
