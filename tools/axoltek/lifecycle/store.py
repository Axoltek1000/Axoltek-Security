# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Finding lifecycle store: ``<engagement>/lifecycle/triage.json`` (roadmap R-1, row 8).

Shared contract (other lanes read this file; every field is optional at read time)::

    {"findings": {"<fingerprint>": {"state": "open|remediated_pending_retest|retest_passed|
                                              retest_failed|risk_accepted|false_positive",
                                    "first_seen": iso, "last_seen": iso,
                                    "owner": null, "note": null, ...}}}

``fingerprint = sha256(check_id + "|" + asset_key)[:16]`` computed over the trimmed,
lower-cased values (the same normalisation ``tools/Compare-Engagement.ps1`` has always used
for its retest key, so a PowerShell and a Python consumer agree on the key). Legacy
findings without ``check_id`` fall back to ``"title:" + <title with digits normalised>``
with an empty asset key, again matching Compare-Engagement.ps1.

Honesty rules (audit 2026-10-30, DOM-11 / DOM-12):
  - A finding that merely did not reappear is never closed. ``retest_passed`` needs the
    SAME check to have re-run on the SAME asset and passed
    (``assets/correlation-coverage.json`` result ``pass``), or an explicit analyst action.
  - A finding marked ``remediated_pending_retest`` only flips to ``retest_failed`` when it
    was re-observed AFTER the remediation was recorded (file timestamp), so rebuilding a
    report from the old finding files cannot fake a failed retest.
  - ``risk_accepted`` and ``false_positive`` are analyst decisions; the CLI requires a
    named person (``--by``) for them.
  - Writes are atomic (CQ-09). Nothing here touches the network or a host.
  - System-attributed closures (docs/CREDENTIALED-DEPTH-DESIGN.md 6.2/6.3, owner decision 6):
    the ONLY non-analyst path to ``false_positive`` is a credentialed check that showed the
    vendor fix installed (reason ``credentialed-check``). It is recorded with
    ``by = "system:credentialed-check"``, never counted as remediated, and lapses back to
    ``open`` if the finding is reported again in a later run.
  - Check-id migration: ``nvd-cpe-correlation`` was renamed ``cve-on-host``; entries keyed on
    the old id are re-keyed (state, first_seen and history kept).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean, median
from typing import Any, Dict, Iterable, List, Optional, Set, Union

SCHEMA = "axoltek.triage/1"

STATES = (
    "open",
    "remediated_pending_retest",
    "retest_passed",
    "retest_failed",
    "risk_accepted",
    "false_positive",
)

# Allowed state changes. Anything else raises InvalidTransition.
TRANSITIONS: Dict[str, Set[str]] = {
    "open": {"remediated_pending_retest", "retest_passed", "risk_accepted", "false_positive"},
    "remediated_pending_retest": {"retest_passed", "retest_failed", "open", "risk_accepted", "false_positive"},
    "retest_failed": {"remediated_pending_retest", "retest_passed", "open", "risk_accepted", "false_positive"},
    "retest_passed": {"open"},
    "risk_accepted": {"open", "false_positive"},
    "false_positive": {"open"},
}

# Exposure still exists in these states (risk_accepted is reported separately: the gap is
# real but owned, so it is excluded from SLA breach counts).
OPEN_STATES = {"open", "remediated_pending_retest", "retest_failed"}
CLOSED_STATES = {"retest_passed", "false_positive"}
ANALYST_STATES_NEEDING_NAME = {"risk_accepted", "false_positive"}

# Default remediation SLAs in days per severity; KEV items use the tighter KEV SLA.
DEFAULT_SLA_DAYS: Dict[str, float] = {"Critical": 7, "High": 30, "Medium": 90, "Low": 180, "Info": 365, "None": 365}
DEFAULT_KEV_SLA_DAYS = 14.0

# Front-matter "status:" values an analyst may set in a finding file.
_STATUS_TO_STATE = {
    "false-positive": "false_positive",
    "false_positive": "false_positive",
    "risk-accepted": "risk_accepted",
    "risk_accepted": "risk_accepted",
    "remediated": "remediated_pending_retest",
    "remediated_pending_retest": "remediated_pending_retest",
    "remediated-pending-retest": "remediated_pending_retest",
}

_MAX_HISTORY = 50
_MAX_SNAPSHOTS = 200

# Retired check ids -> their canonical replacement (lifecycle continuity, design 6.4).
CHECK_ID_MIGRATIONS: Dict[str, str] = {"nvd-cpe-correlation": "cve-on-host"}
# The only reasons a system (not a named analyst) may close a finding as false_positive.
SYSTEM_CLOSURE_REASONS = frozenset({"credentialed-check"})
SYSTEM_BY_PREFIX = "system:"
SYSTEM_LAPSED_BY = "system:credentialed-check-lapsed"


class InvalidTransition(ValueError):
    """Raised when a requested lifecycle state change is not allowed."""


# --------------------------------------------------------------------------- helpers
def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat()


def parse_time(value: Any) -> Optional[datetime]:
    """Tolerant ISO-8601 parser (``Z`` suffix, date-only, naive => UTC). None if unusable."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    s = str(value).strip()
    if not s:
        return None
    if s.endswith("Z") or s.endswith("z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        try:
            dt = datetime.strptime(s[:10], "%Y-%m-%d")
        except ValueError:
            return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _norm(value: Any) -> str:
    return str(value or "").strip().lower()


def fingerprint(check_id: Any, asset_key: Any) -> str:
    """Stable finding fingerprint: sha256(check_id|asset_key)[:16] over trimmed lower-case."""
    raw = f"{_norm(check_id)}|{_norm(asset_key)}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def legacy_title_key(title: Any) -> str:
    """Compare-Engagement.ps1 legacy key: title lower-cased, digits -> '#', spaces collapsed."""
    t = re.sub(r"\d+", "#", _norm(title))
    return "title:" + re.sub(r"\s+", " ", t).strip()


def finding_fingerprint(finding: Dict[str, Any]) -> str:
    """Fingerprint of a parsed finding (check_id + asset_key, else the legacy title key)."""
    check = str(finding.get("check_id") or "").strip()
    if check:
        return fingerprint(check, finding.get("asset_key"))
    return fingerprint(legacy_title_key(finding.get("title")), "")


def analyst_state_from_status(status: Any) -> Optional[str]:
    return _STATUS_TO_STATE.get(_norm(status))


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return None


def _write_json_atomic(path: Path, data: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp-{os.getpid()}")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)
    return path


def triage_path(engagement_dir: Union[str, Path]) -> Path:
    return Path(engagement_dir) / "lifecycle" / "triage.json"


def history_path(engagement_dir: Union[str, Path]) -> Path:
    return Path(engagement_dir) / "lifecycle" / "metrics-history.json"


def load_triage(engagement_dir: Union[str, Path]) -> Dict[str, Dict[str, Any]]:
    """Read triage.json -> {fingerprint: entry}. Absent / unreadable => {} (never raises)."""
    data = _read_json(triage_path(engagement_dir))
    if not isinstance(data, dict):
        return {}
    raw = data.get("findings")
    if not isinstance(raw, dict):
        return {}
    out: Dict[str, Dict[str, Any]] = {}
    for fp, entry in raw.items():
        if not isinstance(entry, dict):
            continue
        state = entry.get("state")
        if state not in STATES:
            continue
        out[str(fp)] = dict(entry)
    return out


# --------------------------------------------------------------------------- findings I/O
_FM_KEYS = {"id", "title", "severity", "check_id", "asset_key", "status", "synthetic", "kev",
            "cve", "assets", "workstream", "owner", "first_seen"}


def read_findings_dir(engagement_dir: Union[str, Path], include_synthetic: bool = False) -> List[Dict[str, Any]]:
    """Minimal front-matter reader for ``findings/*.md`` (BOM tolerant, data only).

    Kept independent of the report package so the lifecycle can run from PowerShell
    without the report's heavier imports. Each finding gets ``observed_at`` (file mtime).
    """
    fdir = Path(engagement_dir) / "findings"
    out: List[Dict[str, Any]] = []
    if not fdir.is_dir():
        return out
    for path in sorted(fdir.glob("*.md")):
        if path.name.startswith("_"):
            continue
        try:
            text = path.read_text(encoding="utf-8-sig")
        except Exception:
            continue
        f: Dict[str, Any] = {}
        for line in text.splitlines():
            m = re.match(r"^([A-Za-z_]+):\s?(.*)$", line)
            # Last occurrence wins, exactly like report/model.py and Compare-Engagement.ps1, so
            # all three compute the same fingerprint for the same file.
            if m and m.group(1).lower() in _FM_KEYS:
                f[m.group(1).lower()] = m.group(2).strip()
        if "title" not in f:
            continue
        if _norm(f.get("synthetic")) == "true" and not include_synthetic:
            continue
        try:
            f["observed_at"] = _iso(datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc))
        except Exception:
            pass
        out.append(f)
    return out


def read_passed_checks(engagement_dir: Union[str, Path]) -> Set[str]:
    """Fingerprints of checks that ran in this engagement and passed.

    Sources: ``assets/correlation-coverage.json`` and, when the check-results module is
    present, ``guard.check_results.passed_fingerprints`` (design 6.3). A missing or failing
    check-results reader never breaks the lifecycle.
    """
    data = _read_json(Path(engagement_dir) / "assets" / "correlation-coverage.json")
    if isinstance(data, dict):
        data = [data]
    passed: Set[str] = set()
    if isinstance(data, list):
        for c in data:
            if isinstance(c, dict) and _norm(c.get("result")) == "pass" and c.get("check"):
                passed.add(fingerprint(c.get("check"), c.get("assetKey") if "assetKey" in c else c.get("asset_key")))
    try:
        from axoltek.guard.check_results import passed_fingerprints  # type: ignore
    except Exception:
        return passed
    try:
        passed |= {str(x) for x in (passed_fingerprints(engagement_dir) or ())}
    except Exception:
        pass
    return passed


def _is_demo(engagement_dir: Union[str, Path]) -> bool:
    scope = _read_json(Path(engagement_dir) / "scope.json")
    return isinstance(scope, dict) and scope.get("demoMode") is True


# --------------------------------------------------------------------------- store
class TriageStore:
    """In-memory view of triage.json with validated transitions."""

    def __init__(self, entries: Optional[Dict[str, Dict[str, Any]]] = None):
        self.entries: Dict[str, Dict[str, Any]] = dict(entries or {})

    # -- persistence -------------------------------------------------------------
    @classmethod
    def load(cls, engagement_dir: Union[str, Path]) -> "TriageStore":
        return cls(load_triage(engagement_dir))

    def to_dict(self, now: Optional[datetime] = None) -> Dict[str, Any]:
        return {
            "schema": SCHEMA,
            "generated_at": _iso(now or _utcnow()),
            "findings": {fp: self.entries[fp] for fp in sorted(self.entries)},
        }

    def save(self, engagement_dir: Union[str, Path], now: Optional[datetime] = None) -> Path:
        return _write_json_atomic(triage_path(engagement_dir), self.to_dict(now))

    # -- transitions ---------------------------------------------------------------
    def transition(self, fp: str, new_state: str, at: Optional[datetime] = None,
                   by: Optional[str] = None, note: Optional[str] = None,
                   owner: Optional[str] = None) -> Dict[str, Any]:
        """Validated state change. Raises KeyError (unknown fingerprint) or InvalidTransition."""
        if new_state not in STATES:
            raise InvalidTransition(f"unknown state: {new_state!r}")
        entry = self.entries[fp]
        old = entry.get("state", "open")
        if old == new_state:
            return entry
        if new_state not in TRANSITIONS.get(old, set()):
            raise InvalidTransition(f"{old} -> {new_state} is not an allowed lifecycle transition")
        at = at or _utcnow()
        entry["state"] = new_state
        entry["state_changed_at"] = _iso(at)
        if new_state in CLOSED_STATES:
            entry["closed_at"] = _iso(at)
        elif new_state in OPEN_STATES:
            entry.pop("closed_at", None)
        if note is not None:
            entry["note"] = str(note)[:500]
        if owner is not None:
            entry["owner"] = str(owner)[:120]
        hist = entry.setdefault("history", [])
        hist.append({"at": _iso(at), "from": old, "to": new_state,
                     "by": (str(by)[:120] if by else None), "note": (str(note)[:500] if note else None)})
        del hist[:-_MAX_HISTORY]
        return entry

    def _new_entry(self, f: Dict[str, Any], seen: datetime) -> Dict[str, Any]:
        return {
            "state": "open",
            "first_seen": _iso(parse_time(f.get("first_seen")) or seen),
            "last_seen": _iso(seen),
            "owner": None,
            "note": None,
            "check_id": (str(f.get("check_id") or "").strip() or None),
            "asset_key": (str(f.get("asset_key") or "").strip() or None),
            "finding_id": f.get("id"),
            "title": str(f.get("title") or "")[:300],
            "severity": _severity(f),
            "kev": _truthy(f.get("in_cisa_kev")) or _truthy(f.get("kev")),
            "history": [],
        }

    def reconcile(self, findings: Iterable[Dict[str, Any]], passed: Optional[Set[str]] = None,
                  now: Optional[datetime] = None) -> Dict[str, int]:
        """Fold one run's findings (and passing re-checks) into the store. Returns change counts."""
        now = now or _utcnow()
        passed = passed or set()
        counts = {"new": 0, "updated": 0, "retest_passed": 0, "retest_failed": 0, "reopened": 0, "analyst": 0}
        seen: Set[str] = set()
        for f in findings:
            fp = finding_fingerprint(f)
            if fp in seen:
                continue
            seen.add(fp)
            observed = parse_time(f.get("observed_at")) or now
            analyst = analyst_state_from_status(f.get("status"))
            entry = self.entries.get(fp)
            if entry is None:
                entry = self._new_entry(f, observed)
                self.entries[fp] = entry
                counts["new"] += 1
                if analyst and analyst in TRANSITIONS["open"]:
                    self.transition(fp, analyst, at=observed, by="finding-status", note="status set in finding file")
                    counts["analyst"] += 1
                continue
            counts["updated"] += 1
            last = parse_time(entry.get("last_seen"))
            if last is None or observed > last:
                entry["last_seen"] = _iso(observed)
            entry["title"] = str(f.get("title") or entry.get("title") or "")[:300]
            entry["severity"] = _severity(f) or entry.get("severity")
            entry["kev"] = bool(entry.get("kev")) or _truthy(f.get("in_cisa_kev")) or _truthy(f.get("kev"))
            if f.get("id"):
                entry["finding_id"] = f.get("id")
            state = entry.get("state", "open")
            if analyst and analyst != state and analyst in TRANSITIONS.get(state, set()):
                self.transition(fp, analyst, at=observed, by="finding-status", note="status set in finding file")
                counts["analyst"] += 1
                continue
            changed = parse_time(entry.get("state_changed_at"))
            fresh = changed is None or observed > changed
            if state == "remediated_pending_retest" and fresh and not analyst:
                self.transition(fp, "retest_failed", at=observed, by="retest",
                                note="finding re-observed after remediation was recorded")
                counts["retest_failed"] += 1
            elif state == "retest_passed" and fresh:
                self.transition(fp, "open", at=observed, by="retest", note="regression: finding re-observed after a passing retest")
                counts["reopened"] += 1
        for fp, entry in self.entries.items():
            if fp in seen or fp not in passed:
                continue
            if entry.get("state") in ("open", "remediated_pending_retest", "retest_failed"):
                self.transition(fp, "retest_passed", at=now, by="retest",
                                note="same check re-ran on the same asset and passed")
                counts["retest_passed"] += 1
        return counts

    def seed_from(self, other: Dict[str, Dict[str, Any]]) -> int:
        """Carry entries from a baseline engagement's triage (first_seen/history survive)."""
        n = 0
        for fp, entry in (other or {}).items():
            if fp not in self.entries and isinstance(entry, dict) and entry.get("state") in STATES:
                self.entries[fp] = json.loads(json.dumps(entry))
                n += 1
        return n


# --------------------------------------------------------------------------- re-keying / system closures
def _history_note(entry: Dict[str, Any], at: datetime, by: str, note: str) -> None:
    """A non-transition history line (state unchanged) explaining a re-key or merge."""
    state = entry.get("state", "open")
    hist = entry.setdefault("history", [])
    hist.append({"at": _iso(at), "from": state, "to": state, "by": by[:120], "note": note[:500]})
    del hist[:-_MAX_HISTORY]


def _rekey(store: "TriageStore", old_fp: str, new_fp: str, at: datetime, note: str,
           check_id: Optional[str] = None, asset_key: Optional[str] = None) -> bool:
    """Move ``old_fp`` onto ``new_fp`` (design 6.3). Returns True when something changed.

    New fingerprint absent -> the old entry is re-keyed (state, first_seen, history kept).
    Both present -> keep the new entry, first_seen = the earlier one, note the merge, drop old.
    """
    if old_fp == new_fp or old_fp not in store.entries:
        return False
    old = store.entries.pop(old_fp)
    target = store.entries.get(new_fp)
    if target is None:
        if check_id:
            old["check_id"] = check_id
        if asset_key:
            old["asset_key"] = asset_key
        _history_note(old, at, "system", f"{note} (was {old_fp})")
        store.entries[new_fp] = old
        return True
    firsts = [t for t in (parse_time(old.get("first_seen")), parse_time(target.get("first_seen"))) if t]
    if firsts:
        target["first_seen"] = _iso(min(firsts))
    lasts = [t for t in (parse_time(old.get("last_seen")), parse_time(target.get("last_seen"))) if t]
    if lasts:
        target["last_seen"] = _iso(max(lasts))
    _history_note(target, at, "system", f"merged into {new_fp} ({note}; was {old_fp})")
    return True


def migrate_check_ids(store: "TriageStore", migrations: Optional[Dict[str, str]] = None,
                      now: Optional[datetime] = None) -> int:
    """Re-key entries stored under a retired check id (design 6.4). Idempotent."""
    migrations = CHECK_ID_MIGRATIONS if migrations is None else migrations
    norm_map = {_norm(k): str(v).strip() for k, v in (migrations or {}).items() if str(v).strip()}
    if not norm_map:
        return 0
    at = now or _utcnow()
    n = 0
    for fp in sorted(store.entries):
        entry = store.entries.get(fp)
        if not isinstance(entry, dict):
            continue
        new_check = norm_map.get(_norm(entry.get("check_id")))
        if not new_check:
            continue
        asset_key = entry.get("asset_key")
        new_fp = fingerprint(new_check, asset_key)
        if new_fp == fp:
            entry["check_id"] = new_check
            continue
        if _rekey(store, fp, new_fp, at, "check id migrated", check_id=new_check,
                  asset_key=(str(asset_key) if asset_key else None)):
            n += 1
    return n


def apply_aliases(store: "TriageStore", aliases: Optional[Dict[str, str]], now: Optional[datetime] = None,
                  findings: Optional[Iterable[Dict[str, Any]]] = None) -> int:
    """Fold superseded fingerprints into their credentialed replacement (design 6.3).

    ``findings`` (optional) lets a re-keyed entry take the replacement's check_id/asset_key.
    """
    at = now or _utcnow()
    by_fp: Dict[str, Dict[str, Any]] = {}
    for f in findings or []:
        if isinstance(f, dict):
            by_fp.setdefault(finding_fingerprint(f), f)
    n = 0
    for old_fp in sorted(aliases or {}):
        new_fp = str((aliases or {})[old_fp])
        tgt = by_fp.get(new_fp) or {}
        if _rekey(store, str(old_fp), new_fp, at, "credentialed confirmation",
                  check_id=(str(tgt.get("check_id") or "").strip() or None),
                  asset_key=(str(tgt.get("asset_key") or "").strip() or None)):
            n += 1
    return n


def apply_system_closures(store: "TriageStore", closures: Optional[List[Dict[str, Any]]],
                          now: Optional[datetime] = None) -> int:
    """Close findings a credentialed check ruled out as ``false_positive`` (design 6.3).

    Raises ValueError for a reason outside SYSTEM_CLOSURE_REASONS. An unknown fingerprint is
    created from ``finding`` first. Entries already false_positive, in a state that cannot
    reach false_positive (retest_passed), or carrying an analyst's ``risk_accepted`` decision
    (analyst decisions win over the system; design 6.3) are left alone. Returns the number closed.
    """
    at = now or _utcnow()
    n = 0
    for c in closures or []:
        if not isinstance(c, dict):
            continue
        reason = str(c.get("reason") or "").strip()
        if reason not in SYSTEM_CLOSURE_REASONS:
            raise ValueError(f"system closure reason not allowed: {reason!r}")
        finding = c.get("finding") if isinstance(c.get("finding"), dict) else {}
        fp = str(c.get("fingerprint") or "").strip() or (finding_fingerprint(finding) if finding else "")
        if not fp:
            continue
        entry = store.entries.get(fp)
        if entry is None:
            seen = parse_time(finding.get("observed_at")) or at
            entry = store._new_entry(finding, seen)
            store.entries[fp] = entry
        state = entry.get("state", "open")
        if state in ("false_positive", "risk_accepted") or "false_positive" not in TRANSITIONS.get(state, set()):
            continue
        note = " ".join(str(c.get("note") or "ruled out by a credentialed check").split())[:500]
        store.transition(fp, "false_positive", at=at, by=SYSTEM_BY_PREFIX + reason, note=note)
        n += 1
    return n


def _last_transition_by(entry: Dict[str, Any]) -> str:
    hist = [h for h in (entry.get("history") or []) if isinstance(h, dict) and h.get("from") != h.get("to")]
    return str(hist[-1].get("by") or "") if hist else ""


def reopen_lapsed_system_closures(store: "TriageStore", findings: Iterable[Dict[str, Any]],
                                  now: Optional[datetime] = None, skip: Optional[Set[str]] = None) -> int:
    """A system-closed finding that is reported again (no longer ruled out) goes back to open."""
    at = now or _utcnow()
    skip = skip or set()
    allowed = {SYSTEM_BY_PREFIX + r for r in SYSTEM_CLOSURE_REASONS}
    n = 0
    for f in findings or []:
        fp = finding_fingerprint(f)
        if fp in skip:
            continue
        entry = store.entries.get(fp)
        if not entry or entry.get("state") != "false_positive":
            continue
        if _last_transition_by(entry) not in allowed:
            continue
        store.transition(fp, "open", at=at, by=SYSTEM_LAPSED_BY,
                         note="finding reported again; the earlier credentialed rule-out no longer applies")
        n += 1
    return n


def _truthy(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    return _norm(v) in ("true", "yes", "1")


def _severity(f: Dict[str, Any]) -> Optional[str]:
    sev = f.get("severity_normalized") or f.get("severity")
    if not sev:
        return None
    s = str(sev).strip().split()[0].capitalize() if str(sev).strip() else ""
    return s if s in DEFAULT_SLA_DAYS else None


# --------------------------------------------------------------------------- metrics
def _days(a: datetime, b: datetime) -> float:
    return round((b - a).total_seconds() / 86400.0, 2)


def compute_metrics(entries: Dict[str, Dict[str, Any]], now: Optional[datetime] = None,
                    sla_days: Optional[Dict[str, float]] = None,
                    kev_sla_days: float = DEFAULT_KEV_SLA_DAYS,
                    kev_items: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """MTTR, SLA compliance, open age and KEV exposure window from triage entries.

    Every figure is None when there is no data for it (the report then says "Not assessed"
    instead of inventing a number).
    """
    now = now or _utcnow()
    sla = dict(DEFAULT_SLA_DAYS)
    sla.update(sla_days or {})
    counts = {s: 0 for s in STATES}
    open_ages: List[float] = []
    ttr: List[float] = []
    within = 0
    judged = 0
    overdue: List[Dict[str, Any]] = []
    kev_open_ages: List[float] = []
    buckets = {"0-30": 0, "31-90": 0, "91-180": 0, ">180": 0}

    for fp, e in (entries or {}).items():
        state = e.get("state")
        if state not in counts:
            continue
        counts[state] += 1
        first = parse_time(e.get("first_seen"))
        if first is None:
            continue
        limit = float(sla.get(e.get("severity") or "Medium", sla["Medium"]))
        if e.get("kev"):
            limit = min(limit, float(kev_sla_days))
        if state in OPEN_STATES:
            age = max(0.0, _days(first, now))
            open_ages.append(age)
            if age <= 30:
                buckets["0-30"] += 1
            elif age <= 90:
                buckets["31-90"] += 1
            elif age <= 180:
                buckets["91-180"] += 1
            else:
                buckets[">180"] += 1
            judged += 1
            if age <= limit:
                within += 1
            else:
                overdue.append({"fingerprint": fp, "title": e.get("title"), "severity": e.get("severity"),
                                "age_days": age, "sla_days": limit, "kev": bool(e.get("kev"))})
            if e.get("kev"):
                kev_open_ages.append(age)
        elif state == "retest_passed":
            closed = parse_time(e.get("closed_at"))
            if closed is None:
                continue
            d = max(0.0, _days(first, closed))
            ttr.append(d)
            judged += 1
            if d <= limit:
                within += 1

    kev_window_hours: List[float] = []
    for item in (kev_items or []):
        if not isinstance(item, dict) or _norm(item.get("state")) not in ("open", ""):
            continue
        if item.get("still_detected") is False:
            continue
        added = parse_time(item.get("kev_date_added"))
        if added is not None:
            kev_window_hours.append(round(max(0.0, (now - added).total_seconds() / 3600.0), 1))

    overdue.sort(key=lambda o: o["age_days"] - o["sla_days"], reverse=True)
    return {
        "as_of": _iso(now),
        "total": sum(counts.values()),
        "by_state": counts,
        "open": counts["open"] + counts["remediated_pending_retest"] + counts["retest_failed"],
        "mttr_days": round(mean(ttr), 1) if ttr else None,
        "mttr_median_days": round(median(ttr), 1) if ttr else None,
        "closed_with_retest": len(ttr),
        "sla_compliance_pct": round(100.0 * within / judged, 1) if judged else None,
        "sla_days": sla,
        "kev_sla_days": float(kev_sla_days),
        "overdue_count": len(overdue),
        "overdue": overdue[:25],
        "open_age_mean_days": round(mean(open_ages), 1) if open_ages else None,
        "open_age_max_days": round(max(open_ages), 1) if open_ages else None,
        "open_age_buckets": buckets,
        "kev_open": len(kev_open_ages),
        "kev_open_age_max_days": round(max(kev_open_ages), 1) if kev_open_ages else None,
        "kev_exposure_window_hours_max": max(kev_window_hours) if kev_window_hours else None,
        "kev_exposure_window_hours_mean": round(mean(kev_window_hours), 1) if kev_window_hours else None,
    }


def load_history(engagement_dir: Union[str, Path]) -> List[Dict[str, Any]]:
    data = _read_json(history_path(engagement_dir))
    if isinstance(data, dict):
        data = data.get("snapshots")
    return [s for s in (data or []) if isinstance(s, dict) and s.get("at")] if isinstance(data, list) else []


def snapshot_from_metrics(metrics: Dict[str, Any], label: Optional[str] = None) -> Dict[str, Any]:
    return {
        "at": metrics.get("as_of"),
        "label": label,
        "open": metrics.get("open"),
        "overdue": metrics.get("overdue_count"),
        "sla_compliance_pct": metrics.get("sla_compliance_pct"),
        "mttr_days": metrics.get("mttr_days"),
        "kev_open": metrics.get("kev_open"),
        "kev_exposure_window_hours_max": metrics.get("kev_exposure_window_hours_max"),
    }


def merge_history(*histories: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Merge snapshot lists, one per calendar day (latest wins), oldest first."""
    by_day: Dict[str, Dict[str, Any]] = {}
    for hist in histories:
        for s in hist or []:
            at = parse_time(s.get("at"))
            if at is None:
                continue
            day = at.date().isoformat()
            cur = by_day.get(day)
            if cur is None or parse_time(cur.get("at")) <= at:
                by_day[day] = dict(s)
    ordered = [by_day[k] for k in sorted(by_day)]
    return ordered[-_MAX_SNAPSHOTS:]


def record_snapshot(engagement_dir: Union[str, Path], metrics: Dict[str, Any],
                    extra_history: Optional[List[Dict[str, Any]]] = None,
                    label: Optional[str] = None) -> List[Dict[str, Any]]:
    hist = merge_history(load_history(engagement_dir), extra_history or [],
                         [snapshot_from_metrics(metrics, label)])
    _write_json_atomic(history_path(engagement_dir), {"schema": "axoltek.lifecycle-history/1", "snapshots": hist})
    return hist


def _synthetic(obj: Any) -> bool:
    return isinstance(obj, dict) and (_truthy(obj.get("synthetic")) or obj.get("demo_mode") is True)


def _load_kev_items(engagement_dir: Union[str, Path], demo_mode: bool = False) -> List[Dict[str, Any]]:
    data = _read_json(Path(engagement_dir) / "intel" / "kev-emergency.json")
    if _synthetic(data) and not demo_mode:
        return []
    items = data.get("items") if isinstance(data, dict) else None
    return [i for i in items if isinstance(i, dict) and (demo_mode or not _synthetic(i))] if isinstance(items, list) else []


def update_engagement(engagement_dir: Union[str, Path], baseline_dir: Optional[Union[str, Path]] = None,
                      now: Optional[datetime] = None, findings: Optional[List[Dict[str, Any]]] = None,
                      write: bool = True, demo_mode: bool = False,
                      aliases: Optional[Dict[str, str]] = None,
                      system_closures: Optional[List[Dict[str, Any]]] = None,
                      supersede_applied: bool = False) -> Dict[str, Any]:
    """Reconcile an engagement's findings into its triage.json and return metrics.

    ``findings`` may be passed by the report model (already parsed and KEV-enriched);
    otherwise the findings directory is read. With ``baseline_dir`` the baseline triage
    (or, failing that, the baseline findings) seeds first_seen so ages carry across runs.

    Order (design 6.2): load -> migrate_check_ids -> seed from baseline (migrated too) ->
    apply_aliases -> apply_system_closures -> lapse check -> reconcile -> metrics -> save.

    ``supersede_applied`` must be True only when ``findings`` is the output of
    report/supersede.apply_supersede (the report build passes it even when there were zero
    closures). The lapse check runs only then: raw findings read from disk (the CLI, or a
    caller that skipped the supersede step) still contain the ruled-out potential file, and
    reopening on those would flip a system closure back and forth between tools.
    """
    eng = Path(engagement_dir)
    now = now or _utcnow()
    store = TriageStore.load(eng)
    migrated = migrate_check_ids(store, now=now)
    seeded = 0
    baseline_hist: List[Dict[str, Any]] = []
    if baseline_dir is not None and Path(baseline_dir).is_dir():
        base = Path(baseline_dir)
        base_entries = load_triage(base)
        if base_entries:
            base_store = TriageStore(json.loads(json.dumps(base_entries)))
        else:
            base_store = TriageStore()
            base_store.reconcile(read_findings_dir(base, include_synthetic=_is_demo(base)), set(), now)
        migrate_check_ids(base_store, now=now)
        seeded = store.seed_from(base_store.entries)
        baseline_hist = load_history(base)
    if findings is None:
        findings = read_findings_dir(eng, include_synthetic=_is_demo(eng))
    findings = list(findings)
    aliased = apply_aliases(store, aliases, now, findings=findings)
    system_closed = apply_system_closures(store, system_closures, now)
    closed_fps = {str(c.get("fingerprint") or "") for c in (system_closures or []) if isinstance(c, dict)}
    system_reopened = (reopen_lapsed_system_closures(store, findings, now, skip=closed_fps)
                       if supersede_applied else 0)
    changes = store.reconcile(findings, read_passed_checks(eng), now)
    kev_items = _load_kev_items(eng, demo_mode=demo_mode)
    metrics = compute_metrics(store.entries, now, kev_items=kev_items)
    history: List[Dict[str, Any]]
    if write:
        store.save(eng, now)
        history = record_snapshot(eng, metrics, extra_history=baseline_hist)
    else:
        history = merge_history(load_history(eng), baseline_hist, [snapshot_from_metrics(metrics)])
    return {"changes": dict(changes, seeded=seeded, migrated=migrated, aliased=aliased,
                            system_closed=system_closed, system_reopened=system_reopened),
            "metrics": metrics, "history": history,
            "entries": store.entries, "persisted": write, "triage_path": str(triage_path(eng))}


# --------------------------------------------------------------------------- CLI
def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Axoltek finding lifecycle (triage.json)")
    sub = p.add_subparsers(dest="cmd", required=True)
    up = sub.add_parser("update", help="Reconcile findings into lifecycle/triage.json and print metrics JSON")
    up.add_argument("engagement_dir")
    up.add_argument("--baseline", help="Previous engagement dir (seeds first_seen / history)")
    up.add_argument("--now", help="Override the clock (ISO-8601), for reproducible runs")
    st = sub.add_parser("set-state", help="Analyst state change (validated transition)")
    st.add_argument("engagement_dir")
    st.add_argument("fingerprint")
    st.add_argument("state", choices=STATES)
    st.add_argument("--by", help="Name of the person making the decision (required for risk_accepted / false_positive)")
    st.add_argument("--note")
    st.add_argument("--owner")
    mt = sub.add_parser("metrics", help="Print metrics JSON for an engagement's triage.json (read-only)")
    mt.add_argument("engagement_dir")
    args = p.parse_args(argv)

    eng = Path(args.engagement_dir)
    if not eng.is_dir():
        print(f"Error: engagement directory not found: {eng}", file=sys.stderr)
        return 1
    if args.cmd == "update":
        now = parse_time(args.now) if args.now else None
        # A demo engagement (scope.json demoMode) is read but never written, exactly as the
        # report model does, so synthetic findings never seed a lifecycle history.
        demo = _is_demo(eng)
        res = update_engagement(eng, baseline_dir=args.baseline, now=now, write=not demo, demo_mode=demo)
        print(json.dumps({"changes": res["changes"], "metrics": res["metrics"],
                          "snapshots": len(res["history"]), "persisted": res["persisted"]}, indent=2))
        return 0
    if args.cmd == "set-state":
        if args.state in ANALYST_STATES_NEEDING_NAME and not (args.by or "").strip():
            print(f"Error: --by <name> is required to set {args.state}", file=sys.stderr)
            return 2
        if _is_demo(eng):
            print("Error: refusing to record an analyst decision in a demo engagement (scope.json demoMode)",
                  file=sys.stderr)
            return 2
        store = TriageStore.load(eng)
        try:
            store.transition(args.fingerprint, args.state, by=args.by, note=args.note, owner=args.owner)
        except KeyError:
            print(f"Error: unknown fingerprint {args.fingerprint}", file=sys.stderr)
            return 2
        except InvalidTransition as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        store.save(eng)
        print(json.dumps(store.entries[args.fingerprint], indent=2))
        return 0
    entries = load_triage(eng)
    print(json.dumps(compute_metrics(entries, kev_items=_load_kev_items(eng)), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
