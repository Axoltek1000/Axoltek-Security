# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Intel cache freshness enforcement (AI-adversary roadmap CM-1).

The offline intel cache (data/intel-cache/) is refreshed only on an explicit update, so a
report built weeks later must say how old its intel is. This module computes the age of
each feed and turns it into a status the report and GUI can show:

  * ``fresh``        age <= 24 h
  * ``stale``        24 h < age <= 7 days   -> warn
  * ``not_current``  age > 7 days           -> warn, and the report must NOT claim "current" intel
  * ``missing``      the feed file is absent -> "Not assessed"
  * ``unknown``      the file exists but no timestamp could be established

Stale intel never hard-blocks a run (shared open-question default): it only removes the
right to claim the intel is current.

Timestamp sources, most trusted first, per feed:
  1. ``manifest.json`` -> ``sources.<feed>.fetched_at`` (written by the updater)
  2. a date embedded in the feed itself (KEV ``dateReleased``, advisory index ``fetched_at``)
  3. ``manifest.json`` -> ``generated_at`` (whole-cache build time)
  4. the file modification time (weakest; a git checkout resets it, so it is labelled)

The clock is injectable (``now=``) so tests are deterministic. No network access.
"""
from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

STALE_AFTER = timedelta(hours=24)
NOT_CURRENT_AFTER = timedelta(days=7)

FRESH = "fresh"
STALE = "stale"
NOT_CURRENT = "not_current"
MISSING = "missing"
UNKNOWN = "unknown"

# Feed id -> default file name, used when the manifest does not list the feed.
DEFAULT_FEED_FILES: Dict[str, str] = {
    "cisa_kev": "cisa_kev.json",
    "epss": "epss.csv",
    "feodo": "feodo_tracker.json",
    "threatfox": "threatfox.json",
    "tor_exit": "tor_exit_nodes.txt",
    "cloud_ranges": "cloud_ranges.json",
    "geoip": "geoip_db.json",
    # Runtime-only vulnerability content (credentialed-depth design 3.10). These caches are never
    # shipped, so on a fresh install they are simply "missing" and do not affect can_claim_current
    # (only present feeds count towards the verdict).
    "msrc": "msrc/index.json",
    "osv": "osv/manifest.json",
    "endoflife": "eol/index.json",
}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def parse_iso(value: Any) -> Optional[datetime]:
    """Parse an ISO-8601 date or datetime ('2026-11-01', '2026-11-01T00:00:00Z'). Naive -> UTC."""
    if not value or not isinstance(value, str):
        return None
    s = value.strip()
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
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def classify_age(age: Optional[timedelta]) -> str:
    """Map an age to fresh / stale / not_current (unknown when age is None)."""
    if age is None:
        return UNKNOWN
    if age <= STALE_AFTER:
        return FRESH
    if age <= NOT_CURRENT_AFTER:
        return STALE
    return NOT_CURRENT


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return None


def _embedded_timestamp(feed: str, path: Path) -> Optional[datetime]:
    """Timestamp carried inside the feed file itself (JSON feeds only)."""
    if path.suffix.lower() != ".json":
        return None
    data = _read_json(path)
    if not isinstance(data, dict):
        return None
    for key in ("fetched_at", "dateReleased", "generated_at", "built"):
        dt = parse_iso(data.get(key))
        if dt:
            return dt
    return None


def feed_freshness(
    feed: str,
    path: Path,
    manifest: Optional[Dict[str, Any]] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Freshness record for one feed file."""
    now = now or utcnow()
    manifest = manifest or {}
    rec: Dict[str, Any] = {"feed": feed, "file": path.name, "present": path.exists()}
    if not path.exists():
        rec.update({"status": MISSING, "as_of": None, "age_hours": None, "basis": None})
        return rec

    src = ((manifest.get("sources") or {}).get(feed) or {}) if isinstance(manifest, dict) else {}
    as_of = parse_iso(src.get("fetched_at")) if isinstance(src, dict) else None
    basis = "manifest.fetched_at" if as_of else None
    if as_of is None:
        as_of = _embedded_timestamp(feed, path)
        basis = "feed.embedded" if as_of else None
    if as_of is None:
        as_of = parse_iso(manifest.get("generated_at")) if isinstance(manifest, dict) else None
        basis = "manifest.generated_at" if as_of else None
    if as_of is None:
        try:
            as_of = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
            basis = "file.mtime"
        except OSError:
            as_of = None

    age = (now - as_of) if as_of else None
    if age is not None and age.total_seconds() < 0:
        # Clock skew or a future-dated manifest: treat as fresh but never negative.
        age = timedelta(0)
    rec.update({
        "status": classify_age(age),
        "as_of": iso(as_of),
        "age_hours": round(age.total_seconds() / 3600.0, 1) if age is not None else None,
        "basis": basis,
    })
    return rec


def cache_freshness(
    cache_dir: Union[str, Path],
    now: Optional[datetime] = None,
    extra_feeds: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Freshness of every feed in the cache, plus an overall verdict.

    Returns::

        {"checked_at": iso, "thresholds": {...}, "feeds": [ {feed,file,present,status,as_of,
         age_hours,basis}, ...], "overall": "fresh|stale|not_current|missing",
         "can_claim_current": bool, "warnings": [str, ...]}

    ``can_claim_current`` is False when any present feed is older than 7 days (or its age is
    unknown) or when no feed is present at all. The report must then avoid the word "current".
    """
    now = now or utcnow()
    cdir = Path(cache_dir)
    manifest = _read_json(cdir / "manifest.json") or {}
    feeds: Dict[str, str] = {}
    for fid, meta in ((manifest.get("sources") or {}) if isinstance(manifest, dict) else {}).items():
        if isinstance(meta, dict) and meta.get("file"):
            feeds[fid] = str(meta["file"])
    for fid, fname in DEFAULT_FEED_FILES.items():
        feeds.setdefault(fid, fname)
    for fid, fname in (extra_feeds or {}).items():
        feeds.setdefault(fid, fname)

    records: List[Dict[str, Any]] = [
        feed_freshness(fid, cdir / fname, manifest, now) for fid, fname in sorted(feeds.items())
    ]
    present = [r for r in records if r["present"]]
    warnings: List[str] = []
    for r in present:
        if r["status"] == STALE:
            warnings.append(f"Intel feed '{r['feed']}' is {r['age_hours']} hours old (older than 24 hours).")
        elif r["status"] == NOT_CURRENT:
            warnings.append(f"Intel feed '{r['feed']}' is {r['age_hours']} hours old (older than 7 days); "
                            "results must not be described as current.")
        elif r["status"] == UNKNOWN:
            warnings.append(f"Intel feed '{r['feed']}' has no usable timestamp.")

    if not present:
        overall = MISSING
    elif any(r["status"] in (NOT_CURRENT, UNKNOWN) for r in present):
        overall = NOT_CURRENT
    elif any(r["status"] == STALE for r in present):
        overall = STALE
    else:
        overall = FRESH

    return {
        "checked_at": iso(now),
        "thresholds": {"stale_after_hours": int(STALE_AFTER.total_seconds() // 3600),
                       "not_current_after_hours": int(NOT_CURRENT_AFTER.total_seconds() // 3600)},
        "feeds": records,
        "overall": overall,
        "can_claim_current": overall in (FRESH, STALE),
        "warnings": warnings,
    }


class ManifestUnreadableError(ValueError):
    """manifest.json exists but is not a JSON object; it is left untouched rather than replaced."""


def record_fetch(cache_dir: Union[str, Path], feed: str, file_name: str,
                 now: Optional[datetime] = None, *, allow_new: bool = True,
                 **extra: Any) -> Dict[str, Any]:
    """Stamp ``manifest.json`` -> ``sources.<feed>.fetched_at`` after an explicit update.

    Existing keys are preserved (additive). Returns the updated manifest.

    Safety:
      * When ``manifest.json`` exists but does not parse as a JSON object (truncated by a crash,
        hand-edited), :class:`ManifestUnreadableError` (a ``ValueError``) is raised and the file is
        NOT replaced: rebuilding it from scratch would silently drop every licence/attribution entry.
        A missing manifest is still created.
      * ``allow_new=False`` refuses (``ValueError``) to create a ``sources`` entry that does not exist
        yet, so a caller cannot add a source without its licence/redistribution labels.
      * The write goes to a temp file in the same directory and is moved into place with
        ``os.replace``, so readers never see a partial file.
      * ``sha256=`` (design 5.8 wording) is stored as the manifest field ``snapshot_sha256``.
    """
    now = now or utcnow()
    cdir = Path(cache_dir)
    mpath = cdir / "manifest.json"
    if mpath.exists():
        manifest = _read_json(mpath)
        if not isinstance(manifest, dict):
            raise ManifestUnreadableError(f"{mpath} is unreadable; not overwritten")
    else:
        manifest = {"schema": "axoltek.intel-cache/1", "sources": {}}
    sources = manifest.get("sources")
    if not isinstance(sources, dict):
        if sources is not None:
            raise ManifestUnreadableError(f"{mpath}: 'sources' is not an object; not overwritten")
        sources = manifest["sources"] = {}
    existing = sources.get(feed)
    if not isinstance(existing, dict):
        if not allow_new:
            raise ValueError(f"feed {feed!r} is not registered in manifest.json sources")
        existing = {}
    entry = existing
    entry.setdefault("file", file_name)
    entry["fetched_at"] = iso(now)
    for k, v in extra.items():
        if k == "sha256":
            k = "snapshot_sha256"
        entry[k] = v
    sources[feed] = entry
    cdir.mkdir(parents=True, exist_ok=True)
    text = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".manifest.", suffix=".tmp", dir=str(cdir))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, mpath)
    finally:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass
    return manifest
