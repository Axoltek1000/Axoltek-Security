# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Download runtime vulnerability content (MSRC, OSV distribution advisories, endoflife.date).

Credentialed-depth design section 2.19 and owner decision 5: bulk downloads into
``data/intel-cache/<feed>/`` (runtime only, never shipped), then all matching is local and offline
(``intel/host_vuln_match``, ``intel/eol``).

Privacy: nothing about the client or its hosts is sent anywhere. The requests carry fixed URLs only. With
``--auto-from <engagement>`` the only thing read from the engagement is which Linux releases were seen (for
example ``Debian:12``), and that only decides which public bulk archive to download.

This module is the single entry point the GUI ("Download vulnerability data") and ``Update-Utilities``
call. It delegates to ``msrc.sync``, ``osv.sync`` and ``eol.sync`` (each of which uses ``feed_fetch``
with its HTTPS host allow-list, size caps and validators) and never raises for feed problems.

CLI::

    python -m axoltek.intel.vuln_content_sync [--msrc] [--osv] [--ecosystems "Debian:12,Ubuntu:22.04:LTS"]
        [--eol] [--auto-from <eng>] [--msrc-months 24 | --months 24] [--cache-dir <dir>] [--status]

No source flag = all three sources.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from . import freshness

SOURCES = ("msrc", "osv", "eol")
DEFAULT_MSRC_MONTHS = 24
MAX_MSRC_MONTHS = 120

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CACHE_DIR = REPO_ROOT / "data" / "intel-cache"

# CATALOG keys (tools/axoltek/i18n.py, block "B6-host-match").
NOTE_UNKNOWN_SOURCE = "vulndata.sync_unknown_source"
NOTE_NO_ECOSYSTEMS = "vulndata.sync_no_ecosystems"
NOTE_UNAVAILABLE = "vulndata.sync_unavailable"
NOTE_FAILED = "vulndata.sync_failed"
NOTE_DONE = "vulndata.sync_done"

# freshness feed id per source (manifest.json "sources" keys)
_FEED_ID = {"msrc": "msrc", "osv": "osv", "eol": "endoflife"}


def _now(now_fn: Optional[Callable[[], datetime]]) -> datetime:
    dt = now_fn() if now_fn else datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _module(source: str) -> Any:
    if source == "msrc":
        from . import msrc as mod
    elif source == "osv":
        from . import osv as mod
    else:
        from . import eol as mod
    return mod


def _sync_fn(source: str) -> Optional[Callable[..., Dict[str, Any]]]:
    try:
        fn = getattr(_module(source), "sync", None)
    except ImportError:
        return None
    return fn if callable(fn) else None


# --------------------------------------------------------------------------- ecosystems

def ecosystems_from_engagement(engagement_dir: Path) -> List[str]:
    """Distinct OSV ecosystems of the Linux hosts in ``assets/**/software-inventory.json``.

    os-release fields decide first (``osv.ecosystem_from_os_release``); a stored ``os.osv_ecosystem`` is the
    fallback. Only supported ecosystem NAMES are returned: nothing else from the engagement is used."""
    try:
        from axoltek.patch.collector_evidence import load_host_assets
        from . import osv
    except ImportError:
        return []
    out: List[str] = []
    for h in load_host_assets(engagement_dir, "software-inventory.json"):
        osd = h.get("os") if isinstance(h.get("os"), dict) else {}
        if str(osd.get("family") or "").lower() not in ("linux", ""):
            continue
        eco = osv.ecosystem_from_os_release(osd)
        if not eco and isinstance(osd.get("osv_ecosystem"), str) and osd["osv_ecosystem"]:
            eco = osv.normalize_ecosystem(osd["osv_ecosystem"])
        if eco and osv.is_supported(eco) and eco not in out:
            out.append(eco)
    return sorted(out)


def _parse_ecosystems(text: Optional[str]) -> List[str]:
    if not text:
        return []
    out: List[str] = []
    for part in str(text).split(","):
        p = " ".join(part.split())
        if p and p not in out:
            out.append(p)
    return out


# --------------------------------------------------------------------------- sync

def _result(ok: bool, note_key: str, records: int = 0, fetched_at: Optional[str] = None, **extra: Any) -> Dict[str, Any]:
    r = {"ok": bool(ok), "note_key": note_key, "records": int(records or 0), "fetched_at": fetched_at}
    r.update(extra)
    return r


def sync(cache_dir: Path, *, sources: Sequence[str] = SOURCES, ecosystems: Optional[List[str]] = None,
         auto_from: Optional[Path] = None, msrc_months: int = DEFAULT_MSRC_MONTHS, opener=None,
         now_fn=None, osv_optional: Optional[bool] = None) -> Dict[str, Any]:
    """Run the requested source syncs. Never raises for feed problems.

    Returns ``{"ok", "note_key", "note_args", "results": {source: {"ok", "note_key", "records", "fetched_at",
    ...}}}``. OSV results also carry ``ecosystems`` (per-release results) and ``requested``.

    ``osv_optional`` (default: True when ``sources`` was left at its default, i.e. "all sources"): with no
    ecosystems to download, OSV is recorded as ``{"ok": True, "skipped": True, "note_key":
    vulndata.sync_no_ecosystems}`` and left out of the ok/total tally instead of failing the whole update.
    When OSV was asked for explicitly, no ecosystems is still a failure."""
    if osv_optional is None:
        osv_optional = sources is SOURCES
    cdir = Path(cache_dir) if cache_dir else DEFAULT_CACHE_DIR
    results: Dict[str, Dict[str, Any]] = {}
    wanted: List[str] = []
    for s in sources or ():
        s = str(s).strip().lower()
        if s and s not in wanted:
            wanted.append(s)

    for src in wanted:
        if src not in SOURCES:
            results[src] = _result(False, NOTE_UNKNOWN_SOURCE, error="unknown source")
            continue
        fn = _sync_fn(src)
        if fn is None:
            results[src] = _result(False, NOTE_UNAVAILABLE, error="sync function not available")
            continue
        try:
            if src == "msrc":
                months = max(1, min(int(msrc_months or DEFAULT_MSRC_MONTHS), MAX_MSRC_MONTHS))
                r = fn(cdir, months=months, opener=opener, now_fn=now_fn)
                results[src] = _result(r.get("ok"), r.get("note_key") or NOTE_FAILED, r.get("records"),
                                       r.get("fetched_at"), note_params=r.get("note_params") or {},
                                       error=r.get("error"))
            elif src == "osv":
                ecos = list(ecosystems or [])
                if auto_from is not None:
                    for e in ecosystems_from_engagement(Path(auto_from)):
                        if e not in ecos:
                            ecos.append(e)
                if not ecos:
                    if osv_optional:
                        results[src] = _result(True, NOTE_NO_ECOSYSTEMS, requested=[], ecosystems={}, skipped=True)
                    else:
                        results[src] = _result(False, NOTE_NO_ECOSYSTEMS, requested=[], ecosystems={})
                    continue
                r = fn(cdir, ecos, opener=opener, now_fn=now_fn)
                per = r.get("ecosystems") or {}
                ok_any = any(isinstance(v, dict) and v.get("ok") for v in per.values())
                records = sum(int(v.get("records") or 0) for v in per.values() if isinstance(v, dict))
                note = (r.get("note_key") or ("vulndata.osv_sync_ok" if r.get("ok") else
                                              next((v.get("note_key") for v in per.values()
                                                    if isinstance(v, dict) and not v.get("ok") and v.get("note_key")),
                                                   NOTE_FAILED)))
                results[src] = _result(bool(r.get("ok")), note, records, r.get("fetched_at") if ok_any else None,
                                       requested=ecos, ecosystems=per)
                if ok_any:
                    _stamp(cdir, "osv", "osv/manifest.json", now_fn, records)
            else:
                r = fn(cdir, opener=opener, now_fn=now_fn)
                results[src] = _result(r.get("ok"), r.get("note_key") or NOTE_FAILED, r.get("records"),
                                       r.get("fetched_at"), note_args=r.get("note_args") or {},
                                       slugs_failed=r.get("slugs_failed") or [])
        except Exception as exc:  # a module bug must not stop the other sources
            results[src] = _result(False, NOTE_FAILED, error=f"{type(exc).__name__}: {exc}"[:300])

    counted = [r for r in results.values() if not r.get("skipped")]
    ok_count = sum(1 for r in counted if r["ok"])
    return {"ok": bool(counted) and ok_count == len(counted), "note_key": NOTE_DONE,
            "note_args": {"ok": ok_count, "total": len(counted)}, "results": results}


def _stamp(cdir: Path, feed: str, file_rel: str, now_fn, records: int) -> None:
    """Freshness stamp for a source already registered (with licence labels) in manifest.json."""
    try:
        freshness.record_fetch(cdir, feed, file_rel, _now(now_fn), allow_new=False, records=records)
    except (ValueError, OSError):
        pass  # not registered: never create an entry without its licence labels


# --------------------------------------------------------------------------- status (GUI)

def status(cache_dir: Optional[Path] = None, *, now_fn=None) -> Dict[str, Any]:
    """Per-source freshness for the GUI "Vulnerability data" panel (no network).

    ``{"checked_at", "sources": {"msrc": rec, "osv": rec + {"ecosystems": {eco: {"fetched_at", "records",
    "status", "age_hours"}}}, "eol": rec, "nvd": rec}}`` where ``rec`` is a ``freshness.feed_freshness``
    record (``present``, ``status`` fresh|stale|not_current|missing|unknown, ``as_of``, ``age_hours``)."""
    cdir = Path(cache_dir) if cache_dir else DEFAULT_CACHE_DIR
    now = _now(now_fn)
    try:
        manifest = json.loads((cdir / "manifest.json").read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        manifest = {}
    if not isinstance(manifest, dict):
        manifest = {}
    files = {"msrc": ("msrc", "msrc/index.json"), "osv": ("osv", "osv/manifest.json"),
             "eol": ("endoflife", "eol/index.json"), "nvd": ("nvd", "nvd/product-index.json")}
    out: Dict[str, Any] = {}
    for name, (feed, rel) in files.items():
        out[name] = freshness.feed_freshness(feed, cdir / rel, manifest, now)
    ecos: Dict[str, Any] = {}
    try:
        from . import osv
        man = osv.load_manifest(cdir)
    except Exception:
        man = {"ecosystems": {}}
    for eco, ent in sorted((man.get("ecosystems") or {}).items()):
        if not isinstance(ent, dict):
            continue
        as_of = freshness.parse_iso(ent.get("fetched_at"))
        age = (now - as_of) if as_of else None
        if age is not None and age.total_seconds() < 0:
            age = age * 0
        ecos[eco] = {"fetched_at": freshness.iso(as_of), "records": int(ent.get("records") or 0),
                     "status": freshness.classify_age(age),
                     "age_hours": round(age.total_seconds() / 3600.0, 1) if age is not None else None}
    out["osv"]["ecosystems"] = ecos
    return {"checked_at": _iso(now), "cache_dir": str(cdir), "sources": out}


# --------------------------------------------------------------------------- CLI

def main(argv: Optional[List[str]] = None, *, opener=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m axoltek.intel.vuln_content_sync",
                                 description="Download vulnerability data (MSRC, OSV, endoflife.date) into the "
                                             "local intel cache. Nothing about your network is sent.")
    ap.add_argument("--msrc", action="store_true", help="Microsoft Windows security updates (MSRC CVRF)")
    ap.add_argument("--osv", action="store_true", help="Linux distribution advisories (OSV.dev bulk archives)")
    ap.add_argument("--ecosystems", default=None, help='comma-separated, e.g. "Debian:12,Ubuntu:22.04:LTS"')
    ap.add_argument("--eol", action="store_true", help="end-of-life dates (endoflife.date)")
    ap.add_argument("--auto-from", default=None, help="engagement folder: download OSV data for its Linux releases")
    ap.add_argument("--msrc-months", "--months", dest="months", type=int, default=DEFAULT_MSRC_MONTHS,
                    help="how many monthly MSRC releases to download (default 24)")
    ap.add_argument("--cache-dir", default=None, help="intel cache folder (default data/intel-cache)")
    ap.add_argument("--status", action="store_true", help="print the local data freshness and exit (no network)")
    args = ap.parse_args(argv)
    cache = Path(args.cache_dir) if args.cache_dir else None
    if args.status:
        print(json.dumps(status(cache), sort_keys=True))
        return 0
    sources = [s for s, on in (("msrc", args.msrc), ("osv", args.osv), ("eol", args.eol)) if on]
    osv_optional = not args.osv   # OSV only implied by "no source flag": no Linux releases is not a failure
    if not sources:
        sources = list(SOURCES)
    if args.auto_from and not Path(args.auto_from).is_dir():
        print(f"engagement folder not found: {args.auto_from}", file=sys.stderr)
        return 2
    if args.months < 1 or args.months > MAX_MSRC_MONTHS:
        print(f"--msrc-months must be between 1 and {MAX_MSRC_MONTHS}", file=sys.stderr)
        return 2
    res = sync(cache or DEFAULT_CACHE_DIR, sources=sources, ecosystems=_parse_ecosystems(args.ecosystems),
               auto_from=Path(args.auto_from) if args.auto_from else None, msrc_months=args.months,
               opener=opener, osv_optional=osv_optional)
    summary = {s: {k: r.get(k) for k in ("ok", "note_key", "records", "fetched_at", "skipped") if k in r}
               for s, r in res["results"].items()}
    if "osv" in res["results"]:
        summary["osv"]["requested"] = res["results"]["osv"].get("requested", [])
    print(json.dumps({"ok": res["ok"], "results": summary}, sort_keys=True))
    return 0 if res["ok"] else 1


__all__ = ["SOURCES", "ecosystems_from_engagement", "main", "status", "sync"]


if __name__ == "__main__":
    sys.exit(main())
