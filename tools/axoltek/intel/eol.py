# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""End-of-life (end of vendor support) checks from endoflife.date (design 8.3, contract 2.17).

Two halves, kept apart so the matching half never touches the network:

* :func:`sync` (feed side, network to ``endoflife.date`` only). Downloads the FULL fixed product
  list in ``data/vuln-match/eol-map.json`` ``sync_slugs`` (never only the products found on hosts,
  which would disclose the client's stack) through :func:`axoltek.intel.feed_fetch.fetch` (HTTPS,
  host allow-list, size cap, validator, atomic replace) and compiles ``data/intel-cache/eol/index.json``::

      {"schema": "axoltek.eol-index/1", "built": "...", "source": "endoflife.date", "products": {
        "windows": [{"cycle": "11-23h2-e", "eol": "2026-11-10", "support": "2026-11-10",
                     "extendedSupport": null, "lts": false, "latest": "10.0.22631", "releaseDate": "..."}]}}

  The current public API is v1 (``https://endoflife.date/api/v1/products/<slug>/``, verified
  2026-11-28: ``{"schema_version", "result": {"releases": [{"name", "isEol", "eolFrom", "eoasFrom",
  "eoesFrom", "isLts", "latest": {"name"}, ...}]}}``). The legacy ``/api/<slug>.json`` list
  (``{"cycle", "eol", "support", "extendedSupport", "lts", "latest"}``) is used only when the v1
  request for a slug fails, and both shapes normalise to the same index entry. A slug that fails
  both ways keeps its previous index entry (last good copy), so one outage never empties the cache.

* :func:`write_eol_findings` (offline). Reads the credentialed inventory
  (``assets/**/software-inventory.json``, distributed layouts included), works out each host's OS
  release cycle and, for Windows hosts, the cycles of a few server/runtime applications, and writes
  one ``F-EOL-NN`` finding per host + product + cycle that is past end of life or within 90 days of
  it. Only hosts read by a credentialed collector (``winrm``, ``ssh``, ``ssh+sudo``) with
  ``reach_status == "ok"`` are assessed: unauthenticated hosts are never guessed at. Anything that
  cannot be mapped to exactly one cycle in the index is "unknown" and produces no finding.

  Severity (contract 4.3): past end of life and internet-facing -> Critical; past end of life -> High;
  within ``eol_soon_days`` (90) -> Low; supported -> no finding. Internet-facing comes from
  ``assets/inventory.json`` via :func:`axoltek.intel.inventory_products.is_internet_facing`.

  Upstream application end-of-life dates are NOT applied to Linux packages from dpkg/rpm/apk by
  default (``apps_on_distro_packages: false``): distributions backport fixes for their own lifetime,
  so an upstream date would be a false positive. The distribution's own cycle covers those hosts.

Command line (offline): ``python -m axoltek.intel.eol <engagement> [--cache-dir D] [--today YYYY-MM-DD]``.
Feed update: ``python -m axoltek.intel.eol --sync [--cache-dir D]`` (normally run through
``axoltek.intel.vuln_content_sync --eol``).
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import ipaddress
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from axoltek.intel import feed_fetch

BASE = "https://endoflife.date/api/v1"
LEGACY_BASE = "https://endoflife.date/api"
INDEX_REL = "eol/index.json"
INDEX_SCHEMA = "axoltek.eol-index/1"
MANIFEST_FEED = "endoflife"
CHECK_ID = "credentialed-eol"
COLLECTOR = "eol"
COLLECTOR_VERSION = "1.0.0"
MATCH_SOURCE = "endoflife.date"
CONFIDENCE = "confirmed (credentialed)"
CREDENTIALED_COLLECTORS = ("winrm", "ssh", "ssh+sudo")
DEFAULT_EOL_SOON_DAYS = 90
FINDING_GLOB = "f-eol-[0-9]*.md"

REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent
DEFAULT_MAP_PATH = REPO_ROOT / "data" / "vuln-match" / "eol-map.json"
DEFAULT_CACHE_DIR = feed_fetch.DEFAULT_CACHE_DIR

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{0,63}$")
_CYCLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_NUM_RE = re.compile(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?")
_MAX_RELEASES_PER_SLUG = 2000
_TEXT_CAP = 300


# ------------------------------------------------------------------------------------------- helpers

def _one_line(s: Any, cap: int = _TEXT_CAP) -> str:
    return " ".join(str(s if s is not None else "").split())[:cap]


def _today(today: Optional[_dt.date]) -> _dt.date:
    return today or _dt.datetime.now(_dt.timezone.utc).date()


def _utc_iso(now: Optional[_dt.datetime] = None) -> str:
    now = now or _dt.datetime.now(_dt.timezone.utc)
    if now.tzinfo is not None:
        now = now.astimezone(_dt.timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%SZ")


def _atomic_write_json(path: Path, doc: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(doc, ensure_ascii=False, indent=1, sort_keys=False) + "\n").encode("utf-8")
    fd, tmp = tempfile.mkstemp(prefix="." + path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass


def load_eol_map(path: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """Read the shipped mapping (``data/vuln-match/eol-map.json``). Raises ValueError when unusable."""
    p = Path(path) if path else DEFAULT_MAP_PATH
    doc = json.loads(p.read_text(encoding="utf-8-sig"))
    if not isinstance(doc, dict) or doc.get("schema") != "axoltek.eol-map/1":
        raise ValueError(f"{p}: not an axoltek.eol-map/1 document")
    slugs = doc.get("sync_slugs")
    if not isinstance(slugs, list) or not slugs or not all(isinstance(s, str) and _SLUG_RE.match(s) for s in slugs):
        raise ValueError(f"{p}: sync_slugs must be a non-empty list of endoflife.date slugs")
    return doc


# --------------------------------------------------------------------------------- feed normalising

def _date_or_bool(v: Any) -> Any:
    """endoflife.date values are a YYYY-MM-DD string, a boolean or null; anything else -> None."""
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and _DATE_RE.match(v.strip()):
        return v.strip()
    return None


def _date_only(v: Any) -> Optional[str]:
    d = _date_or_bool(v)
    return d if isinstance(d, str) else None


def _v1_value(rel: Dict[str, Any], date_key: str, bool_key: str) -> Any:
    d = _date_or_bool(rel.get(date_key))
    if isinstance(d, str):
        return d
    b = rel.get(bool_key)
    return b if isinstance(b, bool) else None


def _latest_name(v: Any) -> Optional[str]:
    if isinstance(v, dict):
        v = v.get("name")
    if v is None or isinstance(v, bool):
        return None
    s = _one_line(v, 64)
    return s or None


def normalise_releases(doc: Any) -> List[Dict[str, Any]]:
    """Turn a v1 product document or a legacy list into index entries (invalid entries dropped)."""
    out: List[Dict[str, Any]] = []
    if isinstance(doc, list):  # legacy /api/<slug>.json
        for rel in doc:
            if not isinstance(rel, dict):
                continue
            cycle = _one_line(rel.get("cycle"), 64)
            if not cycle or not _CYCLE_RE.match(cycle):
                continue
            out.append({"cycle": cycle, "eol": _date_or_bool(rel.get("eol")),
                        "support": _date_or_bool(rel.get("support")),
                        "extendedSupport": _date_or_bool(rel.get("extendedSupport")),
                        # legacy "lts" is a boolean or the date LTS started
                        "lts": bool(_date_or_bool(rel.get("lts"))),
                        "latest": _latest_name(rel.get("latest")),
                        "releaseDate": _date_only(rel.get("releaseDate"))})
    elif isinstance(doc, dict):  # v1 /api/v1/products/<slug>/
        result = doc.get("result", doc)
        rels = result.get("releases") if isinstance(result, dict) else None
        for rel in rels or []:
            if not isinstance(rel, dict):
                continue
            cycle = _one_line(rel.get("name"), 64)
            if not cycle or not _CYCLE_RE.match(cycle):
                continue
            out.append({"cycle": cycle, "eol": _v1_value(rel, "eolFrom", "isEol"),
                        "support": _v1_value(rel, "eoasFrom", "isEoas"),
                        "extendedSupport": _v1_value(rel, "eoesFrom", "isEoes"),
                        "lts": bool(rel.get("isLts")) if isinstance(rel.get("isLts"), bool) else False,
                        "latest": _latest_name(rel.get("latest")),
                        "releaseDate": _date_only(rel.get("releaseDate"))})
    return out[:_MAX_RELEASES_PER_SLUG]


def load_index(cache_dir: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    """The compiled index, or None when missing/unreadable/not our schema."""
    p = Path(cache_dir or DEFAULT_CACHE_DIR) / INDEX_REL
    try:
        doc = json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict) or doc.get("schema") != INDEX_SCHEMA or not isinstance(doc.get("products"), dict):
        return None
    return doc


# ------------------------------------------------------------------------------------------- sync

def sync(cache_dir: Optional[Path] = None, *, opener: Optional[Callable] = None,
         now_fn: Optional[Callable[[], _dt.datetime]] = None, eol_map: Optional[Dict[str, Any]] = None,
         rate_limit_s: float = 1.0) -> Dict[str, Any]:
    """Download every ``sync_slugs`` product and rebuild ``eol/index.json`` (network: endoflife.date only).

    Returns ``{"ok", "note_key", "note_args", "records", "fetched_at", "slugs_ok", "slugs_failed", "errors"}``
    (``note_key`` is a CATALOG key in axoltek.i18n; ``note_args`` fills its placeholders).
    ``ok`` is True when at least one product was refreshed; the manifest ``endoflife`` source is stamped
    only then. Products that failed keep their previous entry from the existing index.
    """
    cdir = Path(cache_dir or DEFAULT_CACHE_DIR)
    emap = eol_map or load_eol_map()
    now = (now_fn or (lambda: _dt.datetime.now(_dt.timezone.utc)))()
    raw_dir = cdir / "eol" / "raw"
    hosts = feed_fetch.ALLOWED_HOSTS["eol"]
    cap = feed_fetch.MAX_BYTES["eol"]
    previous = (load_index(cdir) or {}).get("products") or {}
    products: Dict[str, List[Dict[str, Any]]] = {}
    shas: Dict[str, str] = {}
    ok_slugs: List[str] = []
    failed: List[str] = []
    errors: Dict[str, str] = {}
    for slug in emap["sync_slugs"]:
        dest = raw_dir / f"{slug}.json"
        got = None
        for url in (f"{BASE}/products/{slug}/", f"{LEGACY_BASE}/{slug}.json"):
            try:
                res = feed_fetch.fetch(url, dest, allowed_hosts=hosts, max_bytes=cap,
                                       validator=feed_fetch.validate_eol, opener=opener,
                                       rate_limit_s=rate_limit_s)
                doc = json.loads(dest.read_text(encoding="utf-8-sig"))
                rels = normalise_releases(doc)
                if not rels:
                    raise feed_fetch.FeedError("no usable release entries")
                got = (rels, res["sha256"])
                break
            except (feed_fetch.FeedError, OSError, ValueError) as exc:
                errors[slug] = _one_line(exc, 200)
        try:
            if dest.exists():
                dest.unlink()  # raw documents are not kept; only the compiled index and hashes
        except OSError:
            pass
        if got:
            products[slug] = got[0]
            shas[slug] = got[1]
            ok_slugs.append(slug)
            errors.pop(slug, None)
        else:
            failed.append(slug)
            if isinstance(previous.get(slug), list):
                products[slug] = previous[slug]
    try:
        raw_dir.rmdir()
    except OSError:
        pass
    records = sum(len(v) for v in products.values())
    if not ok_slugs:
        return {"ok": False, "note_key": "vulndata.eol_sync_failed", "records": records, "fetched_at": None,
                "slugs_ok": [], "slugs_failed": failed, "errors": errors}
    index = {"schema": INDEX_SCHEMA, "built": _utc_iso(now), "source": MATCH_SOURCE,
             "api": BASE, "products": {k: products[k] for k in sorted(products)}}
    _atomic_write_json(cdir / INDEX_REL, index)
    _atomic_write_json(cdir / "eol" / "raw-sha256.json", {k: shas[k] for k in sorted(shas)})
    from axoltek.intel.freshness import record_fetch
    sha = hashlib.sha256((cdir / INDEX_REL).read_bytes()).hexdigest()
    note_key = "vulndata.eol_sync_ok" if not failed else "vulndata.eol_sync_partial"
    try:
        record_fetch(cdir, MANIFEST_FEED, INDEX_REL, now, allow_new=False, sha256=sha,
                     source_url=BASE, records=records)
    except ValueError as exc:  # manifest unreadable or source not registered: index is still usable
        errors["_manifest"] = _one_line(exc, 200)
    return {"ok": True, "note_key": note_key, "note_args": {"records": records, "failed": len(failed)},
            "records": records, "fetched_at": _utc_iso(now),
            "slugs_ok": ok_slugs, "slugs_failed": failed, "errors": errors}


# --------------------------------------------------------------------------------- cycle derivation

def _nums(version: Any) -> Optional[Tuple[str, Optional[str], Optional[str]]]:
    """Leading numeric components as their original TEXT ("22.04" keeps "04"); epoch stripped."""
    s = str(version or "").strip()
    if ":" in s and s.split(":", 1)[0].isdigit():  # dpkg/rpm epoch
        s = s.split(":", 1)[1]
    m = _NUM_RE.match(s)
    if not m:
        return None
    return m.group(1), m.group(2), m.group(3)


def _rule_major(v: Any) -> Optional[str]:
    n = _nums(v)
    return str(int(n[0])) if n else None


def _rule_major_minor(v: Any) -> Optional[str]:
    n = _nums(v)
    return f"{int(n[0])}.{n[1]}" if n and n[1] is not None else None


def _rule_postgresql(v: Any) -> Optional[str]:
    n = _nums(v)
    if not n:
        return None
    if int(n[0]) >= 10:
        return str(int(n[0]))
    return f"{int(n[0])}.{n[1]}" if n[1] is not None else None


def _rule_openssl(v: Any) -> Optional[str]:
    n = _nums(v)
    if not n or n[1] is None:
        return None
    if int(n[0]) >= 3:
        return f"{int(n[0])}.{n[1]}"
    return f"{int(n[0])}.{n[1]}.{n[2]}" if n[2] is not None else None  # 1.1.1w -> 1.1.1


def _rule_java(v: Any) -> Optional[str]:
    n = _nums(v)
    if not n:
        return None
    if int(n[0]) == 1 and n[1] is not None:  # 1.8.0_402 -> 8
        return str(int(n[1]))
    return str(int(n[0]))


def _rule_exchange_name(v: Any) -> Optional[str]:
    """Exchange cycle from the DisplayName (never from build ordering: 2019 CU15 and Subscription
    Edition share 15.2, and the index ``latest`` of 2019 lags the newest 2019 CU)."""
    s = str(v or "").strip()
    if s in ("2019", "2016", "2013", "2010"):
        return s
    if s.lower() == "subscription":
        return "subscription"
    return None


_SIMPLE_RULES: Dict[str, Callable[[Any], Optional[str]]] = {
    "exchange_name": _rule_exchange_name,
    "major": _rule_major,
    "major_minor": _rule_major_minor,
    "postgresql": _rule_postgresql,
    "openssl": _rule_openssl,
    "java": _rule_java,
}


def _int_tuple(v: Any) -> Optional[Tuple[int, ...]]:
    parts = re.findall(r"\d+", str(v or ""))
    return tuple(int(p) for p in parts) if parts else None


def _build_band(t: Tuple[int, ...]) -> Optional[int]:
    """Servicing band of a SQL Server build: the thousands of the third component
    (2016 SP2 = 13.0.5xxx, SP3 = 13.0.6xxx, Azure Connect Pack = 13.0.7xxx)."""
    return t[2] // 1000 if len(t) >= 3 else None


def _latest_bucket(version: Any, releases: List[Dict[str, Any]]) -> Optional[str]:
    """Pick the SQL Server servicing line (service pack cycle) that contains ``version``.

    Candidates are cycles whose ``latest`` build shares the installed major.minor. One candidate ->
    that cycle (CU-only versions such as 14.0/15.0/16.0). Otherwise, with ``lo`` the newest line whose
    latest build is below the installed build and ``hi`` the oldest line whose latest is >= it:

    * ``hi`` in the installed build's servicing band -> ``hi``;
    * ``lo`` in that band -> ``lo`` (a GDR/CU newer than the index's ``latest``: same line, never
      moved up to the next service pack);
    * no ``lo`` at all -> ``hi`` (older than every known latest: the first line, e.g. RTM);
    * anything else -> None (unknown; a line missing from the index is never guessed).
    """
    inst = _int_tuple(version)
    if not inst or len(inst) < 2:
        return None
    cands = []
    for r in releases:
        lt = _int_tuple(r.get("latest"))
        if lt and len(lt) >= 2 and lt[:2] == inst[:2]:
            cands.append((lt, r["cycle"]))
    if not cands:
        return None
    if len(cands) == 1:
        return cands[0][1]
    cands.sort()
    band = _build_band(inst)
    lo = [c for c in cands if c[0] < inst]
    hi = [c for c in cands if c[0] >= inst]
    lo_c = lo[-1] if lo else None
    hi_c = hi[0] if hi else None
    if band is None:
        return None
    if hi_c and _build_band(hi_c[0]) == band:
        return hi_c[1]
    if lo_c and _build_band(lo_c[0]) == band:
        return lo_c[1]
    if lo_c is None and hi_c is not None:
        return hi_c[1]
    return None


def _win(host: Dict[str, Any]) -> Dict[str, Any]:
    os_info = host.get("os") if isinstance(host.get("os"), dict) else {}
    w = os_info.get("win") if isinstance(os_info.get("win"), dict) else {}
    return w


def _win_build(host: Dict[str, Any]) -> Optional[int]:
    w = _win(host)
    b = w.get("current_build")
    if isinstance(b, int) and not isinstance(b, bool):
        return b
    vid = str((host.get("os") or {}).get("version_id") or "")
    t = _int_tuple(vid)
    if t and len(t) >= 3 and t[0] == 10:
        return t[2]
    try:
        return int(str(b))
    except (TypeError, ValueError):
        return None


def _windows_client_candidates(host: Dict[str, Any], wmap: Dict[str, Any]) -> List[str]:
    w = _win(host)
    build = _win_build(host)
    if build is None:
        return []
    min11 = int((wmap.get("client_major_min_build") or {}).get("11", 22000))
    major = "11" if build >= min11 else "10"
    release = (wmap.get("client_release_by_build") or {}).get(str(build))
    if not release:
        dv = str(w.get("display_version") or "").strip().lower()
        if re.match(r"^\d{2}h\d$", dv) or re.match(r"^\d{4}$", dv):
            release = dv
    if not release:
        return []
    base = f"{major}-{release}"
    edition = str(w.get("edition_id") or "").strip()
    if edition in (wmap.get("iot_ltsc_editions") or []):
        return [f"{base}-iot-lts"]
    if edition in (wmap.get("ltsc_editions") or []):
        return [f"{base}-e-lts"]
    if not edition:
        return [base]  # edition unknown: only the unsplit cycle can be claimed
    if edition in (wmap.get("enterprise_editions") or []):
        return [f"{base}-e", base]
    return [f"{base}-w", base]


def _windows_server_candidates(host: Dict[str, Any], wmap: Dict[str, Any]) -> List[str]:
    """Year from ProductName first, then the build table.

    Semi-Annual Channel releases have no year in their product name. A build shared by a long-term
    release and a SAC release (17763: 2019 and 1809-sac) is the long-term release only when the
    product name says so. A product-name year that contradicts the build table is unknown.
    """
    w = _win(host)
    build = _win_build(host)
    bkey = str(build) if build is not None else None
    m = re.search(str(wmap.get("server_year_re") or r"$^"), str(w.get("product_name") or ""))
    y_cyc = None
    if m:
        y = m.group("y")
        y_cyc = f"{y}-r2" if m.groupdict().get("r2") else y
    t_cyc = (wmap.get("server_cycle_by_build") or {}).get(bkey) if bkey else None
    shared_sac = (wmap.get("server_sac_on_shared_build") or {}).get(bkey) if bkey else None
    if shared_sac and t_cyc:
        return [t_cyc] if y_cyc == t_cyc else ([shared_sac] if y_cyc is None else [])
    if t_cyc:
        if y_cyc is None or t_cyc == y_cyc or t_cyc.startswith(y_cyc + "-"):
            return [t_cyc]
        return []
    return [y_cyc] if y_cyc else []


def _os_rule_for(host: Dict[str, Any], eol_map: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    os_info = host.get("os") if isinstance(host.get("os"), dict) else {}
    fam = str(os_info.get("family") or "").lower()
    for rule in eol_map.get("os") or []:
        if str(rule.get("family") or "").lower() != fam:
            continue
        if fam == "windows":
            itype = str(_win(host).get("installation_type") or "").strip()
            if itype in (rule.get("installation_types") or []):
                return rule
        else:
            if str(os_info.get("id") or "").strip().lower() in (rule.get("ids") or []):
                return rule
    return None


def os_cycle_candidates(host: Dict[str, Any], eol_map: Dict[str, Any]) -> Tuple[Optional[str], List[str]]:
    """(slug, ordered candidate cycles) for the host's operating system; (None, []) when unmapped."""
    rule = _os_rule_for(host, eol_map)
    if not rule:
        return None, []
    slug = rule["slug"]
    kind = rule.get("rule")
    wmap = eol_map.get("windows") or {}
    if kind == "windows_client":
        cands = _windows_client_candidates(host, wmap)
    elif kind == "windows_server":
        cands = _windows_server_candidates(host, wmap)
    elif kind in _SIMPLE_RULES:
        c = _SIMPLE_RULES[kind]((host.get("os") or {}).get("version_id"))
        cands = [c] if c else []
    else:
        cands = []
    skip = set(rule.get("skip_cycles") or [])
    return slug, [c for c in cands if c not in skip]


def _releases(index: Optional[Dict[str, Any]], slug: str) -> List[Dict[str, Any]]:
    prods = (index or {}).get("products") or {}
    rels = prods.get(slug) if isinstance(prods, dict) else None
    return [r for r in rels or [] if isinstance(r, dict) and isinstance(r.get("cycle"), str)]


def _pick(cands: List[str], index: Optional[Dict[str, Any]], slug: str) -> Optional[str]:
    if index is None:
        return cands[0] if cands else None
    known = {r["cycle"] for r in _releases(index, slug)}
    for c in cands:
        if c in known:
            return c
    return None


def cycle_for(host: Dict[str, Any], slug: str, eol_map: Dict[str, Any], *,
              index: Optional[Dict[str, Any]] = None) -> Optional[str]:
    """The release cycle of ``slug`` on ``host`` (an ``axoltek.software-inventory/1`` host entry).

    For an OS slug this uses the host's ``os`` block; for an application slug the first matching
    package. With ``index`` the first candidate that exists in the index is returned (Windows 10 22H2
    has no edition split, so ``10-22h2-e`` falls back to ``10-22h2``); without it the preferred
    candidate is returned unverified. None = unknown (never guessed).
    """
    os_slug, cands = os_cycle_candidates(host, eol_map)
    if os_slug == slug:
        return _pick(cands, index, slug)
    for app in app_cycles(host, eol_map, index=index):
        if app["slug"] == slug:
            return app["cycle"]
    return None


def _pkg_version_linux(v: Any) -> str:
    s = str(v or "").strip()
    if ":" in s and s.split(":", 1)[0].isdigit():
        s = s.split(":", 1)[1]
    return s.split("-", 1)[0]


def app_cycles(host: Dict[str, Any], eol_map: Dict[str, Any], *,
               index: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Application cycles found in the host's package list: [{slug, cycle, label, package, version}].

    Windows: ``apps[].windows`` DisplayName (and optional publisher) patterns. Linux distribution
    packages only when ``apps_on_distro_packages`` is true (see module docstring). One entry per
    (slug, cycle). ``latest_bucket`` products need the index (without it they are skipped).
    """
    os_info = host.get("os") if isinstance(host.get("os"), dict) else {}
    fam = str(os_info.get("family") or "").lower()
    linux_ok = bool(eol_map.get("apps_on_distro_packages"))
    out: List[Dict[str, Any]] = []
    seen = set()
    for pkg in host.get("packages") or []:
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("name") or "")
        for app in eol_map.get("apps") or []:
            slug = app.get("slug")
            rule = app.get("rule")
            raw_version: Optional[str] = None
            if fam == "windows":
                for pat in app.get("windows") or []:
                    try:
                        m = re.search(pat["display_name_re"], name)
                        if not m:
                            continue
                        if pat.get("publisher_re") and not re.search(pat["publisher_re"], str(pkg.get("publisher") or "")):
                            continue
                    except (re.error, KeyError, TypeError):
                        continue
                    if pat.get("version_from") == "display_name" and m.groupdict().get("v"):
                        raw_version = m.group("v")
                    else:
                        raw_version = str(pkg.get("version") or "")
                    break
            elif fam == "linux" and linux_ok:
                names = {str(pkg.get("name") or ""), str(pkg.get("source_name") or "")}
                if names & set(app.get("linux_packages") or []):
                    raw_version = _pkg_version_linux(pkg.get("version"))
            if not raw_version:
                continue
            if rule == "latest_bucket":
                if index is None:
                    continue
                cycle = _latest_bucket(raw_version, _releases(index, slug))
            elif rule in _SIMPLE_RULES:
                cand = _SIMPLE_RULES[rule](raw_version)
                cycle = _pick([cand] if cand else [], index, slug)
            else:
                cycle = None
            if not cycle or (slug, cycle) in seen:
                continue
            seen.add((slug, cycle))
            out.append({"slug": slug, "cycle": cycle, "label": app.get("label") or slug,
                        "package": _one_line(name, 128), "version": _one_line(raw_version, 64)})
    return out


# ------------------------------------------------------------------------------------------- status

def _parse_date(s: Any) -> Optional[_dt.date]:
    if isinstance(s, str) and _DATE_RE.match(s):
        try:
            return _dt.date.fromisoformat(s)
        except ValueError:
            return None
    return None


def eol_status(slug: str, cycle: str, index: Dict[str, Any], today: _dt.date, *,
               soon_days: int = DEFAULT_EOL_SOON_DAYS) -> Dict[str, Any]:
    """``{"state": "supported|eol|eol_soon|unknown", "eol_date", "days_left", "extended_support", "latest"}``.

    ``eol`` true without a date -> eol with no date; false -> supported; missing cycle -> unknown.
    """
    rel = next((r for r in _releases(index, slug) if r.get("cycle") == cycle), None)
    unknown = {"state": "unknown", "eol_date": None, "days_left": None, "extended_support": None, "latest": None}
    if rel is None:
        return unknown
    ext = rel.get("extendedSupport")
    base = {"extended_support": ext if isinstance(ext, str) else None, "latest": rel.get("latest")}
    eol = rel.get("eol")
    if eol is True:
        return {"state": "eol", "eol_date": None, "days_left": None, **base}
    if eol is False:
        return {"state": "supported", "eol_date": None, "days_left": None, **base}
    d = _parse_date(eol)
    if d is None:
        return unknown
    left = (d - today).days
    if left <= 0:
        state = "eol"
    elif left <= soon_days:
        state = "eol_soon"
    else:
        state = "supported"
    return {"state": state, "eol_date": d.isoformat(), "days_left": left, **base}


def severity_for(state: str, internet_facing: bool) -> Optional[str]:
    if state == "eol":
        return "Critical" if internet_facing else "High"
    if state == "eol_soon":
        return "Low"
    return None


# ------------------------------------------------------------------------------------------- matching

def credentialed_hosts(engagement_dir: Union[str, Path]) -> List[Dict[str, Any]]:
    """Software-inventory host entries read by a credentialed collector that reached the host."""
    from axoltek.patch.collector_evidence import load_host_assets
    best: Dict[str, Dict[str, Any]] = {}
    for h in load_host_assets(engagement_dir, "software-inventory.json"):
        if str(h.get("collector") or "") not in CREDENTIALED_COLLECTORS:
            continue
        if str(h.get("reach_status") or "") != "ok":
            continue
        if not isinstance(h.get("os"), dict):
            continue
        ip = str(h.get("ip") or "").strip()
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            continue  # not a plain IP address: never written into a finding
        h = dict(h, ip=ip)
        cur = best.get(ip)
        # one entry per IP across collectors: newest collected_at wins; on a tie ssh+sudo > winrm > ssh
        if cur is None or _host_rank(h) > _host_rank(cur):
            best[ip] = h
    return [best[k] for k in sorted(best)]


_COLLECTOR_RANK = {"ssh+sudo": 2, "winrm": 1, "ssh": 0}


def _host_rank(h: Dict[str, Any]) -> Tuple[str, int]:
    return (str(h.get("collected_at") or ""), _COLLECTOR_RANK.get(str(h.get("collector") or ""), -1))


def _facing_map(engagement_dir: Union[str, Path]) -> Dict[str, bool]:
    from axoltek.intel.inventory_products import is_internet_facing, load_inventory
    out: Dict[str, bool] = {}
    for h in load_inventory(engagement_dir):
        ip = str(h.get("ip") or "").strip()
        if ip:
            out[ip] = out.get(ip, False) or is_internet_facing(h)
    return out


def _os_label(host: Dict[str, Any], rule_label: str) -> str:
    os_info = host.get("os") or {}
    w = _win(host)
    if str(os_info.get("family") or "").lower() == "windows":
        return _one_line(w.get("product_family") or rule_label, 80) or rule_label
    return rule_label


def evaluate_engagement(engagement_dir: Union[str, Path], *, cache_dir: Optional[Path] = None,
                        today: Optional[_dt.date] = None, eol_map: Optional[Dict[str, Any]] = None,
                        index: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Pure computation (no writes): ``{"index_present", "hosts": [...], "items": [...]}``.

    ``hosts`` has one row per credentialed host (ip, os_slug, os_cycle, os_state, eol_date) for the
    GUI and report; ``items`` lists every evaluated (host, slug, cycle) with its status.
    """
    emap = eol_map or load_eol_map()
    idx = index if index is not None else load_index(cache_dir)
    day = _today(today)
    soon = int(emap.get("eol_soon_days") or DEFAULT_EOL_SOON_DAYS)
    facing = _facing_map(engagement_dir)
    host_rows: List[Dict[str, Any]] = []
    items: List[Dict[str, Any]] = []
    seen_keys = set()
    for h in credentialed_hosts(engagement_dir):
        ip = str(h.get("ip")).strip()
        is_facing = facing.get(ip)
        if is_facing is None:
            from axoltek.intel.inventory_products import is_internet_facing
            is_facing = is_internet_facing({"ip": ip})
        row = {"ip": ip, "hostname": _one_line(h.get("hostname"), 80) or None, "collector": h.get("collector"),
               "os_slug": None, "os_cycle": None, "os_state": "unknown", "eol_date": None}
        if idx is None:
            host_rows.append(row)
            continue
        rule = _os_rule_for(h, emap)
        slug, cands = os_cycle_candidates(h, emap)
        targets: List[Dict[str, Any]] = []
        if slug:
            cyc = _pick(cands, idx, slug)
            row["os_slug"] = slug
            row["os_cycle"] = cyc
            if cyc:
                targets.append({"slug": slug, "cycle": cyc, "kind": "os",
                                "label": _os_label(h, (rule or {}).get("label") or slug),
                                "package": None,
                                "version": _one_line((h.get("os") or {}).get("version_id"), 64)})
        for app in app_cycles(h, emap, index=idx):
            targets.append({**app, "kind": "app"})
        for t in targets:
            st = eol_status(t["slug"], t["cycle"], idx, day, soon_days=soon)
            key = f"{ip}:eol:{t['slug']}:{t['cycle']}"
            if key in seen_keys:
                continue
            seen_keys.add(key)
            if t["kind"] == "os":
                row["os_state"] = st["state"]
                row["eol_date"] = st["eol_date"]
            items.append({"ip": ip, "hostname": row["hostname"], "collector": h.get("collector"),
                          "run_id": h.get("run_id"), "internet_facing": bool(is_facing),
                          "asset_key": key, **t, **st,
                          "severity": severity_for(st["state"], bool(is_facing))})
        host_rows.append(row)
    return {"index_present": idx is not None,
            "index_built": (idx or {}).get("built"),
            "hosts": host_rows, "items": items}


# ------------------------------------------------------------------------------------------- findings

_SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def _finding_fields(fid: str, it: Dict[str, Any], index_built: Optional[str]) -> Dict[str, str]:
    host = it["ip"] + (f" ({it['hostname']})" if it.get("hostname") else "")
    what = f"{it['label']} {it['cycle']}" if it["kind"] == "os" else f"{it['label']} {it['cycle']} ({it.get('package')})"
    if it["state"] == "eol":
        when = f"reached end of vendor support on {it['eol_date']}" if it.get("eol_date") else "is past end of vendor support"
        title = f"{what} on {host} {when}"
        impact = ("The vendor no longer publishes security fixes for this release, so newly found "
                  "vulnerabilities stay open permanently")
        if it.get("internet_facing"):
            impact += "; the host is reachable from the internet, which makes exploitation more likely."
        else:
            impact += "."
    else:
        title = f"{what} on {host} reaches end of vendor support on {it['eol_date']} ({it['days_left']} days)"
        impact = "Security fixes stop soon; plan the upgrade before the end date to avoid running unsupported software."
    ext = ""
    if it.get("extended_support"):
        ext = f" Paid or extended support may be available until {it['extended_support']}; if it is in place, record it as a mitigating control."
    rationale = {"Critical": "Past end of vendor support and internet-facing.",
                 "High": "Past end of vendor support.",
                 "Low": "End of vendor support within 90 days."}.get(it["severity"], "")
    src = f"endoflife.date (index built {index_built})" if index_built else "endoflife.date"
    remediation = (f"Upgrade {it['label']} to a release that is still supported by the vendor"
                   + (" (for example the current release line)" if it["kind"] == "os" else "")
                   + ", or replace or isolate the system until it can be upgraded." + ext)
    return {
        "id": fid, "title": _one_line(title), "severity": it["severity"],
        "severity_rationale": rationale,
        "cvss": "n/a (not scored)", "cvss_version": "n/a", "cve": "n/a (no CVE)",
        "workstream": "patch", "assets": _one_line(it["ip"]), "status": "candidate",
        "check_id": CHECK_ID, "asset_key": _one_line(it["asset_key"], 200),
        "kev": "n/a (no CVE)", "epss": "not checked", "ssvc_decision": "not assessed",
        "confidence": CONFIDENCE, "match_source": MATCH_SOURCE,
        "installed_version": _one_line(it.get("version") or "n/a", 64) or "n/a",
        "fixed_version": "n/a", "kb": "n/a",
        "description": _one_line(f"{title}. Found by an authenticated, read-only check of the installed "
                                 f"software, compared with lifecycle data from {src}."),
        "evidence": _one_line(f"assets/software-inventory.json (collector {it.get('collector')}, run {it.get('run_id') or 'n/a'}); "
                              f"lifecycle {it['slug']} cycle {it['cycle']}, end date {it.get('eol_date') or 'n/a'}"),
        "attack_path": "An attacker uses a vulnerability that the vendor will never fix on this release to gain or extend access.",
        "mitre_attack": "T1190 Exploit Public-Facing Application; T1210 Exploitation of Remote Services",
        "business_impact": _one_line(impact),
        "remediation": _one_line(remediation),
        "detection_engineering": "Track software lifecycle dates in the asset inventory and alert 90 days before end of support.",
        "verification_steps": _one_line(f"After upgrading, re-run the credentialed scan on {it['ip']} and confirm this finding no longer appears."),
        "owner": "IT / Patch management", "effort": "Medium" if it["kind"] == "os" else "Low",
        "framework_refs": "CIS v8 Control 2 (supported software) and Control 7; NIST CSF ID.AM / PR.PS",
    }


def _clean_old_findings(findings_dir: Path) -> None:
    for p in findings_dir.glob(FINDING_GLOB):
        try:
            p.unlink()
        except OSError:
            pass


def write_eol_findings(engagement_dir: str, *, cache_dir: Optional[Path] = None,
                       today: Optional[_dt.date] = None, run_id: Optional[str] = None,
                       eol_map: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Offline: evaluate, replace ``findings/f-eol-[0-9]*.md``, append + seal ``credentialed-eol`` check results.

    Returns ``{"findings": [...], "written_findings": [paths], "hosts": [...], "note_key", "note", "run_id"}``.
    Without credentialed hosts or without the index nothing is deleted or written except a ``skipped``
    check result (so earlier findings are not silently removed by a run that could not evaluate).
    """
    from axoltek.guard.check_results import RUN_ID_RE, append_check_results, make_record, new_run_id, seal_run

    if run_id is not None and (not isinstance(run_id, str) or not RUN_ID_RE.match(run_id)):
        return {"findings": [], "written_findings": [], "hosts": [], "note_key": "vulndata.eol_bad_run_id",
                "note": "end-of-life check refused: run_id is not in the yyyyMMddTHHmmssZ-xxxxxx format"}
    eng = Path(engagement_dir)
    res = evaluate_engagement(eng, cache_dir=cache_dir, today=today, eol_map=eol_map)
    hosts = res["hosts"]
    run_id = run_id or new_run_id()
    evidence = ["assets/software-inventory.json"] if hosts else []

    def _record(result: str, ok: int, passed=(), failed=(), note: str = "") -> None:
        append_check_results(eng, [make_record(CHECK_ID, run_id, COLLECTOR, result=result,
                                               targets_total=len(hosts), targets_ok=ok,
                                               passed_asset_keys=passed, failed_asset_keys=failed,
                                               evidence_rel_paths=evidence, note=note,
                                               collector_version=COLLECTOR_VERSION)])
        seal_run(eng, run_id, COLLECTOR)

    if not hosts:
        if (eng / "assets").is_dir():
            _record("skipped", 0, note="vulndata.eol_no_hosts")
        return {"findings": [], "written_findings": [], "hosts": [], "run_id": run_id,
                "note_key": "vulndata.eol_no_hosts",
                "note": "end-of-life check: no credentialed host inventory; nothing assessed"}
    if not res["index_present"]:
        _record("skipped", 0, note="vulndata.eol_missing")
        return {"findings": [], "written_findings": [], "hosts": hosts, "run_id": run_id,
                "note_key": "vulndata.eol_missing",
                "note": "end-of-life check: lifecycle data not downloaded yet (update vulnerability data); nothing assessed"}

    items = res["items"]
    flagged = [i for i in items if i["severity"]]
    flagged.sort(key=lambda i: (_SEV_ORDER.get(i["severity"], 9), i["asset_key"]))
    evaluated_ips = sorted({i["ip"] for i in items if i["state"] != "unknown"})
    failed_keys = [i["asset_key"] for i in flagged]
    passed_keys = sorted(i["asset_key"] for i in items if i["state"] == "supported")

    fdir = eng / "findings"
    fdir.mkdir(parents=True, exist_ok=True)
    _clean_old_findings(fdir)
    written: List[str] = []
    out_findings: List[Dict[str, Any]] = []
    for n, it in enumerate(flagged, start=1):
        fid = f"F-EOL-{n:02d}"
        fields = _finding_fields(fid, it, res.get("index_built"))
        safe = it["asset_key"].replace(".", "_").replace(":", "_")
        safe = re.sub(r"[^A-Za-z0-9_+-]", "_", safe)
        path = fdir / f"{fid.lower()}-{safe}.md"
        path.write_text("\n".join(f"{k}: {v}" for k, v in fields.items()) + "\n", encoding="utf-8")
        written.append(str(path))
        out_findings.append(fields)

    if failed_keys:
        result = "fail"
    elif evaluated_ips:
        result = "pass"
    else:
        result = "n/a"
    _record(result, len(evaluated_ips), passed=passed_keys, failed=failed_keys,
            note="" if evaluated_ips else "vulndata.eol_unmapped")
    note = (f"end-of-life check: {len(evaluated_ips)}/{len(hosts)} credentialed host(s) evaluated, "
            f"{len(out_findings)} finding(s)")
    return {"findings": out_findings, "written_findings": written, "hosts": hosts, "run_id": run_id,
            "note_key": "vulndata.eol_done", "note": note,
            "note_args": {"evaluated": len(evaluated_ips), "hosts": len(hosts), "findings": len(out_findings)},
            "counts": {"evaluated": len(evaluated_ips), "hosts": len(hosts), "findings": len(out_findings)}}


# ------------------------------------------------------------------------------------------- CLI

def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m axoltek.intel.eol",
                                 description="End-of-life check from endoflife.date data (offline unless --sync).")
    ap.add_argument("engagement", nargs="?", help="engagement folder to assess (offline)")
    ap.add_argument("--cache-dir", default=None, help="intel cache folder (default data/intel-cache)")
    ap.add_argument("--today", default=None, help="evaluation date YYYY-MM-DD (default: today, UTC)")
    ap.add_argument("--sync", action="store_true", help="download lifecycle data from endoflife.date first")
    args = ap.parse_args(argv)
    cache = Path(args.cache_dir) if args.cache_dir else None
    if not args.sync and not args.engagement:
        ap.print_usage(sys.stderr)
        return 2
    rc = 0
    if args.sync:
        r = sync(cache)
        print(json.dumps({"sync": {k: r[k] for k in ("ok", "note_key", "records", "slugs_failed")}}))
        rc = 0 if r["ok"] else 1
    if args.engagement:
        today = None
        if args.today:
            try:
                today = _dt.date.fromisoformat(args.today)
            except ValueError:
                print("--today must be YYYY-MM-DD", file=sys.stderr)
                return 2
        if not Path(args.engagement).is_dir():
            print(f"engagement folder not found: {args.engagement}", file=sys.stderr)
            return 2
        res = write_eol_findings(args.engagement, cache_dir=cache, today=today)
        print(f"eol: {len(res['findings'])} finding(s) ({res.get('note', '')})")
    return rc


if __name__ == "__main__":
    sys.exit(main())
