# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Microsoft Security Response Center (MSRC) CVRF v3 feed: sync, compact index, Windows OS matching.

Credentialed-depth design, sections 2.15, 3.6, 3.10 and 4.3 (binding contract
``docs/CREDENTIALED-DEPTH-DESIGN.md``).

Data flow
---------
* :func:`sync` downloads ``GET {BASE}/updates`` (the list of monthly release documents) and then
  ``GET {BASE}/cvrf/{ID}`` for the last N calendar months, one request per second, through
  ``feed_fetch.fetch`` (HTTPS allow-list, size cap, ``validate_msrc``). Each document is folded into
  the index and its raw file deleted straight away (only ``msrc/raw-sha256.json`` is kept), so memory
  holds one document at a time. Any failure keeps the previous ``msrc/index.json`` untouched.
  Nothing about the engagement or its hosts is ever sent: the requests carry fixed URLs only.
* :func:`build_index` turns CVRF documents into ``axoltek.msrc-index/1``.
* :func:`map_host_products` maps a Windows host (``software-inventory.json`` ``os``) to MSRC product
  ids using ``data/vuln-match/msrc-windows-products.json``. ``[]`` means "ambiguous": the caller
  reports ``no_data`` and nothing is ruled out.
* :func:`host_status` / :func:`evaluate_host` give per-CVE ``host-vuln-status`` entries (section 3.6).
* :func:`group_host` builds the one-per-host finding payload for the newest missing cumulative update.

CVRF JSON field names used (verified against Microsoft's public MsrcSecurityUpdates PowerShell module
and the live ``/updates`` listing): ``DocumentTracking.Identification.ID.Value``,
``ProductTree.FullProductName[] {ProductID, Value}``, ``Vulnerability[] {CVE, Title.Value,
Threats[] {Type, Description.Value, ProductID[]}, CVSSScoreSets[] {BaseScore, ProductID[]},
Remediations[] {Type, SubType, Description.Value, Supercedence, FixedBuild, ProductID[]}}``.
Threat ``Type`` 1 = exploit status (``"...;Exploited:Yes;..."``), 3 = severity. Remediation ``Type`` 2 =
vendor fix, whose ``Description.Value`` is the KB number. The updates list is
``{"value": [{"ID": "2026-Nov", "CvrfUrl": ..., ...}]}``.

Pure functions (no I/O): :func:`build_index`, :func:`map_host_products`, :func:`host_status`,
:func:`evaluate_host`, :func:`group_host`, :func:`priority_key`.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

from . import feed_fetch
from .evr import EvrParseError, winbuild_cmp

BASE = "https://api.msrc.microsoft.com/cvrf/v3.0"
UPDATES_URL = BASE + "/updates"
INDEX_REL = "msrc/index.json"
RAW_SHA_REL = "msrc/raw-sha256.json"
INDEX_SCHEMA = "axoltek.msrc-index/1"
SOURCE = "msrc"
FEED = "msrc"

DEFAULT_MONTHS = 24
MAX_MONTHS = 120
UPDATES_MAX_BYTES = 8 * 2**20
RATE_LIMIT_S = 1.0
MAX_CVES_PER_HOST = 20_000
RELATED_CAP = 200

REPO_ROOT = Path(__file__).resolve().parents[3]
PRODUCT_MAP_PATH = REPO_ROOT / "data" / "vuln-match" / "msrc-windows-products.json"

# CATALOG keys (tools/axoltek/i18n.py, block "B3-msrc").
NOTE_OK = "vulndata.msrc_ok"
NOTE_SYNC_FAILED = "vulndata.msrc_sync_failed"
NOTE_MISSING = "vulndata.msrc_missing"
NOTE_UNMAPPED = "vulndata.msrc_unmapped"
NOTE_NOT_WINDOWS = "vulndata.msrc_not_windows"
TITLE_KEY = "vulndata.msrc_finding_title"
REMEDIATION_KEY = "vulndata.msrc_remediation"

_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_MONTH_NUM = {m: i + 1 for i, m in enumerate(_MONTHS)}
_DOC_ID_RE = re.compile(r"^(\d{4})-(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)$")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_KB_RE = re.compile(r"^(?:KB)?(\d{6,8})$", re.IGNORECASE)
_KB_ANY_RE = re.compile(r"\d{6,8}")
_BUILD_RE = re.compile(r"^\d{1,10}(?:\.\d{1,10}){1,5}$")
_PID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

_SEVERITY_RANK = {"low": 1, "moderate": 2, "important": 3, "critical": 4}
_SEVERITY_CANON = {"low": "Low", "moderate": "Moderate", "important": "Important", "critical": "Critical"}
# MSRC severity -> this platform's finding severity vocabulary.
FINDING_SEVERITY = {"Critical": "Critical", "Important": "High", "Moderate": "Medium", "Low": "Low"}
_FINDING_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}

_THREAT_EXPLOIT = {1, "1", "exploit status"}
_THREAT_SEVERITY = {3, "3", "severity"}
_REMEDIATION_VENDOR_FIX = {2, "2", "vendor fix"}


# --------------------------------------------------------------------------- small helpers

def _now(now_fn: Optional[Callable[[], datetime]] = None) -> datetime:
    dt = now_fn() if now_fn else datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _text(v: Any, cap: int = 300) -> Optional[str]:
    """CVRF text is either a plain string or ``{"Value": "..."}``."""
    if isinstance(v, dict):
        v = v.get("Value")
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        v = str(v)
    if not isinstance(v, str):
        return None
    s = " ".join(v.split())
    return s[:cap] if s else None


def _type_of(v: Any) -> Any:
    return v.strip().lower() if isinstance(v, str) else v


def _pids(v: Any) -> List[str]:
    if isinstance(v, (str, int)) and not isinstance(v, bool):
        v = [v]
    if not isinstance(v, list):
        return []
    out = []
    for p in v:
        if isinstance(p, int) and not isinstance(p, bool):
            p = str(p)
        if isinstance(p, str) and _PID_RE.match(p.strip()):
            out.append(p.strip())
    return out


def month_ordinal(month: Any) -> Optional[Tuple[int, int]]:
    """``"2026-Nov"`` -> ``(2026, 11)``; ``None`` when not a monthly release id."""
    if not isinstance(month, str):
        return None
    m = _DOC_ID_RE.match(month.strip())
    if not m:
        return None
    return int(m.group(1)), _MONTH_NUM[m.group(2)]


def normalise_kb(value: Any) -> Optional[str]:
    """``"KB5044285"`` / ``"5044285"`` -> ``"5044285"`` (digits only); else ``None``."""
    if isinstance(value, int) and not isinstance(value, bool):
        value = str(value)
    if not isinstance(value, str):
        return None
    m = _KB_RE.match(value.strip())
    return m.group(1) if m else None


def _norm_name(name: str) -> str:
    return " ".join(str(name).split()).casefold()


def _build_tuple(b: Optional[str]) -> Tuple[int, ...]:
    try:
        return tuple(int(p) for p in str(b).split("."))
    except (TypeError, ValueError):
        return ()


# --------------------------------------------------------------------------- index building

def _doc_month(doc: Dict[str, Any]) -> Optional[str]:
    tracking = doc.get("DocumentTracking")
    if not isinstance(tracking, dict):
        return None
    ident = tracking.get("Identification")
    if isinstance(ident, dict):
        mid = _text(ident.get("ID"), 32) or _text(ident.get("Alias"), 32)
        if mid and month_ordinal(mid):
            return mid
    return None


def _vuln_severity(threats: Any) -> Optional[str]:
    best = None
    for t in threats if isinstance(threats, list) else []:
        if not isinstance(t, dict) or _type_of(t.get("Type")) not in _THREAT_SEVERITY:
            continue
        val = (_text(t.get("Description"), 40) or "").lower()
        if val in _SEVERITY_RANK and (best is None or _SEVERITY_RANK[val] > _SEVERITY_RANK[best]):
            best = val
    return _SEVERITY_CANON[best] if best else None


def _vuln_exploited(threats: Any) -> bool:
    for t in threats if isinstance(threats, list) else []:
        if not isinstance(t, dict) or _type_of(t.get("Type")) not in _THREAT_EXPLOIT:
            continue
        val = (_text(t.get("Description"), 300) or "").replace(" ", "").lower()
        if "exploited:yes" in val:
            return True
    return False


def _vuln_cvss(score_sets: Any) -> Optional[float]:
    best = None
    for s in score_sets if isinstance(score_sets, list) else []:
        if not isinstance(s, dict):
            continue
        try:
            v = float(s.get("BaseScore"))
        except (TypeError, ValueError):
            continue
        if 0.0 <= v <= 10.0 and (best is None or v > best):
            best = v
    return best


def _vuln_fixes(remediations: Any, month: Optional[str]) -> List[Dict[str, Any]]:
    out = []
    for r in remediations if isinstance(remediations, list) else []:
        if not isinstance(r, dict) or _type_of(r.get("Type")) not in _REMEDIATION_VENDOR_FIX:
            continue
        kb = normalise_kb(_text(r.get("Description"), 40))
        if not kb:
            continue  # "Release Notes", "Monthly Rollup" text etc.: no KB to compare
        fb = r.get("FixedBuild")
        fixed_build = fb.strip() if isinstance(fb, str) and _BUILD_RE.match(fb.strip()) else None
        sup = _text(r.get("Supercedence"), 200) or ""
        sup_kbs = sorted(set(_KB_ANY_RE.findall(sup)) - {kb})
        supersedes = ",".join(sup_kbs) if sup_kbs else None
        for pid in _pids(r.get("ProductID")):
            out.append({"pid": pid, "kb": kb, "fixedBuild": fixed_build,
                        "supersedes": supersedes, "month": month})
    return out


def _fix_key(f: Dict[str, Any]) -> Tuple[Any, ...]:
    return (f["pid"], f["kb"], f.get("fixedBuild") or "", f.get("supersedes") or "")


class _IndexBuilder:
    def __init__(self) -> None:
        self.products: Dict[str, str] = {}
        self.cves: Dict[str, Dict[str, Any]] = {}
        self.months: Set[str] = set()
        self._fix_keys: Dict[str, Set[Tuple[Any, ...]]] = {}
        self._title_month: Dict[str, Tuple[int, int]] = {}

    def add(self, doc: Dict[str, Any], fallback_month: Optional[str] = None) -> None:
        if not isinstance(doc, dict):
            return
        month = _doc_month(doc) or (fallback_month if month_ordinal(fallback_month) else None)
        if month:
            self.months.add(month)
        mord = month_ordinal(month) or (0, 0)
        tree = doc.get("ProductTree")
        for p in (tree.get("FullProductName") if isinstance(tree, dict) else None) or []:
            if not isinstance(p, dict):
                continue
            pids = _pids(p.get("ProductID"))
            name = _text(p.get("Value"), 200)
            if pids and name:
                self.products[pids[0]] = name
        for v in doc.get("Vulnerability") or []:
            if not isinstance(v, dict):
                continue
            cve = _text(v.get("CVE"), 32)
            if not cve or not _CVE_RE.match(cve):
                continue
            entry = self.cves.get(cve)
            if entry is None:
                entry = self.cves[cve] = {"title": None, "severity": None, "cvss": None,
                                          "exploited": False, "fixes": []}
                self._fix_keys[cve] = set()
            title = _text(v.get("Title"), 200)
            if title and mord >= self._title_month.get(cve, (-1, -1)):
                entry["title"] = title
                self._title_month[cve] = mord
            sev = _vuln_severity(v.get("Threats"))
            if sev and (entry["severity"] is None
                        or _SEVERITY_RANK[sev.lower()] > _SEVERITY_RANK[entry["severity"].lower()]):
                entry["severity"] = sev
            cvss = _vuln_cvss(v.get("CVSSScoreSets"))
            if cvss is not None and (entry["cvss"] is None or cvss > entry["cvss"]):
                entry["cvss"] = cvss
            entry["exploited"] = bool(entry["exploited"] or _vuln_exploited(v.get("Threats")))
            for f in _vuln_fixes(v.get("Remediations"), month):
                k = _fix_key(f)
                if k not in self._fix_keys[cve]:
                    self._fix_keys[cve].add(k)
                    entry["fixes"].append(f)

    def result(self, months: Sequence[str], built: str) -> Dict[str, Any]:
        all_months = set(self.months) | {m for m in months if month_ordinal(m)}
        ordered = sorted(all_months, key=lambda m: month_ordinal(m) or (0, 0), reverse=True)
        cves = {}
        for cve in sorted(self.cves):
            e = self.cves[cve]
            e["fixes"].sort(key=lambda f: (f["pid"], month_ordinal(f.get("month")) or (0, 0),
                                           f["kb"], f.get("fixedBuild") or ""))
            cves[cve] = e
        return {"schema": INDEX_SCHEMA, "built": built, "months": ordered,
                "products": dict(sorted(self.products.items())), "cves": cves}


def build_index(cvrf_docs: Iterable[Dict[str, Any]], months: List[str], *,
                built: Optional[str] = None) -> Dict[str, Any]:
    """Compile CVRF v3 JSON documents into the compact ``axoltek.msrc-index/1`` (design 3.10).

    ``months`` are the release ids requested (``"2026-Nov"``...). When a document carries no
    readable ``DocumentTracking`` id, the id at the same position in ``months`` is used. Malformed
    vulnerabilities, products and remediations are skipped, never raised.
    """
    b = _IndexBuilder()
    months = list(months or [])
    for i, doc in enumerate(cvrf_docs):
        b.add(doc, months[i] if i < len(months) else None)
    return b.result(months, built or _iso(_now()))


# --------------------------------------------------------------------------- cache I/O

def load_index(cache_dir: Path) -> Optional[Dict[str, Any]]:
    """Read ``<cache>/msrc/index.json``; ``None`` when missing, unreadable or the wrong schema."""
    path = Path(cache_dir) / INDEX_REL
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict) or doc.get("schema") != INDEX_SCHEMA:
        return None
    if not isinstance(doc.get("products"), dict) or not isinstance(doc.get("cves"), dict):
        return None
    return doc


def _atomic_write_json(path: Path, obj: Any) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=False) + "\n").encode("utf-8")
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
    return hashlib.sha256(data).hexdigest()


def validate_updates(path: Path) -> None:
    """Validator for the ``/updates`` listing: a JSON object with a ``value`` list of ``{ID}``."""
    size = Path(path).stat().st_size
    if size == 0 or size > UPDATES_MAX_BYTES:
        raise feed_fetch.FeedError(f"msrc updates: size {size} out of range")
    try:
        doc = json.loads(Path(path).read_bytes().decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError):
        raise feed_fetch.FeedError("msrc updates: not valid JSON") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("value"), list):
        raise feed_fetch.FeedError("msrc updates: missing 'value' list")
    if not any(isinstance(e, dict) and isinstance(e.get("ID"), str) for e in doc["value"]):
        raise feed_fetch.FeedError("msrc updates: no release ids listed")


def select_months(update_ids: Iterable[Any], months: int, now: datetime) -> List[str]:
    """Monthly release ids within the last ``months`` calendar months (inclusive of the current
    month), newest first. Ids that are not ``YYYY-Mon`` (or lie in the future) are ignored."""
    months = max(1, min(int(months), MAX_MONTHS))
    cur = now.year * 12 + (now.month - 1)
    lo = cur - (months - 1)
    picked = {}
    for raw in update_ids:
        mo = month_ordinal(raw)
        if not mo:
            continue
        n = mo[0] * 12 + (mo[1] - 1)
        if lo <= n <= cur:
            picked[raw.strip()] = n
    return sorted(picked, key=lambda k: picked[k], reverse=True)


def sync(cache_dir: Path, *, months: int = DEFAULT_MONTHS, opener=None, now_fn=None,
         rate_limit_s: float = RATE_LIMIT_S) -> Dict[str, Any]:
    """Download the last ``months`` MSRC CVRF documents and rebuild ``<cache>/msrc/index.json``.

    Returns ``{"ok", "note_key", "note_params", "records", "months", "fetched_at", "sha256", "error",
    "manifest_recorded"}``. Never raises on network/content problems: ``ok`` is ``False`` and the
    previous index is kept. ``opener`` is passed to ``feed_fetch.fetch`` (tests inject a fake).
    """
    cache_dir = Path(cache_dir)
    now = _now(now_fn)
    msrc_dir = cache_dir / "msrc"
    result: Dict[str, Any] = {"ok": False, "note_key": NOTE_SYNC_FAILED, "note_params": {},
                              "records": 0, "months": [], "fetched_at": None, "sha256": None, "error": None,
                              "manifest_recorded": False}
    allowed = feed_fetch.ALLOWED_HOSTS["msrc"]
    max_doc = feed_fetch.MAX_BYTES["msrc"]
    hdrs = {"Accept": "application/json"}
    updates_path = msrc_dir / "updates.json"
    raw_paths: List[Path] = []
    try:
        feed_fetch.fetch(UPDATES_URL, updates_path, allowed_hosts=allowed, max_bytes=UPDATES_MAX_BYTES,
                         validator=validate_updates, opener=opener, headers=hdrs,
                         rate_limit_s=rate_limit_s)
        listing = json.loads(updates_path.read_bytes().decode("utf-8-sig"))
        ids = [e.get("ID") for e in listing.get("value", []) if isinstance(e, dict)]
        wanted = select_months(ids, months, now)
        if not wanted:
            raise feed_fetch.FeedError("msrc updates: no monthly release in the requested window")

        raw_sha: Dict[str, str] = {}

        def _docs() -> Iterator[Dict[str, Any]]:
            for mid in wanted:
                dest = msrc_dir / "raw" / f"{mid}.json"
                raw_paths.append(dest)
                info = feed_fetch.fetch(f"{BASE}/cvrf/{mid}", dest, allowed_hosts=allowed,
                                        max_bytes=max_doc, validator=feed_fetch.validate_msrc,
                                        opener=opener, headers=hdrs, rate_limit_s=rate_limit_s)
                raw_sha[mid] = info["sha256"]
                try:
                    doc = json.loads(dest.read_bytes().decode("utf-8-sig"))
                finally:
                    try:
                        dest.unlink()
                    except OSError:
                        pass
                yield doc

        index = build_index(_docs(), wanted, built=_iso(now))
        sha = _atomic_write_json(cache_dir / INDEX_REL, index)
        _atomic_write_json(cache_dir / RAW_SHA_REL, dict(sorted(raw_sha.items())))
        result.update(ok=True, note_key=NOTE_OK, records=len(index["cves"]), months=index["months"],
                      note_params={"months": len(index["months"]), "records": len(index["cves"])},
                      fetched_at=_iso(now), sha256=sha)
        try:
            from . import freshness
            freshness.record_fetch(cache_dir, FEED, INDEX_REL, now, allow_new=False, sha256=sha,
                                   records=len(index["cves"]), source_url=UPDATES_URL)
            result["manifest_recorded"] = True
        except (ValueError, OSError):
            result["manifest_recorded"] = False  # msrc not registered with licence labels yet
    except feed_fetch.FeedError as exc:
        result["error"] = str(exc)[:300]
    except (OSError, ValueError) as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"[:300]
    finally:
        for p in [updates_path] + raw_paths:
            try:
                if p.exists():
                    p.unlink()
            except OSError:
                pass
        try:
            (msrc_dir / "raw").rmdir()
        except OSError:
            pass
    return result


# --------------------------------------------------------------------------- host -> product

_DEFAULT_MAP: Optional[Dict[str, Any]] = None


def load_product_map(path: Optional[Path] = None) -> Dict[str, Any]:
    global _DEFAULT_MAP
    if path is None and _DEFAULT_MAP is not None:
        return _DEFAULT_MAP
    doc = json.loads(Path(path or PRODUCT_MAP_PATH).read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or doc.get("schema") != "axoltek.msrc-windows-products/1":
        raise ValueError("msrc-windows-products.json: wrong schema")
    if path is None:
        _DEFAULT_MAP = doc
    return doc


def _win_info(os_info: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Accept a software-inventory host, its ``os`` dict, or the ``os.win`` dict."""
    if not isinstance(os_info, dict):
        return None
    if isinstance(os_info.get("os"), dict):
        os_info = os_info["os"]
    if isinstance(os_info.get("win"), dict):
        win = dict(os_info["win"])
        win.setdefault("_family", os_info.get("family"))
        return win
    if "current_build" in os_info:
        return dict(os_info)
    return None


def _int(v: Any) -> Optional[int]:
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str) and v.strip().isdigit():
        return int(v.strip())
    return None


def expected_product_names(os_info: Dict[str, Any],
                           product_map: Optional[Dict[str, Any]] = None) -> List[str]:
    """MSRC product names this Windows host should match (``[]`` = cannot tell).

    CurrentBuild decides the release: build >= ``win11_min_build`` is Windows 11 even when the
    registry ProductName still says "Windows 10" (known quirk). Server vs client comes from
    ``installation_type`` (``Client`` / ``Server`` / ``Server Core``); when it is missing, a
    ProductName containing "Server" means server but the Core/full split is unknown, so ambiguous.
    """
    pm = product_map or load_product_map()
    win = _win_info(os_info)
    if not win:
        return []
    family = win.get("_family")
    if family not in (None, "windows"):
        return []
    build = _int(win.get("current_build"))
    if build is None:
        return []
    arch_raw = str(win.get("arch") or "").strip().lower()
    arch = (pm.get("arch_aliases") or {}).get(arch_raw)
    itype = str(win.get("installation_type") or "").strip().lower()
    pname = str(win.get("product_name") or "")
    if itype in ("server", "server core"):
        is_server, core = True, itype == "server core"
    elif itype == "client":
        is_server, core = False, False
    elif itype == "":
        if "server" in pname.lower():
            return []  # Server, but Core vs Desktop Experience unknown
        if not pname.lower().startswith("windows"):
            return []
        is_server, core = False, False
    else:
        return []  # unknown installation type (e.g. Nano / IoT): never guess

    if is_server:
        if arch not in set(pm.get("server_arches") or ["x64"]):
            return []
        rows = [r for r in pm.get("server") or [] if r.get("build") == build]
        if len(rows) != 1:
            return []
        name = rows[0].get("core") if core else rows[0].get("name")
        return [name] if isinstance(name, str) and name else []

    # Client. Windows 11 quirk: the build decides, never the "Windows 10" ProductName.
    if arch is None:
        return []
    rows = [r for r in pm.get("client") or [] if r.get("build") == build]
    if len(rows) != 1 or arch not in (rows[0].get("arches") or []):
        return []
    suffix = (pm.get("arch_suffix") or {}).get(arch)
    if not suffix:
        return []
    names = [str(n).replace("{arch}", suffix) for n in rows[0].get("names") or []]
    win11 = build >= int(pm.get("win11_min_build", 22000))
    if any(_norm_name(n).startswith("windows 11") != win11 for n in names):
        return []  # mapping data contradicts the build rule: refuse rather than guess
    seen, out = set(), []
    for n in names:
        if _norm_name(n) not in seen:
            seen.add(_norm_name(n))
            out.append(n)
    return out


def map_host_products(os_info: Dict[str, Any], index: Dict[str, Any],
                      product_map: Optional[Dict[str, Any]] = None) -> List[str]:
    """MSRC product ids for this host. ``[]`` = ambiguous or not listed (caller reports ``no_data``)."""
    names = {_norm_name(n) for n in expected_product_names(os_info, product_map)}
    if not names or not isinstance(index, dict):
        return []
    products = index.get("products") or {}
    return sorted(pid for pid, name in products.items()
                  if isinstance(name, str) and _norm_name(name) in names)


# --------------------------------------------------------------------------- matching

_VERSION_PREFIX_RE = re.compile(r"^\d{1,3}\.\d{1,3}$")


def _version_prefix(build: int, product_map: Optional[Dict[str, Any]] = None) -> str:
    """Kernel version prefix MSRC uses in FixedBuild for this build (``6.3`` for 9600, else ``10.0``)."""
    try:
        pm = product_map or load_product_map()
    except (OSError, ValueError):
        return "10.0"
    prefixes = {r.get("version_prefix") for r in (pm.get("server") or []) + (pm.get("client") or [])
                if isinstance(r, dict) and r.get("build") == build and r.get("version_prefix")}
    if len(prefixes) == 1:
        p = next(iter(prefixes))
        if isinstance(p, str) and _VERSION_PREFIX_RE.match(p):
            return p
    return "10.0"


def host_build(os_info: Dict[str, Any], product_map: Optional[Dict[str, Any]] = None) -> Optional[str]:
    """``<prefix>.<CurrentBuild>.<UBR>`` or ``None`` when either number is missing.

    The prefix is ``10.0`` unless the product map row for the build sets ``version_prefix``
    (Windows Server 2012 = ``6.2``, 2012 R2 = ``6.3``, matching MSRC FixedBuild values).
    """
    win = _win_info(os_info) or {}
    build, ubr = _int(win.get("current_build")), _int(win.get("ubr"))
    if build is None or ubr is None:
        return None
    return f"{_version_prefix(build, product_map)}.{build}.{ubr}"


def _superseders(index: Dict[str, Any], pids: Set[str]) -> Dict[str, Set[str]]:
    """old KB -> KBs that directly supersede it, restricted to the host's products."""
    out: Dict[str, Set[str]] = {}
    for e in (index.get("cves") or {}).values():
        if not isinstance(e, dict) or not isinstance(e.get("fixes"), list):
            continue
        for f in e["fixes"]:
            if not isinstance(f, dict) or f.get("pid") not in pids or not f.get("supersedes") \
                    or not f.get("kb"):
                continue
            for old in _KB_ANY_RE.findall(str(f["supersedes"])):
                if old != f.get("kb"):
                    out.setdefault(old, set()).add(str(f["kb"]))
    return out


def _kb_satisfied(kb: str, hotfixes: Set[str], sup: Dict[str, Set[str]]) -> Optional[str]:
    """Return the installed KB (``kb`` itself or one superseding it, transitively), else ``None``."""
    seen, stack = set(), [kb]
    while stack:
        k = stack.pop()
        if k in seen:
            continue
        seen.add(k)
        if k in hotfixes:
            return k
        stack.extend(sup.get(k, ()))
    return None


def _same_build_line(host: str, fixed: str) -> bool:
    h, f = _build_tuple(host), _build_tuple(fixed)
    return len(h) >= 3 and len(f) >= 3 and h[:3] == f[:3]


def _entry(status: str, authoritative: bool, product: str, installed: Optional[str],
           fixed: Optional[str], origin: Optional[str], kb: Optional[str], cve_meta: Dict[str, Any],
           month: Optional[str]) -> Dict[str, Any]:
    return {"status": status, "authoritative": bool(authoritative), "source": SOURCE,
            "package": product, "installed": installed, "fixed": fixed, "advisory": None,
            "origin": origin, "kb": f"KB{kb}" if kb else None, "month": month,
            "severity": cve_meta.get("severity"), "cvss": cve_meta.get("cvss"),
            "exploited": bool(cve_meta.get("exploited"))}


def _match_cve(meta: Dict[str, Any], fixes: List[Dict[str, Any]], installed: Optional[str],
               hotfixes: Set[str], sup: Dict[str, Set[str]], product: str) -> Dict[str, Any]:
    """Decide one CVE for one host (fixes already restricted to the host's product ids)."""
    def _newest(fs: List[Dict[str, Any]]) -> Dict[str, Any]:
        return max(fs, key=lambda f: (month_ordinal(f.get("month")) or (0, 0),
                                      _build_tuple(f.get("fixedBuild")), f["kb"]))

    comparable = []
    if installed:
        for f in fixes:
            fb = f.get("fixedBuild")
            if isinstance(fb, str) and fb and _same_build_line(installed, fb):
                try:
                    comparable.append((winbuild_cmp(installed, fb), f))
                except EvrParseError:
                    continue
    if comparable:
        top = _newest([f for _, f in comparable])
        if all(c >= 0 for c, _ in comparable):
            # Running build is at or above every fixed build listed for this product.
            return _entry("patched", True, product, installed, top["fixedBuild"], "msrc-build",
                          top["kb"], meta, top.get("month"))
        if all(c < 0 for c, _ in comparable):
            # Below every comparable fixed build. Another fix for this CVE with no fixedBuild on this
            # line (hotpatch / security-only KB) may still be installed: that KB decides.
            cmp_ids = {id(cf) for _, cf in comparable}
            cmp_kbs = {cf["kb"] for _, cf in comparable}
            for f in sorted((f for f in fixes if id(f) not in cmp_ids and f["kb"] not in cmp_kbs),
                            key=lambda f: f["kb"]):
                hit = _kb_satisfied(f["kb"], hotfixes, sup)
                if hit:
                    return _entry("patched", True, product, installed, f"KB{f['kb']}", "msrc-hotfix",
                                  hit, meta, f.get("month"))
            return _entry("vulnerable", True, product, installed, top["fixedBuild"], "msrc-build",
                          top["kb"], meta, top.get("month"))
        # Between fix builds (e.g. hotpatch track vs cumulative update): the build alone cannot
        # decide. An installed KB for this CVE (or a superseding one) decides; otherwise unknown.
        for _, f in sorted(comparable, key=lambda cf: cf[1]["kb"]):
            hit = _kb_satisfied(f["kb"], hotfixes, sup)
            if hit:
                return _entry("patched", True, product, installed, f"KB{f['kb']}", "msrc-hotfix",
                              hit, meta, f.get("month"))
        return _entry("unknown", False, product, installed, top["fixedBuild"], None, top["kb"],
                      meta, top.get("month"))

    # No usable fixed build: KB (or any KB superseding it) present in hotfixes => patched.
    for f in sorted(fixes, key=lambda f: f["kb"]):
        hit = _kb_satisfied(f["kb"], hotfixes, sup)
        if hit:
            return _entry("patched", True, product, installed, f"KB{f['kb']}", "msrc-hotfix", hit,
                          meta, f.get("month"))
    top = _newest(fixes)
    return _entry("unknown", False, product, installed, f"KB{top['kb']}", None, top["kb"], meta,
                  top.get("month"))


def evaluate_host(host: Dict[str, Any], index: Optional[Dict[str, Any]],
                  product_map: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Evaluate one software-inventory host against the MSRC index.

    Returns ``{"source": "msrc", "evaluated": bool, "note_key": str|None, "products": [names],
    "product_ids": [ids], "installed": "10.0.b.u"|None, "cves": {CVE: entry}, "truncated_cves": n}``.
    ``evaluated`` is ``False`` (with ``note_key``) when there is no index, the host is not Windows,
    or the product mapping is ambiguous; then ``cves`` is empty and nothing is ruled out.
    """
    out: Dict[str, Any] = {"source": SOURCE, "evaluated": False, "note_key": None, "products": [],
                           "product_ids": [], "installed": None, "cves": {}, "truncated_cves": 0}
    if not isinstance(index, dict) or index.get("schema") != INDEX_SCHEMA:
        out["note_key"] = NOTE_MISSING
        return out
    if _win_info(host) is None:
        out["note_key"] = NOTE_NOT_WINDOWS
        return out
    pids = map_host_products(host, index, product_map)
    if not pids:
        out["note_key"] = NOTE_UNMAPPED
        return out
    hotfixes = host.get("hotfixes") if isinstance(host, dict) and "hotfixes" in host else []
    cves = host_status(host, hotfixes or [], index, product_map=product_map, _pids=pids)
    if len(cves) > MAX_CVES_PER_HOST:
        keep = sorted(cves)[:MAX_CVES_PER_HOST]
        out["truncated_cves"] = len(cves) - MAX_CVES_PER_HOST
        cves = {k: cves[k] for k in keep}
    products = index.get("products") or {}
    out.update(evaluated=True, products=sorted({products[p] for p in pids}), product_ids=pids,
               installed=host_build(host, product_map), cves=cves)
    return out


def host_status(os_info: Dict[str, Any], hotfixes: List[str], index: Dict[str, Any], *,
                product_map: Optional[Dict[str, Any]] = None,
                _pids: Optional[List[str]] = None) -> Dict[str, Dict[str, Any]]:
    """CVE -> ``host-vuln-status`` entry (design 3.6) for every indexed CVE with a vendor fix for
    the host's mapped product. ``{}`` when the mapping is ambiguous (nothing is ruled out).

    Entry statuses: ``vulnerable`` / ``patched`` (authoritative; origin ``msrc-build`` for a
    fixedBuild comparison, ``msrc-hotfix`` for an installed KB or superseding KB) or ``unknown``
    (non-authoritative, never rules anything out). Extra keys ``month``, ``severity``, ``cvss`` and
    ``exploited`` feed :func:`group_host`.
    """
    if not isinstance(index, dict):
        return {}
    pids = list(_pids) if _pids is not None else map_host_products(os_info, index, product_map)
    if not pids:
        return {}
    pid_set = set(pids)
    products = index.get("products") or {}
    installed = host_build(os_info, product_map)
    hf = {k for k in (normalise_kb(h) for h in (hotfixes or [])) if k}
    sup = _superseders(index, pid_set)
    out: Dict[str, Dict[str, Any]] = {}
    for cve, meta in (index.get("cves") or {}).items():
        if not isinstance(meta, dict):
            continue
        fixes = [f for f in meta.get("fixes") or [] if isinstance(f, dict) and f.get("pid") in pid_set
                 and normalise_kb(f.get("kb"))]
        if not fixes:
            continue
        product = products.get(fixes[0]["pid"], "")
        out[cve] = _match_cve(meta, fixes, installed, hf, sup, product)
    return out


# --------------------------------------------------------------------------- grouping

def priority_key(cve: str, entry: Dict[str, Any], kev: Optional[Set[str]] = None,
                 epss: Optional[Dict[str, float]] = None) -> Tuple[Any, ...]:
    """Sort key, best first: KEV > MSRC exploited > EPSS > CVSS > CVE id ascending."""
    try:
        e = float((epss or {}).get(cve) or 0.0)
    except (TypeError, ValueError):
        e = 0.0
    try:
        c = float(entry.get("cvss") or 0.0)
    except (TypeError, ValueError):
        c = 0.0
    return (0 if cve in (kev or set()) else 1, 0 if entry.get("exploited") else 1, -e, -c, cve)


def group_host(ip: str, statuses: Dict[str, Dict[str, Any]], *, hostname: Optional[str] = None,
               kev: Optional[Set[str]] = None, epss: Optional[Dict[str, float]] = None,
               taken: Optional[Set[str]] = None) -> Optional[Dict[str, Any]]:
    """One finding payload for the host's newest missing cumulative update, or ``None`` when no
    MSRC CVE is ``vulnerable``. ``taken`` = CVEs already primary for another group on this host
    (design 4.3 uniqueness); when every CVE is taken the asset key gets a ``:windows-os`` suffix.

    The payload carries plain data plus ``title_key``/``title_params`` and
    ``remediation_key``/``remediation_params`` (CATALOG keys) and the English ``title``/
    ``remediation`` for the Markdown writer in ``host_vuln_match``.
    """
    vuln = {c: e for c, e in (statuses or {}).items()
            if isinstance(e, dict) and e.get("status") == "vulnerable" and e.get("source", SOURCE) == SOURCE}
    if not vuln:
        return None
    newest_cve = max(vuln, key=lambda c: (month_ordinal(vuln[c].get("month")) or (0, 0),
                                          _build_tuple(vuln[c].get("fixed")), str(vuln[c].get("kb") or ""), c))
    newest = vuln[newest_cve]
    kb_digits = normalise_kb(newest.get("kb")) or ""
    ordered = sorted(vuln, key=lambda c: priority_key(c, vuln[c], kev, epss))
    taken = set(taken or ())
    primary = next((c for c in ordered if c not in taken), None)
    suffix = ""
    if primary is None:
        primary, suffix = ordered[0], ":windows-os"
    rest = [c for c in ordered if c != primary]
    related = rest[:RELATED_CAP]
    more = len(rest) - len(related)
    exploited = sum(1 for c in vuln if vuln[c].get("exploited") or c in (kev or set()))
    kev_count = sum(1 for c in vuln if c in (kev or set()))
    sev_rank = 0
    severity = "Medium"
    for e in vuln.values():
        s = FINDING_SEVERITY.get(str(e.get("severity") or ""), None)
        if s and _FINDING_RANK[s] > sev_rank:
            sev_rank, severity = _FINDING_RANK[s], s
    host_label = hostname or ip
    month = newest.get("month") or "latest"
    params = {"host": host_label, "month": month, "kb": kb_digits, "count": len(vuln),
              "exploited": exploited}
    from .. import i18n as _i18n  # local import keeps this module importable without the GUI stack
    title = _i18n.CATALOG.get(TITLE_KEY, "").format(**params)
    remediation = _i18n.CATALOG.get(REMEDIATION_KEY, "").format(kb=kb_digits, month=month)
    related_str = ", ".join(related) + (f" (+{more} more)" if more else "")
    return {
        "ip": ip, "hostname": hostname, "check_id": "cve-on-host",
        "asset_key": f"{ip}:{primary}{suffix}", "cve": primary,
        "related_cves": related, "related_cves_more": more, "related_cves_text": related_str,
        "kb": f"KB{kb_digits}" if kb_digits else "n/a", "month": month,
        "count": len(vuln), "exploited_count": exploited, "kev_count": kev_count,
        "severity": severity, "confidence": "confirmed (credentialed)", "match_source": SOURCE,
        "product": newest.get("package"), "installed_version": newest.get("installed") or "n/a",
        "fixed_version": newest.get("fixed") or (f"KB{kb_digits}" if kb_digits else "n/a"),
        "title": title, "title_key": TITLE_KEY, "title_params": params,
        "remediation": remediation, "remediation_key": REMEDIATION_KEY,
        "remediation_params": {"kb": kb_digits, "month": month},
        "cves": ordered,
    }
