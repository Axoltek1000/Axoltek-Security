# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""OSV.dev distribution advisories: bulk sync, release-filtered index, range evaluation
(credentialed depth, design sections 2.16, 3.10 and 4.3; owner decisions 5 and 7).

Data flow
---------
``sync`` downloads ``<BASE>/<Ecosystem>/all.zip`` once per base ecosystem (bulk only; there is
no per-package or per-host query mode, so nothing about the client's software leaves the
machine except which distribution families are wanted). The zip is read member by member
through ``feed_fetch.iter_zip_json`` (never extracted to disk), filtered to the requested
releases and compiled into ``osv/<slug>.index.json``. The zip is deleted after indexing; only
its SHA-256 is kept in ``osv/manifest.json``.

OSV ecosystem names (verified 2026-11-28 against
``https://osv-vulnerabilities.storage.googleapis.com/ecosystems.txt`` and the OSV schema's
ecosystem table):

  ===============  ==========================================  =========================
  base             release-scoped form used here               package ``name`` in OSV
  ===============  ==========================================  =========================
  Debian           ``Debian:12``                               source package
  Ubuntu           ``Ubuntu:22.04:LTS`` / ``Ubuntu:23.10``     source package
                   Pro/ESM: ``Ubuntu:Pro:22.04:LTS``
  AlmaLinux        ``AlmaLinux:9``                             source package
  Rocky Linux      ``Rocky Linux:9``                           source package
  Alpine           ``Alpine:v3.19`` (``v`` prefix required)    source package (origin)
  Red Hat          ``Red Hat:<CPE stream>``, e.g.              binary or source RPM
                   ``Red Hat:enterprise_linux:9::baseos``
  SUSE             ``SUSE:<PRETTY_NAME product name>``         binary/source RPM
  openSUSE         ``openSUSE:Leap 15.5``                      binary/source RPM
  ===============  ==========================================  =========================

Red Hat publishes one ecosystem per CPE product stream (baseos, appstream, ...). Axoltek uses
the family key ``Red Hat:enterprise_linux:<major>`` and indexes every record whose ecosystem
starts with ``Red Hat:enterprise_linux:<major>::``. Ubuntu Pro (ESM) records are folded into
the matching Ubuntu release index with ``"pro": true`` on each entry.

Honesty rules
-------------
* An unknown ecosystem, a missing/mismatched index, or a version the package manager's rules
  cannot parse gives ``unknown`` / ``no_data`` - never ``patched``. Nothing is ruled out on a
  guess.
* Affected with no vendor fix yet (owner decision 7) still produces a result with
  ``status: "vulnerable"`` and ``fixed: None``; ``group_results`` puts those in their own
  ``no_fix`` group per host + source package, so they always become findings.
* Kernel packages are judged by the **running** kernel (``os.kernel_running``), not the newest
  installed image. When the running kernel is affected but another installed image is not,
  the result carries ``reboot_pending: true``.
"""
from __future__ import annotations

import functools
import json
import os
import re
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from . import evr
from . import feed_fetch

try:  # optional: CVSS v3 vectors -> base score (stdlib-only module in this package)
    from ..report.cvss import calculate_cvss31 as _calc_cvss31
    from ..report.cvss import score_to_severity as _score_to_severity
except Exception:  # pragma: no cover - the report package is always present in the repo
    _calc_cvss31 = None
    _score_to_severity = None

BASE = "https://osv-vulnerabilities.storage.googleapis.com"
INDEX_SCHEMA = "axoltek.osv-index/1"
MANIFEST_SCHEMA = "axoltek.osv-manifest/1"
MANIFEST_REL = "osv/manifest.json"

# Base ecosystems this module can index and evaluate (present in ecosystems.txt on 2026-11-28
# and covered by an evr comparator).
SUPPORTED_ECOSYSTEMS: Tuple[str, ...] = (
    "AlmaLinux", "Alpine", "Debian", "Red Hat", "Rocky Linux", "SUSE", "Ubuntu", "openSUSE",
)

# CATALOG keys (tools/axoltek/i18n.py) for notes this module emits.
NOTE_MISSING = "vulndata.osv_missing"
NOTE_UNKNOWN_ECOSYSTEM = "vulndata.osv_unknown_ecosystem"
NOTE_INDEX_MISMATCH = "vulndata.osv_index_mismatch"
NOTE_UNPARSEABLE = "vulndata.osv_unparseable_versions"
NOTE_REBOOT_PENDING = "vulndata.osv_reboot_pending"
NOTE_KERNEL_UNKNOWN = "vulndata.osv_kernel_unknown"
NOTE_SYNC_FAILED = "vulndata.osv_sync_failed"
NOTE_SYNC_UNSUPPORTED = "vulndata.osv_sync_unsupported"
NOTE_SYNC_OK = "vulndata.osv_sync_ok"

MAX_CVES_PER_HOST = 20_000
PKG_ORIGINS = ("dpkg", "rpm", "apk")

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_ECOSYSTEM_RE = re.compile(r"^[A-Za-z][A-Za-z0-9 ._:+-]{0,95}$")
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{0,120}$")

_SEVERITY_ORDER = {"None": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
_SEVERITY_WORDS = {
    "critical": "Critical",
    "high": "High", "important": "High",
    "medium": "Medium", "moderate": "Medium",
    "low": "Low", "negligible": "Low", "unimportant": "Low",
}


# ------------------------------------------------------------------------------------ naming

def ecosystem_slug(ecosystem: str) -> str:
    """``"Ubuntu:22.04:LTS"`` -> ``"ubuntu-22.04-lts"`` (only ``[a-z0-9.-]``)."""
    s = re.sub(r"[^a-z0-9.]+", "-", str(ecosystem or "").lower()).strip("-.")
    s = re.sub(r"-{2,}", "-", s)
    if not _SLUG_RE.match(s) or ".." in s:
        raise ValueError(f"cannot build a safe file name from ecosystem {ecosystem!r}")
    return s


def base_ecosystem(ecosystem: str) -> str:
    return str(ecosystem or "").split(":", 1)[0].strip()


def is_supported(ecosystem: str) -> bool:
    """A release-scoped ecosystem string this module can sync and evaluate."""
    if not isinstance(ecosystem, str) or not _ECOSYSTEM_RE.match(ecosystem):
        return False
    base = base_ecosystem(ecosystem)
    if base not in SUPPORTED_ECOSYSTEMS or ":" not in ecosystem:
        return False
    return evr.comparator_for(ecosystem) is not None


def ubuntu_pro_ecosystem(ecosystem: str) -> Optional[str]:
    """``"Ubuntu:22.04:LTS"`` -> ``"Ubuntu:Pro:22.04:LTS"``; ``None`` for anything else."""
    parts = str(ecosystem or "").split(":")
    if len(parts) >= 2 and parts[0] == "Ubuntu" and parts[1] != "Pro":
        return ":".join(["Ubuntu", "Pro"] + parts[1:])
    return None


def _osr_get(osr: Dict[str, Any], key: str) -> str:
    for k in (key, key.upper(), key.lower()):
        v = osr.get(k)
        if isinstance(v, (str, int, float)) and not isinstance(v, bool):
            return str(v).strip().strip('"').strip()
    return ""


def ecosystem_from_os_release(os_release: Dict[str, Any]) -> Optional[str]:
    """Map ``/etc/os-release`` fields (``ID``, ``VERSION_ID``, ``VERSION``, ``PRETTY_NAME``; any
    key case) or an inventory ``os`` block to the OSV ecosystem. ``None`` = not covered (the
    host's packages are then never ruled out)."""
    if not isinstance(os_release, dict):
        return None
    os_id = _osr_get(os_release, "id").lower()
    ver = _osr_get(os_release, "version_id")
    if not os_id:
        return None
    m = re.match(r"^(\d+)(?:\.(\d+))?", ver)
    major = m.group(1) if m else None
    if os_id == "debian":
        return f"Debian:{major}" if major else None
    if os_id == "ubuntu":
        mu = re.match(r"^(\d{2})\.(\d{2})$", ver)
        if not mu:
            return None
        version_text = _osr_get(os_release, "version") + " " + _osr_get(os_release, "pretty_name")
        lts = "LTS" in version_text or (int(mu.group(1)) % 2 == 0 and mu.group(2) == "04")
        return f"Ubuntu:{ver}:LTS" if lts else f"Ubuntu:{ver}"
    if os_id == "almalinux":
        return f"AlmaLinux:{major}" if major else None
    if os_id == "rocky":
        return f"Rocky Linux:{major}" if major else None
    if os_id == "alpine":
        if m and m.group(2) is not None:
            return f"Alpine:v{m.group(1)}.{m.group(2)}"
        return None
    if os_id == "rhel":
        return f"Red Hat:enterprise_linux:{major}" if major else None
    if os_id in ("sles", "sled", "sles_sap"):
        pretty = _osr_get(os_release, "pretty_name")
        if pretty.startswith("SUSE "):
            name = pretty[5:].strip()
            return f"SUSE:{name}" if _ECOSYSTEM_RE.match(f"SUSE:{name}") else None
        return None
    if os_id == "opensuse-leap":
        return f"openSUSE:Leap {ver}" if re.match(r"^\d+\.\d+$", ver) else None
    if os_id == "opensuse-tumbleweed":
        return "openSUSE:Tumbleweed"
    return None


def normalize_ecosystem(ecosystem: Any) -> Optional[str]:
    """Repair ecosystem strings built from a raw ``PRETTY_NAME`` (e.g. by
    ``patch/linux_commands.osv_ecosystem``): ``"SUSE:SUSE Linux Enterprise Server 15 SP5"`` ->
    ``"SUSE:Linux Enterprise Server 15 SP5"``, ``"openSUSE:openSUSE Leap 15.5"`` ->
    ``"openSUSE:Leap 15.5"``. Anything else is returned unchanged; non-strings give ``None``."""
    if not isinstance(ecosystem, str):
        return None
    eco = ecosystem.strip()
    if eco.startswith("SUSE:SUSE "):
        eco = "SUSE:" + eco[len("SUSE:SUSE "):].strip()
    elif eco.startswith("openSUSE:openSUSE "):
        eco = "openSUSE:" + eco[len("openSUSE:openSUSE "):].strip()
    return eco or None


def _record_ecosystem_match(record_eco: str, target: str) -> Optional[bool]:
    """``None`` = no match; ``False`` = match (regular); ``True`` = match via Ubuntu Pro."""
    if not isinstance(record_eco, str):
        return None
    if record_eco == target:
        return False
    pro = ubuntu_pro_ecosystem(target)
    if pro is not None and record_eco == pro:
        return True
    if target.startswith("Red Hat:") and record_eco.startswith(target + "::"):
        return False
    return None


# ------------------------------------------------------------------------------------ records

def cve_ids(record: Dict[str, Any]) -> List[str]:
    """CVE ids from ``id``, ``aliases``, ``upstream`` and ``related`` (sorted, unique)."""
    out = set()
    rid = record.get("id")
    if isinstance(rid, str) and CVE_RE.match(rid):
        out.add(rid)
    for key in ("aliases", "upstream", "related"):
        vals = record.get(key)
        if isinstance(vals, list):
            for v in vals:
                if isinstance(v, str) and CVE_RE.match(v.strip()):
                    out.add(v.strip())
    return sorted(out)


def _cvss_from_record(record: Dict[str, Any], affected: Dict[str, Any]) -> Optional[float]:
    best = None
    for src in (affected.get("severity"), record.get("severity")):
        if not isinstance(src, list):
            continue
        for sev in src:
            if not isinstance(sev, dict) or sev.get("type") not in ("CVSS_V3",):
                continue
            score = sev.get("score")
            if not isinstance(score, str) or _calc_cvss31 is None:
                continue
            try:
                val = float(_calc_cvss31(score)[0])
            except Exception:
                continue
            best = val if best is None else max(best, val)
        if best is not None:
            return best
    return best


def _severity_word(value: Any) -> Optional[str]:
    if isinstance(value, str):
        return _SEVERITY_WORDS.get(value.strip().lower())
    return None


def _severity_from_record(record: Dict[str, Any], affected: Dict[str, Any],
                          cvss: Optional[float]) -> Optional[str]:
    for src in (affected.get("severity"), record.get("severity")):
        if isinstance(src, list):
            for sev in src:
                if isinstance(sev, dict) and sev.get("type") not in ("CVSS_V2", "CVSS_V3", "CVSS_V4"):
                    word = _severity_word(sev.get("score"))
                    if word:
                        return word
    for block in (affected.get("ecosystem_specific"), affected.get("database_specific"),
                  record.get("database_specific")):
        if isinstance(block, dict):
            for key in ("severity", "urgency", "priority"):
                word = _severity_word(block.get(key))
                if word:
                    return word
    if cvss is not None and _score_to_severity is not None:
        word = _score_to_severity(cvss)
        return word if word in _SEVERITY_ORDER and word != "None" else None
    return None


_EVENT_KEYS = ("introduced", "fixed", "last_affected")


def _event_value(ev: Dict[str, Any]) -> Optional[str]:
    for k in _EVENT_KEYS:
        if isinstance(ev.get(k), str):
            return ev[k]
    return None


def _sort_events(events: List[Any], ecosystem: Optional[str]) -> Tuple[List[Dict[str, Any]], bool]:
    """Sort one range's events by version (the OSV schema does not promise sorted events);
    ``introduced "0"`` is the minimum. Returns ``(events, ok)``; ``ok`` is False when a version
    cannot be compared under the ecosystem's rules - the given order is then kept and the
    caller marks the entry so :func:`affected` answers ``None`` (never rules out)."""
    evs = [ev for ev in events if isinstance(ev, dict) and _event_value(ev) is not None]
    if not ecosystem or evr.comparator_for(ecosystem) is None:
        return evs, False
    for ev in evs:
        v = _event_value(ev)
        if not (isinstance(ev.get("introduced"), str) and v in ("0", "")) and _cmp(ecosystem, v, v) is None:
            return evs, False

    def _key_cmp(a: Dict[str, Any], b: Dict[str, Any]) -> int:
        za = isinstance(a.get("introduced"), str) and _event_value(a) in ("0", "")
        zb = isinstance(b.get("introduced"), str) and _event_value(b) in ("0", "")
        if za or zb:
            return 0 if (za and zb) else (-1 if za else 1)
        return _cmp(ecosystem, _event_value(a), _event_value(b)) or 0

    return sorted(evs, key=functools.cmp_to_key(_key_cmp)), True  # stable: ties keep given order


def _ranges_from_affected(affected: Dict[str, Any], ecosystem: Optional[str] = None
                          ) -> Tuple[List[Dict[str, str]], bool]:
    """OSV ``ECOSYSTEM`` range events -> intervals ``{"introduced", "fixed"|"last_affected"?}``.
    Events are sorted by version with the ecosystem comparator before pairing (see
    :func:`_sort_events`). An interval without ``fixed``/``last_affected`` is open (no vendor
    fix yet). Returns ``(intervals, ordered)``; ``ordered`` False = some event version could
    not be compared, so the intervals may be wrong and the entry must evaluate to unknown."""
    out: List[Dict[str, str]] = []
    ordered = True
    ranges = affected.get("ranges")
    if not isinstance(ranges, list):
        return out, ordered
    for rng in ranges:
        if not isinstance(rng, dict) or rng.get("type") != "ECOSYSTEM":
            continue
        events = rng.get("events")
        if not isinstance(events, list):
            continue
        events, ok = _sort_events(events, ecosystem)
        ordered = ordered and ok
        current: Optional[str] = None
        for ev in events:
            if not isinstance(ev, dict):
                continue
            if isinstance(ev.get("introduced"), str):
                if current is None:
                    current = ev["introduced"]
                # else: already inside an affected interval; a later "introduced" changes
                # nothing (OSV evaluation rules), so it must not close the open interval.
            elif isinstance(ev.get("fixed"), str) and current is not None:
                out.append({"introduced": current, "fixed": ev["fixed"]})
                current = None
            elif isinstance(ev.get("last_affected"), str) and current is not None:
                out.append({"introduced": current, "last_affected": ev["last_affected"]})
                current = None
            # "limit" events only apply to GIT ranges; ignored here.
        if current is not None:
            out.append({"introduced": current})
    return out, ordered


def _binary_names(affected: Dict[str, Any]) -> List[str]:
    names = set()
    for block in (affected.get("ecosystem_specific"), affected.get("database_specific")):
        if not isinstance(block, dict):
            continue
        bins = block.get("binaries")
        if isinstance(bins, list):
            for b in bins:
                if isinstance(b, str):
                    names.add(b)
                elif isinstance(b, dict):
                    for k in ("binary_name", "name"):
                        if isinstance(b.get(k), str):
                            names.add(b[k])
                    # Some sources nest {"<binary>": "<version>"} maps.
                    if not any(k in b for k in ("binary_name", "name")):
                        names.update(k for k in b if isinstance(k, str))
        elif isinstance(bins, dict):
            names.update(k for k in bins if isinstance(k, str))
    return sorted(n for n in names if n and len(n) <= 128)


class IndexBuilder:
    """Streaming builder: feed OSV records one at a time with :meth:`add`; :meth:`result` returns
    the ``axoltek.osv-index/1`` document for one release-scoped ecosystem."""

    def __init__(self, ecosystem: str, *, now_fn: Optional[Callable[[], datetime]] = None):
        self.ecosystem = ecosystem
        self._now_fn = now_fn
        self.packages: Dict[str, List[Dict[str, Any]]] = {}
        self.binaries: Dict[str, set] = {}
        self.records = 0
        self.skipped = 0

    def add(self, record: Any) -> bool:
        if not isinstance(record, dict) or not isinstance(record.get("id"), str):
            self.skipped += 1
            return False
        if record.get("withdrawn"):
            self.skipped += 1
            return False
        affected_list = record.get("affected")
        if not isinstance(affected_list, list):
            self.skipped += 1
            return False
        cves = cve_ids(record)
        used = False
        for aff in affected_list:
            if not isinstance(aff, dict):
                continue
            pkg = aff.get("package")
            if not isinstance(pkg, dict):
                continue
            pro = _record_ecosystem_match(pkg.get("ecosystem"), self.ecosystem)
            if pro is None:
                continue
            name = pkg.get("name")
            if not isinstance(name, str) or not name.strip() or len(name) > 128:
                continue
            name = name.strip()
            cvss = _cvss_from_record(record, aff)
            versions = [v for v in (aff.get("versions") or []) if isinstance(v, str)]
            ranges, ordered = _ranges_from_affected(aff, self.ecosystem)
            entry = {
                "id": record["id"][:128],
                "cves": cves,
                "severity": _severity_from_record(record, aff, cvss),
                "cvss": cvss,
                "ranges": ranges,
                "versions": versions,
                "last_affected": None,  # per-interval "last_affected" in ranges is canonical
            }
            if pro:
                entry["pro"] = True
            if not ordered:
                entry["unordered"] = True  # event order could not be verified -> unknown
            if isinstance(record.get("modified"), str):
                entry["modified"] = record["modified"][:40]
            bucket = self.packages.setdefault(name, [])
            bucket.append(entry)
            for b in _binary_names(aff):
                if b != name:
                    self.binaries.setdefault(b, set()).add(name)
            used = True
        if used:
            self.records += 1
        return used

    def result(self) -> Dict[str, Any]:
        built = (self._now_fn() if self._now_fn else datetime.now(timezone.utc))
        packages = {}
        for name in sorted(self.packages):
            packages[name] = sorted(self.packages[name], key=lambda e: (e["id"], json.dumps(e, sort_keys=True)))
        return {
            "schema": INDEX_SCHEMA,
            "ecosystem": self.ecosystem,
            "built": built.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "records": self.records,
            "packages": packages,
            "binaries": {b: sorted(s) for b, s in sorted(self.binaries.items())},
        }


def build_index(records: Iterable[Dict[str, Any]], ecosystem: str, *,
                now_fn: Optional[Callable[[], datetime]] = None) -> Dict[str, Any]:
    """Compile an index for one release-scoped ecosystem from an iterable of OSV records.
    Records for other releases (and unscoped ones) are dropped."""
    b = IndexBuilder(ecosystem, now_fn=now_fn)
    for rec in records:
        b.add(rec)
    return b.result()


# ------------------------------------------------------------------------------------ cache I/O

def index_path(cache_dir: Path, ecosystem: str) -> Path:
    return Path(cache_dir) / "osv" / f"{ecosystem_slug(ecosystem)}.index.json"


def _write_json_atomic(path: Path, doc: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp-{os.getpid()}")
    try:
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(doc, fh, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def load_manifest(cache_dir: Path) -> Dict[str, Any]:
    p = Path(cache_dir) / MANIFEST_REL
    try:
        doc = json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        doc = None
    if not isinstance(doc, dict) or doc.get("schema") != MANIFEST_SCHEMA or not isinstance(doc.get("ecosystems"), dict):
        return {"schema": MANIFEST_SCHEMA, "ecosystems": {}}
    return doc


def load_index(cache_dir: Path, ecosystem: str) -> Optional[Dict[str, Any]]:
    """The compiled index for ``ecosystem``, or ``None`` when missing, unreadable or not the
    expected schema/ecosystem."""
    try:
        p = index_path(cache_dir, ecosystem)
        doc = json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    if (not isinstance(doc, dict) or doc.get("schema") != INDEX_SCHEMA
            or doc.get("ecosystem") != ecosystem or not isinstance(doc.get("packages"), dict)):
        return None
    return doc


def zip_url(base: str) -> str:
    return f"{BASE}/{urllib.parse.quote(base, safe='')}/all.zip"


def sync(cache_dir: Path, ecosystems: List[str], *, opener=None, now_fn=None,
         rate_limit_s: float = 1.0, timeout: float = feed_fetch.DEFAULT_TIMEOUT_S) -> Dict[str, Any]:
    """Download each needed base ecosystem's ``all.zip`` once and compile one index per
    requested release. Never raises for feed problems: per-ecosystem ``ok``/``note_key``/
    ``error``. An existing index is kept whenever its rebuild fails.

    Returns ``{"ok": bool, "fetched_at": str, "ecosystems": {eco: {"ok", "note_key", "records",
    "file", "error"}}}``.
    """
    cache_dir = Path(cache_dir)
    now = now_fn() if now_fn else datetime.now(timezone.utc)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    results: Dict[str, Dict[str, Any]] = {}
    by_base: Dict[str, List[str]] = {}
    requested: Dict[str, List[str]] = {}  # normalised ecosystem -> names the caller used
    for orig in dict.fromkeys(e for e in (ecosystems or []) if isinstance(e, str)):
        eco = normalize_ecosystem(orig) or orig
        if not is_supported(eco):
            results[orig] = {"ok": False, "note_key": NOTE_SYNC_UNSUPPORTED, "records": 0,
                             "file": None, "error": "unsupported ecosystem"}
            continue
        if eco not in requested:
            by_base.setdefault(base_ecosystem(eco), []).append(eco)
        requested.setdefault(eco, []).append(orig)

    def _put(eco: str, res: Dict[str, Any]) -> None:
        for name in requested.get(eco, [eco]):
            results[name] = dict(res)

    osv_dir = cache_dir / "osv"
    for base, ecos in sorted(by_base.items()):
        url = zip_url(base)
        zpath = osv_dir / f"{ecosystem_slug(base)}.all.zip"
        try:
            info = feed_fetch.fetch(url, zpath, allowed_hosts=feed_fetch.ALLOWED_HOSTS["osv"],
                                    max_bytes=feed_fetch.MAX_BYTES["osv"],
                                    validator=feed_fetch.validate_osv_zip, opener=opener,
                                    rate_limit_s=rate_limit_s, timeout=timeout)
            builders = {eco: IndexBuilder(eco, now_fn=now_fn) for eco in ecos}
            for _name, obj in feed_fetch.iter_zip_json(zpath):
                for b in builders.values():
                    b.add(obj)
            manifest = load_manifest(cache_dir)
            for eco, b in builders.items():
                if b.records == 0:
                    # Nothing published for this release (or a misspelt name): never write an
                    # empty index that would make the host look checked and clean.
                    _put(eco, {"ok": False, "note_key": NOTE_SYNC_UNSUPPORTED, "records": 0,
                               "file": None, "error": "no advisories for this release"})
                    continue
                doc = b.result()
                doc["zip_sha256"] = info["sha256"]
                path = index_path(cache_dir, eco)
                _write_json_atomic(path, doc)
                manifest["ecosystems"][eco] = {"file": path.name, "fetched_at": stamp,
                                               "zip_sha256": info["sha256"], "records": b.records,
                                               "url": url}
                _put(eco, {"ok": True, "note_key": NOTE_SYNC_OK, "records": b.records,
                           "file": path.name, "error": None})
            _write_json_atomic(cache_dir / MANIFEST_REL, manifest)
        except (feed_fetch.FeedError, OSError, ValueError) as exc:
            for eco in ecos:
                _put(eco, {"ok": False, "note_key": NOTE_SYNC_FAILED, "records": 0,
                           "file": None, "error": str(exc)[:300]})
        finally:
            try:
                if zpath.exists():
                    zpath.unlink()  # zips are never kept (design 3.10)
            except OSError:
                pass
    return {"ok": bool(results) and all(r["ok"] for r in results.values()),
            "fetched_at": stamp, "ecosystems": results}


# ------------------------------------------------------------------------------------ evaluation

def _cmp(ecosystem: str, a: Any, b: Any) -> Optional[int]:
    if not isinstance(a, str) or not isinstance(b, str):
        return None
    return evr.compare(ecosystem, a, b)


def affected(installed: str, entry: Dict[str, Any], ecosystem: str) -> Optional[bool]:
    """``True`` affected, ``False`` not affected, ``None`` unknown (unknown ecosystem, an
    unparseable version, or an entry with no usable range data). Affected if
    ``introduced <= v < fixed``, ``introduced <= v <= last_affected``, ``introduced <= v`` with no
    closing event, or ``v`` listed in ``versions``. ``introduced "0"`` means from the start."""
    if evr.comparator_for(ecosystem) is None or _cmp(ecosystem, installed, installed) is None:
        return None
    if not isinstance(entry, dict) or entry.get("unordered"):
        return None
    unknown = False
    versions = entry.get("versions") or []
    ranges = entry.get("ranges") or []
    if not versions and not ranges:
        return None
    for v in versions:
        c = _cmp(ecosystem, installed, v)
        if c is None:
            unknown = True
        elif c == 0:
            return True
    for rng in ranges:
        if not isinstance(rng, dict):
            unknown = True
            continue
        intro = rng.get("introduced", "0")
        if intro not in ("0", "", None):
            c = _cmp(ecosystem, installed, intro)
            if c is None:
                unknown = True
                continue
            if c < 0:
                continue
        if "fixed" in rng:
            c = _cmp(ecosystem, installed, rng["fixed"])
            if c is None:
                unknown = True
            elif c < 0:
                return True
        elif "last_affected" in rng:
            c = _cmp(ecosystem, installed, rng["last_affected"])
            if c is None:
                unknown = True
            elif c <= 0:
                return True
        else:
            return True
    return None if unknown else False


def _fix_for(installed: str, entry: Dict[str, Any], ecosystem: str, is_affected: bool) -> Optional[str]:
    """Affected: the ``fixed`` bound of the interval containing ``installed`` (``None`` = no
    vendor fix yet). Not affected: the highest ``fixed`` bound at or below ``installed``."""
    best: Optional[str] = None
    for rng in entry.get("ranges") or []:
        if not isinstance(rng, dict) or "fixed" not in rng:
            continue
        fx = rng["fixed"]
        intro = rng.get("introduced", "0")
        if is_affected:
            lo = True if intro in ("0", "", None) else (_cmp(ecosystem, installed, intro) or 0) >= 0
            if lo and _cmp(ecosystem, installed, fx) == -1:
                if best is None or _cmp(ecosystem, fx, best) == 1:
                    best = fx
        else:
            c = _cmp(ecosystem, fx, installed)
            if c is not None and c <= 0 and (best is None or _cmp(ecosystem, fx, best) == 1):
                best = fx
    return best


def _pkg_version(pkg: Dict[str, Any]) -> Optional[str]:
    v = pkg.get("version")
    if not isinstance(v, str) or not v.strip():
        return None
    v = v.strip()
    if pkg.get("origin") == "rpm":
        rel = pkg.get("release")
        if isinstance(rel, str) and rel and not v.endswith("-" + rel) and "-" not in v:
            v = f"{v}-{rel}"
        ep = pkg.get("epoch")
        if ep not in (None, "", "0", 0, "(none)") and ":" not in v:
            v = f"{ep}:{v}"
    return v


_DPKG_KERNEL_RE = re.compile(r"^linux-image-(?:unsigned-)?(\d.*)$")
_RPM_KERNEL_NAMES = ("kernel", "kernel-core", "kernel-default", "kernel-uek", "kernel-uek-core",
                     "kernel-rt", "kernel-rt-core", "kernel-64k", "kernel-64k-core")
_RPM_KERNEL_SOURCE_RE = re.compile(r"^kernel(?:-uek|-rt|-64k)?$")
_DEBIAN_SIGNED_RE = re.compile(r"^linux-signed-(?:amd64|arm64|i386)$")
_APK_KERNEL_RE = re.compile(r"^linux-(lts|virt|edge|rpi\d*)$")


def _is_kernel_image(pkg: Dict[str, Any]) -> bool:
    name = pkg.get("name") or ""
    origin = pkg.get("origin")
    if origin == "dpkg":
        return bool(_DPKG_KERNEL_RE.match(name))
    if origin == "rpm":
        return name in _RPM_KERNEL_NAMES
    if origin == "apk":
        return bool(_APK_KERNEL_RE.match(name))
    return False


def _is_running_kernel(pkg: Dict[str, Any], uname: str) -> bool:
    name = pkg.get("name") or ""
    origin = pkg.get("origin")
    if origin == "dpkg":
        m = _DPKG_KERNEL_RE.match(name)
        return bool(m) and m.group(1) == uname
    if origin == "rpm":
        ver = pkg.get("version") or ""
        rel = pkg.get("release")
        vr = f"{ver}-{rel}" if isinstance(rel, str) and rel and "-" not in ver else ver
        vr = vr.split(":", 1)[-1]
        if uname == vr or uname.startswith(vr + "."):
            return True
        stripped = uname.rsplit("-", 1)[0] if "-" in uname else uname
        return bool(stripped) and stripped.count("-") >= 1 and (vr == stripped or vr.startswith(stripped + "."))
    if origin == "apk":
        parts = uname.split("-")
        if len(parts) < 2:
            return False
        if (pkg.get("version") or "") != f"{parts[0]}-r{parts[1]}":
            return False
        return len(parts) < 3 or name == f"linux-{parts[2]}"
    return False


def _lookup_keys(pkg: Dict[str, Any], index: Dict[str, Any]) -> List[str]:
    """Index keys to try for an installed package: source name, binary name, the binary->source
    map from the advisories, and the kernel source for signed kernel source packages: Debian's
    ``linux-signed-{amd64,arm64,i386}`` -> ``linux``; Ubuntu's ``linux-signed[-<flavour>]`` ->
    ``linux[-<flavour>]`` (e.g. ``linux-signed-hwe-6.5`` -> ``linux-hwe-6.5``, never bare
    ``linux`` for a flavour)."""
    packages = index.get("packages") or {}
    binaries = index.get("binaries") or {}
    cands: List[str] = []
    for k in (pkg.get("source_name"), pkg.get("name")):
        if isinstance(k, str) and k:
            cands.append(k)
    name = pkg.get("name")
    if isinstance(name, str) and isinstance(binaries.get(name), list):
        cands.extend(binaries[name])
    src = pkg.get("source_name") or ""
    if pkg.get("origin") == "dpkg" and isinstance(src, str) and src.startswith("linux-signed"):
        cands.append("linux" if _DEBIAN_SIGNED_RE.match(src) else "linux" + src[len("linux-signed"):])
    out = []
    for k in cands:
        if k in packages and k not in out:
            out.append(k)
    return out


def _is_kernel_family(pkg: Dict[str, Any], index: Dict[str, Any], image_keys: set) -> bool:
    """A package built from the kernel source (image, modules, headers, ...). These are judged
    only through the running image; the rest only feed ``reboot_pending``."""
    if _is_kernel_image(pkg):
        return True
    if image_keys and image_keys.intersection(_lookup_keys(pkg, index)):
        return True
    src = pkg.get("source_name")
    src = src if isinstance(src, str) else ""
    origin = pkg.get("origin")
    if origin == "dpkg":
        return src == "linux" or src.startswith("linux-signed")
    if origin == "rpm":
        return bool(_RPM_KERNEL_SOURCE_RE.match(src))
    if origin == "apk":
        return bool(_APK_KERNEL_RE.match(src))
    return False


def _group_name(pkg: Dict[str, Any], keys: List[str]) -> str:
    if keys:
        return keys[0]
    return str(pkg.get("source_name") or pkg.get("name") or "")


def _host_ecosystem(host: Dict[str, Any]) -> Optional[str]:
    """os-release fields win (this module's verified table); a stored ``osv_ecosystem`` is only
    a fallback and is normalised (see :func:`normalize_ecosystem`)."""
    osd = host.get("os") if isinstance(host.get("os"), dict) else {}
    derived = ecosystem_from_os_release(osd)
    if derived:
        return derived
    eco = osd.get("osv_ecosystem")
    if isinstance(eco, str) and eco:
        return normalize_ecosystem(eco)
    return None


def _choose_entries(entries: List[Dict[str, Any]], esm_host: bool) -> Tuple[List[Dict[str, Any]], bool]:
    base = [e for e in entries if not e.get("pro")]
    pro = [e for e in entries if e.get("pro")]
    if pro and (esm_host or not base):
        return pro, True
    return base, False


def _max_version(ecosystem: str, versions: Iterable[Optional[str]]) -> Optional[str]:
    best = None
    for v in versions:
        if not v:
            continue
        if best is None or _cmp(ecosystem, v, best) == 1:
            best = v
    return best


def _max_severity(values: Iterable[Optional[str]]) -> Optional[str]:
    best = None
    for v in values:
        if v in _SEVERITY_ORDER and (best is None or _SEVERITY_ORDER[v] > _SEVERITY_ORDER[best]):
            best = v
    return best


def evaluate_host(host: Dict[str, Any], index: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Evaluate one ``software-inventory.json`` host against an OSV index.

    Returns ``{"ecosystem", "source", "status": "ok|no_data|unknown", "note_keys": [...],
    "results": [per (source package, vulnerability id)], "cves": {CVE: host-vuln-status entry},
    "groups": [...], "reboot_pending": bool, "packages_evaluated": int, "packages_unknown": int,
    "truncated_cves": int}``. ``results`` rows: ``package`` (source/index key), ``binaries``,
    ``installed``, ``id`` (CVE, or the advisory id when the advisory names no CVE), ``cve``,
    ``status`` (vulnerable|patched|unknown), ``fixed`` (``None`` = no vendor fix yet),
    ``advisory``, ``advisories``, ``severity``, ``cvss``, ``authoritative``, ``origin``,
    ``kernel``, ``reboot_pending``, ``fix_channel`` (``"ubuntu-pro"`` when the fix comes from
    Ubuntu Pro/ESM).
    """
    eco = _host_ecosystem(host if isinstance(host, dict) else {})
    source = f"osv:{eco}" if eco else "osv"
    out: Dict[str, Any] = {"ecosystem": eco, "source": source, "status": "ok", "note_keys": [],
                           "results": [], "cves": {}, "groups": [], "reboot_pending": False,
                           "packages_evaluated": 0, "packages_unknown": 0, "truncated_cves": 0}
    if not eco or not is_supported(eco):
        out["status"] = "unknown"
        out["note_keys"].append(NOTE_UNKNOWN_ECOSYSTEM)
        return out
    if not isinstance(index, dict) or not isinstance(index.get("packages"), dict):
        out["status"] = "no_data"
        out["note_keys"].append(NOTE_MISSING)
        return out
    if index.get("ecosystem") != eco:
        out["status"] = "no_data"
        out["note_keys"].append(NOTE_INDEX_MISMATCH)
        return out
    if index.get("records") == 0 or not index["packages"]:
        # An empty index means nothing was downloaded for this release; never report "ok".
        out["status"] = "no_data"
        out["note_keys"].append(NOTE_MISSING)
        return out

    pkgs = [p for p in (host.get("packages") or [])
            if isinstance(p, dict) and p.get("origin") in PKG_ORIGINS and _pkg_version(p)]
    esm_host = eco.startswith("Ubuntu:") and any("+esm" in (_pkg_version(p) or "") for p in pkgs)
    osd = host.get("os") if isinstance(host.get("os"), dict) else {}
    uname = osd.get("kernel_running") if isinstance(osd.get("kernel_running"), str) else ""

    # Kernel family: every package built from the kernel source (images, modules, headers...).
    # Only the running image is judged; the other members only feed reboot_pending.
    images = [p for p in pkgs if _is_kernel_image(p)]
    image_keys: set = set()
    for p in images:
        image_keys.update(_lookup_keys(p, index))
    family = [p for p in pkgs if _is_kernel_family(p, index, image_keys)]
    running = [p for p in images if uname and _is_running_kernel(p, uname)]
    kernel_eval: List[Dict[str, Any]] = []
    kernel_other: List[Dict[str, Any]] = []
    kernel_guess = False
    if family:
        if running:
            kernel_eval = running[:1]
            kernel_other = [p for p in family if p is not running[0]]
        else:
            # Running kernel not identified: check the newest installed image (or family member)
            # and say so. A guess never rules anything out (patched -> unknown, not authoritative).
            newest = None
            for p in (images or family):
                if newest is None or _cmp(eco, _pkg_version(p), _pkg_version(newest)) == 1:
                    newest = p
            kernel_eval = [newest] if newest is not None else []
            kernel_guess = True
            out["note_keys"].append(NOTE_KERNEL_UNKNOWN)
    to_eval = [p for p in pkgs if not any(p is f for f in family)] + kernel_eval

    packages_idx = index["packages"]
    # (group, vuln id) -> merged row
    rows: Dict[Tuple[str, str], Dict[str, Any]] = {}
    any_unparseable = False
    for pkg in to_eval:
        keys = _lookup_keys(pkg, index)
        if not keys:
            continue
        installed = _pkg_version(pkg)
        sv = pkg.get("source_version")
        if (pkg.get("origin") == "dpkg" and keys[0] == pkg.get("source_name")
                and isinstance(sv, str) and sv.strip()):
            # Debian/Ubuntu OSV ranges are written against the SOURCE version; a binary matched
            # through its source name is compared with the source version (binaries such as
            # dmsetup from lvm2 carry their own, unrelated version numbers).
            installed = sv.strip()
        out["packages_evaluated"] += 1
        if _cmp(eco, installed, installed) is None:
            out["packages_unknown"] += 1
            any_unparseable = True
        group = _group_name(pkg, keys)
        is_kernel = any(pkg is k for k in kernel_eval)
        # Collect entries per vulnerability id (CVE, else advisory id).
        per_vuln: Dict[str, List[Dict[str, Any]]] = {}
        seen = set()
        for k in keys:
            for e in packages_idx.get(k) or []:
                if not isinstance(e, dict):
                    continue
                sig = (e.get("id"), json.dumps(e.get("ranges"), sort_keys=True), bool(e.get("pro")))
                if sig in seen:
                    continue
                seen.add(sig)
                ids = e.get("cves") or [e.get("id")]
                for vid in ids:
                    if isinstance(vid, str) and vid:
                        per_vuln.setdefault(vid, []).append(e)
        for vid, entries in per_vuln.items():
            chosen, via_pro = _choose_entries(entries, esm_host)
            verdicts = [(e, affected(installed, e, eco)) for e in chosen]
            if any(v is True for _e, v in verdicts):
                status = "vulnerable"
                hits = [e for e, v in verdicts if v is True]
                fixes = [_fix_for(installed, e, eco, True) for e in hits]
                fixed = _max_version(eco, fixes) if any(fixes) else None
            elif any(v is None for _e, v in verdicts) or not verdicts:
                status = "unknown"
                hits = chosen
                fixed = None
                any_unparseable = True
            else:
                status = "patched"
                hits = chosen
                fixed = _max_version(eco, (_fix_for(installed, e, eco, False) for e in hits))
            if is_kernel and kernel_guess and status == "patched":
                status = "unknown"  # guessed kernel: never rule out
                fixed = None
            reboot = False
            if status == "vulnerable" and is_kernel and kernel_other:
                for other in kernel_other:
                    ov = _pkg_version(other)
                    others = [affected(ov, e, eco) for e in chosen]
                    if others and all(o is False for o in others):
                        reboot = True
                        break
            advisories = sorted({str(e.get("id")) for e in hits if e.get("id")})
            cvss_vals = [e.get("cvss") for e in hits if isinstance(e.get("cvss"), (int, float))]
            row = {
                "package": group,
                "binaries": [pkg.get("name")],
                "installed": installed,
                "id": vid,
                "cve": vid if CVE_RE.match(vid) else None,
                "status": status,
                "fixed": fixed,
                "advisory": advisories[0] if advisories else None,
                "advisories": advisories,
                "severity": _max_severity(e.get("severity") for e in hits),
                "cvss": max(cvss_vals) if cvss_vals else None,
                "authoritative": (status in ("vulnerable", "patched") and pkg.get("origin") in PKG_ORIGINS
                                  and not (is_kernel and kernel_guess)),
                "origin": pkg.get("origin"),
                "kernel": is_kernel,
                "reboot_pending": reboot,
                "fix_channel": "ubuntu-pro" if via_pro else None,
            }
            key = (group, vid)
            prev = rows.get(key)
            if prev is None:
                rows[key] = row
            else:
                _merge_row(prev, row, eco)
    if any_unparseable:
        out["note_keys"].append(NOTE_UNPARSEABLE)

    results = sorted(rows.values(), key=lambda r: (r["package"], r["id"]))
    out["results"] = results
    out["reboot_pending"] = any(r["reboot_pending"] for r in results)
    if out["reboot_pending"]:
        out["note_keys"].append(NOTE_REBOOT_PENDING)
    out["cves"], out["truncated_cves"] = _cve_map(results, source)
    out["groups"] = group_results(results, eco)
    return out


_STATUS_RANK = {"vulnerable": 3, "unknown": 2, "patched": 1}


def _merge_row(prev: Dict[str, Any], row: Dict[str, Any], eco: str) -> None:
    """Two binaries of the same source package: the worse status wins; binaries are listed."""
    for b in row["binaries"]:
        if b not in prev["binaries"]:
            prev["binaries"].append(b)
    if _STATUS_RANK[row["status"]] > _STATUS_RANK[prev["status"]]:
        binaries = prev["binaries"]
        prev.clear()
        prev.update(row)
        prev["binaries"] = binaries
    elif row["status"] == prev["status"] == "vulnerable":
        if prev["fixed"] or row["fixed"]:
            # within one source package a known fix wins over "no fix yet"
            prev["fixed"] = _max_version(eco, [prev["fixed"], row["fixed"]])
        prev["reboot_pending"] = prev["reboot_pending"] or row["reboot_pending"]


def _cve_map(results: List[Dict[str, Any]], source: str) -> Tuple[Dict[str, Dict[str, Any]], int]:
    """host-vuln-status (design 3.6) ``cves`` map: one entry per CVE; when a CVE touches several
    source packages the worst status is kept and every package is listed in ``packages``."""
    cves: Dict[str, Dict[str, Any]] = {}
    for r in results:
        cve = r["cve"]
        if not cve:
            continue
        entry = {"status": r["status"], "authoritative": r["authoritative"], "source": source,
                 "package": r["package"], "installed": r["installed"], "fixed": r["fixed"],
                 "advisory": r["advisory"], "origin": r["origin"], "kb": None,
                 "severity": r["severity"], "cvss": r["cvss"],
                 "fix_available": r["status"] == "vulnerable" and r["fixed"] is not None,
                 "reboot_pending": r["reboot_pending"], "packages": [r["package"]]}
        prev = cves.get(cve)
        if prev is None:
            cves[cve] = entry
            continue
        pk = prev["packages"] + [p for p in entry["packages"] if p not in prev["packages"]]
        if _STATUS_RANK[entry["status"]] > _STATUS_RANK[prev["status"]]:
            cves[cve] = entry
        cves[cve]["packages"] = pk
    truncated = 0
    if len(cves) > MAX_CVES_PER_HOST:
        keep = sorted(cves, key=lambda c: (-_STATUS_RANK[cves[c]["status"]], c))[:MAX_CVES_PER_HOST]
        truncated = len(cves) - len(keep)
        cves = {c: cves[c] for c in sorted(keep)}
    return cves, truncated


def group_results(results: List[Dict[str, Any]], ecosystem: str) -> List[Dict[str, Any]]:
    """Vulnerable rows grouped per source package (design 4.3, owner decision 7).

    ``kind: "fix_available"`` - at least one fixed version exists; ``fixed_version`` is the
    highest fixed version needed. ``kind: "no_fix"`` - affected with no vendor fix yet; these
    are ALWAYS returned (no KEV/CVSS threshold) so every one becomes a finding. A package with
    both kinds yields two groups. Order: severity desc, then package, then kind."""
    groups: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for r in results:
        if r["status"] != "vulnerable":
            continue
        kind = "fix_available" if r["fixed"] else "no_fix"
        g = groups.setdefault((r["package"], kind), {
            "package": r["package"], "kind": kind, "installed": r["installed"], "ids": [],
            "cves": [], "advisories": [], "fixed_version": None, "severity": None, "cvss": None,
            "origin": r["origin"], "kernel": False, "reboot_pending": False, "fix_channel": None,
            "authoritative": True})
        g["ids"].append(r["id"])
        if r["cve"]:
            g["cves"].append(r["cve"])
        for a in r["advisories"]:
            if a not in g["advisories"]:
                g["advisories"].append(a)
        if r["fixed"]:
            g["fixed_version"] = _max_version(ecosystem, [g["fixed_version"], r["fixed"]])
        g["severity"] = _max_severity([g["severity"], r["severity"]])
        if isinstance(r["cvss"], (int, float)):
            g["cvss"] = r["cvss"] if g["cvss"] is None else max(g["cvss"], r["cvss"])
        g["kernel"] = g["kernel"] or r["kernel"]
        g["reboot_pending"] = g["reboot_pending"] or r["reboot_pending"]
        g["fix_channel"] = g["fix_channel"] or r["fix_channel"]
        g["authoritative"] = g["authoritative"] and r["authoritative"]
    out = list(groups.values())
    for g in out:
        g["ids"].sort()
        g["cves"].sort()
        g["advisories"].sort()
        g["count"] = len(g["ids"])
    out.sort(key=lambda g: (-_SEVERITY_ORDER.get(g["severity"] or "None", 0), g["package"], g["kind"]))
    return out


def host_status(host: Dict[str, Any], index: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """CVE -> host-vuln-status entry (design 3.6) for one host. ``{}`` when the ecosystem is
    unknown or the index is missing/mismatched (callers record the source note via
    :func:`evaluate_host`)."""
    return evaluate_host(host, index)["cves"]


__all__ = [
    "BASE", "SUPPORTED_ECOSYSTEMS", "IndexBuilder", "affected", "base_ecosystem", "build_index",
    "cve_ids", "ecosystem_from_os_release", "ecosystem_slug", "evaluate_host", "group_results",
    "host_status", "index_path", "is_supported", "load_index", "load_manifest", "normalize_ecosystem",
    "sync",
    "ubuntu_pro_ecosystem", "zip_url",
]
