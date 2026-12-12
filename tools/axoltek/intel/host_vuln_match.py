# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Credentialed vulnerability matching: installed software -> per-host CVE status + grouped findings.

Credentialed-depth design sections 2.18, 3.6, 4.1-4.4 (binding contract
``docs/CREDENTIALED-DEPTH-DESIGN.md``); owner decisions 6 and 7.

Inputs (offline, no target contact, no network):
  * ``assets/**/software-inventory.json`` (recursive glob, so distributed layouts work), merged per IP:
    the newest reachable credentialed entry wins.
  * Runtime vulnerability content under the intel cache: ``msrc/index.json`` (Windows OS),
    ``osv/<slug>.index.json`` (Linux distribution packages), ``nvd/product-index.json`` (Windows
    programs only), plus optional ``cisa_kev.json`` / ``epss.csv`` for choosing the primary CVE.
  * ``data/vuln-match/windows-software-cpe.json`` (Windows uninstall entry -> CPE vendor:product) and
    ``data/vuln-match/cpe-to-distro-packages.json`` (explains earlier banner matches on Linux hosts).

Matching rules:
  1. Windows OS -> MSRC (``intel/msrc.evaluate_host``; authoritative per msrc).
  2. Linux packages -> OSV for the host's release (``intel/osv.evaluate_host``). Linux packages are
     NEVER matched against NVD (distribution backports would give false positives).
  3. Windows programs (HKLM/HKCU uninstall entries mapped through ``windows-software-cpe.json``) -> the
     local NVD index. ``confirmed (credentialed)`` and authoritative only when the mapping is ``exact``,
     the entry is from HKLM and the NVD rule is known to apply on Windows (rule ``platforms``); otherwise
     ``likely (credentialed version)``. HKCU (per-user) entries never yield ``patched`` and are never
     authoritative. A CVE listed under several products is judged per product (one vulnerable product
     always gives a finding); per host, statuses combine by rank and ``patched`` is authoritative only
     when every product/source says authoritative patched.
  4. Every vulnerable CVE becomes part of a finding; unfixed Linux CVEs (no vendor fix yet) ALWAYS
     become findings, one per host + source package (owner decision 7).

Outputs: ``assets/host-vuln-status.json`` (schema ``axoltek.host-vuln-status/1``), ``findings/f-vuln-cred-NN-*.md``
(check id ``cve-on-host``, asset key ``<ip>:<primaryCVE>``) and ``cve-on-host`` check results.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple, Union

from . import msrc as _msrc
from . import osv as _osv
from .cpe_match import NvdIndex, _in_range, vcmp

CHECK_ID = "cve-on-host"
COLLECTOR = "host_vuln_match"
COLLECTOR_VERSION = "1.0.0"
STATUS_SCHEMA = "axoltek.host-vuln-status/1"
STATUS_REL = "assets/host-vuln-status.json"
FINDING_PREFIX = "F-VULN-CRED"
# Only this writer's own files: f-vuln-[0-9]* (vuln_correlate) never matches f-vuln-cred-[0-9]*.
OWN_FILE_GLOB = "f-vuln-cred-[0-9]*.md"

CREDENTIALED_COLLECTORS = ("winrm", "ssh", "ssh+sudo")
WINDOWS_APP_ORIGINS = ("hklm64", "hklm32", "hkcu")
HKLM_ORIGINS = ("hklm64", "hklm32")
NVD_SOURCE = "nvd-credentialed"
CONF_CONFIRMED = "confirmed (credentialed)"
CONF_LIKELY = "likely (credentialed version)"
RELATED_CAP = 200
MAX_CVES_PER_HOST = 20_000
TEXT_CAP = 300

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CACHE_DIR = REPO_ROOT / "data" / "intel-cache"
WINDOWS_CPE_PATH = REPO_ROOT / "data" / "vuln-match" / "windows-software-cpe.json"
CPE_DISTRO_PATH = REPO_ROOT / "data" / "vuln-match" / "cpe-to-distro-packages.json"

# CATALOG keys (tools/axoltek/i18n.py, block "B6-host-match").
NOTE_NO_INVENTORY = "vulndata.match_no_inventory"
NOTE_NO_DATA = "vulndata.match_no_data"
NOTE_DONE = "vulndata.match_done"
NOTE_BAD_RUN_ID = "vulndata.match_bad_run_id"
NOTE_NVD_MISSING = "vulndata.nvd_missing"
NOTE_NVD_NO_APPS = "vulndata.nvd_no_apps"
NOTE_NOT_REACHED = "vulndata.match_not_reached"
NOTE_UNSUPPORTED_OS = "vulndata.match_unsupported_os"
TITLE_OSV_FIX = "vulndata.cred_osv_fix_title"
TITLE_OSV_NOFIX = "vulndata.cred_osv_nofix_title"
TITLE_APP = "vulndata.cred_app_title"
REM_OSV_FIX = "vulndata.cred_osv_fix_remediation"
REM_OSV_NOFIX = "vulndata.cred_osv_nofix_remediation"
REM_APP = "vulndata.cred_app_remediation"
REM_APP_NOFIX = "vulndata.cred_app_remediation_nofix"
NOTE_REBOOT = "vulndata.osv_reboot_pending"
REMATCH_DONE = "vulndata.rematch_done"
REMATCH_PARTIAL = "vulndata.rematch_partial"
NOTE_HARDENING_UNAVAILABLE = "vulndata.rematch_hardening_unavailable"
NOTE_PASSED_TRUNCATED = "vulndata.match_passed_truncated"

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_OUTPUT_FILE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}/[A-Za-z0-9_.-]{1,96}$")
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_+-]")
_SEV_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}
_NVD_SEV = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "NONE": "Info"}
_STATUS_RANK = {"vulnerable": 3, "unknown": 2, "no_data": 1, "not_installed": 1, "patched": 0}
_COLLECTOR_RANK = {"ssh+sudo": 2, "winrm": 1, "ssh": 0}
_LINUX_PKG_ORIGINS = ("dpkg", "rpm", "apk")


# --------------------------------------------------------------------------- small helpers

def _one_line(s: Any, cap: int = TEXT_CAP) -> str:
    return " ".join(str(s if s is not None else "").split())[:cap]


def _now(now_fn: Optional[Callable[[], datetime]]) -> datetime:
    dt = now_fn() if now_fn else datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_json(path: Path) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None


def _atomic_write_json(path: Path, doc: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".hvs.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(doc, fh, indent=2, sort_keys=False)
            fh.write("\n")
        os.replace(tmp, path)
    finally:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass


def _catalog(key: str, **params: Any) -> str:
    """English CATALOG text (finding bodies are English; the report translates them later)."""
    try:
        from .. import i18n as _i18n
        text = _i18n.CATALOG.get(key) or key
    except Exception:  # pragma: no cover - i18n is always importable in the repo
        text = key
    try:
        return text.format(**params)
    except (KeyError, IndexError, ValueError):
        return text


def _sev_from_cvss(cvss: Any) -> Optional[str]:
    try:
        c = float(cvss)
    except (TypeError, ValueError):
        return None
    if c >= 9.0:
        return "Critical"
    if c >= 7.0:
        return "High"
    if c >= 4.0:
        return "Medium"
    if c > 0:
        return "Low"
    return None


def _max_sev(values: Iterable[Optional[str]]) -> Optional[str]:
    best = None
    for v in values:
        if v in _SEV_RANK and (best is None or _SEV_RANK[v] > _SEV_RANK[best]):
            best = v
    return best


# --------------------------------------------------------------------------- mapping data

def load_windows_cpe_map(path: Optional[Union[str, Path]] = None) -> List[Dict[str, Any]]:
    """Compiled ``windows-software-cpe.json`` entries (bad rows are skipped, never guessed)."""
    doc = _read_json(Path(path) if path else WINDOWS_CPE_PATH)
    out: List[Dict[str, Any]] = []
    for e in (doc or {}).get("entries") or [] if isinstance(doc, dict) else []:
        if not isinstance(e, dict):
            continue
        m = e.get("match") if isinstance(e.get("match"), dict) else {}
        try:
            name_re = re.compile(str(m.get("display_name_re") or ""), re.IGNORECASE)
            pub_re = re.compile(str(m["publisher_re"]), re.IGNORECASE) if m.get("publisher_re") else None
        except re.error:
            continue
        vendor, product = str(e.get("vendor") or ""), str(e.get("product") or "")
        if not m.get("display_name_re") or not vendor or not product:
            continue
        out.append({"name_re": name_re, "pub_re": pub_re, "vendor": vendor.lower(), "product": product.lower(),
                    "normaliser": str(e.get("version_normaliser") or "dotted"), "exact": e.get("exact") is True})
    return out


def load_cpe_distro_map(path: Optional[Union[str, Path]] = None) -> Dict[str, Dict[str, List[str]]]:
    doc = _read_json(Path(path) if path else CPE_DISTRO_PATH)
    prods = doc.get("products") if isinstance(doc, dict) else None
    out: Dict[str, Dict[str, List[str]]] = {}
    for k, v in (prods or {}).items():
        if isinstance(k, str) and isinstance(v, dict):
            out[k.lower()] = {fmt: [str(x) for x in names if isinstance(x, str)]
                              for fmt, names in v.items() if isinstance(names, list)}
    return out


_DOTTED_RE = re.compile(r"\d+(?:\.\d+)*")


def normalise_version(version: Any, normaliser: str, display_name: Any = None) -> Optional[str]:
    """Windows DisplayVersion -> CPE-comparable version (``None`` = cannot tell, never guessed)."""
    v = _one_line(version, 64)
    if normaliser == "from_name":
        m = _DOTTED_RE.search(_one_line(display_name, 128))
        if not m or "." not in m.group(0):
            return None
        return ".".join(m.group(0).split(".")[:3])
    if not v:
        return None
    if normaliser == "as_is":
        return v
    m = _DOTTED_RE.match(v)
    if not m:
        return None
    parts = m.group(0).split(".")
    if normaliser == "dotted2":
        parts = parts[:2]
    elif normaliser == "dotted3":
        parts = parts[:3]
    elif normaliser != "dotted":
        return None
    return ".".join(parts)


def map_windows_app(pkg: Dict[str, Any], cpe_map: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """First matching mapping row for one uninstall entry, with the normalised version."""
    name = _one_line(pkg.get("name"), 128)
    pub = _one_line(pkg.get("publisher"), 128)
    for row in cpe_map:
        if not row["name_re"].search(name):
            continue
        if row["pub_re"] is not None and not row["pub_re"].search(pub):
            continue
        ver = normalise_version(pkg.get("version"), row["normaliser"], name)
        if not ver:
            return None
        return {"vendor": row["vendor"], "product": row["product"], "version": ver, "exact": row["exact"]}
    return None


# --------------------------------------------------------------------------- inventory

def _valid_ip(v: Any) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(str(v or "").strip()))
    except ValueError:
        return None


def credentialed_hosts(engagement_dir: Union[str, Path]) -> List[Dict[str, Any]]:
    """One software-inventory entry per IP from ``assets/**/software-inventory.json``.

    Only credentialed collectors count. Per IP a reachable entry beats an unreachable one, then the
    newest ``collected_at`` wins (tie: ssh+sudo > winrm > ssh). Non-IP keys are dropped."""
    from axoltek.patch.collector_evidence import load_host_assets
    best: Dict[str, Dict[str, Any]] = {}

    def _rank(h: Dict[str, Any]) -> Tuple[int, str, int]:
        return (1 if str(h.get("reach_status") or "") == "ok" else 0, str(h.get("collected_at") or ""),
                _COLLECTOR_RANK.get(str(h.get("collector") or ""), -1))

    for h in load_host_assets(engagement_dir, "software-inventory.json"):
        if str(h.get("collector") or "") not in CREDENTIALED_COLLECTORS:
            continue
        ip = _valid_ip(h.get("ip"))
        if not ip:
            continue
        h = dict(h, ip=ip)
        cur = best.get(ip)
        if cur is None or _rank(h) > _rank(cur):
            best[ip] = h
    return [best[k] for k in sorted(best, key=lambda s: ipaddress.ip_address(s))]


def _family(host: Dict[str, Any]) -> str:
    osd = host.get("os") if isinstance(host.get("os"), dict) else {}
    fam = str(osd.get("family") or "").strip().lower()
    if fam:
        return fam
    if isinstance(osd.get("win"), dict):
        return "windows"
    return ""


def _host_ecosystem(host: Dict[str, Any]) -> Optional[str]:
    osd = host.get("os") if isinstance(host.get("os"), dict) else {}
    eco = _osv.ecosystem_from_os_release(osd)
    if eco:
        return eco
    stored = osd.get("osv_ecosystem")
    return _osv.normalize_ecosystem(stored) if isinstance(stored, str) and stored else None


# --------------------------------------------------------------------------- evidence pointers

_EVIDENCE_PREF = {
    "linux": ("pkg.dpkg", "pkg.rpm", "pkg.rpm_epoch", "pkg.apk"),
    "windows-os": ("winrm.patch", "winrm.inventory"),
    "windows-apps": ("winrm.inventory",),
}


def _command_records(engagement_dir: Path, run_id: str) -> Tuple[Optional[str], List[Dict[str, Any]]]:
    """(run dir rel path, command records) for ``evidence/**/credentialed/<run_id>/commands.jsonl``."""
    if not isinstance(run_id, str) or not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$", run_id):
        return None, []
    ev = engagement_dir / "evidence"
    if not ev.is_dir():
        return None, []
    for p in sorted(ev.rglob("commands.jsonl")):
        if p.parent.name != run_id or p.parent.parent.name != "credentialed":
            continue
        recs: List[Dict[str, Any]] = []
        try:
            with p.open("r", encoding="utf-8") as fh:
                for line in fh:
                    try:
                        obj = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(obj, dict):
                        recs.append(obj)
        except OSError:
            continue
        rel = p.parent.relative_to(engagement_dir).as_posix()
        return rel, recs
    return None, []


class _Evidence:
    """Resolves the evidence pointer (``<file> sha256:<hex>``) for a host and matcher."""

    def __init__(self, engagement_dir: Path) -> None:
        self.eng = engagement_dir
        self._cache: Dict[str, Tuple[Optional[str], List[Dict[str, Any]]]] = {}

    def pointer(self, host: Dict[str, Any], kind: str) -> str:
        run_id = str(host.get("run_id") or "")
        if run_id not in self._cache:
            self._cache[run_id] = _command_records(self.eng, run_id)
        rel, recs = self._cache[run_id]
        ip = host.get("ip")
        if rel:
            mine = [r for r in recs if str(r.get("host") or "") == ip]
            for cid in _EVIDENCE_PREF.get(kind, ()):
                for r in reversed(mine):
                    if r.get("command_id") != cid:
                        continue
                    out = str(r.get("output_file") or "")
                    sha = str(r.get("stdout_sha256") or "")
                    if _OUTPUT_FILE_RE.match(out) and ".." not in out and _SHA_RE.match(sha):
                        return f"{rel}/{out} sha256:{sha}"
        suffix = f" (credentialed inventory, run {_one_line(run_id, 64)})" if run_id else " (credentialed inventory)"
        return "assets/software-inventory.json" + suffix


# --------------------------------------------------------------------------- feeds

def _load_kev_epss(cache_dir: Path) -> Tuple[Set[str], Dict[str, float]]:
    kev: Set[str] = set()
    epss: Dict[str, float] = {}
    doc = _read_json(cache_dir / "cisa_kev.json")
    if isinstance(doc, dict):
        for v in doc.get("vulnerabilities") or []:
            if isinstance(v, dict):
                c = str(v.get("cveID") or "").strip().upper()
                if _CVE_RE.match(c):
                    kev.add(c)
    p = cache_dir / "epss.csv"
    if p.is_file():
        try:
            from .epss import EpssCatalog
            cat = EpssCatalog.from_file(p)
            epss = {k: float(r.epss_score) for k, r in getattr(cat, "_entries", {}).items()}
        except Exception:
            epss = {}
    return kev, epss


def _nvd_as_of(cache_dir: Path) -> Optional[str]:
    man = _read_json(cache_dir / "manifest.json")
    src = ((man or {}).get("sources") or {}).get("nvd") if isinstance(man, dict) else None
    if isinstance(src, dict) and isinstance(src.get("fetched_at"), str) and src["fetched_at"]:
        return src["fetched_at"]
    p = cache_dir / "nvd" / "product-index.json"
    try:
        return _iso(datetime.fromtimestamp(p.stat().st_mtime, tz=timezone.utc))
    except OSError:
        return None


def _osv_as_of(cache_dir: Path, eco: str, index: Optional[Dict[str, Any]]) -> Optional[str]:
    man = _osv.load_manifest(cache_dir)
    ent = (man.get("ecosystems") or {}).get(eco)
    if isinstance(ent, dict) and ent.get("fetched_at"):
        return str(ent["fetched_at"])
    if isinstance(index, dict) and index.get("built"):
        return str(index["built"])
    return None


# --------------------------------------------------------------------------- Windows programs (NVD)

def _rule_bounded(r: Dict[str, Any]) -> bool:
    exact = r.get("exact")
    if exact and exact not in ("*", "-"):
        return True
    return any(r.get(k) for k in ("versionStartIncluding", "versionStartExcluding",
                                  "versionEndIncluding", "versionEndExcluding"))


def _status_rank(e: Optional[Dict[str, Any]]) -> int:
    return _STATUS_RANK.get(str((e or {}).get("status") or ""), _STATUS_RANK["unknown"])


def _combine(cur: Optional[Dict[str, Any]], new: Dict[str, Any]) -> Dict[str, Any]:
    """Combine two status entries for one CVE on one host (different products or sources).

    The higher status rank wins (vulnerable > unknown > no_data/not_installed > patched). On a tie,
    ``vulnerable`` is authoritative when either entry is (the authoritative one is kept); any other status is
    authoritative only when BOTH entries are, so ``patched`` is authoritative only when every contributor says
    authoritative patched."""
    if cur is None:
        return dict(new)
    rc, rn = _status_rank(cur), _status_rank(new)
    if rn > rc:
        return dict(new)
    if rn < rc:
        return cur
    if cur.get("status") == "vulnerable":
        if new.get("authoritative") is True and cur.get("authoritative") is not True:
            return dict(new)
        return cur
    out = dict(cur)
    out["authoritative"] = cur.get("authoritative") is True and new.get("authoritative") is True
    return out


# CPE 2.3 formatted strings backslash-escape these characters in vendor/product (e.g. ``notepad\+\+``);
# nvd_build keeps the raw escaped text as the index key, so both spellings are looked up.
_CPE_SPECIAL_RE = re.compile(r"([\\+!\"#$%&'()*,/:;<=>?@\[\]^`{|}~])")


def _cpe_escaped(text: str) -> str:
    return _CPE_SPECIAL_RE.sub(r"\\\1", text)


def _rule_platform(r: Dict[str, Any]) -> str:
    """``windows`` (rule applies on Windows / no restriction), ``other`` (platforms listed, none Windows) or
    ``unknown`` (the index rule carries no platform information: target_sw / AND-node "running on")."""
    plats = r.get("platforms")
    if not isinstance(plats, list):
        return "unknown"
    if not plats:
        return "windows"
    for p in plats:
        s = str(p or "").strip().lower()
        if s in ("", "*", "-") or "windows" in s:
            return "windows"
    return "other"


def evaluate_windows_apps(host: Dict[str, Any], nvd: Optional[NvdIndex],
                          cpe_map: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Windows uninstall entries -> NVD (never Linux packages).

    Returns ``{"evaluated": bool, "note_key", "cves": {CVE: entry}, "by_product": {vendor:product: {CVE:
    entry}}, "products": {vendor:product: info}}``. ``by_product`` keeps every product's own result (used for
    findings); ``cves`` is the per-host view combined with :func:`_combine`.
    Per CVE and product: any installed copy in an affected range -> ``vulnerable`` (authoritative when at least
    one vulnerable copy is an exact HKLM mapping AND a hit rule is known to apply on Windows); every rule bounded
    and no copy affected -> ``patched`` (authoritative only when every copy is an exact HKLM mapping); HKCU copies
    or unbounded rules -> ``unknown`` (never ``patched``). Rules whose ``platforms`` exclude Windows are
    skipped; rules without platform information cap a vulnerable result at ``likely``."""
    out: Dict[str, Any] = {"evaluated": False, "note_key": None, "cves": {}, "by_product": {}, "products": {}}
    if nvd is None or not nvd.loaded:
        out["note_key"] = NOTE_NVD_MISSING
        return out
    installs: Dict[str, List[Dict[str, Any]]] = {}
    for pkg in host.get("packages") or []:
        if not isinstance(pkg, dict) or pkg.get("origin") not in WINDOWS_APP_ORIGINS:
            continue
        m = map_windows_app(pkg, cpe_map)
        if not m:
            continue
        key = f"{m['vendor']}:{m['product']}"
        installs.setdefault(key, []).append(dict(m, origin=pkg.get("origin"),
                                                 display_name=_one_line(pkg.get("name"), 128)))
    if not installs:
        out["note_key"] = NOTE_NVD_NO_APPS
        return out
    out["evaluated"] = True
    for key, copies in sorted(installs.items()):
        rules = list(nvd.index.get(key) or [])
        vendor, _, product = key.partition(":")
        esc_key = f"{_cpe_escaped(vendor)}:{_cpe_escaped(product)}"
        if esc_key != key:
            rules += list(nvd.index.get(esc_key) or [])
        by_cve: Dict[str, List[Dict[str, Any]]] = {}
        for r in rules:
            if isinstance(r, dict) and _rule_platform(r) != "other":   # e.g. Android/iOS/macOS-only rules
                c = str(r.get("cve") or "").strip().upper()
                if _CVE_RE.match(c):
                    by_cve.setdefault(c, []).append(r)
        out["products"][key] = {"copies": copies, "rules": len(rules)}
        per: Dict[str, Dict[str, Any]] = {}
        for cve, crules in by_cve.items():
            best: Optional[Dict[str, Any]] = None
            for cp in copies:
                hits = [r for r in crules if _in_range(cp["version"], r)]
                hkcu = cp["origin"] == "hkcu"
                if hits:
                    fixed_vals = [str(r.get("versionEndExcluding")) for r in hits if r.get("versionEndExcluding")]
                    fixed = None
                    for f in fixed_vals:
                        if fixed is None or vcmp(f, fixed) > 0:
                            fixed = f
                    sev = _max_sev(_NVD_SEV.get(str(r.get("baseSeverity") or "").upper()) for r in hits) or "Medium"
                    on_windows = any(_rule_platform(r) == "windows" for r in hits)
                    status, auth = "vulnerable", bool(cp["exact"] and not hkcu and on_windows)
                elif all(_rule_bounded(r) for r in crules) and not hkcu:
                    fixed, sev = None, None
                    status, auth = "patched", bool(cp["exact"])
                else:
                    fixed, sev = None, None
                    status, auth = "unknown", False   # HKCU never yields patched; unbounded rules cannot decide
                entry = {"status": status, "authoritative": auth, "source": NVD_SOURCE, "package": key,
                         "installed": cp["version"], "fixed": fixed, "advisory": None, "origin": cp["origin"],
                         "kb": None, "severity": sev, "cvss": None, "exact": bool(cp["exact"]),
                         "display_name": cp["display_name"]}
                if best is None or _STATUS_RANK[status] > _STATUS_RANK[best["status"]]:
                    best = entry
                elif status == best["status"] == "patched" and not auth:
                    best["authoritative"] = False   # every copy must be authoritatively patched
                elif status == best["status"] == "vulnerable" and auth and not best["authoritative"]:
                    best = entry   # one authoritative vulnerable copy is enough; report that copy
            if best is not None:
                per[cve] = best
                out["cves"][cve] = _combine(out["cves"].get(cve), best)
        out["by_product"][key] = per
    return out


def _app_groups(apps: Dict[str, Any]) -> List[Dict[str, Any]]:
    """One group per host + (vendor, product) with vulnerable CVEs (built from the per-product results, so a
    CVE shared by several products is reported for each vulnerable product)."""
    by: Dict[str, List[Tuple[str, Dict[str, Any]]]] = {}
    for key, per in (apps.get("by_product") or {}).items():
        for cve, e in per.items():
            if e["status"] == "vulnerable":
                by.setdefault(key, []).append((cve, e))
    groups = []
    for key, items in sorted(by.items()):
        fixed = None
        for _c, e in items:
            if e["fixed"] and (fixed is None or vcmp(e["fixed"], fixed) > 0):
                fixed = e["fixed"]
        installed = sorted({e["installed"] for _c, e in items})
        origins = sorted({e["origin"] for _c, e in items})
        confirmed = all(e["authoritative"] for _c, e in items)
        groups.append({"source": NVD_SOURCE, "kind": "app", "package": key,
                       "cves": {c: e for c, e in items}, "severity": _max_sev(e["severity"] for _c, e in items) or "Medium",
                       "cvss": None, "installed": ", ".join(installed), "fixed": fixed, "origins": origins,
                       "confidence": CONF_CONFIRMED if confirmed else CONF_LIKELY,
                       "display_name": items[0][1].get("display_name") or key})
    return groups


# --------------------------------------------------------------------------- earlier findings / lifecycle keys

def _parse_kv_text(text: str) -> Dict[str, str]:
    kv: Dict[str, str] = {}
    for line in text.lstrip("﻿").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            kv.setdefault(k.strip(), v.strip())
    return kv


def _parse_kv(path: Path) -> Optional[Dict[str, str]]:
    try:
        return _parse_kv_text(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError):
        return None


_KEY_CVE_RE = re.compile(r":(CVE-\d{4}-\d{4,7})(?::|$)", re.IGNORECASE)


def _ip_cve_from_key(asset_key: Any) -> Optional[Tuple[str, str]]:
    """``<ip>:<CVE>[:<suffix>]`` -> (ip, CVE); IPv6 addresses (which contain colons) are handled."""
    s = str(asset_key or "").strip()
    m = _KEY_CVE_RE.search(s)
    if not m:
        return None
    ip = _valid_ip(s[:m.start()])
    return (ip, m.group(1).upper()) if ip else None


def _known_cve_keys(engagement_dir: Path) -> Dict[str, Set[str]]:
    """ip -> ``cve-on-host`` asset keys the lifecycle already knows: earlier banner (f-vuln-NN) and credentialed
    (f-vuln-cred-NN) findings and ``lifecycle/triage.json`` entries. Only these keys are worth reporting as
    passed; listing every patched CVE would overflow the check-results key cap on real engagements."""
    keys: Set[str] = set()
    fdir = engagement_dir / "findings"
    if fdir.is_dir():
        for p in sorted(fdir.glob("f-vuln-*.md")):
            kv = _parse_kv(p)
            if kv and kv.get("check_id") == CHECK_ID and kv.get("asset_key"):
                keys.add(kv["asset_key"])
    try:
        from axoltek.lifecycle.store import load_triage
        for entry in load_triage(engagement_dir).values():
            if str(entry.get("check_id") or "").strip() == CHECK_ID and entry.get("asset_key"):
                keys.add(str(entry["asset_key"]).strip())
    except Exception:   # lifecycle is optional input; never fail the match over it
        pass
    out: Dict[str, Set[str]] = {}
    for k in keys:
        parsed = _ip_cve_from_key(k)
        if parsed:
            out.setdefault(parsed[0], set()).add(k)
    return out


# --------------------------------------------------------------------------- Linux helpers

def _potential_findings(engagement_dir: Path) -> Dict[str, List[Tuple[str, str]]]:
    """ip -> [(CVE, product text)] from banner-based potential findings (f-vuln-NN, vuln_correlate)."""
    out: Dict[str, List[Tuple[str, str]]] = {}
    fdir = engagement_dir / "findings"
    if not fdir.is_dir():
        return out
    for p in sorted(fdir.glob("f-vuln-[0-9]*.md")):
        kv = _parse_kv(p)
        if kv is None:
            continue
        if kv.get("check_id") != CHECK_ID or not kv.get("confidence", "").startswith("potential"):
            continue
        cve = kv.get("cve", "").upper()
        ip = _valid_ip((kv.get("asset_key") or "").rsplit(":" + cve, 1)[0] if cve else "")
        if not ip or not _CVE_RE.match(cve):
            continue
        m = re.search(r"\(([^)]*)\)", kv.get("assets", ""))
        product = (m.group(1) if m else "").lower()
        out.setdefault(ip, []).append((cve, product))
    return out


def _cpe_for_product_text(text: str, cpe_distro: Dict[str, Dict[str, List[str]]]) -> Optional[str]:
    """vuln_correlate writes '<vendor> <product>' (underscores as spaces) + version; reverse it."""
    best = None
    for key in cpe_distro:
        vendor, _, product = key.partition(":")
        label = f"{vendor} {product}".replace("_", " ")
        if text.startswith(label + " ") or text == label:
            if best is None or len(key) > len(best):
                best = key
    return best


def _explain_potentials(host: Dict[str, Any], cves: Dict[str, Dict[str, Any]], source: str,
                        potentials: List[Tuple[str, str]], cpe_distro: Dict[str, Dict[str, List[str]]]) -> int:
    """Non-authoritative ``not_installed`` / ``no_data`` entries for banner CVEs OSV did not list."""
    names = set()
    fmt = None
    for p in host.get("packages") or []:
        if isinstance(p, dict) and p.get("origin") in _LINUX_PKG_ORIGINS:
            fmt = fmt or p.get("origin")
            for k in ("source_name", "name"):
                if isinstance(p.get(k), str) and p[k]:
                    names.add(p[k])
    osd = host.get("os") if isinstance(host.get("os"), dict) else {}
    fmt = str(osd.get("pkg_format") or fmt or "")
    added = 0
    for cve, text in potentials:
        if cve in cves:
            continue
        key = _cpe_for_product_text(text, cpe_distro)
        if not key or fmt not in cpe_distro[key]:
            continue
        mapped = cpe_distro[key][fmt]
        installed = [n for n in mapped if n in names]
        cves[cve] = {"status": "no_data" if installed else "not_installed", "authoritative": False,
                     "source": source, "package": installed[0] if installed else (mapped[0] if mapped else key),
                     "installed": None, "fixed": None, "advisory": None, "origin": fmt or None, "kb": None,
                     "cpe": key}
        added += 1
    return added


def _osv_group_payload(g: Dict[str, Any], eco: str) -> Dict[str, Any]:
    cves = {c: {"cvss": g.get("cvss"), "exploited": False} for c in g["cves"]}
    ids = list(g["cves"]) or list(g["ids"])
    sev = g.get("severity") or _sev_from_cvss(g.get("cvss")) or "Medium"
    if sev == "None":
        sev = "Low"
    return {"source": f"osv:{eco}", "kind": g["kind"], "package": g["package"], "cves": cves, "ids": ids,
            "severity": sev, "cvss": g.get("cvss"), "installed": g.get("installed"),
            "fixed": g.get("fixed_version"), "advisories": g.get("advisories") or [],
            "reboot_pending": bool(g.get("reboot_pending")), "fix_channel": g.get("fix_channel"),
            "confidence": CONF_CONFIRMED if g.get("authoritative") else CONF_LIKELY, "count": g.get("count", len(ids))}


# --------------------------------------------------------------------------- matching

def _merge_cves(dst: Dict[str, Dict[str, Any]], src: Dict[str, Dict[str, Any]]) -> None:
    """Per CVE the higher status rank wins; ties follow :func:`_combine` (patched stays authoritative only when
    every source says authoritative patched)."""
    for cve, e in src.items():
        dst[cve] = _combine(dst.get(cve), e)


def _assign_primaries(ip: str, groups: List[Dict[str, Any]], kev: Set[str], epss: Dict[str, float],
                      msrc_statuses: Optional[Dict[str, Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """Design 4.3: groups in severity desc / package asc order take the first free CVE (priority
    KEV > exploited > EPSS > CVSS > id); none free -> ``<ip>:<CVE>:<package>``."""
    groups = sorted(groups, key=lambda g: (-_SEV_RANK.get(g["severity"], 0), g["package"], g["kind"]))
    taken: Set[str] = set()
    used_keys: Set[str] = set()
    out = []
    for g in groups:
        if g["kind"] == "msrc":
            payload = _msrc.group_host(ip, msrc_statuses or {}, kev=kev, epss=epss, taken=taken)
            if not payload:
                continue
            g = dict(g, payload=payload, primary=payload["cve"], asset_key=payload["asset_key"],
                     ordered=payload["cves"])
        else:
            cvemap = g["cves"]
            ordered = sorted(cvemap, key=lambda c: _msrc.priority_key(c, cvemap[c], kev, epss))
            if not ordered:
                ordered = sorted(g.get("ids") or [])
            if not ordered:
                continue
            primary = next((c for c in ordered if c not in taken), None)
            if primary is None:
                primary = ordered[0]
                asset_key = f"{ip}:{primary}:{g['package']}"
            else:
                asset_key = f"{ip}:{primary}"
            g = dict(g, primary=primary, asset_key=asset_key, ordered=ordered)
        base, n = g["asset_key"], 2
        while g["asset_key"] in used_keys:   # defensive: asset keys stay unique per run
            g["asset_key"] = f"{base}:{n}"
            n += 1
        used_keys.add(g["asset_key"])
        taken.add(g["primary"])
        out.append(g)
    return out


def match_engagement(engagement_dir: Union[str, Path], *, cache_dir: Optional[Path] = None,
                     nvd_index: Optional[NvdIndex] = None, now_fn=None,
                     msrc_index: Any = "auto", osv_loader: Optional[Callable[[str], Any]] = None,
                     product_map: Optional[Dict[str, Any]] = None,
                     windows_cpe_map: Optional[List[Dict[str, Any]]] = None,
                     cpe_distro_map: Optional[Dict[str, Dict[str, List[str]]]] = None,
                     kev: Optional[Set[str]] = None, epss: Optional[Dict[str, float]] = None) -> Dict[str, Any]:
    """Pure computation (no writes): ``{"status": <host-vuln-status doc>, "groups": [...], "hosts_total",
    "hosts_evaluated", "passed_asset_keys"}``. Optional keyword arguments inject feeds for tests."""
    eng = Path(engagement_dir)
    cdir = Path(cache_dir) if cache_dir else DEFAULT_CACHE_DIR
    now = _now(now_fn)
    hosts = credentialed_hosts(eng)
    if msrc_index == "auto":
        msrc_index = _msrc.load_index(cdir)
    if nvd_index is None:
        nvd_index = NvdIndex.from_dir(cdir / "nvd")
    cpe_map = windows_cpe_map if windows_cpe_map is not None else load_windows_cpe_map()
    cpe_distro = cpe_distro_map if cpe_distro_map is not None else load_cpe_distro_map()
    if kev is None or epss is None:
        k2, e2 = _load_kev_epss(cdir)
        kev = kev if kev is not None else k2
        epss = epss if epss is not None else e2
    osv_cache: Dict[str, Any] = {}

    def _osv_index(eco: str) -> Any:
        if eco not in osv_cache:
            osv_cache[eco] = osv_loader(eco) if osv_loader else _osv.load_index(cdir, eco)
        return osv_cache[eco]

    potentials = _potential_findings(eng)
    known_keys = _known_cve_keys(eng)
    evidence = _Evidence(eng)
    content_as_of: Dict[str, Optional[str]] = {}
    status_hosts: List[Dict[str, Any]] = []
    all_groups: List[Dict[str, Any]] = []
    passed: List[str] = []
    evaluated_count = 0
    reached = 0

    for host in hosts:
        ip = host["ip"]
        fam = _family(host)
        entry: Dict[str, Any] = {"ip": ip, "collector": host.get("collector"), "run_id": host.get("run_id"),
                                 "collected_at": host.get("collected_at"), "reach_status": host.get("reach_status"),
                                 "os_family": fam or None, "evaluated_sources": [], "source_notes": {},
                                 "notes": [], "cves": {}, "truncated_cves": 0}
        status_hosts.append(entry)
        if str(host.get("reach_status") or "") != "ok":
            entry["notes"].append(NOTE_NOT_REACHED)
            continue
        reached += 1
        cves: Dict[str, Dict[str, Any]] = {}
        host_groups: List[Dict[str, Any]] = []
        msrc_statuses: Optional[Dict[str, Dict[str, Any]]] = None

        if fam == "windows":
            res = _msrc.evaluate_host(host, msrc_index, product_map)
            if res.get("evaluated"):
                entry["evaluated_sources"].append(_msrc.SOURCE)
                entry["source_notes"][_msrc.SOURCE] = None
                msrc_statuses = res["cves"]
                _merge_cves(cves, msrc_statuses)
                entry["truncated_cves"] += int(res.get("truncated_cves") or 0)
                content_as_of[_msrc.SOURCE] = (msrc_index or {}).get("built")
                probe = _msrc.group_host(ip, msrc_statuses, kev=kev, epss=epss)
                if probe:
                    host_groups.append({"source": _msrc.SOURCE, "kind": "msrc", "package": "windows-os",
                                        "severity": probe["severity"], "confidence": CONF_CONFIRMED,
                                        "evidence": evidence.pointer(host, "windows-os")})
            else:
                entry["source_notes"][_msrc.SOURCE] = res.get("note_key") or _msrc.NOTE_MISSING
            apps = evaluate_windows_apps(host, nvd_index, cpe_map)
            if apps["evaluated"]:
                entry["evaluated_sources"].append(NVD_SOURCE)
                entry["source_notes"][NVD_SOURCE] = None
                _merge_cves(cves, apps["cves"])
                content_as_of[NVD_SOURCE] = _nvd_as_of(cdir)
                ev = evidence.pointer(host, "windows-apps")
                for g in _app_groups(apps):
                    host_groups.append(dict(g, evidence=ev))
            else:
                entry["source_notes"][NVD_SOURCE] = apps["note_key"]
        elif fam == "linux":
            eco = _host_ecosystem(host)
            entry["osv_ecosystem"] = eco
            index = _osv_index(eco) if eco and _osv.is_supported(eco) else None
            res = _osv.evaluate_host(host, index)
            src = res.get("source") or "osv"
            if res.get("status") == "ok":
                entry["evaluated_sources"].append(src)
                entry["source_notes"][src] = None
                entry["notes"].extend(k for k in res.get("note_keys") or [] if k not in entry["notes"])
                _merge_cves(cves, res.get("cves") or {})
                entry["truncated_cves"] += int(res.get("truncated_cves") or 0)
                content_as_of[src] = _osv_as_of(cdir, eco, index) if eco else None
                _explain_potentials(host, cves, src, potentials.get(ip, []), cpe_distro)
                ev = evidence.pointer(host, "linux")
                for g in res.get("groups") or []:
                    host_groups.append(dict(_osv_group_payload(g, eco), evidence=ev))
            else:
                keys = res.get("note_keys") or [_osv.NOTE_MISSING]
                entry["source_notes"][src] = keys[0]
            # Linux packages are never matched against NVD (backports): no NVD step here, by design.
        else:
            entry["notes"].append(NOTE_UNSUPPORTED_OS)

        if len(cves) > MAX_CVES_PER_HOST:
            keep = sorted(cves, key=lambda c: (-_STATUS_RANK.get(cves[c].get("status"), 0), c))[:MAX_CVES_PER_HOST]
            entry["truncated_cves"] += len(cves) - len(keep)
            cves = {c: cves[c] for c in keep}
        entry["cves"] = dict(sorted(cves.items()))
        if entry["evaluated_sources"]:
            evaluated_count += 1
        # Passed keys only for asset keys the lifecycle already knows (see _known_cve_keys).
        for key in sorted(known_keys.get(ip, ())):
            parsed = _ip_cve_from_key(key)
            e = entry["cves"].get(parsed[1]) if parsed else None
            if e and e.get("status") == "patched" and e.get("authoritative") is True:
                passed.append(key)
        for g in _assign_primaries(ip, host_groups, kev, epss, msrc_statuses):
            all_groups.append(dict(g, ip=ip))

    doc = {"schema": STATUS_SCHEMA, "generated_at": _iso(now),
           "content_as_of": {k: v for k, v in sorted(content_as_of.items()) if v},
           "hosts": status_hosts}
    return {"status": doc, "groups": all_groups, "hosts_total": reached, "hosts_evaluated": evaluated_count,
            "passed_asset_keys": passed}


# --------------------------------------------------------------------------- findings

def _related(ordered: List[str], primary: str) -> str:
    rest = [c for c in ordered if c != primary]
    shown = rest[:RELATED_CAP]
    more = len(rest) - len(shown)
    if not shown:
        return "n/a"
    return ", ".join(shown) + (f" (+{more} more)" if more else "")


def _finding_fields(fid: str, g: Dict[str, Any]) -> Dict[str, str]:
    ip = g["ip"]
    primary = g["primary"]
    cve_field = primary if _CVE_RE.match(primary) else "n/a (no CVE)"
    fw = ("CIS v8 Control 7 (Continuous Vulnerability Management); Essential Eight (Patch applications/OS); "
          "NIST CSF ID.RA/PR.IP")
    common = {
        "id": fid, "workstream": "patch", "status": "candidate", "check_id": CHECK_ID,
        "asset_key": g["asset_key"], "kev": "check on enrichment", "epss": "check on enrichment",
        "ssvc_decision": "check on enrichment", "cvss_version": "n/a",
    }
    if g["kind"] == "msrc":
        p = g["payload"]
        installed = _one_line(p.get("installed_version") or "n/a", 64)
        fields = {
            "title": _one_line(p["title"]), "severity": p["severity"],
            "severity_rationale": _one_line("Highest Microsoft severity among the missing Windows updates "
                                            "(credentialed build and update check)."),
            "cvss": "n/a (from NVD on enrichment)", "cve": cve_field,
            "assets": _one_line(f"{ip} (Windows build {installed})"),
            "confidence": CONF_CONFIRMED, "match_source": _msrc.SOURCE,
            "related_cves": _related(g["ordered"], primary),
            "installed_version": installed, "fixed_version": _one_line(p.get("fixed_version") or "n/a", 64),
            "kb": p.get("kb") or "n/a",
            "description": _one_line(f"A credentialed check of {ip} found Windows build {installed}, which is missing "
                                     f"the {p.get('month')} security update ({p.get('kb')}): {p.get('count')} "
                                     f"vulnerabilities, {p.get('exploited_count')} known to be exploited."),
            "remediation": _one_line(p["remediation"]),
            "attack_path": _one_line(f"An attacker who can reach {ip}, or a user on it, exploits a vulnerability "
                                     "fixed by the missing Windows update."),
            "verification_steps": _one_line(f"Install the update on {ip}, restart, then re-run the credentialed "
                                            "check; this finding should disappear."),
        }
    elif g["kind"] == "app":
        prod = g["display_name"]
        count = len(g["ordered"])
        title = _catalog(TITLE_APP, product=prod, installed=g["installed"], host=ip, count=count)
        rem = (_catalog(REM_APP, product=prod, host=ip, fixed=g["fixed"]) if g["fixed"]
               else _catalog(REM_APP_NOFIX, product=prod, host=ip))
        origins = ", ".join(g["origins"])
        conf_note = ("exact version mapping from the machine-wide (HKLM) uninstall entry"
                     if g["confidence"] == CONF_CONFIRMED else
                     "version mapping is approximate or per-user (HKCU); confirm before acting")
        fields = {
            "title": _one_line(title), "severity": g["severity"],
            "severity_rationale": _one_line(f"Highest NVD base severity among the matched CVEs; {conf_note}."),
            "cvss": "n/a (from NVD on enrichment)", "cve": cve_field,
            "assets": _one_line(f"{ip} ({prod} {g['installed']})"),
            "confidence": g["confidence"], "match_source": NVD_SOURCE,
            "related_cves": _related(g["ordered"], primary),
            "installed_version": _one_line(g["installed"], 64) or "n/a",
            "fixed_version": _one_line(g["fixed"] or "n/a", 64), "kb": "n/a",
            "description": _one_line(f"A credentialed software inventory of {ip} lists {prod} {g['installed']} "
                                     f"(registry: {origins}), which falls in the affected range of {count} "
                                     f"vulnerabilities in the local NVD data ({g['package']})."),
            "remediation": _one_line(rem),
            "attack_path": _one_line(f"An attacker gets a user on {ip} to open crafted content, or reaches the "
                                     f"program over the network, and exploits {primary}."),
            "verification_steps": _one_line(f"Check the installed version of {prod} on {ip}, update it, then re-run "
                                            "the credentialed check."),
        }
    else:
        eco = g["source"].split(":", 1)[1] if ":" in g["source"] else g["source"]
        pkg = g["package"]
        count = len(g["ordered"])
        installed = _one_line(g.get("installed") or "n/a", 64)
        advisories = ", ".join(g.get("advisories") or [])[:200] or "n/a"
        if g["kind"] == "no_fix":
            title = _catalog(TITLE_OSV_NOFIX, package=pkg, host=ip, count=count)
            rem = _catalog(REM_OSV_NOFIX, package=pkg, host=ip)
            fixed = "none (no vendor fix yet)"
            desc = (f"A credentialed package check of {ip} ({eco}) found {pkg} {installed} affected by {count} "
                    f"known vulnerabilities for which the distribution has not published a fix yet "
                    f"(advisories: {advisories}).")
            rationale = "Highest severity among the unfixed vulnerabilities; no vendor fix is available yet."
        else:
            fixed_v = _one_line(g.get("fixed") or "n/a", 64)
            title = _catalog(TITLE_OSV_FIX, package=pkg, host=ip, installed=installed, fixed=fixed_v, count=count)
            rem = _catalog(REM_OSV_FIX, package=pkg, host=ip, fixed=fixed_v)
            fixed = fixed_v
            desc = (f"A credentialed package check of {ip} ({eco}) found {pkg} {installed}; the distribution's "
                    f"advisories ({advisories}) fix {count} vulnerabilities in {fixed_v}.")
            rationale = "Highest distribution/CVSS severity among the vulnerabilities fixed in the newer package."
        if g.get("reboot_pending"):
            rem = rem + " " + _catalog(NOTE_REBOOT)
        fields = {
            "title": _one_line(title), "severity": g["severity"], "severity_rationale": _one_line(rationale),
            "cvss": str(g["cvss"]) if isinstance(g.get("cvss"), (int, float)) else "n/a (from NVD on enrichment)",
            "cve": cve_field, "assets": _one_line(f"{ip} ({pkg} {installed})"),
            "confidence": g["confidence"], "match_source": _one_line(g["source"], 96),
            "related_cves": _related(g["ordered"], primary),
            "installed_version": installed, "fixed_version": fixed, "kb": "n/a",
            "description": _one_line(desc), "remediation": _one_line(rem),
            "attack_path": _one_line(f"An attacker who can reach {ip}, or a local user, exploits {primary} in "
                                     f"{pkg}."),
            "verification_steps": _one_line(f"Run the package manager on {ip} to confirm the installed {pkg} "
                                            "version, update it, then re-run the credentialed check."),
        }
    fields.update({
        "evidence": _one_line(g.get("evidence") or "assets/software-inventory.json"),
        "mitre_attack": "T1190 Exploit Public-Facing Application; T1210 Exploitation of Remote Services; "
                        "T1068 Exploitation for Privilege Escalation",
        "business_impact": _one_line(f"Known, unpatched vulnerabilities on {ip} are one of the most common ways "
                                     "attackers get in and spread."),
        "detection_engineering": _one_line(f"Alert on exploit attempts against {primary}; monitor {ip} for "
                                           "unusual processes and connections until patched."),
        "owner": "IT / Patch management", "effort": "Low", "framework_refs": fw,
    })
    ordered_keys = ["id", "title", "severity", "severity_rationale", "cvss", "cvss_version", "cve", "workstream",
                    "assets", "status", "check_id", "asset_key", "kev", "epss", "ssvc_decision", "confidence",
                    "match_source", "related_cves", "installed_version", "fixed_version", "kb", "description",
                    "evidence", "attack_path", "mitre_attack", "business_impact", "remediation",
                    "detection_engineering", "verification_steps", "owner", "effort", "framework_refs"]
    merged = {**common, **fields}
    return {k: merged[k] for k in ordered_keys}


def _source_family(src: Any) -> str:
    s = str(src or "").strip()
    return "osv" if s.startswith("osv") else s


def _carry_forward(findings_dir: Path, status_hosts: List[Dict[str, Any]]) -> List[Tuple[str, Dict[str, str]]]:
    """Earlier F-VULN-CRED findings whose host + source family was NOT evaluated this run (data missing for that
    source, host not reached, or host absent from this run's inventory). They are kept (renumbered) rather than
    silently dropped. A host whose source family WAS evaluated (even for another OSV release) is re-assessed, so
    its earlier findings are replaced."""
    evaluated: Dict[str, Set[str]] = {}
    for h in status_hosts:
        evaluated[str(h.get("ip"))] = {_source_family(s) for s in h.get("evaluated_sources") or []}
    out: List[Tuple[str, Dict[str, str]]] = []
    for p in sorted(findings_dir.glob(OWN_FILE_GLOB)):
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        kv = _parse_kv_text(text)
        parsed = _ip_cve_from_key(kv.get("asset_key"))
        fam = _source_family(kv.get("match_source"))
        if kv.get("check_id") != CHECK_ID or not parsed or not fam:
            continue
        if fam in evaluated.get(parsed[0], set()):
            continue
        out.append((text, kv))
    return out


def _clean_old_findings(findings_dir: Path) -> None:
    for p in findings_dir.glob(OWN_FILE_GLOB):
        try:
            p.unlink()
        except OSError:
            pass


def write_host_vuln_findings(engagement_dir: str, *, cache_dir: Optional[Path] = None, nvd_index=None,
                             now_fn=None, run_id: Optional[str] = None, **inject: Any) -> Dict[str, Any]:
    """Writes ``assets/host-vuln-status.json``, ``findings/f-vuln-cred-*.md`` and ``cve-on-host`` check results.

    Returns ``{"findings", "written_findings", "note_key", "note_args", "note", "run_id", "status_path"}``.
    Without credentialed inventory nothing is written except a ``skipped`` check result (when the engagement has an
    ``assets`` folder). When no source could evaluate any host, the status file is written (so the GUI can say which
    data to download) but earlier findings are kept."""
    from axoltek.guard.check_results import RUN_ID_RE, append_check_results, make_record, new_run_id, seal_run

    eng = Path(engagement_dir)
    if run_id is not None and (not isinstance(run_id, str) or not RUN_ID_RE.match(run_id)):
        return {"findings": [], "written_findings": [], "note_key": NOTE_BAD_RUN_ID, "note_args": {},
                "note": "credentialed vulnerability check refused: run_id has the wrong format", "run_id": run_id}
    res = match_engagement(eng, cache_dir=cache_dir, nvd_index=nvd_index, now_fn=now_fn, **inject)
    run_id = run_id or new_run_id(_now(now_fn))
    total, evaluated = res["hosts_total"], res["hosts_evaluated"]
    hosts_listed = len(res["status"]["hosts"])

    def _record(result: str, ok: int, passed=(), failed=(), note: str = "", evidence=()) -> None:
        append_check_results(eng, [make_record(CHECK_ID, run_id, COLLECTOR, result=result, targets_total=total,
                                               targets_ok=ok, passed_asset_keys=passed, failed_asset_keys=failed,
                                               evidence_rel_paths=evidence, note=note,
                                               collector_version=COLLECTOR_VERSION, ts=_now(now_fn))])
        seal_run(eng, run_id, COLLECTOR)

    base = {"run_id": run_id, "status_path": None}
    if not hosts_listed:
        if (eng / "assets").is_dir():
            _record("skipped", 0, note=NOTE_NO_INVENTORY)
        return dict(base, findings=[], written_findings=[], note_key=NOTE_NO_INVENTORY, note_args={},
                    note="credentialed vulnerability check: no credentialed software inventory; nothing assessed")

    status_path = eng / STATUS_REL
    _atomic_write_json(status_path, res["status"])
    base["status_path"] = str(status_path)
    evidence_paths = [STATUS_REL, "assets/software-inventory.json"]
    if not evaluated:
        _record("skipped", 0, note=NOTE_NO_DATA, evidence=evidence_paths)
        return dict(base, findings=[], written_findings=[], note_key=NOTE_NO_DATA, note_args={},
                    note="credentialed vulnerability check: vulnerability data missing for every host; "
                         "earlier findings kept")

    fdir = eng / "findings"
    fdir.mkdir(parents=True, exist_ok=True)
    new_items = [(-_SEV_RANK.get(g["severity"], 0), g["asset_key"], g, None) for g in res["groups"]]
    new_keys = {g["asset_key"] for g in res["groups"]}
    carried = [c for c in _carry_forward(fdir, res["status"]["hosts"]) if c[1].get("asset_key") not in new_keys]
    items = new_items + [(-_SEV_RANK.get(kv.get("severity", ""), 0), kv.get("asset_key", ""), None, (text, kv))
                         for text, kv in carried]
    items.sort(key=lambda t: (t[0], t[1]))
    _clean_old_findings(fdir)
    written: List[str] = []
    out: List[Dict[str, str]] = []
    for n, (_s, asset_key, g, old) in enumerate(items, start=1):
        fid = f"{FINDING_PREFIX}-{n:02d}"
        if g is not None:
            fields = _finding_fields(fid, g)
            body = "\n".join(f"{k}: {v}" for k, v in fields.items()) + "\n"
        else:
            text, kv = old
            fields = dict(kv, id=fid)
            body = re.sub(r"(?m)^id:.*$", f"id: {fid}", text.lstrip("﻿"), count=1)
            if not body.endswith("\n"):
                body += "\n"
        safe = _SAFE_NAME_RE.sub("_", asset_key.replace(".", "_").replace(":", "_"))[:120]
        path = fdir / f"{fid.lower()}-{safe}.md"
        path.write_text(body, encoding="utf-8")
        written.append(str(path))
        out.append(fields)
    # Only this run's findings are "failed": carried-forward ones were not re-assessed.
    failed = sorted(new_keys)
    from axoltek.guard.check_results import KEYS_CAP
    passed = list(res["passed_asset_keys"])
    note = ""
    if len(passed) > KEYS_CAP:   # defensive: passed keys are already limited to keys the lifecycle knows
        passed, note = passed[:KEYS_CAP], NOTE_PASSED_TRUNCATED
    _record("fail" if failed else "pass", evaluated, passed=passed, failed=failed, note=note,
            evidence=evidence_paths)
    args = {"evaluated": evaluated, "hosts": total, "findings": len(out)}
    return dict(base, findings=out, written_findings=written, note_key=NOTE_DONE, note_args=args,
                carried_forward=len(carried),
                note=f"credentialed vulnerability check: {evaluated}/{total} host(s) evaluated, {len(out)} finding(s)"
                     + (f" ({len(carried)} kept from an earlier run: data missing this time)" if carried else ""))


# --------------------------------------------------------------------------- re-check (GUI)

def rematch_engagement(engagement_dir: Union[str, Path], *, cache_dir: Optional[Path] = None) -> Dict[str, Any]:
    """GUI "Re-check with latest vulnerability data": banner match, credentialed match, end-of-life and
    hardening, all offline from files already in the engagement. No report build, no target contact.

    Returns ``{"ok", "note_key", "steps": [{"step", "ok", "note", "note_key"}]}``; a failing step never stops
    the next one."""
    eng = Path(engagement_dir)
    cdir = Path(cache_dir) if cache_dir else None
    steps: List[Dict[str, Any]] = []

    def _run(name: str, fn: Callable[[], Dict[str, Any]]) -> None:
        try:
            r = fn() or {}
            if r.get("_skipped") is True:   # step not available in this build: neither success nor failure
                steps.append({"step": name, "ok": None, "skipped": True, "note": _one_line(r.get("note", ""), 200),
                              "note_key": r.get("note_key")})
                return
            steps.append({"step": name, "ok": True, "note": _one_line(r.get("note", ""), 200),
                          "note_key": r.get("note_key")})
        except Exception as exc:  # each step is isolated; the GUI shows which one failed
            steps.append({"step": name, "ok": False, "note": _one_line(f"{type(exc).__name__}: {exc}", 200),
                          "note_key": None})

    def _vc() -> Dict[str, Any]:
        from . import vuln_correlate
        idx = NvdIndex.from_dir(cdir / "nvd") if cdir else None
        return vuln_correlate.write_vuln_findings(str(eng), idx)

    def _eol() -> Dict[str, Any]:
        from . import eol
        return eol.write_eol_findings(str(eng), cache_dir=cdir)

    def _hard() -> Dict[str, Any]:
        try:
            from axoltek.patch import hardening_rules
        except ModuleNotFoundError as exc:
            if exc.name != "axoltek.patch.hardening_rules":
                raise   # a real import problem inside an existing module: the step shows as failed
            return {"_skipped": True, "note": "hardening rules not available in this build",
                    "note_key": NOTE_HARDENING_UNAVAILABLE}
        return hardening_rules.write_hardening_findings(str(eng))

    _run("vuln_correlate", _vc)
    _run("host_vuln_match", lambda: write_host_vuln_findings(str(eng), cache_dir=cdir))
    _run("eol", _eol)
    _run("hardening_rules", _hard)
    ok = all(s["ok"] is not False for s in steps)          # no step failed
    complete = all(s["ok"] is True for s in steps)         # and none was skipped
    return {"ok": ok, "note_key": REMATCH_DONE if complete else REMATCH_PARTIAL, "steps": steps}


# --------------------------------------------------------------------------- CLI

def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m axoltek.intel.host_vuln_match",
                                 description="Match credentialed software inventory to downloaded vulnerability "
                                             "data (offline; no target contact).")
    ap.add_argument("engagement")
    ap.add_argument("--cache-dir", default=None, help="intel cache folder (default data/intel-cache)")
    ap.add_argument("--rematch", action="store_true",
                    help="also re-run banner matching, end-of-life and hardening checks (offline)")
    args = ap.parse_args(argv)
    eng = Path(args.engagement)
    if not eng.is_dir():
        print(f"engagement folder not found: {args.engagement}", file=sys.stderr)
        return 2
    cache = Path(args.cache_dir) if args.cache_dir else None
    if args.rematch:
        r = rematch_engagement(eng, cache_dir=cache)
        for s in r["steps"]:
            label = "ok" if s["ok"] is True else ("skipped" if s["ok"] is None else "FAILED")
            print(f"  {s['step']}: {label} {s['note']}")
        return 0 if r["ok"] else 1
    res = write_host_vuln_findings(str(eng), cache_dir=cache)
    print(f"host_vuln_match: {len(res['findings'])} finding(s) ({res.get('note', '')})")
    return 0


__all__ = ["CHECK_ID", "COLLECTOR", "STATUS_SCHEMA", "STATUS_REL", "credentialed_hosts", "evaluate_windows_apps",
           "load_cpe_distro_map", "load_windows_cpe_map", "main", "map_windows_app", "match_engagement",
           "normalise_version", "rematch_engagement", "write_host_vuln_findings"]


if __name__ == "__main__":
    sys.exit(main())
