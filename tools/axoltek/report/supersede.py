# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Confirmed (credentialed) results supersede potential (version-banner) matches.

Contract: docs/CREDENTIALED-DEPTH-DESIGN.md sections 2.20, 4.4 and 6 (owner decision 6).
Runs inside ``report/model.build_report_model`` right after the findings are parsed and the
synthetic filter ran, and BEFORE KEV/EPSS enrichment and sorting. Pure, offline computation:
it reads engagement asset files and returns a new findings list plus a result dict. Nothing
here touches the network, a host, or the findings files on disk.

Steps (design 6.1):
  1. Tier each finding from ``confidence`` (confirmed_cred / likely_cred / potential /
     unspecified). ``unspecified`` findings are never touched.
  2. Index potential ``cve-on-host`` findings by (ip, CVE).
  3. Merge every potential P into the credentialed finding C on the same host that covers
     P's CVE (C.cve or C.related_cves): ``merged_from``, evidence union, badge; P is removed;
     when the fingerprints differ a lifecycle alias old -> new is recorded.
  4. Rule out a remaining P only when ``host-vuln-status`` says ``patched`` with
     ``authoritative: true`` from a trusted origin (never ``hkcu``, never ``nvd-credentialed``
     on a Linux package, never when the host's source note says the feed is missing). P is
     moved to ``disproved_findings`` and a lifecycle system closure is recorded.
  5. A P on a host that was evaluated but could not be decided keeps a ``credentialed_note``.
  6. Idempotent: running it again on its own output changes nothing.

``build_host_patch_status`` builds the per-host patch table (design 9.4 / 6.1) from the
asset files and the (enriched) findings; ``model.py`` calls it after enrichment so its
severity / KEV counts match what the report shows.
"""
from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple, Union

TIER_CONFIRMED = "confirmed_cred"
TIER_LIKELY = "likely_cred"
TIER_POTENTIAL = "potential"
TIER_UNSPECIFIED = "unspecified"
CREDENTIALED_TIERS = frozenset({TIER_CONFIRMED, TIER_LIKELY})

# Origins whose "patched" verdict is trusted enough to remove a finding (design 6.1 step 4).
RULE_OUT_ORIGINS = frozenset({"dpkg", "rpm", "apk", "hklm64", "hklm32", "msrc-build", "msrc-hotfix"})
_LINUX_PKG_ORIGINS = frozenset({"dpkg", "rpm", "apk"})
SYSTEM_REASON = "credentialed-check"

CVE_CHECK_ID = "cve-on-host"
# Retired ids of the same check (kept in step with lifecycle.store.CHECK_ID_MIGRATIONS).
_RETIRED_CVE_CHECK_IDS = frozenset({"nvd-cpe-correlation"})
EOL_CHECK_ID = "credentialed-eol"

BADGE_KEYS = {
    TIER_CONFIRMED: "report.badge_confirmed_cred",
    TIER_LIKELY: "report.badge_likely_cred",
    TIER_POTENTIAL: "report.badge_potential",
}
UNRESOLVED_STATUSES = ("not_installed", "no_data", "unknown", "patched_unverified")
_NOTE_KEY_PREFIX = "supersede.note_unresolved_"
# English text of the notes (also in i18n CATALOG under the same keys; the finding keeps the
# English sentence, the report shows the translated catalogue entry via credentialed_note_key).
_NOTE_EN = {
    "not_installed": ("A credentialed check of this host could not confirm or rule this out: the software was "
                      "not found in the package list (it may be self-installed or in a container)."),
    "no_data": ("A credentialed check of this host could not confirm or rule this out: no vendor "
                "vulnerability data was available for this software."),
    "unknown": ("A credentialed check of this host could not confirm or rule this out: the result was "
                "inconclusive."),
    "patched_unverified": ("A credentialed check suggests this is fixed, but the evidence is not strong enough "
                           "to remove the warning (for example, a per-user install or a version-only match)."),
}

REACH_STATUSES = ("ok", "auth_failed", "hostkey_mismatch", "timeout", "unreachable", "error", "not_attempted")
# Other writers' words for the same thing (patch/remote_patch.py writes "not_contacted").
_REACH_ALIASES = {"not_contacted": "not_attempted", "skipped": "not_attempted"}
# The collectors write reach_status "error" plus an error class (remote_patch / linux_ssh ERROR_CLASSES). Where
# that class names a reach status of its own, the report shows it ("Could not connect", not just "Check failed").
_ERROR_CLASS_REACH = {"unreachable": "unreachable", "auth_failed": "auth_failed", "timeout": "timeout",
                      "hostkey_mismatch": "hostkey_mismatch"}
_COLLECTOR_LABELS = {"winrm": "WinRM", "ssh": "SSH", "ssh+sudo": "SSH+sudo"}

_MAX_ASSET_FILES = 200
_MAX_ASSET_BYTES = 64 * 1024 * 1024
_MAX_EVIDENCE = 2000
_MAX_CELL = 160

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_IPV4_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})(?::|$)")


# --------------------------------------------------------------------------- small helpers
def _one_line(v: Any, cap: int = _MAX_CELL) -> str:
    s = " ".join(str(v if v is not None else "").split())
    return s[:cap]


def _norm(v: Any) -> str:
    return str(v or "").strip().lower()


def confidence_tier(value: Any) -> str:
    """``confidence`` text -> tier (design 6.1 step 1)."""
    s = _norm(value)
    if s.startswith("confirmed"):
        return TIER_CONFIRMED
    if s.startswith("likely"):
        return TIER_LIKELY
    if s.startswith("potential"):
        return TIER_POTENTIAL
    return TIER_UNSPECIFIED


def _ip_from_asset_key(asset_key: Any) -> Optional[str]:
    m = _IPV4_RE.match(str(asset_key or "").strip())
    if not m:
        return None
    try:
        return str(ipaddress.IPv4Address(m.group(1)))
    except ValueError:
        return None


def _primary_cve(finding: Dict[str, Any]) -> Optional[str]:
    m = _CVE_RE.fullmatch(str(finding.get("cve") or "").strip())
    return m.group(0).upper() if m else None


def _cve_set(finding: Dict[str, Any]) -> Set[str]:
    out: Set[str] = set()
    p = _primary_cve(finding)
    if p:
        out.add(p)
    for m in _CVE_RE.finditer(str(finding.get("related_cves") or "")):
        out.add(m.group(0).upper())
    return out


def finding_ip_cve(finding: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    """(ip, CVE) of a CVE-on-host finding: ip from ``asset_key`` ``<ip>:...``, CVE from ``cve``."""
    ip = _ip_from_asset_key(finding.get("asset_key"))
    cve = _primary_cve(finding)
    if ip and cve:
        return ip, cve
    return None


def _is_cve_check(finding: Dict[str, Any]) -> bool:
    c = _norm(finding.get("check_id"))
    return c == CVE_CHECK_ID or c in _RETIRED_CVE_CHECK_IDS


def _fingerprint(finding: Dict[str, Any]) -> str:
    from axoltek.lifecycle.store import finding_fingerprint
    return finding_fingerprint(finding)


def _split_ids(v: Any) -> List[str]:
    return [x.strip() for x in str(v or "").split(",") if x.strip()]


# --------------------------------------------------------------------------- asset loading
def _asset_files(engagement_dir: Union[str, Path], name: str) -> List[Path]:
    """``assets/**/<name>`` (recursive, so distributed layouts work), stable order."""
    base = Path(engagement_dir) / "assets"
    if not base.is_dir():
        return []
    out: List[Path] = []
    for p in sorted(base.rglob(name)):
        try:
            if p.is_file() and p.stat().st_size <= _MAX_ASSET_BYTES:
                out.append(p)
        except OSError:
            continue
        if len(out) >= _MAX_ASSET_FILES:
            break
    return out


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return None


def _hosts_by_ip(engagement_dir: Union[str, Path], name: str) -> Dict[str, Dict[str, Any]]:
    """Merge ``hosts[]`` of every ``assets/**/<name>`` by ip; the newest ``collected_at`` wins."""
    out: Dict[str, Dict[str, Any]] = {}
    for path in _asset_files(engagement_dir, name):
        doc = _read_json(path)
        hosts = doc.get("hosts") if isinstance(doc, dict) else None
        if not isinstance(hosts, list):
            continue
        for h in hosts:
            if not isinstance(h, dict):
                continue
            ip = _ip_from_asset_key(h.get("ip"))
            if not ip:
                continue
            cur = out.get(ip)
            if cur is None or str(h.get("collected_at") or "") >= str(cur.get("collected_at") or ""):
                out[ip] = h
    return out


def _stamp_key(value: Any) -> str:
    """Comparable UTC ISO stamp ('' when absent or unparseable, which sorts oldest)."""
    from axoltek.lifecycle.store import parse_time
    dt = parse_time(_one_line(value, 40) or None)
    if dt is None:
        return ""
    from datetime import timezone
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")


def load_host_vuln_status(engagement_dir: Union[str, Path]) -> Dict[str, Any]:
    """Merged view of every ``assets/**/host-vuln-status.json``.

    Returns ``{"content_as_of": {source: as_of}, "hosts": {ip: {"evaluated_sources": [...],
    "source_notes": {...}, "collector": str, "cves": {CVE: entry}}}}``.

    Merged by recency, not by path: for each host only the host blocks with the newest stamp
    (host ``collected_at``, else the file's ``generated_at``) are used, as a unit, so a stale
    copy elsewhere under assets/ can never override a fresh result. Blocks with the same stamp
    are combined (CVE entries in path order; a "feed missing" source note is never cleared by
    a null note). ``content_as_of`` keeps the newest date per source.
    """
    merged: Dict[str, Any] = {"content_as_of": {}, "hosts": {}}
    blocks: Dict[str, List[Tuple[str, int, Dict[str, Any]]]] = {}
    for order, path in enumerate(_asset_files(engagement_dir, "host-vuln-status.json")):
        doc = _read_json(path)
        if not isinstance(doc, dict):
            continue
        cao = doc.get("content_as_of")
        if isinstance(cao, dict):
            for src, at in cao.items():
                at_s = _one_line(at, 40)
                src_s = _one_line(src, 64)
                if at_s and at_s > str(merged["content_as_of"].get(src_s) or ""):
                    merged["content_as_of"][src_s] = at_s
        doc_stamp = _one_line(doc.get("generated_at"), 40)
        hosts = doc.get("hosts")
        if isinstance(hosts, dict):
            hosts = [dict(v, ip=k) for k, v in hosts.items() if isinstance(v, dict)]
        if not isinstance(hosts, list):
            continue
        for h in hosts:
            if not isinstance(h, dict):
                continue
            ip = _ip_from_asset_key(h.get("ip"))
            if not ip:
                continue
            stamp = _stamp_key(h.get("collected_at") or h.get("generated_at") or doc_stamp)
            blocks.setdefault(ip, []).append((stamp, order, h))
    for ip in sorted(blocks):
        items = blocks[ip]
        newest = max(it[0] for it in items)
        cur: Dict[str, Any] = {"evaluated_sources": [], "source_notes": {}, "collector": None, "cves": {}}
        for _st, _order, h in sorted((it for it in items if it[0] == newest), key=lambda it: it[1]):
            for src in h.get("evaluated_sources") or []:
                src_s = _one_line(src, 64)
                if src_s and src_s not in cur["evaluated_sources"]:
                    cur["evaluated_sources"].append(src_s)
            notes = h.get("source_notes")
            if isinstance(notes, dict):
                for k, v in notes.items():
                    k_s = _one_line(k, 64)
                    if v:
                        cur["source_notes"][k_s] = _one_line(v, 120)
                    else:
                        cur["source_notes"].setdefault(k_s, None)
            if h.get("collector"):
                cur["collector"] = _one_line(h.get("collector"), 16)
            cves = h.get("cves")
            if isinstance(cves, dict):
                for cve, entry in cves.items():
                    m = _CVE_RE.fullmatch(str(cve).strip())
                    if m and isinstance(entry, dict):
                        cur["cves"][m.group(0).upper()] = entry
        merged["hosts"][ip] = cur
    return merged


# --------------------------------------------------------------------------- rule-out decision
def _rule_out_allowed(entry: Dict[str, Any], host: Dict[str, Any]) -> bool:
    """Only an authoritative 'patched' from a trusted origin and a present feed may rule out."""
    if _norm(entry.get("status")) != "patched" or entry.get("authoritative") is not True:
        return False
    origin = _norm(entry.get("origin"))
    if origin not in RULE_OUT_ORIGINS:          # hkcu and anything unknown never rule out
        return False
    source = _norm(entry.get("source"))
    if source.startswith("nvd-credentialed") and origin in _LINUX_PKG_ORIGINS:
        return False                            # NVD on distro packages: backports make it unreliable
    notes = host.get("source_notes") or {}
    for k, v in notes.items():
        if _norm(k) == source and v:
            return False                        # the feed for this source is missing / unusable
    return True


def _unresolved_status(entry: Optional[Dict[str, Any]]) -> str:
    if not isinstance(entry, dict):
        return "unknown"
    st = _norm(entry.get("status"))
    if st == "patched":
        return "patched_unverified"
    if st in ("not_installed", "no_data", "unknown"):
        return st
    return ""   # vulnerable (confirmed elsewhere) -> no note


def _set_badge(f: Dict[str, Any], tier: str) -> None:
    f["confidence_tier"] = tier
    if tier in BADGE_KEYS:
        f["confidence_badge"] = tier
        f["confidence_badge_key"] = BADGE_KEYS[tier]


# --------------------------------------------------------------------------- main entry
def apply_supersede(findings: List[Dict[str, Any]], engagement_dir: Union[str, Path], *,
                    host_vuln_status: Optional[Dict[str, Any]] = None
                    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Merge / rule out / annotate potential CVE findings using credentialed results.

    Returns ``(findings_out, result)`` with ``result`` = ``{"disproved_findings", "merged",
    "unresolved", "lifecycle_aliases", "system_closures", "credentialed_summary"}``.
    The input list is not modified; finding dicts that change are shallow-copied.
    """
    hvs = host_vuln_status if host_vuln_status is not None else load_host_vuln_status(engagement_dir)
    hvs_hosts: Dict[str, Dict[str, Any]] = (hvs or {}).get("hosts") or {}
    content_as_of: Dict[str, str] = dict((hvs or {}).get("content_as_of") or {})

    work: List[Dict[str, Any]] = []
    for f in findings or []:
        g = dict(f)
        # Lifecycle continuity: a finding file written before the rename still carries the
        # retired check id; the model uses the canonical one (store.migrate_check_ids agrees).
        if _norm(g.get("check_id")) in _RETIRED_CVE_CHECK_IDS:
            g["check_id"] = CVE_CHECK_ID
        tier = confidence_tier(g.get("confidence"))
        if tier != TIER_UNSPECIFIED:
            _set_badge(g, tier)
        work.append(g)

    # Credentialed findings that can absorb potentials, in a stable order.
    creds: List[Tuple[str, Set[str], Dict[str, Any]]] = []
    for g in work:
        if g.get("confidence_tier") in CREDENTIALED_TIERS:
            ip = _ip_from_asset_key(g.get("asset_key"))
            cves = _cve_set(g)
            if ip and cves:
                creds.append((ip, cves, g))
    creds.sort(key=lambda c: (0 if c[2].get("confidence_tier") == TIER_CONFIRMED else 1, str(c[2].get("id") or "")))

    aliases: Dict[str, str] = {}
    closures: List[Dict[str, Any]] = []
    disproved: List[Dict[str, Any]] = []
    merged_n = 0
    unresolved_n = 0
    out: List[Dict[str, Any]] = []

    # Processed in a stable (id, asset_key) order so merged_from and the evidence union never
    # depend on the order the findings directory was listed in; the output keeps input order.
    for g in sorted(work, key=lambda x: (str(x.get("id") or ""), str(x.get("asset_key") or ""))):
        if g.get("confidence_tier") != TIER_POTENTIAL or not _is_cve_check(g):
            out.append(g)
            continue
        key = finding_ip_cve(g)
        if key is None:
            out.append(g)
            continue
        ip, cve = key
        # 3. Merge: prefer a credentialed finding whose primary CVE is this one.
        target = None
        for cip, cset, c in creds:
            if cip == ip and cve in cset and _primary_cve(c) == cve:
                target = c
                break
        if target is None:
            for cip, cset, c in creds:
                if cip == ip and cve in cset:
                    target = c
                    break
        if target is not None:
            pid = _one_line(g.get("id"), 40)
            ids = _split_ids(target.get("merged_from"))
            if pid and pid not in ids:
                ids.append(pid)
                target["merged_from"] = ", ".join(ids)
                ev_c = _one_line(target.get("evidence"), _MAX_EVIDENCE)
                ev_p = _one_line(g.get("evidence"), 400)
                target["evidence"] = _one_line(f"{ev_c}; earlier version-banner match: {ev_p}" if ev_c
                                               else f"earlier version-banner match: {ev_p}", _MAX_EVIDENCE)
            fp_p, fp_c = _fingerprint(g), _fingerprint(target)
            if fp_p != fp_c:
                aliases[fp_p] = fp_c
            merged_n += 1
            continue
        host = hvs_hosts.get(ip)
        entry = (host or {}).get("cves", {}).get(cve) if host else None
        # 4. Rule out.
        if host and isinstance(entry, dict) and _rule_out_allowed(entry, host):
            source = _one_line(entry.get("source"), 64)
            disproved.append({
                "id": _one_line(g.get("id"), 40),
                "title": _one_line(g.get("title"), 300),
                "cve": cve,
                "host": ip,
                "installed": _one_line(entry.get("installed"), 64) or "n/a",
                "fixed": _one_line(entry.get("fixed") or entry.get("kb"), 64) or "n/a",
                "source": source,
                "advisory": _one_line(entry.get("advisory"), 64) or None,
                "origin": _one_line(entry.get("origin"), 16),
                "evidence": _one_line(g.get("evidence"), 400),
                "content_as_of": content_as_of.get(source) or None,
            })
            closures.append({"fingerprint": _fingerprint(g), "finding": dict(g), "reason": SYSTEM_REASON,
                             "note": f"{source or 'vendor data'} shows the fix installed"})
            continue
        # 5. Unresolved: the host was evaluated but this CVE could not be decided.
        if host and host.get("evaluated_sources"):
            status = _unresolved_status(entry)
            if status:
                g["credentialed_note"] = _NOTE_EN[status]
                g["credentialed_note_key"] = _NOTE_KEY_PREFIX + status
                unresolved_n += 1
        out.append(g)

    pos = {id(g): i for i, g in enumerate(work)}
    out.sort(key=lambda g: pos[id(g)])
    disproved.sort(key=lambda d: (d["host"], d["cve"], d["id"]))
    result = {
        "disproved_findings": disproved,
        "merged": merged_n,
        "unresolved": unresolved_n,
        "lifecycle_aliases": aliases,
        "system_closures": closures,
        "content_as_of": content_as_of,
    }
    result["credentialed_summary"] = build_credentialed_summary(engagement_dir, out, result, hvs=hvs)
    return out, result


# --------------------------------------------------------------------------- summary + per-host table
def _reach_by_ip(engagement_dir: Union[str, Path], hvs: Optional[Dict[str, Any]] = None
                 ) -> Tuple[Dict[str, str], Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    inv = _hosts_by_ip(engagement_dir, "software-inventory.json")
    rp = _hosts_by_ip(engagement_dir, "remote-patch-results.json")
    cfg = _hosts_by_ip(engagement_dir, "host-config.json")
    reach: Dict[str, str] = {}
    for src in (cfg, rp, inv):
        for ip, h in src.items():
            st = _norm(h.get("reach_status")) or ("ok" if src is cfg else "")
            st = _REACH_ALIASES.get(st, st)
            if st == "error":
                st = _ERROR_CLASS_REACH.get(_norm(h.get("error")), st)
            st = st if st in REACH_STATUSES else ("ok" if not st else "not_attempted")
            # Any file that reached the host wins over a failure seen elsewhere.
            if reach.get(ip) != "ok":
                reach[ip] = st
    for ip in ((hvs or {}).get("hosts") or {}):
        reach.setdefault(ip, "ok")
    return reach, inv, rp, cfg


def build_credentialed_summary(engagement_dir: Union[str, Path], findings: Iterable[Dict[str, Any]],
                               result: Dict[str, Any], hvs: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """``{assessed, hosts_total, hosts_checked, hosts_failed, hosts_vulnerable, merged, disproved,
    unresolved, sources}`` (design 6.1). ``assessed`` is False when no credentialed data exists."""
    reach, _inv, _rp, _cfg = _reach_by_ip(engagement_dir, hvs)
    failed: Dict[str, int] = {}
    for st in reach.values():
        if st != "ok":
            failed[st] = failed.get(st, 0) + 1
    vulnerable: Set[str] = set()
    for f in findings or []:
        if f.get("confidence_tier") in CREDENTIALED_TIERS and _is_cve_check(f):
            ip = _ip_from_asset_key(f.get("asset_key"))
            if ip:
                vulnerable.add(ip)
    disproved = len(result.get("disproved_findings") or [])
    return {
        "assessed": bool(reach) or bool(vulnerable),
        "hosts_total": len(reach),
        "hosts_checked": sum(1 for st in reach.values() if st == "ok"),
        "hosts_failed": dict(sorted(failed.items())),
        "hosts_vulnerable": len(vulnerable),
        "merged": int(result.get("merged") or 0),
        "disproved": disproved,
        "unresolved": int(result.get("unresolved") or 0),
        "sources": dict(sorted((result.get("content_as_of") or {}).items())),
    }


def _ip_sort_key(ip: str) -> Tuple[int, ...]:
    try:
        return tuple(int(x) for x in ip.split("."))
    except ValueError:
        return (999,)


def _os_label(inv_h: Dict[str, Any], rp_h: Dict[str, Any], cfg_h: Dict[str, Any]) -> str:
    os_ = inv_h.get("os") if isinstance(inv_h.get("os"), dict) else {}
    win = os_.get("win") if isinstance(os_.get("win"), dict) else {}
    if win.get("product_name"):
        name = str(win.get("product_name"))
        # ProductName still says "Windows 10" on Windows 11 (registry quirk); the build-derived family decides.
        if str(win.get("product_family") or "") == "Windows 11" and name.startswith("Windows 10"):
            name = "Windows 11" + name[len("Windows 10"):]
        return _one_line(" ".join(str(x) for x in (name, win.get("display_version")) if x))
    if os_.get("id"):
        return _one_line(" ".join(str(x) for x in (os_.get("id"), os_.get("version_id"), os_.get("codename")) if x))
    if rp_h.get("osCaption"):
        return _one_line(rp_h.get("osCaption"))
    facts = cfg_h.get("facts") if isinstance(cfg_h.get("facts"), dict) else {}
    if facts.get("os.id"):
        return _one_line(f"{facts.get('os.id')} {facts.get('os.version_id') or ''}")
    return _one_line(facts.get("os.family") or "")


def _build_label(inv_h: Dict[str, Any], rp_h: Dict[str, Any], cfg_h: Dict[str, Any]) -> str:
    os_ = inv_h.get("os") if isinstance(inv_h.get("os"), dict) else {}
    win = os_.get("win") if isinstance(os_.get("win"), dict) else {}
    if win.get("current_build"):
        ubr = win.get("ubr")
        return _one_line(f"{win.get('current_build')}.{ubr}" if ubr not in (None, "") else win.get("current_build"), 40)
    if os_.get("kernel_running"):
        return _one_line(os_.get("kernel_running"), 64)
    if rp_h.get("osBuild"):
        return _one_line(rp_h.get("osBuild"), 40)
    facts = cfg_h.get("facts") if isinstance(cfg_h.get("facts"), dict) else {}
    return _one_line(facts.get("kernel.running") or "", 64)


def _int_or_none(v: Any) -> Optional[int]:
    if isinstance(v, bool):
        return None
    try:
        return max(0, min(100000, int(v)))
    except (TypeError, ValueError):
        return None


def _mask_hostnames_default(engagement_dir: Union[str, Path]) -> bool:
    """Hostnames are hidden unless scope.json chose full disclosure (report.mask.should_mask).
    An unreadable scope masks (fail closed)."""
    scope = _read_json(Path(engagement_dir) / "scope.json")
    try:
        from axoltek.report.mask import should_mask
        return bool(should_mask(scope if isinstance(scope, dict) else {}))
    except Exception:
        return True


def build_host_patch_status(engagement_dir: Union[str, Path], findings: Iterable[Dict[str, Any]],
                            disproved: Optional[Iterable[Dict[str, Any]]] = None,
                            host_vuln_status: Optional[Dict[str, Any]] = None,
                            mask_hostnames: Optional[bool] = None) -> List[Dict[str, Any]]:
    """Per-host patch rows (design 6.1): ip, hostname, os, build_or_kernel, last_patch_date,
    pending_updates, reboot_required, eol_state, confirmed{critical,high,medium,low}, kev_count,
    ruled_out_count, collector, reach_status. Empty when no credentialed data exists.

    ``hostname`` is None when masking applies (``mask_hostnames`` None = decide from scope.json):
    the collector files' hostnames are not in report/mask.build_mask_map, so they are dropped
    here rather than leaked; the IP still identifies the row."""
    if mask_hostnames is None:
        mask_hostnames = _mask_hostnames_default(engagement_dir)
    hvs = host_vuln_status if host_vuln_status is not None else load_host_vuln_status(engagement_dir)
    reach, inv, rp, cfg = _reach_by_ip(engagement_dir, hvs)
    if not reach:
        return []
    findings = list(findings or [])
    ruled: Dict[str, int] = {}
    for d in disproved or []:
        ip = str(d.get("host") or "")
        ruled[ip] = ruled.get(ip, 0) + 1
    rows: List[Dict[str, Any]] = []
    for ip in sorted(reach, key=_ip_sort_key):
        inv_h, rp_h, cfg_h = inv.get(ip) or {}, rp.get(ip) or {}, cfg.get(ip) or {}
        facts = cfg_h.get("facts") if isinstance(cfg_h.get("facts"), dict) else {}
        reboot = None
        for k in ("updates.rebootRequired", "kernel.rebootPending"):
            if isinstance(facts.get(k), bool):
                reboot = bool(reboot) or facts[k]
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        kev = 0
        eol_state = None
        for f in findings:
            if _ip_from_asset_key(f.get("asset_key")) != ip:
                continue
            sev = str(f.get("severity_normalized") or f.get("severity") or "").strip().lower()
            if _norm(f.get("check_id")) == EOL_CHECK_ID:
                st = "eol" if sev in ("critical", "high") else ("eol_soon" if sev in ("low", "medium") else None)
                if st == "eol" or (st and eol_state is None):
                    eol_state = st
                continue
            if f.get("confidence_tier") in CREDENTIALED_TIERS and _is_cve_check(f):
                if sev in counts:
                    counts[sev] += 1
                if f.get("in_cisa_kev") is True:
                    kev += 1
        collector = _norm(inv_h.get("collector") or rp_h.get("collector") or cfg_h.get("collector")
                          or ((hvs or {}).get("hosts") or {}).get(ip, {}).get("collector"))
        if collector == "ssh" and cfg_h.get("sudo_used") is True:
            collector = "ssh+sudo"
        rows.append({
            "ip": ip,
            "hostname": (None if mask_hostnames
                         else _one_line(inv_h.get("hostname") or rp_h.get("hostname") or "", 80) or None),
            "os": _os_label(inv_h, rp_h, cfg_h) or None,
            "build_or_kernel": _build_label(inv_h, rp_h, cfg_h) or None,
            "last_patch_date": _one_line(rp_h.get("lastInstalledOn") or "", 32) or None,
            "pending_updates": _int_or_none(rp_h.get("pendingUpdates")),
            "reboot_required": reboot,
            "eol_state": eol_state,
            "confirmed": counts,
            "kev_count": kev,
            "ruled_out_count": ruled.get(ip, 0),
            "collector": _COLLECTOR_LABELS.get(collector, _one_line(collector, 16) or None),
            "reach_status": reach.get(ip) or "not_attempted",
        })
    return rows
