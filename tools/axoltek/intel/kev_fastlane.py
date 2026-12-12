# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""KEV emergency fast lane (AI-adversary roadmap R-2 engine part, S-7 version-check specs).

KEV (or a KEV delta) intersected with the inventory and findings produces emergency items
with an SLA clock measured in hours, written to the shared contract
``<engagement>/intel/kev-emergency.json``. It also generates **version-check specs** for S-7
(``<engagement>/intel/kev-version-checks.json``): product, CPE and the vulnerable version
ranges from the offline NVD index. Specs describe *version detection only*; nothing here runs
a check, sends a payload, or uses a public proof of concept.

SLA defaults (owner-configurable through ``sla_config`` or ``<engagement>/intel/kev-sla.json``):
  * KEV with known ransomware campaign use: 24 h
  * internet-facing asset:                  48 h
  * internal asset:                          7 days (168 h)
The shortest applicable SLA wins. The clock starts when the intersection is first detected and
is preserved across re-runs (as are ``state`` and ``ticket_ref``), so a rescan never resets it.

Prioritisation rule (TI-4 / counter-matrix row 20): the existence of a public PoC never raises
priority or shortens an SLA. ``poc_provenance: "unverified_public"`` is informational only.

Never-auto-touch assets (DCs, backup servers, hypervisors, OT) are flagged so every
automation downstream excludes them. No network access.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple, Union

from axoltek.intel.cisa_kev import CisaKevCatalog, KevRecord
from axoltek.intel.cpe_match import NvdIndex, _in_range
from axoltek.intel.freshness import iso, parse_iso, utcnow
from axoltek.intel.inventory_products import (
    asset_key,
    inventory_products,
    is_internet_facing,
    is_never_auto_touch,
    load_inventory,
)

DEFAULT_SLA_HOURS: Dict[str, int] = {
    "ransomware_hours": 24,
    "internet_facing_hours": 48,
    "internal_hours": 168,
}
EMERGENCY_SCHEMA = "axoltek.kev-emergency/1"
VERSION_CHECK_SCHEMA = "axoltek.kev-version-checks/1"
VALID_STATES = ("open", "patched", "verified", "hunted")
POC_UNVERIFIED = "unverified_public"
_BOUND_KEYS = ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding",
               "versionEndExcluding", "exact")


def _read_json(path: Path) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except Exception:
        return None


def load_sla_config(engagement_dir: Optional[Union[str, Path]] = None,
                    overrides: Optional[Dict[str, Any]] = None) -> Dict[str, int]:
    cfg = dict(DEFAULT_SLA_HOURS)
    sources: List[Any] = []
    if engagement_dir:
        sources.append(_read_json(Path(engagement_dir) / "intel" / "kev-sla.json"))
    sources.append(overrides)
    for src in sources:
        if not isinstance(src, dict):
            continue
        for k in DEFAULT_SLA_HOURS:
            v = src.get(k)
            if isinstance(v, (int, float)) and not isinstance(v, bool) and 1 <= v <= 24 * 365:
                cfg[k] = int(v)
    return cfg


def sla_hours_for(kev: Optional[KevRecord], internet_facing: bool, cfg: Dict[str, int]) -> Tuple[int, str]:
    """Shortest applicable SLA and the reason. PoC availability is deliberately NOT an input."""
    options: List[Tuple[int, str]] = []
    if kev is not None and kev.is_ransomware:
        options.append((cfg["ransomware_hours"], "kev_known_ransomware_use"))
    if internet_facing:
        options.append((cfg["internet_facing_hours"], "internet_facing"))
    else:
        options.append((cfg["internal_hours"], "internal"))
    return min(options, key=lambda o: o[0])


# --------------------------------------------------------------------------------------------
# Inputs
# --------------------------------------------------------------------------------------------

_KV_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*):\s?(.*)$")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def load_findings(engagement_dir: Union[str, Path]) -> List[Dict[str, Any]]:
    """Parse <engagement>/findings/*.md 'key: value' headers (as written by vuln_correlate).
    Only plain key/value text is read; nothing is evaluated."""
    fdir = Path(engagement_dir) / "findings"
    out: List[Dict[str, Any]] = []
    if not fdir.is_dir():
        return out
    for p in sorted(fdir.glob("*.md")):
        try:
            text = p.read_text(encoding="utf-8-sig")
        except Exception:
            continue
        rec: Dict[str, Any] = {"_file": p.name}
        for line in text.splitlines()[:200]:
            m = _KV_RE.match(line)
            if m and m.group(1) not in rec:
                rec[m.group(1)] = m.group(2).strip()
        if rec.get("cve"):
            out.append(rec)
    return out


def _finding_asset(f: Dict[str, Any]) -> str:
    for k in ("asset", "ip", "host"):
        if f.get(k):
            return str(f[k]).strip()
    ak = str(f.get("asset_key") or "")
    if ak:
        # vuln_correlate writes "<ip>:<CVE>"; strip a trailing CVE id
        return re.sub(r":CVE-\d{4}-\d+$", "", ak, flags=re.IGNORECASE).strip()
    assets = str(f.get("assets") or "").strip()
    return assets.split(" ", 1)[0] if assets else ""


def _poc_flag(f: Dict[str, Any]) -> Optional[str]:
    for k in ("poc_available", "public_poc", "poc", "exploit_public"):
        v = f.get(k)
        if v is True or str(v).strip().lower() in ("true", "yes", "1"):
            return POC_UNVERIFIED
    return None


def cve_rules(nvd: Optional[NvdIndex]) -> Dict[str, List[Tuple[str, Dict[str, Any]]]]:
    """Reverse NVD index: CVE -> [(vendor:product, rule)]."""
    out: Dict[str, List[Tuple[str, Dict[str, Any]]]] = {}
    if not nvd or not nvd.loaded:
        return out
    for key, rules in nvd.index.items():
        for r in rules or []:
            c = str(r.get("cve") or "").strip().upper()
            if c:
                out.setdefault(c, []).append((key.lower(), r))
    return out


def _kev_product_key(rec: KevRecord, vocab: Dict[str, Tuple[str, str]]) -> str:
    from axoltek.intel.advisories import kev_product_key
    return kev_product_key(rec.vendor_project, rec.product, vocab)


# --------------------------------------------------------------------------------------------
# Engine
# --------------------------------------------------------------------------------------------

def compute_emergency_items(
    kev: CisaKevCatalog,
    inventory: List[Dict[str, Any]],
    findings: Optional[List[Dict[str, Any]]] = None,
    nvd: Optional[NvdIndex] = None,
    only_cves: Optional[Iterable[str]] = None,
    sla_config: Optional[Dict[str, int]] = None,
    previous: Optional[Dict[str, Any]] = None,
    now: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    """KEV (optionally restricted to ``only_cves``, e.g. a KEV delta) x inventory/findings."""
    now = now or utcnow()
    cfg = sla_config or dict(DEFAULT_SLA_HOURS)
    scope: Set[str] = {c.strip().upper() for c in only_cves} if only_cves is not None else kev.all_cves()
    from axoltek.intel.advisories import load_config, product_vocabulary

    vocab = product_vocabulary(load_config())
    records = inventory_products(inventory)
    by_asset: Dict[str, Dict[str, Any]] = {}
    for r in records:
        by_asset.setdefault(r["asset"], r)
    host_flags = {asset_key(h): (is_internet_facing(h), is_never_auto_touch(h))
                  for h in inventory or [] if isinstance(h, dict)}
    rules_by_cve = cve_rules(nvd)
    hits: Dict[Tuple[str, str], Dict[str, Any]] = {}

    # 1. Findings that already carry a KEV CVE (strongest: CVE correlated to a specific asset).
    for f in findings or []:
        for cve in {c.upper() for c in _CVE_RE.findall(str(f.get("cve") or ""))}:
            if cve not in scope or not kev.contains(cve):
                continue
            asset = _finding_asset(f)
            if not asset:
                continue
            rec = by_asset.get(asset, {})
            hits[(cve, asset)] = {
                "cve": cve, "asset": asset,
                "product": str(f.get("product") or (f"{rec.get('vendor')}:{rec.get('product')}" if rec else "")),
                "version": rec.get("version") or None,
                "match_basis": "finding_cve",
                "internet_facing": host_flags.get(asset, (_ip_facing(asset), False))[0],
                "never_auto_touch": host_flags.get(asset, (False, False))[1],
                "poc_provenance": _poc_flag(f),
            }

    # 2. Inventory product match against the KEV entry, version-checked when NVD has ranges.
    for cve in sorted(scope):
        krec = kev.get(cve)
        if krec is None:
            continue
        pkey = _kev_product_key(krec, vocab)
        rules = [r for (k, r) in rules_by_cve.get(cve, []) if k == pkey]
        rule_keys = {k for (k, _r) in rules_by_cve.get(cve, [])}
        for r in records:
            rkey = f"{r['vendor']}:{r['product']}"
            if rkey != pkey and rkey not in rule_keys:
                continue
            if (cve, r["asset"]) in hits:
                continue
            applicable = [rule for (k, rule) in rules_by_cve.get(cve, []) if k == rkey] or rules
            if applicable and r.get("version"):
                if not any(_in_range(r["version"], rule) for rule in applicable):
                    continue  # detected version is outside every vulnerable range
                basis = "version_in_vulnerable_range"
            else:
                basis = "product_match_version_unconfirmed"
            hits[(cve, r["asset"])] = {
                "cve": cve, "asset": r["asset"], "product": rkey, "version": r.get("version") or None,
                "match_basis": basis, "internet_facing": r["internet_facing"],
                "never_auto_touch": r["never_auto_touch"], "poc_provenance": None,
            }

    prev_items = {}
    for it in (previous or {}).get("items") or []:
        if isinstance(it, dict) and it.get("cve") and it.get("asset"):
            prev_items[(str(it["cve"]).upper(), str(it["asset"]))] = it

    items: List[Dict[str, Any]] = []
    for (cve, asset), h in sorted(hits.items()):
        krec = kev.get(cve)
        sla, reason = sla_hours_for(krec, h["internet_facing"], cfg)
        old = prev_items.get((cve, asset), {})
        detected = parse_iso(old.get("detected_at")) or now
        state = old.get("state") if old.get("state") in VALID_STATES else "open"
        items.append({
            "cve": cve,
            "asset": asset,
            "product": h["product"],
            "kev_date_added": krec.date_added if krec else None,
            "sla_hours": sla,
            "due_by": iso(detected + timedelta(hours=sla)),
            "state": state,
            "ticket_ref": old.get("ticket_ref"),
            # Optional, additive fields:
            "detected_at": iso(detected),
            "last_seen": iso(now),
            "sla_reason": reason,
            "overdue": state == "open" and now > detected + timedelta(hours=sla),
            "kev_due_date": krec.due_date if krec else None,
            "known_ransomware_use": bool(krec and krec.is_ransomware),
            "required_action": krec.required_action if krec else "",
            "version": h["version"],
            "match_basis": h["match_basis"],
            "internet_facing": h["internet_facing"],
            "never_auto_touch": h["never_auto_touch"],
            "poc_provenance": h["poc_provenance"],
            "poc_provenance_note": ("informational only; a public PoC never changes priority or SLA"
                                    if h["poc_provenance"] else None),
            "still_detected": True,
            "counter_ids": ["C02"],
            "mandiant_layer": 3,
        })
    # Keep previously tracked items that were not re-detected (e.g. patched): never drop history.
    # Items whose CVE is outside this run's scope (e.g. a --delta-only run after a full run)
    # were not re-evaluated, so they are carried over unchanged rather than marked undetected.
    current = {(i["cve"], i["asset"]) for i in items}
    for key, old in sorted(prev_items.items()):
        if key in current:
            continue
        kept = dict(old)
        if key[0] in scope:
            kept["still_detected"] = False
            kept["overdue"] = False
        items.append(kept)
    return items


def _ip_facing(asset: str) -> bool:
    import ipaddress
    try:
        return ipaddress.ip_address(asset).is_global
    except ValueError:
        return False


# --------------------------------------------------------------------------------------------
# S-7: version-check specs (generation only)
# --------------------------------------------------------------------------------------------

def generate_version_check_specs(
    items: List[Dict[str, Any]],
    kev: CisaKevCatalog,
    nvd: Optional[NvdIndex] = None,
) -> List[Dict[str, Any]]:
    """One spec per (CVE, product): CPE, vulnerable ranges (if cached) and target assets.

    Specs describe what version to look for and where. They never contain exploit steps,
    payloads or PoC references; the executor (patch lane / guard) may only read versions."""
    rules_by_cve = cve_rules(nvd)
    groups: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for it in items:
        if not it.get("still_detected", True):
            continue
        cve, product = it.get("cve"), str(it.get("product") or "")
        if not cve or not product:
            continue
        g = groups.setdefault((cve, product), {"assets": set(), "observed_versions": set()})
        g["assets"].add(it["asset"])
        if it.get("version"):
            g["observed_versions"].add(str(it["version"]))
    specs: List[Dict[str, Any]] = []
    for (cve, product), g in sorted(groups.items()):
        vendor, _, prod = product.partition(":")
        krec = kev.get(cve)
        ranges = []
        for k, r in rules_by_cve.get(cve, []):
            if k == product.lower():
                rng = {b: r[b] for b in _BOUND_KEYS if r.get(b)}
                if rng and rng not in ranges:
                    ranges.append(rng)
        specs.append({
            "id": f"VC-{cve}-{re.sub(r'[^a-z0-9]+', '-', product.lower()).strip('-')}",
            "cve": cve,
            "vendor": vendor,
            "product": prod or product,
            "cpe": f"cpe:2.3:a:{vendor}:{prod or product}:*:*:*:*:*:*:*:*" if prod else None,
            "kev_name": krec.vulnerability_name if krec else "",
            "vulnerable_ranges": ranges,
            "ranges_source": "nvd-product-index" if ranges else "unavailable (version must be compared to the vendor advisory by a person)",
            "fixed_versions": sorted({r["versionEndExcluding"] for r in ranges if r.get("versionEndExcluding")}),
            "assets": sorted(g["assets"]),
            "observed_versions": sorted(g["observed_versions"]),
            "method": "version_detection_only",
            "tier": 1,
            "detection_sources": [
                "inventory service banner (already collected; no new traffic)",
                "credentialed read-only package/version query through existing collectors (os_patch, remote_patch)",
            ],
            "prohibited": ["exploit attempts", "public proof-of-concept code", "payload-carrying scanner templates"],
            "guard_note": "Any active check must go through the guard; nuclei KEV templates that carry payloads are refused (roadmap section 6.10).",
        })
    return specs


def evaluate_version(spec: Dict[str, Any], version: str) -> str:
    """Offline comparison of a detected version against a spec: vulnerable / not_vulnerable / unknown."""
    ranges = spec.get("vulnerable_ranges") or []
    if not version or not ranges:
        return "unknown"
    return "vulnerable" if any(_in_range(str(version), r) for r in ranges) else "not_vulnerable"


# --------------------------------------------------------------------------------------------
# Contract writers
# --------------------------------------------------------------------------------------------

def _write(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(path)


def run_fastlane(
    engagement_dir: Union[str, Path],
    cache_dir: Optional[Union[str, Path]] = None,
    only_cves: Optional[Iterable[str]] = None,
    kev: Optional[CisaKevCatalog] = None,
    nvd: Optional[NvdIndex] = None,
    sla_overrides: Optional[Dict[str, Any]] = None,
    now: Optional[datetime] = None,
    write: bool = True,
) -> Dict[str, Any]:
    """Compute and (by default) write kev-emergency.json and kev-version-checks.json."""
    from axoltek.intel.advisories import DEFAULT_CACHE_DIR

    now = now or utcnow()
    eng = Path(engagement_dir)
    cdir = Path(cache_dir or DEFAULT_CACHE_DIR)
    kev = kev if kev is not None else CisaKevCatalog.from_file(cdir / "cisa_kev.json")
    nvd = nvd if nvd is not None else NvdIndex.from_dir(cdir / "nvd")
    cfg = load_sla_config(eng, sla_overrides)
    emergency_path = eng / "intel" / "kev-emergency.json"
    previous = _read_json(emergency_path) if emergency_path.exists() else None
    items = compute_emergency_items(kev, load_inventory(eng), load_findings(eng), nvd,
                                    only_cves=only_cves, sla_config=cfg,
                                    previous=previous if isinstance(previous, dict) else None, now=now)
    emergency = {
        "schema": EMERGENCY_SCHEMA,
        "generated_at": iso(now),
        "sla_config": cfg,
        "scope": "kev_delta" if only_cves is not None else "full_kev",
        "items": items,
    }
    checks = {
        "schema": VERSION_CHECK_SCHEMA,
        "generated_at": iso(now),
        "specs": generate_version_check_specs(items, kev, nvd),
    }
    if write:
        _write(emergency_path, emergency)
        _write(eng / "intel" / "kev-version-checks.json", checks)
    return {"emergency": emergency, "version_checks": checks}


def main(argv: Optional[List[str]] = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="KEV emergency fast lane (offline): KEV x inventory -> SLA items")
    ap.add_argument("engagement")
    ap.add_argument("--cache-dir", default=None)
    ap.add_argument("--delta-only", action="store_true",
                    help="restrict to CVEs added since the previous KEV snapshot (kev-history/)")
    args = ap.parse_args(argv)
    only = None
    if args.delta_only:
        from axoltek.intel.advisories import DEFAULT_CACHE_DIR
        from axoltek.intel.kev_delta import delta_from_cache
        only = delta_from_cache(args.cache_dir or DEFAULT_CACHE_DIR).added_cves
    res = run_fastlane(args.engagement, cache_dir=args.cache_dir, only_cves=only)
    items = [i for i in res["emergency"]["items"] if i.get("still_detected", True)]
    print(f"KEV emergency items: {len(items)}; version-check specs: {len(res['version_checks']['specs'])}")
    for i in items:
        print(f"  [{i['sla_hours']}h due {i['due_by']}] {i['cve']} on {i['asset']} ({i['match_basis']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
