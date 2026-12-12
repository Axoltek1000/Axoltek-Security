# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Build the offline product->CVE index from raw NVD 2.0 JSON feeds (Phase 2 updater half).

`Update-Utilities.ps1 -UpdateCveFeed` downloads the NVD JSON 2.0 feeds (yearly + recent/modified,
or API pages) into data/intel-cache/nvd/raw/ and then calls this module to compile them into the
compact data/intel-cache/nvd/product-index.json that cpe_match.NvdIndex consumes. Keeping the
build offline and incremental means the scan itself never touches the network.

Index shape:
  { "schema": "axoltek.nvd-product-index/1", "built": "<iso>", "cveCount": N,
    "products": { "vendor:product": [ {cve, baseSeverity?, versionStartIncluding?,
      versionStartExcluding?, versionEndIncluding?, versionEndExcluding?, exact?, platforms}, ... ] } }
  ``platforms`` = ["vendor:product" of non-vulnerable AND-sibling "running on" CPEs, target_sw values];
  [] means the configuration names no platform restriction.
"""
from __future__ import annotations

import gzip
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional


def _base_severity(cve: Dict[str, Any]) -> str:
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30"):
        arr = metrics.get(key) or []
        if arr:
            sev = ((arr[0] or {}).get("cvssData") or {}).get("baseSeverity")
            if sev:
                return str(sev).upper()
    arr = metrics.get("cvssMetricV2") or []
    if arr:
        return str((arr[0] or {}).get("baseSeverity") or "").upper() or "MEDIUM"
    return "MEDIUM"


def _iter_cpe_matches(cve: Dict[str, Any]) -> Iterable[Dict[str, Any]]:
    for m, _plats in _iter_cpe_matches_with_platforms(cve):
        yield m


def _cpe_vendor_product(criteria: str) -> Optional[str]:
    parts = str(criteria or "").split(":")
    if len(parts) < 5 or parts[0] != "cpe":
        return None
    vendor, product = parts[3].lower(), parts[4].lower()
    if not vendor or not product or vendor in ("*", "-") or product in ("*", "-"):
        return None
    return f"{vendor}:{product}"


def _target_sw(criteria: str) -> Optional[str]:
    # cpe:2.3:part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other
    parts = str(criteria or "").split(":")
    if len(parts) < 11:
        return None
    ts = parts[10].strip().lower()
    return None if ts in ("", "*", "-") else ts


def _iter_cpe_matches_with_platforms(cve: Dict[str, Any]) -> Iterable[tuple]:
    """Yield (vulnerable cpeMatch, platforms) pairs. ``platforms`` lists the non-vulnerable "running on"
    CPEs (``vendor:product``) that are AND-siblings of the match (same AND configuration, or same AND
    node) plus the match's own target_sw value; ``[]`` = no platform restriction."""
    for cfg in cve.get("configurations") or []:
        if not isinstance(cfg, dict):
            continue
        nodes = [n for n in (cfg.get("nodes") or []) if isinstance(n, dict)]
        cfg_and = str(cfg.get("operator") or "").upper() == "AND"
        cfg_running_on: List[str] = []
        if cfg_and:
            for node in nodes:
                for m in node.get("cpeMatch") or []:
                    if isinstance(m, dict) and not m.get("vulnerable"):
                        vp = _cpe_vendor_product(m.get("criteria", ""))
                        if vp and vp not in cfg_running_on:
                            cfg_running_on.append(vp)
        for node in nodes:
            matches = [m for m in (node.get("cpeMatch") or []) if isinstance(m, dict)]
            node_running_on: List[str] = []
            if str(node.get("operator") or "").upper() == "AND":
                for m in matches:
                    if not m.get("vulnerable"):
                        vp = _cpe_vendor_product(m.get("criteria", ""))
                        if vp and vp not in node_running_on:
                            node_running_on.append(vp)
            for m in matches:
                if not m.get("vulnerable"):
                    continue
                plats: List[str] = []
                for vp in cfg_running_on + node_running_on:
                    if vp not in plats:
                        plats.append(vp)
                ts = _target_sw(m.get("criteria", ""))
                if ts and ts not in plats:
                    plats.append(ts)
                yield m, plats


def _vendor_product_version(criteria: str) -> Optional[tuple]:
    # cpe:2.3:<part>:<vendor>:<product>:<version>:...
    parts = str(criteria).split(":")
    if len(parts) < 6 or parts[0] != "cpe":
        return None
    return parts[3].lower(), parts[4].lower(), parts[5]


def add_cve(index: Dict[str, List[Dict[str, Any]]], cve: Dict[str, Any]) -> None:
    cid = str(cve.get("id") or "").strip().upper()
    if not cid:
        return
    sev = _base_severity(cve)
    for m, plats in _iter_cpe_matches_with_platforms(cve):
        vp = _vendor_product_version(m.get("criteria", ""))
        if not vp:
            continue
        vendor, product, version = vp
        if not vendor or not product or vendor == "*" or product == "*":
            continue
        rule: Dict[str, Any] = {"cve": cid, "baseSeverity": sev}
        for b in ("versionStartIncluding", "versionStartExcluding",
                  "versionEndIncluding", "versionEndExcluding"):
            if m.get(b):
                rule[b] = m[b]
        # An explicit, non-wildcard version in the CPE itself is an exact match.
        if version not in ("*", "-", "") and len(rule) == 2:
            rule["exact"] = version
        # Skip product-wide "*" with no bounds (too broad to assert on a specific version).
        if len(rule) == 2 and version in ("*", "-", ""):
            continue
        # Platform context for host_vuln_match ("running on" AND-siblings + target_sw); [] = unrestricted.
        rule["platforms"] = list(plats)
        index.setdefault(f"{vendor}:{product}", []).append(rule)


def _load_feed(path: Path) -> Dict[str, Any]:
    raw = gzip.decompress(path.read_bytes()) if path.suffix == ".gz" else path.read_bytes()
    return json.loads(raw.decode("utf-8"))


def build_index(raw_dir: Path, out_path: Path) -> Dict[str, Any]:
    """Compile every NVD feed in raw_dir into out_path. Returns summary stats."""
    raw_dir, out_path = Path(raw_dir), Path(out_path)
    index: Dict[str, List[Dict[str, Any]]] = {}
    cve_ids = set()
    feeds = sorted(list(raw_dir.glob("*.json")) + list(raw_dir.glob("*.json.gz")))
    for feed in feeds:
        try:
            doc = _load_feed(feed)
        except Exception:
            continue
        for item in doc.get("vulnerabilities") or []:
            cve = item.get("cve") if isinstance(item, dict) else None
            if not cve:
                continue
            cid = str(cve.get("id") or "").upper()
            if cid:
                cve_ids.add(cid)
            add_cve(index, cve)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    import datetime
    payload = {
        "schema": "axoltek.nvd-product-index/1",
        "built": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "cveCount": len(cve_ids),
        "productCount": len(index),
        "products": index,
    }
    tmp = out_path.with_suffix(out_path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    tmp.replace(out_path)
    return {"feeds": len(feeds), "cves": len(cve_ids), "products": len(index), "out": str(out_path)}


def main() -> None:
    import argparse
    ap = argparse.ArgumentParser(description="Compile raw NVD 2.0 JSON feeds into product-index.json")
    ap.add_argument("--raw-dir", default=None, help="dir of NVD *.json(.gz) feeds (default: data/intel-cache/nvd/raw)")
    ap.add_argument("--out", default=None, help="output index path (default: data/intel-cache/nvd/product-index.json)")
    args = ap.parse_args()
    base = Path(__file__).resolve().parent.parent.parent.parent / "data" / "intel-cache" / "nvd"
    raw_dir = Path(args.raw_dir) if args.raw_dir else base / "raw"
    out = Path(args.out) if args.out else base / "product-index.json"
    stats = build_index(raw_dir, out)
    print(f"NVD index built: {stats['cves']} CVEs, {stats['products']} products from {stats['feeds']} feeds -> {stats['out']}")


if __name__ == "__main__":
    main()
