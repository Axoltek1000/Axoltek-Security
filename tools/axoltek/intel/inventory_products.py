# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Inventory -> product records, shared by advisories.py (TI-1) and kev_fastlane.py (R-2/S-7).

Reads the existing engagement/assets/inventory.json host schema (``ip``, ``hostname``,
``ports``, ``services`` like "80/http (Apache httpd 2.4.49)", ``class``, ``notes``) and turns
each service banner into a normalised (cpe_vendor, cpe_product, version) record by reusing
cpe_match.parse_banner / _alias_for. Banners are attacker-influenced DATA: they are only
parsed with fixed regexes, never executed or sent anywhere.

Also derives two flags the emergency lane needs:
  * ``internet_facing``  explicit host flag, ``exposure`` of open/internet/external, or a
    globally routable IP address.
  * ``never_auto_touch`` domain controllers, backup servers, hypervisors and OT/ICS assets,
    which every automation must exclude (roadmap section 3.6).
"""
from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

from axoltek.intel.cpe_match import PRODUCT_ALIASES, _alias_for, parse_banner
from axoltek.safety.never_touch import classify as _shared_classify

NEVER_AUTO_TOUCH_HINTS = (
    "domain controller", "domain_controller", "domaincontroller", "backup", "veeam",
    "hypervisor", "esxi", "vcenter", "hyper-v", "proxmox", "ot", "ics", "scada", "plc", "hmi",
)
_NEVER_TOKENS = {"dc", "ot", "ics", "plc", "hmi", "scada"}
_EXPOSURE_OPEN = {"open", "internet", "external", "public", "internet-facing", "internet_facing"}


def load_inventory(engagement_dir: Union[str, Path]) -> List[Dict[str, Any]]:
    """Read <engagement>/assets/inventory.json; absent or unreadable -> []."""
    path = Path(engagement_dir) / "assets" / "inventory.json"
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return []
    if isinstance(data, dict):
        data = data.get("hosts", [])
    return [h for h in data if isinstance(h, dict)] if isinstance(data, list) else []


def asset_key(host: Dict[str, Any]) -> str:
    return str(host.get("ip") or host.get("hostname") or host.get("name") or "unknown").strip()


def is_internet_facing(host: Dict[str, Any]) -> bool:
    for k in ("internet_facing", "internetFacing", "public"):
        if isinstance(host.get(k), bool):
            return bool(host.get(k))
    exp = str(host.get("exposure") or "").strip().lower()
    if exp in _EXPOSURE_OPEN:
        return True
    if exp in ("controlled", "internal", "isolated", "private"):
        return False
    ip = str(host.get("ip") or "").strip()
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def is_never_auto_touch(host: Dict[str, Any]) -> bool:
    """True when the host is in the never-auto-touch class (DC, backup, hypervisor, OT/ICS).

    Delegates to the shared token-based classifier (axoltek.safety.never_touch) so the KEV
    fast lane, patch rings, remediation and containment all agree. It inspects class / role /
    tags / type / notes labels, hostname / fqdn / name, and every explicit flag spelling.
    """
    return bool(_shared_classify(host))


def host_products(host: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Normalised product records for one host's service banners (and explicit software list)."""
    out: List[Dict[str, Any]] = []
    seen = set()
    for svc in host.get("services") or []:
        m = re.search(r"\(([^)]+)\)", str(svc))
        banner = m.group(1) if m else str(svc)
        parsed = parse_banner(banner)
        product = parsed["product"] if parsed else banner.strip().lower()
        version = parsed["version"] if parsed else ""
        alias = _alias_for(product) if product else None
        if not alias:
            continue
        key = (alias[0], alias[1], version)
        if key in seen:
            continue
        seen.add(key)
        out.append({"vendor": alias[0], "product": alias[1], "version": version,
                    "banner": banner.strip()[:200], "source": "service_banner"})
    # Optional structured software list, e.g. from credentialed collectors.
    for sw in host.get("software") or []:
        if not isinstance(sw, dict):
            continue
        vendor = str(sw.get("vendor") or "").strip().lower().replace(" ", "_")
        product = str(sw.get("product") or sw.get("name") or "").strip().lower()
        if not product:
            continue
        alias = _alias_for(product)
        if alias:
            vendor, product = alias
        else:
            product = product.replace(" ", "_")
        version = str(sw.get("version") or "").strip()
        key = (vendor, product, version)
        if key in seen:
            continue
        seen.add(key)
        out.append({"vendor": vendor, "product": product, "version": version,
                    "banner": "", "source": "software_inventory"})
    return out


def inventory_products(inventory: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Flatten an inventory into per-(asset, product) records with exposure flags."""
    records: List[Dict[str, Any]] = []
    for h in inventory or []:
        if not isinstance(h, dict):
            continue
        key = asset_key(h)
        facing = is_internet_facing(h)
        nat = is_never_auto_touch(h)
        for p in host_products(h):
            records.append({**p, "asset": key, "internet_facing": facing, "never_auto_touch": nat})
    return records


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", str(s).lower()).strip()


def normalise_vendor_product(vendor: str, product: str) -> Tuple[str, str]:
    """Map a free-text (vendor, product) pair (e.g. KEV 'Apache', 'HTTP Server') to the CPE
    (vendor, product) keys used by cpe_match. Falls back to lowercase/underscore form."""
    # Exact alias lookups only: substring matching would map "Apache Log4j" to Apache httpd.
    combined = f"{vendor} {product}".strip()
    for candidate in (combined, product):
        key = _norm(candidate)
        if key and key in PRODUCT_ALIASES:
            return PRODUCT_ALIASES[key]
    v = _norm(vendor).replace(" ", "_")
    p = _norm(product).replace(" ", "_")
    return v, p


def product_matches(rec_vendor: str, rec_product: str, vendor: str, product: str) -> bool:
    """True when a normalised inventory product equals a normalised advisory/KEV product."""
    return (rec_vendor, rec_product) == (vendor, product)


KNOWN_PRODUCT_TERMS: Dict[str, Tuple[str, str]] = dict(PRODUCT_ALIASES)
