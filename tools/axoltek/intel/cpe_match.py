# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Offline product+version -> CVE correlation (roadmap #8 completion / Phase 2).

Turns the free-text service/version banners captured by `nmap -sV` (already stored in
engagement/assets/inventory.json as `services[]`, e.g. "80/http (Apache httpd 2.4.49)")
into concrete CVE candidates, entirely offline, by matching against a pre-built NVD
product index (data/intel-cache/nvd/product-index.json, produced by nvd_build.py).

This is the "CVE discovery" half that the KEV/EPSS/SSVC prioritiser (prioritizer.py)
presupposes: once a finding carries a real CVE id, build_report_model() enriches it with
KEV/EPSS/SSVC automatically. Matching is version-range aware (CPE
versionStartIncluding/Excluding, versionEndIncluding/Excluding) and reports a confidence
tier, because a version-only banner match is weaker than an authenticated or
nuclei-confirmed hit and must be labelled as such in the report.

No network calls. If the NVD index is absent (feed not yet downloaded), every lookup
returns [] so the pipeline degrades gracefully to the existing heuristics.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

DEFAULT_NVD_DIR = Path(__file__).resolve().parent.parent.parent.parent / "data" / "intel-cache" / "nvd"
PRODUCT_INDEX_NAME = "product-index.json"

# nmap -sV product banner token(s) -> (cpe_vendor, cpe_product). Lowercased, matched longest-first.
# The NVD index is authoritative for which CVEs exist; this table only normalises the common
# service names nmap emits to their canonical CPE vendor/product so the lookup key lines up.
PRODUCT_ALIASES: Dict[str, tuple] = {
    "apache httpd": ("apache", "http_server"),
    "apache http server": ("apache", "http_server"),
    "apache": ("apache", "http_server"),
    "nginx": ("nginx", "nginx"),
    "openssh": ("openbsd", "openssh"),
    "microsoft iis httpd": ("microsoft", "internet_information_services"),
    "microsoft iis": ("microsoft", "internet_information_services"),
    "iis": ("microsoft", "internet_information_services"),
    "lighttpd": ("lighttpd", "lighttpd"),
    "vsftpd": ("beasts", "vsftpd"),
    "proftpd": ("proftpd", "proftpd"),
    "pure-ftpd": ("pureftpd", "pure-ftpd"),
    "mysql": ("oracle", "mysql"),
    "mariadb": ("mariadb", "mariadb"),
    "postgresql": ("postgresql", "postgresql"),
    "redis": ("redis", "redis"),
    "mongodb": ("mongodb", "mongodb"),
    "elasticsearch": ("elastic", "elasticsearch"),
    "memcached": ("memcached", "memcached"),
    "openssl": ("openssl", "openssl"),
    "samba smbd": ("samba", "samba"),
    "samba": ("samba", "samba"),
    "dnsmasq": ("thekelleys", "dnsmasq"),
    "dropbear sshd": ("dropbear_ssh_project", "dropbear_ssh"),
    "dropbear": ("dropbear_ssh_project", "dropbear_ssh"),
    "exim smtpd": ("exim", "exim"),
    "exim": ("exim", "exim"),
    "postfix smtpd": ("postfix", "postfix"),
    "postfix": ("postfix", "postfix"),
    "php": ("php", "php"),
    "php-fpm": ("php", "php"),
    "isc bind": ("isc", "bind"),
    "bind": ("isc", "bind"),
    "microsoft ftpd": ("microsoft", "ftp_service"),
    "schannel": ("microsoft", "windows"),
}

_VERSION_RE = re.compile(r"\b(\d+(?:\.\d+){1,3})(?:([a-z]+)\d*|p\d+)?\b")


def parse_banner(banner: str) -> Optional[Dict[str, str]]:
    """Pull a (product, version) pair out of an nmap -sV banner.
    'Apache httpd 2.4.49' -> {product:'apache httpd', version:'2.4.49'}. Returns None when
    no version is present (version-less banners cannot be asserted against a CVE range)."""
    if not banner:
        return None
    b = banner.strip()
    m = _VERSION_RE.search(b)
    if not m:
        return None
    version = m.group(1)
    product = b[:m.start()].strip(" -_/").lower()
    product = re.sub(r"\s+", " ", product)
    if not product:
        return None
    return {"product": product, "version": version, "raw": b}


def _alias_for(product: str) -> Optional[tuple]:
    """Resolve a parsed product string to (cpe_vendor, cpe_product), longest alias first."""
    p = product.lower().strip()
    if p in PRODUCT_ALIASES:
        return PRODUCT_ALIASES[p]
    for alias in sorted(PRODUCT_ALIASES, key=len, reverse=True):
        if alias in p:
            return PRODUCT_ALIASES[alias]
    return None


def _ver_key(v: str) -> List[tuple]:
    """Segment a version into comparable (number, suffix) tuples. Non-numeric segment -> (-1, text)."""
    key: List[tuple] = []
    for seg in re.split(r"[._\-+]", str(v).strip().lower()):
        if not seg:
            continue
        m = re.match(r"(\d+)(.*)", seg)
        key.append((int(m.group(1)), m.group(2)) if m else (-1, seg))
    return key or [(0, "")]


def vcmp(a: str, b: str) -> int:
    """Compare two dotted version strings. Returns -1, 0, or 1 (a<b, a==b, a>b)."""
    ka, kb = _ver_key(a), _ver_key(b)
    for i in range(max(len(ka), len(kb))):
        x = ka[i] if i < len(ka) else (0, "")
        y = kb[i] if i < len(kb) else (0, "")
        if x[0] != y[0]:
            return -1 if x[0] < y[0] else 1
        if x[1] != y[1]:
            # a bare release ("") outranks a pre-release suffix ("rc1","beta") at the same number
            if x[1] == "" or y[1] == "":
                return 1 if x[1] == "" else -1
            return -1 if x[1] < y[1] else 1
    return 0


def _in_range(ver: str, r: Dict[str, Any]) -> bool:
    """Does `ver` fall within one CPE match rule (exact or bounded range)?"""
    exact = r.get("exact")
    if exact and exact not in ("*", "-"):
        return vcmp(ver, exact) == 0
    has_bound = False
    if r.get("versionStartIncluding"):
        has_bound = True
        if vcmp(ver, r["versionStartIncluding"]) < 0:
            return False
    if r.get("versionStartExcluding"):
        has_bound = True
        if vcmp(ver, r["versionStartExcluding"]) <= 0:
            return False
    if r.get("versionEndIncluding"):
        has_bound = True
        if vcmp(ver, r["versionEndIncluding"]) > 0:
            return False
    if r.get("versionEndExcluding"):
        has_bound = True
        if vcmp(ver, r["versionEndExcluding"]) >= 0:
            return False
    # A rule with no bounds and no exact version is a product-wide "*" match; too broad to
    # assert against a specific detected version, so we do not count it (avoids false positives).
    return has_bound


class NvdIndex:
    """Product -> CVE match-rule index, loaded from product-index.json.

    Index shape: { "vendor:product": [ {cve, baseSeverity?, versionStartIncluding?,
    versionStartExcluding?, versionEndIncluding?, versionEndExcluding?, exact?}, ... ] }"""

    def __init__(self, index: Optional[Dict[str, List[Dict[str, Any]]]] = None):
        self.index: Dict[str, List[Dict[str, Any]]] = index or {}

    @classmethod
    def from_dir(cls, nvd_dir: Optional[Path] = None) -> "NvdIndex":
        d = Path(nvd_dir) if nvd_dir else DEFAULT_NVD_DIR
        path = d / PRODUCT_INDEX_NAME
        if not path.exists():
            return cls({})
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return cls({})
        # Accept either a bare index or a wrapper {"schema":..., "products": {...}}
        if isinstance(data, dict) and isinstance(data.get("products"), dict):
            data = data["products"]
        return cls(data if isinstance(data, dict) else {})

    @property
    def loaded(self) -> bool:
        return bool(self.index)

    def match(self, vendor: str, product: str, version: str) -> List[Dict[str, Any]]:
        """Return CVE matches for a concrete vendor/product/version."""
        rules = self.index.get(f"{vendor}:{product}".lower())
        if not rules:
            return []
        out: List[Dict[str, Any]] = []
        seen = set()
        for r in rules:
            cve = str(r.get("cve") or "").strip().upper()
            if not cve or cve in seen:
                continue
            if _in_range(version, r):
                seen.add(cve)
                out.append({
                    "cve": cve,
                    "fixed_version": r.get("versionEndExcluding") or "",
                    "base_severity": (r.get("baseSeverity") or "").strip() or "Medium",
                })
        return out


def correlate_services(services: List[str], index: NvdIndex) -> List[Dict[str, Any]]:
    """Map a host's nmap -sV service banners to CVE matches. Each result carries the
    source banner and a confidence tier ('potential' = unauthenticated version match)."""
    results: List[Dict[str, Any]] = []
    if not index.loaded:
        return results
    seen_cve = set()
    for svc in services or []:
        m = re.search(r"\(([^)]+)\)", str(svc))
        if not m:
            continue
        parsed = parse_banner(m.group(1))
        if not parsed:
            continue
        alias = _alias_for(parsed["product"])
        if not alias:
            continue
        vendor, product = alias
        for hit in index.match(vendor, product, parsed["version"]):
            if hit["cve"] in seen_cve:
                continue
            seen_cve.add(hit["cve"])
            results.append({
                **hit,
                "product": f"{vendor} {product}".replace("_", " "),
                "detected_version": parsed["version"],
                "banner": parsed["raw"],
                "confidence": "potential",  # version-based, unauthenticated
            })
    return results
