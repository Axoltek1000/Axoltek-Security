# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Network device fingerprinting + firmware-currency findings (roadmap #8, slice 2).

Operates ONLY on the already-discovered, in-scope inventory the guarded nmap scan
produced (engagement/assets/inventory.json) — it launches NO new network activity,
so it stays inside scope.json. For each router / printer / IoT / camera / NAS device
it identifies the vendor/product (from the nmap -sV service banner, and from MAC OUI
when present) and emits a plain-language "check firmware is current" finding, since
consumer network gear is the most commonly unpatched attack surface.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

# Device classes that are network appliances worth a firmware check.
_DEVICE_CLASSES = {"router", "printer", "iot", "camera", "nas"}
_CLASS_LABEL = {
    "router": "router / gateway", "printer": "printer", "iot": "smart/IoT device",
    "camera": "IP camera", "nas": "network storage (NAS)",
}


def _load_oui(oui_path: Optional[Path]) -> Dict[str, str]:
    """Load an optional OUI prefix->vendor map (first 3 MAC octets, upper, no sep)."""
    if not oui_path or not oui_path.exists():
        return {}
    try:
        return {k.upper().replace(":", "").replace("-", ""): v
                for k, v in json.loads(oui_path.read_text(encoding="utf-8")).items()}
    except Exception:
        return {}


def _vendor_from_mac(mac: str, oui: Dict[str, str]) -> str:
    if not mac:
        return ""
    prefix = mac.upper().replace(":", "").replace("-", "")[:6]
    return oui.get(prefix, "")


def _product_from_services(services: List[str]) -> str:
    """Extract a human product/banner from nmap -sV service strings.
    e.g. '80/http (LimitlessLED smart lightbulb bridge httpd)' -> 'LimitlessLED smart lightbulb bridge httpd'."""
    for s in services or []:
        m = re.search(r"\(([^)]+)\)", s)
        if m:
            banner = m.group(1).strip()
            if banner and banner.lower() not in ("unknown",):
                return banner
    return ""


def fingerprint_inventory(inventory: List[Dict[str, Any]], oui: Optional[Dict[str, str]] = None) -> List[Dict[str, Any]]:
    """Return normalized device-firmware findings for appliance-class hosts."""
    oui = oui or {}
    findings: List[Dict[str, Any]] = []
    for h in inventory or []:
        cls = str(h.get("class", "")).lower()
        if cls not in _DEVICE_CLASSES:
            continue
        ip = h.get("ip", "?")
        vendor = _vendor_from_mac(h.get("mac", ""), oui)
        product = _product_from_services(h.get("services", []))
        descriptor = product or vendor or h.get("hostname") or _CLASS_LABEL.get(cls, cls)
        label = _CLASS_LABEL.get(cls, cls)
        sev = "High" if cls == "router" else "Medium"
        findings.append({
            "ip": ip,
            "device_class": cls,
            "vendor": vendor,
            "product": product,
            "title": f"Verify firmware is up to date: {label} at {ip}"
                     + (f" ({descriptor})" if descriptor and descriptor != label else ""),
            "severity": sev,
            "workstream": "iot",
            "assets": ip + (f" ({descriptor})" if descriptor and descriptor != label else ""),
            "business_impact": (
                "Internet-connected gadgets - routers, printers, cameras and smart devices - "
                "often ship with security holes that are only fixed by a firmware update, and many "
                "are never updated. An out-of-date device on your network can be a way in."),
            "remediation": (
                f"Check the maker's app or website for a firmware update for this {label}, apply it, "
                "and turn on automatic firmware updates if the device offers them. For a router, also "
                "change the default admin password and disable remote admin."),
        })
    return findings


def _one_line(s: str) -> str:
    return " ".join(str(s).split())


def write_device_findings(engagement_dir: str, oui_path: Optional[str] = None) -> Dict[str, Any]:
    """Read inventory.json, emit findings/F-DEV-*.md for appliance devices.
    Returns {findings, written_findings}. No-op (returns empty) if no inventory."""
    eng = Path(engagement_dir)
    inv_path = eng / "assets" / "inventory.json"
    if not inv_path.exists():
        return {"findings": [], "written_findings": [], "note": "no inventory.json (run a scan first)"}
    try:
        inventory = json.loads(inv_path.read_text(encoding="utf-8"))
    except Exception:
        return {"findings": [], "written_findings": [], "note": "inventory.json unreadable"}

    oui = _load_oui(Path(oui_path) if oui_path else (eng.parents[1] / "data" / "intel-cache" / "oui.json"
                    if len(eng.parents) >= 2 else None))
    findings = fingerprint_inventory(inventory, oui=oui)

    (eng / "findings").mkdir(parents=True, exist_ok=True)
    written = []
    for i, f in enumerate(findings, start=1):
        fid = f"F-DEV-{i:02d}"
        safe_ip = str(f["ip"]).replace(".", "_").replace(":", "_")
        fields = {
            "id": fid,
            "title": _one_line(f["title"]),
            "severity": f["severity"],
            "severity_rationale": "Network appliance with unverified firmware currency.",
            "cvss": "n/a (not scored)",
            "cvss_version": "n/a",
            "cve": "n/a (no CVE)",
            "workstream": "iot",
            "assets": _one_line(f["assets"]),
            "status": "candidate",
            "check_id": "device-firmware-currency",
            "asset_key": f"host:{f['ip']}",
            "kev": "n/a (no CVE)",
            "epss": "not checked",
            "ssvc_decision": "not assessed",
            "description": _one_line(
                f"{f.get('device_class','device')} at {f['ip']}"
                + (f" identified as {f['product']}" if f.get("product") else "")
                + (f" (vendor {f['vendor']})" if f.get("vendor") else "")
                + "; firmware currency not verified."),
            "evidence": "engagement/assets/inventory.json",
            "attack_path": "Unpatched device firmware exposes known vulnerabilities on the local network.",
            "mitre_attack": "T1200 Hardware Additions; T1542 Pre-OS Boot",
            "business_impact": _one_line(f["business_impact"]),
            "remediation": _one_line(f["remediation"]),
            "detection_engineering": "Track device firmware versions; alert on known-vulnerable firmware.",
            "verification_steps": "Confirm the device reports the latest firmware version from the vendor.",
            "owner": "Network",
            "effort": "Low",
            "framework_refs": "Essential Eight (Patch); CIS v8 Control 1 & 7; NIST CSF ID.AM/PR.IP",
        }
        lines = [f"{k}: {v}" for k, v in fields.items()]
        path = eng / "findings" / f"{fid.lower()}-firmware-{safe_ip}.md"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        written.append(str(path))
    return {"findings": findings, "written_findings": written}


def main() -> None:
    import argparse
    ap = argparse.ArgumentParser(description="Fingerprint in-scope devices + emit firmware-check findings (#8)")
    ap.add_argument("engagement", help="Engagement directory (reads assets/inventory.json)")
    ap.add_argument("--oui", help="Optional OUI prefix->vendor JSON", default=None)
    args = ap.parse_args()
    res = write_device_findings(args.engagement, oui_path=args.oui)
    print(f"device findings: {len(res['findings'])} ({res.get('note','ok')}); "
          f"written {len(res['written_findings'])}")
    for f in res["findings"]:
        print(f"  [{f['severity']}] {f['title']}")


if __name__ == "__main__":
    main()
