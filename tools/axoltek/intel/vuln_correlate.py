# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Write CVE findings from the scan inventory (roadmap #8 completion / Phase 2).

Reads engagement/assets/inventory.json (produced unauthenticated by nmap -sV), runs the
offline NVD product->CVE correlation (cpe_match), and writes findings/F-VULN-*.md carrying
a real `cve:` id + the fixed version. build_report_model() then auto-enriches each with
KEV/EPSS/SSVC (model.py keys enrichment off the cve field), and the remediation agents
produce fix steps. No new network activity: inventory is read, nothing is scanned.

Findings are labelled confidence "potential (version-based)" because an unauthenticated
banner match is weaker than a credentialed or nuclei-confirmed hit; the report must not
present them as confirmed exploitation.

Check id: every CVE-on-host finding uses the canonical ``check_id: cve-on-host`` with
``asset_key: <ip>:<CVE>`` (docs/CREDENTIALED-DEPTH-DESIGN.md 4.2), so a later credentialed
match of the same CVE on the same host lands on the same lifecycle record. Findings written
before this change used ``nvd-cpe-correlation``; lifecycle/store.migrate_check_ids re-keys them.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

CHECK_ID = "cve-on-host"
MATCH_SOURCE = "nvd-banner"
# Only this writer's own files: the [0-9] after the prefix keeps f-vuln-cred-* (host_vuln_match) safe.
_OWN_FILE_GLOB = "f-vuln-[0-9]*.md"

from axoltek.intel.cpe_match import NvdIndex, correlate_services

# CVSS base severity (from NVD) -> this platform's finding severity vocabulary.
_SEV_MAP = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "NONE": "Info"}


def _one_line(s: str) -> str:
    return " ".join(str(s).split())


def correlate_inventory(inventory: List[Dict[str, Any]], index: NvdIndex) -> List[Dict[str, Any]]:
    """Per-host CVE findings from the inventory service banners."""
    findings: List[Dict[str, Any]] = []
    for h in inventory or []:
        ip = h.get("ip", "?")
        for hit in correlate_services(h.get("services", []), index):
            sev = _SEV_MAP.get(str(hit.get("base_severity", "")).upper(), "Medium")
            fixed = hit.get("fixed_version") or ""
            fix = (f"Update {hit['product']} to version {fixed} or later on {ip}."
                   if fixed else
                   f"Update {hit['product']} on {ip} to the latest vendor-supported release that resolves {hit['cve']}.")
            findings.append({
                "ip": ip, "cve": hit["cve"], "product": hit["product"],
                "version": hit["detected_version"], "fixed": fixed, "banner": hit["banner"],
                "severity": sev, "confidence": hit.get("confidence", "potential"),
                "title": f"{hit['product']} {hit['detected_version']} on {ip} is affected by {hit['cve']}",
                "business_impact": (f"{hit['product']} {hit['detected_version']} on {ip} matches a known vulnerability "
                                    f"({hit['cve']}). Unpatched software is one of the most common ways attackers get in."),
                "remediation": fix,
            })
    return findings


def write_vuln_findings(engagement_dir: str, index: "NvdIndex | None" = None) -> Dict[str, Any]:
    eng = Path(engagement_dir)
    inv_path = eng / "assets" / "inventory.json"
    if not inv_path.exists():
        return {"findings": [], "written_findings": [], "note": "no inventory.json"}
    try:
        inventory = json.loads(inv_path.read_text(encoding="utf-8"))
    except Exception:
        return {"findings": [], "written_findings": [], "note": "inventory.json unreadable"}
    if isinstance(inventory, dict):
        inventory = inventory.get("hosts", [])

    if index is None:
        index = NvdIndex.from_dir()
    if not index.loaded:
        return {"findings": [], "written_findings": [],
                "note": "NVD index not present (run Update-Utilities.ps1 -UpdateCveFeed); skipped"}

    findings = correlate_inventory(inventory, index)
    (eng / "findings").mkdir(parents=True, exist_ok=True)
    # Re-runs are idempotent: remove this writer's previous output before numbering afresh.
    for old in (eng / "findings").glob(_OWN_FILE_GLOB):
        try:
            old.unlink()
        except OSError:
            pass
    written = []
    for i, f in enumerate(findings, start=1):
        fid = f"F-VULN-{i:02d}"
        safe = f"{f['ip']}_{f['cve']}".replace(".", "_").replace(":", "_")
        conf_note = ("Potential (version-based, unauthenticated): matched from the service version banner; "
                     "confirm against the host before acting.")
        fields = {
            "id": fid, "title": _one_line(f["title"]), "severity": f["severity"],
            "severity_rationale": _one_line(f"NVD base severity for {f['cve']}; {conf_note}"),
            "cvss": "n/a (from NVD on enrichment)", "cvss_version": "n/a", "cve": f["cve"],
            "workstream": "patch", "assets": _one_line(f"{f['ip']} ({f['product']} {f['version']})"),
            "status": "candidate", "check_id": CHECK_ID,
            "asset_key": f"{f['ip']}:{f['cve']}",
            "kev": "check on enrichment", "epss": "check on enrichment", "ssvc_decision": "check on enrichment",
            "confidence": f["confidence"], "match_source": MATCH_SOURCE,
            "installed_version": _one_line(f["version"])[:64] or "n/a",
            "fixed_version": _one_line(f["fixed"])[:64] or "n/a",
            "description": _one_line(f"{f['banner']} detected on {f['ip']} matches {f['cve']}. {conf_note}"),
            "evidence": "engagement/assets/inventory.json (nmap -sV service banner)",
            "attack_path": _one_line(f"An attacker reachable to {f['ip']} exploits {f['cve']} in {f['product']} "
                                     f"{f['version']} to compromise the host."),
            "mitre_attack": "T1190 Exploit Public-Facing Application; T1210 Exploitation of Remote Services",
            "business_impact": _one_line(f["business_impact"]),
            "remediation": _one_line(f["remediation"]),
            "detection_engineering": _one_line(f"Alert on exploit attempts against {f['cve']}; monitor {f['ip']} for "
                                               "anomalous activity on the affected service."),
            "verification_steps": _one_line(f"Confirm the installed version of {f['product']} on {f['ip']} "
                                            f"(credentialed check), then re-scan after patching."),
            "owner": "IT / Patch management", "effort": "Low",
            "framework_refs": "CIS v8 Control 7 (Continuous Vulnerability Management); Essential Eight (Patch applications/OS); NIST CSF ID.RA/PR.IP",
        }
        lines = [f"{k}: {v}" for k, v in fields.items()]
        path = eng / "findings" / f"{fid.lower()}-{safe}.md"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        written.append(str(path))
    return {"findings": findings, "written_findings": written,
            "note": f"{len(findings)} CVE finding(s) from {index.loaded and len(index.index) or 0} indexed products"}


def main() -> None:
    import argparse
    ap = argparse.ArgumentParser(description="Correlate scan inventory service versions to CVEs (offline NVD)")
    ap.add_argument("engagement")
    args = ap.parse_args()
    res = write_vuln_findings(args.engagement)
    print(f"CVE findings: {len(res['findings'])} ({res.get('note', 'ok')})")
    for f in res["findings"]:
        print(f"  [{f['severity']}] {f['cve']} - {f['product']} {f['version']} on {f['ip']}")


if __name__ == "__main__":
    main()
