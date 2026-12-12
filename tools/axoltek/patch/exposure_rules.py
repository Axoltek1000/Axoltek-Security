# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Offline insecure-exposure analyzer (roadmap #8, slice 3).

Turns the in-scope scan inventory (engagement/assets/inventory.json) into real
security findings for clearly-risky exposed services WITHOUT needing an online
CVE feed: cleartext protocols, remote-access services, and database ports exposed
on the network. No new scanning is performed (reads the existing inventory only),
so it stays inside scope.json. This complements the full product->CVE correlation
(which needs an NVD/CPE feed) rather than replacing it.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

# port -> (short name, severity, plain "what", plain "fix", workstream)
RISKY_PORTS: Dict[int, Dict[str, str]] = {
    21:   {"name": "FTP (file transfer)", "sev": "High", "ws": "network",
           "why": "FTP sends usernames, passwords and files in clear text that anyone on the network can read.",
           "fix": "Turn off FTP and use SFTP/FTPS instead, or disable the service if it isn't needed."},
    23:   {"name": "Telnet (remote login)", "sev": "Critical", "ws": "network",
           "why": "Telnet sends everything, including the password, in clear text. It should never be on a network.",
           "fix": "Disable Telnet on this device and use SSH instead."},
    69:   {"name": "TFTP", "sev": "High", "ws": "network",
           "why": "TFTP has no authentication and is often used to pull device configs.",
           "fix": "Disable TFTP unless a device genuinely needs it, and firewall it off."},
    135:  {"name": "Windows RPC", "sev": "Medium", "ws": "network",
           "why": "Windows RPC exposed broadly widens the attack surface for lateral movement.",
           "fix": "Restrict RPC to trusted management hosts with the firewall."},
    512:  {"name": "rexec", "sev": "High", "ws": "network",
           "why": "Legacy 'r' services send credentials in clear text.",
           "fix": "Disable rexec/rlogin/rsh; use SSH."},
    513:  {"name": "rlogin", "sev": "High", "ws": "network",
           "why": "Legacy 'r' services send credentials in clear text.",
           "fix": "Disable rexec/rlogin/rsh; use SSH."},
    2323: {"name": "Telnet (alt port)", "sev": "Critical", "ws": "network",
           "why": "Telnet on an alternate port is still clear-text remote login (common on IoT).",
           "fix": "Disable Telnet on this device and use SSH."},
    3389: {"name": "Remote Desktop (RDP)", "sev": "High", "ws": "network",
           "why": "Remote Desktop exposed on the network is a top target for brute-force and ransomware.",
           "fix": "Restrict RDP to a VPN/trusted hosts, require MFA, and keep it patched - or turn it off."},
    5900: {"name": "VNC (remote screen)", "sev": "High", "ws": "network",
           "why": "VNC is often unencrypted and weakly authenticated, giving full screen/control if cracked.",
           "fix": "Disable VNC or put it behind a VPN with strong authentication and encryption."},
    1900: {"name": "UPnP (SSDP)", "sev": "Medium", "ws": "network",
           "why": "UPnP can let devices open holes in your firewall automatically.",
           "fix": "Turn off UPnP on the router unless a specific device needs it."},
    # Exposed databases (should rarely be reachable across the LAN)
    3306: {"name": "MySQL database", "sev": "High", "ws": "database",
           "why": "A database reachable across the network is a prime target for data theft.",
           "fix": "Bind the database to localhost or a private segment; require strong auth and TLS."},
    5432: {"name": "PostgreSQL database", "sev": "High", "ws": "database",
           "why": "A database reachable across the network is a prime target for data theft.",
           "fix": "Restrict access to trusted hosts, require strong auth and TLS."},
    1433: {"name": "Microsoft SQL Server", "sev": "High", "ws": "database",
           "why": "A database reachable across the network is a prime target for data theft.",
           "fix": "Restrict to trusted hosts, require strong auth and encryption."},
    27017:{"name": "MongoDB", "sev": "Critical", "ws": "database",
           "why": "MongoDB has historically been exposed with no password, leaking entire datasets.",
           "fix": "Enable authentication, bind to localhost/private network, and firewall it."},
    6379: {"name": "Redis", "sev": "Critical", "ws": "database",
           "why": "Redis often has no authentication and can be abused for full host takeover if exposed.",
           "fix": "Enable auth, bind to localhost, and firewall the port."},
    9200: {"name": "Elasticsearch", "sev": "High", "ws": "database",
           "why": "Open Elasticsearch has leaked large datasets when exposed without auth.",
           "fix": "Enable security/auth and restrict network access."},
    11211:{"name": "Memcached", "sev": "High", "ws": "network",
           "why": "Open Memcached can leak data and be abused for large DDoS amplification.",
           "fix": "Bind to localhost and firewall the port."},
}


def analyze_inventory(inventory: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for h in inventory or []:
        ip = h.get("ip", "?")
        ports = set()
        for p in h.get("ports", []) or []:
            try:
                ports.add(int(p))
            except Exception:
                pass
        for port in sorted(ports):
            rule = RISKY_PORTS.get(port)
            if not rule:
                continue
            findings.append({
                "ip": ip, "port": port, "check": f"insecure-exposure-{port}",
                "title": f"{rule['name']} exposed on {ip}:{port}",
                "severity": rule["sev"], "workstream": rule["ws"], "assets": f"{ip}:{port}",
                "business_impact": rule["why"], "remediation": rule["fix"],
            })
    return findings


def _one_line(s: str) -> str:
    return " ".join(str(s).split())


def write_exposure_findings(engagement_dir: str) -> Dict[str, Any]:
    eng = Path(engagement_dir)
    inv_path = eng / "assets" / "inventory.json"
    if not inv_path.exists():
        return {"findings": [], "written_findings": [], "note": "no inventory.json"}
    try:
        inventory = json.loads(inv_path.read_text(encoding="utf-8"))
    except Exception:
        return {"findings": [], "written_findings": [], "note": "inventory.json unreadable"}

    findings = analyze_inventory(inventory)
    (eng / "findings").mkdir(parents=True, exist_ok=True)
    written = []
    for i, f in enumerate(findings, start=1):
        fid = f"F-EXP-{i:02d}"
        safe = f"{f['ip']}_{f['port']}".replace(".", "_").replace(":", "_")
        fields = {
            "id": fid, "title": _one_line(f["title"]), "severity": f["severity"],
            "severity_rationale": "Clear-text / unauthenticated / database service exposed on the network.",
            "cvss": "n/a (not scored)", "cvss_version": "n/a", "cve": "n/a (no CVE)",
            "workstream": f["workstream"], "assets": _one_line(f["assets"]), "status": "candidate",
            "check_id": f["check"], "asset_key": f"{f['ip']}:{f['port']}",
            "kev": "n/a (no CVE)", "epss": "not checked", "ssvc_decision": "not assessed",
            "description": _one_line(f"{f['title']} - detected from the network scan inventory."),
            "evidence": "engagement/assets/inventory.json",
            "attack_path": "An attacker on the network connects to the exposed service and abuses weak/clear-text access.",
            "mitre_attack": "T1021 Remote Services; T1046 Network Service Discovery",
            "business_impact": _one_line(f["business_impact"]),
            "remediation": _one_line(f["remediation"]),
            "detection_engineering": "Alert on new/unexpected listeners for this port; monitor connections to it.",
            "verification_steps": f"Re-scan {f['ip']} and confirm port {f['port']} is closed or restricted.",
            "owner": "Network", "effort": "Low",
            "framework_refs": "CIS v8 Control 4 & 12; Essential Eight; NIST CSF PR.AC/PR.PT",
        }
        lines = [f"{k}: {v}" for k, v in fields.items()]
        path = eng / "findings" / f"{fid.lower()}-{f['check']}-{safe}.md"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        written.append(str(path))
    return {"findings": findings, "written_findings": written}


def main() -> None:
    import argparse
    ap = argparse.ArgumentParser(description="Flag insecure exposed services from scan inventory (#8)")
    ap.add_argument("engagement")
    args = ap.parse_args()
    res = write_exposure_findings(args.engagement)
    print(f"exposure findings: {len(res['findings'])} ({res.get('note','ok')})")
    for f in res["findings"]:
        print(f"  [{f['severity']}] {f['title']}")


if __name__ == "__main__":
    main()
