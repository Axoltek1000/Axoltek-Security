# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""OS / application patch-posture collector (roadmap #8).

Runs on the scanner host and reports: OS name/version/build, how long since the
last OS patch, and how many OS + application updates are pending. All collectors
are fail-soft (timeouts, best-effort parsing) and purely LOCAL and read-only -
they never change the system and never touch the network scan scope.

Output: a plain dict saved as engagement/assets/patch-posture.json, consumed by
ConvertTo-Findings.ps1 (patch workstream) so it flows into the reports.
"""
from __future__ import annotations

import json
import platform
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional


def _run(cmd: List[str], timeout: int = 40) -> str:
    """Run a command read-only, return stdout (empty string on any failure)."""
    try:
        p = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=timeout,
        )
        return p.stdout or ""
    except Exception:
        return ""


# --------------------------------------------------------------------------- #
# Windows
# --------------------------------------------------------------------------- #
def _windows_posture() -> Dict[str, Any]:
    out: Dict[str, Any] = {"os_family": "windows"}

    # OS caption + build + UBR (revision). Registry is authoritative for UBR.
    ps = (
        "$c=Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion';"
        "Write-Output ($c.ProductName+'|'+$c.DisplayVersion+'|'+$c.CurrentBuild+'|'+$c.UBR+'|'+$c.ReleaseId)"
    )
    reg = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], timeout=25).strip()
    if "|" in reg:
        parts = (reg.split("|") + [""] * 5)[:5]
        out["os_name"] = parts[0].strip() or platform.system()
        out["display_version"] = parts[1].strip()
        build, ubr = parts[2].strip(), parts[3].strip()
        out["os_build"] = f"{build}.{ubr}" if build and ubr else build
    else:
        out["os_name"] = platform.system()
        out["os_build"] = platform.version()

    # Installed hotfixes + most recent install date (formatted to ISO in PS so we
    # don't depend on the host locale's date rendering).
    hf = _run([
        "powershell", "-NoProfile", "-NonInteractive", "-Command",
        "$h=Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | "
        "Select-Object -First 1; if($h){ $h.InstalledOn.ToString('yyyy-MM-dd') }",
    ], timeout=30).strip()
    m2 = re.search(r"\d{4}-\d{2}-\d{2}", hf)
    out["last_os_patch_date"] = m2.group(0) if m2 else None

    cnt = _run([
        "powershell", "-NoProfile", "-NonInteractive", "-Command",
        "(Get-HotFix | Measure-Object).Count",
    ], timeout=30).strip()
    out["hotfix_count"] = int(cnt) if cnt.isdigit() else None

    # Pending application upgrades via winget (if present).
    out["pending_app_updates"] = _winget_upgrade_count()
    return out


def _winget_upgrade_count() -> Optional[int]:
    txt = _run([
        "winget", "upgrade", "--accept-source-agreements",
        "--include-unknown",
    ], timeout=60)
    if not txt.strip():
        return None
    # winget prints a table; the count line often reads "N upgrades available."
    m = re.search(r"(\d+)\s+upgrades?\s+available", txt, re.IGNORECASE)
    if m:
        return int(m.group(1))
    # Otherwise count data rows after the header separator line of dashes.
    lines = txt.splitlines()
    sep = next((i for i, l in enumerate(lines) if set(l.strip()) <= {"-"} and len(l.strip()) > 8), None)
    if sep is not None:
        rows = [l for l in lines[sep + 1:] if l.strip() and not l.strip().startswith("-")]
        return len(rows)
    return None


# --------------------------------------------------------------------------- #
# Linux / macOS (best effort)
# --------------------------------------------------------------------------- #
def _linux_posture() -> Dict[str, Any]:
    out = {"os_family": "linux", "os_name": platform.system(), "os_build": platform.release()}
    apt = _run(["apt", "list", "--upgradable"], timeout=40)
    if apt:
        rows = [l for l in apt.splitlines() if "/" in l and "upgradable" in l]
        out["pending_os_updates"] = len(rows)
    return out


def _macos_posture() -> Dict[str, Any]:
    out = {"os_family": "darwin", "os_name": "macOS", "os_build": platform.mac_ver()[0]}
    sw = _run(["softwareupdate", "-l"], timeout=60)
    if sw:
        out["pending_os_updates"] = len(re.findall(r"^\s*\*\s", sw, re.MULTILINE))
    return out


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #
def collect_patch_posture(now_iso: Optional[str] = None) -> Dict[str, Any]:
    """Collect local OS/app patch posture. `now_iso` is passed in for determinism
    (so the module itself does no clock call); if given, days-since-patch is computed."""
    sysname = platform.system().lower()
    if sysname.startswith("win"):
        posture = _windows_posture()
    elif sysname == "linux":
        posture = _linux_posture()
    elif sysname == "darwin":
        posture = _macos_posture()
    else:
        posture = {"os_family": sysname or "unknown", "os_name": platform.system()}

    posture.setdefault("pending_os_updates", None)
    posture.setdefault("pending_app_updates", None)
    posture["collected_at"] = now_iso

    # Days since last OS patch (Windows provides a date).
    days = None
    if now_iso and posture.get("last_os_patch_date"):
        try:
            from datetime import date
            y, m, d = (int(x) for x in posture["last_os_patch_date"].split("-"))
            ny, nm, nd = (int(x) for x in now_iso[:10].split("-"))
            days = (date(ny, nm, nd) - date(y, m, d)).days
        except Exception:
            days = None
    posture["days_since_last_patch"] = days
    return posture


def patch_posture_findings(posture: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Translate posture into normalized finding dicts (consumed by the PS/report
    layer). Severity reflects how overdue patching is."""
    findings: List[Dict[str, Any]] = []
    host = posture.get("os_name", "this device")

    days = posture.get("days_since_last_patch")
    if isinstance(days, int):
        if days >= 180:
            sev = "Critical"
        elif days >= 90:
            sev = "High"
        elif days >= 45:
            sev = "Medium"
        else:
            sev = "Info"
        if sev != "Info":
            findings.append({
                "title": f"Operating system not patched in {days} days",
                "severity": sev, "workstream": "patch", "assets": host,
                "business_impact": (
                    "A device that has gone a long time without updates is missing security "
                    "fixes attackers actively exploit. Keeping it up to date is the single most "
                    "effective protection."),
                "remediation": (
                    "Install all pending operating-system updates now, then turn on automatic "
                    "updates so security patches apply each month."),
            })

    pend_os = posture.get("pending_os_updates")
    if isinstance(pend_os, int) and pend_os > 0:
        findings.append({
            "title": f"{pend_os} operating-system update(s) pending",
            "severity": "High", "workstream": "patch", "assets": host,
            "business_impact": "Pending OS updates often include critical security fixes that are not yet applied.",
            "remediation": "Apply the pending OS updates and reboot if prompted; enable automatic updates.",
        })

    pend_app = posture.get("pending_app_updates")
    if isinstance(pend_app, int) and pend_app > 0:
        sev = "Medium" if pend_app >= 5 else "Low"
        findings.append({
            "title": f"{pend_app} application update(s) available",
            "severity": sev, "workstream": "patch", "assets": host,
            "business_impact": "Out-of-date applications (browsers, PDF readers, etc.) are a common way in.",
            "remediation": "Update the listed applications (e.g. `winget upgrade --all`), then enable auto-update where available.",
        })
    return findings


def _one_line(s: str) -> str:
    """Finding front-matter requires each value on a single line."""
    return " ".join(str(s).split())


def write_patch_findings(engagement_dir: str, now_iso: Optional[str] = None) -> Dict[str, Any]:
    """Collect posture, write engagement/assets/patch-posture.json, and emit
    template-compliant findings/F-PATCH-*.md so the v2 report picks them up.
    Returns the posture dict (with 'findings' + written file paths)."""
    eng = Path(engagement_dir)
    posture = collect_patch_posture(now_iso=now_iso)
    findings = patch_posture_findings(posture)
    posture["findings"] = findings

    (eng / "assets").mkdir(parents=True, exist_ok=True)
    (eng / "assets" / "patch-posture.json").write_text(json.dumps(posture, indent=2), encoding="utf-8")

    (eng / "findings").mkdir(parents=True, exist_ok=True)
    written = []
    for i, f in enumerate(findings, start=1):
        fid = f"F-PATCH-{i:02d}"
        check = "os-patch-currency" if "not patched" in f["title"] else (
            "os-updates-pending" if "operating-system update" in f["title"] else "app-updates-pending")
        fields = {
            "id": fid,
            "title": _one_line(f["title"]),
            "severity": f["severity"],
            "severity_rationale": "Patch currency gap detected on the assessed host.",
            "cvss": "n/a (not scored)",
            "cvss_version": "n/a",
            "cve": "n/a (no CVE)",
            "workstream": "patch",
            "assets": _one_line(f.get("assets", "assessed host")),
            "status": "candidate",
            "check_id": check,
            "asset_key": "host:" + _one_line(posture.get("os_name", "local")),
            "kev": "n/a (no CVE)",
            "epss": "not checked",
            "ssvc_decision": "not assessed",
            "description": _one_line(
                f"{f['title']} on {posture.get('os_name','host')} "
                f"(build {posture.get('os_build','?')}; last OS patch {posture.get('last_os_patch_date','unknown')})."),
            "evidence": "engagement/assets/patch-posture.json",
            "attack_path": "Unpatched software exposes known, often actively-exploited vulnerabilities.",
            "mitre_attack": "T1190 Exploit Public-Facing Application; T1203 Exploitation for Client Execution",
            "business_impact": _one_line(f.get("business_impact", "")),
            "remediation": _one_line(f.get("remediation", "")),
            "detection_engineering": "Monitor update/patch compliance via your endpoint management or SIEM.",
            "verification_steps": "Re-run the patch-posture check; pending counts should drop to zero.",
            "owner": "Endpoint",
            "effort": "Low",
            "framework_refs": "Essential Eight (Patch OS, Patch Applications); CIS v8 Control 7; NIST CSF PR.IP",
        }
        lines = [f"{k}: {v}" for k, v in fields.items()]
        path = eng / "findings" / f"{fid.lower()}-{check}.md"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        written.append(str(path))
    posture["written_findings"] = written
    return posture


def main() -> None:
    import argparse
    ap = argparse.ArgumentParser(description="Collect local OS/app patch posture (roadmap #8)")
    ap.add_argument("--out", help="Write patch-posture.json here")
    ap.add_argument("--engagement", help="Engagement dir: write posture + findings/F-PATCH-*.md")
    ap.add_argument("--now", help="ISO date (YYYY-MM-DD) for days-since-patch", default=None)
    args = ap.parse_args()

    if args.engagement:
        posture = write_patch_findings(args.engagement, now_iso=args.now)
        print(f"patch posture + {len(posture.get('written_findings', []))} finding(s) written under {args.engagement}")
        return

    posture = collect_patch_posture(now_iso=args.now)
    posture["findings"] = patch_posture_findings(posture)
    text = json.dumps(posture, indent=2)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"patch-posture written: {args.out}")
    else:
        print(text)


if __name__ == "__main__":
    main()
