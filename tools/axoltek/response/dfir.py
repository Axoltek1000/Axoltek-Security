# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""IR-2 DFIR triage pack generator.

Produces, for the operating systems in an engagement:
  - a Velociraptor artifact list (collection names only; the operator runs them in their own
    Velociraptor deployment - nothing is collected by this module);
  - a volatile-first collection order (RFC 3227 order of volatility);
  - a log retention / immutability assessment checklist (shape of findings/telemetry-prereqs.json
    checks, written to response/log-retention-assessment.json);
  - chain-of-custody records appended to evidence/evidence-manifest.jsonl through the existing
    hash-chained writer (axoltek.guard.broker.append_evidence_manifest), plus a custody log.

Tested against the Velociraptor built-in artifact names documented at
https://docs.velociraptor.app/artifact_references/ (verify against your server version).
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Union

from axoltek.response import governance as gov

PathLike = Union[str, Path]
OS_FAMILIES = ("windows", "linux", "macos")
COUNTER_IDS = ["C18", "C16"]

# Order of volatility (RFC 3227 s 2.1), most volatile first.
VOLATILE_ORDER = [
    {"step": 1, "what": "Memory: running processes, network connections, logged-on sessions, loaded modules",
     "why": "lost on reboot or isolation side-effects; capture before containment if the IR lead allows"},
    {"step": 2, "what": "Network state: ARP/neighbour cache, routing table, DNS cache, open sockets",
     "why": "ages out in seconds to minutes"},
    {"step": 3, "what": "Running configuration: scheduled tasks/cron, services, autoruns, WMI subscriptions",
     "why": "attackers remove persistence once they see a response"},
    {"step": 4, "what": "Temporary file systems and recently modified files",
     "why": "tmp cleanup and log rotation"},
    {"step": 5, "what": "Local logs: EVTX / journald / unified log, shell histories, web server logs",
     "why": "rotation and anti-forensics (Villager-style 24 h containers)"},
    {"step": 6, "what": "Remote / central logs: SIEM, cloud audit (CloudTrail, Entra, Activity Log), EDR telemetry",
     "why": "retention windows; export the window around first activity now"},
    {"step": 7, "what": "Disk images / triage file collections (KAPE targets)",
     "why": "least volatile; slowest"},
    {"step": 8, "what": "Backups and archival media", "why": "baseline for comparison and recovery"},
]

VELOCIRAPTOR_ARTIFACTS: Dict[str, List[Dict[str, str]]] = {
    "windows": [
        {"artifact": "Windows.System.Pslist", "volatility": "1", "purpose": "running processes"},
        {"artifact": "Windows.Network.NetstatEnriched", "volatility": "2", "purpose": "connections mapped to processes"},
        {"artifact": "Windows.System.DNSCache", "volatility": "2", "purpose": "DNS cache (C2 / webhook / tunnel lookups)"},
        {"artifact": "Windows.Network.ArpCache", "volatility": "2", "purpose": "neighbour cache"},
        {"artifact": "Windows.Sys.Users", "volatility": "3", "purpose": "local accounts (new admins such as ArtexProbe-style names)"},
        {"artifact": "Windows.System.TaskScheduler", "volatility": "3", "purpose": "scheduled tasks"},
        {"artifact": "Windows.System.Services", "volatility": "3", "purpose": "services"},
        {"artifact": "Windows.Sysinternals.Autoruns", "volatility": "3", "purpose": "autostart locations (uploads Autoruns tool)"},
        {"artifact": "Windows.Persistence.PermanentWMIEvents", "volatility": "3", "purpose": "WMI persistence"},
        {"artifact": "Windows.Forensics.Prefetch", "volatility": "4", "purpose": "execution evidence"},
        {"artifact": "Windows.Forensics.Timeline", "volatility": "4", "purpose": "activity timeline"},
        {"artifact": "Windows.EventLogs.EvtxHunter", "volatility": "5", "purpose": "event log search around first activity"},
        {"artifact": "Windows.EventLogs.PowershellScriptblock", "volatility": "5", "purpose": "PowerShell 4104 script blocks"},
        {"artifact": "Windows.KapeFiles.Targets", "volatility": "7", "purpose": "triage file collection (_SANS_Triage target)"},
    ],
    "linux": [
        {"artifact": "Linux.Sys.Pslist", "volatility": "1", "purpose": "running processes"},
        {"artifact": "Linux.Network.Netstat", "volatility": "2", "purpose": "connections"},
        {"artifact": "Linux.Sys.Users", "volatility": "3", "purpose": "accounts"},
        {"artifact": "Linux.Sys.Crontab", "volatility": "3", "purpose": "cron persistence"},
        {"artifact": "Linux.Sys.Services", "volatility": "3", "purpose": "systemd services"},
        {"artifact": "Linux.Ssh.AuthorizedKeys", "volatility": "3", "purpose": "SSH key persistence"},
        {"artifact": "Linux.Sys.BashHistory", "volatility": "5", "purpose": "shell history (cmd -> curl patterns)"},
        {"artifact": "Linux.Syslog.SSHLogin", "volatility": "5", "purpose": "SSH logins"},
        {"artifact": "Linux.Search.FileFinder", "volatility": "4", "purpose": "recently modified files in web roots / tmp"},
    ],
    "macos": [
        {"artifact": "MacOS.System.Pslist", "volatility": "1", "purpose": "running processes"},
        {"artifact": "MacOS.Network.Netstat", "volatility": "2", "purpose": "connections"},
        {"artifact": "MacOS.System.Users", "volatility": "3", "purpose": "accounts"},
        {"artifact": "MacOS.Sys.Autoruns", "volatility": "3", "purpose": "launch agents / daemons"},
        {"artifact": "MacOS.Applications.Chrome.History", "volatility": "5", "purpose": "browser history (phishing / ClickFix)"},
    ],
    "generic": [
        {"artifact": "Generic.Client.Info", "volatility": "0", "purpose": "client identity (always first; anchors chain of custody)"},
    ],
}

RETENTION_CHECKS = [
    {"id": "IR2-RET-SIEM", "description": "Central SIEM retains security events for >= 365 days (>= 90 days hot)", "min_days": 365, "source": "siem"},
    {"id": "IR2-RET-CLOUDAUDIT", "description": "Cloud audit logs (CloudTrail / Entra / Activity Log / GCP Audit) retained >= 365 days", "min_days": 365, "source": "cloud_audit"},
    {"id": "IR2-RET-EDR", "description": "EDR telemetry retained >= 30 days", "min_days": 30, "source": "edr"},
    {"id": "IR2-RET-DNS", "description": "DNS query logs retained >= 90 days (webhook / OAST / tunnel hunting)", "min_days": 90, "source": "dns"},
    {"id": "IR2-RET-NETFLOW", "description": "NetFlow / firewall session logs retained >= 90 days", "min_days": 90, "source": "netflow"},
    {"id": "IR2-RET-ENDPOINT", "description": "Endpoint local logs forwarded off-host (Security / Sysmon / journald)", "min_days": None, "source": "endpoint_forwarding"},
    {"id": "IR2-IMM-SIEM", "description": "SIEM / log archive is immutable (WORM / object lock / legal hold capable)", "immutable": True, "source": "siem"},
    {"id": "IR2-IMM-CLOUDAUDIT", "description": "Cloud audit trail is tamper-evident (log file validation / immutable storage)", "immutable": True, "source": "cloud_audit"},
    {"id": "IR2-IMM-ADMIN-SEP", "description": "Log-store admins are separate from domain / cloud admins (an intruder cannot delete logs)", "separation": True, "source": "siem"},
    {"id": "IR2-TIME-SYNC", "description": "All log sources are time-synchronised (NTP) and log in UTC or with offsets", "time_sync": True, "source": "time"},
]


def artifact_plan(os_families: Sequence[str]) -> List[Dict[str, str]]:
    """Ordered Velociraptor artifact list for the requested OS families, volatile first."""
    fams = [f.lower() for f in os_families if f and f.lower() in OS_FAMILIES] or list(OS_FAMILIES)
    rows = [dict(a, os="generic") for a in VELOCIRAPTOR_ARTIFACTS["generic"]]
    for f in fams:
        rows += [dict(a, os=f) for a in VELOCIRAPTOR_ARTIFACTS[f]]
    return sorted(rows, key=lambda r: (int(r["volatility"]), r["os"], r["artifact"]))


def assess_retention(inputs: Optional[Mapping[str, Any]] = None) -> List[Dict[str, Any]]:
    """Evaluate the retention/immutability checklist from operator-supplied facts.

    inputs = {"siem": {"retention_days": 400, "immutable": true, "admins_separate": true},
              "cloud_audit": {...}, "edr": {...}, "dns": {...}, "netflow": {...},
              "endpoint_forwarding": {"forwarded": true}, "time": {"ntp": true}}
    Missing facts -> status not_assessed (never assumed to pass).
    """
    inputs = inputs or {}
    out: List[Dict[str, Any]] = []
    for chk in RETENTION_CHECKS:
        src = inputs.get(chk["source"]) if isinstance(inputs.get(chk["source"]), Mapping) else None
        status, evidence = "not_assessed", "no facts supplied for this source"
        if src is not None:
            if chk.get("min_days"):
                days = src.get("retention_days")
                if isinstance(days, (int, float)):
                    status = "pass" if days >= chk["min_days"] else "fail"
                    evidence = f"retention {days} days (required {chk['min_days']})"
            elif chk["source"] == "endpoint_forwarding" and isinstance(src.get("forwarded"), bool):
                status = "pass" if src["forwarded"] else "fail"
                evidence = f"forwarded={src['forwarded']}"
            elif chk.get("immutable") and isinstance(src.get("immutable"), bool):
                status = "pass" if src["immutable"] else "fail"
                evidence = f"immutable={src['immutable']}"
            elif chk.get("separation") and isinstance(src.get("admins_separate"), bool):
                status = "pass" if src["admins_separate"] else "fail"
                evidence = f"admins_separate={src['admins_separate']}"
            elif chk.get("time_sync") and isinstance(src.get("ntp"), bool):
                status = "pass" if src["ntp"] else "fail"
                evidence = f"ntp={src['ntp']}"
        out.append({"id": chk["id"], "domain": "Incident Response & Forensics", "description": chk["description"],
                    "status": status, "evidence": evidence, "counter_ids": ["C18"]})
    return out


def build_triage_pack(engagement_dir: PathLike, os_families: Sequence[str] = (),
                      retention_inputs: Optional[Mapping[str, Any]] = None,
                      now: Optional[datetime] = None, write: bool = True) -> Dict[str, Any]:
    now = now or gov.utcnow()
    eng = Path(engagement_dir)
    pack = {
        "schema": "axoltek.dfir-triage-pack/1",
        "roadmap_id": "IR-2",
        "generated_at": gov.iso(now),
        "collection_order": VOLATILE_ORDER,
        "velociraptor_artifacts": artifact_plan(os_families),
        "retention_checks": assess_retention(retention_inputs),
        "chain_of_custody": {
            "manifest": "evidence/evidence-manifest.jsonl (hash-chained, schema axoltek.evidence/v1, kind=dfir_custody)",
            "custody_log": "response/custody-log.jsonl",
            "rules": [
                "Hash every collection (SHA-256) at the point of acquisition and record it before transfer.",
                "Every hand-over is a custody event: from, to, purpose, time (UTC), storage location.",
                "Collections are evidence: store them under evidence/ with access limited to the IR team; never in the repository.",
                "Do not open collected files on the analyst workstation outside an isolated analysis VM.",
            ],
        },
        "counter_ids": list(COUNTER_IDS),
    }
    if write:
        gov.write_json(eng / "response" / "dfir-triage-pack.json", pack)
        gov.write_json(eng / "response" / "log-retention-assessment.json", {"checks": pack["retention_checks"]})
        (eng / "response" / "dfir-triage-pack.md").write_text(triage_markdown(pack), encoding="utf-8")
    return pack


def triage_markdown(pack: Mapping[str, Any]) -> str:
    lines = ["# DFIR triage pack", "", f"Generated {pack['generated_at']} (IR-2). Collect volatile data first.", "",
             "## Collection order (most volatile first)", ""]
    lines += [f"{s['step']}. **{s['what']}** - {s['why']}" for s in pack["collection_order"]]
    lines += ["", "## Velociraptor artifacts", "", "| Order | OS | Artifact | Purpose |", "|---|---|---|---|"]
    lines += [f"| {a['volatility']} | {a['os']} | `{a['artifact']}` | {a['purpose']} |" for a in pack["velociraptor_artifacts"]]
    lines += ["", "## Log retention and immutability", "", "| Check | Status | Evidence |", "|---|---|---|"]
    lines += [f"| {c['description']} | {c['status']} | {c['evidence']} |" for c in pack["retention_checks"]]
    lines += ["", "## Chain of custody", ""] + [f"- {r}" for r in pack["chain_of_custody"]["rules"]]
    return "\n".join(lines) + "\n"


_NAME_RE = re.compile(r"^[A-Za-z0-9 ,.'()_-]{2,80}$")


def record_custody(engagement_dir: PathLike, rel_path: str, *, collected_by: str, received_by: str,
                   purpose: str, storage: str, sha256: Optional[str] = None,
                   now: Optional[datetime] = None) -> Dict[str, Any]:
    """Record a custody event: hash-chained manifest entry + custody-log line.

    ``rel_path`` is relative to the engagement folder and must stay inside it. When ``sha256`` is
    not supplied the file is hashed now (it must exist).
    """
    from axoltek.guard.broker import append_evidence_manifest

    now = now or gov.utcnow()
    eng = Path(engagement_dir).resolve()
    target = (eng / rel_path).resolve()
    if eng not in target.parents:
        raise ValueError("rel_path must stay inside the engagement folder")
    for label, val in (("collected_by", collected_by), ("received_by", received_by)):
        if gov.is_placeholder(val) or not _NAME_RE.match(str(val)):
            raise ValueError(f"{label} must be a real, named person")
    if sha256 is None:
        if not target.is_file():
            raise ValueError(f"{rel_path} does not exist; supply sha256 for evidence held elsewhere")
        h = hashlib.sha256()
        with open(target, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        sha256 = h.hexdigest()
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise ValueError("sha256 must be 64 lowercase hex characters")
    rel = target.relative_to(eng).as_posix()
    append_evidence_manifest(eng, rel, sha256, kind="dfir_custody")
    event = {"at": gov.iso(now), "rel_path": rel, "sha256": sha256, "from": collected_by, "to": received_by,
             "purpose": purpose, "storage": storage}
    log = eng / "response" / "custody-log.jsonl"
    log.parent.mkdir(parents=True, exist_ok=True)
    with open(log, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(event, ensure_ascii=False) + "\n")
    return event
