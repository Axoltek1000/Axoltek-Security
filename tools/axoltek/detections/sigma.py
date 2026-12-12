# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Sigma Detection-as-Code Rule Generator (assets/detections/sigma/).

Converts engagement findings and detection engineering specifications into
portable, standard Sigma YAML rules mapped to MITRE ATT&CK.

Design notes:
  - Generates Sigma rules for every actionable finding with detection notes.
  - Automatically maps ATT&CK technique IDs to sigma tags.
  - Assigns deterministic UUIDv5 identifiers from finding IDs for reproducibility.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

SIGMA_NAMESPACE = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")  # Standard DNS namespace for v5 UUIDs


def _extract_event_ids(text: str) -> List[int]:
    """Extract Windows Security/Sysmon Event IDs from detection engineering text."""
    matches = re.findall(r"\b(?:Event\s*ID|EventCode|EID)\s*(?:=|:)?\s*(\d{4,5})\b", text, re.IGNORECASE)
    res = []
    for m in matches:
        try:
            val = int(m)
            if val not in res:
                res.append(val)
        except ValueError:
            pass
    return res


def _extract_attack_tags(attack_str: str) -> List[str]:
    """Extract and format MITRE ATT&CK tags (e.g. attack.t1078.003)."""
    tags = []
    matches = re.findall(r"\bT\d{4}(?:\.\d{3})?\b", attack_str, re.IGNORECASE)
    for m in matches:
        tag = f"attack.{m.lower()}"
        if tag not in tags:
            tags.append(tag)
    return tags


def generate_sigma_rule(finding: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
    """Generate a standard Sigma v2 rule from a finding dictionary."""
    f_id = finding.get("id", "F-0000")
    title = finding.get("title", "Unnamed Detection")
    description = finding.get("description", "")
    det_eng = finding.get("detection_engineering", "") or finding.get("remediation", "")
    attack_raw = finding.get("mitre_attack", "")
    severity = finding.get("severity", "Medium").lower()
    cve = finding.get("cve", "")

    # Deterministic rule UUID
    rule_uuid = str(uuid.uuid5(SIGMA_NAMESPACE, f"axoltek:finding:{f_id}"))

    # Logsource selection
    event_ids = _extract_event_ids(det_eng)
    logsource: Dict[str, str] = {"product": "windows"}

    if any(eid in (4104, 4103) for eid in event_ids) or "powershell" in det_eng.lower():
        logsource["service"] = "powershell"
    elif any(eid in (1, 3, 7, 10, 11, 13, 22) for eid in event_ids) or "sysmon" in det_eng.lower():
        logsource["service"] = "sysmon"
    elif event_ids:
        logsource["service"] = "security"
    else:
        logsource["category"] = "process_creation"

    # Tags
    tags = ["attack.detection_gap"]
    tags.extend(_extract_attack_tags(attack_raw))
    if "admin" in title.lower() or "privesc" in title.lower():
        tags.append("attack.privilege_escalation")
    if "lateral" in title.lower() or "smb" in title.lower() or "pass-the-hash" in title.lower():
        tags.append("attack.lateral_movement")
    if "kerberos" in title.lower() or "credential" in title.lower():
        tags.append("attack.credential_access")

    # Detection Selection Block
    selection: Dict[str, Any] = {}
    if event_ids:
        selection["EventID"] = event_ids if len(event_ids) > 1 else event_ids[0]

    # Additional contextual detection filters
    det_lower = det_eng.lower()
    if "logontype=3" in det_lower or "logon type 3" in det_lower:
        selection["LogonType"] = 3
    elif "logontype=10" in det_lower:
        selection["LogonType"] = 10

    if "ntlm" in det_lower:
        selection["AuthenticationPackageName"] = "NTLM"
    elif "kerberos" in det_lower:
        selection["AuthenticationPackageName"] = "Kerberos"

    if "rid-500" in det_lower or "rid 500" in det_lower or "built-in administrator" in det_lower:
        selection["TargetUserName|endswith"] = "-500"

    if not selection:
        selection["CommandLine|contains"] = [w for w in ["Invoke-", "mimikatz", "rubeus", "certipy"] if w in det_lower] or ["powershell"]

    # Level mapping
    level_map = {
        "critical": "critical",
        "high": "high",
        "medium": "medium",
        "low": "low",
        "informational": "informational"
    }
    level = level_map.get(severity, "medium")

    # References
    refs = [f"Axoltek Finding {f_id}"]
    if cve and cve.upper().startswith("CVE-"):
        refs.append(f"https://nvd.nist.gov/vuln/detail/{cve}")
    for t in _extract_attack_tags(attack_raw):
        tech_id = t.replace("attack.", "").upper()
        parts = tech_id.split(".")
        if len(parts) == 2:
            refs.append(f"https://attack.mitre.org/techniques/{parts[0]}/{parts[1]}/")
        else:
            refs.append(f"https://attack.mitre.org/techniques/{tech_id}/")

    rule_dict: Dict[str, Any] = {
        "title": f"Detect {title} ({f_id})",
        "id": rule_uuid,
        "status": "test",
        "description": det_eng or description or f"Detection rule for finding {f_id}",
        "references": refs,
        "author": "Axoltek Detection-as-Code Engine",
        "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "tags": sorted(list(set(tags))),
        "logsource": logsource,
        "detection": {
            "selection": selection,
            "condition": "selection"
        },
        "falsepositives": [
            "Authorized penetration testing activity",
            "Approved administrative maintenance scripts"
        ],
        "level": level
    }

    # Format to clean YAML string
    yaml_lines = [
        f"title: {rule_dict['title']}",
        f"id: {rule_dict['id']}",
        f"status: {rule_dict['status']}",
        f"description: >-",
        f"  {rule_dict['description']}",
        "references:",
    ]
    for r in rule_dict["references"]:
        yaml_lines.append(f"  - {r}")
    yaml_lines.append(f"author: {rule_dict['author']}")
    yaml_lines.append(f"date: '{rule_dict['date']}'")
    yaml_lines.append("tags:")
    for tg in rule_dict["tags"]:
        yaml_lines.append(f"  - {tg}")
    yaml_lines.append("logsource:")
    for k, v in rule_dict["logsource"].items():
        yaml_lines.append(f"  {k}: {v}")
    yaml_lines.append("detection:")
    yaml_lines.append("  selection:")
    for k, v in rule_dict["detection"]["selection"].items():
        if isinstance(v, list):
            yaml_lines.append(f"    {k}:")
            for item in v:
                yaml_lines.append(f"      - {item}")
        else:
            yaml_lines.append(f"    {k}: {v}")
    yaml_lines.append(f"  condition: {rule_dict['detection']['condition']}")
    yaml_lines.append("falsepositives:")
    for fp in rule_dict["falsepositives"]:
        yaml_lines.append(f"  - {fp}")
    yaml_lines.append(f"level: {rule_dict['level']}")

    return "\n".join(yaml_lines) + "\n", rule_dict



def _yaml_str(value: Any) -> str:
    """A single-quoted YAML scalar (one line; quotes doubled) for untrusted text such as an account name."""
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value if value is not None else "")).strip()
    return "'" + s.replace("'", "''") + "'"


def generate_tempo_rules(identity: str, threshold: int = 30, timespan: str = "1m",
                         today: Optional[str] = None) -> Tuple[str, List[Dict[str, Any]]]:
    """A valid Sigma v2 pair for a machine-speed account (roadmap D-4 tempo -> detection).

    Document 1 is a base rule selecting every normalised imported event of ``identity`` (the D-2 importer
    schema: field ``identity``, time in ``timestamp``); document 2 is an ``event_count`` correlation that
    fires when that account produces at least ``threshold`` events within ``timespan``. Both carry the
    ``axoltek`` metadata block and pass :func:`axoltek.detections.agentic_pack.validate_rule`. Ids are
    deterministic (uuid5 of the rule name), so the same account always gets the same rule ids.
    Returns ``(yaml_text, [base_doc, correlation_doc])``.
    """
    ident = re.sub(r"[\x00-\x1f\x7f]+", " ", str(identity or "")).strip()[:120]
    if not ident:
        raise ValueError("identity is required")
    threshold = max(2, int(threshold))
    slug = uuid.uuid5(SIGMA_NAMESPACE, f"axoltek:tempo:{ident}").hex[:12]
    base_name = f"axoltek_tempo_events_{slug}"
    corr_name = f"axoltek_tempo_burst_{slug}"
    day = today or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    meta = {"tier": "behaviour", "category": "identity", "counter_ids": ["C16"], "mandiant_layer": 3,
            "verification": "U"}
    base = {
        "title": "Imported Event By A Machine-Speed Account",
        "id": agentic_rule_uuid(base_name), "name": base_name, "status": "experimental",
        "description": "Base rule for the tempo burst correlation: every imported event of this account.",
        "author": "Axoltek Detection-as-Code Engine", "date": day,
        "tags": ["attack.defense_evasion", "attack.t1078"],
        "logsource": {"product": "axoltek", "service": "normalised_events"},
        "detection": {"selection": {"identity": ident}, "condition": "selection"},
        "falsepositives": ["Automation or service accounts that legitimately act this fast"],
        "level": "informational", "axoltek": dict(meta),
    }
    corr = {
        "title": "Burst Of Actions By One Account At Machine Speed",
        "id": agentic_rule_uuid(corr_name), "name": corr_name, "status": "experimental",
        "description": f"{threshold} or more actions by this account within {timespan}. Written by adaptive "
                       "defence from a measured tempo score; review before you install it anywhere.",
        "author": "Axoltek Detection-as-Code Engine", "date": day,
        "tags": ["attack.defense_evasion", "attack.t1078"],
        "correlation": {"type": "event_count", "rules": [base_name], "group-by": ["identity"],
                        "timespan": timespan, "condition": {"gte": threshold}},
        "falsepositives": ["Automation or service accounts that legitimately act this fast"],
        "level": "medium", "axoltek": dict(meta, counter_ids=["C16", "C09"]),
    }

    def head(d: Dict[str, Any]) -> List[str]:
        return [f"title: {_yaml_str(d['title'])}", f"id: {d['id']}", f"name: {d['name']}", f"status: {d['status']}",
                f"description: {_yaml_str(d['description'])}", f"author: {_yaml_str(d['author'])}",
                f"date: '{d['date']}'", "tags:"] + [f"  - {t}" for t in d["tags"]]

    def tail(d: Dict[str, Any]) -> List[str]:
        m = d["axoltek"]
        return (["falsepositives:"] + [f"  - {_yaml_str(x)}" for x in d["falsepositives"]]
                + [f"level: {d['level']}", "axoltek:", f"  tier: {m['tier']}", f"  category: {m['category']}",
                   f"  counter_ids: [{', '.join(m['counter_ids'])}]", f"  mandiant_layer: {m['mandiant_layer']}",
                   f"  verification: {m['verification']}"])

    lines = ["# Detection rule written by Axoltek adaptive defence (rule-based, no AI). Not installed anywhere:",
             "# review it, then load it into your log tool yourself."]
    lines += head(base) + ["logsource:", "  product: axoltek", "  service: normalised_events", "detection:",
                           "  selection:", f"    identity: {_yaml_str(ident)}", "  condition: selection"] + tail(base)
    lines += ["---"] + head(corr) + ["correlation:", "  type: event_count", "  rules:", f"    - {base_name}",
                                      "  group-by:", "    - identity", f"  timespan: {timespan}", "  condition:",
                                      f"    gte: {threshold}"] + tail(corr)
    return "\n".join(lines) + "\n", [base, corr]


def agentic_rule_uuid(rule_name: str) -> str:
    """Deterministic UUIDv5 for a rule in the Agentic Intrusion pack (roadmap D-1).

    Uses the same namespace as :func:`generate_sigma_rule` so ids stay reproducible across
    releases; the seed is ``axoltek:agentic:<rule name>``.
    """
    return str(uuid.uuid5(SIGMA_NAMESPACE, f"axoltek:agentic:{rule_name}"))
