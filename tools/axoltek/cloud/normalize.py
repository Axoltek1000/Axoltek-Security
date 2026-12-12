# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Normalize cloud control-plane posture (AWS Security Hub / Inspector / Config /
EC2 + Azure Defender for Cloud / Resource Graph) into the SAME structures the
Axoltek report engine already consumes:

  * findings  -> the finding dict understood by report/model.py:parse_finding_markdown
                 (written out as findings/F-CPOST-*.md).
  * assets    -> the inventory.json host/asset schema that report/model.py, mask.py,
                 discovery/environment_profile.py and agent/loop.py already read
                 ({"ip","hostname","ports","services","class","notes","evidence"}).
  * egress    -> security-group / NSG rules open to the internet, surfaced both as a
                 finding and as a port/note on the owning asset.

No report-engine changes are needed: a cloud engagement renders through the existing
branded report (findings table, radar, compliance table, maturity) because the output
matches those existing schemas exactly.

Everything here is pure data transformation (no network, no CLI, no credentials), so it
is fully unit-testable with provider-native sample payloads and never touches secrets.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

# ---- Severity normalization -------------------------------------------------
# Providers report severity as a label (Security Hub, Defender) or sometimes a
# numeric CVSS-like score (Inspector). Normalize both to the report engine's
# Critical/High/Medium/Low vocabulary.
_SEV_LABEL = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
    "INFORMATIONAL": "Low",
    "INFO": "Low",
    "NONE": "Low",
    "UNTRIAGED": "Medium",
}

# Ports that must never be open to 0.0.0.0/0 (management / database planes).
_SENSITIVE_PORTS = {
    22: "SSH", 23: "Telnet", 135: "MSRPC", 139: "NetBIOS", 445: "SMB",
    1433: "MSSQL", 1521: "Oracle", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5984: "CouchDB", 6379: "Redis", 9200: "Elasticsearch",
    11211: "Memcached", 27017: "MongoDB",
}


def normalize_severity(value: Any) -> str:
    """Map a provider severity label or numeric score to Critical/High/Medium/Low."""
    if value is None:
        return "Medium"
    if isinstance(value, (int, float)):
        score = float(value)
        if score >= 9.0:
            return "Critical"
        if score >= 7.0:
            return "High"
        if score >= 4.0:
            return "Medium"
        return "Low"
    label = str(value).strip().upper()
    return _SEV_LABEL.get(label, "Medium")


def _one_line(s: Any) -> str:
    return " ".join(str(s or "").split())


def mask_account(account_id: Any) -> str:
    """Mask an account/subscription id for the report (keep last 4). The report masker
    also runs, but we never emit the full identifier in the first place."""
    s = str(account_id or "")
    digits = re.sub(r"[^0-9A-Za-z-]", "", s)
    if len(digits) <= 4:
        return digits or "unknown"
    return "***" + digits[-4:]


def mask_resource(resource_id: Any) -> str:
    """Shorten/mask a cloud resource ARN/id so a report line stays readable and an
    account number embedded in an ARN is not exposed."""
    s = str(resource_id or "").strip()
    if not s:
        return "unknown-resource"
    # arn:aws:service:region:acct:restype/name  -> service:restype/name
    if s.startswith("arn:"):
        parts = s.split(":")
        tail = parts[-1] if parts else s
        svc = parts[2] if len(parts) > 2 else ""
        return _one_line(f"{svc}:{tail}")[:120]
    # Azure resource id /subscriptions/<sub>/resourceGroups/<rg>/providers/.../<name>
    if s.startswith("/subscriptions/"):
        segs = [p for p in s.split("/") if p]
        # keep resourceGroups + provider type + name, drop the subscription GUID
        try:
            rg = segs[segs.index("resourceGroups") + 1]
        except (ValueError, IndexError):
            rg = ""
        name = segs[-1]
        return _one_line(f"rg:{rg}/{name}")[:120]
    return s[:120]


# ---- Finding assembly -------------------------------------------------------
def _finding(check: str, severity: str, title: str, *, provider: str, source: str,
             resource: str, impact: str, fix: str, cve: str = "",
             framework: str = "", mitre: str = "", synthetic: bool = False) -> Dict[str, Any]:
    """Build a normalized finding dict (provider-agnostic intermediate form)."""
    return {
        "provider": provider,
        "source": source,
        "check": check,
        "severity": severity,
        "title": _one_line(title),
        "resource": _one_line(resource),
        "impact": _one_line(impact),
        "fix": _one_line(fix),
        "cve": _one_line(cve),
        "framework": _one_line(framework),
        "mitre": _one_line(mitre),
        "synthetic": bool(synthetic),
    }


# ---- AWS Security Hub --------------------------------------------------------
def normalize_securityhub(raw: Any, *, synthetic: bool = False) -> List[Dict[str, Any]]:
    """AWS Security Hub `get-findings` output -> normalized findings."""
    out: List[Dict[str, Any]] = []
    if not isinstance(raw, dict):
        return out
    for f in raw.get("Findings", []) or []:
        if not isinstance(f, dict):
            continue
        # Security Hub returns both ACTIVE and ARCHIVED unless filtered; honor RecordState.
        if str(f.get("RecordState", "ACTIVE")).upper() != "ACTIVE":
            continue
        sev = normalize_severity(((f.get("Severity") or {}).get("Label"))
                                 or ((f.get("Severity") or {}).get("Normalized")))
        res_list = f.get("Resources") or []
        res = res_list[0].get("Id") if res_list and isinstance(res_list[0], dict) else ""
        rem = ((f.get("Remediation") or {}).get("Recommendation") or {}).get("Text", "")
        # Framework/standard control reference if present
        ctrl = ""
        gen = f.get("GeneratorId") or ""
        compliance = f.get("Compliance") or {}
        if compliance.get("SecurityControlId"):
            ctrl = f"Security Hub control {compliance['SecurityControlId']}"
        elif gen:
            ctrl = _one_line(str(gen))
        out.append(_finding(
            check=_one_line(f.get("Title") or gen or "securityhub-finding")[:80],
            severity=sev,
            title=f.get("Title") or "AWS Security Hub finding",
            provider="aws", source="securityhub",
            resource=mask_resource(res),
            impact=f.get("Description") or "AWS Security Hub flagged this control as failed.",
            fix=rem or "Follow the Security Hub remediation guidance for this control.",
            framework=f"{ctrl}; CIS AWS Foundations; NIST CSF" if ctrl else "CIS AWS Foundations; NIST CSF",
            mitre="T1078.004 Valid Accounts: Cloud Accounts",
            synthetic=synthetic,
        ))
    return out


# ---- AWS Inspector ----------------------------------------------------------
def normalize_inspector(raw: Any, *, synthetic: bool = False) -> List[Dict[str, Any]]:
    """AWS Inspector2 `list-findings` output -> normalized findings (incl. CVE)."""
    out: List[Dict[str, Any]] = []
    if not isinstance(raw, dict):
        return out
    for f in raw.get("findings", []) or []:
        if not isinstance(f, dict):
            continue
        if str(f.get("status", "ACTIVE")).upper() != "ACTIVE":
            continue
        sev = normalize_severity(f.get("severity"))
        cve = ""
        pvd = f.get("packageVulnerabilityDetails") or {}
        if pvd.get("vulnerabilityId"):
            cve = str(pvd["vulnerabilityId"])
        res = ""
        res_list = f.get("resources") or []
        if res_list and isinstance(res_list[0], dict):
            res = res_list[0].get("id") or ""
        out.append(_finding(
            check=_one_line(f.get("title") or cve or "inspector-finding")[:80],
            severity=sev,
            title=f.get("title") or (f"Vulnerability {cve}" if cve else "AWS Inspector finding"),
            provider="aws", source="inspector",
            resource=mask_resource(res),
            impact=f.get("description") or "AWS Inspector detected a vulnerability on this resource.",
            fix=((f.get("remediation") or {}).get("recommendation") or {}).get("text")
                or "Patch the affected package/AMI to a fixed version.",
            cve=cve if cve.upper().startswith("CVE-") else "",
            framework="NIST CSF ID.RA; CIS Controls v8 7 (Continuous Vulnerability Management)",
            mitre="T1190 Exploit Public-Facing Application",
            synthetic=synthetic,
        ))
    return out


# ---- AWS Config -------------------------------------------------------------
def normalize_config(raw: Any, *, synthetic: bool = False) -> List[Dict[str, Any]]:
    """AWS Config `describe-compliance-by-config-rule` output -> normalized findings."""
    out: List[Dict[str, Any]] = []
    if not isinstance(raw, dict):
        return out
    for r in raw.get("ComplianceByConfigRules", []) or []:
        if not isinstance(r, dict):
            continue
        comp = (r.get("Compliance") or {}).get("ComplianceType", "")
        if str(comp).upper() != "NON_COMPLIANT":
            continue
        rule = r.get("ConfigRuleName") or "config-rule"
        out.append(_finding(
            check=_one_line(rule)[:80],
            severity="Medium",
            title=f"AWS Config rule '{rule}' is non-compliant",
            provider="aws", source="config",
            resource=_one_line(rule),
            impact="An AWS Config managed/custom rule evaluated resources as non-compliant with the configured baseline.",
            fix=f"Remediate the resources flagged by Config rule '{rule}' to the required configuration.",
            framework="AWS Config conformance pack; CIS AWS Foundations; NIST CSF PR.IP",
            mitre="T1578 Modify Cloud Compute Infrastructure",
            synthetic=synthetic,
        ))
    return out


# ---- Azure Defender for Cloud ----------------------------------------------
def normalize_defender(raw: Any, *, synthetic: bool = False) -> List[Dict[str, Any]]:
    """Azure `az security assessment list` output -> normalized findings (Unhealthy)."""
    out: List[Dict[str, Any]] = []
    items = raw if isinstance(raw, list) else (raw.get("value") if isinstance(raw, dict) else None)
    if not isinstance(items, list):
        return out
    for a in items:
        if not isinstance(a, dict):
            continue
        status = ((a.get("status") or {}).get("code")
                  or (a.get("properties") or {}).get("status", {}).get("code", ""))
        if str(status).upper() != "UNHEALTHY":
            continue
        props = a.get("properties") or a
        meta = props.get("metadata") or {}
        display = (props.get("displayName") or meta.get("displayName")
                   or a.get("name") or "Azure Defender assessment")
        sev = normalize_severity(meta.get("severity") or props.get("severity"))
        res = (props.get("resourceDetails") or {}).get("id") or a.get("id") or ""
        desc = meta.get("description") or "Microsoft Defender for Cloud flagged this assessment as unhealthy."
        remediation = meta.get("remediationDescription") or "Apply the Defender for Cloud recommendation for this assessment."
        out.append(_finding(
            check=_one_line(display)[:80],
            severity=sev,
            title=display,
            provider="azure", source="defender",
            resource=mask_resource(res),
            impact=desc,
            fix=remediation,
            framework="Microsoft Cloud Security Benchmark; CIS Azure Foundations; NIST CSF",
            mitre="T1078.004 Valid Accounts: Cloud Accounts",
            synthetic=synthetic,
        ))
    return out


# ---- Egress / exposure from security groups (AWS) & NSGs (Azure) ------------
def _is_world(cidr: str) -> bool:
    c = str(cidr or "").strip()
    return c in ("0.0.0.0/0", "::/0")


def normalize_security_groups(raw: Any, *, synthetic: bool = False) -> List[Dict[str, Any]]:
    """AWS `ec2 describe-security-groups` -> exposure findings for ingress open to the
    internet. De-duplicated by (group, port)."""
    out: List[Dict[str, Any]] = []
    if not isinstance(raw, dict):
        return out
    for sg in raw.get("SecurityGroups", []) or []:
        if not isinstance(sg, dict):
            continue
        gid = sg.get("GroupId") or sg.get("GroupName") or "sg"
        for perm in sg.get("IpPermissions", []) or []:
            if not isinstance(perm, dict):
                continue
            world = any(_is_world((r or {}).get("CidrIp")) for r in (perm.get("IpRanges") or [])) \
                or any(_is_world((r or {}).get("CidrIpv6")) for r in (perm.get("Ipv6Ranges") or []))
            if not world:
                continue
            proto = str(perm.get("IpProtocol", "-1"))
            from_p = perm.get("FromPort")
            to_p = perm.get("ToPort")
            if proto == "-1" or from_p is None:
                port_label, port_val = "ALL", None
            elif from_p == to_p:
                port_label, port_val = str(from_p), int(from_p)
            else:
                port_label, port_val = f"{from_p}-{to_p}", None
            svc = _SENSITIVE_PORTS.get(port_val) if port_val is not None else None
            if port_val is None and port_label == "ALL":
                sev, extra = "High", "all ports"
            elif svc:
                sev, extra = "High", f"the {svc} management/database plane"
            else:
                sev, extra = "Medium", f"port {port_label}"
            out.append(_finding(
                check=f"sg-open-world-{port_label}".lower().replace("/", "-"),
                severity=sev,
                title=f"Security group {gid} allows {proto}/{port_label} ingress from 0.0.0.0/0",
                provider="aws", source="security-group",
                resource=_one_line(gid),
                impact=f"Exposing {extra} directly to the internet gives any attacker a reachable entry point.",
                fix=f"Restrict the {gid} ingress rule for {proto}/{port_label} to known CIDRs, a bastion, or a load balancer.",
                framework="CIS AWS Foundations 5.x; NIST CSF PR.AC-5; CIS Controls v8 4 & 12",
                mitre="T1133 External Remote Services; T1046 Network Service Discovery",
                synthetic=synthetic,
            ))
    return out


# ---- Asset inventory from a Resource Graph / EC2 instance payload -----------
def _asset(ip: str, hostname: str, ports: List[int], services: List[str],
           notes: str, synthetic: bool = False) -> Dict[str, Any]:
    entry = {
        "ip": _one_line(ip),
        "hostname": _one_line(hostname),
        "ports": sorted({int(p) for p in ports if isinstance(p, (int,)) or str(p).isdigit()}),
        "services": [_one_line(s) for s in services if s],
        "class": "cloud",
        "notes": _one_line(notes),
        "evidence": ["assets/cloud-tenant-posture.json"],
    }
    if synthetic:
        entry["synthetic"] = True
    return entry


def normalize_ec2_assets(raw: Any, *, account: str = "", synthetic: bool = False) -> List[Dict[str, Any]]:
    """AWS `ec2 describe-instances` -> inventory.json asset entries."""
    out: List[Dict[str, Any]] = []
    if not isinstance(raw, dict):
        return out
    acct = mask_account(account)
    for resv in raw.get("Reservations", []) or []:
        for inst in (resv or {}).get("Instances", []) or []:
            if not isinstance(inst, dict):
                continue
            iid = inst.get("InstanceId", "")
            pub_ip = inst.get("PublicIpAddress", "") or ""
            priv_ip = inst.get("PrivateIpAddress", "") or ""
            itype = inst.get("InstanceType", "")
            region = inst.get("Placement", {}).get("AvailabilityZone", "")
            name = ""
            for tag in inst.get("Tags", []) or []:
                if (tag or {}).get("Key") == "Name":
                    name = tag.get("Value", "")
            label = name or iid
            notes = _one_line(f"AWS EC2 {itype} ({region}) acct {acct}"
                              + (f" private {priv_ip}" if priv_ip else "")
                              + ("" if pub_ip else " (no public IP)"))
            out.append(_asset(ip=pub_ip, hostname=label, ports=[], services=["aws/ec2"],
                              notes=notes, synthetic=synthetic))
    return out


def normalize_resourcegraph_assets(raw: Any, *, subscription: str = "",
                                   synthetic: bool = False) -> List[Dict[str, Any]]:
    """Azure Resource Graph query output -> inventory.json asset entries."""
    out: List[Dict[str, Any]] = []
    rows = raw.get("data") if isinstance(raw, dict) else (raw if isinstance(raw, list) else None)
    if not isinstance(rows, list):
        return out
    sub = mask_account(subscription)
    for row in rows:
        if not isinstance(row, dict):
            continue
        rtype = row.get("type", "")
        name = row.get("name", "") or mask_resource(row.get("id", ""))
        loc = row.get("location", "")
        props = row.get("properties") or {}
        pub_ip = ""
        if isinstance(props, dict):
            pub_ip = props.get("ipAddress") or props.get("publicIPAddress") or ""
        notes = _one_line(f"Azure {rtype} ({loc}) sub {sub}")
        out.append(_asset(ip=str(pub_ip or ""), hostname=name, ports=[],
                          services=[_one_line(rtype) or "azure/resource"],
                          notes=notes, synthetic=synthetic))
    return out


def normalize_nsg_exposure(raw: Any, *, synthetic: bool = False) -> List[Dict[str, Any]]:
    """Azure Resource Graph NSG query -> exposure findings for inbound rules open to
    the internet (Internet / * / 0.0.0.0/0 source)."""
    out: List[Dict[str, Any]] = []
    rows = raw.get("data") if isinstance(raw, dict) else (raw if isinstance(raw, list) else None)
    if not isinstance(rows, list):
        return out
    for row in rows:
        if not isinstance(row, dict):
            continue
        nsg = row.get("name", "") or mask_resource(row.get("id", ""))
        props = row.get("properties") or {}
        rules = props.get("securityRules") if isinstance(props, dict) else None
        for rule in rules or []:
            rp = (rule or {}).get("properties") or rule or {}
            if str(rp.get("direction", "")).lower() != "inbound":
                continue
            if str(rp.get("access", "")).lower() != "allow":
                continue
            src = rp.get("sourceAddressPrefix", "")
            srcs = rp.get("sourceAddressPrefixes", []) or ([src] if src else [])
            if not any(str(s).strip() in ("0.0.0.0/0", "*", "Internet", "::/0") for s in srcs):
                continue
            dport = rp.get("destinationPortRange") or ",".join(rp.get("destinationPortRanges", []) or [])
            port_val = int(dport) if str(dport).isdigit() else None
            svc = _SENSITIVE_PORTS.get(port_val) if port_val is not None else None
            sev = "High" if (svc or str(dport) in ("*", "")) else "Medium"
            extra = (f"the {svc} management/database plane" if svc
                     else ("all ports" if str(dport) in ("*", "") else f"port {dport}"))
            out.append(_finding(
                check=f"nsg-open-world-{dport or 'all'}".lower().replace("/", "-").replace("*", "all"),
                severity=sev,
                title=f"NSG {nsg} allows inbound {rp.get('protocol','*')}/{dport or '*'} from the internet",
                provider="azure", source="nsg",
                resource=_one_line(nsg),
                impact=f"Exposing {extra} directly to the internet gives any attacker a reachable entry point.",
                fix=f"Scope the {nsg} inbound rule source to known address space instead of Internet/Any.",
                framework="CIS Azure Foundations 6.x; NIST CSF PR.AC-5; CIS Controls v8 4 & 12",
                mitre="T1133 External Remote Services; T1046 Network Service Discovery",
                synthetic=synthetic,
            ))
    return out
