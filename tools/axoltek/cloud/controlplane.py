# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Control-plane exposure rules (roadmap S-1) and cloud telemetry prerequisites (roadmap D-0).

Pure data transformation over provider-native JSON returned by the READ-ONLY commands in
collectors.py (no network, no CLI, no credentials here), so every rule is unit-tested with
recorded payloads. Findings use the same normalized dict as normalize.py (normalize._finding),
so they flow through cloud_posture.write_cloud_posture into findings/F-CPOST-*.md unchanged.

Rules:
  * Azure App Service SCM/Kudu (and FTP) basic publishing credentials allowed
  * Azure Storage allowSharedKeyAccess not disabled (absent = enabled by default)
  * AWS IAM policies allowing iam:PassRole without an iam:PassedToService condition
  * AWS static access keys older than N days (and any root access key)
Telemetry prerequisites (D-0), emitted as checks for findings/telemetry-prereqs.json:
  * AWS CloudTrail multi-region trail and data-event logging
  * Azure subscription Activity Log diagnostic settings
  * Entra ID diagnostic settings (not readable with the allowed read verbs -> not_assessed)
"""
from __future__ import annotations

import base64
import csv
import fnmatch
import io
import json
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import unquote

from axoltek.cloud import normalize as nz

DEFAULT_KEY_AGE_DAYS = 90


def _rows(raw: Any) -> List[Dict[str, Any]]:
    rows = raw.get("data") if isinstance(raw, dict) and "data" in raw else raw
    if isinstance(rows, dict) and isinstance(rows.get("value"), list):
        rows = rows["value"]
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def _as_list(v: Any) -> List[Any]:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


# ---- Azure: App Service basic publishing credentials (Kudu / SCM, FTP) --------
def normalize_basic_publishing(sites: Any, *, synthetic: bool = False) -> List[Dict[str, Any]]:
    """`sites` is a list of {"site": <resource-graph row>, "scm": <policy|None>, "ftp": <policy|None>}
    where policy is the `az resource show` JSON of <site>/basicPublishingCredentialsPolicies/<scm|ftp>.
    A missing policy object is not assessed (no finding); only an explicit allow=true fires."""
    out: List[Dict[str, Any]] = []
    for entry in _as_list(sites):
        if not isinstance(entry, dict):
            continue
        site = entry.get("site") or {}
        name = site.get("name") or nz.mask_resource(site.get("id", ""))
        props = site.get("properties") or {}
        public = str(props.get("publicNetworkAccess", "Enabled") or "Enabled").lower() != "disabled"
        allowed = []
        for kind in ("scm", "ftp"):
            pol = entry.get(kind)
            if isinstance(pol, dict):
                allow = (pol.get("properties") or {}).get("allow", pol.get("allow"))
                if allow is True:
                    allowed.append(kind)
        if not allowed:
            continue
        scm = "scm" in allowed
        sev = "High" if (scm and public) else "Medium"
        what = " and ".join("SCM/Kudu" if k == "scm" else "FTP" for k in allowed)
        out.append(nz._finding(
            check="azure-appservice-basic-publishing-auth",
            severity=sev,
            title=f"App Service {name} allows basic-auth publishing credentials on {what}",
            provider="azure", source="appservice-basic-auth",
            resource=nz._one_line(name),
            impact=("Basic publishing credentials let anyone holding the site's publish profile reach the "
                    "Kudu/SCM console and deploy code, bypassing Entra ID, MFA and Conditional Access. "
                    "Automated AI-driven intrusions have used Kudu/SCM for code execution."
                    + (" The site accepts public network traffic." if public else "")),
            fix=(f"Disable basic authentication for {what} on {name} "
                 "(basicPublishingCredentialsPolicies allow=false), deploy through Entra-authenticated "
                 "pipelines, and restrict the SCM site with access restrictions or a private endpoint."),
            framework="CIS Azure Foundations 9.x; MCSB IM-1; NIST CSF 2.0 PR.AA-05; CIS Controls v8 6.4",
            mitre="T1078.004 Valid Accounts: Cloud Accounts; T1651 Cloud Administration Command; T1505.003 Web Shell",
            synthetic=synthetic,
        ))
    return out


# ---- Azure: storage Shared Key authorization ------------------------------------
def normalize_storage_shared_key(raw: Any, *, synthetic: bool = False) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for row in _rows(raw):
        if str(row.get("type", "microsoft.storage/storageaccounts")).lower() != "microsoft.storage/storageaccounts":
            continue
        props = row.get("properties") or {}
        if props.get("allowSharedKeyAccess") is False:
            continue
        name = row.get("name") or nz.mask_resource(row.get("id", ""))
        acl = props.get("networkAcls") or {}
        open_net = (str(props.get("publicNetworkAccess", "Enabled") or "Enabled").lower() != "disabled"
                    and str(acl.get("defaultAction", "Allow") or "Allow").lower() == "allow")
        default = "is not set (Shared Key is enabled by default)" if "allowSharedKeyAccess" not in props \
            or props.get("allowSharedKeyAccess") is None else "is true"
        out.append(nz._finding(
            check="azure-storage-shared-key-enabled",
            severity="High" if open_net else "Medium",
            title=f"Storage account {name} permits Shared Key (account key) authorization",
            provider="azure", source="storage-shared-key",
            resource=nz._one_line(name),
            impact=(f"allowSharedKeyAccess {default}. A leaked or listed account key grants full data-plane "
                    "access with no identity, no MFA and no per-user audit trail; agentic intrusions used "
                    "Storage Shared Key for bulk collection."
                    + (" The account is reachable from any network." if open_net else "")),
            fix=(f"Set allowSharedKeyAccess=false on {name} after moving clients to Entra ID (RBAC) or "
                 "user-delegation SAS, rotate both account keys, and restrict network access."),
            framework="CIS Azure Foundations 3.x; MCSB IM-1/DP-8; NIST CSF 2.0 PR.AA-05; CIS Controls v8 3.3",
            mitre="T1552.001 Unsecured Credentials: Credentials In Files; T1530 Data from Cloud Storage; T1078.004 Valid Accounts: Cloud Accounts",
            synthetic=synthetic,
        ))
    return out


# ---- AWS: iam:PassRole without iam:PassedToService ------------------------------
def _policy_doc(doc: Any) -> Dict[str, Any]:
    if isinstance(doc, dict):
        return doc
    if isinstance(doc, str):
        for cand in (doc, unquote(doc)):
            try:
                d = json.loads(cand)
                if isinstance(d, dict):
                    return d
            except Exception:
                continue
    return {}


def _grants_passrole(actions: Iterable[Any]) -> bool:
    for a in actions:
        a = str(a).strip().lower()
        if a in ("*", "iam:*") or fnmatch.fnmatchcase("iam:passrole", a):
            return True
    return False


def _has_passed_to_service(cond: Any) -> bool:
    if not isinstance(cond, dict):
        return False
    for _op, kv in cond.items():
        if isinstance(kv, dict) and any(str(k).lower() == "iam:passedtoservice" for k in kv):
            return True
    return False


def passrole_statements(doc: Any) -> List[Dict[str, Any]]:
    """Return Allow statements that grant iam:PassRole without an iam:PassedToService condition."""
    d = _policy_doc(doc)
    bad = []
    for st in _as_list(d.get("Statement")):
        if not isinstance(st, dict) or str(st.get("Effect", "")).lower() != "allow":
            continue
        if not _grants_passrole(_as_list(st.get("Action"))):
            continue
        if _has_passed_to_service(st.get("Condition")):
            continue
        bad.append(st)
    return bad


def normalize_passrole(raw: Any, *, synthetic: bool = False) -> List[Dict[str, Any]]:
    """`aws iam get-account-authorization-details` -> PassRole findings (customer-managed and inline)."""
    if not isinstance(raw, dict):
        return []
    hits: List[tuple] = []   # (label, statements)
    for pol in raw.get("Policies") or []:
        if not isinstance(pol, dict):
            continue
        for ver in pol.get("PolicyVersionList") or []:
            if isinstance(ver, dict) and ver.get("IsDefaultVersion", True):
                st = passrole_statements(ver.get("Document"))
                if st:
                    hits.append((f"managed policy {pol.get('PolicyName', '?')}", st))
    for list_key, pol_key, kind in (("UserDetailList", "UserPolicyList", "user"),
                                    ("RoleDetailList", "RolePolicyList", "role"),
                                    ("GroupDetailList", "GroupPolicyList", "group")):
        for principal in raw.get(list_key) or []:
            if not isinstance(principal, dict):
                continue
            pname = principal.get("UserName") or principal.get("RoleName") or principal.get("GroupName") or "?"
            for ip in principal.get(pol_key) or []:
                if isinstance(ip, dict):
                    st = passrole_statements(ip.get("PolicyDocument"))
                    if st:
                        hits.append((f"inline policy {ip.get('PolicyName', '?')} on {kind} {pname}", st))
    out: List[Dict[str, Any]] = []
    for label, sts in hits:
        any_star = any("*" in [str(r).strip() for r in _as_list(s.get("Resource"))] for s in sts)
        out.append(nz._finding(
            check="aws-iam-passrole-unscoped",
            severity="High" if any_star else "Medium",
            title=f"IAM {label} allows iam:PassRole without an iam:PassedToService condition",
            provider="aws", source="iam-passrole",
            resource=nz._one_line(label),
            impact=("A principal that can pass any role to any service can attach a more privileged role to "
                    "a new Lambda, EC2 instance or Glue job and run code with that role's permissions, a "
                    "control-plane escalation path abused by agentic intrusions."
                    + (" The statement applies to Resource '*'." if any_star else "")),
            fix=("Scope iam:PassRole to specific role ARNs and add a Condition on iam:PassedToService naming "
                 "the only services that may receive the role."),
            framework="CIS AWS Foundations 1.16; AWS Well-Architected SEC03; NIST CSF 2.0 PR.AA-05; CIS Controls v8 6.8",
            mitre="T1098.003 Account Manipulation: Additional Cloud Roles; T1548 Abuse Elevation Control Mechanism",
            synthetic=synthetic,
        ))
    return out


# ---- AWS: static access-key age (credential report) -----------------------------
def _parse_iso(value: str) -> Optional[datetime]:
    v = (value or "").strip()
    if not v or v.upper() in ("N/A", "NOT_SUPPORTED", "NO_INFORMATION"):
        return None
    try:
        dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def parse_credential_report(raw: Any) -> List[Dict[str, str]]:
    """`aws iam get-credential-report` JSON ({"Content": base64 CSV}) or the CSV text itself."""
    content = raw.get("Content") if isinstance(raw, dict) else raw
    if not isinstance(content, str) or not content.strip():
        return []
    text = content
    if "," not in content.splitlines()[0]:
        try:
            text = base64.b64decode(content).decode("utf-8", "replace")
        except Exception:
            return []
    return [dict(r) for r in csv.DictReader(io.StringIO(text))]


def normalize_access_key_age(raw: Any, *, max_age_days: int = DEFAULT_KEY_AGE_DAYS,
                             now: Optional[datetime] = None, synthetic: bool = False) -> List[Dict[str, Any]]:
    now = now or datetime.now(timezone.utc)
    out: List[Dict[str, Any]] = []
    for row in parse_credential_report(raw):
        user = row.get("user", "?")
        is_root = user == "<root_account>"
        for n in ("1", "2"):
            if str(row.get(f"access_key_{n}_active", "")).lower() != "true":
                continue
            rotated = _parse_iso(row.get(f"access_key_{n}_last_rotated", ""))
            age = (now - rotated).days if rotated else None
            if is_root:
                out.append(nz._finding(
                    check="aws-root-access-key-active", severity="Critical",
                    title="AWS root user has an active access key",
                    provider="aws", source="iam-credential-report", resource="root account",
                    impact="A root access key cannot be scoped or protected by MFA and grants full control of the account.",
                    fix="Delete the root access key, use IAM roles with short-lived credentials, and keep root for break-glass only with hardware MFA.",
                    framework="CIS AWS Foundations 1.4; NIST CSF 2.0 PR.AA-05; CIS Controls v8 5.4",
                    mitre="T1078.004 Valid Accounts: Cloud Accounts", synthetic=synthetic))
                continue
            if age is None or age <= max_age_days:
                continue
            out.append(nz._finding(
                check="aws-iam-static-access-key-age",
                severity="High" if age > max(max_age_days * 4, 365) else "Medium",
                title=f"IAM user {user} has an active static access key {age} days old (limit {max_age_days})",
                provider="aws", source="iam-credential-report", resource=f"iam user {user} key {n}",
                impact=("Long-lived static keys are the credential most often stolen from repos, CI logs and "
                        "laptops and replayed by automated tooling; their age widens the exposure window."),
                fix=(f"Replace the key with short-lived credentials (IAM Identity Center, roles, OIDC federation); "
                     f"if a static key is unavoidable, rotate it at least every {max_age_days} days."),
                framework="CIS AWS Foundations 1.14; NIST CSF 2.0 PR.AA-05; CIS Controls v8 5.2",
                mitre="T1078.004 Valid Accounts: Cloud Accounts; T1552.001 Unsecured Credentials: Credentials In Files",
                synthetic=synthetic))
    return out


# ---- D-0 telemetry prerequisites (cloud) --------------------------------------
def _check(cid: str, description: str, status: str, evidence: str) -> Dict[str, Any]:
    return {"id": cid, "domain": "cloud", "description": description, "status": status,
            "evidence": nz._one_line(evidence)[:300]}


def cloudtrail_checks(trails_raw: Any, selectors: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """describe-trails output + {trail_name: get-event-selectors output | None} -> two D-0 checks."""
    if trails_raw is None:
        return [_check("D0-AWS-CLOUDTRAIL-MULTIREGION", "AWS CloudTrail multi-region management-event trail", "not_assessed", "describe-trails unavailable"),
                _check("D0-AWS-CLOUDTRAIL-DATA-EVENTS", "AWS CloudTrail data events (S3/Lambda/DynamoDB) recorded", "not_assessed", "describe-trails unavailable")]
    trails = (trails_raw or {}).get("trailList") if isinstance(trails_raw, dict) else trails_raw
    trails = [t for t in (trails or []) if isinstance(t, dict)]
    multi = [t.get("Name", "?") for t in trails if t.get("IsMultiRegionTrail")]
    checks = [_check("D0-AWS-CLOUDTRAIL-MULTIREGION", "AWS CloudTrail multi-region management-event trail",
                     "pass" if multi else "fail",
                     f"multi-region trail(s): {', '.join(multi)}" if multi else f"{len(trails)} trail(s), none multi-region")]
    selectors = selectors or {}
    data_trails, unknown = [], []
    for t in trails:
        nm = t.get("Name", "?")
        sel = selectors.get(nm)
        if sel is None:
            unknown.append(nm)
            continue
        has = False
        for es in (sel.get("EventSelectors") or []) if isinstance(sel, dict) else []:
            if isinstance(es, dict) and es.get("DataResources"):
                has = True
        for aes in (sel.get("AdvancedEventSelectors") or []) if isinstance(sel, dict) else []:
            if not isinstance(aes, dict):
                continue
            for fs in aes.get("FieldSelectors") or []:
                if isinstance(fs, dict) and str(fs.get("Field", "")) == "eventCategory"                         and "Data" in _as_list(fs.get("Equals")):
                    has = True
        if has:
            data_trails.append(nm)
    if data_trails:
        st, ev = "pass", f"data events on: {', '.join(data_trails)}"
    elif unknown:
        # Some selectors were unreadable (or beyond the per-run trail cap): a fail would be a guess.
        st, ev = "not_assessed", (f"no data events on the {len(trails) - len(unknown)} trail(s) read; event "
                                  f"selectors of {len(unknown)} trail(s) could not be read")
    elif not trails:
        st, ev = "fail", "no CloudTrail trails"
    else:
        st, ev = "fail", f"no trail records data events ({len(trails)} trail(s) checked)"
    checks.append(_check("D0-AWS-CLOUDTRAIL-DATA-EVENTS", "AWS CloudTrail data events (S3/Lambda/DynamoDB) recorded", st, ev))
    return checks


def azure_diag_checks(activity_raw: Any) -> List[Dict[str, Any]]:
    if activity_raw is None:
        act = _check("D0-AZ-ACTIVITY-LOG-DIAG", "Azure subscription Activity Log exported by a diagnostic setting",
                     "not_assessed", "diagnostic-settings subscription list unavailable")
    else:
        rows = _rows(activity_raw)
        enabled = [r.get("name", "?") for r in rows
                   if any((l or {}).get("enabled") for l in ((r.get("properties") or r).get("logs") or []))]
        act = _check("D0-AZ-ACTIVITY-LOG-DIAG", "Azure subscription Activity Log exported by a diagnostic setting",
                     "pass" if enabled else "fail",
                     f"diagnostic setting(s): {', '.join(enabled)}" if enabled else "no subscription diagnostic setting exports Activity Log categories")
    entra = _check("D0-ENTRA-DIAG-SETTINGS", "Entra ID sign-in and audit logs exported by a diagnostic setting",
                   "not_assessed", "Entra diagnostic settings are read through the ARM microsoft.aadiam provider, which the read-only CLI allowlist does not cover; verify in the Entra admin centre")
    return [act, entra]
