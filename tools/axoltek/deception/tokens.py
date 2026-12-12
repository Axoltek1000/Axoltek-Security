# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Honeytoken plan generators (DC-1).

Each generator validates its parameters against strict patterns and returns a plan::

    {"type", "title", "params", "deploy": [step], "monitor": [step], "verify": [step],
     "retire": [step], "retire_verify": [step], "safety": [str]}
    step = {"shell": "powershell|bash|aws-cli|az-cli|gcloud|sql|kql|json|manual", "purpose": str, "command": str}

Commands are for a human to review and run. Values are only interpolated after validation, so a
hostile parameter cannot smuggle extra commands into a generated script. Secrets (canary key
material, honey-SPN passwords) are generated at run time on the operator's machine and are never
written to the plan or the register.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional
from urllib.parse import urlparse

TOKEN_TYPES = ("canary_cloud_key", "honey_spn", "decoy_tier0_account", "canary_file", "canary_db_row", "decoy_url")

# Task IDs whose former NOT_EXECUTED stubs now drive a honeytoken plan.
TASK_TOKEN_TYPES = {
    "T3-IAM-CANARY-01": ("honey_spn", {}),
    "T3-NHI-CANARY-01": ("canary_cloud_key", {"provider": "azure"}),
    "T3-CLOUD-CANARY-01": ("canary_cloud_key", {"provider": "aws"}),
    "T3-DB-CANARY-01": ("canary_db_row", {}),
    "T3-APPSEC-CANARY-01": ("decoy_url", {}),
}

COUNTER_IDS = {
    "canary_cloud_key": ["C07", "C13"],
    "honey_spn": ["C08"],
    "decoy_tier0_account": ["C08", "C09"],
    "canary_file": ["C11"],
    "canary_db_row": ["C05", "C11"],
    "decoy_url": ["C04"],
}

_SAM_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{2,19}$")
_SPN_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]{1,30}/[A-Za-z0-9][A-Za-z0-9.-]{0,252}(?::\d{1,5})?$")
_DN_RE = re.compile(r"^(?:(?:OU|CN|DC)=[A-Za-z0-9 _.-]{1,64},)*(?:DC=[A-Za-z0-9-]{1,63})$", re.IGNORECASE)
_CLOUD_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{4,29}$")
_GCP_PROJECT_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}(?:\.[A-Za-z_][A-Za-z0-9_]{0,62})?$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_PARAM_RE = re.compile(r"^[a-z][a-z0-9_]{2,31}$")
_PATH_SAFE_RE = re.compile(r"^[A-Za-z0-9 _./\\:$-]{3,260}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

PUBLIC_HOSTS = (
    "github.com", "gist.github.com", "raw.githubusercontent.com", "githubusercontent.com", "gitlab.com",
    "bitbucket.org", "pastebin.com", "paste.ee", "ghostbin", "hastebin.com", "huggingface.co", "npmjs.com",
    "registry.npmjs.org", "pypi.org", "hub.docker.com", "docker.io", "codeberg.org", "sourceforge.net",
    "dev.azure.com", "replit.com", "glitch.com", "codepen.io", "jsfiddle.net", "stackoverflow.com", "trello.com",
)


class PlanError(ValueError):
    """Invalid or unsafe honeytoken parameters (the plan is refused, never auto-corrected)."""


def _need(params: Mapping[str, Any], key: str, pattern: re.Pattern, what: str) -> str:
    val = str(params.get(key, "") or "").strip()
    if not pattern.match(val):
        raise PlanError(f"{what} '{val}' is missing or invalid")
    return val


def _step(shell: str, purpose: str, command: str) -> Dict[str, str]:
    return {"shell": shell, "purpose": purpose, "command": command}


def refuse_public_location(location: str) -> Optional[str]:
    """Return a refusal reason when ``location`` looks public (a repo, paste site, package index)."""
    loc = str(location or "").strip()
    if not loc:
        return None
    lower = loc.lower()
    if re.match(r"^[a-z][a-z0-9+.-]*://", lower) or lower.startswith("git@"):
        host = (urlparse(lower).hostname or "") if "://" in lower else lower.split("@", 1)[1].split(":", 1)[0]
        for pub in PUBLIC_HOSTS:
            if host == pub or host.endswith("." + pub):
                return f"'{host}' is a public hosting service; honeytokens are never placed in public repos or URLs"
        if re.search(r"(^|[./])(public|anonymous|world-readable)([./-]|$)", lower):
            return "location name suggests public access; refused"
        return None
    for pub in PUBLIC_HOSTS:
        if pub in lower:
            return f"location mentions public host '{pub}'; refused"
    # A Windows UNC share (\\server\share) or drive path (C:\...) names a location on another (Windows) computer
    # when this one is not Windows: it cannot be inside this repository or a local git work tree, and resolving it
    # as a POSIX path would wrongly turn it into a relative folder inside the current directory.
    if os.name != "nt" and (loc.startswith("\\\\") or re.match(r"^[A-Za-z]:[\\/]", loc)):
        return None
    # Local path: refuse inside a git work tree with a public remote, and inside this repository.
    try:
        p = Path(loc).expanduser()
        here = Path(__file__).resolve().parents[3]
        resolved = p.resolve(strict=False)
        if resolved == here or here in resolved.parents:
            return "location is inside the Axoltek repository (it is published); refused"
        for parent in [resolved] + list(resolved.parents):
            cfg = parent / ".git" / "config"
            if cfg.is_file():
                text = cfg.read_text(encoding="utf-8", errors="replace").lower()
                for pub in PUBLIC_HOSTS:
                    if pub in text:
                        return f"location is inside a git work tree whose remote is on '{pub}'; refused"
                break
    except OSError:
        return None
    return None


# ---------------------------------------------------------------------------
# Generators
# ---------------------------------------------------------------------------

def plan_canary_cloud_key(token_id: str, params: Mapping[str, Any], expires: str) -> Dict[str, Any]:
    provider = str(params.get("provider", "aws")).lower()
    name = str(params.get("name") or f"axo-ci-{token_id[-8:].lower()}")
    if not _CLOUD_NAME_RE.match(name):
        raise PlanError(f"cloud identity name '{name}' must match {_CLOUD_NAME_RE.pattern}")
    safety = [
        "Zero permissions: no policies, no role assignments, no group memberships. The verify step proves it.",
        "Store the key ONLY in the approved internal decoy location recorded in the register; never in a public repo, paste site or package.",
        "Any API call with this key is malicious by definition: route the alert straight to the on-call SOC.",
    ]
    if provider == "aws":
        deploy = [
            _step("aws-cli", "Create the canary IAM user (no policies)",
                  f"aws iam create-user --user-name {name} --tags Key=axoltek-honeytoken,Value={token_id} Key=axoltek-expires,Value={expires}"),
            _step("aws-cli", "Deny-all permissions boundary (belt and braces)",
                  f"aws iam put-user-permissions-boundary --user-name {name} --permissions-boundary arn:aws:iam::aws:policy/AWSDenyAll"),
            _step("aws-cli", "Create the access key; write the output straight to the approved decoy location",
                  f"aws iam create-access-key --user-name {name}"),
        ]
        monitor = [_step("json", "EventBridge rule (CloudTrail): any API call by the canary user",
                         '{"detail-type":["AWS API Call via CloudTrail","AWS Console Sign In via CloudTrail"],'
                         f'"detail":{{"userIdentity":{{"userName":["{name}"]}}}}}}')]
        verify = [
            _step("aws-cli", "Expect []", f"aws iam list-attached-user-policies --user-name {name} --query AttachedPolicies"),
            _step("aws-cli", "Expect []", f"aws iam list-user-policies --user-name {name} --query PolicyNames"),
            _step("aws-cli", "Expect []", f"aws iam list-groups-for-user --user-name {name} --query Groups"),
            _step("aws-cli", "Expect arn:aws:iam::aws:policy/AWSDenyAll",
                  f"aws iam get-user --user-name {name} --query User.PermissionsBoundary.PermissionsBoundaryArn"),
        ]
        retire = [
            _step("aws-cli", "List the key id", f"aws iam list-access-keys --user-name {name} --query AccessKeyMetadata[].AccessKeyId"),
            _step("aws-cli", "Delete each key (replace KEY_ID with the listed id)", f"aws iam delete-access-key --user-name {name} --access-key-id KEY_ID"),
            _step("aws-cli", "Remove the boundary", f"aws iam delete-user-permissions-boundary --user-name {name}"),
            _step("aws-cli", "Delete the user", f"aws iam delete-user --user-name {name}"),
        ]
        retire_verify = [_step("aws-cli", "Expect NoSuchEntity", f"aws iam get-user --user-name {name}")]
    elif provider == "azure":
        deploy = [
            _step("az-cli", "Create the canary app registration (no API permissions)", f"az ad app create --display-name {name} --sign-in-audience AzureADMyOrg"),
            _step("az-cli", "Create its service principal (replace APP_ID with the appId from the previous step)", "az ad sp create --id APP_ID"),
            _step("az-cli", "Issue a client secret that ends at the register expiry; write it straight to the approved decoy location",
                  f"az ad app credential reset --id APP_ID --display-name {token_id} --end-date {expires}"),
        ]
        monitor = [_step("kql", "Sentinel: any sign-in by the canary service principal",
                         f'AADServicePrincipalSignInLogs | where ServicePrincipalName == "{name}"')]
        verify = [
            _step("az-cli", "Expect []", "az ad app permission list --id APP_ID"),
            _step("az-cli", "Expect []", "az role assignment list --assignee APP_ID --all"),
        ]
        retire = [_step("az-cli", "Delete the app registration (removes the SP and secret)", "az ad app delete --id APP_ID")]
        retire_verify = [_step("az-cli", "Expect 'Resource ... does not exist'", "az ad app show --id APP_ID")]
    elif provider == "gcp":
        project = _need(params, "project", _GCP_PROJECT_RE, "GCP project id")
        email = f"{name}@{project}.iam.gserviceaccount.com"
        deploy = [
            _step("gcloud", "Create the canary service account (no role bindings)",
                  f"gcloud iam service-accounts create {name} --project {project} --display-name {name}"),
            _step("gcloud", "Create a key; write it straight to the approved decoy location",
                  f"gcloud iam service-accounts keys create KEYFILE --iam-account {email}"),
        ]
        monitor = [_step("manual", "Cloud Logging alert", f'protoPayload.authenticationInfo.principalEmail="{email}"')]
        verify = [_step("gcloud", "Expect no output",
                        f'gcloud projects get-iam-policy {project} --flatten="bindings[].members" --filter="bindings.members:serviceAccount:{email}" --format="value(bindings.role)"')]
        retire = [_step("gcloud", "Delete the service account (removes its keys)", f"gcloud iam service-accounts delete {email} --quiet")]
        retire_verify = [_step("gcloud", "Expect NOT_FOUND", f"gcloud iam service-accounts describe {email}")]
    else:
        raise PlanError(f"provider '{provider}' must be aws, azure or gcp")
    return {"title": f"Canary cloud key ({provider})", "params": {"provider": provider, "name": name},
            "deploy": deploy, "monitor": monitor, "verify": verify, "retire": retire,
            "retire_verify": retire_verify, "safety": safety}


_PW_LINES = (
    "$axoBytes = New-Object byte[] 72; [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($axoBytes)\n"
    "$axoPw = ConvertTo-SecureString ([Convert]::ToBase64String($axoBytes)) -AsPlainText -Force   # 96 random chars, never displayed or stored\n"
)
_PW_CLEANUP = "Remove-Variable axoBytes, axoPw -ErrorAction SilentlyContinue"


def _ad_account_common(sam: str, token_id: str, expires: str, ou: str, description: str) -> str:
    path = f" -Path '{ou}'" if ou else ""
    return (
        _PW_LINES
        + f"New-ADUser -Name '{sam}' -SamAccountName '{sam}' -Description '{description}'{path} -AccountPassword $axoPw "
        f"-Enabled $true -PasswordNeverExpires $true -CannotChangePassword $true -AccountNotDelegated $true "
        f"-LogonWorkstations 'AXO-NOLOGON-{token_id[-6:].upper()}' -AccountExpirationDate ([datetime]'{expires}')\n"
        + _PW_CLEANUP
    )


def _ad_safety() -> List[str]:
    return [
        "Password is 96 random characters generated at run time and never displayed or stored (uncrackable, so not a foothold).",
        "No group memberships beyond the default primary group; verify proves MemberOf is empty.",
        "Deny logon: add the account DIRECTLY (not via a group) to 'Deny log on locally', 'Deny log on through Remote Desktop Services', "
        "'Deny log on as a batch job', 'Deny log on as a service' and 'Deny access to this computer from the network' in the tier-0 GPO.",
        "LogonWorkstations is set to a non-existent host and AccountExpirationDate equals the register expiry (code-enforced end date).",
        "Not on domain controllers' local groups; the account never needs to log on anywhere.",
    ]


def plan_honey_spn(token_id: str, params: Mapping[str, Any], expires: str) -> Dict[str, Any]:
    sam = _need(params, "sam", _SAM_RE, "sAMAccountName")
    spn = _need(params, "spn", _SPN_RE, "servicePrincipalName")
    ou = str(params.get("ou", "") or "")
    if ou and not _DN_RE.match(ou):
        raise PlanError(f"ou '{ou}' is not a valid distinguished name")
    deploy = [
        _step("powershell", "Create the honey-SPN account (RSAT ActiveDirectory module)",
              _ad_account_common(sam, token_id, expires, ou, "SQL Reporting service")),
        _step("powershell", "Register the decoy SPN", f"Set-ADUser -Identity '{sam}' -ServicePrincipalNames @{{Add='{spn}'}}"),
        _step("manual", "Deny-logon rights", "Add the account directly to the five 'Deny log on ...' user rights in the tier-0 GPO (see safety)."),
    ]
    monitor = [
        _step("kql", "Any Kerberos service ticket request for the honey SPN (4769) = Kerberoasting",
              f'SecurityEvent | where EventID == 4769 | where ServiceName =~ "{sam}"'),
        _step("manual", "Sigma", f"EventID 4769 AND ServiceName = {sam} -> severity high, route to SOC on-call"),
    ]
    verify = [_step("powershell", "Expect MemberOf empty, SPN present, LogonWorkstations and AccountExpirationDate set",
                    f"Get-ADUser -Identity '{sam}' -Properties MemberOf,ServicePrincipalName,LogonWorkstations,AccountExpirationDate,AccountNotDelegated | "
                    "Select-Object SamAccountName,@{n='memberOf';e={@($_.MemberOf)}},@{n='servicePrincipalNames';e={@($_.ServicePrincipalName)}},"
                    "LogonWorkstations,AccountExpirationDate,AccountNotDelegated | ConvertTo-Json")]
    retire = [_step("powershell", "Delete the account (removes the SPN)", f"Remove-ADUser -Identity '{sam}' -Confirm:$false"),
              _step("manual", "Remove the account from the tier-0 GPO deny-logon rights", "Edit the GPO and remove the orphaned SID entries.")]
    retire_verify = [_step("powershell", "Expect ADIdentityNotFoundException",
                           f"try {{ Get-ADUser -Identity '{sam}' -ErrorAction Stop; 'STILL EXISTS' }} catch {{ 'NOT FOUND' }}")]
    return {"title": "Honey-SPN account (Kerberoasting tripwire)", "params": {"sam": sam, "spn": spn, "ou": ou},
            "deploy": deploy, "monitor": monitor, "verify": verify, "retire": retire,
            "retire_verify": retire_verify, "safety": _ad_safety()}


def plan_decoy_tier0_account(token_id: str, params: Mapping[str, Any], expires: str) -> Dict[str, Any]:
    sam = _need(params, "sam", _SAM_RE, "sAMAccountName")
    ou = str(params.get("ou", "") or "")
    if ou and not _DN_RE.match(ou):
        raise PlanError(f"ou '{ou}' is not a valid distinguished name")
    deploy = [
        _step("powershell", "Create the decoy tier-0-looking account (NOT a member of any privileged group)",
              _ad_account_common(sam, token_id, expires, ou, "Domain administration (break-glass)")),
        _step("manual", "Deny-logon rights", "Add the account directly to the five 'Deny log on ...' user rights in the tier-0 GPO."),
    ]
    monitor = [_step("kql", "Any authentication attempt with the decoy account",
                     f'SecurityEvent | where EventID in (4624, 4625, 4768, 4771, 4776) | where TargetUserName =~ "{sam}"')]
    verify = [_step("powershell", "Expect MemberOf empty and AccountExpirationDate set",
                    f"Get-ADUser -Identity '{sam}' -Properties MemberOf,LogonWorkstations,AccountExpirationDate | "
                    "Select-Object SamAccountName,@{n='memberOf';e={@($_.MemberOf)}},LogonWorkstations,AccountExpirationDate | ConvertTo-Json")]
    retire = [_step("powershell", "Delete the account", f"Remove-ADUser -Identity '{sam}' -Confirm:$false")]
    retire_verify = [_step("powershell", "Expect NOT FOUND",
                           f"try {{ Get-ADUser -Identity '{sam}' -ErrorAction Stop; 'STILL EXISTS' }} catch {{ 'NOT FOUND' }}")]
    return {"title": "Decoy tier-0 account (logon tripwire)", "params": {"sam": sam, "ou": ou},
            "deploy": deploy, "monitor": monitor, "verify": verify, "retire": retire,
            "retire_verify": retire_verify, "safety": _ad_safety()}


def plan_canary_file(token_id: str, params: Mapping[str, Any], expires: str) -> Dict[str, Any]:
    path = _need(params, "path", _PATH_SAFE_RE, "file path")
    if "'" in path or ".." in path:
        raise PlanError("file path must not contain quotes or '..'")
    os_name = str(params.get("os", "windows")).lower()
    marker = f"AXO-{token_id}"
    if os_name == "windows":
        deploy = [
            _step("powershell", "Write the canary file (contains only a marker, no real data)",
                  f"Set-Content -LiteralPath '{path}' -Value 'Credentials export - restricted ({marker})' -Encoding UTF8"),
            _step("powershell", "Audit any read (Security event 4663; needs 'Audit File System' enabled)",
                  f"$acl = Get-Acl -LiteralPath '{path}' -Audit; "
                  "$rule = New-Object System.Security.AccessControl.FileSystemAuditRule('Everyone','ReadData','Success'); "
                  f"$acl.AddAuditRule($rule); Set-Acl -LiteralPath '{path}' -AclObject $acl"),
        ]
        monitor = [_step("kql", "Read of the canary file", f'SecurityEvent | where EventID == 4663 | where ObjectName endswith @"{Path(path).name}"')]
        verify = [_step("powershell", "Expect the audit rule listed", f"(Get-Acl -LiteralPath '{path}' -Audit).Audit | Format-List")]
        retire = [_step("powershell", "Delete the canary file", f"Remove-Item -LiteralPath '{path}' -Force")]
        retire_verify = [_step("powershell", "Expect False", f"Test-Path -LiteralPath '{path}'")]
    elif os_name in ("linux", "macos"):
        key = f"axo_canary_{token_id[-8:].lower()}"
        deploy = [
            _step("bash", "Write the canary file", f"printf '%s\\n' 'Credentials export - restricted ({marker})' > '{path}'"),
            _step("bash", "auditd watch on reads (Linux)", f"auditctl -w '{path}' -p r -k {key}"),
        ]
        monitor = [_step("bash", "auditd search", f"ausearch -k {key}")]
        verify = [_step("bash", "Expect the watch listed", f"auditctl -l | grep {key}")]
        retire = [_step("bash", "Remove watch and file", f"auditctl -W '{path}' -p r -k {key}; rm -f '{path}'")]
        retire_verify = [_step("bash", "Expect 'absent'", f"test -e '{path}' && echo present || echo absent")]
    else:
        raise PlanError("os must be windows, linux or macos")
    return {"title": "Canary file", "params": {"path": path, "os": os_name, "marker": marker},
            "deploy": deploy, "monitor": monitor, "verify": verify, "retire": retire, "retire_verify": retire_verify,
            "safety": ["The file holds only a marker string; never real or realistic credentials.",
                       "Place it on an internal share or host in scope; public and repository paths are refused."]}


def plan_canary_db_row(token_id: str, params: Mapping[str, Any], expires: str) -> Dict[str, Any]:
    table = _need(params, "table", _IDENT_RE, "table")
    column = _need(params, "column", _IDENT_RE, "column")
    marker = f"axo-{token_id.lower()}@canary.invalid"
    deploy = [_step("sql", "Insert ONE canary row (review the table's constraints first; run in the change window)",
                    f"INSERT INTO {table} ({column}) VALUES ('{marker}');")]
    monitor = [_step("manual", "DAM / audit rule", f"Alert when any query result or statement references '{marker}' (pgaudit / SQL Audit / DAM)."),
               _step("manual", "Egress / DLP", f"Alert when '{marker}' appears in outbound traffic, email or paste sites.")]
    verify = [_step("sql", "Expect 1", f"SELECT COUNT(*) FROM {table} WHERE {column} = '{marker}';")]
    retire = [_step("sql", "Delete the canary row", f"DELETE FROM {table} WHERE {column} = '{marker}';")]
    retire_verify = [_step("sql", "Expect 0", f"SELECT COUNT(*) FROM {table} WHERE {column} = '{marker}';")]
    return {"title": "Canary database row", "params": {"table": table, "column": column, "marker": marker},
            "deploy": deploy, "monitor": monitor, "verify": verify, "retire": retire, "retire_verify": retire_verify,
            "safety": ["The '.invalid' TLD guarantees the marker can never be a real address.",
                       "Never place canary rows in regulated production tables without the data owner's approval."]}


def plan_decoy_url(token_id: str, params: Mapping[str, Any], expires: str) -> Dict[str, Any]:
    base = str(params.get("base_url", "") or "").strip()
    parsed = urlparse(base)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise PlanError("base_url must be an http(s) URL on the organisation's own application")
    param = _need(params, "param", _PARAM_RE, "canary query parameter name")
    value = _need(params, "value", _TOKEN_RE, "canary token value")
    path = str(params.get("path", "/") or "/")
    if not re.fullmatch(r"/[A-Za-z0-9/_.-]{0,120}", path):
        raise PlanError("path must be a simple URL path")
    url = f"{parsed.scheme}://{parsed.netloc}{path}?{param}={value}"
    deploy = [_step("manual", "Publish nothing: the decoy URL only needs a WAF/web-log rule. Optionally reference it from an internal-only robots/admin page.",
                    f"Decoy URL: {url}")]
    monitor = [_step("manual", "WAF / reverse-proxy / web-log alert on the per-engagement token", f'request_uri contains "{param}={value}"'),
               _step("kql", "Sentinel (Azure WAF example)", f'AzureDiagnostics | where requestUri_s contains "{value}"')]
    verify = [_step("manual", "Request the URL once from an approved host and record the SIEM alert with -SiemAlertId (or -SiemNoAlert).",
                    f"curl -s -o /dev/null -w '%{{http_code}}' '{url}'")]
    retire = [_step("manual", "Remove the WAF/web-log rule and any internal references to the URL.", url)]
    retire_verify = [_step("manual", "Confirm the rule no longer exists in the WAF policy export.", f"grep -c '{value}' waf-policy-export.json  # expect 0")]
    return {"title": "Decoy URL (per-engagement token)", "params": {"base_url": base, "param": param, "path": path, "url": url},
            "deploy": deploy, "monitor": monitor, "verify": verify, "retire": retire, "retire_verify": retire_verify,
            "safety": ["The token is random per engagement (it replaces the fixed 'purple_team_canary' literal), so a public release cannot reveal it."]}


GENERATORS: Dict[str, Callable[[str, Mapping[str, Any], str], Dict[str, Any]]] = {
    "canary_cloud_key": plan_canary_cloud_key,
    "honey_spn": plan_honey_spn,
    "decoy_tier0_account": plan_decoy_tier0_account,
    "canary_file": plan_canary_file,
    "canary_db_row": plan_canary_db_row,
    "decoy_url": plan_decoy_url,
}


def generate_plan(token_type: str, token_id: str, params: Mapping[str, Any], expires: str) -> Dict[str, Any]:
    if token_type not in GENERATORS:
        raise PlanError(f"unknown honeytoken type '{token_type}'; expected one of {', '.join(TOKEN_TYPES)}")
    if not _DATE_RE.match(expires):
        raise PlanError("expires must be YYYY-MM-DD")
    plan = GENERATORS[token_type](token_id, params, expires)
    plan["type"] = token_type
    plan["counter_ids"] = list(COUNTER_IDS.get(token_type, []))
    return plan


def render_markdown(entry: Mapping[str, Any], plan: Mapping[str, Any]) -> str:
    """Human-readable plan document (review before running anything)."""
    lines = [
        f"# Honeytoken plan {entry['id']}: {plan['title']}",
        "",
        "> Tier 3. Review every command before running it. Nothing in this file has been executed by Axoltek.",
        "",
        f"- Type: `{plan['type']}`",
        f"- Owner: {entry.get('owner')}  |  Approver: {entry.get('approver')}",
        f"- Created: {entry.get('created')}  |  **Expires: {entry.get('expires')}** (retire before this date)",
        f"- Alert route: {entry.get('alert_route')}",
        f"- Location: {entry.get('location') or 'n/a'}",
        "",
        "## Safety",
        "",
    ]
    lines += [f"- {s}" for s in plan.get("safety", [])]
    for section, title in (("deploy", "Deploy"), ("monitor", "Monitor"), ("verify", "Verify (post-deploy)"),
                           ("retire", "Retire"), ("retire_verify", "Verify retirement")):
        lines += ["", f"## {title}", ""]
        for i, st in enumerate(plan.get(section, []), 1):
            lines += [f"{i}. {st['purpose']}", "", f"```{st['shell']}", st["command"], "```", ""]
    return "\n".join(lines).rstrip() + "\n"
