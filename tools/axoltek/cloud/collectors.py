# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Read-only cloud control-plane posture collectors (AWS + Azure).

Instead of IP-scanning cloud ranges (slow, and wrong for ephemeral/NAT'd cloud IPs),
these collectors query the provider control plane through the provider CLI using the
credentials the operator supplies for this run only. Each collector runs a fixed set of
read-only commands and hands the parsed JSON to normalize.py, which maps it into the
report engine's existing finding + asset/egress schemas.

Safety invariants (mirror cloud_posture.py and the cloud-posture-review skill):
  * READ-ONLY. Only get/list/describe/show/query verbs are ever run; a hard allowlist
    (`_READ_VERBS`) rejects any command whose verb is not read-only, so a future edit
    can't smuggle a mutating call through. No create/set/delete/put/update.
  * EPHEMERAL CREDENTIALS from provider-standard env vars; never written to disk, never
    logged, never placed on a command line (the CLIs read them from the environment).
  * DEGRADE SAFELY. A missing CLI, an auth failure, or an unparseable response yields an
    empty result for that signal, never a crash and never partial/fabricated data.
  * The executor is injectable so the whole pipeline is unit-tested with provider-native
    sample payloads and no live cloud.
"""
from __future__ import annotations

import json
import subprocess
from typing import Any, Callable, Dict, List

from axoltek.cloud import controlplane as cpl
from axoltek.cloud import normalize as nz

# Read-only verb allowlist. The second token of every command we run must be in here
# (aws <service> <verb> ...) or be the az read verb. Defense-in-depth against a mutating
# command ever being added.
_READ_VERBS = {
    "get", "list", "describe", "show", "search", "query", "lookup", "select",
    "get-findings", "list-findings", "describe-compliance-by-config-rule",
    "describe-instances", "describe-security-groups", "get-account-summary",
    "get-caller-identity", "get-account-authorization-details", "get-credential-report",
    "describe-trails", "get-event-selectors",
}

# Executor signature: (command: List[str]) -> parsed JSON (any) OR {"error": str}.
Executor = Callable[[List[str]], Any]


def _assert_read_only(cmd: List[str]) -> None:
    """Raise if a command is not a read-only query. Checked before every execution."""
    if not cmd:
        raise ValueError("empty command")
    tool = cmd[0]
    joined = " ".join(cmd).lower()
    # Any obviously mutating verb anywhere in the command is refused outright.
    for bad in (" create", " delete", " put", " update", " set ", " remove",
                " modify", " attach", " detach", " run-instances", " terminate",
                " authorize", " revoke", " enable", " disable", " start", " stop"):
        if bad in " " + joined:
            raise ValueError(f"refusing non-read-only command: {joined[:80]}")
    if tool == "aws":
        # aws <service> <verb> ...
        verb = cmd[2] if len(cmd) > 2 else ""
        root = verb.split("-")[0]
        if verb not in _READ_VERBS and root not in _READ_VERBS:
            raise ValueError(f"refusing non-read aws verb: {verb}")
    elif tool == "az":
        # az <group...> <verb>; require a read verb token present
        if not any(v in cmd for v in ("show", "list", "query")):
            raise ValueError(f"refusing non-read az command: {joined[:80]}")


def _default_executor(timeout: float = 90.0) -> Executor:
    """Run a provider CLI command and return parsed JSON, or {"error": ...}. Credentials
    come from the environment the CLI inherits; they are never placed on the command line
    and stdout is only JSON-parsed (never logged)."""
    def run(cmd: List[str]) -> Any:
        try:
            _assert_read_only(cmd)
        except ValueError as e:
            return {"error": str(e)}
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
        except FileNotFoundError:
            return {"error": f"{cmd[0]} CLI not installed"}
        except subprocess.TimeoutExpired:
            return {"error": "timeout"}
        except Exception as e:  # pragma: no cover - defensive
            return {"error": f"execution failed: {type(e).__name__}"}
        if proc.returncode != 0:
            # stderr may name the resource but never the secret; trim hard anyway.
            return {"error": (proc.stderr or "command failed").strip()[:160]}
        try:
            return json.loads(proc.stdout or "null")
        except Exception:
            return {"error": "unparseable CLI output"}
    return run


def _ok(res: Any) -> bool:
    return not (isinstance(res, dict) and res.get("error"))


# ---- AWS commands -----------------------------------------------------------
_AWS_CMDS = {
    "account": ["aws", "sts", "get-caller-identity", "--output", "json"],
    "securityhub": ["aws", "securityhub", "get-findings", "--max-items", "200",
                    "--filters",
                    '{"RecordState":[{"Value":"ACTIVE","Comparison":"EQUALS"}]}',
                    "--output", "json"],
    "inspector": ["aws", "inspector2", "list-findings", "--max-results", "100",
                  "--filter-criteria",
                  '{"findingStatus":[{"comparison":"EQUALS","value":"ACTIVE"}]}',
                  "--output", "json"],
    "config": ["aws", "configservice", "describe-compliance-by-config-rule",
               "--compliance-types", "NON_COMPLIANT", "--output", "json"],
    "ec2_instances": ["aws", "ec2", "describe-instances", "--output", "json"],
    "security_groups": ["aws", "ec2", "describe-security-groups", "--output", "json"],
    # S-1 control-plane exposure (read-only IAM reads)
    "iam_auth_details": ["aws", "iam", "get-account-authorization-details", "--filter",
                         "LocalManagedPolicy", "User", "Role", "Group", "--output", "json"],
    # Reads the most recent credential report only; it is never generated by this tool
    # (generate-credential-report is a write and is refused by _assert_read_only).
    "credential_report": ["aws", "iam", "get-credential-report", "--output", "json"],
    # D-0 telemetry prerequisites
    "cloudtrail_trails": ["aws", "cloudtrail", "describe-trails", "--output", "json"],
}
_MAX_TRAILS = 10

# ---- Azure commands ---------------------------------------------------------
_RG_INVENTORY_Q = ("Resources | project id, name, type, location, properties "
                   "| limit 500")
_RG_NSG_Q = ("Resources | where type =~ 'microsoft.network/networksecuritygroups' "
             "| project id, name, type, location, properties | limit 200")
_RG_WEBAPP_Q = ("Resources | where type =~ 'microsoft.web/sites' "
                "| project id, name, type, kind, location, properties | limit 200")
_RG_STORAGE_Q = ("Resources | where type =~ 'microsoft.storage/storageaccounts' "
                 "| project id, name, type, location, properties | limit 500")
_AZ_CMDS = {
    "account": ["az", "account", "show", "--output", "json"],
    "defender": ["az", "security", "assessment", "list", "--output", "json"],
    "resourcegraph": ["az", "graph", "query", "-q", _RG_INVENTORY_Q,
                      "--first", "500", "--output", "json"],
    "nsg": ["az", "graph", "query", "-q", _RG_NSG_Q, "--first", "200", "--output", "json"],
    # S-1 control-plane exposure
    "webapps": ["az", "graph", "query", "-q", _RG_WEBAPP_Q, "--first", "200", "--output", "json"],
    "storage": ["az", "graph", "query", "-q", _RG_STORAGE_Q, "--first", "500", "--output", "json"],
    # D-0 telemetry prerequisites
    "activity_diag": ["az", "monitor", "diagnostic-settings", "subscription", "list", "--output", "json"],
}
_MAX_WEBAPPS = 40


def collect_aws(executor: Executor | None = None, *, synthetic: bool = False,
                key_age_days: int = cpl.DEFAULT_KEY_AGE_DAYS) -> Dict[str, Any]:
    """Run the AWS read-only control-plane sweep and normalize it.

    Returns {"findings": [...], "assets": [...], "errors": {signal: msg}, "account": masked,
    "telemetry": [D-0 checks]}.
    """
    ex = executor or _default_executor()
    errors: Dict[str, str] = {}

    def fetch(key: str) -> Any:
        res = ex(_AWS_CMDS[key])
        if not _ok(res):
            errors[key] = (res or {}).get("error", "unknown") if isinstance(res, dict) else "unknown"
            return None
        return res

    acct_raw = fetch("account")
    account = (acct_raw or {}).get("Account", "") if isinstance(acct_raw, dict) else ""

    findings: List[Dict[str, Any]] = []
    sh = fetch("securityhub")
    if sh is not None:
        findings += nz.normalize_securityhub(sh, synthetic=synthetic)
    ins = fetch("inspector")
    if ins is not None:
        findings += nz.normalize_inspector(ins, synthetic=synthetic)
    cfg = fetch("config")
    if cfg is not None:
        findings += nz.normalize_config(cfg, synthetic=synthetic)
    sg = fetch("security_groups")
    if sg is not None:
        findings += nz.normalize_security_groups(sg, synthetic=synthetic)

    # S-1 control-plane exposure: iam:PassRole scope + static access-key age.
    iam = fetch("iam_auth_details")
    if iam is not None:
        findings += cpl.normalize_passrole(iam, synthetic=synthetic)
    cred = fetch("credential_report")
    if cred is not None:
        findings += cpl.normalize_access_key_age(cred, max_age_days=key_age_days, synthetic=synthetic)

    assets: List[Dict[str, Any]] = []
    ec2 = fetch("ec2_instances")
    if ec2 is not None:
        assets += nz.normalize_ec2_assets(ec2, account=account, synthetic=synthetic)

    # D-0 telemetry prerequisites: CloudTrail multi-region + data events.
    trails = fetch("cloudtrail_trails")
    selectors: Dict[str, Any] = {}
    if trails is not None:
        tl = trails.get("trailList") if isinstance(trails, dict) else trails
        for t in [t for t in (tl or []) if isinstance(t, dict)][:_MAX_TRAILS]:
            arn = str(t.get("TrailARN") or t.get("Name") or "")
            if not arn:
                continue
            res = ex(["aws", "cloudtrail", "get-event-selectors", "--trail-name", arn, "--output", "json"])
            selectors[str(t.get("Name") or arn)] = res if _ok(res) else None
    telemetry = cpl.cloudtrail_checks(trails, selectors)

    return {"findings": findings, "assets": assets, "errors": errors,
            "account": nz.mask_account(account), "telemetry": telemetry}


def collect_azure(executor: Executor | None = None, *, synthetic: bool = False) -> Dict[str, Any]:
    """Run the Azure read-only control-plane sweep and normalize it.

    Returns {"findings": [...], "assets": [...], "errors": {signal: msg}, "account": masked,
    "telemetry": [D-0 checks]}.
    """
    ex = executor or _default_executor()
    errors: Dict[str, str] = {}

    def fetch(key: str) -> Any:
        res = ex(_AZ_CMDS[key])
        if not _ok(res):
            errors[key] = (res or {}).get("error", "unknown") if isinstance(res, dict) else "unknown"
            return None
        return res

    acct_raw = fetch("account")
    subscription = (acct_raw or {}).get("id", "") if isinstance(acct_raw, dict) else ""

    findings: List[Dict[str, Any]] = []
    dfc = fetch("defender")
    if dfc is not None:
        findings += nz.normalize_defender(dfc, synthetic=synthetic)
    nsg = fetch("nsg")
    if nsg is not None:
        findings += nz.normalize_nsg_exposure(nsg, synthetic=synthetic)

    # S-1 control-plane exposure: storage Shared Key + App Service basic publishing auth.
    stg = fetch("storage")
    if stg is not None:
        findings += cpl.normalize_storage_shared_key(stg, synthetic=synthetic)
    apps = fetch("webapps")
    if apps is not None:
        rows = apps.get("data") if isinstance(apps, dict) else apps
        sites = []
        for row in [r for r in (rows or []) if isinstance(r, dict)][:_MAX_WEBAPPS]:
            rid = str(row.get("id") or "")
            if not rid.startswith("/subscriptions/"):
                continue
            entry: Dict[str, Any] = {"site": row}
            for kind in ("scm", "ftp"):
                res = ex(["az", "resource", "show", "--ids",
                          f"{rid}/basicPublishingCredentialsPolicies/{kind}",
                          "--api-version", "2023-01-01", "--output", "json"])
                entry[kind] = res if _ok(res) and isinstance(res, dict) else None
            sites.append(entry)
        findings += cpl.normalize_basic_publishing(sites, synthetic=synthetic)

    assets: List[Dict[str, Any]] = []
    rg = fetch("resourcegraph")
    if rg is not None:
        assets += nz.normalize_resourcegraph_assets(rg, subscription=subscription, synthetic=synthetic)

    # D-0 telemetry prerequisites: subscription Activity Log export (Entra is not readable here).
    act = fetch("activity_diag")
    telemetry = cpl.azure_diag_checks(act)

    return {"findings": findings, "assets": assets, "errors": errors,
            "account": nz.mask_account(subscription), "telemetry": telemetry}


# provider key (as used in scope.json credentialedScope.cloudTenants) -> collector
COLLECTORS: Dict[str, Callable[..., Dict[str, Any]]] = {
    "aws": collect_aws,
    "azure": collect_azure,
    "entra": collect_azure,  # Entra/Azure share the az CLI + reader roles
}
