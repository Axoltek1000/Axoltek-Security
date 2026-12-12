# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Fixed action -> command map for the decoy carve-out (MUST rules 22-23).

* Every action id is a key in ``ACTIONS``; unknown ids raise ``ExecutorError``.
* Every parameter is validated against a strict pattern (IPs via ``ipaddress``); nothing from an
  alert body is interpolated without validation, and validated values are the only variables.
* Commands are argv lists run with ``shell=False``; HTTP adapters build a fixed URL from config.
* ``Executor`` is DRY-RUN by default. Live execution needs ``alerting.json execution.live: true``
  AND the caller asking for it; a dry run records exactly what would have run.
* Secrets (Graph token, OPNsense key/secret, webhook URL) come from the environment at call time
  and are never placed in a returned plan, log or notification.

This executor is used ONLY for the decoy carve-out (disable the decoy, time-boxed IP block). Real
assets are never contained here: their packages go through ``response/containment.py`` and a human.
"""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from axoltek.alerting import netguard

Runner = Callable[[List[str]], Tuple[int, str]]
Http = Callable[[str, str, Mapping[str, str], Optional[bytes]], Tuple[int, str]]

_SAM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,19}$")
_ENTRA_USER = re.compile(r"^(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|"
                         r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,})$")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_AWS_USER = re.compile(r"^[A-Za-z0-9+=,.@_-]{1,64}$")
_AWS_KEY = re.compile(r"^(?:AKIA|ASIA)[A-Z0-9]{16}$")
_BLOCK_ID = re.compile(r"^AXO-AB-[0-9A-F]{8}$")
_ALIAS = re.compile(r"^[A-Za-z0-9_]{1,31}$")
_HTTPS = re.compile(r"^https://[A-Za-z0-9.-]{1,253}(?::\d{1,5})?(?:/[A-Za-z0-9._~/-]*)?$")
_ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
PS = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command"]
GRAPH = "https://graph.microsoft.com/v1.0"


class ExecutorError(ValueError):
    """Unknown action or invalid parameter (refused, nothing runs)."""


def _need(params: Mapping[str, Any], name: str, rx: re.Pattern) -> str:
    v = params.get(name)
    if v is None or not rx.fullmatch(str(v)):
        raise ExecutorError(f"parameter '{name}' is missing or invalid")
    return str(v)


def _ip(params: Mapping[str, Any]) -> str:
    ip = netguard.parse_ip(params.get("ip"))
    if ip is None or not ip.is_global:
        raise ExecutorError("parameter 'ip' must be a valid public address")
    return str(ip)


def _only(params: Mapping[str, Any], allowed: Tuple[str, ...]) -> None:
    extra = set(params) - set(allowed)
    if extra:
        raise ExecutorError(f"unexpected parameter(s): {', '.join(sorted(extra))}")


# ---------------------------------------------------------------------------
# Plan builders: (params, cfg) -> list of steps. A step is {"kind": "argv", "argv": [...]} or
# {"kind": "http", "method", "url_ref", "path", "auth", "body"} (URL/secret resolved only at run time).
# ---------------------------------------------------------------------------

def _ad_disable(p, cfg):
    _only(p, ("sam",))
    sam = _need(p, "sam", _SAM)
    return [{"kind": "argv", "argv": PS + [f"Import-Module ActiveDirectory; Disable-ADAccount -Identity '{sam}'"]}]


def _ad_check(p, cfg):
    _only(p, ("sam",))
    sam = _need(p, "sam", _SAM)
    return [{"kind": "argv", "expect": "False",
             "argv": PS + [f"Import-Module ActiveDirectory; (Get-ADUser -Identity '{sam}').Enabled"]}]


def _entra_user(p, cfg, check=False):
    _only(p, ("user",))
    user = _need(p, "user", _ENTRA_USER)
    if check:
        return [{"kind": "http", "method": "GET", "base": GRAPH, "path": f"/users/{user}?$select=accountEnabled",
                 "auth": "graph", "expect_json": {"accountEnabled": False}}]
    return [{"kind": "http", "method": "PATCH", "base": GRAPH, "path": f"/users/{user}", "auth": "graph",
             "body": {"accountEnabled": False}}]


def _entra_sp(p, cfg, check=False):
    _only(p, ("object_id",))
    oid = _need(p, "object_id", _UUID)
    if check:
        return [{"kind": "http", "method": "GET", "base": GRAPH, "path": f"/servicePrincipals/{oid}?$select=accountEnabled",
                 "auth": "graph", "expect_json": {"accountEnabled": False}}]
    return [{"kind": "http", "method": "PATCH", "base": GRAPH, "path": f"/servicePrincipals/{oid}", "auth": "graph",
             "body": {"accountEnabled": False}}]


def _aws_key(p, cfg, check=False):
    _only(p, ("user_name", "access_key_id"))
    u = _need(p, "user_name", _AWS_USER)
    k = _need(p, "access_key_id", _AWS_KEY)
    if check:
        return [{"kind": "argv", "expect_aws_inactive": k,
                 "argv": ["aws", "iam", "list-access-keys", "--user-name", u, "--output", "json"]}]
    return [{"kind": "argv", "argv": ["aws", "iam", "update-access-key", "--user-name", u,
                                      "--access-key-id", k, "--status", "Inactive"]}]


def _winfw_block(p, cfg):
    _only(p, ("ip", "block_id", "expires_at"))
    ip = _ip(p)
    bid = _need(p, "block_id", _BLOCK_ID)
    steps = []
    for direction, suffix in (("Inbound", "in"), ("Outbound", "out")):
        steps.append({"kind": "argv", "argv": PS + [
            f"New-NetFirewallRule -DisplayName '{bid}-{suffix}' -Group 'Axoltek-AutoBlock' -Direction {direction} "
            f"-Action Block -RemoteAddress '{ip}' -Profile Any | Out-Null"]})
    return steps


def _winfw_unblock(p, cfg):
    _only(p, ("ip", "block_id"))
    bid = _need(p, "block_id", _BLOCK_ID)
    if p.get("ip") is not None:
        _ip(p)
    return [{"kind": "argv", "argv": PS + [
        # Idempotent: removes whichever of the two rules still exist and exits 0 when none do (a bare
        # Remove-NetFirewallRule exits 1 for missing names). Verification is the block_present read-back.
        f"Get-NetFirewallRule -DisplayName '{bid}-in','{bid}-out' -ErrorAction SilentlyContinue | "
        "Remove-NetFirewallRule -ErrorAction SilentlyContinue; exit 0"]}]


def _winfw_present(p, cfg):
    _only(p, ("ip", "block_id"))
    bid = _need(p, "block_id", _BLOCK_ID)
    if p.get("ip") is not None:
        _ip(p)
    return [{"kind": "argv", "presence": True, "argv": PS + [
        f"$r=@(Get-NetFirewallRule -DisplayName '{bid}-in','{bid}-out' -ErrorAction SilentlyContinue); "
        "if ($r.Count -gt 0) {'PRESENT'} else {'ABSENT'}"]}]


def _opn_cfg(cfg):
    o = ((cfg.get("adapters") or {}).get("opnsense") or {})
    base = str(o.get("baseUrl") or "").rstrip("/")
    alias = str(o.get("alias") or "axoltek_autoblock")
    if not _HTTPS.fullmatch(base):
        raise ExecutorError("adapters.opnsense.baseUrl must be an https URL")
    if not _ALIAS.fullmatch(alias):
        raise ExecutorError("adapters.opnsense.alias is invalid")
    return base, alias


def _opn(op):
    def build(p, cfg):
        _only(p, ("ip", "block_id", "expires_at"))
        ip = _ip(p)
        if p.get("block_id") is not None:
            _need(p, "block_id", _BLOCK_ID)
        base, alias = _opn_cfg(cfg)
        if op == "present":
            return [{"kind": "http", "method": "GET", "base": base, "path": f"/api/firewall/alias_util/list/{alias}",
                     "auth": "opnsense", "presence_ip": ip}]
        return [{"kind": "http", "method": "POST", "base": base, "path": f"/api/firewall/alias_util/{op}/{alias}",
                 "auth": "opnsense", "body": {"address": ip}}]
    return build


def _hook(op):
    def build(p, cfg):
        _only(p, ("ip", "block_id", "expires_at"))
        ip = _ip(p)
        bid = _need(p, "block_id", _BLOCK_ID)
        body = {"action": op, "ip": ip, "block_id": bid}
        if op == "block":
            body["expires_at"] = _need(p, "expires_at", _ISO)
        step = {"kind": "http", "method": "POST", "base": "webhook", "path": "", "auth": "webhook", "body": body}
        if op == "status":
            step["presence_json"] = "blocked"
        return [step]
    return build


ACTIONS: Dict[str, Callable[[Mapping[str, Any], Mapping[str, Any]], List[Dict[str, Any]]]] = {
    "ad.disable_account": _ad_disable,
    "ad.check_disabled": _ad_check,
    "entra.disable_user": lambda p, c: _entra_user(p, c),
    "entra.check_user_disabled": lambda p, c: _entra_user(p, c, check=True),
    "entra.disable_service_principal": lambda p, c: _entra_sp(p, c),
    "entra.check_service_principal_disabled": lambda p, c: _entra_sp(p, c, check=True),
    "aws.deactivate_access_key": lambda p, c: _aws_key(p, c),
    "aws.check_access_key_inactive": lambda p, c: _aws_key(p, c, check=True),
    "windows_firewall.block_ip": _winfw_block,
    "windows_firewall.unblock_ip": _winfw_unblock,
    "windows_firewall.block_present": _winfw_present,
    "opnsense.block_ip": _opn("add"),
    "opnsense.unblock_ip": _opn("delete"),
    "opnsense.block_present": _opn("present"),
    "webhook.block_ip": _hook("block"),
    "webhook.unblock_ip": _hook("unblock"),
    "webhook.block_present": _hook("status"),
}


def build_plan(action: str, params: Mapping[str, Any], cfg: Mapping[str, Any]) -> List[Dict[str, Any]]:
    if action not in ACTIONS:
        raise ExecutorError(f"unknown action '{action}' (refused)")
    if not isinstance(params, Mapping):
        raise ExecutorError("params must be an object")
    return ACTIONS[action](params, cfg)


def _public_plan(steps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """A loggable copy of the plan: argv / method + path; no URL secrets, no auth material."""
    out = []
    for s in steps:
        if s["kind"] == "argv":
            out.append({"kind": "argv", "argv": list(s["argv"])})
        else:
            base = s["base"] if s["base"].startswith("https://graph.microsoft.com") else f"<{s['auth']}-endpoint>"
            out.append({"kind": "http", "method": s["method"], "url": base + s["path"], "body": s.get("body")})
    return out


def _default_runner(argv: List[str]) -> Tuple[int, str]:
    proc = subprocess.run(argv, shell=False, capture_output=True, text=True, errors="replace", timeout=60)  # noqa: S603 - fixed argv
    return proc.returncode, (proc.stdout or "")[-4000:]


def _default_http(method: str, url: str, headers: Mapping[str, str], body: Optional[bytes]) -> Tuple[int, str]:
    import urllib.error
    import urllib.request

    req = urllib.request.Request(url, data=body, method=method, headers=dict(headers))
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310 - fixed https endpoints
            return resp.status, resp.read(65536).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, ""
    except OSError:
        return 0, ""


class Executor:
    def __init__(self, cfg: Mapping[str, Any], *, live: Optional[bool] = None, runner: Optional[Runner] = None,
                 http: Optional[Http] = None, env: Optional[Mapping[str, str]] = None):
        self.cfg = cfg
        engagement_live = (cfg.get("execution") or {}).get("live") is True
        # Live only if the engagement flag is set; a caller may force dry-run but never force live.
        self.live = engagement_live and (live is None or live is True)
        self.runner = runner or _default_runner
        self.http = http or _default_http
        self.env = env if env is not None else os.environ

    def _resolve(self, step: Mapping[str, Any]) -> Tuple[str, Dict[str, str]]:
        headers = {"Content-Type": "application/json", "User-Agent": "axoltek-alerting/1"}
        auth = step.get("auth")
        url = step["base"] + step["path"]
        adapters = self.cfg.get("adapters") or {}
        if auth == "graph":
            env_name = str((adapters.get("entra") or {}).get("tokenEnv") or "AXOLTEK_GRAPH_TOKEN")
            tok = str(self.env.get(env_name, "") or "")
            if not tok:
                raise ExecutorError(f"Graph token environment variable {env_name} is not set")
            headers["Authorization"] = "Bearer " + tok
        elif auth == "opnsense":
            o = adapters.get("opnsense") or {}
            k = str(self.env.get(str(o.get("keyEnv") or "AXOLTEK_OPNSENSE_KEY"), "") or "")
            s = str(self.env.get(str(o.get("secretEnv") or "AXOLTEK_OPNSENSE_SECRET"), "") or "")
            if not k or not s:
                raise ExecutorError("OPNsense API key/secret environment variables are not set")
            headers["Authorization"] = "Basic " + base64.b64encode(f"{k}:{s}".encode()).decode()
        elif auth == "webhook":
            w = adapters.get("webhook") or {}
            u = str(self.env.get(str(w.get("urlEnv")), "") if w.get("urlEnv") else w.get("url") or "")
            if not _HTTPS.fullmatch(u):
                raise ExecutorError("adapters.webhook URL must be https")
            url = u
            tok_env = w.get("tokenEnv")
            if tok_env and self.env.get(str(tok_env)):
                headers["Authorization"] = "Bearer " + str(self.env.get(str(tok_env)))
        return url, headers

    def run(self, action: str, params: Mapping[str, Any]) -> Dict[str, Any]:
        """Run (or dry-run) one action. Never raises for adapter failures; raises ExecutorError on refusal."""
        steps = build_plan(action, params, self.cfg)
        result: Dict[str, Any] = {"action": action, "dry_run": not self.live, "plan": _public_plan(steps),
                                  "ok": True, "outputs": []}
        if not self.live:
            result["note"] = "dry-run: nothing was executed (set execution.live in alerting.json to act)"
            if any(s.get("presence") or s.get("presence_ip") or s.get("presence_json") for s in steps):
                result["present"] = False
            return result
        present = None
        for s in steps:
            if s["kind"] == "argv":
                try:
                    rc, out = self.runner(list(s["argv"]))
                except (OSError, subprocess.SubprocessError):
                    rc, out = -1, ""
                result["outputs"].append({"rc": rc})
                if rc != 0:
                    result["ok"] = False
                if s.get("presence"):
                    present = "ABSENT" not in out
                if s.get("expect") is not None and str(out).strip() != s["expect"]:
                    result["ok"] = False
                if s.get("expect_aws_inactive"):
                    result["ok"] = result["ok"] and _aws_inactive(out, s["expect_aws_inactive"])
            else:
                try:
                    url, headers = self._resolve(s)
                except ExecutorError as exc:
                    result["ok"] = False
                    result["outputs"].append({"error": str(exc)})
                    continue
                body = json.dumps(s["body"]).encode() if s.get("body") is not None else None
                status, text = self.http(s["method"], url, headers, body)
                result["outputs"].append({"status": status})
                if not 200 <= int(status or 0) < 300:
                    result["ok"] = False
                    continue
                data = _json(text)
                if s.get("expect_json"):
                    result["ok"] = result["ok"] and all(data.get(k) == v for k, v in s["expect_json"].items())
                if s.get("presence_ip"):
                    present = bool(re.search('"' + re.escape(s["presence_ip"]) + r'(?:/(?:32|128))?"', json.dumps(data)))
                if s.get("presence_json"):
                    present = data.get(s["presence_json"]) is not False
        if present is not None:
            result["present"] = present
        return result


def _json(text: str) -> Dict[str, Any]:
    try:
        d = json.loads(text or "{}")
        return d if isinstance(d, dict) else {"rows": d}
    except ValueError:
        return {}


def _aws_inactive(out: str, key: str) -> bool:
    data = _json(out)
    for k in data.get("AccessKeyMetadata") or []:
        if k.get("AccessKeyId") == key:
            return k.get("Status") == "Inactive"
    return False


# =====================================================================================================================
# Wave C (docs/dev/MILESTONE2-WAVE-C-CONTRACT.md 3.5): live containment verbs for real assets.
#
# Everything above (ACTIONS, build_plan, Executor) is the decoy carve-out and stays unchanged. The names below are
# used only by axoltek.swarm.live_executor: every verb is Tier 3, needs two named people on two enrolled devices and
# runs only inside an active war-room seal. Nothing here reads an environment variable: secrets come only from the
# vault (axoltek.alerting.vault_bridge) at the moment one request is signed, and dry run (live=False) never touches
# the transport, the runner or the vault.
# =====================================================================================================================

import hashlib as _hashlib  # noqa: E402
import ipaddress as _ipaddress  # noqa: E402
from dataclasses import dataclass as _dataclass  # noqa: E402
from dataclasses import field as _field  # noqa: E402
from datetime import datetime as _datetime  # noqa: E402
from datetime import timedelta as _timedelta  # noqa: E402
from datetime import timezone as _timezone  # noqa: E402
from types import MappingProxyType as _MappingProxyType  # noqa: E402

TTL_MIN_MIN, TTL_MAX_MIN = 15, 1440
REVIEW_MIN, REVIEW_MAX = 15, 4320
REVIEW_DEFAULT = 240
WATCH_KINDS = ("account_reenabled", "new_mfa_method", "new_inbox_rule", "key_reactivated", "sp_reenabled",
               "grant_recreated", "block_missing", "isolation_lifted")
PARAM_KINDS = ("sam", "upn_or_oid", "uuid", "aws_user", "aws_key", "aws_account", "public_ip", "internal_ip", "ttl",
               "minutes", "rule_ids", "method_ids", "grant_id", "machine_id", "isolation_type", "iso_ts", "vpn_user",
               "target_kind", "webhook_target", "block_id", "snapshot_ref")
STEP_STATUSES = ("ok", "failed", "dry_run", "refused")


class ParamError(ExecutorError):
    """A refused verb or parameter. ``code`` is ``unknown_verb``, ``bad_params`` or ``ttl_required`` (the suffix of
    the ``swarm.live.refuse.*`` message key). The message names the parameter, never its value."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@_dataclass(frozen=True)
class ParamSpec:
    name: str
    kind: str
    required: bool = True


@_dataclass(frozen=True)
class VerbSpec:
    verb_id: str
    connector_kind: str
    tier: int
    reversible: str
    rollback_verb: Optional[str]
    permission: str
    params: Tuple[ParamSpec, ...]
    requires_ttl: bool
    needs_snapshot: bool
    verify: str
    watch: Tuple[str, ...]
    label_key: str
    review: bool = False


def _verb_suffix(verb_id: str) -> str:
    return verb_id.replace(".", "_")


def verb_key(verb_id: str, part: str) -> str:
    """``swarm.verb.<suffix>.<part>`` (part: label | impact | undo)."""
    return f"swarm.verb.{_verb_suffix(verb_id)}.{part}"


def _v(verb_id, kind, reversible, rollback, permission, params, *, ttl=False, snap=False, verify, watch=(),
       review=False):
    return VerbSpec(verb_id=verb_id, connector_kind=kind, tier=3, reversible=reversible, rollback_verb=rollback,
                    permission=permission, params=tuple(ParamSpec(*p) for p in params), requires_ttl=ttl,
                    needs_snapshot=snap, verify=verify, watch=tuple(watch), label_key=verb_key(verb_id, "label"),
                    review=review)


_U = ("user", "upn_or_oid")
_SNAP = ("snapshot_ref", "snapshot_ref")
_AWS = (("account_id", "aws_account"), ("user_name", "aws_user"), ("access_key_id", "aws_key"))
_BLOCK = (("ip", "public_ip"), ("ttl_minutes", "ttl"), ("block_id", "block_id"))
_UNBLOCK = (("ip", "public_ip"), ("block_id", "block_id"))

VERBS: Mapping[str, VerbSpec] = _MappingProxyType({s.verb_id: s for s in (
    _v("ad.disable_account", "ad", "yes", "ad.enable_account", "identity.disable", [("sam", "sam")],
       verify="ad.enabled_false", watch=("account_reenabled",), review=True),
    _v("ad.enable_account", "ad", "rollback", "ad.disable_account", "identity.disable", [("sam", "sam")],
       verify="ad.enabled_true"),
    _v("entra.disable_user", "graph", "yes", "entra.enable_user", "identity.disable", [_U],
       verify="graph.account_enabled_false", watch=("account_reenabled",), review=True),
    _v("entra.enable_user", "graph", "rollback", "entra.disable_user", "identity.disable", [_U],
       verify="graph.account_enabled_true"),
    _v("entra.revoke_sessions", "graph", "no", None, "identity.sessions", [_U], verify="graph.sessions_valid_from"),
    _v("entra.remove_mfa_methods", "graph", "partial", "entra.restore_mfa_methods", "identity.mfa",
       [_U, ("method_ids", "method_ids"), ("added_since", "iso_ts")], snap=True, verify="graph.methods_absent",
       watch=("new_mfa_method",), review=True),
    _v("entra.restore_mfa_methods", "graph", "rollback", None, "identity.mfa", [_U, _SNAP],
       verify="graph.methods_restored"),
    _v("exchange.delete_inbox_rule", "graph", "yes", "exchange.restore_inbox_rule", "mail.rules",
       [_U, ("rule_ids", "rule_ids")], snap=True, verify="graph.rules_absent", watch=("new_inbox_rule",),
       review=True),
    _v("exchange.restore_inbox_rule", "graph", "rollback", None, "mail.rules", [_U, _SNAP],
       verify="graph.rules_restored"),
    _v("entra.revoke_oauth_grant", "graph", "yes", "entra.restore_oauth_grant", "oauth.grants",
       [("grant_id", "grant_id")], snap=True, verify="graph.grant_absent", watch=("grant_recreated",), review=True),
    _v("entra.restore_oauth_grant", "graph", "rollback", None, "oauth.grants", [_SNAP],
       verify="graph.grant_restored"),
    _v("entra.disable_service_principal", "graph", "yes", "entra.enable_service_principal",
       "identity.service_principals", [("object_id", "uuid")], verify="graph.sp_enabled_false",
       watch=("sp_reenabled",), review=True),
    _v("entra.enable_service_principal", "graph", "rollback", "entra.disable_service_principal",
       "identity.service_principals", [("object_id", "uuid")], verify="graph.sp_enabled_true"),
    _v("aws.deactivate_access_key", "aws", "yes", "aws.activate_access_key", "cloud.keys", _AWS,
       verify="aws.key_inactive", watch=("key_reactivated",), review=True),
    _v("aws.activate_access_key", "aws", "rollback", "aws.deactivate_access_key", "cloud.keys", _AWS,
       verify="aws.key_active"),
    _v("windows_firewall.block_ip", "windows_firewall", "yes", "windows_firewall.unblock_ip", "network.block",
       _BLOCK, ttl=True, verify="winfw.rules_present", watch=("block_missing",)),
    _v("windows_firewall.unblock_ip", "windows_firewall", "rollback", None, "network.block", _UNBLOCK,
       verify="winfw.rules_absent"),
    _v("linux_firewall.block_ip", "linux_firewall", "yes", "linux_firewall.unblock_ip", "network.block", _BLOCK,
       ttl=True, verify="nft.element_present", watch=("block_missing",)),
    _v("linux_firewall.unblock_ip", "linux_firewall", "rollback", None, "network.block", _UNBLOCK,
       verify="nft.element_absent"),
    _v("opnsense.block_ip", "opnsense", "yes", "opnsense.unblock_ip", "network.block", _BLOCK, ttl=True,
       verify="opnsense.alias_contains", watch=("block_missing",)),
    _v("opnsense.unblock_ip", "opnsense", "rollback", None, "network.block", _UNBLOCK,
       verify="opnsense.alias_lacks"),
    _v("defender.isolate_machine", "defender", "yes", "defender.unisolate_machine", "endpoint.isolate",
       [("machine_id", "machine_id"), ("isolation_type", "isolation_type"), ("host_ip", "internal_ip")],
       verify="defender.action_succeeded", watch=("isolation_lifted",), review=True),
    _v("defender.unisolate_machine", "defender", "rollback", None, "endpoint.isolate",
       [("machine_id", "machine_id")], verify="defender.release_succeeded"),
    _v("network.isolate_host", "edge", "yes", "network.release_host", "endpoint.isolate",
       [("host_ip", "internal_ip"), ("ttl_minutes", "ttl"), ("block_id", "block_id")], ttl=True,
       verify="edge.present", watch=("block_missing",)),
    _v("network.release_host", "edge", "rollback", None, "endpoint.isolate",
       [("host_ip", "internal_ip"), ("block_id", "block_id")], verify="edge.absent"),
    _v("vpn.terminate_sessions", "vpn", "no", None, "vpn.sessions", [("vpn_user", "vpn_user")],
       verify="vpn.no_sessions"),
    _v("webhook.contain", "webhook", "yes", "webhook.rollback", "soar.webhook",
       [("target_kind", "target_kind"), ("target", "webhook_target"), ("ttl_minutes", "ttl", False)],
       verify="webhook.contained", review=True),
    _v("webhook.rollback", "webhook", "rollback", None, "soar.webhook",
       [("target_kind", "target_kind"), ("target", "webhook_target")], verify="webhook.released"),
)})

BUNDLES: Mapping[str, Tuple[str, ...]] = _MappingProxyType({
    "identity_kill_chain": ("entra.disable_user", "entra.revoke_sessions", "entra.remove_mfa_methods",
                            "exchange.delete_inbox_rule")})
#: Verbs whose target is a public address that must pass netguard.never_block_reasons.
BLOCK_VERBS = ("windows_firewall.block_ip", "linux_firewall.block_ip", "opnsense.block_ip")
#: Connector kinds that can be the scope's edge connector (network.isolate_host and "<edge>.block_ip").
EDGE_KINDS = ("opnsense", "linux_firewall")

# ------------------------------------------------------------------------------------------- validators ---
_RX_UPN = re.compile(r"^[A-Za-z0-9_+-](?:[A-Za-z0-9._+-]{0,62}[A-Za-z0-9_+-])?@"
                     r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")
_RX_UPN_CHARS = re.compile(r"^[A-Za-z0-9._+@-]{1,254}$")
_RX_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_RX_SAM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,19}$")
_RX_AWS_USER = re.compile(r"^[A-Za-z0-9+=,.@_-]{1,64}$")
_RX_AWS_KEY = re.compile(r"^(?:AKIA|ASIA)[A-Z0-9]{16}$")
_RX_AWS_ACCOUNT = re.compile(r"^[0-9]{12}$")
_RX_RULE = re.compile(r"^[A-Za-z0-9=_-]{1,256}$")
_RX_METHOD = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_RX_GRANT = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_RX_MACHINE = re.compile(r"^[0-9a-f]{40}$")
_RX_ISO = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
_RX_VPN_USER = re.compile(r"^[A-Za-z0-9._@-]{1,128}$")
_RX_DNS = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
                     r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_RX_SNAP = re.compile(r"^SNAP-[0-9a-f]{8}$")


def _bad(name: str) -> ParamError:
    return ParamError("bad_params", f"parameter '{name}' is missing or invalid")


def _text(name: str, v: Any, rx: "re.Pattern[str]") -> str:
    # str only (never bool / int / list), ASCII only (the patterns are ASCII classes), full match.
    if not isinstance(v, str) or not v.isascii() or not rx.fullmatch(v):
        raise _bad(name)
    return v


def _ipv4(name: str, v: Any) -> _ipaddress.IPv4Address:
    if not isinstance(v, str) or not v.isascii():
        raise _bad(name)
    try:
        ip = _ipaddress.IPv4Address(v)
    except ValueError:
        raise _bad(name) from None
    if str(ip) != v:
        raise _bad(name)
    return ip


def _int_range(name: str, v: Any, lo: int, hi: int, code: str = "bad_params") -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise ParamError(code, f"parameter '{name}' must be a whole number from {lo} to {hi}")
    return int(v)


def _id_list(name: str, v: Any, rx: "re.Pattern[str]") -> List[str]:
    if not isinstance(v, (list, tuple)) or not 1 <= len(v) <= 10:
        raise _bad(name)
    out = [_text(name, x, rx) for x in v]
    if len(set(out)) != len(out):
        raise _bad(name)
    return out


def _check_kind(spec: ParamSpec, v: Any, all_params: Mapping[str, Any]) -> Any:
    k, n = spec.kind, spec.name
    if k == "sam":
        return _text(n, v, _RX_SAM)
    if k == "upn_or_oid":
        s = _text(n, v, _RX_UPN_CHARS)
        if _RX_UUID.fullmatch(s):
            return s.lower()
        if ".." in s or not _RX_UPN.fullmatch(s):
            raise _bad(n)
        return s
    if k == "uuid":
        return _text(n, v, _RX_UUID).lower()
    if k == "aws_user":
        return _text(n, v, _RX_AWS_USER)
    if k == "aws_key":
        return _text(n, v, _RX_AWS_KEY)
    if k == "aws_account":
        return _text(n, v, _RX_AWS_ACCOUNT)
    if k == "public_ip":
        ip = _ipv4(n, v)
        if not ip.is_global:
            raise _bad(n)
        return str(ip)
    if k == "internal_ip":
        ip = _ipv4(n, v)
        if not ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast \
                or ip.is_reserved or ip in _ipaddress.ip_network("192.0.0.0/24") \
                or ip in _ipaddress.ip_network("0.0.0.0/8"):
            raise _bad(n)
        return str(ip)
    if k == "ttl":
        return _int_range(n, v, TTL_MIN_MIN, TTL_MAX_MIN, "ttl_required")
    if k == "minutes":
        return _int_range(n, v, REVIEW_MIN, REVIEW_MAX)
    if k == "rule_ids":
        return _id_list(n, v, _RX_RULE)
    if k == "method_ids":
        return _id_list(n, v, _RX_METHOD)
    if k == "grant_id":
        return _text(n, v, _RX_GRANT)
    if k == "machine_id":
        return _text(n, v, _RX_MACHINE)
    if k == "isolation_type":
        if not isinstance(v, str) or v not in ("Full", "Selective"):
            raise _bad(n)
        return v
    if k == "iso_ts":
        s = _text(n, v, _RX_ISO)
        try:
            _datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            raise _bad(n) from None
        return s
    if k == "vpn_user":
        return _text(n, v, _RX_VPN_USER)
    if k == "target_kind":
        if not isinstance(v, str) or v not in ("host", "user", "ip"):
            raise _bad(n)
        return v
    if k == "webhook_target":
        tk = all_params.get("target_kind")
        if tk == "ip":
            ip = _ipv4(n, v)
            if not ip.is_global:
                raise _bad(n)
            return str(ip)
        if tk == "user":
            s = _text(n, v, _RX_VPN_USER)
            if ".." in s or s.startswith((".", "-", "@")):
                raise _bad(n)
            return s
        if tk == "host":
            return _text(n, v, _RX_DNS).lower()
        raise _bad(n)
    if k == "block_id":
        return _text(n, v, _BLOCK_ID)
    if k == "snapshot_ref":
        return _text(n, v, _RX_SNAP)
    raise _bad(n)


def validate_params(verb_id: str, params: Mapping[str, Any]) -> Dict[str, Any]:
    """Strictly validated copy of ``params`` for ``verb_id``. RAISES :class:`ParamError` (an ExecutorError):
    unknown verb, unexpected parameter, missing / invalid value, TTL rules (``ttl_required``: missing, not an int,
    a bool, or outside 15..1440 minutes for every TTL verb), bool passed as int."""
    if not isinstance(verb_id, str) or verb_id not in VERBS:
        raise ParamError("unknown_verb", "unknown verb (refused)")
    if not isinstance(params, Mapping):
        raise ParamError("bad_params", "params must be an object")
    spec = VERBS[verb_id]
    names = {p.name for p in spec.params}
    if any(k not in names for k in params):
        raise ParamError("bad_params", "unexpected parameter(s)")
    out: Dict[str, Any] = {}
    for p in spec.params:
        if p.name == "target_kind":
            out[p.name] = _check_kind(p, params.get(p.name), params)
    for p in spec.params:
        if p.name in out:
            continue
        ttl_needed = p.kind == "ttl" and (spec.requires_ttl or (verb_id == "webhook.contain"
                                                                and out.get("target_kind") == "ip"))
        if p.name not in params or params.get(p.name) is None:
            if ttl_needed:
                raise ParamError("ttl_required", "a block needs ttl_minutes from 15 to 1440")
            if p.required:
                raise _bad(p.name)
            continue
        out[p.name] = _check_kind(p, params[p.name], params)
    return out


def validate_review(minutes: Any) -> int:
    """``review_after_minutes`` (15..4320; None = the default 240). RAISES ParamError."""
    if minutes is None:
        return REVIEW_DEFAULT
    return _int_range("review_after_minutes", minutes, REVIEW_MIN, REVIEW_MAX)


def rollback_params(verb_id: str, params: Mapping[str, Any], snapshot_ref: Optional[str] = None) -> Dict[str, Any]:
    """Validated parameters of the rollback verb for an already validated step of ``verb_id``. RAISES ParamError."""
    spec = VERBS.get(verb_id)
    if spec is None or not spec.rollback_verb:
        raise ParamError("bad_params", "this step cannot be undone")
    rb = spec.rollback_verb
    p = dict(params)
    if rb in ("entra.restore_mfa_methods", "exchange.restore_inbox_rule"):
        out = {"user": p.get("user"), "snapshot_ref": snapshot_ref}
    elif rb == "entra.restore_oauth_grant":
        out = {"snapshot_ref": snapshot_ref}
    elif rb in ("windows_firewall.unblock_ip", "linux_firewall.unblock_ip", "opnsense.unblock_ip"):
        out = {"ip": p.get("ip"), "block_id": p.get("block_id")}
    elif rb == "network.release_host":
        out = {"host_ip": p.get("host_ip"), "block_id": p.get("block_id")}
    elif rb == "defender.unisolate_machine":
        out = {"machine_id": p.get("machine_id")}
    elif rb == "webhook.rollback":
        out = {"target_kind": p.get("target_kind"), "target": p.get("target")}
    else:
        names = {x.name for x in VERBS[rb].params}
        out = {k: v for k, v in p.items() if k in names}
    return validate_params(rb, out)


# --------------------------------------------------------------------------------------------- results ---
@_dataclass(frozen=True)
class StepResult:
    ok: bool
    status: str
    detail_key: str
    evidence: Mapping[str, Any] = _field(default_factory=dict)
    changed: Optional[bool] = None
    observed: Mapping[str, Any] = _field(default_factory=dict)


def step_result(ok: bool, status: str, detail_key: str, *, evidence: Optional[Mapping[str, Any]] = None,
                changed: Optional[bool] = None, observed: Optional[Mapping[str, Any]] = None) -> StepResult:
    if status not in STEP_STATUSES:
        status = "failed"
    return StepResult(ok=bool(ok), status=status, detail_key=str(detail_key), evidence=dict(evidence or {}),
                      changed=changed, observed=dict(observed or {}))


def refused(reason: str) -> StepResult:
    return step_result(False, "refused", f"swarm.live.refuse.{reason}")


def failed(key: str = "swarm.live.step.failed", *, observed: Optional[Mapping[str, Any]] = None) -> StepResult:
    return step_result(False, "failed", key, observed=observed)


# ------------------------------------------------------------------------------------------- executor ---
#: Access tokens (in process memory only, never written) until 5 minutes before they expire.
_TOKEN_CACHE: Dict[Tuple[str, ...], Tuple[Any, _datetime]] = {}
_TOKEN_MARGIN = _timedelta(minutes=5)
_TIMEOUT_S = 20.0


def clear_token_cache() -> None:
    _TOKEN_CACHE.clear()


def _vault_default():
    from axoltek.alerting import vault_bridge
    return vault_bridge


class ConnectorExecutor:
    """Runs the phases of one verb against one connector (section 3.5). ``live=False`` (dry run) returns, for every
    phase, the request it WOULD send (method, host, path template, body keys) and never touches the transport, the
    runner or ``vault.resolve_secret``. Every method returns a :class:`StepResult` and never raises."""

    def __init__(self, eng: Any, *, live: bool, transport: Any, runner: Any, vault: Any = None,
                 now: Optional[_datetime] = None, run_id: Optional[str] = None, edr_silent_minutes: int = 30):
        self.eng = eng
        self.live = live is True
        self.transport = transport
        self.runner = runner
        self.vault = vault if vault is not None else _vault_default()
        self._now = now
        self.run_id = run_id if isinstance(run_id, str) and re.fullmatch(r"LR-[0-9a-f]{8}", run_id) else "LR-00000000"
        self.edr_silent_minutes = edr_silent_minutes if isinstance(edr_silent_minutes, int) and \
            not isinstance(edr_silent_minutes, bool) else 30
        self._ctx: Dict[str, Dict[str, Any]] = {}
        self._known_hosts: Dict[str, str] = {}

    # ---- helpers ----
    def now(self) -> _datetime:
        n = self._now
        if isinstance(n, _datetime) and n.tzinfo is not None:
            return n
        return _datetime.now(_timezone.utc)

    def set_now(self, now: Optional[_datetime]) -> None:
        self._now = now

    def _key(self, verb_id: str, params: Mapping[str, Any], connector: Any) -> str:
        body = json.dumps({"v": verb_id, "p": params, "c": getattr(connector, "connector_id", "")},
                          sort_keys=True, default=str)
        return _hashlib.sha256(body.encode("utf-8")).hexdigest()

    def context(self, verb_id: str, params: Mapping[str, Any], connector: Any) -> Dict[str, Any]:
        """Per-step state shared by the phases of one verb on one connector (action ids, method types, the data
        the snapshot seals). In memory only."""
        return self._ctx.setdefault(self._key(verb_id, params, connector), {})

    def _kind_ok(self, spec: VerbSpec, connector: Any) -> bool:
        kind = getattr(connector, "kind", None)
        if spec.connector_kind == "edge":
            return kind in EDGE_KINDS
        return kind == spec.connector_kind

    def _module(self, connector: Any):
        from axoltek.alerting import connectors
        return connectors.module_for(connector.kind)

    def _tool_path(self, tool: str) -> Optional[str]:
        if not self.live:
            import tempfile as _tf
            return os.path.join(_tf.gettempdir(), "axoltek-dry-run", tool + ".exe")
        fn = getattr(self.runner, "tool_path", None)
        try:
            p = fn(tool) if callable(fn) else None
        except Exception:
            p = None
        if p is None and tool == "powershell":
            return "powershell.exe"
        return p

    def _prepare_ctx(self, ctx: Dict[str, Any], connector: Any) -> None:
        n = self.now()
        ctx["run_id"] = self.run_id
        ctx["now"] = n
        ctx["ts"] = int(n.timestamp())
        ctx["edr_silent_minutes"] = self.edr_silent_minutes
        ctx["live"] = self.live
        ctx["tool_paths"] = {t: self._tool_path(t) for t in ("powershell", "ssh")}
        if getattr(connector, "kind", None) == "linux_firewall":
            ctx["known_hosts"] = self._known_hosts.get(connector.connector_id) or os.path.join(
                str(self.eng), "swarm", "live", "ssh", f"{connector.connector_id}.known_hosts")

    # ---- secrets and signing (live only) ----
    def _purpose(self, connector: Any) -> str:
        return f"{self.run_id}:{connector.connector_id}"

    def _secret(self, connector: Any, field: str):
        return self.vault.resolve_secret(self.eng, connector.connector_id, field, purpose=self._purpose(connector))

    def _token(self, connector: Any, resource: str) -> Any:
        from axoltek.alerting.connectors import graph as _graph
        s = connector.settings
        tenant, client = str(s.get("tenant_id", "")), str(s.get("client_id", ""))
        if not _RX_UUID.fullmatch(tenant) or not _RX_UUID.fullmatch(client):
            raise ExecutorError("connector settings are not valid")
        secret = self._secret(connector, "client_secret")
        ck = (str(getattr(self.transport, "cache_key", id(self.transport))), connector.connector_id, tenant, client,
              resource, secret.sha256())
        hit = _TOKEN_CACHE.get(ck)
        if hit is not None and hit[1] - _TOKEN_MARGIN > self.now():
            return hit[0]
        step = _graph.token_step(tenant, client, secret, resource)
        res = self.transport.request("POST", step.url, headers={"Content-Type": step.content_type,
                                                                 "Accept": "application/json"},
                                     body=step.body, timeout=_TIMEOUT_S)
        tok, expires_in = _graph.parse_token(res)
        if tok is None:
            raise ExecutorError("token request failed")
        _TOKEN_CACHE[ck] = (tok, self.now() + _timedelta(seconds=expires_in))
        return tok

    def _headers(self, step: Any, connector: Any, ctx: Mapping[str, Any]) -> Dict[str, str]:
        h: Dict[str, str] = {"Accept": "application/json", "User-Agent": "axoltek-active-defence/1"}
        if step.content_type:
            h["Content-Type"] = step.content_type
        if step.auth in ("graph", "defender"):
            from axoltek.alerting.connectors import graph as _graph
            tok = self._token(connector, _graph.RESOURCES[step.auth])
            h["Authorization"] = "Bearer " + tok.reveal()
        elif step.auth == "sigv4":
            from axoltek.alerting.connectors import aws_iam
            secret = self._secret(connector, "secret_access_key")
            h.update(aws_iam.sign_headers(step, access_key_id=str(connector.settings.get("access_key_id", "")),
                                          secret=secret, now=self.now()))
        elif step.auth == "basic":
            k = self._secret(connector, "api_key")
            s = self._secret(connector, "api_secret")
            h["Authorization"] = "Basic " + base64.b64encode(
                (k.reveal() + ":" + s.reveal()).encode("utf-8")).decode("ascii")
        elif step.auth == "hmac":
            from axoltek.alerting.connectors import webhook_soar
            secret = self._secret(connector, "hmac_secret")
            h.update(webhook_soar.signature_headers(secret, int(ctx["ts"]), step.body or b""))
        elif step.auth is not None:
            raise ExecutorError("unknown auth")
        return h

    def _ensure_known_hosts(self, connector: Any) -> Optional[str]:
        """Live only: scan the host key with ssh-keyscan through the runner, compare it with the connector's
        ``host_key_pin`` and write a run-private known_hosts file. None = refused (pin mismatch / no key)."""
        cid = connector.connector_id
        if cid in self._known_hosts:
            return self._known_hosts[cid]
        from axoltek.alerting.connectors import linux_nft
        tool = self._tool_path("ssh-keyscan")
        if not tool:
            return None
        argv = linux_nft.keyscan_argv(tool, connector.settings.get("host", ""))
        rc, out, _err = self.runner(list(argv), stdin=None, timeout=_TIMEOUT_S)
        path = os.path.join(str(self.eng), "swarm", "live", "ssh", f"{cid}.known_hosts")
        if rc != 0 or not linux_nft.write_pinned_known_hosts(out, connector.settings, path):
            return None
        self._known_hosts[cid] = path
        return path

    # ---- the phases ----
    def _run(self, verb_id: str, phase: str, params: Mapping[str, Any], connector: Any,
             *, extra: Optional[Mapping[str, Any]] = None, test_only: bool = False) -> StepResult:
        try:
            spec = VERBS.get(verb_id) if isinstance(verb_id, str) else None
            if spec is None:
                return refused("unknown_verb")
            try:
                # The read-only connection test sends no step parameter at all.
                clean = {} if (test_only and phase == "test") else validate_params(verb_id, params)
            except ParamError as exc:
                return refused(exc.code)
            if connector is None or not self._kind_ok(spec, connector):
                return refused("connector_missing")
            mod = self._module(connector)
            ctx = self.context(verb_id, clean, connector)
            self._prepare_ctx(ctx, connector)
            if extra:
                ctx.update(extra)
            if self.live and connector.kind == "linux_firewall":
                kh = self._ensure_known_hosts(connector)
                if kh is None:
                    return failed("swarm.live.step.failed", observed={"host_key": "mismatch"})
                ctx["known_hosts"] = kh
            try:
                steps = list(mod.steps(verb_id, phase, clean, connector, ctx))
            except ParamError as exc:
                return refused(exc.code)
            except (ExecutorError, KeyError, ValueError, TypeError):
                return refused("bad_params")
            reqs = [s.request_evidence() for s in steps]
            body_keys = sorted({k for s in steps for k in s.body_keys})
            if not self.live:
                return step_result(True, "dry_run", "swarm.live.step.dry_run",
                                   evidence={"request": reqs[0] if reqs else None, "requests": reqs,
                                             "body_keys": body_keys})
            results: Dict[str, Any] = {}
            last_status: Optional[int] = None
            last_rc: Optional[int] = None
            body_sha: Optional[str] = None
            for s in steps:
                if s.kind == "http":
                    try:
                        hdrs = self._headers(s, connector, ctx)
                        res = self.transport.request(s.method, s.url, headers=hdrs, body=s.body,
                                                     timeout=_TIMEOUT_S)
                    except Exception as exc:  # SsrfRefused, vault errors, transport errors: never the text
                        from axoltek.alerting.connectors.http_pinned import classify_error
                        k = classify_error(exc)
                        if k in ("ssrf_refused", "host_not_allowed"):
                            return step_result(False, "refused", f"swarm.live.refuse.{k}",
                                               evidence={"request": s.request_evidence(), "requests": reqs})
                        if type(exc).__name__ == "VaultError":
                            return step_result(False, "refused", "swarm.live.refuse.vault_unavailable",
                                               evidence={"request": s.request_evidence(), "requests": reqs})
                        return step_result(False, "failed", "swarm.live.step.failed",
                                           evidence={"request": s.request_evidence(), "requests": reqs})
                    results[s.name] = res
                    last_status = int(getattr(res, "status", 0) or 0)
                    body_sha = _hashlib.sha256(bytes(getattr(res, "body", b"") or b"")).hexdigest()
                else:
                    if not s.argv or not s.argv[0]:
                        return failed()
                    try:
                        rc, out, _err = self.runner(list(s.argv), stdin=None, timeout=60.0)
                    except Exception:
                        return step_result(False, "failed", "swarm.live.step.failed",
                                           evidence={"request": s.request_evidence(), "requests": reqs})
                    results[s.name] = (int(rc), str(out)[:65536], "")
                    last_rc = int(rc)
                    body_sha = _hashlib.sha256(str(out).encode("utf-8", "replace")).hexdigest()
            try:
                r = mod.parse(verb_id, phase, results, clean, ctx)
            except Exception:
                r = failed()
            ev = dict(r.evidence or {})
            ev.setdefault("request", reqs[0] if reqs else None)
            ev.setdefault("requests", reqs)
            ev.setdefault("http_status", last_status)
            ev.setdefault("rc", last_rc)
            ev.setdefault("body_sha256", body_sha)
            ev["observed"] = dict(r.observed or {})
            return StepResult(ok=r.ok, status=r.status, detail_key=r.detail_key, evidence=ev, changed=r.changed,
                              observed=dict(r.observed or {}))
        except Exception:
            return failed()

    def precheck(self, verb_id: str, params: Mapping[str, Any], connector: Any) -> StepResult:
        return self._run(verb_id, "precheck", params, connector)

    def snapshot(self, verb_id: str, params: Mapping[str, Any], connector: Any) -> Tuple[StepResult, Optional[str]]:
        """Seal the pre-change state that :meth:`precheck` read (vault blob ``SNAP-<8hex>``)."""
        try:
            spec = VERBS.get(verb_id) if isinstance(verb_id, str) else None
            if spec is None:
                return refused("unknown_verb"), None
            try:
                clean = validate_params(verb_id, params)
            except ParamError as exc:
                return refused(exc.code), None
            if not spec.needs_snapshot:
                return step_result(True, "ok", "swarm.live.step.precheck_ok"), None
            if not self.live:
                return step_result(True, "dry_run", "swarm.live.step.dry_run",
                                   evidence={"request": None, "requests": [], "body_keys": []}), None
            ctx = self.context(verb_id, clean, connector)
            if "snapshot_data" not in ctx:
                pre = self.precheck(verb_id, params, connector)
                if not pre.ok:
                    return pre, None
            data = ctx.get("snapshot_data")
            if not isinstance(data, Mapping):
                return failed(), None
            raw = json.dumps({"verb": verb_id, "data": data}, sort_keys=True).encode("utf-8")
            try:
                blob = self.vault.seal_blob(self.eng, "snapshot", raw)
            except Exception:
                return refused("vault_unavailable"), None
            ctx["snapshot_ref"] = blob
            return step_result(True, "ok", "swarm.live.step.snapshot_saved", evidence={"snapshot_ref": blob},
                               observed={"items": len(data.get("items") or [])}), blob
        except Exception:
            return failed(), None

    def execute(self, verb_id: str, params: Mapping[str, Any], connector: Any) -> StepResult:
        extra: Dict[str, Any] = {}
        spec = VERBS.get(verb_id) if isinstance(verb_id, str) else None
        if spec is not None and self.live and any(p.kind == "snapshot_ref" for p in spec.params):
            ref = params.get("snapshot_ref") if isinstance(params, Mapping) else None
            if not isinstance(ref, str) or not _RX_SNAP.fullmatch(ref):
                return refused("bad_params")
            try:
                doc = json.loads(bytes(self.vault.open_blob(self.eng, "snapshot", ref)).decode("utf-8"))
            except Exception:
                return failed("swarm.live.step.failed", observed={"snapshot": "unavailable"})
            if not isinstance(doc, dict) or not isinstance(doc.get("data"), dict):
                return failed()
            extra["snapshot"] = doc["data"]
        return self._run(verb_id, "execute", params, connector, extra=extra)

    def verify(self, verb_id: str, params: Mapping[str, Any], connector: Any, *, since: _datetime) -> StepResult:
        return self._run(verb_id, "verify", params, connector, extra={"since": since})

    def rollback(self, verb_id: str, params: Mapping[str, Any], connector: Any, *,
                 snapshot_ref: Optional[str]) -> StepResult:
        """Run the verb's own undo (execute, then verify, of its rollback verb)."""
        try:
            spec = VERBS.get(verb_id) if isinstance(verb_id, str) else None
            if spec is None:
                return refused("unknown_verb")
            try:
                clean = validate_params(verb_id, params)
                rb_params = rollback_params(verb_id, clean, snapshot_ref)
            except ParamError as exc:
                return refused(exc.code)
            rb = str(spec.rollback_verb)
            started = self.now()
            src = self.context(verb_id, clean, connector)
            dst = self.context(rb, rb_params, connector)
            for k in ("client_id", "action_id"):
                if k in src and k not in dst:
                    dst[k] = src[k]
            ex = self.execute(rb, rb_params, connector)
            if ex.status == "dry_run":
                return ex
            if not ex.ok:
                return step_result(False, "refused" if ex.status == "refused" else "failed",
                                   "swarm.live.step.rollback_failed", evidence=ex.evidence, observed=ex.observed)
            ve = self.verify(rb, rb_params, connector, since=started)
            if not ve.ok:
                return step_result(False, "failed", "swarm.live.step.rollback_failed", evidence=ve.evidence,
                                   observed=ve.observed)
            return step_result(True, "ok", "swarm.live.step.rolled_back", evidence=ve.evidence, changed=True,
                               observed=ve.observed)
        except Exception:
            return failed("swarm.live.step.rollback_failed")

    def read_state(self, watch_kind: str, target: str, connector: Any, *, verb_id: Optional[str] = None,
                   params: Optional[Mapping[str, Any]] = None,
                   baseline: Optional[Mapping[str, Any]] = None) -> StepResult:
        """Read-only check for the counter-move watch (``verb_id`` / ``params``: the original approved step)."""
        if watch_kind not in WATCH_KINDS:
            return refused("unknown_verb")
        if not isinstance(verb_id, str) or watch_kind not in getattr(VERBS.get(verb_id), "watch", ()):
            return refused("unknown_verb")
        extra = {"watch_kind": watch_kind, "target": str(target), "baseline": dict(baseline or {})}
        return self._run(verb_id, "read", dict(params or {}), connector, extra=extra)

    def test(self, connector: Any) -> StepResult:
        """Read-only credential / reachability check (the person-pressed "Test connection")."""
        try:
            if connector is None:
                return refused("connector_missing")
            mod = self._module(connector)
            return self._run(mod.TEST_VERB, "test", {}, connector, test_only=True)
        except Exception:
            return failed()
