# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""D-7 benign telemetry replay: plan generator, alert recording, cleanup verification.

Actions (each clearly labelled ``AXO-REPLAY-<run>`` so a responder recognises it instantly):
  - test_account:   create + delete a labelled local or AD test account with a HARD TTL
                    (AccountExpires / -AccountExpirationDate set at creation, max 4 h) and a
                    deletion post-check; never added to any group.
  - dns_canary:     one DNS lookup of an org-owned canary name (scope.inScopeDomains).
  - owned_endpoint: one HTTPS GET to an org-owned endpoint (scope.inScopeDomains), no body.
  - caller_identity: N `aws sts get-caller-identity` calls, N <= 20, >= 3 s apart (rate caps
                    so cloud abuse controls and account lockout are never tripped).

Outputs under ``<engagement>/replay/``: ``replay-plan-<run>.json`` and ``.md``, and
``replay-results.json`` (alert ids recorded per action, cleanup verification).
"""

from __future__ import annotations

import re
import secrets
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Union

from axoltek.response import governance as gov

PathLike = Union[str, Path]
TASK_ID = "T3-TELEMETRY-REPLAY-01"
ACTIONS = ("test_account", "dns_canary", "owned_endpoint", "caller_identity")
DEFAULT_TTL_MINUTES = 60
MAX_TTL_MINUTES = 240
MAX_CALLER_IDENTITY_CALLS = 20
MIN_INTERVAL_SECONDS = 3
COUNTER_IDS = ["C16", "C07", "C09", "C10"]
_AWS_PROFILE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_PATH_RE = re.compile(r"^/[A-Za-z0-9/_.-]{0,120}$")


class ReplayError(ValueError):
    """The replay plan was refused (unsafe or out-of-scope parameters)."""


def _step(shell: str, purpose: str, command: str) -> Dict[str, str]:
    return {"shell": shell, "purpose": purpose, "command": command}


def _account_action(run: str, ttl: int, directory: str, expires: datetime) -> Dict[str, Any]:
    name = f"axo-rpl-{run[-6:].lower()}"
    label = f"AXO-REPLAY-{run} benign telemetry test - auto-expires {gov.iso(expires)} - delete if found"
    exp = expires.strftime("%Y-%m-%dT%H:%M:%SZ")
    pw = ("$b = New-Object byte[] 48; [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); "
          "$p = ConvertTo-SecureString ([Convert]::ToBase64String($b)) -AsPlainText -Force")
    if directory == "ad":
        create = (f"{pw}; New-ADUser -Name '{name}' -SamAccountName '{name}' -Description '{label}' -AccountPassword $p "
                  f"-Enabled $false -AccountExpirationDate ([datetime]'{exp}'); Remove-Variable b, p")
        delete = f"Remove-ADUser -Identity '{name}' -Confirm:$false"
        check = f"try {{ Get-ADUser -Identity '{name}' -ErrorAction Stop; 'STILL EXISTS' }} catch {{ 'NOT FOUND' }}"
        events = "4720 (created), 4726 (deleted) on a domain controller"
    else:
        create = (f"{pw}; New-LocalUser -Name '{name}' -Description '{label[:48]}' -Password $p "
                  f"-AccountExpires ([datetime]'{exp}'); Disable-LocalUser -Name '{name}'; Remove-Variable b, p")
        delete = f"Remove-LocalUser -Name '{name}'"
        check = f"if (Get-LocalUser -Name '{name}' -ErrorAction SilentlyContinue) {{ 'STILL EXISTS' }} else {{ 'NOT FOUND' }}"
        events = "4720 (created), 4726 (deleted) in the local Security log"
    return {
        "id": "test_account",
        "label": label,
        "account": name,
        "ttl_minutes": ttl,
        "hard_expiry": gov.iso(expires),
        "expected_telemetry": events,
        "steps": [_step("powershell", "Create the labelled, DISABLED test account with a hard expiry", create),
                  _step("powershell", "Delete it (within the TTL)", delete)],
        "post_check": [_step("powershell", "Verify deletion: expect NOT FOUND", check)],
        "rollback": [_step("powershell", "Same as the delete step; the hard expiry disables it even if cleanup is missed", delete)],
        "safety": ["Created disabled, never added to any group, random 64-char password never shown.",
                   "Hard expiry is set at creation; replay-results.json flags it OVERDUE if deletion is not verified by then."],
    }


def build_plan(
    engagement_dir: PathLike,
    *,
    actions: Sequence[str] = ACTIONS,
    scope: Optional[Mapping[str, Any]] = None,
    canary_fqdn: str = "",
    endpoint_url: str = "",
    directory: str = "local",
    ttl_minutes: int = DEFAULT_TTL_MINUTES,
    caller_identity_calls: int = 5,
    interval_seconds: int = 5,
    aws_profile: str = "",
    now: Optional[datetime] = None,
    write: bool = True,
) -> Dict[str, Any]:
    now = now or gov.utcnow()
    eng = Path(engagement_dir)
    scope = scope if scope is not None else gov.load_scope(eng)
    unknown = [a for a in actions if a not in ACTIONS]
    if unknown:
        raise ReplayError(f"unknown replay action(s): {', '.join(unknown)}")
    if not isinstance(ttl_minutes, int) or not (5 <= ttl_minutes <= MAX_TTL_MINUTES):
        raise ReplayError(f"ttl_minutes must be 5-{MAX_TTL_MINUTES}")
    if directory not in ("local", "ad"):
        raise ReplayError("directory must be 'local' or 'ad'")
    run = "R" + secrets.token_hex(4).upper()
    plan: Dict[str, Any] = {
        "schema": "axoltek.replay-plan/1",
        "roadmap_id": "D-7",
        "task_id": TASK_ID,
        "run_id": run,
        "generated_at": gov.iso(now),
        "tier": 3,
        "label": f"AXO-REPLAY-{run}",
        "actions": [],
        "counter_ids": list(COUNTER_IDS),
        "rules": [
            "Run only inside the approved Tier-3 window with the SOC deconfliction ticket open.",
            "Record each SIEM alert id against its action (replay record-alert), or record that no alert fired.",
            "Never adapt or extend these actions with LLM suggestions; the plan is the whole run.",
        ],
    }
    for a in actions:
        if a == "test_account":
            plan["actions"].append(_account_action(run, ttl_minutes, directory, now + timedelta(minutes=ttl_minutes)))
        elif a == "dns_canary":
            fq = canary_fqdn.strip().lower().rstrip(".")
            if not gov.is_org_owned_host(fq, scope):
                raise ReplayError(f"dns_canary '{fq}' must be an org-owned name inside scope.inScopeDomains")
            plan["actions"].append({
                "id": "dns_canary", "label": f"AXO-REPLAY-{run} DNS canary", "expected_telemetry": "DNS query log / Sysmon 22",
                "steps": [_step("powershell", "One lookup (Windows)", f"Resolve-DnsName -Name '{fq}' -Type A -DnsOnly"),
                          _step("bash", "One lookup (Linux/macOS)", f"dig +short A {fq}")],
                "post_check": [], "rollback": []})
        elif a == "owned_endpoint":
            from urllib.parse import urlparse

            u = urlparse(endpoint_url.strip())
            if u.scheme != "https" or not gov.is_org_owned_host(u.hostname or "", scope):
                raise ReplayError("owned_endpoint must be an https URL on a host inside scope.inScopeDomains")
            path = u.path or "/"
            if not _PATH_RE.match(path):
                raise ReplayError("owned_endpoint path has unexpected characters")
            url = f"https://{u.netloc}{path}?axo_replay={run}"
            plan["actions"].append({
                "id": "owned_endpoint", "label": f"AXO-REPLAY-{run} curl to owned endpoint",
                "expected_telemetry": "proxy / web log; EDR process event 'curl' with network connection (cmd -> curl rule)",
                "steps": [_step("bash", "One GET, no body, no credentials", f"curl -sS -o /dev/null -w '%{{http_code}}' -A 'AXO-REPLAY-{run}' '{url}'")],
                "post_check": [], "rollback": []})
        elif a == "caller_identity":
            n, iv = int(caller_identity_calls), int(interval_seconds)
            if not (1 <= n <= MAX_CALLER_IDENTITY_CALLS):
                raise ReplayError(f"caller_identity calls must be 1-{MAX_CALLER_IDENTITY_CALLS} (rate cap)")
            if iv < MIN_INTERVAL_SECONDS:
                raise ReplayError(f"interval must be >= {MIN_INTERVAL_SECONDS} s (rate cap)")
            if aws_profile and not _AWS_PROFILE_RE.match(aws_profile):
                raise ReplayError("aws_profile has unexpected characters")
            prof = f" --profile {aws_profile}" if aws_profile else ""
            plan["actions"].append({
                "id": "caller_identity", "label": f"AXO-REPLAY-{run} GetCallerIdentity x{n}",
                "expected_telemetry": "CloudTrail sts:GetCallerIdentity burst (credential permission-mapping rule)",
                "calls": n, "interval_seconds": iv,
                "steps": [_step("bash", f"{n} calls, {iv} s apart, from the in-scope test identity",
                                f"for i in $(seq 1 {n}); do aws sts get-caller-identity{prof} --output text >/dev/null; sleep {iv}; done"),
                          _step("powershell", "Same on Windows",
                                f"1..{n} | ForEach-Object {{ aws sts get-caller-identity{prof} --output text | Out-Null; Start-Sleep -Seconds {iv} }}")],
                "post_check": [], "rollback": []})
    if write:
        d = eng / "replay"
        gov.write_json(d / f"replay-plan-{run}.json", plan)
        (d / f"replay-plan-{run}.md").write_text(plan_markdown(plan), encoding="utf-8")
        res = _load_results(eng)
        res["runs"][run] = {"generated_at": plan["generated_at"],
                            "actions": {a["id"]: {"alert_id": None, "no_alert": False, "recorded_by": None,
                                                  "hard_expiry": a.get("hard_expiry"), "cleanup_verified": None if a["id"] == "test_account" else True}
                                        for a in plan["actions"]}}
        _save_results(eng, res)
    return plan


def plan_markdown(plan: Mapping[str, Any]) -> str:
    lines = [f"# Benign telemetry replay {plan['run_id']} (Tier 3)", "",
             "> Clearly labelled harmless actions. Run only in the approved window; record every SIEM result.", ""]
    lines += [f"- {r}" for r in plan["rules"]]
    for a in plan["actions"]:
        lines += ["", f"## {a['label']}", "", f"Expected telemetry: {a.get('expected_telemetry', '')}", ""]
        if a.get("hard_expiry"):
            lines += [f"**Hard expiry: {a['hard_expiry']}**", ""]
        for section, title in (("steps", "Steps"), ("post_check", "Post-check"), ("rollback", "Rollback")):
            if a.get(section):
                lines += [f"### {title}", ""]
                for st in a[section]:
                    lines += [f"- {st['purpose']}", "", f"```{st['shell']}", st["command"], "```", ""]
    return "\n".join(lines) + "\n"


def _results_path(eng: PathLike) -> Path:
    return Path(eng) / "replay" / "replay-results.json"


def _load_results(eng: PathLike) -> Dict[str, Any]:
    data = gov.load_json(_results_path(eng), default=None)
    if not isinstance(data, dict) or not isinstance(data.get("runs"), dict):
        data = {"schema": "axoltek.replay-results/1", "runs": {}}
    return data


def _save_results(eng: PathLike, data: Dict[str, Any]) -> None:
    gov.write_json(_results_path(eng), data)


_ALERT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:#/-]{1,79}$")


def record_alert(eng: PathLike, run_id: str, action_id: str, *, recorded_by: str, alert_id: str = "",
                 no_alert: bool = False, now: Optional[datetime] = None) -> Dict[str, Any]:
    now = now or gov.utcnow()
    res = _load_results(eng)
    run = res["runs"].get(run_id)
    if not run or action_id not in run["actions"]:
        raise ReplayError(f"unknown run/action {run_id}/{action_id}")
    if gov.is_placeholder(recorded_by):
        raise ReplayError("recorded_by must be a real, named person")
    if bool(alert_id) == bool(no_alert):
        raise ReplayError("give exactly one of alert_id or no_alert")
    if alert_id and not _ALERT_RE.match(alert_id):
        raise ReplayError("alert_id has unexpected characters")
    run["actions"][action_id].update({"alert_id": alert_id or None, "no_alert": bool(no_alert),
                                      "recorded_by": recorded_by, "recorded_at": gov.iso(now)})
    _save_results(eng, res)
    return run["actions"][action_id]


def verify_cleanup(eng: PathLike, run_id: str, *, post_check_output: str, verified_by: str,
                   now: Optional[datetime] = None) -> Dict[str, Any]:
    """Accept the test-account deletion only when the post-check printed NOT FOUND."""
    now = now or gov.utcnow()
    res = _load_results(eng)
    run = res["runs"].get(run_id)
    if not run or "test_account" not in run["actions"]:
        raise ReplayError(f"run {run_id} has no test_account action")
    out = str(post_check_output or "").strip().upper()
    ok = "NOT FOUND" in out and "STILL EXISTS" not in out
    run["actions"]["test_account"].update({"cleanup_verified": ok, "cleanup_checked_at": gov.iso(now),
                                           "cleanup_checked_by": verified_by})
    _save_results(eng, res)
    if not ok:
        raise ReplayError("post-check did not prove deletion: the test account may still exist - delete it now")
    return run["actions"]["test_account"]


def overdue(eng: PathLike, now: Optional[datetime] = None) -> List[str]:
    """Runs whose test account passed its hard expiry without verified deletion (loud warnings)."""
    now = now or gov.utcnow()
    out = []
    for run_id, run in _load_results(eng)["runs"].items():
        ta = run.get("actions", {}).get("test_account")
        if not ta or ta.get("cleanup_verified") is True:
            continue
        exp = gov.parse_instant(ta.get("hard_expiry"))
        if exp and now >= exp:
            out.append(f"!!! REPLAY {run_id}: test account deletion NOT verified and hard expiry {ta.get('hard_expiry')} passed - verify cleanup now !!!")
    return out
