# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Active Directory connector: turn one domain account off / on with the RSAT ActiveDirectory module (3.5.1).

Runs as the signed-in Windows user (contract deviation 16): no AD password is stored. The argv is the existing
decoy ``PS`` prefix plus ONE fixed script template; ``<sam>`` passed the strict ``sam`` pattern and ``<server>`` (an
optional connector setting) a DNS name / IPv4 pattern, so neither can carry a quote or a statement separator.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Mapping

from axoltek.alerting.connectors.base import Step, rc_out
from axoltek.alerting.connectors.graph import _no, _ok, _phase_keys
from axoltek.alerting.executor import PS, ExecutorError, StepResult

TEST_VERB = "ad.disable_account"
_DNS = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")
_SAM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,19}$")


def _server(connector: Any) -> str:
    s = str((getattr(connector, "settings", {}) or {}).get("server", "") or "")
    if not s:
        return ""
    if _DNS.fullmatch(s):
        return f" -Server '{s}'"
    try:
        if str(ipaddress.IPv4Address(s)) == s:
            return f" -Server '{s}'"
    except ValueError:
        pass
    raise ExecutorError("connector server is not valid")


def _argv(ctx: Mapping[str, Any], script: str) -> tuple:
    tool = (ctx.get("tool_paths") or {}).get("powershell") or "powershell.exe"
    return tuple([tool] + PS[1:] + [script])


def _step(name: str, ctx: Mapping[str, Any], script: str, template: str, *, changes: bool = False) -> Step:
    return Step(kind="argv", name=name, argv=_argv(ctx, script), tool="powershell", template=template,
                host="this-computer", changes=changes)


def state_script(sam: str, server: str) -> str:
    return (f"Import-Module ActiveDirectory; $u = Get-ADUser -Identity '{sam}' -Properties Enabled "
            f"-ErrorAction Stop{server}; if ($u.Enabled) {{'ENABLED'}} else {{'DISABLED'}}")


def steps(verb_id: str, phase: str, params: Mapping[str, Any], connector: Any, ctx: Mapping[str, Any]) -> List[Step]:
    server = _server(connector)
    if phase == "test":
        return [_step("test", ctx, f"Import-Module ActiveDirectory; Get-ADDomain{server} -ErrorAction Stop | "
                                   "Out-Null; 'OK'", "ad.test")]
    sam = params["sam"]
    if not _SAM.fullmatch(sam):
        raise ExecutorError("sam is not valid")
    if phase in ("precheck", "verify", "read"):
        return [_step("state", ctx, state_script(sam, server), "ad.get_enabled")]
    if phase == "execute":
        cmd = "Disable-ADAccount" if verb_id == "ad.disable_account" else "Enable-ADAccount"
        return [_step("change", ctx, f"Import-Module ActiveDirectory; {cmd} -Identity '{sam}'{server}",
                      "ad." + ("disable" if verb_id == "ad.disable_account" else "enable"), changes=True)]
    raise ExecutorError("phase is not available for this verb")


def parse(verb_id: str, phase: str, results: Mapping[str, Any], params: Mapping[str, Any],
          ctx: Dict[str, Any]) -> StepResult:
    ok_key, no_key = _phase_keys(phase)
    if phase == "test":
        rc, out = rc_out(results.get("test"))
        good = rc == 0 and out.strip() == "OK"
        return _ok(ok_key, observed={"reachable": True}) if good else _no(no_key, observed={"rc": rc})
    if phase == "execute":
        rc, _out = rc_out(results.get("change"))
        return _ok(ok_key, changed=True) if rc == 0 else _no(no_key, changed=False, observed={"rc": rc})
    rc, out = rc_out(results.get("state"))
    word = out.strip().splitlines()[-1].strip() if out.strip() else ""
    if rc != 0 or word not in ("ENABLED", "DISABLED"):
        return _no(no_key, observed={"rc": rc})
    enabled = word == "ENABLED"
    obs = {"Enabled": enabled}
    if phase == "read":
        return _ok(ok_key, observed={**obs, "counter_move": enabled})
    disable = verb_id == "ad.disable_account"
    if phase == "precheck":
        return _ok(ok_key, observed=obs) if enabled is disable else _no(no_key, observed=obs)
    return _ok(ok_key, observed=obs) if enabled is (not disable) else _no(no_key, observed=obs)
