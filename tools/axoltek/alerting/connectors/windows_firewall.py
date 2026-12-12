# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Windows Firewall connector: block / unblock one public address on THIS computer (3.5.1, deviation 12).

The script templates are the decoy carve-out's (``executor._winfw_*``) with one difference: the rule group is
``Axoltek-ActiveDefence``, never the decoy's ``Axoltek-AutoBlock``, so the decoy sweeper and Wave C never remove each
other's rules. Rule names are ``<block_id>-in`` / ``<block_id>-out``; the block id is made by code
(``^AXO-AB-[0-9A-F]{8}$``) and the address passed ``ipaddress`` validation as a public IPv4 address.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Mapping

from axoltek.alerting.connectors.base import Step, rc_out
from axoltek.alerting.connectors.graph import _no, _ok, _phase_keys
from axoltek.alerting.executor import PS, ExecutorError, StepResult

GROUP = "Axoltek-ActiveDefence"
DECOY_GROUP = "Axoltek-AutoBlock"
TEST_VERB = "windows_firewall.block_ip"
_BLOCK_ID = re.compile(r"^AXO-AB-[0-9A-F]{8}$")


def _argv(ctx: Mapping[str, Any], script: str) -> tuple:
    tool = (ctx.get("tool_paths") or {}).get("powershell") or "powershell.exe"
    return tuple([tool] + PS[1:] + [script])


def _step(name: str, ctx: Mapping[str, Any], script: str, template: str, *, changes: bool = False) -> Step:
    return Step(kind="argv", name=name, argv=_argv(ctx, script), tool="powershell", template=template,
                host="this-computer", changes=changes)


def block_script(bid: str, ip: str, direction: str, suffix: str) -> str:
    return (f"New-NetFirewallRule -DisplayName '{bid}-{suffix}' -Group '{GROUP}' -Direction {direction} "
            f"-Action Block -RemoteAddress '{ip}' -Profile Any | Out-Null")


def unblock_script(bid: str) -> str:
    return (f"Get-NetFirewallRule -DisplayName '{bid}-in','{bid}-out' -ErrorAction SilentlyContinue | "
            "Remove-NetFirewallRule -ErrorAction SilentlyContinue; exit 0")


def count_script(bid: str) -> str:
    return (f"$r=@(Get-NetFirewallRule -DisplayName '{bid}-in','{bid}-out' -ErrorAction SilentlyContinue); "
            "'COUNT=' + $r.Count")


def _checked(params: Mapping[str, Any]) -> tuple:
    bid, ip = params.get("block_id"), params.get("ip")
    if not isinstance(bid, str) or not _BLOCK_ID.fullmatch(bid):
        raise ExecutorError("block id is not valid")
    if not isinstance(ip, str) or str(ipaddress.IPv4Address(ip)) != ip:
        raise ExecutorError("address is not valid")
    return bid, ip


def steps(verb_id: str, phase: str, params: Mapping[str, Any], connector: Any, ctx: Mapping[str, Any]) -> List[Step]:
    if phase == "test":
        return [_step("test", ctx, "Get-NetFirewallProfile -ErrorAction Stop | Out-Null; 'OK'", "winfw.test")]
    bid, ip = _checked(params)
    count = _step("count", ctx, count_script(bid), "winfw.count_rules")
    if phase in ("precheck", "verify", "read"):
        return [count]
    if phase == "execute":
        if verb_id == "windows_firewall.block_ip":
            return [_step(f"rule_{s}", ctx, block_script(bid, ip, d, s), "winfw.new_rule", changes=True)
                    for d, s in (("Inbound", "in"), ("Outbound", "out"))]
        return [_step("remove", ctx, unblock_script(bid), "winfw.remove_rules", changes=True)]
    raise ExecutorError("phase is not available for this verb")


def _count(results: Mapping[str, Any]) -> int:
    rc, out = rc_out(results.get("count"))
    m = re.search(r"COUNT=(\d{1,2})\s*$", out.strip())
    return int(m.group(1)) if rc == 0 and m else -1


def parse(verb_id: str, phase: str, results: Mapping[str, Any], params: Mapping[str, Any],
          ctx: Dict[str, Any]) -> StepResult:
    ok_key, no_key = _phase_keys(phase)
    if phase == "test":
        rc, out = rc_out(results.get("test"))
        good = rc == 0 and out.strip() == "OK"
        return _ok(ok_key, observed={"reachable": True}) if good else _no(no_key, observed={"rc": rc})
    block = verb_id == "windows_firewall.block_ip"
    if phase == "execute":
        if block:
            rcs = [rc_out(results.get(n))[0] for n in ("rule_in", "rule_out")]
            made = sum(1 for r in rcs if r == 0)
            obs = {"rules_made": made}
            return _ok(ok_key, changed=True, observed=obs) if made == 2 else _no(no_key, changed=made > 0,
                                                                                  observed=obs)
        rc, _ = rc_out(results.get("remove"))
        return _ok(ok_key, changed=True) if rc == 0 else _no(no_key, changed=False)
    n = _count(results)
    if n < 0:
        return _no(no_key)
    obs = {"rules": n}
    if phase == "read":
        return _ok(ok_key, observed={**obs, "counter_move": n < 2})
    if phase == "precheck":
        # Block: the rule names must be free. Unblock: nothing to check (idempotent removal).
        return _ok(ok_key, observed=obs) if (n == 0 or not block) else _no(no_key, observed=obs)
    if block:
        return _ok(ok_key, observed=obs) if n == 2 else _no(no_key, observed=obs)
    return _ok(ok_key, observed=obs) if n == 0 else _no(no_key, observed=obs)
