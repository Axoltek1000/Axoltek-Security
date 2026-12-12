# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""OPNsense connector: add / remove one address in a firewall alias over the HTTPS API (3.5.1).

The endpoints are the existing alias utility ones (``/api/firewall/alias_util/{add,delete,list}/{alias}``) on the
connector's ``base_url``; the alias name comes from the connector settings (``^[A-Za-z0-9_]{1,31}$``). Basic auth is
built from the vault's ``api_key`` / ``api_secret`` for one request only. OPNsense has no per-entry expiry, so
``live_executor.expire_due`` removes the address at the block's end time (or tells a person when live mode is off).
"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any, Dict, List, Mapping
from urllib.parse import urlsplit

from axoltek.alerting.connectors.base import Step, json_body, status_of
from axoltek.alerting.connectors.graph import _no, _ok, _phase_keys
from axoltek.alerting.executor import ExecutorError, StepResult

TEST_VERB = "opnsense.block_ip"
_ALIAS = re.compile(r"^[A-Za-z0-9_]{1,31}$")
_BASE = re.compile(r"^https://[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?$")


def _cfg(connector: Any) -> tuple:
    s = getattr(connector, "settings", {}) or {}
    base, alias = str(s.get("base_url", "")).rstrip("/"), str(s.get("alias", ""))
    if not _BASE.fullmatch(base) or not _ALIAS.fullmatch(alias):
        raise ExecutorError("connector settings are not valid")
    return base, alias, (urlsplit(base).hostname or "").lower()


def _target(verb_id: str, params: Mapping[str, Any]) -> str:
    ip = params.get("host_ip") if verb_id.startswith("network.") else params.get("ip")
    if not isinstance(ip, str) or str(ipaddress.IPv4Address(ip)) != ip:
        raise ExecutorError("address is not valid")
    return ip


def steps(verb_id: str, phase: str, params: Mapping[str, Any], connector: Any, ctx: Mapping[str, Any]) -> List[Step]:
    base, alias, host = _cfg(connector)
    lst = Step(kind="http", name="list", method="GET", url=f"{base}/api/firewall/alias_util/list/{alias}",
               host=host, path="/api/firewall/alias_util/list/{alias}", auth="basic")
    if phase in ("test", "precheck", "verify", "read"):
        return [lst]
    if phase == "execute":
        op = "add" if verb_id in ("opnsense.block_ip", "network.isolate_host") else "delete"
        body = json.dumps({"address": _target(verb_id, params)}, separators=(",", ":")).encode("utf-8")
        return [Step(kind="http", name=op, method="POST", url=f"{base}/api/firewall/alias_util/{op}/{alias}",
                     host=host, path="/api/firewall/alias_util/" + op + "/{alias}", body=body,
                     body_keys=("address",), content_type="application/json", auth="basic", changes=True)]
    raise ExecutorError("phase is not available for this verb")


def alias_contains(res: Any, ip: str) -> Any:
    """True / False when the listing could be read, None otherwise."""
    doc = json_body(res)
    if status_of(res) != 200 or not isinstance(doc, dict) or not isinstance(doc.get("rows"), list):
        return None
    for row in doc["rows"][:100000]:
        v = row.get("ip") if isinstance(row, Mapping) else row
        if isinstance(v, str) and v.split("/")[0] == ip:
            return True
    return False


def parse(verb_id: str, phase: str, results: Mapping[str, Any], params: Mapping[str, Any],
          ctx: Dict[str, Any]) -> StepResult:
    ok_key, no_key = _phase_keys(phase)
    if phase == "test":
        st = status_of(results.get("list"))
        return _ok(ok_key, observed={"reachable": True}) if st == 200 else _no(no_key, observed={"http_status": st})
    block = verb_id in ("opnsense.block_ip", "network.isolate_host")
    if phase == "execute":
        res = results.get("add" if block else "delete")
        doc = json_body(res, max_bytes=65536)
        st = status_of(res)
        good = st == 200 and isinstance(doc, dict) and str(doc.get("status", "")).lower() in ("done", "ok", "")
        return _ok(ok_key, changed=True) if good else _no(no_key, changed=False, observed={"http_status": st})
    present = alias_contains(results.get("list"), _target(verb_id, params))
    if present is None:
        return _no(no_key)
    obs = {"present": present}
    if phase == "read":
        return _ok(ok_key, observed={**obs, "counter_move": not present})
    if phase == "precheck":
        return _ok(ok_key, observed=obs) if (not present or not block) else _no(no_key, observed=obs)
    return _ok(ok_key, observed=obs) if present is block else _no(no_key, observed=obs)
