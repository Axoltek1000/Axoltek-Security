# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Microsoft Defender for Endpoint connector: isolate / release one device (contract 3.5.1).

Fixed global endpoint ``https://api.securitycenter.microsoft.com/api`` (regional endpoints are deferred, contract
deviation 14). The check before reads the device's ``healthStatus``: a device whose sensor is not ``Active``
(``Inactive``, ``ImpairedCommunication``, ``NoSensorData``, ... or no status at all) is not isolated through Defender;
the step reports ``swarm.live.edr_silent_fallback`` and the live executor runs the plan's pre-approved network
fallback instead (or stops when the plan has none).

``lastSeen`` is NOT used as a heartbeat: Microsoft documents it as the time of the last *full device report*, which a
device typically sends about once every 24 hours, so a healthy device is usually hours past it. The isolation is
confirmed by the machine action itself reaching ``Succeeded`` (Defender sets that once the device has applied it);
``Pending`` / ``InProgress`` is checked again within the bounded wait.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta
from typing import Any, Dict, List, Mapping

from axoltek.alerting.connectors.base import Step, json_body, status_of
from axoltek.alerting.connectors.graph import _no, _ok, _phase_keys, _ts
from axoltek.alerting.executor import ExecutorError, StepResult, failed, step_result

API = "https://api.securitycenter.microsoft.com/api"
HOST = "api.securitycenter.microsoft.com"
TEST_VERB = "defender.isolate_machine"
_ACTION_ID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
EDR_SILENT_KEY = "swarm.live.edr_silent_fallback"
HEARTBEAT_WAIT = timedelta(minutes=10)
#: ``healthStatus`` values of the Defender Machine resource; only ``Active`` counts as a reporting sensor.
HEALTH_STATES = ("Active", "Inactive", "ImpairedCommunication", "NoSensorData", "NoSensorDataImpairedCommunication",
                 "Unknown")


def _http(name: str, method: str, template: str, real: str, *, body: Any = None, changes: bool = False) -> Step:
    data = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else None
    return Step(kind="http", name=name, method=method, url=API + real, host=HOST, path="/api" + template, body=data,
                body_keys=tuple(sorted(body)) if isinstance(body, Mapping) else (),
                content_type="application/json" if data is not None else "", auth="defender", changes=changes)


def steps(verb_id: str, phase: str, params: Mapping[str, Any], connector: Any, ctx: Mapping[str, Any]) -> List[Step]:
    if phase == "test":
        return [_http("list", "GET", "/machines?$top=1", "/machines?$top=1")]
    mid = params["machine_id"]
    machine = _http("machine", "GET", "/machines/{machine_id}", f"/machines/{mid}")
    comment = f"Axoltek {ctx.get('run_id') or 'LR-00000000'}"
    if verb_id == "defender.isolate_machine":
        if phase == "precheck":
            return [machine]
        if phase == "execute":
            return [_http("act", "POST", "/machines/{machine_id}/isolate", f"/machines/{mid}/isolate",
                          body={"Comment": comment, "IsolationType": params["isolation_type"]}, changes=True)]
        if phase == "verify":
            return [_action(ctx)]
        if phase == "read":
            return [_http("actions", "GET", "/machineactions?$filter=machineId eq '{machine_id}'&$top=5",
                          f"/machineactions?$filter=machineId%20eq%20'{mid}'&$top=5")]
    if verb_id == "defender.unisolate_machine":
        if phase == "precheck":
            return [machine]
        if phase == "execute":
            return [_http("act", "POST", "/machines/{machine_id}/unisolate", f"/machines/{mid}/unisolate",
                          body={"Comment": comment}, changes=True)]
        if phase == "verify":
            return [_action(ctx)]
    raise ExecutorError("phase is not available for this verb")


def _action(ctx: Mapping[str, Any]) -> Step:
    aid = ctx.get("action_id")
    if not isinstance(aid, str) or not _ACTION_ID.fullmatch(aid):
        if ctx.get("live"):
            raise ExecutorError("no machine action to check")
        aid = "{action_id}"
    return _http("action", "GET", "/machineactions/{action_id}", f"/machineactions/{aid}")


def parse(verb_id: str, phase: str, results: Mapping[str, Any], params: Mapping[str, Any],
          ctx: Dict[str, Any]) -> StepResult:
    ok_key, no_key = _phase_keys(phase)
    if phase == "test":
        st = status_of(results.get("list"))
        return _ok(ok_key, observed={"reachable": True}) if st == 200 else _no(no_key, observed={"http_status": st})
    now = ctx.get("now")
    if phase == "precheck":
        doc = json_body(results.get("machine"))
        if status_of(results.get("machine")) != 200 or not isinstance(doc, dict):
            return _no(no_key)
        if verb_id == "defender.isolate_machine":
            health = doc.get("healthStatus")
            health = health if health in HEALTH_STATES else "unknown"
            if health != "Active":
                ctx["edr_silent"] = True
                return step_result(False, "failed", EDR_SILENT_KEY, observed={"edr_silent": True,
                                                                              "health_status": health})
            return _ok(ok_key, observed={"edr_silent": False, "health_status": health})
        return _ok(ok_key)
    if phase == "execute":
        doc = json_body(results.get("act"))
        st = status_of(results.get("act"))
        aid = doc.get("id") if isinstance(doc, dict) else None
        if st not in (200, 201) or not isinstance(aid, str) or not _ACTION_ID.fullmatch(aid):
            return _no(no_key, changed=st in (200, 201))
        ctx["action_id"] = aid
        ctx["action_at"] = now
        return _ok(ok_key, changed=True)
    if phase == "verify":
        doc = json_body(results.get("action"))
        status = doc.get("status") if isinstance(doc, dict) else None
        obs: Dict[str, Any] = {"action_status": status if status in ("Pending", "InProgress", "Succeeded", "Failed",
                                                                      "TimeOut", "Cancelled") else "unknown"}
        if status != "Succeeded":
            # Pending / InProgress: still running on the device; the live executor checks again (bounded wait).
            obs["pending"] = status in ("Pending", "InProgress")
            return _no(no_key, observed=obs)
        return _ok(ok_key, observed=obs)
    if phase == "read":
        doc = json_body(results.get("actions"))
        vals = doc.get("value") if isinstance(doc, dict) else None
        if not isinstance(vals, list):
            return _no(no_key)
        latest = None
        for v in vals[:50]:
            if not isinstance(v, Mapping) or v.get("type") not in ("Isolate", "Unisolate"):
                continue
            t = _ts(v.get("creationDateTimeUtc"))
            if t is not None and (latest is None or t > latest[0]):
                latest = (t, v.get("type"), v.get("status"))
        lifted = latest is not None and latest[1] == "Unisolate" and latest[2] == "Succeeded"
        return _ok(ok_key, observed={"isolated": not lifted, "counter_move": bool(lifted)})
    return failed()
