# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Generic VPN gateway: end one account's VPN sessions over a signed HTTPS call (3.5.1).

Same envelope and signature as :mod:`webhook_soar` (``POST <base_url>``, ``X-Axoltek-Timestamp``,
``X-Axoltek-Signature``), with ``action`` ``status`` (``{"sessions": <int>}``) or ``terminate``. Ending sessions
cannot be undone; the person simply connects again.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping

from axoltek.alerting.connectors.base import Step
from axoltek.alerting.connectors.graph import _no, _ok, _phase_keys
from axoltek.alerting.connectors.webhook_soar import answer, envelope, post
from axoltek.alerting.executor import ExecutorError, StepResult

TEST_VERB = "vpn.terminate_sessions"
URL_FIELD = "base_url"


def steps(verb_id: str, phase: str, params: Mapping[str, Any], connector: Any, ctx: Mapping[str, Any]) -> List[Step]:
    if phase == "test":
        return [post("ping", connector, URL_FIELD, envelope("ping", None, None, None, ctx))]
    user = params["vpn_user"]
    if phase in ("precheck", "verify"):
        return [post("status", connector, URL_FIELD, envelope("status", "user", user, None, ctx))]
    if phase == "execute":
        return [post("act", connector, URL_FIELD, envelope("terminate", "user", user, None, ctx), changes=True)]
    raise ExecutorError("phase is not available for this verb")


def _sessions(res: Any) -> Any:
    doc = answer(res)
    n = doc.get("sessions") if doc is not None else None
    return n if isinstance(n, int) and not isinstance(n, bool) and 0 <= n <= 100000 else None


def parse(verb_id: str, phase: str, results: Mapping[str, Any], params: Mapping[str, Any],
          ctx: Dict[str, Any]) -> StepResult:
    ok_key, no_key = _phase_keys(phase)
    if phase == "test":
        return _ok(ok_key, observed={"reachable": True}) if answer(results.get("ping")) is not None else _no(no_key)
    if phase == "execute":
        doc = answer(results.get("act"))
        good = doc is not None and doc.get("status") in ("ok", "terminated")
        return _ok(ok_key, changed=True) if good else _no(no_key, changed=False)
    n = _sessions(results.get("status"))
    if n is None:
        return _no(no_key)
    obs = {"sessions": n}
    if phase == "precheck":
        return _ok(ok_key, observed=obs) if n >= 1 else _no(no_key, observed=obs)
    return _ok(ok_key, observed=obs) if n == 0 else _no(no_key, observed=obs)
