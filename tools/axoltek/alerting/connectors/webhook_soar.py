# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Generic signed webhook to a response platform (SOAR): contain / release one target (3.5.1).

``POST <url>`` with the JSON body ``{"action", "target_kind", "target", "ttl_minutes", "run_id", "ts"}`` and the
headers ``X-Axoltek-Timestamp: <unix>`` and ``X-Axoltek-Signature: sha256=<hex HMAC-SHA256(hmac_secret, ts + "." +
body)>``. The receiver should refuse a timestamp older than a few minutes (replay). Answers larger than 64 KiB or not
JSON are a failed step. :mod:`vpn_generic` uses the same envelope.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, List, Mapping, Optional
from urllib.parse import urlsplit

from axoltek.alerting.connectors.base import Step, json_body, status_of
from axoltek.alerting.connectors.graph import _no, _ok, _phase_keys
from axoltek.alerting.executor import ExecutorError, StepResult

MAX_ANSWER = 64 * 1024
TEST_VERB = "webhook.contain"
URL_FIELD = "url"
_URL = re.compile(r"^https://[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~/-]{0,200})?$")
ACTIONS = ("contain", "release", "status", "terminate", "ping")


def signature_headers(secret: Any, ts: int, body: bytes) -> Dict[str, str]:
    mac = hmac.new(secret.reveal().encode("utf-8"), str(int(ts)).encode("ascii") + b"." + bytes(body),
                   hashlib.sha256).hexdigest()
    return {"X-Axoltek-Timestamp": str(int(ts)), "X-Axoltek-Signature": "sha256=" + mac}


def url_of(connector: Any, field: str) -> tuple:
    u = str((getattr(connector, "settings", {}) or {}).get(field, "")).rstrip("/")
    if not _URL.fullmatch(u):
        raise ExecutorError("connector url is not valid")
    return u, (urlsplit(u).hostname or "").lower(), urlsplit(u).path or "/"


def envelope(action: str, target_kind: Optional[str], target: Optional[str], ttl: Optional[int],
             ctx: Mapping[str, Any]) -> bytes:
    if action not in ACTIONS:
        raise ExecutorError("action is not valid")
    body = {"action": action, "target_kind": target_kind, "target": target, "ttl_minutes": ttl,
            "run_id": str(ctx.get("run_id") or "LR-00000000"), "ts": int(ctx.get("ts") or 0)}
    return json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")


def post(name: str, connector: Any, field: str, body: bytes, *, changes: bool = False) -> Step:
    url, host, _path = url_of(connector, field)
    return Step(kind="http", name=name, method="POST", url=url, host=host, path="/{configured path}", body=body,
                body_keys=("action", "run_id", "target", "target_kind", "ts", "ttl_minutes"),
                content_type="application/json", auth="hmac", changes=changes)


def answer(res: Any) -> Optional[Dict[str, Any]]:
    """The JSON object answer, or None (not 2xx, larger than 64 KiB, not a JSON object)."""
    st = status_of(res)
    if not 200 <= st < 300:
        return None
    doc = json_body(res, max_bytes=MAX_ANSWER)
    return doc if isinstance(doc, dict) else None


def steps(verb_id: str, phase: str, params: Mapping[str, Any], connector: Any, ctx: Mapping[str, Any]) -> List[Step]:
    if phase == "test":
        return [post("ping", connector, URL_FIELD, envelope("ping", None, None, None, ctx))]
    tk, tg = params["target_kind"], params["target"]
    if phase in ("precheck", "verify", "read"):
        return [post("status", connector, URL_FIELD, envelope("status", tk, tg, None, ctx))]
    if phase == "execute":
        act = "contain" if verb_id == "webhook.contain" else "release"
        ttl = params.get("ttl_minutes") if verb_id == "webhook.contain" else None
        return [post("act", connector, URL_FIELD, envelope(act, tk, tg, ttl, ctx), changes=True)]
    raise ExecutorError("phase is not available for this verb")


def _state(doc: Optional[Mapping[str, Any]]) -> Optional[str]:
    if doc is None:
        return None
    s = doc.get("status")
    return s if s in ("contained", "released", "unknown", "ok", "pong") else None


def parse(verb_id: str, phase: str, results: Mapping[str, Any], params: Mapping[str, Any],
          ctx: Dict[str, Any]) -> StepResult:
    ok_key, no_key = _phase_keys(phase)
    if phase == "test":
        doc = answer(results.get("ping"))
        return _ok(ok_key, observed={"reachable": True}) if doc is not None else _no(no_key)
    contain = verb_id == "webhook.contain"
    if phase == "execute":
        st = _state(answer(results.get("act")))
        want = "contained" if contain else "released"
        return _ok(ok_key, changed=True, observed={"status": st}) if st == want else _no(
            no_key, changed=st is not None, observed={"status": st or "invalid"})
    st = _state(answer(results.get("status")))
    if st is None:
        return _no(no_key, observed={"status": "invalid"})
    obs = {"status": st}
    if phase == "read":
        return _ok(ok_key, observed={**obs, "counter_move": contain and st != "contained"})
    if phase == "precheck":
        return _ok(ok_key, observed=obs)
    want = "contained" if contain else "released"
    return _ok(ok_key, observed=obs) if st == want else _no(no_key, observed=obs)
