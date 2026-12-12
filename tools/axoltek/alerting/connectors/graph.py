# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Microsoft Graph connector (Entra ID + Exchange Online) for the Wave C verbs (contract 3.5.1).

Fixed base ``https://graph.microsoft.com/v1.0`` and fixed path templates; identifiers are already validated by
``executor.validate_params``. The access token comes from the client-credentials flow at
``https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token`` (the client secret appears only in that one POST
body) and lives in process memory only (``executor._TOKEN_CACHE``). ``parse`` keeps only allow-listed fields in
``observed``; no response body is ever stored.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import quote, urlencode

from axoltek.alerting.connectors.base import Step, json_body, sha256_json, status_of
from axoltek.alerting.executor import ExecutorError, StepResult, failed, step_result

GRAPH = "https://graph.microsoft.com/v1.0"
HOST = "graph.microsoft.com"
LOGIN = "https://login.microsoftonline.com"
LOGIN_HOST = "login.microsoftonline.com"
RESOURCES = {"graph": "https://graph.microsoft.com/.default",
             "defender": "https://api.securitycenter.microsoft.com/.default"}
TEST_VERB = "entra.disable_user"
JSON = "application/json"
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
#: Graph authentication method types -> the path segment used to delete / add them.
METHOD_TYPES = {"#microsoft.graph.phoneAuthenticationMethod": "phoneMethods",
                "#microsoft.graph.emailAuthenticationMethod": "emailMethods",
                "#microsoft.graph.microsoftAuthenticatorAuthenticationMethod": "microsoftAuthenticatorMethods",
                "#microsoft.graph.fido2AuthenticationMethod": "fido2Methods",
                "#microsoft.graph.softwareOathAuthenticationMethod": "softwareOathMethods",
                "#microsoft.graph.windowsHelloForBusinessAuthenticationMethod": "windowsHelloForBusinessMethods",
                "#microsoft.graph.temporaryAccessPassAuthenticationMethod": "temporaryAccessPassMethods"}
RESTORABLE = ("phoneMethods", "emailMethods")
_PHONE = re.compile(r"^\+[0-9][0-9 ]{3,24}$")
_PHONE_TYPES = ("mobile", "alternateMobile", "office")
_EMAIL = re.compile(r"^[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,63}$")
_RULE_KEYS = ("displayName", "sequence", "isEnabled", "conditions", "actions", "exceptions")
_GRANT_SCOPE = re.compile(r"^[A-Za-z0-9._ -]{1,1000}$")
_MAX_RULE_BYTES = 16384


# ------------------------------------------------------------------------------------------------ token ---
def token_step(tenant_id: str, client_id: str, secret: Any, scope: str) -> Step:
    if not _UUID.fullmatch(str(tenant_id)) or not _UUID.fullmatch(str(client_id)) or scope not in RESOURCES.values():
        raise ExecutorError("token request values are not valid")
    body = urlencode({"client_id": client_id, "client_secret": secret.reveal(), "scope": scope,
                      "grant_type": "client_credentials"}).encode("ascii")
    return Step(kind="http", name="token", method="POST", url=f"{LOGIN}/{tenant_id}/oauth2/v2.0/token",
                host=LOGIN_HOST, path="/{tenant_id}/oauth2/v2.0/token", body=body,
                body_keys=("client_id", "client_secret", "scope", "grant_type"),
                content_type="application/x-www-form-urlencoded")


def parse_token(res: Any) -> Tuple[Optional[Any], int]:
    """``(SecretValue(access_token) | None, expires_in seconds)``."""
    if status_of(res) != 200:
        return None, 0
    doc = json_body(res, max_bytes=65536)
    if not isinstance(doc, dict):
        return None, 0
    tok = doc.get("access_token")
    exp = doc.get("expires_in")
    try:
        exp_s = int(exp)
    except (TypeError, ValueError):
        exp_s = 0
    if not isinstance(tok, str) or not tok or len(tok) > 16384 or any(ord(c) < 33 for c in tok):
        return None, 0
    from axoltek.alerting.vault_bridge import SecretValue
    return SecretValue(tok), max(0, min(exp_s, 24 * 3600))


# --------------------------------------------------------------------------------------------- helpers ---
def _u(user: str) -> str:
    return quote(user, safe="@")


def _http(name: str, method: str, template: str, real: str, *, body: Any = None, changes: bool = False,
          auth: str = "graph") -> Step:
    data = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else None
    keys = tuple(sorted(body)) if isinstance(body, Mapping) else ()
    return Step(kind="http", name=name, method=method, url=GRAPH + real, host=HOST, path="/v1.0" + template,
                body=data, body_keys=keys, content_type=JSON if data is not None else "", auth=auth, changes=changes)


def _ts(v: Any) -> Optional[datetime]:
    if not isinstance(v, str) or len(v) > 40:
        return None
    s = v.strip().replace("Z", "+00:00")
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?(\+00:00)$", s)
    if not m:
        return None
    try:
        return datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _ok(key: str, *, changed: Optional[bool] = None, observed: Optional[Mapping[str, Any]] = None) -> StepResult:
    return step_result(True, "ok", key, changed=changed, observed=observed)


def _no(key: str, *, changed: Optional[bool] = None, observed: Optional[Mapping[str, Any]] = None) -> StepResult:
    return step_result(False, "failed", key, changed=changed, observed=observed)


_PRE_OK, _PRE_NO = "swarm.live.step.precheck_ok", "swarm.live.step.precheck_failed"
_EX_OK, _EX_NO = "swarm.live.step.executed", "swarm.live.step.failed"
_VE_OK, _VE_NO = "swarm.live.step.verified", "swarm.live.step.verify_failed"


def _phase_keys(phase: str) -> Tuple[str, str]:
    return {"precheck": (_PRE_OK, _PRE_NO), "execute": (_EX_OK, _EX_NO), "verify": (_VE_OK, _VE_NO),
            "test": ("swarm.live.connector_tested", _EX_NO),
            "read": ("swarm.live.watch.started", _EX_NO)}.get(phase, (_EX_OK, _EX_NO))


def _rule_body(rule: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    out = {k: rule[k] for k in _RULE_KEYS if k in rule}
    if not isinstance(out.get("displayName"), str):
        return None
    if len(json.dumps(out)) > _MAX_RULE_BYTES:
        return None
    return out


def _rule_hash(rule: Mapping[str, Any]) -> str:
    return sha256_json({"conditions": rule.get("conditions"), "actions": rule.get("actions")})


def _grant_body(g: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    cid, rid, pid = g.get("clientId"), g.get("resourceId"), g.get("principalId")
    ct, scope = g.get("consentType"), g.get("scope")
    if not (isinstance(cid, str) and _UUID.fullmatch(cid) and isinstance(rid, str) and _UUID.fullmatch(rid)):
        return None
    if ct not in ("AllPrincipals", "Principal"):
        return None
    if ct == "Principal" and not (isinstance(pid, str) and _UUID.fullmatch(pid)):
        return None
    if not isinstance(scope, str) or not _GRANT_SCOPE.fullmatch(scope):
        return None
    out = {"clientId": cid, "consentType": ct, "resourceId": rid, "scope": scope}
    if ct == "Principal":
        out["principalId"] = pid
    return out


# ------------------------------------------------------------------------------------------------ steps ---
def steps(verb_id: str, phase: str, params: Mapping[str, Any], connector: Any, ctx: Mapping[str, Any]) -> List[Step]:
    p = params
    if phase == "test":
        return [_http("org", "GET", "/organization?$select=id", "/organization?$select=id")]
    if verb_id in ("entra.disable_user", "entra.enable_user"):
        u = _u(p["user"])
        get = _http("get", "GET", "/users/{user}?$select=id,accountEnabled", f"/users/{u}?$select=id,accountEnabled")
        if phase in ("precheck", "verify", "read"):
            return [get]
        if phase == "execute":
            return [_http("patch", "PATCH", "/users/{user}", f"/users/{u}",
                          body={"accountEnabled": verb_id == "entra.enable_user"}, changes=True)]
    if verb_id in ("entra.disable_service_principal", "entra.enable_service_principal"):
        o = p["object_id"]
        get = _http("get", "GET", "/servicePrincipals/{object_id}?$select=id,accountEnabled",
                    f"/servicePrincipals/{o}?$select=id,accountEnabled")
        if phase in ("precheck", "verify", "read"):
            return [get]
        if phase == "execute":
            return [_http("patch", "PATCH", "/servicePrincipals/{object_id}", f"/servicePrincipals/{o}",
                          body={"accountEnabled": verb_id == "entra.enable_service_principal"}, changes=True)]
    if verb_id == "entra.revoke_sessions":
        u = _u(p["user"])
        if phase == "precheck":
            return [_http("get", "GET", "/users/{user}?$select=id", f"/users/{u}?$select=id")]
        if phase == "execute":
            return [_http("revoke", "POST", "/users/{user}/revokeSignInSessions",
                          f"/users/{u}/revokeSignInSessions", changes=True)]
        if phase == "verify":
            return [_http("get", "GET", "/users/{user}?$select=signInSessionsValidFromDateTime",
                          f"/users/{u}?$select=signInSessionsValidFromDateTime")]
    if verb_id == "entra.remove_mfa_methods":
        u = _u(p["user"])
        lst = _http("list", "GET", "/users/{user}/authentication/methods", f"/users/{u}/authentication/methods")
        if phase in ("precheck", "verify", "read"):
            return [lst]
        if phase == "execute":
            types = ctx.get("method_types") or {}
            out = []
            for i, mid in enumerate(p["method_ids"]):
                seg = types.get(mid)
                if seg is None:
                    if ctx.get("live"):
                        raise ExecutorError("the check before must run first")
                    seg = "methods"
                out.append(_http(f"del{i}", "DELETE", "/users/{user}/authentication/{method_type}/{method_id}",
                                 f"/users/{u}/authentication/{seg}/{quote(mid, safe='')}", changes=True))
            return out
    if verb_id == "entra.restore_mfa_methods":
        u = _u(p["user"])
        lst = _http("list", "GET", "/users/{user}/authentication/methods", f"/users/{u}/authentication/methods")
        if phase == "precheck":
            return [lst]
        if phase == "verify":
            return [lst]
        if phase == "execute":
            snap = ctx.get("snapshot") or {}
            out = []
            for i, it in enumerate(_restorable(snap)):
                seg, body = it
                out.append(_http(f"add{i}", "POST", "/users/{user}/authentication/" + seg,
                                 f"/users/{u}/authentication/{seg}", body=body, changes=True))
            if not out and not ctx.get("live"):
                out.append(_http("add0", "POST", "/users/{user}/authentication/phoneMethods",
                                 f"/users/{u}/authentication/phoneMethods",
                                 body={"phoneNumber": "", "phoneType": ""}, changes=True))
            return out
    if verb_id == "exchange.delete_inbox_rule":
        u = _u(p["user"])
        base_t, base_r = "/users/{user}/mailFolders/inbox/messageRules", f"/users/{u}/mailFolders/inbox/messageRules"
        if phase == "read":
            return [_http("list", "GET", base_t, base_r)]
        per = []
        for i, rid in enumerate(p["rule_ids"]):
            r = quote(rid, safe="")
            if phase in ("precheck", "verify"):
                per.append(_http(f"get{i}", "GET", base_t + "/{rule_id}", f"{base_r}/{r}"))
            elif phase == "execute":
                per.append(_http(f"del{i}", "DELETE", base_t + "/{rule_id}", f"{base_r}/{r}", changes=True))
        return per
    if verb_id == "exchange.restore_inbox_rule":
        u = _u(p["user"])
        base_t, base_r = "/users/{user}/mailFolders/inbox/messageRules", f"/users/{u}/mailFolders/inbox/messageRules"
        if phase in ("precheck", "verify"):
            return [_http("list", "GET", base_t, base_r)]
        if phase == "execute":
            rules = [r for r in ((ctx.get("snapshot") or {}).get("items") or []) if isinstance(r, Mapping)]
            out = []
            for i, rule in enumerate(rules[:10]):
                body = _rule_body(rule.get("rule") or {})
                if body is not None:
                    out.append(_http(f"add{i}", "POST", base_t, base_r, body=body, changes=True))
            if not out and not ctx.get("live"):
                out.append(_http("add0", "POST", base_t, base_r, body={k: None for k in _RULE_KEYS}, changes=True))
            return out
    if verb_id == "entra.revoke_oauth_grant":
        g = quote(p["grant_id"], safe="")
        if phase in ("precheck", "verify"):
            return [_http("get", "GET", "/oauth2PermissionGrants/{grant_id}", f"/oauth2PermissionGrants/{g}")]
        if phase == "execute":
            return [_http("del", "DELETE", "/oauth2PermissionGrants/{grant_id}", f"/oauth2PermissionGrants/{g}",
                          changes=True)]
        if phase == "read":
            client = (ctx.get("baseline") or {}).get("client_id")
            if not isinstance(client, str) or not _UUID.fullmatch(client):
                raise ExecutorError("watch baseline is not valid")
            return [_http("list", "GET", "/oauth2PermissionGrants?$filter=clientId eq '{client_id}'",
                          "/oauth2PermissionGrants?$filter=" + quote(f"clientId eq '{client.lower()}'", safe="=$'"))]
    if verb_id == "entra.restore_oauth_grant":
        snap = ctx.get("snapshot") or {}
        items = [g for g in (snap.get("items") or []) if isinstance(g, Mapping)]
        body = _grant_body(items[0]) if items else None
        if phase == "precheck":
            return [_http("org", "GET", "/organization?$select=id", "/organization?$select=id")]
        if phase == "execute":
            if body is None and ctx.get("live"):
                raise ExecutorError("snapshot is not valid")
            return [_http("add", "POST", "/oauth2PermissionGrants", "/oauth2PermissionGrants",
                          body=body or {"clientId": "", "consentType": "", "resourceId": "", "scope": ""},
                          changes=True)]
        if phase == "verify":
            if body is None:
                if ctx.get("live"):
                    raise ExecutorError("snapshot is not valid")
                return [_http("list", "GET", "/oauth2PermissionGrants?$filter=clientId eq '{client_id}'",
                              "/oauth2PermissionGrants")]
            return [_http("list", "GET", "/oauth2PermissionGrants?$filter=clientId eq '{client_id}'",
                          "/oauth2PermissionGrants?$filter=" + quote(f"clientId eq '{body['clientId'].lower()}'",
                                                                     safe="=$'"))]
    raise ExecutorError("phase is not available for this verb")


def _restorable(snap: Mapping[str, Any]) -> List[Tuple[str, Dict[str, Any]]]:
    out: List[Tuple[str, Dict[str, Any]]] = []
    for it in (snap.get("items") or [])[:10]:
        if not isinstance(it, Mapping):
            continue
        seg = it.get("type")
        if seg == "phoneMethods" and isinstance(it.get("phoneNumber"), str) and _PHONE.fullmatch(it["phoneNumber"]) \
                and it.get("phoneType") in _PHONE_TYPES:
            out.append((seg, {"phoneNumber": it["phoneNumber"], "phoneType": it["phoneType"]}))
        elif seg == "emailMethods" and isinstance(it.get("emailAddress"), str) and _EMAIL.fullmatch(it["emailAddress"]):
            out.append((seg, {"emailAddress": it["emailAddress"]}))
    return out


# ------------------------------------------------------------------------------------------------ parse ---
def _values(res: Any) -> Optional[List[Mapping[str, Any]]]:
    doc = json_body(res)
    if not isinstance(doc, dict) or not isinstance(doc.get("value"), list):
        return None
    return [v for v in doc["value"][:500] if isinstance(v, Mapping)]


def parse(verb_id: str, phase: str, results: Mapping[str, Any], params: Mapping[str, Any],
          ctx: Dict[str, Any]) -> StepResult:
    ok_key, no_key = _phase_keys(phase)
    if phase == "test":
        st = status_of(results.get("org"))
        return _ok(ok_key, observed={"reachable": True}) if st == 200 else _no(no_key, observed={"http_status": st})
    if verb_id in ("entra.disable_user", "entra.enable_user", "entra.disable_service_principal",
                   "entra.enable_service_principal"):
        target_enabled = verb_id.endswith(("enable_user", "enable_service_principal"))
        if phase == "execute":
            st = status_of(results.get("patch"))
            return _ok(ok_key, changed=True) if st in (200, 204) else _no(no_key, changed=False)
        doc = json_body(results.get("get"))
        val = doc.get("accountEnabled") if isinstance(doc, dict) else None
        if not isinstance(val, bool) or status_of(results.get("get")) != 200:
            return _no(no_key)
        obs = {"accountEnabled": val}
        if phase == "read":
            return _ok(ok_key, observed={**obs, "counter_move": val is True})
        if phase == "precheck":
            # Disable needs the account on now; enable needs it off now.
            return _ok(ok_key, observed=obs) if val is (not target_enabled) else _no(no_key, observed=obs)
        return _ok(ok_key, observed=obs) if val is target_enabled else _no(no_key, observed=obs)
    if verb_id == "entra.revoke_sessions":
        if phase == "precheck":
            return _ok(ok_key) if status_of(results.get("get")) == 200 else _no(no_key)
        if phase == "execute":
            st = status_of(results.get("revoke"))
            return _ok(ok_key, changed=True) if st in (200, 204) else _no(no_key, changed=False)
        doc = json_body(results.get("get"))
        when = _ts(doc.get("signInSessionsValidFromDateTime")) if isinstance(doc, dict) else None
        since = ctx.get("since")
        if when is None or not isinstance(since, datetime):
            return _no(no_key)
        good = when >= since - timedelta(seconds=60)
        return _ok(ok_key, observed={"sessions_revoked": True}) if good else _no(no_key,
                                                                                 observed={"sessions_revoked": False})
    if verb_id == "entra.remove_mfa_methods":
        if phase == "execute":
            n = len(params["method_ids"])
            good = sum(1 for i in range(n) if status_of(results.get(f"del{i}")) in (200, 204))
            obs = {"removed": good, "requested": n}
            if good == n:
                return _ok(ok_key, changed=True, observed=obs)
            return _no(no_key, changed=good > 0, observed=obs)
        vals = _values(results.get("list"))
        if vals is None:
            return _no(no_key)
        ids = {str(v.get("id")): v for v in vals if isinstance(v.get("id"), str)}
        if phase == "read":
            sha = sha256_json(sorted(ids))
            base = ctx.get("baseline") or {}
            grew = len(ids) > int(base.get("count") or 0) and sha != base.get("ids_sha256")
            return _ok(ok_key, observed={"count": len(ids), "ids_sha256": sha, "counter_move": bool(grew)})
        if phase == "verify":
            left = [m for m in params["method_ids"] if m in ids]
            obs = {"still_present": len(left), "count": len(ids), "ids_sha256": sha256_json(sorted(ids))}
            return _ok(ok_key, observed=obs) if not left else _no(no_key, observed=obs)
        # precheck: every listed id exists, has a known type and was created at or after added_since.
        since = _ts(params["added_since"])
        types: Dict[str, str] = {}
        items = []
        for mid in params["method_ids"]:
            m = ids.get(mid)
            if m is None:
                return _no(no_key, observed={"missing": 1})
            seg = METHOD_TYPES.get(str(m.get("@odata.type") or ""))
            created = _ts(m.get("createdDateTime"))
            if seg is None or created is None or since is None or created < since:
                return step_result(False, "refused", "swarm.live.refuse.not_attacker_added")
            types[mid] = seg
            item: Dict[str, Any] = {"id": mid, "type": seg}
            if seg == "phoneMethods":
                item.update({"phoneNumber": m.get("phoneNumber"), "phoneType": m.get("phoneType")})
            elif seg == "emailMethods":
                item["emailAddress"] = m.get("emailAddress")
            items.append(item)
        ctx["method_types"] = types
        ctx["snapshot_data"] = {"items": items}
        restorable = sum(1 for it in items if it["type"] in RESTORABLE)
        return _ok(ok_key, observed={"methods": len(items), "restorable": restorable,
                                     "must_register_again": len(items) - restorable})
    if verb_id == "entra.restore_mfa_methods":
        snap = ctx.get("snapshot") or {}
        want = _restorable(snap)
        again = sum(1 for it in (snap.get("items") or []) if isinstance(it, Mapping)
                    and it.get("type") not in RESTORABLE)
        if phase == "precheck":
            return _ok(ok_key) if _values(results.get("list")) is not None else _no(no_key)
        if phase == "execute":
            good = sum(1 for i in range(len(want)) if status_of(results.get(f"add{i}")) in (200, 201))
            obs = {"restored": good, "must_register_again": again}
            return _ok(ok_key, changed=good > 0, observed=obs) if good == len(want) else _no(
                no_key, changed=good > 0, observed=obs)
        vals = _values(results.get("list"))
        if vals is None:
            return _no(no_key)
        have_phone = {str(v.get("phoneNumber")) for v in vals if v.get("phoneNumber")}
        have_mail = {str(v.get("emailAddress")).lower() for v in vals if v.get("emailAddress")}
        missing = 0
        for seg, body in want:
            if seg == "phoneMethods" and body["phoneNumber"] not in have_phone:
                missing += 1
            if seg == "emailMethods" and body["emailAddress"].lower() not in have_mail:
                missing += 1
        obs = {"restored": len(want) - missing, "must_register_again": again}
        return _ok(ok_key, observed=obs) if missing == 0 else _no(no_key, observed=obs)
    if verb_id == "exchange.delete_inbox_rule":
        n = len(params["rule_ids"])
        if phase == "read":
            vals = _values(results.get("list"))
            if vals is None:
                return _no(no_key)
            ids = sorted(str(v.get("id")) for v in vals if isinstance(v.get("id"), str))
            sha = sha256_json(ids)
            base = ctx.get("baseline") or {}
            grew = len(ids) > int(base.get("count") or 0) and sha != base.get("ids_sha256")
            return _ok(ok_key, observed={"count": len(ids), "ids_sha256": sha, "counter_move": bool(grew)})
        if phase == "precheck":
            items = []
            for i, rid in enumerate(params["rule_ids"]):
                doc = json_body(results.get(f"get{i}"))
                if status_of(results.get(f"get{i}")) != 200 or not isinstance(doc, dict):
                    return _no(no_key, observed={"missing": 1})
                body = _rule_body(doc)
                if body is None:
                    return _no(no_key)
                items.append({"id": rid, "rule": body})
            ctx["snapshot_data"] = {"items": items}
            return _ok(ok_key, observed={"rules": n})
        if phase == "execute":
            good = sum(1 for i in range(n) if status_of(results.get(f"del{i}")) in (200, 204))
            obs = {"removed": good, "requested": n}
            return _ok(ok_key, changed=True, observed=obs) if good == n else _no(no_key, changed=good > 0,
                                                                                  observed=obs)
        gone = sum(1 for i in range(n) if status_of(results.get(f"get{i}")) == 404)
        obs = {"still_present": n - gone}
        return _ok(ok_key, observed=obs) if gone == n else _no(no_key, observed=obs)
    if verb_id == "exchange.restore_inbox_rule":
        rules = [r for r in ((ctx.get("snapshot") or {}).get("items") or []) if isinstance(r, Mapping)]
        bodies = [b for b in (_rule_body(r.get("rule") or {}) for r in rules[:10]) if b is not None]
        if phase == "precheck":
            return _ok(ok_key) if _values(results.get("list")) is not None else _no(no_key)
        if phase == "execute":
            good = sum(1 for i in range(len(bodies)) if status_of(results.get(f"add{i}")) in (200, 201))
            obs = {"restored": good}
            return _ok(ok_key, changed=good > 0, observed=obs) if good == len(bodies) and bodies else _no(
                no_key, changed=good > 0, observed=obs)
        vals = _values(results.get("list"))
        if vals is None:
            return _no(no_key)
        have = {_rule_hash(v) for v in vals}
        missing = sum(1 for b in bodies if _rule_hash(b) not in have)
        obs = {"restored": len(bodies) - missing}
        return _ok(ok_key, observed=obs) if missing == 0 and bodies else _no(no_key, observed=obs)
    if verb_id == "entra.revoke_oauth_grant":
        if phase == "precheck":
            doc = json_body(results.get("get"))
            body = _grant_body(doc) if isinstance(doc, dict) and status_of(results.get("get")) == 200 else None
            if body is None:
                return _no(no_key)
            ctx["snapshot_data"] = {"items": [body]}
            ctx["client_id"] = body["clientId"].lower()
            return _ok(ok_key, observed={"clientId": body["clientId"].lower()})
        if phase == "execute":
            st = status_of(results.get("del"))
            return _ok(ok_key, changed=True) if st in (200, 204) else _no(no_key, changed=False)
        if phase == "verify":
            st = status_of(results.get("get"))
            return _ok(ok_key, observed={"present": False}) if st == 404 else _no(no_key, observed={"present": True})
        vals = _values(results.get("list"))
        if vals is None:
            return _no(no_key)
        return _ok(ok_key, observed={"count": len(vals), "counter_move": len(vals) > 0})
    if verb_id == "entra.restore_oauth_grant":
        items = [g for g in ((ctx.get("snapshot") or {}).get("items") or []) if isinstance(g, Mapping)]
        want = _grant_body(items[0]) if items else None
        if phase == "precheck":
            return _ok(ok_key) if status_of(results.get("org")) == 200 else _no(no_key)
        if phase == "execute":
            st = status_of(results.get("add"))
            return _ok(ok_key, changed=True) if st in (200, 201) else _no(no_key, changed=False)
        vals = _values(results.get("list"))
        if vals is None or want is None:
            return _no(no_key)
        hit = any(str(v.get("resourceId", "")).lower() == want["resourceId"].lower()
                  and str(v.get("scope", "")) == want["scope"]
                  and (want["consentType"] != "Principal"
                       or str(v.get("principalId", "")).lower() == want["principalId"].lower()) for v in vals)
        return _ok(ok_key, observed={"present": True}) if hit else _no(no_key, observed={"present": False})
    return failed()
