# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""AWS IAM connector: turn one access key off / on (contract 3.5.1, deviation 3).

Requests go to ``POST https://iam.amazonaws.com/`` (form body ``Action=UpdateAccessKey|ListAccessKeys|
GetAccessKeyLastUsed``, ``Version=2010-05-08``) and are signed with AWS Signature Version 4 (region ``us-east-1``,
service ``iam``) computed with ``hmac`` / ``hashlib`` from the standard library. The secret access key comes from the
vault for one signature and is never placed in argv, an environment, a log or a record. The XML answers are read with
two fixed patterns (no XML parser, no entity expansion); a body with a DOCTYPE or ENTITY declaration is refused.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import quote, urlencode, urlsplit

from axoltek.alerting.connectors.base import Step, status_of
from axoltek.alerting.connectors.graph import _no, _ok, _phase_keys
from axoltek.alerting.executor import ExecutorError, ParamError, StepResult, failed

ENDPOINT = "https://iam.amazonaws.com/"
HOST = "iam.amazonaws.com"
REGION, SERVICE = "us-east-1", "iam"
VERSION = "2010-05-08"
FORM = "application/x-www-form-urlencoded; charset=utf-8"
TEST_VERB = "aws.deactivate_access_key"
_MEMBER = re.compile(r"<member>(.{0,2000}?)</member>", re.S)
_TAG = {k: re.compile(rf"<{k}>([^<]{{0,256}})</{k}>") for k in
        ("AccessKeyId", "Status", "ServiceName", "Region", "LastUsedDate", "UserName")}


# ------------------------------------------------------------------------------------------------ SigV4 ---
def _h(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _mac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def signing_key(secret: str, date: str, region: str = REGION, service: str = SERVICE) -> bytes:
    k = _mac(("AWS4" + secret).encode("utf-8"), date)
    k = _mac(k, region)
    k = _mac(k, service)
    return _mac(k, "aws4_request")


def _canonical_query(query: str) -> str:
    if not query:
        return ""
    pairs = []
    for part in query.split("&"):
        k, _, v = part.partition("=")
        pairs.append((quote(k, safe="-_.~"), quote(v, safe="-_.~")))
    return "&".join(f"{k}={v}" for k, v in sorted(pairs))


def canonical_request(method: str, url: str, headers: Mapping[str, str], payload: bytes) -> Tuple[str, str]:
    """``(canonical_request, signed_headers)`` per the SigV4 rules (headers lower-cased, trimmed, sorted)."""
    u = urlsplit(url)
    path = u.path or "/"
    hdrs = {k.lower().strip(): " ".join(str(v).strip().split()) for k, v in headers.items()}
    names = sorted(hdrs)
    canon_headers = "".join(f"{n}:{hdrs[n]}\n" for n in names)
    signed = ";".join(names)
    req = "\n".join([method.upper(), path, _canonical_query(u.query), canon_headers, signed, _h(payload)])
    return req, signed


def sign(method: str, url: str, headers: Mapping[str, str], payload: bytes, *, access_key_id: str, secret: str,
         amz_date: str, region: str = REGION, service: str = SERVICE) -> Dict[str, str]:
    """The ``Authorization`` header value parts for one request. ``headers`` must include ``host`` and
    ``x-amz-date``. Returns ``{"authorization", "signature", "signed_headers", "string_to_sign"}``."""
    date = amz_date[:8]
    scope = f"{date}/{region}/{service}/aws4_request"
    creq, signed = canonical_request(method, url, headers, payload)
    sts = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, _h(creq.encode("utf-8"))])
    sig = hmac.new(signing_key(secret, date, region, service), sts.encode("utf-8"), hashlib.sha256).hexdigest()
    auth = f"AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, SignedHeaders={signed}, Signature={sig}"
    return {"authorization": auth, "signature": sig, "signed_headers": signed, "string_to_sign": sts}


def sign_headers(step: Step, *, access_key_id: str, secret: Any, now: datetime) -> Dict[str, str]:
    """Headers to add to one IAM request (``X-Amz-Date``, ``Authorization``). ``secret`` is a vault SecretValue."""
    if not re.fullmatch(r"AKIA[A-Z0-9]{16}", access_key_id or ""):
        raise ExecutorError("connector access key id is not valid")
    amz = now.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    host = urlsplit(step.url).hostname or ""
    base = {"content-type": step.content_type, "host": host, "x-amz-date": amz}
    s = sign(step.method, step.url, base, step.body or b"", access_key_id=access_key_id, secret=secret.reveal(),
             amz_date=amz)
    return {"X-Amz-Date": amz, "Authorization": s["authorization"]}


# ------------------------------------------------------------------------------------------------ steps ---
def _form(name: str, fields: Mapping[str, str], *, changes: bool = False) -> Step:
    body = urlencode(dict(fields)).encode("ascii")
    return Step(kind="http", name=name, method="POST", url=ENDPOINT, host=HOST,
                path="/ (Action=" + str(fields.get("Action")) + ")", body=body, body_keys=tuple(sorted(fields)),
                content_type=FORM, auth="sigv4", changes=changes)


def _check_account(params: Mapping[str, Any], connector: Any) -> None:
    acct = str((getattr(connector, "settings", {}) or {}).get("account_id", ""))
    if acct != params.get("account_id"):
        raise ParamError("bad_params", "the key's account does not match the connector")


def steps(verb_id: str, phase: str, params: Mapping[str, Any], connector: Any, ctx: Mapping[str, Any]) -> List[Step]:
    if phase == "test":
        return [_form("user", {"Action": "GetUser", "Version": VERSION})]
    _check_account(params, connector)
    user, key = params["user_name"], params["access_key_id"]
    lst = _form("list", {"Action": "ListAccessKeys", "UserName": user, "Version": VERSION})
    if phase == "precheck":
        out = [lst]
        if verb_id == "aws.deactivate_access_key":
            out.append(_form("last_used", {"Action": "GetAccessKeyLastUsed", "AccessKeyId": key,
                                           "Version": VERSION}))
        return out
    if phase in ("verify", "read"):
        return [lst]
    if phase == "execute":
        status = "Inactive" if verb_id == "aws.deactivate_access_key" else "Active"
        return [_form("update", {"Action": "UpdateAccessKey", "UserName": user, "AccessKeyId": key,
                                 "Status": status, "Version": VERSION}, changes=True)]
    raise ExecutorError("phase is not available for this verb")


def _xml(res: Any) -> Optional[str]:
    try:
        body = bytes(getattr(res, "body", b"") or b"")
        if len(body) > 262144:
            return None
        text = body.decode("utf-8")
    except Exception:
        return None
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        return None
    return text


def key_status(res: Any, key: str) -> Optional[str]:
    text = _xml(res)
    if text is None or status_of(res) != 200:
        return None
    for m in _MEMBER.finditer(text):
        kid = _TAG["AccessKeyId"].search(m.group(1))
        st = _TAG["Status"].search(m.group(1))
        if kid and kid.group(1) == key and st and st.group(1) in ("Active", "Inactive"):
            return st.group(1)
    return None


def _who_uses(res: Any) -> Optional[Dict[str, str]]:
    text = _xml(res)
    if text is None or status_of(res) != 200:
        return None
    out = {}
    for tag, name in (("ServiceName", "service"), ("Region", "region"), ("LastUsedDate", "last_used")):
        m = _TAG[tag].search(text)
        v = m.group(1) if m else ""
        out[name] = v if re.fullmatch(r"[A-Za-z0-9:._ -]{0,64}", v) else ""
    return out


def parse(verb_id: str, phase: str, results: Mapping[str, Any], params: Mapping[str, Any],
          ctx: Dict[str, Any]) -> StepResult:
    ok_key, no_key = _phase_keys(phase)
    if phase == "test":
        st = status_of(results.get("user"))
        return _ok(ok_key, observed={"reachable": True}) if st == 200 else _no(no_key, observed={"http_status": st})
    key = params["access_key_id"]
    off = verb_id == "aws.deactivate_access_key"
    if phase == "execute":
        st = status_of(results.get("update"))
        return _ok(ok_key, changed=True) if st == 200 else _no(no_key, changed=False)
    status = key_status(results.get("list"), key)
    if status is None:
        return _no(no_key)
    obs: Dict[str, Any] = {"key_status": status}
    if phase == "read":
        return _ok(ok_key, observed={**obs, "counter_move": status == "Active"})
    if phase == "precheck":
        if off:
            who = _who_uses(results.get("last_used"))
            if who is not None:
                obs["who_uses_it"] = who
        want = "Active" if off else "Inactive"
        return _ok(ok_key, observed=obs) if status == want else _no(no_key, observed=obs)
    want = "Inactive" if off else "Active"
    return _ok(ok_key, observed=obs) if status == want else _no(no_key, observed=obs)


__all__ = ["sign", "sign_headers", "signing_key", "canonical_request", "steps", "parse", "key_status", "failed"]
