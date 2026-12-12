# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Demo / test data for Wave C live containment (docs/dev/MILESTONE2-WAVE-C-CONTRACT.md 3.10 and 8.2).

* :class:`FakeEstate` is a small in-memory stand-in for every system the connectors talk to (Microsoft Graph,
  Defender, AWS IAM, OPNsense, a VPN gateway, a response platform, this computer's firewall, an nft host and Active
  Directory). :func:`mock_routes` / :func:`mock_script` turn it into the answers of
  :class:`~axoltek.alerting.connectors.base.MockTransport` / ``MockRunner``: nothing ever leaves this computer and no
  process is started.
* :func:`make_demo_live` builds a complete demo engagement (scope with an Active Defence block, approvers on
  simulated phones, a test-key vault, a sealed war room) inside the system temp folder only.

Only reserved example data is used: example.com, 192.0.2.0/24, 198.51.100.0/24 (internal demo hosts), the documented
AWS example account and the public address ``81.2.69.160`` (a block target must be a public address; the
documentation ranges are refused by the never-block rules on purpose).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union
from urllib.parse import parse_qs, unquote, urlsplit

PathLike = Union[str, Path]

TENANT = "00000000-0000-0000-0000-000000000001"
AWS_ACCOUNT = "111122223333"
#: A synthetic access key id (AWS documentation style; written in two parts so the release leak scanner, which
#: looks for real-looking key ids, does not flag this test value).
AWS_KEY = "AKIA" + "EXAMPLE000000009"
AWS_USER = "build-bot"
USER = "user.one@example.com"
SP_ID = "11111111-2222-3333-4444-555555555555"
GRANT_ID = "grant-0001"
GRANT_CLIENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
GRANT_RESOURCE = "99999999-8888-7777-6666-555555555555"
MACHINE_ID = "0123456789abcdef0123456789abcdef01234567"
MACHINE_IP = "192.0.2.20"
NFT_HOST = "192.0.2.10"
BLOCK_IP = "81.2.69.160"
VPN_USER = "user.one@example.com"
SAM = "userone"
METHOD_IDS = ["m-attacker-1"]
RULE_IDS = ["rule-attacker-1"]
CONNECTOR_HOSTS = ["graph.microsoft.com", "login.microsoftonline.com", "api.securitycenter.microsoft.com",
                   "iam.amazonaws.com", "fw.example.com", "vpn.example.com", "soar.example.com", NFT_HOST]
PERMISSIONS = ["identity.disable", "identity.sessions", "identity.mfa", "mail.rules", "oauth.grants",
               "identity.service_principals", "cloud.keys", "network.block", "endpoint.isolate", "vpn.sessions",
               "soar.webhook"]


def _host_key_blob() -> str:
    raw = b"ssh-ed25519"
    body = len(raw).to_bytes(4, "big") + raw + (32).to_bytes(4, "big") + hashlib.sha256(b"axoltek-demo-host").digest()
    return base64.b64encode(body).decode("ascii")


HOST_KEY_BLOB = _host_key_blob()
HOST_KEY_PIN = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(HOST_KEY_BLOB)).digest()
                                            ).decode("ascii").rstrip("=")


def _in_temp(eng: PathLike) -> Path:
    p = Path(os.path.realpath(str(eng)))
    root = os.path.normcase(os.path.realpath(tempfile.gettempdir()))
    if not os.path.normcase(str(p)).startswith(root.rstrip("\\/") + os.sep):
        raise ValueError("demo fixtures only run in an engagement inside the system temp folder")
    p.mkdir(parents=True, exist_ok=True)
    return p


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _now(now: Optional[datetime]) -> datetime:
    n = now if isinstance(now, datetime) and now.tzinfo is not None else datetime.now(timezone.utc)
    return n.astimezone(timezone.utc).replace(microsecond=0)


# ------------------------------------------------------------------------------------- the fake estate ---
class FakeEstate:
    """State of every simulated system. Attributes can be changed by a test to script a failure
    (``fail`` = set of ``"<system>.<operation>"`` names that answer an error) or a counter-move."""

    def __init__(self, now: Optional[datetime] = None):
        n = _now(now)
        self.now = n
        self.fail: set = set()
        #: operations that answer success but change nothing (a read-back then disagrees)
        self.silent: set = set()
        #: MFA method ids whose removal fails (partial failure of one step)
        self.fail_method_ids: set = set()
        self.edr_silent = False
        #: status a new Defender machine action reports ("Pending" / "InProgress" script a slow isolation)
        self.action_status: Optional[str] = None
        self.users: Dict[str, Dict[str, Any]] = {USER: {"accountEnabled": True,
                                                        "validFrom": _iso(n - timedelta(days=30))}}
        self.sps: Dict[str, bool] = {SP_ID: True}
        self.methods: Dict[str, List[Dict[str, Any]]] = {USER: [
            {"id": "m-old-1", "@odata.type": "#microsoft.graph.phoneAuthenticationMethod",
             "createdDateTime": _iso(n - timedelta(days=200)), "phoneNumber": "+1 5550100", "phoneType": "mobile"},
            {"id": METHOD_IDS[0], "@odata.type": "#microsoft.graph.phoneAuthenticationMethod",
             "createdDateTime": _iso(n - timedelta(minutes=20)), "phoneNumber": "+1 5550199",
             "phoneType": "mobile"}]}
        self.rules: Dict[str, Dict[str, Dict[str, Any]]] = {USER: {RULE_IDS[0]: {
            "id": RULE_IDS[0], "displayName": "move all", "sequence": 1, "isEnabled": True,
            "conditions": {"bodyContains": ["invoice"]}, "actions": {"moveToFolder": "RSS"}}}}
        self.grants: Dict[str, Dict[str, Any]] = {GRANT_ID: {
            "id": GRANT_ID, "clientId": GRANT_CLIENT, "consentType": "AllPrincipals", "resourceId": GRANT_RESOURCE,
            "scope": "Mail.Read"}}
        # Like the real API: lastSeen is the last FULL report (about once a day), healthStatus says if the sensor
        # reports. An isolate action does not move lastSeen.
        self.machines: Dict[str, Dict[str, Any]] = {MACHINE_ID: {"lastSeen": _iso(n - timedelta(hours=7)),
                                                                 "healthStatus": "Active"}}
        self.actions: Dict[str, Dict[str, Any]] = {}
        self.aws_keys: Dict[str, str] = {AWS_KEY: "Active"}
        self.alias: List[str] = []
        self.vpn: Dict[str, int] = {VPN_USER: 2}
        self.soar: Dict[Tuple[str, str], str] = {}
        self.winfw: set = set()
        self.nft: List[str] = []
        self.ad: Dict[str, bool] = {SAM: True}
        self.change_log: List[str] = []

    # ---------------------------------------------------------------------------------------- http ---
    def http(self, method: str, url: str, headers: Mapping[str, str], body: Optional[bytes]) -> Any:
        u = urlsplit(url)
        host = (u.hostname or "").lower()
        try:
            if host == "login.microsoftonline.com":
                if "token" in self.fail:
                    return (401, {"error": "invalid_client"})
                return (200, {"access_token": "test-token-not-real", "expires_in": 3600})
            if host == "graph.microsoft.com":
                return self._graph(method, unquote(u.path), unquote(u.query), body)
            if host == "api.securitycenter.microsoft.com":
                return self._defender(method, unquote(u.path), unquote(u.query))
            if host == "iam.amazonaws.com":
                return self._aws(body)
            if host == "fw.example.com":
                return self._opnsense(method, u.path, body)
            if host == "vpn.example.com":
                return self._vpn(body)
            if host == "soar.example.com":
                return self._soar(body)
        except Exception:
            return (500, {"error": "fake estate error"})
        return (404, None)

    def _changed(self, what: str) -> None:
        self.change_log.append(what)

    def _graph(self, method: str, path: str, query: str, body: Optional[bytes]) -> Any:
        p = path[len("/v1.0"):] if path.startswith("/v1.0") else path
        parts = [x for x in p.split("/") if x]
        data = json.loads(body.decode("utf-8")) if body else None
        if parts == ["organization"]:
            return (200, {"value": [{"id": TENANT}]})
        if parts[:1] == ["users"] and len(parts) >= 2:
            user = parts[1]
            if user not in self.users:
                return (404, {"error": "not found"})
            st = self.users[user]
            if len(parts) == 2:
                if method == "GET":
                    out = {"id": "00000000-0000-0000-0000-0000000000aa", "accountEnabled": st["accountEnabled"],
                           "signInSessionsValidFromDateTime": st["validFrom"]}
                    return (200, out)
                if method == "PATCH":
                    if "graph.patch" in self.fail:
                        return (500, {"error": "fail"})
                    if "graph.patch" not in self.silent:
                        st["accountEnabled"] = bool(data.get("accountEnabled"))
                    self._changed("graph.user")
                    return (204, None)
            if parts[2:] == ["revokeSignInSessions"] and method == "POST":
                if "graph.revoke" in self.fail:
                    return (500, None)
                st["validFrom"] = _iso(self.now + timedelta(minutes=1))
                self._changed("graph.sessions")
                return (200, {"value": True})
            if parts[2:3] == ["authentication"]:
                ms = self.methods.setdefault(user, [])
                if parts[3:] == ["methods"] and method == "GET":
                    return (200, {"value": ms})
                if len(parts) == 5 and method == "DELETE":
                    if "graph.delete_method" in self.fail or parts[4] in self.fail_method_ids:
                        return (500, None)
                    self.methods[user] = [m for m in ms if m["id"] != parts[4]]
                    self._changed("graph.method")
                    return (204, None)
                if len(parts) == 4 and method == "POST":
                    typ = {"phoneMethods": "#microsoft.graph.phoneAuthenticationMethod",
                           "emailMethods": "#microsoft.graph.emailAuthenticationMethod"}.get(parts[3])
                    item = {"id": "m-" + secrets.token_hex(4), "@odata.type": typ,
                            "createdDateTime": _iso(self.now)}
                    item.update(data or {})
                    ms.append(item)
                    self._changed("graph.method_add")
                    return (201, item)
            if parts[2:5] == ["mailFolders", "inbox", "messageRules"]:
                rules = self.rules.setdefault(user, {})
                if len(parts) == 5 and method == "GET":
                    return (200, {"value": list(rules.values())})
                if len(parts) == 5 and method == "POST":
                    rid = "rule-" + secrets.token_hex(4)
                    rules[rid] = dict(data or {}, id=rid)
                    self._changed("graph.rule_add")
                    return (201, rules[rid])
                if len(parts) == 6:
                    rid = parts[5]
                    if method == "GET":
                        return (200, rules[rid]) if rid in rules else (404, {"error": "not found"})
                    if method == "DELETE":
                        if "graph.delete_rule" in self.fail:
                            return (500, None)
                        rules.pop(rid, None)
                        self._changed("graph.rule")
                        return (204, None)
        if parts[:1] == ["servicePrincipals"] and len(parts) == 2:
            oid = parts[1]
            if oid not in self.sps:
                return (404, None)
            if method == "GET":
                return (200, {"id": oid, "accountEnabled": self.sps[oid]})
            if method == "PATCH":
                self.sps[oid] = bool(data.get("accountEnabled"))
                self._changed("graph.sp")
                return (204, None)
        if parts[:1] == ["oauth2PermissionGrants"]:
            if len(parts) == 1 and method == "GET":
                q = parse_qs(query).get("$filter", [""])[0]
                cid = q.split("'")[1] if "'" in q else ""
                return (200, {"value": [g for g in self.grants.values() if g["clientId"].lower() == cid.lower()]})
            if len(parts) == 1 and method == "POST":
                gid = "grant-" + secrets.token_hex(4)
                self.grants[gid] = dict(data or {}, id=gid)
                self._changed("graph.grant_add")
                return (201, self.grants[gid])
            gid = parts[1]
            if method == "GET":
                return (200, self.grants[gid]) if gid in self.grants else (404, None)
            if method == "DELETE":
                self.grants.pop(gid, None)
                self._changed("graph.grant")
                return (204, None)
        return (404, None)

    def _defender(self, method: str, path: str, query: str) -> Any:
        parts = [x for x in path.split("/") if x][1:]          # drop "api"
        if parts == ["machines"]:
            return (200, {"value": []})
        if parts[:1] == ["machines"] and len(parts) >= 2:
            mid = parts[1]
            m = self.machines.get(mid)
            if m is None:
                return (404, None)
            if len(parts) == 2:
                seen = _iso(self.now - timedelta(days=3)) if self.edr_silent else m["lastSeen"]
                health = "NoSensorData" if self.edr_silent else m.get("healthStatus", "Active")
                return (200, {"id": mid, "lastSeen": seen, "healthStatus": health})
            if parts[2] in ("isolate", "unisolate") and method == "POST":
                if "defender.isolate" in self.fail:
                    return (500, None)
                aid = "%08x-0000-4000-8000-%012x" % (len(self.actions) + 1, len(self.actions) + 1)
                status = "Failed" if "defender.action" in self.fail else (self.action_status or "Succeeded")
                self.actions[aid] = {"id": aid, "type": "Isolate" if parts[2] == "isolate" else "Unisolate",
                                     "status": status, "machineId": mid,
                                     "creationDateTimeUtc": _iso(self.now + timedelta(seconds=len(self.actions)))}
                self._changed("defender." + parts[2])
                return (201, {"id": aid})
        if parts[:1] == ["machineactions"]:
            if len(parts) == 2:
                a = self.actions.get(parts[1])
                return (200, a) if a else (404, None)
            return (200, {"value": list(self.actions.values())})
        return (404, None)

    def _aws(self, body: Optional[bytes]) -> Any:
        from axoltek.alerting.connectors.base import HttpResult
        f = {k: v[0] for k, v in parse_qs((body or b"").decode("ascii")).items()}
        act = f.get("Action")

        def xml(s: str, status: int = 200) -> Any:
            return HttpResult(status, s.encode("utf-8"), {"Content-Type": "text/xml"})

        if act == "GetUser":
            return xml(f"<GetUserResponse><UserName>{AWS_USER}</UserName></GetUserResponse>")
        if act == "ListAccessKeys":
            members = "".join(f"<member><AccessKeyId>{k}</AccessKeyId><Status>{s}</Status></member>"
                              for k, s in self.aws_keys.items())
            return xml(f"<ListAccessKeysResponse><AccessKeyMetadata>{members}</AccessKeyMetadata>"
                       "</ListAccessKeysResponse>")
        if act == "GetAccessKeyLastUsed":
            return xml("<GetAccessKeyLastUsedResponse><ServiceName>s3</ServiceName><Region>us-east-1</Region>"
                       "<LastUsedDate>2026-01-01T00:00:00Z</LastUsedDate></GetAccessKeyLastUsedResponse>")
        if act == "UpdateAccessKey":
            if "aws.update" in self.fail:
                return xml("<ErrorResponse/>", 500)
            self.aws_keys[f["AccessKeyId"]] = f["Status"]
            self._changed("aws.key")
            return xml("<UpdateAccessKeyResponse/>")
        return xml("<ErrorResponse/>", 400)

    def _opnsense(self, method: str, path: str, body: Optional[bytes]) -> Any:
        parts = [x for x in path.split("/") if x]
        op = parts[3] if len(parts) >= 5 else ""
        if op == "list" and method == "GET":
            return (200, {"rows": [{"ip": a} for a in self.alias]})
        data = json.loads(body.decode("utf-8")) if body else {}
        if op == "add" and method == "POST":
            if "opnsense.add" in self.fail:
                return (500, None)
            if data["address"] not in self.alias:
                self.alias.append(data["address"])
            self._changed("opnsense.add")
            return (200, {"status": "done"})
        if op == "delete" and method == "POST":
            if "opnsense.delete" in self.fail:
                return (500, None)
            self.alias = [a for a in self.alias if a != data["address"]]
            self._changed("opnsense.delete")
            return (200, {"status": "done"})
        return (404, None)

    def _vpn(self, body: Optional[bytes]) -> Any:
        d = json.loads((body or b"{}").decode("utf-8"))
        act = d.get("action")
        if act == "ping":
            return (200, {"status": "pong"})
        if act == "status":
            return (200, {"sessions": self.vpn.get(str(d.get("target")), 0)})
        if act == "terminate":
            if "vpn.terminate" in self.fail:
                return (500, None)
            self.vpn[str(d.get("target"))] = 0
            self._changed("vpn.terminate")
            return (200, {"status": "terminated"})
        return (400, None)

    def _soar(self, body: Optional[bytes]) -> Any:
        d = json.loads((body or b"{}").decode("utf-8"))
        act = d.get("action")
        key = (str(d.get("target_kind")), str(d.get("target")))
        if act == "ping":
            return (200, {"status": "pong"})
        if act == "status":
            return (200, {"status": self.soar.get(key, "unknown")})
        if act in ("contain", "release"):
            if "soar." + act in self.fail:
                return (500, None)
            self.soar[key] = "contained" if act == "contain" else "released"
            self._changed("soar." + act)
            return (200, {"status": self.soar[key]})
        return (400, None)

    # -------------------------------------------------------------------------------------- runner ---
    def run(self, argv: List[str]) -> Tuple[int, str, str]:
        joined = " ".join(argv)
        tool = os.path.basename(argv[0]).lower() if argv else ""
        if tool.startswith("ssh-keyscan"):
            return 0, f"{NFT_HOST} ssh-ed25519 {HOST_KEY_BLOB}\n", ""
        if tool.startswith("ssh"):
            cmd = argv[-1]
            if "list set" in cmd:
                els = ", ".join(f"{ip} timeout 60m" for ip in self.nft)
                return 0, ("table inet axoltek {\n\tset axoltek_block {\n\t\ttype ipv4_addr\n\t\tflags timeout\n"
                           f"\t\telements = {{ {els} }}\n\t}}\n}}\n"), ""
            if "add element" in cmd:
                if "nft.add" in self.fail:
                    return 1, "", "error"
                ip = cmd.split("{", 1)[1].split()[0]
                if ip not in self.nft:
                    self.nft.append(ip)
                self._changed("nft.add")
                return 0, "", ""
            if "delete element" in cmd:
                ip = cmd.split("{", 1)[1].split()[0]
                self.nft = [x for x in self.nft if x != ip]
                self._changed("nft.delete")
                return 0, "", ""
            return 1, "", "unknown"
        script = argv[-1] if argv else ""
        if "Get-NetFirewallProfile" in script or "Get-ADDomain" in script:
            return 0, "OK\n", ""
        if "COUNT=" in script:
            bid = script.split("'")[1].rsplit("-", 1)[0]
            n = sum(1 for r in self.winfw if r.startswith(bid + "-"))
            return 0, f"COUNT={n}\n", ""
        if "New-NetFirewallRule" in script:
            if "winfw.new" in self.fail:
                return 1, "", "error"
            name = script.split("-DisplayName '", 1)[1].split("'", 1)[0]
            self.winfw.add(name)
            self._changed("winfw.new")
            return 0, "", ""
        if "Remove-NetFirewallRule" in script:
            bid = script.split("'")[1].rsplit("-", 1)[0]
            self.winfw = {r for r in self.winfw if not r.startswith(bid + "-")}
            self._changed("winfw.remove")
            return 0, "", ""
        if "Get-ADUser" in script:
            sam = script.split("-Identity '", 1)[1].split("'", 1)[0]
            if sam not in self.ad:
                return 1, "", "not found"
            return 0, ("ENABLED" if self.ad[sam] else "DISABLED") + "\n", ""
        if "Disable-ADAccount" in script or "Enable-ADAccount" in script:
            sam = script.split("-Identity '", 1)[1].split("'", 1)[0]
            self.ad[sam] = "Enable-ADAccount" in script
            self._changed("ad.change")
            return 0, "", ""
        _ = joined
        return 1, "", "not scripted"


def mock_routes(estate: Optional[FakeEstate] = None) -> Dict[Tuple[str, str], Any]:
    """``MockTransport`` routes answering from ``estate`` (a fresh :class:`FakeEstate` when None)."""
    est = estate if estate is not None else FakeEstate()
    return {(m, "https://"): est.http for m in ("GET", "POST", "PATCH", "DELETE", "PUT")}


def mock_script(estate: Optional[FakeEstate] = None) -> Dict[str, Any]:
    """``MockRunner`` script answering from ``estate``."""
    est = estate if estate is not None else FakeEstate()
    return {"": est.run}


def mock_pair(estate: Optional[FakeEstate] = None, *, tool_dir: Optional[PathLike] = None) -> Tuple[Any, Any, FakeEstate]:
    """``(MockTransport, MockRunner, estate)`` sharing one estate."""
    from axoltek.alerting.connectors.base import MockRunner, MockTransport
    est = estate if estate is not None else FakeEstate()
    return MockTransport(mock_routes(est)), MockRunner(mock_script(est), tool_dir=tool_dir), est


def change_count(transport: Any, runner: Any) -> int:
    """Number of recorded calls that could change something (HTTP change calls + runner commands that are not a
    read: listing, counting, state, key scan)."""
    n = len(transport.change_calls()) if transport is not None else 0
    for argv in (getattr(runner, "calls", None) or []):
        last = argv[-1] if argv else ""
        tool = os.path.basename(argv[0]).lower() if argv else ""
        if tool.startswith("ssh-keyscan") or "list set" in last or "COUNT=" in last or "Get-ADUser" in last \
                or "Get-NetFirewallProfile" in last or "Get-ADDomain" in last:
            continue
        n += 1
    return n


def default_targets(now: Optional[datetime] = None) -> Dict[str, Dict[str, Any]]:
    """Structured alert fields per detection class (what a validated alert would carry)."""
    n = _now(now)
    return {
        "risky_signin_inbox_rule": {"user": USER, "method_ids": list(METHOD_IDS),
                                    "added_since": _iso(n - timedelta(hours=1)), "rule_ids": list(RULE_IDS)},
        "token_replay": {"user": USER},
        "device_code_phish": {"user": USER},
        "mfa_reset_new_device": {"user": USER, "method_ids": list(METHOD_IDS),
                                 "added_since": _iso(n - timedelta(hours=1))},
        "oauth_consent_abuse": {"grant_id": GRANT_ID},
        "sp_credential_added": {"object_id": SP_ID},
        "cloud_key_anomaly": {"account_id": AWS_ACCOUNT, "user_name": AWS_USER, "access_key_id": AWS_KEY},
        "edr_heartbeat_lost": {"machine_id": MACHINE_ID, "host_ip": MACHINE_IP, "isolation_type": "Full"},
        "external_attack_source": {"ip": BLOCK_IP, "ttl_minutes": 60},
        "vpn_session_anomaly": {"vpn_user": VPN_USER},
        "soar_contain": {"target_kind": "ip", "target": BLOCK_IP, "ttl_minutes": 60},
        # Milestone 3 Wave D (contract 5.2): the classes of the live detectors.
        "cloud_ransom_precursor": {"account_id": AWS_ACCOUNT, "user_name": AWS_USER, "access_key_id": AWS_KEY},
        "edr_silent_host": {"host_ip": MACHINE_IP, "ttl_minutes": 60},
        "byovd_driver_load": {"host_ip": MACHINE_IP, "ttl_minutes": 60},
        "rmm_unsanctioned": {"host_ip": MACHINE_IP, "ttl_minutes": 60},
    }


# ------------------------------------------------------------------------------------ demo engagement ---
def write_live_scope(eng: PathLike, *, now: Optional[datetime] = None, edge_connector: Optional[str] = None,
                     permissions: Optional[List[str]] = None, connector_hosts: Optional[List[str]] = None,
                     ) -> Dict[str, Any]:
    """Write (or rewrite) a demo scope.json with a complete Active Defence block."""
    e = _in_temp(eng)
    n = _now(now)
    doc: Dict[str, Any] = {
        "engagement": "Demo engagement", "engagementId": "DEMO-WAVEC", "authorizedBy": "Approver A",
        "window": {"start": _iso(n - timedelta(days=1)), "end": _iso(n + timedelta(days=30))},
        "inScopeCidrs": ["192.0.2.0/24"], "inScopeHosts": ["192.0.2.10", MACHINE_IP], "inScopeDomains": ["example.com"],
        "outOfScope": [], "tier": 3,
        "activeDefence": {"permissions": list(PERMISSIONS if permissions is None else permissions),
                          "connectorHosts": list(CONNECTOR_HOSTS if connector_hosts is None else connector_hosts),
                          "identityDomains": ["example.com"], "tenantIds": [TENANT], "awsAccountIds": [AWS_ACCOUNT],
                          "confirmedBy": "Approver A", "confirmedAt": _iso(n)}}
    if edge_connector:
        doc["activeDefence"]["edgeConnector"] = edge_connector
    (e / "scope.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return doc


def make_demo_live(eng: PathLike, *, now: Optional[datetime] = None, edge: str = "opnsense",
                   incident_id: Optional[str] = None, seal: bool = True) -> Dict[str, Any]:
    """A complete live-ready demo engagement: scope, approvers with phones, vault (with the demo nft host key
    pinned), the edge connector, live mode on and a sealed war room. Returns
    ``{"connectors", "seal_id", "incident_id", "authenticators", "approvers"}``."""
    from axoltek.alerting import vault_bridge as vb
    from axoltek.swarm import fixtures_seal as fs
    e = _in_temp(eng)
    n = _now(now)
    write_live_scope(e, now=n)
    approvers = fs.make_demo_approvers(e, backups=1, now=n)
    connectors = fs.make_demo_vault(e, now=n)
    pub = Path(tempfile.gettempdir()) / "axoltek-demo-agent.pub"
    r = vb.save_connector(e, connector_id=connectors["linux_firewall"], kind="linux_firewall",
                          label="Demo linux_firewall",
                          settings={"host": NFT_HOST, "user": "axoadmin", "host_key_type": "ssh-ed25519",
                                    "host_key_pin": HOST_KEY_PIN, "agent_public_key": str(pub)},
                          secrets={}, by=fs.DEMO_NAMES["first"], confirm=True, now=n)
    if not r.get("ok"):
        raise RuntimeError(f"demo nft connector refused: {r.get('error')} {r.get('field', '')}")
    aws = vb.connector_config(e, connectors["aws"])
    if aws is not None and aws.settings.get("access_key_id") == AWS_KEY:
        raise RuntimeError("demo AWS key must differ from the connector's own key")
    write_live_scope(e, now=n, edge_connector=connectors.get(edge))
    auths = {aid: fs.enrol_demo_device(e, aid, now=n) for aid in ("approver-first", "approver-second")}
    inc = incident_id or f"INC-{n.strftime('%Y%m%d')}-{secrets.token_hex(4).upper()}"
    seal_id = fs.make_demo_seal(e, inc, mode="live", now=n, authenticators=auths) if seal else None
    return {"connectors": connectors, "seal_id": seal_id, "incident_id": inc, "authenticators": auths,
            "approvers": approvers}


def approvals_for(*, override: bool = False, same_person: bool = False, same_device: bool = False,
                  ok: bool = True, reason_key: Optional[str] = None) -> Any:
    """A ``cosign.ApprovalCheck`` as lane SEAL returns it for two approvers (tests of the executor alone)."""
    from axoltek.swarm.cosign import ApprovalCheck
    from axoltek.swarm.fixtures_seal import DEMO_NAMES
    a = (DEMO_NAMES["first"], "approver-first", "DEV-AAAAAAAA", "first", "2026-01-01T00:00:00Z")
    b = (DEMO_NAMES["first"] if same_person else DEMO_NAMES["second"],
         "approver-first" if same_person else "approver-second",
         "DEV-AAAAAAAA" if same_device else "DEV-BBBBBBBB", "second", "2026-01-01T00:00:01Z")
    if not ok:
        return ApprovalCheck(False, reason_key or "swarm.live.refuse.approvals_invalid", (), False)
    return ApprovalCheck(True, None, (a, b), bool(override))


class LiveHarness:
    """A demo engagement plus helpers to propose and run plans against a fresh :class:`FakeEstate` (tests and the
    E2E sandbox; temp folders only)."""

    def __init__(self, eng: PathLike, *, now: Optional[datetime] = None, edge: str = "opnsense"):
        self.eng = _in_temp(eng)
        self.now = _now(now)
        self.demo = make_demo_live(self.eng, now=self.now, edge=edge)
        self.seal_id = self.demo["seal_id"]
        self.incident_id = self.demo["incident_id"]
        self.connectors = self.demo["connectors"]

    def targets(self, detection_class: str, **over: Any) -> Dict[str, Any]:
        t = dict(default_targets(self.now)[detection_class])
        t["incident_id"] = self.incident_id
        t.update(over)
        return t

    def propose(self, detection_class: str, *, targets: Optional[Mapping[str, Any]] = None,
                **over: Any) -> Dict[str, Any]:
        from axoltek.swarm import live_executor
        t = dict(targets) if targets is not None else self.targets(detection_class, **over)
        return live_executor.propose_plan(self.eng, response_id="RSP-0000abcd", detection_class=detection_class,
                                          targets=t, source_event_ids=["EV-0001"], run_id="run-demo", now=self.now)

    def item(self, item_id: str) -> Dict[str, Any]:
        from axoltek.swarm import hitl_queue
        return dict(hitl_queue.snapshot(self.eng)["items"][item_id])

    def run(self, proposed: Mapping[str, Any], *, live: bool = True, approvals: Any = None,
            estate: Optional[FakeEstate] = None, stop_check: Any = None, now: Optional[datetime] = None,
            item: Optional[Mapping[str, Any]] = None) -> Tuple[Dict[str, Any], Any, Any, FakeEstate]:
        from axoltek.swarm import live_executor
        tr, rn, est = mock_pair(estate if estate is not None else FakeEstate(self.now))
        res = live_executor.run_plan(self.eng, proposed["plan_id"], seal_id=self.seal_id,
                                     approvals=approvals if approvals is not None else approvals_for(),
                                     item=item if item is not None else self.item(proposed["item_id"]),
                                     ticket_id="T-0001", live=live, transport=tr, runner=rn, stop_check=stop_check,
                                     now=now or self.now)
        return res, tr, rn, est


__all__ = ["FakeEstate", "mock_routes", "mock_script", "mock_pair", "change_count", "default_targets",
           "write_live_scope", "make_demo_live", "approvals_for", "LiveHarness", "BLOCK_IP", "HOST_KEY_PIN",
           "USER"]
