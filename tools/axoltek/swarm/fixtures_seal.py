# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Demo data for Wave C approvals (docs/dev/MILESTONE2-WAVE-C-CONTRACT.md 3.10): approvers, enrolled phones, a test
vault with synthetic connectors, and a sealed war room.

Test and demo use only. Every helper refuses an engagement folder outside the system temp folder, uses only
reserved example data (example.com, example.org, 192.0.2.0/24) and synthetic secrets such as
``test-secret-not-real-0001``. Phones are simulated by :class:`FakeAuthenticator`, which goes through the real
enrolment flow of :mod:`axoltek.swarm.approver_devices` (the same pages a phone would see).
"""

from __future__ import annotations

import base64
import json
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Union
from urllib.parse import unquote

PathLike = Union[str, Path]

PUBLIC_BASE_URL = "https://alerts.example.org"
DEMO_NAMES = {"first": "Approver A", "second": "Approver B", "backup_1": "Approver C", "backup_2": "Approver D",
              "backup_3": "Approver E"}
DEMO_IDENTITIES = {"first": ["approver.a@example.com"], "second": ["approver.b@example.com"],
                   "backup_1": ["approver.c@example.com"], "backup_2": ["approver.d@example.com"],
                   "backup_3": ["approver.e@example.com"]}
#: A fixed test key-encryption key (never used outside tests and demos).
DEMO_KEK = bytes(range(32))


def _in_temp(eng: PathLike) -> Path:
    p = Path(os.path.realpath(str(eng)))
    root = os.path.normcase(os.path.realpath(tempfile.gettempdir()))
    if not os.path.normcase(str(p)).startswith(root.rstrip("\\/") + os.sep):
        raise ValueError("demo fixtures only run in an engagement inside the system temp folder")
    p.mkdir(parents=True, exist_ok=True)
    return p


def _now(now: Optional[datetime]) -> datetime:
    return now if isinstance(now, datetime) and now.tzinfo is not None else datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class FakeAuthenticator:
    """A simulated authenticator app on one enrolled phone: the TOTP seed it was shown, its device cookie and id."""

    def __init__(self, *, approver_id: str, device_id: str, cookie: str, seed: bytes):
        self.approver_id = approver_id
        self.device_id = device_id
        self.cookie = cookie
        self._seed = bytes(seed)

    def code(self, now: Optional[datetime] = None) -> str:
        from axoltek.swarm import approver_devices as ad
        return ad.totp(self._seed, _now(now))

    def __repr__(self) -> str:
        return f"<FakeAuthenticator {self.approver_id} {self.device_id}>"


def ensure_demo_scope(eng: PathLike, *, active_defence: bool = True, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Write a demo scope.json (RFC 5737 / example.com) when none exists; returns the scope."""
    e = _in_temp(eng)
    p = e / "scope.json"
    if p.is_file():
        doc = json.loads(p.read_text(encoding="utf-8-sig"))
        return doc if isinstance(doc, dict) else {}
    n = _now(now)
    doc: Dict[str, Any] = {
        "engagement": "Demo engagement", "engagementId": "DEMO-WAVEC", "authorizedBy": "Approver A",
        "window": {"start": _iso(n - timedelta(days=1)), "end": _iso(n + timedelta(days=30))},
        "inScopeCidrs": ["192.0.2.0/24"], "inScopeHosts": ["192.0.2.10"], "inScopeDomains": ["example.com"],
        "outOfScope": [], "tier": 3}
    if active_defence:
        doc["activeDefence"] = {
            "permissions": ["identity.disable", "identity.sessions", "identity.mfa", "mail.rules", "oauth.grants",
                            "identity.service_principals", "cloud.keys", "network.block", "endpoint.isolate",
                            "vpn.sessions", "soar.webhook"],
            "connectorHosts": ["graph.microsoft.com", "login.microsoftonline.com", "fw.example.com"],
            "identityDomains": ["example.com"], "tenantIds": ["00000000-0000-0000-0000-000000000001"],
            "awsAccountIds": ["111122223333"], "confirmedBy": "Approver A", "confirmedAt": _iso(n)}
    p.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return doc


def make_demo_approvers(eng: PathLike, *, backups: int = 1, now: Optional[datetime] = None) -> Dict[str, str]:
    """Approver A (first), Approver B (second) and ``backups`` backup approvers, with example.com sign-in names and
    private ntfy topics. Returns ``{slot: approver_id}``."""
    from axoltek.swarm import alert_setup
    from axoltek.swarm import approver_devices as ad
    e = _in_temp(eng)
    ensure_demo_scope(e, now=now)
    if not alert_setup.set_public_url(e, PUBLIC_BASE_URL).get("ok"):
        raise RuntimeError("demo public address refused")
    slots = ["first", "second"] + [f"backup_{i}" for i in range(1, max(0, min(3, int(backups))) + 1)]
    out: Dict[str, str] = {}
    for slot in slots:
        r = alert_setup.save_approver(e, slot=slot, name=DEMO_NAMES[slot], now=now)
        if not r.get("ok"):
            raise RuntimeError(f"demo approver refused: {r.get('error')}")
        out[slot] = str(r["approver_id"])
    for slot, aid in out.items():
        r = ad.set_identities(e, aid, list(DEMO_IDENTITIES[slot]), by=DEMO_NAMES["first"], now=now)
        if not r.get("ok"):
            raise RuntimeError(f"demo identities refused: {r.get('error')}")
    return out


_CSRF = re.compile(r'name="csrf" value="([0-9a-f]{64})"')
_SECRET = re.compile(r"secret=([A-Z2-7]+)")


class LinkOutbox:
    """A recording sender for :func:`approver_devices.start_enrolment` (``send=``): it keeps every message that would
    have gone to an approver's own channel. Nothing leaves the computer."""

    def __init__(self) -> None:
        self.sent: list = []

    def __call__(self, approver: Mapping[str, Any], msg: Mapping[str, str]) -> bool:
        self.sent.append((str(approver.get("id") or ""), dict(msg)))
        return True

    def last_link(self, approver_id: Optional[str] = None) -> str:
        for aid, msg in reversed(self.sent):
            if (approver_id is None or aid == approver_id) and msg.get("link"):
                return str(msg["link"])
        raise RuntimeError("no enrolment link was sent")


def start_demo_enrolment(eng: PathLike, approver_id: str, *, started_by: Optional[str] = None,
                         now: Optional[datetime] = None) -> "tuple[Dict[str, Any], Optional[str]]":
    """Start an enrolment as the approver themselves; returns ``(result, link token or None)``. The token is what
    the approver's own channel received (captured by a :class:`LinkOutbox`)."""
    from axoltek.swarm import approver_devices as ad
    e = _in_temp(eng)
    reg = ad.registered_approvers(e)
    by = started_by if started_by is not None else (reg.get(approver_id) or {}).get("name", "")
    box = LinkOutbox()
    st = ad.start_enrolment(e, approver_id, started_by=by, now=now, send=box)
    token = box.last_link(approver_id).rsplit("/", 1)[1] if st.get("ok") else None
    return st, token


def enrol_demo_device(eng: PathLike, approver_id: str, *, now: Optional[datetime] = None,
                      existing: Optional[FakeAuthenticator] = None) -> FakeAuthenticator:
    """Enrol one simulated phone for ``approver_id`` through the real enrolment pages. The enrolment happens 90 s
    before ``now``, so the first code at ``now`` is a fresh one."""
    from axoltek.swarm import approver_devices as ad
    e = _in_temp(eng)
    at = _now(now) - timedelta(seconds=90)
    reg = ad.registered_approvers(e)
    if approver_id not in reg:
        raise RuntimeError("unknown demo approver")
    name = reg[approver_id]["name"]
    st, token = start_demo_enrolment(e, approver_id, started_by=name, now=at)
    if not st.get("ok") or not token:
        raise RuntimeError(f"enrolment refused: {st.get('error')}")
    page = ad.render_enrol_get(e, token, now=at)
    m = _CSRF.search(page)
    if not m:
        raise RuntimeError("enrolment page has no form")
    form = {"csrf": m.group(1), "typed_name": name, "pairing_code": st["pairing_code"]}
    if existing is not None:
        form["existing_code"] = existing.code(at)
    res = ad.enrol_post(e, token, form, device_cookie=None, client={"gui_session": False}, now=at)
    if not res.set_cookie:
        raise RuntimeError("enrolment step 1 refused")
    cookie = res.set_cookie.split(";", 1)[0].split("=", 1)[1]
    sm, cm = _SECRET.search(unquote(res.html)), _CSRF.search(res.html)
    if not sm or not cm:
        raise RuntimeError("enrolment step 2 page incomplete")
    b32 = sm.group(1)
    seed = base64.b32decode(b32 + "=" * (-len(b32) % 8))
    ad.enrol_post(e, token, {"csrf": cm.group(1), "totp_code": ad.totp(seed, at)}, device_cookie=cookie,
                  client={"gui_session": False}, now=at)
    status = ad.enrolment_status(e, st["enrolment_id"], now=at)
    if status.get("state") != "done":
        raise RuntimeError("enrolment step 2 refused")
    return FakeAuthenticator(approver_id=approver_id, device_id=str(status["device_id"]), cookie=cookie, seed=seed)


def make_demo_vault(eng: PathLike, *, now: Optional[datetime] = None) -> Dict[str, str]:
    """A test-key vault with one connector of each kind (synthetic settings and secrets). Returns ``{kind: id}``."""
    from axoltek.alerting import vault_bridge as vb
    e = _in_temp(eng)
    ensure_demo_scope(e, now=now)
    if vb.KEY_PROVIDER is None:
        vb.KEY_PROVIDER = vb.StaticKeyProvider(DEMO_KEK)
    tenant, client = "00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000002"
    pub = str(Path(tempfile.gettempdir()) / "axoltek-demo-agent.pub")
    specs = {
        "graph": ({"tenant_id": tenant, "client_id": client}, {"client_secret": "test-secret-not-real-0001"}),
        "defender": ({"tenant_id": tenant, "client_id": client}, {"client_secret": "test-secret-not-real-0002"}),
        "aws": ({"account_id": "111122223333", "access_key_id": "AKIA" + "EXAMPLE000000001"},
                {"secret_access_key": "testSecretNotReal0003testSecretNotReal00"}),
        "ad": ({"domain": "corp.example.com"}, {}),
        "windows_firewall": ({}, {}),
        "linux_firewall": ({"host": "192.0.2.10", "user": "axoadmin", "host_key_type": "ssh-ed25519",
                            "host_key_pin": "SHA256:" + "A" * 43, "agent_public_key": pub}, {}),
        "opnsense": ({"base_url": "https://fw.example.com", "alias": "axoltek_block"},
                     {"api_key": "test-secret-not-real-0004", "api_secret": "test-secret-not-real-0005"}),
        "vpn": ({"base_url": "https://vpn.example.com"}, {"hmac_secret": "test-secret-not-real-0006"}),
        "webhook": ({"url": "https://soar.example.com/hook"}, {"hmac_secret": "test-secret-not-real-0007"}),
    }
    out: Dict[str, str] = {}
    for kind, (settings, secrets_) in specs.items():
        r = vb.save_connector(e, connector_id=None, kind=kind, label=f"Demo {kind}", settings=settings,
                              secrets=secrets_, by=DEMO_NAMES["first"], confirm=True, now=now)
        if not r.get("ok"):
            raise RuntimeError(f"demo connector {kind} refused: {r.get('error')} {r.get('field', '')}")
        out[kind] = str(r["connector_id"])
    return out


def make_demo_seal(eng: PathLike, incident_id: str, *, mode: str = "live", now: Optional[datetime] = None,
                   authenticators: Optional[Mapping[str, FakeAuthenticator]] = None) -> str:
    """A sealed war room for ``incident_id`` joined by Approver A and Approver B from the desktop app. Missing
    pieces (approvers, phones, vault, live mode) are created first. Returns the seal id. Pass ``authenticators``
    (``{approver_id: FakeAuthenticator}``) to reuse phones enrolled earlier."""
    from axoltek.alerting import vault_bridge as vb
    from axoltek.swarm import approver_devices as ad
    from axoltek.swarm import session_seal as ss
    e = _in_temp(eng)
    n = _now(now)
    reg = ad.registered_approvers(e)
    if "approver-first" not in reg or "approver-second" not in reg:
        make_demo_approvers(e, backups=0, now=n)
    auths: Dict[str, FakeAuthenticator] = dict(authenticators or {})
    for aid in ("approver-first", "approver-second"):
        if aid not in auths:
            auths[aid] = enrol_demo_device(e, aid, now=n)
    if mode == "live" and ss.current_mode(e) != "live":
        if vb.connector_count(e) < 1:
            make_demo_vault(e, now=n)
        r = ss.set_engagement_mode(e, mode="live", by=DEMO_NAMES["first"], typed_confirmation=ss.LIVE_TYPED_TOKEN,
                                   confirm=True, now=n)
        if not r.get("ok"):
            raise RuntimeError(f"live mode refused: {r.get('error')}")
    hs = ss.open_handshake(e, incident_id, requested_mode=mode, opened_by=DEMO_NAMES["first"], now=n)
    if not hs.get("ok"):
        raise RuntimeError(f"handshake refused: {hs.get('error')}")
    seal_id = None
    for aid, name in (("approver-first", DEMO_NAMES["first"]), ("approver-second", DEMO_NAMES["second"])):
        r = ss.join(e, hs["handshake_id"], approver_id=aid, typed_name=name, device_code=auths[aid].code(n),
                    confirmed_mode=mode, surface="desktop-gui", now=n)
        if not r.get("ok"):
            raise RuntimeError(f"join refused: {r.get('error')}")
        seal_id = r.get("seal_id") or seal_id
    if not seal_id:
        raise RuntimeError("seal not minted")
    return str(seal_id)


__all__ = ["FakeAuthenticator", "ensure_demo_scope", "make_demo_approvers", "enrol_demo_device", "make_demo_vault",
           "make_demo_seal", "PUBLIC_BASE_URL", "DEMO_NAMES"]
