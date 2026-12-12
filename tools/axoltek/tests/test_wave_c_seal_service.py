# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave C lane SEAL: alert-service routes for phone enrolment and war-room join, the Set-Cookie allow-list, the new
fixed-vocabulary message classes, backup approver slots, protected swarm state and the scope schema's activeDefence
block.

The service is driven through ``Service._handle`` without opening a socket. Temp folders, example names and
example.com / RFC 5737 data only."""

import json
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlencode

import jsonschema
import pytest

from axoltek.alerting import config as acfg
from axoltek.alerting import notify
from axoltek.alerting import service as svcmod
from axoltek.alerting import vault_bridge as vb
from axoltek.swarm import alert_setup
from axoltek.swarm import approver_devices as ad
from axoltek.swarm import fixtures_seal as fx
from axoltek.swarm import session_seal as ss
from axoltek.trust import sandbox

REPO = Path(__file__).resolve().parents[3]
INC = "INC-20261210-A1B2C3D4"
_CSRF = re.compile(r'name="csrf" value="([0-9a-f]{64})"')


@pytest.fixture(autouse=True)
def _seal_guards(monkeypatch):
    from axoltek.swarm import cosign
    root = os.path.normcase(os.path.realpath(tempfile.gettempdir()))

    def check(p):
        return os.path.normcase(os.path.realpath(str(p))).startswith(root + os.sep)

    def no_dpapi():
        raise RuntimeError("DPAPI refused under pytest")

    monkeypatch.setattr(vb, "KEY_PROVIDER", vb.StaticKeyProvider(bytes(range(32))))
    monkeypatch.setattr(vb, "DPAPI_GUARD", no_dpapi)
    for m in (vb, ad, ss, cosign):
        monkeypatch.setattr(m, "WRITE_ROOT_CHECK", check)


@pytest.fixture
def world(tmp_path):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    e = tmp_path / "eng"
    fx.make_demo_approvers(e, backups=1, now=now - timedelta(minutes=5))
    svc = svcmod.Service(e, cfg=acfg.load(e), scope={"engagementId": "DEMO-WAVEC"}, now_fn=lambda: now)
    return e, svc, now


def get(svc, path, headers=None):
    return svc._handle("GET", path, dict(headers or {}), "127.0.0.1", lambda n: b"")


def post(svc, path, form, headers=None):
    body = urlencode(form).encode("ascii")
    h = {"Content-Length": str(len(body)), "Content-Type": "application/x-www-form-urlencoded"}
    h.update(headers or {})
    return svc._handle("POST", path, h, "127.0.0.1", lambda n: body[:n])


# ------------------------------------------------------------------------------------ enrol route ---
def test_phone_enrolment_through_the_service(world):
    e, svc, now = world
    from axoltek.swarm import fixtures_seal as fxs
    st, token = fxs.start_demo_enrolment(e, "approver-second", now=now)
    g = get(svc, "/v1/enrol/" + token, {"Accept-Language": "en-NZ,en;q=0.8"})
    assert g.status == 200 and g.headers["Content-Type"].startswith("text/html")
    assert g.headers["Cache-Control"] == "no-store" and "Set-Cookie" not in g.headers
    csrf = _CSRF.search(g.body.decode("utf-8")).group(1)
    # the browser where the app is open is refused (its own session cookie is visible on this host)
    desk = post(svc, "/v1/enrol/" + token, {"csrf": csrf, "typed_name": "Approver B",
                                           "pairing_code": st["pairing_code"]},
                {"Cookie": "axoltek_session=" + "x" * 32})
    assert desk.status == 200 and "Set-Cookie" not in desk.headers
    p1 = post(svc, "/v1/enrol/" + token, {"csrf": csrf, "typed_name": "Approver B",
                                         "pairing_code": st["pairing_code"]})
    sc = p1.headers.get("Set-Cookie", "")
    assert sc.startswith("axo_dev=") and "HttpOnly" in sc and "SameSite=Strict" in sc
    cookie = sc.split(";")[0].split("=", 1)[1]
    page = p1.body.decode("utf-8")
    secret = re.search(r"secret=([A-Z2-7]+)", page).group(1)
    csrf2 = _CSRF.search(page).group(1)
    import base64
    seed = base64.b32decode(secret + "=" * (-len(secret) % 8))
    p2 = post(svc, "/v1/enrol/" + token, {"csrf": csrf2, "totp_code": ad.totp(seed, now)},
              {"Cookie": f"axo_dev={cookie}"})
    assert p2.status == 200 and "Set-Cookie" not in p2.headers
    assert ad.approver_ready(e, "approver-second")
    assert ad.cookie_device(e, cookie)[0] == "approver-second"


def test_junk_tokens_get_a_plain_page(world):
    e, svc, now = world
    for path in ("/v1/enrol/" + "A" * 43, "/v1/seal/" + "B" * 43, "/v1/enrol/..%2f..%2fvault",
                 "/v1/seal/<script>"):
        r = get(svc, path)
        assert r.status in (200, 404) and b"csrf" not in r.body and b"<script>" not in r.body
    r = post(svc, "/v1/seal/" + "B" * 43, {"csrf": "0" * 64, "typed_name": "Approver B", "device_code": "123456"})
    assert r.status in (200, 404) and "Set-Cookie" not in r.headers


def test_seal_join_through_the_service(world):
    e, svc, now = world
    phones = {aid: fx.enrol_demo_device(e, aid, now=now - timedelta(minutes=4))
              for aid in ("approver-first", "approver-second")}
    fx.make_demo_vault(e, now=now)
    assert ss.set_engagement_mode(e, mode="live", by="Approver A", typed_confirmation="LIVE", confirm=True,
                                  now=now)["ok"]
    hs = ss.open_handshake(e, INC, requested_mode="live", opened_by="Approver A", now=now)["handshake_id"]
    assert ss.join(e, hs, approver_id="approver-first", typed_name="Approver A",
                   device_code=phones["approver-first"].code(now), confirmed_mode="live", surface="desktop-gui",
                   now=now)["ok"]
    sent = []
    assert ss.request_join_link(e, hs, approver_id="approver-second", send=lambda a, m: sent.append(m) or True,
                                now=now)["ok"]
    token = sent[-1]["link"].rsplit("/", 1)[1]
    b = phones["approver-second"]
    g = get(svc, "/v1/seal/" + token, {"Cookie": f"axo_dev={b.cookie}"})
    csrf = _CSRF.search(g.body.decode("utf-8")).group(1)
    r = post(svc, "/v1/seal/" + token, {"csrf": csrf, "typed_name": "Approver B", "device_code": b.code(now),
                                        "confirm_mode": "on"}, {"Cookie": f"axo_dev={b.cookie}"})
    assert r.status == 200 and "Set-Cookie" not in r.headers
    sid = ss.active_seal_for_incident(e, INC, now=now)
    assert sid and ss.check(e, sid, require_live=True, now=now).ok


# ---------------------------------------------------------------------------------- Set-Cookie ---
@pytest.mark.parametrize("value", [
    "axo_dev=abc\r\nX-Evil: 1", "axo_dev=abc; Domain=evil.example.org", "axo_dev=a b",
    "axo_dev=" + "a" * 65, "axo_dev=abc; Path=/v1/; HttpOnly\nSet-Cookie: x=1", 42,
])
def test_set_cookie_allow_list_refuses_injection(value):
    r = svcmod.Response(200, "x", "text/html", headers={"Set-Cookie": value})
    assert "Set-Cookie" not in r.headers


def test_only_set_cookie_is_allowed_through():
    ok = "axo_dev=" + "a" * 43 + "; Path=/v1/; Max-Age=31536000; HttpOnly; Secure; SameSite=Strict"
    r = svcmod.Response(200, "x", "text/html", headers={"Set-Cookie": ok, "Location": "https://evil.example.org",
                                                         "Content-Security-Policy": "default-src *"})
    assert r.headers["Set-Cookie"] == ok and "Location" not in r.headers
    assert r.headers.get("Content-Security-Policy") != "default-src *"


def test_real_enrol_cookie_matches_the_allow_list(tmp_path):
    e = tmp_path / "eng"
    fx.make_demo_approvers(e, backups=0)
    a = fx.enrol_demo_device(e, "approver-first")
    assert svcmod._SET_COOKIE_OK.fullmatch(f"axo_dev={a.cookie}; Path=/v1/; Max-Age={ad.COOKIE_MAX_AGE_S}; "
                                           "HttpOnly; Secure; SameSite=Strict")


def test_client_parsing():
    c = "Z" * 43
    assert svcmod.Service._client({"Cookie": f"axo_dev={c}"}) == {"gui_session": False, "device_cookie": c}
    got = svcmod.Service._client({"cookie": f"axoltek_session=abc; axo_dev={c}"})
    assert got["gui_session"] and got["device_cookie"] == c
    assert svcmod.Service._client(None) == {"gui_session": False, "device_cookie": None}


# --------------------------------------------------------------------------------- notifications ---
@pytest.mark.parametrize("cls", ["escalation_reminder", "escalation_backup", "seal_invite", "counter_move",
                                 "expiry_due", "verify_failed"])
def test_new_message_classes(cls):
    m = notify.build_message("DEMO-WAVEC", "high", cls, "LP-1a2b3c4d")
    assert m["event_class"] == cls and set(m) == set(notify.FIELDS)


@pytest.mark.parametrize("pid,ok", [("HS-ABCDEFGH", True), ("LP-1a2b3c4d", True), ("LR-1a2b3c4d", True),
                                    ("W-1a2b3c4d", True), ("C-1a2b3c4d", True), ("LP-1A2B3C4D", False),
                                    ("HS-abcdefgh", False), ("LP-1a2b3c4d\n", False),
                                    ("user1@example.com", False)])
def test_package_ids(pid, ok):
    if ok:
        assert notify.build_message("DEMO-WAVEC", "high", "seal_invite", pid)["package_id"] == pid
    else:
        with pytest.raises(notify.NotifyError):
            notify.build_message("DEMO-WAVEC", "high", "seal_invite", pid)


def test_seal_links_are_accepted_and_others_are_not():
    good = "https://alerts.example.org/v1/seal/" + "a" * 43
    assert notify.build_message("DEMO-WAVEC", "high", "seal_invite", "HS-ABCDEFGH", good)["link"] == good
    for bad in ("https://alerts.example.org/v1/seal/short", "https://alerts.example.org/v1/enrol/" + "a" * 43,
                "https://alerts.example.org/v1/seal/" + "a" * 43 + "?x=1"):
        with pytest.raises(notify.NotifyError):
            notify.build_message("DEMO-WAVEC", "high", "seal_invite", "HS-ABCDEFGH", bad)


# ---------------------------------------------------------------------------------- backup slots ---
def test_backup_slots_and_same_person_rule(tmp_path):
    e = tmp_path / "eng"
    fx.ensure_demo_scope(e)
    assert alert_setup.save_approver(e, slot="first", name="Approver A")["ok"]
    assert alert_setup.save_approver(e, slot="second", name="Approver B")["ok"]
    r = alert_setup.save_approver(e, slot="backup_1", name="Approver C")
    assert r["ok"] and r["approver_id"] == "approver-backup_1" and r["phone_setup"]
    assert alert_setup.save_approver(e, slot="backup_2", name="Approver A")["error"] == "same_person"
    assert alert_setup.save_approver(e, slot="backup_3", name="approver b")["error"] == "same_person"
    assert alert_setup.save_approver(e, slot="backup_4", name="Approver D")["error"] == "bad_slot"
    assert alert_setup.save_approver(e, slot="backup_2", name="gpt-4o")["error"] == "not_real_name"
    regs = ad.registered_approvers(e)
    assert regs["approver-backup_1"]["slot"] == "backup_1" and regs["approver-backup_1"]["name"] == "Approver C"
    # the backup gets the second-person pairing rule: saving the same person again keeps the same topic
    again = alert_setup.save_approver(e, slot="backup_1", name="Approver C")
    assert again["ok"] and (again["phone_setup"] is None or again["phone_setup"]["topic"] == r["phone_setup"]["topic"])


# ------------------------------------------------------------------------------- protected state ---
@pytest.mark.parametrize("rel", ["swarm/live-mode.json", "swarm/defence-settings.json",
                                 "swarm/approver-devices.json", "swarm/device-approvals.json", "swarm/escalation.json",
                                 "swarm/vault/connectors.json", "swarm/vault/blobs/x.bin",
                                 "swarm/live/plans/LP-1a2b3c4d.json", "swarm/incidents/INC-1/session-seal.json",
                                 "SWARM/Vault/anything.txt"])
def test_new_swarm_state_is_protected_from_agents(tmp_path, rel):
    assert sandbox.is_protected_control_path(tmp_path / "eng" / rel)


@pytest.mark.parametrize("rel", ["swarm/notes.txt", "vault/notes.txt", "reports/live/plan.json",
                                 "swarm-live/x.json"])
def test_ordinary_paths_stay_writable(tmp_path, rel):
    assert not sandbox.is_protected_control_path(tmp_path / "eng" / rel)


# ----------------------------------------------------------------------------------- scope schema ---
def _validator():
    schema = json.loads((REPO / "data" / "scope.schema.json").read_text(encoding="utf-8"))
    cls = jsonschema.validators.validator_for(schema)
    cls.check_schema(schema)
    return cls(schema)


def test_demo_scope_with_active_defence_is_schema_valid(tmp_path):
    e = tmp_path / "eng"
    fx.ensure_demo_scope(e)
    sc = json.loads((e / "scope.json").read_text(encoding="utf-8"))
    assert "activeDefence" in sc
    errs = list(_validator().iter_errors(sc))
    assert not errs, [x.message for x in errs]


@pytest.mark.parametrize("change", [
    lambda a: a.update(permissions=["shell.anything"]),
    lambda a: a.update(extra="x"),
    lambda a: a.pop("confirmedBy"),
    lambda a: a.update(tenantIds=["NOT-A-UUID"]),
    lambda a: a.update(awsAccountIds=["12345"]),
])
def test_schema_refuses_bad_active_defence(tmp_path, change):
    e = tmp_path / "eng"
    fx.ensure_demo_scope(e)
    sc = json.loads((e / "scope.json").read_text(encoding="utf-8"))
    change(sc["activeDefence"])
    assert list(_validator().iter_errors(sc))


# ------------------------------------------------------------------------------------ background ---
def test_sweep_runs_the_escalation_timer(world):
    e, svc, now = world
    res = svc.sweep_once()
    assert "escalation" in res and res["escalation"].get("ok") is not False
