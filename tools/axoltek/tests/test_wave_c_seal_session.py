# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave C lane SEAL: live / dry-run mode, defence settings, the scope's activeDefence block and the war-room seal
(axoltek.swarm.session_seal).

Temp engagement folders, a fixed test vault key, example names and example.com / RFC 5737 data. Phones are
fixtures_seal.FakeAuthenticator objects; messages go to an in-memory list, never to a real channel."""

import html
import json
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone

import pytest

from axoltek.alerting import vault_bridge as vb
from axoltek.swarm import approver_devices as ad
from axoltek.swarm import fixtures_seal as fx
from axoltek.swarm import session_seal as ss

NOW = datetime(2026, 12, 10, 4, 0, 0, tzinfo=timezone.utc)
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
def eng(tmp_path):
    e = tmp_path / "eng"
    fx.make_demo_approvers(e, backups=1, now=NOW)
    return e


@pytest.fixture
def phones(eng):
    return {aid: fx.enrol_demo_device(eng, aid, now=NOW) for aid in ("approver-first", "approver-second",
                                                                    "approver-backup_1")}


@pytest.fixture
def live_eng(eng, phones):
    fx.make_demo_vault(eng, now=NOW)
    r = ss.set_engagement_mode(eng, mode="live", by="Approver A", typed_confirmation="LIVE", confirm=True, now=NOW)
    assert r == {"ok": True, "mode": "live"}
    return eng


def seal(e, phones, mode="live", now=NOW, inc=INC):
    return fx.make_demo_seal(e, inc, mode=mode, now=now, authenticators=phones)


class Outbox:
    def __init__(self):
        self.sent = []

    def __call__(self, approver, msg):
        self.sent.append((approver.get("id"), dict(msg)))
        return True


# --------------------------------------------------------------------------------------------- mode ---
def test_mode_defaults_to_dry_run_and_lists_readiness(eng):
    m = ss.get_engagement_mode(eng)
    assert m["mode"] == "dry_run" and m["record"] == "absent"
    assert m["ready"]["approvers_ready"] == 0 and m["ready"]["connectors"] == 0 and m["ready"]["scope"]


def test_live_needs_every_precondition(eng, phones):
    kw = dict(mode="live", by="Approver A", typed_confirmation="LIVE", confirm=True, now=NOW)
    assert ss.set_engagement_mode(eng, **dict(kw, confirm=False))["error"] == "confirm_required"
    assert ss.set_engagement_mode(eng, **dict(kw, typed_confirmation="live"))["error"] == "typed_mismatch"
    assert ss.set_engagement_mode(eng, **dict(kw, typed_confirmation="LIVE "))["error"] == "typed_mismatch"
    assert ss.set_engagement_mode(eng, **dict(kw, by="gpt-4o"))["error"] == "not_real_name"
    assert ss.set_engagement_mode(eng, **dict(kw, mode="on"))["error"] == "bad_value"
    class Off(vb.KeyProvider):
        name = "off"
    real = vb.KEY_PROVIDER
    vb.KEY_PROVIDER = Off()
    try:
        assert ss.set_engagement_mode(eng, **kw)["error"] == "vault_unavailable"
    finally:
        vb.KEY_PROVIDER = real
    assert ss.set_engagement_mode(eng, **kw)["error"] == "no_connectors"     # the vault exists (phone seeds)
    fx.make_demo_vault(eng, now=NOW)
    assert ss.set_engagement_mode(eng, **kw)["ok"]
    assert ss.current_mode(eng) == "live"
    audit = (eng / "alerts" / "audit.jsonl").read_text(encoding="utf-8")
    assert "defence_mode_changed" in audit


def test_live_needs_two_ready_approvers_and_valid_scope(eng):
    fx.make_demo_vault(eng, now=NOW)
    kw = dict(mode="live", by="Approver A", typed_confirmation="LIVE", confirm=True, now=NOW)
    fx.enrol_demo_device(eng, "approver-first", now=NOW)
    assert ss.set_engagement_mode(eng, **kw)["error"] == "approvers_not_ready"
    fx.enrol_demo_device(eng, "approver-second", now=NOW)
    sc = json.loads((eng / "scope.json").read_text(encoding="utf-8"))
    del sc["activeDefence"]["confirmedBy"]
    (eng / "scope.json").write_text(json.dumps(sc), encoding="utf-8")
    assert ss.set_engagement_mode(eng, **kw)["error"] == "scope_not_ready"


def test_tampered_mode_file_reads_as_dry_run(live_eng):
    p = ss.mode_path(live_eng)
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc["changed_by"] = "Someone Else"
    p.write_text(json.dumps(doc), encoding="utf-8")
    assert ss.current_mode(live_eng) == "dry_run" and ss.get_engagement_mode(live_eng)["record"] == "damaged"
    # hand-written "live" without the service key
    p.write_text(json.dumps({"schema": ss.MODE_SCHEMA, "mode": "live", "mac": "0" * 64}), encoding="utf-8")
    assert ss.current_mode(live_eng) == "dry_run"


def test_dry_run_switch_closes_live_seals(live_eng, phones):
    sid = seal(live_eng, phones)
    assert ss.check(live_eng, sid, require_live=True, now=NOW).ok
    assert ss.set_engagement_mode(live_eng, mode="dry_run", by="Approver B", typed_confirmation="", confirm=True,
                                  now=NOW)["ok"]
    c = ss.check(live_eng, sid, now=NOW)
    assert not c.ok and c.reason_key == "swarm.live.refuse.seal_revoked"
    assert ss.load_seal(live_eng, sid)["revoked_reason"] == "mode_dry_run"


# ----------------------------------------------------------------------------------------- settings ---
def test_settings_defaults_ranges_and_tamper(eng):
    g = ss.get_settings(eng)
    assert (g["seal_ttl_minutes"], g["watch_minutes"], g["edr_silent_minutes"]) == (60, 60, 30)
    assert g["escalation"] == {"remind_primary_min": 5, "page_backups_min": 10, "breakout_budget_min": 29}
    for bad in ({"seal_ttl_minutes": 14}, {"seal_ttl_minutes": 121}, {"watch_minutes": 4321},
                {"edr_silent_minutes": 9}, {"seal_ttl_minutes": True}, {"watch_minutes": "60"}):
        kw = dict(seal_ttl_minutes=60, watch_minutes=60, edr_silent_minutes=30, by="Approver A", now=NOW)
        kw.update(bad)
        r = ss.save_settings(eng, **kw)
        assert r["error"] == "bad_value" and r["field"] == next(iter(bad))
    assert ss.save_settings(eng, seal_ttl_minutes=15, watch_minutes=4320, edr_silent_minutes=240, by="claude",
                            now=NOW)["error"] == "not_real_name"
    assert ss.save_settings(eng, seal_ttl_minutes=15, watch_minutes=4320, edr_silent_minutes=240, by="Approver A",
                            now=NOW)["ok"]
    assert ss.get_settings(eng)["seal_ttl_minutes"] == 15
    p = ss.settings_path(eng)
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc["seal_ttl_minutes"] = 120
    p.write_text(json.dumps(doc), encoding="utf-8")
    assert ss.get_settings(eng)["seal_ttl_minutes"] == 60                 # tampered -> defaults


# ----------------------------------------------------------------------------------- active defence ---
def _scope(e):
    return json.loads((e / "scope.json").read_text(encoding="utf-8"))


def _write_scope(e, sc):
    (e / "scope.json").write_text(json.dumps(sc), encoding="utf-8")


def test_active_defence_valid_and_checks(eng):
    ad_ = ss.active_defence(eng)
    assert ad_["present"] and ad_["valid"] and ad_["problems"] == []
    assert ss.permission_allowed(eng, "identity.disable") and not ss.permission_allowed(eng, "root.everything")
    assert ss.host_allowed(eng, "graph.microsoft.com") and ss.host_allowed(eng, "GRAPH.microsoft.com.")
    assert not ss.host_allowed(eng, "evil.graph.microsoft.com") and not ss.host_allowed(eng, "169.254.169.254")
    assert ss.identity_allowed(eng, "user1@example.com") and ss.identity_allowed(eng, "user1@sub.example.com")
    assert not ss.identity_allowed(eng, "user1@example.org") and not ss.identity_allowed(eng, "user1")
    assert not ss.identity_allowed(eng, "a@b@example.com")


@pytest.mark.parametrize("change,problem", [
    (lambda a: a.update(identityDomains=["example.org"]), "domain_not_in_scope"),
    (lambda a: a.update(connectorHosts=["*.example.com"]), "bad_connectorHosts"),
    (lambda a: a.update(connectorHosts=["fw.example.com:8443"]), "bad_connectorHosts"),
    (lambda a: a.update(connectorHosts=["FW.example.com"]), "bad_connectorHosts"),
    (lambda a: a.update(permissions=["identity.disable", "shell.anything"]), "bad_permissions"),
    (lambda a: a.update(permissions=[]), "bad_permissions"),
    (lambda a: a.update(tenantIds=["not-a-uuid"]), "bad_tenantIds"),
    (lambda a: a.update(awsAccountIds=["12345"]), "bad_awsAccountIds"),
    (lambda a: a.update(edgeConnector="CN-00000000"), "bad_edgeConnector"),
    (lambda a: a.update(confirmedBy="llama3.2:3b"), "not_confirmed"),
])
def test_active_defence_problems(eng, change, problem):
    sc = _scope(eng)
    change(sc["activeDefence"])
    _write_scope(eng, sc)
    r = ss.active_defence(eng)
    assert not r["valid"] and problem in r["problems"]
    assert not ss.permission_allowed(eng, "identity.disable") and not ss.host_allowed(eng, "graph.microsoft.com")


def test_active_defence_absent(tmp_path):
    e = tmp_path / "eng"
    fx.ensure_demo_scope(e, active_defence=False, now=NOW)
    r = ss.active_defence(e)
    assert not r["present"] and not r["valid"] and r["problems"] == ["absent"]


# --------------------------------------------------------------------------------------------- seal ---
def test_seal_is_minted_anchored_and_checked(live_eng, phones):
    sid = seal(live_eng, phones)
    c = ss.check(live_eng, sid, require_live=True, now=NOW)
    assert c.ok and c.reason_key is None
    s = c.seal
    assert s["mode"] == "live" and len(s["approvers"]) == 2
    assert {a["name"] for a in s["approvers"]} == {"Approver A", "Approver B"}
    assert s["hard_expires_at"] == "2026-12-10T12:00:00Z" and s["expires_at"] == "2026-12-10T05:00:00Z"
    mf = (live_eng / "evidence" / "evidence-manifest.jsonl").read_text(encoding="utf-8")
    assert s["seal_sha256"] in mf and "swarm_session_seal" in mf
    st = ss.status(live_eng, now=NOW)
    assert st["seals"][0]["state"] == "active" and st["seals"][0]["remaining_s"] == 3600
    assert ss.active_seal_for_incident(live_eng, INC, now=NOW) == sid
    audit = (live_eng / "alerts" / "audit.jsonl").read_text(encoding="utf-8")
    assert "seal_minted" in audit and "seal_joined" in audit


def test_dry_run_seal_is_not_live(eng, phones):
    sid = seal(eng, phones, mode="dry_run")
    assert ss.check(eng, sid, now=NOW).ok
    assert ss.check(eng, sid, require_live=True, now=NOW).reason_key == "swarm.live.refuse.live_off"


def test_touch_rolls_inactivity_but_never_past_hard_expiry(live_eng, phones):
    sid = seal(live_eng, phones)
    t = NOW
    for _ in range(9):
        t += timedelta(minutes=55)
        assert ss.touch(live_eng, sid, now=t) == (t < NOW + timedelta(hours=8))
    assert not ss.check(live_eng, sid, now=NOW + timedelta(hours=8)).ok
    assert ss.check(live_eng, sid, now=NOW + timedelta(hours=8)).reason_key == "swarm.live.refuse.seal_expired"


def test_inactivity_expiry(live_eng, phones):
    sid = seal(live_eng, phones)
    late = NOW + timedelta(minutes=61)
    c = ss.check(live_eng, sid, now=late)
    assert not c.ok and c.reason_key == "swarm.live.refuse.seal_expired"
    assert not ss.touch(live_eng, sid, now=late)
    assert ss.status(live_eng, now=late)["seals"][0]["state"] == "expired"
    assert "seal_expired" in (live_eng / "alerts" / "audit.jsonl").read_text(encoding="utf-8")


def test_any_scope_change_revokes_the_seal(live_eng, phones):
    sid = seal(live_eng, phones)
    sc = _scope(live_eng)
    sc["notes"] = "edited"
    _write_scope(live_eng, sc)
    assert ss.check(live_eng, sid, now=NOW).reason_key == "swarm.live.refuse.scope_changed"
    sc.pop("notes")
    _write_scope(live_eng, sc)                                    # changing it back does not reopen the seal
    assert ss.check(live_eng, sid, now=NOW).reason_key == "swarm.live.refuse.seal_revoked"


def test_stop_halts_the_seal(live_eng, phones):
    from axoltek.swarm import control
    sid = seal(live_eng, phones)
    p = control.stop_flag_paths(live_eng)[0]
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("STOP", encoding="utf-8")
    assert ss.check(live_eng, sid, now=NOW).reason_key == "swarm.live.refuse.stopped"


@pytest.mark.parametrize("field,value", [("mode", "dry_run"), ("approvers", []), ("hard_expires_at",
                                                                                  "2026-12-11T12:00:00Z"),
                                         ("scope_sha256", "0" * 64)])
def test_tampered_seal_is_invalid(live_eng, phones, field, value):
    sid = seal(live_eng, phones)
    p = ss.seal_path(live_eng, INC)
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc[field] = value
    p.write_text(json.dumps(doc), encoding="utf-8")
    assert ss.check(live_eng, sid, now=NOW).reason_key == "swarm.live.refuse.seal_invalid"


def test_seal_with_rewritten_mac_but_no_anchor_is_invalid(live_eng, phones):
    sid = seal(live_eng, phones)
    mf = live_eng / "evidence" / "evidence-manifest.jsonl"
    lines = [ln for ln in mf.read_text(encoding="utf-8").splitlines() if "swarm_session_seal" not in ln]
    mf.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    assert ss.check(live_eng, sid, now=NOW).reason_key == "swarm.live.refuse.seal_invalid"


def test_seal_copied_to_another_incident_is_invalid(live_eng, phones):
    sid = seal(live_eng, phones)
    other = ss.incident_dir(live_eng, "INC-20261210-FFFFFFFF")
    other.mkdir(parents=True)
    (other / "session-seal.json").write_text(ss.seal_path(live_eng, INC).read_text(encoding="utf-8"),
                                             encoding="utf-8")
    ss.seal_path(live_eng, INC).unlink()
    assert ss.check(live_eng, sid, now=NOW).reason_key == "swarm.live.refuse.seal_invalid"


def test_revoked_device_revokes_the_seal(live_eng, phones):
    sid = seal(live_eng, phones)
    b = phones["approver-second"]
    assert ad.revoke_device(live_eng, "approver-second", b.device_id, by="Approver A", confirm=True, now=NOW)["ok"]
    c = ss.check(live_eng, sid, now=NOW)
    assert c.reason_key == "swarm.live.refuse.seal_revoked"
    assert ss.load_seal(live_eng, sid)["revoked_reason"] == "device_revoked"


def test_revoke_and_unknown_seal(live_eng, phones):
    sid = seal(live_eng, phones)
    assert ss.revoke(live_eng, sid, by="gpt-4o", reason="closed")["error"] == "not_real_name"
    assert ss.revoke(live_eng, sid, by="Approver A", reason="whatever")["error"] == "bad_value"
    assert ss.revoke(live_eng, sid, by="Approver A", reason="closed", now=NOW) == {"ok": True, "revoked": True}
    assert ss.revoke(live_eng, sid, by="Approver A", reason="closed", now=NOW) == {"ok": True, "revoked": False}
    assert ss.check(live_eng, "SEAL-00000000", now=NOW).reason_key == "swarm.live.refuse.seal_missing"
    assert ss.check(live_eng, "../../x", now=NOW).reason_key == "swarm.live.refuse.seal_missing"
    assert ss.revoke_all(live_eng, reason="stop", now=NOW) == 0


# ----------------------------------------------------------------------------------------- handshake ---
def test_open_handshake_rules(eng, live_eng, phones):
    assert ss.open_handshake(eng, "INC-bad", requested_mode="live", opened_by="Approver A")["error"] == "bad_value"
    assert ss.open_handshake(eng, INC, requested_mode="live", opened_by="bot")["error"] == "not_real_name"
    sid = seal(live_eng, phones)
    assert ss.open_handshake(live_eng, INC, requested_mode="live", opened_by="Approver A", now=NOW)["error"] == "busy"
    ss.set_engagement_mode(live_eng, mode="dry_run", by="Approver A", typed_confirmation="", confirm=True, now=NOW)
    assert ss.open_handshake(live_eng, INC, requested_mode="live", opened_by="Approver A",
                             now=NOW)["error"] == "mode_not_allowed"
    assert not ss.check(live_eng, sid, now=NOW).ok


def test_join_refusals(live_eng, phones):
    t = NOW + timedelta(minutes=2)
    hs = ss.open_handshake(live_eng, INC, requested_mode="live", opened_by="Approver A", now=t)["handshake_id"]
    a, b = phones["approver-first"], phones["approver-second"]

    def j(**kw):
        args = dict(approver_id="approver-first", typed_name="Approver A", device_code=a.code(t),
                    confirmed_mode="live", surface="desktop-gui", now=t)
        args.update(kw)
        return ss.join(live_eng, hs, **args)

    assert j(typed_name="Approver B")["error"] == "wrong_name"
    assert j(typed_name="claude")["error"] == "not_real_name"
    assert j(confirmed_mode="dry_run")["error"] == "mode_mismatch"
    assert j(device_code="000000" if a.code(t) != "000000" else "111111")["error"] == "device_code_invalid"
    assert j(surface="phone")["error"] == "device_not_enrolled"
    assert j(surface="phone", device_cookie=b.cookie)["error"] == "device_mismatch"
    assert j(surface="phone", device_cookie=a.cookie, client={"gui_session": True})["error"] == "gui_session"
    assert j(surface="tablet")["error"] == "bad_value"
    assert ss.join(live_eng, "HS-00000000", approver_id="approver-first", typed_name="Approver A",
                   device_code=a.code(t), confirmed_mode="live", surface="desktop-gui", now=t)["error"] == "not_found"
    assert j() == {"ok": True, "joined": 1, "seal_id": None}
    assert j(device_code=a.code(t + timedelta(seconds=30)), now=t + timedelta(seconds=30))["error"] == "same_person"
    late = t + timedelta(seconds=ss.HANDSHAKE_TTL_S + 1)
    assert ss.join(live_eng, hs, approver_id="approver-second", typed_name="Approver B", device_code=b.code(late),
                   confirmed_mode="live", surface="desktop-gui", now=late)["error"] == "expired"


def test_approver_named_by_a_recent_alert_cannot_join(live_eng, phones):
    t = NOW + timedelta(minutes=2)
    alerts = live_eng / "alerts"
    alerts.mkdir(exist_ok=True)
    ev = {"id": "EV-1", "received_at": "2026-12-10T03:30:00Z", "target": {"name": "approver.b@example.com"},
          "detail": "free text is never used"}
    (alerts / "events-20261210.jsonl").write_text(json.dumps(ev) + "\n", encoding="utf-8")
    hs = ss.open_handshake(live_eng, INC, requested_mode="live", opened_by="Approver A", now=t)["handshake_id"]
    r = ss.join(live_eng, hs, approver_id="approver-second", typed_name="Approver B",
                device_code=phones["approver-second"].code(t), confirmed_mode="live", surface="desktop-gui", now=t)
    assert r["error"] == "in_blast_radius"
    assert "approver_excluded" in (live_eng / "alerts" / "audit.jsonl").read_text(encoding="utf-8")
    # an alert older than 24 h, or one that names the person only in free text, does not exclude
    ev["received_at"] = "2026-12-09T03:00:00Z"
    ev2 = {"id": "EV-2", "received_at": "2026-12-10T03:30:00Z", "detail": "approver.b@example.com"}
    (alerts / "events-20261210.jsonl").write_text(json.dumps(ev) + "\n" + json.dumps(ev2) + "\n", encoding="utf-8")
    r = ss.join(live_eng, hs, approver_id="approver-second", typed_name="Approver B",
                device_code=phones["approver-second"].code(t), confirmed_mode="live", surface="desktop-gui", now=t)
    assert r["ok"]


def test_phone_join_through_the_invite_link(live_eng, phones):
    t = NOW + timedelta(minutes=2)
    hs = ss.open_handshake(live_eng, INC, requested_mode="live", opened_by="Approver A", now=t)["handshake_id"]
    a, b = phones["approver-first"], phones["approver-second"]
    assert ss.join(live_eng, hs, approver_id="approver-first", typed_name="Approver A", device_code=a.code(t),
                   confirmed_mode="live", surface="desktop-gui", now=t)["ok"]
    box = Outbox()
    assert ss.request_join_link(live_eng, hs, approver_id="approver-first", send=box, now=t)["error"] == "same_person"
    r = ss.request_join_link(live_eng, hs, approver_id="approver-second", send=box, now=t)
    assert r["ok"] and r["channel_kind"] == "ntfy"
    to, msg = box.sent[-1]
    assert to == "approver-second" and msg["event_class"] == "seal_invite" and msg["package_id"] == hs
    assert set(msg) == {"engagement", "severity", "event_class", "package_id", "link"}
    token = msg["link"].rsplit("/", 1)[1]
    assert token not in ss.handshake_path(live_eng, INC).read_text(encoding="utf-8")
    # without the enrolled phone's cookie the page asks for the phone; with A's cookie too
    assert "enrolled for approvals" in ss.render_join_get(live_eng, token, now=t)
    assert "enrolled for approvals" in ss.render_join_get(live_eng, token, device_cookie=a.cookie, now=t)
    page = ss.render_join_get(live_eng, token, device_cookie=b.cookie, now=t)
    assert "Mode: LIVE" in page and "device_code" in page
    csrf = _CSRF.search(page).group(1)
    form = {"csrf": csrf, "typed_name": "Approver B", "device_code": b.code(t), "confirm_mode": "on"}
    assert "enrolled for approvals" in ss.join_post(live_eng, token, form, device_cookie=b.cookie,
                                                    client={"gui_session": True}, now=t)
    done = ss.join_post(live_eng, token, form, device_cookie=b.cookie, client={"gui_session": False}, now=t)
    assert html.escape(ss.PAGE_EN["swarm.seal.page.done"]) in done
    sid = ss.active_seal_for_incident(live_eng, INC, now=t)
    assert sid and ss.check(live_eng, sid, require_live=True, now=t).ok
    phone = [x for x in ss.load_seal(live_eng, sid)["approvers"] if x["surface"] == "phone"][0]
    assert phone["approver_id"] == "approver-second" and len(phone["join_token_sha256"]) == 64
    # single use
    assert "already used" in ss.render_join_get(live_eng, token, device_cookie=b.cookie, now=t)


def test_phone_join_wrong_code_three_times_burns_the_invite(live_eng, phones):
    t = NOW + timedelta(minutes=2)
    hs = ss.open_handshake(live_eng, INC, requested_mode="live", opened_by="Approver A", now=t)["handshake_id"]
    b = phones["approver-second"]
    box = Outbox()
    assert ss.request_join_link(live_eng, hs, approver_id="approver-second", send=box, now=t)["ok"]
    token = box.sent[-1][1]["link"].rsplit("/", 1)[1]
    csrf = _CSRF.search(ss.render_join_get(live_eng, token, device_cookie=b.cookie, now=t)).group(1)
    wrong = "000000" if b.code(t) != "000000" else "111111"
    for _ in range(3):
        ss.join_post(live_eng, token, {"csrf": csrf, "typed_name": "Approver B", "device_code": wrong,
                                       "confirm_mode": "on"}, device_cookie=b.cookie, client={}, now=t)
    page = ss.join_post(live_eng, token, {"csrf": csrf, "typed_name": "Approver B", "device_code": b.code(t),
                                          "confirm_mode": "on"}, device_cookie=b.cookie, client={}, now=t)
    assert "not valid" in page and ss.active_seal_for_incident(live_eng, INC, now=t) is None


def test_join_link_send_failure_and_bad_ids(live_eng, phones):
    t = NOW + timedelta(minutes=2)
    hs = ss.open_handshake(live_eng, INC, requested_mode="live", opened_by="Approver A", now=t)["handshake_id"]
    assert ss.request_join_link(live_eng, hs, approver_id="approver-second", send=lambda a, m: False,
                                now=t)["error"] == "send_failed"
    assert ss.request_join_link(live_eng, "HS-zz", approver_id="approver-second", now=t)["error"] == "not_found"
    assert ss.request_join_link(live_eng, hs, approver_id="approver-x", now=t)["error"] == "no_second_approver"
    assert "not valid" in ss.render_join_get(live_eng, "x" * 43, now=t)
