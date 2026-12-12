# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Milestone 3 close-out red team: one person at the desktop app must not be able to get two distinct-approver
approvals alone once both approvers have enrolled a phone.

Reproduced before the fix (all four gave one person a second approver or a weaker blast-radius check):

* R1 remove a colleague's only phone, make a new phone-app code for them (shown on this screen), enrol a second phone
  of one's own under their name, then seal the war room with both;
* R2 add a made-up backup approver after both approvers enrolled, enrol a phone for them, seal with both;
* R3 put a different person into a slot: the previous person's phone kept approving for the slot;
* R4 move oneself to another slot: one's own sign-in names left the blast-radius history.

Plus the race (the phone is removed while the enrolment page is open), an older devices file put back, the notice to
the other approvers and to the changed person's previous channel, and the EDR slider help text.

Temporary folders, a fixed test vault key and example values only (Approver A / B, example.com)."""

from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone

import pytest

from axoltek.alerting import notify
from axoltek.alerting import vault_bridge as vb
from axoltek.swarm import alert_setup
from axoltek.swarm import approver_devices as ad
from axoltek.swarm import cosign
from axoltek.swarm import fixtures_seal as fx
from axoltek.swarm import session_seal as ss

NOW = datetime(2026, 12, 10, 4, 0, 0, tzinfo=timezone.utc)
A_ID, B_ID = "approver-first", "approver-second"
INC = "INC-20261210-0000ABCD"
_CSRF = re.compile(r'name="csrf" value="([0-9a-f]{64})"')


@pytest.fixture(autouse=True)
def _seal_guards(monkeypatch):
    root = os.path.normcase(os.path.realpath(tempfile.gettempdir()))

    def check(p):
        return os.path.normcase(os.path.realpath(str(p))).startswith(root + os.sep)

    def no_dpapi():
        raise RuntimeError("DPAPI refused under pytest")

    monkeypatch.setattr(vb, "KEY_PROVIDER", vb.StaticKeyProvider(bytes(range(32))))
    monkeypatch.setattr(vb, "DPAPI_GUARD", no_dpapi)
    for m in (vb, ad, ss, cosign):
        monkeypatch.setattr(m, "WRITE_ROOT_CHECK", check)


@pytest.fixture()
def outbox(monkeypatch):
    """Every message the devices store would send: (approver id, channel topic, message)."""
    sent = []

    def factory(eng, cfg):
        def send(approver, msg):
            chans = cfg.get("channels") or {}
            topic = next((str((chans.get(c) or {}).get("topic") or "") for c in approver.get("channels") or []), "")
            sent.append((str(approver.get("id")), topic, dict(msg)))
            return True
        return send

    monkeypatch.setattr(ad, "DEFAULT_SENDER_FACTORY", factory)
    return sent


@pytest.fixture()
def team(tmp_path):
    e = tmp_path / "eng"
    fx.make_demo_approvers(e, backups=0, now=NOW)
    a = fx.enrol_demo_device(e, A_ID, now=NOW)
    b = fx.enrol_demo_device(e, B_ID, now=NOW)
    return e, a, b


def _seal_alone(e, auth1, aid1, name1, auth2, aid2, name2, at):
    hs = ss.open_handshake(e, INC, requested_mode="dry_run", opened_by=name1, now=at)
    assert hs.get("ok"), hs
    r1 = ss.join(e, hs["handshake_id"], approver_id=aid1, typed_name=name1, device_code=auth1.code(at),
                 confirmed_mode="dry_run", surface="desktop-gui", now=at)
    r2 = ss.join(e, hs["handshake_id"], approver_id=aid2, typed_name=name2, device_code=auth2.code(at),
                 confirmed_mode="dry_run", surface="desktop-gui", now=at)
    return r1, r2


def _topic(e, aid):
    from axoltek.alerting import config as acfg
    cfg = acfg.load(e)
    a = next(x for x in cfg["approvers"] if x["id"] == aid)
    return cfg["channels"][a["channels"][0]]["topic"]


# ------------------------------------------------------------------------------- R1 revoke + re-enrol ---
def test_r1_removing_a_colleagues_phone_and_recoding_their_channel_does_not_let_one_person_enrol_for_them(team):
    e, a, b = team
    t = NOW + timedelta(minutes=5)
    r = ad.revoke_device(e, B_ID, b.device_id, by="Approver A", confirm=True, now=t)
    assert r["ok"] and r["hold_until"] == "2026-12-11T04:05:00Z"
    assert alert_setup.new_code(e, B_ID, now=t)["ok"]          # the new topic is visible at this computer
    st, _tok = fx.start_demo_enrolment(e, B_ID, now=t + timedelta(minutes=1))
    assert st == {"ok": False, "error": "approver_on_hold", "hold_until": "2026-12-11T04:05:00Z"}
    with pytest.raises(RuntimeError, match="approver_on_hold"):
        fx.enrol_demo_device(e, B_ID, now=t + timedelta(hours=2))
    # nothing for one person to seal the war room with: B has no phone
    hs = ss.open_handshake(e, INC, requested_mode="dry_run", opened_by="Approver A", now=t)
    rb = ss.join(e, hs["handshake_id"], approver_id=B_ID, typed_name="Approver B", device_code=b.code(t),
                 confirmed_mode="dry_run", surface="desktop-gui", now=t)
    assert rb == {"ok": False, "error": "device_not_enrolled"}


def test_r1_hold_ends_after_24_hours_for_a_genuinely_lost_phone(team):
    e, _a, b = team
    t = NOW + timedelta(minutes=5)
    assert ad.revoke_device(e, B_ID, b.device_id, by="Approver B", confirm=True, now=t)["ok"]
    assert ad.hold_until(e, B_ID, now=t + timedelta(hours=23, minutes=59)) is not None
    assert ad.hold_until(e, B_ID, now=t + ad.CHANGE_HOLD) is None
    fresh = fx.enrol_demo_device(e, B_ID, now=t + ad.CHANGE_HOLD + timedelta(minutes=2))
    assert ad.device_active(e, B_ID, fresh.device_id)


def test_r1_the_change_is_announced_to_the_others_and_to_the_previous_channel(team, outbox):
    e, _a, b = team
    t = NOW + timedelta(minutes=5)
    a_topic, b_old = _topic(e, A_ID), _topic(e, B_ID)
    assert ad.revoke_device(e, B_ID, b.device_id, by="Approver A", confirm=True, now=t)["ok"]
    assert alert_setup.new_code(e, B_ID, now=t)["ok"]
    b_new = _topic(e, B_ID)
    changed = [(aid, topic) for aid, topic, m in outbox if m["event_class"] == "approver_changed"]
    assert (A_ID, a_topic) in changed                     # the other approver is told
    assert (B_ID, b_old) in changed                       # B's previous channel is told about the new code
    assert (B_ID, b_new) not in changed                  # not only the channel now held at this computer
    for _aid, _topic_, m in outbox:
        assert m["link"] == "" and re.fullmatch(r"AC-[0-9a-f]{8}", m["package_id"])


def test_r1_race_phone_removed_while_the_enrolment_page_is_open(team):
    e, a, b = team
    t = NOW + timedelta(minutes=5)
    st, token = fx.start_demo_enrolment(e, B_ID, now=t)          # B has a phone: the page asks for its code
    assert st["ok"]
    page = ad.render_enrol_get(e, token, now=t)
    assert 'name="existing_code"' in page
    assert ad.revoke_device(e, B_ID, b.device_id, by="Approver A", confirm=True, now=t)["ok"]
    form = {"csrf": _CSRF.search(page).group(1), "typed_name": "Approver B", "pairing_code": st["pairing_code"]}
    res = ad.enrol_post(e, token, form, device_cookie=None, client={"gui_session": False}, now=t)
    assert res.set_cookie is None
    assert ad.enrolment_status(e, st["enrolment_id"], now=t)["state"] in ("refused", "expired")


def test_r1_putting_back_an_older_devices_file_does_not_lift_the_hold(team):
    e, _a, b = team
    t = NOW + timedelta(minutes=5)
    saved = ad.devices_path(e).read_bytes()
    assert ad.revoke_device(e, B_ID, b.device_id, by="Approver A", confirm=True, now=t)["ok"]
    ad.devices_path(e).write_bytes(saved)               # B's phone "active" again in the file, no hold recorded
    assert not ad.approver_ready(e, B_ID)               # the anchored removal still wins
    assert ad.hold_until(e, B_ID, now=t + timedelta(hours=1)) is not None
    st, _ = fx.start_demo_enrolment(e, B_ID, now=t + timedelta(hours=1))
    assert st["error"] == "approver_on_hold"


def test_r1_a_person_who_still_has_a_phone_adds_another_at_once(team):
    e, _a, b = team
    t = NOW + timedelta(minutes=5)
    assert alert_setup.new_code(e, B_ID, now=t)["ok"]            # channel change puts B on hold ...
    assert ad.hold_until(e, B_ID, now=t) is not None
    second = fx.enrol_demo_device(e, B_ID, now=t + timedelta(minutes=3), existing=b)   # ... but B proves it is B
    assert ad.device_active(e, B_ID, second.device_id)


# --------------------------------------------------------------------------------- R2 sockpuppet backup ---
def test_r2_a_backup_added_after_enrolment_waits_for_the_hold(team, outbox):
    e, a, _b = team
    t = NOW + timedelta(minutes=5)
    r = alert_setup.save_approver(e, slot="backup_1", name="Mallory Example", now=t)
    assert r["ok"]
    with pytest.raises(RuntimeError, match="approver_on_hold"):
        fx.enrol_demo_device(e, "approver-backup_1", now=t + timedelta(minutes=2))
    told = {aid for aid, _t, m in outbox if m["event_class"] == "approver_changed"}
    assert {A_ID, B_ID} <= told
    # after the hold (and the notice to everyone) the backup can enrol as normal
    m = fx.enrol_demo_device(e, "approver-backup_1", now=t + ad.CHANGE_HOLD + timedelta(minutes=2))
    assert ad.device_active(e, "approver-backup_1", m.device_id)


def test_r2_initial_setup_has_no_hold(tmp_path):
    e = tmp_path / "eng"
    fx.make_demo_approvers(e, backups=1, now=NOW)        # everyone added before the first phone
    for aid in (A_ID, B_ID, "approver-backup_1"):
        assert ad.hold_until(e, aid, now=NOW) is None
        fx.enrol_demo_device(e, aid, now=NOW)


# ------------------------------------------------------------------------------ R3 person replaced ---
def test_r3_a_phone_never_approves_for_the_next_person_in_the_slot(team):
    e, a, b = team
    t = NOW + timedelta(minutes=5)
    assert alert_setup.save_approver(e, slot="second", name="Mallory Example", now=t)["ok"]
    assert not ad.approver_ready(e, B_ID)
    assert ad.verify_code(e, B_ID, b.code(t + timedelta(minutes=1)), purpose="seal:HS-00000001", bind="HS-00000001",
                          now=t + timedelta(minutes=1)) is None
    assert ad.hold_until(e, B_ID, now=t) is not None


def test_r3_owner_check_holds_even_if_the_slot_is_edited_outside_the_app(team):
    e, _a, b = team
    from axoltek.alerting import config as acfg

    def rename(raw):
        for x in raw["approvers"]:
            if x["id"] == B_ID:
                x["name"] = "Mallory Example"
    acfg.update_raw(e, rename)                              # no hook ran: the devices file still says "active"
    assert not ad.approver_ready(e, B_ID)
    assert ad.cookie_device(e, b.cookie) is None or not ad.device_active(e, B_ID, b.device_id)


def test_r3_removing_an_approver_revokes_their_phones(team):
    e, _a, b = team
    assert alert_setup.remove_approver(e, B_ID)["ok"]
    doc = json.loads(ad.devices_path(e).read_text(encoding="utf-8"))
    assert doc["approvers"][B_ID]["devices"][b.device_id]["state"] == "revoked"
    assert alert_setup.save_approver(e, slot="second", name="Approver B", now=NOW + timedelta(minutes=1))["ok"]
    assert not ad.approver_ready(e, B_ID)                    # coming back means enrolling again (after the hold)


# --------------------------------------------------------------------------- R4 identity history moves ---
def test_r4_sign_in_names_follow_the_person_to_another_slot(team):
    e, _a, _b = team
    t = NOW + timedelta(minutes=5)
    own = ad.approver_identities(e, A_ID)
    assert own
    assert alert_setup.remove_approver(e, A_ID)["ok"]
    assert alert_setup.save_approver(e, slot="backup_1", name="Approver A", now=t)["ok"]
    got = ad.blast_identities(e, "approver-backup_1", now=t)
    assert set(own) <= set(got)
    assert cosign.blast_radius_conflict(e, "approver-backup_1", targets=[own[0]], now=t) == "target_identity"
    # another person in that slot does not inherit them
    assert set(own).isdisjoint(ad.blast_identities(e, B_ID, now=t))


# ------------------------------------------------------------------------------------- vocabulary ---
def test_approver_changed_notice_is_a_fixed_five_field_message_without_a_link():
    m = notify.build_message("ENG-1", "high", "approver_changed", "AC-0123abcd")
    assert m["link"] == "" and m["event_class"] == "approver_changed"
    with pytest.raises(notify.NotifyError):
        notify.build_message("ENG-1", "high", "approver_changed", "AC-0123abcd",
                             "https://alerts.example.org/v1/enrol/" + "x" * 43)


def test_gui_maps_the_hold_error_and_every_locale_has_the_new_texts():
    import gui_server
    from axoltek import i18n
    assert gui_server.ADF_ERRORS["approver_on_hold"] == 409
    keys = ("adf.api.approver_on_hold", "swarm.enrol.page.on_hold", "adf.settings.edr_silent",
            "adf.settings.edr_silent_help")
    for lang in i18n.LANGUAGES:
        tr = i18n.translator(lang)
        for k in keys:
            assert tr(k, "") not in ("", k), (lang, k)
    assert ad.PAGE_EN["swarm.enrol.page.on_hold"] == i18n.translator("en")("swarm.enrol.page.on_hold", "")


def test_edr_slider_help_says_defender_uses_health_status():
    import gui_server
    from axoltek import i18n
    en = i18n.translator("en")
    text = en("adf.settings.edr_silent_help", "")
    assert "health status" in text and "Defender" in text and "lastSeen" not in text
    assert "not active" in text
    html_src = gui_server.HTML if hasattr(gui_server, "HTML") else ""
    if html_src:
        assert 'data-i18n="adf.settings.edr_silent_help"' in html_src
