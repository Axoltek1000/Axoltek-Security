# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""M3 Wave D lane CORE: the phone war room's Go / No-Go through cosign.confirm_device / decline_device (3.6)."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest

from axoltek.swarm import approver_devices as ad
from axoltek.swarm import cosign, hitl_queue
from axoltek.swarm import fixtures_warroom as fw


@pytest.fixture()
def h(tmp_path):
    return fw.WarroomHarness(tmp_path / "eng")


def _go(h, at, **over):
    a = h.auth("second")
    args = dict(card_id=h.hitl_card_id(), approver_id="approver-second", typed_name="Approver B",
                device_code=a.code(at), device_cookie=a.cookie, now=at)
    args.update(over)
    return cosign.confirm_device(h.eng, **args)


def test_second_go_from_the_phone_is_accepted_by_unchanged_verification(h):
    t = h.now + timedelta(seconds=80)
    assert h.first_approval()["ok"]
    r = _go(h, t)
    assert r["ok"] and r["approval_id"].startswith("DA-") and r["cosign_id"].startswith("CS-")
    chk = h.verify_approvals(t)
    assert chk.ok and [(a[0], a[3]) for a in chk.approvers] == [("Approver A", "first"), ("Approver B", "second")]
    assert len({a[2] for a in chk.approvers}) == 2                       # two devices
    audit = (h.eng / "alerts" / "audit.jsonl").read_text(encoding="utf-8")
    assert "cosign_confirmed" in audit and "phone-warroom" in audit and "plan_approval_recorded" in audit
    # a replay of the same decision is refused (the card is no longer waiting / the code was used)
    again = _go(h, t + timedelta(seconds=31))
    assert not again["ok"]


def test_go_before_the_desktop_first_is_refused(h):
    r = _go(h, h.now + timedelta(seconds=80))
    assert r == {"ok": False, "error": "first_missing"} or r["error"] == "not_waiting"


def test_go_checks(h):
    t = h.now + timedelta(seconds=80)
    assert h.first_approval()["ok"]
    a1 = h.auth("first")
    assert _go(h, t, surface="desktop-gui")["error"] == "bad_value"
    assert _go(h, t, card_id="C-ffffffff")["error"] == "not_found"
    assert _go(h, t, approver_id="nobody")["error"] in ("not_found", "not_registered")
    assert _go(h, t, device_cookie=a1.cookie)["error"] == "device_not_enrolled"
    assert _go(h, t, device_cookie="x" * 43)["error"] == "device_not_enrolled"
    assert _go(h, t, typed_name="Approver C")["error"] == "wrong_name"
    # the first approver on their own phone: same person
    r = cosign.confirm_device(h.eng, card_id=h.hitl_card_id(), approver_id="approver-first",
                              typed_name="Approver A", device_code=a1.code(t), device_cookie=a1.cookie, now=t)
    assert r["error"] == "same_person"
    wrong = "000000" if h.auth("second").code(t) != "000000" else "111111"
    assert _go(h, t, device_code=wrong)["error"] in ("device_code_invalid", "device_code_locked")
    assert hitl_queue.snapshot(h.eng)["status"].get(h.first_item, {}).get("status") != "REJECTED"


def test_go_needs_an_active_seal(h):
    from axoltek.swarm import session_seal as ss
    t = h.now + timedelta(seconds=80)
    assert h.first_approval()["ok"]
    assert ss.revoke(h.eng, h.live.seal_id, by="Approver A", reason="closed", now=t)["ok"]
    r = _go(h, t)
    assert not r["ok"] and r["error"] in ("seal_invalid", "not_in_seal")


def test_go_refused_when_the_plan_changed(h):
    from axoltek.swarm import live_executor as le
    t = h.now + timedelta(seconds=80)
    assert h.first_approval()["ok"]
    p = le.plan_path(h.eng, h.plan["plan_id"])
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc["steps"][0]["params"]["user"] = "someone.else@example.com"
    doc["plan_sha256"] = le.plan_sha256(doc)
    p.write_text(json.dumps(doc), encoding="utf-8")
    r = _go(h, t)
    assert not r["ok"] and r["error"] in ("plan_changed", "not_found", "not_waiting")


def test_no_go_from_the_phone(h):
    t = h.now + timedelta(seconds=80)
    a2 = h.auth("second")
    assert cosign.decline_device(h.eng, card_id=h.hitl_card_id(), approver_id="approver-second", typed_name="x",
                                 device_cookie=a2.cookie, now=t)["error"] == "not_real_name"
    assert cosign.decline_device(h.eng, card_id=h.hitl_card_id(), approver_id="approver-second",
                                 typed_name="Approver B", device_cookie=h.auth("first").cookie,
                                 now=t)["error"] == "device_not_enrolled"
    assert cosign.decline_device(h.eng, card_id="C-ffffffff", approver_id="approver-second",
                                 typed_name="Approver B", device_cookie=a2.cookie, now=t)["error"] == "not_found"
    r = cosign.decline_device(h.eng, card_id=h.hitl_card_id(), approver_id="approver-second",
                              typed_name="Approver B", device_cookie=a2.cookie, now=t)
    assert r["ok"] and r["plan_id"] == h.plan["plan_id"]
    st = hitl_queue.snapshot(h.eng)["status"]
    assert any(v.get("status") == "REJECTED" for v in st.values())
    audit = (h.eng / "alerts" / "audit.jsonl").read_text(encoding="utf-8")
    assert "plan_declined" in audit
    again = cosign.decline_device(h.eng, card_id=h.hitl_card_id(), approver_id="approver-second",
                                  typed_name="Approver B", device_cookie=a2.cookie, now=t)
    assert again["error"] == "not_waiting"
    # after a No-Go a Go is impossible
    assert not _go(h, t)["ok"]


def test_revoked_device_cannot_decide(h):
    t = h.now + timedelta(seconds=80)
    assert h.first_approval()["ok"]
    a2 = h.auth("second")
    assert ad.revoke_device(h.eng, "approver-second", a2.device_id, by="Approver A", confirm=True).get("ok")
    assert _go(h, t)["error"] == "device_not_enrolled"
