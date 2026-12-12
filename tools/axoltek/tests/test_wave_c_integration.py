# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave C integration: a live plan from the responder through the HITL card, the attended apply pass, the run,
the rollback card and the watch, against the offline fake estate (contract 7.1, 7.2 and 8.3)."""

from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from axoltek.swarm import cosign, execution, hitl_queue
from axoltek.swarm import fixtures_live as fl
from axoltek.swarm import live_executor as le

NOW = datetime.now(timezone.utc).replace(microsecond=0)
NAMES = ["Approver A", "Approver B"]


@pytest.fixture()
def world(tmp_path, monkeypatch):
    h = fl.LiveHarness(tmp_path / "eng", now=NOW)
    est = fl.FakeEstate(NOW)
    calls = {"tr": [], "rn": []}

    def tr_factory(eng):
        tr = fl.mock_pair(est)[0]
        calls["tr"].append(tr)
        return tr

    def rn_factory():
        rn = fl.mock_pair(est)[1]
        calls["rn"].append(rn)
        return rn

    monkeypatch.setattr(le, "TRANSPORT_FACTORY", tr_factory)
    monkeypatch.setattr(le, "RUNNER_FACTORY", rn_factory)
    sent = []
    monkeypatch.setattr(le, "NOTIFY_HOOK", lambda eng, cls, ref: sent.append((cls, ref)) or True)
    checks = []

    def verify(eng, **k):
        checks.append(k)
        return fl.approvals_for()

    monkeypatch.setattr(cosign, "verify_plan_approvals", verify)
    return SimpleNamespace(h=h, est=est, calls=calls, sent=sent, checks=checks)


def _conductor(eng, *, attended=True, stop=False):
    added = []
    return SimpleNamespace(eng=eng, config=SimpleNamespace(apply_only=attended, attended=attended),
                           warden=SimpleNamespace(poll_stop=lambda: stop, halt=threading.Event()),
                           ctx=SimpleNamespace(add=lambda **k: added.append(k), counts={}), _added=added)


def _out():
    return {"done": 0, "refused": 0, "later": 0, "expired": 0, "waiting": 0}


def _apply(eng, item, ticket, *, attended=True, stop=False, names=NAMES):
    out = _out()
    c = _conductor(eng, attended=attended, stop=stop)
    execution.handle(c, item, {"ticket_id": ticket}, list(names), "X", NOW, out, {"tickets": {}})
    return out, c


def _status(eng, iid):
    return (hitl_queue.snapshot(eng)["status"].get(iid) or {}).get("status")


def _changes(w):
    return sum(fl.change_count(t, r) for t, r in zip(w.calls["tr"], w.calls["rn"])) if w.calls["tr"] else 0


def test_responder_to_card_to_run_to_rollback(world, monkeypatch):
    from axoltek.swarm import responder
    w = world
    h = w.h
    monkeypatch.setattr(responder, "_draft_package",
                        lambda eng, **k: {"ok": True, "response_id": "RSP-0000abcd", "signals": 2,
                                          "state": "waiting_two_people"})
    trig = {"kind": "alert", "detection_class": "token_replay",
            "targets": {"user": fl.USER, "incident_id": h.incident_id},
            "signals": [{"source": "siem", "evidence_id": "EV-1"}, {"source": "ueba", "evidence_id": "EV-2"}]}
    out = responder.draft(h.eng, trigger=trig, run_id="r1", now=NOW)
    lp = out["live_plan"]
    assert lp["ok"], lp
    item = h.item(lp["item_id"])
    assert item["action_id"] == "LIVE-CONTAINMENT" and item["approval_path"] == "two_people"

    # the unattended pass never runs it
    o, _c = _apply(h.eng, item, "T-0001", attended=False)
    assert o["waiting"] == 1 and w.est.change_log == [] and _status(h.eng, item["id"]) is None

    # the attended pass with two distinct people runs it
    o, c = _apply(h.eng, item, "T-0001")
    assert o["done"] == 1, c._added
    assert w.checks[-1]["plan_id"] == lp["plan_id"] and w.checks[-1]["seal_id"] == h.seal_id
    assert w.est.users[fl.USER]["accountEnabled"] is False
    assert _status(h.eng, item["id"]) == "DONE"
    run = le.timeline(h.eng)["runs"][0]
    assert run["outcome"] == "verified_success" and run["mode"] == "live"

    # a second apply of the same card does nothing (status already final)
    before = list(w.est.change_log)
    _apply(h.eng, item, "T-0001")
    assert w.est.change_log == before

    # rollback through its own two-person card
    rb = le.propose_rollback(h.eng, run["run_id"], steps=None, by="Approver A", now=NOW)
    assert rb["ok"]
    rb_item = h.item(rb["item_id"])
    assert rb_item["action_id"] == "LIVE-ROLLBACK"
    o, _c = _apply(h.eng, rb_item, "T-0002", names=["Approver A", " approver  a "])
    assert o["refused"] == 1 and w.est.users[fl.USER]["accountEnabled"] is False
    rb2 = le.propose_rollback(h.eng, run["run_id"], steps=None, by="Approver A", now=NOW)
    assert rb2["ok"], rb2
    o, c2 = _apply(h.eng, h.item(rb2["item_id"]), "T-0003")
    assert o["done"] == 1, (o, c2._added, le.timeline(h.eng)["runs"][0])
    assert w.est.users[fl.USER]["accountEnabled"] is True


def test_dry_run_mode_records_without_calls(world):
    from axoltek.swarm import session_seal as ss
    w = world
    h = w.h
    r = h.propose("external_attack_source")
    assert ss.set_engagement_mode(h.eng, mode="dry_run", by="Approver A", typed_confirmation="", confirm=True,
                                  now=NOW)["ok"]
    o, c = _apply(h.eng, h.item(r["item_id"]), "T-0001")
    assert w.est.change_log == [] and _changes(w) == 0
    assert o["refused"] + o["done"] == 1


def test_stop_in_warden_halts_before_anything(world):
    w = world
    h = w.h
    r = h.propose("external_attack_source")
    with pytest.raises(Exception):
        _apply(h.eng, h.item(r["item_id"]), "T-0001", stop=True)
    assert w.est.change_log == [] and _changes(w) == 0


def test_verify_failure_through_apply_reopens_a_new_card(world):
    w = world
    h = w.h
    w.est.silent = {"graph.patch"}
    r = h.propose("token_replay")
    o, c = _apply(h.eng, h.item(r["item_id"]), "T-0001")
    assert _status(h.eng, r["item_id"]) == "FAILED"
    assert any(cls == "verify_failed" for cls, _ in w.sent)
    live_cards = [it for it in hitl_queue.snapshot(h.eng)["items"].values()
                  if it.get("action_id") == "LIVE-CONTAINMENT" and it["id"] != r["item_id"]]
    assert len(live_cards) == 1                                          # the reopened card waits for people


def test_plan_changed_after_card_refused(world):
    import json
    w = world
    h = w.h
    r = h.propose("external_attack_source")
    p = le.plan_path(h.eng, r["plan_id"])
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc["steps"][0]["params"]["ttl_minutes"] = 1440
    doc["plan_sha256"] = le.plan_sha256(doc)
    p.write_text(json.dumps(doc), encoding="utf-8")
    o, _c = _apply(h.eng, h.item(r["item_id"]), "T-0001")
    assert o["refused"] == 1 and w.est.change_log == []
    assert hitl_queue.snapshot(h.eng)["status"][r["item_id"]]["reason_key"] == "swarm.live.refuse.plan_changed"


def test_watch_and_expiry_after_apply(world):
    w = world
    h = w.h
    r = h.propose("external_attack_source", ttl_minutes=15)
    o, _c = _apply(h.eng, h.item(r["item_id"]), "T-0001")
    assert o["done"] == 1 and w.est.alias == [fl.BLOCK_IP]
    assert le.watch_tick(h.eng, now=NOW + timedelta(minutes=2))["checked"] == 1
    assert le.expire_due(h.eng, now=NOW + timedelta(minutes=16))["expired"] == 1
    assert w.est.alias == []


def test_propose_and_attended_apply_inside_agent_write_guard(world, monkeypatch, tmp_path):
    """The swarm runs the responder and the attended apply pass inside ``agent_write_guard``: the live executor's
    own files go through the sandbox's narrow ``guarded_writer`` exemption, everything else stays refused."""
    from axoltek.swarm import responder
    from axoltek.trust import sandbox
    w = world
    h = w.h
    monkeypatch.setattr(responder, "_draft_package",
                        lambda eng, **k: {"ok": True, "response_id": "RSP-0000abcd", "signals": 2,
                                          "state": "waiting_two_people"})
    trig = {"kind": "alert", "detection_class": "token_replay",
            "targets": {"user": fl.USER, "incident_id": h.incident_id},
            "signals": [{"source": "siem", "evidence_id": "EV-1"}, {"source": "ueba", "evidence_id": "EV-2"}]}
    with sandbox.agent_write_guard(h.eng, actor="swarm") as g:
        lp = responder.draft(h.eng, trigger=trig, run_id="r1", now=NOW)["live_plan"]
        assert lp["ok"], (lp, g["violations"])
        o, c = _apply(h.eng, h.item(lp["item_id"]), "T-0001")
        assert o["done"] == 1, c._added
        # an agent-style direct write to a live file is still refused inside the guard
        with pytest.raises(sandbox.ControlFileWriteDenied):
            le.blocks_path(h.eng).write_text("{}", encoding="utf-8")
        with pytest.raises(sandbox.ControlFileWriteDenied):
            le.plan_path(h.eng, lp["plan_id"]).write_text("{}", encoding="utf-8")
    run = le.timeline(h.eng)["runs"][0]
    assert run["outcome"] == "verified_success" and le.timeline(h.eng)["chain"] == "intact"
    assert w.est.users[fl.USER]["accountEnabled"] is False


def test_guarded_writer_live_exemption_is_narrow(tmp_path):
    from axoltek.trust import sandbox
    eng = tmp_path / "eng"
    # only the live executor may ask, and only in the one folder per name
    with pytest.raises(sandbox.ControlFileWriteDenied):
        sandbox.guarded_writer(eng / "swarm" / "live" / "plans" / "LP-0000abcd.json", writer="x")
    with pytest.raises(sandbox.ControlFileWriteDenied):
        sandbox._guarded_writer_block(eng / "swarm" / "live" / "LP-0000abcd.json", "x").__enter__()
    with pytest.raises(sandbox.ControlFileWriteDenied):
        sandbox._guarded_writer_block(eng / "swarm" / "blocks.json", "x").__enter__()
    with pytest.raises(sandbox.ControlFileWriteDenied):
        sandbox._guarded_writer_block(eng / "swarm" / "incidents" / "INC-1" / "session-seal.json", "x").__enter__()
    with pytest.raises(sandbox.ControlFileWriteDenied):
        sandbox._guarded_writer_block(eng / "swarm" / "vault" / "connectors.vault.json", "x").__enter__()
    for ok in (eng / "swarm" / "live" / "plans" / "LP-0000abcd.json", eng / "swarm" / "live" / "blocks.json",
               eng / "swarm" / "live" / "watchlist.json", eng / "swarm" / "live-runs.jsonl"):
        with sandbox._guarded_writer_block(ok, "x"):
            pass


# ------------------------------------------------------------------ the whole flow, no approval stub ---
def _real_two_device_approvals(h, card_id, plan, at, signer):
    """Desktop first approval (queue ticket + device code) and the phone co-sign of the second approver, through
    lane SEAL's real APIs (contract 3.2 / 3.3), exactly as the GUI and the phone page drive them."""
    import re
    from axoltek.swarm import approver_devices as ad
    auth = h.demo["authenticators"]
    assert hitl_queue.decide(h.eng, card_id, "APPROVE", approver="Approver A", signer=signer, now=at)["ok"]
    card = cosign._card(h.eng, card_id, at)
    item_id = card["items"][0]["item_id"]
    first_ticket = cosign._first_approval(h.eng, item_id)["ticket_id"]
    proof = ad.verify_code(h.eng, "approver-first", auth["approver-first"].code(at), purpose=f"plan:{plan['plan_id']}",
                           bind=plan["plan_sha256"], now=at)
    assert proof is not None
    rec = cosign.record_device_approval(
        h.eng, proof, role="first", card_id=card_id, item_id=item_id, ticket_id=first_ticket, cosign_id=None,
        plan_id=plan["plan_id"], plan_sha256=plan["plan_sha256"], seal_id=h.seal_id, typed_name="Approver A",
        surface="desktop-gui", override_never_isolate=False, now=at)
    assert rec["ok"], rec
    sent = []
    assert cosign.request_cosign(h.eng, card_id, approver_id="approver-second",
                                 send=lambda a, m: sent.append(m) or True, now=at)["ok"]
    token = sent[-1]["link"].rsplit("/", 1)[1]
    phone = auth["approver-second"]
    page = cosign.render_get(h.eng, token, now=at, device_cookie=phone.cookie)
    csrf = re.search(r'name="csrf" value="([0-9a-f]{64})"', page).group(1)
    done = cosign.confirm(h.eng, token, {"csrf": csrf, "typed_name": "Approver B", "device_code": phone.code(at)}, now=at,
                          client={"gui_session": False, "device_cookie": phone.cookie})
    assert done, done
    return item_id, first_ticket


def test_full_flow_with_real_device_approvals_and_no_stubs(tmp_path, monkeypatch):
    from axoltek.trust import tickets as tk
    h = fl.LiveHarness(tmp_path / "eng", now=NOW)
    est = fl.FakeEstate(NOW)
    monkeypatch.setattr(le, "TRANSPORT_FACTORY", lambda eng: fl.mock_pair(est)[0])
    monkeypatch.setattr(le, "RUNNER_FACTORY", lambda: fl.mock_pair(est)[1])
    monkeypatch.setattr(le, "NOTIFY_HOOK", lambda eng, cls, ref: True)
    r = h.propose("token_replay")
    assert r["ok"], r
    plan = le.get_plan(h.eng, r["plan_id"], now=NOW)["plan"]
    at = NOW + timedelta(seconds=40)
    # without the device-bound approvals nothing runs, even with two names on the tickets
    o, _c = _apply(h.eng, h.item(r["item_id"]), "T-0001")
    assert o["refused"] == 1 and est.change_log == []
    r = h.propose("token_replay")
    plan = le.get_plan(h.eng, r["plan_id"], now=NOW)["plan"]
    item_id, ticket = _real_two_device_approvals(h, r["card_id"], plan, at, tk.SessionSigner.generate())
    chk = cosign.verify_plan_approvals(h.eng, plan_id=plan["plan_id"], plan_sha256=plan["plan_sha256"],
                                       seal_id=h.seal_id, item_id=item_id, first_ticket_id=ticket,
                                       needs_override=False, now=at)
    assert chk.ok, chk
    out = _out()
    c = _conductor(h.eng)
    execution.handle(c, h.item(item_id), {"ticket_id": ticket}, list(NAMES), "X", at, out, {"tickets": {}})
    assert out["done"] == 1, c._added
    assert est.users[fl.USER]["accountEnabled"] is False
    run = le.timeline(h.eng)["runs"][-1]
    assert run["outcome"] == "verified_success" and sorted(run["approvers"]) == NAMES
