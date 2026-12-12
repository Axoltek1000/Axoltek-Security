# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""M3 Wave D integration (contract 8.3): detection -> plan -> card -> desktop first Go -> phone second Go through
the alert service -> run against the fake estate -> the war-room thread is complete and verified."""

from __future__ import annotations

import json
from datetime import timedelta
from urllib.parse import urlencode

from axoltek.alerting import config as acfg
from axoltek.alerting import service as svcmod
from axoltek.swarm import approver_devices as ad
from axoltek.swarm import fixtures_warroom as fw
from axoltek.swarm import warroom as wr
from axoltek.swarm import warroom_ai as wai

HOST = "127.0.0.1:8443"


def test_two_person_war_room_end_to_end(tmp_path, monkeypatch):
    h = fw.WarroomHarness(tmp_path / "eng")
    assert h.posted["ok"] and h.card_id
    card = wr.latest_card(h.eng, h.incident_id, h.card_id)
    assert card["state"] == "waiting" and card["plan_id"] == h.plan["plan_id"]

    # the desktop explains (no model installed: the facts answer) and Approver A gives the first Go
    r = wai.ask(h.eng, h.incident_id, "What does Go do?", viewer=h.desktop_viewer(), run_inline=True)
    assert r["ok"] and r["producer"] == "fallback"
    t1 = h.now + timedelta(seconds=40)
    fa = h.first_approval(t1)
    assert fa["ok"], fa
    wr.sync_sources(h.eng, h.incident_id, now=t1)
    assert wr.latest_card(h.eng, h.incident_id, h.card_id)["state"] == "waiting_second"

    # Approver B opens the phone link on the enrolled phone and gives the second Go
    res, token, box = h.phone_link(monkeypatch)
    assert res["ok"] and box.sent[0][1]["event_class"] == "warroom_invite"
    t2 = h.now + timedelta(seconds=80)
    svc = svcmod.Service(h.eng, cfg=acfg.load(h.eng), scope={"engagementId": "DEMO-INTEG"}, now_fn=lambda: t2)
    svc.cfg["service"]["publicBaseUrl"] = ""
    a2 = h.auth("second")
    cookie = {"Cookie": f"{ad.COOKIE_NAME}={a2.cookie}"}
    st = svc._handle("GET", f"/v1/warroom/{token}/state", dict(cookie), "127.0.0.1", lambda n: b"")
    state = json.loads(st.body)
    assert st.status == 200 and state["can_decide"] and state["cards"][0]["state"] == "waiting_second"
    body = urlencode({"card_id": h.card_id, "decision": "go", "typed_name": "Approver B",
                      "device_code": a2.code(t2), "csrf": svc._wr_csrf(token, a2.cookie)}).encode("ascii")
    hdr = dict(cookie, **{"Content-Length": str(len(body)), "Content-Type": "application/x-www-form-urlencoded",
                          "Host": HOST, "Origin": f"http://{HOST}"})
    d = svc._handle("POST", f"/v1/warroom/{token}/decide", hdr, "127.0.0.1", lambda n: body[:n])
    assert json.loads(d.body) == {"ok": True, "result": "second_recorded"}

    # unchanged M2 verification accepts the pair: two people, two devices, desktop first, phone second
    chk = h.verify_approvals(t2)
    assert chk.ok and [(a[0], a[3]) for a in chk.approvers] == [("Approver A", "first"), ("Approver B", "second")]
    assert len({a[2] for a in chk.approvers}) == 2

    # the run (fake connectors only) and the thread
    out, tr, rn, est = h.live.run(h.plan, approvals=chk, item=h.live.item(h.first_item), now=t2)
    assert out.get("outcome") == "verified_success", out
    wr.sync_sources(h.eng, h.incident_id, now=t2 + timedelta(seconds=5))
    kinds = [e["kind"] for e in wr.read_since(h.eng, h.incident_id, 0)["events"]]
    assert kinds[:3] == ["incident_opened", "detection", "card"]
    assert kinds.count("approval_recorded") == 2 and "question" in kinds and "answer" in kinds
    assert "run" in kinds
    final = wr.latest_card(h.eng, h.incident_id, h.card_id)
    assert final["state"] not in ("waiting", "waiting_second")
    v = wr.verify_thread(h.eng, h.incident_id)
    assert v["chain"] == "intact" and v["anchored"] is True

    # the phone link ends with the incident
    assert wr.close_incident(h.eng, h.incident_id, by="Approver A", confirm=True,
                             now=t2 + timedelta(minutes=5)) == {"ok": True}
    gone = svc._handle("GET", f"/v1/warroom/{token}/state", dict(cookie), "127.0.0.1", lambda n: b"")
    assert gone.status == 409
    assert wr.verify_thread(h.eng, h.incident_id)["chain"] == "intact"


# ------------------------------------------------------------------------------------------------------------------
# Every live detector, through the REAL runner and the REAL war room (no stubs): synthetic detector inputs ->
# runner.run -> ensure_incident / propose_plan / link_plan / post_detection -> the incident is sealed by two people
# -> desktop first Go -> phone second Go (decide_phone) -> unchanged M2 verify_plan_approvals -> run on the fake
# estate -> the thread is complete and verified.
import pytest  # noqa: E402

from axoltek.detections.live import runner as det_runner  # noqa: E402
from axoltek.detections.live import sources as det_sources  # noqa: E402
from axoltek.swarm import fixtures_detect as fx  # noqa: E402
from axoltek.swarm import fixtures_live as fl  # noqa: E402
from axoltek.swarm import fixtures_seal as fs  # noqa: E402

#: detector -> the classes whose plan must reach the war room (advice-only / single-source classes excluded).
PLANNED = {"D1": "risky_signin_inbox_rule", "D2": "token_replay", "D3": "device_code_phish",
           "D4": "mfa_reset_new_device", "D5": "sp_credential_added", "D6": "rmm_unsanctioned",
           "D7": "byovd_driver_load", "D8": "cloud_ransom_precursor", "D9": "vpn_session_anomaly"}


def _detected_harness(eng, demo, inc, plan_id, card_id, now):
    """A WarroomHarness view of an incident the runner opened (no harness-made detection or plan)."""
    live = object.__new__(fl.LiveHarness)
    live.eng, live.now, live.demo, live.connectors = eng, now, demo, demo["connectors"]
    live.incident_id = inc
    live.seal_id = fs.make_demo_seal(eng, inc, mode="live", now=now, authenticators=demo["authenticators"])
    h = object.__new__(fw.WarroomHarness)
    h.live, h.eng, h.now, h.incident_id = live, eng, now, inc
    from axoltek.swarm import live_executor as le
    g = le.get_plan(eng, plan_id)
    h.plan = {"ok": True, "plan_id": plan_id, "item_id": (g or {}).get("item_id")}
    h.card_id = card_id
    return h


@pytest.mark.parametrize("det", sorted(PLANNED))
def test_every_detector_plan_reaches_the_war_room_and_two_person_approval(tmp_path, monkeypatch, det):
    eng = tmp_path / "eng"
    t0 = fw.now_utc() - timedelta(minutes=30)                      # HITL items expire on the wall clock
    demo = fl.make_demo_live(eng, now=t0, seal=False)
    sc = json.loads((eng / "scope.json").read_text(encoding="utf-8"))
    sc["containmentSignalSources"] = [fx.EDGE]
    (eng / "scope.json").write_text(json.dumps(sc), encoding="utf-8")
    fx.write_inventory(eng)
    recs, alerts, hbs = fx.SCENARIOS[det](t0)
    monkeypatch.setattr(det_sources, "records", lambda e, ids=None: (list(recs), []))
    monkeypatch.setattr(det_sources, "alerts", lambda e, n: list(alerts))
    monkeypatch.setattr(det_sources, "heartbeats", lambda e: (list(hbs), "intact"))
    n = t0 + timedelta(minutes=30)
    out = det_runner.run(eng, run_id=f"integ-{det}", now=n)
    assert out["ok"] and out["refused"] == [] and len(out["plans"]) == 1, out

    # the detector's plan is in exactly one war-room incident, with a waiting decision card
    cls = PLANNED[det]
    incs = [i for i in wr.list_incidents(eng)["incidents"] if out["plans"][0] in i["plan_ids"]]
    assert len(incs) == 1 and incs[0]["detection_classes"] == [cls] and incs[0]["chain"] == "intact"
    inc = incs[0]["incident_id"]
    assert inc.startswith("INC-" + n.strftime("%Y%m%d"))           # the runner's clock, not the wall clock
    cards = [c for c in wr.state(eng, inc, viewer=wr.Viewer(surface="desktop-gui", name="Approver A",
                                                            approver_id=None, device_id=None, lang="en"))["cards"]
             if c.get("plan_id") == out["plans"][0]]
    assert len(cards) == 1 and cards[0]["state"] == "waiting" and cards[0]["rendered"]["what_go_does"]
    from axoltek.swarm import live_executor as le
    plan = le._load_plan(eng, out["plans"][0])
    structured = {str(v) for s in plan["steps"] for v in s["params"].values()}
    for t in cards[0]["targets"]:                                   # shown shortened / masked, never invented
        head, _sep, tail = t["display"].partition("…")
        assert any(v.startswith(head) and v.endswith(tail) for v in structured), t

    # two people on two devices: desktop first Go, phone second Go
    h = _detected_harness(eng, demo, inc, out["plans"][0], cards[0]["card_id"], n)
    t1 = n + timedelta(seconds=40)
    fa = h.first_approval(t1)
    assert fa["ok"], fa
    wr.sync_sources(eng, inc, now=t1)
    assert wr.latest_card(eng, inc, h.card_id)["state"] == "waiting_second"
    _res, token, _box = h.phone_link(monkeypatch)
    a2 = h.auth("second")
    acc, why = wr.phone_access(eng, token, a2.cookie)
    assert acc is not None, why
    t2 = n + timedelta(seconds=80)
    assert wr.decide_phone(eng, acc, card_id=h.card_id, decision="go", typed_name="Approver B",
                           device_code=a2.code(t2), device_cookie=a2.cookie,
                           override_phrase=None, now=t2) == {"ok": True, "result": "second_recorded"}
    chk = h.verify_approvals(t2, needs_override=bool(plan.get("needs_override")))
    assert chk.ok and [(a[0], a[3]) for a in chk.approvers] == [("Approver A", "first"), ("Approver B", "second")]

    # the run (fake connectors only) and a complete, verified thread
    estate = fl.FakeEstate(t2)
    estate.vpn[fx.VPN_USER] = 2                                     # the detector's VPN user has live sessions
    res, _tr, _rn, _est = h.live.run(h.plan, approvals=chk, item=h.live.item(h.first_item), estate=estate, now=t2)
    assert res.get("outcome") == "verified_success", res
    wr.sync_sources(eng, inc, now=t2 + timedelta(seconds=5))
    kinds = [e["kind"] for e in wr.read_since(eng, inc, 0)["events"]]
    assert kinds[:3] == ["incident_opened", "detection", "card"]
    assert kinds.count("approval_recorded") == 2 and "run" in kinds
    v = wr.verify_thread(eng, inc)
    assert v["chain"] == "intact" and v["anchored"] is True
