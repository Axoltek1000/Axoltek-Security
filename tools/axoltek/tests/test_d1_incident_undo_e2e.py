# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""UAT 2026-12 D-11: a D1 incident (suspicious sign-in, then a hidden inbox rule) taken end to end through the war
room, two people, the live run against the offline fake estate, and the undo, which needs two people again and then
restores the account. Example data only (example.com, temp folders, the fake estate of axoltek.swarm.fixtures_live)."""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from axoltek.swarm import fixtures_live as fl
from axoltek.swarm import live_executor as le
from axoltek.swarm import warroom as wr
from axoltek.swarm.fixtures_warroom import demo_finding

NOW = datetime.now(timezone.utc).replace(microsecond=0)     # hitl_queue.decide reads the wall clock
CLS = "risky_signin_inbox_rule"


@pytest.fixture()
def d1(tmp_path):
    h = fl.LiveHarness(tmp_path / "eng", now=NOW)
    wr._ensure_known(h.eng, h.incident_id, detection_class=CLS, n=NOW)
    plan = h.propose(CLS)
    assert plan["ok"], plan
    targets = {k: v for k, v in h.targets(CLS).items() if k != "incident_id"}
    posted = wr.post_detection(h.eng, h.incident_id,
                               demo_finding(detection_class=CLS, finding_id="DF-0000d1e2", detector="D1",
                                            targets=targets, signals=3, sources=2),
                               plan_id=plan["plan_id"], now=NOW)
    assert posted["ok"], posted
    return h, plan


def _viewer():
    return wr.Viewer(surface="desktop", name="Approver A", approver_id="approver-first", device_id=None, lang="en")


def test_d1_incident_is_listed_with_its_plain_language_card(d1):
    h, plan = d1
    st = wr.state(h.eng, h.incident_id, viewer=_viewer(), now=NOW)
    cards = st.get("cards") or []
    assert cards, st
    assert any(c.get("plan_id") == plan["plan_id"] or plan["plan_id"] in str(c) for c in cards)


def test_d1_containment_then_undo_needs_two_people_again_and_restores_the_account(d1):
    h, plan = d1
    est = fl.FakeEstate(NOW)
    assert est.users[fl.USER]["accountEnabled"] is True and fl.RULE_IDS[0] in est.rules[fl.USER]

    # One person, or the same person twice, never runs the containment.
    refused, *_ = h.run(plan, approvals=fl.approvals_for(ok=False), estate=est)
    assert not refused.get("ok") and est.change_log == []
    same, *_ = h.run(plan, approvals=fl.approvals_for(same_person=True), estate=est)
    assert not same.get("ok") and est.change_log == []

    res, *_ = h.run(plan, estate=est)                     # two people on two devices
    assert res.get("ok") and res.get("run_id"), res
    assert est.users[fl.USER]["accountEnabled"] is False                     # sign-in turned off
    assert fl.RULE_IDS[0] not in est.rules[fl.USER]                           # hidden inbox rule removed
    assert all(m["id"] != fl.METHOD_IDS[0] for m in est.methods[fl.USER])     # attacker's sign-in method removed

    rb = le.propose_rollback(h.eng, res["run_id"], steps=None, by="Approver A", now=NOW)
    assert rb["ok"], rb
    undo_plan = le.get_plan(h.eng, rb["plan_id"])["plan"]
    assert undo_plan["kind"] == "rollback" and undo_plan["rollback_of"]["run_id"] == res["run_id"]
    assert h.item(rb["item_id"])["action_id"] == "LIVE-ROLLBACK"              # a two-person card like any plan

    before = list(est.change_log)
    undo_refused, *_ = h.run(rb, approvals=fl.approvals_for(ok=False), estate=est)
    assert not undo_refused.get("ok") and est.change_log == before           # the undo also needs two people
    assert est.users[fl.USER]["accountEnabled"] is False

    undone, *_ = h.run(rb, estate=est)
    assert undone.get("ok") and undone.get("run_id"), undone
    assert est.users[fl.USER]["accountEnabled"] is True                       # the account works again
    assert any(r.get("displayName") == "move all" for r in est.rules[fl.USER].values())   # rule put back
    assert len(est.methods[fl.USER]) == 2                                     # the method list is whole again

    tl = le.timeline(h.eng, undone["run_id"])
    assert tl["runs"] and tl["runs"][0]["run_id"] == undone["run_id"]
    recs, chain_ok, _ = le.read_runs(h.eng)
    assert chain_ok and {res["run_id"], undone["run_id"]} <= {r.get("run_id") for r in recs}
