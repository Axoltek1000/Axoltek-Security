# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 3 lane A: the "Needs your OK" queue, decisions, legacy submissions and the phone co-sign link.

Sandbox engagement folders only (tmp_path), RFC 5737 addresses, example names. The phone is a file
(OutboxSender); the alert service is exercised through ``Service._handle`` without opening a socket."""

import json
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

import pytest

from axoltek.swarm import cosign, hitl_queue
from axoltek.swarm.fixtures_approvals import (FIRST_PERSON, SECOND_PERSON, OutboxSender, _ensure_scope,
                                              confirm_cosign_from_outbox, make_demo_alerting, make_demo_queue)
from axoltek.trust import tickets as tk

# A minute before the real clock: every call below passes now=NOW, and the few paths that read the real clock
# (ticket and cosign checks) stay consistent with it, so the suite does not go stale as the calendar moves on.
NOW = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=1)
SMB = {"port": 445, "probe_type": "SMB-NEGOTIATE"}
WEB = {"port": 80, "probe_type": "HTTP-GET"}


@pytest.fixture
def eng(tmp_path):
    e = tmp_path / "eng"
    e.mkdir()
    _ensure_scope(e)
    return e


def prop(e, aid="PROBE-SMB-NEGOTIATE", asset="192.0.2.20", args=None, tier=2, path="person", now=NOW,
         executable=True, nek=None, run_id="run-example"):
    args = SMB if args is None else args
    return hitl_queue.propose(e, run_id=run_id, source="swarm", action_id=aid, asset=asset, args=args, tier=tier,
                              risk="R3" if tier >= 3 else "R2", approval_path=path, executable=executable,
                              not_executable_key=nek, now=now,
                              card=hitl_queue.build_card(aid, asset, port=args.get("port"), approval_path=path))


def cards(e, key_id=None, now=NOW, done=False):
    return {c["card_id"]: c for c in hitl_queue.list_items(e, signer_key_id=key_id, now=now,
                                                           include_done=done)["cards"]}


# ------------------------------------------------------------------------------------ queue file ---
def test_queue_is_hash_chained_and_tamper_is_detected(eng):
    assert prop(eng)["ok"]
    assert prop(eng, asset="192.0.2.21")["ok"]
    path = hitl_queue.queue_path(eng)
    recs, lines, ok, _why = hitl_queue.read_chain(path)
    assert ok and [r["seq"] for r in recs] == [1, 2]
    assert recs[1]["prev_entry_sha256"] == hitl_queue._sha(lines[0])
    raw = path.read_text(encoding="utf-8").splitlines(keepends=True)
    raw[0] = raw[0].replace("192.0.2.20", "192.0.2.22")             # an earlier line: the chain breaks
    path.write_text("".join(raw), encoding="utf-8")
    assert not hitl_queue.read_chain(path)[2]
    assert prop(eng, asset="192.0.2.23") == {"ok": False, "error": "chain_broken"}
    signer = tk.SessionSigner.generate()
    cid = next(iter(cards(eng)), "C-00000000")
    assert hitl_queue.decide(eng, cid, "APPROVE", approver=FIRST_PERSON, signer=signer, now=NOW)["ok"] is False


def test_similar_tier2_steps_batch_into_one_card_and_duplicates_are_ignored(eng):
    a = prop(eng, asset="192.0.2.11", args=WEB, aid="PROBE-HTTP-GET")
    b = prop(eng, asset="192.0.2.12", args=WEB, aid="PROBE-HTTP-GET")
    c = prop(eng, asset="192.0.2.11", args=WEB, aid="PROBE-HTTP-GET")
    assert a["card_id"] == b["card_id"] and b["batched"] and c["duplicate"]
    cs = cards(eng)
    assert len(cs) == 1 and len(cs[a["card_id"]]["items"]) == 2


def test_queue_holds_at_most_ten_waiting_cards(eng):
    aids = ["PROBE-SMB-NEGOTIATE", "PROBE-HTTP-GET", "CRED-AUDIT"]
    made = 0
    for i in range(1, 40):
        aid = aids[i % 3]
        args = SMB if aid == "PROBE-SMB-NEGOTIATE" else (WEB if aid == "PROBE-HTTP-GET" else
                                                          {"port": 389, "task": "T2-CRED-AUDIT-01"})
        r = prop(eng, aid=aid, asset=f"192.0.2.{i}", args=args, run_id=f"run-{i}")
        if not r["ok"]:
            assert r["error"] == "queue_full"
            break
        made += 1
    assert len(cards(eng)) == hitl_queue.PENDING_CAP
    assert made >= hitl_queue.PENDING_CAP


def test_items_expire_after_a_day_and_cannot_be_approved(eng):
    r = prop(eng, now=NOW - timedelta(hours=25))
    signer = tk.SessionSigner.generate()
    res = hitl_queue.decide(eng, r["card_id"], "APPROVE", approver=FIRST_PERSON, signer=signer, now=NOW)
    assert res == {"ok": False, "error": "expired"}
    assert cards(eng, done=True)[r["card_id"]]["state"] == "expired"


def test_propose_refuses_bad_shapes(eng):
    card = hitl_queue.build_card("PROBE-SMB-NEGOTIATE", "192.0.2.20", port=445, approval_path="person")
    assert hitl_queue.propose(eng, run_id="r", source="swarm", action_id="RUN-ANYTHING", asset="192.0.2.20",
                              args=SMB, tier=2, risk="R2", approval_path="person", executable=True,
                              not_executable_key=None, card=card)["error"] == "bad_value"
    assert hitl_queue.propose(eng, run_id="r", source="gui", action_id="PROBE-SMB-NEGOTIATE", asset="192.0.2.20",
                              args=SMB, tier=2, risk="R2", approval_path="person", executable=True,
                              not_executable_key=None, card=card)["error"] == "bad_value"
    assert prop(eng, tier=1)["error"] == "bad_value"
    assert prop(eng, tier=3, path="person")["error"] == "bad_value"            # tier 3 needs two people
    assert prop(eng, path="recommendation")["error"] == "bad_value"            # a recommendation never runs
    assert prop(eng, asset="not-an-ip")["error"] in ("bad_value", "io_error")


# ------------------------------------------------------------------------------------- decisions ---
def test_decide_errors_and_name_rules(eng):
    r = prop(eng)
    s = tk.SessionSigner.generate()
    assert hitl_queue.decide(eng, "C-zzzz", "APPROVE", approver=FIRST_PERSON, signer=s, now=NOW)["error"] \
        == "not_found"
    assert hitl_queue.decide(eng, "C-00000000", "APPROVE", approver=FIRST_PERSON, signer=s, now=NOW)["error"] \
        == "not_found"
    assert hitl_queue.decide(eng, r["card_id"], "RUN", approver=FIRST_PERSON, signer=s, now=NOW)["error"] \
        == "bad_value"
    assert hitl_queue.decide(eng, r["card_id"], "APPROVE", approver=FIRST_PERSON, signer="key",
                             now=NOW)["error"] == "io_error"
    for bad in ("", "admin", "AI", "gui", "llama3.2", None):
        assert hitl_queue.decide(eng, r["card_id"], "APPROVE", approver=bad, signer=s, now=NOW)["error"] \
            == "name_required"
    ok = hitl_queue.decide(eng, r["card_id"], "APPROVE", approver=FIRST_PERSON, signer=s, now=NOW)
    assert ok["ok"] and ok["state"] == "approved" and len(ok["ticket_ids"]) == 1
    again = hitl_queue.decide(eng, r["card_id"], "APPROVE", approver=FIRST_PERSON, signer=s, now=NOW)
    assert again == {"ok": False, "error": "not_pending"}


def test_skip_without_a_name_is_recorded_as_gui_never_a_made_up_person(eng):
    r = prop(eng)
    s = tk.SessionSigner.generate()
    res = hitl_queue.decide(eng, r["card_id"], "SKIP", approver="", signer=s, now=NOW)
    assert res["ok"] and res["state"] == "skipped"
    c = cards(eng, s.key_id, done=True)[r["card_id"]]
    assert c["state"] == "skipped" and c["decided_by"] == ["gui"]


def test_recommendation_cards_cannot_be_approved(eng):
    r = prop(eng, aid="CATALOGUE-T2-COMMAND", args={"cve": "CVE-2099-0001"}, path="recommendation",
             executable=False, nek="swarm.refuse.ceremony_pending")
    s = tk.SessionSigner.generate()
    assert hitl_queue.decide(eng, r["card_id"], "APPROVE", approver=FIRST_PERSON, signer=s, now=NOW)["error"] \
        == "not_executable"
    assert hitl_queue.decide(eng, r["card_id"], "REJECT", approver=FIRST_PERSON, signer=s, now=NOW)["ok"]


def test_tier3_first_approval_waits_for_a_second_person(eng):
    r = prop(eng, aid="CRED-AUDIT", asset="192.0.2.30", args={"port": 389, "task": "T2-CRED-AUDIT-01"}, tier=3,
             path="two_people")
    s = tk.SessionSigner.generate()
    res = hitl_queue.decide(eng, r["card_id"], "APPROVE", approver=FIRST_PERSON, signer=s, now=NOW)
    assert res["state"] == "waiting_second"
    c = cards(eng, s.key_id)[r["card_id"]]
    assert c["state"] == "waiting_second" and c["first_approver"] == FIRST_PERSON
    assert hitl_queue.decide(eng, r["card_id"], "APPROVE", approver=SECOND_PERSON, signer=s, now=NOW)["error"] \
        == "not_pending"                                    # the second person is only ever the phone link


def test_older_session_key_shows_approve_again(eng):
    r = prop(eng)
    old, new = tk.SessionSigner.generate(), tk.SessionSigner.generate()
    assert hitl_queue.decide(eng, r["card_id"], "APPROVE", approver=FIRST_PERSON, signer=old, now=NOW)["ok"]
    c = cards(eng, new.key_id)[r["card_id"]]
    assert c["state"] == "pending" and c["needs_reapproval"] is True


# ----------------------------------------------------------------------------- legacy submission ---
def test_submit_external_maps_fixed_actions_and_only_raises_the_tier(eng):
    r = hitl_queue.submit_external(eng, {"id": "P-1", "tool": "pwsh", "target": "192.0.2.20", "risk_class": "R2",
                                         "args": {"ProbeType": "SMB-NEGOTIATE", "Port": 445}}, now=NOW)
    assert r["ok"] and r["needs_two"] is False
    c = cards(eng)[r["card_id"]]
    assert c["action_id"] == "PROBE-SMB-NEGOTIATE" and c["source"] == "agent-loop"
    r3 = hitl_queue.submit_external(eng, {"id": "P-2", "tool": "pwsh", "target": "192.0.2.21", "tier": 1,
                                          "args": {"ProbeType": "SMB-NEGOTIATE", "Port": 445}}, now=NOW)
    assert r3["needs_two"] is True                          # no risk class: two people (fail closed)
    assert hitl_queue.submit_external(eng, {"id": "P-1", "tool": "pwsh", "target": "192.0.2.22", "risk_class": "R2",
                                            "args": {"ProbeType": "SMB-NEGOTIATE", "Port": 445}},
                                      now=NOW)["error"] == "duplicate_id"


@pytest.mark.parametrize("hostile", [
    {"id": "H-1", "tool": "pwsh", "target": "192.0.2.20; rm -rf /", "risk_class": "R2", "args": {}},
    {"id": "", "tool": "pwsh", "target": "192.0.2.20", "risk_class": "R2"},
    {"id": "H-3", "tool": "pwsh", "target": "example.org", "risk_class": "R2"},
    "not a dict",
    None,
])
def test_submit_external_refuses_hostile_input(eng, hostile):
    r = hitl_queue.submit_external(eng, hostile, now=NOW)
    assert r["ok"] is False


def test_submit_external_drops_server_only_fields_and_unknown_tools_become_recommendations(eng):
    r = hitl_queue.submit_external(eng, {
        "id": "H-9", "tool": "nuclei", "target": "192.0.2.20", "risk_class": "R2",
        "args": {"cmd": "Invoke-Expression evil"}, "human_action": "AUTO_TIER1", "approvers": [FIRST_PERSON],
        "executable": True, "approval_path": "person", "argsSha256": "0" * 64, "policy_usage": {"count": 0},
        "ticket": {"ticket_id": "T-0000000000000000"}}, now=NOW)
    assert r["ok"]
    c = cards(eng)[r["card_id"]]
    assert c["action_id"] == "CATALOGUE-T2-COMMAND" and c["executable"] is False
    assert c["approval_path"] == "recommendation" and c["decided_by"] == []
    item = hitl_queue.snapshot(eng)["items"][r["item_id"]]
    assert "cmd" not in json.dumps(item["args"]) and item["argsSha256"] != "0" * 64


def test_submit_external_t3_label_never_lowered(eng):
    r = hitl_queue.submit_external(eng, {"id": "H-10", "tool": "pwsh", "target": "192.0.2.20", "risk_class": "R1",
                                         "task": "T3-SOMETHING", "args": {"ProbeType": "HTTP-GET", "Port": 80}},
                                   now=NOW)
    assert r["ok"] and r["needs_two"] is True


# -------------------------------------------------------------------------------------- co-sign ---
def _tier3_waiting(e, signer):
    make_demo_alerting(e)
    r = prop(e, aid="CRED-AUDIT", asset="192.0.2.30", args={"port": 389, "task": "T2-CRED-AUDIT-01"}, tier=3,
             path="two_people", now=datetime.now(timezone.utc))
    assert hitl_queue.decide(e, r["card_id"], "APPROVE", approver=FIRST_PERSON, signer=signer)["ok"]
    return r


def test_cosign_round_trip_marks_the_card_approved(eng, tmp_path):
    s = tk.SessionSigner.generate()
    r = _tier3_waiting(eng, s)
    box = OutboxSender(tmp_path / "outbox.jsonl")
    assert cosign.request_cosign(eng, r["card_id"], approver_id="a1", send=box)["error"] == "same_person"
    req = cosign.request_cosign(eng, r["card_id"], approver_id="a2", send=box)
    assert req["ok"] and "link" not in req and len(box.messages()) == 1
    msg = box.messages()[0]
    assert msg["to"] == "a2" and "/v1/cosign/" in msg["message"]["link"]
    html = confirm_cosign_from_outbox(eng, box, SECOND_PERSON)
    assert "swarm.cosign.page.done" in html or cosign.cosign_status(eng, r["card_id"])["state"] == "confirmed"
    assert hitl_queue.finalize_cosigned(eng, signer=s)["finalized"] == [r["card_id"]]
    c = cards(eng, s.key_id, now=datetime.now(timezone.utc), done=True)[r["card_id"]]
    assert c["state"] == "approved" and set(c["decided_by"]) >= {FIRST_PERSON, SECOND_PERSON}
    # the link is single use
    token = msg["message"]["link"].rsplit("/", 1)[1]
    assert cosign.confirm(eng, token, {"csrf": "x", "typed_name": SECOND_PERSON}) == \
        cosign._message_page("swarm.cosign.page.used")


def test_cosign_get_never_confirms_and_csrf_is_required(eng, tmp_path):
    s = tk.SessionSigner.generate()
    r = _tier3_waiting(eng, s)
    box = OutboxSender(tmp_path / "outbox.jsonl")
    assert cosign.request_cosign(eng, r["card_id"], approver_id="a2", send=box)["ok"]
    token = box.messages()[-1]["message"]["link"].rsplit("/", 1)[1]
    for _ in range(3):
        cosign.render_get(eng, token)
    assert cosign.cosign_status(eng, r["card_id"])["state"] == "sent"
    page = cosign.confirm(eng, token, {"csrf": "0" * 64, "typed_name": SECOND_PERSON})
    assert page == cosign._message_page("swarm.cosign.page.csrf")
    assert cosign.cosign_status(eng, r["card_id"])["state"] == "sent"


def test_three_wrong_names_burn_the_link(eng, tmp_path):
    s = tk.SessionSigner.generate()
    r = _tier3_waiting(eng, s)
    box = OutboxSender(tmp_path / "outbox.jsonl")
    assert cosign.request_cosign(eng, r["card_id"], approver_id="a2", send=box)["ok"]
    for wrong in ("Someone Else", FIRST_PERSON, "Robin Example"):
        confirm_cosign_from_outbox(eng, box, wrong)
    confirm_cosign_from_outbox(eng, box, SECOND_PERSON)                 # too late: the link is refused
    assert cosign.cosign_status(eng, r["card_id"])["state"] != "confirmed"
    assert hitl_queue.finalize_cosigned(eng, signer=s)["finalized"] == []


def test_cosign_refusals(eng, tmp_path):
    s = tk.SessionSigner.generate()
    box = OutboxSender(tmp_path / "outbox.jsonl")
    t2 = prop(eng)
    assert cosign.request_cosign(eng, t2["card_id"], approver_id="a2", send=box)["error"] == "not_tier3"
    r = _tier3_waiting(eng, s)
    assert cosign.request_cosign(eng, r["card_id"], approver_id="nobody", send=box)["error"] == "no_second_approver"
    assert cosign.request_cosign(eng, r["card_id"], approver_id="a2",
                                 send=OutboxSender(tmp_path / "x.jsonl", ok=False))["error"] == "send_failed"
    assert cosign.request_cosign(eng, "C-zz", approver_id="a2", send=box)["error"] == "not_found"


def test_newer_link_supersedes_the_older_one(eng, tmp_path):
    s = tk.SessionSigner.generate()
    r = _tier3_waiting(eng, s)
    box = OutboxSender(tmp_path / "outbox.jsonl")
    assert cosign.request_cosign(eng, r["card_id"], approver_id="a2", send=box)["ok"]
    old = box.messages()[-1]["message"]["link"].rsplit("/", 1)[1]
    assert cosign.request_cosign(eng, r["card_id"], approver_id="a2", send=box)["ok"]
    page = cosign.render_get(eng, old)
    assert 'name="csrf"' not in page


def test_alert_service_cosign_routes(eng, tmp_path):
    from axoltek.alerting import config as acfg
    from axoltek.alerting.service import Service
    s = tk.SessionSigner.generate()
    r = _tier3_waiting(eng, s)
    box = OutboxSender(tmp_path / "outbox.jsonl")
    assert cosign.request_cosign(eng, r["card_id"], approver_id="a2", send=box)["ok"]
    token = box.messages()[-1]["message"]["link"].rsplit("/", 1)[1]
    svc = Service(eng, cfg=acfg.load(eng), scope={"engagementId": "example-eng"})
    got = svc._handle("GET", "/v1/cosign/" + token, {}, "127.0.0.1", lambda n: b"")
    assert got.status == 200 and got.headers["Content-Type"].startswith("text/html")
    csrf = re.search(r'name="csrf" value="([0-9a-f]{64})"', got.body.decode("utf-8")).group(1)
    assert cosign.cosign_status(eng, r["card_id"])["state"] == "sent"
    body = urlencode({"csrf": csrf, "typed_name": SECOND_PERSON}).encode("ascii")
    post = svc._handle("POST", "/v1/cosign/" + token, {"Content-Length": str(len(body))}, "127.0.0.1",
                       lambda n: body[:n])
    assert post.status == 200
    assert cosign.cosign_status(eng, r["card_id"])["state"] == "confirmed"
    junk = svc._handle("GET", "/v1/cosign/" + "A" * 43, {}, "127.0.0.1", lambda n: b"")
    assert junk.status == 200 and b"csrf" not in junk.body


# ----------------------------------------------------------------------------------- demo data ---
def test_demo_queue_has_every_card_kind(eng):
    out = make_demo_queue(eng, "run-example", now=datetime.now(timezone.utc))
    assert out["ok"]
    cs = hitl_queue.list_items(eng, signer_key_id=None, include_done=True)["cards"]
    paths = {c["approval_path"] for c in cs}
    states = {c["state"] for c in cs}
    assert {"person", "policy_ask", "two_people", "recommendation"} <= paths
    assert {"expired", "done", "pending"} <= states
    blob = json.dumps(cs)
    for ip in re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", blob):
        assert ip.startswith("192.0.2."), ip


def test_agent_loop_queues_proposals_that_need_a_person(eng):
    from axoltek.agent.loop import AgentLoop
    from axoltek.guard.broker import GuardBroker, RiskClass
    loop = AgentLoop(eng, GuardBroker(eng, port=0, token="t"), None, queue_hitl=True)
    hyp = {"id": "HYP-SMB-EXAMPLE", "target": "192.0.2.20", "kind": "catalog", "tool": "pwsh",
           "args": {"ProbeType": "SMB-NEGOTIATE", "Port": 445}, "risk_class": RiskClass.R2, "tier": 2}
    res = loop._queue_for_person(hyp)
    assert res and res["ok"]
    assert loop.queued_hitl and cards(eng)[res["card_id"]]["source"] == "agent-loop"
    off = AgentLoop(eng, GuardBroker(eng, port=0, token="t"), None)
    assert off.queue_hitl is False


def test_approvals_demo_scenario(tmp_path):
    from axoltek.swarm.fixtures import make_demo_run
    from axoltek.swarm.report_view import adaptive_section
    e = tmp_path / "eng"
    e.mkdir()
    make_demo_run(e, "approvals")
    rv = adaptive_section(e)
    assert rv["approval_totals"]["approved_by_people"] >= 1
    assert hitl_queue.counts(e)["pending_cards"] >= 4
