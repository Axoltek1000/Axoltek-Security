# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 3 cross-lane integration (contract section 1: written last, by agreement).

One story, end to end, through the real GUI handlers (lane B) and the real swarm core (lane A):

1. a normal attended run queues the Tier-2 / Tier-3 steps as cards and runs none of them;
2. the GUI lists them; a named person approves one Tier-2 card (signed ticket by the GUI session key);
3. a Tier-3 card approved in the GUI waits for a second person, who confirms on a simulated phone (outbox test
   double), and the GUI finalises it on the next list;
4. "Do approved steps now" builds the documented `apply` command and hands over ONLY the public key line on stdin;
   that exact line and argv are fed to the swarm CLI parser and the Conductor (fake probe, file-based owner
   presence set through the GUI heartbeat route) -- exactly the approved Tier-2 probe runs, Tier 3 never runs;
5. the report renders the approvals line from what the swarm wrote.

Fake executors only: nothing is contacted, no real key, phone or OS setting is used. Synthetic data (RFC 5737,
example names)."""

import io
import json
import re
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))

from test_wave1_core_conductor import FakeProbe, conductor, make_eng, records  # noqa: E402

import gui_server as g  # noqa: E402

pytest.importorskip("axoltek.swarm.hitl_queue")

from axoltek.swarm import hitl_queue  # noqa: E402
from axoltek.swarm.blackboard import verify_blackboard  # noqa: E402
from axoltek.swarm.orchestrator import RunConfig  # noqa: E402

FILES = "192.0.2.20"      # files01: SMB, owned -> Tier 2 (person)
DC = "192.0.2.30"         # dc01: never-touch -> Tier 3 (two people)
FIRST = "Alex Example"
SECOND = "Sam Example"
REPO = Path(__file__).resolve().parents[3]


def _call(method, path, body=None):
    h = g.OrchestratorHandler.__new__(g.OrchestratorHandler)
    out = {"data": None, "code": None}

    def send_json(data, code=200):
        out["data"], out["code"] = data, code
    h.send_json = send_json
    h.send_error = MagicMock()
    h._guard = MagicMock(return_value=True)
    raw = json.dumps(body or {}).encode("utf-8")
    h.headers = {"Content-Type": "application/json", "Content-Length": str(len(raw))}
    h.rfile = MagicMock()
    h.rfile.read = MagicMock(return_value=raw)
    h.path = path
    (h.do_POST if method == "POST" else h.do_GET)()
    return out


@pytest.fixture
def world(tmp_path, monkeypatch):
    e = make_eng(tmp_path)
    state = tmp_path / "state"
    state.mkdir()
    logs = []
    monkeypatch.setattr(g, "resolve_eng_dir", lambda raw, allow_examples=False: str(e))
    monkeypatch.setattr(g, "user_state_dir", lambda: str(state))
    monkeypatch.setattr(g, "hitl_engagement_dir", lambda: str(e))
    monkeypatch.setattr(g, "APR_SIGNER", {"signer": None, "tried": False})
    monkeypatch.setattr(g, "APR_SERVICE_PROBE", lambda eng: True)
    monkeypatch.setattr(g, "append_log", lambda line, *a, **k: logs.append(line))
    from axoltek.swarm.fixtures_approvals import OutboxSender
    box = OutboxSender(tmp_path / "outbox.jsonl")
    monkeypatch.setattr(g, "APR_COSIGN_SEND", box)
    # Never start a real child here: the job runner and its thread are replaced for every test in this file.
    jobs = []

    def fake_job(label, cmd, cwd=None, stdin_text=None, **kw):
        jobs.append({"cmd": list(cmd), "stdin": stdin_text})
        return 0
    monkeypatch.setattr(g, "run_maintenance_job", fake_job)
    monkeypatch.setitem(g.MAINT, "name", None)
    return {"eng": e, "tmp": tmp_path, "logs": logs, "box": box, "jobs": jobs}


class _InlineThread:
    def __init__(self, target=None, daemon=None, **kw):
        self.target = target

    def start(self):
        self.target()


def _cards():
    r = _call("GET", "/api/swarm/queue?eng=x")
    assert r["code"] == 200 and r["data"]["available"] is True and r["data"]["ticketKey"] is True, r
    return r["data"]["cards"]


def _card(aid, asset):
    for c in _cards():
        if c["action_id"] == aid and any(i["asset"] == asset for i in c["items"]):
            return c
    raise AssertionError((aid, asset))


def _smb(probe):
    return [(ip, port) for _t, ip, port, pt in probe.calls if pt == "SMB-NEGOTIATE"]


def test_gui_approval_to_apply_to_report_end_to_end(world, monkeypatch):
    e, tmp = world["eng"], world["tmp"]

    # 1. a normal attended run queues cards and runs none of the Tier-2/3 steps
    probe1 = FakeProbe()
    assert conductor(e, tmp, probe=probe1, cfg=RunConfig(attended=True), presence_fn=lambda: True).run() == 0
    assert _smb(probe1) == []

    # 2. GUI: one named person approves the Tier-2 card -> signed ticket by the GUI session key
    t2 = _card("PROBE-SMB-NEGOTIATE", FILES)
    assert t2["tier"] == 2 and t2["approval_path"] == "person" and t2["state"] == "pending"
    r = _call("POST", "/api/swarm/queue/decide", {"cardId": t2["card_id"], "decision": "APPROVE", "approver": FIRST})
    assert r["code"] == 200 and r["data"]["state"] == "approved" and r["data"]["ticketIds"], r
    # a role word is not a person
    t3 = _card("PROBE-SMB-NEGOTIATE", DC)
    r = _call("POST", "/api/swarm/queue/decide", {"cardId": t3["card_id"], "decision": "APPROVE", "approver": "admin"})
    assert r["code"] == 400 and r["data"]["error_key"] == "apr.api.name_required", r

    # 3. Tier 3: first person in the GUI, second person only by phone link (simulated phone)
    assert t3["tier"] == 3 and t3["approval_path"] == "two_people"
    r = _call("POST", "/api/swarm/queue/decide", {"cardId": t3["card_id"], "decision": "APPROVE", "approver": FIRST})
    assert r["code"] == 200 and r["data"]["state"] == "waiting_second", r
    r = _call("POST", "/api/swarm/queue/decide", {"cardId": t3["card_id"], "decision": "APPROVE", "approver": SECOND})
    assert r["code"] == 409 and r["data"]["error_key"] == "apr.api.not_pending", r   # not from the same session
    from axoltek.swarm.fixtures_approvals import confirm_cosign_from_outbox, make_demo_alerting
    make_demo_alerting(e)
    r = _call("GET", f"/api/swarm/queue/second-approvers?eng=x&cardId={t3['card_id']}")
    assert r["code"] == 200 and [a["name"] for a in r["data"]["approvers"]] == [SECOND], r
    aid = r["data"]["approvers"][0]["id"]
    r = _call("POST", "/api/swarm/queue/cosign", {"cardId": t3["card_id"], "approverId": aid})
    assert r["code"] == 200 and r["data"]["ok"], r
    assert "/v1/cosign/" not in json.dumps(r["data"]) and not any("/v1/cosign/" in x for x in world["logs"])
    confirm_cosign_from_outbox(e, world["box"], SECOND)
    assert _card("PROBE-SMB-NEGOTIATE", DC)["state"] == "approved"          # finalised by the GUI list call

    # 4. "Do approved steps now": the exact argv and stdin the GUI hands over drive the swarm CLI
    r = _call("POST", "/api/swarm/presence", {"engagementDir": str(e)})      # owner heartbeat (GUI route)
    assert r["code"] == 200, r
    monkeypatch.setattr(g, "AUP_SERVER_ENFORCEMENT", True)          # conftest turns it off for other tests
    monkeypatch.setattr(g, "aup_status", lambda: {"accepted": False, "version": "x"})
    r = _call("POST", "/api/swarm/apply", {"engagementDir": str(e)})         # usage agreement not accepted yet
    assert r["code"] == 428 and not world["jobs"], r
    monkeypatch.setattr(g, "aup_status", lambda: {"accepted": True, "version": "x"})   # the person accepted it
    with monkeypatch.context() as m:                  # the apply job thread runs inline, only for this call
        m.setattr(g.threading, "Thread", _InlineThread)
        r = _call("POST", "/api/swarm/apply", {"engagementDir": str(e)})
    if r["code"] != 200:
        pytest.fail(f"apply refused: {r}")
    assert len(world["jobs"]) == 1
    cmd, line = world["jobs"][0]["cmd"], world["jobs"][0]["stdin"]
    assert cmd[1:4] == ["-m", "axoltek.swarm", "apply"] and "--ticket-key-stdin" in cmd and "--attended" in cmd
    assert line.startswith("AXOLTEK-TICKET-KEY v1 ") and line.endswith("\n")
    assert not any("AXOLTEK-TICKET-KEY" in a for a in cmd)                   # key never on the command line
    from axoltek.swarm import __main__ as swarm_cli
    args = swarm_cli._parser().parse_args(cmd[3:])
    assert args.cmd == "apply" and args.ticket_key_stdin and args.attended
    tkey = swarm_cli.read_ticket_key(io.StringIO(line))
    assert tkey and tkey["key_id"] == g.apr_key_id()
    probe2 = FakeProbe()
    c = conductor(e, tmp, probe=probe2, cfg=RunConfig(attended=args.attended, apply_only=True), ticket_key=tkey)
    assert c.run() == 0
    assert _smb(probe2) == [(FILES, 445)]                                    # the approved Tier-2 step, once
    assert all(ip != DC for _t, ip, _p, _pt in probe2.calls)                 # Tier 3 never runs in this release
    assert verify_blackboard(e)["ok"]
    outs = [x for x in records(e) if x["kind"] == "outcome" and x.get("action_id") == "PROBE-SMB-NEGOTIATE"]
    assert len(outs) == 1 and outs[0]["human_action"] == 'APPROVED_BY:["Alex Example"]'
    done = [c for c in hitl_queue.list_items(e, signer_key_id=g.apr_key_id(), include_done=True)["cards"]
            if c["card_id"] == t2["card_id"]]
    assert done and done[0]["state"] == "done"
    assert all(c["card_id"] != t2["card_id"] for c in _cards())              # a finished card leaves the list
    assert "APPROVED_LATER" in json.dumps(hitl_queue.snapshot(e)["status"])

    # 5. the report reads what the swarm wrote: approvals line + named approver in the timeline
    from axoltek.report.renderer import adaptive_report_context
    ctx = adaptive_report_context(e, lambda k, d="": {"adapt.approvals_line":
                                                         "people={people} policy={policy} waiting={waiting} "
                                                         "expired={expired}"}.get(k, d or k))
    assert re.search(r"people=1\b", ctx.get("approvals") or ""), ctx.get("approvals")

    # (the report shows the latest run; a second apply with the same tickets runs nothing)
    probe3 = FakeProbe()
    conductor(e, tmp, probe=probe3, cfg=RunConfig(attended=True, apply_only=True), ticket_key=tkey).run()
    assert _smb(probe3) == []


def test_apply_without_presence_runs_nothing(world):
    e, tmp = world["eng"], world["tmp"]
    assert conductor(e, tmp, cfg=RunConfig(attended=True), presence_fn=lambda: True).run() == 0
    t2 = _card("PROBE-SMB-NEGOTIATE", FILES)
    assert _call("POST", "/api/swarm/queue/decide",
                 {"cardId": t2["card_id"], "decision": "APPROVE", "approver": FIRST})["code"] == 200
    from axoltek.swarm import __main__ as swarm_cli
    tkey = swarm_cli.read_ticket_key(io.StringIO(g.apr_stdin_line()))
    probe = FakeProbe()
    # no heartbeat file -> owner away -> nothing Tier 2 runs (fail closed)
    conductor(e, tmp, probe=probe, cfg=RunConfig(attended=True, apply_only=True), ticket_key=tkey).run()
    assert _smb(probe) == []
    assert _card("PROBE-SMB-NEGOTIATE", FILES)["state"] == "approved"


def test_legacy_hitl_routes_feed_the_same_queue(world):
    e = world["eng"]
    body = {"id": "P-example-1", "tool": "PROBE-HTTP-GET", "target": "192.0.2.10", "tier": 2,
            "risk_class": "R2", "args": {"port": 80, "probe_type": "HTTP-GET"}, "rationale": "example"}
    r = _call("POST", "/api/hitl/submit-proposal", body)
    assert r["code"] == 200 and r["data"]["ok"], r
    cid = r["data"]["cardId"]
    assert any(c["card_id"] == cid and c["source"] == "agent-loop" for c in _cards())
    r = _call("GET", "/api/hitl/pending")
    assert r["code"] == 200
    # the old decision body ends in a signed ticket in the same queue (operator2 is never a second approval)
    r = _call("POST", "/api/hitl/decision", {"proposalId": cid, "decision": "APPROVE", "operator": FIRST,
                                             "operator2": SECOND})
    assert r["code"] == 200 and r["data"]["ticketIds"], r
    led = (e / "swarm" / "hitl-decisions.jsonl").read_text(encoding="utf-8")
    assert SECOND not in led


def test_runner_switch_reaches_the_swarm_child():
    assert g.easy_run_supports("TicketKeyStdin")
    er = (REPO / "tools" / "easy-run.ps1").read_text(encoding="utf-8-sig")
    rr = (REPO / "tools" / "runner" / "run-engagement.ps1").read_text(encoding="utf-8-sig")
    assert re.search(r'\$runnerParams\["TicketKeyStdin"\]\s*=\s*\$true', er)
    assert "[switch]$TicketKeyStdin" in rr and "'--ticket-key-stdin'" in rr and "-StdinLine $script:TicketKeyLine" in rr
    assert "[Console]::In.ReadLine()" in rr
