# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 3 (adaptive defence: "Needs your OK" cards, signed Tier-2 policy, phone link), GUI lane.

* /api/swarm/queue[/decide|/cosign|/second-approvers], /api/swarm/apply and /api/swarm/policy[/preview|/revoke] go
  through lane A (lazy import) only; without it every read is a calm "not available" answer and every change a 503.
* The real lane A queue is exercised with the "approvals" demo scenario in a tmp folder: approve / skip / reject,
  a recommendation-only card cannot be approved, a Tier-3 card waits for a second person who confirms on a phone
  (simulated by the OutboxSender test double), and a second approval from this same session is refused.
* The session ticket signer is never serialised; only its public key line reaches a child, on stdin (never argv,
  env or a log line). The phone link is never returned or logged.
* The Tier-2 policy is checked and signed through lane A; unattended classes are refused (owner decision 5).

Synthetic data only (example names, RFC 5737 addresses). Nothing is contacted and no real key is used.
"""
import json
import pickle
import re
import threading
import types
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import gui_server as g

TOOLS = Path(__file__).resolve().parents[2]
LOGS = []
FIRST = "Alex Example"
SECOND = "Sam Example"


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
def eng(tmp_path, monkeypatch):
    d = tmp_path / "eng-demo"
    d.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setattr(g, "resolve_eng_dir", lambda raw, allow_examples=False: str(d))
    monkeypatch.setattr(g, "user_state_dir", lambda: str(state))
    monkeypatch.setattr(g, "hitl_engagement_dir", lambda: str(d))
    monkeypatch.setattr(g, "APR_SIGNER", {"signer": None, "tried": False})
    monkeypatch.setattr(g, "APR_COSIGN_SEND", None)
    monkeypatch.setattr(g, "APR_SERVICE_PROBE", None)
    LOGS.clear()
    monkeypatch.setattr(g, "append_log", lambda line, *a, **k: LOGS.append(line))
    return d


def _lane_a():
    return pytest.importorskip("axoltek.swarm.fixtures_approvals")


@pytest.fixture
def demo(eng):
    fixtures = pytest.importorskip("axoltek.swarm.fixtures")
    res = fixtures.make_demo_run(eng, "approvals")
    assert res.get("ok") and res.get("queue_ok"), res
    return eng


def _cards(eng_dir=None):
    r = _call("GET", "/api/swarm/queue?eng=x")
    assert r["code"] == 200 and r["data"]["ok"] and r["data"]["available"], r
    return r["data"]["cards"]


def _card(cards, **want):
    for c in cards:
        if all(c.get(k) == v for k, v in want.items()):
            return c
    raise AssertionError(want)


# ------------------------------------------------------------------------------------------- not available ---
def test_without_lane_a_reads_are_calm_and_changes_503(eng, monkeypatch):
    monkeypatch.setattr(g, "swarm_module", lambda name: None)
    monkeypatch.setattr(g, "trust_module", lambda name: None)
    r = _call("GET", "/api/swarm/queue?eng=x")
    assert r["code"] == 200 and r["data"]["available"] is False and r["data"]["cards"] == []
    r = _call("GET", "/api/swarm/policy?eng=x")
    assert r["code"] == 200 and r["data"]["available"] is False
    assert r["data"]["choices"]["unattended_available"] is False and r["data"]["summary"]["state"] == "none"
    for path, body in (("/api/swarm/queue/decide", {"cardId": "C-0000abcd", "decision": "SKIP"}),
                       ("/api/swarm/queue/cosign", {"cardId": "C-0000abcd", "approverId": "a2"}),
                       ("/api/swarm/apply", {})):
        r = _call("POST", path, body)
        assert r["code"] == 503 and r["data"]["error_key"] == "apr.api.unavailable", (path, r)
    draft = {"operator": FIRST, "days": 7, "classes": {"PROBE-HTTP-GET": {"mode": "auto", "limit": 5}},
             "targets": ["192.0.2.0/28"]}
    r = _call("POST", "/api/swarm/policy/preview", {"draft": draft})
    assert r["code"] == 503 and r["data"]["error_key"] == "t2w.api.unavailable"
    r = _call("POST", "/api/swarm/policy/revoke", {"by": FIRST})
    assert r["code"] == 503 and r["data"]["error_key"] == "t2w.api.unavailable"


def test_bad_values_refused_before_lane_a(eng):
    for body in ({"cardId": "../x", "decision": "APPROVE", "approver": FIRST},
                 {"cardId": "C-0000abcd", "decision": "EDIT", "approver": FIRST},
                 {"cardId": "C-0000abcd", "decision": "maybe"}):
        r = _call("POST", "/api/swarm/queue/decide", body)
        assert r["code"] == 400 and r["data"]["error_key"] == "apr.api.bad_value", body
    r = _call("POST", "/api/swarm/queue/decide", {"cardId": "C-0000abcd", "decision": "APPROVE", "approver": ""})
    assert r["code"] == 400 and r["data"]["error_key"] == "apr.api.name_required"
    r = _call("POST", "/api/swarm/queue/decide", {"cardId": "C-0000abcd", "decision": "APPROVE",
                                                  "approver": "Operator"})          # a default is not a name
    assert r["code"] == 400 and r["data"]["error_key"] == "apr.api.name_required"
    r = _call("POST", "/api/swarm/queue/cosign", {"cardId": "C-0000abcd", "approverId": "a b/c"})
    assert r["code"] == 400 and r["data"]["error_key"] == "apr.api.bad_value"


def test_unknown_lane_a_error_becomes_bad_value(eng, monkeypatch):
    q = types.ModuleType("axoltek.swarm.hitl_queue")
    q.decide = lambda *a, **k: {"ok": False, "error": "<script>"}
    q.list_items = lambda *a, **k: {"ok": True, "cards": []}
    monkeypatch.setattr(g, "swarm_module", lambda name: q if name == "hitl_queue" else None)
    monkeypatch.setattr(g, "swarm_call", lambda m, f, *a, **k: getattr(q, f)(*a, **k) if m == "hitl_queue" else None)
    monkeypatch.setattr(g, "apr_signer", lambda: object())
    r = _call("POST", "/api/swarm/queue/decide", {"cardId": "C-0000abcd", "decision": "SKIP"})
    assert r["code"] == 400 and r["data"]["error"] == "bad_value" and "<script>" not in json.dumps(r["data"])


def test_no_ticket_key_means_no_decision(eng, monkeypatch):
    _lane_a()
    monkeypatch.setattr(g, "apr_signer", lambda: None)
    r = _call("POST", "/api/swarm/queue/decide", {"cardId": "C-0000abcd", "decision": "APPROVE", "approver": FIRST})
    assert r["code"] == 503 and r["data"]["error_key"] == "apr.api.no_ticket_key"


# ----------------------------------------------------------------------------------- real lane A: queue ---
def test_queue_lists_demo_cards(demo):
    cards = _cards()
    assert len(cards) >= 5
    for c in cards:
        assert re.match(r"^C-[0-9a-f]{8}$", c["card_id"])
        assert isinstance(c["card"]["what"], dict) and c["card"]["what"]["key"].startswith("swarm.")
    _card(cards, approval_path="recommendation", executable=False)
    _card(cards, tier=3, approval_path="two_people", state="pending")
    r = _call("GET", "/api/swarm/queue?eng=x")
    assert r["data"]["ticketKey"] is True and r["data"]["engName"] == "eng-demo"
    assert r["data"]["cap"] == 10


def test_approve_skip_reject_and_no_double_decision(demo):
    cards = _cards()
    person = [c for c in cards if c["approval_path"] == "person" and c["state"] == "pending"]
    assert len(person) >= 2
    a, b = person[0], person[1]
    r = _call("POST", "/api/swarm/queue/decide", {"cardId": a["card_id"], "decision": "APPROVE", "approver": FIRST})
    assert r["code"] == 200 and r["data"]["state"] == "approved" and r["data"]["ticketIds"], r
    r = _call("POST", "/api/swarm/queue/decide", {"cardId": a["card_id"], "decision": "APPROVE", "approver": FIRST})
    assert r["code"] == 409 and r["data"]["error_key"] == "apr.api.not_pending"
    r = _call("POST", "/api/swarm/queue/decide", {"cardId": b["card_id"], "decision": "SKIP"})
    assert r["code"] == 200 and r["data"]["state"] == "skipped"
    pa = _card(_cards(), approval_path="policy_ask", state="pending")
    r = _call("POST", "/api/swarm/queue/decide", {"cardId": pa["card_id"], "decision": "reject"})
    assert r["code"] == 200 and r["data"]["state"] == "rejected"
    states = {c["card_id"]: c["state"] for c in _cards()}
    assert states.get(a["card_id"], "approved") == "approved" and b["card_id"] not in states   # decided: off the list
    assert pa["card_id"] not in states
    assert any("approve for card " + a["card_id"] + " by " + FIRST in x for x in LOGS)


def test_recommendation_only_card_cannot_be_approved(demo):
    rec = _card(_cards(), approval_path="recommendation")
    r = _call("POST", "/api/swarm/queue/decide", {"cardId": rec["card_id"], "decision": "APPROVE", "approver": FIRST})
    assert r["code"] == 409 and r["data"]["error_key"] == "apr.api.not_executable"


def test_unknown_card_is_not_found(demo):
    r = _call("POST", "/api/swarm/queue/decide", {"cardId": "C-00000000", "decision": "APPROVE", "approver": FIRST})
    assert r["code"] == 404 and r["data"]["error_key"] == "apr.api.not_found"


def test_tier3_needs_second_person_on_phone(demo, tmp_path, monkeypatch):
    fa = _lane_a()
    fa.make_demo_alerting(demo)
    t3 = _card(_cards(), tier=3, state="pending")
    cid = t3["card_id"]
    r = _call("POST", "/api/swarm/queue/decide", {"cardId": cid, "decision": "APPROVE", "approver": FIRST})
    assert r["code"] == 200 and r["data"]["state"] == "waiting_second", r
    # A second approval from this same app session is refused: the second person confirms on their own phone.
    r = _call("POST", "/api/swarm/queue/decide", {"cardId": cid, "decision": "APPROVE", "approver": SECOND})
    assert r["code"] == 409 and r["data"]["error_key"] == "apr.api.not_pending"
    r = _call("GET", f"/api/swarm/queue/second-approvers?eng=x&cardId={cid}")
    assert r["code"] == 200 and r["data"]["firstApprover"] == FIRST
    assert [a["id"] for a in r["data"]["approvers"]] == ["a2"]            # never the first person
    assert r["data"]["service"]["running"] is False
    # The phone page is served by the alert service: without it no link is sent.
    r = _call("POST", "/api/swarm/queue/cosign", {"cardId": cid, "approverId": "a2"})
    assert r["code"] == 409 and r["data"]["error_key"] == "apr.api.service_not_running"
    box = fa.OutboxSender(tmp_path / "outbox.jsonl")
    monkeypatch.setattr(g, "APR_COSIGN_SEND", box)
    monkeypatch.setattr(g, "APR_SERVICE_PROBE", lambda e: True)
    r = _call("POST", "/api/swarm/queue/cosign", {"cardId": cid, "approverId": "a1"})
    assert r["code"] == 409 and r["data"]["error_key"] == "apr.api.same_person"
    r = _call("POST", "/api/swarm/queue/cosign", {"cardId": cid, "approverId": "a2"})
    assert r["code"] == 200 and r["data"]["channel_kind"] == "ntfy", r
    msgs = box.messages()
    assert msgs and "/v1/cosign/" in msgs[-1]["message"]["link"]
    token = msgs[-1]["message"]["link"].rsplit("/", 1)[1]
    # The link is never returned to the page or written to the console.
    assert token not in json.dumps(r["data"]) and not any(token in x or "/v1/cosign/" in x for x in LOGS)
    assert _card(_cards(), card_id=cid)["state"] == "waiting_second"
    fa.confirm_cosign_from_outbox(demo, box, SECOND)
    c = _card(_cards(), card_id=cid)                       # the GET finalises a phone-confirmed card
    assert c["state"] == "approved" and c["cosign"]["state"] == "confirmed"
    assert c["cosign"]["approver_name"] == SECOND


def test_cosign_refused_for_tier2(demo, tmp_path, monkeypatch):
    fa = _lane_a()
    fa.make_demo_alerting(demo)
    monkeypatch.setattr(g, "APR_COSIGN_SEND", fa.OutboxSender(tmp_path / "o.jsonl"))
    monkeypatch.setattr(g, "APR_SERVICE_PROBE", lambda e: True)
    p = _card(_cards(), approval_path="person", state="pending")
    r = _call("POST", "/api/swarm/queue/cosign", {"cardId": p["card_id"], "approverId": "a2"})
    assert r["code"] == 409 and r["data"]["error"] in ("not_tier3", "not_waiting")


# ---------------------------------------------------------------------------------------- the signer ---
def test_signer_never_serialised_and_only_public_line_leaves(demo):
    s = g.apr_signer()
    assert s is not None and g.apr_signer() is s                  # one per process
    with pytest.raises(Exception):
        pickle.dumps(s)
    line = g.apr_stdin_line()
    assert line.startswith("AXOLTEK-TICKET-KEY v1 ") and line.endswith("\n") and line.count("\n") == 1
    parts = line.split()
    assert parts[2] == s.key_id and len(parts) == 4
    r = _call("GET", "/api/swarm/queue?eng=x")
    blob = json.dumps(r["data"])
    assert parts[3] not in blob and "AXOLTEK-TICKET-KEY" not in blob
    assert not any("AXOLTEK-TICKET-KEY" in x or parts[3] in x for x in LOGS)
    src = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    assert "AXOLTEK_" + "TICKET" not in src                         # never an environment variable


def test_apply_passes_key_on_stdin_only(demo, monkeypatch):
    seen = {}
    done = threading.Event()

    def fake_job(label, cmd, on_line=None, heartbeat=False, cwd=None, env=None, stdin_text=None):
        seen.update(label=label, cmd=list(cmd), cwd=cwd, env=env, stdin=stdin_text)
        with g.RUN_LOCK:
            g.MAINT["name"] = None
        done.set()
        return 0
    monkeypatch.setattr(g, "run_maintenance_job", fake_job)
    monkeypatch.setattr(g, "worker_alive", lambda: False)
    monkeypatch.setitem(g.RUN_STATE, "status", "IDLE")
    monkeypatch.setitem(g.MAINT, "name", None)
    r = _call("POST", "/api/swarm/apply", {})
    assert r["code"] == 200 and r["data"]["started"] is True, r
    assert done.wait(5)
    cmd = seen["cmd"]
    assert cmd[1:4] == ["-m", "axoltek.swarm", "apply"]
    assert "--ticket-key-stdin" in cmd and "--attended" in cmd
    assert cmd[cmd.index("--speed") + 1] == "gentle"
    assert seen["stdin"] == g.apr_stdin_line() and seen["env"] is None
    assert not any("AXOLTEK-TICKET-KEY" in a or g.apr_signer().public_b64 in a for a in cmd)
    assert not any("AXOLTEK-TICKET-KEY" in x for x in LOGS)


def test_apply_refusals(demo, monkeypatch):
    monkeypatch.setattr(g, "worker_alive", lambda: False)
    monkeypatch.setitem(g.RUN_STATE, "status", "IDLE")
    monkeypatch.setitem(g.MAINT, "name", "Something else")
    r = _call("POST", "/api/swarm/apply", {})
    assert r["code"] == 409 and r["data"]["error_key"] == "apr.api.busy_maintenance"
    monkeypatch.setitem(g.MAINT, "name", None)
    monkeypatch.setitem(g.RUN_STATE, "status", "RUNNING")
    r = _call("POST", "/api/swarm/apply", {})
    assert r["code"] == 409 and r["data"]["error_key"] == "apr.api.busy_run"
    monkeypatch.setitem(g.RUN_STATE, "status", "IDLE")
    (demo / "STOP").write_text("stop", encoding="utf-8")
    r = _call("POST", "/api/swarm/apply", {})
    assert r["code"] == 409 and r["data"]["error_key"] == "apr.api.stopped"
    (demo / "STOP").unlink()
    monkeypatch.setattr(g, "apr_stdin_line", lambda: None)
    r = _call("POST", "/api/swarm/apply", {})
    assert r["code"] == 503 and r["data"]["error_key"] == "apr.api.no_ticket_key"


def test_apply_is_aup_gated():
    assert "/api/swarm/apply" in g.AUP_GATED_POST_PATHS


def test_run_start_hands_key_on_stdin_only():
    src = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    a = src.index('ticket_line = apr_stdin_line() if easy_run_supports("TicketKeyStdin") else None')
    block = src[a:src.index("proc.stdin.close()", a) + 40]
    assert 'cmd.append("-TicketKeyStdin")' in block
    assert '{"stdin": subprocess.PIPE} if ticket_line else {}' in block
    assert "proc.stdin.write(ticket_line)" in block and "proc.stdin.close()" in block
    assert "env[" not in src[a:a + 300]


def test_runner_and_launcher_take_ticket_key_from_stdin():
    easy = (TOOLS / "easy-run.ps1").read_text(encoding="utf-8-sig")
    runner = (TOOLS / "runner" / "run-engagement.ps1").read_text(encoding="utf-8-sig")
    launcher = (TOOLS / "tests" / "e2e" / "gui_sim_launcher.py").read_text(encoding="utf-8")
    assert "[switch]$TicketKeyStdin" in easy and '$runnerParams["TicketKeyStdin"] = $true' in easy
    assert "[switch]$TicketKeyStdin" in runner and "StartsWith('AXOLTEK-TICKET-KEY v1 ')" in runner
    assert "-StdinLine $script:TicketKeyLine" in runner
    assert "-ticketkeystdin" in launcher and "APR_COSIGN_SEND" in launcher


# ------------------------------------------------------------------------------------- Tier-2 policy ---
DRAFT = {"operator": FIRST, "days": 7,
         "classes": {"PROBE-HTTP-GET": {"mode": "auto", "limit": 5},
                     "PROBE-SMB-NEGOTIATE": {"mode": "ask", "limit": 3}},
         "targets": ["192.0.2.0/28"]}


@pytest.fixture
def policy_eng(eng, monkeypatch):
    fa = _lane_a()
    res = fa.make_demo_policy(eng)
    assert res.get("ok"), res
    priv = res["private_key"]
    seen = {}

    def fake_key(e, passphrase):
        seen["passphrase"] = passphrase
        return (priv, None) if passphrase == "example passphrase" else (None, "gui.api.pack_sign_key_locked")
    monkeypatch.setattr(g, "g1_signing_key", fake_key)
    return eng, seen


def test_policy_view_and_preview(policy_eng):
    eng, _ = policy_eng
    r = _call("GET", "/api/swarm/policy?eng=x")
    assert r["code"] == 200 and r["data"]["available"] is True
    assert r["data"]["summary"]["state"] == "valid"
    assert r["data"]["choices"]["unattended_available"] is False
    assert {c["id"] for c in r["data"]["choices"]["classes"]} >= {"PROBE-HTTP-GET"}
    r = _call("POST", "/api/swarm/policy/preview", {"draft": DRAFT})
    assert r["code"] == 200 and r["data"]["describe"], r
    assert all(isinstance(d["key"], str) for d in r["data"]["describe"])


@pytest.mark.parametrize("change,err,code", [
    ({"days": "7"}, "bad_value", 400),
    ({"days": True}, "bad_value", 400),
    ({"targets": ["example.org"]}, "bad_value", 400),
    ({"classes": {"PROBE-HTTP-GET": {"mode": "auto", "limit": 5, "unattended": True}}},
     "unattended_not_available", 400),
    ({"days": 365}, "expiry_too_long", 400),
    ({"classes": {}}, "no_classes", 400),
    ({"classes": {"NOT-A-CLASS": {"mode": "auto", "limit": 1}}}, "unknown_class", 400),
    ({"targets": ["198.51.100.0/28"]}, "target_not_in_scope", 400),
])
def test_policy_preview_refusals(policy_eng, change, err, code):
    draft = dict(DRAFT, **change)
    r = _call("POST", "/api/swarm/policy/preview", {"draft": draft})
    assert r["code"] == code and r["data"]["error"] == err and r["data"]["error_key"] == "t2w.api." + err, r


def test_policy_sign_flow(policy_eng):
    eng, seen = policy_eng
    base = {"filename": "t2-policy.json", "draft": DRAFT, "signerName": FIRST}
    r = _call("POST", "/api/trust/sign", dict(base))
    assert r["code"] == 400 and r["data"]["error_key"] == "t2w.api.passphrase_required"
    r = _call("POST", "/api/trust/sign", dict(base, signerName=SECOND, passphrase="example passphrase"))
    assert r["code"] == 400 and r["data"]["error_key"] == "t2w.api.name_required" and r["data"]["field"] == "operator"
    r = _call("POST", "/api/trust/sign", dict(base, passphrase="wrong"))
    assert r["code"] == 403 and r["data"]["error_key"] == "t2w.api.key_locked"
    unatt = dict(DRAFT, classes={"PROBE-HTTP-GET": {"mode": "auto", "limit": 5, "unattended": True}})
    r = _call("POST", "/api/trust/sign", dict(base, draft=unatt, passphrase="example passphrase"))
    assert r["code"] == 400 and r["data"]["error_key"] == "t2w.api.unattended_not_available"
    r = _call("POST", "/api/trust/sign", dict(base, passphrase="example passphrase"))
    assert r["code"] == 200 and r["data"]["signedFile"] == "t2-policy.json", r
    assert re.match(r"^[0-9a-f]{64}$", r["data"]["sha256"])
    assert r["data"]["summary"]["state"] == "valid"
    assert r["data"]["summary"]["classes"]["PROBE-HTTP-GET"]["limit"] == 5
    blob = json.dumps(r["data"]) + "\n".join(LOGS)
    assert "example passphrase" not in blob and "wrong" not in "\n".join(LOGS)


def test_policy_sign_needs_operator_pub(eng, monkeypatch):
    _lane_a()
    (eng / "scope.json").write_text(json.dumps(_lane_a().DEMO_SCOPE), encoding="utf-8")
    monkeypatch.setattr(g, "g1_signing_key", lambda e, p: pytest.fail("the key must not be opened"))
    r = _call("POST", "/api/trust/sign", {"filename": "t2-policy.json", "draft": DRAFT, "signerName": FIRST,
                                          "passphrase": "example passphrase"})
    assert r["code"] in (400, 409)
    assert r["data"]["error_key"] in ("t2w.api.no_operator_key",)


def test_policy_revoke(policy_eng):
    r = _call("POST", "/api/swarm/policy/revoke", {"by": ""})
    assert r["code"] == 400 and r["data"]["error_key"] == "t2w.api.name_required"
    r = _call("POST", "/api/swarm/policy/revoke", {"by": FIRST})
    assert r["code"] == 200 and r["data"]["summary"]["state"] == "none", r
    r = _call("POST", "/api/swarm/policy/revoke", {"by": FIRST})
    assert r["code"] == 404 and r["data"]["error_key"] == "t2w.api.none"


def test_unattended_forced_off_whatever_lane_a_says(eng, monkeypatch):
    t2 = types.ModuleType("axoltek.trust.t2policy")
    t2.policy_summary = lambda e: {"ok": True, "state": "none"}
    t2.wizard_choices = lambda e: {"ok": True, "classes": [], "targets": [], "unattended_available": True}
    monkeypatch.setattr(g, "trust_module", lambda name: t2 if name == "t2policy" else None)
    r = _call("GET", "/api/swarm/policy?eng=x")
    assert r["data"]["choices"]["unattended_available"] is False


# ------------------------------------------------------------------------------- legacy /api/hitl/* ---
def test_legacy_hitl_over_queue(demo):
    r = _call("GET", "/api/hitl/pending")
    assert r["code"] == 200, r
    items = r["data"].get("proposals") if isinstance(r["data"], dict) else None
    items = items if items is not None else r["data"].get("pending", r["data"].get("items"))
    t3 = [i for i in items if i.get("kind") == "queue" and i["tier"] == 3]
    assert t3 and t3[0]["needsTwoApprovers"] is True
    cid = t3[0]["id"]
    r = _call("POST", "/api/hitl/decision", {"proposalId": cid, "decision": "EDIT", "operator": FIRST})
    assert r["code"] == 400 and r["data"]["error_key"] == "hitl.api.edit_not_available"
    r = _call("POST", "/api/hitl/decision", {"proposalId": cid, "decision": "APPROVE", "operator": FIRST,
                                             "operator2": SECOND})
    assert r["code"] == 200 and r["data"]["state"] == "waiting_second"
    assert r["data"]["approvers"] == [FIRST]                  # a second name typed here is never an approval
    r = _call("POST", "/api/hitl/decision", {"proposalId": cid, "decision": "APPROVE", "operator": SECOND})
    assert r["code"] == 409 and r["data"]["error_key"] == "apr.api.not_pending"


def test_legacy_submit_goes_to_queue(demo):
    body = {"id": "PROP-EXAMPLE-1", "tool": "pwsh", "target": "192.0.2.60",
            "args": {"ProbeType": "HTTP-GET", "Port": 80}, "risk_class": "R2", "tier": 2}
    r = _call("POST", "/api/hitl/submit-proposal", body)
    assert r["code"] == 200 and r["data"]["ok"] and r["data"]["cardId"].startswith("C-"), r
    r = _call("POST", "/api/hitl/submit-proposal", body)
    assert r["code"] == 409 and r["data"]["error_key"] == "hitl.api.duplicate_id"


# ------------------------------------------------------------------------------------------- report ---
def test_report_approvals_line_and_public_exclusion(monkeypatch):
    from axoltek.report import renderer
    en = json.loads((TOOLS / "axoltek" / "locales" / "en.json").read_text(encoding="utf-8-sig"))

    def t(key, default=""):
        return en.get(key, default)
    sec = {"chain": {"ok": True, "entries": 3, "head": "ab" * 8}, "cycles": [
        {"cycle": 1, "items": [{"ts": "2026-01-01T00:00:00Z", "approved": 'APPROVED_BY:["Alex Example","Sam Example"]'},
                               {"approved": "AUTO_POLICY:abc"}, {"approved": "EXPIRED"}]}],
        "totals": {"approved_by_people": 2, "auto_policy": 1, "waiting": 0, "expired": 1}}
    monkeypatch.setattr(renderer, "_adaptive_section_raw", lambda e, public: sec)
    out = renderer.adaptive_report_context("eng", t)
    assert out["approvals"] == en["adapt.approvals_line"].format(people=2, policy=1, waiting=0, expired=1)
    cells = [r["approved"] for r in out["cycles"][0]["rows"]]
    assert cells[0] == en["adapt.approved_people"].format(names="Alex Example + Sam Example")
    assert cells[1] == en["adapt.approved_policy"] and cells[2] == en["adapt.approved_expired"]
    pub = renderer.adaptive_report_context("eng", t, public=True)
    assert pub["approvals"] == "" and pub["cycles"] == [] and pub["state"] == "public"
    sec["totals"] = {"auto_done": 1}
    assert renderer.adaptive_report_context("eng", t)["approvals"] == ""
