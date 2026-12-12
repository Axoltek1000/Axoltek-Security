# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 0 integration (adaptive defensive swarm design, sections 7, 8 and 14): the GUI lane and the agent lane
share one contract each, and these tests hold them together.

* The GUI "Audit log" badge uses axoltek.agent.audit_chain.verify_chain (not its built-in fallback) and maps every
  contract reason code; both checkers agree on the same logs.
* Every decision record the GUI writes carries a human_action that HumanAction.is_valid() accepts and
  producer == "deterministic".
* Tier-2 policy usage: a submitted proposal cannot carry a policy_usage field into the log, and a record that is not
  an AUTO_POLICY decision can never act as the rollback anchor of the policy usage counter.

Synthetic data only (RFC 5737 / RFC 1918 addresses, example names). Nothing is contacted.
"""
import json
import time
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import gui_server as g
from axoltek.agent import audit_chain
from axoltek.agent.loop import AIDecisionRecord, HumanAction, Producer, append_ai_decision
from axoltek.gate.policy_usage import PolicyUsageStore, policy_sha
from axoltek.trust.keys import export_public_key_pem, generate_keypair
from axoltek.trust.policy import Tier2Policy, sign_tier2_policy

_PRIV, _PUB = generate_keypair()

A, B = "Pat Example", "Riley Second"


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


def _records(eng):
    p = Path(eng) / "ai-decisions.jsonl"
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()] if p.exists() else []


@pytest.fixture
def eng(tmp_path, monkeypatch):
    d = tmp_path / "engagement"
    d.mkdir()
    (d / "operator.pub").write_bytes(export_public_key_pem(_PUB))
    monkeypatch.setattr(g, "hitl_engagement_dir", lambda: str(d))
    yield d
    with g.HITL_QUEUE_LOCK:
        for k in [k for k in g.PENDING_HITL_PROPOSALS if str(k).startswith("PROP-INT-")]:
            g.PENDING_HITL_PROPOSALS.pop(k, None)
            g.HITL_ENG_DIRS.pop(k, None)


def _submit(pid, **kw):
    body = {"id": pid, "tool": "nuclei", "target": "192.0.2.10", "tier": 2, "risk_class": "R2", "rationale": "test"}
    body.update(kw)
    out = _call("POST", "/api/hitl/submit-proposal", body)
    assert out["data"]["ok"] is True, out
    return out["data"]


def _decide(pid, decision, **kw):
    body = {"proposalId": pid, "decision": decision}
    body.update(kw)
    return _call("POST", "/api/hitl/decision", body)


# ---------------------------------------------------------------------------------------- honest human_action
def test_every_gui_decision_record_is_a_valid_human_action(eng):
    _submit("PROP-INT-R3", risk_class="R3", tier=3)
    # Wave 3: a typed second name is no longer an approval (the second person confirms on their phone), so the
    # high-risk request keeps waiting and is recorded as SKIPPED at shutdown.
    assert _decide("PROP-INT-R3", "APPROVE", operator=A, operator2=B)["code"] == 409
    _submit("PROP-INT-R2")
    assert _decide("PROP-INT-R2", "APPROVE", operator=A)["data"]["ok"] is True
    _submit("PROP-INT-REJ")
    _decide("PROP-INT-REJ", "REJECT")
    _submit("PROP-INT-SKIP")
    _decide("PROP-INT-SKIP", "SKIP")
    _submit("PROP-INT-TO")
    with g.HITL_QUEUE_LOCK:
        g.PENDING_HITL_PROPOSALS["PROP-INT-TO"]["created_at"] = time.time() - g.HITL_TIMEOUT_SECONDS - 5
    g.sweep_expired_hitl()
    _submit("PROP-INT-DOWN")
    assert g.record_pending_hitl_on_shutdown() >= 1

    recs = _records(eng)
    actions = [r["human_action"] for r in recs]
    assert actions[:4] == [HumanAction.approved_by([A]), HumanAction.REJECTED, HumanAction.SKIPPED,
                           HumanAction.EXPIRED]
    assert actions[4:] == [HumanAction.SKIPPED, HumanAction.SKIPPED]          # the R3 request and PROP-INT-DOWN
    for r in recs:
        assert HumanAction.is_valid(r["human_action"]), r["human_action"]
        assert r["producer"] == Producer.DETERMINISTIC
        assert r["human_action"] not in ("APPROVE", "APPROVED", "EDIT", "AUTO_TIMEOUT_SKIP", "AUTO_SHUTDOWN_SKIP")
    # The log the GUI wrote verifies with the agent lane's checker.
    res = audit_chain.verify_chain(eng / "ai-decisions.jsonl")
    assert res == {"ok": True, "entries": len(recs), "broken_at": None, "reason": "ok"}


def test_gui_approved_by_is_the_agent_helper():
    assert g.hitl_approved_by([A, B]) == HumanAction.approved_by([A, B])
    with pytest.raises(ValueError):
        g.hitl_approved_by([])
    assert g.hitl_skip_action("AUTO_TIMEOUT_SKIP") == HumanAction.EXPIRED
    assert g.hitl_skip_action("AUTO_SHUTDOWN_SKIP") == HumanAction.SKIPPED
    assert g.hitl_skip_action("ANYTHING_ELSE") == HumanAction.SKIPPED   # never passes a raw value through


# ---------------------------------------------------------------------------------------------- audit badge
def test_badge_uses_the_agent_lane_checker(eng):
    _submit("PROP-INT-B1")
    _decide("PROP-INT-B1", "SKIP")
    _submit("PROP-INT-B2")
    _decide("PROP-INT-B2", "REJECT")
    st = g.audit_chain_status(str(eng))
    assert st["checker"] == "audit_chain" and st["state"] == "intact" and st["entries"] == 2
    st2 = _call("GET", "/api/audit-chain")["data"]
    assert st2["checker"] == "audit_chain"


@pytest.mark.parametrize("reason,state", [("ok", "intact"), ("missing", "none"), ("empty", "none"),
                                          ("parse_error", "broken"), ("prev_mismatch", "broken"),
                                          ("hash_mismatch", "broken"), ("too_large", "unknown")])
def test_badge_maps_every_contract_reason(tmp_path, monkeypatch, reason, state):
    assert reason in audit_chain.REASONS
    broken = 2 if state == "broken" else None
    monkeypatch.setattr(audit_chain, "verify_chain",
                        lambda p: {"ok": reason == "ok", "entries": 3, "broken_at": broken, "reason": reason})
    st = g.audit_chain_status(str(tmp_path))
    assert st["state"] == state and st["checker"] == "audit_chain"
    assert st["brokenAt"] == broken


def test_both_checkers_agree_on_tampered_logs(eng):
    for i in range(4):
        append_ai_decision(eng, AIDecisionRecord(id=f"D{i}", timestamp="2026-12-05T00:00:00Z", model="none",
                                                 role="guard", prompt_sha256="", input_refs=[], proposal={"n": i},
                                                 gate_verdict="NEEDS_HITL", producer=Producer.DETERMINISTIC))
    p = eng / "ai-decisions.jsonl"
    good = p.read_text(encoding="utf-8")
    lines = good.splitlines()
    variants = {
        "intact": good,
        "edited": "\n".join([lines[0], lines[1].replace('"n": 1', '"n": 9'), lines[2], lines[3]]) + "\n",
        "deleted": "\n".join([lines[0], lines[2], lines[3]]) + "\n",
        "garbage": "\n".join([lines[0], "{not json", lines[2]]) + "\n",
    }
    for name, text in variants.items():
        p.write_text(text, encoding="utf-8")
        a = audit_chain.verify_chain(p)
        b = g._builtin_verify_chain(str(p))
        assert (a["ok"], a["broken_at"]) == (b["ok"], b["broken_at"]), name
        assert set(a) == {"ok", "entries", "broken_at", "reason"}


# ------------------------------------------------------------------------------------- Tier-2 policy usage
def _policy():
    return sign_tier2_policy(Tier2Policy(issued_at="2026-11-01T00:00:00Z", expires_at="2099-01-01T00:00:00Z", operator="Test Operator",
                       allowed_action_classes=["smb-enumeration"], per_class_limits={"smb-enumeration": 5},
                       allowed_targets=["10.50.20.0/24"]), _PRIV)


def _anchor(eng, info, human_action):
    append_ai_decision(eng, AIDecisionRecord(id="DEC-T", timestamp="2026-12-05T00:00:00Z", model="none",
                                             role="guard", prompt_sha256="", input_refs=[],
                                             proposal={"policy_usage": info}, gate_verdict="APPROVED",
                                             human_action=human_action, producer=Producer.DETERMINISTIC))


def test_submitted_proposal_cannot_carry_policy_usage_into_the_log(eng):
    planted = {"usage_head": "a" * 64, "usage_file": "swarm/policy-usage.json", "policy_sha": "b" * 64}
    _submit("PROP-INT-PU", policy_usage=planted, human_action="AUTO_TIER1", approvers=["Someone"])
    _decide("PROP-INT-PU", "APPROVE", operator=A)
    prop = _records(eng)[-1]["proposal"]
    assert "policy_usage" not in prop and "human_action" not in prop
    assert prop["approvers"] == [A]


def test_only_auto_policy_records_anchor_the_usage_counter(eng):
    pol = _policy()
    sha = policy_sha(pol)
    usage = eng / "swarm" / "policy-usage.json"
    ok, _, info1 = PolicyUsageStore(eng).check_and_consume(pol, "smb-enumeration", "10.50.20.10")
    assert ok
    _anchor(eng, info1, HumanAction.auto_policy(sha))
    snapshot = usage.read_bytes()
    ok, _, info2 = PolicyUsageStore(eng).check_and_consume(pol, "smb-enumeration", "10.50.20.10")
    assert ok
    _anchor(eng, info2, HumanAction.auto_policy(sha))
    usage.write_bytes(snapshot)          # roll the counter back by one use
    # A later non-policy record (e.g. a GUI approval) that names the OLD head must not hide the rollback.
    _anchor(eng, info1, HumanAction.approved_by([A]))
    ok, reason, _ = PolicyUsageStore(eng).check_and_consume(pol, "smb-enumeration", "10.50.20.10")
    assert ok is False and "rolled back" in reason
    # An AUTO_POLICY record for a different policy cannot move the anchor either.
    _anchor(eng, info1, HumanAction.auto_policy("c" * 64))
    assert PolicyUsageStore(eng).check_and_consume(pol, "smb-enumeration", "10.50.20.10")[0] is False


def test_gui_does_not_count_or_reset_policy_usage(eng):
    """Policy usage is only counted by gate.policy_usage (the agent side); GUI decisions never touch the store."""
    pol = _policy()
    assert PolicyUsageStore(eng).check_and_consume(pol, "smb-enumeration", "10.50.20.10")[0]
    before = (eng / "swarm" / "policy-usage.json").read_bytes()
    _submit("PROP-INT-NC", tier=2, risk_class="R2")
    _decide("PROP-INT-NC", "APPROVE", operator=A)
    assert (eng / "swarm" / "policy-usage.json").read_bytes() == before
    assert PolicyUsageStore(eng).count(policy_sha(pol), "smb-enumeration") == 1


@pytest.fixture(autouse=True)
def _legacy_in_memory_hitl(monkeypatch):
    """These tests cover the older in-memory approval list (the fallback while the Wave 3 file-based queue,
    axoltek.swarm.hitl_queue, is not installed). The queue path itself is covered by test_wave3_gui_console."""
    import gui_server as _gs
    real = _gs.swarm_module
    monkeypatch.setattr(_gs, "swarm_module", lambda name: None if name == "hitl_queue" else real(name))
