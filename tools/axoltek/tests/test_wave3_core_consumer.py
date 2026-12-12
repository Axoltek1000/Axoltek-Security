# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 3 lane A: running what people approved (consumer), the guard broker ticket check, the signed policy
auto path, ``apply`` and the read-only views.

Every probe is a fake (no packet leaves the process), the session key is a throwaway in-memory signer and the
engagement is synthetic (RFC 5737, example names)."""

import io
import json
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))

from test_wave1_core_conductor import FakeProbe, conductor, make_eng, records  # noqa: E402

from axoltek.guard.broker import ActionProposal, BrokerVerdict, GuardBroker, RiskClass  # noqa: E402
from axoltek.swarm import consumer, hitl_queue  # noqa: E402
from axoltek.swarm.blackboard import verify_blackboard  # noqa: E402
from axoltek.swarm.explain import MESSAGE_KEYS  # noqa: E402
from axoltek.swarm.fixtures_approvals import FIRST_PERSON, make_demo_policy  # noqa: E402
from axoltek.swarm.orchestrator import RunConfig  # noqa: E402
from axoltek.trust import tickets as tk  # noqa: E402

FILES = "192.0.2.20"      # files01: SMB + LDAP, owned, not never-touch
DC = "192.0.2.30"         # dc01: never-touch -> Tier 3


def by_key(recs, key):
    return [r for r in recs if (r.get("msg") or {}).get("key") == key]


def first_run(tmp_path):
    e = make_eng(tmp_path)
    c = conductor(e, tmp_path, cfg=RunConfig(attended=True), presence_fn=lambda: True)
    assert c.run() == 0
    return e


def card_for(e, aid, asset, key_id=None):
    for c in hitl_queue.list_items(e, signer_key_id=key_id, include_done=True)["cards"]:
        if c["action_id"] == aid and any(i["asset"] == asset for i in c["items"]):
            return c
    raise AssertionError(f"no card for {aid} {asset}")


def apply_run(e, tmp_path, signer, *, attended=True, present=True, probe=None, key=None):
    probe = probe or FakeProbe()
    k = key if key is not None else (tk.parse_stdin_key(signer.stdin_line()) if signer else None)
    c = conductor(e, tmp_path, probe=probe, cfg=RunConfig(attended=attended, apply_only=True),
                  presence_fn=lambda: present, ticket_key=k)
    code = c.run()
    return c, code, probe


def smb_calls(probe):
    return [(ip, port) for _t, ip, port, pt in probe.calls if pt == "SMB-NEGOTIATE"]


# --------------------------------------------------------------------------------- happy path ---
def test_a_normal_run_queues_tier2_and_tier3_cards_and_runs_none_of_them(tmp_path):
    e = make_eng(tmp_path)
    probe = FakeProbe()
    c = conductor(e, tmp_path, probe=probe, cfg=RunConfig(attended=True), presence_fn=lambda: True)
    assert c.run() == 0
    assert smb_calls(probe) == []
    assert card_for(e, "PROBE-SMB-NEGOTIATE", FILES)["approval_path"] == "person"
    dc = card_for(e, "PROBE-SMB-NEGOTIATE", DC)
    assert dc["tier"] == 3 and dc["approval_path"] == "two_people"
    assert card_for(e, "AUTO-PATCH", FILES)["executable"] is False
    st = json.loads((e / "swarm" / "status.json").read_text(encoding="utf-8"))
    assert st["queue"]["pending_cards"] >= 4 and st["counts"]["queued"] >= 4


def test_approved_tier2_step_runs_once_with_the_session_key(tmp_path):
    e = first_run(tmp_path)
    s = tk.SessionSigner.generate()
    card = card_for(e, "PROBE-SMB-NEGOTIATE", FILES)
    assert hitl_queue.decide(e, card["card_id"], "APPROVE", approver=FIRST_PERSON, signer=s)["ok"]
    c, code, probe = apply_run(e, tmp_path, s)
    assert code == 0
    assert smb_calls(probe) == [(FILES, 445)]
    recs = records(e)
    outs = [r for r in recs if r["kind"] == "outcome" and r.get("action_id") == "PROBE-SMB-NEGOTIATE"]
    assert len(outs) == 1 and outs[0]["human_action"] == 'APPROVED_BY:["Alex Example"]'
    assert verify_blackboard(e)["ok"]
    assert card_for(e, "PROBE-SMB-NEGOTIATE", FILES, s.key_id)["state"] == "done"
    # the same ticket never runs twice
    _c2, _code2, probe2 = apply_run(e, tmp_path, s)
    assert smb_calls(probe2) == []
    for r in recs:
        if r.get("msg"):
            assert r["msg"]["key"] in MESSAGE_KEYS


# ------------------------------------------------------------------------------- fail closed ---
@pytest.mark.parametrize("attended,present", [(False, True), (True, False)])
def test_nothing_runs_unless_attended_and_owner_present(tmp_path, attended, present):
    e = first_run(tmp_path)
    s = tk.SessionSigner.generate()
    card = card_for(e, "PROBE-SMB-NEGOTIATE", FILES)
    hitl_queue.decide(e, card["card_id"], "APPROVE", approver=FIRST_PERSON, signer=s)
    _c, _code, probe = apply_run(e, tmp_path, s, attended=attended, present=present)
    assert smb_calls(probe) == []
    assert by_key(records(e), "swarm.msg.approved_waiting")
    assert card_for(e, "PROBE-SMB-NEGOTIATE", FILES, s.key_id)["state"] == "approved"


def test_no_session_key_runs_nothing(tmp_path):
    e = first_run(tmp_path)
    s = tk.SessionSigner.generate()
    hitl_queue.decide(e, card_for(e, "PROBE-SMB-NEGOTIATE", FILES)["card_id"], "APPROVE", approver=FIRST_PERSON,
                      signer=s)
    _c, _code, probe = apply_run(e, tmp_path, None, key=None)
    assert smb_calls(probe) == []


def test_restart_with_a_new_key_needs_approval_again_and_runs_nothing(tmp_path):
    e = first_run(tmp_path)
    old, new = tk.SessionSigner.generate(), tk.SessionSigner.generate()
    hitl_queue.decide(e, card_for(e, "PROBE-SMB-NEGOTIATE", FILES)["card_id"], "APPROVE", approver=FIRST_PERSON,
                      signer=old)
    _c, _code, probe = apply_run(e, tmp_path, new)
    assert smb_calls(probe) == []
    assert by_key(records(e), "swarm.msg.reapproval_needed")
    assert card_for(e, "PROBE-SMB-NEGOTIATE", FILES, new.key_id)["needs_reapproval"] is True


def test_stop_means_zero_dispatches(tmp_path):
    e = first_run(tmp_path)
    s = tk.SessionSigner.generate()
    hitl_queue.decide(e, card_for(e, "PROBE-SMB-NEGOTIATE", FILES)["card_id"], "APPROVE", approver=FIRST_PERSON,
                      signer=s)
    (e / "STOP").write_text("stop")
    _c, code, probe = apply_run(e, tmp_path, s)
    assert code == 3 and probe.calls == []


def test_tampered_ticket_is_refused_and_nothing_runs(tmp_path):
    e = first_run(tmp_path)
    s = tk.SessionSigner.generate()
    hitl_queue.decide(e, card_for(e, "PROBE-SMB-NEGOTIATE", FILES)["card_id"], "APPROVE", approver=FIRST_PERSON,
                      signer=s)
    p = hitl_queue.decisions_path(e)
    raw = p.read_text(encoding="utf-8")
    p.write_text(raw.replace('"Alex Example"', '"Robin Example"'), encoding="utf-8")
    _c, _code, probe = apply_run(e, tmp_path, s)
    assert smb_calls(probe) == []


def test_tampered_queue_item_args_are_refused(tmp_path):
    e = first_run(tmp_path)
    s = tk.SessionSigner.generate()
    hitl_queue.decide(e, card_for(e, "PROBE-SMB-NEGOTIATE", FILES)["card_id"], "APPROVE", approver=FIRST_PERSON,
                      signer=s)
    p = hitl_queue.queue_path(e)
    p.write_text(p.read_text(encoding="utf-8").replace('"port":445', '"port":4455'), encoding="utf-8")
    _c, _code, probe = apply_run(e, tmp_path, s)
    assert smb_calls(probe) == [] and [c for c in probe.calls if c[2] == 4455] == []


def test_tier3_two_person_approval_is_marked_for_later_and_never_runs(tmp_path):
    e = first_run(tmp_path)
    s = tk.SessionSigner.generate()
    card = card_for(e, "PROBE-SMB-NEGOTIATE", DC)
    assert hitl_queue.decide(e, card["card_id"], "APPROVE", approver=FIRST_PERSON, signer=s)["state"] \
        == "waiting_second"
    _c, _code, probe = apply_run(e, tmp_path, s)
    assert smb_calls(probe) == [] and by_key(records(e), "swarm.msg.waiting_second")
    # a forged "second person" written straight into the decisions file is refused (no phone confirmation)
    snap = hitl_queue.snapshot(e)
    item = snap["items"][card["items"][0]["item_id"]]
    forged = tk.build_ticket(s, seq=99, kind="decision", item=item, decision="APPROVE",
                             approvers=[{"name": FIRST_PERSON, "via": "gui"},
                                        {"name": "Sam Example", "via": "phone-link", "cosign_id": "CS-0A0B0C0D"}],
                             engagement_id="ENG-EXAMPLE")
    ok, why = tk.verify_ticket(forged, trusted={s.key_id: s.public_key()}, item=item, used=set(),
                               cosign_check=consumer.cosign_check(_c))
    assert (ok, why) == (False, "no_phone_confirm")


def test_tier3_with_a_genuine_cosign_becomes_approved_later(tmp_path):
    from axoltek.swarm import cosign
    from axoltek.swarm.fixtures_approvals import OutboxSender, confirm_cosign_from_outbox, make_demo_alerting
    e = first_run(tmp_path)
    make_demo_alerting(e)
    s = tk.SessionSigner.generate()
    card = card_for(e, "PROBE-SMB-NEGOTIATE", DC)
    hitl_queue.decide(e, card["card_id"], "APPROVE", approver=FIRST_PERSON, signer=s)
    box = OutboxSender(tmp_path / "outbox.jsonl")
    assert cosign.request_cosign(e, card["card_id"], approver_id="a2", send=box)["ok"]
    confirm_cosign_from_outbox(e, box, "Sam Example")
    assert hitl_queue.finalize_cosigned(e, signer=s)["finalized"] == [card["card_id"]]
    _c, _code, probe = apply_run(e, tmp_path, s)
    assert smb_calls(probe) == []                                    # Tier 3 never runs in this release
    later = by_key(records(e), "swarm.msg.approved_later")
    assert len(later) == 1 and later[0]["human_action"].startswith("APPROVED_BY:")
    assert card_for(e, "PROBE-SMB-NEGOTIATE", DC, s.key_id)["state"] == "approved_later"
    # "approved for a later release" is final: it leaves the open list and is not counted as waiting
    open_cards = hitl_queue.list_items(e, signer_key_id=s.key_id)["cards"]
    assert all(c["card_id"] != card["card_id"] for c in open_cards)
    iid = card["items"][0]["item_id"]
    assert "APPROVED_LATER" in json.dumps(hitl_queue.snapshot(e)["status"][iid])


def test_gate_chain_never_runs_catalogue_patch_containment_or_decoy(tmp_path):
    e = first_run(tmp_path)
    c, _code, _p = apply_run(e, tmp_path, tk.SessionSigner.generate())
    for aid, want in (("CATALOGUE-T2-COMMAND", "ceremony_pending"), ("CATALOGUE-T3-COMMAND", "ceremony_pending"),
                      ("AUTO-PATCH", "ceremony_pending"), ("CONTAINMENT", "later_wave"),
                      ("DECOY-DEPLOY", "later_wave"), ("NOT-AN-ACTION", "unknown_action")):
        assert consumer.gate_chain(c, {"action_id": aid, "asset": FILES, "executable": True}) == want, aid
    assert consumer.gate_chain(c, {"action_id": "PROBE-SMB-NEGOTIATE", "asset": FILES, "executable": False}) \
        == "later_wave"


# ----------------------------------------------------------------------------- signed policy ---
def test_policy_auto_runs_within_its_limit_across_runs(tmp_path):
    e = make_eng(tmp_path)
    res = make_demo_policy(e, classes={"PROBE-SMB-NEGOTIATE": {"mode": "auto", "limit": 1}},
                           targets=["192.0.2.16/28"])
    assert res["ok"], res
    probe1 = FakeProbe()
    c1 = conductor(e, tmp_path, probe=probe1, cfg=RunConfig(attended=True), presence_fn=lambda: True)
    assert c1.run() == 0
    assert smb_calls(probe1) == [(FILES, 445)]
    auto = [r for r in records(e) if r["kind"] == "outcome"
            and str(r.get("human_action", "")).startswith("AUTO_POLICY:")]
    assert len(auto) == 1 and auto[0]["action_id"] == "PROBE-SMB-NEGOTIATE"
    probe2 = FakeProbe()
    c2 = conductor(e, tmp_path, probe=probe2, cfg=RunConfig(attended=True), presence_fn=lambda: True)
    assert c2.run() == 0
    assert smb_calls(probe2) == []                                     # limit 1 already used last run


def test_policy_never_runs_when_the_owner_is_away(tmp_path):
    e = make_eng(tmp_path)
    assert make_demo_policy(e, classes={"PROBE-SMB-NEGOTIATE": {"mode": "auto", "limit": 5}},
                            targets=["192.0.2.16/28"])["ok"]
    probe = FakeProbe()
    c = conductor(e, tmp_path, probe=probe, cfg=RunConfig(attended=True), presence_fn=lambda: False)
    c.run()
    assert smb_calls(probe) == []


# ---------------------------------------------------------------------------------- broker ---
def _proposal(rc=RiskClass.R2, tier=2):
    return ActionProposal(id="PROP-T-1", tool="swarm:PROBE-SMB-NEGOTIATE", target=FILES,
                          args={"Action": "PROBE-SMB-NEGOTIATE", "port": 445}, tier=tier, risk_class=rc,
                          kind="catalog", hypothesis_id="QUEUE-1", rationale="test")


def test_broker_authorize_needs_a_tier2_ticket_and_tickets_are_single_use(tmp_path):
    e = make_eng(tmp_path)
    seen = []

    def verifier(ticket, sha):
        seen.append(sha)
        return (ticket.get("ok") is True, "ok", int(ticket.get("tier", 2)))

    b = GuardBroker(e, ticket_verifier=verifier)
    sha = "a" * 64
    assert b.authorize(_proposal(), args_sha256=sha).verdict == BrokerVerdict.NEEDS_HITL
    bad = {"ticket_id": "T-0000000000000001", "ok": False}
    assert b.authorize(_proposal(), args_sha256=sha, ticket=bad).verdict == BrokerVerdict.NEEDS_HITL
    good = {"ticket_id": "T-0000000000000002", "ok": True, "tier": 2}
    assert b.authorize(_proposal(), args_sha256=sha, ticket=good).verdict == BrokerVerdict.APPROVED
    assert b.authorize(_proposal(), args_sha256=sha, ticket=good).verdict == BrokerVerdict.NEEDS_HITL
    t2_for_r3 = {"ticket_id": "T-0000000000000003", "ok": True, "tier": 2}
    assert b.authorize(_proposal(RiskClass.R3, 3), args_sha256=sha, ticket=t2_for_r3).verdict \
        == BrokerVerdict.NEEDS_HITL
    # Tier 3 is approval-only in this release: a (verified) two-person ticket unlocks neither R3 nor R2.
    t3 = {"ticket_id": "T-0000000000000004", "ok": True, "tier": 3}
    assert b.authorize(_proposal(RiskClass.R3, 3), args_sha256=sha, ticket=t3).verdict == BrokerVerdict.NEEDS_HITL
    t3b = {"ticket_id": "T-0000000000000005", "ok": True, "tier": 3}
    assert b.authorize(_proposal(), args_sha256=sha, ticket=t3b).verdict == BrokerVerdict.NEEDS_HITL
    assert not hasattr(b, "grant_allowance")                            # no unused "allowance" side door


def test_broker_without_verifier_never_approves_r2(tmp_path):
    e = make_eng(tmp_path)
    b = GuardBroker(e)
    t = {"ticket_id": "T-0000000000000002", "ok": True, "tier": 2}
    assert b.authorize(_proposal(), args_sha256="a" * 64, ticket=t).verdict == BrokerVerdict.NEEDS_HITL


def test_broker_stop_beats_a_valid_ticket(tmp_path):
    e = make_eng(tmp_path)
    (e / "STOP").write_text("stop")
    b = GuardBroker(e, ticket_verifier=lambda t, s: (True, "ok", 3))
    t = {"ticket_id": "T-0000000000000002"}
    assert b.authorize(_proposal(), args_sha256="a" * 64, ticket=t).verdict == BrokerVerdict.REJECTED_STOP


# ----------------------------------------------------------------------------------- __main__ ---
def test_read_ticket_key_from_stdin():
    from axoltek.swarm.__main__ import read_ticket_key
    s = tk.SessionSigner.generate()
    k = read_ticket_key(io.StringIO(s.stdin_line()), timeout_s=2)
    assert k is not None and k["key_id"] == s.key_id
    assert read_ticket_key(io.StringIO(""), timeout_s=1) is None
    assert read_ticket_key(io.StringIO("AXOLTEK-TICKET-KEY v1 nonsense\n"), timeout_s=1) is None


def test_apply_without_a_key_exits_2(tmp_path, monkeypatch):
    from axoltek.swarm import __main__ as cli
    e = make_eng(tmp_path)
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    monkeypatch.setattr(cli, "STDIN_TIMEOUT_S", 0.5, raising=False)
    assert cli.main(["apply", str(e), "--ticket-key-stdin", "--attended"]) == 2
    assert not (e / "swarm" / "blackboard.jsonl").exists() or not by_key(records(e), "swarm.msg.approved_done")


# ------------------------------------------------------------------------------------- views ---
def test_why_view_and_report_show_who_approved(tmp_path):
    from axoltek.swarm import views
    from axoltek.swarm.report_view import adaptive_section
    e = first_run(tmp_path)
    s = tk.SessionSigner.generate()
    hitl_queue.decide(e, card_for(e, "PROBE-SMB-NEGOTIATE", FILES)["card_id"], "APPROVE", approver=FIRST_PERSON,
                      signer=s)
    apply_run(e, tmp_path, s)
    out = [r for r in records(e) if r["kind"] == "outcome" and r.get("action_id") == "PROBE-SMB-NEGOTIATE"][0]
    why = views.get_why(e, out["id"])
    assert why["approval"]["path"] == "person" and FIRST_PERSON in json.dumps(why["approval"])
    rv = adaptive_section(e)
    assert rv["approval_totals"]["approved_by_people"] == 1
