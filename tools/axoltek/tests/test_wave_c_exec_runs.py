# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave C lane EXEC: plans, runs, the live-runs chain, expiry, watch, routing and placeholders
(docs/dev/MILESTONE2-WAVE-C-CONTRACT.md 3.7, 7.1 and 8.3)."""

from __future__ import annotations

import json
import re
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from axoltek.swarm import fixtures_live as fl
from axoltek.swarm import hitl_queue, live_executor as le

NOW = datetime.now(timezone.utc).replace(microsecond=0)
SWARM = Path(le.__file__).parent


@pytest.fixture()
def h(tmp_path):
    return fl.LiveHarness(tmp_path / "eng", now=NOW)


@pytest.fixture()
def notes(monkeypatch):
    sent = []
    monkeypatch.setattr(le, "NOTIFY_HOOK", lambda eng, cls, ref: sent.append((cls, ref)) or True)
    return sent


# ------------------------------------------------------------------------------------------ playbooks ---
def test_playbook_map_is_fixed():
    assert dict(le.PLAYBOOKS) == {
        "risky_signin_inbox_rule": ("identity_kill_chain",), "token_replay": ("identity_kill_chain",),
        "device_code_phish": ("identity_kill_chain",), "mfa_reset_new_device": ("identity_kill_chain",),
        "oauth_consent_abuse": ("entra.revoke_oauth_grant",),
        "sp_credential_added": ("entra.disable_service_principal",),
        "cloud_key_anomaly": ("aws.deactivate_access_key",), "edr_heartbeat_lost": ("defender.isolate_machine",),
        "external_attack_source": ("<edge>.block_ip",), "vpn_session_anomaly": ("vpn.terminate_sessions",),
        "soar_contain": ("webhook.contain",),
        # Milestone 3 Wave D (contract 5.2): the four classes of the live detectors.
        "cloud_ransom_precursor": ("aws.deactivate_access_key",), "edr_silent_host": ("network.isolate_host",),
        "byovd_driver_load": ("network.isolate_host",), "rmm_unsanctioned": ("network.isolate_host",)}
    with pytest.raises(TypeError):
        le.PLAYBOOKS["x"] = ("entra.disable_user",)            # read-only mapping


@pytest.mark.parametrize("cls,verbs", [
    ("risky_signin_inbox_rule", ["entra.disable_user", "entra.revoke_sessions", "entra.remove_mfa_methods",
                                 "exchange.delete_inbox_rule"]),
    ("token_replay", ["entra.disable_user", "entra.revoke_sessions"]),
    ("mfa_reset_new_device", ["entra.disable_user", "entra.revoke_sessions", "entra.remove_mfa_methods"]),
    ("oauth_consent_abuse", ["entra.revoke_oauth_grant"]),
    ("sp_credential_added", ["entra.disable_service_principal"]),
    ("cloud_key_anomaly", ["aws.deactivate_access_key"]),
    ("edr_heartbeat_lost", ["defender.isolate_machine"]),
    ("external_attack_source", ["opnsense.block_ip"]),
    ("vpn_session_anomaly", ["vpn.terminate_sessions"]),
    ("soar_contain", ["webhook.contain"]),
])
def test_propose_builds_the_playbook_and_one_two_person_card(h, cls, verbs):
    r = h.propose(cls)
    assert r["ok"], r
    got = le.get_plan(h.eng, r["plan_id"], now=NOW)
    plan = got["plan"]
    assert [s["verb"] for s in plan["steps"]] == verbs
    assert plan["incident_id"] == h.incident_id and plan["schema"] == le.PLAN_SCHEMA
    assert plan["plan_sha256"] == le.plan_sha256(plan)
    item = h.item(r["item_id"])
    assert item["action_id"] == "LIVE-CONTAINMENT" and item["tier"] == 3 and item["approval_path"] == "two_people"
    assert item["args"] == {"plan_id": r["plan_id"], "plan_sha256": plan["plan_sha256"]}
    assert got["state"] == "proposed" and got["card_id"] == r["card_id"]
    if cls == "edr_heartbeat_lost":
        assert plan["steps"][0]["fallback"]["verb"] == "network.isolate_host"
    for s in plan["steps"]:
        assert s["connector_id"].startswith("CN-")


def test_propose_refusals(h):
    assert le.propose_plan(h.eng, response_id="RSP-0000abcd", detection_class="nope", targets={},
                           source_event_ids=[], run_id="r", now=NOW)["error"] == "unknown_playbook"
    bad = h.propose("token_replay", user="someone@other.example.org")
    assert bad == {"ok": False, "error": "bad_target", "field": "target"}
    bad = h.propose("token_replay", user="x'; drop")
    assert bad["error"] == "bad_target" and bad["field"] == "user"
    bad = h.propose("external_attack_source", ip="192.0.2.50")                     # documentation range
    assert bad["error"] == "bad_target"
    bad = h.propose("external_attack_source", ttl_minutes=5)
    assert bad == {"ok": False, "error": "bad_target", "field": "ttl_minutes"}
    bad = h.propose("cloud_key_anomaly", account_id="999999999999")
    assert bad["error"] == "bad_target"
    assert not list(le.plans_dir(h.eng).glob("*.json"))


def test_scope_not_ready_and_permission_missing(tmp_path):
    e = tmp_path / "e"
    doc = fl.write_live_scope(e, now=NOW)
    doc.pop("activeDefence")
    (e / "scope.json").write_text(json.dumps(doc), encoding="utf-8")       # no Active Defence block
    assert le.propose_plan(e, response_id="RSP-0000abcd", detection_class="token_replay",
                           targets=fl.default_targets(NOW)["token_replay"], source_event_ids=[], run_id="r",
                           now=NOW)["error"] == "scope_not_ready"
    h2 = fl.LiveHarness(tmp_path / "f", now=NOW)
    fl.write_live_scope(h2.eng, now=NOW, permissions=["network.block"], edge_connector=h2.connectors["opnsense"])
    assert h2.propose("token_replay")["error"] == "permission_missing"


def test_connector_host_not_allowed_refuses_plan(tmp_path):
    h2 = fl.LiveHarness(tmp_path / "f", now=NOW)
    hosts = [x for x in fl.CONNECTOR_HOSTS if x != "vpn.example.com"]
    fl.write_live_scope(h2.eng, now=NOW, connector_hosts=hosts, edge_connector=h2.connectors["opnsense"])
    assert h2.propose("vpn_session_anomaly")["error"] == "connector_missing"


# -------------------------------------------------------------------------------------------- runs ---
def test_dry_run_records_every_phase_and_calls_nothing(h, monkeypatch):
    from axoltek.alerting import vault_bridge as vb
    seen = []
    monkeypatch.setattr(vb, "resolve_secret", lambda *a, **k: seen.append(1))
    r = h.propose("risky_signin_inbox_rule")
    res, tr, rn, est = h.run(r, live=False)
    assert res["outcome"] == "dry_run_recorded" and res["mode"] == "dry_run"
    assert tr.calls == [] and rn.calls == [] and seen == [] and est.change_log == []
    recs, ok, _ = le.read_runs(h.eng)
    assert ok
    steps = [x for x in recs if x["kind"] == "step" and x["run_id"] == res["run_id"]]
    assert {s["status"] for s in steps} == {"dry_run"}
    assert {s["phase"] for s in steps} >= {"precheck", "execute", "verify"}
    ex_lines = [s for s in steps if s["phase"] == "execute"]
    assert all(s["evidence"]["request"]["host"] == "graph.microsoft.com" for s in ex_lines)


def test_live_run_success_blocks_watch_and_timeline(h, notes):
    r = h.propose("external_attack_source")
    res, tr, rn, est = h.run(r)
    assert res["outcome"] == "verified_success" and est.alias == [fl.BLOCK_IP]
    assert res["watch_until"]
    wl = le.watchlist(h.eng)
    assert wl["blocks"][0]["state"] == "active" and wl["blocks"][0]["ip"] == fl.BLOCK_IP
    assert re.fullmatch(r"AXO-AB-[0-9A-F]{8}", wl["blocks"][0]["block_id"])
    assert wl["items"][0]["kind"] == "block_missing" and re.fullmatch(r"W-[0-9a-f]{8}", wl["items"][0]["watch_id"])
    tl = le.timeline(h.eng)
    assert tl["chain"] == "intact" and tl["runs"][0]["outcome"] == "verified_success"
    assert tl["runs"][0]["approvers"] == ["Approver A", "Approver B"]
    assert tl["runs"][0]["steps"][0]["rollback_available"] is True
    assert notes == []


def test_live_runs_chain_is_head_anchored(h):
    from axoltek.swarm import head_anchor
    assert "live-runs.jsonl" in head_anchor.CHAINS
    r = h.propose("token_replay")
    h.run(r)
    assert head_anchor.check(h.eng, "live-runs.jsonl").get("state") != "changed"
    p = le.runs_path(h.eng)
    lines = p.read_text(encoding="utf-8").splitlines()
    p.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")            # cut the last line
    assert le.timeline(h.eng)["chain"] == "changed"
    with pytest.raises(le.ChainBroken):
        le._append(h.eng, le._rec("watch_check", at=NOW))
    # an edited line breaks the entry hash
    p.write_text("\n".join(lines).replace("verified_success", "manual_intervention") + "\n", encoding="utf-8")
    assert le.read_runs(h.eng)[1] is False


def test_records_hold_no_secret_or_body(h):
    for cls in ("risky_signin_inbox_rule", "cloud_key_anomaly", "external_attack_source", "soar_contain"):
        h.run(h.propose(cls))
    text = "".join(p.read_text(encoding="utf-8", errors="replace") for p in Path(h.eng).rglob("*")
                   if p.is_file() and p.suffix in (".jsonl", ".json"))
    for canary in ("test-secret-not-real", "testSecretNotReal", "test-token-not-real", "Bearer ", "Basic ",
                   "Signature=", "AWS4-HMAC-SHA256"):
        assert canary not in text, canary


def test_expiry_and_watch_with_injected_clock(h, notes):
    r = h.propose("external_attack_source", ttl_minutes=15)
    res, _tr, _rn, est = h.run(r)
    assert res["outcome"] == "verified_success"
    tr, rn, _ = fl.mock_pair(est)
    assert le.expire_due(h.eng, transport=tr, runner=rn, now=NOW + timedelta(minutes=5))["expired"] == 0
    assert tr.calls == []
    # watch: nothing changed yet
    w = le.watch_tick(h.eng, transport=tr, runner=rn, now=NOW + timedelta(minutes=2))
    assert w["checked"] == 1 and w["alerts"] == 0 and tr.change_calls() == []
    # the block's end time passes: removed through the undo verb, recorded
    out = le.expire_due(h.eng, transport=tr, runner=rn, now=NOW + timedelta(minutes=16))
    assert out["expired"] == 1 and est.alias == []
    assert le.watchlist(h.eng)["blocks"][0]["state"] == "expired"
    assert le.expire_due(h.eng, transport=tr, runner=rn, now=NOW + timedelta(minutes=17))["expired"] == 0
    # the watch ends at its time
    w = le.watch_tick(h.eng, transport=tr, runner=rn, now=NOW + timedelta(hours=3))
    assert w["ended"] == 1


def test_review_reminders_become_due(h):
    r = h.propose("token_replay", review_after_minutes=30)
    h.run(r)
    tr, rn, _ = fl.mock_pair()
    assert le.expire_due(h.eng, transport=tr, runner=rn, now=NOW + timedelta(minutes=10))["reviews"] == 0
    assert le.expire_due(h.eng, transport=tr, runner=rn, now=NOW + timedelta(minutes=31))["reviews"] == 1
    recs, _ok, _ = le.read_runs(h.eng)
    assert any(x["kind"] == "review_due" for x in recs)


def test_propose_rollback_lists_only_reversible_verified_steps(h):
    r = h.propose("risky_signin_inbox_rule")
    res, *_ = h.run(r)
    run = le.timeline(h.eng, res["run_id"])["runs"][0]
    avail = [s["step"] for s in run["steps"] if s["rollback_available"]]
    assert avail == [1, 3, 4]                                # revoke_sessions (step 2) cannot be undone
    assert le.propose_rollback(h.eng, res["run_id"], steps=[2], by="Approver A", now=NOW)["error"] == "not_reversible"
    assert le.propose_rollback(h.eng, res["run_id"], steps=None, by="llama3.2:3b", now=NOW)["error"] == "not_real_name"
    assert le.propose_rollback(h.eng, "LR-00000000", steps=None, by="Approver A", now=NOW)["error"] == "not_found"
    rb = le.propose_rollback(h.eng, res["run_id"], steps=None, by="Approver A", now=NOW)
    assert rb["ok"]
    plan = le.get_plan(h.eng, rb["plan_id"])["plan"]
    assert plan["kind"] == "rollback" and plan["rollback_of"] == {"run_id": res["run_id"], "steps": [1, 3, 4]}
    assert [s["verb"] for s in plan["steps"]] == ["exchange.restore_inbox_rule", "entra.restore_mfa_methods",
                                                  "entra.enable_user"]
    assert h.item(rb["item_id"])["action_id"] == "LIVE-ROLLBACK"


def test_dry_run_has_no_rollback(h):
    r = h.propose("token_replay")
    res, *_ = h.run(r, live=False)
    assert le.propose_rollback(h.eng, res["run_id"], steps=None, by="Approver A", now=NOW)["error"] == "not_found"


def test_test_connector_records_and_is_read_only(h):
    tr, rn, est = fl.mock_pair()
    out = le.test_connector(h.eng, h.connectors["graph"], transport=tr, runner=rn, now=NOW)
    assert out == {"ok": True, "reachable": True, "error_key": None}
    assert tr.change_calls() == [] and est.change_log == []
    recs, _ok, _ = le.read_runs(h.eng)
    assert recs[-1]["kind"] == "connector_tested"
    assert le.test_connector(h.eng, "CN-00000000", transport=tr, runner=rn, now=NOW)["error"] == "connector_missing"


# ------------------------------------------------------------------------------------------- routing ---
def test_classify_goldens_unchanged_and_live_two_people():
    for aid in ("LIVE-CONTAINMENT", "LIVE-ROLLBACK", "CONTAINMENT", "DECOY-DEPLOY"):
        assert hitl_queue.classify(aid, 3, None, None) == {"approval_path": "two_people", "executable": True,
                                                            "not_executable_key": None}
    assert hitl_queue.classify("CRED-AUDIT", 3, None, None)["not_executable_key"] == "swarm.refuse.later_wave"
    assert hitl_queue.classify("CATALOGUE-T2-COMMAND", 2, None, None)["approval_path"] == "recommendation"
    assert hitl_queue.classify("PROBE-SMB-NEGOTIATE", 2, None, "192.0.2.5")["approval_path"] == "person"


def test_no_later_release_placeholder_in_swarm():
    hits = []
    for p in SWARM.rglob("*"):
        if p.is_file() and p.suffix in (".py", ".html", ".js", ".json", ".md"):
            if "later release" in p.read_text(encoding="utf-8", errors="replace").lower():
                hits.append(p.name)
    assert hits == []


def _conductor(eng, *, attended=True, stop=False):
    added = []
    halt = threading.Event()
    return SimpleNamespace(
        eng=eng, config=SimpleNamespace(apply_only=attended, attended=attended),
        warden=SimpleNamespace(poll_stop=lambda: stop, halt=halt),
        ctx=SimpleNamespace(add=lambda **k: added.append(k), counts={}), _added=added)


def test_execution_routes_live_cards_only_in_attended_apply(h, monkeypatch):
    from axoltek.swarm import cosign, execution
    assert execution.handles("LIVE-CONTAINMENT") and execution.handles("LIVE-ROLLBACK")
    r = h.propose("external_attack_source")
    item = h.item(r["item_id"])
    out = {"done": 0, "refused": 0, "later": 0, "expired": 0, "waiting": 0}
    called = []
    monkeypatch.setattr(le, "run_plan", lambda *a, **k: called.append(1) or {})
    execution.handle(_conductor(h.eng, attended=False), item, {"ticket_id": "T-1"}, ["Approver A", "Approver B"],
                     "X", NOW, out, {"tickets": {}})
    assert out["waiting"] == 1 and called == []
    # one person only -> refused
    execution.handle(_conductor(h.eng), item, {"ticket_id": "T-1"}, ["Approver A", "approver a"], "X", NOW, out,
                     {"tickets": {}})
    assert out["refused"] == 1 and called == []


def test_execution_live_path_end_to_end(h, monkeypatch, notes):
    from axoltek.swarm import cosign, execution
    r = h.propose("external_attack_source")
    item = h.item(r["item_id"])
    est = fl.FakeEstate(NOW)
    monkeypatch.setattr(le, "TRANSPORT_FACTORY", lambda eng: fl.mock_pair(est)[0])
    monkeypatch.setattr(le, "RUNNER_FACTORY", lambda: fl.mock_pair(est)[1])
    got = {}

    def fake_verify(eng, **k):
        got.update(k)
        return fl.approvals_for()

    monkeypatch.setattr(cosign, "verify_plan_approvals", fake_verify)
    out = {"done": 0, "refused": 0, "later": 0, "expired": 0, "waiting": 0}
    c = _conductor(h.eng)
    execution.handle(c, item, {"ticket_id": "T-9"}, ["Approver A", "Approver B"], "X", NOW, out, {"tickets": {}})
    assert out["done"] == 1, (out, c._added)
    assert got["plan_id"] == r["plan_id"] and got["seal_id"] == h.seal_id and got["item_id"] == item["id"]
    assert est.alias == [fl.BLOCK_IP]
    st = hitl_queue.snapshot(h.eng)["status"][item["id"]]
    assert st["status"] == "DONE"


def test_execution_refuses_when_approvals_do_not_verify(h, monkeypatch):
    from axoltek.swarm import cosign, execution
    r = h.propose("token_replay")
    item = h.item(r["item_id"])
    monkeypatch.setattr(cosign, "verify_plan_approvals",
                        lambda eng, **k: fl.approvals_for(ok=False, reason_key="swarm.live.refuse.same_device"))
    called = []
    monkeypatch.setattr(le, "run_plan", lambda *a, **k: called.append(1) or {})
    out = {"done": 0, "refused": 0, "later": 0, "expired": 0, "waiting": 0}
    execution.handle(_conductor(h.eng), item, {"ticket_id": "T-2"}, ["Approver A", "Approver B"], "X", NOW, out,
                     {"tickets": {}})
    assert out["refused"] == 1 and called == []
    assert hitl_queue.snapshot(h.eng)["status"][item["id"]]["reason_key"] == "swarm.live.refuse.same_device"


def test_consumer_tier3_recommendation_key():
    src = (SWARM / "consumer.py").read_text(encoding="utf-8")
    assert 'reason_key="swarm.refuse.recommendation_only"' in src
    src = (SWARM / "execution.py").read_text(encoding="utf-8")
    assert '"swarm.refuse.recommendation_only"' in src and "LIVE_ACTIONS" in src


def test_responder_hook_proposes_a_plan_only_with_two_signals(h, monkeypatch):
    from axoltek.swarm import responder
    calls = []
    monkeypatch.setattr(responder, "_draft_package",
                        lambda eng, **k: {"ok": True, "response_id": "RSP-0000abcd", "card_id": "C-1", "signals": 2,
                                          "state": "waiting_two_people", "refuse_key": None})
    monkeypatch.setattr(le, "propose_plan", lambda eng, **k: calls.append(k) or {"ok": True, "plan_id": "LP-1"})
    trig = {"kind": "alert", "detection_class": "token_replay", "targets": {"user": fl.USER},
            "signals": [{"source": "siem", "evidence_id": "EV-1"}, {"source": "ueba", "evidence_id": "EV-2"}]}
    out = responder.draft(h.eng, trigger=trig, run_id="r1", now=NOW)
    assert out["live_plan"] == {"ok": True, "plan_id": "LP-1"}
    assert calls[0]["detection_class"] == "token_replay" and calls[0]["source_event_ids"] == ["EV-1", "EV-2"]
    monkeypatch.setattr(responder, "_draft_package",
                        lambda eng, **k: {"ok": True, "response_id": "RSP-0000abcd", "signals": 1, "state": "draft"})
    assert "live_plan" not in responder.draft(h.eng, trigger=trig, run_id="r1", now=NOW)
    monkeypatch.setattr(responder, "_draft_package",
                        lambda eng, **k: {"ok": True, "response_id": "RSP-0000abcd", "signals": 2, "state": "draft"})
    assert "live_plan" not in responder.draft(h.eng, trigger=dict(trig, detection_class="other"), run_id="r",
                                              now=NOW)
    assert len(calls) == 1


def test_apply_connector_mock_refused_outside_temp(tmp_path, monkeypatch):
    from axoltek.swarm import __main__ as m
    assert m._simulation_allowed(tmp_path / "e", tmp_path / "o") is True
    outside = Path(tmp_path.anchor) / "axoltek-not-a-temp-engagement"
    assert m._simulation_allowed(outside, tmp_path / "o") is False
    eng = tmp_path / "e"
    eng.mkdir()
    args = SimpleNamespace(engagement=str(eng), exec_outbox=None, connector_mock=str(outside / "x"),
                           speed=None, no_network=False, attended=True)
    assert m._apply(args, {"key": "k"}) == 2
    assert le.TRANSPORT_FACTORY is None


def test_install_connector_mock_records_calls(tmp_path, monkeypatch):
    from axoltek.swarm import __main__ as m
    monkeypatch.setattr(le, "TRANSPORT_FACTORY", None)
    monkeypatch.setattr(le, "RUNNER_FACTORY", None)
    m._install_connector_mock(tmp_path / "calls")
    tr = le.TRANSPORT_FACTORY(tmp_path)
    tr.request("GET", "https://fw.example.com/api/firewall/alias_util/list/axoltek_block", headers={}, body=None,
               timeout=1)
    rows = (tmp_path / "calls" / "connector-calls.jsonl").read_text(encoding="utf-8").splitlines()
    assert json.loads(rows[0])["kind"] == "http"
