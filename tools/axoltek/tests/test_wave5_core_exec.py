# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 5 lane A: running approved catalogue steps on this computer (contract 3.2-3.4, 2.1, 2.6).

Every step goes to :class:`FakeExecBackend` (records argv, runs nothing). The key ceremony is performed in a temp
folder with a throwaway key. Addresses are loopback or RFC 5737; names are examples."""

import json
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))

from test_wave1_core_conductor import KEV, FakeProbe, make_eng, records  # noqa: E402

from axoltek.remediation import executor  # noqa: E402
from axoltek.remediation.catalogue import argv_sha256, load_catalogue, render_entry  # noqa: E402
from axoltek.swarm import exec_results, head_anchor, hitl_queue  # noqa: E402
from axoltek.swarm.executors import Executors  # noqa: E402
from axoltek.swarm.explain import MESSAGE_KEYS  # noqa: E402
from axoltek.swarm.fixtures_respond import (DEMO_OWNER, DEMO_SECOND, FIXTURE_CATALOGUE, FakeExecBackend,  # noqa: E402
                                            make_demo_ceremony)
from axoltek.swarm.fixtures_approvals import make_demo_policy  # noqa: E402
from axoltek.swarm.orchestrator import Conductor, RunConfig  # noqa: E402
from axoltek.trust import tickets as tk  # noqa: E402
from axoltek.intel.cisa_kev import CisaKevCatalog  # noqa: E402

LOCAL = "127.0.0.1"
FILES = "192.0.2.20"


# ----------------------------------------------------------------------------------------- helpers ---
@pytest.fixture
def env(tmp_path):
    e = make_eng(tmp_path)
    cer = make_demo_ceremony(tmp_path / "trust")
    assert cer["ok"]
    # owner decision 1: Tier-2 catalogue fixes run only under a signed policy listing them (throwaway key)
    pol = make_demo_policy(e, classes={"CATALOGUE-T2-COMMAND": {"mode": "ask", "limit": 20}},
                           ceremony_root=tmp_path / "trust")
    assert pol["ok"], pol
    return {"e": e, "root": tmp_path / "trust", "cat": cer["catalogue_path"], "tmp": tmp_path}


def propose(env, entry, asset=LOCAL, **kw):
    r = executor.propose_catalogue(env["e"], entry, asset=asset, run_id="r1", ceremony_root=env["root"],
                                   catalogue_path=env["cat"], local_addresses=[LOCAL], **kw)
    assert r["ok"], r
    return r


def approve(env, card_id, signer, approver=DEMO_OWNER):
    return hitl_queue.decide(env["e"], card_id, "APPROVE", approver=approver, signer=signer)


def apply(env, signer, backend, *, attended=True, present=True, window=None, local=(LOCAL,)):
    ex = Executors(probe_fn=FakeProbe(), exec_backend=backend, ceremony_root=env["root"],
                   catalogue_path=env["cat"], local_addresses=list(local), maintenance_window_open=window)
    c = Conductor(env["e"], RunConfig(attended=attended, apply_only=True), executors=ex,
                  kev_catalog=CisaKevCatalog.from_dict(KEV), cache_dir=env["tmp"] / "cache",
                  ownership_check=lambda ip: True, presence_fn=lambda: present,
                  ticket_key=tk.parse_stdin_key(signer.stdin_line()))
    return c.run()


def results(e):
    recs, ok = exec_results.results(e)
    assert ok
    return recs


def keys(e):
    return [(r.get("msg") or {}).get("key") for r in records(e) if r.get("msg")]


def state_of(e, card_id, signer):
    for c in hitl_queue.list_items(e, signer_key_id=signer.key_id, include_done=True)["cards"]:
        if c["card_id"] == card_id:
            return c["state"]
    raise AssertionError(card_id)


def _prepared(entry="example-hardening-enforce", params=None):
    cat = load_catalogue(FIXTURE_CATALOGUE)
    r = render_entry(cat, entry, dict(params or {}))
    return {"entry_id": r.entry_id, "tier": r.tier, "argv": list(r.command), "stdin": None,
            "precheck": list(r.precheck), "postcheck": list(r.postcheck),
            "rollback": list(r.rollback) if r.rollback else None, "argv_sha256": r.argv_sha256,
            "catalogue_sha256": r.catalogue_sha256}


ITEM = {"id": "Q-000001-0a0b0c0d", "run_id": "r1", "card_id": "C-0a0b0c0d", "action_id": "CATALOGUE-T2-COMMAND",
        "asset": LOCAL, "tier": 2, "ticket_ids": ["T-1"]}


# ------------------------------------------------------------------------------------- run_prepared ---
@pytest.mark.parametrize("rc,outcome,steps", [
    ({}, "succeeded", ["precheck", "command", "postcheck"]),
    ({"precheck": 1}, "precheck_failed", ["precheck"]),
    ({"command": 2}, "failed_rolled_back", ["precheck", "command", "rollback"]),
    ({"postcheck": 1}, "failed_rolled_back", ["precheck", "command", "postcheck", "rollback"]),
    ({"postcheck": 1, "rollback": 1}, "failed_manual_rollback", ["precheck", "command", "postcheck", "rollback"]),
    ({"command": "timeout"}, "failed_rolled_back", ["precheck", "command", "rollback"]),
    ({"rollback": "timeout", "command": 5}, "failed_manual_rollback", ["precheck", "command", "rollback"]),
])
def test_run_prepared_outcomes(tmp_path, rc, outcome, steps):
    e = make_eng(tmp_path)
    fb = FakeExecBackend(rc=rc)
    rec = executor.run_prepared(e, _prepared(), item=ITEM, human_action='APPROVED_BY:["Alex Example"]',
                                backend=fb, stop_check=lambda: False)
    assert rec["outcome"] == outcome
    assert [s["step"] for s in rec["steps"]] == steps
    assert [c["step"] for c in fb.calls] == steps
    # the command that ran is exactly the catalogue's argv: never altered
    cmd = [c for c in fb.calls if c["step"] == "command"]
    assert ("command" not in steps) or cmd[0]["argv"] == ["example-tool", "setting", "enable", "--name", "safer-option"]
    assert all(c["timeout_s"] == executor.STEP_TIMEOUT_S for c in fb.calls)
    assert rec["rollback_sha256"] == argv_sha256(["example-tool", "setting", "disable", "--name", "safer-option"])
    if rc.get("command") == "timeout":
        assert rec["steps"][1]["timed_out"] is True
    assert results(e)[-1]["result_id"] == rec["result_id"]


def test_missing_postcheck_is_never_a_success(tmp_path):
    e = make_eng(tmp_path)
    p = dict(_prepared(), postcheck=[])
    rec = executor.run_prepared(e, p, item=ITEM, human_action="X", backend=FakeExecBackend(),
                                stop_check=lambda: False)
    assert rec["outcome"] == "failed_rolled_back"


def test_no_rollback_means_manual_rollback(tmp_path):
    e = make_eng(tmp_path)
    p = dict(_prepared(), rollback=None)
    rec = executor.run_prepared(e, p, item=ITEM, human_action="X", backend=FakeExecBackend(rc={"command": 1}),
                                stop_check=lambda: False)
    assert rec["outcome"] == "failed_manual_rollback" and rec["rollback_sha256"] is None


@pytest.mark.parametrize("stop_after", [0, 1, 2])
def test_stop_is_honoured_between_steps(tmp_path, stop_after):
    e = make_eng(tmp_path)
    fb = FakeExecBackend()
    rec = executor.run_prepared(e, _prepared(), item=ITEM, human_action="X", backend=fb,
                                stop_check=lambda: len(fb.calls) >= stop_after)
    assert rec["outcome"] == "stopped" and len(fb.calls) == stop_after


def test_a_broken_stop_check_stops(tmp_path):
    def boom():
        raise RuntimeError("x")
    fb = FakeExecBackend()
    rec = executor.run_prepared(make_eng(tmp_path), _prepared(), item=ITEM, human_action="X", backend=fb,
                                stop_check=boom)
    assert rec["outcome"] == "stopped" and fb.calls == []


def test_backend_exception_is_a_failed_step_and_secrets_are_redacted(tmp_path):
    e = make_eng(tmp_path)

    def backend(argv, stdin, t):
        if argv[2] == "enable":
            raise OSError("no such program")
        return 0, "password=hunter2-synthetic Bearer abcdefghijkl", ""
    rec = executor.run_prepared(e, _prepared(), item=ITEM, human_action="X", backend=backend,
                                stop_check=lambda: False)
    assert rec["outcome"] == "failed_rolled_back" and rec["steps"][1]["rc"] == -1
    ev = list((e).rglob(f"{rec['result_id']}-precheck.txt"))
    assert ev
    body = ev[0].read_text(encoding="utf-8")
    assert "hunter2" not in body and "abcdefghijkl" not in body and "[REDACTED]" in body


def test_run_prepared_needs_a_backend(tmp_path):
    with pytest.raises(ValueError):
        executor.run_prepared(make_eng(tmp_path), _prepared(), item=ITEM, human_action="X", backend=None,
                              stop_check=lambda: False)


def test_real_backend_is_refused_under_tests():
    with pytest.raises(Exception):
        executor.subprocess_backend(["example-tool", "setting", "show"], None, 1.0)


@pytest.mark.parametrize("ip,local,expect", [
    ("127.0.0.1", [], True), ("::1", [], True), ("127.0.0.5", [], True),
    ("192.0.2.20", ["192.0.2.20"], True), ("192.0.2.20", ["192.0.2.21"], False),
    ("192.0.2.20", [], False), ("files01.example.org", ["192.0.2.20"], False), ("", [], False),
    (None, [], False), ("127.0.0.1; rm -rf", [], False), ("10.0.0.1", ["not-an-ip"], False),
])
def test_is_local_target(ip, local, expect):
    assert executor.is_local_target(ip, local) is expect


# ------------------------------------------------------------------------------------------ classify ---
@pytest.mark.parametrize("aid,tier,active,local,path,execut,key", [
    ("CATALOGUE-T2-COMMAND", 2, False, True, "recommendation", False, "swarm.refuse.ceremony_pending"),
    ("CATALOGUE-T2-COMMAND", 2, True, False, "recommendation", False, "swarm.refuse.remote_target"),
    # owner decision 1: no signed policy -> recommendation only (review fix; was "person")
    ("CATALOGUE-T2-COMMAND", 2, True, True, "recommendation", False, "swarm.refuse.no_signed_policy"),
    ("CATALOGUE-T3-COMMAND", 3, True, True, "two_people", True, None),
    # without a passed update-ring gate a patch step stays a recommendation (patch_gate=None here)
    ("AUTO-PATCH", 2, True, True, "recommendation", False, "swarm.refuse.patch_not_eligible"),
    ("AUTO-PATCH", 2, False, True, "recommendation", False, "swarm.refuse.ceremony_pending"),
    ("CATALOGUE-ROLLBACK", 3, True, True, "two_people", True, None),
    ("CONTAINMENT", 3, False, False, "two_people", True, None),
    ("DECOY-DEPLOY", 3, False, False, "two_people", True, None),
])
def test_classify_matrix(aid, tier, active, local, path, execut, key):
    from axoltek.trust.t2policy import EXECUTABLE_CLASSES
    c = hitl_queue.classify(aid, tier, None, LOCAL, ceremony_active=active, local_target=local)
    assert (c["approval_path"], c["executable"], c["not_executable_key"]) == (path, execut, key)
    assert aid not in EXECUTABLE_CLASSES          # never on the signed-policy automatic path


def test_catalogue_cards_are_never_batched(env):
    a = propose(env, "example-hardening-audit")
    b = propose(env, "example-window-change")
    assert a["card_id"] != b["card_id"]


def test_without_ceremony_the_card_is_a_recommendation_that_shows_the_exact_command(tmp_path):
    e = make_eng(tmp_path)
    r = executor.propose_catalogue(e, "example-hardening-enforce", asset=LOCAL, run_id="r1",
                                   ceremony_root=tmp_path / "none", catalogue_path=FIXTURE_CATALOGUE,
                                   local_addresses=[LOCAL])
    assert r["ok"] and r["executable"] is False and r["approval_path"] == "recommendation"
    card = next(c for c in hitl_queue.list_items(e, signer_key_id=None)["cards"] if c["card_id"] == r["card_id"])
    d = card["detail"]
    assert d["kind"] == "catalogue" and d["argv"] == ["example-tool", "setting", "enable", "--name", "safer-option"]
    assert d["rollback"] == ["example-tool", "setting", "disable", "--name", "safer-option"]


@pytest.mark.parametrize("entry,params,err", [
    ("no-such-entry", None, "not_found"),
    ("example-package-upgrade", {"previous_version": "1.2; calc"}, "not_found"),
])
def test_propose_refuses_unknown_entries_and_bad_parameters(env, entry, params, err):
    r = executor.propose_catalogue(env["e"], entry, asset=LOCAL, run_id="r1", params=params,
                                   ceremony_root=env["root"], catalogue_path=env["cat"], local_addresses=[LOCAL])
    assert r == {"ok": False, "error": err}


def test_a_package_step_without_its_undo_version_is_refused_at_run_time(env):
    s = tk.SessionSigner.generate()
    r = propose(env, "example-package-upgrade")              # no previous_version: no undo step
    approve(env, r["card_id"], s)
    fb = FakeExecBackend()
    apply(env, s, fb)
    assert fb.calls == [] and results(env["e"])[-1]["refuse_key"] == "swarm.refuse.rollback_missing"


def test_a_package_step_with_its_undo_version_runs(env):
    s = tk.SessionSigner.generate()
    r = propose(env, "example-package-upgrade", params={"previous_version": "1.2.3"})
    approve(env, r["card_id"], s)
    fb = FakeExecBackend(rc={"postcheck": 1})
    apply(env, s, fb)
    assert [c["argv"] for c in fb.calls if c["step"] == "rollback"] ==         [["example-tool", "package", "install", "example-app", "--version", "1.2.3"]]
    assert results(env["e"])[-1]["outcome"] == "failed_rolled_back"


def test_propose_refuses_a_non_catalogue_action(env):
    r = executor.propose_catalogue(env["e"], "example-hardening-audit", asset=LOCAL, run_id="r1",
                                   action_id="CONTAINMENT", ceremony_root=env["root"], catalogue_path=env["cat"])
    assert r == {"ok": False, "error": "bad_value"}


# --------------------------------------------------------------------------------------- end to end ---
def test_approved_steps_run_once_through_the_fake_backend(env):
    s = tk.SessionSigner.generate()
    a = propose(env, "example-hardening-audit")
    b = propose(env, "example-hardening-enforce")
    assert approve(env, a["card_id"], s)["ok"] and approve(env, b["card_id"], s)["ok"]
    fb = FakeExecBackend()
    assert apply(env, s, fb) == 0
    recs = results(env["e"])
    assert [(r["entry_id"], r["outcome"]) for r in recs] == [("example-hardening-audit", "succeeded"),
                                                            ("example-hardening-enforce", "succeeded")]
    assert all(r["ceremony_key"].startswith("sha256:") and r["ticket_ids"] for r in recs)
    assert state_of(env["e"], b["card_id"], s) == "done"
    ks = keys(env["e"])
    assert ks.count("swarm.exec.outcome.succeeded") == 2
    assert all(k in MESSAGE_KEYS for k in ks)
    n = len(fb.calls)
    assert apply(env, s, fb) == 0 and len(fb.calls) == n                # the same ticket never runs twice
    assert head_anchor.check_all(env["e"])["all_intact"]


def test_nothing_runs_unless_attended_apply(env):
    s = tk.SessionSigner.generate()
    a = propose(env, "example-hardening-audit")
    approve(env, a["card_id"], s)
    fb = FakeExecBackend()
    apply(env, s, fb, attended=False)
    assert fb.calls == [] and "swarm.exec.wait_apply" in keys(env["e"])
    apply(env, s, fb, present=False)
    assert fb.calls == [] and state_of(env["e"], a["card_id"], s) == "approved"


def test_enforce_without_audit_is_refused(env):
    s = tk.SessionSigner.generate()
    b = propose(env, "example-hardening-enforce")
    approve(env, b["card_id"], s)
    fb = FakeExecBackend()
    apply(env, s, fb)
    assert fb.calls == []
    assert results(env["e"])[-1]["refuse_key"] == "swarm.refuse.audit_stage"
    assert state_of(env["e"], b["card_id"], s) == "refused"


@pytest.mark.parametrize("window,ran", [(None, False), (lambda: False, False), (lambda: True, True)])
def test_maintenance_window(env, window, ran):
    s = tk.SessionSigner.generate()
    w = propose(env, "example-window-change")
    approve(env, w["card_id"], s)
    fb = FakeExecBackend()
    apply(env, s, fb, window=window)
    assert bool(fb.calls) is ran
    if not ran:
        assert results(env["e"])[-1]["refuse_key"] == "swarm.refuse.maintenance_window"


def test_a_remote_device_is_only_ever_a_recommendation(env):
    s = tk.SessionSigner.generate()
    r = propose(env, "example-hardening-audit", asset=FILES)
    assert r["executable"] is False and r["approval_path"] == "recommendation"
    approve(env, r["card_id"], s)
    fb = FakeExecBackend()
    apply(env, s, fb, local=(LOCAL, FILES))         # even if the run thinks the address is its own
    assert fb.calls == []


@pytest.mark.parametrize("state,key", [("catalogue_changed", "swarm.refuse.ceremony_changed"),
                                        ("revoked", "swarm.refuse.ceremony_revoked")])
def test_ceremony_change_after_approval_runs_nothing(env, state, key):
    e = env["e"]
    s = tk.SessionSigner.generate()
    a = propose(env, "example-hardening-audit")
    approve(env, a["card_id"], s)
    from axoltek.trust import ceremony
    if state == "revoked":
        ceremony.revoke(env["root"], by=DEMO_OWNER, confirm=True)
    else:
        p = Path(env["cat"])
        d = json.loads(p.read_text(encoding="utf-8"))
        d["description"] += " changed"
        p.write_text(json.dumps(d), encoding="utf-8")
    fb = FakeExecBackend()
    apply(env, s, fb)
    assert fb.calls == []
    assert results(e)[-1]["refuse_key"] == key


def test_a_changed_queue_head_halts_execution(env):
    s = tk.SessionSigner.generate()
    a = propose(env, "example-hardening-audit")
    approve(env, a["card_id"], s)
    q = hitl_queue.queue_path(env["e"])
    lines = q.read_bytes().splitlines(keepends=True)
    q.write_bytes(b"".join(lines[:-1]))                  # truncate: the chain itself still verifies
    fb = FakeExecBackend()
    apply(env, s, fb)
    assert fb.calls == []


def test_tampered_item_argv_is_refused(env):
    s = tk.SessionSigner.generate()
    a = propose(env, "example-hardening-audit")
    approve(env, a["card_id"], s)
    q = hitl_queue.queue_path(env["e"])
    q.write_text(q.read_text(encoding="utf-8").replace('"audit"', '"format-disk"'), encoding="utf-8")
    fb = FakeExecBackend()
    apply(env, s, fb)
    assert all("format-disk" not in c["argv"] for c in fb.calls) and fb.calls == []


def test_tier3_needs_two_different_people(env):
    from axoltek.swarm import cosign
    from axoltek.swarm.fixtures_approvals import OutboxSender, confirm_cosign_from_outbox, make_demo_alerting
    s = tk.SessionSigner.generate()
    r = propose(env, "example-high-impact-change")
    assert r["approval_path"] == "two_people"
    assert approve(env, r["card_id"], s)["state"] == "waiting_second"
    fb = FakeExecBackend()
    apply(env, s, fb)
    assert fb.calls == []
    make_demo_alerting(env["e"])
    box = OutboxSender(env["tmp"] / "outbox.jsonl")
    assert cosign.request_cosign(env["e"], r["card_id"], approver_id="a2", send=box)["ok"]
    confirm_cosign_from_outbox(env["e"], box, DEMO_SECOND)
    assert hitl_queue.finalize_cosigned(env["e"], signer=s)["finalized"] == [r["card_id"]]
    apply(env, s, fb)
    # pre-check, command, post-check, then the Verifier's re-check with the same post-check argv
    assert [c["step"] for c in fb.calls] == ["precheck", "command", "postcheck", "postcheck"]
    rec = results(env["e"])[-1]
    assert rec["outcome"] == "succeeded" and rec["tier"] == 3 and rec["verified"] == "VERIFIED_FIXED"


def test_tier3_approval_mapping_needs_the_second_person():
    item = {"id": "Q-1", "tier": 3, "args": {"entry_id": "x", "argv": ["a"], "argv_sha256": "1" * 64}}
    one = [{"kind": "decision", "decision": "APPROVE", "ticket_id": "T-1", "approvers": [{"name": DEMO_OWNER}]}]
    rec = executor.approval_from_ticket(item, one, None)
    assert rec["approvedBy"] == DEMO_OWNER and rec["cisoApprovedBy"] is None and rec["changeTicket"] == "T-1"
    two = [{"kind": "decision", "decision": "APPROVE", "ticket_id": "T-2",
            "approvers": [{"name": DEMO_OWNER}, {"name": DEMO_SECOND}]}]
    assert executor.approval_from_ticket(item, two, None)["cisoApprovedBy"] == DEMO_SECOND
    assert executor.approval_from_ticket(item, [], None)["status"] == "PENDING"


def test_rollback_is_a_new_card_and_runs_the_approved_undo_step(env):
    s = tk.SessionSigner.generate()
    a = propose(env, "example-hardening-audit")
    b = propose(env, "example-hardening-enforce")
    approve(env, a["card_id"], s)
    approve(env, b["card_id"], s)
    fb = FakeExecBackend()
    apply(env, s, fb)
    rid = results(env["e"])[-1]["result_id"]
    assert executor.propose_rollback(env["e"], rid, by="admin")["error"] == "not_real_name"
    assert executor.propose_rollback(env["e"], "X-none", by=DEMO_OWNER)["error"] == "not_found"
    audit_rid = results(env["e"])[0]["result_id"]
    assert executor.propose_rollback(env["e"], audit_rid, by=DEMO_OWNER)["error"] == "no_rollback"
    rb = executor.propose_rollback(env["e"], rid, by=DEMO_OWNER, ceremony_root=env["root"],
                                   catalogue_path=env["cat"], local_addresses=[LOCAL])
    assert rb["ok"] and rb["executable"] is True, rb
    approve(env, rb["card_id"], s)
    fb.calls.clear()
    apply(env, s, fb)
    assert [c["argv"] for c in fb.calls if c["step"] == "rollback"] == \
        [["example-tool", "setting", "disable", "--name", "safer-option"]]
    last = results(env["e"])[-1]
    assert last["rollback_of"] == rid and last["outcome"] == "succeeded"
    assert executor.propose_rollback(env["e"], rid, by=DEMO_OWNER)["error"] == "already_rolled_back"


# ------------------------------------------------------------------------------------ exec chain ---
def _seed(e, n=3):
    fb = FakeExecBackend()
    for _ in range(n):
        executor.run_prepared(e, _prepared(), item=ITEM, human_action="X", backend=fb, stop_check=lambda: False)


@pytest.mark.parametrize("how", ["edit", "truncate", "delete", "garbage"])
def test_exec_chain_tamper_is_detected(tmp_path, how):
    e = make_eng(tmp_path)
    _seed(e)
    assert head_anchor.check(e, "exec-results.jsonl")["state"] == "intact"
    p = exec_results.path(e)
    lines = p.read_bytes().splitlines(keepends=True)
    if how == "edit":
        p.write_bytes(lines[0].replace(b"succeeded", b"stopped") + b"".join(lines[1:]))
    elif how == "truncate":
        p.write_bytes(b"".join(lines[:-1]))
    elif how == "delete":
        p.unlink()
    else:
        p.write_bytes(b"".join(lines) + b"{not json\n")
    ok = exec_results.results(e)[1]
    st = head_anchor.check(e, "exec-results.jsonl")["state"]
    assert (not ok) or st == "changed"
    assert head_anchor.check_all(e)["all_intact"] is False
    if not ok:
        with pytest.raises(Exception):
            exec_results.append_result(e, {"result_id": exec_results.new_result_id(), "outcome": "refused"})


def test_verify_entries_attach_to_results(tmp_path):
    e = make_eng(tmp_path)
    _seed(e, 1)
    rid = results(e)[0]["result_id"]
    exec_results.append_verify(e, rid, "VERIFIED_FIXED", at="2099-01-01T00:00:00Z")
    assert exec_results.find(e, rid)["verified"] == "VERIFIED_FIXED"


def test_head_anchor_restart_and_tamper(tmp_path):
    e = make_eng(tmp_path)
    assert head_anchor.check(e, "exec-results.jsonl")["state"] == "none"
    _seed(e, 2)
    # a fresh process sees the same answer (state lives in the audit anchor file)
    assert head_anchor.check_all(e)["all_intact"]
    exec_results.path(e).write_bytes(b"")
    assert head_anchor.check(e, "exec-results.jsonl")["state"] == "changed"
