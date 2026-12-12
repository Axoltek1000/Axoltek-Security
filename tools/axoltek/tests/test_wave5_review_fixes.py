# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Regression tests for the Wave 5 review findings (numbers refer to the review list: #1 ceremony pin, #2 replay,
#3 key takeover, #4/#13/#30 device-less signals, #5 off-scope drafts, #7 append over a cut-off log, #8 run-wide gates
for fixes on this computer, #9/#33 the test-only recording backend, #10 terminal outcomes, #12/#14 decoy locks and
declined cards, #16 Pause is not STOP, #18 seeding helpers use the sandbox home, #19 exact command quoting, #28/#29
classify policy matrix, #35 the safety-box record pin, and the "accept the logs as they are now" endpoint).

Temp folders and the isolated home only; throwaway keys; synthetic data (RFC 5737 addresses, example names). Every
step that would run goes to a recording fake; nothing on this computer is changed."""

import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parents[1]
REPO = TOOLS.parent
sys.path.insert(0, str(TESTS))

from test_wave1_core_conductor import make_eng  # noqa: E402

from axoltek.swarm import decoy_keeper, exec_results, execution, head_anchor, hitl_queue, os_sandbox, responder  # noqa: E402
from axoltek.swarm.fixtures_respond import (DEMO_OWNER, FIXTURE_CATALOGUE, FakeCanaryLauncher,  # noqa: E402
                                            FakeSandboxBackends)
from axoltek.trust import ceremony  # noqa: E402

PW = "synthetic-pass-" + "y" * 8
NOW = datetime(2099, 1, 10, 12, 0, 0, tzinfo=timezone.utc)
FILES = "192.0.2.20"
OFF_SCOPE = "198.51.100.77"


# ------------------------------------------------------------------------------------------ helpers ---
@pytest.fixture
def cat(tmp_path):
    p = tmp_path / "catalogue" / "remediation-commands.json"
    p.parent.mkdir()
    shutil.copyfile(FIXTURE_CATALOGUE, p)
    return p


def _perform(root, cat, **over):
    sha = ceremony.review_list(catalogue_path=cat)["catalogue_sha256"]
    kw = dict(owner_name=DEMO_OWNER, passphrase=PW, passphrase_again=PW, reviewed_sha256=sha, confirm=True,
              catalogue_path=cat)
    kw.update(over)
    return ceremony.perform(root, **kw)


# ------------------------------------------------------------------------ #1 / #32 ceremony pin ---
def test_1_a_self_made_ceremony_folder_reads_damaged_never_active(tmp_path, cat):
    root = tmp_path / "trust"
    assert _perform(root, cat)["ok"]
    assert ceremony.status(root, catalogue_path=cat)["state"] == "active"
    # Someone makes a fresh key + record + signature elsewhere (no passphrase of the owner) and copies it in.
    other = tmp_path / "other"
    assert _perform(other, cat, passphrase="another-" + PW, passphrase_again="another-" + PW)["ok"]
    for f in other.iterdir():
        if f.is_file():
            shutil.copyfile(f, root / f.name)
    assert ceremony.status(root, catalogue_path=cat)["state"] == "damaged"
    loaded, why = ceremony.load_for_execution(root, catalogue_path=cat)
    assert loaded is None and why == "swarm.refuse.ceremony_damaged"


# --------------------------------------------------------------- #3 / #11 takeover and recovery ---
def test_3_a_new_key_after_revoke_needs_the_earlier_passphrase_or_a_recorded_start_over(tmp_path, cat):
    root = tmp_path / "trust"
    assert _perform(root, cat)["ok"]
    assert ceremony.revoke(root, by="Sam Example", confirm=True)["ok"]
    assert _perform(root, cat, owner_name="Sam Example")["error"] == "previous_key_required"
    r = _perform(root, cat, owner_name="Sam Example", start_over=True)
    assert r["ok"] and r.get("started_over") is True
    st = ceremony.status(root, catalogue_path=cat)
    assert st["state"] == "active" and st["started_over"] is True
    assert "started_over" in [h["event"] for h in st["history"]]


def test_11_a_damaged_folder_can_be_recovered_from_the_app(tmp_path, cat):
    root = tmp_path / "trust"
    assert _perform(root, cat)["ok"]
    (root / ceremony.CEREMONY_NAME).unlink()          # an interrupted write: key and signature left behind
    assert ceremony.status(root, catalogue_path=cat)["state"] == "damaged"
    assert _perform(root, cat, previous_passphrase=PW)["ok"]
    assert ceremony.status(root, catalogue_path=cat)["state"] == "active"


# ------------------------------------------------------------------------- #2 / #7 head anchors ---
def _seed_results(e, n=3):
    from test_wave5_core_exec import ITEM, _prepared
    from axoltek.remediation import executor
    from axoltek.swarm.fixtures_respond import FakeExecBackend
    fb = FakeExecBackend()
    for i in range(n):
        item = dict(ITEM, id=f"Q-00000{i}-0a0b0c0d", ticket_ids=[f"T-{i}"])
        executor.run_prepared(e, _prepared(), item=item, human_action="X", backend=fb, stop_check=lambda: False)


def test_2_a_deleted_anchor_reads_changed_not_none(tmp_path):
    from axoltek.agent.audit_anchor import anchor_path
    e = make_eng(tmp_path)
    _seed_results(e)
    assert head_anchor.check(e, "exec-results.jsonl")["state"] == "intact"
    anchor_path(e).unlink()
    assert head_anchor.check(e, "exec-results.jsonl")["state"] == "changed"
    assert head_anchor.check_all(e)["all_intact"] is False


def test_2_the_execution_log_itself_blocks_a_replayed_ticket(tmp_path):
    e = make_eng(tmp_path)
    _seed_results(e, 1)
    c = SimpleNamespace(eng=e)
    item = {"id": "Q-000000-0a0b0c0d"}
    assert execution._already_ran(c, item, []) == "swarm.ticket.used"
    assert execution._already_ran(c, {"id": "Q-999999-0a0b0c0d"}, [{"ticket_id": "T-0"}]) == "swarm.ticket.used"
    assert execution._already_ran(c, {"id": "Q-999999-0a0b0c0d"}, [{"ticket_id": "T-9"}]) is None


def test_7_an_append_never_re_anchors_over_a_cut_off_log(tmp_path):
    e = make_eng(tmp_path)
    _seed_results(e)
    p = exec_results.path(e)
    lines = p.read_bytes().splitlines(keepends=True)
    p.write_bytes(b"".join(lines[:-1]))               # cut off the newest line: the chain itself still verifies
    assert exec_results.results(e)[1] is True
    with pytest.raises(Exception):
        exec_results.append_result(e, {"result_id": exec_results.new_result_id(), "outcome": "refused"})
    assert head_anchor.check(e, "exec-results.jsonl")["state"] == "changed"


def test_adopt_needs_confirm_and_a_real_name_then_reads_intact(tmp_path):
    from axoltek.agent.audit_anchor import anchor_path
    e = make_eng(tmp_path)
    _seed_results(e)
    anchor_path(e).unlink()
    assert head_anchor.adopt(e, by=DEMO_OWNER, confirm=False)["error"] == "confirm_required"
    assert head_anchor.adopt(e, by="system", confirm=True)["error"] == "not_real_name"
    r = head_anchor.adopt(e, by=DEMO_OWNER, confirm=True)
    assert r["ok"] and r["chains"]["exec-results.jsonl"] == "adopted"
    assert head_anchor.check(e, "exec-results.jsonl")["state"] == "intact"


# ----------------------------------------------------------- #8 run-wide gates on this computer ---
class _Gate:
    def __init__(self, issue=None):
        self.issue = issue

    def run_issue(self):
        return self.issue


class _Policy:
    def __init__(self, mode):
        self._mode = mode

    def mode(self, cls):
        return self._mode


def _c(*, no_network=False, issue=None, quarantined=False, policy=_Policy("ask")):
    w = SimpleNamespace(no_network=no_network, scope_gate=_Gate(issue), _is_quarantined=lambda a: quarantined)
    return SimpleNamespace(warden=w, ctx=SimpleNamespace(no_network=False), policy=policy, eng=None)


ITEM_T2 = {"id": "Q-000001-0a0b0c0d", "action_id": "CATALOGUE-ROLLBACK", "asset": "127.0.0.1", "tier": 2}


@pytest.mark.parametrize("kw,expect", [
    ({"no_network": True}, "wait:no_network"),
    ({"issue": "outside_window"}, "wait:outside_window"),
    ({"quarantined": True}, "swarm.refuse.quarantined"),
    ({"policy": None}, "swarm.refuse.no_signed_policy"),
    ({"policy": _Policy("off")}, "swarm.refuse.no_signed_policy"),
    ({}, None),
])
def test_8_fixes_on_this_computer_pass_the_run_wide_gates(kw, expect):
    assert execution._exec_gate(_c(**kw), dict(ITEM_T2), {}) == expect


def test_8_a_blackout_or_ended_retention_refuses():
    r = execution._exec_gate(_c(issue="blackout"), dict(ITEM_T2), {})
    assert r and r.startswith("swarm.refuse.")


# ------------------------------------------------------------------ #9 / #33 test-only backend ---
def test_9_the_recording_backend_is_refused_outside_the_temp_folder(tmp_path):
    from axoltek.swarm import __main__ as cli
    assert cli._simulation_allowed(tmp_path / "eng", tmp_path / "outbox.jsonl") is True
    assert cli._simulation_allowed(REPO, tmp_path / "outbox.jsonl") is False
    assert cli._simulation_allowed(tmp_path / "eng", REPO / "outbox.jsonl") is False


# -------------------------------------------------------------- #10 terminal outcomes when off ---


@pytest.mark.parametrize("tier,expect", [(2, "refused"), (3, "approved_later")])
def test_10_a_recommendation_decided_as_a_record_never_stays_approved(monkeypatch, tier, expect):
    seen = []
    monkeypatch.setattr(execution, "_refuse", lambda c, item, tid, key, *a, **k: seen.append(("refused", key)))
    monkeypatch.setattr(execution, "_approved_later", lambda c, item, t, names, h, now, out, key:
                        seen.append(("approved_later", key)))
    monkeypatch.setattr(execution, "_execute", lambda *a, **k: seen.append(("execute", None)))
    item = {"id": "Q-1", "action_id": "CATALOGUE-T2-COMMAND", "tier": tier, "executable": False,
            "not_executable_key": "swarm.refuse.no_signed_policy"}
    names = [DEMO_OWNER, "Sam Example"]
    execution.handle(SimpleNamespace(), item, {"ticket_id": "T-1"}, names, "X", NOW, {}, {"tickets": {}})
    assert seen == [(expect, "swarm.refuse.no_signed_policy")]


# ----------------------------------------------------------------- #28 / #29 classify matrix ---
@pytest.mark.parametrize("aid,policy,path,execut", [
    ("CATALOGUE-T2-COMMAND", None, "recommendation", False),
    ("AUTO-PATCH", _Policy("ask"), "recommendation", False),
])
def test_28_29_tier2_needs_a_signed_policy_and_auto_patch_stays_a_recommendation(aid, policy, path, execut):
    r = hitl_queue.classify(aid, 2, policy, "127.0.0.1", ceremony_active=True, local_target=True)
    assert r["approval_path"] == path and r["executable"] is execut


def test_28_tier2_under_a_signed_ask_policy_is_one_person():
    r = hitl_queue.classify("CATALOGUE-T2-COMMAND", 2, _Policy("ask"), "127.0.0.1", ceremony_active=True,
                            local_target=True)
    assert r["approval_path"] == "policy_ask" and r["executable"] is True


# -------------------------------------------------------- #4 / #13 / #30 and #5 containment ---
def test_30_one_alert_plus_a_device_less_signal_makes_no_card(tmp_path):
    e = make_eng(tmp_path)
    t = {"kind": "alert", "at": (NOW - timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%SZ"), "assets": [FILES],
         "signals": [{"source": "alert", "evidence_id": None}],
         "context": [{"source": "tempo", "evidence_id": None}, {"source": "llm_spend", "evidence_id": None}]}
    r = responder.draft(e, trigger=t, run_id="r1", now=NOW)
    assert r["ok"] and r["card_id"] is None and r["signals"] == 1
    assert r["refuse_key"] == "swarm.respond.one_signal"


def test_13_a_repeated_alert_on_one_device_updates_the_open_draft(tmp_path):
    e = make_eng(tmp_path)
    t = {"kind": "alert", "at": (NOW - timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%SZ"), "assets": [FILES]}
    a = responder.draft(e, trigger=t, run_id="r1", now=NOW)
    b = responder.draft(e, trigger=dict(t, signals=[{"source": "decoy", "evidence_id": None}]), run_id="r2",
                        now=NOW + timedelta(minutes=1))
    assert b["response_id"] == a["response_id"]
    assert len(responder.load_index(e)["items"]) == 1


def test_5_an_off_scope_device_gets_no_package_and_no_card(tmp_path):
    e = make_eng(tmp_path)
    t = {"kind": "alert", "at": (NOW - timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
         "assets": [OFF_SCOPE], "signals": [{"source": "alert", "evidence_id": None},
                                            {"source": "decoy", "evidence_id": None}]}
    r = responder.draft(e, trigger=t, run_id="r1", now=NOW)
    assert r.get("card_id") is None and r.get("refuse_key") == "swarm.refuse.out_of_scope"
    assert hitl_queue.list_items(e, signer_key_id=None)["cards"] == []


# -------------------------------------------------------------------- #12 / #14 decoy keeper ---
def _decoy_doc(e, state, card="C-00000000000000aa", declined_at=None):
    p = {"proposal_id": "DP-0000abcd", "token_type": "canary_file",
         "near": {"asset": FILES, "route_id": "R1", "choke_score": 70}, "expires": "2099-04-10",
         "state": state, "card_id": card, "register_entry_id": None, "created_at": "2099-01-01T00:00:00Z"}
    if declined_at:
        p["declined_at"] = declined_at
    decoy_keeper._save(e, {"schema": decoy_keeper.SCHEMA, "proposals": [p], "generated_at": "2099-01-01T00:00:00Z"})


@pytest.mark.parametrize("card_status,state", [("REJECTED", "retired"), ("EXPIRED", "expired"),
                                               ("SKIPPED", "expired"), ("REFUSED", "retired")])
def test_14_a_closed_card_closes_the_decoy_proposal(tmp_path, monkeypatch, card_status, state):
    e = make_eng(tmp_path)
    _decoy_doc(e, "waiting_two_people")
    monkeypatch.setattr(hitl_queue, "closed_cards", lambda eng: {"C-00000000000000aa": card_status})
    assert decoy_keeper.sync_cards(e, now=NOW) == 1
    p = decoy_keeper.load(e)["proposals"][0]
    assert p["state"] == state
    assert ("declined_at" in p) is (state == "retired")


def test_14_a_declined_decoy_is_not_suggested_again_for_30_days(tmp_path, monkeypatch):
    e = make_eng(tmp_path)
    monkeypatch.setattr(decoy_keeper, "_candidates", lambda eng: [
        {"asset": FILES, "token_type": "canary_file", "route_id": "R1", "choke_score": 70}])
    monkeypatch.setattr(decoy_keeper, "_queue_card", lambda *a, **k: "C-00000000000000bb")
    _decoy_doc(e, "retired", declined_at=(NOW - timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    assert decoy_keeper.propose(e, run_id="r1", now=NOW)["proposals"] == 0
    _decoy_doc(e, "retired", declined_at=(NOW - timedelta(days=31)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    assert decoy_keeper.propose(e, run_id="r1", now=NOW)["proposals"] == 1


def test_12_decoy_changes_wait_for_the_lock(tmp_path):
    e = make_eng(tmp_path)
    _decoy_doc(e, "released", card=None)
    with decoy_keeper._lock(Path(e)):
        # another writer holds the lock: a change made now fails closed (io_error) instead of overwriting
        from axoltek.guard import lock as lk
        orig = lk.FileLock.__init__

        def quick(self, path, timeout=10.0, *a, **k):
            orig(self, path, 0.2, *a, **k)
        try:
            lk.FileLock.__init__ = quick
            r = decoy_keeper.mark_placed(e, "DP-0000abcd", by=DEMO_OWNER, now=NOW)
        finally:
            lk.FileLock.__init__ = orig
    assert r == {"ok": False, "error": "io_error"}
    assert decoy_keeper.load(e)["proposals"][0]["state"] == "released"


# ------------------------------------------------------------------------------ #16 Pause ---
def test_16_pause_before_the_command_changes_nothing_and_is_not_a_stop(tmp_path):
    from test_wave5_core_exec import ITEM, _prepared
    from axoltek.remediation import executor
    from axoltek.swarm.fixtures_respond import FakeExecBackend
    e = make_eng(tmp_path)
    fb = FakeExecBackend()
    rec = executor.run_prepared(e, _prepared(), item=ITEM, human_action="X", backend=fb, stop_check=lambda: False,
                                pause_check=lambda: True)
    assert rec["outcome"] == "stopped" and [c["step"] for c in fb.calls] == ["precheck"]


# ---------------------------------------------------------------------- #35 safety-box record ---
def test_35_a_hand_written_or_edited_check_record_reads_never(tmp_path):
    root = tmp_path / "sandbox"
    r = os_sandbox.run_check(backends=FakeSandboxBackends("verified"), root=root, launcher=FakeCanaryLauncher(),
                             broker_port=47001, now=NOW)
    assert r["ok"] and os_sandbox.status(root, now=NOW)["state"] == "verified"
    p = root / os_sandbox.NAME
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc["checked_at"] = (NOW - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    p.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    assert os_sandbox.status(root, now=NOW)["state"] == "never"
    other = tmp_path / "copied"
    other.mkdir()
    shutil.copyfile(p, other / os_sandbox.NAME)
    assert os_sandbox.status(other, now=NOW)["state"] == "never"


# ------------------------------------------------------------------------- GUI (#19, adopt) ---
GUI = TOOLS / "gui_server.py"


def _js_function(src, name):
    m = re.search(r"^function " + name + r"\(v\) \{\n(?:.*\n)*?\}\n", src, re.M)
    assert m, name
    return m.group(0)


def test_19_the_exact_command_keeps_argument_boundaries():
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    fn = _js_function(GUI.read_text(encoding="utf-8"), "cerCmdText")
    script = fn + "\nprocess.stdout.write(JSON.stringify([cerCmdText(['tool', 'a b', 'x', '{{package}}']), " \
                  "cerCmdText(['say', 'it\"s']), cerCmdText([])]));"
    out = subprocess.run([node, "-e", script], capture_output=True, text=True, timeout=30, check=True).stdout
    assert json.loads(out) == ['tool "a b" x {{package}}', 'say "it\\"s"', ""]


def test_gui_adopt_endpoint_is_confirmed_named_and_behind_the_usage_agreement():
    import gui_server as g
    assert g.SWARM_RESPOND_POST_ROUTES["/api/swarm/audit/adopt"] is g.swarm_post_heads_adopt
    assert "/api/swarm/audit/adopt" in g.AUP_GATED_POST_PATHS


def test_gui_adopt_through_the_handler(tmp_path, monkeypatch):
    import test_wave5_gui_console as tg
    import gui_server as g
    d = tmp_path / "eng-demo"
    d.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setattr(g, "resolve_eng_dir", lambda raw, allow_examples=False: str(d))
    monkeypatch.setattr(g, "user_state_dir", lambda: str(state))
    monkeypatch.setattr(g, "hitl_engagement_dir", lambda: str(d))
    monkeypatch.setattr(g, "gui_settings_path", lambda: str(state / "gui-settings.json"))
    monkeypatch.setattr(g, "aup_status", lambda: {"accepted": True, "version": "test"})
    logs = []
    monkeypatch.setattr(g, "append_log", lambda line, *a, **k: logs.append(line))
    calls = []

    class FakeHeads:
        def adopt(self, eng, *, by, confirm):
            calls.append((by, confirm))
            if by == "Example Bot":                     # lane A's own real-name rule (tested above)
                return {"ok": False, "error": "not_real_name"}
            return {"ok": True, "chains": {"hitl-queue.jsonl": "adopted", "exec-results.jsonl": "empty",
                                           "x": "evil"}}
    monkeypatch.setattr(g, "w5_module", lambda dotted: FakeHeads() if dotted == "axoltek.swarm.head_anchor" else None)
    out = tg._call("POST", "/api/swarm/audit/adopt", {"by": DEMO_OWNER})
    assert out["code"] == 400 and out["data"]["error"] == "confirm_required"
    assert tg._call("POST", "/api/swarm/audit/adopt", {"confirm": True})["data"]["error"] == "name_required"
    out = tg._call("POST", "/api/swarm/audit/adopt", {"by": "Example Bot", "confirm": True})
    assert out["code"] == 400 and out["data"]["error"] == "not_real_name"
    out = tg._call("POST", "/api/swarm/audit/adopt", {"by": DEMO_OWNER, "confirm": True})["data"]
    assert out["ok"] and out["chains"] == {"hitl-queue.jsonl": "adopted", "exec-results.jsonl": "empty"}
    assert calls[-1] == (DEMO_OWNER, True) and any("accepted as they are now" in x for x in logs)


def test_gui_rollback_is_offered_only_for_the_list_the_fix_ran_from(tmp_path, monkeypatch):
    import test_wave5_gui_console as tg
    import gui_server as g
    d = tmp_path / "eng-demo"
    d.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    for k, v in (("resolve_eng_dir", lambda raw, allow_examples=False: str(d)), ("user_state_dir", lambda: str(state)),
                 ("hitl_engagement_dir", lambda: str(d)), ("aup_status", lambda: {"accepted": True, "version": "t"}),
                 ("gui_settings_path", lambda: str(state / "gui-settings.json")), ("w5_busy", lambda: False),
                 ("CEREMONY_ROOT", str(tmp_path / "ceremony"))):
        monkeypatch.setattr(g, k, v)
    cer = tg.FakeCeremony()
    cer.state = "active"

    class Views:
        def get_exec(self, eng, limit=100):
            return {"ok": True, "chain": "intact", "totals": {},
                    "items": [tg._exec_row("X-0000aaaa", catalogue_sha256=tg.SHA),
                              tg._exec_row("X-0000bbbb", catalogue_sha256="d" * 64)]}
    mods = {"axoltek.trust.ceremony": cer, "views": Views()}
    monkeypatch.setattr(g, "w5_module", lambda dotted: mods.get(dotted) or mods.get(dotted.rsplit(".", 1)[-1]))
    monkeypatch.setattr(g, "swarm_module", lambda name: mods.get(name))
    items = tg._call("GET", "/api/swarm/exec")["data"]["items"]
    assert [(x["result_id"], x["rollback_available"]) for x in items] == [("X-0000aaaa", True),
                                                                           ("X-0000bbbb", False)]
    assert items[0]["title"] == "Turn off an old file sharing version"
    cer.state = "revoked"
    items = tg._call("GET", "/api/swarm/exec")["data"]["items"]
    assert not any(x["rollback_available"] for x in items)


# ------------------------------------------------------------------ #18 seeding in the sandbox ---
@pytest.mark.parametrize("script", ["test-gui-e2e.mjs", "capture-gui-screenshots.mjs"])
def test_18_every_seeding_child_runs_with_the_sandbox_home(script):
    src = (TOOLS / "tests" / script).read_text(encoding="utf-8")
    # the loopback fake of the local AI service (started once, writes nothing) is the only child left as it was
    m = re.search(r"async function s16StartFake\(\) \{\n(?:.*\n)*?\}\n", src)
    if m:
        src = src.replace(m.group(0), "")
    assert "env: { ...process.env, PYTHONPATH: TOOLS" not in src
    assert re.search(r"function seedEnv\(", src)
    body = src[src.index("function seedEnv("):][:900]
    for k in ("HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "AXOLTEK_E2E_SANDBOX"):
        assert k + ":" in body, k
