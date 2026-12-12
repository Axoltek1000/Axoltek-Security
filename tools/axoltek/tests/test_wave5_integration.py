# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 5 cross-lane integration (docs/dev/SWARM-WAVE5-CONTRACT.md section 1: written last, by agreement).

The closed loop, end to end, through the real GUI handlers (lane B) and the real swarm core (lane A):

1. before the owner's key ceremony a catalogue fix is only a recommendation (it shows its exact command);
2. the owner performs the ceremony through the GUI routes, in the per-test isolated home folder that lane A's
   ``ceremony.default_root()`` resolves to (the GUI seam stays unset, exactly like normal use);
3. a fix for this computer is proposed, a named person approves it in the GUI, and "Do approved steps now" builds
   the apply command; that exact argv (with the test-only ``--exec-outbox``) and stdin key line drive the swarm CLI
   executor factory and the Conductor: the fake backend records precheck / command / postcheck, runs nothing;
4. the GUI shows the result, Rollback makes a new card, which runs the approved undo step after approval;
5. withdrawing the key in the GUI stops execution again (refused, nothing recorded in the outbox);
6. a containment package waits for two different people (phone link double), is released by apply, and its file
   downloads through the GUI; a released decoy is marked placed; the replay and the script safety box (fake
   backends) run through the GUI; an AI-usage file imports and feeds the Watcher;
7. the report reads what the backend wrote (counts only in the public version).

Fakes only: nothing is run, contacted or changed on this computer. Synthetic data (RFC 5737, loopback, example
names); the passphrase is a fixed test string."""

import io
import json
import shutil
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))

from test_wave1_core_conductor import KEV, FakeProbe, make_eng  # noqa: E402

import gui_server as g  # noqa: E402

pytest.importorskip("axoltek.trust.ceremony")

from axoltek.intel.cisa_kev import CisaKevCatalog  # noqa: E402
from axoltek.remediation import catalogue as rcat  # noqa: E402
from axoltek.remediation import executor  # noqa: E402
from axoltek.swarm import exec_results, head_anchor, hitl_queue  # noqa: E402
from axoltek.swarm.fixtures_respond import FIXTURE_CATALOGUE, FakeExecBackend  # noqa: E402
from axoltek.swarm.orchestrator import Conductor, RunConfig  # noqa: E402
from axoltek.trust import ceremony  # noqa: E402

FIRST = "Alex Example"
SECOND = "Sam Example"
LOCAL = "127.0.0.1"
FILES = "192.0.2.20"
PASS = "synthetic-integration-phrase-0001"      # not a real password: a fixed test string


def _call(method, path, body=None):
    h = g.OrchestratorHandler.__new__(g.OrchestratorHandler)
    out = {"data": None, "code": None, "headers": {}}

    def send_json(data, code=200):
        out["data"], out["code"] = data, code
    h.send_json = send_json
    h.send_error = MagicMock()
    h._guard = MagicMock(return_value=True)
    h.send_response = lambda code, *a: out.__setitem__("code", code)
    h.send_header = lambda k, v: out["headers"].__setitem__(k, v)
    h.end_headers = lambda: None
    h.wfile = io.BytesIO()
    raw = json.dumps(body or {}).encode("utf-8")
    h.headers = {"Content-Type": "application/json", "Content-Length": str(len(raw))}
    h.rfile = MagicMock()
    h.rfile.read = MagicMock(return_value=raw)
    h.path = path
    (h.do_POST if method == "POST" else h.do_GET)()
    if out["data"] is None:
        out["raw"] = h.wfile.getvalue()
    return out


class _InlineThread:
    def __init__(self, target=None, daemon=None, **kw):
        self.target = target

    def start(self):
        self.target()


@pytest.fixture
def world(tmp_path, monkeypatch, _isolated_home):
    e = make_eng(tmp_path)
    # The synthetic catalogue (harmless example-tool argv) stands in for data/remediation-commands.json: the GUI
    # review list, the ceremony and the apply child all read the default path, exactly as in normal use.
    cat = tmp_path / "catalogue" / "remediation-commands.json"
    cat.parent.mkdir()
    shutil.copyfile(FIXTURE_CATALOGUE, cat)
    monkeypatch.setattr(rcat, "DEFAULT_CATALOGUE_PATH", cat)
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
    outbox = tmp_path / "exec-outbox.jsonl"
    # Normal-use seams stay unset (the ceremony and safety box folders come from lane A's default_root(), which
    # resolves inside the isolated test home); only the apply child gets the test-only recording backend.
    monkeypatch.setattr(g, "CEREMONY_ROOT", None)
    monkeypatch.setattr(g, "SANDBOX_ROOT", None)
    monkeypatch.setattr(g, "APPLY_EXTRA_ARGV", ["--exec-outbox", str(outbox)])
    jobs = []

    def fake_job(label, cmd, cwd=None, stdin_text=None, **kw):
        jobs.append({"cmd": list(cmd), "stdin": stdin_text})
        return 0
    monkeypatch.setattr(g, "run_maintenance_job", fake_job)
    monkeypatch.setitem(g.MAINT, "name", None)
    return {"eng": e, "tmp": tmp_path, "logs": logs, "box": box, "jobs": jobs, "outbox": outbox,
            "state": state, "home": Path(str(_isolated_home)), "cat": cat}


def _cards():
    r = _call("GET", "/api/swarm/queue?eng=x")
    assert r["code"] == 200 and r["data"]["available"] is True, r
    return r["data"]["cards"]


def _card(card_id):
    for c in _cards():
        if c["card_id"] == card_id:
            return c
    raise AssertionError(card_id)


def _apply(world, monkeypatch):
    """Press "Do approved steps now" in the GUI and run exactly the child it would start, in process."""
    world["jobs"].clear()
    g.MAINT["name"] = None                  # the real job runner clears it when the child ends; the fake does not
    r = _call("POST", "/api/swarm/presence", {"engagementDir": str(world["eng"])})
    assert r["code"] == 200, r
    with monkeypatch.context() as m:
        m.setattr(g.threading, "Thread", _InlineThread)
        r = _call("POST", "/api/swarm/apply", {"engagementDir": str(world["eng"])})
    assert r["code"] == 200, r
    assert len(world["jobs"]) == 1
    cmd, line = world["jobs"][0]["cmd"], world["jobs"][0]["stdin"]
    assert cmd[1:4] == ["-m", "axoltek.swarm", "apply"] and "--attended" in cmd
    assert cmd[-2:] == ["--exec-outbox", str(world["outbox"])]
    assert not any(PASS in a for a in cmd) and PASS not in line
    from axoltek.swarm import __main__ as swarm_cli
    args = swarm_cli._parser().parse_args(cmd[3:])
    assert args.cmd == "apply" and args.attended and args.exec_outbox == str(world["outbox"])
    ex = swarm_cli._apply_executors(args)
    assert isinstance(ex.exec_backend, FakeExecBackend)          # never the real launcher here
    assert ex.ceremony_root is None and ex.catalogue_path is None  # the child uses the same defaults as the GUI
    ex._probe_fn = FakeProbe()
    tkey = swarm_cli.read_ticket_key(io.StringIO(line))
    c = Conductor(world["eng"], RunConfig(attended=True, apply_only=True), executors=ex,
                  kev_catalog=CisaKevCatalog.from_dict(KEV), cache_dir=world["tmp"] / "cache",
                  ownership_check=lambda ip: True, ticket_key=tkey)
    code = c.run()
    g.MAINT["name"] = None                  # the child ended
    return code


def _outbox(world):
    p = world["outbox"]
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()] if p.is_file() else []


def _propose(world, entry, asset=LOCAL):
    r = executor.propose_catalogue(world["eng"], entry, asset=asset, run_id="r-int", local_addresses=[LOCAL])
    assert r["ok"], r
    return r


def _sign_fix_policy(world):
    """Owner decision 1: a Tier-2 fix runs only under a signed policy that lists catalogue fixes. The operator signs
    one (throwaway key, kept in memory) once the key ceremony is active."""
    from axoltek.swarm.fixtures_approvals import make_demo_policy
    pol = make_demo_policy(world["eng"], classes={"CATALOGUE-T2-COMMAND": {"mode": "ask", "limit": 20}},
                           operator=FIRST)
    assert pol["ok"], pol


def _approve(card_id, who=FIRST):
    r = _call("POST", "/api/swarm/queue/decide", {"cardId": card_id, "decision": "APPROVE", "approver": who})
    assert r["code"] == 200, r
    return r["data"]


# ------------------------------------------------------------------------------- the closed loop ---
def test_ceremony_to_execution_to_rollback_to_revoke_through_the_gui(world, monkeypatch):
    e = world["eng"]
    root = ceremony.default_root()
    assert world["home"] in root.parents                          # the isolated test home, never the real one

    # 1. no ceremony yet: a fix for this computer is a recommendation that shows its exact command
    r = _call("GET", "/api/swarm/ceremony")
    assert r["code"] == 200 and r["data"]["state"] == "not_done" and r["data"]["execution_enabled"] is False, r
    pre = _propose(world, "example-hardening-enforce")
    assert pre["executable"] is False
    card = _card(pre["card_id"])
    assert card["detail"]["kind"] == "catalogue", card
    assert card["detail"]["argv"] == ["example-tool", "setting", "enable", "--name", "safer-option"]

    # 2. the owner's ceremony in the GUI: review first, mismatched / weak passphrases refused, then made
    rv = _call("GET", "/api/swarm/ceremony/review")
    assert rv["code"] == 200 and rv["data"]["entries"] and rv["data"]["catalogue_sha256"], rv
    sha = rv["data"]["catalogue_sha256"]
    body = {"ownerName": FIRST, "passphrase": PASS, "passphraseAgain": PASS + "x", "reviewedSha256": sha,
            "confirm": True}
    r = _call("POST", "/api/swarm/ceremony/perform", body)
    assert r["code"] == 400 and r["data"]["error_key"] == "cer.api.passphrase_mismatch", r
    r = _call("POST", "/api/swarm/ceremony/perform", dict(body, passphrase="short", passphraseAgain="short"))
    assert r["code"] == 400 and r["data"]["error_key"] == "cer.api.weak_passphrase", r
    r = _call("POST", "/api/swarm/ceremony/perform", dict(body, passphraseAgain=PASS, reviewedSha256="0" * 64))
    assert r["code"] == 409 and r["data"]["error_key"] == "cer.api.catalogue_changed", r
    r = _call("POST", "/api/swarm/ceremony/perform", dict(body, passphraseAgain=PASS))
    assert r["code"] == 200 and r["data"]["state"] == "active" and r["data"]["execution_enabled"] is True, r
    assert r["data"]["key_fingerprint"].startswith("sha256:")
    st = _call("GET", "/api/swarm/ceremony")["data"]
    assert st["state"] == "active" and st["owner_name"] == FIRST and st["catalogue_sha256"] == sha
    # the passphrase is nowhere: not in the answer, the console, the settings or (in clear) the key folder
    assert PASS not in json.dumps(r["data"]) and not any(PASS in x for x in world["logs"])
    for f in list(root.rglob("*")) + list(world["state"].rglob("*")):
        if f.is_file():
            assert PASS.encode() not in f.read_bytes(), f
    assert not (world["cat"].parent / "remediation-commands.json.sig").exists()   # never next to the catalogue
    # the status pill and the remediation page read the same state
    s = _call("GET", "/api/swarm/status?eng=x")["data"]
    assert (s.get("ceremony") or {}).get("state") == "active", s
    _sign_fix_policy(world)

    # 3. a fix for this computer, approved by a named person, runs through "Do approved steps now"
    a = _propose(world, "example-hardening-audit")
    b = _propose(world, "example-hardening-enforce")
    assert a["executable"] and b["executable"]
    assert _approve(a["card_id"])["state"] == "approved"
    assert _approve(b["card_id"])["state"] == "approved"
    assert _apply(world, monkeypatch) == 0
    calls = _outbox(world)
    cat = rcat.load_catalogue(world["cat"])
    want = rcat.render_entry(cat, "example-hardening-enforce", {})
    ran = [c["argv"] for c in calls]
    assert list(want.precheck) in ran and list(want.command) in ran and list(want.postcheck) in ran
    assert not any(c["step"] == "rollback" for c in calls)
    recs, ok = exec_results.results(e)
    assert ok and [(x["entry_id"], x["outcome"]) for x in recs] == [("example-hardening-audit", "succeeded"),
                                                                    ("example-hardening-enforce", "succeeded")]
    assert all(x["human_action"].startswith("APPROVED_BY:") and FIRST in x["human_action"] for x in recs)
    # the earlier recommendation card (made before the ceremony) did not run
    assert _card(pre["card_id"])["state"] != "done"

    # 4. the GUI shows the results; Rollback is a new card that runs the approved undo step after approval
    ex = _call("GET", "/api/swarm/exec?eng=x")
    assert ex["code"] == 200 and ex["data"]["chain"] == "intact", ex
    items = {x["entry_id"]: x for x in ex["data"]["items"]}
    enf = items["example-hardening-enforce"]
    assert enf["outcome"] == "succeeded" and enf["who"] == {"kind": "people", "names": [FIRST]}
    assert [s["step"] for s in enf["steps"]] == ["precheck", "command", "postcheck"]
    assert enf["rollback_available"] is True and items["example-hardening-audit"]["rollback_available"] is False
    assert ex["data"]["totals"]["succeeded"] == 2
    done = _call("GET", "/api/swarm/done?eng=x")
    assert done["code"] == 200, done
    au = _call("GET", "/api/swarm/audit?eng=x")
    assert au["code"] == 200 and au["data"].get("heads_intact") is True, au
    r = _call("POST", "/api/swarm/exec/rollback", {"engagementDir": str(e), "resultId": enf["result_id"], "by": "admin"})
    assert r["code"] == 400 and r["data"]["error_key"] == "exe.api.not_real_name", r
    r = _call("POST", "/api/swarm/exec/rollback", {"engagementDir": str(e), "resultId": enf["result_id"], "by": FIRST})
    assert r["code"] == 200 and r["data"]["cardId"], r
    rb_card = _card(r["data"]["cardId"])
    assert rb_card["action_id"] == "CATALOGUE-ROLLBACK" and rb_card["state"] == "pending"
    n_before = len(_outbox(world))
    assert _apply(world, monkeypatch) == 0
    assert len(_outbox(world)) == n_before                      # not approved yet: nothing ran
    assert _approve(rb_card["card_id"])["state"] == "approved"
    assert _apply(world, monkeypatch) == 0
    new = _outbox(world)[n_before:]
    assert [c["argv"] for c in new if c["step"] == "rollback"] == [list(want.rollback)]
    ex = _call("GET", "/api/swarm/exec?eng=x")["data"]
    rolled = [x for x in ex["items"] if x["rollback_of"] == enf["result_id"]]
    assert rolled and rolled[0]["outcome"] == "succeeded"
    assert not [x for x in ex["items"] if x["result_id"] == enf["result_id"]][0]["rollback_available"]
    r = _call("POST", "/api/swarm/exec/rollback", {"engagementDir": str(e), "resultId": enf["result_id"], "by": FIRST})
    assert r["code"] == 409 and r["data"]["error_key"] == "exe.api.already_rolled_back", r
    assert head_anchor.check_all(e)["all_intact"]

    # 5. the owner withdraws the key in the GUI: an approved fix no longer runs
    c = _propose(world, "example-package-upgrade")
    assert c["executable"]
    _approve(c["card_id"])
    r = _call("POST", "/api/swarm/ceremony/revoke", {"by": FIRST, "confirm": True})
    assert r["code"] == 200 and r["data"]["state"] == "revoked" and r["data"]["execution_enabled"] is False, r
    n_before = len(_outbox(world))
    _apply(world, monkeypatch)
    assert len(_outbox(world)) == n_before
    last = exec_results.results(e)[0][-1]
    assert last["entry_id"] == "example-package-upgrade" and last["outcome"] == "refused"
    assert last["refuse_key"] in ("swarm.refuse.ceremony_revoked", "swarm.refuse.ceremony_pending")

    # 6. the report reads what was written: counts only in the public version
    from axoltek.swarm import report_view
    sec = report_view.adaptive_section(e)
    assert sec["executions"]["succeeded"] >= 3 and sec["executions"]["refused"] >= 1, sec.get("executions")
    assert sec["trust"]["ceremony"] == "revoked" and sec["trust"]["heads_intact"] is True
    pub = json.dumps(report_view.adaptive_section(e, public=True))
    assert "example-tool" not in pub and FIRST not in pub and LOCAL not in pub


def test_a_changed_catalogue_after_the_ceremony_runs_nothing_until_signed_again(world, monkeypatch):
    rv = _call("GET", "/api/swarm/ceremony/review")["data"]
    r = _call("POST", "/api/swarm/ceremony/perform", {"ownerName": FIRST, "passphrase": PASS, "passphraseAgain": PASS,
                                                      "reviewedSha256": rv["catalogue_sha256"], "confirm": True})
    assert r["code"] == 200, r
    _sign_fix_policy(world)
    a = _propose(world, "example-hardening-audit")
    _approve(a["card_id"])
    doc = json.loads(world["cat"].read_text(encoding="utf-8"))
    doc["description"] = str(doc.get("description") or "") + " (edited after the ceremony)"
    world["cat"].write_text(json.dumps(doc), encoding="utf-8")
    assert _call("GET", "/api/swarm/ceremony")["data"]["state"] == "catalogue_changed"
    _apply(world, monkeypatch)
    assert _outbox(world) == []
    # signing the updated list again needs the same passphrase
    rv2 = _call("GET", "/api/swarm/ceremony/review")["data"]
    assert rv2["catalogue_sha256"] != rv["catalogue_sha256"]
    r = _call("POST", "/api/swarm/ceremony/resign", {"ownerName": FIRST, "passphrase": PASS + "-wrong",
                                                     "reviewedSha256": rv2["catalogue_sha256"], "confirm": True})
    assert r["code"] == 403 and r["data"]["error_key"] == "cer.api.wrong_passphrase", r
    r = _call("POST", "/api/swarm/ceremony/resign", {"ownerName": FIRST, "passphrase": PASS,
                                                     "reviewedSha256": rv2["catalogue_sha256"], "confirm": True})
    assert r["code"] == 200 and r["data"]["state"] == "active", r


# ------------------------------------------------------------------- packages, decoys, replay, box ---
@pytest.fixture
def demo(world):
    from axoltek.swarm.fixtures import make_demo_run
    out = make_demo_run(world["eng"], "respond")
    assert out["ok"], out
    return dict(world, demo=out)


def test_containment_package_needs_two_people_and_downloads(demo, monkeypatch):
    e = demo["eng"]
    rsp = _call("GET", "/api/swarm/response?eng=x")
    assert rsp["code"] == 200, rsp
    waiting = [x for x in rsp["data"]["items"] if x["state"] == "waiting_two_people"]
    assert len(waiting) == 1 and waiting[0]["card_id"]
    one = [x for x in rsp["data"]["items"] if x["independent_signals"] < 2]
    assert one and all(x["card_id"] is None for x in one)       # one signal: a draft, never a card
    card = _card(waiting[0]["card_id"])
    assert card["action_id"] == "CONTAINMENT" and card["approval_path"] == "two_people"
    assert card["detail"]["kind"] == "containment"
    assert _approve(card["card_id"])["state"] == "waiting_second"
    from axoltek.swarm.fixtures_approvals import confirm_cosign_from_outbox, make_demo_alerting
    make_demo_alerting(e)
    r = _call("GET", f"/api/swarm/queue/second-approvers?eng=x&cardId={card['card_id']}")
    assert r["code"] == 200 and r["data"]["approvers"], r
    r = _call("POST", "/api/swarm/queue/cosign", {"cardId": card["card_id"], "approverId": r["data"]["approvers"][0]["id"]})
    assert r["code"] == 200, r
    confirm_cosign_from_outbox(e, demo["box"], SECOND)
    assert _card(card["card_id"])["state"] == "approved"
    assert _apply(demo, monkeypatch) == 0
    assert _outbox(demo) == []                                   # a package is released, nothing is run
    rsp = _call("GET", "/api/swarm/response?eng=x")["data"]
    it = [x for x in rsp["items"] if x["response_id"] == waiting[0]["response_id"]][0]
    assert it["state"] == "released" and set(it["files"]) == {"containment.md", "dfir-pack.json", "breach-timers.json"}
    r = _call("GET", f"/api/swarm/response/file?eng=x&id={it['response_id']}&name=containment.md")
    assert r["code"] == 200 and r["headers"]["Cache-Control"] == "no-store", r
    assert "attachment" in r["headers"]["Content-Disposition"] and r["raw"]
    r = _call("GET", f"/api/swarm/response/file?eng=x&id={it['response_id']}&name=package.json")
    assert r["code"] == 400 and r["data"]["error_key"] == "rsp.api.bad_name", r


def test_decoys_replay_safety_box_and_usage_through_the_gui(demo, monkeypatch):
    e = demo["eng"]
    d = _call("GET", "/api/swarm/decoys?eng=x")
    assert d["code"] == 200, d
    released = [p for p in d["data"]["proposals"] if p["state"] == "released"]
    assert released
    pid = released[0]["proposal_id"]
    r = _call("POST", "/api/swarm/decoys/placed", {"engagementDir": str(e), "proposalId": pid, "by": FIRST})
    assert r["code"] == 400 and r["data"]["error_key"] == "dcy.api.confirm_required", r
    r = _call("POST", "/api/swarm/decoys/placed", {"engagementDir": str(e), "proposalId": pid, "by": FIRST,
                                                   "confirm": True})
    assert r["code"] == 200, r
    d = _call("GET", "/api/swarm/decoys?eng=x")["data"]
    p = [x for x in d["proposals"] if x["proposal_id"] == pid][0]
    assert p["state"] == "placed" and p["register_entry_id"]
    r = _call("POST", "/api/swarm/decoys/retire", {"engagementDir": str(e), "proposalId": pid, "by": FIRST})
    assert r["code"] == 200, r

    # replay of the sample attacks, in this process
    r = _call("POST", "/api/swarm/replay/run", {"engagementDir": str(e)})
    assert r["code"] == 200 and r["data"]["scenarios"] >= 3, r
    rp = _call("GET", "/api/swarm/replay?eng=x")["data"]
    assert rp["items"] and sum(rp["totals"].values()) == r["data"]["scenarios"]

    # script safety box: the default (real) backends are refused under tests; the fakes verify
    r = _call("POST", "/api/swarm/sandbox/check", {"confirm": True})
    assert r["code"] in (409, 500) and r["data"]["error_key"].startswith("sbx.api."), r
    from axoltek.swarm.fixtures_respond import FakeCanaryLauncher, FakeSandboxBackends
    monkeypatch.setattr(g, "SANDBOX_BACKENDS", FakeSandboxBackends("verified"))
    monkeypatch.setattr(g, "SANDBOX_LAUNCH", FakeCanaryLauncher())
    r = _call("POST", "/api/swarm/scripts/unattended", {"on": True, "confirm": True})
    assert r["code"] == 409 and r["data"]["error_key"] == "sbx.api.not_verified", r
    r = _call("POST", "/api/swarm/sandbox/check", {"confirm": True})
    assert r["code"] == 200 and r["data"]["state"] == "verified", r
    from axoltek.swarm import os_sandbox
    assert os_sandbox.status(os_sandbox.default_root())["state"] == "verified"   # same folder the swarm reads
    r = _call("POST", "/api/swarm/scripts/unattended", {"on": True, "confirm": True})
    assert r["code"] == 200 and r["data"]["unattended"] is True, r
    # AI release check not passed (owner decision 4): still not allowed while away
    assert r["data"]["policy"]["allowed"] is False
    s = _call("GET", "/api/swarm/status?eng=x")["data"]
    assert (s.get("sandbox") or {}).get("state") == "verified", s

    # the Watcher counted the AI-usage spike; the report shows the closed loop (counts only when public)
    w = _call("GET", "/api/swarm/watcher?eng=x")
    assert w["code"] == 200 and w["data"]["llm_spend_spikes"] >= 1, w
    from axoltek.swarm import report_view
    sec = report_view.adaptive_section(e)
    assert sec["respond"]["released"] >= 1 and sec["decoys"]["active"] >= 0 and sec["replay"]["totals"]
    pub = json.dumps(report_view.adaptive_section(e, public=True))
    assert FILES not in pub and "192.0.2.10" not in pub and FIRST not in pub


def test_an_engagement_made_in_the_app_without_an_engagement_id_can_run_approved_steps(world, monkeypatch):
    """The app's scope template leaves ``engagementId`` empty. Tickets are then bound to the engagement folder
    (hitl_queue.engagement_id); before, every ticket was refused as "belongs to another card"."""
    from axoltek.swarm import hitl_queue as hq
    e = world["eng"]
    scope = json.loads((e / "scope.json").read_text(encoding="utf-8"))
    scope.pop("engagementId", None)
    (e / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    eid = hq.engagement_id(e)
    assert eid.startswith("folder:") and eid == hq.engagement_id(Path(str(e)))
    other = world["tmp"] / "other"
    other.mkdir()
    (other / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    assert hq.engagement_id(other) != eid                        # a ticket copied elsewhere does not verify
    rv = _call("GET", "/api/swarm/ceremony/review")["data"]
    r = _call("POST", "/api/swarm/ceremony/perform", {"ownerName": FIRST, "passphrase": PASS, "passphraseAgain": PASS,
                                                      "reviewedSha256": rv["catalogue_sha256"], "confirm": True})
    assert r["code"] == 200, r
    _sign_fix_policy(world)
    a = _propose(world, "example-hardening-audit")
    _approve(a["card_id"])
    assert _apply(world, monkeypatch) == 0
    assert len(_outbox(world)) == 4               # pre-check, command, post-check, Verifier re-check (fake: ran nothing)
    assert exec_results.results(e)[0][-1]["outcome"] == "succeeded"
