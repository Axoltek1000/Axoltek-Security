# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 4 cross-lane integration (docs/dev/SWARM-WAVE4-CONTRACT.md section 8.3).

The GUI handlers call the real lane A backend here (no mocks of lane A); only the seams that would touch this
computer are test doubles (FakeLauncher, FakeTaskRunner, an outbox sender). Synthetic data only (example names,
RFC 5737 / 1918 addresses). Nothing is started, registered or contacted.
"""
import io
import json
import shutil
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import gui_server as g

TOOLS = Path(__file__).resolve().parents[2]
ESTATE = TOOLS / "tests" / "fixtures" / "swarm" / "small-business-ad"
LOGS_DIR = TOOLS / "tests" / "fixtures" / "swarm" / "logs"
SENT = []

pytest.importorskip("axoltek.swarm.fixtures_watch")


def _handler(path, raw=b"", ctype="application/json", extra=None):
    h = g.OrchestratorHandler.__new__(g.OrchestratorHandler)
    out = {"data": None, "code": None, "headers": {}}
    h.send_json = lambda data, code=200: out.update(data=data, code=code)
    h.send_error = MagicMock()
    h._guard = MagicMock(return_value=True)
    h.send_response = lambda code, *a: out.__setitem__("code", code)
    h.send_header = lambda k, v: out["headers"].__setitem__(k, v)
    h.end_headers = lambda: None
    h.wfile = io.BytesIO()
    hdrs = {"Content-Type": ctype, "Content-Length": str(len(raw))}
    hdrs.update(extra or {})
    h.headers = hdrs
    h.rfile = io.BytesIO(raw)
    h.path = path
    return h, out


def _call(method, path, body=None):
    h, out = _handler(path, json.dumps(body or {}).encode("utf-8"))
    (h.do_POST if method == "POST" else h.do_GET)()
    out["raw"] = h.wfile.getvalue()
    return out


@pytest.fixture
def eng(tmp_path, monkeypatch):
    from axoltek.swarm import fixtures_watch as fw
    d = tmp_path / "eng-int"
    shutil.copytree(ESTATE, d)
    (d / "golden-blackboard.json").unlink(missing_ok=True)
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))     # audit anchors stay in the test folder
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setattr(g, "resolve_eng_dir", lambda raw, allow_examples=False: str(d))
    monkeypatch.setattr(g, "user_state_dir", lambda: str(state))
    monkeypatch.setattr(g, "hitl_engagement_dir", lambda: str(d))
    monkeypatch.setattr(g, "gui_settings_path", lambda: str(state / "gui-settings.json"))
    monkeypatch.setattr(g, "aup_status", lambda: {"accepted": True, "version": "test"})
    monkeypatch.setattr(g, "append_log", lambda *a, **k: None)
    monkeypatch.setattr(g, "WATCH_CHILDREN", {})
    monkeypatch.setattr(g, "ALERT_CHILDREN", {})
    monkeypatch.setattr(g, "wch_watchdog_start", lambda: None)

    def _no_real(*a, **k):
        raise AssertionError("a real process or scheduled task was about to be started")
    monkeypatch.setattr(g, "_real_child_launch", _no_real)
    monkeypatch.setattr(g, "_real_task_runner", _no_real)
    SENT.clear()
    monkeypatch.setattr(g, "APR_COSIGN_SEND", lambda approver, msg: SENT.append(approver.get("id")) or True)
    monkeypatch.setattr(g, "APR_SERVICE_PROBE", lambda e: g.alr_gui_child(e))
    monkeypatch.setattr(g, "WATCH_LAUNCH", fw.FakeLauncher(tmp_path / "watch-outbox.jsonl"))
    monkeypatch.setattr(g, "ALERT_SVC_LAUNCH", fw.FakeLauncher(tmp_path / "alert-outbox.jsonl"))
    monkeypatch.setattr(g, "WATCH_TASK_RUNNER", fw.FakeTaskRunner(tmp_path / "task-outbox.jsonl"))
    return d


def _per_run(eng):
    from axoltek.swarm.orchestrator import Conductor, RunConfig
    Conductor(eng, RunConfig(mode="per-run", tier=1, no_network=True)).run()


def test_gui_reads_exactly_what_the_backend_wrote(eng):
    _per_run(eng)
    disk = json.loads((eng / "swarm" / "routes.json").read_text(encoding="utf-8"))
    assert disk["routes"], "the synthetic small-business estate should give predicted routes"
    r = _call("GET", "/api/swarm/routes?eng=x")["data"]
    top = sorted(disk["routes"], key=lambda x: -x["score"])[:3]
    assert [x["route_id"] for x in r["routes"]] == [x["route_id"] for x in top]
    assert r["totals"] == disk["totals"] and r["error_key"] is None
    assert all(s["is_hypothesis"] is True for x in r["routes"] for s in x["steps"])
    cov = json.loads((eng / "swarm" / "coverage.json").read_text(encoding="utf-8"))
    c = _call("GET", "/api/swarm/coverage?eng=x")["data"]
    assert [p["phase"] for p in c["phases"]] == [p["phase"] for p in cov["phases"]] and c["gaps"] == cov["gaps"]


def test_damaged_route_patterns_reach_the_page(eng, monkeypatch):
    from axoltek.swarm import views
    monkeypatch.setattr(views, "get_routes", lambda e, limit=3: {
        "ok": True, "available": True, "routes": [], "choke_points": [], "totals": {}, "previous": {},
        "error_key": "swarm.route.templates_invalid"})
    assert _call("GET", "/api/swarm/routes?eng=x")["data"]["error_key"] == "swarm.route.templates_invalid"
    monkeypatch.setattr(views, "get_routes", lambda e, limit=3: {"ok": True, "routes": [], "error_key": "<b>x</b>"})
    assert _call("GET", "/api/swarm/routes?eng=x")["data"]["error_key"] is None
    src = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    assert 'empty.setAttribute("data-error-key", ek)' in src     # the page shows the sentence, not the empty state


def test_import_through_gui_feeds_the_watcher(eng):
    from axoltek.swarm import ingest
    h, out = _handler("/api/swarm/import-log?eng=x", (LOGS_DIR / "access.log").read_bytes(),
                      "application/octet-stream", {"X-Axoltek-Filename": "access.log"})
    h.do_POST()
    assert out["code"] == 200 and out["data"]["kind"] == "access-log"
    assert [i["import_id"] for i in ingest.list_imports(eng)["items"]] == [out["data"]["import_id"]]
    _per_run(eng)
    w = _call("GET", "/api/swarm/watcher?eng=x")["data"]
    assert out["data"]["import_id"] in w["imports_used"] and w["scanner_clients"] >= 1


def test_alert_setup_in_gui_feeds_cosign_and_service(eng):
    from axoltek.swarm import cosign
    a1 = _call("POST", "/api/swarm/alerts/approver",
               {"engagementDir": "x", "slot": "first", "name": "Alex Example", "serverUrl": "https://ntfy.example.org"})
    assert a1["code"] == 200
    # One person only: the service refuses and says "add a second person", not "the two must differ".
    s0 = _call("POST", "/api/swarm/alerts/start", {"engagementDir": "x"})
    assert s0["code"] == 409 and s0["data"]["problems"] == ["swarm.alertsetup.problem.one_approver"]
    a2 = _call("POST", "/api/swarm/alerts/approver",
               {"engagementDir": "x", "slot": "second", "name": "Sam Example", "serverUrl": "https://ntfy.example.org"})
    assert a2["code"] == 200
    offered = json.dumps(cosign.list_second_approvers(eng, first_approver="Alex Example"))
    assert "Sam Example" in offered and "Alex Example" not in offered
    s1 = _call("POST", "/api/swarm/alerts/start", {"engagementDir": "x"})
    assert s1["code"] == 200 and g.ALERT_CHILDREN
    t = _call("POST", "/api/swarm/alerts/test", {"engagementDir": "x", "approverId": "approver-second"})
    assert t["code"] == 200 and SENT == ["approver-second"]
    g.swarm_children_stop("Emergency Stop")
    assert not g.ALERT_CHILDREN


def test_problem_code_counts_people_for_both_wordings():
    from axoltek.swarm import alert_setup as a
    for text in ("approvals need at least two distinct named approvers", "approvers: not two distinct, real named people"):
        assert a.problem_code(text, 0) == "no_approvers"
        assert a.problem_code(text, 1) == "one_approver"
        assert a.problem_code(text, 2) == "same_person"


def test_watch_start_uses_backend_argv_and_defaults_stay_off(eng):
    v = _call("GET", "/api/swarm/watch?eng=x")["data"]
    assert v["settings"]["enabled"] is False and v["state"] == "off"
    assert _call("POST", "/api/swarm/watch/start", {"engagementDir": "x", "confirm": True})["code"] == 409
    _call("POST", "/api/swarm/watch/settings", {"engagementDir": "x", "enabled": True, "speed": "gentle"})
    s = _call("POST", "/api/swarm/watch/start", {"engagementDir": "x", "confirm": True})
    assert s["code"] == 200
    argv = g.WATCH_LAUNCH.processes[-1].argv
    from axoltek.swarm import watch
    assert argv == watch.watch_argv(str(eng), python=g.sys.executable, speed="gentle", ai="off",
                                    parent_pid=g.os.getpid())   # the child ends itself when the app is gone
    assert "--attended" not in argv and "--ticket-key-stdin" not in argv
    g.swarm_children_stop("GUI exit")
    assert not g.WATCH_CHILDREN and (eng / "swarm" / "watch.stop").exists()
