# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 4 (adaptive defence: predict and watch), GUI lane.

* /api/swarm/{routes,coverage,watcher,tarpit,watch*,alerts/*,imports,import-log} go through lane A (lazy import)
  only; without it every read is a calm "not available" answer and every change a 503 with <prefix>.unavailable.
* Watch mode is opt-in: start needs the setting, a confirmation, the AUP and no STOP; the child is started through
  the WATCH_LAUNCH seam (a FakeLauncher here: nothing is started), with lane A's own command line, never --attended.
  Stop asks lane A to stop and ends the child after a grace period; the watchdog ends a child whose heartbeat is
  stale; Emergency Stop and the GUI exit end every child.
* "Keep watching when the app is closed" only ever goes through the WATCH_TASK_RUNNER seam (a FakeTaskRunner):
  schtasks.exe is never run here and no scheduled task is registered on this computer.
* Alerts and second person: both people and the public address are set up in the GUI; the phone topic is returned
  only on request and never written to the activity log; the alert service starts through the ALERT_SVC_LAUNCH seam.
* Log import: raw body, length checked before anything is read, fixed parsers, a hostile file is refused.

Synthetic data only (example names, RFC 5737 addresses). Nothing is contacted.
"""
import io
import json
import time
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import gui_server as g

TOOLS = Path(__file__).resolve().parents[2]
LOGS_DIR = TOOLS / "tests" / "fixtures" / "swarm" / "logs"
LOGS = []
FIRST = "Alex Example"
SECOND = "Sam Example"



def _handler(path, raw=b"", ctype="application/json", extra=None):
    h = g.OrchestratorHandler.__new__(g.OrchestratorHandler)
    out = {"data": None, "code": None, "headers": {}, "raw": None}

    def send_json(data, code=200):
        out["data"], out["code"] = data, code
    h.send_json = send_json
    h.send_error = MagicMock()
    h._guard = MagicMock(return_value=True)
    h.send_response = lambda code, *a: out.__setitem__("code", code)
    h.send_header = lambda k, v: out["headers"].__setitem__(k, v)
    h.end_headers = lambda: None
    h.wfile = io.BytesIO()
    hdrs = {"Content-Type": ctype, "Content-Length": str(len(raw))}
    hdrs.update(extra or {})
    h.headers = hdrs
    h.rfile = MagicMock()
    h.rfile.read = MagicMock(return_value=raw)
    h.path = path
    return h, out


def _call(method, path, body=None):
    raw = json.dumps(body or {}).encode("utf-8")
    h, out = _handler(path, raw)
    (h.do_POST if method == "POST" else h.do_GET)()
    if out["data"] is None:
        out["raw"] = h.wfile.getvalue()
    return out


def _upload(path, data, ctype="application/octet-stream", name="conn.log", length=None):
    h, out = _handler(path, data, ctype, {"X-Axoltek-Filename": name})
    if length is not None:
        h.headers["Content-Length"] = str(length)
    h.do_POST()
    return out, h


@pytest.fixture
def eng(tmp_path, monkeypatch):
    d = tmp_path / "eng-demo"
    d.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setattr(g, "resolve_eng_dir", lambda raw, allow_examples=False: str(d))
    monkeypatch.setattr(g, "user_state_dir", lambda: str(state))
    monkeypatch.setattr(g, "hitl_engagement_dir", lambda: str(d))
    monkeypatch.setattr(g, "gui_settings_path", lambda: str(state / "gui-settings.json"))
    monkeypatch.setattr(g, "aup_status", lambda: {"accepted": True, "version": "test"})
    monkeypatch.setattr(g, "APR_COSIGN_SEND", None)
    monkeypatch.setattr(g, "APR_SERVICE_PROBE", lambda eng: False)
    monkeypatch.setattr(g, "WATCH_CHILDREN", {})
    monkeypatch.setattr(g, "ALERT_CHILDREN", {})
    monkeypatch.setattr(g, "WCH_STOP_GRACE_S", 0.0)

    def _no_real(*a, **k):
        raise AssertionError("a real process or scheduled task was about to be started")
    monkeypatch.setattr(g, "_real_child_launch", _no_real)
    monkeypatch.setattr(g, "_real_task_runner", _no_real)
    monkeypatch.setattr(g, "wch_watchdog_start", lambda: None)
    LOGS.clear()
    monkeypatch.setattr(g, "append_log", lambda line, *a, **k: LOGS.append(line))
    return d


@pytest.fixture
def fakes(eng, tmp_path, monkeypatch):
    fw = pytest.importorskip("axoltek.swarm.fixtures_watch")
    launch = fw.FakeLauncher(tmp_path / "launch-outbox.jsonl")
    runner = fw.FakeTaskRunner(tmp_path / "task-outbox.jsonl")
    monkeypatch.setattr(g, "WATCH_LAUNCH", launch)
    monkeypatch.setattr(g, "ALERT_SVC_LAUNCH", launch)
    monkeypatch.setattr(g, "WATCH_TASK_RUNNER", runner)
    # The task runner is faked, so pretend to be Windows too: on Linux/macOS the product (correctly) refuses with
    # unsupported_os before it ever reaches the runner. The real refusal is covered by test_schedule_refused_off_windows.
    from axoltek.swarm import schedule as _schedule
    monkeypatch.setattr(_schedule, "_is_windows", lambda os_name=None: True)
    return {"launch": launch, "runner": runner, "launch_outbox": tmp_path / "launch-outbox.jsonl",
            "task_outbox": tmp_path / "task-outbox.jsonl"}


@pytest.fixture
def demo(eng):
    fixtures = pytest.importorskip("axoltek.swarm.fixtures")
    res = fixtures.make_demo_run(eng, "watch")
    assert res.get("ok"), res
    return eng


def _enable(speed="gentle"):
    r = _call("POST", "/api/swarm/watch/settings", {"eng": "x", "enabled": True, "speed": speed})
    assert r["code"] == 200 and r["data"]["settings"]["enabled"] is True, r


def _outbox(p):
    p = Path(p)
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()] if p.exists() else []


# ------------------------------------------------------------------------------------------- not available ---
def test_without_lane_a_reads_are_calm_and_changes_503(eng, monkeypatch):
    monkeypatch.setattr(g, "swarm_module", lambda name: None)
    monkeypatch.setattr(g, "swarm_call", lambda *a, **k: None)
    for path in ("/api/swarm/routes?eng=x", "/api/swarm/coverage?eng=x", "/api/swarm/watcher?eng=x",
                 "/api/swarm/watch?eng=x", "/api/swarm/watch/schedule?eng=x", "/api/swarm/alerts/setup?eng=x",
                 "/api/swarm/imports?eng=x"):
        r = _call("GET", path)
        assert r["code"] == 200 and r["data"]["ok"] is True and r["data"]["available"] is False, (path, r)
    _enable()
    for path, body, key in (
            ("/api/swarm/watch/start", {"confirm": True}, "wch.api.unavailable"),
            ("/api/swarm/watch/stop", {}, "wch.api.unavailable"),
            ("/api/swarm/watch/schedule", {"confirm": True, "cadence": "daily", "time": "02:00", "by": FIRST},
             "wch.api.unavailable"),
            ("/api/swarm/watch/unschedule", {}, "wch.api.unavailable"),
            ("/api/swarm/alerts/approver", {"slot": "first", "name": FIRST}, "alr.api.unavailable"),
            ("/api/swarm/alerts/approver/remove", {"approverId": "approver-first"}, "alr.api.unavailable"),
            ("/api/swarm/alerts/public-url", {"url": "https://alerts.example.org"}, "alr.api.unavailable"),
            ("/api/swarm/alerts/start", {}, "alr.api.unavailable"),
            ("/api/swarm/alerts/test", {"approverId": "approver-first"}, "alr.api.unavailable")):
        r = _call("POST", path, dict(body, eng="x"))
        assert r["code"] == 503 and r["data"] == {"ok": False, "error": "unavailable", "error_key": key}, (path, r)
    r, h = _upload("/api/swarm/import-log?eng=x", b"x" * 10)
    assert r["code"] == 503 and r["data"]["error_key"] == "imp.api.unavailable"
    h.rfile.read.assert_not_called()


def test_every_error_code_has_a_status_and_key():
    from axoltek.i18n import CATALOG
    for table, prefix in ((g.WCH_ERRORS, "wch.api."), (g.ALR_ERRORS, "alr.api."), (g.IMP_ERRORS, "imp.api."),
                          (g.RTE_ERRORS, "rte.api.")):
        for code, status in table.items():
            assert 400 <= status < 600, code
            assert prefix + code in CATALOG, prefix + code
    assert "wch.api.aup_required" in CATALOG


def test_unknown_lane_a_error_becomes_bad_value(eng, monkeypatch):
    monkeypatch.setattr(g, "swarm_module", lambda name: object())
    monkeypatch.setattr(g, "swarm_call", lambda *a, **k: {"ok": False, "error": "something_new"})
    r = _call("POST", "/api/swarm/alerts/public-url", {"eng": "x", "url": "https://alerts.example.org"})
    assert r["code"] == 400 and r["data"]["error_key"] == "alr.api.bad_value"


# ------------------------------------------------------------------------------------------------ routes ---
def test_routes_coverage_watcher_from_demo(demo):
    r = _call("GET", "/api/swarm/routes?eng=x")
    d = r["data"]
    assert r["code"] == 200 and d["available"] is True and 1 <= len(d["routes"]) <= 3
    for rt in d["routes"]:
        assert rt["state"] in ("open", "being_closed", "closed")
        assert rt["title"]["key"].startswith("swarm.route.title.")
        assert rt["steps"] and all(s["is_hypothesis"] is True for s in rt["steps"])
        assert all(s["what"]["key"].startswith("swarm.route.step.") for s in rt["steps"])
    assert set(d["totals"]) == {"open", "being_closed", "closed"}
    r = _call("GET", "/api/swarm/routes?eng=x&limit=1")
    assert len(r["data"]["routes"]) == 1
    r = _call("GET", "/api/swarm/coverage?eng=x")
    ph = r["data"]["phases"]
    assert r["data"]["available"] is True and [p["phase"] for p in ph][:2] == ["recon", "foothold"]
    assert all(p["state"] in ("covered", "partial", "gap") for p in ph)
    assert all(isinstance(p["detections"], int) for p in ph) and r["data"]["gaps"] >= 1
    r = _call("GET", "/api/swarm/watcher?eng=x")
    w = r["data"]
    assert w["available"] is True and w["agentic_alerts"] >= 1 and w["tarpit_files"]
    assert all("/" not in f and f.endswith(".conf") for f in w["tarpit_files"])


def test_tarpit_download_is_confined(demo):
    name = _call("GET", "/api/swarm/watcher?eng=x")["data"]["tarpit_files"][0]
    r = _call("GET", "/api/swarm/tarpit?eng=x&file=" + name)
    assert r["code"] == 200 and r["headers"]["Cache-Control"] == "no-store"
    assert r["headers"]["Content-Type"].startswith("text/plain") and r["raw"]
    for bad in ("../watch.json", "..%2Fwatch.json", "x.txt", "", "a/b.conf", "nope.conf"):
        r = _call("GET", "/api/swarm/tarpit?eng=x&file=" + bad)
        assert r["code"] == 404 and r["data"]["error_key"] == "rte.api.not_found", bad


# ------------------------------------------------------------------------------------------------- watch ---
def test_watch_is_off_by_default_and_settings_validated(eng, fakes):
    r = _call("GET", "/api/swarm/watch?eng=x")
    assert r["data"]["settings"]["enabled"] is False and r["data"]["state"] == "off"
    r = _call("POST", "/api/swarm/watch/start", {"eng": "x", "confirm": True})
    assert r["code"] == 409 and r["data"]["error_key"] == "wch.api.not_enabled"
    for body in ({"enabled": "yes"}, {"enabled": True, "speed": "turbo"}):
        r = _call("POST", "/api/swarm/watch/settings", dict(body, eng="x"))
        assert r["code"] == 400 and r["data"]["error_key"] == "wch.api.bad_value"
    assert _outbox(fakes["launch_outbox"]) == []


def test_watch_start_needs_confirm_aup_and_no_stop(eng, fakes, monkeypatch):
    _enable()
    r = _call("POST", "/api/swarm/watch/start", {"eng": "x"})
    assert r["code"] == 400 and r["data"]["error_key"] == "wch.api.confirm_required"
    (eng / "STOP").write_text("stop", encoding="utf-8")
    r = _call("POST", "/api/swarm/watch/start", {"eng": "x", "confirm": True})
    assert r["code"] == 409 and r["data"]["error_key"] == "wch.api.stopped"
    (eng / "STOP").unlink()
    monkeypatch.setattr(g, "AUP_SERVER_ENFORCEMENT", True)
    monkeypatch.setattr(g, "aup_status", lambda: {"accepted": False, "version": "test"})
    r = _call("POST", "/api/swarm/watch/start", {"eng": "x", "confirm": True})
    assert r["code"] == 428 and r["data"]["reason"] == "aup_required"
    for path in ("/api/swarm/watch/schedule", "/api/swarm/alerts/start"):
        assert path in g.AUP_GATED_POST_PATHS
    assert _outbox(fakes["launch_outbox"]) == []


def test_watch_start_stop_through_the_seam(eng, fakes):
    _enable("normal")
    r = _call("POST", "/api/swarm/watch/start", {"eng": "x", "confirm": True})
    assert r["code"] == 200 and r["data"]["started"] is True and r["data"]["gui_child"] is True, r
    sent = _outbox(fakes["launch_outbox"])
    assert len(sent) == 1
    argv = sent[0]["argv"] if isinstance(sent[0], dict) else sent[0]
    assert argv[1:4] == ["-m", "axoltek.swarm", "watch"] and "--attended" not in argv
    assert "--ticket-key-stdin" not in argv and argv[argv.index("--speed") + 1] == "normal"
    assert argv[argv.index("--ai") + 1] == "off"               # no checked AI: fixed rules only
    r = _call("POST", "/api/swarm/watch/start", {"eng": "x", "confirm": True})
    assert r["code"] == 409 and r["data"]["error_key"] == "wch.api.already_running"
    entry = g.WATCH_CHILDREN[str(eng)]
    r = _call("POST", "/api/swarm/watch/stop", {"eng": "x"})
    assert r["code"] == 200 and r["data"]["stopping"] is True
    for _ in range(50):
        if str(eng) not in g.WATCH_CHILDREN:
            break
        time.sleep(0.05)
    assert str(eng) not in g.WATCH_CHILDREN and entry["proc"].poll() is not None
    assert (eng / "swarm" / "watch.stop").exists()


def test_watch_argv_guard_refuses_attended_or_other_commands(eng):
    import sys
    ok = [sys.executable, "-m", "axoltek.swarm", "watch", str(eng), "--speed", "gentle", "--ai", "off"]
    assert g.wch_argv_ok(ok, str(eng))
    assert not g.wch_argv_ok(ok + ["--attended"], str(eng))
    assert not g.wch_argv_ok(ok + ["--ticket-key-stdin"], str(eng))
    assert not g.wch_argv_ok(["cmd.exe", "/c", "x"], str(eng))
    assert not g.wch_argv_ok([sys.executable, "-m", "axoltek.swarm", "run", str(eng)], str(eng))
    assert g.alr_argv_ok([sys.executable, "-m", "axoltek.alerting", "serve", "--bind", "127.0.0.1"])
    assert not g.alr_argv_ok([sys.executable, "-m", "axoltek.alerting", "serve", "--bind", "0.0.0.0"])


def test_watchdog_kills_a_stale_child(eng, fakes):
    fw = pytest.importorskip("axoltek.swarm.fixtures_watch")
    _enable()
    r = _call("POST", "/api/swarm/watch/start", {"eng": "x", "confirm": True})
    assert r["code"] == 200
    entry = g.WATCH_CHILDREN[str(eng)]
    assert g.wch_watchdog_tick() == []                      # fresh (no heartbeat file yet, or a fresh one)
    fw.make_demo_watch(eng, stale=True)
    assert g.wch_watchdog_tick() == [str(eng)]
    assert entry["proc"].poll() is not None and str(eng) not in g.WATCH_CHILDREN
    v = _call("GET", "/api/swarm/watch?eng=x")["data"]
    assert v["state"] == "killed" and v["watchdog_killed"] is True
    assert any("safety check" in x for x in LOGS)


def test_emergency_stop_and_exit_end_every_child(eng, fakes):
    _enable()
    fw = pytest.importorskip("axoltek.swarm.fixtures_watch")
    fw.make_demo_alert_setup(eng)
    assert _call("POST", "/api/swarm/watch/start", {"eng": "x", "confirm": True})["code"] == 200
    r = _call("POST", "/api/swarm/alerts/start", {"eng": "x"})
    assert r["code"] == 200 and r["data"]["started"] is True, r
    procs = [g.WATCH_CHILDREN[str(eng)]["proc"], g.ALERT_CHILDREN[str(eng)]["proc"]]
    g.swarm_children_stop("Emergency Stop")
    assert not g.WATCH_CHILDREN and not g.ALERT_CHILDREN
    assert all(p.poll() is not None for p in procs)
    assert any(x.startswith("Emergency Stop:") for x in LOGS)
    src = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    assert 'swarm_children_stop("Emergency Stop")' in src and 'swarm_children_stop("GUI shutting down")' in src


# ---------------------------------------------------------------------------------------- Windows task ---
def test_schedule_needs_confirm_name_and_valid_values(eng, fakes):
    _enable()
    base = {"eng": "x", "confirm": True, "cadence": "daily", "time": "02:00", "by": FIRST}
    for body, key in ((dict(base, confirm=False), "wch.api.confirm_required"),
                      (dict(base, cadence="hourly"), "wch.api.bad_cadence"),
                      (dict(base, time="25:00"), "wch.api.bad_time"),
                      (dict(base, by=""), "wch.api.name_required")):
        r = _call("POST", "/api/swarm/watch/schedule", body)
        assert r["code"] == 400 and r["data"]["error_key"] == key, (body, r)
    assert _outbox(fakes["task_outbox"]) == []


def test_schedule_register_and_remove_only_through_the_fake_runner(eng, fakes):
    _enable()
    r = _call("POST", "/api/swarm/watch/schedule",
              {"eng": "x", "confirm": True, "cadence": "weekly", "time": "03:30", "by": FIRST})
    assert r["code"] == 200 and r["data"]["registered"] is True, r
    assert r["data"]["cadence"] == "weekly" and r["data"]["time"] == "03:30"
    calls = _outbox(fakes["task_outbox"])
    assert calls, "the fake runner was not used"
    flat = json.dumps(calls)
    assert "/RU" not in flat or "/RP" not in flat                  # never a stored password
    assert "--attended" not in flat and "HIGHEST" not in flat.upper()
    assert _call("GET", "/api/swarm/watch?eng=x")["data"]["settings"]["schedule"]["on"] is True
    r = _call("POST", "/api/swarm/watch/unschedule", {"eng": "x"})
    assert r["code"] == 200 and r["data"]["registered"] is False, r
    assert _call("GET", "/api/swarm/watch?eng=x")["data"]["settings"]["schedule"]["on"] is False


def test_schedule_refused_off_windows(eng, fakes, monkeypatch):
    from axoltek.swarm import schedule as _schedule
    monkeypatch.setattr(_schedule, "_is_windows", lambda os_name=None: False)
    _enable()
    r = _call("POST", "/api/swarm/watch/schedule",
              {"eng": "x", "confirm": True, "cadence": "daily", "time": "02:00", "by": FIRST})
    assert r["code"] == 409 and r["data"]["error_key"] == "wch.api.unsupported_os", r
    assert _outbox(fakes["task_outbox"]) == []                       # the runner is never reached


# ------------------------------------------------------------------------------------------------ alerts ---
def test_alert_setup_two_people_topic_never_logged(eng, fakes):
    r = _call("POST", "/api/swarm/alerts/approver",
              {"eng": "x", "slot": "first", "name": FIRST, "serverUrl": "https://ntfy.example.org"})
    assert r["code"] == 200 and r["data"]["saved"] is True, r
    topic = r["data"]["phoneSetup"]["topic"]
    assert len(topic) >= 8
    r = _call("POST", "/api/swarm/alerts/approver",
              {"eng": "x", "slot": "second", "name": FIRST, "serverUrl": "https://ntfy.example.org"})
    assert r["code"] == 409 and r["data"]["error_key"] == "alr.api.same_person"
    r = _call("POST", "/api/swarm/alerts/approver", {"eng": "x", "slot": "second", "name": "x"})
    assert r["code"] == 400 and r["data"]["error_key"] in ("alr.api.name_required", "alr.api.not_real_name")
    r = _call("POST", "/api/swarm/alerts/approver", {"eng": "x", "slot": "third", "name": SECOND})
    assert r["code"] == 400 and r["data"]["error_key"] == "alr.api.bad_slot"
    r = _call("POST", "/api/swarm/alerts/approver",
              {"eng": "x", "slot": "second", "name": SECOND, "serverUrl": "https://ntfy.example.org"})
    assert r["code"] == 200
    second = r["data"]["approverId"]
    r = _call("GET", "/api/swarm/alerts/phone-setup?eng=x&approverId=" + second)
    assert r["code"] == 200 and r["data"]["phoneSetup"]["server_url"] == "https://ntfy.example.org"
    view = _call("GET", "/api/swarm/alerts/setup?eng=x")["data"]
    assert len(view["approvers"]) == 2 and "topic" not in json.dumps(view)
    assert topic not in json.dumps(view)
    assert not any(topic in x for x in LOGS) and not any(r["data"]["phoneSetup"]["topic"] in x for x in LOGS)
    r = _call("POST", "/api/swarm/alerts/public-url", {"eng": "x", "url": "ftp://x"})
    assert r["code"] == 400 and r["data"]["error_key"] == "alr.api.bad_url"
    r = _call("POST", "/api/swarm/alerts/public-url", {"eng": "x", "url": "https://alerts.example.org"})
    assert r["code"] == 200 and r["data"]["public_base_url"] == "https://alerts.example.org"
    r = _call("POST", "/api/swarm/alerts/approver/remove", {"eng": "x", "approverId": second})
    assert r["code"] == 200 and len(r["data"]["approvers"]) == 1


def test_alert_service_start_stop_and_test_message(eng, fakes, monkeypatch):
    r = _call("POST", "/api/swarm/alerts/start", {"eng": "x"})
    assert r["code"] == 409 and r["data"]["error_key"] == "alr.api.not_ready"
    assert "swarm.alertsetup.problem.no_approvers" in r["data"]["problems"]
    fw = pytest.importorskip("axoltek.swarm.fixtures_watch")
    fw.make_demo_alert_setup(eng)
    r = _call("POST", "/api/swarm/alerts/start", {"eng": "x"})
    assert r["code"] == 200 and r["data"]["gui_child"] is True, r
    argv = _outbox(fakes["launch_outbox"])[-1]
    argv = argv["argv"] if isinstance(argv, dict) else argv
    assert argv[1:4] == ["-m", "axoltek.alerting", "serve"]
    r = _call("POST", "/api/swarm/alerts/start", {"eng": "x"})
    assert r["code"] == 409 and r["data"]["error_key"] == "alr.api.already_running"
    r = _call("POST", "/api/swarm/alerts/stop", {"eng": "x"})
    assert r["code"] == 200 and r["data"]["stopped"] is True
    r = _call("POST", "/api/swarm/alerts/stop", {"eng": "x"})
    assert r["code"] == 409 and r["data"]["error_key"] == "alr.api.not_running"
    monkeypatch.setattr(g, "APR_SERVICE_PROBE", lambda eng: True)
    # A service the app did not start is asked to stop through its stop file (review fix: no orphan service).
    from axoltek.alerting.__main__ import stop_file
    r = _call("POST", "/api/swarm/alerts/stop", {"eng": "x"})
    assert r["code"] == 200 and r["data"]["stopping"] is True, r
    assert stop_file(eng).is_file()
    sent = []
    monkeypatch.setattr(g, "APR_COSIGN_SEND", lambda channel, msg: sent.append(msg) or {"ok": True})
    r = _call("POST", "/api/swarm/alerts/test", {"eng": "x", "approverId": "approver-second"})
    assert r["code"] == 200 and r["data"]["sent"] is True, r
    assert sent


# ------------------------------------------------------------------------------------------------ import ---
def test_import_good_file_then_listed(eng):
    pytest.importorskip("axoltek.swarm.ingest")
    data = (LOGS_DIR / "zeek-conn.log").read_bytes()
    r, _ = _upload("/api/swarm/import-log?eng=x", data, name="zeek%20conn.log")
    assert r["code"] == 200 and r["data"]["ok"] is True and r["data"]["kind"] == "zeek-conn", r
    assert r["data"]["records"] > 0 and r["data"]["import_id"].startswith("IMP-")
    lst = _call("GET", "/api/swarm/imports?eng=x")["data"]
    assert lst["available"] is True and lst["items"][0]["filename"] == "zeek conn.log"
    assert lst["max_bytes"] == 64 * 1024 * 1024
    assert any("only read, never run" in x for x in LOGS)


def test_import_hostile_and_bad_requests_refused(eng):
    pytest.importorskip("axoltek.swarm.ingest")
    r, _ = _upload("/api/swarm/import-log?eng=x", (LOGS_DIR / "not-a-log.txt").read_bytes(), name="not-a-log.txt")
    assert r["code"] == 422 and r["data"]["error_key"] in ("imp.api.unrecognised", "imp.api.parse_error"), r
    r, h = _upload("/api/swarm/import-log?eng=x", b"", name="x.log")
    assert r["code"] == 400 and r["data"]["error_key"] == "imp.api.empty"
    r, h = _upload("/api/swarm/import-log?eng=x", b"x", length=64 * 1024 * 1024 + 1)
    assert r["code"] == 413 and r["data"]["error_key"] == "imp.api.too_large"
    h.rfile.read.assert_not_called()                        # the length is checked before anything is read
    r, h = _upload("/api/swarm/import-log?eng=x&kind=exe", b"data")
    assert r["code"] == 400 and r["data"]["error_key"] == "imp.api.bad_kind"
    h.rfile.read.assert_not_called()
    r, h = _upload("/api/swarm/import-log?eng=x", b"data", ctype="application/json")
    assert r["code"] == 400 and r["data"]["error_key"] == "imp.api.bad_value"
    assert g.imp_filename("..%2F..%2Fevil.exe") == "evil.exe"
    assert g.imp_filename("a%0Ab<c>.log") == "abc.log"
    lst = _call("GET", "/api/swarm/imports?eng=x")["data"]
    assert lst["items"] == []


def test_routes_are_wired():
    assert set(g.SWARM_WATCH_GET_ROUTES) == {
        "/api/swarm/routes", "/api/swarm/coverage", "/api/swarm/watcher", "/api/swarm/tarpit", "/api/swarm/watch",
        "/api/swarm/watch/schedule", "/api/swarm/alerts/setup", "/api/swarm/alerts/phone-setup",
        "/api/swarm/imports"}
    assert set(g.SWARM_WATCH_POST_ROUTES) == {
        "/api/swarm/watch/settings", "/api/swarm/watch/start", "/api/swarm/watch/stop", "/api/swarm/watch/schedule",
        "/api/swarm/watch/unschedule", "/api/swarm/alerts/approver", "/api/swarm/alerts/approver/remove",
        "/api/swarm/alerts/public-url", "/api/swarm/alerts/start", "/api/swarm/alerts/stop",
        "/api/swarm/alerts/test", "/api/swarm/alerts/new-code", "/api/swarm/alerts/reset-settings"}
    assert g.WATCH_LAUNCH is None and g.ALERT_SVC_LAUNCH is None and g.WATCH_TASK_RUNNER is None
