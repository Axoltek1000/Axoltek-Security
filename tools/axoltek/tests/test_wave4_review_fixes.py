# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 4 review fixes: one regression test per confirmed reviewer finding.

* a hung watch pass is noticed even while the heartbeat thread keeps beating (view, GUI watchdog, own watchdog);
* alert floods are coalesced, spaced and capped per day (no event pass per alert);
* a stale ``watch.stop`` from an earlier child does not stop a new one; a fresh one does and is then removed;
* identical light passes are skipped once settled (no blackboard growth while nothing changes);
* watch passes keep their own status/summary files and never replace the person's run in the report;
* trigger cursors: a large unchanged inventory never fires again; a half-written alert line waits for its end;
* switching watch mode off stops the child ("off") and removes this app's Windows task (fake runner only);
* the second person's phone code is shown once; a new code withdraws co-sign links already sent;
* "Reset alert settings" repairs settings that have no form, keeping people and execution;
* the alert service stops on its stop file or when the app is gone; children die with the app (Job Object).

Synthetic data only (example names, RFC 5737 / RFC 1918 addresses). Nothing is contacted, no scheduled task is
registered, no setting of this computer is changed; the only process started is a short-lived python sleep that is
ended by closing its own Job Object.
"""
import json
import os
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

import gui_server as g
from axoltek.swarm import alert_setup, cosign, report_view, schedule, triggers, views, watch
from axoltek.swarm.stateio import atomic_write, iso

from test_wave4_gui_console import FIRST, SECOND, _call, _enable, _outbox, eng, fakes  # noqa: F401 (fixtures)


# ------------------------------------------------------------------------------------------------ helpers ---
def _mini(tmp_path, name="eng-w4fix", allowed=True):
    e = tmp_path / name
    e.mkdir()
    (e / "scope.json").write_text("{}", encoding="utf-8")
    if allowed:
        watch.set_allowed(e, True, by="test")
    return e


class Fake:
    """A stand-in conductor: records the pass mode, optionally blocks (a hung pass) until released."""

    def __init__(self, log, cfg, block=None):
        self.log, self.cfg, self.block = log, cfg, block
        self.warden = SimpleNamespace(halt=threading.Event())
        self.run_id = "r-" + str(len(log))
        self.stop_reason = None
        self.ctx = None

    def run(self):
        self.log.append(self.cfg.mode)
        if self.block is not None:
            self.block.wait(10)
        return 0


def _factory(log, block=None):
    return lambda eng, cfg: Fake(log, cfg, block)


def _watch_doc(e, **kw):
    doc = {"schema": "axoltek.swarm.watch/1", "pid": os.getpid(), "watch_id": "W-test", "state": "working",
           "started_at": iso(datetime.now(timezone.utc)), "heartbeat_at": iso(datetime.now(timezone.utc)),
           "kill_after_s": 60, "current": None, "counts": {}, "next": {}, "stop_reason": None}
    doc.update(kw)
    (e / "swarm").mkdir(exist_ok=True)
    atomic_write(e / "swarm" / "watch.json", doc)


# ---------------------------------------------------------------------------------- 1. hung pass -----------
def test_view_marks_a_hung_pass_stale_even_with_a_fresh_heartbeat(tmp_path):
    e = _mini(tmp_path)
    now = datetime.now(timezone.utc)
    _watch_doc(e, current={"kind": "light", "started_at": iso(now - timedelta(seconds=120))})
    v = views.get_watch(e)
    assert v["stale"] is True and v["state"] == "stale" and v["pass_age_s"] >= 119
    _watch_doc(e, current={"kind": "light", "started_at": iso(now - timedelta(seconds=10))})
    assert views.get_watch(e)["stale"] is False


def test_gui_watchdog_ends_a_child_whose_pass_hangs(eng, monkeypatch):
    now = datetime.now(timezone.utc)
    _watch_doc(eng, current={"kind": "light", "started_at": iso(now - timedelta(seconds=600))})
    killed = []
    entry = {"proc": "fake"}
    g.WATCH_CHILDREN[str(eng)] = entry
    monkeypatch.setattr(g, "_child_alive", lambda en: True)
    monkeypatch.setattr(g, "_child_kill", lambda en: killed.append(en))
    assert g.wch_watchdog_tick() == [str(eng)]
    assert killed == [entry] and str(eng) not in g.WATCH_CHILDREN
    assert json.loads((eng / "swarm" / "watch.json").read_text(encoding="utf-8"))["state"] == "killed"


def test_the_child_ends_itself_when_a_pass_never_returns(tmp_path):
    e = _mini(tmp_path)
    block = threading.Event()
    codes, log = [], []

    def hard_exit(code):
        codes.append(code)
        block.set()                                      # stands in for the process ending
    loop = watch.WatchLoop(e, once=True, conductor_factory=_factory(log, block), tick_s=0.02, heartbeat_s=0.05,
                           pass_limit_s=0.2, pass_grace_s=0.2, hard_exit=hard_exit)
    assert loop.run() == watch.EXIT_ERROR
    assert codes == [watch.EXIT_ERROR]
    doc = json.loads((e / "swarm" / "watch.json").read_text(encoding="utf-8"))
    assert doc["state"] == "killed" and doc["stop_reason"] == "watchdog"


# ------------------------------------------------------------------------------------- 2. alert floods -------
def _flood(monkeypatch):
    calls = {"n": 0}

    def detect(eng, state, now=None, cache_dir=None):
        calls["n"] += 1
        t = {"kind": "alert", "at": iso(datetime.now(timezone.utc)),
             "msg": {"key": "swarm.trigger.alert", "params": {"count": 1}}, "assets": ["192.0.2.10"]}
        return [t], {"initialised": True}
    monkeypatch.setattr(triggers, "detect", detect)
    return calls


def _run_for(loop, seconds, until=None):
    """Run the loop for `seconds`; with `until`, keep going (up to 15 s) until it is true, so a slow CI machine
    still sees enough ticks."""
    t = threading.Thread(target=loop.run)
    t.start()
    time.sleep(seconds)
    deadline = time.monotonic() + 15
    while until is not None and not until() and time.monotonic() < deadline:
        time.sleep(0.05)
    loop.stop_evt.set()
    t.join(10)
    assert not t.is_alive()


def test_an_alert_flood_gives_one_event_pass_within_the_gap(tmp_path, monkeypatch):
    e = _mini(tmp_path)
    calls = _flood(monkeypatch)
    log = []
    loop = watch.WatchLoop(e, conductor_factory=_factory(log), tick_s=0.02, heartbeat_s=0.05,
                           light_every_s=3600, event_gap_s=300)
    _run_for(loop, 1.0, until=lambda: calls["n"] > 10)
    assert calls["n"] > 10                               # the flood kept coming
    assert log.count("watch-event") == 1                 # ...but only one event pass ran
    assert len(loop.pending) <= 1                        # later alerts were merged into one waiting trigger


def test_event_passes_stop_at_the_daily_cap_and_the_rest_are_counted(tmp_path, monkeypatch):
    e = _mini(tmp_path)
    _flood(monkeypatch)
    log = []
    loop = watch.WatchLoop(e, conductor_factory=_factory(log), tick_s=0.02, heartbeat_s=0.05,
                           light_every_s=3600, event_gap_s=0, event_daily_cap=3)
    _run_for(loop, 1.0)
    assert log.count("watch-event") == 3
    assert views.get_watch(e)["counts"]["suppressed"] > 0


# ------------------------------------------------------------------------------------- 3. stale stop file ----
def test_an_old_stop_request_does_not_stop_a_new_child_and_is_removed(tmp_path):
    e = _mini(tmp_path)
    old = datetime.now(timezone.utc) - timedelta(hours=2)
    atomic_write(watch.stop_path(e), {"by": "gui", "at": iso(old)})
    log = []
    loop = watch.WatchLoop(e, once=True, conductor_factory=_factory(log), tick_s=0.02, heartbeat_s=0.05)
    assert loop.run() == watch.EXIT_OK and loop.passes == 1 and log == ["watch-light"]
    assert not watch.stop_path(e).exists()


def test_a_stop_request_for_another_child_is_ignored(tmp_path):
    e = _mini(tmp_path)
    atomic_write(watch.stop_path(e), {"by": "gui", "at": iso(datetime.now(timezone.utc)), "target": "W-other"})
    log = []
    loop = watch.WatchLoop(e, once=True, conductor_factory=_factory(log), tick_s=0.02, heartbeat_s=0.05)
    assert loop.run() == watch.EXIT_OK and log == ["watch-light"]


def test_a_fresh_stop_request_is_honoured_then_removed(tmp_path):
    e = _mini(tmp_path)
    atomic_write(watch.stop_path(e), {"by": "gui", "at": iso(datetime.now(timezone.utc))})
    log = []
    loop = watch.WatchLoop(e, once=True, conductor_factory=_factory(log), tick_s=0.02, heartbeat_s=0.05)
    assert loop.run() == watch.EXIT_OK and log == []
    assert views.get_watch(e)["stop_reason"] == "requested"
    assert not watch.stop_path(e).exists()


# ---------------------------------------------------------------------------- 4. unchanged light passes ------
def test_identical_light_passes_are_skipped_once_settled(tmp_path):
    e = _mini(tmp_path)
    t = {"now": datetime.now(timezone.utc)}

    def now_fn():
        t["now"] += timedelta(seconds=2)
        return t["now"]
    log = []
    loop = watch.WatchLoop(e, conductor_factory=_factory(log), now_fn=now_fn, tick_s=0.02, heartbeat_s=0.05,
                           light_every_s=1, sweep_every_s=1e9, full_every_s=1e9, light_recheck_s=1e9, max_passes=4)
    assert loop.run() == watch.EXIT_OK and loop.passes == 4
    assert log == ["watch-light", "watch-light"]          # two real passes settle, then nothing new: skipped
    assert views.get_watch(e)["counts"]["light_skipped"] == 2
    # A new child keeps the settled state: nothing changed -> skipped; a changed input -> a real pass.
    log2 = []
    assert watch.WatchLoop(e, once=True, conductor_factory=_factory(log2), tick_s=0.02, heartbeat_s=0.05,
                           light_recheck_s=1e9).run() == watch.EXIT_OK
    assert log2 == []
    (e / "findings").mkdir(exist_ok=True)
    (e / "findings" / "new-finding.json").write_text("{}", encoding="utf-8")
    assert watch.WatchLoop(e, once=True, conductor_factory=_factory(log2), tick_s=0.02, heartbeat_s=0.05,
                           light_recheck_s=1e9).run() == watch.EXIT_OK
    assert log2 == ["watch-light"]


# ------------------------------------------------------------------- 5. person's run stays the person's ------
def test_watch_passes_use_their_own_status_and_summary_files(tmp_path):
    from axoltek.swarm.orchestrator import Conductor, RunConfig
    e = _mini(tmp_path)
    assert Conductor(e, RunConfig(watch=True))._file_name("status.json") == "watch-status.json"
    assert Conductor(e, RunConfig())._file_name("summary.json") == "summary.json"


def test_report_section_uses_the_persons_run_not_a_later_watch_pass():
    def started(rid, mode):
        return {"run_id": rid, "kind": "run", "msg": {"key": "swarm.msg.run_started"}, "data": {"mode": mode}}
    recs = [started("A", "per_run"), {"run_id": "A", "kind": "fact"},
            started("B", "watch-light"), {"run_id": "B", "kind": "fact"},
            {"run_id": "C", "kind": "fact"}]                 # the watch child's own decision notes
    assert report_view._person_run_id(recs) == "A"
    assert report_view._person_run_id([{"run_id": "X", "kind": "fact"}]) == "X"


# ------------------------------------------------------------------------------------------ 6. triggers -------
def test_a_large_unchanged_inventory_never_fires_again(tmp_path):
    e = tmp_path / "eng-big"
    (e / "assets").mkdir(parents=True)
    hosts = [{"ip": f"10.{i // 250}.{i % 250}.1", "ports": [22, 443]} for i in range(5500)]
    (e / "assets" / "inventory.json").write_text(json.dumps({"hosts": hosts}), encoding="utf-8")
    first, st = triggers.detect(e, None)
    assert first == [] and len(st["inventory"]) > triggers.MAX_SEEN
    for _ in range(2):
        again, st = triggers.detect(e, st)
        assert [t for t in again if t["kind"] in ("new_device", "new_port")] == []
    hosts.append({"ip": "10.200.0.1", "ports": [80]})
    (e / "assets" / "inventory.json").write_text(json.dumps({"hosts": hosts}), encoding="utf-8")
    new, st = triggers.detect(e, st)
    assert [t["assets"] for t in new if t["kind"] == "new_device"] == [["10.200.0.1"]]


def test_a_half_written_alert_line_waits_for_its_end(tmp_path):
    e = tmp_path / "eng-alerts"
    (e / "alerts").mkdir(parents=True)
    f = e / "alerts" / "events-20261206.jsonl"
    f.write_text("", encoding="utf-8")
    _, st = triggers.detect(e, None)
    with open(f, "a", encoding="utf-8", newline="\n") as fh:
        fh.write('{"event_class": "port_scan", "src_ip": "192.0.2.5"')
    found, st = triggers.detect(e, st)
    assert [t for t in found if t["kind"] == "alert"] == []
    with open(f, "a", encoding="utf-8", newline="\n") as fh:
        fh.write("}\n")
    found, st = triggers.detect(e, st)
    assert [str(t["msg"]["params"]["count"]) for t in found if t["kind"] == "alert"] == ["1"]
    found, st = triggers.detect(e, st)
    assert [t for t in found if t["kind"] == "alert"] == []


def test_old_line_count_cursors_take_a_fresh_alert_baseline(tmp_path):
    e = tmp_path / "eng-old"
    (e / "alerts").mkdir(parents=True)
    (e / "alerts" / "events-20261206.jsonl").write_text('{"event_class": "port_scan"}\n' * 3, encoding="utf-8")
    found, st = triggers.detect(e, {"initialised": True, "alerts": {"events-20261206.jsonl": 1}})
    assert [t for t in found if t["kind"] == "alert"] == [] and st["alerts_unit"] == "bytes"


# ------------------------------------------------------------------------------- 7. watch off, Windows task --
def test_watch_switched_off_stops_the_child_with_reason_off(tmp_path):
    e = _mini(tmp_path, allowed=False)
    log = []
    assert watch.WatchLoop(e, once=True, conductor_factory=_factory(log)).run() == watch.EXIT_OK
    assert log == [] and views.get_watch(e)["stop_reason"] == "off"


def test_switching_watch_off_removes_the_windows_task(eng, fakes):
    _enable()
    assert watch.is_allowed(eng)
    r = _call("POST", "/api/swarm/watch/schedule",
              {"eng": "x", "confirm": True, "cadence": "daily", "time": "02:00", "by": FIRST})
    assert r["code"] == 200 and r["data"]["registered"] is True, r
    r = _call("POST", "/api/swarm/watch/settings", {"eng": "x", "enabled": False})
    assert r["code"] == 200 and r["data"]["task"] == "removed", r
    assert any("/Delete" in (c.get("argv") or []) for c in _outbox(fakes["task_outbox"]))
    assert watch.is_allowed(eng) is False


def test_schedule_status_does_not_ask_windows_without_a_recorded_task(tmp_path):
    e = _mini(tmp_path)

    def runner(*a, **k):
        raise AssertionError("schtasks was asked although this app never registered a task")
    st = schedule.status(e, runner=runner)
    assert st["ok"] is True and st["registered"] is False


def test_lane_a_stop_reason_STOP_is_shown_as_stop(eng):
    _watch_doc(eng, state="stopped", stop_reason="STOP")
    assert '"stop_reason": "stop"' in json.dumps(g.wch_view(str(eng)))


# ------------------------------------------------------------------------- 8. second person's phone code -----
def test_second_persons_code_is_shown_once_and_a_new_code_revokes_sent_links(tmp_path):
    e = tmp_path / "eng-alr"
    e.mkdir()
    t0 = datetime(2026, 12, 6, 9, 0, tzinfo=timezone.utc)
    a = alert_setup.save_approver(e, slot="first", name=FIRST, server_url="https://ntfy.example.org", now=t0)
    b = alert_setup.save_approver(e, slot="second", name=SECOND, server_url="https://ntfy.example.org", now=t0)
    assert a["ok"] and b["ok"] and b["phone_setup"]["topic"]
    first_id, second_id, topic = a["approver_id"], b["approver_id"], b["phone_setup"]["topic"]
    assert alert_setup.phone_setup(e, second_id, now=t0 + timedelta(minutes=5))["ok"]
    late = alert_setup.phone_setup(e, second_id, now=t0 + timedelta(minutes=11))
    assert late["ok"] is False and late["error"] == "shown_once"
    assert alert_setup.phone_setup(e, first_id, now=t0 + timedelta(days=1))["ok"]       # the first person: always
    again = alert_setup.save_approver(e, slot="second", name=SECOND, server_url="https://ntfy.example.org",
                                      now=t0 + timedelta(minutes=20))
    assert again["ok"] and again["phone_setup"] is None and again["shown_once"] is True
    data = cosign._load(e)
    data["requests"]["req-1"] = {"approver_id": second_id, "state": "sent", "card_id": "card-1"}
    cosign._save(e, data)
    nc = alert_setup.new_code(e, second_id, now=t0 + timedelta(minutes=21))
    assert nc["ok"] and nc["phone_setup"]["topic"] != topic
    assert cosign._load(e)["requests"]["req-1"]["state"] == "refused"
    assert alert_setup.phone_setup(e, second_id, now=t0 + timedelta(minutes=22))["ok"]


def test_gui_second_person_phone_code_after_the_window_answers_shown_once(eng, monkeypatch):
    real = alert_setup.phone_setup
    r = _call("POST", "/api/swarm/alerts/approver", {"eng": "x", "slot": "first", "name": FIRST})
    assert r["code"] == 200
    r = _call("POST", "/api/swarm/alerts/approver", {"eng": "x", "slot": "second", "name": SECOND})
    assert r["code"] == 200 and r["data"]["phoneSetup"]["topic"], r
    second = r["data"]["approverId"] if "approverId" in r["data"] else "approver-second"
    later = datetime.now(timezone.utc) + timedelta(hours=1)
    monkeypatch.setattr(alert_setup, "phone_setup", lambda en, aid, now=None: real(en, aid, now=later))
    r = _call("GET", "/api/swarm/alerts/phone-setup?eng=x&approverId=" + second)
    assert r["code"] == 409 and r["data"]["error_key"] == "alr.api.shown_once", r
    r = _call("POST", "/api/swarm/alerts/new-code", {"eng": "x", "approverId": second})
    assert r["code"] == 400 and r["data"]["error_key"] == "alr.api.confirm_required"
    r = _call("POST", "/api/swarm/alerts/new-code", {"eng": "x", "approverId": second, "confirm": True})
    assert r["code"] == 200 and r["data"]["phoneSetup"]["topic"]


# --------------------------------------------------------------------------------- 9. reset alert settings ---
def test_reset_alert_settings_repairs_what_has_no_form_and_keeps_people(tmp_path):
    from axoltek.alerting import config as acfg
    fw = pytest.importorskip("axoltek.swarm.fixtures_watch")
    e = tmp_path / "eng-reset"
    fw.make_demo_alert_setup(e)

    def breaks(raw):
        raw.setdefault("service", {})["trustedProxies"] = ["not-an-address"]
        raw.setdefault("execution", {})["live"] = False
    acfg.update_raw(e, breaks)
    before = json.loads(acfg.config_path(e).read_text(encoding="utf-8"))
    res = alert_setup.reset_settings(e)
    assert res["ok"] and "swarm.alertsetup.problem.service_setting" in res["fixed"]
    after = json.loads(acfg.config_path(e).read_text(encoding="utf-8"))
    assert after["service"]["trustedProxies"] == []
    assert after["approvers"] == before["approvers"] and after["execution"] == before["execution"]


# ------------------------------------------------------------------------------- 10. no orphan children -------
def test_alert_service_stops_on_its_stop_file_or_when_the_app_is_gone(tmp_path, monkeypatch):
    from axoltek.alerting import __main__ as amain
    monkeypatch.setattr(amain, "WATCH_EVERY_S", 0.02)

    class Srv:
        def __init__(self):
            self.down = threading.Event()

        def shutdown(self):
            self.down.set()
    e = tmp_path / "eng-svc"
    e.mkdir()
    srv, done = Srv(), threading.Event()
    th = threading.Thread(target=amain._stop_watch, args=(e, srv, None, done), kwargs={"alive": lambda p: True})
    th.start()
    assert amain.request_stop(e, by="test")["ok"]
    assert srv.down.wait(5) and not amain.stop_file(e).exists()
    th.join(5)
    srv2, done2 = Srv(), threading.Event()
    th2 = threading.Thread(target=amain._stop_watch, args=(e, srv2, 4242, done2), kwargs={"alive": lambda p: False})
    th2.start()
    assert srv2.down.wait(5)
    th2.join(5)


def test_watch_child_stops_when_the_app_is_gone(tmp_path):
    e = _mini(tmp_path)
    log = []
    loop = watch.WatchLoop(e, conductor_factory=_factory(log), tick_s=0.02, heartbeat_s=0.05, light_every_s=3600,
                           parent_pid=4242, parent_alive=lambda pid: False)
    assert loop.run() == watch.EXIT_OK and loop.stop_reason == "requested"
    assert watch.watch_argv(e, python="python", parent_pid=4242)[-2:] == ["--parent-pid", "4242"]


@pytest.mark.skipif(os.name != "nt", reason="Windows Job Objects")
def test_children_in_the_app_job_end_when_the_job_handle_closes():
    job = g._win_kill_on_close_job()
    assert job
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert g._win_job_assign(job, proc) is True
        g._win_job_close(job)
        assert proc.wait(timeout=15) is not None
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(5)
