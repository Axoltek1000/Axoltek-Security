# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 4 lane A: watch triggers and the watch child (contract 5). Fake executors, fake conductors and hidden short
intervals only: nothing touches the network, the scheduler or any service, and no background process is started."""

import json
import shutil
import threading
import time
from pathlib import Path

import pytest

from axoltek.intel.cisa_kev import CisaKevCatalog
from axoltek.swarm import triggers, views, watch
from axoltek.swarm.blackboard import load_records, verify_blackboard
from axoltek.swarm.executors import Executors
from axoltek.swarm.explain import TRIGGER_KINDS, validate_message
from axoltek.swarm.orchestrator import Conductor, RunConfig
from axoltek.swarm.runlock import RunLock

FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "swarm"
LOGS = FIXTURES / "logs"
KEV = {"vulnerabilities": [{"cveID": "CVE-2099-0001", "vendorProject": "Example", "product": "Thing"}]}


def _estate(tmp_path, name="home"):
    e = tmp_path / name
    shutil.copytree(FIXTURES / name, e, ignore=shutil.ignore_patterns("golden-*.json"))
    watch.set_allowed(e, True, by="test")   # watch mode is opt-in (review fix): a person switched it on
    return e


class Net:
    """Records every would-be network call (the probe and the SafeScan runner are fakes)."""

    def __init__(self):
        self.calls = []

    def probe(self, pinned_ip, port, probe_type, payload, hostname, timeout_s):
        self.calls.append(("probe", pinned_ip, port))
        return {"ok": True, "status": "OK", "target": pinned_ip, "pinned_ip": pinned_ip, "port": port,
                "probe_type": probe_type, "banner": "example service", "metadata": {}}

    def safescan(self, argv, stdin, timeout, should_stop):
        self.calls.append(("safescan",))
        return 0, "Nmap done: 1 IP address (1 host up)", ""


def _factory(tmp_path, net, seen=None):
    def make(eng, cfg):
        if seen is not None:
            seen.append(cfg)
        return Conductor(eng, cfg, executors=Executors(probe_fn=net.probe, safescan_run=net.safescan),
                         kev_catalog=CisaKevCatalog.from_dict(KEV), cache_dir=tmp_path / "cache",
                         ownership_check=lambda ip: True, anchor=False)
    return make


# ------------------------------------------------------------------------------------- triggers ----
def _inventory(e):
    p = e / "assets" / "inventory.json"
    raw = json.loads(p.read_text(encoding="utf-8-sig"))
    return p, raw


def test_triggers_every_kind_once_and_no_double_fire_after_restart(tmp_path):
    e = _estate(tmp_path)
    first, state = triggers.detect(e, None)
    assert first == [] and state["initialised"]                       # the first look is the baseline only
    again, state = triggers.detect(e, json.loads(json.dumps(state)))
    assert again == []

    # alerts + decoy trip (a "test" event is ignored)
    (e / "alerts").mkdir(exist_ok=True)
    lines = [{"event_class": "port_scan", "dst_ip": "172.16.10.20"},
             {"event_class": "decoy_hit", "target": "172.16.10.40"},
             {"event_class": "test", "dst_ip": "172.16.10.20"}]
    (e / "alerts" / "events-20261201.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines) + "garbage\n",
                                                       encoding="utf-8")
    # KEV line for an inventory device (and one for a device we do not own: ignored)
    (e / "intel").mkdir(exist_ok=True)
    (e / "intel" / "kev-emergency.json").write_text(json.dumps({"items": [
        {"cve": "CVE-2099-0001", "asset": "172.16.10.20"}, {"cve": "CVE-2099-0002", "asset": "203.0.113.9"}]}),
        encoding="utf-8")
    # new device + new port on a known one
    p, raw = _inventory(e)
    hosts = raw if isinstance(raw, list) else raw["hosts"]
    hosts[0]["ports"] = list(hosts[0]["ports"]) + [8443]
    hosts.append({"ip": "172.16.10.99", "ports": [22], "services": ["22/ssh"], "class": "pc"})
    p.write_text(json.dumps(raw), encoding="utf-8")
    # an imported log
    from axoltek.swarm import ingest
    assert ingest.import_path(e, LOGS / "access.log")["ok"]
    # an agent-like identity in the tempo findings
    (e / "findings").mkdir(exist_ok=True)
    (e / "findings" / "tempo.json").write_text(json.dumps({"identities": [
        {"identity": "example-automation", "agent_tempo_score": 90}, {"identity": "person", "agent_tempo_score": 5}]}),
        encoding="utf-8")
    # a decision a person made in the app
    (e / "swarm").mkdir(exist_ok=True)
    (e / "swarm" / "hitl-decisions.jsonl").write_text('{"x": 1}\n', encoding="utf-8")

    found, state = triggers.detect(e, state)
    kinds = sorted(t["kind"] for t in found)
    assert kinds == sorted(k for k in TRIGGER_KINDS if k != "llm_spend")   # Wave 5 llm_spend: test_wave5_core_watch
    by = {t["kind"]: t for t in found}
    assert by["kev_delta"]["assets"] == ["172.16.10.20"]
    assert by["new_device"]["assets"] == ["172.16.10.99"]
    assert by["new_port"]["assets"] == [hosts[0]["ip"]]
    assert "172.16.10.20" in by["alert"]["assets"]
    for t in found:
        assert validate_message(t["msg"]) is None and t["msg"]["key"] == "swarm.trigger." + t["kind"]
    assert triggers.needs_pass(found) and not triggers.needs_pass([by["decision"]])
    assert "172.16.10.99" in triggers.focus_assets(found)

    # "Restart": the cursors come back from disk, nothing fires twice.
    restored = json.loads(json.dumps(state))
    assert triggers.detect(e, restored)[0] == []
    # One more alert line -> exactly one alert trigger with count 1.
    with open(e / "alerts" / "events-20261201.jsonl", "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"event_class": "port_scan", "dst_ip": "172.16.10.20"}) + "\n")
    more, _ = triggers.detect(e, restored)
    assert [t["kind"] for t in more] == ["alert"] and more[0]["msg"]["params"]["count"] == "1"


def test_trigger_cursor_resets_when_file_replaced(tmp_path):
    e = _estate(tmp_path)
    (e / "alerts").mkdir()
    f = e / "alerts" / "events-20261202.jsonl"
    f.write_text("".join(json.dumps({"event_class": "port_scan"}) + "\n" for _ in range(5)), encoding="utf-8")
    _, st = triggers.detect(e, None)
    f.write_text(json.dumps({"event_class": "port_scan"}) + "\n", encoding="utf-8")       # shorter: replaced
    found, _ = triggers.detect(e, st)
    assert [t["kind"] for t in found] == ["alert"]


def test_trigger_hostile_files_never_crash(tmp_path):
    e = _estate(tmp_path)
    _, st = triggers.detect(e, None)
    (e / "alerts").mkdir()
    (e / "alerts" / "events-20261203.jsonl").write_bytes(b"\xff\xfe\x00{{{\n[1,2]\n\"x\"\n")
    (e / "alerts" / "not-events.jsonl").write_text(json.dumps({"event_class": "port_scan"}) + "\n")
    (e / "intel").mkdir()
    (e / "intel" / "kev-emergency.json").write_text(json.dumps({"items": [{"cve": "not a cve", "asset": "x"},
                                                                          "junk", {"cve": "CVE-2099-0003"}]}))
    (e / "findings").mkdir()
    (e / "findings" / "tempo.json").write_text(json.dumps({"identities": [{"agent_tempo_score": "high"}, 5]}))
    found, st2 = triggers.detect(e, st)
    assert all(t["kind"] in TRIGGER_KINDS for t in found)
    assert "kev_delta" not in {t["kind"] for t in found} and "agent_tempo" not in {t["kind"] for t in found}


# ------------------------------------------------------------------------------------ watch argv ----
def test_watch_argv_never_attended_or_ticket_key(tmp_path):
    for once in (False, True):
        argv = watch.watch_argv(tmp_path, python="py", speed="nope", ai="cloud", once=once)
        assert argv[:4] == ["py", "-m", "axoltek.swarm", "watch"]
        assert "--attended" not in argv and "--ticket-key-stdin" not in argv
        assert argv[argv.index("--speed") + 1] == "gentle" and argv[argv.index("--ai") + 1] == "off"
        assert ("--once" in argv) == once


def test_cli_watch_has_no_attended_flag(tmp_path, capsys):
    from axoltek.swarm.__main__ import main
    e = _estate(tmp_path)
    assert main(["watch", str(e), "--attended"]) == 2
    assert main(["watch", str(e), "--ticket-key-stdin"]) == 2
    assert main(["watch", str(tmp_path / "missing")]) == 2
    (e / "scope.json").unlink()
    assert main(["watch", str(e), "--once"]) == 2


def test_run_mode_watch_is_refused_outside_watch_child(tmp_path, capsys):
    from axoltek.swarm.__main__ import main
    e = _estate(tmp_path)
    for mode in ("watch", "watch-light", "watch-event"):
        assert main(["run", str(e), "--mode", mode, "--no-network"]) == 2
    net = Net()
    c = _factory(tmp_path, net)(e, RunConfig(mode="watch-light", no_network=True))       # watch flag missing
    assert c.run() == 2 and c.refuse_reason == "needs_person" and not net.calls


def test_watch_config_forces_unattended(tmp_path):
    e = _estate(tmp_path)
    cfg = RunConfig(mode="watch-light", attended=True, no_network=True)
    cfg.watch = True
    c = Conductor(e, cfg, ticket_key={"key_id": "k", "public_b64": "AAAA"}, anchor=False,
                  ownership_check=lambda ip: True)
    assert c.config.attended is False and c.ticket_key is None and c.config.apply_only is False


# ---------------------------------------------------------------------------------- watch child ----
def test_once_light_pass_no_network_no_tier2(tmp_path):
    e = _estate(tmp_path)
    for f in ("access.log", "zeek-conn.log", "sysmon-events.jsonl"):
        assert __import__("axoltek.swarm.ingest", fromlist=["x"]).import_path(e, LOGS / f)["ok"]
    net, seen = Net(), []
    loop = watch.WatchLoop(e, once=True, conductor_factory=_factory(tmp_path, net, seen), tick_s=0.02,
                           heartbeat_s=0.1)
    assert loop.run() == watch.EXIT_OK and loop.passes == 1 and loop.stop_reason == "requested"
    assert net.calls == []                                            # a light pass never touches the network
    assert len(seen) == 1 and seen[0].mode == "watch-light" and seen[0].no_network and not seen[0].attended
    assert seen[0].watch and seen[0].ai == "off"
    st = json.loads((e / "swarm" / "watch-status.json").read_text(encoding="utf-8"))
    assert st["mode"] == "watch-light" and st["attended"] is False
    recs, _ = load_records(e)
    assert verify_blackboard(e)["ok"]
    from axoltek.swarm import actions
    for r in recs:
        aid = r.get("action_id")
        if r["kind"] == "outcome" and aid in actions.REGISTRY:
            assert actions.REGISTRY[aid].tier == 1                    # nothing above Tier 1 was dispatched
        if aid in actions.REGISTRY and actions.REGISTRY[aid].tier > 1:
            assert r["kind"] == "decision" and r["status"] == "RECOMMENDED"
    w = views.get_watch(e)
    assert w["state"] == "stopped" and w["stop_reason"] == "requested" and w["counts"]["cycles"] == 1
    assert (e / "swarm" / "routes.json").is_file() and (e / "swarm" / "coverage.json").is_file()
    assert (e / "swarm" / "watcher.json").is_file()


def test_watch_loop_tarpit_files_and_recommendation_only(tmp_path):
    from axoltek.swarm import ingest
    e = _estate(tmp_path)
    for f in ("access.log", "cloudtrail-burst.json", "sysmon-events.jsonl", "zeek-conn.log"):
        assert ingest.import_path(e, LOGS / f)["ok"]
    net = Net()
    loop = watch.WatchLoop(e, conductor_factory=_factory(tmp_path, net), tick_s=0.02, heartbeat_s=0.1,
                           light_every_s=1, max_passes=6)
    assert loop.run() == watch.EXIT_OK and loop.passes == 6 and net.calls == []
    wt = views.get_watcher(e)
    assert wt["agentic_alerts"] >= 1 and wt["scanner_clients"] >= 1 and wt["beacons"] >= 1
    assert wt["agent_like_identities"] >= 1
    assert wt["tarpit_files"]
    for rel in wt["tarpit_files"]:
        text = (e / rel).read_text(encoding="utf-8")
        assert "REVIEW BEFORE DEPLOY" in text
    recs, _ = load_records(e)
    applied = [r for r in recs if r.get("action_id") == "TARPIT-APPLY"]
    assert applied and all(r["kind"] == "decision" and r["status"] == "RECOMMENDED" for r in applied)
    # the same tarpit file is not written again on later passes
    written = [r for r in recs if r.get("action_id") == "TARPIT-CONFIG-FILE" and r["kind"] == "outcome"]
    assert len({r["asset"] for r in written}) == len(written)
    # each import is noted once, the detectors are not re-run while no new file of their kind arrived
    notes = [r for r in recs if r["kind"] == "fact" and (r.get("data") or {}).get("fact_key", "").startswith("import|")]
    assert len(notes) == 4
    assert sum(1 for r in recs if r.get("action_id") == "WATCH-BEACON" and r["kind"] == "outcome") == 1


class FakeWarden:
    def __init__(self):
        self.halt = threading.Event()


class FakeConductor:
    """Dispatches one step every 10 ms until its warden is halted (or ``steps`` are done)."""

    def __init__(self, log, *, steps=None, busy=0, run_s=None):
        self.warden = FakeWarden()
        self.run_id = "fake"
        self.stop_reason = None
        self.ctx = type("Ctx", (), {"cycle": 1})()
        self.log, self.steps, self.busy, self.run_s = log, steps, busy, run_s

    def run(self):
        if self.log["busy_left"] > 0:
            self.log["busy_left"] -= 1
            self.stop_reason = "lock_held"
            return 4
        n = 0
        while not self.warden.halt.is_set():
            self.log["dispatch"].append(time.monotonic())
            n += 1
            if self.steps is not None and n >= self.steps:
                break
            time.sleep(0.01)
        self.stop_reason = "stop_file" if self.warden.halt.is_set() else "completed"
        return 3 if self.warden.halt.is_set() else 0


def test_watch_stop_file_exits_within_two_seconds(tmp_path):
    e = _estate(tmp_path)
    log = {"dispatch": [], "busy_left": 0}
    loop = watch.WatchLoop(e, conductor_factory=lambda eng, cfg: FakeConductor(log), tick_s=0.02, heartbeat_s=0.05)
    box = {}
    t = threading.Thread(target=lambda: box.setdefault("rc", loop.run()))
    t.start()
    deadline = time.monotonic() + 5
    while not log["dispatch"] and time.monotonic() < deadline:
        time.sleep(0.01)
    assert log["dispatch"], "the pass never started"
    assert watch.request_stop(e, by="test")["ok"]
    asked = time.monotonic()
    t.join(5)
    assert not t.is_alive() and time.monotonic() - asked < 2.0
    assert box["rc"] == watch.EXIT_OK and loop.stop_reason == "requested"
    assert [d for d in log["dispatch"] if d > asked + 0.5] == []        # nothing dispatched after the stop
    w = views.get_watch(e)
    assert w["state"] == "stopped" and w["stop_reason"] == "requested"
    assert watch.clear_stop(e)["ok"] and not watch.stop_path(e).exists()


def test_engagement_stop_flag_exits_with_code_3(tmp_path):
    e = _estate(tmp_path)
    log = {"dispatch": [], "busy_left": 0}
    loop = watch.WatchLoop(e, conductor_factory=lambda eng, cfg: FakeConductor(log), tick_s=0.02, heartbeat_s=0.05)
    box = {}
    t = threading.Thread(target=lambda: box.setdefault("rc", loop.run()))
    t.start()
    deadline = time.monotonic() + 5
    while not log["dispatch"] and time.monotonic() < deadline:
        time.sleep(0.01)
    (e / "STOP").write_text("stop", encoding="utf-8")
    asked = time.monotonic()
    t.join(5)
    assert not t.is_alive() and time.monotonic() - asked < 2.0
    assert box["rc"] == watch.EXIT_STOP and loop.stop_reason == "STOP"
    assert views.get_watch(e)["stop_reason"] == "STOP"


def test_stop_before_start_writes_stopped_and_runs_nothing(tmp_path):
    e = _estate(tmp_path)
    watch.request_stop(e)
    log = {"dispatch": [], "busy_left": 0}
    loop = watch.WatchLoop(e, conductor_factory=lambda eng, cfg: FakeConductor(log), tick_s=0.02)
    assert loop.run() == watch.EXIT_OK and log["dispatch"] == [] and loop.passes == 0
    assert views.get_watch(e)["state"] == "stopped"


def test_busy_run_lock_is_skipped_and_counted(tmp_path):
    e = _estate(tmp_path)
    log = {"dispatch": [], "busy_left": 2}
    loop = watch.WatchLoop(e, once=True, conductor_factory=lambda eng, cfg: FakeConductor(log, steps=1),
                           tick_s=0.02, heartbeat_s=0.05)
    assert loop.run() == watch.EXIT_OK and loop.passes == 1
    w = views.get_watch(e)
    assert w["counts"]["skipped_busy"] == 2 and len(log["dispatch"]) == 1


def test_real_run_lock_held_skips_the_pass(tmp_path):
    e = _estate(tmp_path)
    (e / "swarm").mkdir(exist_ok=True)
    held = RunLock(e / "swarm" / "run.lock", "someone-else")
    assert held.acquire()
    net = Net()
    try:
        loop = watch.WatchLoop(e, once=True, conductor_factory=_factory(tmp_path, net), tick_s=0.02,
                               heartbeat_s=0.05, busy_retry_s=0.05)
        box = {}
        t = threading.Thread(target=lambda: box.setdefault("rc", loop.run()))
        t.start()
        deadline = time.monotonic() + 10
        while views.get_watch(e)["counts"]["skipped_busy"] < 1 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert views.get_watch(e)["counts"]["skipped_busy"] >= 1 and loop.passes == 0
    finally:
        held.release()
    t.join(30)
    assert not t.is_alive() and box["rc"] == watch.EXIT_OK and loop.passes == 1 and net.calls == []


def test_second_watch_child_exits_4_and_writes_nothing(tmp_path):
    e = _estate(tmp_path)
    (e / "swarm").mkdir(exist_ok=True)
    other = RunLock(e / "swarm" / "watch.lock", "W-other")
    assert other.acquire()
    try:
        log = {"dispatch": [], "busy_left": 0}
        loop = watch.WatchLoop(e, once=True, conductor_factory=lambda eng, cfg: FakeConductor(log, steps=1))
        assert loop.run() == watch.EXIT_BUSY
        assert not watch.watch_path(e).exists() and log["dispatch"] == []
    finally:
        other.release()


def test_broken_chain_refuses_to_watch(tmp_path):
    e = _estate(tmp_path)
    net = Net()
    assert _factory(tmp_path, net)(e, RunConfig(no_network=True)).run() == 0
    bb = e / "swarm" / "blackboard.jsonl"
    lines = bb.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[1])
    rec["status"] = "TAMPERED"
    lines[1] = json.dumps(rec)
    bb.write_text("\n".join(lines) + "\n", encoding="utf-8")
    log = {"dispatch": [], "busy_left": 0}
    loop = watch.WatchLoop(e, once=True, conductor_factory=lambda eng, cfg: FakeConductor(log, steps=1))
    assert loop.run() == watch.EXIT_CHAIN and log["dispatch"] == []
    assert views.get_watch(e)["stop_reason"] == "error"


def _read_live_watch(e, wait_s=5.0):
    """watch.json while the loop is still writing it. On Windows a read that lands in the instant the file is being
    replaced fails with PermissionError, so read it the way the product does (stateio.read_json never raises) and
    retry briefly."""
    from axoltek.swarm.stateio import read_json
    deadline = time.monotonic() + wait_s
    while True:
        doc = read_json(watch.watch_path(e))
        if doc is not None or time.monotonic() > deadline:
            return doc or {}
        time.sleep(0.02)


def test_heartbeat_moves_and_stale_detection(tmp_path):
    e = _estate(tmp_path)
    log = {"dispatch": [], "busy_left": 0}
    loop = watch.WatchLoop(e, conductor_factory=lambda eng, cfg: FakeConductor(log, steps=1), tick_s=0.02,
                           heartbeat_s=0.05, light_every_s=3600)
    t = threading.Thread(target=loop.run)
    t.start()
    try:
        deadline = time.monotonic() + 5
        while (views.get_watch(e).get("state") != "watching" or loop.passes < 1) and time.monotonic() < deadline:
            time.sleep(0.02)
        first = _read_live_watch(e)["heartbeat_at"]
        time.sleep(1.2)
        second = _read_live_watch(e)["heartbeat_at"]
        assert second > first                                    # the heartbeat keeps moving while idle
        from datetime import datetime, timedelta, timezone
        later = datetime.now(timezone.utc) + timedelta(seconds=watch.kill_after_s("gentle") + 60)
        assert views.get_watch(e, now=later)["state"] == "stale"
    finally:
        watch.request_stop(e)
        t.join(5)
    assert not t.is_alive()
    assert watch.note_killed(e)["ok"] and views.get_watch(e)["state"] == "killed"


def test_event_pass_focuses_on_trigger_devices_and_records_facts(tmp_path):
    e = _estate(tmp_path)
    net, seen = Net(), []
    _, state = triggers.detect(e, None)
    from axoltek.swarm.stateio import atomic_write
    atomic_write(watch.state_path(e), {"schema": watch.WATCH_STATE_SCHEMA, "cursors": state, "next": {}})
    p, raw = _inventory(e)
    hosts = raw if isinstance(raw, list) else raw["hosts"]
    hosts.append({"ip": "172.16.10.99", "ports": [80], "services": ["80/http"], "class": "pc"})
    p.write_text(json.dumps(raw), encoding="utf-8")
    loop = watch.WatchLoop(e, conductor_factory=_factory(tmp_path, net, seen), tick_s=0.02, heartbeat_s=0.05,
                           max_passes=1, no_network=True)
    assert loop.run() == watch.EXIT_OK
    assert seen[0].mode == "watch-event" and seen[0].focus_assets == ["172.16.10.99"]
    recs, _ = load_records(e)
    tf = [r for r in recs if r["kind"] == "fact" and r["role"] == "watcher" and (r.get("data") or {}).get("trigger")]
    assert [r["data"]["trigger"] for r in tf] == ["new_device"]
    for r in recs:
        if r["kind"] == "intent" and r.get("asset"):
            assert r["asset"] == "172.16.10.99"                 # only the device the trigger named
    assert views.get_watch(e)["counts"]["triggers"] == 1
    assert views.get_watch(e)["last_trigger"]["kind"] == "new_device"


def test_decision_trigger_only_records_a_fact(tmp_path):
    e = _estate(tmp_path)
    _, state = triggers.detect(e, None)
    from axoltek.swarm.stateio import atomic_write
    atomic_write(watch.state_path(e), {"schema": watch.WATCH_STATE_SCHEMA, "cursors": state, "next": {
        "light_at": "2099-01-01T00:00:00Z", "sweep_at": "2099-01-01T00:00:00Z", "full_at": "2099-01-01T00:00:00Z"}})
    (e / "swarm" / "hitl-decisions.jsonl").write_text('{"x": 1}\n', encoding="utf-8")
    log = {"dispatch": [], "busy_left": 0}
    loop = watch.WatchLoop(e, conductor_factory=lambda eng, cfg: FakeConductor(log, steps=1), tick_s=0.02,
                           heartbeat_s=0.05)
    t = threading.Thread(target=loop.run)
    t.start()
    try:
        deadline = time.monotonic() + 5
        found = []
        while not found and time.monotonic() < deadline:
            recs, _ = load_records(e)
            found = [r for r in recs if (r.get("data") or {}).get("trigger") == "decision"]
            time.sleep(0.05)
    finally:
        watch.request_stop(e)
        t.join(5)
    assert found and log["dispatch"] == [] and loop.passes == 0
    assert verify_blackboard(e)["ok"]


def test_watch_state_restart_keeps_schedule(tmp_path):
    e = _estate(tmp_path)
    log = {"dispatch": [], "busy_left": 0}
    loop = watch.WatchLoop(e, once=True, conductor_factory=lambda eng, cfg: FakeConductor(log, steps=1))
    assert loop.run() == 0
    st = json.loads(watch.state_path(e).read_text(encoding="utf-8"))
    assert st["schema"] == watch.WATCH_STATE_SCHEMA and st["cursors"]["initialised"]
    assert set(st["next"]) >= {"light_at", "sweep_at", "full_at"}
