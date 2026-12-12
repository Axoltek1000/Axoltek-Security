# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 4 completeness review (2026-12-06): one test per gap that was closed in code, plus the recorded deferrals.

Fakes only: the phone channel is a sandbox outbox file, conductors are test doubles or the real Conductor with fake
executors; nothing touches the network, the scheduler, any service or the registry."""

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from axoltek.i18n import CATALOG
from axoltek.swarm import hitl_queue, person_notify, views, watch
from axoltek.swarm.fixtures_approvals import OutboxSender, make_demo_alerting, make_demo_queue

TOOLS = Path(__file__).resolve().parents[2]
REPO = TOOLS.parent
FIXTURES = TOOLS / "tests" / "fixtures" / "swarm"
LOCALES = ["de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant"]
CONTRACT = REPO / "docs" / "dev" / "SWARM-WAVE4-CONTRACT.md"


def _locale(lang):
    return json.loads((TOOLS / "axoltek" / "locales" / f"{lang}.json").read_text(encoding="utf-8"))


def _mini(tmp_path, name="eng-gap"):
    e = tmp_path / name
    e.mkdir()
    (e / "scope.json").write_text(json.dumps({"engagementId": "example-eng"}), encoding="utf-8")
    watch.set_allowed(e, True, by="test")
    return e


# --------------------------------------------------------------------------- 1. fixture logs are committed --
def test_swarm_log_fixtures_are_not_ignored_by_git():
    logs = sorted((FIXTURES / "logs").glob("*.log"))
    assert {p.name for p in logs} >= {"access.log", "zeek-conn.log"}
    gi = (REPO / ".gitignore").read_text(encoding="utf-8")
    assert "!tools/tests/fixtures/swarm/logs/*.log" in gi
    # *.log comes first, the negation after it (git applies the last matching rule)
    assert gi.index("\n*.log") < gi.index("!tools/tests/fixtures/swarm/logs/*.log")
    if shutil.which("git") is None:
        return
    try:
        res = subprocess.run(["git", "-C", str(REPO), "check-ignore", "-q"] + [str(p) for p in logs],
                             capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return
    if res.returncode == 128:                                    # not a git checkout (release archive)
        return
    assert res.returncode == 1, "a swarm log fixture is still ignored by .gitignore"


# ------------------------------------------------------------------- 2. a person is told about new cards ---
def test_notice_goes_to_the_first_person_once_per_new_card_and_carries_no_details(tmp_path):
    e = _mini(tmp_path)
    make_demo_alerting(e)
    n = datetime(2026, 12, 6, 10, 0, tzinfo=timezone.utc)
    assert make_demo_queue(e, "r-demo", now=n)["ok"]
    box = OutboxSender(tmp_path / "outbox.jsonl")
    r = person_notify.notify_new_cards(e, send=box, now=n)
    assert r["status"] == "sent" and r["new"] >= 1
    msgs = box.messages()
    assert len(msgs) == 1 and msgs[0]["to"] == "a1"                       # the first person only
    m = msgs[0]["message"]
    assert set(m) == {"engagement", "severity", "event_class", "package_id", "link"}
    assert m["event_class"] == "manual_action_required" and m["link"] == "" and m["severity"] == "medium"
    assert re.fullmatch(r"EVT-[A-Z0-9]{8}", m["package_id"])
    assert "192.0.2" not in json.dumps(m) and "Example" not in json.dumps(m)
    # the same cards again: nothing new is sent
    assert person_notify.notify_new_cards(e, send=box, now=n + timedelta(hours=1))["status"] == "none"
    assert len(box.messages()) == 1


def test_notice_rate_limit_not_set_up_and_failed_send(tmp_path):
    e = _mini(tmp_path)
    n = datetime(2026, 12, 6, 10, 0, tzinfo=timezone.utc)
    assert make_demo_queue(e, "r-demo", now=n)["ok"]
    box = OutboxSender(tmp_path / "outbox.jsonl")
    # no alerting.json: nothing sent, the cards are remembered (no burst once alerts are set up later)
    assert person_notify.notify_new_cards(e, send=box, now=n)["status"] == "not_set_up"
    make_demo_alerting(e)
    assert person_notify.notify_new_cards(e, send=box, now=n)["status"] == "none" and box.messages() == []

    e2 = _mini(tmp_path, "eng-gap2")
    make_demo_alerting(e2)
    assert make_demo_queue(e2, "r-demo", now=n)["ok"]
    bad = OutboxSender(tmp_path / "bad.jsonl", ok=False)
    assert person_notify.notify_new_cards(e2, send=bad, now=n)["status"] == "send_failed"
    assert person_notify.notify_new_cards(e2, send=box, now=n)["status"] == "sent"      # tried again
    # a new card within MIN_GAP_S waits for the next message
    hitl_queue.propose(e2, run_id="r-2", source="swarm", action_id="PROBE-HTTP-GET", asset="192.0.2.14",
                       args={"port": 80, "probe_type": "HTTP-GET"}, tier=2, risk="R2", approval_path="person",
                       executable=True, not_executable_key=None,
                       card=hitl_queue.build_card("PROBE-HTTP-GET", "192.0.2.14", port=80, why="open_service",
                                                  why_params={}, approval_path="person"), now=n)
    if not person_notify.notify_new_cards(e2, send=box, now=n + timedelta(minutes=1))["new"]:
        pytest.skip("the extra card was batched into an existing one")
    assert person_notify.notify_new_cards(e2, send=box, now=n + timedelta(minutes=1))["status"] == "too_soon"
    later = n + timedelta(seconds=person_notify.MIN_GAP_S + 1)
    assert person_notify.notify_new_cards(e2, send=box, now=later)["status"] == "sent"
    assert len(box.messages()) == 2


class _QueueingConductor:
    """A watch pass that leaves approval cards (as a real pass may) and touches nothing else."""

    def __init__(self, eng, cfg, log):
        self.eng, self.cfg, self.log = eng, cfg, log
        self.warden = SimpleNamespace(halt=threading.Event())
        self.run_id, self.stop_reason, self.ctx = "r-q", "completed", None

    def run(self):
        self.log.append(self.cfg.mode)
        if len(self.log) == 1:
            assert make_demo_queue(self.eng, "r-watch")["ok"]
        return 0


def test_watch_pass_that_queues_cards_tells_the_first_person(tmp_path):
    e = _mini(tmp_path)
    make_demo_alerting(e)
    box = OutboxSender(tmp_path / "outbox.jsonl")
    log = []
    loop = watch.WatchLoop(e, conductor_factory=lambda eng, cfg: _QueueingConductor(eng, cfg, log), tick_s=0.02,
                           heartbeat_s=0.05, light_every_s=1, light_recheck_s=0, max_passes=3, notify_send=box)
    assert loop.run() == watch.EXIT_OK and len(log) >= 2
    assert len(box.messages()) == 1                                  # new cards once, not on every pass
    assert json.loads(watch.watch_path(e).read_text(encoding="utf-8"))["counts"]["notified"] == 1


def test_watch_with_no_network_or_after_stop_sends_nothing(tmp_path):
    e = _mini(tmp_path)
    make_demo_alerting(e)
    box = OutboxSender(tmp_path / "outbox.jsonl")
    log = []
    loop = watch.WatchLoop(e, once=True, no_network=True, notify_send=box, tick_s=0.02, heartbeat_s=0.05,
                           conductor_factory=lambda eng, cfg: _QueueingConductor(eng, cfg, log))
    assert loop.run() == watch.EXIT_OK and log and box.messages() == []

    class _Stopping(_QueueingConductor):
        def run(self):
            super().run()
            (self.eng / "STOP").write_text("stop", encoding="utf-8")
            self.stop_reason = "stop_file"
            return 3

    e2 = _mini(tmp_path, "eng-gap-stop")
    make_demo_alerting(e2)
    log2 = []
    loop2 = watch.WatchLoop(e2, once=True, notify_send=box, tick_s=0.02, heartbeat_s=0.05,
                            conductor_factory=lambda eng, cfg: _Stopping(eng, cfg, log2))
    assert loop2.run() == watch.EXIT_STOP and log2 and box.messages() == []


def test_default_sender_is_replaced_in_tests_and_the_watch_doc_says_so():
    # The suite-wide fixture refuses every real send; the module documents the notice.
    assert person_notify.DEFAULT_SENDER_FACTORY("x", {})({}, {}) is False
    src = (TOOLS / "axoltek" / "swarm" / "watch.py").read_text(encoding="utf-8")
    assert "person_notify" in src and "counts.notified" in src


# ------------------------------------------------------------------------- 3. / 4. GUI wording -------------
def test_loopback_warning_points_to_the_gui_field_in_every_language():
    en = CATALOG["dev28.alert_loopback_warn"]
    assert "alerting.json" not in en and "publicBaseUrl" not in en and "Advanced" not in en
    assert CATALOG["alr.title"] in en and CATALOG["alr.lbl_public"] in en
    src = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    assert "service.publicBaseUrl in alerting.json" not in src
    for lang in LOCALES:
        d = _locale(lang)
        w = d["dev28.alert_loopback_warn"]
        assert "alerting.json" not in w and "publicBaseUrl" not in w, lang
        assert d["alr.title"] in w and d["alr.lbl_public"] in w, lang
        assert w != en, lang


def test_out_of_date_wave3_phone_text_is_gone():
    assert "apr.phone_later" not in CATALOG
    for lang in LOCALES + ["en"]:
        assert "apr.phone_later" not in _locale(lang), lang
    src = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    assert "apr.phone_later" not in src
    assert "cannot be set up from the app in this version" not in src


def test_watch_notice_note_is_in_the_page_and_translated():
    src = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    assert 'id="wch-notify-note"' in src and 'data-i18n="wch.notify_note"' in src
    en = CATALOG["wch.notify_note"]
    for lang in LOCALES:
        d = _locale(lang)
        assert d.get("wch.notify_note") and d["wch.notify_note"] != en, lang
        assert d["alr.title"] in d["wch.notify_note"], lang


# ------------------------------------------------------------ 10. footprint measured (design section 13) ---
def _rss_bytes():
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        class PMC(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                        ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaNonPagedPoolUsage", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t),
                        ("PeakPagefileUsage", ctypes.c_size_t)]
        pmc = PMC()
        pmc.cb = ctypes.sizeof(PMC)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        try:
            fn = k32.K32GetProcessMemoryInfo
        except AttributeError:
            fn = ctypes.WinDLL("psapi").GetProcessMemoryInfo
        fn.argtypes = [wintypes.HANDLE, ctypes.POINTER(PMC), wintypes.DWORD]
        if not fn(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb):
            return None
        return int(pmc.WorkingSetSize)
    # Current (not peak) resident size. ru_maxrss is the peak of the whole pytest run, which says nothing about idle
    # watch mode, so it is not used.
    try:
        if sys.platform.startswith("linux"):
            with open("/proc/self/statm", "r", encoding="ascii") as f:
                resident_pages = int(f.read().split()[1])
            return resident_pages * os.sysconf("SC_PAGE_SIZE")
        import subprocess
        r = subprocess.run(["ps", "-o", "rss=", "-p", str(os.getpid())], capture_output=True, text=True, timeout=10,
                           shell=False)
        return int(r.stdout.strip()) * 1024 if r.returncode == 0 and r.stdout.strip() else None
    except Exception:
        return None


class _Quick:
    def __init__(self, log):
        self.log = log
        self.warden = SimpleNamespace(halt=threading.Event())
        self.run_id, self.stop_reason, self.ctx = "r-idle", "completed", None

    def run(self):
        self.log.append(time.monotonic())
        return 0


def test_idle_watch_mode_uses_little_cpu_and_memory(tmp_path):
    """Design 13 (footprint): idle CPU < 5% in watch mode, < 500 MB RSS. Measured here with the real loop at its
    real tick and heartbeat, between passes (the pass itself is a fake). This runs inside the whole pytest process,
    whose own size depends on the thousands of tests before it (several hundred MB on macOS runners), so memory is
    judged by what the idle loop ADDS: its growth must stay far below the 500 MB budget."""
    e = _mini(tmp_path)
    log = []
    rss_before = _rss_bytes()
    loop = watch.WatchLoop(e, conductor_factory=lambda eng, cfg: _Quick(log), light_every_s=3600)
    th = threading.Thread(target=loop.run, daemon=True)
    th.start()
    deadline = time.monotonic() + 10
    while not log and time.monotonic() < deadline:
        time.sleep(0.05)
    assert log, "the first pass never ran"
    time.sleep(0.5)
    cpu0, wall0 = time.process_time(), time.monotonic()
    time.sleep(3.0)
    cpu = (time.process_time() - cpu0) / (time.monotonic() - wall0)
    assert watch.request_stop(e, by="test")["ok"]
    th.join(10)
    assert not th.is_alive()
    assert cpu < 0.05, f"idle watch CPU {cpu:.1%}"
    rss = _rss_bytes()
    if rss is not None and rss_before is not None:
        grew = rss - rss_before
        assert grew < 50 * 1024 * 1024, f"idle watch grew RSS by {grew / 2**20:.0f} MB"


def test_kev_delta_reaches_a_visible_proposal_within_fifteen_minutes(tmp_path):
    """Design 13 (defender value): a KEV delta matching the inventory reaches a visible proposal in <= 15 minutes in
    watch mode. Measured with the real Conductor (fake executors, no network) on the synthetic estate: the time from
    the new KEV line to the event pass's trigger record, plus the worst-case wait the event budget allows."""
    from test_wave4_core_watch import KEV, Net, _estate, _factory    # noqa: F401 (shared fakes)
    from axoltek.swarm.blackboard import load_records
    from axoltek.swarm.stateio import read_json
    e = _estate(tmp_path)
    net = Net()
    loop = watch.WatchLoop(e, conductor_factory=_factory(tmp_path, net), tick_s=0.05, heartbeat_s=0.1,
                           light_every_s=3600, notify_send=lambda p, m: True)
    th = threading.Thread(target=loop.run, daemon=True)
    th.start()
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        # The product's reader: on Windows a read during the loop's file replace fails, and read_json never raises.
        doc = read_json(watch.watch_path(e)) or {}
        if loop.passes >= 1 and doc.get("state") == "watching":
            break
        time.sleep(0.05)
    assert loop.passes >= 1, "the first light pass never finished"
    (e / "intel").mkdir(exist_ok=True)
    t0 = time.monotonic()
    (e / "intel" / "kev-emergency.json").write_text(json.dumps({"items": [
        {"cve": "CVE-2099-0001", "asset": "172.16.10.20"}]}), encoding="utf-8")
    seen = None
    while time.monotonic() < t0 + 120:
        recs, _ = load_records(e)
        if any((r.get("data") or {}).get("trigger") == "kev_delta" for r in recs) and loop.passes >= 2:
            seen = time.monotonic() - t0
            break
        time.sleep(0.1)
    watch.request_stop(e, by="test")
    th.join(30)
    assert seen is not None, "the KEV delta never reached the blackboard"
    assert net.calls == [] or all(c[0] in ("probe", "safescan") for c in net.calls)
    worst = watch.EVENT_MIN_GAP_S + watch.TICK_S + seen
    assert worst <= 15 * 60, f"worst case {worst:.0f} s"
    assert views.get_watch(e)["state"] == "stopped"


# ------------------------------------------------------------------------- deferrals are written down ---
def test_contract_records_every_completeness_gap():
    c = CONTRACT.read_text(encoding="utf-8")
    sec = c[c.index("## 10. Completeness review"):]
    for needle in ("llm_spend", "Kerberoast", "webhook", "graph/builder.py", "ttp_library", "apply_model_order",
                   "Triage", "drift/scheduler.py", "head anchor", "idle CPU", "500 MB", "15 min",
                   "Release check", "person_notify", "notify-state.json", "!tools/tests/fixtures/swarm/logs/*.log",
                   "dev28.alert_loopback_warn", "apr.phone_later"):
        assert needle in sec, needle
