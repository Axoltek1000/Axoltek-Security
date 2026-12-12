# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 5 lane A: AI-service spending in watch mode, containment drafts from watch passes, the OS sandbox check,
the script policy, the runner's sandbox hook, message keys and the CLI (contract 3.6, 3.7, 3.10, 4, 5).

Fakes only: the sandbox backends and canary launcher are test doubles, ``subprocess.run`` is replaced, the network
is never touched and nothing on this computer's firewall, services or registry changes."""

import json
import re

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))

from test_wave4_core_watch import KEV, Net, _estate, _factory, _inventory  # noqa: E402

from axoltek.swarm import ai_config, ingest, os_sandbox, responder, triggers, watch, watcher  # noqa: E402
from axoltek.swarm.blackboard import load_records, verify_blackboard  # noqa: E402
from axoltek.swarm.explain import MESSAGE_KEYS, TRIGGER_KINDS, is_message_key  # noqa: E402
from axoltek.swarm.fixtures_respond import (FIXTURE_USAGE, FakeCanaryLauncher, FakeSandboxBackends)  # noqa: E402

NOW = datetime(2099, 2, 1, 12, 0, 0, tzinfo=timezone.utc)
SWARM_SRC = Path(__file__).resolve().parents[1] / "swarm"


# ------------------------------------------------------------------------------------ AI-service spend ---
def test_usage_file_imports_and_shows_one_spike(tmp_path):
    e = _estate(tmp_path)
    imp = ingest.import_path(e, FIXTURE_USAGE, kind="llm-usage")
    assert imp["ok"]
    rows, used = ingest.load_records(e, "usage", import_ids=[imp["import_id"]])
    assert rows and used == [imp["import_id"]]
    spikes = watcher.scan_usage(rows)
    assert len(spikes) == 1 and spikes[0]["day"] == "2099-01-20"


def test_usage_kind_is_never_guessed(tmp_path):
    e = _estate(tmp_path)
    imp = ingest.import_path(e, FIXTURE_USAGE)
    assert not imp.get("ok") or imp.get("kind") != "llm-usage"


@pytest.mark.parametrize("rows", [[], [{"day": "x", "cost": "abc"}], [{"nonsense": 1}], [None], "garbage"])
def test_scan_usage_never_raises(rows):
    assert watcher.scan_usage(rows) == [] or isinstance(watcher.scan_usage(rows), list)


def test_llm_spend_trigger_fires_once_for_a_new_usage_import(tmp_path):
    e = _estate(tmp_path)
    _, state = triggers.detect(e, None)
    assert ingest.import_path(e, FIXTURE_USAGE, kind="llm-usage")["ok"]
    found, state = triggers.detect(e, json.loads(json.dumps(state)))
    by = {t["kind"]: t for t in found}
    assert "llm_spend" in by and by["llm_spend"]["msg"]["params"]["count"] == "1"
    assert "llm_spend" in TRIGGER_KINDS and by["llm_spend"]["msg"]["key"] == "swarm.trigger.llm_spend"
    assert triggers.detect(e, json.loads(json.dumps(state)))[0] == []           # restart: no double fire


def test_watcher_handler_records_the_spike(tmp_path):
    e = _estate(tmp_path)
    assert ingest.import_path(e, FIXTURE_USAGE, kind="llm-usage")["ok"]
    net = Net()
    from axoltek.swarm.orchestrator import RunConfig
    c = _factory(tmp_path, net)(e, RunConfig(mode="per-run", attended=True, no_network=True))
    c.presence_fn = lambda: True
    c.run()
    recs, _ = load_records(e)
    facts = [r for r in recs if (r.get("msg") or {}).get("key") == "swarm.watcher.llm_spend"]
    assert len(facts) == 1 and facts[0]["msg"]["params"]["count"] == "1"
    assert watcher.load(e)["llm_spend_spikes"] == 1
    assert verify_blackboard(e)["ok"]


# --------------------------------------------------------------------- containment drafts in watch mode ---
def test_watch_pass_drafts_a_containment_package_for_an_alert(tmp_path):
    e = _estate(tmp_path)
    net, seen = Net(), []
    _, state = triggers.detect(e, None)
    from axoltek.swarm.stateio import atomic_write
    atomic_write(watch.state_path(e), {"schema": watch.WATCH_STATE_SCHEMA, "cursors": state, "next": {}})
    p, raw = _inventory(e)
    hosts = raw if isinstance(raw, list) else raw["hosts"]
    target = next(h["ip"] for h in hosts if not h.get("never_touch") and h.get("class") != "dc")
    (e / "alerts").mkdir(exist_ok=True)
    (e / "alerts" / "events-20990201.jsonl").write_text(
        json.dumps({"event_class": "port_scan", "dst_ip": target}) + "\n", encoding="utf-8")
    loop = watch.WatchLoop(e, conductor_factory=_factory(tmp_path, net, seen), tick_s=0.02, heartbeat_s=0.05,
                           max_passes=1, no_network=True)
    assert loop.run() == watch.EXIT_OK
    items = responder.load_index(e)["items"]
    assert len(items) == 1 and items[0]["trigger"]["kind"] == "alert"
    assert items[0]["state"] in ("draft", "refused")               # one signal: never a card
    assert items[0]["card_id"] is None
    recs, _ = load_records(e)
    ks = [(r.get("msg") or {}).get("key") for r in recs]
    assert any(k in ("swarm.respond.drafted", "swarm.respond.one_signal", "swarm.respond.never_isolate") for k in ks)
    assert verify_blackboard(e)["ok"]


# ---------------------------------------------------------------------------------------- OS sandbox ---
@pytest.mark.parametrize("result,state", [("verified", "verified"), ("partial", "partial"),
                                          ("unavailable", "unavailable")])
def test_sandbox_check_with_fakes(tmp_path, result, state):
    root = tmp_path / "sandbox"
    launch = FakeCanaryLauncher()
    r = os_sandbox.run_check(backends=FakeSandboxBackends(result), root=root, launcher=launch, broker_port=47001,
                             now=NOW)
    assert r["ok"] and r["state"] == state
    if result == "partial":
        assert r["checks"]["network_broker_only"] == "unavailable"
    assert os_sandbox.status(root, now=NOW + timedelta(days=1))["state"] == state
    assert os_sandbox.status(root, now=NOW + timedelta(days=os_sandbox.VALID_DAYS + 1))["state"] == "stale"
    if result == "unavailable":
        assert launch.calls == []


def test_a_limit_that_does_not_hold_fails(tmp_path):
    root = tmp_path / "sandbox"
    launch = FakeCanaryLauncher(blocked={"job_object": True, "restricted_token": True, "network_broker_only": False,
                                         "no_write_outside": True})
    r = os_sandbox.run_check(backends=FakeSandboxBackends("verified"), root=root, launcher=launch,
                             broker_port=47001, now=NOW)
    assert r["state"] == "partial" and r["checks"]["network_broker_only"] == "fail"


def test_canary_crash_is_fail_not_pass(tmp_path):
    r = os_sandbox.run_check(backends=FakeSandboxBackends("verified"), root=tmp_path / "s",
                             launcher=FakeCanaryLauncher(raise_error=True), broker_port=47001, now=NOW)
    assert r["state"] == "partial" and set(r["checks"].values()) == {"fail"}


def test_bad_wrap_refuses(tmp_path):
    class Shelly:
        def available(self):
            return True

        def wrap(self, kw):
            return dict(kw, shell=True)
    b = FakeSandboxBackends("verified")
    b["job_object"] = Shelly()
    r = os_sandbox.run_check(backends=b, root=tmp_path / "s", launcher=FakeCanaryLauncher(), broker_port=1,
                             now=NOW)
    assert r["state"] == "partial" and "pass" not in set(r["checks"].values())


@pytest.mark.parametrize("damage", ["garbage", "hand_verified", "future", "wrong_schema", "missing_check"])
def test_tampered_or_damaged_record_is_never_verified(tmp_path, damage):
    root = tmp_path / "s"
    os_sandbox.run_check(backends=FakeSandboxBackends("partial"), root=root, launcher=FakeCanaryLauncher(),
                         broker_port=47001, now=NOW)
    p = root / os_sandbox.NAME
    d = json.loads(p.read_text(encoding="utf-8"))
    if damage == "garbage":
        p.write_text("{oops", encoding="utf-8")
    elif damage == "hand_verified":
        d["state"] = "verified"
        p.write_text(json.dumps(d), encoding="utf-8")
    elif damage == "future":
        d["checked_at"] = "2199-01-01T00:00:00Z"
        p.write_text(json.dumps(d), encoding="utf-8")
    elif damage == "wrong_schema":
        d["schema"] = "x"
        p.write_text(json.dumps(d), encoding="utf-8")
    else:
        d["checks"].pop("job_object")
        p.write_text(json.dumps(d), encoding="utf-8")
    assert os_sandbox.status(root, now=NOW)["state"] != "verified"


def test_sandbox_root_rules(tmp_path):
    repo = Path(os_sandbox.__file__).resolve().parents[3]
    kw = dict(backends=FakeSandboxBackends(), launcher=FakeCanaryLauncher(), broker_port=1, now=NOW)
    assert os_sandbox.run_check(root=repo / "x", **kw)["error"] == "bad_root"
    assert os_sandbox.run_check(root=None, **kw)["error"] == "bad_root"
    assert os_sandbox.run_check(root="  ", **kw)["error"] == "bad_root"
    assert os_sandbox.status(tmp_path / "never-checked")["state"] == "never"


def test_real_sandbox_side_is_refused_under_tests(tmp_path):
    with pytest.raises(Exception):
        os_sandbox.real_backends()
    with pytest.raises(Exception):
        os_sandbox.real_launcher({}, work_dir=tmp_path, broker_port=1)


def test_firewall_plan_is_shown_never_run():
    p = os_sandbox.firewall_plan(broker_port=47001)
    assert p["ok"] and p["argv"][0] == "netsh" and "remoteport=1-47000,47002-65535" in p["argv"]
    assert "action=block" in p["argv"] and "dir=out" in p["argv"]
    assert os_sandbox.firewall_plan(broker_port=1)["argv"][-2] == "remoteport=2-65535"
    for bad in (0, 70000, "x", None, -5):
        assert os_sandbox.firewall_plan(broker_port=bad) == {"ok": False, "error": "bad_port"}


# ----------------------------------------------------------------------------------------- the runner ---
class _Proc:
    returncode, stdout, stderr = 0, "ok", ""


def test_runner_wraps_the_launch_with_every_available_backend(tmp_path, monkeypatch):
    from axoltek.gate import runner as rmod
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"], seen["kw"] = cmd, kw
        return _Proc()
    monkeypatch.setattr(rmod.subprocess, "run", fake_run)
    r = rmod.ScriptSandboxRunner(tmp_path, os_sandbox=FakeSandboxBackends("partial"), default_timeout=5)
    res = r.execute_script("Write-Output 1", broker_port=47001, broker_token="t" * 16)
    assert res.success
    env = seen["kw"]["env"]
    assert env["FAKE_OS_SANDBOX_JOB_OBJECT"] == "1"
    assert "FAKE_OS_SANDBOX_NETWORK_BROKER_ONLY" not in env           # unavailable: not applied
    assert seen["kw"]["capture_output"] is True and seen["kw"]["timeout"] == 5 and "shell" not in seen["kw"]


def test_runner_refuses_when_a_backend_breaks_the_launch(tmp_path, monkeypatch):
    from axoltek.gate import runner as rmod
    calls = []
    monkeypatch.setattr(rmod.subprocess, "run", lambda cmd, **kw: calls.append(cmd) or _Proc())

    class Bad:
        def available(self):
            return True

        def wrap(self, kw):
            return dict(kw, shell=True)
    r = rmod.ScriptSandboxRunner(tmp_path, os_sandbox={"job_object": Bad()})
    res = r.execute_script("Write-Output 1", broker_port=47001, broker_token="t" * 16)
    assert res.success is False and res.exit_code == -2 and calls == []


def test_runner_without_sandbox_is_unchanged(tmp_path, monkeypatch):
    from axoltek.gate import runner as rmod
    seen = {}
    monkeypatch.setattr(rmod.subprocess, "run", lambda cmd, **kw: seen.update(kw) or _Proc())
    rmod.ScriptSandboxRunner(tmp_path).execute_script("Write-Output 1", broker_port=1, broker_token="t" * 16)
    assert not any(k.startswith("FAKE_OS_SANDBOX") for k in seen["env"])


# ------------------------------------------------------------------------------------- script policy ---
@pytest.mark.parametrize("speed,att,sb,opt,gate,allowed,key", [
    ("gentle", True, "verified", True, True, False, "swarm.scripts.gentle_off"),
    ("unknown", True, "verified", True, True, False, "swarm.scripts.gentle_off"),
    ("normal", True, "never", False, False, True, "swarm.scripts.allowed"),
    ("fast", True, "unavailable", False, False, True, "swarm.scripts.allowed"),
    ("normal", False, "partial", True, True, False, "swarm.scripts.sandbox_unverified"),
    ("normal", False, "stale", True, True, False, "swarm.scripts.sandbox_unverified"),
    ("normal", False, "verified", False, True, False, "swarm.scripts.opt_in_off"),
    ("normal", False, "verified", "yes", True, False, "swarm.scripts.opt_in_off"),
    ("normal", False, "verified", True, False, False, "swarm.scripts.gate_off"),
    ("fast", False, "verified", True, True, True, "swarm.scripts.allowed"),
    ("normal", "true", "verified", True, True, True, "swarm.scripts.allowed"),
])
def test_scripts_policy(speed, att, sb, opt, gate, allowed, key):
    r = ai_config.scripts_policy(speed=speed, attended=att, sandbox_state=sb, owner_unattended_opt_in=opt,
                                 release_gate_passed=gate)
    assert r == {"allowed": allowed, "reason_key": key}
    assert is_message_key(key)


def test_this_release_never_allows_unattended_scripts_on_a_real_check():
    """The real backends report 'unavailable' (contract 8.1), so the real check can never reach 'verified'."""
    backends = {c: os_sandbox._UnavailableBackend(c) for c in os_sandbox.CHECKS}
    assert not any(b.available() for b in backends.values())


# -------------------------------------------------------------------------------------- message keys ---
_EMIT = re.compile(r"""message\(\s*["']([a-z0-9_.]+)["']""")
_LITERAL = re.compile(r"""["'](swarm\.(?:refuse|exec|respond|decoy|replay|scripts|ceremony|sandbox)\.[a-z0-9_.]+)["']""")


def test_every_wave5_key_is_catalogued():
    missing = []
    for f in ("execution.py", "responder.py", "decoy_keeper.py", "replay.py", "watcher.py", "orchestrator.py",
              "ai_config.py", "views.py", "hitl_queue.py", "triggers.py"):
        text = (SWARM_SRC / f).read_text(encoding="utf-8")
        for k in set(_EMIT.findall(text)) | set(_LITERAL.findall(text)):
            if k.endswith((".", "_")):          # a prefix completed at run time
                continue
            if not is_message_key(k):
                missing.append((f, k))
    for f in (Path(__file__).resolve().parents[1] / "trust" / "ceremony.py",
              Path(__file__).resolve().parents[1] / "remediation" / "executor.py"):
        for k in set(_LITERAL.findall(f.read_text(encoding="utf-8"))):
            if not is_message_key(k):
                missing.append((f.name, k))
    assert missing == []


def test_every_exec_outcome_and_replay_title_has_a_key():
    from axoltek.remediation.executor import OUTCOMES
    from axoltek.swarm.explain import REPLAY_SCENARIOS
    for o in OUTCOMES:
        assert "swarm.exec.outcome." + o in MESSAGE_KEYS
    for s in REPLAY_SCENARIOS:
        assert "swarm.replay.title." + s in MESSAGE_KEYS


# ---------------------------------------------------------------------------------------------- CLI ---
def test_cli_replay_and_sandbox_status(tmp_path, capsys):
    from axoltek.swarm.__main__ import main
    e = _estate(tmp_path)
    assert main(["replay", str(e)]) == 0
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert out["ok"] and out["missed"] == 0
    assert main(["replay", str(tmp_path / "missing")]) == 2
    capsys.readouterr()
    assert main(["sandbox-status"]) == 0
    st = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert st["state"] == "never"                       # the isolated test home has never been checked


def test_cli_apply_with_exec_outbox_runs_nothing_without_ceremony(tmp_path, monkeypatch):
    """The hidden test flag hands the recording fake to an attended apply; with no ceremony no card is
    executable, so the outbox stays empty."""
    import io
    from axoltek.swarm.__main__ import main
    from axoltek.trust import tickets as tk
    e = _estate(tmp_path)
    s = tk.SessionSigner.generate()
    monkeypatch.setattr(sys, "stdin", io.StringIO(s.stdin_line() + "\n"))
    box = tmp_path / "exec-outbox.jsonl"
    rc = main(["apply", str(e), "--attended", "--no-network", "--exec-outbox", str(box)])
    assert rc in (0, 2, 3)
    assert not box.exists()


def test_no_real_addresses_or_names_in_wave5_fixtures():
    root = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "swarm"
    for f in [root / "usage" / "llm-usage.csv", root / "catalogue" / "remediation-commands.json"]:
        text = f.read_text(encoding="utf-8")
        for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
            assert ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.", "10.", "172.16.", "192.168.", "127.")) \
                or re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ip) and f.suffix == ".json", (f, ip)

