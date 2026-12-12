# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 1 lane A: view / control / report / fixture shapes (the lane B contract), the command line,
the SafeScan call shape against the real guard script's parameters, the write-guard exemption and a
loopback-only probe test double."""

import json
import re
import shutil
import socket
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from axoltek.swarm import REPORT_SCHEMA, VIEW_STATES
from axoltek.swarm import control, fixtures, report_view, views
from axoltek.swarm.executors import SAFESCAN_COMMAND, SAFESCAN_SCRIPT, Executors, build_safescan_invocation
from axoltek.swarm.explain import MESSAGE_KEYS

TOOLS = Path(__file__).resolve().parents[2]
FEED_KEYS = {"seq", "id", "ts", "cycle", "role", "kind", "action_id", "asset", "tier", "status", "human_action",
             "producer", "decided_by", "msg", "ai_fallback"}     # ai_fallback: Wave 2 contract 3.2 (additive)


# ----------------------------------------------------------------------------------- fixtures ----
@pytest.mark.parametrize("scenario,state", [("basic", "finished"), ("paused", "paused"), ("working", "working"),
                                            ("broken_chain", "finished"), ("empty", "finished")])
def test_fixture_scenarios_and_status(tmp_path, scenario, state):
    res = fixtures.make_demo_run(tmp_path, scenario)
    assert res["ok"] and len(res["run_id"]) == 32 and res["records"] >= 3
    st = views.get_status(tmp_path)
    assert st["ok"] and st["state"] == state and st["state"] in VIEW_STATES
    assert st["paused_request"] is (scenario == "paused")
    assert (st["summary"] is not None) is (state == "finished")
    text = (tmp_path / "swarm" / "blackboard.jsonl").read_text(encoding="utf-8")
    for ip in re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", text):
        assert ip.startswith(("192.0.2.", "198.51.100.", "203.0.113."))


def test_basic_fixture_matches_contract_counts(tmp_path):
    fixtures.make_demo_run(tmp_path, "basic")
    done = views.get_done(tmp_path)
    outcomes = [d["outcome"] for d in done["done"]]
    assert outcomes.count("DONE") == 2 and outcomes.count("VERIFIED_FIXED") == 1 and outcomes.count("STILL_OPEN") == 1
    tiers = sorted(r["tier"] for r in done["recommended"])
    assert tiers == [2, 3]
    for r in done["recommended"]:
        assert r["reason_key"].startswith("swarm.refuse.") and r["reason_key"] in MESSAGE_KEYS
    for d in done["done"]:
        assert set(d) == {"id", "ts", "action_id", "asset", "tier", "msg", "outcome", "human_action",
                          "before_evidence", "after_evidence", "exec"}         # exec: Wave 5 (contract 3.9)
        assert d["exec"] is None                                     # nothing ran through the executor here
        assert d["human_action"] == "AUTO_TIER1" and d["after_evidence"]


def test_interrupted_when_pid_is_gone(tmp_path):
    fixtures.make_demo_run(tmp_path, "working")
    p = tmp_path / "swarm" / "status.json"
    st = json.loads(p.read_text())
    st["pid"] = 999999
    p.write_text(json.dumps(st))
    assert views.get_status(tmp_path)["state"] == "interrupted"


def test_off_and_bad_input_never_raise(tmp_path):
    assert views.get_status(tmp_path)["state"] == "off"
    assert views.get_status(tmp_path / "missing") == {"ok": False, "error": "bad_engagement"}
    assert views.get_feed(None)["ok"] is False
    assert views.get_why(tmp_path, "nope") == {"ok": False, "error": "not_found"}
    assert views.get_done("")["ok"] is False
    a = views.get_audit(tmp_path)
    assert a["ok"] and a["blackboard"]["state"] == "none" and a["decisions"]["state"] == "none"
    assert report_view.adaptive_section(tmp_path) is None


# --------------------------------------------------------------------------------------- feed ----
def test_feed_shape_paging_and_broken_chain(tmp_path):
    fixtures.make_demo_run(tmp_path, "basic")
    f = views.get_feed(tmp_path, after_seq=0, limit=3)
    assert f["ok"] and len(f["items"]) == 3 and f["chain"]["ok"]
    assert all(set(i) == FEED_KEYS for i in f["items"])
    assert all(i["decided_by"] == "rule" and i["msg"]["key"] in MESSAGE_KEYS for i in f["items"])
    rest = views.get_feed(tmp_path, after_seq=f["last_seq"], limit=10_000)
    assert rest["items"] and rest["items"][0]["seq"] > f["items"][-1]["seq"]
    assert all(i["kind"] in ("fact", "intent", "decision", "outcome", "run") for i in rest["items"])
    fixtures.make_demo_run(tmp_path / "b", "broken_chain")
    fb = views.get_feed(tmp_path / "b")
    assert fb["ok"] and fb["items"] and fb["chain"]["ok"] is False


def test_why_returns_evidence_and_cites(tmp_path):
    fixtures.make_demo_run(tmp_path, "basic")
    done = views.get_done(tmp_path)["done"]
    w = views.get_why(tmp_path, done[0]["id"])
    assert w["ok"] and w["role"] and w["decided_by"] == "rule" and w["producer"] == "deterministic"
    assert w["why"]["key"].startswith("swarm.why.")
    assert w["evidence"] and all(len(ev["excerpt"]) <= 300 for ev in w["evidence"])
    assert any(ev["label"].startswith("evidence/") for ev in w["evidence"])
    assert w["cites"] and all(set(c) == FEED_KEYS for c in w["cites"])
    assert views.get_why(tmp_path, "R-999999-deadbeef") == {"ok": False, "error": "not_found"}


def test_audit_shapes(tmp_path):
    fixtures.make_demo_run(tmp_path, "basic")
    a = views.get_audit(tmp_path)
    assert a["blackboard"]["state"] == "intact" and a["blackboard"]["entries"] > 0
    assert set(a["blackboard"]) == {"state", "entries", "reason", "head"} == set(a["decisions"])
    fixtures.make_demo_run(tmp_path / "b", "broken_chain")
    assert views.get_audit(tmp_path / "b")["blackboard"]["state"] == "broken"


# ------------------------------------------------------------------------------------ control ----
def test_pause_resume_control(tmp_path):
    assert control.request_pause(tmp_path, by="Example Operator") == {"ok": True, "paused": True}
    assert control.is_paused(tmp_path)
    body = json.loads((tmp_path / "swarm" / "PAUSE").read_text())
    assert body["by"] == "Example Operator" and body["at"].endswith("Z")
    assert control.request_resume(tmp_path, by="gui") == {"ok": True, "paused": False}
    assert not control.is_paused(tmp_path)
    assert control.request_pause(tmp_path / "missing", by="gui") == {"ok": False, "error": "bad_engagement"}


# ------------------------------------------------------------------------------------- report ----
def test_report_section_shape_and_public_exclusion(tmp_path):
    fixtures.make_demo_run(tmp_path, "basic")
    assert report_view.adaptive_section(tmp_path, public=True) is None
    s = report_view.adaptive_section(tmp_path)
    assert s["schema"] == REPORT_SCHEMA and s["stop_reason"] == "completed" and s["chain"]["ok"]
    assert set(s["totals"]) == {"auto_done", "recommended", "verified_fixed", "still_open", "refused",
                                "injection_contained"}
    assert s["totals"]["verified_fixed"] == 1 and s["totals"]["recommended"] == 2
    item = s["cycles"][0]["items"][0]
    assert set(item) == {"ts", "trigger", "observation", "route", "action", "approved", "verification", "decided_by",
                         "ai_note"}                    # ai_note: Wave 2 contract 3.6 (additive)
    assert item["ai_note"] is None
    assert {i["verification"] for c in s["cycles"] for i in c["items"]} >= {"VERIFIED_FIXED", "STILL_OPEN", "PENDING"}
    assert {"evidence_to_action_s", "kev_to_proposal_s"} <= set(s["tempo"])   # Wave 4 3.8 adds band_s / items
    fixtures.make_demo_run(tmp_path / "b", "broken_chain")
    sb = report_view.adaptive_section(tmp_path / "b")
    assert sb is not None and sb["chain"]["ok"] is False and sb["cycles"]


# ---------------------------------------------------------------------------------------- CLI ----
def _scope(e):
    e.mkdir(parents=True, exist_ok=True)
    (e / "scope.json").write_text(json.dumps({"engagementId": "ENG-EXAMPLE", "inScopeCidrs": ["192.0.2.0/24"]}))


def test_cli_exit_codes(tmp_path):
    from axoltek.swarm.__main__ import main
    e = tmp_path / "eng"
    assert main(["run", str(e), "--mode", "per-run"]) == 2               # missing folder / scope
    _scope(e)
    assert main(["run", str(e), "--mode", "watch"]) == 2
    assert main(["run", str(e), "--mode", "per-run", "--ai", "cloud"]) == 2     # Wave 2: only off|local
    assert main(["run", str(e), "--speed", "ludicrous"]) == 2
    assert main([]) == 2
    assert main(["run", str(e), "--mode", "per-run", "--no-network"]) == 0
    assert main(["verify", str(e)]) == 0
    (e / "STOP").write_text("stop")
    assert main(["run", str(e), "--mode", "per-run", "--no-network"]) == 3


def test_agent_alias_is_the_same_command():
    import axoltek.agent.__main__ as alias
    import axoltek.swarm.__main__ as real
    assert alias.main is real.main


def test_module_entry_point_runs(tmp_path):
    e = tmp_path / "eng"
    _scope(e)
    r = subprocess.run([sys.executable, "-m", "axoltek.agent", "run", str(e), "--mode", "watch"],
                       cwd=str(TOOLS), capture_output=True, text=True, timeout=60)
    assert r.returncode == 2


# ----------------------------------------------------------------------------- SafeScan shape ----
def _param_block(text):
    m = re.search(r"(?ms)^param\((.*?)^\)", text)
    assert m, "param block not found"
    return m.group(0)


def test_safescan_invocation_matches_the_real_guard_parameters(tmp_path):
    block = _param_block(SAFESCAN_SCRIPT.read_text(encoding="utf-8-sig"))
    params = set(re.findall(r"\$([A-Za-z]+)", block))
    assert {"Tool", "Target", "ToolArgs", "Tier", "TaskId", "ScopePath", "EngagementDir"} <= params
    assert re.search(r"\[string\[\]\]\s*\$ToolArgs", block)
    assert re.search(r"ValidateSet\(1,\s*2,\s*3\)\]\s*\[int\]\$Tier", block)
    for name in re.findall(r"-([A-Z][A-Za-z]+) \$a\.", SAFESCAN_COMMAND):
        assert name in params
    argv, stdin = build_safescan_invocation(tmp_path, "192.0.2.10", "tls-ciphers", 443, "SWARM-1", pwsh="pwsh")
    assert argv[1:4] == ["-NoProfile", "-NonInteractive", "-Command"] and argv[4] == SAFESCAN_COMMAND
    payload = json.loads(stdin)
    assert payload["tool"] == "nmap" and payload["tier"] == 1 and payload["target"] == "192.0.2.10"
    assert payload["toolArgs"] == ["-sV", "-T3", "-p", "443", "--script", "ssl-enum-ciphers", "--max-rate", "50"]
    assert "192.0.2.10" not in " ".join(argv)               # values never become script text
    for bad in [("192.0.2.10; calc", "service-version", 445), ("192.0.2.10", "aggressive", 445),
                ("192.0.2.10", "service-version", 70000)]:
        with pytest.raises(ValueError):
            build_safescan_invocation(tmp_path, *bad, "SWARM-1")
    with pytest.raises(ValueError):
        build_safescan_invocation(tmp_path, "192.0.2.10", "service-version", 445, "x;y")


@pytest.mark.skipif(not shutil.which("pwsh"), reason="PowerShell 7 not installed")
def test_safescan_binding_with_a_fake_script_that_has_the_real_param_block(tmp_path):
    from axoltek.swarm.executors import _default_safescan_run
    block = _param_block(SAFESCAN_SCRIPT.read_text(encoding="utf-8-sig"))
    fake = tmp_path / "Fake-SafeScan.ps1"
    fake.write_text(block + "\n[ordered]@{tool=$Tool; target=$Target; toolArgs=@($ToolArgs); tier=$Tier; "
                    "taskId=$TaskId; scope=$ScopePath; eng=$EngagementDir} | ConvertTo-Json -Compress\nexit 0\n",
                    encoding="utf-8")
    argv, stdin = build_safescan_invocation(tmp_path, "192.0.2.10", "service-version", 445, "SWARM-T1",
                                            pwsh=shutil.which("pwsh"), script=fake)
    rc, out, err = _default_safescan_run(argv, stdin, 60.0, lambda: False)
    assert rc == 0, err
    got = json.loads(out.strip().splitlines()[-1])
    assert got["tool"] == "nmap" and got["target"] == "192.0.2.10" and got["tier"] == 1
    assert got["toolArgs"] == ["-sV", "-T3", "-p", "445", "--max-rate", "50"]
    assert got["taskId"] == "SWARM-T1" and got["scope"].endswith("scope.json")


# --------------------------------------------------------------------- write-guard exemption ----
def test_policy_usage_write_needs_the_guarded_writer(tmp_path):
    from axoltek.guard.lock import atomic_write_json
    from axoltek.trust import sandbox
    from axoltek.trust.sandbox import ControlFileWriteDenied, agent_write_guard, guarded_writer
    p = tmp_path / "swarm" / "policy-usage.json"
    p.parent.mkdir(parents=True)
    # The exemption is bound to gate/policy_usage: run the same call as if from that module.
    as_store = {"__name__": "axoltek.gate.policy_usage", "guarded_writer": guarded_writer}
    with agent_write_guard(tmp_path, actor="swarm"):
        with pytest.raises(ControlFileWriteDenied):
            p.write_text("{}")
        with eval("guarded_writer(p, writer='policy-usage-store')", as_store, {"p": p}):
            atomic_write_json(p, {})                       # atomic replace: allowed
            with pytest.raises(ControlFileWriteDenied):
                p.write_text("{}")                         # in-place write: still refused
            with pytest.raises(ControlFileWriteDenied):
                (tmp_path / "swarm" / "PAUSE").write_text("x")
        with pytest.raises(ControlFileWriteDenied):
            with eval("guarded_writer(q, writer='anything')", as_store, {"q": tmp_path / "swarm" / "PAUSE"}):
                pass
    assert json.loads(p.read_text()) == {}
    assert sandbox.GUARDED_WRITER_CALLERS["policy-usage.json"] == frozenset({"axoltek.gate.policy_usage"})


def test_guarded_writer_refuses_any_other_calling_module(tmp_path):
    from axoltek.trust.sandbox import ControlFileWriteDenied, agent_write_guard, guarded_writer
    p = tmp_path / "swarm" / "policy-usage.json"
    p.parent.mkdir(parents=True)
    p.write_text('{"events": []}')
    with agent_write_guard(tmp_path, actor="swarm"):
        with pytest.raises(ControlFileWriteDenied):
            with guarded_writer(p, writer="policy-usage-store"):     # this test module is not the store
                p.write_text("{}")
    assert p.read_text() == '{"events": []}'


# ------------------------------------------------------------------------ loopback probe double ----
def test_real_probe_path_against_a_loopback_test_double():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve():
        try:
            conn, _ = srv.accept()
            conn.sendall(b"220 example.test service ready\r\n")
            conn.close()
        except OSError:
            pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        res = Executors().probe("127.0.0.1", port, "Banner", 3.0)
    finally:
        srv.close()
    assert res["ok"] and "example.test" in res["banner"]


def test_probe_is_abandoned_when_halted():
    halt = threading.Event()
    gate = threading.Event()

    def slow(**kw):
        gate.wait(5)
        return {"ok": True}

    halt.set()
    res = Executors(probe_fn=slow).probe("192.0.2.10", 80, "Banner", 4.0, halt=halt)
    gate.set()
    assert res["status"] == "STOPPED"
