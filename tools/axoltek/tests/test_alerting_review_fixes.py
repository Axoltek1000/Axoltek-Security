# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Regression tests for the alert-service review findings (2026-11-18).

Covers: shared approver channels, cross-process state/audit locking, sweep with a non-live executor,
idempotent unblock, partial block rollback, unverified decoy disable, loopback sink warning, device
key reload, repeat hits after a block ended, coalesced rejections and zero-approver configs.
"""

import json
import os
import subprocess
import sys
import textwrap
import time
from datetime import timedelta
from pathlib import Path

from axoltek.alerting import approvals, audit, auto_response
from axoltek.alerting import config as acfg
from axoltek.alerting.__main__ import main as alerting_main
from axoltek.alerting.executor import Executor, build_plan
from axoltek.response import governance as gov

from test_alerting_service import (PUBLIC_IP, PUBLIC_IP2, _audit_types, _decoy_hit, _device, _form, _links, _make,
                                   _proposal, _service, _signed, _token)

TOOLS = Path(__file__).resolve().parents[2]


def _env():
    env = dict(os.environ)
    env["PYTHONPATH"] = str(TOOLS) + os.pathsep + env.get("PYTHONPATH", "")
    return env


def _titles(w):
    return [c["headers"].get("Title", "") for c in w.calls.http]


# ---------------------------------------------------------------------------
# Finding: two approvers sharing a channel / destination pass the two-person gate
# ---------------------------------------------------------------------------

def _cfg_with(approvers, channels):
    cfg = acfg.load("does-not-exist")
    cfg["approvers"] = approvers
    cfg["channels"] = channels
    return cfg


NTFY = {"type": "ntfy", "url": "https://ntfy.example.org", "topic": "shared_topic_0123456789abcdef"}


def test_shared_channel_name_is_a_blocking_problem():
    cfg = _cfg_with([{"id": "aroha", "name": "Aroha Ngata", "channels": ["team"]},
                     {"id": "ben", "name": "Ben Lee", "channels": ["team"]}], {"team": NTFY})
    probs = acfg.validate(cfg)
    assert any("share channel 'team'" in p for p in probs)
    assert acfg.blocking_problems(cfg)


def test_same_destination_under_different_channel_names_is_a_blocking_problem():
    cases = [
        ({"a": dict(NTFY), "b": dict(NTFY, url="https://NTFY.example.org/")}),
        ({"a": {"type": "teams", "urlEnv": "AXO_TEAMS"}, "b": {"type": "slack", "urlEnv": "AXO_TEAMS"}}),
        ({"a": {"type": "webhook", "url": "https://hooks.example.org/x"}, "b": {"type": "webhook", "url": "https://hooks.example.org/x/"}}),
        ({"a": {"type": "smtp", "to": "soc@example.org"}, "b": {"type": "smtp", "to": "SOC@example.org"}}),
    ]
    for chans in cases:
        cfg = _cfg_with([{"id": "aroha", "name": "Aroha Ngata", "channels": ["a"]},
                         {"id": "ben", "name": "Ben Lee", "channels": ["b"]}], chans)
        assert any("same destination" in p for p in acfg.validate(cfg)), chans
        assert acfg.blocking_problems(cfg), chans


def test_distinct_channels_have_no_blocking_problem(tmp_path):
    w = _make(tmp_path)
    assert acfg.blocking_problems(w.cfg, w.scope) == []
    assert not any("share" in p or "same destination" in p for p in acfg.validate(w.cfg, w.scope))


def test_serve_refuses_to_start_with_shared_channel(tmp_path, capsys):
    w = _make(tmp_path, overrides={"approvers": [
        {"id": "aroha", "name": "Aroha Ngata", "channels": ["ntfy-aroha"]},
        {"id": "ben", "name": "Ben Lee", "channels": ["ntfy-aroha"]}]})
    rc = alerting_main(["serve", "--engagement", str(w.eng), "--port", "0"])
    assert rc == 2
    out = capsys.readouterr().out
    assert "two-person" in out
    assert "service_refused" in _audit_types(w.eng) and "service_started" not in _audit_types(w.eng)


def test_approval_page_does_not_reveal_the_approver_name(tmp_path):
    w = _make(tmp_path)
    _proposal(w)
    for link in _links(w):
        page = w.svc.handle("GET", f"/v1/approve/{_token(link)}", {}, "127.0.0.1", lambda n: b"")
        assert page.status == 200
        assert b"Aroha" not in page.body and b"Ben Lee" not in page.body


# ---------------------------------------------------------------------------
# Finding: zero approvers reported nothing and packages expired unseen
# ---------------------------------------------------------------------------

def test_zero_approvers_is_reported_and_package_marked_unrouted(tmp_path):
    w = _make(tmp_path, overrides={"approvers": []})
    w.svc = _service(w)
    assert any("two distinct named approvers" in p for p in acfg.validate(w.cfg, w.scope))
    assert acfg.blocking_problems(w.cfg, w.scope) == []          # warned, not fatal
    out, _ = _proposal(w)
    assert out.get("unrouted") is True
    assert "package_unrouted" in _audit_types(w.eng)


# ---------------------------------------------------------------------------
# Finding: blocks.json / audit.jsonl raced across processes
# ---------------------------------------------------------------------------

_SLOW_SWEEP = textwrap.dedent(r"""
    import sys, time
    from pathlib import Path
    from axoltek.alerting import auto_response
    from axoltek.alerting import config as acfg
    from axoltek.alerting.executor import Executor
    from axoltek.response import governance as gov
    eng, marker = Path(sys.argv[1]), Path(sys.argv[2])
    def runner(argv):
        marker.write_text("in-runner")
        time.sleep(1.5)
        return 0, "ABSENT"
    cfg = acfg.load(eng)
    res = auto_response.sweep(eng, cfg, Executor(cfg, runner=runner))
    print(res["removed"])
""")


def test_cli_sweep_in_another_process_does_not_lose_a_new_block(tmp_path):
    w = _make(tmp_path, live=True)
    t_old = gov.utcnow() - timedelta(hours=2)
    auto_response._save_blocks(w.eng, [{  # noqa: SLF001 - seed an expired live block
        "block_id": "AXO-AB-00000001", "ip": PUBLIC_IP2, "adapter": "windows_firewall", "status": "active",
        "dry_run": False, "first_hit": gov.iso(t_old), "created_at": gov.iso(t_old),
        "expires_at": gov.iso(t_old + timedelta(hours=1)), "renewed": False}])
    marker = tmp_path / "marker"
    script = tmp_path / "slow_sweep.py"
    script.write_text(_SLOW_SWEEP, encoding="utf-8")
    proc = subprocess.Popen([sys.executable, str(script), str(w.eng), str(marker)], env=_env(),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    deadline = time.time() + 30
    while not marker.exists() and time.time() < deadline:
        time.sleep(0.02)
    assert marker.exists(), proc.stderr.read() if proc.poll() is not None else "sweep never reached the runner"
    ex = Executor(w.cfg, runner=w.calls.fake_runner)
    res = auto_response.block_ip(w.eng, w.cfg, w.scope, PUBLIC_IP, ex, decoy_id=w.decoy_id, event_id="E-NEW",
                                 own_addresses=[])
    assert res["status"] == "blocked"
    out, err = proc.communicate(timeout=60)
    assert proc.returncode == 0, err
    blocks = {b["block_id"]: b for b in auto_response.load_blocks(w.eng)}
    assert blocks["AXO-AB-00000001"]["status"] == "removed"
    new_id = res["block"]["block_id"]
    assert new_id in blocks and blocks[new_id]["status"] == "active"   # still tracked -> will be swept


_APPENDER = textwrap.dedent(r"""
    import sys
    from axoltek.alerting import audit
    for i in range(int(sys.argv[2])):
        audit.append(sys.argv[1], "concurrency_probe", {"writer": sys.argv[3], "i": i})
""")


def test_audit_chain_survives_concurrent_processes(tmp_path):
    eng = tmp_path / "eng"
    eng.mkdir()
    script = tmp_path / "appender.py"
    script.write_text(_APPENDER, encoding="utf-8")
    n = 150
    procs = [subprocess.Popen([sys.executable, str(script), str(eng), str(n), tag], env=_env(),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for tag in ("a", "b")]
    for p in procs:
        _, err = p.communicate(timeout=120)
        assert p.returncode == 0, err
    res = audit.verify(eng)
    assert res["ok"], res["problems"][:5]
    assert res["records"] == 2 * n


# ---------------------------------------------------------------------------
# Finding: a live block swept with a non-live executor was marked removed
# ---------------------------------------------------------------------------

def test_live_block_is_never_marked_removed_by_a_dry_run_sweep(tmp_path):
    w = _make(tmp_path, live=True)
    t0 = gov.utcnow()
    ex_live = Executor(w.cfg, runner=w.calls.fake_runner)
    res = auto_response.block_ip(w.eng, w.cfg, w.scope, PUBLIC_IP, ex_live, decoy_id=w.decoy_id, event_id="E1",
                                 now=t0, own_addresses=[])
    assert res["block"]["dry_run"] is False
    n_calls = len(w.calls.argv)
    cfg_dry = dict(w.cfg, execution={"live": False})
    sw = auto_response.sweep(w.eng, cfg_dry, Executor(cfg_dry, runner=w.calls.fake_runner), now=t0 + timedelta(hours=1))
    assert sw["removed"] == [] and sw["unverified"] == [res["block"]["block_id"]]
    assert len(w.calls.argv) == n_calls                          # nothing pretended to remove it
    b = auto_response.load_blocks(w.eng)[0]
    assert b["status"] == "removal_unverified"
    assert b["removal_attempts"][-1].get("needs_live_executor") is True
    # once execution is live again, the next sweep removes and verifies it
    sw2 = auto_response.sweep(w.eng, w.cfg, ex_live, now=t0 + timedelta(hours=1, minutes=1))
    assert sw2["removed"] == [res["block"]["block_id"]]


# ---------------------------------------------------------------------------
# Finding: Remove-NetFirewallRule exits 1 for missing rules -> never verified
# ---------------------------------------------------------------------------

def test_unblock_script_is_idempotent():
    argv = build_plan("windows_firewall.unblock_ip", {"block_id": "AXO-AB-0000ABCD"}, {})[0]["argv"]
    assert argv[-1].rstrip().endswith("exit 0")
    assert "Get-NetFirewallRule" in argv[-1] and "Remove-NetFirewallRule" in argv[-1]


def test_presence_read_back_decides_even_if_unblock_returns_nonzero(tmp_path):
    w = _make(tmp_path, live=True)
    t0 = gov.utcnow()

    def runner(argv):
        w.calls.argv.append(list(argv))
        if "Remove-NetFirewallRule" in argv[-1]:
            return 1, ""                  # rules already gone (e.g. a previous sweep crashed before saving)
        return 0, "ABSENT"
    ex = Executor(w.cfg, runner=runner)
    res = auto_response.block_ip(w.eng, w.cfg, w.scope, PUBLIC_IP, ex, decoy_id=w.decoy_id, event_id="E1",
                                 now=t0, own_addresses=[])
    sw = auto_response.sweep(w.eng, w.cfg, ex, now=t0 + timedelta(hours=1))
    assert sw["removed"] == [res["block"]["block_id"]] and sw["unverified"] == []


# ---------------------------------------------------------------------------
# Finding: a partial block (inbound ok, outbound failed) left an untracked rule
# ---------------------------------------------------------------------------

def _partial_runner(w, present_after_rollback):
    def runner(argv):
        w.calls.argv.append(list(argv))
        cmd = argv[-1]
        if "New-NetFirewallRule" in cmd and "Outbound" in cmd:
            return 1, ""
        if "PRESENT" in cmd:
            return 0, "PRESENT" if present_after_rollback else "ABSENT"
        return 0, ""
    return runner


def test_partial_block_failure_is_rolled_back_and_recorded(tmp_path):
    w = _make(tmp_path, live=True)
    ex = Executor(w.cfg, runner=_partial_runner(w, present_after_rollback=False))
    res = auto_response.block_ip(w.eng, w.cfg, w.scope, PUBLIC_IP, ex, decoy_id=w.decoy_id, event_id="E1",
                                 own_addresses=[])
    assert res["status"] == "refused" and res["kind"] == "failed" and res["rollback_verified"] is True
    assert any("Remove-NetFirewallRule" in a[-1] for a in w.calls.argv)      # rollback ran
    blocks = auto_response.load_blocks(w.eng)
    assert len(blocks) == 1 and blocks[0]["status"] == "failed"
    assert blocks[0]["block_id"] == res["block"]["block_id"]


def test_partial_block_with_unverified_rollback_stays_open_and_alerts(tmp_path):
    w = _make(tmp_path, live=True)
    w.svc = _service(w)
    w.svc.executor = Executor(w.cfg, runner=_partial_runner(w, present_after_rollback=True))
    out = _decoy_hit(w)
    assert out["actions"][1]["block"]["kind"] == "failed"
    b = auto_response.load_blocks(w.eng)[0]
    assert b["status"] == "removal_unverified"                              # the sweeper will retry it
    assert any("block_removal_unverified" in t and "CRITICAL" in t for t in _titles(w))
    assert out.get("proposal")                                              # people decide about the source


# ---------------------------------------------------------------------------
# Finding: live decoy disable ignored its read-back
# ---------------------------------------------------------------------------

def test_decoy_disable_unverified_is_not_reported_as_disabled(tmp_path):
    w = _make(tmp_path, live=True)
    w.svc = _service(w)

    def runner(argv):
        w.calls.argv.append(list(argv))
        cmd = argv[-1]
        if "Get-ADUser" in cmd:
            return 0, "True"            # account is STILL enabled after Disable-ADAccount rc=0
        if "PRESENT" in cmd:
            return 0, "ABSENT"
        return 0, ""
    w.svc.executor = Executor(w.cfg, runner=runner)
    out = _decoy_hit(w)
    dis = out["actions"][0]["decoy"]
    assert dis["status"] == "disable_unverified"
    assert dis["actions"][0]["verified"] is False
    types = _audit_types(w.eng)
    assert "decoy_disable_unverified" in types and "decoy_disable_executed" not in types
    assert any("manual_action_required" in t and "CRITICAL" in t for t in _titles(w))


def test_decoy_disable_verified_is_reported_as_disabled(tmp_path):
    w = _make(tmp_path, live=True)
    w.svc = _service(w)

    def runner(argv):
        w.calls.argv.append(list(argv))
        cmd = argv[-1]
        if "Get-ADUser" in cmd:
            return 0, "False"
        if "PRESENT" in cmd:
            return 0, "ABSENT"
        return 0, ""
    w.svc.executor = Executor(w.cfg, runner=runner)
    dis = _decoy_hit(w)["actions"][0]["decoy"]
    assert dis["status"] == "disabled" and dis["actions"][0]["verified"] is True


# ---------------------------------------------------------------------------
# Finding: loopback sink URL handed to the handheld
# ---------------------------------------------------------------------------

def test_provision_device_warns_when_sink_is_loopback(tmp_path, capsys):
    w = _make(tmp_path)                                    # publicBaseUrl http://127.0.0.1:8711
    assert acfg.sink_warning(w.cfg)
    assert alerting_main(["provision-device", "--engagement", str(w.eng), "--label", "lab"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["http_delivery"] is False and "serial bridge" in out["warning"]
    raw = json.loads((w.eng / "alerting.json").read_text(encoding="utf-8"))
    raw["service"]["publicBaseUrl"] = "http://192.168.1.10:8711"
    (w.eng / "alerting.json").write_text(json.dumps(raw), encoding="utf-8")
    assert acfg.sink_warning(acfg.load(w.eng)) == ""
    assert alerting_main(["provision-device", "--engagement", str(w.eng), "--label", "lab2"]) == 0
    out2 = json.loads(capsys.readouterr().out)
    assert "warning" not in out2 and out2["sink_url"] == "http://192.168.1.10:8711/v1/device-events"


# ---------------------------------------------------------------------------
# Finding: device provisioned after the service started was never accepted
# ---------------------------------------------------------------------------

def test_device_provisioned_after_service_start_is_accepted(tmp_path):
    w = _make(tmp_path)
    key2, _ = acfg.provision_device(w.eng, label="second", device_id="")
    p = acfg.config_path(w.eng)
    st = p.stat()
    os.utime(p, (st.st_atime, st.st_mtime + 2))           # make the change visible even on coarse clocks
    r = _device(w.svc, key2, seq=1, boot=99, did="a0b1c2d3e4f6", typ="new_device")
    assert r.status == 202, r.body
    assert "devices_reloaded" in _audit_types(w.eng)
    # a forged key still fails, and does not reload again while the file is unchanged
    assert _device(w.svc, key2, seq=2, boot=99, did="a0b1c2d3e4f6", forge=True).status == 401


# ---------------------------------------------------------------------------
# Finding: a hit after a block ended started a fresh automatic block
# ---------------------------------------------------------------------------

def test_repeat_hit_after_block_ended_goes_to_two_person_path(tmp_path):
    w = _make(tmp_path)
    t0 = gov.utcnow()
    ex = Executor(w.cfg)
    a = auto_response.block_ip(w.eng, w.cfg, w.scope, PUBLIC_IP, ex, decoy_id=w.decoy_id, event_id="E1", now=t0,
                               own_addresses=[])
    assert a["status"] == "blocked"
    # expired but not yet swept: not a renewal
    b = auto_response.block_ip(w.eng, w.cfg, w.scope, PUBLIC_IP, ex, decoy_id=w.decoy_id, event_id="E2",
                               now=t0 + timedelta(minutes=61), own_addresses=[])
    assert b["status"] == "refused" and b["kind"] == "repeat"
    auto_response.sweep(w.eng, w.cfg, ex, now=t0 + timedelta(minutes=62))
    c = auto_response.block_ip(w.eng, w.cfg, w.scope, PUBLIC_IP, ex, decoy_id=w.decoy_id, event_id="E3",
                               now=t0 + timedelta(hours=5), own_addresses=[])
    assert c["status"] == "refused" and c["kind"] == "repeat"
    d = auto_response.block_ip(w.eng, w.cfg, w.scope, PUBLIC_IP, ex, decoy_id=w.decoy_id, event_id="E4",
                               now=t0 + timedelta(hours=acfg.REPEAT_LOOKBACK_HOURS, minutes=5), own_addresses=[])
    assert d["status"] == "blocked"                       # outside the lookback window


def test_repeat_hit_via_service_creates_a_proposal(tmp_path):
    w = _make(tmp_path)
    t0 = gov.utcnow()
    w.now[0] = t0
    assert _decoy_hit(w)["actions"][1]["block"]["status"] == "blocked"
    w.now[0] = t0 + timedelta(hours=1)
    w.svc.sweep_once()
    w.now[0] = t0 + timedelta(hours=1, minutes=5)
    out = _decoy_hit(w)
    assert out["actions"][1]["block"]["kind"] == "repeat" and out.get("proposal")


# ---------------------------------------------------------------------------
# Finding: every unauthenticated rejection wrote its own audit record
# ---------------------------------------------------------------------------

def test_rejections_are_coalesced_per_reason(tmp_path):
    w = _make(tmp_path)
    for _ in range(100):
        r = _signed(w.svc, "/v1/siem", {"kind": "x", "severity": "low"}, w.secret, headers={"X-Axoltek-Signature": "0" * 64})
        assert r.status == 401
    types = _audit_types(w.eng)
    assert types.count("request_rejected") == 1
    assert w.svc.flush_reject_summaries(force=True) == 1
    recs = [json.loads(ln) for ln in audit.audit_path(w.eng).read_text(encoding="utf-8").splitlines()]
    summary = [r for r in recs if r["type"] == "request_rejected_summary"]
    assert len(summary) == 1 and summary[0]["data"]["count"] == 99 and summary[0]["data"]["status"] == 401
    # a different reason in the same minute is still logged once on its own
    big = {"Content-Length": str(10 ** 6)}
    assert w.svc.handle("POST", "/v1/siem", big, "127.0.0.1", lambda n: b"").status == 413
    assert _audit_types(w.eng).count("request_rejected") == 2
    assert audit.verify(w.eng)["ok"]
