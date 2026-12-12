# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 5 completeness pass (docs/dev/SWARM-WAVE5-CONTRACT.md 8.1-8.4, closed after review):

* the Hardener's fixes become catalogue cards in normal runs (executor.propose_catalogue),
* AUTO-PATCH passes the update-ring gate (ring order, known-exploited, asset class, window) and runs only under a
  signed policy, approved by a person, attended,
* the Verifier checks a finished fix again and records VERIFIED_FIXED / STILL_OPEN,
* the real OS sandbox backends (job object, low-integrity token, own work folder) through an API double,
* the production script runner gets the backends that passed, the broker port is stable, the firewall rule is real,
* unattended AI scripts read the stored owner switch, the safety box check and the release check.

Nothing here touches the operating system: every Windows call goes to a double, every step to FakeExecBackend.
Addresses are loopback or RFC 5737; names are examples."""

import json
import socket
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))

from test_wave1_core_conductor import KEV, FakeProbe, make_eng  # noqa: E402

from axoltek.remediation import executor  # noqa: E402
from axoltek.swarm import exec_results, hardener_exec, hitl_queue, os_sandbox  # noqa: E402
from axoltek.swarm.executors import Executors  # noqa: E402
from axoltek.swarm.fixtures_approvals import make_demo_policy  # noqa: E402
from axoltek.swarm.fixtures_respond import DEMO_OWNER, FakeExecBackend, make_demo_ceremony  # noqa: E402
from axoltek.swarm.orchestrator import Conductor, RunConfig  # noqa: E402
from axoltek.trust import tickets as tk  # noqa: E402
from axoltek.intel.cisa_kev import CisaKevCatalog  # noqa: E402

CVE = "CVE-2099-0001"
WS = "192.0.2.40"          # the device in the later ring (broad)
PILOT = "192.0.2.41"       # the device in the earlier ring (pilot)


def _test_clock():
    """One clock for the whole module, close to the real one.

    Some code paths (policy expiry, ticket checks) read the real clock, so a hard-coded date turns into a time
    bomb. NOW is the current minute, moved away from midnight UTC so the ALL_DAY window (00:00 + 1439 min) is open
    and the NEVER window (Saturday 00:00, 1 min) is shut, whatever day the suite runs."""
    n = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    if n.hour == 0 and n.minute < 5:
        n = (n - timedelta(days=1)).replace(hour=23, minute=50)
    elif n.hour == 23 and n.minute >= 55:
        n = n.replace(minute=50)
    return n


def _iso(d):
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


NOW = _test_clock()
PILOT_AT = _iso(NOW - timedelta(hours=27))      # the earlier ring finished a day and a bit before NOW
PILOT_FAIL_AT = _iso(NOW - timedelta(hours=3))  # a later failure in the earlier ring
ALL_DAY = [{"name": "always", "timezone": "UTC", "days": ["mon", "tue", "wed", "thu", "fri", "sat", "sun"],
            "start": "00:00", "duration_minutes": 1439}]
NEVER = [{"name": "always", "timezone": "UTC", "days": ["sat"], "start": "00:00", "duration_minutes": 1}]


def _hosts(extra=None):
    return [{"ip": WS, "hostname": "ws01.example.org", "class": "workstation", "ring": "broad"},
            {"ip": PILOT, "hostname": "ws02.example.org", "class": "workstation", "ring": "pilot"}] + list(extra or [])


def _rings(e, *, windows=ALL_DAY, allowed=("workstation",), pilot_soak=0):
    p = e / "patch" / "rings.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({
        "rings": [{"name": "pilot", "order": 0, "window": "always", "tags": ["pilot"], "soak_hours": pilot_soak,
                   "min_success_rate": 1.0, "max_failures": 0},
                  {"name": "broad", "order": 1, "window": "always", "tags": ["broad"], "soak_hours": 0,
                   "min_success_rate": 0.95, "max_failures": 0}],
        "windows": windows, "auto_patch": {"allowed_asset_classes": list(allowed)}}), encoding="utf-8")


def _map(e, entry="example-hardening-audit"):
    p = e / "patch" / "remediation-map.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({CVE: {"entry_id": entry}}), encoding="utf-8")


def _pilot_done(e, outcome="succeeded", at=PILOT_AT):
    rid = exec_results.new_result_id()
    exec_results.append_result(e, {"result_id": rid, "action_id": "AUTO-PATCH",
                                   "entry_id": "example-hardening-audit", "asset": PILOT, "outcome": outcome,
                                   "steps": [], "at": at, "tier": 2})
    if outcome == "succeeded":
        exec_results.append_verify(e, rid, "VERIFIED_FIXED", at=at)


@pytest.fixture
def world(tmp_path):
    e = make_eng(tmp_path, hosts=_hosts(), findings=False)
    (e / "findings").mkdir()
    (e / "findings" / "F-1.md").write_text(f"title: Example flaw\ncve: {CVE}\nasset: {WS}\n", encoding="utf-8")
    cer = make_demo_ceremony(tmp_path / "trust")
    assert cer["ok"]
    _rings(e)
    _map(e)
    return {"e": e, "root": tmp_path / "trust", "cat": cer["catalogue_path"], "tmp": tmp_path}


def _sign(world, classes):
    pol = make_demo_policy(world["e"], classes=classes, ceremony_root=world["root"], now=NOW)
    assert pol["ok"], pol


def _conductor(world, *, signer=None, backend=None, apply_only=False, now=NOW, extra=None):
    ex = Executors(probe_fn=FakeProbe(), exec_backend=backend, ceremony_root=world["root"],
                   catalogue_path=world["cat"], local_addresses=["127.0.0.1", WS, PILOT], os_sandbox={},
                   **(extra or {}))
    c = Conductor(world["e"], RunConfig(attended=True, apply_only=apply_only), executors=ex,
                  kev_catalog=CisaKevCatalog.from_dict(KEV), cache_dir=world["tmp"] / "cache",
                  ownership_check=lambda ip: True, presence_fn=lambda: True,
                  ticket_key=tk.parse_stdin_key(signer.stdin_line()) if signer else None)
    c.now_fn = lambda: now
    return c


def _items(e, aid=None):
    snap = hitl_queue.snapshot(e)
    out = [snap["items"][i] for i in snap["order"]]
    return [x for x in out if aid is None or x.get("action_id") == aid]


# ------------------------------------------------------------------------------------ update-ring gate ---
def test_gate_waits_for_the_earlier_ring(world):
    g = hardener_exec.patch_gate(world["e"], WS, cve=CVE, entry_id="example-hardening-audit",
                                 finding={"kev": True, "severity": "critical"}, now=NOW)
    assert not g["ok"] and g["reason_key"] == "swarm.refuse.ring_order" and g["ring"] == "broad"
    assert g["earlier_rings"] == [{"ring": "pilot", "promote": False, "halt": False}]
    _pilot_done(world["e"])
    g = hardener_exec.patch_gate(world["e"], WS, cve=CVE, entry_id="example-hardening-audit",
                                 finding={"kev": True}, now=NOW)
    assert g["ok"] and g["reason_key"] is None and g["required_tier"] == 2


def test_gate_soak_period_and_halt(world):
    _rings(world["e"], pilot_soak=48)
    _pilot_done(world["e"], at=PILOT_AT)
    g = hardener_exec.patch_gate(world["e"], WS, cve=CVE, entry_id="example-hardening-audit",
                                 finding={"kev": True}, now=NOW)
    assert g["reason_key"] == "swarm.refuse.ring_order"                  # still soaking
    later = NOW + timedelta(days=3)
    assert hardener_exec.patch_gate(world["e"], WS, cve=CVE, entry_id="example-hardening-audit",
                                    finding={"kev": True}, now=later)["ok"]
    _pilot_done(world["e"], outcome="failed_rolled_back", at=PILOT_FAIL_AT)
    g = hardener_exec.patch_gate(world["e"], WS, cve=CVE, entry_id="example-hardening-audit",
                                 finding={"kev": True}, now=later)
    assert not g["ok"] and g["earlier_rings"][-1]["halt"] is True        # the pilot ring failed: halt


def test_gate_refusals(world):
    e = world["e"]
    _pilot_done(e)
    kw = dict(cve=CVE, entry_id="example-hardening-audit", now=NOW)
    assert hardener_exec.patch_gate(e, WS, finding={"severity": "low"}, **kw)["reason_key"] == \
        "swarm.refuse.patch_not_eligible"                                # not known-exploited, not critical
    _rings(e, allowed=())
    assert hardener_exec.patch_gate(e, WS, finding={"kev": True}, **kw)["reason_key"] == \
        "swarm.refuse.patch_not_eligible"                                # class not on the allow-list
    _rings(e, windows=NEVER)
    g = hardener_exec.patch_gate(e, WS, finding={"kev": True}, **kw)
    assert g["reason_key"] == "swarm.refuse.maintenance_window"
    assert hardener_exec.patch_gate(e, WS, finding={"kev": True}, check_window=False, **kw)["ok"]
    _rings(e)
    assert hardener_exec.patch_gate(e, WS, finding={"kev": True, "never_auto_touch": True},
                                    **kw)["required_tier"] == 3
    assert hardener_exec.patch_gate(e, WS, finding={"kev": True}, entry_tier=3, **kw)["ok"] is False


@pytest.mark.parametrize("gate,mode,path,execut,key", [
    ({"ok": True, "required_tier": 2, "reason_key": None}, "ask", "policy_ask", True, None),
    ({"ok": True, "required_tier": 2, "reason_key": None}, None, "recommendation", False,
     "swarm.refuse.no_signed_policy"),
    ({"ok": False, "required_tier": 2, "reason_key": "swarm.refuse.maintenance_window"}, "ask", "policy_ask", True,
     None),                                                              # waits for the window when it would run
    ({"ok": False, "required_tier": 2, "reason_key": "swarm.refuse.ring_order"}, "ask", "recommendation", False,
     "swarm.refuse.ring_order"),
    ({"ok": False, "required_tier": 3, "reason_key": "swarm.refuse.patch_not_eligible"}, "auto", "recommendation",
     False, "swarm.refuse.patch_not_eligible"),
    (None, "ask", "recommendation", False, "swarm.refuse.patch_not_eligible"),
])
def test_classify_auto_patch(gate, mode, path, execut, key):
    class Pol:
        def mode(self, cls):
            return mode if cls == "AUTO-PATCH" else None
    c = hitl_queue.classify("AUTO-PATCH", 2, Pol(), WS, ceremony_active=True, local_target=True, patch_gate=gate)
    assert (c["approval_path"], c["executable"], c["not_executable_key"]) == (path, execut, key)


def test_auto_patch_is_a_ceremony_policy_class(world):
    from axoltek.trust import t2policy
    assert "AUTO-PATCH" in t2policy.executable_classes(ceremony_active=True)
    assert "AUTO-PATCH" not in t2policy.executable_classes(ceremony_active=False)


# --------------------------------------------------------------------------- Hardener -> catalogue card ---
def test_normal_run_turns_the_hardener_fix_into_a_catalogue_card(world):
    _pilot_done(world["e"])
    _sign(world, {"AUTO-PATCH": {"mode": "ask", "limit": 5}})
    assert _conductor(world).run() == 0
    items = [i for i in _items(world["e"], "AUTO-PATCH") if i.get("asset") == WS]
    assert items, "the Hardener's known-exploited fix was not queued"
    it = items[-1]
    assert it["detail"]["kind"] == "catalogue" and it["detail"]["entry_id"] == "example-hardening-audit"
    assert it["args"]["argv"] == ["example-tool", "setting", "audit"]
    assert it["args"]["ring"] == "broad" and it["args"]["cve"] == CVE
    assert it["executable"] is True and it["approval_path"] == "policy_ask"


def test_without_an_earlier_ring_result_the_patch_card_is_a_recommendation(world):
    _sign(world, {"AUTO-PATCH": {"mode": "ask", "limit": 5}})
    assert _conductor(world).run() == 0
    it = [i for i in _items(world["e"], "AUTO-PATCH") if i.get("asset") == WS][-1]
    assert it["executable"] is False and it["not_executable_key"] == "swarm.refuse.ring_order"
    assert it["detail"]["kind"] == "catalogue"                            # the exact command is still shown


def test_no_catalogue_entry_keeps_the_plain_card(world):
    (world["e"] / "patch" / "remediation-map.json").unlink()
    assert _conductor(world).run() == 0
    it = [i for i in _items(world["e"], "AUTO-PATCH") if i.get("asset") == WS][-1]
    assert not it.get("detail") and it["executable"] is False


def test_operator_mapping_is_preferred_and_strict(world):
    e = world["e"]
    assert hardener_exec.operator_mapping(e, CVE, WS) == ("example-hardening-audit", {})
    (e / "patch" / "remediation-map.json").write_text("not json", encoding="utf-8")
    assert hardener_exec.operator_mapping(e, CVE, WS) is None


def test_approved_patch_runs_attended_and_is_verified(world):
    e = world["e"]
    _pilot_done(e)
    _sign(world, {"AUTO-PATCH": {"mode": "ask", "limit": 5}})
    assert _conductor(world).run() == 0
    it = [i for i in _items(e, "AUTO-PATCH") if i.get("asset") == WS][-1]
    s = tk.SessionSigner.generate()
    assert hitl_queue.decide(e, it["card_id"], "APPROVE", approver=DEMO_OWNER, signer=s, now=NOW)["ok"]
    fb = FakeExecBackend()
    assert _conductor(world, signer=s, backend=fb, apply_only=True).run() == 0
    # check before, the fix, the check after, then the Verifier's re-check (the audit entry's checks are "show")
    assert [c["argv"][2] for c in fb.calls] == ["show", "audit", "show", "show"]
    rec = [r for r in exec_results.results(e)[0] if r.get("asset") == WS][-1]
    assert rec["outcome"] == "succeeded" and rec["ring"] == "broad" and rec["verified"] == "VERIFIED_FIXED"


def test_closed_window_keeps_the_approved_patch_waiting(world):
    e = world["e"]
    _pilot_done(e)
    _sign(world, {"AUTO-PATCH": {"mode": "ask", "limit": 5}})
    assert _conductor(world).run() == 0
    it = [i for i in _items(e, "AUTO-PATCH") if i.get("asset") == WS][-1]
    s = tk.SessionSigner.generate()
    assert hitl_queue.decide(e, it["card_id"], "APPROVE", approver=DEMO_OWNER, signer=s, now=NOW)["ok"]
    _rings(e, windows=NEVER)
    fb = FakeExecBackend()
    _conductor(world, signer=s, backend=fb, apply_only=True).run()
    assert fb.calls == []                                                 # nothing ran; still approved


# --------------------------------------------------------------------------------------------- Verifier ---
class _ReCheckFails(FakeExecBackend):
    def __call__(self, argv, stdin, timeout_s):
        rc, out, err = super().__call__(argv, stdin, timeout_s)
        if argv[2:3] == ["show"] and sum(1 for c in self.calls if c["argv"][2:3] == ["show"]) >= 3:
            return 1, out, err
        return rc, out, err


def test_verifier_records_still_open(world):
    e = world["e"]
    _sign(world, {"CATALOGUE-T2-COMMAND": {"mode": "ask", "limit": 5}})
    r = executor.propose_catalogue(e, "example-hardening-audit", asset="127.0.0.1", run_id="r1",
                                   ceremony_root=world["root"], catalogue_path=world["cat"],
                                   local_addresses=["127.0.0.1"], now=NOW)
    assert r["ok"] and r["executable"], r
    s = tk.SessionSigner.generate()
    assert hitl_queue.decide(e, r["card_id"], "APPROVE", approver=DEMO_OWNER, signer=s, now=NOW)["ok"]
    fb = _ReCheckFails()
    assert _conductor(world, signer=s, backend=fb, apply_only=True).run() == 0
    rec = exec_results.results(e)[0][-1]
    assert rec["outcome"] == "succeeded" and rec["verified"] == "STILL_OPEN"


def test_verify_pending_checks_an_unverified_fix_once(world):
    e = world["e"]
    rid = exec_results.new_result_id()
    exec_results.append_result(e, {"result_id": rid, "action_id": "CATALOGUE-T2-COMMAND",
                                   "entry_id": "example-hardening-audit", "asset": "127.0.0.1",
                                   "outcome": "succeeded", "steps": [], "at": PILOT_AT, "tier": 2})
    s = tk.SessionSigner.generate()
    fb = FakeExecBackend()
    _conductor(world, signer=s, backend=fb, apply_only=True).run()
    assert [c["argv"] for c in fb.calls] == [["example-tool", "setting", "show"]]
    assert exec_results.find(e, rid)["verified"] == "VERIFIED_FIXED"
    _conductor(world, signer=s, backend=fb, apply_only=True).run()
    assert len(fb.calls) == 1                                             # checked once only


def test_no_verification_without_an_attended_apply(world):
    e = world["e"]
    exec_results.append_result(e, {"result_id": exec_results.new_result_id(), "action_id": "CATALOGUE-T2-COMMAND",
                                   "entry_id": "example-hardening-audit", "asset": "127.0.0.1",
                                   "outcome": "succeeded", "steps": [], "at": PILOT_AT, "tier": 2})
    fb = FakeExecBackend()
    _conductor(world, backend=fb).run()
    assert fb.calls == []


# ------------------------------------------------------------------------------- OS sandbox (real side) ---
class FakeApi:
    """Windows API double: records the order of calls; can fail one of them."""

    def __init__(self, fail=None, supported=True):
        self.calls, self.fail, self._supported, self.closed = [], fail, supported, []

    def supported(self):
        return self._supported

    def _do(self, name, *a):
        self.calls.append((name,) + a)
        if self.fail == name:
            raise OSError(5, name)

    def create_job(self, *, memory_mb, active_processes):
        self._do("create_job", memory_mb, active_processes)
        return "JOB"

    def lower_token(self, handle, *, strip_privileges):
        self._do("lower_token", handle, strip_privileges)

    def label_low(self, path):
        self._do("label_low", str(path))

    def assign(self, job, handle):
        self._do("assign", job, handle)

    def resume(self, handle):
        self._do("resume", handle)

    def terminate_job(self, job):
        self._do("terminate_job", job)

    def close(self, h):
        self.closed.append(h)


class FakePopen:
    instances = []

    def __init__(self, argv, **kw):
        self.argv, self.kw, self._handle, self.returncode = argv, kw, 4242, 0
        self.killed, self.timeout = False, kw.pop("_timeout", False)
        FakePopen.instances.append(self)

    def communicate(self, timeout=None):
        if self.timeout and not self.killed:
            raise subprocess.TimeoutExpired(self.argv, timeout)
        return ("out", "err")

    def kill(self):
        self.killed = True


def _wrapped(api):
    kw = {"shell": False, "capture_output": True, "text": True, "timeout": 5, "env": {"PATH": ""}}
    for b in os_sandbox.real_backends(api=api).values():
        if b.available():
            kw = b.wrap(kw)
    return kw


def test_real_backends_with_an_api_double():
    api = FakeApi()
    bk = os_sandbox.real_backends(api=api)
    assert set(bk) == set(os_sandbox.CHECKS)
    assert [c for c in os_sandbox.CHECKS if bk[c].available()] == ["job_object", "restricted_token",
                                                                   "no_write_outside"]
    spec = _wrapped(api)[os_sandbox.SANDBOX_KW]
    assert spec["job"]["kill_on_close"] is True and spec["job"]["breakaway"] is False
    assert spec["low_integrity"] and spec["strip_privileges"] and spec["work_folder_only"]
    assert not os_sandbox.real_backends(api=FakeApi(supported=False))["job_object"].available()


def test_real_backends_are_refused_under_pytest():
    with pytest.raises(Exception):
        os_sandbox.real_backends()
    with pytest.raises(Exception):
        os_sandbox.real_api()


def test_sandboxed_run_limits_the_child_before_it_starts(tmp_path):
    api = FakeApi()
    FakePopen.instances.clear()
    res = os_sandbox.sandboxed_run(["pwsh", "-NoProfile"], _wrapped(api), api=api, work_dir=tmp_path / "w",
                                   popen=FakePopen)
    assert res.returncode == 0 and res.stdout == "out"
    p = FakePopen.instances[-1]
    assert p.kw["creationflags"] & os_sandbox.CREATE_SUSPENDED
    assert p.kw["env"]["TEMP"] == str(tmp_path / "w") and p.kw["cwd"] == str(tmp_path / "w")
    names = [c[0] for c in api.calls]
    # labelled work folder, lowered token, job assigned: all BEFORE the child resumes
    assert names == ["label_low", "lower_token", "create_job", "assign", "resume"]
    assert api.closed == ["JOB"]                                          # kill-on-close: ends with the launch


@pytest.mark.parametrize("fail", ["lower_token", "create_job", "assign", "resume"])
def test_sandboxed_run_refuses_and_ends_the_child_on_any_failure(tmp_path, fail):
    api = FakeApi(fail=fail)
    FakePopen.instances.clear()
    with pytest.raises(OSError):
        os_sandbox.sandboxed_run(["pwsh"], _wrapped(api), api=api, work_dir=tmp_path / "w", popen=FakePopen)
    assert FakePopen.instances[-1].killed
    names = [c[0] for c in api.calls]
    assert names.index(fail) == len(names) - 1                            # nothing after the failed step
    if fail != "resume":
        assert "resume" not in names                                      # the script never started


def test_sandboxed_run_timeout_ends_the_whole_job(tmp_path):
    api = FakeApi()
    kw = _wrapped(api)
    kw["_timeout"] = True
    with pytest.raises(subprocess.TimeoutExpired):
        os_sandbox.sandboxed_run(["pwsh"], kw, api=api, work_dir=tmp_path / "w", popen=FakePopen)
    assert ("terminate_job", "JOB") in api.calls and api.closed == ["JOB"]


def test_sandboxed_run_refuses_breakaway_and_shell(tmp_path):
    api = FakeApi()
    kw = _wrapped(api)
    kw[os_sandbox.SANDBOX_KW]["job"]["breakaway"] = True
    with pytest.raises(RuntimeError):
        os_sandbox.sandboxed_run(["pwsh"], kw, api=api, work_dir=tmp_path / "w", popen=FakePopen)
    kw = _wrapped(api)
    kw["shell"] = True
    with pytest.raises(RuntimeError):
        os_sandbox.sandboxed_run(["pwsh"], kw, api=api, work_dir=tmp_path / "w", popen=FakePopen)
    with pytest.raises(RuntimeError):
        os_sandbox.sandboxed_run(["pwsh"], _wrapped(api), api=FakeApi(supported=False), popen=FakePopen)


def test_passed_backends_only_after_a_current_check(tmp_path):
    from axoltek.swarm.fixtures_respond import FakeCanaryLauncher
    api = FakeApi()
    bk = os_sandbox.real_backends(api=api)
    root = tmp_path / "sbx"
    assert os_sandbox.passed_backends(root, backends=bk) is None          # never checked
    blocked = {"job_object": True, "restricted_token": True, "network_broker_only": False, "no_write_outside": True}
    r = os_sandbox.run_check(backends=bk, root=root, launcher=FakeCanaryLauncher(blocked=blocked), broker_port=47361)
    assert r["state"] == "partial" and r["checks"]["network_broker_only"] == "unavailable"
    got = os_sandbox.passed_backends(root, backends=bk)
    assert set(got) == {"job_object", "restricted_token", "no_write_outside"}
    assert os_sandbox.passed_backends(root, backends=bk, now=datetime.now(timezone.utc) + timedelta(days=8)) is None


def test_runner_uses_the_sandboxed_launch(tmp_path, monkeypatch):
    from axoltek.gate.runner import ScriptSandboxRunner
    seen = {}

    def fake_run(argv, kw, *, api=None, work_dir=None, popen=None):
        seen.update(argv=argv, kw=kw, api=api, work_dir=work_dir)
        return subprocess.CompletedProcess(argv, 0, "done", "")

    monkeypatch.setattr(os_sandbox, "sandboxed_run", fake_run)
    api = FakeApi()
    bk = {k: v for k, v in os_sandbox.real_backends(api=api).items() if v.available()}
    r = ScriptSandboxRunner(tmp_path / "eng", os_sandbox=bk, sandbox_api=api).execute_script(
        "Write-Output 'x'", broker_port=47361, broker_token="t")
    assert r.success and seen["api"] is api
    spec = seen["kw"][os_sandbox.SANDBOX_KW]
    assert spec["job"]["kill_on_close"] and spec["low_integrity"] and spec["work_folder_only"]
    assert Path(seen["work_dir"]).parent == (tmp_path / "eng" / "assets").resolve()
    assert seen["kw"]["timeout"] == 30.0 and seen["argv"][0] == "pwsh"


def test_agent_loop_hands_the_backends_to_the_runner(tmp_path):
    from axoltek.agent.loop import AgentLoop
    from axoltek.guard.broker import GuardBroker
    from axoltek.swarm.providers import NoModelRouter
    e = make_eng(tmp_path)
    bk = {k: v for k, v in os_sandbox.real_backends(api=FakeApi()).items() if v.available()}
    loop = AgentLoop(e, GuardBroker(e), NoModelRouter(), os_sandbox=bk)
    assert loop.sandbox_runner.os_sandbox == bk
    assert AgentLoop(e, GuardBroker(e), NoModelRouter()).sandbox_runner.os_sandbox is None


def test_conductor_passes_injected_backends(world):
    bk = {k: v for k, v in os_sandbox.real_backends(api=FakeApi()).items() if v.available()}
    c = _conductor(world, extra={})
    c.executors.os_sandbox = bk
    assert c._os_sandbox_backends() == bk
    c.executors.os_sandbox = {}
    assert c._os_sandbox_backends() is None


# ------------------------------------------------------------------------------ broker port + firewall ---
def test_firewall_plan_names_the_stable_broker_port_and_the_script_program():
    p = os_sandbox.firewall_plan(program="C:\\Program Files\\Example\\pwsh.exe")
    assert p["ok"] and p["broker_port"] == os_sandbox.DEFAULT_BROKER_PORT
    lo, hi = os_sandbox.DEFAULT_BROKER_PORT - 1, os_sandbox.DEFAULT_BROKER_PORT + 1
    assert f"remoteport=1-{lo},{hi}-65535" in p["argv"]
    assert "program=C:\\Program Files\\Example\\pwsh.exe" in p["argv"]
    assert p["argv"][:5] == ["netsh", "advfirewall", "firewall", "add", "rule"]   # shown only, never run


def test_broker_uses_the_stable_port_and_falls_back_when_taken(tmp_path):
    from axoltek.guard.broker import GuardBroker
    holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    holder.bind(("127.0.0.1", 0))
    holder.listen(1)
    taken = holder.getsockname()[1]
    try:
        b = GuardBroker(tmp_path, port=taken, port_fallback=True)
        got = b.start_server()
        try:
            assert got != taken and got > 0
        finally:
            b.stop_server()
        with pytest.raises(OSError):
            GuardBroker(tmp_path, port=taken).start_server()               # without fallback: refused
    finally:
        holder.close()


# ----------------------------------------------------------------------------------- unattended scripts ---
def test_run_config_carries_the_owner_switch(tmp_path):
    from axoltek.swarm import ai_config
    e = make_eng(tmp_path)
    s = ai_config.normalize_settings({"ai": "off", "speed": "normal", "scripts": True})
    assert ai_config.write_run_config(e, s, by="gui", policy_id=None, installed=None, eval_results=None,
                                      ollama_url="http://127.0.0.1:11434", scripts_unattended=True)["ok"]
    cfg, why = ai_config.read_run_config(e)
    assert why is None and cfg["scripts_unattended"] is True
    doc = json.loads(ai_config.config_path(e).read_text(encoding="utf-8"))
    doc["scripts_unattended"] = "yes"
    ai_config.config_path(e).write_text(json.dumps(doc), encoding="utf-8")
    assert ai_config.read_run_config(e)[0] is None                       # strict: not a bool -> refused


class _Stub:
    def __init__(self, speed="normal", attended=False, osb=None):
        self.config = type("C", (), {"speed": speed, "attended": attended, "ai": "local"})()
        self.speed = type("S", (), {"model_calls_max": 0})()
        self.eng = None
        self.loop = type("L", (), {"sandbox_runner": type("R", (), {"os_sandbox": osb})()})()


def _runtime(stub, *, sandbox="verified", gate=True, opt_in=True):
    from axoltek.swarm.ai_runtime import AiRuntime
    rt = AiRuntime(stub, presence_fn=lambda: False, sandbox_state_fn=lambda: sandbox, release_gate_fn=lambda: gate)
    rt.scripts_setting, rt.scripts_unattended, rt.sessions = True, opt_in, {"scripter": object()}
    return rt


FULL = {c: type("B", (), {"available": lambda self: True})() for c in os_sandbox.CHECKS}


@pytest.mark.parametrize("kw,stub_kw,on,key", [
    ({}, {"osb": FULL}, True, "swarm.scripts.allowed"),
    ({"sandbox": "partial"}, {"osb": FULL}, False, "swarm.scripts.sandbox_unverified"),
    ({"opt_in": False}, {"osb": FULL}, False, "swarm.scripts.opt_in_off"),
    ({"gate": False}, {"osb": FULL}, False, "swarm.scripts.gate_off"),
    ({}, {"osb": FULL, "speed": "gentle"}, False, "swarm.scripts.gentle_off"),
    ({}, {"osb": {k: v for k, v in FULL.items() if k != "network_broker_only"}}, False,
     "swarm.scripts.sandbox_unverified"),                               # the launcher must apply every limit
    ({}, {"osb": None}, False, "swarm.scripts.sandbox_unverified"),
])
def test_unattended_scripts_follow_the_policy(kw, stub_kw, on, key):
    st = _runtime(_Stub(**stub_kw), **kw).scripts_state()
    assert (st["on"], st["reason_key"]) == (on, key)


def test_attended_scripts_keep_the_wave2_rule():
    st = _runtime(_Stub(attended=True, osb=None)).scripts_state()
    assert st == {"on": False, "reason_key": "swarm.scripts.owner_away"}   # presence_fn says away
