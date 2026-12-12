# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""GUI-only scope editing (tools/gui_server.py): testing window, targets (proposal + named acceptance),
never-touch list, Tier-3 confirmations, the "Ready to run?" endpoint and run gate, runner block mapping and the
per-run sudo opt-in passed as -AllowSudoThisRun.

Every edit needs a typed human name (never a placeholder), is recorded with who and when, is refused during a
run and on a signed engagement, and keeps a .bak copy. Nothing here pre-fills an approver or a window.
Synthetic data only (RFC 1918 / RFC 5737 addresses, example names). No runner, ssh or PowerShell is started.
"""
import base64
import datetime
import hashlib
import io
import json
import threading
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import gui_server as gs

UTC = datetime.timezone.utc
F = "%Y-%m-%dT%H:%M:%SZ"
WHO = "Pat Example"


def _now():
    return datetime.datetime.now(UTC).replace(microsecond=0)


def win(start_h=-1, end_h=48):
    n = _now()
    return {"start": (n + datetime.timedelta(hours=start_h)).strftime(F),
            "end": (n + datetime.timedelta(hours=end_h)).strftime(F)}


def make_eng(tmp_path, scope=None, name="eng"):
    eng = tmp_path / name
    eng.mkdir(parents=True, exist_ok=True)
    if scope is not None:
        (eng / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    return eng


def good_scope(**over):
    s = {"authorizedBy": "Pat Example (IT Manager)", "inScopeCidrs": ["192.168.10.0/24"], "inScopeHosts": [],
         "outOfScope": ["192.168.10.1"], "window": win(),
         "tier3Governance": {"enabled": False, "socNotified": False, "isolatedOrHardenedTargetConfirmed": False}}
    s.update(over)
    return s


def read_scope(eng):
    return json.loads((Path(eng) / "scope.json").read_text(encoding="utf-8"))


def _handler(path, body=None):
    h = gs.OrchestratorHandler.__new__(gs.OrchestratorHandler)
    h.path = path
    out = {"data": None, "code": None}

    def send_json(data, code=200):
        out["data"], out["code"] = data, code

    h.send_json = send_json
    h.send_error = MagicMock()
    h._guard = MagicMock(return_value=True)
    h.headers = {"Content-Type": "application/json"}
    h.wfile = io.BytesIO()
    h.send_response = lambda code, message=None: out.__setitem__("code", code)
    h.send_header = lambda k, v: None
    h.end_headers = lambda: None
    if body is not None:
        raw = json.dumps(body).encode("utf-8")
        h.rfile = MagicMock()
        h.rfile.read = MagicMock(return_value=raw)
        h.headers["Content-Length"] = str(len(raw))
    return h, out


def post(path, body, eng):
    h, out = _handler(path, body)
    with patch("gui_server.resolve_eng_dir", return_value=str(eng)):
        h.do_POST()
    return out


def get(path, eng):
    h, out = _handler(path)
    with patch("gui_server.resolve_eng_dir", return_value=str(eng)):
        h.do_GET()
    return out


@pytest.fixture(autouse=True)
def _clean_state():
    keep = dict(gs.RUN_STATE)
    gs.RUN_STATE.update(status="IDLE", thread=None, process=None)
    yield
    gs.RUN_STATE.clear()
    gs.RUN_STATE.update(keep)


# ------------------------------------------------------------------------------------------- state + readiness

def test_scope_state_reports_what_the_panels_show(tmp_path):
    eng = make_eng(tmp_path, good_scope(credentialedScope={"linux": {"authorized": True, "sudoAllowed": True}}))
    out = get("/api/scope/state?eng=x", eng)
    d = out["data"]
    assert out["code"] in (None, 200) and d["ok"] and d["state"] == "ok"
    assert d["targets"]["cidrs"] == ["192.168.10.0/24"] and d["outOfScope"] == ["192.168.10.1"]
    assert d["sudoAllowed"] is True and d["maxWindowDays"] == 31 and d["signed"] is False


def test_readiness_approver_item_needs_the_applied_authorization_not_a_typed_name(tmp_path):
    """Typing a name does not turn 'Approver named' green: only the authorization saved by Apply Authorization
    (after the confirmation tick, recorded with who and when) does."""
    eng = make_eng(tmp_path, good_scope(authorizedBy=""))
    d = post("/api/readiness", {"tier": 1}, eng)["data"]
    assert d["ok"] and "auth.approver" in d["blocking"]
    d = post("/api/readiness", {"tier": 1, "approverName": WHO}, eng)["data"]
    assert "auth.approver" in d["blocking"]
    assert read_scope(eng)["authorizedBy"] == ""            # the check never writes
    out = post("/api/apply-authorization", {"approverName": WHO, "companyName": "Example Org"}, eng)
    assert out["code"] == 400                               # no confirmation tick: nothing saved
    out = post("/api/apply-authorization", {"approverName": WHO, "companyName": "Example Org", "attestation": True}, eng)
    assert out["data"]["ok"]
    sc = read_scope(eng)
    assert sc["authorizedBy"] == WHO and sc["authorization"]["by"] == WHO and sc["authorization"]["at"]
    d = post("/api/readiness", {"tier": 1}, eng)["data"]
    assert "auth.approver" not in d["blocking"]


@pytest.mark.readiness_enforced
def test_run_refuses_a_different_name_than_the_applied_authorization(tmp_path, monkeypatch):
    eng = make_eng(tmp_path, good_scope())
    monkeypatch.setattr(gs, "easy_run_supports", lambda p: True)
    monkeypatch.setattr(gs, "aup_status", lambda: {"accepted": True})
    started = MagicMock()
    monkeypatch.setattr(gs, "execute_runner_thread", started)
    assert gs.saved_approver_mismatch(str(eng), "Robin Sample") is True
    assert gs.saved_approver_mismatch(str(eng), "Pat Example (IT Manager)") is False
    body = {"tier": 1, "engagementDir": "x", "approverName": "Robin Sample", "aiProvider": "none"}
    with patch("gui_server.cloud_sync_provider", return_value=None):
        out = post("/api/run-assessment", body, eng)
    assert out["code"] == 409 and out["data"]["error_key"] == "ready.auth.approver_differs", out["data"]
    assert not started.called and read_scope(eng)["authorizedBy"] == "Pat Example (IT Manager)"


@pytest.mark.readiness_enforced
def test_run_gate_refuses_with_409_and_the_blocking_items(tmp_path, monkeypatch):
    eng = make_eng(tmp_path, good_scope(window={}))
    monkeypatch.setattr(gs, "easy_run_supports", lambda p: True)
    started = MagicMock()
    monkeypatch.setattr(gs, "execute_runner_thread", started)
    body = {"tier": 1, "engagementDir": "x", "approverName": WHO, "aiProvider": "none",
            "operatorConfirmedActive": True, "sshUser": "scan", "sshKeyName": "id_ed25519"}
    with patch("gui_server.cloud_sync_provider", return_value=None):
        out = post("/api/run-assessment", body, eng)
    assert out["code"] == 409 and out["data"]["error_key"] == "ready.blocked"
    assert "window.missing" in out["data"]["blocking"]
    assert all(it.get("key", "").startswith("ready.") for it in out["data"]["items"])
    assert gs.RUN_STATE["status"] == "IDLE" and not started.called


@pytest.mark.readiness_enforced
def test_run_gate_refuses_sudo_without_scope_permission(tmp_path, monkeypatch):
    eng = make_eng(tmp_path, good_scope(credentialedScope={"linux": {"authorized": True, "sudoAllowed": False}}))
    monkeypatch.setattr(gs, "easy_run_supports", lambda p: True)
    d = gs.run_readiness(str(eng), {"tier": 2, "approverName": WHO, "adminName": WHO, "approveTasks": ["T2-EXAMPLE-01"],
                                    "sshSudo": True}, for_gate=True)
    assert "sudo.not_allowed" in d["blocking"]


# ------------------------------------------------------------------------------------------- window

def test_window_needs_name_and_confirmation_and_records_who(tmp_path):
    eng = make_eng(tmp_path, good_scope(window={}))
    w = win(0, 72)
    out = post("/api/scope/window", dict(w, by=WHO), eng)
    assert out["code"] == 400 and out["data"]["error_key"] == "scope.api.confirm"
    out = post("/api/scope/window", dict(w, by="REPLACE with your name", confirmed=True), eng)
    assert out["code"] == 400 and out["data"]["error_key"] == "scope.api.name_placeholder"
    out = post("/api/scope/window", dict(w, by="", confirmed=True), eng)
    assert out["data"]["error_key"] == "scope.api.name_empty"
    out = post("/api/scope/window", dict(w, by=WHO, confirmed=True), eng)
    assert out["data"]["ok"] is True and out["data"]["backup"]
    s = read_scope(eng)
    assert s["window"] == w
    assert s["windowConfirmation"]["by"] == WHO and s["windowConfirmation"]["via"] == "gui" and s["windowConfirmation"]["at"]
    assert out["data"]["state"]["window"]["start"] == w["start"]
    assert "WINDOW by Pat Example" in (eng / "activity-log.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("w,key", [
    ({"start": "2026-12-05T08:00:00", "end": "2026-12-06T08:00:00"}, "win.api.zone"),
    (win(10, 5), "win.api.order"),
    (win(0, 24 * 40), "win.api.too_long"),
    (win(-48, -24), "win.api.past"),
])
def test_window_rules_are_the_same_as_the_runner(tmp_path, w, key):
    eng = make_eng(tmp_path, good_scope(window={}))
    out = post("/api/scope/window", dict(w, by=WHO, confirmed=True), eng)
    assert out["code"] == 400 and out["data"]["error_key"] == key
    assert read_scope(eng)["window"] == {}


def test_window_keeps_blackouts(tmp_path):
    bo = [{"start": "2026-12-24T00:00:00Z", "end": "2026-12-26T00:00:00Z"}]
    eng = make_eng(tmp_path, good_scope(window={"start": "x", "end": "y", "blackouts": bo}))
    post("/api/scope/window", dict(win(0, 48), by=WHO, confirmed=True), eng)
    assert read_scope(eng)["window"]["blackouts"] == bo


# ------------------------------------------------------------------------------------------- targets

def test_adding_a_target_only_records_a_proposal(tmp_path):
    eng = make_eng(tmp_path, good_scope())
    out = post("/api/scope/targets/add", {"value": "192.168.20.0/24"}, eng)
    d = out["data"]
    assert d["ok"] and d["kind"] == "addCidr" and d["id"].startswith("SP-")
    assert read_scope(eng)["inScopeCidrs"] == ["192.168.10.0/24"]          # not widened yet
    # A named person accepts it: only then is the scope widened.
    acc = post("/api/scope-proposals/decide", {"id": d["id"], "decision": "ACCEPTED", "decidedBy": WHO}, eng)
    assert acc["data"]["ok"] is True
    assert "192.168.20.0/24" in read_scope(eng)["inScopeCidrs"]


def test_domain_and_host_targets(tmp_path):
    eng = make_eng(tmp_path, good_scope())
    d = post("/api/scope/targets/add", {"value": "*.example.org"}, eng)["data"]
    assert d["kind"] == "addDomain"
    post("/api/scope-proposals/decide", {"id": d["id"], "decision": "ACCEPTED", "decidedBy": WHO}, eng)
    assert read_scope(eng)["inScopeDomains"] == ["*.example.org"]
    d = post("/api/scope/targets/add", {"value": "192.168.10.7"}, eng)["data"]
    assert d["kind"] == "addHost"


def test_first_target_of_a_new_engagement_starts_from_the_baseline_without_approver_or_window(tmp_path):
    eng = make_eng(tmp_path)
    d = post("/api/scope/targets/add", {"value": "192.168.30.0/24"}, eng)["data"]
    assert d["kind"] == "initialScope"
    post("/api/scope-proposals/decide", {"id": d["id"], "decision": "ACCEPTED", "decidedBy": WHO}, eng)
    s = read_scope(eng)
    assert s["inScopeCidrs"] == ["192.168.30.0/24"]
    assert s["authorizedBy"] == "" and s["window"] == {}                     # never pre-filled
    gov = s.get("tier3Governance") or {}
    assert not any(gov.get(f) is True for f in gs.TIER3_ATTEST_FLAGS)


@pytest.mark.parametrize("value,key", [("10.0.0.0/8", "tgt.api.too_broad"), ("203.0.113.0/24", "tgt.api.public"),
                                       ("192.168.10.0/33", "tgt.api.invalid"), ("two words", "tgt.api.invalid"),
                                       ("192.168.10.0/24", "tgt.api.exists")])
def test_bad_targets_are_refused(tmp_path, value, key):
    eng = make_eng(tmp_path, good_scope())
    out = post("/api/scope/targets/add", {"value": value}, eng)
    assert out["code"] in (400, 409) and out["data"]["error_key"] == key
    assert not (eng / "scope-proposals.json").exists() or "PENDING" not in (eng / "scope-proposals.json").read_text(encoding="utf-8")


def test_removing_a_target_is_a_named_confirmed_decision(tmp_path):
    eng = make_eng(tmp_path, good_scope(inScopeCidrs=["192.168.10.0/24", "192.168.20.0/24"]))
    out = post("/api/scope/targets/remove", {"value": "192.168.20.0/24", "by": WHO}, eng)
    assert out["data"]["error_key"] == "scope.api.confirm"
    out = post("/api/scope/targets/remove", {"value": "192.168.99.0/24", "by": WHO, "confirmed": True}, eng)
    assert out["code"] == 404 and out["data"]["error_key"] == "tgt.api.not_found"
    out = post("/api/scope/targets/remove", {"value": "192.168.20.0/24", "by": WHO, "confirmed": True}, eng)
    assert out["data"]["ok"] and read_scope(eng)["inScopeCidrs"] == ["192.168.10.0/24"]
    assert list(eng.glob("scope.json.*.bak"))


# ------------------------------------------------------------------------------------------- never-touch list

def test_exclusions_add_freely_remove_with_name(tmp_path):
    eng = make_eng(tmp_path, good_scope())
    assert post("/api/scope/exclusions", {"op": "add", "value": "printer.local"}, eng)["data"]["ok"]
    assert "printer.local" in read_scope(eng)["outOfScope"]
    out = post("/api/scope/exclusions", {"op": "add", "value": "192.168.10.0/99"}, eng)
    assert out["data"]["error_key"] == "excl.api.invalid"
    out = post("/api/scope/exclusions", {"op": "remove", "value": "printer.local", "confirmed": True}, eng)
    assert out["data"]["error_key"] == "scope.api.name_empty"
    out = post("/api/scope/exclusions", {"op": "remove", "value": "nothing.local", "by": WHO, "confirmed": True}, eng)
    assert out["data"]["error_key"] == "excl.api.not_found"
    out = post("/api/scope/exclusions", {"op": "remove", "value": "printer.local", "by": WHO, "confirmed": True}, eng)
    assert out["data"]["ok"] and "printer.local" not in read_scope(eng)["outOfScope"]
    assert post("/api/scope/exclusions", {"op": "wipe", "value": "x"}, eng)["data"]["error_key"] == "excl.api.op"


# ------------------------------------------------------------------------------------------- Tier 3

def test_tier3_confirmation_is_recorded_with_who_and_when_and_can_be_withdrawn(tmp_path):
    eng = make_eng(tmp_path, good_scope())
    out = post("/api/tier3/attest", {"flag": "socNotified", "value": True, "by": WHO}, eng)
    assert out["data"]["error_key"] == "scope.api.confirm"
    out = post("/api/tier3/attest", {"flag": "socNotified", "value": True, "by": "Security Administrator", "confirmed": True}, eng)
    assert out["data"]["error_key"] == "scope.api.name_placeholder"
    out = post("/api/tier3/attest", {"flag": "allOfThem", "value": True, "by": WHO, "confirmed": True}, eng)
    assert out["data"]["error_key"] == "t3a.api.flag"
    out = post("/api/tier3/attest", {"flag": "socNotified", "value": True, "by": WHO, "confirmed": True}, eng)
    gov = read_scope(eng)["tier3Governance"]
    assert gov["socNotified"] is True and gov["attestations"]["socNotified"]["by"] == WHO
    assert gov["attestations"]["socNotified"]["via"] == "gui" and gov["attestations"]["socNotified"]["at"]
    assert gov["enabled"] is False                                           # one flag at a time, never all at once
    assert out["data"]["state"]["tier3"]["flags"]["socNotified"] is True
    post("/api/tier3/attest", {"flag": "socNotified", "value": False, "confirmed": True}, eng)
    gov = read_scope(eng)["tier3Governance"]
    assert gov["socNotified"] is False and "attestations" not in gov


# ------------------------------------------------------------------------------------------- refusals

def test_edits_refused_during_a_run(tmp_path):
    eng = make_eng(tmp_path, good_scope())
    gs.RUN_STATE["status"] = "RUNNING"
    for path, body in (("/api/scope/window", dict(win(0, 48), by=WHO, confirmed=True)),
                       ("/api/scope/targets/add", {"value": "192.168.20.0/24"}),
                       ("/api/scope/exclusions", {"op": "add", "value": "printer.local"}),
                       ("/api/tier3/attest", {"flag": "enabled", "value": True, "by": WHO, "confirmed": True})):
        out = post(path, body, eng)
        assert out["code"] == 409 and out["data"]["error_key"] == "scope.api.busy", path


def test_edits_refused_on_a_signed_engagement(tmp_path):
    eng = make_eng(tmp_path, good_scope())
    (eng / "operator.pub").write_text("synthetic", encoding="utf-8")
    before = (eng / "scope.json").read_bytes()
    out = post("/api/scope/exclusions", {"op": "add", "value": "printer.local"}, eng)
    assert out["code"] == 409 and out["data"]["error_key"] == "scope.api.signed"
    assert (eng / "scope.json").read_bytes() == before


def test_edits_refused_on_an_unreadable_scope(tmp_path):
    eng = make_eng(tmp_path)
    (eng / "scope.json").write_text("{broken", encoding="utf-8")
    out = post("/api/scope/exclusions", {"op": "add", "value": "printer.local"}, eng)
    assert out["code"] == 409 and out["data"]["error_key"] == "scope.api.unreadable"
    assert (eng / "scope.json").read_text(encoding="utf-8") == "{broken"


# ------------------------------------------------------------------------------------------- runner wiring

def test_block_info_maps_runner_ids_to_fix_panels():
    b = gs.block_info("window.ended")
    assert b == {"rule": "window.ended", "key": "ready.window.ended", "panel": "window", "focus": "win-start"}
    assert gs.block_info("scope.review")["panel"] == "targets"
    unknown = gs.block_info("something.new")
    assert unknown["key"] == "ready.blocked" and unknown["panel"] == "scope"
    assert gs.BLOCK_RE.match("AXOLTEK-BLOCK: auth.approver").group(1) == "auth.approver"
    assert gs.BLOCK_RE.match("  AXOLTEK-BLOCK: tier3.flags  ").group(1) == "tier3.flags"
    assert not gs.BLOCK_RE.match("note: AXOLTEK-BLOCK: stop")


def test_hydrate_never_invents_a_testing_window(tmp_path):
    eng = make_eng(tmp_path, good_scope(window={}))
    gs.hydrate_scope_file(str(eng), {"approverName": WHO}, 1)
    assert not (read_scope(eng).get("window") or {}).get("start")


class _FakeProc:
    def __init__(self, cmd, **kw):
        self.cmd, self.env = cmd, dict(kw.get("env") or {})
        self.stdout = io.StringIO("AXOLTEK-BLOCK: window.ended\nREFUSED: the testing window has ended\n")
        self.returncode = 1
        self.pid = 4242
        _FakeProc.last = self

    def wait(self, timeout=None):
        return 1

    def poll(self):
        return 1


def _fake_ssh_dir(home: Path, name="id_ed25519"):
    d = home / ".ssh"
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nSYNTHETIC\n-----END OPENSSH PRIVATE KEY-----\n", encoding="utf-8")
    t, body = b"ssh-ed25519", hashlib.sha256(name.encode()).digest()
    blob = base64.b64encode(len(t).to_bytes(4, "big") + t + len(body).to_bytes(4, "big") + body).decode()
    (d / (name + ".pub")).write_text(f"ssh-ed25519 {blob} user@example\n", encoding="utf-8")


@pytest.mark.parametrize("supports", [True, False])
def test_sudo_opt_in_is_a_runner_argument_and_block_line_is_mapped(tmp_path, monkeypatch, _isolated_home, supports):
    _fake_ssh_dir(Path(_isolated_home))
    eng = make_eng(tmp_path, good_scope(credentialedScope={"linux": {"authorized": True, "sudoAllowed": True}}))
    monkeypatch.delenv("AXOLTEK_SSH_SUDO", raising=False)
    monkeypatch.setattr(gs, "run_environment_grounding", lambda **kw: {"ok": False, "error": "skipped in test"})
    monkeypatch.setattr(gs, "detect_pwsh", lambda: "pwsh-fake")
    monkeypatch.setattr(gs, "easy_run_supports", lambda p: supports if p == "AllowSudoThisRun" else False)
    monkeypatch.setattr(gs.subprocess, "Popen", _FakeProc)
    cfg = {"tier": 2, "engagementDir": str(eng), "approverName": "Pat Example (IT Manager)", "adminName": WHO, "aiProvider": "none",
           "approveTasks": ["T2-EXAMPLE-01"],
           "credentialedScope": {"linux": {"authorized": True, "sudoAllowed": True}},
           "sshUser": "scan", "sshKeyName": "id_ed25519", "sshSudo": True}
    gs.execute_runner_thread(cfg, gs.RUN_STATE["generation"], threading.Event())
    p = _FakeProc.last
    if supports:
        assert "-AllowSudoThisRun" in p.cmd and "AXOLTEK_SSH_SUDO" not in p.env
    else:
        assert "-AllowSudoThisRun" not in p.cmd and p.env.get("AXOLTEK_SSH_SUDO") == "1"
    assert gs.RUN_STATE["status"] == "FAILED"
    assert gs.RUN_STATE["block"]["key"] == "ready.window.ended" and gs.RUN_STATE["block"]["panel"] == "window"


def test_no_sudo_argument_without_the_per_run_opt_in(tmp_path, monkeypatch, _isolated_home):
    _fake_ssh_dir(Path(_isolated_home))
    eng = make_eng(tmp_path, good_scope(credentialedScope={"linux": {"authorized": True, "sudoAllowed": True}}))
    monkeypatch.setenv("AXOLTEK_SSH_SUDO", "1")                           # an inherited value never counts
    monkeypatch.setattr(gs, "run_environment_grounding", lambda **kw: {"ok": False, "error": "skipped in test"})
    monkeypatch.setattr(gs, "detect_pwsh", lambda: "pwsh-fake")
    monkeypatch.setattr(gs, "easy_run_supports", lambda p: p == "AllowSudoThisRun")
    monkeypatch.setattr(gs.subprocess, "Popen", _FakeProc)
    cfg = {"tier": 2, "engagementDir": str(eng), "approverName": "Pat Example (IT Manager)", "adminName": WHO, "aiProvider": "none",
           "approveTasks": ["T2-EXAMPLE-01"],
           "credentialedScope": {"linux": {"authorized": True, "sudoAllowed": True}},
           "sshUser": "scan", "sshKeyName": "id_ed25519", "sshSudo": False}
    gs.execute_runner_thread(cfg, gs.RUN_STATE["generation"], threading.Event())
    assert "-AllowSudoThisRun" not in _FakeProc.last.cmd and "AXOLTEK_SSH_SUDO" not in _FakeProc.last.env


# ------------------------------------------------------------------------------------------- page

def test_page_has_the_gui_controls_and_no_file_editing_instructions():
    src = Path(gs.__file__).read_text(encoding="utf-8")
    for el in ('id="ready-card"', 'id="win-panel"', 'id="tgt-panel"', 'id="excl-panel"', 'id="t3a-box"',
               'id="run-sudo"', 'id="scope-actor"'):
        assert el in src, el
    from axoltek.i18n import CATALOG
    for k in ("gui.help_window", "gui.proposals_help", "js.scope_proposed_alert", "gui.tier3_help", "help.tier.tier3.what"):
        assert "scope.json" not in CATALOG[k] and "Test-Scope" not in CATALOG[k], k
