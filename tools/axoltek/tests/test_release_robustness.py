# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Pre-release robustness and maintainability fixes (public release review).

Covers: signed-engagement hydration, corrupt scope.json, fail-closed scope-proposals lock, operator
key initialisation, GUI shutdown cleanup, maintenance job tracking, HITL shutdown records, atomic
writers, unreadable findings in the report, BOM-tolerant signature verification, schedule defaults,
the single legal/AUP/version sources and the device bridge's USB re-send rule. No network, no device.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import gui_server

REPO = Path(__file__).resolve().parents[3]
TOOLS = REPO / "tools"


def _scope(eng: Path, data: dict) -> Path:
    eng.mkdir(parents=True, exist_ok=True)
    p = eng / "scope.json"
    p.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return p


SIGNED_SCOPE = {
    "authorizedBy": "Alice Auditor",
    "inScopeCidrs": ["10.20.30.0/24"],
    "inScopeHosts": [],
    "window": {"start": "2026-11-01T00:00:00+00:00", "end": "2026-12-01T00:00:00+00:00"},
    "tier3Governance": {"enabled": False},
}


# --------------------------------------------------------------------- hydrate / restore
def test_hydrate_unsigned_writes_atomically_and_restore_puts_original_back(tmp_path):
    eng = tmp_path / "eng"
    original = dict(SIGNED_SCOPE)
    p = _scope(eng, original)
    text = gui_server.hydrate_scope_file(str(eng), {"approverName": "alice auditor", "companyName": "Acme"}, 1)
    hydrated = json.loads(p.read_text(encoding="utf-8"))
    # The applied approver is never replaced by the name typed on the run form.
    assert hydrated["authorizedBy"] == "Alice Auditor" and hydrated["engagement"].startswith("Acme")
    assert not list(eng.glob("*.tmp"))
    assert gui_server.restore_scope_file(str(eng), text) is True
    restored = json.loads(p.read_text(encoding="utf-8"))
    assert "engagement" not in restored and restored["inScopeCidrs"] == ["10.20.30.0/24"]


def test_hydrate_unsigned_refuses_a_different_approver_and_leaves_the_scope(tmp_path):
    eng = tmp_path / "eng"
    p = _scope(eng, SIGNED_SCOPE)
    before = p.read_bytes()
    blocked = []
    out = gui_server.hydrate_scope_file(str(eng), {"approverName": "Bob Approver"}, 1, blocked=blocked)
    assert out is None and p.read_bytes() == before
    assert blocked == [gui_server.APPROVER_DIFFERS_MSG]


def test_worker_stops_when_the_typed_approver_differs_from_the_applied_one(tmp_path, monkeypatch):
    eng = tmp_path / "eng"
    _scope(eng, SIGNED_SCOPE)                              # unsigned: no operator.pub
    monkeypatch.setattr(gui_server, "run_environment_grounding", lambda **kw: {"ok": False, "error": "skipped"})
    popen = MagicMock()
    monkeypatch.setattr(gui_server.subprocess, "Popen", popen)
    with gui_server.RUN_LOCK:
        gui_server.RUN_STATE["generation"] += 1
        gen = gui_server.RUN_STATE["generation"]
    gui_server.execute_runner_thread({"engagementDir": str(eng), "approverName": "Someone Else", "tier": 1,
                                      "aiProvider": "none"}, gen, threading.Event())
    assert gui_server.RUN_STATE["status"] == "NEEDS_REVIEW"
    assert gui_server.RUN_STATE["block"]["key"] == "ready.auth.approver_differs"
    assert gui_server.RUN_STATE["block"]["panel"] == "approver"
    assert json.loads((eng / "scope.json").read_text(encoding="utf-8"))["authorizedBy"] == "Alice Auditor"
    assert not popen.called


def test_hydrate_signed_engagement_never_rewrites_scope(tmp_path):
    eng = tmp_path / "eng"
    p = _scope(eng, SIGNED_SCOPE)
    (eng / "operator.pub").write_text("pub", encoding="utf-8")
    before = p.read_bytes()
    blocked, review = [], []
    out = gui_server.hydrate_scope_file(str(eng), {"approverName": "Alice Auditor"}, 1, review=review, blocked=blocked)
    assert out is None and blocked == [] and review == []       # identical: runs, nothing to restore
    assert p.read_bytes() == before                            # signed window kept, file untouched


def test_hydrate_signed_engagement_reports_differing_fields(tmp_path):
    eng = tmp_path / "eng"
    p = _scope(eng, SIGNED_SCOPE)
    (eng / "operator.pub").write_text("pub", encoding="utf-8")
    before = p.read_bytes()
    blocked = []
    out = gui_server.hydrate_scope_file(str(eng), {"approverName": "Mallory", "companyName": "Other"}, 1, blocked=blocked)
    assert out is None and p.read_bytes() == before
    assert len(blocked) == 1 and "signed" in blocked[0]
    assert "authorizedBy" in blocked[0] and "engagement" in blocked[0]


def test_hydrate_corrupt_scope_is_quarantined_not_replaced(tmp_path):
    eng = tmp_path / "eng"
    eng.mkdir()
    p = eng / "scope.json"
    p.write_text('{"inScopeCidrs": ["10.1.1.0/24",', encoding="utf-8")
    before = p.read_bytes()
    blocked = []
    out = gui_server.hydrate_scope_file(str(eng), {"approverName": "Bob"}, 1, blocked=blocked)
    assert out is None and p.read_bytes() == before
    copies = list(eng.glob("scope.json.unreadable-*"))
    assert len(copies) == 1 and copies[0].read_bytes() == before
    assert "could not be read" in blocked[0] and copies[0].name in blocked[0]


def test_worker_stops_with_needs_review_when_hydrate_blocks(tmp_path, monkeypatch):
    eng = tmp_path / "eng"
    _scope(eng, SIGNED_SCOPE)
    (eng / "operator.pub").write_text("pub", encoding="utf-8")
    monkeypatch.setattr(gui_server, "run_environment_grounding", lambda **kw: {"ok": False, "error": "skipped"})
    popen = MagicMock()
    monkeypatch.setattr(gui_server.subprocess, "Popen", popen)
    with gui_server.RUN_LOCK:
        gui_server.RUN_STATE["generation"] += 1
        gen = gui_server.RUN_STATE["generation"]
    cancel = threading.Event()
    gui_server.execute_runner_thread({"engagementDir": str(eng), "approverName": "Someone Else", "tier": 1,
                                      "aiProvider": "none"}, gen, cancel)
    assert gui_server.RUN_STATE["status"] == "NEEDS_REVIEW"
    assert "signed" in gui_server.RUN_STATE["lastError"]
    assert not popen.called


# --------------------------------------------------------------------- locks and writers
def test_scope_proposals_lock_fails_closed(tmp_path):
    eng = tmp_path / "eng"
    eng.mkdir()
    lock = eng / "scope-proposals.json.lock"
    lock.write_text("held", encoding="utf-8")
    with pytest.raises(gui_server.ScopeLockBusy):
        with gui_server.InterProcessFileLock(str(lock), timeout=0.2):
            pass
    assert lock.exists()                                   # someone else's lock is left alone
    real_lock = gui_server.InterProcessFileLock
    with patch.object(gui_server, "InterProcessFileLock", lambda path: real_lock(path, timeout=0.2)):
        assert gui_server.append_scope_proposal(str(eng), "addCidr", "10.9.9.0/24", "gui", "test") == (None, False)
    assert not (eng / "scope-proposals.json").exists()


def test_lock_busy_maps_to_503():
    h = gui_server.OrchestratorHandler.__new__(gui_server.OrchestratorHandler)
    sent = {}
    h.send_json = lambda data, code=200: sent.update(data=data, code=code)
    h._do_get = MagicMock(side_effect=gui_server.ScopeLockBusy("busy"))
    h.do_GET()
    assert sent["code"] == 503 and sent["data"]["reason"] == "lock_busy"


def test_atomic_writers_leave_no_temp_file_on_failure(tmp_path):
    target = tmp_path / "x.json"
    with pytest.raises(TypeError):
        gui_server.write_json_atomic(str(target), {"bad": object()})
    assert not target.exists() and not list(tmp_path.iterdir())
    with patch.object(gui_server.os, "replace", side_effect=OSError("disk full")):
        with pytest.raises(OSError):
            gui_server.write_private_file(str(tmp_path / "secret.txt"), "token")
    assert not list(tmp_path.iterdir())


# --------------------------------------------------------------------- operator keys
def _post(path, payload, eng):
    h = gui_server.OrchestratorHandler.__new__(gui_server.OrchestratorHandler)
    sent = {}
    h.send_json = lambda data, code=200: sent.update(data=data, code=code)
    h.send_error = MagicMock()
    h._guard = MagicMock(return_value=True)
    body = json.dumps(payload).encode("utf-8")
    h.headers = {"Content-Type": "application/json", "Content-Length": str(len(body))}
    h.rfile = MagicMock()
    h.rfile.read = MagicMock(return_value=body)
    h.path = path
    with patch("gui_server.resolve_eng_dir", return_value=str(eng)):
        h.do_POST()
    return sent.get("data"), sent.get("code", 200)


@pytest.fixture
def keys_home(tmp_path, monkeypatch):
    kd = tmp_path / "keys"
    monkeypatch.setattr(gui_server, "operator_keys_dir", lambda: str(kd))
    return kd


def test_init_keys_requires_passphrase_and_is_idempotent(tmp_path, keys_home):
    pytest.importorskip("cryptography")
    eng = tmp_path / "eng"
    _scope(eng, SIGNED_SCOPE)
    out, code = _post("/api/trust/init-keys", {"engagementDir": str(eng)}, eng)
    assert code == 400 and not (eng / "operator.pub").exists()
    out, code = _post("/api/trust/init-keys", {"engagementDir": str(eng), "passphrase": "correct horse 1"}, eng)
    assert code == 200 and out["ok"] and out["encrypted"] and out["rotated"] is False
    assert Path(out["privateKeyPath"]).parent == keys_home
    pub_before = (eng / "operator.pub").read_bytes()
    out, code = _post("/api/trust/init-keys", {"engagementDir": str(eng), "passphrase": "correct horse 1"}, eng)
    assert code == 409 and (eng / "operator.pub").read_bytes() == pub_before
    out, code = _post("/api/trust/init-keys", {"engagementDir": str(eng), "passphrase": "x2", "rotate": True}, eng)
    assert code == 200 and out["rotated"] is True and (eng / "operator.pub").read_bytes() != pub_before


def test_init_keys_unencrypted_needs_explicit_opt_in_and_warns(tmp_path, keys_home):
    pytest.importorskip("cryptography")
    eng = tmp_path / "eng"
    _scope(eng, SIGNED_SCOPE)
    out, code = _post("/api/trust/init-keys", {"engagementDir": str(eng), "allowUnencryptedKey": True}, eng)
    assert code == 200 and out["encrypted"] is False and "WITHOUT a passphrase" in out["warning"]


def test_init_keys_never_stores_the_private_key_in_the_engagement(tmp_path, monkeypatch):
    pytest.importorskip("cryptography")
    eng = tmp_path / "eng"
    _scope(eng, SIGNED_SCOPE)
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("file", encoding="utf-8")
    monkeypatch.setattr(gui_server, "operator_keys_dir", lambda: str(blocker / "keys"))
    out, code = _post("/api/trust/init-keys", {"engagementDir": str(eng), "passphrase": "pw"}, eng)
    assert code == 500 and not (eng / "operator.key").exists() and not (eng / "operator.pub").exists()


def test_init_keys_rolls_back_on_failure(tmp_path, keys_home):
    pytest.importorskip("cryptography")
    eng = tmp_path / "eng"
    _scope(eng, SIGNED_SCOPE)
    with patch("axoltek.trust.keys.sign_control_file", side_effect=RuntimeError("boom")):
        out, code = _post("/api/trust/init-keys", {"engagementDir": str(eng), "passphrase": "pw"}, eng)
    assert code == 500 and "rolled back" in out["error"]
    assert not (eng / "operator.pub").exists() and not (eng / "scope.json.sig").exists()
    assert not list(keys_home.glob("*.key"))


def test_signature_verification_accepts_a_bom(tmp_path):
    pytest.importorskip("cryptography")
    from axoltek.trust.keys import generate_keypair, sign_control_file, verify_control_file
    priv, pub = generate_keypair()
    p = tmp_path / "scope.json"
    p.write_text(json.dumps(SIGNED_SCOPE), encoding="utf-8")
    sign_control_file(p, priv, signer="t")
    p.write_bytes(b"\xef\xbb\xbf" + p.read_bytes())          # e.g. re-saved by Windows PowerShell 5.1
    sig = p.with_name("scope.json.sig")
    sig.write_bytes(b"\xef\xbb\xbf" + sig.read_bytes())
    assert verify_control_file(p, pub) == (True, None)


# --------------------------------------------------------------------- shutdown / maintenance / HITL
class _FakeProc:
    def __init__(self):
        self.alive = True
        self.pid = 4242

    def poll(self):
        return None if self.alive else 0


def test_shutdown_cleanup_kills_runner_and_lets_worker_restore(tmp_path, monkeypatch):
    eng = tmp_path / "eng"
    eng.mkdir()
    proc = _FakeProc()
    killed = []
    monkeypatch.setattr(gui_server, "kill_tree", lambda p: (killed.append(p), setattr(p, "alive", False)))
    finished = threading.Event()
    cancel = threading.Event()

    def worker():
        cancel.wait(5)
        finished.set()                                       # stands in for the worker's finally/restore

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    monkeypatch.setattr(gui_server, "SHUTDOWN_DONE", threading.Event())
    with gui_server.RUN_LOCK:
        saved = {k: gui_server.RUN_STATE.get(k) for k in ("thread", "cancel", "process", "engagementDir", "status")}
        gui_server.RUN_STATE.update(thread=t, cancel=cancel, process=proc, engagementDir=str(eng), status="RUNNING")
    try:
        gui_server.shutdown_cleanup(join_timeout=5)
        assert killed == [proc] and cancel.is_set() and finished.is_set()
        assert (eng / "STOP").exists()
        gui_server.shutdown_cleanup(join_timeout=5)           # runs once
        assert killed == [proc]
    finally:
        with gui_server.RUN_LOCK:
            gui_server.RUN_STATE.update(saved)


def test_maintenance_job_is_tracked_released_and_stoppable(monkeypatch):
    started = threading.Event()
    release = threading.Event()

    class P:
        returncode = 0
        pid = 1

        def __init__(self, *a, **kw):
            self.kw = kw
            self.stdout = self
            self._alive = True

        def readline(self):
            started.set()
            release.wait(5)
            return ""

        def poll(self):
            return None if self._alive else 0

        def wait(self, timeout=None):
            return 0

    procs = []
    monkeypatch.setattr(gui_server.subprocess, "Popen", lambda *a, **kw: procs.append(P(*a, **kw)) or procs[-1])
    killed = []
    monkeypatch.setattr(gui_server, "kill_tree", lambda p: (killed.append(p), setattr(p, "_alive", False), release.set()))
    with gui_server.RUN_LOCK:
        gui_server.MAINT["name"] = "Test job"
    t = threading.Thread(target=gui_server.run_maintenance_job, args=("Test job", ["x"]), daemon=True)
    t.start()
    assert started.wait(5)
    assert gui_server.MAINT["proc"] is procs[0]
    assert procs[0].kw.get("start_new_session") == (os.name != "nt")
    assert gui_server.stop_maintenance_job("test") is True and killed == [procs[0]]
    t.join(5)
    assert gui_server.MAINT == {"name": None, "proc": None}


def test_pending_hitl_proposals_get_a_shutdown_record(tmp_path, monkeypatch):
    recorded = []
    monkeypatch.setattr(gui_server, "record_hitl_skip", lambda p, action, prefix: recorded.append((p["id"], action)))
    with gui_server.HITL_QUEUE_LOCK:
        gui_server.PENDING_HITL_PROPOSALS["PROP-SHUT-1"] = {"id": "PROP-SHUT-1", "status": "PENDING",
                                                           "eng_dir": str(tmp_path), "created_at": time.time()}
    assert gui_server.record_pending_hitl_on_shutdown() == 1
    assert ("PROP-SHUT-1", "AUTO_SHUTDOWN_SKIP") in recorded
    assert "PROP-SHUT-1" not in gui_server.PENDING_HITL_PROPOSALS


def test_runner_exit_6_is_explained():
    src = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    assert "signature verification failed" in src and 'counts.get("runnerRc") == 6' in src


# --------------------------------------------------------------------- report completeness
def test_unreadable_finding_is_counted_and_shown(tmp_path):
    pytest.importorskip("jinja2")
    from axoltek.report.model import build_report_model
    from axoltek.report.renderer import render_html_report, render_markdown_report
    eng = tmp_path / "eng"
    (eng / "findings").mkdir(parents=True)
    _scope(eng, {"authorizedBy": "A", "inScopeCidrs": ["10.0.0.0/24"]})
    (eng / "findings" / "F-001.md").write_text("id: F-001\ntitle: Good\nseverity: High\n", encoding="utf-8")
    (eng / "findings" / "F-002.md").write_bytes(b"id: F-002\ntitle: \xff\xfe bad bytes\n")
    m = build_report_model(eng)
    assert m["unreadable_findings"] == ["F-002.md"]
    assert "could not be read" in render_html_report(m)
    assert "could not be read" in render_markdown_report(m)


# --------------------------------------------------------------------- single sources
def test_version_file_matches_package_and_changelog():
    import axoltek
    version = (REPO / "VERSION").read_text(encoding="utf-8").strip()
    assert axoltek.__version__ == version
    cl = (REPO / "docs" / "CHANGELOG.md").read_text(encoding="utf-8")
    top = re.search(r"^## (\d+\.\d+\.\d+)\b", cl, re.M)
    assert top and top.group(1) == version


def test_packaging_scripts_refuse_a_missing_version():
    for name in ("build-deb.sh", "build-pkg.sh", "build-windows.ps1"):
        src = (TOOLS / "packaging" / name).read_text(encoding="utf-8")
        assert "0.1.0" not in src, name
        assert "refusing to build with a guessed version" in src, name


def test_aup_version_single_source():
    data = json.loads((TOOLS / "aup-policy.json").read_text(encoding="utf-8"))
    assert gui_server.AUP_POLICY_VERSION == data["version"]
    assert gui_server.load_aup_policy_version(str(TOOLS / "missing.json")) is None   # fails closed
    src = (TOOLS / "easy-run.ps1").read_text(encoding="ascii")
    assert '"aup-policy.json"' in src and "AUP_POLICY_VERSION" not in src


@pytest.mark.skipif(not (os.environ.get("PATH") and (__import__("shutil").which("pwsh"))), reason="pwsh not available")
def test_easy_run_reads_the_same_aup_version():
    import shutil
    src = (TOOLS / "easy-run.ps1").read_text(encoding="ascii")
    fn = re.search(r"^function Get-AupPolicyVersion\b.*?^}", src, re.S | re.M).group(0)
    script = fn + "\nGet-AupPolicyVersion\n"
    r = subprocess.run([shutil.which("pwsh"), "-NoProfile", "-NonInteractive", "-Command",
                        f"$PSScriptRoot = '{TOOLS}'; " + script.replace("$PSScriptRoot", f"'{TOOLS}'")],
                       capture_output=True, text=True, timeout=120)
    assert r.stdout.strip() == gui_server.AUP_POLICY_VERSION, r.stdout + r.stderr


def test_legal_url_has_one_source():
    from axoltek import legal
    assert gui_server.SOURCE_CODE_URL == legal.SOURCE_CODE_URL
    assert gui_server.LEGAL_ATTRIBUTION == legal.LEGAL_ATTRIBUTION
    bad = []
    for p in TOOLS.rglob("*"):
        if not p.is_file() or p.suffix not in (".py", ".ps1", ".sh", ".j2", ".json") or "tests" in p.parts:
            continue
        for url in re.findall(r"https://github\.com/axoltek/[A-Za-z0-9_.-]+", p.read_text(encoding="utf-8", errors="ignore")):
            if url != legal.SOURCE_CODE_URL:
                bad.append(f"{p.relative_to(REPO)}: {url}")
    assert not bad, bad
    for tpl in ("_legal_footer.html.j2", "_legal_footer.md.j2"):
        assert "github.com" not in (TOOLS / "axoltek" / "report" / "templates" / tpl).read_text(encoding="utf-8")


def test_i18n_en_json_parses_and_feeds_the_catalog():
    from axoltek import i18n
    data = json.loads((TOOLS / "axoltek" / "locales" / "en.json").read_text(encoding="utf-8-sig"))
    assert isinstance(data, dict) and i18n.EXTRA_CATALOG_KEYS
    assert all(i18n.CATALOG[k] == data[k] for k in i18n.EXTRA_CATALOG_KEYS)
    assert "findings.unreadable" in i18n.CATALOG


# --------------------------------------------------------------------- scheduler
def test_schedule_defaults_point_at_a_script_that_exists():
    from axoltek.drift import scheduler as s
    assert Path(s.DEFAULT_SCRIPT_PATH).is_file() and Path(s.DEFAULT_RUNNER_PATH).is_file()
    xml = s.generate_task_scheduler_xml()
    timer, service = s.generate_systemd_timer()
    cron = s.generate_crontab()
    plist = s.generate_launchd_plist()
    for out in (xml, service, cron, plist):
        assert "Start-EngagementScan" not in out and "-Profile" not in out.replace("-NoProfile", "")
        assert "easy-run.ps1" in out and "-NonInteractive" in out
    assert f"Documentation={s.SOURCE_CODE_URL}" in timer and "security-suite" not in timer
    assert not (TOOLS / "New-ScheduleDefinition.ps1").exists()


def test_schedule_route_defaults_to_the_repo_script():
    h = gui_server.OrchestratorHandler.__new__(gui_server.OrchestratorHandler)
    sent = {}
    h.send_json = lambda data, code=200: sent.update(data=data, code=code)
    h.send_error = MagicMock()
    h._guard = MagicMock(return_value=True)
    body = json.dumps({"platform": "linuxcron"}).encode("utf-8")
    h.headers = {"Content-Type": "application/json", "Content-Length": str(len(body))}
    h.rfile = MagicMock()
    h.rfile.read = MagicMock(return_value=body)
    h.path = "/api/schedule/generate"
    h.do_POST()
    assert sent["code"] == 200 and "easy-run.ps1" in sent["data"]["schedule_definition"]


# --------------------------------------------------------------------- device bridge re-send rule
def test_bridge_does_not_resend_state_changing_command_after_usb_write(monkeypatch):
    from axoltek.rf import device_bridge as db
    assert "factory_reset" not in db.HTTP_RESEND_READ_ONLY_CMDS and "status" in db.HTTP_RESEND_READ_ONLY_CMDS
    src = (TOOLS / "axoltek" / "rf" / "device_bridge.py").read_text(encoding="utf-8")
    assert "cmd_name not in HTTP_RESEND_READ_ONLY_CMDS" in src
    assert 'self.state["last_transport_error"]' in src


def test_installers_stage_the_whole_data_folder():
    """Installed builds need data/ catalogues (model policy, remediation commands, controls), not only the intel cache."""
    from pathlib import Path
    pkg = Path(__file__).resolve().parents[2] / "packaging"
    win = (pkg / "build-windows.ps1").read_text(encoding="utf-8")
    assert 'Copy-Item (Join-Path $src "data") (Join-Path $app "data") -Recurse' in win
    for name in ("build-deb.sh", "build-pkg.sh"):
        assert 'cp -R "$src/data" "$appdir/"' in (pkg / name).read_text(encoding="utf-8")


# ---------------------------------------------------------------------------------------------
# Listen backlog: the dashboard opens ~15 fetches at once (page load, language switch). With
# socketserver's default backlog of 5, Windows refused the extra connections while the accept loop
# was briefly starved (net::ERR_CONNECTION_REFUSED from a running server, seen in the GUI E2E run).
# ---------------------------------------------------------------------------------------------
def test_gui_server_listen_backlog_absorbs_a_burst_of_connections():
    import socket
    assert gui_server.GuiServer.request_queue_size >= 32
    srv = gui_server.GuiServer(("127.0.0.1", 0), gui_server.OrchestratorHandler)
    clients = []
    try:
        port = srv.server_address[1]
        # Nobody calls accept(): every connection must still be queued by the kernel, not refused.
        for _ in range(20):
            c = socket.create_connection(("127.0.0.1", port), timeout=2)
            clients.append(c)
        assert len(clients) == 20
    finally:
        for c in clients:
            c.close()
        srv.server_close()
