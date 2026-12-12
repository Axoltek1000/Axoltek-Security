# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Regression tests for the one-click tool installer (real installs, live status, manual (i) guides) and the
DOM-15 cloud-sync flow (engagement-only block, local per-user engagements, audited override).

Nothing is installed and nothing touches the network: package-manager lookups, subprocesses and threads are
patched; PowerShell checks are static except one offline extraction test on crafted archives."""
import io
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import gui_server
from gui_server import OrchestratorHandler
from axoltek.trust.cloud_sync import detect_cloud_provider

REPO = Path(__file__).resolve().parents[3]
TOOLS = REPO / "tools"
GUI = (TOOLS / "gui_server.py").read_text(encoding="utf-8")


def _call(method, path, body=None):
    inst = OrchestratorHandler.__new__(OrchestratorHandler)
    inst.path = path
    inst._guard = MagicMock(return_value=True)
    inst.send_json = MagicMock()
    inst.send_error = MagicMock()
    inst.server = SimpleNamespace(_rf_assistant=MagicMock())
    raw = json.dumps(body or {}).encode()
    inst.headers = {"Content-Type": "application/json", "Content-Length": str(len(raw))}
    inst.rfile = io.BytesIO(raw)
    getattr(inst, "do_" + method)()
    args = inst.send_json.call_args
    return args.args[0], (args.args[1] if len(args.args) > 1 else 200)


def _which(present):
    return lambda name, *a, **k: (f"/fake/{name}" if name in present else None)


@pytest.fixture
def run_state():
    saved = dict(gui_server.RUN_STATE)
    yield
    gui_server.RUN_STATE.clear()
    gui_server.RUN_STATE.update(saved)
    with gui_server.RUN_LOCK:
        gui_server.MAINT["name"] = None
        gui_server.MAINT["proc"] = None


# =====================================================================================
# Install plan: only offer one-click install when it can really run here
# =====================================================================================
NUCLEI_LIKE = {"id": "demo", "name": "Demo", "cost": "free",
               "install": {"windows": {"scoop": "demo", "go": "example.com/demo/cmd/demo@v1.2.3"}}}


def test_missing_package_managers_mean_needs_manager_not_install(monkeypatch):
    monkeypatch.setattr(gui_server.shutil, "which", _which(set()))
    plan = gui_server.resolve_install_plan(NUCLEI_LIKE, "windows")
    assert plan["state"] == "needs_manager"
    assert plan["missing"] == ["Scoop", "Go"]


def test_available_manager_gives_the_exact_command(monkeypatch):
    monkeypatch.setattr(gui_server.shutil, "which", _which({"go"}))
    plan = gui_server.resolve_install_plan(NUCLEI_LIKE, "windows")
    assert plan["state"] == "ready" and plan["manager"] == "go"
    assert plan["display"] == "go install example.com/demo/cmd/demo@v1.2.3"
    tool = {"id": "w", "cost": "free", "install": {"windows": {"winget": "Vendor.Tool"}}}
    monkeypatch.setattr(gui_server.shutil, "which", _which({"winget"}))
    assert gui_server.resolve_install_plan(tool, "windows")["display"] == "winget install --id Vendor.Tool -e --source winget"


def test_unpinned_go_is_refused_and_commercial_is_manual(monkeypatch):
    monkeypatch.setattr(gui_server.shutil, "which", _which({"go"}))
    bad = {"id": "b", "cost": "free", "install": {"windows": {"go": "example.com/x@latest"}}}
    assert gui_server.resolve_install_plan(bad, "windows")["state"] == "refused"
    assert gui_server.resolve_install_plan({"id": "c", "cost": "freeware", "install": {"windows": {"winget": "A.B"}}}, "windows")["state"] == "manual"


def test_release_needs_a_pinned_hash_and_official_github_asset(monkeypatch):
    monkeypatch.setattr(gui_server.shutil, "which", _which(set()))
    url = "https://github.com/org/tool/releases/download/v1.0.0/tool_1.0.0_windows_amd64.zip"
    good = {"id": "r", "cost": "free", "install": {"windows": {"release": {"url": url, "sha256": "a" * 64, "archive": "zip", "bin": "tool.exe"}}}}
    plan = gui_server.resolve_install_plan(good, "windows")
    assert plan["state"] == "ready" and plan["manager"] == "release" and "never executed" in plan["display"]
    for broken in ({"sha256": ""}, {"url": "https://evil.example/tool.zip"}, {"bin": "..\\tool.exe"}, {"archive": "7z"}):
        rel = dict(good["install"]["windows"]["release"], **broken)
        t = {"id": "r", "cost": "free", "install": {"windows": {"release": rel}}}
        assert gui_server.resolve_install_plan(t, "windows")["state"] == "refused", broken
    # The release channel is Windows-only (install.sh has no extractor): never offered on Linux.
    lin = {"id": "r", "cost": "free", "install": {"linux": {"release": good["install"]["windows"]["release"]}}}
    assert gui_server.resolve_install_plan(lin, "linux")["state"] == "manual"


def test_chocolatey_and_apt_are_not_used_without_elevation(monkeypatch):
    monkeypatch.setattr(gui_server.shutil, "which", _which({"choco", "apt-get"}))
    monkeypatch.setattr(gui_server, "_is_elevated", lambda: False)
    assert gui_server.resolve_install_plan({"id": "m", "cost": "free", "install": {"windows": {"choco": "m"}}}, "windows")["state"] == "needs_manager"
    assert gui_server.resolve_install_plan({"id": "m", "cost": "free", "install": {"linux": {"apt": "m"}}}, "linux")["state"] == "needs_manager"


def test_unpinned_registry_entries_still_need_the_ack(monkeypatch):
    monkeypatch.setattr(gui_server.shutil, "which", _which({"pipx"}))
    plan = gui_server.resolve_install_plan({"id": "p", "cost": "free", "install": {"windows": {"pipx": "pkg"}}}, "windows")
    assert plan["state"] == "ready" and plan["unpinned"] is True


def test_tools_json_ids_methods_and_pins_are_safe():
    man = json.loads((TOOLS / "tools.json").read_text(encoding="utf-8-sig"))
    by = {t["id"]: t for t in man["tools"]}
    for t in man["tools"]:
        assert gui_server._TOOL_ID_RE.match(t["id"]), t["id"]
        for oskey, blk in (t.get("install") or {}).items():
            rel = blk.get("release")
            if rel:
                assert oskey == "windows"
                assert gui_server._RELEASE_URL_RE.match(rel["url"]) and gui_server._SHA256_RE.match(rel["sha256"])
                assert gui_server._RELEASE_BIN_RE.match(rel["bin"]) and rel["archive"] in ("zip", "tar.gz")
            go = blk.get("go")
            if go:
                assert gui_server._GO_PIN_RE.search(go), (t["id"], go)
    assert by["kubescape"]["install"]["windows"]["winget"] == "kubescape.kubescape"
    assert by["osv-scanner"]["install"]["windows"]["winget"] == "Google.OSVScanner"
    assert "release" in by["nuclei"]["install"]["windows"]
    assert by["nuclei"]["install"]["windows"]["go"].endswith("@v3.11.1")


@pytest.mark.parametrize("oskey", ["windows", "linux", "macos"])
def test_every_tool_has_safe_manual_guidance_for_every_os(oskey):
    man = json.loads((TOOLS / "tools.json").read_text(encoding="utf-8-sig"))
    guides, _ = gui_server._load_tool_guides()
    for t in man["tools"]:
        g = gui_server.build_tool_guide(t, oskey, guides)
        assert g["steps"] or g["url"], (t["id"], oskey)
        assert g["url"].startswith("https://"), t["id"]
        assert g["verify"]
        for s in g["steps"]:
            cmd = s.get("cmd") or ""
            assert not re.search(r"\|\s*(sh|bash|iex)\b|Invoke-Expression|@latest|\birm\b.*\|", cmd), (t["id"], cmd)


def test_guide_file_only_names_known_tools_and_has_no_personal_paths():
    guides = json.loads((TOOLS / "tool-install-guides.json").read_text(encoding="utf-8"))["tools"]
    ids = {t["id"] for t in json.loads((TOOLS / "tools.json").read_text(encoding="utf-8-sig"))["tools"]}
    assert set(guides) <= ids
    blob = json.dumps(guides).lower()
    assert "c:\\\\users\\\\" not in blob and "/home/" not in blob and "/users/" not in blob


def test_detection_uses_bin_names_and_powershell_modules(tmp_path, monkeypatch):
    exe = "sigma.exe" if os.name == "nt" else "sigma"
    (tmp_path / exe).write_text("x")
    if os.name != "nt":
        os.chmod(tmp_path / exe, 0o755)
    tool = {"id": "sigma-cli", "detect": {"bin": ["sigma"]}}
    found, where = gui_server.detect_tool(tool, search_path=str(tmp_path))
    assert found and where.lower().endswith(exe)
    assert gui_server.detect_tool({"id": "sigma-cli"}, search_path=str(tmp_path))[0] is False
    mods = tmp_path / "mods"
    (mods / "ScubaGear").mkdir(parents=True)
    monkeypatch.setattr(gui_server, "_psmodule_dirs", lambda: [str(mods)])
    assert gui_server.detect_tool({"id": "scubagear", "detect": {"psmodule": "ScubaGear"}}, search_path="")[0] is True


# =====================================================================================
# /api/install-tool: gates kept, live job state, re-detection
# =====================================================================================
def _catalog(state, **plan):
    return {"ok": True, "os": "windows", "tools": [{"id": "demo", "name": "Demo", "installState": state,
            "osInstallable": state == "ready", "unpinnedRegistry": [], "url": "https://example.org",
            "plan": dict({"state": state}, **plan)}]}


def test_install_refuses_tools_this_computer_cannot_install(monkeypatch, run_state):
    monkeypatch.setattr(gui_server, "build_tools_catalog", lambda: _catalog("needs_manager", missing=["Go", "Scoop"]))
    started = MagicMock()
    monkeypatch.setattr(gui_server.threading, "Thread", MagicMock(return_value=started))
    out, code = _call("POST", "/api/install-tool", {"confirm": True, "tool": "demo"})
    assert code == 400 and out["reason"] == "needs_manager" and out["missing"] == ["Go", "Scoop"]
    started.start.assert_not_called()
    out, code = _call("POST", "/api/install-tool", {"tool": "demo"})
    assert code == 400                      # explicit confirmation still required


def test_install_runs_non_interactive_and_reports_installed_after_redetect(monkeypatch, run_state):
    monkeypatch.setattr(gui_server, "build_tools_catalog",
                        lambda: _catalog("ready", manager="winget", label="winget", display="winget install --id Demo.Demo -e"))
    monkeypatch.setattr(gui_server.os.path, "isfile", lambda p: True)
    monkeypatch.setattr(gui_server, "detect_pwsh", lambda: "pwsh")
    seen = {}

    def fake_job(label, cmd, on_line=None, heartbeat=False):
        seen["cmd"], seen["heartbeat"] = cmd, heartbeat
        on_line('AXOLTEK_RESULT {"status":"installed","reason":"","tool":"demo"}')
        with gui_server.RUN_LOCK:
            gui_server.MAINT["name"] = None
        return 0
    monkeypatch.setattr(gui_server, "run_maintenance_job", fake_job)
    monkeypatch.setattr(gui_server, "detect_tool", lambda tool, *a, **k: (True, str(TOOLS / "gui_server.py")))

    class SyncThread:
        def __init__(self, target=None, daemon=None, **k):
            self.target = target

        def start(self):
            self.target()
    monkeypatch.setattr(gui_server.threading, "Thread", SyncThread)
    old_path = os.environ.get("PATH", "")
    try:
        out, code = _call("POST", "/api/install-tool", {"confirm": True, "tool": "demo"})
        assert code == 200 and out["ok"] is True
        assert "-NonInteractive" in seen["cmd"] and seen["cmd"][-2:] == ["-Tool", "demo"] and seen["heartbeat"] is True
        snap, code = _call("GET", "/api/install-tool/status")
        assert snap["job"]["state"] == "installed" and snap["job"]["path"].endswith("gui_server.py")
    finally:
        os.environ["PATH"] = old_path


@pytest.mark.parametrize("rc,result,found,state,code", [
    (0, {"status": "installed"}, False, "failed", "not_on_path"),
    (2, {"status": "needs_manager", "reason": "needs scoop"}, False, "manual", "nothing_installed"),
    (3, {"status": "refused"}, False, "refused", "refused"),
    (1, {"status": "failed", "reason": "boom"}, False, "failed", "installer_failed"),
    (None, {}, True, "failed", "installer_failed"),
])
def test_finish_install_job_never_reports_success_without_the_binary(monkeypatch, rc, result, found, state, code):
    monkeypatch.setattr(gui_server, "detect_tool", lambda tool, *a, **k: (found, "/x/demo" if found else ""))
    gui_server.INSTALL_JOB.clear()
    gui_server.INSTALL_JOB.update({"tool": "demo", "state": "running", "started": 0})
    gui_server.MAINT_STOP["why"] = None
    gui_server.finish_install_job("demo", rc, result)
    assert gui_server.INSTALL_JOB["state"] == state and gui_server.INSTALL_JOB["reasonCode"] == code


def test_cancelled_install_is_reported_as_cancelled(monkeypatch):
    monkeypatch.setattr(gui_server, "detect_tool", lambda tool, *a, **k: (False, ""))
    gui_server.INSTALL_JOB.clear()
    gui_server.INSTALL_JOB.update({"tool": "demo", "state": "running", "started": 0})
    gui_server.MAINT_STOP["why"] = "cancelled"
    try:
        gui_server.finish_install_job("demo", 1, {})
    finally:
        gui_server.MAINT_STOP["why"] = None
    assert gui_server.INSTALL_JOB["state"] == "cancelled"


def test_progress_bars_collapse_to_the_last_frame(monkeypatch):
    class P:
        def __init__(self, *a, **k):
            self.stdout = io.StringIO("  10%\r  55%\r 100%\r\nDone\n")
            self.returncode = 0

        def poll(self):
            return 0

        def wait(self, timeout=None):
            return 0
    monkeypatch.setattr(gui_server.subprocess, "Popen", P)
    got = []
    rc = gui_server.run_maintenance_job("T", ["x"], on_line=got.append)
    assert rc == 0 and got == ["100%", "Done"]


def test_installer_scripts_report_a_result_and_never_exit_0_for_nothing():
    ps = (TOOLS / "install.ps1").read_text(encoding="utf-8")
    assert "AXOLTEK_RESULT" in ps and "'refused' { 3 }" in ps and "default { 2 }" in ps
    assert "Force = $true" not in ps                       # unchanged P3 rule
    assert "--disable-interactivity" in ps
    rel = ps[ps.index("'release' {"):ps.index("'download' {")]
    assert rel.index("ComputeHash($fs)") < rel.index("Expand-ReleaseBinary")  # hash BEFORE the archive is opened
    assert "[IO.FileShare]::Read" in rel and "-Stream $fs" in rel and "GetTempPath()" in rel   # one locked handle, private folder
    assert "contains wildcard characters (refused)" in ps                    # bsdtar member names are patterns
    assert "installerCode" in ps
    assert "-NonInteractive" in GUI[GUI.index("def _installer_runtime"):GUI.index("def resolve_install_plan")]
    sh = (TOOLS / "install.sh").read_text(encoding="utf-8")
    assert "--tool)" in sh and "--allow-unpinned)" in sh and "AXOLTEK_RESULT" in sh
    assert 'refused) exit 3' in sh


def _expand_function_source():
    ps = (TOOLS / "install.ps1").read_text(encoding="utf-8")
    start = ps.index("function Expand-ReleaseBinary")
    end = ps.index("# Runs one plan;", start)
    return ps[start:end]


@pytest.mark.skipif(not shutil.which("pwsh"), reason="PowerShell 7 not available")
def test_release_extraction_takes_one_named_binary_and_ignores_traversal(tmp_path):
    good = tmp_path / "good.zip"
    with zipfile.ZipFile(good, "w") as z:
        z.writestr("../tool.exe", b"evil")              # traversal entry: never chosen
        z.writestr("pkg/tool.exe", b"good")
        z.writestr("README.md", b"r")
    only_bad = tmp_path / "bad.zip"
    with zipfile.ZipFile(only_bad, "w") as z:
        z.writestr("../tool.exe", b"evil")
    script = tmp_path / "t.ps1"
    script.write_text(_expand_function_source() + "\n"
                      "$ErrorActionPreference = 'Stop'\n"
                      f"Expand-ReleaseBinary -Archive '{good}' -Kind zip -Bin tool.exe -OutFile '{tmp_path / 'out.exe'}' -WorkDir '{tmp_path}'\n"
                      "try { Expand-ReleaseBinary -Archive '" + str(only_bad) + "' -Kind zip -Bin tool.exe -OutFile '" + str(tmp_path / 'out2.exe') + "' -WorkDir '" + str(tmp_path) + "'; 'NO-ERROR' } catch { 'REFUSED' }\n",
                      encoding="utf-8")
    r = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-File", str(script)], capture_output=True, text=True, timeout=120)
    assert (tmp_path / "out.exe").read_bytes() == b"good", r.stderr
    assert "REFUSED" in r.stdout and not (tmp_path / "out2.exe").exists()
    assert not (tmp_path.parent / "tool.exe").exists()


def test_gui_rows_have_an_accessible_info_button_and_supply_chain_warning():
    js = GUI[GUI.index("function toolRow("):GUI.index("async function installTool(")]
    assert 'setAttribute("aria-expanded"' in js and 'setAttribute("aria-controls", gid)' in js
    assert '"js.tool_info_aria"' in js and '"js.tool_supply_chain_warning"' in js
    assert "innerHTML" not in js                            # guide data is rendered as text only
    assert 'e.key === "Escape"' in js
    assert "/api/install-tool/status" in GUI and "function followInstall" in GUI


# =====================================================================================
# DOM-15: detector, local engagements, engagement-only block, audited override
# =====================================================================================
def test_detector_false_positive_and_false_negative_fixes(monkeypatch, tmp_path):
    assert detect_cloud_provider("C:/tools/box-cli/x") is None
    assert detect_cloud_provider("D:/work/box/eng") is None
    assert detect_cloud_provider("C:/data/Box Sync/eng") == "Box"
    assert detect_cloud_provider("/Users/a/Library/CloudStorage/GoogleDrive-a@b/My Drive/e") == "Google Drive"
    assert detect_cloud_provider("/home/a/SynologyDrive/e") == "Synology Drive"
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    assert detect_cloud_provider(str(home / "Box" / "client")) == "Box"
    if os.name == "nt":
        assert detect_cloud_provider("G:/My Drive/eng") == "Google Drive"


@pytest.fixture
def local_root(tmp_path, monkeypatch):
    root = tmp_path / "Local" / "Axoltek" / "engagements"
    root.mkdir(parents=True)
    monkeypatch.setattr(gui_server, "local_engagements_root", lambda create=True: str(root))
    return root


def test_local_engagement_names_are_confined(local_root, tmp_path):
    p = gui_server.resolve_eng_dir("local:client-a")
    assert os.path.normcase(str(local_root / "client-a")) == os.path.normcase(p)
    for bad in ("local:../x", "local:a/b", "local:a\\b", "local:", "local:..", "local:.hidden", "local:" + "a" * 65,
                "C:/Windows", "\\\\server\\share\\x", "/etc", "../outside"):
        with pytest.raises(ValueError):
            gui_server.resolve_eng_dir(bad)


@pytest.mark.skipif(os.name != "nt", reason="junctions are Windows-only")
def test_junction_out_of_the_local_root_is_refused(local_root, tmp_path):
    import _winapi
    outside = tmp_path / "outside"
    outside.mkdir()
    _winapi.CreateJunction(str(outside), str(local_root / "escape"))
    with pytest.raises(ValueError):
        gui_server.resolve_eng_dir("local:escape")


def _synced_unless_under(root):
    """Fake cloud detector: anything outside ``root`` is in OneDrive, ``root`` itself is a plain local folder.

    Decided by real path containment, never by the checkout's folder name (CI clones into ``Axoltek-Security``)."""
    base = os.path.normcase(os.path.realpath(str(root)))

    def provider(p):
        cand = os.path.normcase(os.path.realpath(str(p)))
        try:
            inside = os.path.commonpath([base, cand]) == base
        except ValueError:                       # different drives on Windows
            inside = False
        return "" if inside else "OneDrive"
    return provider


def _run_payload(eng, **extra):
    return dict({"tier": 1, "engagementDir": eng, "approverName": "Alice Auditor", "aiProvider": "none"}, **extra)


def test_synced_repo_with_local_engagement_runs_with_a_warning(local_root, monkeypatch, run_state):
    eng = local_root / "client-a"
    eng.mkdir()
    monkeypatch.setattr(gui_server, "cloud_sync_provider", lambda p: "OneDrive" if os.path.normcase(str(p)) == os.path.normcase(gui_server.REPO_DIR) else "")
    thread = MagicMock()
    monkeypatch.setattr(gui_server.threading, "Thread", MagicMock(return_value=thread))
    out, code = _call("POST", "/api/run-assessment", _run_payload("local:client-a"))
    assert code == 200 and out["ok"] is True, out
    assert out["warnings"] == [{"code": "repo_cloud_synced", "provider": "OneDrive"}]
    thread.start.assert_called_once()


def test_synced_engagement_is_blocked_with_a_way_out(local_root, monkeypatch, run_state):
    monkeypatch.setattr(gui_server, "cloud_sync_provider", _synced_unless_under(local_root))
    thread = MagicMock()
    monkeypatch.setattr(gui_server.threading, "Thread", MagicMock(return_value=thread))
    out, code = _call("POST", "/api/run-assessment", _run_payload("./engagement"))
    assert code == 400 and out["error"] == "cloud_sync_blocked" and out["provider"] == "OneDrive"
    assert out["localRoot"] == str(local_root) and out["localRootSynced"] is False
    out, code = _call("POST", "/api/run-assessment", _run_payload("./engagement", allowCloudSync=True, cloudSyncOverrideReason="too short",
                                                                   cloudSyncOverrideBy="Bob Ops (MSSP lead)"))
    assert code == 400                          # < 10 characters is still refused
    out, code = _call("POST", "/api/run-assessment", _run_payload("./engagement", allowCloudSync=True,
                                                                   cloudSyncOverrideReason="Contract allows this cloud"))
    assert code == 400 and out["error"] == "cloud_sync_blocked"   # who approved the override is required
    thread.start.assert_not_called()


def test_override_is_sanitised_and_recorded_in_the_audit_trail(tmp_path, monkeypatch, run_state):
    eng = tmp_path / "OneDrive" / "engagement"
    eng.mkdir(parents=True)
    monkeypatch.setattr(gui_server, "resolve_eng_dir", lambda raw, allow_examples=False: str(eng))
    monkeypatch.setattr(gui_server, "cloud_sync_provider", lambda p: "OneDrive")
    monkeypatch.setattr(gui_server.threading, "Thread", MagicMock(return_value=MagicMock()))
    reason = "Lab only, client approved\n- FORGED line\r\x07"
    out, code = _call("POST", "/api/run-assessment", _run_payload("./engagement", allowCloudSync=True, cloudSyncOverrideReason=reason,
                                                                   cloudSyncOverrideBy="Bob Ops (MSSP lead)\nforged"))
    assert code == 200 and out["ok"] is True, out
    log = (eng / "activity-log.md").read_text(encoding="utf-8")
    assert log.count("\n") == 1 and "CLOUD-SYNC OVERRIDE" in log and "FORGED line" in log
    # The person who ticked the box is the override's approver; the run form's approver is a separate field.
    assert "override approved by Bob Ops (MSSP lead) forged" in log and "engagement approver on the run form: Alice Auditor" in log
    assert "authorized by Alice Auditor" not in log
    rec = json.loads((eng / "cloud-sync-overrides.jsonl").read_text(encoding="utf-8"))
    assert rec["overrideBy"] == "Bob Ops (MSSP lead) forged" and rec["engagementApprover"] == "Alice Auditor"
    assert "approver" not in rec and rec["provider"] == "OneDrive" and "\n" not in rec["reason"]
    assert gui_server.sanitize_override_reason("x" * 500) == "x" * 300


def test_localize_copies_only_control_files(local_root, tmp_path, monkeypatch):
    src = tmp_path / "synced-eng"
    (src / "evidence").mkdir(parents=True)
    (src / "findings").mkdir()
    for name, body in (("scope.json", b'{"a":1}\r\n'), ("scope.json.sig", b"sig"), ("approvals.json", b"{}"),
                       ("operator.pub", b"pub"), ("activity-log.md", b"log"), ("state.json", b"{}")):
        (src / name).write_bytes(body)
    (src / "evidence" / "scan.xml").write_text("secret")
    monkeypatch.setattr(gui_server, "resolve_eng_dir",
                        lambda raw, allow_examples=False: str(src) if raw == "./engagement" else os.path.join(str(local_root), raw.split(":", 1)[1]))
    monkeypatch.setattr(gui_server, "cloud_sync_provider", lambda p: "")
    out, code = _call("POST", "/api/engagement/localize", {"confirm": True, "engagementDir": "./engagement", "name": "client a"})
    assert code == 200 and out["ok"] is True and out["engagement"] == "local:client-a"
    dst = Path(out["path"])
    assert sorted(out["copied"]) == ["approvals.json", "operator.pub", "scope.json", "scope.json.sig"]
    assert (dst / "scope.json").read_bytes() == b'{"a":1}\r\n'            # byte for byte: signatures stay valid
    assert not (dst / "evidence").exists() and not (dst / "activity-log.md").exists() and not (dst / "state.json").exists()
    monkeypatch.setattr(gui_server, "local_engagements_root", lambda create=True: str(local_root))
    out2, _ = _call("POST", "/api/engagement/localize", {"confirm": True, "engagementDir": "./engagement", "name": "client a"})
    assert out2["engagement"] == "local:client-a" and out2["reused"] is True and out2["copied"] == []   # same scope: reuse
    (src / "scope.json").write_bytes(b'{"a":2}')
    (local_root / "client-a-2").mkdir()
    (local_root / "client-a-2" / "evidence.txt").write_text("earlier work")                   # not empty: never reused
    (local_root / "client-a-3").mkdir()                                                       # empty: free
    out2, _ = _call("POST", "/api/engagement/localize", {"confirm": True, "engagementDir": "./engagement", "name": "client a"})
    assert out2["engagement"] == "local:client-a-3" and "scope.json" in out2["copied"]       # never overwrites or mixes
    out3, code3 = _call("POST", "/api/engagement/localize", {"engagementDir": "./engagement"})
    assert code3 == 400                                                      # explicit confirmation required


def test_localize_refuses_a_synced_local_root(local_root, monkeypatch):
    monkeypatch.setattr(gui_server, "cloud_sync_provider", lambda p: "OneDrive")
    out, code = _call("POST", "/api/engagement/localize", {"confirm": True})
    assert code == 409 and out["error"] == "local_root_synced"


def test_engagement_list_recommends_a_local_folder_when_the_repo_is_synced(local_root, monkeypatch):
    monkeypatch.setattr(gui_server, "cloud_sync_provider", _synced_unless_under(local_root))
    (local_root / "acme").mkdir()
    (local_root / "acme" / "scope.json").write_text("{}")
    (local_root / "no-scope").mkdir()
    d, code = _call("GET", "/api/engagements")
    values = [e["value"] for e in d["engagements"]]
    assert values[0] == "./engagement" and "local:acme" in values and "local:no-scope" not in values
    assert d["repoCloudSync"] == "OneDrive" and d["recommended"] == "local:acme"


def test_runner_blocks_only_on_the_engagement_and_shares_the_detector():
    rr = (TOOLS / "runner" / "run-engagement.ps1").read_text(encoding="utf-8")
    block = rr[rr.index("# Cloud Sync Guard"):rr.index("# Operator Signature Verification")]
    assert ". (Join-Path $PSScriptRoot 'CloudSync.ps1')" in block
    assert "$cloudProvider = Get-CloudSyncProvider $EngagementDir" in block and "exit 5" in block
    assert "Write-Warning" in block and "CLOUD-SYNC OVERRIDE" in block
    helper = (TOOLS / "runner" / "CloudSync.ps1").read_text(encoding="utf-8")
    from axoltek.trust import cloud_sync
    for marker in cloud_sync.CLOUD_SYNC_MARKERS:
        assert f"'{marker}'" in helper, marker                               # Python and PowerShell stay in step
    for f in ("easy-run.ps1", "new-engagement.ps1", "check-prereqs.ps1"):
        assert "runner/CloudSync.ps1" in (TOOLS / f).read_text(encoding="utf-8"), f


@pytest.mark.skipif(not shutil.which("pwsh"), reason="PowerShell 7 not available")
def test_powershell_detector_matches_python(tmp_path):
    paths = ["C:/tools/box-cli/x", "C:/data/Box Sync/e", "/Users/a/Library/CloudStorage/OneDrive-Personal/x",
             "C:/x/OneDrive - Contoso/y", "D:/work/eng", "/home/u/Google Drive/a", "/home/u/SynologyDrive/a"]
    if os.name == "nt":
        paths.append("G:/My Drive/x")
    script = tmp_path / "d.ps1"
    script.write_text(". '" + str(TOOLS / "runner" / "CloudSync.ps1") + "'\n" +
                      "".join(f"'{p}' + '=>' + [string](Get-CloudSyncProvider '{p}')\n" for p in paths), encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k not in ("OneDrive", "OneDriveCommercial", "OneDriveConsumer", "Dropbox")}
    out = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-File", str(script)], capture_output=True, text=True, timeout=120, env=env).stdout
    got = dict(line.split("=>", 1) for line in out.strip().splitlines())
    for p in paths:
        assert (got[p] or None) == detect_cloud_provider(p), p


def test_cloud_sync_dialog_is_accessible_and_wired():
    assert 'id="cloudSyncModal"' in GUI and 'role="dialog" aria-modal="true" aria-labelledby="cs-title"' in GUI
    js = GUI[GUI.index("function openCloudSyncDialog"):GUI.index("function initCloudSyncUi")]
    assert 'axModalOpen("cloudSyncModal"' in js and "/api/engagement/localize" in js and "allowCloudSync: true" in js
    assert 'if (d.error === "cloud_sync_blocked") { openCloudSyncDialog(d, resendCopy); return; }' in GUI
    assert 'e.key === "Escape"' in GUI[GUI.index("function initCloudSyncUi"):]


def test_new_strings_exist_in_every_locale_with_identical_placeholders():
    from axoltek import i18n
    keys = set(re.findall(r'\bt[f]?\("((?:js\.(?:tool|cs|eng)_|gui\.(?:cs|eng|tools)_)[a-z0-9_]*)"', GUI))
    keys |= set(re.findall(r'data-i18n(?:-html)?="(gui\.(?:cs|eng|tools)_[a-z0-9_]+)"', GUI))
    assert len(keys) > 40
    ph = re.compile(r"\{[a-z_]+\}")
    for k in keys:
        assert k in i18n.CATALOG, k
    for lang in i18n.LANGUAGES:
        if lang == "en":
            continue
        cat = json.loads((TOOLS / "axoltek" / "locales" / f"{lang}.json").read_text(encoding="utf-8"))
        for k in keys:
            assert k in cat and cat[k].strip(), (lang, k)
            assert sorted(ph.findall(cat[k])) == sorted(ph.findall(i18n.CATALOG[k])), (lang, k)


# =====================================================================================
# Review fixes: interpreter resolution, PATH order, priority, guide data, listing side effects
# =====================================================================================
def test_detect_pwsh_returns_an_absolute_exe_and_the_install_runtime_uses_it(monkeypatch, tmp_path):
    exe = tmp_path / ("pwsh.exe" if os.name == "nt" else "pwsh")
    exe.write_text("x")
    stub = tmp_path / "pwsh.cmd"
    stub.write_text("x")
    monkeypatch.setattr(gui_server.shutil, "which", lambda n, *a, **k: str(exe) if n in ("pwsh.exe", "pwsh") else (str(stub) if n == "pwsh.cmd" else None))
    got = gui_server.detect_pwsh()
    assert got == os.path.abspath(str(exe)) and os.path.isabs(got)
    assert gui_server._installer_runtime("windows")[0] == got
    if os.name == "nt":
        monkeypatch.setattr(gui_server.shutil, "which", lambda n, *a, **k: str(stub))
        assert gui_server.detect_pwsh() is None                               # a .cmd stub never counts
    block = GUI[GUI.index('elif url.path == "/api/install-tool":'):GUI.index('elif url.path == "/api/install-tool/cancel":')]
    assert "runtime = _installer_runtime(oskey)" in block and "detect_pwsh()" not in block


def test_tool_folders_are_appended_to_path_never_prepended(monkeypatch, tmp_path):
    known = tmp_path / "known"
    known.mkdir()
    other = tmp_path / "other"
    other.mkdir()
    monkeypatch.setattr(gui_server, "_known_tool_dirs", lambda: [str(known)])
    monkeypatch.setattr(gui_server, "_registry_path_dirs", lambda: [])
    monkeypatch.setenv("PATH", os.pathsep.join(["/sys/a", "/sys/b"]))
    assert gui_server._append_install_dir_to_path(str(other)) is False       # arbitrary folder: never added
    assert gui_server._append_install_dir_to_path(str(known)) is True
    assert os.environ["PATH"].split(os.pathsep)[0] == "/sys/a" and os.environ["PATH"].split(os.pathsep)[-1] == str(known)
    assert gui_server._append_install_dir_to_path(str(known)) is False      # only once
    src = GUI[GUI.index("def add_axoltek_tools_bin_to_path"):GUI.index("add_axoltek_tools_bin_to_path()\n")]
    assert 'os.environ["PATH"] = d + os.pathsep' not in src and "+ os.pathsep + d" in src
    for f in ("easy-run.ps1", "check-prereqs.ps1", "runner/run-engagement.ps1"):
        ps = (TOOLS / f).read_text(encoding="utf-8")
        assert "$axoToolsBin" in ps and "[IO.Path]::PathSeparator + $axoToolsBin" in ps, f


def test_pinned_release_is_preferred_over_scoop_in_gui_and_installer(monkeypatch):
    assert gui_server.INSTALL_PRIORITY["windows"].index("release") < gui_server.INSTALL_PRIORITY["windows"].index("scoop")
    ps = (TOOLS / "install.ps1").read_text(encoding="utf-8")
    assert '$priority = @("winget","release","installer","scoop","choco",' in ps
    assert gui_server.INSTALL_PRIORITY["windows"][:4] == ["winget", "release", "installer", "scoop"]
    monkeypatch.setattr(gui_server.shutil, "which", _which({"scoop"}))
    url = "https://github.com/org/tool/releases/download/v1.0.0/tool_1.0.0_windows_amd64.zip"
    t = {"id": "r", "cost": "free", "install": {"windows": {"scoop": "tool", "release": {"url": url, "sha256": "a" * 64, "archive": "zip", "bin": "tool.exe"}}}}
    plan = gui_server.resolve_install_plan(t, "windows")
    assert plan["manager"] == "release" and plan["displayKind"] == "release" and plan["displayParams"]["bin"] == "tool.exe"


def test_guide_carries_licence_and_translatable_step_kinds():
    man = json.loads((TOOLS / "tools.json").read_text(encoding="utf-8-sig"))
    by = {t["id"]: t for t in man["tools"]}
    guides, _ = gui_server._load_tool_guides()
    g = gui_server.build_tool_guide(by["trufflehog"], "windows", guides)
    assert g["license"] == "AGPL-3.0" and "notesLang" not in g
    assert any(s.get("kind") == "release" and s["params"]["sha"] for s in g["steps"])
    g = gui_server.build_tool_guide(by["cis-cat-lite"], "linux", guides)
    assert g["steps"][0]["key"] == "tg.ciscat.register" and "en" not in g["steps"][0]
    assert "licence terms" in g["steps"][0]["text"]
    js = GUI[GUI.index("function toolGuidePanel("):GUI.index("async function installTool(")]
    assert '"js.tool_guide_license"' in js and '"js.tool_guide_en_label"' in js
    confirm_js = GUI[GUI.index("async function installTool("):GUI.index("function toolElapsed(")]
    assert '"js.tool_install_license"' in confirm_js and "toolPlanDisplay(plan)" in confirm_js


def test_every_js_tool_and_cs_key_literal_is_translated_everywhere():
    from axoltek import i18n
    keys = set(re.findall(r'"((?:js\.(?:tool|cs)_|gui\.cs_)[a-z0-9_]+)"', GUI))
    assert {"js.tool_step_winget", "js.tool_code_cancelled", "js.tool_tech_code", "gui.cs_by_label"} <= keys
    for lang in i18n.LANGUAGES:
        if lang == "en":
            continue
        cat = json.loads((TOOLS / "axoltek" / "locales" / f"{lang}.json").read_text(encoding="utf-8"))
        for k in keys:
            assert k in i18n.CATALOG and k in cat and cat[k].strip(), (lang, k)


def test_install_job_ui_is_built_once_per_state_and_codes_are_plain_words():
    js = GUI[GUI.index("function toolJobRender(id, job, lines)"):GUI.index("function followInstall(id, name)")]
    assert "ui.sig !== sig" in js and "box.textContent = \"\"" in js
    assert js.index("box.textContent = \"\"") < js.index("box.__axJob = ui;")         # rebuild only inside the state change
    assert "wasOpen" in js and "atBottom" in js and 'setAttribute("aria-hidden", "true")' in js
    reason = GUI[GUI.index("function toolReasonText(job)"):GUI.index("function toolJobStatusText(")]
    assert "job.exitCode" not in reason and "toolInstallerCodeKind(job.installerCode)" in reason
    assert ".eng-local-row[hidden]" in GUI


def test_finish_install_job_keeps_the_installer_code(monkeypatch):
    monkeypatch.setattr(gui_server, "detect_tool", lambda tool, *a, **k: (False, ""))
    gui_server.INSTALL_JOB.clear()
    gui_server.INSTALL_JOB.update({"tool": "demo", "state": "running", "started": 0})
    gui_server.MAINT_STOP["why"] = None
    gui_server.finish_install_job("demo", 1, {"status": "failed", "reason": "winget exited", "installerCode": -1978335216})
    assert gui_server.INSTALL_JOB["installerCode"] == -1978335216 and gui_server.INSTALL_JOB["reasonCode"] == "installer_failed"


def test_install_errors_carry_reason_codes(monkeypatch, run_state):
    monkeypatch.setattr(gui_server, "build_tools_catalog", lambda: _catalog("ready", manager="winget", label="winget", display="x"))
    monkeypatch.setattr(gui_server.os.path, "isfile", lambda p: True)
    monkeypatch.setattr(gui_server, "_installer_runtime", lambda oskey: ["/abs/pwsh", "-File", "install.ps1"])
    with gui_server.RUN_LOCK:
        gui_server.MAINT["name"] = "Update intel"
    out, code = _call("POST", "/api/install-tool", {"confirm": True, "tool": "demo"})
    assert code == 409 and out["reason"] == "job_running"
    with gui_server.RUN_LOCK:
        gui_server.MAINT["name"] = None
    monkeypatch.setattr(gui_server, "_installer_runtime", lambda oskey: None)
    out, code = _call("POST", "/api/install-tool", {"confirm": True, "tool": "demo"})
    assert code == 500 and out["reason"] == "runtime_missing"


def test_engagement_listing_does_not_create_the_folder(tmp_path, monkeypatch):
    root = tmp_path / "Local" / "Axoltek" / "engagements"
    calls = []
    monkeypatch.setattr(gui_server, "local_engagements_root", lambda create=True: (calls.append(create), str(root))[1])
    monkeypatch.setattr(gui_server, "cloud_sync_provider", lambda p: "")
    d, code = _call("GET", "/api/engagements")
    assert d["ok"] is True and not root.exists() and calls and not any(calls)


@pytest.mark.skipif(not shutil.which("pwsh"), reason="PowerShell 7 not available")
def test_release_extraction_from_the_hashed_stream(tmp_path):
    good = tmp_path / "good.zip"
    with zipfile.ZipFile(good, "w") as z:
        z.writestr("pkg/tool.exe", b"good")
    evil = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil, "w") as z:
        z.writestr("pkg/tool.exe", b"evil")
    script = tmp_path / "s.ps1"
    # On Windows the held handle blocks the delete. On Linux/macOS the delete succeeds, so the test swaps in a
    # different archive at the same path: extraction must still come from the hashed handle, never the path.
    script.write_text(_expand_function_source() + "\n"
                      "$ErrorActionPreference = 'Stop'\n"
                      f"$fs = [IO.File]::Open('{good}', 'Open', 'Read', 'Read')\n"
                      "try {\n"
                      "  $h = [Security.Cryptography.SHA256]::Create(); [void]$h.ComputeHash($fs)\n"
                      f"  try {{ Remove-Item -LiteralPath '{good}' -Force -ErrorAction Stop; 'DELETED'; "
                      f"Copy-Item -LiteralPath '{evil}' -Destination '{good}' -Force }} catch {{ 'LOCKED' }}\n"
                      f"  Expand-ReleaseBinary -Archive '{good}' -Kind zip -Bin tool.exe -OutFile '{tmp_path / 'out.exe'}' -WorkDir '{tmp_path}' -Stream $fs\n"
                      "} finally { $fs.Dispose() }\n", encoding="utf-8")
    r = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-File", str(script)], capture_output=True, text=True, timeout=120)
    assert (tmp_path / "out.exe").read_bytes() == b"good", r.stderr     # always the bytes that were hashed
    if os.name == "nt":
        assert "LOCKED" in r.stdout                    # Windows: nobody can swap the archive while it is held
    else:
        assert "DELETED" in r.stdout                   # POSIX: the swap happened and still did not matter


@pytest.mark.skipif(not shutil.which("pwsh") or os.name != "nt", reason="junctions need Windows + PowerShell 7")
def test_powershell_detector_resolves_junctions_into_synced_folders(tmp_path):
    import _winapi
    synced = tmp_path / "OneDrive" / "eng"
    synced.mkdir(parents=True)
    (tmp_path / "work").mkdir()
    _winapi.CreateJunction(str(synced), str(tmp_path / "work" / "eng"))
    script = tmp_path / "j.ps1"
    script.write_text(". '" + str(TOOLS / "runner" / "CloudSync.ps1") + "'\n"
                      f"'A=' + [string](Get-CloudSyncProvider '{tmp_path / 'work' / 'eng'}')\n"
                      f"'B=' + [string](Get-CloudSyncProvider '{tmp_path / 'work' / 'eng' / 'sub'}')\n"
                      f"'C=' + [string](Get-CloudSyncProvider '{tmp_path / 'work'}')\n", encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k not in ("OneDrive", "OneDriveCommercial", "OneDriveConsumer", "Dropbox")}
    out = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-File", str(script)], capture_output=True, text=True, timeout=120, env=env).stdout
    assert "A=OneDrive" in out and "B=OneDrive" in out and "C=\n" in out + "\n"
