# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Regression tests for the P3 pre-release security review fixes.

No device, serial port or network is touched: send_rpc is patched, GUI handlers are called
in-process, and PowerShell/CI files are checked statically.
"""
import io
import json
import os
import tarfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

import gui_server
from gui_server import OrchestratorHandler
from axoltek.distributed import bundle as bundle_mod
from axoltek.distributed.scope_split import ScopeSplitError, split_master, validate_collector_id, write_slices
from axoltek.rf.device_bridge import AxoltekDeviceBridge
from axoltek.trust import keys

REPO = Path(__file__).resolve().parents[3]
TOOLS = REPO / "tools"


def _read(rel):
    return (REPO / rel).read_text(encoding="utf-8")


def handler(path, body=None, assistant=None):
    inst = OrchestratorHandler.__new__(OrchestratorHandler)
    inst.path = path
    inst._guard = MagicMock(return_value=True)
    inst.send_json = MagicMock()
    inst.send_error = MagicMock()
    inst.server = SimpleNamespace(_rf_assistant=assistant or MagicMock())
    raw = json.dumps(body or {}).encode()
    inst.headers = {"Content-Type": "application/json", "Content-Length": str(len(raw))}
    inst.rfile = io.BytesIO(raw)
    return inst


def post(path, body, bridge=None, assistant=None):
    req = handler(path, body, assistant)
    with patch("axoltek.rf.get_shared_bridge", return_value=bridge or AxoltekDeviceBridge("TEST_ONLY")):
        req.do_POST()
    args = req.send_json.call_args
    return args.args[0], (args.args[1] if len(args.args) > 1 else 200), req


@pytest.fixture
def rf_log(tmp_path, monkeypatch):
    monkeypatch.setattr(gui_server, "rf_activity_log_path", lambda: str(tmp_path / "rf.jsonl"))
    return tmp_path / "rf.jsonl"


# =====================================================================================
# 1 + 2. Collector ids: allow-list (CWE-94 in New-CollectorScope.ps1, CWE-22 in write_slices)
# =====================================================================================
def _master(cid):
    return {"schema": "axoltek.distributed-scope/1", "inScopeCidrs": ["10.0.0.0/24"],
            "collectors": [{"id": cid, "inScopeCidrs": ["10.0.0.0/25"]}]}


@pytest.mark.parametrize("cid", ["../evil", "..", "a/../../b", "C:/Windows/x", "/abs", "a\\b",
                                 "x'+str(__import__('os').system('calc'))+'", "-lead", ".hidden",
                                 "a" * 65, "sp ace", "a..b"])
def test_collector_id_allow_list_refuses_unsafe_ids(cid):
    with pytest.raises(ScopeSplitError):
        validate_collector_id(cid)
    with pytest.raises(ScopeSplitError):
        split_master(_master(cid))


def test_write_slices_fails_closed_and_writes_nothing_for_a_bad_id(tmp_path):
    master = _master("ok-1")
    master["collectors"].append({"id": "../../escape", "inScopeCidrs": ["10.0.0.128/25"]})
    mp = tmp_path / "scope.master.json"
    mp.write_text(json.dumps(master), encoding="utf-8")
    out = tmp_path / "out"
    with pytest.raises(ScopeSplitError):
        write_slices(mp, out)
    assert not out.exists() or not any(out.rglob("*"))
    assert not (tmp_path / "escape").exists()


def test_write_slices_keeps_working_for_legitimate_ids(tmp_path):
    mp = tmp_path / "m.json"
    mp.write_text(json.dumps(_master("site-a_01.vlan")), encoding="utf-8")
    res = write_slices(mp, tmp_path / "out")
    assert Path(res[0]["scopePath"]).parent == (tmp_path / "out" / "site-a_01.vlan")


def test_new_collector_scope_no_longer_generates_python():
    ps = _read("tools/runner/New-CollectorScope.ps1")
    assert "python -c" not in ps and "@\"" not in ps
    assert "axoltek.trust.keys sign --key" in ps
    assert "[SecureString]$Passphrase" in ps and "AXOLTEK_KEY_PASSPHRASE" in ps


# =====================================================================================
# 3. Runner signature gate: fixed CLI, fail closed, approvals.json.sig required
# =====================================================================================
def _signed_engagement(tmp_path):
    priv, pub = keys.generate_keypair()
    eng = tmp_path / "eng"
    eng.mkdir()
    (eng / "operator.pub").write_bytes(keys.export_public_key_pem(pub))
    (eng / "scope.json").write_text(json.dumps({"inScopeCidrs": ["10.0.0.0/24"]}), encoding="utf-8")
    keys.sign_control_file(eng / "scope.json", priv)
    (eng / "approvals.json").write_text(json.dumps({"approvals": []}), encoding="utf-8")
    return eng, priv


def test_verify_engagement_requires_approvals_signature(tmp_path):
    eng, priv = _signed_engagement(tmp_path)
    ok, err = keys.verify_engagement_signatures(eng, eng / "scope.json")
    assert not ok and "approvals.json" in err          # .sig deleted / never written -> refused
    keys.sign_control_file(eng / "approvals.json", priv)
    assert keys.verify_engagement_signatures(eng, eng / "scope.json") == (True, None)
    (eng / "approvals.json").write_text(json.dumps({"approvals": ["forged"]}), encoding="utf-8")
    ok, err = keys.verify_engagement_signatures(eng, eng / "scope.json")
    assert not ok


def test_keys_cli_sign_reads_passphrase_from_env_not_argv(tmp_path, monkeypatch):
    priv, pub = keys.generate_keypair()
    kp = tmp_path / "op.key"
    kp.write_bytes(keys.export_private_key_pem(priv, passphrase="it's a 'quoted' pass"))
    f = tmp_path / "scope.json"
    f.write_text(json.dumps({"a": 1}), encoding="utf-8")
    monkeypatch.setenv(keys.PASSPHRASE_ENV, "it's a 'quoted' pass")
    assert keys.main(["sign", "--key", str(kp), "--file", str(f)]) == 0
    assert keys.verify_control_file(f, pub)[0]
    monkeypatch.delenv(keys.PASSPHRASE_ENV)
    assert keys.main(["sign", "--key", str(kp), "--file", str(f)]) == 1   # wrong/missing pass -> fails


def test_run_engagement_signature_gate_is_fail_closed():
    ps = _read("tools/runner/run-engagement.ps1")
    start = ps.index("$pubKeyPath = Join-Path $EngagementDir 'operator.pub'")
    block = ps[start:ps.index("# Retention (DOM-15)", start)]
    assert "python -c" not in block and "verify-engagement" in block
    assert "Write-Warning" not in block                     # the old catch only warned
    assert block.count("exit 6") >= 2


# =====================================================================================
# 4. Passphrases never on a command line
# =====================================================================================
def test_bundle_cli_has_no_passphrase_argument():
    src = _read("tools/axoltek/distributed/bundle.py")
    assert '"--passphrase"' not in src and "--passphrase-stdin" in src
    ps = _read("tools/runner/Export-CollectorBundle.ps1")
    assert "'--passphrase'" not in ps and "[SecureString]$Passphrase" in ps
    assert "Remove-Item Env:AXOLTEK_KEY_PASSPHRASE" in ps


# =====================================================================================
# 5. Tar-slip: path-boundary containment, regular files only, no unfiltered fallback
# =====================================================================================
def _tar_with(tmp_path, name, data=b"x", sym=False):
    p = tmp_path / "b.tgz"
    with tarfile.open(p, "w:gz") as t:
        ti = tarfile.TarInfo(name)
        if sym:
            ti.type = tarfile.SYMTYPE
            ti.linkname = "/etc/passwd"
            t.addfile(ti)
        else:
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
    return p


def test_safe_extract_refuses_sibling_prefix_escape(tmp_path):
    dest = tmp_path / "ex"
    dest.mkdir()
    p = _tar_with(tmp_path, "../ex_evil/f")
    with tarfile.open(p, "r:gz") as t, pytest.raises(ValueError):
        bundle_mod._safe_extract(t, dest)
    assert not (tmp_path / "ex_evil").exists()


def test_safe_extract_refuses_links_and_old_interpreters(tmp_path, monkeypatch):
    dest = tmp_path / "ex"
    dest.mkdir()
    with tarfile.open(_tar_with(tmp_path, "l", sym=True), "r:gz") as t, pytest.raises(ValueError):
        bundle_mod._safe_extract(t, dest)
    monkeypatch.delattr(tarfile, "data_filter", raising=False)
    with tarfile.open(_tar_with(tmp_path, "ok.txt"), "r:gz") as t, pytest.raises(RuntimeError):
        bundle_mod._safe_extract(t, dest)
    assert not (dest / "ok.txt").exists()


# =====================================================================================
# 6. Third-party installs: unpinned open-registry packages need an explicit acknowledgement
# =====================================================================================
def test_install_ps1_refuses_unpinned_registry_packages_by_default():
    ps = _read("tools/install.ps1")
    assert "[switch]$AllowUnpinned" in ps
    assert "$m -in @('pip','pipx','psmodule') -and -not $AllowUnpinned" in ps
    assert "Force = $true" not in ps                      # -Force only with a pinned RequiredVersion


def test_gui_install_tool_requires_ack_for_unpinned_tool(monkeypatch):
    cat = {"ok": True, "tools": [{"id": "sigma-cli", "name": "sigma-cli", "osInstallable": True,
                                  "unpinnedRegistry": ["pipx"], "url": "u"}]}
    monkeypatch.setattr(gui_server, "build_tools_catalog", lambda: cat)
    monkeypatch.setattr(gui_server.os.path, "isfile", lambda p: True)
    out, code, _ = post("/api/install-tool", {"confirm": True, "tool": "sigma-cli"})
    assert code == 428 and out["reason"] == "unpinned_requires_ack"


def test_tools_catalog_flags_unpinned_registry_entries(monkeypatch, tmp_path):
    # Every shipped pip / pipx / psmodule entry is pinned now (no tool in the catalogue needs the ack) ...
    cat = gui_server.build_tools_catalog()
    assert all(t["unpinnedRegistry"] == [] for t in cat["tools"]), [t["id"] for t in cat["tools"] if t["unpinnedRegistry"]]
    # ... but an unpinned entry is still flagged, so the acknowledgement keeps working for local additions.
    blk = {"pipx": "demo"}
    man = {"categories": {}, "tools": [{"id": "demo-py", "name": "Demo", "cost": "free", "category": "detection",
                                        "url": "https://example.org", "install": {"windows": blk, "linux": blk, "macos": blk}}]}
    fake = tmp_path / "tools.json"
    fake.write_text(json.dumps(man), encoding="utf-8")
    monkeypatch.setattr(gui_server, "TOOLS_JSON", str(fake))
    cat = gui_server.build_tools_catalog()
    assert cat["tools"][0]["unpinnedRegistry"] == ["pipx"]


# =====================================================================================
# 7 + 10. CI and the local test pipeline use hash-locked dependencies
# =====================================================================================
def test_test_pipeline_uses_the_locked_requirements():
    ps = _read("tools/tests/Invoke-TestPipeline.ps1")
    assert "'--with', 'pytest'" not in ps and "--with-requirements" in ps
    assert "--with jinja2" not in _read("docs/ARCHITECTURE.md")


def test_ci_workflow_hardening():
    ci = _read(".github/workflows/ci.yml")
    assert "persist-credentials: false" in ci
    assert "pip install --upgrade pip" not in ci
    assert "pip install pip-audit==" not in ci and "tools/ci/ci-audit-requirements.txt" in ci
    lock = _read("tools/ci/ci-audit-requirements.txt")
    assert "pip-audit==2.10.1" in lock and "--hash=sha256:" in lock


# =====================================================================================
# 8 + 9. Release packaging: no outdated runtime default, signing + checksums
# =====================================================================================
def test_build_windows_has_no_outdated_python_default_and_signs():
    ps = _read("tools/packaging/build-windows.ps1")
    assert '"3.12.7"' not in ps and "$MinPythonVersion" in ps
    assert "-SignCommand" in ps or "$SignCommand" in ps
    assert "SHA256SUMS-windows.txt" in ps
    iss = _read("tools/packaging/windows/axoltek.iss")
    assert "SignedUninstaller=yes" in iss and "SignTool=" in iss
    assert "SHA256SUMS-deb.txt" in _read("tools/packaging/build-deb.sh")
    assert "SHA256SUMS-pkg.txt" in _read("tools/packaging/build-pkg.sh")
    assert "Verifying a downloaded installer" in _read("INSTALL.md")


# =====================================================================================
# 11. /api/bootstrap/pull: the saved engagement policy always applies; unknown ids deny
# =====================================================================================
def test_bootstrap_pull_enforces_saved_policy_over_client(tmp_path, monkeypatch):
    (tmp_path / "ai-policy.json").write_text(json.dumps({"selectedPolicy": "air-gapped-local-only"}),
                                             encoding="utf-8")
    monkeypatch.setattr(gui_server, "resolve_eng_dir", lambda *a, **k: str(tmp_path))
    started = MagicMock()
    monkeypatch.setattr(gui_server.threading, "Thread", MagicMock(return_value=started))
    out, code, _ = post("/api/bootstrap/pull", {"model": "llama3.2:3b", "policy": "unrestricted"})
    assert code == 403 and out["blocked"] and out["policy"] == "air-gapped-local-only"
    out, code, _ = post("/api/bootstrap/pull", {"model": "llama3.2:3b", "policy": "no-such-policy"})
    assert code == 403
    started.start.assert_not_called()


# =====================================================================================
# 12. Ollama install guidance never pipes a download into a shell
# =====================================================================================
def test_ollama_linux_guidance_has_no_pipe_to_shell():
    from axoltek.bootstrap.ollama_installer import get_ollama_install_instruction
    with patch("platform.system", return_value="Linux"):
        cmd = get_ollama_install_instruction()["command"]
    assert "| sh" not in cmd and "|sh" not in cmd


# =====================================================================================
# 13 + 20. Transmit gate checks the frequency actually sent; chat route keeps the region
# =====================================================================================
def test_band_gate_uses_requested_frequency_not_cache(rf_log):
    b = AxoltekDeviceBridge("TEST_ONLY")
    b.state["cc1101_freq_mhz"] = 433.92
    data = {"transmitConfirm": "TRANSMIT", "region": "NZ"}
    kind, region, refused = gui_server.rf_transmit_gate("subghz_tx", {"freq": 315}, data, b)
    assert refused and refused[0]["reason"] == "band_not_allowed"
    assert gui_server.rf_transmit_gate("subghz_tx", {"freq": 433.92}, data, b)[2] is None
    assert gui_server.rf_transmit_gate("subghz_tx", {"freq": "nan"}, data, b)[2][0]["reason"] == "band_not_allowed"
    assert gui_server.rf_transmit_gate("subghz_tx", {"freq": "abc"}, data, b)[2][0]["reason"] == "band_not_allowed"
    assert gui_server.rf_transmit_gate("subghz_tx", {}, data, None)[2][0]["reason"] == "band_not_allowed"


def test_set_freq_updates_cached_tune():
    b = AxoltekDeviceBridge("TEST_ONLY")
    with patch.object(b, "send_rpc", return_value={"status": "ok"}):
        b.execute_command("subghz_set_freq", {"freq": 315.0})
    assert b.state["cc1101_freq_mhz"] == 315.0


def test_chat_route_band_gate_and_region_forwarded(rf_log):
    b = AxoltekDeviceBridge("TEST_ONLY")
    b.state["cc1101_freq_mhz"] = 433.92
    asst = MagicMock()
    asst.execute_routed_chat.return_value = {"ok": True}
    out, code, _ = post("/api/rf/chat-route", {"prompt": "replay 315 garage", "transmitConfirm": "TRANSMIT",
                                               "region": "NZ"}, b, asst)
    assert code == 400 and out["reason"] == "band_not_allowed"
    asst.execute_routed_chat.assert_not_called()
    out, code, _ = post("/api/rf/chat-route", {"prompt": "replay 433.92 garage", "transmitConfirm": "TRANSMIT",
                                               "region": "NZ"}, b, asst)
    gated = asst.execute_routed_chat.call_args.kwargs["gated_command"]
    assert gated[0] == "subghz_tx" and gated[1]["region"] == "NZ"


def test_execute_routed_chat_runs_the_gated_command():
    from axoltek.rf.llm_assistant import WirelessLlmAssistant
    b = MagicMock()
    b.execute_command.return_value = {"ok": True}
    b.cached_networks, b.state = [], {}
    a = WirelessLlmAssistant(bridge=b)
    with patch.object(a, "_query_llm_or_fallback", return_value="x"):
        try:
            a.execute_routed_chat("replay 433.92", gated_command=("subghz_tx", {"freq": 433.92, "region": "NZ"}))
        except Exception:
            pass
    calls = [c.args for c in b.execute_command.call_args_list if c.args[0] == "subghz_tx"]
    assert calls and calls[0][1]["region"] == "NZ"


# =====================================================================================
# 19. nav menu index: the gate classifies the same (normalised) menu the bridge sends
# =====================================================================================
@pytest.mark.parametrize("params", [
    {"menu": -1, "submenu_idx": 2, "execute": True},
    {"menu": 99, "submenu_idx": 2, "execute": True},
    {"submenu_idx": 2, "execute": True},                 # missing menu -> bridge uses 0 (Captive Portal)
    {"menu": 0, "submenu_idx": 50, "execute": True},
    {"menu": "x", "submenu_idx": 2, "execute": True},
])
def test_nav_out_of_range_or_missing_menu_is_gated(params, rf_log):
    b = AxoltekDeviceBridge("TEST_ONLY")
    b.state["selected_menu"] = 6                          # a harmless cached menu must not be used
    kind = gui_server.rf_transmit_kind("nav", params, b)
    assert kind
    _, _, refused = gui_server.rf_transmit_gate("nav", params, {}, b)
    assert refused and refused[1] == 428
    assert rf_log.exists()                                 # the attempt is in the transmit audit log


def test_nav_harmless_item_still_ungated():
    assert gui_server.rf_transmit_kind("nav", {"menu": 0, "submenu_idx": 0, "execute": True}) == ""


# =====================================================================================
# 21 + 22. Secrets to the device: USB serial only; never echoed
# =====================================================================================
@pytest.mark.parametrize("action,params", [
    ("save_wifi", {"ssid": "n", "pass": "p"}),
    ("save_secret", {"target": "llm_key", "value": "sk-1234567890"}),
    ("wifi_llm_config", {"provider": "openai", "api_key": "sk-1234567890"}),
])
def test_secret_bearing_rpcs_are_serial_only(action, params):
    b = AxoltekDeviceBridge("TEST_ONLY")
    with patch.object(b, "send_rpc", return_value={"status": "ok"}) as rpc:
        out = b.execute_command(action, params)
    assert out["ok"]
    sent = [c for c in rpc.call_args_list if c.args[0].get("cmd") == action]
    assert sent and all(c.kwargs.get("serial_only") is True for c in sent)


def test_secret_rpc_without_usb_fails_with_usb_message():
    b = AxoltekDeviceBridge("TEST_ONLY")
    with patch.object(b, "send_rpc", return_value=None):
        out = b.execute_command("save_wifi", {"ssid": "n", "pass": "p"})
    assert out["ok"] is False and "USB" in json.dumps(out)


def test_save_secret_target_allow_list_and_masking():
    b = AxoltekDeviceBridge("TEST_ONLY")
    with patch.object(b, "send_rpc", return_value={"status": "ok"}) as rpc:
        out = b.execute_command("save_secret", {"target": "wifi_pass", "value": "hunter2-secret"})
    assert out["ok"] is False and not rpc.called
    with patch.object(b, "send_rpc", return_value={"status": "ok"}):
        out = b.execute_command("save_secret", {"target": "llm_key", "value": "short"})
    assert out["masked"] == "(set)" and "short" not in json.dumps(out)


def test_wifi_llm_config_without_key_may_use_wifi():
    b = AxoltekDeviceBridge("TEST_ONLY")
    with patch.object(b, "send_rpc", return_value={"status": "ok"}) as rpc:
        b.execute_command("wifi_llm_config", {"provider": "ollama"})
    assert not rpc.call_args.kwargs.get("serial_only")


# =====================================================================================
# 14 + 15. Report: escaped map tooltips; CSP pin refuses a second <script>
# =====================================================================================
def _flow(org, country):
    from axoltek.compromise.classifier import ClassifiedFlow, FlowVerdict
    return ClassifiedFlow(src_ip="10.0.0.2", src_port=5, dst_ip="203.0.113.5", dst_port=443, protocol="tcp",
                          process_name="p", pid=1, verdict=FlowVerdict.SUSPICIOUS, asn=0, org=org,
                          country_code="XX", country_name=country, latitude=10.0, longitude=10.0,
                          threat_source="", beacon_jitter=None, is_beacon=False, rationale="")


def test_map_tooltip_escapes_model_values():
    from axoltek.report.map import generate_world_map_svg
    svg = generate_world_map_svg([_flow("</title></circle><script>alert(1)</script>", "X\"><svg onload=1>")])
    assert "<script" not in svg and "</title></circle><script" not in svg
    assert "&lt;script&gt;" in svg and "onload=1>" not in svg


def test_csp_pin_refuses_injected_script():
    from axoltek.report.renderer import ReportIntegrityError, _pin_script_hash, compute_script_sha256
    good = "<meta content=\"script-src 'sha256-__AXOLTEK_SCRIPT_HASH__'\"><p>x</p><script>ok()</script>"
    assert compute_script_sha256(good)
    bad = "<title>t</title><SCRIPT >alert(1)</script>" + good
    with pytest.raises(ReportIntegrityError):
        _pin_script_hash(bad)


def test_report_csp_has_extra_directives():
    src = _read("tools/axoltek/report/renderer.py")
    assert src.count("object-src 'none'; base-uri 'none'; form-action 'none'") >= 2


def test_map_svg_endpoint_sends_a_csp():
    src = _read("tools/gui_server.py")
    i = src.index('elif url.path == "/api/compromise/map.svg":')
    assert "sandbox" in src[i:i + 4000] and "Content-Security-Policy" in src[i:i + 4000]


# =====================================================================================
# 16. RF assistant LLM config: provider enum, LAN-only Ollama, cloud consent, no env keys
# =====================================================================================
def test_rf_llm_config_validation(monkeypatch):
    from axoltek.rf.llm_assistant import WirelessLlmAssistant
    monkeypatch.setenv("OPENAI_API_KEY", "sk-from-env-should-not-load")
    a = WirelessLlmAssistant(bridge=MagicMock())
    assert a.llm_config["openai_api_key"] == ""
    with pytest.raises(ValueError):
        a.configure_llm({"provider": "evilcorp"})
    with pytest.raises(ValueError):
        a.configure_llm({"ollama_url": "http://attacker.example:11434"})
    with pytest.raises(ValueError):
        a.configure_llm({"ollama_url": "http://8.8.8.8:11434"})
    with pytest.raises(ValueError):
        a.configure_llm({"provider": "openai", "openai_api_key": "sk-x"})
    assert a.llm_config["provider"] == "ollama"
    st = a.configure_llm({"provider": "openai", "cloudConsent": True, "ollamaUrl": "192.168.1.50:11434"})
    assert st["provider"] == "openai" and st["ollama_url"] == "http://192.168.1.50:11434"


def test_rf_llm_config_endpoint_returns_400(monkeypatch):
    from axoltek.rf.llm_assistant import WirelessLlmAssistant
    a = WirelessLlmAssistant(bridge=MagicMock())
    out, code, _ = post("/api/rf/llm-config", {"provider": "anthropic"}, assistant=a)
    assert code == 400 and out["reason"] == "invalid_input"


# =====================================================================================
# 17. Acceptable-use acknowledgement enforced server-side
# =====================================================================================
@pytest.mark.aup_enforced
def test_aup_gate_blocks_device_actions_until_accepted(rf_log):
    b = AxoltekDeviceBridge("TEST_ONLY")
    assert gui_server.AUP_SERVER_ENFORCEMENT is True
    with patch.object(b, "send_rpc", side_effect=AssertionError("must not reach the device")):
        for path, body in (("/api/rf/command", {"action": "subghz_tx", "transmitConfirm": "TRANSMIT"}),
                           ("/api/device/feature", {"action": "travel_router"}),
                           ("/api/rf/chat-route", {"prompt": "scan wifi"}),
                           ("/api/rf/guided-step", {"step": 1}),
                           ("/api/run-assessment", {"tier": 1})):
            out, code, _ = post(path, body, b)
            assert code == 428 and out["reason"] == "aup_required", path
    with patch.object(b, "send_rpc", return_value={"status": "ok"}):
        out, code, _ = post("/api/rf/command", {"action": "status"}, b)
    assert code != 428
    gui_server.record_aup_ack("test")
    assert gui_server.aup_gate_refusal("/api/rf/command", {"action": "subghz_tx"}) is None


# =====================================================================================
# 18. /api/intel/update mirrors /api/update-templates
# =====================================================================================
def test_intel_update_requires_confirmation_and_resolved_pwsh(monkeypatch):
    run = MagicMock()
    monkeypatch.setattr(gui_server.subprocess, "run", run)
    out, code, _ = post("/api/intel/update", {})
    assert code == 400 and not run.called
    src = _read("tools/gui_server.py")
    i = src.index('elif url.path == "/api/intel/update":')
    block = src[i:i + 2600]
    assert "detect_pwsh()" in block and '["pwsh"' not in block and "MAINT" in block and "append_log" in block
