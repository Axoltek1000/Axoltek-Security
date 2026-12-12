# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Release legal blockers in the GUI, device bridge, reports and easy runner.

LB-03  server-side transmit gate in /api/rf/command (typed confirmation, region allowlist, activity log)
LB-07  first-run acceptable-use acknowledgement (~/.axoltek/aup-ack.json, easy-run.ps1 -AcceptAup)
LIC-12 Appropriate Legal Notices (GUI About/Legal panel and footer, report footers, AI/MT labels)
plus PIN masking in the RF log, device_bridge clean-ups and the PingCastle vendor-licence warning.

Every test that writes user state points HOME / USERPROFILE at a temporary folder; nothing touches the
real ~/.axoltek, a serial port, the network or a radio.
"""
import ast
import io
import json
import re
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

import gui_server
from gui_server import OrchestratorHandler
from axoltek.i18n import CATALOG, LANGUAGES, load_catalog
from axoltek.rf import device_bridge as db
from axoltek.rf.device_bridge import AxoltekDeviceBridge

TOOLS = Path(gui_server.__file__).resolve().parent
REPO = TOOLS.parent
GUI_SRC = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
TEMPLATES = TOOLS / "axoltek" / "report" / "templates"
ATTRIBUTION = "Based on Axoltek (axoltek.net) - Apache-2.0 - https://github.com/axoltek/axoltek"
NODE = shutil.which("node")


def _page():
    tree = ast.parse(GUI_SRC)
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str) \
                and n.value.value.startswith("<!DOCTYPE html>"):
            return n.value.value
    raise AssertionError("page template not found")


PAGE = _page()


def _js_function(name):
    start = PAGE.index(f"function {name}(")
    nxt = re.search(r"\n(?:async )?function \w+\(", PAGE[start + 10:])
    return PAGE[start: start + 10 + (nxt.start() if nxt else len(PAGE))]


@pytest.fixture
def home(tmp_path, monkeypatch):
    """A temporary HOME so nothing is written to the real ~/.axoltek."""
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("USERPROFILE", str(h))
    return h


def handler(path, body=None, rf_assistant=None):
    inst = OrchestratorHandler.__new__(OrchestratorHandler)
    inst.path = path
    inst._guard = MagicMock(return_value=True)
    inst.send_json = MagicMock()
    inst.send_error = MagicMock()
    inst.server = SimpleNamespace(_rf_assistant=rf_assistant or MagicMock())
    raw = json.dumps(body or {}).encode()
    inst.headers = {"Content-Type": "application/json", "Content-Length": str(len(raw))}
    inst.rfile = io.BytesIO(raw)
    return inst


def post(path, body, bridge, rf_assistant=None):
    req = handler(path, body, rf_assistant)
    with patch("axoltek.rf.get_shared_bridge", return_value=bridge):
        req.do_POST()
    args = req.send_json.call_args
    return args.args[0], (args.args[1] if len(args.args) > 1 else 200)


def get(path):
    req = handler(path)
    req.do_GET()
    args = req.send_json.call_args
    return args.args[0], (args.args[1] if len(args.args) > 1 else 200)


@pytest.fixture
def bridge():
    b = AxoltekDeviceBridge("TEST_ONLY")
    b.cached_networks = []
    b.execute_command = MagicMock(return_value={"ok": True, "device": {}})
    return b


def _activity(home):
    p = home / ".axoltek" / "rf-activity-log.jsonl"
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()] if p.exists() else []


# =====================================================================================
# LB-03: server-side transmit gate
# =====================================================================================
@pytest.mark.parametrize("action,params", [
    ("evil_portal", {}), ("subghz_tx", {}), ("ir_tx", {}), ("universal_remote", {"menu": 4}),
    ("play_saved_remote", {"slot": 0}), ("emulate_saved_nfc", {"slot": 0}), ("clone_saved_nfc", {"slot": 0}),
    ("travel_router", {"op": "start"}), ("badusb_run", {}), ("hid_type", {}), ("ducky_script", {}),
    ("nav", {"menu": 5, "submenu_idx": 1, "execute": True}), ("nav", {"menu": 0, "submenu_idx": 10, "execute": True}),
])
def test_transmit_class_actions_are_recognised(action, params):
    assert gui_server.rf_transmit_kind(action, params)


@pytest.mark.parametrize("action,params", [
    ("ble_scan", {}), ("wifi_scan", {}), ("ir_rx", {}), ("subghz_scan", {}), ("status", {}),
    ("travel_router", {"op": "status"}), ("travel_router", {"op": "stop"}),
    ("nav", {"menu": 5, "submenu_open": False}), ("nav", {"menu": 0, "submenu_idx": 0, "execute": True}),
])
def test_listen_only_actions_are_not_gated(action, params):
    assert gui_server.rf_transmit_kind(action, params) == ""


def test_select_on_a_transmitting_menu_item_is_gated():
    b = SimpleNamespace(state={"submenu_open": True, "selected_menu": 4, "submenu_idx": 2})
    assert gui_server.rf_transmit_kind("ui_select", {}, b) == "nav:4.2"
    b.state["submenu_idx"] = 0
    assert gui_server.rf_transmit_kind("ui_select", {}, b) == ""


def test_transmit_submenu_tables_match_between_server_and_gui():
    m = re.search(r"const AXOLTEK_TRANSMIT_SUBMENUS = \{(.*?)\};", PAGE, re.S)
    gui = {int(k): tuple(int(x) for x in v.split(",")) for k, v in re.findall(r"(\d+): \[([\d, ]+)\]", m.group(1))}
    assert gui == gui_server.RF_TRANSMIT_SUBMENUS


def test_transmit_without_typed_confirmation_is_refused_and_logged(home, bridge):
    out, code = post("/api/rf/command", {"action": "subghz_tx", "params": {}}, bridge)
    assert code == 428 and out["reason"] == "transmit_confirmation_required" and out["ok"] is False
    bridge.execute_command.assert_not_called()
    # A browser confirm() alone (any other value) is not enough.
    out, code = post("/api/rf/command", {"action": "subghz_tx", "transmitConfirm": "yes", "region": "NZ"}, bridge)
    assert code == 428
    bridge.execute_command.assert_not_called()
    log = _activity(home)
    assert [e["result"] for e in log] == ["refused_unconfirmed", "refused_unconfirmed"]


def test_confirmed_transmit_runs_and_logs_action_time_region_only(home, bridge):
    body = {"action": "evil_portal", "params": {"ssid": "Guest-Secret-SSID", "pin": "123456"},
            "transmitConfirm": "TRANSMIT", "region": "nz"}
    out, code = post("/api/rf/command", body, bridge)
    assert code == 200 and out["ok"] is True
    bridge.execute_command.assert_called_once()
    log = _activity(home)
    assert len(log) == 1
    entry = log[0]
    assert set(entry) == {"time", "action", "region", "result"}
    assert entry["action"] == "evil_portal" and entry["region"] == "NZ" and entry["result"] == "confirmed"
    raw = (home / ".axoltek" / "rf-activity-log.jsonl").read_text(encoding="utf-8")
    assert "123456" not in raw and "Guest-Secret-SSID" not in raw and "pin" not in raw.lower()


def test_region_allowlist_and_default_region(home, bridge):
    out, code = post("/api/rf/command", {"action": "ir_tx", "transmitConfirm": "TRANSMIT", "region": "XX"}, bridge)
    assert code == 400 and out["reason"] == "region_not_allowed"
    bridge.execute_command.assert_not_called()
    assert gui_server.RF_TX_DEFAULT_REGION == "NZ"
    assert gui_server.rf_tx_region({}) == "NZ"
    out, code = post("/api/rf/command", {"action": "ir_tx", "transmitConfirm": "TRANSMIT"}, bridge)
    assert code == 200 and _activity(home)[-1]["region"] == "NZ"


def test_band_check_refuses_315_mhz_in_new_zealand(home, bridge):
    bridge.state["cc1101_freq_mhz"] = 315.0
    out, code = post("/api/rf/command", {"action": "subghz_tx", "transmitConfirm": "TRANSMIT", "region": "NZ"}, bridge)
    assert code == 400 and out["reason"] == "band_not_allowed"
    bridge.execute_command.assert_not_called()
    out, code = post("/api/rf/command", {"action": "subghz_tx", "transmitConfirm": "TRANSMIT", "region": "US"}, bridge)
    assert code == 200
    bridge.state["cc1101_freq_mhz"] = 433.92
    out, code = post("/api/rf/command", {"action": "subghz_tx", "transmitConfirm": "TRANSMIT", "region": "NZ"}, bridge)
    assert code == 200


def test_listen_only_command_still_works_without_confirmation(home, bridge):
    out, code = post("/api/rf/command", {"action": "ble_scan"}, bridge)
    assert code == 200 and out["ok"] is True
    assert _activity(home) == []


def test_menu_execute_of_transmitting_item_needs_confirmation(home, bridge):
    body = {"action": "nav", "params": {"menu": 5, "submenu_open": True, "submenu_idx": 1, "execute": True}}
    out, code = post("/api/rf/command", body, bridge)
    assert code == 428
    out, code = post("/api/rf/command", dict(body, transmitConfirm="TRANSMIT", region="NZ"), bridge)
    assert code == 200


def test_travel_router_start_is_gated_on_device_feature_endpoint(home, bridge):
    bridge.execute_command = MagicMock(return_value={"ok": True, "result": {"active": True}})
    out, code = post("/api/device/feature", {"action": "travel_router", "params": {"op": "start"}}, bridge)
    assert code == 428
    bridge.execute_command.assert_not_called()
    out, code = post("/api/device/feature", {"action": "travel_router", "params": {"op": "status"}}, bridge)
    assert code == 200
    out, code = post("/api/device/feature", {"action": "travel_router", "params": {"op": "start"},
                                             "transmitConfirm": "TRANSMIT", "region": "AU"}, bridge)
    assert code == 200 and _activity(home)[-1] == dict(_activity(home)[-1], action="travel_router", region="AU",
                                                         result="confirmed")


def test_route_and_execute_is_gated_when_the_request_transmits(home, bridge):
    assistant = MagicMock()
    assistant.execute_routed_chat.return_value = {"ok": True}
    out, code = post("/api/rf/chat-route", {"prompt": "replay the gate remote"}, bridge, assistant)
    assert code == 428
    assistant.execute_routed_chat.assert_not_called()
    out, code = post("/api/rf/chat-route", {"prompt": "replay the gate remote", "transmitConfirm": "TRANSMIT",
                                            "region": "NZ"}, bridge, assistant)
    assert code == 200
    assistant.execute_routed_chat.assert_called_once()
    out, code = post("/api/rf/chat-route", {"prompt": "scan ble trackers"}, bridge, assistant)
    assert code == 200


def test_gui_sends_typed_confirmation_and_region():
    conf = _js_function("rfConfirmTransmit")
    assert "window.confirm(" in conf and "window.prompt(" in conf and "RF_TX_WORD" in conf
    assert 'const RF_TX_WORD = "TRANSMIT";' in PAGE
    for fn in ("triggerRfSubmenu", "triggerRfCommand", "submitRoutedRfChat", "d28TrStart"):
        assert "rfTxFields(" in _js_function(fn), fn
    tx = PAGE[PAGE.index("const RF_TRANSMIT_ACTIONS"):].split("\n", 1)[0]
    for action in ("universal_remote", "play_saved_remote"):
        assert action + ":" in tx
    # The transmit region is a GUI setting (localStorage, default NZ).
    assert 'localStorage.setItem("axoltek_tx_region"' in PAGE and '<select id="rf-tx-region"' in PAGE
    assert '<option value="NZ"' in PAGE


def test_rf_tab_has_radio_use_notice_linking_to_legal_md():
    start = PAGE.index('id="wireless-security-tab"')
    notice = PAGE[start: PAGE.index("</div>", PAGE.index('id="rf-legal-notice"')) + 6]
    assert 'href="/legal/LEGAL.md"' in PAGE[start: start + 3000]
    assert 'data-i18n="legal.rf_notice"' in notice


# =====================================================================================
# Item 4: never log a PIN
# =====================================================================================
def test_pairing_log_never_contains_the_pin():
    pair = _js_function("pairAxoltekDevice")
    log_lines = [ln for ln in pair.splitlines() if "appendRfLog" in ln]
    assert log_lines and not any("${pin" in ln for ln in log_lines)
    assert "rfMaskSecrets(msg)" in _js_function("appendRfLog")


@pytest.mark.skipif(NODE is None, reason="node not available")
def test_rf_mask_secrets_masks_pins(tmp_path):
    fn = _js_function("rfMaskSecrets")
    js = tmp_path / "mask.js"
    js.write_text(fn + "\nconst cases = [\"pin='482915'\", 'PIN: 123456', 'pair_code=654321', 'Code: 0xA1B2'];\n"
                  "console.log(JSON.stringify(cases.map(rfMaskSecrets)));\n", encoding="utf-8")
    out = json.loads(subprocess.run([NODE, str(js)], capture_output=True, text=True, check=True).stdout)
    assert "482915" not in out[0] and "123456" not in out[1] and "654321" not in out[2]
    assert out[3] == "Code: 0xA1B2"


# =====================================================================================
# Item 5: device_bridge clean-ups
# =====================================================================================
def test_bridge_defaults_are_honest():
    b = AxoltekDeviceBridge("TEST_ONLY")
    assert b.state["battery_pct"] is None
    assert b.state["version"] == "" and b.state["chip"] == "" and b.state["timezone"] == ""
    assert "COM8" not in b.state["pairing_mode"] and "USB" in b.state["pairing_mode"]
    src = Path(db.__file__).read_text(encoding="utf-8")
    assert "482915" not in src
    for path in (Path(db.__file__), TOOLS / "axoltek" / "i18n.py"):
        head = path.read_text(encoding="utf-8").splitlines()[:2]
        # REUSE-IgnoreStart
        assert head == ["# SPDX-License-Identifier: Apache-2.0",
                        "# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors"], path
        # REUSE-IgnoreEnd


def test_pair_messages_never_carry_the_pin():
    b = AxoltekDeviceBridge("TEST_ONLY")
    b.state["pair_code"] = "246810"
    with patch.object(b, "send_rpc", return_value={"status": "ok", "gui_paired": True}):
        out = b.execute_command("pair_device", {"pin": "246810"})
        shown = b.execute_command("show_pair_code", {})
    assert out["ok"] and "246810" not in out["message"]
    assert shown["ok"] and "246810" not in shown["message"]


def test_gui_shows_dash_for_unknown_battery():
    assert "battery_pct ?? \"?\"" not in PAGE and "battery_pct ?? na" not in PAGE
    assert "rfBattText(dev)" in PAGE and 'return rfBattKnown(dev) ? String(Number(dev.battery_pct)) + "%" : "-";' in PAGE


# =====================================================================================
# LB-07: acceptable-use acknowledgement
# =====================================================================================
def test_aup_ack_round_trip_in_temp_home(home):
    st = gui_server.aup_status()
    assert st["accepted"] is False and st["version"] == gui_server.AUP_POLICY_VERSION
    rec = gui_server.record_aup_ack("gui")
    path = home / ".axoltek" / "aup-ack.json"
    assert path.exists()
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["policyVersion"] == gui_server.AUP_POLICY_VERSION and saved["acceptedAt"] == rec["acceptedAt"]
    assert set(saved) == {"schema", "policyVersion", "acceptedAt", "source", "policy"}
    assert gui_server.aup_status()["accepted"] is True


def test_aup_asked_again_when_policy_version_changes(home, monkeypatch):
    gui_server.record_aup_ack("gui")
    monkeypatch.setattr(gui_server, "AUP_POLICY_VERSION", "2099-01-01")
    st = gui_server.aup_status()
    assert st["accepted"] is False and st["acceptedVersion"] and st["acceptedVersion"] != "2099-01-01"


def test_aup_endpoints(home):
    out, code = get("/api/aup/status")
    assert out["ok"] and out["accepted"] is False
    out, code = post("/api/aup/accept", {"accept": False, "version": gui_server.AUP_POLICY_VERSION}, None)
    assert code == 400
    out, code = post("/api/aup/accept", {"accept": True, "version": "1999-01-01"}, None)
    assert code == 409 and out["reason"] == "version_changed"
    out, code = post("/api/aup/accept", {"accept": True, "version": gui_server.AUP_POLICY_VERSION}, None)
    assert code == 200 and out["ok"]
    out, _ = get("/api/aup/status")
    assert out["accepted"] is True


def test_wizard_has_step_zero_before_step_one():
    assert PAGE.index('id="wizard-aup"') < PAGE.index('data-i18n="gui.wz_step1"')
    first_run = _js_function("maybeOpenFirstRunSetup")
    assert "loadAupStatus()" in first_run and "aup.accepted" in first_run
    assert "aupAccepted()" in _js_function("saveWizardConfig")


def test_easy_run_accept_aup_is_ascii_and_reads_the_same_version():
    raw = (TOOLS / "easy-run.ps1").read_bytes()
    assert all(b < 0x80 for b in raw)
    src = raw.decode("ascii")
    assert "[switch]$AcceptAup" in src and ".PARAMETER AcceptAup" in src
    # Both read the single source tools/aup-policy.json (no regex over gui_server.py any more).
    assert '"aup-policy.json"' in src
    data = json.loads((TOOLS / "aup-policy.json").read_text(encoding="utf-8"))
    assert data["version"] == gui_server.AUP_POLICY_VERSION


@pytest.mark.skipif(shutil.which("pwsh") is None and shutil.which("powershell") is None, reason="PowerShell not available")
def test_easy_run_ack_file_is_read_by_the_gui(home, tmp_path):
    """Write-AupAck from easy-run.ps1 (run against a temp USERPROFILE/HOME) is accepted by aup_status()."""
    import os
    pwsh = shutil.which("pwsh") or shutil.which("powershell")
    src = (TOOLS / "easy-run.ps1").read_text(encoding="ascii")
    funcs = []
    for name in ("Get-AupAckPath", "Test-AupAccepted", "Write-AupAck"):
        m = re.search(r"^function " + re.escape(name) + r"\b.*?^}", src, re.S | re.M)
        funcs.append(m.group(0))
    script = tmp_path / "aup_check.ps1"
    script.write_text("\n".join(funcs) + f"\nWrite-AupAck '{gui_server.AUP_POLICY_VERSION}' 'easy-run'\n"
                      f"if (Test-AupAccepted '{gui_server.AUP_POLICY_VERSION}') {{ 'ACCEPTED' }} else {{ 'NO' }}\n",
                      encoding="ascii")
    env = dict(os.environ, USERPROFILE=str(home), HOME=str(home))
    r = subprocess.run([pwsh, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)],
                       capture_output=True, text=True, env=env, timeout=120)
    assert "ACCEPTED" in r.stdout, r.stdout + r.stderr
    assert (home / ".axoltek" / "aup-ack.json").exists()
    assert gui_server.aup_status()["accepted"] is True


# =====================================================================================
# LIC-12: Appropriate Legal Notices
# =====================================================================================
def test_gui_has_about_legal_panel_and_footer():
    assert 'id="btn-about-legal"' in PAGE and 'data-onclick="openLegalPanel()"' in PAGE
    header = PAGE[PAGE.index("<header"): PAGE.index("</header>")]
    footer = PAGE[PAGE.index('<footer id="legal-footer"'): PAGE.index("</footer>")]
    modal = PAGE[PAGE.index('id="legalModal"'): PAGE.index("<!-- Platform Setup Wizard Modal -->")]
    assert "openLegalPanel()" in header and "openLegalPanel()" in footer
    for part in (footer, modal):
        assert ATTRIBUTION in part
        assert "Copyright (C) 2026 Axoltek (axoltek.net) and contributors" in part
        assert "https://github.com/axoltek/axoltek" in part
        assert "Apache-2.0" in part
        assert "PolyForm" not in part and "COMMERCIAL-LICENSE" not in part and "noncommercial" not in part.lower()
        assert 'href="/legal/DISCLAIMER.md"' in part and 'data-i18n="legal.disclaimer_link"' in part
        assert 'href="https://www.axoltek.net"' in part
    assert "WITHOUT ANY WARRANTY" in modal and "NO WARRANTY" in footer
    assert "sections 7 and 8 of the Apache License 2.0" in modal
    assert 'data-i18n="legal.status_body"' in modal and "pre-release community edition" in modal
    assert 'href="/legal/SUPPORT.md"' in modal and "not covered by the Apache License 2.0" in modal
    assert gui_server.SOURCE_CODE_URL in (REPO / "docs" / "security.txt").read_text(encoding="utf-8")


def test_feather_icons_mit_comment_next_to_icon_block():
    i = PAGE.index("Feather icons")
    block = PAGE[i: i + 400]
    assert "MIT" in block and "Cole Bemis" in block
    assert PAGE.index("Feather icons") < PAGE.index('<div class="hdr-btns">')


def test_legal_info_and_docs_route(monkeypatch):
    out, _ = get("/api/legal/info")
    assert out["attribution"] == ATTRIBUTION and out["licence"] == "Apache-2.0"
    assert out["website"] == "https://www.axoltek.net"
    assert "DISCLAIMER.md" in out["docs"] and "SUPPORT.md" in out["docs"]
    assert "COMMERCIAL-LICENSE.md" not in out["docs"]
    req = handler("/legal/LEGAL.md")
    req.send_response = MagicMock(); req.send_header = MagicMock(); req.end_headers = MagicMock()
    req.wfile = io.BytesIO()
    req.serve_legal_doc("LEGAL.md")
    assert b"Acceptable Use Policy" in req.wfile.getvalue()
    req2 = handler("/legal/x")
    req2.serve_legal_doc("../scope.json")
    req2.send_error.assert_called_once()
    assert req2.send_error.call_args.args[0] == 404
    req3 = handler("/legal/DISCLAIMER.md")
    req3.send_response = MagicMock(); req3.send_header = MagicMock(); req3.end_headers = MagicMock()
    req3.wfile = io.BytesIO()
    req3.serve_legal_doc("DISCLAIMER.md")
    assert b"Apache" in req3.wfile.getvalue() and b"Known limitations" in req3.wfile.getvalue()


def test_legal_route_needs_the_session_cookie():
    req = handler("/legal/LICENSE")
    req._has_session_cookie = MagicMock(return_value=False)
    req.serve_legal_doc = MagicMock()
    req.do_GET()
    req.serve_legal_doc.assert_not_called()
    assert req.send_error.call_args.args[0] == 403


def _report_eng(tmp_path):
    eng = tmp_path / "eng"
    (eng / "findings").mkdir(parents=True)
    (eng / "assets").mkdir()
    (eng / "scope.json").write_text(json.dumps({"engagementId": "ENG-LIC", "companyName": "Legal Test Ltd",
                                                "inScopeCidrs": ["10.60.0.0/24"]}), encoding="utf-8")
    (eng / "findings" / "F-0001.md").write_text(
        "id: F-0001\ntitle: SMB signing not required\nseverity: High\nworkstream: network\n"
        "remediation: Require SMB signing.\n", encoding="utf-8")
    return eng


DATA_ATTRIB = ("This product uses data from the NVD API but is not endorsed or certified by the NVD.",
               "See EPSS at https://www.first.org/epss",
               "(c) The MITRE Corporation.")


def test_every_report_template_has_the_legal_footer(tmp_path):
    from axoltek.report.model import build_report_model
    from axoltek.report.renderer import (render_html_report, render_markdown_report,
                                         render_remediation_report, render_variant)
    from axoltek.report.ai_readiness import VARIANTS
    m = build_report_model(_report_eng(tmp_path))
    outputs = {"posture.html": render_html_report(m), "posture.md": render_markdown_report(m),
               "remediation.html": render_remediation_report(m)}
    for v in VARIANTS:
        outputs[f"variant-{v}.html"] = render_variant(m, v)
    outputs["variant-itadmin.md"] = render_variant(m, "itadmin", fmt="md")
    for name, text in outputs.items():
        assert ATTRIBUTION in text, name
        assert "https://github.com/axoltek/axoltek" in text, name
        assert "NO WARRANTY" in text, name
        for s in DATA_ATTRIB:
            assert s in text, (name, s)


def test_ai_sections_are_labelled_with_provider_and_model(tmp_path):
    from axoltek.report.model import build_report_model
    from axoltek.report.renderer import render_html_report, render_markdown_report
    m = build_report_model(_report_eng(tmp_path))
    ai = {"provider": "ollama", "model": "llama3.2:3b",
          "sections": [{"id": "s1", "title": "Summary", "blocks": [{"type": "paragraph", "text": "Hello."}]}]}
    html = render_html_report(m, ai_sections=ai)
    md = render_markdown_report(m, ai_sections=ai)
    for text in (html, md):
        assert "Written by AI (ollama / llama3.2:3b)" in text


def test_machine_translated_text_is_marked(tmp_path):
    from axoltek.report.model import build_report_model
    from axoltek.report.renderer import render_html_report, render_variant
    m = build_report_model(_report_eng(tmp_path))
    es = load_catalog("es")
    translated = render_html_report(m, lang="es", body_in_lang=True)
    assert es["legal.rpt_mt_label"] in translated
    english_body = render_html_report(m, lang="es", body_in_lang=False)
    assert es["legal.rpt_mt_label"] not in english_body
    from markupsafe import escape
    # W5 review: audience versions keep the English finding text (R6), so they say so instead of
    # claiming machine translation.
    board_fr = render_variant(m, "board", lang="fr")
    assert str(escape(load_catalog("fr")["legal.rpt_mt_maybe"])) not in board_fr
    assert str(escape(load_catalog("fr")["report.body_english_note"])) in board_fr
    assert "mt-label" not in render_html_report(m, lang="en")


# =====================================================================================
# Item 6: PingCastle vendor licence
# =====================================================================================
def test_pingcastle_is_flagged_and_warned():
    tools = json.loads((TOOLS / "tools.json").read_text(encoding="utf-8-sig"))["tools"]
    pc = next(t for t in tools if t["id"] == "pingcastle")
    assert pc.get("commercial_use_requires_vendor_licence") is True
    with patch.object(gui_server, "check_cli_tool", return_value=(False, None)):
        cat = gui_server.build_tools_catalog()
    entry = next(t for t in cat["tools"] if t["id"] == "pingcastle")
    assert entry["commercialLicence"] is True
    assert "x.commercialLicence" in _js_function("toolRow") and "legal.tool_vendor_licence" in _js_function("toolRow")
    with patch.object(gui_server, "check_cli_tool", side_effect=lambda tid: (tid == "pingcastle", None)):
        assert gui_server.vendor_licence_warnings() == ["PingCastle"]
    with patch.object(gui_server, "check_cli_tool", return_value=(False, None)):
        assert gui_server.vendor_licence_warnings() == []


# =====================================================================================
# i18n: every new key in all 9 locales, same placeholders, help slots complete
# =====================================================================================
def _used_keys():
    used = set(re.findall(r'data-i18n(?:-init|-html|-ph|-title|-aria)?="(legal\.[a-z0-9_]+)"', PAGE))
    used |= set(re.findall(r'\b(?:t|tf)\("((?:legal|dev)\.[a-z0-9_]+)"', PAGE))
    used |= set(re.findall(r'"(legal\.[a-z0-9_]+)"', PAGE)) - {"legal.about"}
    for f in TEMPLATES.glob("*.j2"):
        used |= set(re.findall(r't\("(legal\.[a-z0-9_]+)"', f.read_text(encoding="utf-8")))
    return {k for k in used if k.startswith("legal.") or k == "dev.online_batt_unknown"}


def test_new_keys_are_translated_in_every_locale():
    used = _used_keys()
    assert len(used) > 50
    ph = re.compile(r"\{[a-z_]+\}")
    for k in used:
        assert CATALOG.get(k, "").strip(), k
    langs = [c for c in LANGUAGES if c != "en"]
    assert len(langs) == 9
    for lang in langs:
        raw = json.loads((TOOLS / "axoltek" / "locales" / f"{lang}.json").read_text(encoding="utf-8"))
        same = 0
        for k in used:
            assert raw.get(k, "").strip(), (lang, k)
            assert sorted(ph.findall(raw[k])) == sorted(ph.findall(CATALOG[k])), (lang, k)
            same += raw[k] == CATALOG[k]
        assert same <= 3, (lang, same)   # real translations, not English copies


def test_new_help_slots_are_complete():
    for hid in ("rf.legal", "legal.about", "wizard.aup"):
        assert f'data-help="{hid}"' in PAGE
        for part in ("title", "what", "when", "safe", "skip"):
            key = f"help.{hid}.{part}"
            assert CATALOG.get(key, "").strip(), key
            for lang in LANGUAGES:
                assert load_catalog(lang)[key].strip()
