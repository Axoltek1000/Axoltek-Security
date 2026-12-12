# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Regression tests for the first-public-release review: report masking, the export publish set,
GUI first-load errors, the LCD mirror menu, i18n coverage and accessibility markup."""

import json
import re
import shutil
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

TOOLS = Path(__file__).resolve().parents[2]
REPO = TOOLS.parent
SAMPLE = REPO / "examples" / "sample-engagement"
TEMPLATES = TOOLS / "axoltek" / "report" / "templates"
LOCALES = TOOLS / "axoltek" / "locales"
SAMPLE_IDENTITIES = ("jdoe_contractor", "tstark_temp", "bwayne_consultant", "msmith_former", "svc_legacy_sql")


def _gui_src():
    return (TOOLS / "gui_server.py").read_text(encoding="utf-8")


def _sample_copy(tmp_path):
    eng = tmp_path / "eng"
    shutil.copytree(SAMPLE, eng)
    shutil.rmtree(eng / "report", ignore_errors=True)
    return eng


def _present(text, word):
    return re.search(r"(?<![A-Za-z0-9_])" + re.escape(word) + r"(?![A-Za-z0-9_])", text) is not None


# ---------------------------------------------------------------- report masking
def test_remediation_report_is_masked_like_the_posture_report(tmp_path, monkeypatch):
    pytest.importorskip("jinja2")
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:9")   # never reach a model
    from axoltek.report.renderer import build_report_v2, compute_script_sha256

    eng = _sample_copy(tmp_path)
    assert json.loads((eng / "scope.json").read_text(encoding="utf-8-sig"))["reporting"]["credentialDisclosure"] != "full"
    html_p, md_p, rem_p = build_report_v2(eng, persist_lifecycle=False)
    rem = Path(rem_p).read_text(encoding="utf-8")
    posture = Path(html_p).read_text(encoding="utf-8")
    assert any(_present(json.dumps(json.loads((eng / "assets" / "ad-identity-posture.json").read_text(encoding="utf-8-sig"))), a)
               for a in SAMPLE_IDENTITIES), "fixture lost its sample identities"
    for ident in SAMPLE_IDENTITIES:
        assert not _present(rem, ident), f"{ident} in clear text in remediation-report.html"
        assert not _present(posture, ident), f"{ident} in clear text in posture-report.html"
    # The CSP hash still matches the (post-mask) inline script.
    csp = re.search(r"script-src 'sha256-([A-Za-z0-9+/=]+)'", rem).group(1)
    assert csp == compute_script_sha256(rem)


def test_auditor_pack_masks_the_model_copy(tmp_path, monkeypatch):
    pytest.importorskip("jinja2")
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:9")
    from axoltek.report.renderer import build_report_v2
    from axoltek.report.auditor_pack import build_auditor_pack_zip

    eng = _sample_copy(tmp_path)
    build_report_v2(eng, persist_lifecycle=False)
    model_text = (eng / "report" / "report-model.json").read_text(encoding="utf-8")
    assert any(_present(model_text, a) for a in SAMPLE_IDENTITIES), "the machine model keeps clear identities"
    z = build_auditor_pack_zip(eng, json.loads(model_text))
    with zipfile.ZipFile(z) as zf:
        packed = zf.read("report-model.json").decode("utf-8")
    for ident in SAMPLE_IDENTITIES:
        assert not _present(packed, ident), f"{ident} in clear text in the auditor pack"
    assert "ACCT-" in packed


# ---------------------------------------------------------------- export publish set
def test_export_keeps_tracked_log_fixtures_and_checks_completeness():
    src = (TOOLS / "Export-PublicRelease.ps1").read_text(encoding="utf-8")
    assert "KEEP_LOG_PREFIXES = ('tools/axoltek/tests/fixtures/',)" in src
    assert "$keepLogRoot" in src and "Export self-check" in src
    assert "allowlisted root file(s) missing" in src
    for f in ("access_combined.log", "iis_w3c.log"):
        assert (TOOLS / "axoltek" / "tests" / "fixtures" / "detect" / "fp" / f).is_file()


def test_version_file_matches_package_version():
    import axoltek
    assert (REPO / "VERSION").read_text(encoding="utf-8").strip() == axoltek.__version__


# ---------------------------------------------------------------- GUI server
def _handler(path):
    from gui_server import OrchestratorHandler

    h = OrchestratorHandler.__new__(OrchestratorHandler)
    h.path = path
    out = {"data": None, "code": None, "status": None}

    def send_json(data, code=200):
        out["data"], out["code"] = data, code

    h.send_json = send_json
    h.send_error = MagicMock()
    h.headers = {"Host": "127.0.0.1"}
    h.wfile = MagicMock()
    h.send_header = MagicMock()
    h.end_headers = MagicMock()
    h.send_response = MagicMock(side_effect=lambda code, msg=None: out.__setitem__("status", code))
    return h, out


def test_favicon_is_answered_without_a_session_token():
    h, out = _handler("/favicon.ico")
    h._guard = MagicMock(return_value=True)
    h.do_GET()
    h._guard.assert_called_once_with(require_token=False)
    assert out["status"] == 204
    h.send_error.assert_not_called()
    assert '<link rel="icon" href="data:,">' in _gui_src()


def test_missing_python_package_returns_json_instead_of_dropping_the_connection():
    h, out = _handler("/api/intel/status")
    h._guard = MagicMock(return_value=True)
    err = ModuleNotFoundError("No module named 'cryptography'", name="cryptography")
    with patch("gui_server.OrchestratorHandler._do_get", side_effect=err):
        h.do_GET()
    assert out["code"] == 503
    assert out["data"]["reason"] == "missing_dependency" and out["data"]["module"] == "cryptography"
    assert "requirements.txt" in out["data"]["error"]


def test_plan_summary_carries_translatable_parts(tmp_path):
    import gui_server
    from axoltek import i18n

    (tmp_path / "state.plan.json").write_text("{}", encoding="utf-8")
    s = gui_server.build_plan_summary(str(tmp_path), {"denied": 2})
    assert len(s["warnings"]) == len(s["warningParts"]) == 2
    keys = [p["key"] for parts in s["warningParts"] for p in parts]
    assert keys[0] == "js.plan_warn_head" and "js.plan_warn_denied" in keys
    for k in keys:
        assert k in i18n.CATALOG
        for loc in LOCALES.glob("*.json"):
            if loc.name != "en.json":
                assert k in json.loads(loc.read_text(encoding="utf-8")), (loc.name, k)
    assert s["warningParts"][1][0]["params"] == {"n": 2}


def test_aup_gate_message_names_the_real_menu_and_is_localised_in_the_gui():
    src = _gui_src()
    assert "Help > Legal" not in src
    assert 'aup_required: ["legal.aup_required_gate"' in src
    assert 'if (d.reason === "aup_required") { aupRequiredPrompt(); return; }' in src


# ---------------------------------------------------------------- LCD mirror (v2.9.9 device menu)
def test_lcd_mirror_is_generated_from_the_device_menu_tables():
    import gui_server
    from axoltek.home import menu_manifest
    from axoltek.rf.device_bridge import MENU_LABELS, SUBMENU_ITEMS

    parts = gui_server.render_lcd_mirror_parts()
    assert json.loads(parts["menu_names_json"]) == list(MENU_LABELS) == menu_manifest.menu_labels()
    for i, label in enumerate(MENU_LABELS):
        m = re.search(rf'id="lcd-menu-{i}"[^>]*>(.*?)</button>', parts["menu_buttons"])
        assert m, i
        assert re.sub(r"<[^>]+>", "", m.group(1)).replace("&amp;", "&") == label
        assert 'aria-hidden="true"' in m.group(1)   # the [Wi]-style icon tag is not read out
    assert parts["submenu_buttons"].count('class="btn lcd-sub-btn"') == len(SUBMENU_ITEMS[0])
    assert menu_manifest.check_all() == []


def test_lcd_mirror_first_paint_has_no_made_up_readings():
    src = _gui_src()
    page = src[src.index('<div id="axoltek-lcd-mirror"'):src.index("<!-- Hardware action bar")]
    for stale in ("MIC: 44dB", "RSSI: -88 dBm", "433.92 MHz (NZ/AU)", "TOUCH/CLICK ENABLED", "SUB-MENU TOUCH BAR",
                  "Wi-Fi Recon &amp; PineAP Monitor", "1. [Wi] Wi-Fi/PineAP"):
        assert stale not in page, stale
    assert "__LCD_MENU_BUTTONS__" in page and "__LCD_SUBMENU_BUTTONS__" in page
    assert 'role="group"' in page and 'id="lcd-waterfall" aria-hidden="true" style="display:none' in page
    assert "const D29_MENU_NAMES = __LCD_MENU_NAMES_JSON__;" in src
    for header in ("NFC 13.56MHz Access Control Audit", "BLE 5.0 & Tracker Airspace Audit", "PDM Mic & I2S Acoustic Telemetry"):
        assert header not in src
    # A missing evaluation score is "not assessed", never a default 10/10.
    assert "|| 10.0}/10" not in src
    assert "rssi_dbm: -75, channel: 6" not in src


def test_protected_settings_items_are_not_reported_as_executed():
    src = _gui_src()
    assert "const LCD_DEVICE_CONFIRM_ITEMS = {8: [12, 13, 14]};" in src
    assert "dev.log_sub_confirm_on_device" in src and "dev.lcd_protected_confirm" in src


# ---------------------------------------------------------------- i18n coverage
def test_server_supplied_device_labels_have_catalog_keys_in_every_locale():
    from axoltek import i18n
    from axoltek.rf.llm_assistant import FACILITY_TYPES

    keys = [f"dev.facility_{ft['value']}" for ft in FACILITY_TYPES]
    keys += [f"dev.cp_{n}" for n in range(1, 6)]
    keys += ["dev.voice_stack_local_free", "dev.voice_stack_free_cloud", "dev.voice_stack_premium"]
    keys += [f"air.layer_{k}_{part}" for k in ("control_plane", "identities_keys", "configurations", "application", "detection")
             for part in ("title", "prev")]
    ph = re.compile(r"\{[a-z_]+\}")
    for loc in LOCALES.glob("*.json"):
        if loc.name == "en.json":
            continue
        cat = json.loads(loc.read_text(encoding="utf-8"))
        for k in keys + ["synthetic.excluded", "report.doc_title", "hdr.verified_chain", "legal.aup_required_gate"]:
            assert k in i18n.CATALOG, k
            assert cat.get(k, "").strip(), (loc.name, k)
            assert sorted(ph.findall(cat[k])) == sorted(ph.findall(i18n.CATALOG[k])), (loc.name, k)


def test_device_card_titles_carry_no_stale_firmware_version():
    from axoltek import i18n
    for lang in ["en"] + [p.stem for p in LOCALES.glob("*.json") if p.stem != "en"]:
        cat = i18n.load_catalog(lang)
        for k in ("dev28.card_title", "dev29.card_title", "gui.rf_card_device"):
            assert not re.search(r"v2\.[89]\b|LilyGO|T-Embed", cat[k]), (lang, k, cat[k])


def test_language_switch_rerenders_js_written_status_text():
    src = _gui_src()
    body = src[src.index("function onLangChange()"):src.index("// ---- Guided Tour")]
    assert "LANG_RERENDER" in body
    rr = src[src.index("const LANG_RERENDER"):].split("\n", 1)[0]
    for fn in ("refreshStatus", "loadEnvironmentProfile", "loadScopeProposals", "rerenderTools", "aadLoadAll"):
        assert f'"{fn}"' in rr
    # Re-rendering must never re-run grounding (a network probe) or reset the cloud-consent tick.
    assert "loadEnvironmentGrounding" not in rr and "onProviderChange" not in rr


# ---------------------------------------------------------------- accessibility markup
def test_gui_accessibility_markup():
    src = _gui_src()
    assert '<main id="main" tabindex="-1">' in src and 'class="skip-link" href="#main"' in src
    assert 'id="rf-console-log" class="console" role="log" aria-live="polite"' in src
    assert 'id="console-output" class="console" role="log" aria-live="off"' in src
    assert 'width: 24px; height: 24px; min-width: 24px' in src           # .help-btn target size
    assert "#main-workspace-tabs { flex-wrap: wrap; }" in src
    assert "o.lang = code" in src
    assert "function helpLiftOutOfSummary(slot)" in src
    assert "wrap.inert = Object.keys(__axModalReturn).length > 0" in src
    assert '<label for="d295-region-typed">' in src and '<label for="d296-file">' in src
    assert "min-width:260px" not in src


def test_report_templates_accessibility_markup():
    posture = (TEMPLATES / "posture_report.html.j2").read_text(encoding="utf-8")
    assert 'role="tab" aria-selected="true" aria-controls="executive-view"' in posture
    assert 'role="tabpanel" aria-labelledby="tab-tech"' in posture
    assert '<main id="main" tabindex="-1">' in posture
    assert 'id="drawio-xml" readonly aria-label=' in posture and 'id="copy-drawio-msg" role="status"' in posture
    assert '"Copied ✓"' not in posture and '"Verified Chain"' not in posture
    assert ".tag-kev { background:#b91c1c" in posture and "--high: #9a6700" not in posture
    rem = (TEMPLATES / "remediation_report.html.j2").read_text(encoding="utf-8")
    assert '<h2 class="title">' in rem and "white-space:pre-wrap" in rem and "color:var(--chip-ink)" in rem
    assert "--t2: #9a6700" not in rem


# ---------------------------------------------------------------- launchers and planning output
def test_launchers_prefer_the_active_virtual_environment():
    bat = (REPO / "easy-gui.bat").read_text(encoding="utf-8")
    ps1 = (REPO / "easy-gui.ps1").read_text(encoding="utf-8")
    pre = (TOOLS / "check-prereqs.ps1").read_text(encoding="utf-8")
    assert bat.index("VIRTUAL_ENV") < bat.index("py -3 -c")
    assert "$env:VIRTUAL_ENV" in ps1 and "$env:VIRTUAL_ENV" in pre
    assert "Python packages" in pre and "--require-hashes -r tools/axoltek/requirements.txt" in pre
    for doc in ("INSTALL.md", "QUICKSTART.md"):
        assert "--require-hashes -r tools/axoltek/requirements.txt" in (REPO / doc).read_text(encoding="utf-8"), doc


def test_plan_lines_say_would_be_refused_when_the_scope_has_problems():
    ps = (TOOLS / "runner" / "Invoke-SafeScan.ps1").read_text(encoding="utf-8")
    sh = (TOOLS / "runner" / "invoke-safescan.sh").read_text(encoding="utf-8")
    assert "WOULD BE REFUSED [Tier-$Tier]" in ps and "$script:planWarnCount++" in ps
    assert "WOULD BE REFUSED [Tier-$TIER]" in sh and "PLAN_WARNS=$((PLAN_WARNS + 1))" in sh
