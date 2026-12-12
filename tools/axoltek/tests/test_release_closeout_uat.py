# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Release close-out (UAT 2026-12): regression tests for the setup wizard, the war-room GUI races, the phone layout
of the signed Tier-2 policy, touch targets and plain wording. Synthetic data only."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

TOOLS = Path(__file__).resolve().parents[2]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

from axoltek import i18n  # noqa: E402
from axoltek.bootstrap import discovery  # noqa: E402

GUI = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
WARROOM_JS = (TOOLS / "axoltek" / "warroom_ui" / "warroom.js").read_text(encoding="utf-8")
LANGS = ["de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant"]


def _wizard_html() -> str:
    a = GUI.index('<div id="setupWizardModal"')
    return GUI[a:GUI.index("<!-- Step 5: Pull Progress -->", a)]


def _js_fn(name: str) -> str:
    a = GUI.index(name)
    return GUI[a:a + 6000]


# ------------------------------------------------------------------ provider probe: one local address, honest
def _resp(models):
    r = MagicMock()
    r.status = 200
    r.read.return_value = json.dumps({"models": [{"name": m} for m in models]}).encode("utf-8")
    r.__enter__.return_value = r
    return r


def test_probe_follows_a_loopback_ollama_host(monkeypatch):
    monkeypatch.setenv("OLLAMA_HOST", "127.0.0.1:59999")
    seen = []

    def fake(req, timeout=0):
        seen.append(req.full_url)
        raise OSError("closed")
    with patch("shutil.which", return_value=None), patch("urllib.request.urlopen", side_effect=fake):
        st = discovery.probe_ollama()
    assert seen and seen[0].startswith("http://127.0.0.1:59999/")
    assert not st.active and st.code == "local_missing"
    assert "11434" not in st.details


def test_a_running_service_counts_as_installed_even_off_path():
    with patch("shutil.which", return_value=None), patch("urllib.request.urlopen", return_value=_resp(["a:1", "b:2"])):
        st = discovery.probe_ollama("http://127.0.0.1:11434")
    assert st.installed and st.active and st.code == "local_ready" and st.model_count == 2


def test_cloud_key_is_reported_as_format_only(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "AIza" + "x" * 35)
    with patch("shutil.which", return_value=None):
        st = discovery.probe_gemini()
    assert st.badge != "KEY VERIFIED"
    assert st.code in ("key_format_ok", "key_in_env")


# ------------------------------------------------------------------ cloud is an explicit opt-in, server side
def test_cloud_providers_are_never_active_without_opt_in(tmp_path):
    import gui_server as G
    provs = {"ollama": {"active": True}, "openai_compat": {"active": True}, "gemini": {"active": True},
             "openai": {"active": False}}
    assert G._active_cloud_providers(provs) == ["gemini"]
    pol = tmp_path / "ai-policy.json"
    assert G._saved_cloud_optin(str(pol)) is False
    pol.write_text(json.dumps({"selectedPolicy": "unrestricted"}), encoding="utf-8")
    assert G._saved_cloud_optin(str(pol)) is False
    pol.write_text(json.dumps({"selectedPolicy": "unrestricted", "allowCloud": True}), encoding="utf-8")
    assert G._saved_cloud_optin(str(pol)) is True
    assert G._online_model_ids(["gemini-2.0-flash", "qwen2.5-coder:7b", "unknown:1"]) == ["gemini-2.0-flash"]


def test_recommendation_routes_read_the_opt_in():
    rec = GUI[GUI.index('elif url.path == "/api/bootstrap/recommendations":'):]
    rec = rec[:rec.index('elif url.path == "/api/bootstrap/status":')]
    assert 'qs.get("cloud", [""])[0] == "1"' in rec and "_active_cloud_providers(provs) if cloud_ok else []" in rec
    assert 'stat.get("active") and p != "ollama"' not in GUI      # the old "any key in env = cloud default" rule
    save = GUI[GUI.index('elif url.path == "/api/bootstrap/save-config":'):]
    save = save[:save.index('elif url.path == "/api/trust/init-keys":')]
    assert '"wz.err_cloud_needs_optin"' in save and 'cfg_data["allowCloud"] = True' in save


def test_recommender_is_local_only_without_cloud_and_offers_alternatives():
    from axoltek.bootstrap.profiler import HardwareProfile
    from axoltek.router.recommender import recommend_models
    hw = HardwareProfile(os_name="Windows", cpu_model="Test CPU", cpu_logical_cores=16, cpu_physical_cores=8,
                         ram_total_gb=64.0, ram_available_gb=48.0, disk_free_gb=100.0, gpus=[])
    out = recommend_models(hw, "unrestricted", installed_ollama_models=[], active_cloud_providers=[])
    recs = out["recommendations"]
    assert recs
    for r in recs.values():
        assert r["provider"] in ("ollama", "openai_compat")
        assert isinstance(r["alternatives"], list)
        assert all(a["provider"] in ("ollama", "openai_compat") for a in r["alternatives"])
        assert r["model_id"] not in [a["model_id"] for a in r["alternatives"]]


# ------------------------------------------------------------------ wizard markup and script
def test_wizard_has_no_console_command_and_one_ollama_answer():
    html = _wizard_html()
    assert "winget" not in html and "wizard-ollama-cmd" not in html
    assert 'id="wizard-ollama-link"' in html and 'href="https://ollama.com/download"' in html
    assert 'data-onclick="loadWizardInfo()"' in html
    js = _js_fn("function renderWizardProviders(")
    assert "!ollamaInstalled && !ol.installed && !ol.active" in js
    assert "p.badge ||" not in js and "p.details ||" not in js        # never the raw English probe text


def test_wizard_lets_the_person_pick_and_says_where_data_goes():
    html = _wizard_html()
    assert 'id="wizard-allow-cloud"' in html and 'data-i18n="wz.allow_cloud"' in html
    js = _js_fn("function renderWizardRecommendations(")
    assert 'createElement("select")' in js and "wzRoleUse(role)" in js and "wzWhere(cur.provider)" in js
    assert "roleTitles[role] || role" not in js                       # no raw role ids
    save = _js_fn("async function saveWizardConfig(")
    assert "confirm(tf(\"wz.cloud_confirm\"" in save and "allowCloud:" in save and "{policy: pname}" in save
    hw = _js_fn("function renderWizardHardware(")
    assert "model_tier_id" not in hw[:hw.index("const osEl")]          # no raw TIER_0_EDGE_CPU


def test_language_switch_redraws_the_war_room_and_the_wizard():
    m = re.search(r"const LANG_RERENDER = \[([^\]]*)\]", GUI)
    names = re.findall(r'"([A-Za-z0-9_]+)"', m.group(1))
    assert "wrRerender" in names and "wzRerender" in names
    rr = _js_fn("function wrRerender(")
    assert "wrOpen(wrIncident)" in rr[:300]


def test_stale_defence_refresh_cannot_overwrite_a_fresh_state():
    live = _js_fn("async function adfLoadLive(")
    assert "const gen = adfGen;" in live and "gen !== adfGen" in live
    assert "adfGen++" in _js_fn("async function adfReload(")
    opener = _js_fn("async function adfWarOpen(")[:500]
    assert "await adfReload();" in opener and "await adfLoad();" not in opener


def test_stale_incident_list_reply_is_dropped():
    js = _js_fn("async function wrIncLoad(")
    assert "const seq = ++wrIncSeq;" in js and "if (seq !== wrIncSeq) return;" in js


def test_tier2_policy_table_becomes_cards_on_a_phone():
    assert re.search(r"@media \(max-width: 640px\) \{\s*#t2w-table thead", GUI)
    assert "td[data-label]::before { content: attr(data-label);" in GUI
    assert 'td.setAttribute("data-label"' in GUI


def test_touch_targets_and_header_wording():
    assert "#legal-footer a { display: inline-block; min-height: 24px;" in GUI
    assert "summary { min-height: 24px;" in GUI
    for bad in ("12-DOMAIN ENGINE", "Frontier AI Defense", "Cross-Platform Hardware Profiler"):
        assert bad not in i18n.CATALOG.get("gui.logo_badge", "") + i18n.CATALOG.get("gui.logo_desc", "") + \
            i18n.CATALOG.get("gui.wz_subtitle", "")
    assert "planned for later versions" not in i18n.CATALOG["wz.today_not_yet"]


def test_two_evidence_packs_are_told_apart():
    assert i18n.CATALOG["wiz.pack_title"] != i18n.CATALOG["aep.title"]
    assert GUI.count('data-i18n="pack.which"') == 2


def test_whole_run_events_have_their_own_template():
    assert "wr.ui.event.run_whole" in WARROOM_JS
    assert i18n.CATALOG["wr.ui.event.run_whole"] == "Whole plan: {what}"


# ------------------------------------------------------------------ every new string is translated, same tokens
NEW_KEYS = [k for k in i18n.CATALOG if k.startswith(("wz.badge.", "wz.det.", "wz.policy.", "wz.role.", "wz.use.",
                                                         "wz.where_", "wz.cloud_", "wz.err_cloud", "wz.allow_cloud",
                                                         "wz.pick_label", "wz.tech_details", "wz.check_again",
                                                         "wz.ollama_open", "pack.which", "wr.ui.event.run_whole"))]


@pytest.mark.parametrize("lang", LANGS)
def test_new_strings_exist_in_every_language(lang):
    assert len(NEW_KEYS) >= 40
    cat = json.loads((TOOLS / "axoltek" / "locales" / f"{lang}.json").read_text(encoding="utf-8"))
    for k in NEW_KEYS:
        assert k in cat and cat[k].strip(), (lang, k)
        assert sorted(re.findall(r"\{[a-z_]+\}", cat[k])) == sorted(re.findall(r"\{[a-z_]+\}", i18n.CATALOG[k])), \
            (lang, k)


# ------------------------------------------------------------------ a test sandbox can never anchor in the real profile
def test_anchor_root_refuses_a_folder_outside_temp_while_a_sandbox_is_active(monkeypatch, tmp_path):
    from axoltek.agent import audit_anchor as aa
    from axoltek.swarm import head_anchor  # noqa: F401  (same store)
    monkeypatch.setenv("AXOLTEK_E2E_SANDBOX", str(tmp_path))
    assert aa.anchor_root().resolve().is_relative_to(Path(__import__("tempfile").gettempdir()).resolve())
    outside = Path(Path.cwd().anchor) / "not-temp-home-for-test"
    monkeypatch.setattr(aa.Path, "home", classmethod(lambda cls: outside))
    with pytest.raises(aa.AnchorOutsideSandbox):
        aa.anchor_root()
    assert aa.record_decisions_head(tmp_path / "eng", 1, "0" * 64) is False      # writer reports, never writes
    with pytest.raises(aa.AnchorTampered):                                          # checks fail closed
        aa.load_anchor(tmp_path / "eng")
    assert not outside.exists()
    monkeypatch.delenv("AXOLTEK_E2E_SANDBOX")
    with pytest.raises(aa.AnchorOutsideSandbox):                                    # a pytest session alone also guards
        aa.anchor_root()
    monkeypatch.delenv("AXOLTEK_TEST_RUN")
    assert aa.anchor_root() == outside / ".axoltek" / "audit-anchors"               # normal use is unchanged


# ------------------------------------------------------------------ report wording, sample report and chart accessibility
REPO = TOOLS.parent


def test_sample_report_is_current_and_every_chart_has_a_name():
    html = (REPO / "examples" / "sample-engagement" / "report" / "posture-report.html").read_text(encoding="utf-8")
    assert "decides on its own" not in html and "Blue-Team detection engineering" not in html
    svgs = re.findall(r"<svg\b[^>]*>\s*(?:<title>)?", html)
    assert svgs
    for s in svgs:
        assert 'role="img"' in s and "aria-label=" in s and s.rstrip().endswith("<title>"), s[:120]
    assert "decides on its own" not in (REPO / "README.md").read_text(encoding="utf-8")


def test_chart_builders_emit_a_title():
    from axoltek.report import charts
    src = (TOOLS / "axoltek" / "report" / "charts.py").read_text(encoding="utf-8")
    assert src.count("<title>") >= 3
    for p in ("axoltek/report/map.py", "axoltek/graph/renderer.py"):
        s = (TOOLS / p).read_text(encoding="utf-8")
        assert 'role="img"' in s and "aria-label=" in s and "<title>" in s, p
    assert charts


def test_artex_is_only_named_in_cited_threat_intelligence():
    assert not any(re.search(r"\bARTEX\b", v) for v in i18n.CATALOG.values())
    for lang in LANGS:
        cat = json.loads((TOOLS / "axoltek" / "locales" / f"{lang}.json").read_text(encoding="utf-8"))
        assert not any("ARTEX" in v for v in cat.values()), lang
    for rel in ("ConvertTo-Findings.ps1", "axoltek/cloud/controlplane.py", "axoltek/dbpriv/queries.py",
                "axoltek/report/renderer.py", "axoltek/report/templates/_ai_exec.html.j2",
                "axoltek/report/templates/_ai_sections.md.j2", "axoltek/report/templates/variant_board.html.j2"):
        assert not re.search(r"\bARTEX\b", (TOOLS / rel).read_text(encoding="utf-8-sig")), rel


def test_legal_section_7_separates_licence_conditions_from_requests():
    legal = (REPO / "docs" / "LEGAL.md").read_text(encoding="utf-8")
    sec = legal[legal.index("## 7. Licence"):legal.index("## 8.")]
    assert "must keep `LICENSE`" not in sec
    assert "a request, not a licence condition" in sec and "Apache-2.0" in sec and "NOTICE" in sec
    assert "`Required Notice:`" not in sec


def test_wizard_provider_list_does_not_shadow_the_run_consent_list():
    import gui_server as G
    assert "none" in G.LOCAL_AI_PROVIDERS and "auto" in G.LOCAL_AI_PROVIDERS        # the run form's consent list
    assert G.WIZARD_LOCAL_PROVIDERS == ("ollama", "openai_compat")


def test_sticky_header_lets_go_on_tablets_and_short_screens():
    assert "@media (max-width: 900px), (max-height: 700px) { header { position: static; } }" in GUI
