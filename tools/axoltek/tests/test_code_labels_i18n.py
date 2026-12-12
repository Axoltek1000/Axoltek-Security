# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Internal codes shown to people are translated in every language (UAT R5, R8, W7 and the plural wording fix).

R5: auditor pack readiness sheets (05-readiness/*.csv|html) and the 04 control evidence matrix show the control
    *Nature* and *Testable by a technical scan* values as translated labels; machine columns keep the codes.
R8: finding meta lines in the HTML / Markdown posture report and the remediation plan show the workstream and
    status through catalog keys (fnd.ws_* / fnd.st_*); an unknown code is shown as it is, never as a key.
W7: the GUI shows "Detected environment: <kind in plain words>" (js.env_kind_*), never home/domain/cloud/hybrid.
Plural: env.linux.signal_pinned_* and gui.api.pins_saved_* are count-aware (one / other) on the server and the
    GUI re-picks the form with Intl.PluralRules. The stepper label for step 4 matches its heading.
Synthetic data only; nothing touches the network.
"""
import ast
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))

from axoltek.i18n import CATALOG, load_catalog, plural_key, translator  # noqa: E402
from axoltek.discovery.environment_profile import classify  # noqa: E402
from axoltek.report import auditor_pack as AP  # noqa: E402
from axoltek.report.renderer import (code_label, render_html_report, render_markdown_report,  # noqa: E402
                                     render_remediation_report)
from test_auditor_pack_v2 import _csv_rows, _model, _now, _zip, make_engagement  # noqa: E402

ALL_LANGS = ["en", "de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant"]
LOCALES = _HERE.parents[1] / "axoltek" / "locales"
NATURES = ("technical", "organisational", "people", "physical", "legal-process")
ASSESSABLE = ("scan", "partial", "no")
ISO = "ISO-27001-2022"


def _raw(lang):
    return json.loads((LOCALES / f"{lang}.json").read_text(encoding="utf-8"))


# ------------------------------------------------------------------ catalog
def test_every_code_label_key_is_translated_in_all_nine_locales():
    keys = ([f"gap.nature_{n.replace('-', '_')}" for n in NATURES] + [f"gap.assessable_{a}" for a in ASSESSABLE]
            + ["pack.col_nature_code", "pack.col_assessable_code"]
            + [k for k in CATALOG if k.startswith(("fnd.ws_", "fnd.st_", "js.env_kind_"))]
            + [f"{b}_{f}" for b in ("env.linux.signal_pinned", "gui.api.pins_saved", "gui.api.pins_saved_partial")
               for f in ("one", "other")])
    assert len([k for k in keys if k.startswith("fnd.ws_")]) >= 15
    assert len([k for k in keys if k.startswith("fnd.st_")]) >= 8
    for k in keys:
        assert k in CATALOG, k
    for lang in ALL_LANGS[1:]:
        raw = _raw(lang)
        for k in keys:
            assert isinstance(raw.get(k), str) and raw[k].strip(), (lang, k)
            assert raw[k] != CATALOG[k], (lang, k)


def test_ambiguous_plural_wording_is_gone():
    assert "env.linux.signal_pinned" not in CATALOG and "gui.api.pins_saved" not in CATALOG
    for k in ("env.linux.signal_pinned_one", "env.linux.signal_pinned_other", "gui.api.pins_saved_one",
              "gui.api.pins_saved_other", "gui.api.pins_saved_partial_one", "gui.api.pins_saved_partial_other"):
        assert "(ies)" not in CATALOG[k] and "(s)" not in CATALOG[k], k
        for lang in ALL_LANGS[1:]:
            v = _raw(lang)[k]
            assert not re.search(r"\((?:s|es|en|is|ies)\)", v), (lang, k, v)
    assert CATALOG["env.linux.signal_pinned_one"] == "{count} server identity already approved"
    assert CATALOG["env.linux.signal_pinned_other"] == "{count} server identities already approved"


def test_plural_key_rules():
    assert [plural_key("k", n) for n in (0, 1, 2)] == ["k_other", "k_one", "k_other"]
    assert plural_key("k", 0, "fr") == "k_one" and plural_key("k", 2, "fr") == "k_other"
    assert plural_key("k", 1, "ja") == "k_other" and plural_key("k", 1, "de") == "k_one"
    assert plural_key("k", "x") == "k_other"


# ------------------------------------------------------------------ R5 auditor pack
@pytest.mark.parametrize("lang", ALL_LANGS)
def test_pack_readiness_and_matrix_show_translated_nature_and_testable(tmp_path, lang):
    res = AP.build_auditor_pack(make_engagement(tmp_path), _model(), lang=lang, frameworks=[ISO], now_fn=_now)
    t = translator(lang)
    nature_lbl = {n: t(f"gap.nature_{n.replace('-', '_')}") for n in NATURES}
    test_lbl = {a: t(f"gap.assessable_{a}") for a in ASSESSABLE}
    with _zip(res) as zf:
        rd = _csv_rows(zf.read(f"05-readiness/{ISO}.csv"))
        rd_html = zf.read(f"05-readiness/{ISO}.html").decode("utf-8")
        mj = json.loads(zf.read("04-control-evidence-matrix.json"))
        mcsv = _csv_rows(zf.read("04-control-evidence-matrix.csv"))
        m_html = zf.read("04-control-evidence-matrix.html").decode("utf-8")
    header, body = rd[2], rd[3:]
    assert header[6:8] == [t("pack.col_nature_code"), t("pack.col_assessable_code")]
    assert header[-4:] == [t("pack.col_applicable"), t("pack.col_justification"), t("pack.col_impl_status"),
                           t("pack.col_owner")]
    seen_natures = set()
    for r in body:
        assert r[6] in NATURES and r[7] in ASSESSABLE, r      # machine code columns
        assert r[2] == nature_lbl[r[6]] and r[3] == test_lbl[r[7]], r   # people columns: translated labels
        seen_natures.add(r[6])
    assert {"technical", "organisational"} <= seen_natures
    # HTML sheet: labels only, no raw code cells and no code columns.
    cells = re.findall(r"<td>([^<]*)</td>", rd_html)
    for code in NATURES + ASSESSABLE:
        assert code not in cells or nature_lbl.get(code) == code or test_lbl.get(code) == code, (lang, code)
    assert t("pack.col_nature_code") not in rd_html
    assert nature_lbl["organisational"] in cells and test_lbl["no"] in cells
    # 04 matrix: codes kept, translated display columns added (JSON + CSV); HTML shows the labels.
    assert mcsv[0][-3:] == ["nature_label", "assessable_label", "status_label"]
    for row in mj["rows"]:
        assert row["nature"] in NATURES and row["nature_label"] == nature_lbl[row["nature"]]
        assert row["assessable"] in ASSESSABLE and row["assessable_label"] == test_lbl[row["assessable"]]
        assert row["status_label"] and row["status_label"] != row["status"] or lang == "en"
    m_cells = re.findall(r"<td>([^<]*)</td>", m_html)
    assert nature_lbl["technical"] in m_cells
    if lang != "en":
        assert "organisational" not in m_cells and "partial" not in m_cells


def test_pack_unknown_code_is_shown_as_is():
    t = AP._translator("de")
    assert AP._code_label(t, "gap.nature_", "brand-new-kind") == "brand-new-kind"
    assert AP._code_label(t, "gap.nature_", None) == ""
    assert AP._code_label(t, "gap.nature_", "legal-process") == load_catalog("de")["gap.nature_legal_process"]


# ------------------------------------------------------------------ R8 report finding meta
def _report_model(workstream="identity", status="potential"):
    return {
        "schema": "axoltek.report-model/1", "generated_at": "2026-11-01T12:00:00Z", "demo_mode": False,
        "company_name": "Synthetic Client", "engagement_id": "ENG-SYNTH-T", "authorized_by": "Synthetic Lead",
        "findings_summary": {"critical": 0, "high": 1, "medium": 0, "low": 0, "total": 1},
        "findings": [{"id": "F-T-01", "title": "Synthetic finding", "severity_normalized": "High",
                      "cvss_score": 7.5, "workstream": workstream, "status": status, "assets": "192.0.2.10",
                      "description": "Synthetic description.", "remediation": "Synthetic remediation."}],
        "maturity_scorecard": {}, "evidence_integrity": {"total_evidence_entries": 0, "chain_head_hash": ""},
    }


def _meta_html(html):
    i = html.index("F-T-01")
    return html[i: i + 4000]


@pytest.mark.parametrize("lang", ALL_LANGS)
def test_report_finding_meta_translates_workstream_and_status(lang):
    cat = load_catalog(lang)
    ws, st = cat["fnd.ws_identity"], cat["fnd.st_potential"]
    model = _report_model()
    html = render_html_report(model, lang=lang, body_in_lang=False)
    meta = _meta_html(html)
    assert f"{cat['fnd.workstream']}:</strong> {ws}</span>" in meta.replace("&#39;", "'")
    assert f"{cat['fnd.status']}:</strong> {st}</span>" in meta.replace("&#39;", "'")
    md = render_markdown_report(model, lang=lang)
    assert f"**{cat['fnd.workstream']}:** {ws}" in md and f"**{cat['fnd.status']}:** {st}" in md
    assert "`identity`" not in md and "`potential`" not in md
    rem = render_remediation_report(model, lang=lang)
    assert f"{cat['rem.area']}: {ws}".replace("'", "&#39;") in rem


def test_report_code_label_normalises_and_falls_back():
    t = translator("es")
    assert code_label(t, "fnd.ws_", "Network") == load_catalog("es")["fnd.ws_network"]
    assert code_label(t, "fnd.ws_", "ai-security") == load_catalog("es")["fnd.ws_ai_security"]
    assert code_label(t, "fnd.ws_", "made-up-area") == "made-up-area"
    assert code_label(t, "fnd.st_", "") == "" and code_label(t, "fnd.st_", None) == ""
    html = render_html_report(_report_model("made-up-area", "odd_state"), lang="fr", body_in_lang=False)
    meta = _meta_html(html)
    assert "made-up-area" in meta and "odd_state" in meta and "fnd.ws_" not in meta and "fnd.st_" not in meta


# ------------------------------------------------------------------ plural: environment profile signal
def test_environment_signal_pinned_is_count_aware():
    one = classify([], pinned_count=1)["linux"]
    many = classify([], pinned_count=3)["linux"]
    assert "env.linux.signal_pinned_one" in one["signalKeys"]
    assert "1 server identity already approved" in one["signals"]
    assert "env.linux.signal_pinned_other" in many["signalKeys"]
    assert "3 server identities already approved" in many["signals"]
    assert not any("signal_pinned" in k for k in classify([], pinned_count=0)["linux"]["signalKeys"])


# ------------------------------------------------------------------ GUI (pins reply, environment, stepper)
import gui_server as gs  # noqa: E402


def _page():
    tree = ast.parse(Path(gs.__file__).read_text(encoding="utf-8"))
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


@pytest.mark.parametrize("approved,refused,key", [
    (1, 0, "gui.api.pins_saved_one"), (2, 0, "gui.api.pins_saved_other"),
    (1, 2, "gui.api.pins_saved_partial_one"), (0, 1, "gui.api.pins_saved_partial_other")])
def test_pins_reply_is_count_aware(monkeypatch, tmp_path, approved, refused, key):
    from axoltek.patch import ssh_hostkeys
    monkeypatch.setattr(gs, "g1_eng", lambda h, d: tmp_path)
    monkeypatch.setattr(gs, "g1_busy_key", lambda: None)
    monkeypatch.setattr(gs, "g1_scan_cache_get", lambda eng, tok: {"hosts": []})
    monkeypatch.setattr(gs, "g1_claim_slot", lambda label: (None, None))
    monkeypatch.setattr(gs, "g1_release_slot", lambda label: None)
    monkeypatch.setattr(gs, "append_log", lambda msg: None)
    monkeypatch.setattr(ssh_hostkeys, "save_pins", lambda *a, **k: {
        "approved": [{"host": f"192.0.2.{i}"} for i in range(approved)],
        "refused": [{"host": f"198.51.100.{i}"} for i in range(refused)]})
    monkeypatch.setattr(ssh_hostkeys, "pinned_count", lambda eng: approved)
    h = MagicMock()
    gs.g1_post_pin(h, {"scanToken": "t", "approvals": [{"host": "192.0.2.1", "keyType": "ssh-ed25519",
                                                       "sha256": "SHA256:x"}]})
    body = h.send_json.call_args[0][0]
    assert body["message_key"] == key and body["message_count"] == approved
    assert body["message_params"] == {"approved": str(approved), "refused": str(refused)}
    assert "(ies)" not in body["message"] and str(approved) in body["message"]


def test_gui_env_summary_and_cwtext_use_catalog_and_plural_rules():
    assert 'tf("js.env_detected"' in _js_function("envSummaryText")
    assert '"js.env_kind_"' in _js_function("envKindLabel")
    assert "envSummaryText(p)" in _js_function("renderEnvPanels")
    assert "{env: (p.environment" not in PAGE                 # the raw code is never inserted any more
    assert "envSummaryText(window.__ENV_PROFILE__)" in _js_function("i18nApply")   # follows a language switch
    cw = _js_function("cwText")
    assert "d.message_count" in cw and "Intl.PluralRules" in cw
    for kind in ("home", "domain", "cloud", "hybrid"):
        assert f"js.env_kind_{kind}" in CATALOG


@pytest.mark.skipif(not shutil.which("node"), reason="node not available")
def test_gui_env_label_and_plural_repick_under_node():
    fr, ja = load_catalog("fr"), load_catalog("ja")
    js = "\n".join([
        "var window = {__I18N__: {en: %s, locales: {fr: %s, ja: %s}}};" % (
            json.dumps({k: CATALOG[k] for k in CATALOG if k.startswith(("js.env_", "gui.api.pins_saved"))}),
            json.dumps({k: fr[k] for k in fr if k.startswith(("js.env_", "gui.api.pins_saved"))}),
            json.dumps({k: ja[k] for k in ja if k.startswith(("js.env_", "gui.api.pins_saved"))})),
        "var LANG = 'fr'; var document = {getElementById: function(){ return {value: LANG}; }};",
        "var localStorage = {getItem: function(){ return null; }};",
        "function tutLang() { return LANG; }",
        _js_function("t"), _js_function("tf"), _js_function("envKindLabel"), _js_function("envSummaryText"),
        _js_function("cwText"),
        "var out = {};",
        "out.frHome = envSummaryText({environment: 'home'});",
        "out.frHybrid = envSummaryText({environment: 'hybrid'});",
        "out.frOdd = envSummaryText({environment: 'brand-new'});",
        # French: 0 takes the singular, so the server's English-rule _other key is re-picked as _one.
        "out.frZero = cwText({message_key: 'gui.api.pins_saved_partial_other', message_count: 0,"
        " message_params: {approved: '0', refused: '2'}, message: 'en'});",
        "out.frTwo = cwText({message_key: 'gui.api.pins_saved_other', message_count: 2,"
        " message_params: {approved: '2', refused: '0'}, message: 'en'});",
        "LANG = 'ja'; out.jaDomain = envSummaryText({environment: 'domain'});",
        "console.log(JSON.stringify(out));",
    ])
    res = subprocess.run(["node", "-e", js], capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert res.returncode == 0, res.stderr
    out = json.loads(res.stdout)
    assert out["frHome"] == fr["js.env_detected"].replace("{env}", fr["js.env_kind_home"])
    assert out["frHybrid"] == fr["js.env_detected"].replace("{env}", fr["js.env_kind_hybrid"])
    assert out["frOdd"] == fr["js.env_detected"].replace("{env}", "brand-new")
    assert out["frZero"] == fr["gui.api.pins_saved_partial_one"].replace("{approved}", "0").replace("{refused}", "2")
    assert out["frTwo"] == fr["gui.api.pins_saved_other"].replace("{approved}", "2")
    assert out["jaDomain"] == ja["js.env_detected"].replace("{env}", ja["js.env_kind_domain"])
    assert "home" not in out["frHome"]


def test_stepper_label_matches_step_heading_in_every_language():
    assert 'data-i18n="wiz.cw_s4_short">Administrator checks<' in PAGE
    assert 'data-i18n="wiz.cw_s4_title">Step 4 of 5: Administrator checks (optional)<' in PAGE
    for lang in ALL_LANGS:
        cat = load_catalog(lang)
        assert cat["wiz.cw_s4_short"] in cat["wiz.cw_s4_title"], lang


# R8 follow-up: every workstream code a finding producer writes has a fnd.ws_* label, so no translated report
# falls back to the raw English code (the hardening rules' "endpoint" was missing).
_WS_PATTERNS = (
    re.compile(r"""["']?workstream["']?\s*[:=]\s*["']([A-Za-z][A-Za-z0-9 _-]*)["']""", re.I),  # dict / hashtable
    re.compile(r"""\bWORKSTREAM\s*=\s*["']([A-Za-z][A-Za-z0-9 _-]*)["']"""),                  # module constant
    re.compile(r"""["']ws["']\s*:\s*["']([A-Za-z][A-Za-z0-9 _-]*)["']"""),                    # exposure rule table
    re.compile(r"""^\s*["']?workstream:[ \t]*([A-Za-z][A-Za-z0-9_-]*(?: [A-Za-z][A-Za-z0-9_-]*)*)""", re.M),  # md front matter
)


def _producer_files():
    tools = _HERE.parents[1]
    ax = tools / "axoltek"
    files = []
    for sub in ("patch", "intel", "rf", "cloud", "distributed"):
        files += sorted((ax / sub).rglob("*.py"))
    files.append(ax / "agent" / "defense.py")
    files += [p for p in sorted(tools.glob("*.ps1")) if "workstream" in p.read_text(encoding="utf-8-sig", errors="replace")]
    return [f for f in files if f.is_file() and "tests" not in f.parts]


def test_every_emitted_workstream_code_has_a_label():
    found = {}
    for f in _producer_files():
        text = f.read_text(encoding="utf-8-sig", errors="replace")
        for pat in _WS_PATTERNS:
            for m in pat.finditer(text):
                code = m.group(1).strip()
                found.setdefault(code, f.name)
    assert {"endpoint", "network", "cloud", "patch", "host", "ai-security"} <= set(found), sorted(found)
    missing = {}
    for code, where in sorted(found.items()):
        key = "fnd.ws_" + re.sub(r"[^a-z0-9]+", "_", code.lower()).strip("_")
        if key not in CATALOG:
            missing[code] = where
    assert not missing, f"workstream codes with no fnd.ws_* catalog key: {missing}"
    t = translator("de")
    assert code_label(t, "fnd.ws_", "endpoint") == "Computer und Server (Härtung)"
