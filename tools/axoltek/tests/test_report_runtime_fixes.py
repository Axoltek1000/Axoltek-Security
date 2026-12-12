# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Regression tests for the runtime bug fixes:

1. Report CSP script hash must equal the hash of the EXACT rendered <script> bytes, so the
   browser does not block the inline control block (dead dark/light + print buttons).
2. Non-English report body translation must discard degenerate model output (repetition
   loops, assistant chatter, wrong script) and fall back to English, never embed garbage.
3. Report body translation is off by default (decision R6); the experimental opt-in
   AXOLTEK_LLM_BODY_TRANSLATE=1 allows es locally, other languages also need AXOLTEK_CLOUD_TRANSLATE.
"""

import base64
import hashlib
import json
import re
from pathlib import Path

from axoltek.report.renderer import (
    render_html_report,
    render_remediation_report,
    _pin_script_hash,
    _body_translation_allowed,
    _SCRIPT_HASH_PLACEHOLDER,
)
from axoltek.report.report_translate import _is_degenerate, translate_model


MODEL = {
    "schema": "axoltek.report-model/1",
    "generated_at": "2026-11-01T12:00:00Z",
    "demo_mode": False,
    "company_name": "Test Client Corp",
    "engagement_id": "ENG-2026-TEST",
    "authorized_by": "Auditor Lead",
    "findings_summary": {"critical": 1, "high": 0, "medium": 0, "low": 0, "total": 1},
    "findings": [
        {
            "id": "F-0001",
            "title": "Unauthenticated SMB Relay",
            "severity_normalized": "Critical",
            "cvss_score": 9.8,
            "workstream": "Network",
            "status": "confirmed",
            "assets": "10.0.0.1",
            "description": "Critical unauthenticated SMB relay possible.",
            "business_impact": "Permanent, growing exposure — the risk only increases with time.",
            "remediation": "Enable SMB signing via GPO.",
        }
    ],
    "maturity_scorecard": {
        "Perimeter & Exposure": {"status": "assessed", "score": 3.5, "essential_eight_level": 2, "findings_count": 0}
    },
    "evidence_integrity": {"total_evidence_entries": 5, "chain_head_hash": "a1b2c3d4e5f6"},
}


def _csp_hash(html: str):
    m = re.search(r"script-src 'sha256-([A-Za-z0-9+/=]+)'", html)
    return m.group(1) if m else None


def _rendered_script_hash(html: str):
    m = re.search(r"<script>(.*?)</script>", html, re.DOTALL)
    if not m:
        return None
    return base64.b64encode(hashlib.sha256(m.group(1).encode("utf-8")).digest()).decode("ascii")


# --- 1. CSP hash matches served bytes (the fix for dead report buttons) -----------------

def test_posture_csp_hash_matches_rendered_script():
    html = render_html_report(MODEL)
    assert _SCRIPT_HASH_PLACEHOLDER not in html, "placeholder must be resolved"
    assert "<script>" in html
    assert _csp_hash(html) is not None
    assert _csp_hash(html) == _rendered_script_hash(html), "CSP hash must match the inline script"


def test_remediation_csp_hash_matches_rendered_script():
    html = render_remediation_report(MODEL)
    assert _SCRIPT_HASH_PLACEHOLDER not in html
    assert "<script>" in html, "remediation report now has a theme/print control block"
    assert "theme-toggle" in html and "print-btn" in html
    assert _csp_hash(html) == _rendered_script_hash(html)
    assert "script-src 'none'" not in html


def test_repin_is_idempotent_and_self_correcting():
    html = render_html_report(MODEL)
    # Masking (which never touches the script) is modelled by a re-pin: must be a no-op.
    assert _pin_script_hash(html) == html
    # If a later transform DID change the script, re-pin must fix the CSP, not leave it stale.
    tampered = html.replace("</script>", "/*x*/\n</script>", 1)
    fixed = _pin_script_hash(tampered)
    assert _csp_hash(fixed) == _rendered_script_hash(fixed)


# --- 2. Degenerate-output guard ---------------------------------------------------------

def test_is_degenerate_rejects_repetition_loop_and_filler():
    poison = "持続的な、" + ("さらなる" * 2988) + "I'm a large language model .scalablytyped"
    assert _is_degenerate("Permanent, growing exposure.", poison, "ja")


def test_is_degenerate_rejects_low_diversity_and_chatter():
    assert _is_degenerate("x", "ab" * 500, "es")                       # repetition
    assert _is_degenerate("hola", "Sure, here is the translation: hola", "es")  # chatter


def test_is_degenerate_rejects_wrong_script_for_cjk():
    # Model failed to translate and echoed English for a Japanese target.
    assert _is_degenerate("Enable SMB signing.", "Enable SMB signing via GPO.", "ja")


def test_is_degenerate_accepts_good_translations():
    assert not _is_degenerate("Enable SMB signing via GPO.",
                              "Habilite la firma SMB mediante GPO.", "es")
    assert not _is_degenerate("Permanent, growing exposure.",
                              "恒久的で増大するエクスポージャーです。", "ja")


# --- 3. Language policy + end-to-end discard --------------------------------------------

def test_body_translation_policy(monkeypatch):
    # Owner decision R6: the body stays English in every language unless explicitly opted in.
    monkeypatch.delenv("AXOLTEK_LLM_BODY_TRANSLATE", raising=False)
    monkeypatch.delenv("AXOLTEK_CLOUD_TRANSLATE", raising=False)
    assert _body_translation_allowed("en")
    for lang in ("es", "fr", "de", "it", "pt", "ja", "ko", "zh-Hans", "zh-Hant"):
        assert not _body_translation_allowed(lang), lang
    # The cloud gate alone no longer turns body translation on.
    monkeypatch.setenv("AXOLTEK_CLOUD_TRANSLATE", "1")
    assert not _body_translation_allowed("es")
    assert not _body_translation_allowed("ja")
    # Experimental opt-in: the local model handles es; other languages still need the cloud gate.
    monkeypatch.setenv("AXOLTEK_LLM_BODY_TRANSLATE", "1")
    monkeypatch.delenv("AXOLTEK_CLOUD_TRANSLATE", raising=False)
    assert _body_translation_allowed("es")
    assert not _body_translation_allowed("ja")
    assert not _body_translation_allowed("fr")
    monkeypatch.setenv("AXOLTEK_CLOUD_TRANSLATE", "1")
    assert _body_translation_allowed("ja")


def _r6_engagement(tmp_path: Path) -> Path:
    eng = tmp_path / "eng"
    (eng / "findings").mkdir(parents=True)
    (eng / "assets").mkdir()
    (eng / "scope.json").write_text(json.dumps({"engagementId": "ENG-R6", "companyName": "SIMULATED Example Ltd",
                                                "inScopeCidrs": ["10.60.0.0/24"]}), encoding="utf-8")
    (eng / "findings" / "F-0001.md").write_text(
        "id: F-0001\ntitle: SMB signing not required\nseverity: High\nworkstream: network\n"
        "remediation: Require SMB signing.\n", encoding="utf-8")
    return eng


def _forbid_llm(monkeypatch):
    """Fail the test if anything tries to reach a language model (translation or HTTP)."""
    import urllib.request
    import axoltek.report.report_translate as rt
    calls = []

    def _no_translate(*a, **k):
        calls.append("translate_model")
        raise AssertionError("translate_model must not be called by default")

    def _no_query(*a, **k):
        calls.append("ollama")
        raise AssertionError("no LLM query by default")

    def _no_http(*a, **k):
        calls.append("http")
        raise AssertionError("no network call by default")

    monkeypatch.setattr(rt, "translate_model", _no_translate)
    monkeypatch.setattr(rt, "_ollama_batch_query", _no_query)
    monkeypatch.setattr(urllib.request, "urlopen", _no_http)
    return calls


def test_default_render_makes_no_llm_call_and_states_english_body(tmp_path: Path, monkeypatch):
    from axoltek.i18n import load_catalog
    from axoltek.report.renderer import build_report_v2, build_report_variants
    for name in ("AXOLTEK_LLM_BODY_TRANSLATE", "AXOLTEK_CLOUD_TRANSLATE", "AXOLTEK_REMEDIATION_LLM"):
        monkeypatch.delenv(name, raising=False)
    calls = _forbid_llm(monkeypatch)
    eng = _r6_engagement(tmp_path)
    html_p, md_p, rem_p = build_report_v2(eng, lang="es")
    variant_paths = build_report_variants(eng, ["board", "itadmin"], lang="es")
    assert calls == []
    assert not (eng / "report" / "translations-es.json").exists()

    from markupsafe import escape
    note = load_catalog("es")["report.body_english_note"]
    mt_label = load_catalog("es")["legal.rpt_mt_label"]
    docs = {p.name: p.read_text(encoding="utf-8") for p in [html_p, md_p, rem_p, *variant_paths]}
    for name, text in docs.items():
        assert note in text or str(escape(note)) in text, name          # plain English-body statement
        assert mt_label not in text and str(escape(mt_label)) not in text, name
    # UAT R7: the posture report and the audience variants carry the same (English) finding text.
    for name in ("posture-report.html", "posture-report.md", "variant-board.html", "variant-itadmin.html"):
        assert "SMB signing not required" in docs[name], name
    # W5 review: one notice only; nothing claims machine translation of English finding text.
    for name, text in docs.items():
        assert load_catalog("es")["report.translation_notice"] not in text, name
        assert load_catalog("es")["legal.rpt_mt_maybe"] not in text, name


def test_llm_body_translation_is_an_explicit_opt_in(tmp_path: Path, monkeypatch):
    import axoltek.report.report_translate as rt
    from axoltek.i18n import load_catalog
    from axoltek.report.renderer import build_report_v2
    monkeypatch.delenv("AXOLTEK_CLOUD_TRANSLATE", raising=False)
    monkeypatch.delenv("AXOLTEK_REMEDIATION_LLM", raising=False)
    monkeypatch.setenv("AXOLTEK_LLM_BODY_TRANSLATE", "1")
    seen = []

    def fake_translate(model, lang, **kw):
        seen.append(lang)
        for f in model.get("findings") or []:
            if f.get("title") == "SMB signing not required":
                f["title"] = "La firma SMB no es obligatoria"
        return True

    monkeypatch.setattr(rt, "translate_model", fake_translate)
    eng = _r6_engagement(tmp_path)
    html_p, md_p, rem_p = build_report_v2(eng, lang="es")
    assert seen == ["es"]
    es = load_catalog("es")
    html = html_p.read_text(encoding="utf-8")
    md = md_p.read_text(encoding="utf-8")
    assert "La firma SMB no es obligatoria" in html
    assert es["legal.rpt_mt_label"] in html and es["legal.rpt_mt_label"] in md
    assert es["report.body_english_note"] not in html and es["report.body_english_note"] not in md
    # report-model.json (the variants' source) keeps the English text.
    assert "SMB signing not required" in (eng / "report" / "report-model.json").read_text(encoding="utf-8")

    # A language the local model is not trusted with still needs the cloud gate.
    seen.clear()
    build_report_v2(eng, lang="ja")
    assert seen == []


def test_translate_model_discards_degenerate_output(tmp_path: Path):
    model = {
        "findings": [{
            "id": "F-0003",
            "title": "Legacy exposure",
            "description": "Permanent, growing exposure — the risk only increases with time.",
            "business_impact": "Cannot be remediated by patching; needs replacement or isolation.",
            "remediation": "", "severity_rationale": "", "attack_path": "",
        }]
    }

    def bad_query(texts, lang_name):
        return ["さらなる" * 2000 for _ in texts]

    applied = translate_model(model, "ja", engagement_dir=tmp_path, query=bad_query)
    assert applied is False, "degenerate output must not be applied"
    # English text is preserved, no garbage embedded.
    assert "さらなる" not in model["findings"][0]["description"]
    assert model["findings"][0]["description"].startswith("Permanent, growing exposure")
    cache = tmp_path / "report" / "translations-ja.json"
    if cache.exists():
        assert "さらなる" * 20 not in cache.read_text(encoding="utf-8")


def test_poisoned_cache_self_heals(tmp_path: Path):
    # A pre-existing poisoned cache entry must be dropped on load (source-less checks fire).
    report_dir = tmp_path / "report"
    report_dir.mkdir(parents=True)
    src = "Permanent, growing exposure — the risk only increases with time."
    key = hashlib.sha1(src.encode("utf-8", "replace")).hexdigest()[:16]
    (report_dir / "translations-ja.json").write_text(
        json.dumps({key: "さらなる" * 2988}, ensure_ascii=False), encoding="utf-8"
    )
    model = {"findings": [{"id": "F", "title": "t", "description": src,
                           "business_impact": "", "remediation": "",
                           "severity_rationale": "", "attack_path": ""}]}

    # No live model: query returns nothing, so with the poison dropped the body stays English.
    applied = translate_model(model, "ja", engagement_dir=tmp_path, query=lambda t, ln: [])
    assert "さらなる" not in model["findings"][0]["description"]
    assert applied is False


# --- 4. Meaning guards (UAT: reversed "missing update", cut sentences, stray '[') ----------------

def test_meaning_guards_reject_reversed_negation_lost_ids_and_truncation():
    from axoltek.report.report_translate import _acceptable, _clean
    src = "Missing update KB5990101"
    assert not _acceptable(src, "Esta actualizado con el parche KB5990101", "es")      # negation lost
    assert not _acceptable(src, "Falta la actualización", "es")                         # KB id lost
    assert _acceptable(src, "Falta la actualización KB5990101", "es")
    two = "The host is missing a patch. Install it within 14 days."
    assert not _acceptable(two, "Al host le falta un parche.", "es")                     # second sentence lost
    assert _acceptable(two, "Al host le falta un parche. Instálelo en un plazo de 14 días.", "es")
    assert _clean("Missing update", "[Falta la actualización") == "Falta la actualización"


def test_cached_translation_that_fails_the_guards_is_not_used(tmp_path: Path):
    report_dir = tmp_path / "report"
    report_dir.mkdir(parents=True)
    src = "Missing update KB5990101"
    key = hashlib.sha1(src.encode("utf-8", "replace")).hexdigest()[:16]
    (report_dir / "translations-es.json").write_text(
        json.dumps({key: "Esta actualizado con el parche KB5990101"}, ensure_ascii=False), encoding="utf-8")
    model = {"findings": [{"id": "F", "title": src, "description": "", "business_impact": "", "remediation": "",
                           "severity_rationale": "", "attack_path": ""}]}
    applied = translate_model(model, "es", engagement_dir=tmp_path, query=lambda t, ln: [])
    assert model["findings"][0]["title"] == src and applied is False


# =====================================================================================
# W5 review: the AI narrative (Invoke-AiSynthesis.ps1) follows the same R6 gate as the body
# =====================================================================================
import os as _os
import shutil as _shutil
import subprocess as _subprocess

import pytest as _pytest

_AI_PS1 = Path(__file__).resolve().parents[2] / "Invoke-AiSynthesis.ps1"
_PS = _shutil.which("pwsh") or _shutil.which("powershell")


def _narrative_policy_block():
    text = _AI_PS1.read_text(encoding="utf-8")
    start = text.index("function Test-AxoltekEnvOn")
    end = text.index("$langName = $langNames")
    return text[start:end]


def test_ai_narrative_language_gate_is_written_like_the_body_gate():
    block = _narrative_policy_block()
    assert "AXOLTEK_LLM_BODY_TRANSLATE" in block and "AXOLTEK_CLOUD_TRANSLATE" in block
    # The old rule (Spanish always, any language with CLOUD_TRANSLATE alone) is gone.
    assert "-notin @('en','es')" not in _AI_PS1.read_text(encoding="utf-8")


@_pytest.mark.skipif(not _PS, reason="PowerShell not available")
@_pytest.mark.parametrize("body,cloud", [("", ""), ("", "1"), ("1", ""), ("1", "1")])
def test_ai_narrative_language_matches_body_translation_policy(body, cloud, monkeypatch):
    langs = ["en", "es", "ja", "fr", "zh-Hans"]
    script = ("$ErrorActionPreference = 'Stop'\n" + _narrative_policy_block()
              .replace("if ($Lang -ne 'en') {", "foreach ($L in @('" + "','".join(langs) + "')) { $Lang = $L\nif ($Lang -ne 'en') {", 1)
              + "\nWrite-Output \"$L=$Lang\" }\n")
    env = {k: v for k, v in _os.environ.items() if k not in ("AXOLTEK_LLM_BODY_TRANSLATE", "AXOLTEK_CLOUD_TRANSLATE")}
    if body:
        env["AXOLTEK_LLM_BODY_TRANSLATE"] = body
    if cloud:
        env["AXOLTEK_CLOUD_TRANSLATE"] = cloud
    out = _subprocess.run([_PS, "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True,
                          text=True, env=env, timeout=120)
    assert out.returncode == 0, out.stderr
    got = dict(line.strip().split("=", 1) for line in out.stdout.splitlines() if "=" in line)
    for name, val in (("AXOLTEK_LLM_BODY_TRANSLATE", body), ("AXOLTEK_CLOUD_TRANSLATE", cloud)):
        if val:
            monkeypatch.setenv(name, val)
        else:
            monkeypatch.delenv(name, raising=False)
    for lang in langs:
        expected = lang if _body_translation_allowed(lang) else "en"
        assert got[lang] == expected, (lang, body, cloud, got)


# =====================================================================================
# W5 review: one consistent language notice per report (no "machine-translated" claim for English text)
# =====================================================================================
def test_english_body_reports_show_one_notice_and_no_machine_translation_claim(tmp_path):
    from markupsafe import escape
    from axoltek.i18n import load_catalog
    from axoltek.report.model import build_report_model
    from axoltek.report.renderer import render_markdown_report, render_variant
    m = build_report_model(_r6_engagement(tmp_path))
    fr = load_catalog("fr")
    note, tn, maybe = fr["report.body_english_note"], fr["report.translation_notice"], fr["legal.rpt_mt_maybe"]
    docs = {
        "posture.html": render_html_report(m, lang="fr", body_in_lang=False),
        "posture.md": render_markdown_report(m, lang="fr", body_in_lang=False),
        "remediation.html": render_remediation_report(m, lang="fr", body_in_lang=False),
        "board.html": render_variant(m, "board", lang="fr"),
        "itadmin.md": render_variant(m, "itadmin", lang="fr", fmt="md"),
    }
    for name, text in docs.items():
        for bad in (tn, maybe):
            assert bad not in text and str(escape(bad)) not in text, name
        assert note in text or str(escape(note)) in text, name
    assert "English version prevails" in load_catalog("en")["report.body_english_note"]
    # With machine-translated finding text the "machine-translated" notice is still shown.
    translated = render_html_report(m, lang="fr", body_in_lang=True)
    assert str(escape(tn)) in translated and str(escape(note)) not in translated
