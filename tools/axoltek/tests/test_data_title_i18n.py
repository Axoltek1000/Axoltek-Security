# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Per-locale display text for control catalogues and hardening rules (P4 sidecars).

  data/controls/i18n/<lang>/<catalogue-file-stem>.json   {control_id: {title, assess_note?}}
  data/hardening/i18n/<lang>/<windows|linux>.json        {rule_id: {title, what, why, fix, verify}}

Checks English fallback (no sidecar, no entry, English, unknown locale, untranslatable catalogue), that
control and rule IDs stay English, that the validators reject sidecar IDs that are not in the catalogue
or rule file, and that the report, gap view and auditor pack show the localised titles. The shipped
sidecars must validate. Synthetic sidecars are written only to pytest temporary copies of data/.
"""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
_TOOLS = _HERE.parents[1]
if str(_TOOLS) not in sys.path:
    sys.path.insert(0, str(_TOOLS))

from axoltek.governance import crosswalk as X  # noqa: E402
from axoltek.governance import gap_view as GV  # noqa: E402
from axoltek.patch import hardening_rules as H  # noqa: E402

REPO = _TOOLS.parent
CONTROLS = REPO / "data" / "controls"
HARDENING = REPO / "data" / "hardening"
ISO = "ISO-27001-2022"


@pytest.fixture(autouse=True)
def _fresh_caches():
    X.clear_i18n_cache()
    H.clear_i18n_cache()
    yield
    X.clear_i18n_cache()
    H.clear_i18n_cache()


@pytest.fixture()
def controls_dir(tmp_path):
    d = tmp_path / "controls"
    d.mkdir()
    for f in CONTROLS.glob("*.json"):
        shutil.copy2(f, d / f.name)
    return d


@pytest.fixture()
def rules_dir(tmp_path):
    d = tmp_path / "hardening"
    d.mkdir()
    for name in H.RULE_FILES:
        shutil.copy2(HARDENING / name, d / name)
    return d


def _write(path: Path, doc) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    return path


def _iso(controls_dir):
    cats = X.load_catalogues(controls_dir)
    cat = cats[ISO]
    cid = next(c for c, e in cat["controls"].items() if e.get("assess_note") and not e.get("deprecated"))
    return cats, cat, cid


# ------------------------------------------------------------------------------- control titles
def test_localized_title_uses_sidecar_with_english_fallback(controls_dir):
    cats, cat, cid = _iso(controls_dir)
    other = next(c for c in cat["controls"] if c != cid)
    en = cat["controls"][cid]["title"]
    _write(controls_dir / "i18n/fr/iso-27001-2022.json",
           {"_comment": "test", cid: {"title": "Titre en français", "assess_note": "Note en français"}})
    kw = {"controls_dir": controls_dir}
    assert X.localized_title(ISO, cid, "fr", **kw) == "Titre en français"
    tx = X.localized_control_text(ISO, cid, "fr", **kw)
    assert tx == {"id": cid, "title": "Titre en français", "assess_note": "Note en français", "lang": "fr"}
    assert X.localized_title(ISO, other, "fr", **kw) == cat["controls"][other]["title"]   # no entry
    assert X.localized_title(ISO, cid, "de", **kw) == en                                  # no sidecar
    assert X.localized_title(ISO, cid, "en", **kw) == en
    assert X.localized_title(ISO, cid, None, **kw) == en
    assert X.localized_title(ISO, cid, "xx", **kw) == en                                  # unknown locale
    assert X.localized_title(ISO, cid, "../fr", **kw) == en
    assert X.localized_title(ISO, "NO-SUCH-ID", "fr", **kw) is None
    assert X.localized_title("NO-SUCH-FW", cid, "fr", **kw) is None


def test_alias_resolves_to_canonical_id_and_its_translation(controls_dir):
    cats = X.load_catalogues(controls_dir)
    fw, cat, alias, canon = next((fw, c, a, cid) for fw, c in cats.items() if X.catalogue_translatable(c)
                                 for a, cid in (c.get("aliases") or {}).items())
    _write(controls_dir / "i18n/es" / Path(cat["file"]).with_suffix(".json").name, {canon: {"title": "Título"}})
    tx = X.localized_control_text(fw, alias, "es", controls_dir=controls_dir)
    assert tx["id"] == canon and tx["title"] == "Título" and tx["lang"] == "es"


def test_broken_sidecar_falls_back_to_english(controls_dir):
    _, cat, cid = _iso(controls_dir)
    p = controls_dir / "i18n/it/iso-27001-2022.json"
    p.parent.mkdir(parents=True)
    p.write_text("{not json", encoding="utf-8")
    assert X.localized_title(ISO, cid, "it", controls_dir=controls_dir) == cat["controls"][cid]["title"]
    X.clear_i18n_cache()
    _write(p, {cid: {"title": "linea uno\nlinea due"}})            # malformed text is ignored at runtime
    assert X.localized_title(ISO, cid, "it", controls_dir=controls_dir) == cat["controls"][cid]["title"]
    assert any("one line" in s for s in X.validate_control_sidecars(controls_dir))


def test_untranslatable_catalogue_keeps_official_names(controls_dir):
    # Synthetic fixture with official-short-name-unmodified policy: guard must refuse sidecars.
    _write(controls_dir / "official-only-fixture.json", {
        "schema": "axoltek.control-catalog/1",
        "framework": "OFFICIAL-FIXTURE",
        "title": "Official Names Fixture",
        "title_policy": "official-short-name-unmodified",
        "controls": [{"id": "OFF-1", "title": "Official Name One"}],
    })
    X.clear_i18n_cache()
    cats = X.load_catalogues(controls_dir)
    fw, cat = next((fw, c) for fw, c in cats.items() if c["file"] == "official-only-fixture.json")
    assert not X.catalogue_translatable(cat)
    cid = next(iter(cat["controls"]))
    _write(controls_dir / "i18n/fr/official-only-fixture.json", {cid: {"title": "Traduction interdite"}})
    assert X.localized_title(fw, cid, "fr", controls_dir=controls_dir) == cat["controls"][cid]["title"]
    probs = X.validate_control_sidecars(controls_dir)
    assert any("official-only-fixture.json" in s and "may not be translated" in s for s in probs), probs


def test_validator_rejects_ids_not_in_the_catalogue(controls_dir):
    cats, cat, cid = _iso(controls_dir)
    alias = next(iter(cat.get("aliases") or {}), None)
    doc = {cid: {"title": "OK"}, "A.99.99": {"title": "Not a control"}}
    if alias:
        doc[alias] = {"title": "Alias, not canonical"}
    _write(controls_dir / "i18n/ja/iso-27001-2022.json", doc)
    probs = X.validate_control_sidecars(controls_dir)
    assert any("A.99.99: not a control id of iso-27001-2022.json" in s for s in probs), probs
    if alias:
        assert any(f"{alias}: not a control id" in s and "alias" in s for s in probs), probs
    assert not any(f"{cid}:" in s for s in probs), probs
    # validate_catalogues (what the catalogue test suite runs) includes the sidecar checks.
    assert any("A.99.99" in s for s in X.validate_catalogues(controls_dir))


@pytest.mark.parametrize("rel, doc, expect", [
    ("i18n/xx/iso-27001-2022.json", {}, "unknown locale"),
    ("i18n/fr/no-such-catalogue.json", {}, "no catalogue file"),
    ("i18n/fr/iso-27001-2022.json", [], "top level must be an object"),
    ("i18n/fr/iso-27001-2022.json", {"@ID": {"summary": "x"}}, "not a translatable field"),
    ("i18n/fr/iso-27001-2022.json", {"@ID": {"title": ""}}, "one line"),
    ("i18n/fr/iso-27001-2022.json", {"@ID": {"title": "x" * 141}}, "one line"),
    ("i18n/fr/iso-27001-2022.json", {"@ID": "just a string"}, "must be an object"),
])
def test_validator_rejects_malformed_sidecars(controls_dir, rel, doc, expect):
    _, _, cid = _iso(controls_dir)
    if isinstance(doc, dict):
        doc = {(cid if k == "@ID" else k): v for k, v in doc.items()}
    _write(controls_dir / rel, doc)
    probs = X.validate_control_sidecars(controls_dir)
    assert any(expect in s for s in probs), probs


def test_validator_rejects_assess_note_the_english_control_lacks(controls_dir):
    _, _, cid = _iso(controls_dir)
    cat_file = controls_dir / "iso-27001-2022.json"
    doc = json.loads(cat_file.read_text(encoding="utf-8-sig"))
    for c in doc["controls"]:
        if c["id"] == cid:
            c.pop("assess_note")
    cat_file.write_text(json.dumps(doc), encoding="utf-8")
    _write(controls_dir / "i18n/pt/iso-27001-2022.json", {cid: {"title": "T", "assess_note": "N"}})
    assert any("has no assess_note" in s for s in X.validate_control_sidecars(controls_dir))
    assert X.localized_control_text(ISO, cid, "pt", controls_dir=controls_dir)["assess_note"] is None


def test_shipped_control_sidecars_are_valid():
    assert X.validate_control_sidecars() == []
    root = CONTROLS / "i18n"
    assert root.is_dir() and (root / "README.md").is_file()


# --------------------------------------------------------------------------------------- gap view
def test_localize_gap_views_is_display_only(controls_dir):
    _, cat, cid = _iso(controls_dir)
    en = cat["controls"][cid]["title"]
    _write(controls_dir / "i18n/de/iso-27001-2022.json", {cid: {"title": "Deutscher Titel"}})
    other = next(c for c in cat["controls"] if c != cid)
    views = [{"framework": ISO, "title": cat["title"],
              "rows": [{"control_id": cid, "title": en}, {"control_id": other, "title": "Other"}]}]
    out = GV.localize_gap_views(views, "de", controls_dir=controls_dir)
    r0, r1 = out[0]["rows"]
    assert (r0["control_id"], r0["title"], r0["title_en"], r0["title_lang"]) == (cid, "Deutscher Titel", en, "de")
    assert (r1["title"], r1["title_lang"]) == ("Other", "en")
    assert out[0]["title"] == cat["title"]                       # framework title stays English
    assert views[0]["rows"][0]["title"] == en and "title_lang" not in views[0]["rows"][0]   # input untouched
    again = GV.localize_gap_views(out, "de", controls_dir=controls_dir)
    assert again[0]["rows"][0]["title_en"] == en                 # idempotent: English kept
    assert GV.localize_gap_views(views, "en", controls_dir=controls_dir) == views
    assert GV.localize_gap_views(views, "xx", controls_dir=controls_dir) == views


def _point_defaults(monkeypatch, controls_dir=None, rules_dir=None):
    if controls_dir is not None:
        monkeypatch.setattr(X, "DEFAULT_CONTROLS_DIR", controls_dir)
        X._cached.cache_clear()
        X._cached_catalogues.cache_clear()
    if rules_dir is not None:
        monkeypatch.setattr(H, "RULES_DIR", rules_dir)
    X.clear_i18n_cache()
    H.clear_i18n_cache()


@pytest.fixture(scope="module")
def base_model(tmp_path_factory):
    """A real minimal report model so the full posture templates render; gap views are injected."""
    from axoltek.report.model import build_report_model
    eng = tmp_path_factory.mktemp("p4titles") / "eng"
    (eng / "findings").mkdir(parents=True)
    (eng / "scope.json").write_text(json.dumps({"engagementId": "ENG-P4", "companyName": "Example Org",
                                                "inScopeCidrs": ["192.0.2.0/24"]}), encoding="utf-8")
    (eng / "findings" / "F-0001.md").write_text(
        "id: F-0001\ntitle: Synthetic finding\nseverity: Medium\nworkstream: network\ncheck_id: misc-1\n"
        "asset_key: 192.0.2.10\n", encoding="utf-8")
    return build_report_model(eng, persist_lifecycle=False)


def test_reports_show_localized_control_titles(controls_dir, monkeypatch, base_model):
    import copy
    from axoltek.report import renderer
    _, cat, cid = _iso(controls_dir)
    en = cat["controls"][cid]["title"]
    _write(controls_dir / "i18n/fr/iso-27001-2022.json", {cid: {"title": "Titre localisé du contrôle"}})
    model = copy.deepcopy(base_model)
    _point_defaults(monkeypatch, controls_dir=controls_dir)
    try:
        view = GV.build_gap_view({}, ISO, catalogues=X.load_catalogues(controls_dir),
                                 check_map={"schema": None, "mappings": {}}, check_results=[])
        model["gap_views"] = [view]
        md_fr = renderer.render_markdown_report(model, lang="fr")
        md_en = renderer.render_markdown_report(model, lang="en")
        html_fr = renderer.render_html_report(model, lang="fr")
    finally:
        X._cached.cache_clear()
        X._cached_catalogues.cache_clear()
    assert "Titre localisé du contrôle" in md_fr and cid in md_fr
    assert "Titre localisé du contrôle" not in md_en and en in md_en
    assert '<td lang="fr">Titre localisé du contrôle' in html_fr
    assert '<td lang="en">' in html_fr                                     # untranslated rows marked English
    assert model["gap_views"][0]["rows"][0].get("title_lang") is None     # the stored model stays English


def test_auditor_pack_title_helper(controls_dir, monkeypatch):
    from axoltek.report import auditor_pack as AP
    cats, cat, cid = _iso(controls_dir)
    _write(controls_dir / "i18n/ko/iso-27001-2022.json", {cid: {"title": "한국어 제목"}})
    _point_defaults(monkeypatch, controls_dir=controls_dir)
    assert AP._sidecar_title(ISO, cid, "ko", cats) == "한국어 제목"
    assert AP._sidecar_title(ISO, cid, "en", cats) is None
    assert AP._sidecar_title(ISO, cid, "fr", cats) is None          # no fr sidecar: caller shows English
    assert AP._sidecar_title(ISO, "NOPE", "ko", cats) is None


# ------------------------------------------------------------------------------- hardening rules
def _a_rule(platform="windows"):
    return next(r for r in H.load_rules() if r["platform"] == platform)


def test_localized_rule_text_per_field_fallback(rules_dir):
    rule = _a_rule()
    _write(rules_dir / "i18n/fr/windows.json",
           {"_comment": "test", rule["id"]: {"title": "Protection en temps réel désactivée", "fix": "Réactivez-la."}})
    tx = H.localized_rule_text(rule["id"], "fr", rules_dir)
    assert tx["id"] == rule["id"] and tx["title"] == "Protection en temps réel désactivée"
    assert tx["fix"] == "Réactivez-la." and tx["what"] == rule["what"] and tx["verify"] == rule["verify"]
    assert sorted(tx["localized"]) == ["fix", "title"]
    for lang in ("en", "de", "xx", None):
        t2 = H.localized_rule_text(rule["id"], lang, rules_dir)
        assert t2["title"] == rule["title"] and t2["localized"] == []
    assert H.localized_rule_text("AXH-WIN-999", "fr", rules_dir) is None


def test_localize_finding_only_changes_untouched_rule_text(rules_dir):
    rule = _a_rule()
    _write(rules_dir / "i18n/es/windows.json",
           {rule["id"]: {"title": "Título ES", "what": "Qué ES", "why": "Por qué ES", "fix": "Arreglo ES",
                         "verify": "Verificar ES"}})
    f = H._finding_fields("F-HARDEN-01", rule, {"fail": ["192.0.2.10", "192.0.2.11"], "not_evaluated": []},
                          "20261128T030000Z-a1b2c3")
    loc = H.localize_finding(f, "es", rules_dir)
    assert loc["title"] == "Título ES (2 hosts)"                 # host-count suffix kept as written
    assert (loc["description"], loc["business_impact"], loc["remediation"], loc["verification_steps"]) == \
        ("Qué ES", "Por qué ES", "Arreglo ES", "Verificar ES")
    assert loc["check_id"] == rule["id"] and loc["evidence"] == f["evidence"] and f["title"] != loc["title"]
    edited = dict(f, remediation="Operator wrote this")
    assert H.localize_finding(edited, "es", rules_dir)["remediation"] == "Operator wrote this"
    assert H.localize_finding(f, "en", rules_dir) is f
    assert H.localize_finding(f, "ko", rules_dir) is f           # no ko sidecar
    other = dict(f, match_source="nuclei")
    assert H.localize_finding(other, "es", rules_dir) is other


def test_rule_validator_rejects_ids_not_in_the_rule_file(rules_dir):
    win, lnx = _a_rule("windows"), _a_rule("linux")
    _write(rules_dir / "i18n/de/windows.json", {win["id"]: {"title": "OK"}, "AXH-WIN-999": {"title": "x"},
                                                lnx["id"]: {"title": "wrong platform file"}})
    probs = H.validate_rule_sidecars(rules_dir)
    assert any("AXH-WIN-999: not a rule id of windows.json" in s for s in probs), probs
    assert any(f"{lnx['id']}: not a rule id of windows.json" in s for s in probs), probs
    assert not any(f"{win['id']}:" in s for s in probs), probs


@pytest.mark.parametrize("rel, doc, expect", [
    ("i18n/xx/windows.json", {}, "unknown locale"),
    ("i18n/fr/macos.json", {}, "belong here"),
    ("i18n/fr/windows.json", {"@ID": {"severity": "Low"}}, "not a translatable field"),
    ("i18n/fr/windows.json", {"@ID": {"fix": "a\nb"}}, "one line"),
    ("i18n/fr/windows.json", {"@ID": []}, "must be an object"),
])
def test_rule_validator_rejects_malformed_sidecars(rules_dir, rel, doc, expect):
    rid = _a_rule()["id"]
    _write(rules_dir / rel, {(rid if k == "@ID" else k): v for k, v in doc.items()})
    probs = H.validate_rule_sidecars(rules_dir)
    assert any(expect in s for s in probs), probs


def test_shipped_rule_sidecars_are_valid():
    assert H.validate_rule_sidecars() == []
    assert (HARDENING / "i18n" / "README.md").is_file()
    assert H.main(["--validate-only"]) == 0


def test_report_build_applies_rule_text_after_machine_translation(rules_dir, monkeypatch):
    from axoltek.report import renderer
    rule = _a_rule()
    _write(rules_dir / "i18n/pt/windows.json", {rule["id"]: {"title": "Título PT"}})
    _point_defaults(monkeypatch, rules_dir=rules_dir)
    f = H._finding_fields("F-HARDEN-01", rule, {"fail": ["192.0.2.10"], "not_evaluated": []},
                          "20261128T030000Z-a1b2c3")
    model = {"findings": [f, {"id": "F-OTHER", "title": "x", "match_source": "nmap"}]}
    pairs = renderer.localized_rule_fields(model, "pt")
    assert len(pairs) == 1 and pairs[0][0] is f and pairs[0][1] == {"title": "Título PT (1 host)"}
    assert renderer.localized_rule_fields(model, "en") == []


# ------------------------------------------------------------------------------ schema and REUSE
def test_schema_marks_inline_i18n_map_unused():
    schema = json.loads((CONTROLS / "control-catalog.schema.json").read_text(encoding="utf-8"))
    desc = schema["$defs"]["control_v2"]["properties"]["i18n"]["description"]
    assert "UNUSED" in desc and "data/controls/i18n/" in desc


def test_reuse_covers_the_sidecar_folders():
    text = (REPO / "REUSE.toml").read_text(encoding="utf-8")
    assert '"data/controls/i18n/**"' in text and '"data/hardening/i18n/**"' in text
