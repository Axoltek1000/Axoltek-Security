# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""AI-governance crosswalk tests (roadmap G-4, govern lane).

Every control ID referenced by data/controls/ai-crosswalk.json must exist in a
catalogue, every catalogue must be well formed, and the output must always carry
the "alignment, not certification" label.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from axoltek.governance import crosswalk as X

CONTROLS = Path(__file__).resolve().parents[3] / "data" / "controls"
NEW_FRAMEWORKS = {
    "NIST-AI-RMF-1.0", "ISO-IEC-42001-2023", "OWASP-LLM-Top10-2025", "OWASP-Agentic-Threats",
    "MITRE-ATLAS", "Google-SAIF", "NZ-PSR",
}
EXISTING_FRAMEWORKS = {
    "NIST-CSF-2.0", "CIS-Controls-v8", "ASD-Essential-Eight", "ISO-27001-2022", "SOC2-TSC",
    "NZISM-NZPA", "GDPR", "HIPAA-Security",
}


def test_all_catalogues_load():
    cats = X.load_catalogues()
    assert NEW_FRAMEWORKS | EXISTING_FRAMEWORKS <= set(cats)


def test_crosswalk_validates_clean():
    assert X.validate_crosswalk() == []


def test_new_catalogues_are_labelled_alignment_only():
    for f in CONTROLS.glob("*.json"):
        doc = json.loads(f.read_text(encoding="utf-8"))
        if doc.get("framework") in NEW_FRAMEWORKS:
            assert "not certification" in doc["alignment_note"]
            for c in doc["controls"]:
                assert c["confidence"] in ("high", "medium", "unverified"), (f.name, c)
                assert c["title"] and len(c["title"]) < 140


def test_existing_catalogues_unchanged_in_shape():
    # Additive only: original control IDs must still be present.
    nist = X.load_catalogues()["NIST-CSF-2.0"]["controls"]
    for cid in ("GV.OC-01", "PR.AA-01", "PR.DS-02", "DE.CM-01", "RS.MA-01", "RC.RP-01"):
        assert cid in nist
    assert "E8-RESTRICT-ADMIN" in X.load_catalogues()["ASD-Essential-Eight"]["controls"]


def test_owasp_llm_2025_ids_exact():
    ids = list(X.load_catalogues()["OWASP-LLM-Top10-2025"]["controls"])
    assert ids == [f"LLM{n:02d}:2025" for n in range(1, 11)]


def test_nist_ai_rmf_has_four_functions():
    ctl = X.load_catalogues()["NIST-AI-RMF-1.0"]["controls"]
    funcs = {c["function"] for c in ctl.values()}
    assert funcs == {"GOVERN", "MAP", "MEASURE", "MANAGE"}


def test_validator_catches_typos(tmp_path):
    for f in CONTROLS.glob("*.json"):
        (tmp_path / f.name).write_text(f.read_text(encoding="utf-8"), encoding="utf-8")
    xw = json.loads((tmp_path / "ai-crosswalk.json").read_text(encoding="utf-8"))
    xw["counters"]["C17"]["controls"]["OWASP-LLM-Top10-2025"].append("LLM11:2025")
    xw["counters"]["C99"] = {"title": "bogus", "controls": {}}
    xw["checks"]["CHK-X"] = {"controls": {"NOT-A-FRAMEWORK": ["x"]}, "counter_ids": ["C42"]}
    (tmp_path / "ai-crosswalk.json").write_text(json.dumps(xw), encoding="utf-8")
    problems = X.validate_crosswalk(tmp_path)
    assert any("LLM11:2025" in p for p in problems)
    assert any("C99" in p for p in problems)
    assert any("NOT-A-FRAMEWORK" in p for p in problems)
    assert any("C42" in p for p in problems)


def test_duplicate_ids_and_frameworks_rejected(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps({
        "schema": X.CATALOG_SCHEMA, "framework": "F", "controls": [{"id": "1", "title": "a"}, {"id": "1", "title": "b"}]}),
        encoding="utf-8")
    with pytest.raises(X.CrosswalkError):
        X.load_catalogues(tmp_path)
    (tmp_path / "a.json").write_text(json.dumps({"schema": X.CATALOG_SCHEMA, "framework": "F", "controls": []}), encoding="utf-8")
    (tmp_path / "b.json").write_text(json.dumps({"schema": X.CATALOG_SCHEMA, "framework": "F", "controls": []}), encoding="utf-8")
    with pytest.raises(X.CrosswalkError):
        X.load_catalogues(tmp_path)


def test_missing_dir_is_not_assessed_not_crash(tmp_path):
    assert X.load_catalogues(tmp_path / "nope") == {}
    assert X.load_crosswalk(tmp_path / "nope")["counters"] == {}
    rows = X.build_ai_compliance_rows({"maturity_scorecard": {"AI": {"status": "assessed", "score": 3}}},
                                      controls_dir=tmp_path / "nope")
    assert rows[0]["frameworks"][0]["ref"] == "n/a"
    assert rows[0]["frameworks"][0]["status"] == "n/a"


MODEL = {"maturity_scorecard": {
    "AI / LLM & Agentic Security": {"status": "assessed", "score": 1.5},
    "Network Segmentation": {"status": "assessed", "score": 4.5},
    "Detection & Logging": {"status": "assessed", "score": 2.5},
    "Wireless": {"status": "not_assessed", "score": None},
}}


def test_build_ai_rows_shape_and_label():
    rows = X.build_ai_compliance_rows(MODEL)
    assert len(rows) == 4
    for r in rows:
        assert r["label"] == X.ALIGNMENT_LABEL
        assert [f["name"] for f in r["frameworks"]] == X.AI_STANDARDS
    ai = next(r for r in rows if r["domain"].startswith("AI"))
    assert ai["category"] == "ai" and ai["status"] == "gap"
    assert all(f["status"] == "gap" for f in ai["frameworks"])
    net = next(r for r in rows if r["domain"].startswith("Network"))
    rmf = next(f for f in net["frameworks"] if f["name"] == "NIST AI RMF")
    assert rmf["status"] == "n/a"  # not AI-specific, never shown as "met"
    psr = next(f for f in net["frameworks"] if f["name"] == "NZ PSR")
    assert psr["status"] == "met"
    wl = next(r for r in rows if r["domain"] == "Wireless")
    assert wl["status"] == "n/a"


def test_build_ai_rows_subset_and_empty():
    rows = X.build_ai_compliance_rows(MODEL, standards=["MITRE ATLAS", "bogus"])
    assert [f["name"] for f in rows[0]["frameworks"]] == ["MITRE ATLAS"]
    assert X.build_ai_compliance_rows({}) == []
    assert X.build_ai_compliance_rows(None) == []


def test_extend_rows_is_additive():
    base = [{
        "domain": "Detection & Logging", "category": "detection", "score": 2.5, "status": "partial",
        "frameworks": [{"name": "ISO 27001", "ref": "A.8.15-8.16", "status": "partial"},
                       {"name": "MITRE ATLAS", "ref": "pre-existing", "status": "partial"}],
    }]
    out = X.extend_compliance_rows(base)
    names = [f["name"] for f in out[0]["frameworks"]]
    assert names[:2] == ["ISO 27001", "MITRE ATLAS"]
    assert names.count("MITRE ATLAS") == 1
    assert "Google SAIF" in names and "NZ PSR" in names
    assert out[0]["frameworks"][1]["ref"] == "pre-existing"
    assert len(base[0]["frameworks"]) == 2  # input not mutated
    assert out[0]["label"] == X.ALIGNMENT_LABEL


def test_extend_rows_with_report_compliance_map_if_present():
    cm = pytest.importorskip("axoltek.report.compliance_map")
    rows = cm.build_compliance_rows(MODEL)
    out = X.extend_compliance_rows(rows)
    assert len(out[0]["frameworks"]) == len(cm.STANDARDS) + len(X.AI_STANDARDS)
    # Keyword tables must not drift.
    assert X._CATEGORY_KEYWORDS == cm._CATEGORY_KEYWORDS


@pytest.mark.parametrize("cid", [f"C{n:02d}" for n in range(1, 22)])
def test_every_counter_maps_to_nist_csf_hub(cid):
    out = X.controls_for_counter(cid)
    assert out["mapped"] and out["title"]
    assert any(c["framework"] == "NIST-CSF-2.0" for c in out["controls"])
    assert out["label"] == X.ALIGNMENT_LABEL


def test_counter_id_normalisation_and_unknown():
    assert X.controls_for_counter("c7")["counter_id"] == "C07"
    assert X.controls_for_counter("C1")["mapped"]
    assert X.controls_for_counter("C99")["mapped"] is False


def test_prompt_injection_counter_maps_to_ai_frameworks():
    out = X.controls_for_counter("C17")
    fws = {c["framework"] for c in out["controls"]}
    assert {"OWASP-LLM-Top10-2025", "MITRE-ATLAS", "NIST-AI-RMF-1.0", "Google-SAIF"} <= fws
    ids = {c["id"] for c in out["controls"]}
    assert "LLM01:2025" in ids and "AML.T0051" in ids


def test_unverified_mappings_are_labelled():
    out = X.controls_for_counter("C14")
    asi = [c for c in out["controls"] if c["id"] == "ASI04"]
    assert asi and asi[0]["confidence"] == "unverified"


def test_checks_and_findings():
    chk = X.controls_for_check("F-INJECTION-PROBE")
    assert chk["mapped"] and chk["counter_ids"] == ["C17"]
    assert X.controls_for_check("CHK-NOPE")["mapped"] is False
    finding = {"id": "F-INJECTION-PROBE", "counter_ids": ["C13", "C17"]}
    ctl = X.controls_for_finding(finding)
    keys = [(c["framework"], c["id"]) for c in ctl]
    assert len(keys) == len(set(keys))
    assert ("MITRE-ATLAS", "AML.T0034") in keys  # from C13
    assert X.controls_for_finding({}) == []


def test_review_malformed_catalogue_does_not_crash_report_rows(tmp_path):
    import shutil
    from axoltek.governance import crosswalk as cw
    src = cw.DEFAULT_CONTROLS_DIR / cw.CROSSWALK_FILE
    shutil.copy(src, tmp_path / cw.CROSSWALK_FILE)
    (tmp_path / "broken.json").write_text("{not json", encoding="utf-8")
    model = {"maturity_scorecard": {"Identity & access": {"status": "assessed", "score": 4.2}}}
    rows = cw.build_ai_compliance_rows(model, controls_dir=tmp_path)
    assert rows and rows[0]["label"] == cw.ALIGNMENT_LABEL
    assert cw.extend_compliance_rows([{"domain": "Identity & access", "status": "met"}], controls_dir=tmp_path)
