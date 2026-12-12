# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Compliance mapping: one source of truth, honest wording, generated docs in sync (lane COMPLIANCE)."""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path

import pytest

from axoltek.governance import compliance_map as CM
from axoltek.governance import crosswalk as X

DOCS = CM.DOCS_DIR


def _lint():
    p = Path(__file__).with_name("test_overclaim_lint.py")
    spec = importlib.util.spec_from_file_location("_overclaim_lint_for_compliance", p)
    import sys
    if spec.name in sys.modules:
        return sys.modules[spec.name]
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod                     # dataclasses look the module up while the class is built
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def doc():
    return CM.load_map()


@pytest.fixture(scope="module")
def cats():
    return X.load_catalogues()


def test_source_map_is_valid(doc, cats):
    assert CM.validate_map(doc, cats) == []


def test_source_file_is_not_loaded_as_a_control_catalogue(cats):
    assert all(c["file"] != CM.MAP_FILE for c in cats.values())


def test_all_93_iso_annex_a_controls_are_classified(doc, cats):
    rows = CM.framework_rows("ISO-27001-2022", doc, cats)
    assert len(rows) == 93
    assert {r["id"] for r in rows} == {c for c in cats["ISO-27001-2022"]["controls"] if c.startswith("A.")}
    for r in rows:
        assert r["coverage"] or r["reason"] in CM.OUT_OF_SCOPE_REASONS


@pytest.mark.parametrize("fw", ["ISO-27001-2022", "SOC2-TSC", "HIPAA-Security", "NZISM-NZPA", "NZ-Privacy-Act-2020",
                                "NZ-PSR", "GDPR", "ASD-Essential-Eight", "NIST-CSF-2.0", "CIS-Controls-v8"])
def test_every_required_framework_is_mapped(doc, cats, fw):
    assert fw in doc["frameworks"]
    rows = CM.framework_rows(fw, doc, cats)
    assert rows
    assert all(r["title"] for r in rows), "titles must come from the paraphrased catalogue"


def test_gdpr_selection_is_articles_25_32_33_34(doc, cats):
    ids = [r["id"] for r in CM.framework_rows("GDPR", doc, cats)]
    assert ids and all(i.split("(")[0] in ("Art.25", "Art.32", "Art.33", "Art.34") for i in ids)


def test_nz_privacy_part6_and_ipp5_are_covered(doc, cats):
    rows = {r["id"]: r for r in CM.framework_rows("NZ-Privacy-Act-2020", doc, cats)}
    for cid in ("NZPA-P6-ASSESS", "NZPA-P6-NOTIFY-COMMISSIONER", "NZPA-P6-NOTIFY-INDIVIDUALS"):
        assert "F-WARROOM" in rows[cid]["features"]
        assert rows[cid]["statement"] == "helps produce evidence for"
    assert rows["NZPA-IPP-5"]["coverage"]
    assert "practicable" in doc["frameworks"]["NZ-Privacy-Act-2020"]["version_note"]


def test_version_honesty_notes(doc):
    hipaa = doc["frameworks"]["HIPAA-Security"]["version_note"]
    assert "proposed" in hipaa and "2025" in hipaa and "final rule" in hipaa
    assert "3.9" in doc["frameworks"]["NZISM-NZPA"]["version_note"]
    assert "verify" in doc["frameworks"]["NZISM-NZPA"]["version_note"].lower()


def test_statements_use_only_the_allowed_wording(doc, cats):
    allowed = {"supports", "helps produce evidence for"}
    for fw in doc["frameworks"]:
        for r in CM.framework_rows(fw, doc, cats):
            assert r["statement"] in allowed or r["statement"].startswith("out of scope (")
    assert CM.tool_controls_json(doc, cats)["controls"][0]["statement"] == "aligned with"


@pytest.mark.parametrize("tid", ["T-TWO-PERSON", "T-DEVICE-BIND", "T-AUDIT-CHAIN", "T-VAULT", "T-FAIL-CLOSED",
                                 "T-SSRF", "T-NO-TELEMETRY", "T-SIGNED-SCOPE", "T-STOP"])
def test_required_tool_controls_are_mapped(doc, tid):
    t = doc["tool_controls"][tid]
    assert t["maps"] and t["modules"] and t["tests"]


def test_gap_list_names_the_main_organisational_needs(doc):
    text = json.dumps(doc["gaps"]).lower()
    for word in ("polic", "training", "continuity", "supplier", "risk assessment", "independent", "breach"):
        assert word in text


def test_validator_catches_bad_entries(doc, cats):
    bad = copy.deepcopy(doc)
    fw = bad["frameworks"]["ISO-27001-2022"]["mappings"]
    del fw["A.8.8"]
    fw["A.5.1"] = {"coverage": ["operate"], "features": ["F-NOPE"]}
    fw["A.5.2"] = {"coverage": [], "reason": "because"}
    fw["A.5.7"]["note"] = "This makes you compliant"
    bad["tool_controls"]["T-STOP"]["maps"]["ISO-27001-2022"] = ["A.99.1"]
    probs = "\n".join(CM.validate_map(bad, cats))
    for needle in ("A.8.8 has no mapping", "unknown feature F-NOPE", "A.5.2: out-of-scope control needs a reason",
                   "uses 'compliant'", "unknown control ISO-27001-2022 A.99.1"):
        assert needle in probs


def test_generated_docs_are_in_sync_with_the_source():
    problems = CM.check_docs()
    assert problems == [], ("docs/compliance is out of date; run "
                            "`python -m axoltek.governance.compliance_map --write`:\n" + "\n".join(problems))


def test_rendering_is_deterministic(doc, cats):
    assert CM.render_all(doc, cats) == CM.render_all(doc, cats)


def test_json_copies_match_resolved_rows(doc, cats):
    for fw, conf in doc["frameworks"].items():
        data = json.loads((DOCS / "json" / f"{conf['doc']}.json").read_text(encoding="utf-8"))
        assert data["schema"] == CM.OUT_SCHEMA
        assert "not certification" in data["alignment_note"]
        assert [c["id"] for c in data["controls"]] == [r["id"] for r in CM.framework_rows(fw, doc, cats)]


def test_markdown_pages_have_spdx_header_and_alignment_note():
    for p in DOCS.glob("*.md"):
        text = p.read_text(encoding="utf-8")
        assert text.startswith("<!-- SPDX-License-Identifier: Apache-2.0 -->"), p.name
        assert "not certification" in text, p.name


def test_docs_compliance_has_no_overclaims():
    lint = _lint()
    hits = []
    for p in sorted(DOCS.rglob("*")):
        if p.suffix == ".md":
            units = list(lint._paragraph_units(p))
        elif p.suffix == ".json":
            units = list(lint._json_units(json.loads(p.read_text(encoding="utf-8"))))
        else:
            continue
        for ctx, text in units:
            for term, _s, _e in lint.scan_text(text):
                hits.append(f"{p.name} {ctx}: {term}: {text[:120]}")
    assert hits == [], "\n".join(hits)


def test_source_map_has_no_overclaims(doc):
    lint = _lint()
    hits = [f"{ctx}: {term}" for ctx, text in lint._json_units(doc) for term, _s, _e in lint.scan_text(text)]
    assert hits == []


def test_no_personal_or_local_details_in_compliance_outputs():
    import re
    rx = re.compile(r"[A-Za-z]:\\\\Users|/home/|@(gmail|outlook|hotmail)\.|\b192\.168\.\d+\.\d+\b")
    for p in list(DOCS.rglob("*")) + [CM.DEFAULT_MAP_PATH]:
        if p.is_file():
            assert not rx.search(p.read_text(encoding="utf-8")), p.name
