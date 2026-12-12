# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""HIPAA Security Rule catalogue (unit C2e-hipaa, design C 1.7).

- data/controls/hipaa-security.json is ``axoltek.control-catalog/2`` and validates.
- It holds every standard of 45 CFR 164.308/310/312/314/316 plus the named
  implementation specifications, including the previously missing
  164.308(a)(6), 164.308(a)(7) and 164.312(d).
- Every legacy v1 ID (and every HIPAA ID used by the check map) still resolves.
- Titles are own words (not the regulation's headings), at most 90 chars.
- Honesty: physical / legal-process / people-only items are ``assessable: "no"``.
Reads shipped data only; no network.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from axoltek.governance import crosswalk as X

REPO = Path(__file__).resolve().parents[3]
CATALOGUE = REPO / "data" / "controls" / "hipaa-security.json"
CHECK_MAP = REPO / "data" / "check-control-map.json"
FW = "HIPAA-Security"

# Paragraph -> (official heading, designation). Headings are used only to prove the
# catalogue titles are NOT copies of them. Designation: S standard, R required, A addressable.
# Source: checked 2026-11-28 against the codified rule on eCFR (45 CFR Part 164 Subpart C)
# as last amended by the 2013 Omnibus Rule (78 FR 5566, 2013-01-25). This table and the
# generator were written by the same unit, so these tests prove only that the two agree;
# test_ref_status_tied_to_rule_edition forces a re-check when the rule edition changes.
OFFICIAL = {
    "164.308(a)(1)": ("Security management process", "S"),
    "164.308(a)(1)(ii)(A)": ("Risk analysis", "R"),
    "164.308(a)(1)(ii)(B)": ("Risk management", "R"),
    "164.308(a)(1)(ii)(C)": ("Sanction policy", "R"),
    "164.308(a)(1)(ii)(D)": ("Information system activity review", "R"),
    "164.308(a)(2)": ("Assigned security responsibility", "S"),
    "164.308(a)(3)": ("Workforce security", "S"),
    "164.308(a)(3)(ii)(A)": ("Authorization and/or supervision", "A"),
    "164.308(a)(3)(ii)(B)": ("Workforce clearance procedure", "A"),
    "164.308(a)(3)(ii)(C)": ("Termination procedures", "A"),
    "164.308(a)(4)": ("Information access management", "S"),
    "164.308(a)(4)(ii)(A)": ("Isolating health care clearinghouse functions", "R"),
    "164.308(a)(4)(ii)(B)": ("Access authorization", "A"),
    "164.308(a)(4)(ii)(C)": ("Access establishment and modification", "A"),
    "164.308(a)(5)": ("Security awareness and training", "S"),
    "164.308(a)(5)(ii)(A)": ("Security reminders", "A"),
    "164.308(a)(5)(ii)(B)": ("Protection from malicious software", "A"),
    "164.308(a)(5)(ii)(C)": ("Log-in monitoring", "A"),
    "164.308(a)(5)(ii)(D)": ("Password management", "A"),
    "164.308(a)(6)": ("Security incident procedures", "S"),
    "164.308(a)(6)(ii)": ("Response and reporting", "R"),
    "164.308(a)(7)": ("Contingency plan", "S"),
    "164.308(a)(7)(ii)(A)": ("Data backup plan", "R"),
    "164.308(a)(7)(ii)(B)": ("Disaster recovery plan", "R"),
    "164.308(a)(7)(ii)(C)": ("Emergency mode operation plan", "R"),
    "164.308(a)(7)(ii)(D)": ("Testing and revision procedures", "A"),
    "164.308(a)(7)(ii)(E)": ("Applications and data criticality analysis", "A"),
    "164.308(a)(8)": ("Evaluation", "S"),
    "164.308(b)(1)": ("Business associate contracts and other arrangements", "S"),
    "164.308(b)(3)": ("Written contract or other arrangement", "R"),
    "164.310(a)(1)": ("Facility access controls", "S"),
    "164.310(a)(2)(i)": ("Contingency operations", "A"),
    "164.310(a)(2)(ii)": ("Facility security plan", "A"),
    "164.310(a)(2)(iii)": ("Access control and validation procedures", "A"),
    "164.310(a)(2)(iv)": ("Maintenance records", "A"),
    "164.310(b)": ("Workstation use", "S"),
    "164.310(c)": ("Workstation security", "S"),
    "164.310(d)(1)": ("Device and media controls", "S"),
    "164.310(d)(2)(i)": ("Disposal", "R"),
    "164.310(d)(2)(ii)": ("Media re-use", "R"),
    "164.310(d)(2)(iii)": ("Accountability", "A"),
    "164.310(d)(2)(iv)": ("Data backup and storage", "A"),
    "164.312(a)(1)": ("Access control", "S"),
    "164.312(a)(2)(i)": ("Unique user identification", "R"),
    "164.312(a)(2)(ii)": ("Emergency access procedure", "R"),
    "164.312(a)(2)(iii)": ("Automatic logoff", "A"),
    "164.312(a)(2)(iv)": ("Encryption and decryption", "A"),
    "164.312(b)": ("Audit controls", "S"),
    "164.312(c)(1)": ("Integrity", "S"),
    "164.312(c)(2)": ("Mechanism to authenticate electronic protected health information", "A"),
    "164.312(d)": ("Person or entity authentication", "S"),
    "164.312(e)(1)": ("Transmission security", "S"),
    "164.312(e)(2)(i)": ("Integrity controls", "A"),
    "164.312(e)(2)(ii)": ("Encryption", "A"),
    "164.314(a)(1)": ("Business associate contracts or other arrangements", "S"),
    "164.314(a)(2)": ("Implementation specifications", "R"),
    "164.314(b)(1)": ("Requirements for group health plans", "S"),
    "164.314(b)(2)": ("Implementation specifications", "R"),
    "164.316(a)": ("Policies and procedures", "S"),
    "164.316(b)(1)": ("Documentation", "S"),
    "164.316(b)(2)(i)": ("Time limit", "R"),
    "164.316(b)(2)(ii)": ("Availability", "R"),
    "164.316(b)(2)(iii)": ("Updates", "R"),
}
SPEC = {"S": "standard", "R": "required", "A": "addressable"}

LEGACY_V1_IDS = {
    "164.308(a)(1)", "164.308(a)(3)", "164.308(a)(4)", "164.308(a)(5)", "164.310(a)(1)",
    "164.310(d)(1)", "164.312(a)(1)", "164.312(a)(2)(iv)", "164.312(b)", "164.312(c)(1)",
    "164.312(e)(1)",
}


@pytest.fixture(scope="module")
def doc():
    return json.loads(CATALOGUE.read_text(encoding="utf-8-sig"))


@pytest.fixture(scope="module")
def controls(doc):
    return {c["id"]: c for c in doc["controls"]}


@pytest.fixture(scope="module")
def cats():
    return X.load_catalogues()


def test_schema_v2_and_validates(doc):
    assert doc["schema"] == "axoltek.control-catalog/2"
    assert doc["framework"] == FW
    pytest.importorskip("jsonschema")
    assert X.validate_catalogue_doc(doc) == []


def test_header_honesty_and_metadata(doc):
    assert "not certification" in doc["alignment_note"]
    assert "no product certification" in doc["attribution"]
    assert doc["source"].startswith("https://")
    assert doc["title_policy"] == "own-words-paraphrase"
    assert doc["allow_hub_inheritance"] is True
    assert doc["verify_items"], "open accuracy caveats must be listed"
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", doc["last_reviewed"])
    assert doc["completeness"]["expected_count"] == len(doc["controls"])


def test_exact_id_set(controls):
    assert set(controls) == set(OFFICIAL)
    assert len(controls) == 63


def test_design_c_missing_standards_added(controls):
    for cid in ("164.308(a)(6)", "164.308(a)(7)", "164.312(d)"):
        assert controls[cid]["spec_type"] == "standard"
        assert controls[cid]["level"] == 1


def test_designation_and_hierarchy(controls):
    for cid, c in controls.items():
        assert c["spec_type"] == SPEC[OFFICIAL[cid][1]], cid
        assert c["kind"] == "requirement"
        if c["spec_type"] == "standard":
            assert c["parent"] is None and c["level"] == 1, cid
        else:
            parent = c["parent"]
            assert parent in controls and controls[parent]["spec_type"] == "standard", cid
            assert c["level"] == 2
            assert controls[parent]["group"] == c["group"], cid
            # A specification sits under its own section and paragraph letter.
            assert cid.split("(")[0] == parent.split("(")[0], cid
            assert cid[: len("164.308(a)")] == parent[: len("164.308(a)")], cid


def test_titles_own_words(controls):
    banned = re.compile(r"\b(shall|should|must)\b", re.I)
    for cid, c in controls.items():
        t = c["title"]
        assert 0 < len(t) <= 90, cid
        assert not t.endswith("."), cid
        assert not banned.search(t), cid
        heading = OFFICIAL[cid][0].lower()
        assert t.strip().lower() != heading, f"{cid}: title copies the heading"
        assert not t.lower().startswith(heading + ":"), f"{cid}: title prefixed by the heading"


def test_assessability_honest(controls):
    for cid, c in controls.items():
        assert c["assessable"] in ("scan", "partial", "no")
        if c["nature"] in ("physical", "legal-process"):
            assert c["assessable"] == "no", cid
        if c["assessable"] == "no":
            assert "Outside technical scan" in c["assess_note"], cid
        else:
            assert c["hub_refs"], cid
            assert c["assess_note"] and "Outside technical scan" not in c["assess_note"], cid
    # Physical safeguards and organisational requirements can never be scan-evidenced.
    for cid, c in controls.items():
        if cid.startswith(("164.310", "164.314", "164.316")):
            assert c["assessable"] == "no", cid
    assert controls["164.308(a)(6)"]["assessable"] == "no"
    assert controls["164.312(e)(1)"]["assessable"] == "scan"
    # A single passing check on a "scan" control yields no_gap_observed (contract s7), so
    # "scan" is kept only where the whole requirement is technical and observable.
    assert {cid for cid, c in controls.items() if c["assessable"] == "scan"} == {
        "164.312(a)(2)(iii)", "164.312(e)(1)", "164.312(e)(2)(i)", "164.312(e)(2)(ii)",
    }
    for cid in ("164.312(b)", "164.308(a)(5)(ii)(B)", "164.312(a)(2)(iv)"):
        assert controls[cid]["assessable"] == "partial", cid
        assert "document review" in controls[cid]["assess_note"], cid


def test_ref_status_tied_to_rule_edition(doc, controls):
    # Citations are "verified" only against the 2013 codified rule while the January 2025
    # proposed rule is still open. Whoever records a final rule must re-check OFFICIAL too.
    assert doc["edition_date"] == "2013-01-25"
    assert any("January 2025" in v and "proposed" in v for v in doc["verify_items"])
    for cid, c in controls.items():
        assert c["ref_status"] == "verified", cid


def test_hub_refs_resolve(controls, cats):
    hub = cats[X.HUB_FRAMEWORK]["controls"]
    for cid, c in controls.items():
        assert c["hub_refs"], cid
        for ref in c["hub_refs"]:
            assert ref in hub, (cid, ref)


def test_legacy_ids_and_check_map_resolve(cats):
    for cid in LEGACY_V1_IDS:
        assert X.resolve_control_id(FW, cid, catalogues=cats) == cid
    cmap = json.loads(CHECK_MAP.read_text(encoding="utf-8-sig"))
    used = set()
    for entry in (cmap.get("mappings") or {}).values():
        for key in ("controls", "supporting"):
            used.update((entry.get(key) or {}).get(FW) or [])
    for cid in used:
        assert X.resolve_control_id(FW, cid, catalogues=cats) == cid, cid


def test_resolve_new_control_entry(cats):
    entry = X.resolve_control(FW, "164.312(d)", catalogues=cats)
    assert entry is not None
    assert entry["assessable"] == "partial"
    assert entry["resolved_via_alias"] is False


def test_no_cross_file_problems_for_hipaa():
    problems = [p for p in X.validate_catalogues() if "hipaa" in p.lower()]
    assert problems == []
