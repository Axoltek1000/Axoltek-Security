# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""SOC 2 Trust Services Criteria catalogue completeness (unit C2b).

data/controls/soc2-tsc.json is schema ``axoltek.control-catalog/2`` and holds
exactly the 61 criteria (33 common + 28 additional), grouped by category, with
own-words titles, assessability per the design guide and NIST CSF hub links.
Points of focus are never included. Reads shipped data only; no network.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from axoltek.governance import crosswalk as X

CONTROLS = Path(__file__).resolve().parents[3] / "data" / "controls"
SOC2_FILE = CONTROLS / "soc2-tsc.json"
HUB_FILE = CONTROLS / "nist-csf-2.0.json"


def _ids(prefix, ranges):
    return {f"{prefix}{major}.{minor}" for major, count in ranges for minor in range(1, count + 1)}


COMMON = _ids("CC", [(1, 5), (2, 3), (3, 4), (4, 2), (5, 3), (6, 8), (7, 5), (8, 1), (9, 2)])
AVAILABILITY = _ids("A", [(1, 3)])
CONFIDENTIALITY = _ids("C", [(1, 2)])
PROCESSING = _ids("PI", [(1, 5)])
PRIVACY = _ids("P", [(1, 1), (2, 1), (3, 2), (4, 3), (5, 2), (6, 7), (7, 1), (8, 1)])
EXPECTED = {
    "Security": COMMON, "Availability": AVAILABILITY, "Confidentiality": CONFIDENTIALITY,
    "Processing Integrity": PROCESSING, "Privacy": PRIVACY,
}
ALL_IDS = set().union(*EXPECTED.values())


@pytest.fixture(scope="module")
def doc():
    return json.loads(SOC2_FILE.read_text(encoding="utf-8-sig"))


@pytest.fixture(scope="module")
def by_id(doc):
    return {c["id"]: c for c in doc["controls"]}


def test_expected_sets_add_up():
    assert (len(COMMON), len(AVAILABILITY), len(CONFIDENTIALITY), len(PROCESSING), len(PRIVACY)) == (33, 3, 2, 5, 18)
    assert len(ALL_IDS) == 61


def test_header_is_v2_and_honest(doc):
    assert doc["schema"] == X.CATALOG_SCHEMA_V2
    assert doc["framework"] == "SOC2-TSC"
    assert doc["completeness"]["expected_count"] == 61
    # Mirrors the attribution guard in test_control_catalogue_attribution.py, which today
    # only collects schema v1 catalogues and so does not see this v2 file.
    assert doc.get("source") and doc.get("attribution")
    assert "not certification" in doc["alignment_note"]
    assert doc["title_policy"] == "own-words-paraphrase"
    assert isinstance(doc["allow_hub_inheritance"], bool)
    assert "points of focus" in doc["licence_note"].lower()


def test_exactly_61_unique_criteria(doc, by_id):
    ids = [c["id"] for c in doc["controls"]]
    assert len(ids) == len(set(ids)) == 61
    assert set(ids) == ALL_IDS


@pytest.mark.parametrize("group", sorted(EXPECTED))
def test_groups_match_categories(by_id, group):
    got = {cid for cid, c in by_id.items() if c["group"] == group}
    assert got == EXPECTED[group]


def test_parent_series_matches_id(by_id):
    for cid, c in by_id.items():
        assert c["parent"] == cid.split(".")[0]


def test_titles_own_words_and_short(doc):
    titles = [c["title"] for c in doc["controls"]]
    assert len(set(t.lower() for t in titles)) == len(titles)
    for t in titles:
        assert 0 < len(t) <= 90
        assert not t.endswith(".")
        assert not re.search(r"\b(shall|should|must)\b", t, re.I)
        # Criteria text opens with "The entity ..."; own-words titles never do.
        assert not t.lower().startswith("the entity")


def test_cc61_title_fixed(by_id):
    title = by_id["CC6.1"]["title"].lower()
    assert "perimeter" not in title
    assert "logical access" in title


ALLOWED_KEYS = {
    "id", "title", "group", "parent", "level", "kind", "nature", "assessable", "assess_note",
    "hub_refs", "evidence_hint", "aliases", "confidence", "ref_status", "cde_conditional",
    "article_ref", "legacy_refs", "iso27002_ref",
}


def test_no_points_of_focus(doc):
    for c in doc["controls"]:
        # A closed key set means copied criteria / points-of-focus text has no free-text home.
        assert set(c) <= ALLOWED_KEYS, (c["id"], sorted(set(c) - ALLOWED_KEYS))
        assert len(c.get("assess_note") or "") <= 200, c["id"]
        for key in c:
            assert "focus" not in key.lower()
        assert not any("point of focus" in str(v).lower() or "points of focus" in str(v).lower()
                       for k, v in c.items() if k != "id")


def _assess(by_id, cid):
    return by_id[cid]["assessable"]


def test_assessability_follows_design_guide(by_id):
    # CC6.x and CC7.1-7.2 are scan/partial; physical access (CC6.4) is honestly outside a scan.
    for n in range(1, 9):
        cid = f"CC6.{n}"
        assert _assess(by_id, cid) in (("no",) if cid == "CC6.4" else ("scan", "partial")), cid
    for cid in ("CC7.1", "CC7.2"):
        assert _assess(by_id, cid) in ("scan", "partial")
    for cid in ("CC7.3", "CC7.4", "CC7.5", "CC8.1", "A1.2", "C1.1", "P4.2", "P4.3"):
        assert _assess(by_id, cid) == "partial", cid
    for cid in COMMON:
        if cid.startswith(("CC1.", "CC2.", "CC9.")):
            assert _assess(by_id, cid) == "no", cid
    for cid in PROCESSING | (PRIVACY - {"P4.2", "P4.3"}):
        assert _assess(by_id, cid) == "no", cid


def test_most_governance_criteria_not_assessable(by_id):
    cc1_5 = [c for cid, c in by_id.items() if re.match(r"CC[1-5]\.", cid)]
    assert sum(c["assessable"] == "no" for c in cc1_5) >= len(cc1_5) - 3


def test_hub_refs_resolve_and_present_when_assessable(by_id):
    hub = {c["id"] for c in json.loads(HUB_FILE.read_text(encoding="utf-8-sig"))["controls"]}
    for cid, c in by_id.items():
        assert set(c["hub_refs"]) <= hub, cid
        if c["assessable"] != "no":
            assert c["hub_refs"], cid
            assert c.get("assess_note"), cid


def test_v2_enums(by_id):
    for c in by_id.values():
        assert c["kind"] == "control"
        assert c["nature"] in ("technical", "organisational", "people", "physical", "legal-process")
        assert set(c["evidence_hint"]) <= {"scan", "config", "log", "document", "interview", "observation"}
        assert c["confidence"] in ("high", "medium", "low")


def test_validates_against_schema(doc):
    pytest.importorskip("jsonschema")
    schema = json.loads((CONTROLS / X.CATALOG_JSON_SCHEMA_FILE).read_text(encoding="utf-8"))
    assert X.validate_catalogue_doc(doc, schema) == []


def test_loader_resolves_all_and_existing_map_ids(by_id):
    cats = X.load_catalogues()
    soc2 = cats["SOC2-TSC"]
    assert set(soc2["controls"]) == ALL_IDS
    cmap = json.loads((CONTROLS.parent / "check-control-map.json").read_text(encoding="utf-8-sig"))
    used = set()
    direct_used = set()

    def walk(node, under=None):
        if isinstance(node, dict):
            for k, v in node.items():
                if k == "SOC2-TSC" and isinstance(v, list):
                    ids = {x for x in v if isinstance(x, str)}
                    used.update(ids)
                    if under == "controls":
                        direct_used.update(ids)
                else:
                    walk(v, k if k in ("controls", "supporting") else under)
        elif isinstance(node, list):
            for v in node:
                walk(v, under)

    walk(cmap)
    assert used, "check map has no SOC2-TSC references"
    assert used <= ALL_IDS, sorted(used - ALL_IDS)
    assert direct_used, "check map has no direct SOC2-TSC mappings"
    # Contract 3.11 / section 7: an assessable "no" criterion is never direct gap evidence.
    not_assessable = sorted(c for c in direct_used if by_id[c]["assessable"] == "no")
    assert not not_assessable, not_assessable
