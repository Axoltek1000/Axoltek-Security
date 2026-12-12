# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""PCI DSS v4.0.1 control catalogue (unit C2c-pci).

- Exact ID sets: 12 principal requirements, all 63 sub-requirements, and the
  scan-relevant defined requirements listed in the design (section 1.5).
- Card-data scope is never inferred: ``allow_hub_inheritance`` is false.
- Fixed caveats (not ASV, not QSA/ROC/SAQ, customised approach not evaluated,
  future-dated requirements mandatory since 31 March 2025) are in ``verify_items``.
- Attribution names PCI SSC and disclaims endorsement; titles are own words.
Reads only the shipped data file; no network.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from axoltek.governance import crosswalk as X

PCI_FILE = Path(__file__).resolve().parents[3] / "data" / "controls" / "pci-dss-4.0.1.json"
FRAMEWORK = "PCI-DSS-4.0.1"

PRINCIPAL = {str(n) for n in range(1, 13)}
# Number of sub-requirements per principal requirement in PCI DSS v4.0.1 (63 in total).
SUB_COUNTS = {1: 5, 2: 3, 3: 7, 4: 2, 5: 4, 6: 5, 7: 3, 8: 6, 9: 5, 10: 7, 11: 6, 12: 10}
SUBS = {f"{r}.{s}" for r, n in SUB_COUNTS.items() for s in range(1, n + 1)}
LEAVES = {
    "1.2.1", "1.3.1", "1.3.2", "1.4.1", "1.4.2", "1.5.1",
    "2.2.1", "2.2.2", "2.2.4", "2.2.5", "2.2.7",
    "3.5.1", "4.2.1", "5.2.1", "5.3.1", "5.4.1",
    "6.3.1", "6.3.3", "6.4.1", "6.4.2", "7.2.1",
    "8.2.1", "8.2.2", "8.2.6", "8.3.6", "8.4.1", "8.4.2", "8.4.3", "8.6.1", "8.6.2", "8.6.3",
    "10.2.1", "10.4.1", "10.5.1", "10.6.1", "10.7.2",
    "11.2.1", "11.3.1", "11.3.2", "11.4.1", "11.4.5", "11.5.1", "11.6.1",
    "12.3.4", "12.5.1", "12.5.2", "12.10.1",
}
# Controls that only make sense on hosts tagged "cde" in scope.json.
MUST_BE_CDE = {"3", "4", "9", "1.3", "1.3.1", "1.3.2", "1.5", "1.5.1", "3.5.1", "4.2.1",
               "8.4", "11.6",
               "8.4.1", "8.4.2", "11.4.5", "11.6.1"} | {f"3.{n}" for n in range(1, 8)} \
              | {f"9.{n}" for n in range(1, 6)}
MUST_NOT_BE_CDE = {"6.3.3", "11.3.1", "2.2.4", "8.6.2", "12.5.1"}


@pytest.fixture(scope="module")
def doc():
    return json.loads(PCI_FILE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def by_id(doc):
    return {c["id"]: c for c in doc["controls"]}


def test_header(doc):
    assert doc["schema"] == X.CATALOG_SCHEMA_V2
    assert doc["framework"] == FRAMEWORK
    assert doc["version"] == "4.0.1"
    assert doc["allow_hub_inheritance"] is False
    assert doc["title_policy"] == "own-words-paraphrase"
    assert "not certification" in doc["alignment_note"]
    assert doc["completeness"]["expected_count"] == len(doc["controls"])


def test_attribution_names_pci_ssc_without_endorsement(doc):
    att = doc["attribution"]
    assert "PCI Security Standards Council" in att
    assert "no endorsement" in att.lower()
    assert "testing procedures" in doc["licence_note"]


FIXED_CAVEATS = (
    "Not an ASV scan (11.3.2 requires a PCI SSC Approved Scanning Vendor).",
    "Not a QSA assessment or a ROC/SAQ.",
    "Customised-approach requirements are not evaluated.",
    "Future-dated requirements became mandatory on 31 March 2025.",
)


def test_fixed_caveats_present(doc):
    for caveat in FIXED_CAVEATS:
        assert caveat in doc["verify_items"], caveat


def test_exact_id_set(doc):
    ids = [c["id"] for c in doc["controls"]]
    assert len(ids) == len(set(ids)), "duplicate ids"
    assert len(SUBS) == 63
    assert set(ids) == PRINCIPAL | SUBS | LEAVES


def test_levels_and_parents(by_id):
    for cid, c in by_id.items():
        depth = cid.count(".") + 1
        assert c["level"] == depth, cid
        assert c["group"] == cid.split(".")[0], cid
        if depth == 1:
            assert c["parent"] is None
        else:
            assert c["parent"] == cid.rsplit(".", 1)[0]
            assert c["parent"] in by_id, cid
        assert c["kind"] == "requirement"


def test_cde_conditional_flags(by_id):
    for cid in MUST_BE_CDE:
        assert by_id[cid]["cde_conditional"] is True, cid
    for cid in MUST_NOT_BE_CDE:
        assert by_id[cid]["cde_conditional"] is False, cid
    assert all(isinstance(c["cde_conditional"], bool) for c in by_id.values())


def test_reference_status_and_confidence(by_id):
    # Leaf numbers stay unverified until checked against a licensed copy.
    assert {c["id"] for c in by_id.values() if c["ref_status"] == "verify"} == LEAVES
    for cid, c in by_id.items():
        assert c["ref_status"] in {"verified", "verify"}, cid
        if c["ref_status"] == "verified":
            assert c["confidence"] == "high", cid
        else:
            assert c["confidence"] in {"medium", "low"}, cid


def test_assessable_entries_have_hub_refs(by_id):
    for cid, c in by_id.items():
        if c["assessable"] != "no":
            assert c["hub_refs"], cid


def test_parent_child_assessability_consistent(by_id):
    for cid, c in by_id.items():
        parent = by_id.get(c["parent"]) if c["parent"] else None
        # A parent is never "no" while a child carries technical evidence.
        if parent is not None and c["assessable"] in {"scan", "partial"}:
            assert parent["assessable"] != "no", cid
        # Principal and sub-requirements always contain non-scan elements,
        # so only defined (level-3) requirements may be "scan".
        if c["level"] < 3:
            assert c["assessable"] != "scan", cid
    for cid in ("4.2", "6.3", "11.3", "12"):
        assert by_id[cid]["assessable"] == "partial", cid
    # Incident response plans are documents, not scan evidence.
    for cid in ("12.10", "12.10.1"):
        assert by_id[cid]["assessable"] == "no", cid


def test_assessability_rules(by_id):
    # Requirement 9 (physical) is never scan-assessable.
    for cid, c in by_id.items():
        if c["group"] == "9":
            assert c["assessable"] == "no", cid
    # 11.3.2 needs an approved scanning vendor: this tool can only support it.
    assert by_id["11.3.2"]["assessable"] == "partial"
    assert "ASV" in by_id["11.3.2"]["assess_note"]
    assert by_id["12.5.1"]["assessable"] == "partial"
    assert by_id["12.5.2"]["assessable"] == "partial"
    # Every "x.1" sub-requirement (roles and processes) is document-only.
    for r in range(1, 13):
        assert by_id[f"{r}.1"]["assessable"] == "no"


_BANNED = re.compile(r"\b(shall|should|must)\b", re.IGNORECASE)


def test_titles_are_short_own_words(by_id):
    titles = [c["title"] for c in by_id.values()]
    assert len(set(titles)) == len(titles), "titles must be distinct"
    for cid, c in by_id.items():
        t = c["title"]
        assert 0 < len(t) <= 90, cid
        assert not t.endswith("."), cid
        assert not _BANNED.search(t), cid
        assert not _HEADING_STYLE.search(t), (cid, t)


# Contract section 7.2 honesty words ("SoA" is case-sensitive; "ASV scan" only when negated).
_HONESTY = re.compile(r"\b(met|compliant|certified|certificates?|attestation|tamper-proof)\b"
                      r"|forensically sound|court-admissible|SOC 2 report", re.IGNORECASE)
_SOA = re.compile(r"\bSoA\b")
_ASV = re.compile(r"(?<!Not an )ASV scan")
# Titles are observation-style noun phrases, not "X is/are <verb>ed" headings.
_HEADING_STYLE = re.compile(r"\b(is|are|be|been)\b|(ed|kept)$", re.IGNORECASE)


def test_no_banned_output_words(doc):
    texts = [doc["alignment_note"], doc["attribution"], doc["licence_note"], *doc["verify_items"]]
    for c in doc["controls"]:
        texts += [c["title"], c["assess_note"]]
    for t in texts:
        assert not _HONESTY.search(t), t
        assert not _SOA.search(t), t
        assert not _ASV.search(t), t


def test_validates_against_json_schema():
    jsonschema = pytest.importorskip("jsonschema")  # noqa: F841
    doc = json.loads(PCI_FILE.read_text(encoding="utf-8"))
    assert X.validate_catalogue_doc(doc, X.load_catalogue_json_schema()) == []


def test_hub_refs_resolve():
    # Always runs: does not need jsonschema.
    problems = [p for p in X.validate_catalogues() if PCI_FILE.name in p or FRAMEWORK in p]
    assert problems == []


def test_loader_exposes_framework():
    cats = X.load_catalogues()
    assert FRAMEWORK in cats
    cat = cats[FRAMEWORK]
    assert set(cat["controls"]) == PRINCIPAL | SUBS | LEAVES
    assert X.resolve_control_id(FRAMEWORK, "6.3.3") == "6.3.3"
