# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Privacy-law and NZISM catalogues (unit C2d).

Covers data/controls/nz-privacy-act-2020.json, gdpr.json, mx-lfpdppp-2025.json and
nzism.json against docs/CREDENTIALED-DEPTH-DESIGN.md sections 3.11 and 7.4:
ids, assessability, ref_status honesty, aliases / deprecations and that every id the
shipped check map uses for these frameworks still resolves. Shipped data only; no network.
"""
from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest

from axoltek.governance import crosswalk as X

ROOT = Path(__file__).resolve().parents[3]
CONTROLS = ROOT / "data" / "controls"
FILES = {
    "NZ-Privacy-Act-2020": "nz-privacy-act-2020.json",
    "GDPR": "gdpr.json",
    "MX-LFPDPPP-2025": "mx-lfpdppp-2025.json",
    "NZISM-NZPA": "nzism.json",
}
FORBIDDEN = re.compile(r"\b(compliant|compliance|certified|certificate|attestation|met)\b", re.I)


def _doc(fw):
    return json.loads((CONTROLS / FILES[fw]).read_text(encoding="utf-8-sig"))


def _ids(fw):
    return [c["id"] for c in _doc(fw)["controls"]]


@pytest.fixture(scope="module")
def cats():
    return X.load_catalogues()


# ---------------------------------------------------------------- common


@pytest.mark.parametrize("fw", sorted(FILES))
def test_v2_schema_valid_and_framework_key(fw):
    pytest.importorskip("jsonschema")
    doc = _doc(fw)
    assert doc["schema"] == X.CATALOG_SCHEMA_V2
    assert doc["framework"] == fw
    assert X.validate_catalogue_doc(doc) == []
    assert doc["completeness"]["expected_count"] == len(doc["controls"])
    assert "not certification" in doc["alignment_note"]


def test_no_cross_file_problems_for_these_catalogues():
    pytest.importorskip("jsonschema")
    # Isolated copy: hub + these four files only, so other units' work in progress cannot mask a problem.
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        for name in list(FILES.values()) + ["nist-csf-2.0.json", X.CATALOG_JSON_SCHEMA_FILE]:
            shutil.copy(CONTROLS / name, Path(td) / name)
        assert X.validate_catalogues(td) == []


@pytest.mark.parametrize("fw", sorted(FILES))
def test_titles_are_short_own_words_without_overclaim(fw):
    for c in _doc(fw)["controls"]:
        t = c["title"]
        assert 0 < len(t) <= 90 and not t.endswith("."), c["id"]
        assert not re.search(r"\b(shall|should|must)\b", t, re.I), c["id"]
        assert not FORBIDDEN.search(t), c["id"]
        assert not FORBIDDEN.search(c.get("assess_note", "")), c["id"]


@pytest.mark.parametrize("fw", sorted(FILES))
def test_scan_or_partial_rows_have_hub_refs(fw):
    for c in _doc(fw)["controls"]:
        if c["assessable"] in ("scan", "partial"):
            assert c["hub_refs"], c["id"]


# ---------------------------------------------------------------- NZ Privacy Act 2020


def test_nzpa_has_ipp_1_to_13_plus_3a_and_part6():
    expected = {f"NZPA-IPP-{n}" for n in range(1, 14)} | {"NZPA-IPP-3A"} | {
        "NZPA-P6-ASSESS", "NZPA-P6-NOTIFY-COMMISSIONER", "NZPA-P6-NOTIFY-INDIVIDUALS"}
    assert set(_ids("NZ-Privacy-Act-2020")) == expected
    assert len(_ids("NZ-Privacy-Act-2020")) == len(expected)


def test_nzpa_ipp3a_and_part6_are_marked_verify():
    by = {c["id"]: c for c in _doc("NZ-Privacy-Act-2020")["controls"]}
    ipp3a = by["NZPA-IPP-3A"]
    assert ipp3a["ref_status"] == "verify"
    assert "2025" in ipp3a["assess_note"] and "1 May 2026" in ipp3a["assess_note"]
    for pid in ("NZPA-P6-ASSESS", "NZPA-P6-NOTIFY-COMMISSIONER", "NZPA-P6-NOTIFY-INDIVIDUALS"):
        assert by[pid]["ref_status"] == "verify"
        assert re.fullmatch(r"NZPA-P6-[A-Z-]+", pid), "Part 6 ids must stay section-free"
        assert by[pid]["kind"] == "requirement"
    assert any("Privacy Amendment Act 2025" in v for v in _doc("NZ-Privacy-Act-2020")["verify_items"])


def test_nzpa_assessability_per_design():
    partial = {"NZPA-IPP-5", "NZPA-IPP-9", "NZPA-IPP-12"}
    for c in _doc("NZ-Privacy-Act-2020")["controls"]:
        assert c["assessable"] == ("partial" if c["id"] in partial else "no"), c["id"]


def test_nzpa_old_ids_resolve_in_both_frameworks(cats):
    for cid in ("NZPA-IPP-5", "NZPA-IPP-10"):
        assert X.resolve_control_id("NZ-Privacy-Act-2020", cid, catalogues=cats) == cid
        entry = cats["NZISM-NZPA"]["controls"][cid]
        assert entry["deprecated"] is True
        assert entry["superseded_by"] == {"framework": "NZ-Privacy-Act-2020", "id": cid}
    assert X.resolve_control_id("NZ-Privacy-Act-2020", "IPP5", catalogues=cats) == "NZPA-IPP-5"
    assert X.resolve_control_id("NZ-Privacy-Act-2020", "IPP-3A", catalogues=cats) == "NZPA-IPP-3A"


# ---------------------------------------------------------------- GDPR


GDPR_EXPECTED = {
    "Art.5(1)(f)", "Art.5(2)", "Art.24(1)", "Art.25(1)", "Art.25(2)", "Art.28(1)", "Art.28(3)(c)", "Art.29",
    "Art.30", "Art.32(1)(a)", "Art.32(1)(b)", "Art.32(1)(c)", "Art.32(1)(d)", "Art.32(2)", "Art.32(4)",
    "Art.33(1)", "Art.33(3)", "Art.33(5)", "Art.34(1)", "Art.35(1)", "Art.35(7)", "Art.37", "Art.44", "Art.46",
}


def test_gdpr_expanded_article_list():
    assert set(_ids("GDPR")) == GDPR_EXPECTED
    for cid in _ids("GDPR"):
        assert re.fullmatch(r"Art\.\d+(\(\d+\))?(\([a-z]\))?", cid), cid


def test_gdpr_old_ids_still_resolve(cats):
    # Art.25 -> Art.25(2) (by default, partial): its only check-map user is an exposed-endpoint finding,
    # which must not land on the assessable "no" design duty Art.25(1).
    for old, new in (("Art.25", "Art.25(2)"), ("Art.33", "Art.33(1)")):
        assert X.resolve_control_id("GDPR", old, catalogues=cats) == new
    for kept in ("Art.5(1)(f)", "Art.32(1)(a)", "Art.32(1)(b)", "Art.32(1)(c)", "Art.32(1)(d)"):
        assert X.resolve_control_id("GDPR", kept, catalogues=cats) == kept


def test_gdpr_regular_testing_is_partial_with_honest_note():
    by = {c["id"]: c for c in _doc("GDPR")["controls"]}
    row = by["Art.32(1)(d)"]
    assert row["assessable"] == "partial"
    assert "one test instance" in row["assess_note"]
    for cid in ("Art.33(1)", "Art.34(1)", "Art.30", "Art.35(1)", "Art.37"):
        assert by[cid]["assessable"] == "no"


# ---------------------------------------------------------------- Mexico LFPDPPP 2025


MX_EXPECTED = {"MX-PRINCIPLES", "MX-PRIVACY-NOTICE", "MX-SEC-MEASURES", "MX-BREACH-NOTICE", "MX-CONFIDENTIALITY",
               "MX-PROCESSOR", "MX-TRANSFERS", "MX-ARCO", "MX-RETENTION-BLOCKING"}


def test_mx_ids_refs_and_citation():
    doc = _doc("MX-LFPDPPP-2025")
    assert set(_ids("MX-LFPDPPP-2025")) == MX_EXPECTED
    assert "LFPDPPP (DOF 2025-03-20)" in doc["version"]
    assert "LFPDPPP (DOF 2025-03-20)" in doc["attribution"]
    for c in doc["controls"]:
        assert c["article_ref"] is None, c["id"]
        assert c["ref_status"] == "verify", c["id"]
        assert c["assessable"] == ("partial" if c["id"] in {"MX-SEC-MEASURES", "MX-CONFIDENTIALITY"} else "no")
    joined = " ".join(doc["verify_items"])
    assert "LGPDPPSO" in joined and "out of scope" in joined
    assert "21 March 2025" in joined


def test_mx_legacy_refs_are_labelled_abrogated():
    by = {c["id"]: c for c in _doc("MX-LFPDPPP-2025")["controls"]}
    refs = [r for c in by.values() for r in c["legacy_refs"]]
    assert {r["ref"] for r in refs} == {"LFPDPPP 2010 Art.19", "LFPDPPP 2010 Art.20", "LFPDPPP 2010 Art.21"}
    assert all(r["status"] == "abrogated 21 Mar 2025" for r in refs)
    assert by["MX-SEC-MEASURES"]["legacy_refs"][0]["ref"].endswith("Art.19")


# ---------------------------------------------------------------- NZISM


def test_nzism_version_recorded_and_ids_use_section_numbers():
    doc = _doc("NZISM-NZPA")
    assert doc["version"] == "NZISM-3.9"
    assert any("v3.9" in v for v in doc["verify_items"])
    for c in doc["controls"]:
        if c.get("deprecated"):
            assert c["id"].startswith("NZPA-IPP-")
            continue
        assert re.fullmatch(r"NZISM-\d{1,2}\.\d{1,2}", c["id"]), c["id"]
        sec = c["id"][len("NZISM-"):]
        # Numbering was checked against v3.8 + the v3.8->v3.9 change list only; the ref must not claim more.
        assert c["article_ref"] == f"NZISM section {sec} (numbering per v3.8; v3.9 to verify)", c["id"]
        changed = sec.startswith(("7.", "16.")) or sec in {"2.4", "10.8", "11.8", "18.2"}
        if changed:
            assert (c["ref_status"], c["confidence"]) == ("verify", "medium"), c["id"]
    assert any("not against the v3.9 table of contents" in v for v in doc["verify_items"])


def test_nzism_topics_sit_in_the_right_chapters():
    by = {c["id"]: c["title"].lower() for c in _doc("NZISM-NZPA")["controls"]}
    assert "transport layer security" in by["NZISM-17.4"]
    assert "logging" in by["NZISM-16.6"]
    assert "at rest" in by["NZISM-17.1"]
    assert "privileged" in by["NZISM-16.3"]
    assert "patching" in by["NZISM-12.4"]
    assert "standard operating environments" in by["NZISM-14.1"]
    assert "network management" in by["NZISM-18.1"]


def test_nzism_pre_v2_ids_still_resolve_and_migration_is_documented(cats):
    doc = _doc("NZISM-NZPA")
    migration = doc["id_migration"]
    assert set(migration) == {"NZISM-14.1", "NZISM-14.2", "NZISM-14.3", "NZISM-16.1", "NZISM-16.3",
                              "NZISM-17.1", "NZISM-18.1", "NZISM-20.1"}
    ids = set(_ids("NZISM-NZPA"))
    by = {c["id"]: c for c in doc["controls"]}
    for old, info in migration.items():
        assert X.resolve_control_id("NZISM-NZPA", old, catalogues=cats) == old
        assert info["now_see"] and set(info["now_see"]) <= ids
        for home in info["now_see"]:
            assert any(r["ref"] == old for r in by[home]["legacy_refs"]), (old, home)
    assert migration["NZISM-16.3"]["now_see"] == ["NZISM-17.4"]
    assert migration["NZISM-18.1"]["now_see"] == ["NZISM-17.1"]


def test_check_map_ids_for_these_frameworks_resolve(cats):
    cmap = json.loads((ROOT / "data" / "check-control-map.json").read_text(encoding="utf-8-sig"))
    unresolved = []
    for key, m in (cmap.get("mappings") or {}).items():
        for section in ("controls", "supporting"):
            for fw, ids in ((m or {}).get(section) or {}).items():
                if fw in FILES:
                    unresolved += [(key, fw, i) for i in ids if X.resolve_control_id(fw, i, catalogues=cats) is None]
    assert unresolved == []


def _check_map():
    return json.loads((ROOT / "data" / "check-control-map.json").read_text(encoding="utf-8-sig"))


def test_direct_check_map_ids_for_these_frameworks_are_assessable(cats):
    # Section 3.11 honesty rule: an assessable "no" control can never be gap_observed / no_gap_observed,
    # so a direct (controls) scan mapping onto one silently loses or contradicts the evidence.
    bad = []
    for key, m in (_check_map().get("mappings") or {}).items():
        for fw, ids in ((m or {}).get("controls") or {}).items():
            if fw not in FILES:
                continue
            for i in ids:
                rid = X.resolve_control_id(fw, i, catalogues=cats)
                entry = cats[fw]["controls"].get(rid) if rid else None
                if entry is not None and entry.get("assessable") not in ("scan", "partial"):
                    bad.append((key, fw, i, entry.get("assessable")))
    assert bad == []


# Reviewed (check key, NZISM id) pairs whose meaning matches the real v3.9 section of that number, so they
# may keep using an id that appears in nzism.json id_migration. Add a pair only after checking the section topic.
NZISM_MIGRATED_ID_ALLOWLIST = {
    # 16.3 = restricting privileged user access
    ("ad-adcs-esc1-template", "NZISM-16.3"),
    ("ad-dcsync-rights-nondefault", "NZISM-16.3"),
    ("ad-tier0-not-protected-users", "NZISM-16.3"),
    ("ad-gmsa-not-adopted", "NZISM-16.3"),
    ("ad-ldap-signing-not-required", "NZISM-16.3"),
    ("ad-ldap-channel-binding-not-enforced", "NZISM-16.3"),
    ("ad-ntlm-audit-not-enabled", "NZISM-16.3"),
    # 16.1 = identification, authentication and authorisation
    ("azure-appservice-basic-publishing-auth", "NZISM-16.1"),
    ("azure-storage-shared-key-enabled", "NZISM-16.1"),
    ("aws-iam-passrole-unscoped", "NZISM-16.1"),
    ("aws-iam-static-access-key-age", "NZISM-16.1"),
    ("aws-root-access-key-active", "NZISM-16.1"),
    # 18.1 = network management, including management interfaces
    ("edge-mgmt-interface-exposed", "NZISM-18.1"),
}


def test_check_map_does_not_use_migrated_nzism_ids_with_old_meanings():
    """Merge gate for the NZISM renumbering: no check may keep a pre-v2 NZISM id in its old meaning.

    The old ids now resolve to real, differently-themed sections (e.g. 16.3 TLS -> privileged access), so a
    stale mapping silently marks the wrong section. Re-point per nzism.json id_migration, for example
    CHK-TLS-OLD 16.3->17.4, CHK-BITLOCKER-MISSING 18.1->17.1, CHK-PASS-WEAK 14.1->16.1/16.7,
    CHK-PASS-REUSE / CHK-KERBEROAST 14.2->16.3/16.4, CHK-DMARC-MISSING 16.1->15.2,
    CHK-PORT-445 16.1->18.1/19.3, aicfg-* 14.3->14.1/14.4.
    """
    migration = _doc("NZISM-NZPA")["id_migration"]
    stale = []
    for key, m in (_check_map().get("mappings") or {}).items():
        for section in ("controls", "supporting"):
            for i in ((m or {}).get(section) or {}).get("NZISM-NZPA") or []:
                if i in migration and (key, i) not in NZISM_MIGRATED_ID_ALLOWLIST:
                    stale.append((key, i, "now_see " + "/".join(migration[i]["now_see"])))
    assert stale == [], f"{len(stale)} check-map NZISM ids still use pre-v2 meanings: {stale}"


def test_nzpa_header_no_more_confident_than_rows():
    doc = _doc("NZ-Privacy-Act-2020")
    assert doc["edition_date"] is None  # IPP3A commencement date is itself still ref_status verify
    # The editorial caveat stays in the catalogue but out of the displayed version (UAT: users saw the note).
    assert doc["version"] == "2020"
    assert "to verify" in doc["version_note"]


def test_mx_verify_items_do_not_claim_unimplemented_rendering():
    joined = " ".join(_doc("MX-LFPDPPP-2025")["verify_items"])
    assert "every row shows" not in joined
    assert "reports must label these rows '(article reference to be verified)'" in joined
