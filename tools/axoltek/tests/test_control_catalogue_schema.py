# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Control catalogue schema ``axoltek.control-catalog/2`` (unit C1).

- Every file in data/controls/ with a catalogue schema validates against
  data/controls/control-catalog.schema.json; legacy /1 files still load.
- The NIST CSF 2.0 hub holds exactly the 106 CSF 2.0 subcategories.
- Every ``hub_refs`` value in every catalogue resolves in the hub.
- ``resolve_control_id`` / ``resolve_control`` follow ``aliases``.
Synthetic catalogues only (tmp_path); no network.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from axoltek.governance import crosswalk as X

pytest.importorskip("jsonschema")

CONTROLS = Path(__file__).resolve().parents[3] / "data" / "controls"
SCHEMA_FILE = CONTROLS / X.CATALOG_JSON_SCHEMA_FILE


def _catalogue_files():
    out = []
    for p in sorted(CONTROLS.glob("*.json")):
        if p.name == X.CATALOG_JSON_SCHEMA_FILE:
            continue
        doc = json.loads(p.read_text(encoding="utf-8-sig"))
        if doc.get("schema") in X.CATALOG_SCHEMAS:
            out.append(p)
    return out


CATALOGUE_FILES = _catalogue_files()

# CSF 2.0 subcategories (NIST CSWP 29, 2024-02-26). Withdrawn 1.1-era ids are absent.
_CSF_RANGES = {
    "GV.OC": range(1, 6), "GV.RM": range(1, 8), "GV.RR": range(1, 5), "GV.PO": range(1, 3),
    "GV.OV": range(1, 4), "GV.SC": range(1, 11),
    "ID.AM": (1, 2, 3, 4, 5, 7, 8), "ID.RA": range(1, 11), "ID.IM": range(1, 5),
    "PR.AA": range(1, 7), "PR.AT": (1, 2), "PR.DS": (1, 2, 10, 11), "PR.PS": range(1, 7),
    "PR.IR": range(1, 5),
    "DE.CM": (1, 2, 3, 6, 9), "DE.AE": (2, 3, 4, 6, 7, 8),
    "RS.MA": range(1, 6), "RS.AN": (3, 6, 7, 8), "RS.CO": (2, 3), "RS.MI": (1, 2),
    "RC.RP": range(1, 7), "RC.CO": (3, 4),
}
CSF_2_IDS = {f"{cat}-{n:02d}" for cat, nums in _CSF_RANGES.items() for n in nums}
ORIGINAL_HUB_IDS = {
    "GV.OC-01", "GV.RM-01", "GV.PO-01", "ID.AM-01", "ID.AM-02", "ID.RA-01", "PR.AA-01", "PR.AA-02",
    "PR.AA-03", "PR.AA-05", "PR.DS-01", "PR.DS-02", "PR.IR-01", "PR.PS-01", "DE.CM-01", "DE.AE-02",
    "RS.MA-01", "RC.RP-01", "GV.SC-07", "ID.RA-02", "ID.RA-08", "PR.AT-01", "PR.DS-11", "PR.PS-02",
    "PR.PS-04", "DE.CM-09", "RS.MI-01", "RS.CO-02",
}


def _schema():
    return json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))


def _v2_doc(**over):
    doc = {
        "schema": X.CATALOG_SCHEMA_V2, "framework": "SYN-FW", "title": "Synthetic framework", "version": "1",
        "source": "https://example.invalid/", "alignment_note": "Alignment indicator, not certification.",
        "attribution": "Synthetic test data.", "licence_note": "IDs only.", "title_policy": "own-words-paraphrase",
        "completeness": {"scope": "test", "expected_count": 2}, "allow_hub_inheritance": True,
        "verify_items": [], "last_reviewed": "2026-11-28",
        "controls": [
            {"id": "S-1", "title": "Patches applied promptly", "kind": "control", "nature": "technical",
             "assessable": "scan", "hub_refs": ["PR.PS-02"], "aliases": ["OLD-1", "OLDER-1"]},
            {"id": "S-2", "title": "Board oversight of risk", "kind": "control", "nature": "organisational",
             "assessable": "no", "hub_refs": []},
        ],
    }
    doc.update(over)
    return doc


def test_schema_file_is_valid_json_schema():
    import jsonschema
    jsonschema.Draft202012Validator.check_schema(_schema())


def test_catalogue_files_found():
    assert len(CATALOGUE_FILES) >= 15
    assert any(json.loads(p.read_text(encoding="utf-8-sig"))["schema"] == X.CATALOG_SCHEMA_V2
               for p in CATALOGUE_FILES)


@pytest.mark.parametrize("path", CATALOGUE_FILES, ids=lambda p: p.name)
def test_every_catalogue_validates(path):
    doc = json.loads(path.read_text(encoding="utf-8-sig"))
    assert X.validate_catalogue_doc(doc, _schema()) == []


def test_validate_catalogues_clean_on_shipped_data():
    assert X.validate_catalogues() == []


def test_v1_and_v2_both_load_with_defaults():
    cats = X.load_catalogues()
    schemas = {c["schema"] for c in cats.values()}
    assert X.CATALOG_SCHEMA_V2 in schemas
    for cat in cats.values():
        for entry in cat["controls"].values():
            assert entry["nature"] and entry["assessable"] in ("scan", "partial", "no")
            assert entry["kind"] and isinstance(entry["hub_refs"], list)
            assert isinstance(entry["aliases"], list)


def test_v1_file_gets_documented_defaults(tmp_path):
    (tmp_path / "legacy.json").write_text(json.dumps({
        "schema": X.CATALOG_SCHEMA_V1, "framework": "LEG", "title": "Legacy",
        "strategies": [{"id": "L-1", "title": "Old style entry"}]}), encoding="utf-8")
    cat = X.load_catalogues(tmp_path)["LEG"]
    e = cat["controls"]["L-1"]
    assert (e["nature"], e["assessable"], e["kind"], e["ref_status"]) == ("technical", "partial", "control", "verified")
    assert e["hub_refs"] == [] and e["aliases"] == [] and e["evidence_hint"] == []
    assert cat["allow_hub_inheritance"] is True and cat["schema"] == X.CATALOG_SCHEMA_V1


def test_hub_has_all_106_csf_subcategories():
    hub = X.load_catalogues()[X.HUB_FRAMEWORK]
    ids = set(hub["controls"])
    assert len(CSF_2_IDS) == 106
    assert ids == CSF_2_IDS, (sorted(CSF_2_IDS - ids), sorted(ids - CSF_2_IDS))
    assert ORIGINAL_HUB_IDS <= ids
    assert hub["is_hub"] is True and hub["schema"] == X.CATALOG_SCHEMA_V2
    functions = {e["function"] for e in hub["controls"].values()}
    assert functions == {"GOVERN", "IDENTIFY", "PROTECT", "DETECT", "RESPOND", "RECOVER"}
    assert len({e["category"] for e in hub["controls"].values()}) == 22
    for cid, e in hub["controls"].items():
        assert e["group"] == cid[:5]
        assert len(e["title"]) <= 90 and not e["title"].endswith(".")
        assert not re.search(r"\b(shall|should|must)\b", e["title"], re.I)


def test_every_hub_ref_resolves():
    cats = X.load_catalogues()
    hub = cats[X.HUB_FRAMEWORK]["controls"]
    for fw, cat in cats.items():
        for cid, e in cat["controls"].items():
            for ref in e["hub_refs"]:
                assert ref in hub, (fw, cid, ref)


def test_schema_rejects_bad_v2_entries():
    schema = _schema()
    assert X.validate_catalogue_doc(_v2_doc(), schema) == []
    bad = _v2_doc()
    bad["controls"][0]["title"] = "The entity shall patch systems."
    assert X.validate_catalogue_doc(bad, schema)
    bad = _v2_doc()
    bad["controls"][0]["title"] = "x" * 91
    assert X.validate_catalogue_doc(bad, schema)
    bad = _v2_doc()
    bad["controls"][0]["hub_refs"] = []  # scan-assessable needs a hub ref
    assert X.validate_catalogue_doc(bad, schema)
    bad = _v2_doc()
    bad["controls"][0]["assessable"] = "yes"
    assert X.validate_catalogue_doc(bad, schema)
    bad = _v2_doc()
    bad["controls"][0]["hub_refs"] = ["PR.PS-2"]
    assert X.validate_catalogue_doc(bad, schema)
    bad = _v2_doc(alignment_note="Fully compliant")
    assert X.validate_catalogue_doc(bad, schema)
    bad = _v2_doc()
    del bad["licence_note"]
    assert X.validate_catalogue_doc(bad, schema)
    bad = _v2_doc()
    bad["controls"][0]["title"] = "Patches applied."  # no trailing full stop
    assert X.validate_catalogue_doc(bad, schema)
    bad = _v2_doc(allow_hub_inheritance="false")
    assert X.validate_catalogue_doc(bad, schema)


def test_allow_hub_inheritance_default_and_opt_out(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps(_v2_doc(allow_hub_inheritance=False)), encoding="utf-8")
    assert X.load_catalogues(tmp_path)["SYN-FW"]["allow_hub_inheritance"] is False
    doc = _v2_doc()
    del doc["allow_hub_inheritance"]
    (tmp_path / "a.json").write_text(json.dumps(doc), encoding="utf-8")
    assert X.load_catalogues(tmp_path)["SYN-FW"]["allow_hub_inheritance"] is True
    # A malformed string must not silently become True on the loader path.
    (tmp_path / "a.json").write_text(json.dumps(_v2_doc(allow_hub_inheritance="false")), encoding="utf-8")
    with pytest.raises(X.CrosswalkError):
        X.load_catalogues(tmp_path)
    problems = X.validate_catalogues(tmp_path)
    assert any("allow_hub_inheritance" in p for p in problems)


@pytest.mark.parametrize("bad_alias", [["X"], {"a": 1}, "", "  ", 7])
def test_invalid_alias_reported_not_raised(tmp_path, bad_alias):
    doc = _v2_doc()
    doc["controls"][0]["aliases"] = [bad_alias]
    (tmp_path / "a.json").write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(X.CrosswalkError):
        X.load_catalogues(tmp_path)
    problems = X.validate_catalogues(tmp_path)  # must not raise TypeError
    assert any("invalid alias" in p for p in problems)


def test_validate_catalogues_ignores_directory_local_schema(tmp_path):
    # A permissive schema shipped inside the validated directory must not bypass checks.
    (tmp_path / X.CATALOG_JSON_SCHEMA_FILE).write_text("{}", encoding="utf-8")
    bad = _v2_doc()
    bad["controls"][0]["title"] = "The entity shall patch systems."
    (tmp_path / "a.json").write_text(json.dumps(bad), encoding="utf-8")
    assert any("controls/0/title" in p for p in X.validate_catalogues(tmp_path))
    # Explicit override is still possible when deliberately requested.
    assert not any("controls/0/title" in p for p in X.validate_catalogues(tmp_path, json_schema={}))


@pytest.mark.parametrize("path", CATALOGUE_FILES, ids=lambda p: p.name)
def test_every_catalogue_has_attribution_and_not_certification_note(path):
    # Mirrors test_control_catalogue_attribution for /1 and /2 files alike, so a
    # catalogue converted to /2 keeps the legal guard.
    doc = json.loads(path.read_text(encoding="utf-8-sig"))
    assert doc.get("source"), path.name
    assert doc.get("attribution"), path.name
    assert "not certification" in (doc.get("alignment_note") or ""), path.name
    for e in X._catalogue_entries(doc):
        assert len(e.get("title", "")) < 140, (path.name, e.get("id"))


def test_validate_catalogues_catches_unresolved_hub_ref_and_count(tmp_path):
    (tmp_path / "hub.json").write_text(json.dumps(_v2_doc(
        framework=X.HUB_FRAMEWORK, completeness={"scope": "t", "expected_count": 1},
        controls=[{"id": "PR.PS-02", "title": "Software kept current", "kind": "control", "nature": "technical",
                   "assessable": "scan", "hub_refs": ["PR.PS-02"]}])), encoding="utf-8")
    doc = _v2_doc(completeness={"scope": "t", "expected_count": 3})
    doc["controls"][0]["hub_refs"] = ["PR.PS-02", "DE.CM-01"]
    (tmp_path / "syn.json").write_text(json.dumps(doc), encoding="utf-8")
    problems = X.validate_catalogues(tmp_path)
    assert any("DE.CM-01" in p for p in problems)
    assert any("expected_count is 3" in p for p in problems)
    assert not any("PR.PS-02'" in p for p in problems)


def test_resolve_control_follows_aliases(tmp_path):
    (tmp_path / "syn.json").write_text(json.dumps(_v2_doc()), encoding="utf-8")
    cats = X.load_catalogues(tmp_path)
    assert cats["SYN-FW"]["aliases"] == {"OLD-1": "S-1", "OLDER-1": "S-1"}
    assert X.resolve_control_id("SYN-FW", "S-1", tmp_path) == "S-1"
    assert X.resolve_control_id("SYN-FW", "OLD-1", tmp_path) == "S-1"
    assert X.resolve_control_id("SYN-FW", " OLDER-1 ", tmp_path) == "S-1"
    assert X.resolve_control_id("SYN-FW", "NOPE", tmp_path) is None
    assert X.resolve_control_id("NOPE-FW", "S-1", tmp_path) is None
    assert X.resolve_control_id("SYN-FW", "", tmp_path) is None
    hit = X.resolve_control("SYN-FW", "OLD-1", catalogues=cats)
    assert hit["id"] == "S-1" and hit["resolved_via_alias"] is True and hit["requested_id"] == "OLD-1"
    assert hit["framework"] == "SYN-FW"
    direct = X.resolve_control("SYN-FW", "S-2", catalogues=cats)
    assert direct["resolved_via_alias"] is False and direct["assessable"] == "no"
    assert X.resolve_control("SYN-FW", "missing", catalogues=cats) is None
    # The returned entry is a copy; the catalogue is not mutated.
    hit["title"] = "changed"
    assert cats["SYN-FW"]["controls"]["S-1"]["title"] == "Patches applied promptly"


def test_resolve_against_shipped_hub():
    assert X.resolve_control_id(X.HUB_FRAMEWORK, "PR.PS-02") == "PR.PS-02"
    assert X.resolve_control_id(X.HUB_FRAMEWORK, "ID.AM-06") is None  # withdrawn in CSF 2.0


def test_alias_collisions_rejected(tmp_path):
    doc = _v2_doc()
    doc["controls"][1]["aliases"] = ["OLD-1"]
    (tmp_path / "a.json").write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(X.CrosswalkError):
        X.load_catalogues(tmp_path)
    doc = _v2_doc()
    doc["controls"][1]["aliases"] = ["S-1"]
    (tmp_path / "a.json").write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(X.CrosswalkError):
        X.load_catalogues(tmp_path)
    assert any("alias" in p for p in X.validate_catalogues(tmp_path))


def test_crosswalk_validator_accepts_alias_ids(tmp_path):
    (tmp_path / "syn.json").write_text(json.dumps(_v2_doc()), encoding="utf-8")
    (tmp_path / X.CROSSWALK_FILE).write_text(json.dumps({
        "schema": X.CROSSWALK_SCHEMA, "standards": [], "categories": {}, "counters": {},
        "checks": {"CHK-SYN": {"controls": {"SYN-FW": ["OLD-1", "BOGUS-9"]}}}}), encoding="utf-8")
    problems = X.validate_crosswalk(tmp_path)
    assert any("BOGUS-9" in p for p in problems)
    assert not any("OLD-1" in p for p in problems)
