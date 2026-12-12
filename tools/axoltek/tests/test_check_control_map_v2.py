# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Check-control map v2 (unit C3; contract docs/CREDENTIALED-DEPTH-DESIGN.md 3.12, design-C 2.1/2.2).

Covers: the shipped map validates (every id resolves, aliases included; CSF + ISO/SOC2/PCI or an
``na`` reason on every mapping; no direct mapping onto assessable-"no" controls), glob resolution
and precedence, no fallback mapping, every contract check id and every ``check_id`` literal in
collector code is mapped, ``mapping_controls`` assurance handling, the auditor pack using the same
resolver, and the ``suggest_mappings`` maintainer tool (review CSV only, never the map).
All data here is synthetic; nothing touches the network.
"""
import ast
import copy
import csv
import io
import json
import re
from pathlib import Path

import pytest

from axoltek.governance import crosswalk as X
from axoltek.governance import suggest_mappings as SM
from axoltek.report import auditor_pack

TESTS = Path(__file__).resolve().parent
PKG = TESTS.parent
REPO = PKG.parents[1]
MAP_FILE = REPO / "data" / "check-control-map.json"
HARDENING_DIR = REPO / "data" / "hardening"

CONTRACT_KEYS = (
    ["cve-on-host", "credentialed-eol", "credentialed-inventory", "credentialed-os-patch-age",
     "credentialed-pending-updates"]
    + [f"AXH-WIN-{n:03d}" for n in range(1, 22)]
    + [f"AXH-LNX-{n:03d}" for n in range(1, 17)]
)


@pytest.fixture(scope="module")
def doc():
    return X.load_check_map(MAP_FILE)


@pytest.fixture(scope="module")
def cats():
    return X.load_catalogues()


def _synthetic_cats():
    """Tiny catalogue set in the load_catalogues() shape (ids are made up)."""
    def ctl(assessable, hub=()):
        return {"assessable": assessable, "hub_refs": list(hub), "title": "Synthetic control"}
    return {
        "NIST-CSF-2.0": {"controls": {"PR.T-01": ctl("scan", ["PR.T-01"]), "GV.T-01": ctl("no", ["GV.T-01"])},
                         "aliases": {}},
        "ISO-27001-2022": {"controls": {"A.9.1": ctl("scan", ["PR.T-01"]), "A.9.2": ctl("no", ["PR.T-01"])},
                           "aliases": {"A.OLD": "A.9.1"}},
        "SOC2-TSC": {"controls": {"CC9.9": ctl("partial", ["PR.T-01"])}, "aliases": {}},
        "PCI-DSS-4.0.1": {"controls": {"99.1": ctl("scan", ["PR.T-01"]), "99.2": ctl("partial", ["GV.T-01"])},
                          "aliases": {}},
        "GDPR": {"controls": {"Art.99": ctl("no", ["GV.T-01"])}, "aliases": {}},
    }


def _good_entry(**over):
    e = {"title": "Synthetic check", "assurance": "direct", "evidence_kind": "scan",
         "controls": {"NIST-CSF-2.0": ["PR.T-01"], "ISO-27001-2022": ["A.9.1"], "SOC2-TSC": ["CC9.9"],
                      "PCI-DSS-4.0.1": ["99.1"]},
         "na": {}}
    e.update(over)
    return e


def _doc_with(entries):
    return {"schema": X.CHECK_MAP_SCHEMA_V2, "version": "test", "mappings": entries}


# ------------------------------------------------------------------ shipped map
def test_shipped_map_is_v2_and_validates(doc, cats):
    assert doc["schema"] == "axoltek.check-control-map/2"
    assert X.validate_check_map(doc, catalogues=cats) == []


def test_every_mapping_has_csf_and_required_frameworks_or_na(doc):
    for key, entry in doc["mappings"].items():
        assert entry["controls"].get("NIST-CSF-2.0"), key
        for fw in X.CHECK_MAP_REQUIRED_FRAMEWORKS:
            has = bool(entry["controls"].get(fw))
            reason = (entry.get("na") or {}).get(fw, "")
            assert has != bool(reason.strip()), (key, fw)
        assert entry.get("assurance") in X.CHECK_MAP_ASSURANCE, key
        assert entry.get("evidence_kind") in X.CHECK_MAP_EVIDENCE_KINDS, key


def test_every_shipped_id_resolves_including_aliases(doc, cats):
    for key, entry in doc["mappings"].items():
        for section in ("controls", "supporting"):
            for fw, ids in (entry.get(section) or {}).items():
                for cid in ids:
                    assert X.resolve_control_id(fw, cid, catalogues=cats) is not None, (key, section, fw, cid)


def test_privacy_laws_are_supporting_only(doc):
    """A scan can never show that a privacy law is satisfied, so these frameworks never set status."""
    for key, entry in doc["mappings"].items():
        for fw in ("NZ-Privacy-Act-2020", "GDPR", "MX-LFPDPPP-2025"):
            assert fw not in entry["controls"], (key, fw)


def test_privacy_frameworks_are_used_where_sensible(doc):
    sup = doc["mappings"]["cve-on-host"]["supporting"]
    assert sup["NZ-Privacy-Act-2020"] == ["NZPA-IPP-5"]
    assert "Art.32(1)(b)" in sup["GDPR"] and "MX-SEC-MEASURES" in sup["MX-LFPDPPP-2025"]
    enc = doc["mappings"]["AXH-WIN-005"]["supporting"]
    assert "Art.32(1)(a)" in enc["GDPR"]


def test_contract_check_ids_have_exact_entries(doc):
    missing = [k for k in CONTRACT_KEYS if k not in doc["mappings"]]
    assert missing == []
    assert doc["mappings"]["cve-on-host"]["controls"]["ISO-27001-2022"] == ["A.8.8"]
    assert doc["mappings"]["credentialed-inventory"]["controls"]["ISO-27001-2022"] == ["A.5.9"]
    assert "SOC2-TSC" in doc["mappings"]["credentialed-inventory"]["na"]


def test_future_hardening_rules_fall_back_to_platform_glob(doc):
    assert X.resolve_check_mapping("AXH-WIN-099", doc)[0] == "AXH-WIN-*"
    assert X.resolve_check_mapping("AXH-LNX-123", doc)[0] == "AXH-LNX-*"
    assert X.resolve_check_mapping("AXH-WIN-004", doc)[0] == "AXH-WIN-004"


def test_existing_glob_families_still_resolve(doc):
    for cid, key in [("vuln-osv-GHSA-0000-0000-0000", "vuln-osv-*"),
                     ("secret-gitleaks-generic-api-key", "secret-gitleaks-*"),
                     ("prowler-s3_bucket_public_access", "prowler-*"),
                     ("tls-testssl-heartbleed", "tls-testssl-*"),
                     ("insecure-exposure-23", "insecure-exposure-*"),
                     ("D3-new_services", "D3-*"),
                     ("D3-new_ad_admins", "D3-new_ad_admins")]:
        assert X.resolve_check_mapping(cid, doc)[0] == key, cid


def test_map_file_is_plain_utf8_without_bom():
    raw = MAP_FILE.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf")
    json.loads(raw.decode("utf-8"))


# ------------------------------------------------------------------ resolver semantics
def test_resolution_exact_then_longest_glob_case_sensitive():
    m = {"a-*": {"controls": {"X": ["short"]}},
         "a-b-*": {"controls": {"X": ["long"]}},
         "a-b-c": {"controls": {"X": ["exact"]}},
         "a-?-z": {"controls": {"X": ["q"]}},
         "empty-*": {"controls": {}}}
    assert X.resolve_check_mapping("a-b-c", m)[0] == "a-b-c"
    assert X.resolve_check_mapping("a-b-d", m)[0] == "a-b-*"
    assert X.resolve_check_mapping("a-z", m)[0] == "a-*"
    assert X.resolve_check_mapping("A-B-D", m) == (None, {})
    assert X.resolve_check_mapping("empty-1", m) == (None, {})
    assert X.resolve_check_mapping("", m) == (None, {})
    assert X.resolve_check_mapping("zzz", m) == (None, {})


def test_equal_length_globs_tie_break_is_deterministic():
    m = {"ab*": {"controls": {"X": ["1"]}}, "a*c": {"controls": {"X": ["2"]}}}
    assert X.resolve_check_mapping("abc", m)[0] == "a*c"   # lexically smallest of the two 3-char globs
    assert X.resolve_check_mapping("abc", dict(reversed(list(m.items()))))[0] == "a*c"


def test_resolver_accepts_whole_document_or_mappings(doc):
    assert X.resolve_check_mapping("cve-on-host", doc)[0] == "cve-on-host"
    assert X.resolve_check_mapping("cve-on-host", doc["mappings"])[0] == "cve-on-host"


def test_mapping_controls_assurance_split():
    e = {"controls": {"F": ["1"]}, "supporting": {"G": ["2"]}}
    assert X.mapping_controls(e) == {"direct": {"F": ["1"]}, "supporting": {"G": ["2"]}, "na": {}}
    e2 = dict(e, assurance="supporting", supporting={"F": ["3"]})
    split = X.mapping_controls(e2)
    assert split["direct"] == {} and split["supporting"] == {"F": ["3", "1"]}
    assert X.mapping_controls(None) == {"direct": {}, "supporting": {}, "na": {}}


def test_controls_for_check_id_is_labelled(cats):
    out = X.controls_for_check_id("AXH-LNX-002", catalogues=cats)
    assert out["mapped"] and out["matched_key"] == "AXH-LNX-002"
    iso = [c for c in out["direct"] if c["framework"] == "ISO-27001-2022"]
    assert iso and iso[0]["canonical_id"] == "A.8.5" and iso[0]["title"]
    assert out["label"] == X.ALIGNMENT_LABEL
    none = X.controls_for_check_id("not-a-real-check", catalogues=cats)
    assert none["mapped"] is False and none["direct"] == [] and none["supporting"] == []


# ------------------------------------------------------------------ validator negatives (synthetic)
def test_validator_accepts_synthetic_good_map_and_aliases():
    cats = _synthetic_cats()
    good = _doc_with({"syn-1": _good_entry(),
                      "syn-*": _good_entry(controls={"NIST-CSF-2.0": ["PR.T-01"], "ISO-27001-2022": ["A.OLD"],
                                                     "SOC2-TSC": ["CC9.9"]},
                                           na={"PCI-DSS-4.0.1": "Not card-data evidence."},
                                           supporting={"GDPR": ["Art.99"]})})
    assert X.validate_check_map(good, catalogues=cats) == []


@pytest.mark.parametrize("mutate,needle", [
    (lambda e: e["controls"].pop("NIST-CSF-2.0"), "no direct NIST-CSF-2.0"),
    (lambda e: e["controls"].pop("PCI-DSS-4.0.1"), "PCI-DSS-4.0.1 needs controls or an 'na' reason"),
    (lambda e: e["na"].update({"SOC2-TSC": "x"}), "SOC2-TSC has both controls"),
    (lambda e: e["controls"]["ISO-27001-2022"].append("A.404"), "control 'A.404' not in ISO-27001-2022"),
    (lambda e: e["controls"]["ISO-27001-2022"].append("A.9.2"), "assessable 'no'"),
    (lambda e: e["controls"].update({"Made-Up-FW": ["1"]}), "unknown framework 'Made-Up-FW'"),
    (lambda e: e.update({"assurance": "strong"}), "assurance 'strong'"),
    (lambda e: e.update({"evidence_kind": "vibes"}), "evidence_kind 'vibes'"),
    (lambda e: e.pop("title"), "missing title"),
    (lambda e: e["controls"]["SOC2-TSC"].append("CC9.9"), "lists an id twice"),
    (lambda e: e["na"].update({"PCI-DSS-4.0.1": "  "}) or e["controls"].pop("PCI-DSS-4.0.1"), "needs a non-empty reason"),
    (lambda e: e["controls"].update({"GDPR": ["Art.99"]}), "GDPR may only appear under 'supporting'"),
    (lambda e: e.update({"assurance": "supporting"}), "no direct NIST-CSF-2.0"),
    (lambda e: e.update({"assurance": "supporting"}), "ISO-27001-2022 needs controls or an 'na' reason"),
])
def test_validator_rejects(mutate, needle):
    entry = _good_entry()
    entry["controls"] = copy.deepcopy(entry["controls"])
    entry["na"] = {}
    mutate(entry)
    problems = X.validate_check_map(_doc_with({"syn-1": entry}), catalogues=_synthetic_cats())
    assert any(needle in p for p in problems), problems


def test_validator_allows_assessable_no_as_supporting_only():
    entry = _good_entry(supporting={"ISO-27001-2022": ["A.9.2"]})
    assert X.validate_check_map(_doc_with({"syn-1": entry}), catalogues=_synthetic_cats()) == []
    # An entry-level assurance "supporting" demotes everything: the assessable-"no" control is
    # fine there, but the entry has no direct evidence, so the hub / required rules reject it
    # (contract 3.12: every mapping needs direct NIST-CSF-2.0 evidence).
    entry = _good_entry(assurance="supporting")
    entry["controls"] = dict(entry["controls"], **{"ISO-27001-2022": ["A.9.2"]})
    problems = X.validate_check_map(_doc_with({"syn-1": entry}), catalogues=_synthetic_cats())
    assert not any("assessable 'no'" in p for p in problems), problems
    assert any("no direct NIST-CSF-2.0" in p for p in problems), problems


def test_validator_requires_v2_schema_and_mappings():
    assert any("schema must be" in p for p in X.validate_check_map(
        {"schema": X.CHECK_MAP_SCHEMA_V1, "mappings": {"a": _good_entry()}}, catalogues=_synthetic_cats()))
    assert X.validate_check_map(_doc_with({}), catalogues=_synthetic_cats())[-1].startswith("'mappings'")


def test_load_check_map_rules(tmp_path):
    assert X.load_check_map(tmp_path / "missing.json")["mappings"] == {}
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"schema": "something/else", "mappings": {}}), encoding="utf-8")
    with pytest.raises(X.CrosswalkError):
        X.load_check_map(bad)
    v1 = tmp_path / "v1.json"
    v1.write_text(json.dumps({"schema": X.CHECK_MAP_SCHEMA_V1, "mappings": {"a": {"controls": {"F": ["1"]}}}}),
                  encoding="utf-8")
    assert X.load_check_map(v1)["mappings"]["a"]["controls"] == {"F": ["1"]}


# ------------------------------------------------------------------ no fallback; auditor pack uses the resolver
def test_auditor_pack_has_no_fallback_and_returns_direct_only():
    m = {"only-sup": {"controls": {}, "supporting": {"GDPR": ["Art.5(1)(f)"]}},
         "both": {"controls": {"ISO-27001-2022": ["A.8.8"]}, "supporting": {"GDPR": ["Art.5(1)(f)"]}}}
    assert auditor_pack.resolve_check_mapping("only-sup", m) == (None, {})
    assert auditor_pack.resolve_check_mapping("both", m) == ("both", {"ISO-27001-2022": ["A.8.8"]})
    assert auditor_pack.resolve_check_mapping("unknown", m) == (None, {})
    model = {"findings": [{"id": "F-1", "check_id": "only-sup"}, {"id": "F-2", "check_id": "both"},
                          {"id": "F-3", "check_id": "pass-something"}]}
    res = auditor_pack.build_control_index_full(model, m)
    assert [r["finding_id"] for r in res["entries"]] == ["F-2"]
    assert sorted(u["finding_id"] for u in res["unmapped_findings"]) == ["F-1", "F-3"]


def test_auditor_pack_supporting_only_glob_does_not_shadow_direct_glob():
    m = {"vuln-*": {"controls": {"NIST-CSF-2.0": ["ID.RA-01"]}},
         "vuln-osv-*": {"controls": {}, "supporting": {"GDPR": ["Art.32(1)(b)"]}}}
    assert auditor_pack.resolve_check_mapping("vuln-osv-1", m) == ("vuln-*", {"NIST-CSF-2.0": ["ID.RA-01"]})
    # The general resolver still sees the longer supporting-only glob (GUI shows it as supporting).
    assert X.resolve_check_mapping("vuln-osv-1", m)[0] == "vuln-osv-*"
    assert X.resolve_check_mapping("vuln-osv-1", m, direct_only=True)[0] == "vuln-*"
    # Entry-level assurance "supporting" is not direct either.
    m["vuln-osv-*"] = {"assurance": "supporting", "controls": {"NIST-CSF-2.0": ["ID.RA-02"]}}
    assert auditor_pack.resolve_check_mapping("vuln-osv-1", m)[0] == "vuln-*"


def test_auditor_pack_loads_shipped_v2_map():
    m = auditor_pack.load_check_control_map()
    assert "cve-on-host" in m and "AXH-WIN-*" in m
    key, direct = auditor_pack.resolve_check_mapping("AXH-WIN-001", m)
    assert key == "AXH-WIN-001" and "NIST-CSF-2.0" in direct and "GDPR" not in direct


# ------------------------------------------------------------------ every collector check id is mapped
_WRITER_CALLS = {"make_record", "append_check_result"}


def _str_values(node, names=None):
    """String constants a check-id expression can take; f-strings become globs ('*' per field)."""
    out = []
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        out.append(node.value)
    elif isinstance(node, ast.IfExp):
        out += _str_values(node.body, names) + _str_values(node.orelse, names)
    elif isinstance(node, ast.BoolOp):
        for v in node.values:
            out += _str_values(v, names)
    elif isinstance(node, ast.JoinedStr):
        out.append("".join(p.value if isinstance(p, ast.Constant) else "*" for p in node.values))
    elif isinstance(node, ast.Name) and names:
        for v in names.get(node.id, []):
            out += _str_values(v, None)
    return out


def collector_check_ids(root: Path):
    """({literal or pattern: [files]}, [unparseable files]) for every check id literal in collector code.

    Sources: dict literals keyed "check_id"; "check" keys in modules whose check_id value is read
    from a "check" field; names ending CHECK_ID; check_id= keywords; first argument of the
    check-results writers (make_record / append_check_result); local names assigned to string
    literals and then used as the check_id value.
    """
    found, broken = {}, []
    for py in sorted(root.rglob("*.py")):
        if "tests" in py.parts or "__pycache__" in py.parts:
            continue
        try:
            tree = ast.parse(py.read_text(encoding="utf-8"))
        except SyntaxError as exc:
            broken.append(f"{py.relative_to(root)}: {exc.msg} (line {exc.lineno})")
            continue
        names = {}
        for n in ast.walk(tree):
            if isinstance(n, ast.Assign):
                for t in n.targets:
                    if isinstance(t, ast.Name):
                        names.setdefault(t.id, []).append(n.value)
        vals, reads_check_field = [], False
        for n in ast.walk(tree):
            if isinstance(n, ast.Dict):
                for k, v in zip(n.keys, n.values):
                    if isinstance(k, ast.Constant) and k.value == "check_id":
                        vals += _str_values(v, names)
                        if any(isinstance(x, ast.Constant) and x.value == "check" for x in ast.walk(v)):
                            reads_check_field = True
            elif isinstance(n, ast.Call):
                fn = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", None)
                if fn in _WRITER_CALLS and n.args:
                    vals += _str_values(n.args[0])
                vals += [s for kw in n.keywords if kw.arg == "check_id" for s in _str_values(kw.value)]
            elif isinstance(n, ast.Assign):
                for t in n.targets:
                    if isinstance(t, ast.Name) and re.fullmatch(r"[A-Z_]*CHECK_ID", t.id):
                        vals += _str_values(n.value)
                    elif (isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant)
                          and t.slice.value == "check_id"):
                        vals += _str_values(n.value, names)      # rec["check_id"] = ...
                    elif isinstance(t, ast.Attribute) and t.attr == "check_id":
                        vals += _str_values(n.value, names)      # obj.check_id = ...
        if reads_check_field:
            for n in ast.walk(tree):
                if isinstance(n, ast.Dict):
                    for k, v in zip(n.keys, n.values):
                        if isinstance(k, ast.Constant) and k.value == "check":
                            vals += _str_values(v)
        for v in vals:
            if v.strip("*"):
                found.setdefault(v, []).append(str(py.relative_to(root)))
    return found, broken


def hardening_rule_ids():
    ids = []
    for f in sorted(HARDENING_DIR.glob("*.json")) if HARDENING_DIR.is_dir() else []:
        rules = json.loads(f.read_text(encoding="utf-8-sig")).get("rules") or []
        ids += [r["id"] for r in rules if isinstance(r, dict) and r.get("id")]
    return ids


def test_scanner_finds_known_collector_ids():
    found, _broken = collector_check_ids(PKG)
    for expected in ("cve-on-host", "credentialed-os-patch-age", "credentialed-pending-updates",
                     "os-patch-currency", "aws-root-mfa", "insecure-exposure-*", "D3-*", "D6-new-key",
                     "device-firmware-currency"):
        assert expected in found, expected


def test_every_collector_check_id_literal_is_mapped(doc):
    found, broken = collector_check_ids(PKG)
    unmapped = []
    for value, files in sorted(found.items()):
        sample = value.replace("*", "x1")
        if X.resolve_check_mapping(sample, doc)[0] is None:
            unmapped.append((value, files))
    for rid in hardening_rule_ids():
        if X.resolve_check_mapping(rid, doc)[0] is None:
            unmapped.append((rid, ["data/hardening"]))
    assert unmapped == [], f"check ids with no entry in data/check-control-map.json: {unmapped}"
    # A file that does not parse cannot be scanned, so its check ids are unverified.
    assert broken == [], f"cannot scan these modules for check ids (syntax errors): {broken}"


def test_scanner_on_synthetic_module(tmp_path):
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "c.py").write_text(
        'MY_CHECK_ID = "syn-const"\n'
        'def f(x, t):\n'
        '    c = "syn-a" if x else "syn-b"\n'
        '    out = {"check": "syn-field"}\n'
        '    rec = {"check_id": c, "asset_key": 1}\n'
        '    rec2 = {"check_id": f"syn-pre-{t}"}\n'
        '    rec3 = {"check_id": out.get("check")}\n'
        '    make_record("syn-writer", "run", "col")\n'
        '    rec["check_id"] = "syn-subscript"\n'
        '    t.check_id = "syn-attr"\n'
        '    return rec, rec2, rec3\n', encoding="utf-8")
    found, broken = collector_check_ids(pkg)
    assert broken == []
    assert set(found) == {"syn-const", "syn-a", "syn-b", "syn-field", "syn-pre-*", "syn-writer",
                          "syn-subscript", "syn-attr"}


# ------------------------------------------------------------------ suggest_mappings (review CSV only)
def test_suggest_uses_hub_overlap_and_skips_not_assessable():
    cats = _synthetic_cats()
    m = _doc_with({"syn-1": _good_entry(controls={"NIST-CSF-2.0": ["PR.T-01"], "ISO-27001-2022": ["A.9.1"],
                                                  "SOC2-TSC": ["CC9.9"], "PCI-DSS-4.0.1": ["99.1"]})})
    rows = SM.suggest(m, cats, "ISO-27001-2022")
    assert rows == [{"check_id": "syn-1", "framework": "ISO-27001-2022", "control_id": "A.9.1",
                     "control_title": "Synthetic control", "via_hub": "PR.T-01", "already_mapped": "direct"}]
    pci = SM.suggest(m, cats, "PCI-DSS-4.0.1")
    assert [r["control_id"] for r in pci] == ["99.1"]          # 99.2 shares no CSF id
    assert SM.suggest(m, cats, "Nope") == [] and SM.suggest(m, cats, "NIST-CSF-2.0") == []


def test_suggest_marks_new_candidates_on_real_data(doc, cats):
    rows = SM.suggest(doc, cats, "PCI-DSS-4.0.1")
    assert rows and {r["already_mapped"] for r in rows} <= {"direct", "supporting", "no"}
    assert any(r["already_mapped"] == "no" for r in rows)
    pci = cats["PCI-DSS-4.0.1"]["controls"]
    assert all(pci[r["control_id"]]["assessable"] != "no" for r in rows)


def test_suggest_csv_is_formula_safe():
    text = SM.rows_to_csv([{"check_id": "=cmd()", "framework": "+x", "control_id": "-1", "control_title": "@t",
                            "via_hub": "PR.T-01", "already_mapped": "no"}])
    row = next(csv.DictReader(io.StringIO(text)))
    assert row["check_id"] == "'=cmd()" and row["framework"] == "'+x" and row["control_id"] == "'-1"
    assert row["control_title"] == "'@t"


def test_suggest_main_writes_csv_and_never_the_map(tmp_path, capsys):
    map_copy = tmp_path / "check-control-map.json"
    map_copy.write_bytes(MAP_FILE.read_bytes())
    before = map_copy.read_bytes()
    out = tmp_path / "review.csv"
    assert SM.main(["--framework", "ISO-27001-2022", "--map", str(map_copy), "--out", str(out)]) == 0
    assert map_copy.read_bytes() == before
    rows = list(csv.DictReader(io.StringIO(out.read_text(encoding="utf-8-sig"))))
    assert rows and set(rows[0]) == set(SM.CSV_FIELDS)
    # Refuses to write onto the map (either the --map path or the shipped one) or a non-CSV file.
    assert SM.main(["--framework", "ISO-27001-2022", "--map", str(map_copy), "--out", str(map_copy)]) == 2
    assert map_copy.read_bytes() == before
    assert SM.main(["--framework", "ISO-27001-2022", "--out", str(tmp_path / "x.json")]) == 2
    assert SM.main(["--framework", "No-Such-FW", "--map", str(map_copy)]) == 2
    capsys.readouterr()
    assert SM.main(["--framework", "SOC2-TSC", "--map", str(map_copy), "--only-new"]) == 0
    printed = capsys.readouterr().out
    assert printed.startswith("check_id,") and ",direct" not in printed
