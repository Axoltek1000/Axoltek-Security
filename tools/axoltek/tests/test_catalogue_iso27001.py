# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""ISO/IEC 27001:2022 control catalogue (data/controls/iso-27001-2022.json), schema v2.

Unit C2a: completeness (exact Annex A + clause id set), the 17 ids older mappings
use, per-control v2 fields, the assessability guide (design C section 1.3) and
no-verbatim heuristics for the own-words titles.

The no-verbatim check compares salted SHA-256 fingerprints of each catalogue
title (whole title, any embedded 3+ word official title, and every 4-word run)
against fingerprints of the official Annex A and clause 4.1-10.2 short titles,
so this repository never has to contain the standard's wording (apart from a
few short, generic probe phrases in the self-tests). Both sides are normalised first,
including a UK/US spelling fold (-ise/-isation, licence, labelling), so a title
that differs from the official one only in spelling is still caught.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest

from axoltek.governance import crosswalk as X

CONTROLS = Path(__file__).resolve().parents[3] / "data" / "controls"
CATALOGUE = CONTROLS / "iso-27001-2022.json"
CHECK_MAP = CONTROLS.parent / "check-control-map.json"
FRAMEWORK = "ISO-27001-2022"

ANNEX_A_COUNTS = {5: 37, 6: 8, 7: 14, 8: 34}
CLAUSE_COUNTS = {4: 4, 5: 3, 6: 3, 7: 5, 8: 3, 9: 3, 10: 2}
EXPECTED_ANNEX = {f"A.{t}.{n}" for t, c in ANNEX_A_COUNTS.items() for n in range(1, c + 1)}
EXPECTED_CLAUSES = {f"{s}.{n}" for s, c in CLAUSE_COUNTS.items() for n in range(1, c + 1)}

#: IDs the v1 catalogue shipped; existing check maps and crosswalks rely on them.
LEGACY_IDS = {
    "A.5.15", "A.5.16", "A.5.17", "A.5.18", "A.5.23", "A.8.1", "A.8.2", "A.8.7", "A.8.8",
    "A.8.9", "A.8.12", "A.8.16", "A.8.20", "A.8.21", "A.8.22", "A.8.24", "A.8.26",
}

THEME_NATURE = {"5": {"organisational", "legal-process"}, "6": {"people"},
                "7": {"physical"}, "8": {"technical"}}

#: Design C 1.3 assessability guide: the only A.5 / A.6 / A.7 controls a scan can speak to.
#: A.5.21 departs from the design C 1.3 guide (which lists it as "no"): the check map
#: already maps ~21 supply-chain / AI-config checks directly to it, and contract 3.11
#: forbids direct evidence on an assessable-"no" control, so it is "partial".
NOT_NO_A5 = {"A.5.7", "A.5.9", "A.5.15", "A.5.16", "A.5.17", "A.5.18", "A.5.21", "A.5.23",
             "A.5.24", "A.5.25", "A.5.26", "A.5.27", "A.5.28", "A.5.30"}
#: The wording every assessable-"no" Annex A control uses (no hint of scan evidence).
STANDARD_NO_NOTE = "Outside technical scan; the organisation needs to evidence this"
NOT_NO_A6 = {"A.6.3", "A.6.7"}
NOT_NO_A7 = {"A.7.4", "A.7.10"}
#: A.8 controls the guide lists as scan or partial.
SCANNABLE_A8 = {f"A.8.{n}" for n in (*range(1, 10), 12, 15, 16, 17, *range(19, 25), 32)}

#: ISO/IEC 27002 attribute-table columns that must never be copied in.
FORBIDDEN_KEYS = {"control_type", "control_types", "security_properties", "information_security_properties",
                  "cybersecurity_concepts", "operational_capabilities", "security_domains", "attributes"}

#: Fingerprints of the official Annex A + clause short titles (plus a few common
#: alternate renderings), after _norm. Regenerate both sets if _norm changes.
_FP_SALT = "axoltek-iso27001-fp-v1:"
_OFFICIAL_TITLE_FPS = frozenset({
    "03f5ede59891270d", "046b413807786c9a", "067b92f74450af3d", "082efcc859c27dc0",
    "08f1d5ac6efb7e51", "0d6041c724b7a349", "0e86f21ee6988a2d", "0fb70a75a220d4da",
    "126d26597e8b3f3e", "12a7e41012149406", "12eb5fdd06f4093e", "14dff4a43c7840d8",
    "18ad3a6c03ec4592", "1bc10d851c35ad33", "1c24c3217d82c301", "1c2e895145aaadbc",
    "2097eb370a2d087f", "234d952e8c1b54a9", "238a2597412195ec", "2c3c5133f27d4d58",
    "2ebdd21dc4f86773", "2ec0f89d7f4ea1a5", "2f80f1998b2de2f8", "2ff252a0c51e4fb8",
    "344275c13b9c6e9b", "35475179a63f9020", "3a1b414e280a49a0", "3ba0c37541ac87f0",
    "3cdaa36245c8cb98", "4228d1395dd2d791", "4718e7637724eaad", "4784a4fcaa9f3e3e",
    "49fa9e3fe8b57217", "4b31d503eac1c013", "57a951ac8119ab68", "5c15c33366907fce",
    "605569c8aaf8c670", "616e9879afee23b3", "635caaafc1a3f3be", "674b4218b2d661db",
    "680da77c12ffcd02", "6b78388addf1d4fe", "6c78948127f615c6", "6d0916ec06119e07",
    "6fc845cb53224db4", "7041ab376e9cb396", "711904c6b14d496e", "719e8d6de63674be",
    "72847eeb50989e12", "7390f4aa7eee2b0d", "74798481c0347f68", "74b1bcba735298cd",
    "7a56c7dcacd115ad", "7affd1e5b3f32833", "7cd0966b686eef36", "7e850e06ee7e8bfe",
    "841724d9bb555cfb", "85278610c531d373", "8638535583d46309", "8735b16c04d95eb1",
    "887587b426148547", "898c865b9d139d7f", "8e8d4eccba255d2a", "9164cf79e9fdc148",
    "91b5e413b8b9185c", "94569412c3c5bc3a", "945c0dddb931c58d", "94fdaacfb10e25bc",
    "9608a0e0b97f262a", "97ae82fdfad8af0a", "996ddbbe6113f7fb", "9decc84eb7e32f87",
    "9e865b84971054b1", "a0ad54699a4bf754", "a316b23869f0f0e6", "a400aad4c99bfd50",
    "a5b021fefe5f57bb", "a8cb1b376196813a", "aae7f2a1f741c47e", "ab2e17a4e7f031e9",
    "abf02a32aa4ec679", "ae037e0f21753b95", "ae82e7b8b7c4b8e8", "b0d80a3f26223848",
    "b206bf3adea47739", "b237b3ded25b8fe0", "b34a87e0e075a384", "b4022dd18e315137",
    "b61909674865889a", "b781103617a80432", "b8a846a88ce4e2a8", "ba449950700fea3a",
    "bf2f609a10f26365", "bf39daf86442e70e", "c61ab0a47ae0b06b", "c6c7b8a94cb41123",
    "c7ba4e27c4cd4e36", "c84c80305217717a", "c94f0c1e70864070", "cccdc180d00af10b",
    "d46284118fbf6067", "d4f24724fbfa6006", "d5e59e01df47081f", "d84113f329ebac6d",
    "dac0215178afb581", "db0bba35273adc90", "e0cf06974c65bd2d", "e27b9193d5dbbb73",
    "e98919bfd28b169d", "ed8f3d40685b9ce2", "ee146d781b115062", "ee43f9cdbd8f7329",
    "ee67b2f3625d3330", "ef07698c37b00873", "f17dc9d782c1498b", "f48a0f98e0535007",
    "f79981059d946748", "f98505708e500fc3", "fb15b59fcf6b6ac3", "fbe4cc6b42a70128",
    "ffcf348a2d647f5d",
})
_OFFICIAL_SHINGLE_FPS = frozenset({
    "0065d3245aa0c86d", "00e6d014a16e2f36", "02df98a570ec02ac", "04fcceedd9afad62",
    "06e25020e8435863", "08cf3596575a690e", "09c00d5830b9faf1", "0c9d322a115dc1a2",
    "0dbefce526f35289", "0ff538e99b285acb", "167cbf9f00198425", "16894e115ac348d3",
    "171e515ff83636b6", "183608cc439bed18", "185594617a9a1835", "18ad3a6c03ec4592",
    "1b8ca103f24458cb", "1c2e895145aaadbc", "1f6a60e9481dfb71", "1fe76e3488731a8b",
    "2097eb370a2d087f", "2237dd1832a818b0", "23492a90665d1591", "2458cbd7a523dfd6",
    "2628bb8f4f897e4b", "27fde64cf24456fc", "2849b6a87c8e1aa3", "2a2c5955bbb3594c",
    "2aa6bafd3dbe1d34", "2e3cf2090cdba00b", "2e9ac2476e3719f9", "2f15b279adbb2bc3",
    "3024a8d26ee22bad", "31b23a9bfc5c74a7", "344275c13b9c6e9b", "350d518d58c6f145",
    "35475179a63f9020", "35ba4c92c7611ed3", "35edf9749235ecf0", "3789f933e3bcb8ff",
    "3880d92db145b2da", "3ae661efe3fbfe27", "3b96aa5531533bd3", "3bc2ad62ffe5f286",
    "3cdaa36245c8cb98", "3d4d066b59ff265d", "3e8303ad567d0567", "42b36a8f37386560",
    "42bdaab14e06f27f", "48cccedbd3c726a2", "4b31d503eac1c013", "4b6dfca37c78355e",
    "4ccb8f3340f5603a", "4cec2f0be9ae517d", "51296e3e02d909de", "56748284258da2cb",
    "56dbae14ed0d25ec", "5beb268848db5a70", "60407166d1f82708", "60601c53e40da347",
    "61303c31d48d931c", "6399872622dad990", "6b05e31d796bbb63", "6e8b82fb8e898ff6",
    "6ed563b6e4506c96", "70c0f372420d485d", "74798481c0347f68", "7a3861f16ad4a9f0",
    "7b5dea113109ea69", "7bc52e07b3fb6fcb", "7cdeab9b35a3fd12", "81935aa55ddc43b1",
    "81b865ae963ce2d8", "83dcd4a2f67f3234", "8458aa6e47a05b31", "876ff5b2d6d18c2f",
    "87f156bdc20ac341", "884fad9ab084af94", "8b71c21175d9ca54", "8bd2260b339d3112",
    "8f9b2d2bcf073b2c", "90c283c3fbad2fc9", "914965838b997007", "920a7cbc0b66fa3b",
    "931663d64b4b3063", "984c3f490f29590b", "9d4e26b8e5f43801", "a25faf706a8cd7ac",
    "a4497a3e9b8ebc2c", "a5ffe0ec71302616", "abad0b48fe62ffa1", "ae037e0f21753b95",
    "b1360f3e9c60ac1c", "b1b564b1d38c14d9", "b206bf3adea47739", "b2b31bbfb1320392",
    "b2b7c42f7607dd6a", "b498346f4113297d", "b54563613d1f935a", "b82fa7ad389098d1",
    "b8411affa2fa15d0", "b9dc8a2d3c93a1ef", "bb4b0078871b5e82", "bc42c0fee98b7fbf",
    "bf39daf86442e70e", "c2420632b964564e", "c333d5d833ff761b", "c3d6f738352a7f95",
    "c3f9b2fca3446c7b", "c3fd1271bbb3e111", "c5eefe18cbaf2079", "c65aac67751a71de",
    "c6af257889778ba6", "c73721cf369bc9b9", "c7461f697a6cdd83", "c7af0ce44c02f28c",
    "c7e872b740dc48d1", "c84c80305217717a", "c93d1c5947b8ce88", "cd90f5854a2c6200",
    "d03045761eb1fc63", "d2cafe7733af0f64", "d37775740b140b15", "d62e11005dcb6ac7",
    "d8cb7607824e8e57", "da8f45cb22dac4c1", "daf147ab998ea6eb", "dedf276f8cd49865",
    "e032d3c26a7960d3", "e057dbae8e2e698f", "e07ad35309a5d5d5", "e21f034b63046d3c",
    "e27b9193d5dbbb73", "e537a740627ad2eb", "e6d032819555121d", "ea0aa8de1890451c",
    "eab710c478bd763a", "edec23c23c970174", "ee67b2f3625d3330", "ee9a5da9bcf90b72",
    "ef9fe7f9a85f196a", "efa9d185a515c9bc", "f299571f73a41ffa", "f347eae59baaa98a",
    "f3673356b18b6be3", "f40179ad01808c8f", "f96a33e674800d3f", "f999ce0b55989794",
    "fa08f8b8cd577dce", "fa296a2cfce48623", "fb15b59fcf6b6ac3", "fb565964045ce483",
    "fe0773c6fcec1395", "ff9062316b01db7d",
})


#: UK -> US spelling folds applied before fingerprinting (ISO uses US spelling).
_SPELLING_FOLDS = (
    (re.compile(r"isation"), "ization"),
    (re.compile(r"\b(\w{2,})is(e|ed|es|ing)\b"), r"\1iz\2"),
    (re.compile(r"\blicenc(e|es|ed|ing)\b"), r"licens\1"),
    (re.compile(r"\b(\w+)ell(ing|ed)\b"), r"\1el\2"),
    (re.compile(r"iour\b"), "ior"),
)


def _norm(text: str) -> str:
    text = " ".join(re.sub(r"[^a-z0-9]+", " ", text.lower()).split())
    for pattern, repl in _SPELLING_FOLDS:
        text = pattern.sub(repl, text)
    return text


def _fp(text: str) -> str:
    return hashlib.sha256((_FP_SALT + text).encode("utf-8")).hexdigest()[:16]


def _verbatim_hits(title: str):
    words = _norm(title).split()
    hits = []
    if _fp(" ".join(words)) in _OFFICIAL_TITLE_FPS:
        hits.append(("whole title", title))
    # A complete official title of 3+ words embedded inside a longer title.
    for size in range(3, len(words)):
        for i in range(len(words) - size + 1):
            run = " ".join(words[i:i + size])
            if _fp(run) in _OFFICIAL_TITLE_FPS:
                hits.append(("embedded official title", run))
    for i in range(len(words) - 3):
        run = " ".join(words[i:i + 4])
        if _fp(run) in _OFFICIAL_SHINGLE_FPS:
            hits.append(("4-word run", run))
    return hits


@pytest.fixture(scope="module")
def doc():
    return json.loads(CATALOGUE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def controls(doc):
    return {c["id"]: c for c in doc["controls"]}


def test_schema_v2_and_metadata(doc):
    assert doc["schema"] == "axoltek.control-catalog/2"
    assert doc["framework"] == FRAMEWORK
    assert X.validate_catalogue_doc(doc) == []
    assert "not certification" in doc["alignment_note"]
    assert "ISO" in doc["attribution"] and "no ISO text is reproduced" in doc["attribution"]
    assert "not reproduced" in doc["licence_note"]
    assert doc["title_policy"] == "own-words-paraphrase"
    assert doc["allow_hub_inheritance"] is True
    assert doc["verify_items"] and all(isinstance(v, str) and v for v in doc["verify_items"])
    assert "Amd 1:2024" in doc["version"]
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", doc["last_reviewed"])


def test_exact_id_set(doc, controls):
    ids = [c["id"] for c in doc["controls"]]
    assert len(ids) == len(set(ids)), "duplicate control ids"
    assert set(ids) == EXPECTED_ANNEX | EXPECTED_CLAUSES
    assert len(EXPECTED_ANNEX) == 93 and len(EXPECTED_CLAUSES) == 23
    assert doc["completeness"]["expected_count"] == len(ids) == 116


def test_legacy_ids_kept(controls):
    for cid in LEGACY_IDS:
        assert cid in controls and controls[cid]["kind"] == "control"
        assert X.resolve_control_id(FRAMEWORK, cid) == cid


def test_annex_a_fields(controls):
    for cid in EXPECTED_ANNEX:
        c = controls[cid]
        theme, num = cid[2:].split(".")
        assert c["kind"] == "control"
        assert c["iso27002_ref"] == f"{theme}.{num}"  # numeric pointer only
        assert c["nature"] in THEME_NATURE[theme], cid
        assert c["assessable"] in {"scan", "partial", "no"}
        assert c["hub_refs"], cid
        assert c.get("assess_note")
        assert not FORBIDDEN_KEYS & set(c), cid


def test_clauses_are_pointers_only(controls):
    for cid in EXPECTED_CLAUSES:
        c = controls[cid]
        assert c["kind"] == "clause" and c["assessable"] == "no", cid
        assert c["nature"] == "organisational"
        assert c.get("iso27002_ref") is None
        assert "scan" not in c["evidence_hint"]


def test_assessability_follows_design_guide(controls):
    def not_no(prefix):
        return {cid for cid, c in controls.items() if cid.startswith(prefix) and c["assessable"] != "no"}

    assert not_no("A.5.") == NOT_NO_A5
    assert not_no("A.6.") == NOT_NO_A6
    assert not_no("A.7.") == NOT_NO_A7
    for cid in NOT_NO_A6 | NOT_NO_A7:
        assert controls[cid]["assessable"] == "partial"
    for cid in SCANNABLE_A8:
        assert controls[cid]["assessable"] in {"scan", "partial"}, cid
    assert controls["A.8.32"]["assessable"] == "partial"
    for n in range(25, 32):
        assert controls[f"A.8.{n}"]["assessable"] in {"partial", "no"}


def test_no_assessable_controls_never_claim_scan_evidence(controls):
    for cid, c in controls.items():
        if c["assessable"] == "no":
            assert "scan" not in c["evidence_hint"], cid


def test_no_assessable_notes_never_suggest_scan_evidence(controls):
    for cid, c in controls.items():
        if c["assessable"] != "no":
            continue
        note = c["assess_note"]
        assert note == STANDARD_NO_NOTE or not re.search(r"\b(show|shows|hint|hints)\b", note, re.I), cid
        if c["kind"] == "control":
            assert note == STANDARD_NO_NOTE, cid


def test_check_map_direct_evidence_never_targets_no_controls(controls):
    """Contract 3.11 honesty rule: a direct (`controls`) check mapping must land on a
    control a scan can speak to, never on an assessable-"no" one."""
    check_map = json.loads(CHECK_MAP.read_text(encoding="utf-8"))
    bad = {}
    for check_id, mapping in check_map["mappings"].items():
        for cid in (mapping.get("controls") or {}).get(FRAMEWORK, []):
            resolved = X.resolve_control_id(FRAMEWORK, cid) or cid
            c = controls.get(resolved)
            assert c is not None, f"{check_id}: unknown {FRAMEWORK} id {cid}"
            if c["assessable"] == "no":
                bad.setdefault(resolved, []).append(check_id)
    assert bad == {}


def test_titles_own_words_rules(doc):
    titles = [c["title"] for c in doc["controls"]]
    assert len(set(map(_norm, titles))) == len(titles), "titles must be distinct"
    for t in titles:
        assert 0 < len(t) <= 90, t
        assert not re.search(r"\b(shall|should|must)\b", t, re.I), t
        assert not t.endswith("."), t
        assert "information security" not in t.lower(), t
        assert "iso" not in _norm(t).split(), t


def test_titles_not_verbatim_official_titles(doc):
    hits = {c["id"]: _verbatim_hits(c["title"]) for c in doc["controls"]}
    assert {k: v for k, v in hits.items() if v} == {}


def test_fingerprint_heuristic_detects_reuse():
    # Guard the guard: a title built from an official short title must be caught.
    # The probe is a generic phrase that is also an official short title.
    assert _verbatim_hits("Threat intelligence")
    assert _verbatim_hits("Segregation of duties for admin staff")
    assert _verbatim_hits("Totally original wording for a control") == []


def test_fingerprint_heuristic_covers_clauses_and_spelling():
    # Clause titles are fingerprinted too (generic one-word clause title as probe).
    assert _verbatim_hits("Competence")
    # A UK-spelling variant folds to the same fingerprint as the US original.
    assert _norm("Organisation licence labelling") == _norm("Organization license labeling")
    assert _norm("Synchronisation") == _norm("Synchronization")
    assert _verbatim_hits("Clock synchronisation")


def test_hub_refs_resolve_and_catalogues_validate():
    problems = [p for p in X.validate_catalogues(CONTROLS) if "iso-27001-2022" in p]
    assert problems == []


def test_crosswalk_iso_ids_resolve():
    problems = [p for p in X.validate_crosswalk(CONTROLS) if FRAMEWORK in p]
    assert problems == []
    for cid in ("A.5.21", "A.8.15", "A.8.17", "A.8.25", "A.8.28"):
        assert X.resolve_control_id(FRAMEWORK, cid) == cid
