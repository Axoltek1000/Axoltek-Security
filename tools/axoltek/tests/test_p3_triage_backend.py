# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""P3 backend triage of the P2 open items: data-contract additions (catalogue deprecated / superseded_by /
id_migration / i18n, hardening-rule i18n), SUSE ecosystem names from the Linux collector, and the
model recommender using the non-deprecated profile check. Synthetic data only."""
import copy
import json
import shutil
from pathlib import Path

import pytest

from axoltek.governance import crosswalk as CW
from axoltek.patch import hardening_rules as HR
from axoltek.patch import linux_commands as LC

REPO = Path(__file__).resolve().parents[3]
CONTROLS = REPO / "data" / "controls"


def _doc(framework):
    for f in sorted(CONTROLS.glob("*.json")):
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
        except ValueError:
            continue
        if isinstance(d, dict) and d.get("framework") == framework:
            return f, d
    raise AssertionError(framework)


# ---- control catalogue schema additions ----

def test_schema_declares_deprecated_superseded_by_id_migration_and_i18n():
    s = CW.load_catalogue_json_schema()
    props = s["$defs"]["control_v2"]["properties"]
    for k in ("deprecated", "superseded_by", "i18n"):
        assert k in props
    assert "id_migration" in s["properties"]


def test_shipped_catalogues_still_validate():
    assert CW.validate_catalogues() == []


def test_i18n_map_validates_known_locales_only():
    _f, doc = _doc("PCI-DSS-4.0.1")
    good = copy.deepcopy(doc)
    good["controls"][0]["i18n"] = {"es": {"title": "Titulo sintetico"}, "zh-Hans": {"title": "Synthetic"}}
    assert CW.validate_catalogue_doc(good) == []
    bad = copy.deepcopy(doc)
    bad["controls"][0]["i18n"] = {"xx": {"title": "Synthetic"}}
    assert CW.validate_catalogue_doc(bad)
    bad2 = copy.deepcopy(doc)
    bad2["controls"][0]["i18n"] = {"fr": {"title": "x" * 91}}
    assert CW.validate_catalogue_doc(bad2)
    bad3 = copy.deepcopy(doc)
    bad3["controls"][0]["superseded_by"] = {"framework": "NZ-Privacy-Act-2020"}
    assert CW.validate_catalogue_doc(bad3)


def test_superseded_by_must_resolve(tmp_path):
    d = tmp_path / "controls"
    shutil.copytree(CONTROLS, d)
    f, doc = None, None
    for p in sorted(d.glob("*.json")):
        try:
            x = json.loads(p.read_text(encoding="utf-8"))
        except ValueError:
            continue
        if isinstance(x, dict) and x.get("framework") == "NZISM-NZPA":
            f, doc = p, x
    assert doc is not None
    dep = [c for c in doc["controls"] if c.get("superseded_by")]
    assert dep, "NZISM-NZPA keeps deprecated NZPA rows with superseded_by"
    dep[0]["superseded_by"] = {"framework": "NZ-Privacy-Act-2020", "id": "NZPA-IPP-99"}
    f.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    probs = CW.validate_catalogues(d)
    assert any("superseded_by" in p and "does not resolve" in p for p in probs), probs


# ---- hardening rule i18n (owner Q10) ----

def _rules_doc():
    return json.loads((REPO / "data" / "hardening" / "linux.json").read_text(encoding="utf-8"))


def test_hardening_rule_i18n_optional_and_validated():
    doc = _rules_doc()
    assert HR.validate_rules(doc) == []
    ok = copy.deepcopy(doc)
    ok["rules"][0]["i18n"] = {"de": {"title": "Synthetischer Titel", "fix": "Synthetischer Text"}}
    assert HR.validate_rules(ok) == []
    for bad_tr in ({"xx": {"title": "t"}}, {"de": {"test": "t"}}, {"de": {"title": "a\nb"}},
                   {"de": {"title": "x" * (HR.TITLE_MAX + 1)}}, {"de": "plain"}, ["de"]):
        bad = copy.deepcopy(doc)
        bad["rules"][0]["i18n"] = bad_tr
        assert HR.validate_rules(bad), bad_tr


# ---- SUSE ecosystem names from the Linux collector (P2 item B4 4c) ----

@pytest.mark.parametrize("osr,want", [
    ({"id": "sles", "version_id": "15.5", "pretty_name": "SUSE Linux Enterprise Server 15 SP5"},
     "SUSE:Linux Enterprise Server 15 SP5"),
    ({"id": "opensuse-leap", "version_id": "15.5", "pretty_name": "openSUSE Leap 15.5"}, "openSUSE:Leap 15.5"),
    ({"id": "opensuse-tumbleweed", "version_id": "20261101", "pretty_name": "openSUSE Tumbleweed"},
     "openSUSE:Tumbleweed"),
    ({"id": "sles", "version_id": "15.5", "pretty_name": ""}, None),
    ({"id": "debian", "version_id": "12"}, "Debian:12"),
])
def test_linux_collector_suse_ecosystem_matches_osv(osr, want):
    assert LC.osv_ecosystem(osr) == want


# ---- recommender uses meets_profile (no DeprecationWarning) ----

def test_recommender_does_not_call_deprecated_alias():
    src = (REPO / "tools" / "axoltek" / "router" / "recommender.py").read_text(encoding="utf-8")
    assert "is_model_compliant" not in src
    assert "meets_profile" in src


def test_counter_matrix_says_tamper_evident():
    txt = (REPO / "data" / "ai-readiness" / "counter-matrix.json").read_text(encoding="utf-8")
    assert "tamper-proof" not in txt.lower()


# ---- rematch: only a missing hardening module is "skipped"; any other import error fails the step (B6) ----

def _fake_import(name_to_fail, missing_name):
    import builtins
    real = builtins.__import__

    def fake(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "axoltek.patch" and fromlist and "hardening_rules" in fromlist:
            raise ModuleNotFoundError(f"No module named '{missing_name}'", name=missing_name)
        return real(name, globals, locals, fromlist, level)
    return fake


@pytest.mark.parametrize("missing,want_ok", [("axoltek.patch.hardening_rules", None), ("some_inner_dependency", False)])
def test_rematch_hardening_import_errors(tmp_path, monkeypatch, missing, want_ok):
    import builtins
    from axoltek.intel import host_vuln_match as HVM
    monkeypatch.setattr(builtins, "__import__", _fake_import("hardening_rules", missing))
    res = HVM.rematch_engagement(tmp_path)
    step = [s for s in res["steps"] if s["step"] == "hardening_rules"][0]
    assert step["ok"] is want_ok
    assert res["note_key"] == HVM.REMATCH_PARTIAL
