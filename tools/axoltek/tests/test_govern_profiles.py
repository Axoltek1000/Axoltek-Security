# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Org profiles loader / validator / recommender tests (roadmap PROF, govern lane)."""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from axoltek import profiles as P
from axoltek.governance.crosswalk import load_catalogues


@pytest.fixture(scope="module")
def doc():
    return P.load_profiles()


def test_shipped_profiles_are_valid(doc):
    assert P.validate_profiles(doc) == []
    assert list(doc["profiles"]) == list(P.PROFILE_IDS)
    assert doc["defaultProfile"] == "home"


def test_schema_validation_runs_when_jsonschema_present(doc):
    pytest.importorskip("jsonschema")
    bad = copy.deepcopy(doc)
    bad["profiles"]["home"]["scanProfile"] = "Turbo"
    problems = P.validate_profiles(bad)
    assert any(p.startswith("schema:") and "scanProfile" in p for p in problems)


def test_validation_works_without_schema(doc):
    bad = copy.deepcopy(doc)
    bad["profiles"]["home"]["connectors"]["siem"] = True
    problems = P.validate_profiles(bad, schema_path=None)
    assert any("connectors must all be off" in p for p in problems)


@pytest.mark.parametrize("pid", ["home", "small-office", "smb"])
def test_connectors_off_for_small_profiles(doc, pid):
    assert not any(doc["profiles"][pid]["connectors"].values())


def test_every_profile_requires_two_person_containment_and_no_live_secret_checks(doc):
    for pid, prof in doc["profiles"].items():
        auto = prof["automation"]
        assert auto["containmentRequiresTwoApprovers"] is True, pid
        assert not auto.get("liveSecretVerification"), pid
        assert prof["llm"]["cloudOptIn"] is False, pid


@pytest.mark.parametrize("mutate, expected", [
    (lambda d: d["profiles"]["enterprise"]["automation"].update(containmentRequiresTwoApprovers=False), "two distinct approvers"),
    (lambda d: d["profiles"]["smb"]["automation"].update(containmentAvailable=True), "containment must not be available"),
    (lambda d: d["profiles"]["home"]["automation"].update(liveSecretVerification=True), "live secret verification"),
    (lambda d: d["profiles"]["home"]["automation"].update(autoPatchAssetClasses=["workstation", "domain-controller"]), "never-auto-touch"),
    (lambda d: d["profiles"]["home"]["automation"].update(autoPatchScope="none"), "auto-patch scope"),
    (lambda d: d["profiles"]["msp"]["automation"].update(maxTierDefault=2), "Tier 3 only"),
    (lambda d: d["profiles"]["home"]["checkDomains"].append("hack-back"), "not in checkDomainCatalogue"),
    (lambda d: d["neverAutoTouchAssetClasses"].remove("hypervisor"), "neverAutoTouchAssetClasses"),
    (lambda d: d["profiles"].pop("regulated"), "missing required profile 'regulated'"),
    (lambda d: d.update(defaultProfile="nope"), "defaultProfile"),
    (lambda d: d["profiles"]["enterprise"]["llm"].update(cloudOptIn=True), "cloud LLM"),
])
def test_safety_invariants_are_enforced(doc, mutate, expected):
    bad = copy.deepcopy(doc)
    mutate(bad)
    problems = P.validate_profiles(bad, schema_path=None)
    assert any(expected in p for p in problems), problems


def test_strict_load_raises(tmp_path, doc):
    bad = copy.deepcopy(doc)
    bad["profiles"]["home"]["connectors"]["edr"] = True
    f = tmp_path / "p.json"
    f.write_text(json.dumps(bad), encoding="utf-8")
    with pytest.raises(P.ProfileError):
        P.load_profiles(f)
    assert P.load_profiles(f, strict=False)["profiles"]["home"]["connectors"]["edr"] is True


def test_missing_and_malformed_files(tmp_path):
    with pytest.raises(P.ProfileError):
        P.load_profiles(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(P.ProfileError):
        P.load_profiles(bad)


def test_get_profile_returns_copy_with_id(doc):
    prof = P.get_profile("smb", doc)
    assert prof["id"] == "smb"
    assert "domain-controller" in prof["neverAutoTouchAssetClasses"]
    prof["checkDomains"].clear()
    assert doc["profiles"]["smb"]["checkDomains"]
    assert P.get_profile(None, doc)["id"] == "home"
    with pytest.raises(P.ProfileError):
        P.get_profile("nope", doc)


def test_list_profiles_order(doc):
    assert [p["id"] for p in P.list_profiles(doc)] == list(P.PROFILE_IDS)


def test_compliance_frameworks_exist_in_catalogues(doc):
    known = set(load_catalogues())
    for pid, prof in doc["profiles"].items():
        for fw in prof["complianceFrameworks"]:
            assert fw in known, f"{pid}: unknown framework {fw}"


def test_admin_pack_paths_exist(doc):
    root = Path(__file__).resolve().parents[3] / "docs" / "templates"
    for pid, prof in doc["profiles"].items():
        for rel in prof.get("adminPack", []):
            assert (root / rel).exists(), f"{pid}: admin pack path missing: {rel}"


@pytest.mark.parametrize("kwargs, expected", [
    (dict(seats=1, is_home=True), "home"),
    (dict(seats=0), "home"),
    (dict(seats=4, is_home=True), "home"),
    (dict(seats=8), "small-office"),
    (dict(seats=1, has_cloud=True), "small-office"),
    (dict(seats=15, has_ad=True), "smb"),
    (dict(seats=120, has_cloud=True), "smb"),
    (dict(seats=900), "enterprise"),
    (dict(seats=60, has_soc=True), "enterprise"),
    (dict(seats=40, regulated=True), "regulated"),
    (dict(seats=5000, regulated=True, has_soc=True), "regulated"),
    (dict(seats=30, is_msp=True), "msp"),
    (dict(seats="not-a-number"), "home"),
    (dict(seats=-5), "home"),
])
def test_recommend_profile(kwargs, expected):
    rec = P.recommend_profile(**kwargs)
    assert rec["profile"] == expected
    assert rec["reasons"]
    assert rec["profile"] in P.PROFILE_IDS
    assert all(a in P.PROFILE_IDS for a in rec["alternatives"])


@pytest.mark.parametrize("asset_class, kev, window, allowed", [
    ("workstation", True, True, True),
    ("workstation", False, True, False),
    ("workstation", True, False, False),
    ("server", True, True, False),
    ("domain-controller", True, True, False),
    ("backup-server", True, True, False),
    ("hypervisor", True, True, False),
    ("ot-ics", True, True, False),
])
def test_auto_patch_permission_home(doc, asset_class, kev, window, allowed):
    ok, reason = P.is_auto_patch_permitted(P.get_profile("home", doc), asset_class, kev, window)
    assert ok is allowed, reason


def test_auto_patch_never_for_enterprise(doc):
    ok, reason = P.is_auto_patch_permitted(P.get_profile("enterprise", doc), "workstation", True, True)
    assert not ok and "approval" in reason


def test_scan_defaults(doc):
    d = P.scan_defaults_for("home", doc)
    assert d["scanProfile"] == "Quick"
    assert d["connectorsEnabled"] == []
    assert d["maxTierDefault"] == 1
    e = P.scan_defaults_for("enterprise", doc)
    assert set(e["connectorsEnabled"]) == {"siem", "edr", "itsm", "notifications"}
    assert e["containmentAvailable"] is True


def test_cli(capsys):
    assert P._main(["validate"]) == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True
    assert P._main(["recommend", "--seats", "40", "--has-ad"]) == 0
    assert json.loads(capsys.readouterr().out)["profile"] == "smb"
    assert P._main(["show", "msp"]) == 0
    assert json.loads(capsys.readouterr().out)["deploymentMode"] == "distributed-sensors"


def test_review_never_auto_touch_cannot_be_trimmed_or_case_dodged():
    from axoltek.profiles import get_profile, is_auto_patch_permitted
    prof = get_profile("smb")
    prof["neverAutoTouchAssetClasses"] = ["ot-ics"]
    prof["automation"]["autoPatchAllowed"] = True
    prof["automation"]["autoPatchAssetClasses"] = ["hypervisor", "workstation"]
    assert is_auto_patch_permitted(prof, "hypervisor", True, True)[0] is False
    assert is_auto_patch_permitted(prof, " Domain-Controller ", True, True)[0] is False
    assert is_auto_patch_permitted(prof, "Workstation", True, True)[0] is True
    assert is_auto_patch_permitted(prof, "", True, True)[0] is False
