# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Model licence gate (legal review section 2.6, owner decision D8 resolved by engineering).

Every catalogue model records its maker's licence, a machine-readable ``commercial_use`` value and a plain note; the
built-in policy profiles (all meant for business or government use) refuse non-commercial, research-only and
unrecorded licences; the hardware recommender never recommends or offers such a model; the GUI shows the licence and a
one-line note next to each recommended model.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from axoltek.bootstrap.profiler import GpuDevice, HardwareProfile
from axoltek.router.policy import (COMMERCIAL_USE_VALUES, PolicyProfile, can_pull_model, can_select_model,
                                   load_policy_profiles, model_commercial_use)
from axoltek.router.recommender import load_model_catalog, recommend_models

REPO = Path(__file__).resolve().parents[3]
CATALOG = load_model_catalog()
BY_ID = {m["id"]: m for m in CATALOG}
INV = json.loads((REPO / "data" / "legal" / "third-party-inventory.json").read_text(encoding="utf-8"))
PROFILES = load_policy_profiles()
NONCOMMERCIAL = sorted(m["id"] for m in CATALOG if m["commercial_use"] == "non-commercial-only")


def _hw(vram_per_gpu: float, n: int, ram: float) -> HardwareProfile:
    return HardwareProfile(os_name="Linux", cpu_model="x", cpu_logical_cores=32, cpu_physical_cores=16,
                           ram_total_gb=ram, ram_available_gb=ram * 0.8, disk_free_gb=4000.0,
                           gpus=[GpuDevice("H100 80GB", "NVIDIA", vram_per_gpu)] * n)


HW_FIXTURES = [_hw(8.0, 1, 16.0), _hw(24.0, 1, 64.0), _hw(24.0, 2, 128.0), _hw(80.0, 2, 256.0), _hw(80.0, 8, 1024.0)]


# ------------------------------------------------------------------------------------------------ catalogue data
def test_every_model_has_licence_fields():
    for m in CATALOG:
        assert m["commercial_use"] in COMMERCIAL_USE_VALUES, m["id"]
        assert m["license"].strip() and m["license"] != "Commercial SaaS", m["id"]
        assert m["licenseUrl"].startswith("https://"), m["id"]
        assert m["license_class"], m["id"]
        note = m["license_note"]
        assert 20 <= len(note) <= 240 and "\n" not in note, (m["id"], note)   # one plain line
        if m.get("acceptable_use"):
            assert m["acceptable_use_url"].startswith("https://"), m["id"]


def test_catalogue_matches_the_reviewed_inventory():
    inv = {e["id"]: e for e in INV["models"]}
    for m in CATALOG:
        assert inv[m["id"]]["licence_class"] == m["license_class"], m["id"]
        if m["commercial_use"] == "non-commercial-only":
            assert inv[m["id"]]["conflict"] == "restricted", m["id"]
            assert m["license_class"] in ("noncommercial", "research_only"), m["id"]


@pytest.mark.parametrize("mid,licence,use", [
    ("command-a:111b", "CC-BY-NC-4.0", "non-commercial-only"),
    ("mistral-large:123b", "Mistral-Research-License", "non-commercial-only"),
    ("deepseek-v3:671b", "DeepSeek-Model-License", "restricted"),
    ("deepseek-r1:70b", "MIT AND Llama-3.3-Community", "restricted"),
    ("deepseek-r1:32b", "MIT AND Apache-2.0", "allowed"),
    ("deepseek-r1:8b", "MIT AND Apache-2.0", "allowed"),
    ("nemotron:70b", "NVIDIA-Open-Model-License AND Llama-3.1-Community", "restricted"),
    ("llama4:scout", "Llama-4-Community", "restricted"),
    ("llama4:maverick", "Llama-4-Community", "restricted"),
    ("gemma3:27b", "Gemma-Terms", "restricted"),
    ("qwen2.5:72b", "Qwen-License", "restricted"),
    ("qwen2.5-coder:7b", "Apache-2.0", "allowed"),
    ("qwen3:235b", "Apache-2.0", "allowed"),
    ("phi4:14b", "MIT", "allowed"),
])
def test_licence_labels_match_the_makers(mid, licence, use):
    assert (BY_ID[mid]["license"], BY_ID[mid]["commercial_use"]) == (licence, use)


def test_mistral_large_points_at_the_licence_not_a_news_page():
    assert BY_ID["mistral-large:123b"]["licenseUrl"] == "https://mistral.ai/licenses/MRL-0.1.md"
    assert BY_ID["mistral-large:123b"]["license_class"] == "research_only"


def test_llama4_is_not_eu_aligned_and_carries_its_eu_restriction():
    for mid in ("llama4:scout", "llama4:maverick"):
        assert "eu-aligned" not in BY_ID[mid]["policyTags"]
        assert BY_ID[mid]["license_restrictions"] == ["eu-domiciled-multimodal"]
        assert "700 million" in BY_ID[mid]["license_note"] and "EU" in BY_ID[mid]["license_note"]


def test_unverified_and_low_refusal_models_are_gone_from_defaults():
    raw = (REPO / "data" / "model-catalog.json").read_text(encoding="utf-8")
    assert "pentester" not in raw.lower()
    assert "low-refusal" not in raw.lower()
    assert "pentest-domain" not in raw
    rec_src = (REPO / "tools" / "axoltek" / "router" / "recommender.py").read_text(encoding="utf-8")
    assert "low-refusal" not in rec_src and "pentest-domain" not in rec_src
    for mid in ("hermes3:8b", "hermes3:70b"):
        assert BY_ID[mid]["recommend_by_default"] is False
    # The deepseek 8b entry no longer claims the Llama-based distill's alias (its licence would differ).
    assert all("Llama" not in a for a in BY_ID["deepseek-r1:8b"]["aliases"])
    grounding = (REPO / "tools" / "Invoke-EnvironmentGrounding.ps1").read_text(encoding="utf-8")
    assert "pentester-64k" not in grounding and "hermes3" not in grounding and "unisast" not in grounding


# ------------------------------------------------------------------------------------------------ profiles
def test_every_built_in_profile_refuses_noncommercial_and_research_only():
    assert NONCOMMERCIAL == ["command-a:111b", "mistral-large:123b"]
    for pid, prof in PROFILES.items():
        assert "non-commercial-only" not in prof.allowed_commercial_use, pid
        assert {"noncommercial", "research_only"} <= set(prof.excluded_license_classes), pid
        # Only Default admits a model the person names that is not in the catalogue (licence not recorded).
        if pid != "unrestricted":
            assert "unverified" in prof.excluded_license_classes, pid
            assert "unverified" not in prof.allowed_commercial_use, pid
        for mid in NONCOMMERCIAL:
            ok, reason = prof.meets_profile(BY_ID[mid])
            assert not ok and "licence" in reason, (pid, mid, reason)


@pytest.mark.parametrize("pid", ["unrestricted", "five-eyes-gov", "eu-regulated"])
def test_noncommercial_models_cannot_be_selected_or_downloaded(pid):
    for mid in NONCOMMERCIAL:
        assert not can_pull_model(pid, mid)[0]
        assert not can_select_model(pid, mid, provider="ollama")[0]
        assert not can_select_model(pid, mid, provider="openai_compat", endpoint_url="http://10.0.0.20:8000")[0]
        # also by HuggingFace alias
        for alias in BY_ID[mid]["aliases"]:
            assert not can_select_model(pid, alias, provider="openai_compat", endpoint_url="http://10.0.0.20:8000")[0]


def test_eu_profile_refuses_llama4_but_five_eyes_allows_it():
    for mid in ("llama4:scout", "llama4:maverick"):
        ok, reason = PROFILES["eu-regulated"].meets_profile(BY_ID[mid])
        assert not ok
        assert PROFILES["five-eyes-gov"].meets_profile(BY_ID[mid])[0]
    # The restriction alone refuses it, even if a catalogue re-added the eu-aligned tag.
    tagged = dict(BY_ID["llama4:scout"], policyTags=BY_ID["llama4:scout"]["policyTags"] + ["eu-aligned"])
    ok, reason = PROFILES["eu-regulated"].meets_profile(tagged)
    assert not ok and "eu-domiciled-multimodal" in reason


def test_missing_licence_record_fails_closed_in_profiles_from_files(tmp_path):
    model = {"id": "x", "provider": "ollama", "origin": "USA", "policyTags": ["five-eyes-aligned"]}
    assert model_commercial_use(model) == "unverified"
    ok, reason = PROFILES["five-eyes-gov"].meets_profile(model)
    assert not ok and "no verified licence record" in reason
    # A profile file written before the gate existed gets the safe default.
    p = tmp_path / "profiles.json"
    p.write_text(json.dumps({"profiles": {"old": {"name": "old", "requiredTags": [], "allowedProviders": ["ollama"],
                                                    "allowedEndpoints": []}}}), encoding="utf-8")
    old = load_policy_profiles(str(p))["old"]
    assert not old.meets_profile(model)[0]
    assert not old.meets_profile(BY_ID["command-a:111b"])[0]
    assert old.meets_profile(BY_ID["phi4:14b"])[0]
    # Only a profile built in code without a gate ignores licences (tests and internal tools).
    bare = PolicyProfile(id="b", name="b", description="", prohibited_origins=[], required_tags=[],
                         allowed_providers=[], allowed_endpoints=[])
    assert bare.meets_profile(model)[0]


def test_uncatalogued_model_reason_is_accurate():
    ok, reason = can_select_model("five-eyes-gov", "mystery:7b")
    assert not ok
    assert "catalog-verified" not in reason and "have been reviewed" not in reason
    assert "self-assessed, not legal advice" in reason
    # Default allows a named, uncatalogued model, but never says its licence was checked.
    ok, reason = can_select_model("unrestricted", "mystery:7b")
    assert ok and "licence are not recorded" in reason and "check the maker's licence" in reason
    # ... and never recommends one (the recommender only offers catalogue models with a recorded licence).
    for hw in HW_FIXTURES:
        res = recommend_models(hw=hw, policy_id="unrestricted", active_cloud_providers=[])
        for rec in res["recommendations"].values():
            for o in [rec] + rec["alternatives"]:
                assert BY_ID[o["model_id"]]["commercial_use"] in ("allowed", "restricted"), o["model_id"]


# ------------------------------------------------------------------------------------------------ name variants
#: Other spellings of the non-commercial / research-only weights (same digest on ollama.com, or the renamed HF org).
NC_VARIANTS = [
    "command-a", "command-a:latest", "command-a:111b-03-2025-q4_K_M", "COMMAND-A:Latest",
    "registry.ollama.ai/library/command-a:111b", "CohereLabs/c4ai-command-a-03-2025",
    "hf.co/CohereLabs/c4ai-command-a-03-2025:Q4_K_M",
    "mistral-large", "mistral-large:latest", "mistral-large:123b-instruct-2411-q4_K_M", "mistral-large:123b-instruct-2407",
    "mistralai/Mistral-Large-Instruct-2411:Q4_K_M",
    # uncatalogued but well-known non-commercial families (catalogue restrictedFamilies)
    "command-r", "command-r:35b", "command-r-plus:104b", "command-r7b:7b", "aya-expanse:32b", "aya:35b",
    "codestral:22b", "CohereLabs/c4ai-command-r7b-12-2024", "mistralai/Codestral-22B-v0.1",
]


@pytest.mark.parametrize("pid", sorted(PROFILES))
@pytest.mark.parametrize("name", NC_VARIANTS)
def test_noncommercial_weights_are_refused_under_every_spelling(pid, name):
    ok_s, why_s = can_select_model(pid, name, provider="ollama")
    assert not ok_s, (pid, name, why_s)
    ok_p, _ = can_pull_model(pid, name)
    assert not ok_p, (pid, name)


def test_variant_names_resolve_to_the_catalogued_entry():
    from axoltek.router.policy import find_catalog_model
    assert find_catalog_model("command-a:latest", CATALOG) is None          # exact lookup unchanged (availability)
    for name, want in [("command-a:latest", "command-a:111b"), ("mistral-large", "mistral-large:123b"),
                       ("mistral-large:123b-instruct-2411-q4_K_M", "mistral-large:123b"),
                       ("hf.co/CohereLabs/c4ai-command-a-03-2025:Q4_K_M", "command-a:111b"),
                       ("llama3.3:70b-instruct-q4_K_M", "llama3.3:70b"), ("nomic-embed-text", "nomic-embed-text:latest"),
                       ("hermes3:latest", "hermes3:8b"), ("hermes3:70b-llama3.1-q4_0", "hermes3:70b")]:
        got = find_catalog_model(name, CATALOG, match_variants=True)
        assert got is not None and got["id"] in (want, "hermes3:70b" if want == "hermes3:8b" else want), (name, got)
    # an unlisted size of a family with only business-use sizes stays uncatalogued (Default warns, others refuse)
    assert find_catalog_model("qwen2.5-coder:1.5b", CATALOG, match_variants=True) is None
    # ':latest' of a multi-size family takes the most restrictive size (fail closed)
    got = find_catalog_model("deepseek-r1:latest", CATALOG, match_variants=True)
    assert got["commercial_use"] == "restricted"


def test_business_models_still_resolve_under_variant_spellings():
    ok, _ = can_select_model("five-eyes-gov", "llama3.3:70b-instruct-q4_K_M")
    assert ok
    ok, _ = can_select_model("eu-regulated", "llama4:latest")
    assert not ok                                            # EU restriction follows the variant
    ok, why = can_select_model("unrestricted", "mystery-model:7b")
    assert ok and "check the maker's licence" in why


def test_restricted_families_are_documented_and_well_formed():
    data = json.loads((REPO / "data" / "model-catalog.json").read_text(encoding="utf-8"))
    fams = data["restrictedFamilies"]["families"]
    assert fams
    for f in fams:
        assert f["commercial_use"] == "non-commercial-only" and f["license_class"] in ("noncommercial", "research_only")
        assert f["licenseUrl"].startswith("https://") and f["license"].strip()
        assert f["ollamaFamilies"] or f["hfRepoPrefixes"]
        assert all(p == p.lower() for p in f["hfRepoPrefixes"])
    # a catalogued business-use family must never be listed as restricted
    business = {m["id"].partition(":")[0] for m in CATALOG if m["commercial_use"] != "non-commercial-only"}
    assert not business & {x for f in fams for x in f["ollamaFamilies"]}


# ------------------------------------------------------------------------------------------------ recommender
@pytest.mark.parametrize("pid", sorted(PROFILES))
def test_recommender_never_offers_a_model_whose_licence_conflicts(pid):
    prof = PROFILES[pid]
    for hw in HW_FIXTURES:
        res = recommend_models(hw=hw, policy_id=pid, active_cloud_providers=["anthropic", "gemini", "openai"])
        for slot, rec in res["recommendations"].items():
            offered = [rec] + rec["alternatives"]
            for o in offered:
                m = BY_ID[o["model_id"]]
                assert prof.meets_profile(m)[0], (pid, slot, o["model_id"])
                assert m["commercial_use"] != "non-commercial-only", (pid, slot, o["model_id"])
                assert m.get("recommend_by_default", True) is not False, (pid, slot, o["model_id"])
                # licence and plain note travel with every offered model (shown in the GUI)
                assert o["license"] == m["license"] and o["license_note"] == m["license_note"]
                assert o["commercial_use"] == m["commercial_use"] and o["license_url"] == m["licenseUrl"]


def test_extra_policies_apply_their_licence_gates_too():
    res = recommend_models(hw=HW_FIXTURES[4], policy_id="five-eyes-gov", extra_policy_ids=["eu-regulated"])
    ids = {o["model_id"] for r in res["recommendations"].values() for o in [r] + r["alternatives"]}
    assert ids and not ids & {"llama4:scout", "llama4:maverick", *NONCOMMERCIAL}


def test_recommender_ignores_noncommercial_models_even_when_installed():
    res = recommend_models(hw=HW_FIXTURES[3], policy_id="unrestricted",
                           installed_ollama_models=NONCOMMERCIAL + ["hermes3:70b"])
    ids = {o["model_id"] for r in res["recommendations"].values() for o in [r] + r["alternatives"]}
    assert not ids & set(NONCOMMERCIAL + ["hermes3:70b", "hermes3:8b"])


# ------------------------------------------------------------------------------------------------ GUI
def test_gui_shows_licence_and_plain_note_next_to_each_recommended_model():
    src = (REPO / "tools" / "gui_server.py").read_text(encoding="utf-8")
    fn = src[src.index("function renderWizardRecommendations("):]
    fn = fn[:fn.index("\nasync function triggerPullModel(")]
    lic_pos = fn.index('className = "wz-lic"')
    assert lic_pos < fn.index("const det = document.createElement(\"details\")"), \
        "licence line must be visible, not only under Technical details"
    assert "wzLicNote(" in fn and "cur.license" in fn
    assert re.search(r'"Commercial SaaS"', src) is None
    from axoltek import i18n
    for k in ("wz.lic_line", "wz.lic_note.allowed", "wz.lic_note.restricted", "wz.lic_note.non-commercial-only",
              "wz.lic_note.unverified"):
        assert k in i18n.CATALOG, k
        for lang in ("de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant"):
            loc = json.loads((REPO / "tools" / "axoltek" / "locales" / f"{lang}.json").read_text(encoding="utf-8"))
            assert loc.get(k, "").strip(), (lang, k)


LOCALES = ("de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant")
CONDITION_KEYS = ("wz.lic_restr.eu-domiciled-multimodal", "wz.lic_restr.other", "wz.lic_cond.user_threshold",
                  "wz.lic_cond.use_restricted", "wz.lic_cond.service_terms")


def test_workbench_slots_show_the_same_licence_information_as_the_wizard():
    src = (REPO / "tools" / "gui_server.py").read_text(encoding="utf-8")
    fn = src[src.index("function wbRenderSlot("):]
    fn = fn[:fn.index("\nfunction wbErrText(")]
    assert "wzLicNote(rec.commercial_use)" in fn and "wzLicConditions(rec)" in fn
    assert "wzLicence(rec.license)" in fn
    # no made-up licence label anywhere
    assert "js.wz_license_standard" not in src
    from axoltek import i18n
    assert "js.wz_license_standard" not in i18n.CATALOG


def test_every_catalogue_condition_has_a_localised_line_in_every_locale():
    src = (REPO / "tools" / "gui_server.py").read_text(encoding="utf-8")
    fn = src[src.index("function renderWizardRecommendations("):]
    fn = fn[:fn.index("\nasync function triggerPullModel(")]
    assert "wzLicConditions(cur)" in fn and "wz-lic-cond" in fn
    assert fn.index("wzLicConditions(cur)") < fn.index('const det = document.createElement("details")'), \
        "conditions must be visible, not only under Technical details"
    restrictions = {r for m in CATALOG for r in (m.get("license_restrictions") or [])}
    for r in restrictions:
        assert f'"{r}": ["wz.lic_restr.{r}"' in src, r
    from axoltek import i18n
    for k in CONDITION_KEYS:
        assert i18n.CATALOG.get(k, "").strip(), k
        for lang in LOCALES:
            loc = json.loads((REPO / "tools" / "axoltek" / "locales" / f"{lang}.json").read_text(encoding="utf-8"))
            v = loc.get(k, "").strip()
            assert v and v != i18n.CATALOG[k], (lang, k)       # translated, not an English copy


def test_recommendations_carry_the_machine_readable_restrictions():
    res = recommend_models(hw=HW_FIXTURES[4], policy_id="five-eyes-gov", active_cloud_providers=[])
    offered = [o for r in res["recommendations"].values() for o in [r] + r["alternatives"]]
    assert offered
    for o in offered:
        assert o["license_restrictions"] == list(BY_ID[o["model_id"]].get("license_restrictions") or [])
    assert any("eu-domiciled-multimodal" in o["license_restrictions"] for o in offered), \
        "Llama 4 should be offered on this tier-4 five-eyes fixture, carrying its EU restriction"
