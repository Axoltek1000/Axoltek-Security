# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Recommender fail-closed rules: no cluster / Tier 4 without a validated endpoint, never select an unfit candidate
or an inactive cloud provider (slot left empty with a reason), open-weight-only slots, and multi-policy enforcement."""

from __future__ import annotations

import json
from typing import Any, Dict, List

import pytest

from axoltek.bootstrap.profiler import GpuDevice, HardwareProfile
from axoltek.router.policy import can_select_model
from axoltek.router.recommender import OPEN_WEIGHT_ONLY_SLOTS, recommend_models


def _hw(gpus: List[GpuDevice], ram: float = 16.0, **kw: Any) -> HardwareProfile:
    return HardwareProfile(os_name="Linux", cpu_model="x", cpu_logical_cores=8, cpu_physical_cores=4,
                           ram_total_gb=ram, ram_available_gb=ram * 0.6, disk_free_gb=100.0, gpus=gpus, **kw)


def _model(mid: str, provider: str = "ollama", **kw: Any) -> Dict[str, Any]:
    base = {
        "id": mid, "name": mid, "provider": provider, "origin": "USA", "license": "test",
        "commercial_use": "allowed",
        "roles": ["reasoner", "scripter", "security-specialist"], "capabilityTier": 0,
        "latencyClass": "balanced", "minVramGb": 4.0, "minRamGb": 8.0,
        "policyTags": ["open-weights", "five-eyes-aligned", "eu-aligned"],
        "supportedBackends": ["ollama", "openai_compat"] if provider == "ollama" else [provider],
    }
    base.update(kw)
    return base


def _catalog(tmp_path, models: List[Dict[str, Any]]) -> str:
    p = tmp_path / "catalog.json"
    p.write_text(json.dumps({"models": models}), encoding="utf-8")
    return str(p)


def test_cluster_models_without_endpoint_never_activate_tier4():
    hw = _hw([], ram=16.0)
    res = recommend_models(hw=hw, policy_id="five-eyes-gov", cluster_models=["llama4:maverick"])
    assert res["cluster_active"] is False and res["cluster_endpoint"] is None
    assert res["model_tier"] == 0
    assert all(r["provider"] != "openai_compat" for r in res["recommendations"].values())


def test_cluster_verified_flag_without_endpoint_does_not_promote():
    hw = _hw([], ram=16.0, cluster_verified=True)
    assert hw.model_tier == 4                       # the raw profile claims Tier 4 ...
    res = recommend_models(hw=hw, policy_id="unrestricted")
    assert res["cluster_active"] is False           # ... but without an endpoint the recommender refuses it
    assert res["model_tier"] == 0
    assert all(r["provider"] != "openai_compat" for r in res["recommendations"].values())


def test_validated_endpoint_activates_cluster():
    res = recommend_models(hw=_hw([]), policy_id="five-eyes-gov", cluster_endpoint="http://10.20.0.15:8000",
                           cluster_models=["meta-llama/Llama-4-Maverick-17B-128E-Instruct"])
    assert res["cluster_active"] is True and res["model_tier"] == 4
    assert res["recommendations"]["deep_reasoner"]["provider"] == "openai_compat"


def test_cgnat_cluster_endpoint_needs_explicit_opt_in():
    kw = dict(hw=_hw([]), policy_id="unrestricted", cluster_endpoint="http://100.100.1.2:8000",
              cluster_models=["llama4:maverick"])
    assert recommend_models(**kw)["cluster_active"] is False
    assert recommend_models(allow_cgnat=True, **kw)["cluster_active"] is True


def test_unfit_candidate_is_never_selected(tmp_path):
    cat = _catalog(tmp_path, [_model("huge:405b", capabilityTier=4, minVramGb=400.0, minRamGb=512.0,
                                     roles=["reasoner", "security-specialist", "scripter", "embedder"])])
    res = recommend_models(hw=_hw([GpuDevice("RTX 4060", "NVIDIA", 8.0)]), policy_id="unrestricted", catalog_path=cat)
    assert res["recommendations"] == {}
    assert set(res["unfilled_slots"]) >= {"reasoner", "deep_reasoner", "fast_triage"}
    assert "fits" in res["unfilled_slots"]["reasoner"]


def test_inactive_cloud_provider_is_never_selected_and_cloud_never_fills_open_weight_slots(tmp_path):
    cloud = _model("cloud-frontier", provider="anthropic", capabilityTier=4,
                   policyTags=["cloud-managed", "five-eyes-aligned", "eu-aligned"])
    cat = _catalog(tmp_path, [cloud])
    off = recommend_models(hw=_hw([]), policy_id="unrestricted", catalog_path=cat)
    assert off["recommendations"] == {}
    on = recommend_models(hw=_hw([]), policy_id="unrestricted", catalog_path=cat,
                          active_cloud_providers=["anthropic"])
    assert on["recommendations"]["reasoner"]["provider"] == "anthropic"
    for slot in OPEN_WEIGHT_ONLY_SLOTS:
        assert slot not in on["recommendations"]
        assert slot in on["unfilled_slots"]


def test_extra_policies_are_all_enforced():
    hw = _hw([GpuDevice("H100", "NVIDIA", 80.0)] * 8, ram=1024.0)
    res = recommend_models(hw=hw, policy_id="unrestricted", extra_policy_ids=["five-eyes-gov", "eu-regulated"])
    assert res["enforced_policies"] == ["unrestricted", "five-eyes-gov", "eu-regulated"]
    assert res["recommendations"], "expected at least one allowed model"
    for rec in res["recommendations"].values():
        assert rec["origin"] != "PRC"
        for pid in ("five-eyes-gov", "eu-regulated"):
            assert can_select_model(pid, rec["model_id"], provider=rec["provider"])[0], (pid, rec["model_id"])


def test_unknown_extra_policy_fails_closed():
    res = recommend_models(hw=_hw([]), policy_id="unrestricted", extra_policy_ids=["made-up"])
    assert res["recommendations"] == {} and "made-up" in res["error"]


@pytest.mark.parametrize("policy_id", ["unrestricted", "five-eyes-gov", "eu-regulated", "air-gapped-local-only"])
def test_every_selection_fits_the_hardware(policy_id):
    hw = _hw([GpuDevice("RTX 4090", "NVIDIA", 24.0)], ram=64.0)
    res = recommend_models(hw=hw, policy_id=policy_id)
    for slot, rec in res["recommendations"].items():
        assert rec["min_vram_gb"] <= hw.effective_vram_gb or rec["capability_tier"] == 0, (slot, rec)
        if slot in OPEN_WEIGHT_ONLY_SLOTS:
            assert rec["provider"] in ("ollama", "openai_compat")
