# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
import pytest
from axoltek.bootstrap.profiler import HardwareProfile, GpuDevice
from axoltek.router.policy import PolicyProfile, load_policy_profiles
from axoltek.router.recommender import load_model_catalog, recommend_models


def test_load_policy_profiles():
    profiles = load_policy_profiles()
    assert "unrestricted" in profiles
    assert "five-eyes-gov" in profiles
    assert "eu-regulated" in profiles
    assert "air-gapped-local-only" in profiles

    five_eyes = profiles["five-eyes-gov"]
    assert "PRC" in five_eyes.prohibited_origins
    assert "five-eyes-compliant" in five_eyes.required_tags

    air_gap = profiles["air-gapped-local-only"]
    assert air_gap.allowed_providers == ["ollama"]
    assert "open-weights" in air_gap.required_tags


def test_policy_profile_meets_profile():
    five_eyes = load_policy_profiles()["five-eyes-gov"]
    air_gap = load_policy_profiles()["air-gapped-local-only"]

    # Model with PRC origin (e.g. DeepSeek or Qwen)
    prc_model = {
        "id": "qwen2.5-coder:7b",
        "provider": "ollama",
        "origin": "PRC",
        "policyTags": ["open-weights", "prc-origin"]
    }
    ok, reason = five_eyes.meets_profile(prc_model)
    assert not ok
    assert "prohibited" in reason.lower()

    # Model with USA origin and five-eyes-compliant tag (e.g. Hermes 3)
    usa_model = {
        "id": "hermes3:8b",
        "provider": "ollama",
        "origin": "USA",
        "policyTags": ["open-weights", "five-eyes-compliant"],
        "commercial_use": "restricted",
    }
    ok, reason = five_eyes.meets_profile(usa_model)
    assert ok
    assert reason == "Meets selected policy (self-assessed)"

    # Cloud model under air-gap policy
    cloud_model = {
        "id": "claude-3-7-sonnet",
        "provider": "anthropic",
        "origin": "USA",
        "policyTags": ["cloud-frontier", "five-eyes-compliant", "open-weights"]
    }
    ok, reason = air_gap.meets_profile(cloud_model)
    assert not ok
    assert "not permitted by policy" in reason.lower()


def test_policy_profile_endpoint_allowlist():
    air_gap = load_policy_profiles()["air-gapped-local-only"]
    assert air_gap.is_endpoint_allowed("http://127.0.0.1:11434")
    assert air_gap.is_endpoint_allowed("http://localhost:11434/api/tags")
    assert not air_gap.is_endpoint_allowed("https://api.anthropic.com/v1/messages")
    assert not air_gap.is_endpoint_allowed("https://generativelanguage.googleapis.com")


def test_load_model_catalog():
    catalog = load_model_catalog()
    assert len(catalog) >= 5
    ids = [m["id"] for m in catalog]
    assert "qwen2.5-coder:7b" in ids
    assert "deepseek-r1:8b" in ids
    assert "hermes3:8b" in ids


def test_recommend_models_five_eyes():
    hw = HardwareProfile(
        os_name="Windows",
        cpu_model="Core i7",
        cpu_physical_cores=8,
        cpu_logical_cores=16,
        ram_total_gb=32.0,
        ram_available_gb=24.0,
        disk_free_gb=100.0,
        gpus=[GpuDevice(name="RTX 4080", vendor="NVIDIA", vram_gb=16.0)],
        hardware_tier="TIER_A_DEDICATED_GPU"
    )

    recs = recommend_models(
        hw=hw,
        policy_id="five-eyes-gov",
        installed_ollama_models=["hermes3:8b", "qwen2.5-coder:7b"]
    )
    
    # Reasoner or scripter should NOT be qwen or deepseek under five-eyes
    assert "recommendations" in recs
    for role, rec in recs["recommendations"].items():
        assert rec["origin"] != "PRC"


def test_recommend_models_air_gapped():
    hw = HardwareProfile(
        os_name="Linux",
        cpu_model="Ryzen 7",
        cpu_physical_cores=8,
        cpu_logical_cores=16,
        ram_total_gb=16.0,
        ram_available_gb=12.0,
        disk_free_gb=50.0,
        gpus=[],
        hardware_tier="TIER_B_HIGH_RAM_CPU"
    )

    recs = recommend_models(
        hw=hw,
        policy_id="air-gapped-local-only",
        active_cloud_providers=["anthropic", "openai", "gemini"]
    )

    # Every recommended model must be local ollama provider
    assert "recommendations" in recs
    for role, rec in recs["recommendations"].items():
        assert rec["provider"] == "ollama"
