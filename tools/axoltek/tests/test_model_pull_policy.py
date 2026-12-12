# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Server-side jurisdiction enforcement on model download (/api/bootstrap/pull).

The GUI only offers compliant models, but the download must be re-checked server-side so the
selected jurisdiction/security policy holds even if the client is bypassed. These tests cover
axoltek.router.policy.can_pull_model and the allowModelPull profile flag.
"""
import pytest

from axoltek.router.policy import load_policy_profiles, can_pull_model, can_select_model


def test_allow_model_pull_flag_loaded():
    profiles = load_policy_profiles()
    # Air-gapped / zero-egress must forbid registry downloads; every other profile permits them.
    assert profiles["air-gapped-local-only"].allow_model_pull is False
    assert profiles["unrestricted"].allow_model_pull is True
    assert profiles["five-eyes-gov"].allow_model_pull is True
    assert profiles["eu-regulated"].allow_model_pull is True


def test_air_gapped_refuses_any_pull():
    # Even a compliant local open-weights model must not be downloaded under zero-egress.
    for mid in ("llama3.2:3b", "hermes3:8b", "nomic-embed-text:latest"):
        allowed, reason = can_pull_model("air-gapped-local-only", mid)
        assert not allowed
        assert "zero-egress" in reason.lower() or "forbids" in reason.lower()


def test_five_eyes_blocks_prc_models():
    for prc in ("deepseek-r1:8b", "qwen2.5-coder:7b"):
        allowed, reason = can_pull_model("five-eyes-gov", prc)
        assert not allowed
        assert "prohibited" in reason.lower()


def test_five_eyes_allows_compliant_models():
    for ok_model in ("hermes3:8b", "llama3.2:3b", "phi4:14b"):
        allowed, reason = can_pull_model("five-eyes-gov", ok_model)
        assert allowed, f"{ok_model} should be allowed under five-eyes: {reason}"


def test_restrictive_profile_refuses_unknown_model():
    # A model absent from the vetted catalog cannot have its origin verified, so restrictive
    # profiles must fail safe and refuse it.
    for pol in ("five-eyes-gov", "eu-regulated", "air-gapped-local-only"):
        allowed, reason = can_pull_model(pol, "mystery-model:7b")
        assert not allowed


def test_eu_regulated_requires_eu_tag():
    # DeepSeek lacks the eu-compliant tag → refused; Hermes carries it → allowed.
    blocked, _ = can_pull_model("eu-regulated", "deepseek-r1:8b")
    assert not blocked
    allowed, reason = can_pull_model("eu-regulated", "hermes3:8b")
    assert allowed, reason


def test_unrestricted_allows_prc_and_a_named_model_with_a_licence_warning():
    allowed_prc, _ = can_pull_model("unrestricted", "deepseek-r1:8b")
    assert allowed_prc
    # The default profile has no origin limits. A model the person names that is outside the catalogue has no
    # recorded licence: it is allowed, and the reason tells the person to check the maker's licence first.
    allowed_unknown, reason = can_pull_model("unrestricted", "some-other-model:latest")
    assert allowed_unknown and "licence" in reason and "check the maker's licence" in reason


def test_unknown_policy_id_is_denied():
    # P3 security: an unrecognised policy id must not crash AND must not fall back to the
    # unrestricted profile (fail closed).
    allowed, reason = can_pull_model("not-a-real-policy", "llama3.2:3b")
    assert not allowed and "Unknown AI policy" in reason


def test_five_eyes_blocks_prc_across_all_five_tiers_and_backends():
    prc_models = (
        "qwen2.5-coder:7b",
        "deepseek-r1:8b",
        "qwen2.5-coder:32b",
        "deepseek-r1:32b",
        "qwen2.5:72b",
        "deepseek-r1:70b",
        "qwen3:235b",
        "deepseek-r1:671b",
        "deepseek-v3:671b",
        "deepseek-ai/DeepSeek-R1",
    )
    for mid in prc_models:
        ok_pull, _ = can_pull_model("five-eyes-gov", mid)
        assert not ok_pull, f"{mid} pull must be blocked under five-eyes-gov"
        ok_sel, _ = can_select_model("five-eyes", mid, provider="openai_compat", endpoint_url="http://10.0.0.20:8000")
        assert not ok_sel, f"{mid} openai_compat selection must be blocked under five-eyes"


def test_five_eyes_and_eu_allow_allied_models_across_all_five_tiers():
    allied_models = (
        "llama3.2:3b",
        "hermes3:8b",
        "mistral-small3.1:24b",
        "gemma3:27b",
        "llama3.3:70b",
        "hermes3:70b",
        "nemotron:70b",
    )
    five_eyes_only = ("llama4:scout", "llama4:maverick")   # Llama 4 licence withholds rights from EU-based orgs
    for pol in ("five-eyes-gov", "five-eyes", "eu-regulated", "eu"):
        for mid in allied_models + (five_eyes_only if pol.startswith("five") else ()):
            ok_pull, reason = can_pull_model(pol, mid)
            assert ok_pull, f"{mid} pull failed under {pol}: {reason}"
            ok_sel, reason = can_select_model(pol, mid, provider="openai_compat", endpoint_url="http://10.0.0.20:8000")
            assert ok_sel, f"{mid} openai_compat failed under {pol}: {reason}"
