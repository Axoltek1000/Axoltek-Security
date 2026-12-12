# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 0: the production provider factory never selects the mock; token counts are real when the
provider reports them."""

import io
import json

import pytest

from axoltek.llm import providers as prov
from axoltek.llm.base import LlmResponse
from axoltek.llm.mock import MockProvider
from axoltek.llm.ollama import OllamaProvider
from axoltek.llm.providers import (
    ProviderRefused,
    build_provider,
    model_producer_label,
    production_chain,
    response_token_usage,
)


@pytest.mark.parametrize("name", ["mock", "MOCK", " Mock "])
def test_production_factory_refuses_mock(name):
    with pytest.raises(ProviderRefused):
        build_provider(name, "mock-reasoner")


def test_mock_only_with_explicit_test_flag():
    p = build_provider("mock", "mock-reasoner", allow_test_providers=True)
    assert isinstance(p, MockProvider)


def test_no_environment_variable_can_enable_mock(monkeypatch):
    for var in ("ALLOW_MOCK", "LLM_PROVIDER", "TEST_MODE", "PYTEST_CURRENT_TEST"):
        monkeypatch.setenv(var, "mock")
    with pytest.raises(ProviderRefused):
        build_provider("mock", "x")


@pytest.mark.parametrize("name", ["", "evil", "http://x"])
def test_unknown_provider_refused(name):
    with pytest.raises(ProviderRefused):
        build_provider(name, "m")


def test_missing_model_refused():
    with pytest.raises(ProviderRefused):
        build_provider("ollama", "  ")


def test_real_providers_build_without_network():
    p = build_provider("ollama", "llama3.2:3b", base_url="http://127.0.0.1:1", timeout=1)
    assert isinstance(p, OllamaProvider) and p.base_url == "http://127.0.0.1:1"
    assert build_provider("claude-cli", "claude-code-cli").provider_name == "claude_cli"
    assert build_provider("anthropic", "some-model", api_key="k").provider_name == "anthropic"


def test_router_fallback_chain_drops_mock():
    from axoltek.bootstrap.profiler import HardwareProfile
    from axoltek.router.roles import ModelExecutionMode, ModelRole, RoleRouter
    prof = HardwareProfile(os_name="Windows", cpu_model="x", cpu_logical_cores=4, cpu_physical_cores=2,
                           ram_total_gb=16.0, ram_available_gb=8.0, disk_free_gb=50.0, gpus=[])
    router = RoleRouter(mode=ModelExecutionMode.LOCAL_ONLY, profile=prof)
    for role in ModelRole:
        chain = router.get_assignment(role).fallback_chain
        assert all(p != "mock" for p, _ in chain)          # Wave 1: no longer listed by the router ...
        assert all(p != "mock" for p, _ in production_chain(chain))  # ... and never used in production


def test_producer_labels():
    r = LlmResponse(text="x", model_id="llama3.2:3b", provider="ollama", model_digest="sha256:abc")
    assert model_producer_label(r) == "model:llama3.2:3b@sha256:abc"
    assert model_producer_label(LlmResponse(text="x", model_id="m", provider="ollama")) == "model:m@unknown"
    assert model_producer_label(MockProvider()).endswith("@test-only")


def test_token_usage_measured_flag():
    assert response_token_usage(LlmResponse(text="", input_tokens=10, output_tokens=5, tokens_measured=True)) == (15, True)
    assert response_token_usage(LlmResponse(text="", input_tokens=3, output_tokens=1)) == (4, False)
    assert MockProvider().generate("hello world").tokens_measured is False


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_ollama_reports_real_token_counts(monkeypatch):
    body = {"message": {"content": "ok"}, "prompt_eval_count": 42, "eval_count": 7}
    monkeypatch.setattr("urllib.request.OpenerDirector.open", lambda self, req, timeout=0: _Resp(json.dumps(body).encode()))
    r = OllamaProvider(model_id="m").generate("p")
    assert (r.input_tokens, r.output_tokens, r.tokens_measured) == (42, 7, True)


def test_ollama_estimate_is_flagged(monkeypatch):
    body = {"message": {"content": "ok"}}
    monkeypatch.setattr("urllib.request.OpenerDirector.open", lambda self, req, timeout=0: _Resp(json.dumps(body).encode()))
    assert OllamaProvider(model_id="m").generate("prompt").tokens_measured is False


def test_factory_module_has_no_env_lookup():
    import inspect
    src = inspect.getsource(prov)
    assert "os.environ" not in src and "getenv" not in src
