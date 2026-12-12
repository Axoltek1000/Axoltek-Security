# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Production LLM provider factory (Wave 0).

``build_provider`` is the one place production code turns a ``(provider, model)`` pair into a
provider object. It REFUSES the ``mock`` provider: a mock answer must never be mistaken for a real
model's in a real run (it would look like AI judgement while being canned text).

Tests can still use the mock in two ways, neither involving an environment variable:

* construct ``axoltek.llm.mock.MockProvider`` directly, or
* call ``build_provider("mock", ..., allow_test_providers=True)`` (an explicit, test-only keyword).

``production_chain`` removes test-only providers from a router fallback chain. Since Wave 1
``router/roles.py`` no longer lists ``mock`` at all; the filter stays as a second line of defence for
chains that come from elsewhere (settings files, older engagements). The adaptive defence swarm builds
providers only through these two functions (``axoltek.swarm.providers``).
"""

from __future__ import annotations

from typing import Any, List, Optional, Sequence, Tuple

from axoltek.llm.base import LlmProvider, LlmResponse

#: Providers a real run may use.
PRODUCTION_PROVIDERS = ("ollama", "openai_compat", "anthropic", "openai", "gemini", "claude_cli")
#: Providers that exist only for tests (Wave 2 adds the scripted, replay and adversarial mocks of
#: ``axoltek.llm.scripted`` / ``replay`` / ``adversarial``; tests construct those directly).
TEST_ONLY_PROVIDERS = ("mock", "scripted", "replay", "adversarial")
_ALIASES = {
    "claude-cli": "claude_cli",
    "openai-compat": "openai_compat",
    "vllm": "openai_compat",
    "sglang": "openai_compat",
    "llamacpp": "openai_compat",
    "llama.cpp": "openai_compat",
}


class ProviderRefused(ValueError):
    """The requested provider may not be used here (unknown, or test-only in production)."""


def normalize_provider_name(name: Any) -> str:
    n = str(name or "").strip().lower()
    return _ALIASES.get(n, n)


def is_test_only_provider(name: Any) -> bool:
    return normalize_provider_name(name) in TEST_ONLY_PROVIDERS


def build_provider(
    provider: str,
    model_id: str,
    *,
    base_url: Optional[str] = None,
    timeout: Optional[float] = None,
    api_key: Optional[str] = None,
    allow_test_providers: bool = False,
) -> LlmProvider:
    """Create a provider. Raises :class:`ProviderRefused` for ``mock`` (unless the test-only keyword
    ``allow_test_providers=True`` is passed) and for unknown provider names."""
    name = normalize_provider_name(provider)
    if name in TEST_ONLY_PROVIDERS:
        if not allow_test_providers or name != "mock":
            raise ProviderRefused(
                f"Provider '{name}' is for tests only and is never used in a real run."
            )
        from axoltek.llm.mock import MockProvider
        return MockProvider(model_id=model_id or "mock-model")
    if name not in PRODUCTION_PROVIDERS:
        raise ProviderRefused(f"Unknown AI provider '{provider}'.")
    if not model_id or not str(model_id).strip():
        raise ProviderRefused("No model name was given.")
    kw: dict = {}
    if timeout is not None:
        kw["timeout"] = float(timeout)
    if name == "ollama":
        from axoltek.llm.ollama import OllamaProvider
        if base_url:
            kw["base_url"] = base_url
        return OllamaProvider(model_id=model_id, **kw)
    if name == "openai_compat":
        from axoltek.llm.openai_compat import OpenAiCompatProvider
        if base_url:
            kw["base_url"] = base_url
        if api_key:
            kw["api_key"] = api_key
        return OpenAiCompatProvider(model_id=model_id, **kw)
    if name == "claude_cli":
        from axoltek.llm.claude_cli import ClaudeCliProvider
        return ClaudeCliProvider(model_id=model_id, **kw)
    from axoltek.llm.cloud import AnthropicProvider, GeminiProvider, OpenAiProvider
    cls = {"anthropic": AnthropicProvider, "openai": OpenAiProvider, "gemini": GeminiProvider}[name]
    if api_key:
        kw["api_key"] = api_key
    return cls(model_id=model_id, **kw)


def production_chain(chain: Sequence[Tuple[str, str]]) -> List[Tuple[str, str]]:
    """Drop test-only (mock) entries from a ``[(provider, model), ...]`` fallback chain."""
    return [(p, m) for (p, m) in chain if not is_test_only_provider(p)]


def model_producer_label(source: Any) -> str:
    """``model:<name>@<digest>`` for an LlmResponse or LlmProvider (digest ``unknown`` if not reported).

    Mock output is labelled ``model:mock:<name>@test-only`` so it can never pass for a real model.
    """
    model = str(getattr(source, "model_id", "") or "unknown")
    provider = str(getattr(source, "provider", "") or getattr(source, "provider_name", "") or "")
    digest = str(getattr(source, "model_digest", "") or "") or "unknown"
    if is_test_only_provider(provider):
        name = normalize_provider_name(provider)
        return f"model:{'mock' if name == 'mock' else 'test-' + name}:{model}@test-only"
    return f"model:{model}@{digest}"


def response_token_usage(resp: LlmResponse) -> Tuple[int, bool]:
    """``(tokens, measured)`` for a response: provider-reported counts when available, else the
    length estimate (``measured=False``)."""
    try:
        total = max(0, int(resp.input_tokens or 0)) + max(0, int(resp.output_tokens or 0))
    except (TypeError, ValueError):
        total = 0
    return total, bool(getattr(resp, "tokens_measured", False))
