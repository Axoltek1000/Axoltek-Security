# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""LLM provider adapters and redaction helpers used by AI synthesis (off by default)."""
from axoltek.llm.base import LlmProvider, LlmResponse, validate_json_schema
from axoltek.llm.mock import MockProvider
from axoltek.llm.ollama import OllamaProvider
from axoltek.llm.openai_compat import (
    OpenAiCompatProvider,
    list_openai_compat_models,
    probe_openai_compat_cluster,
    validate_onprem_endpoint,
)
from axoltek.llm.cloud import AnthropicProvider, GeminiProvider, OpenAiProvider
from axoltek.llm.claude_cli import ClaudeCliProvider
from axoltek.llm.redaction import RedactionEngine, fence_untrusted_data, sanitize_error_text
from axoltek.llm.providers import ProviderRefused, build_provider, model_producer_label, production_chain

__all__ = [
    "LlmProvider",
    "LlmResponse",
    "validate_json_schema",
    "MockProvider",
    "OllamaProvider",
    "OpenAiCompatProvider",
    "validate_onprem_endpoint",
    "probe_openai_compat_cluster",
    "list_openai_compat_models",
    "AnthropicProvider",
    "GeminiProvider",
    "OpenAiProvider",
    "ClaudeCliProvider",
    "RedactionEngine",
    "fence_untrusted_data",
    "sanitize_error_text",
    "ProviderRefused",
    "build_provider",
    "model_producer_label",
    "production_chain",
]

