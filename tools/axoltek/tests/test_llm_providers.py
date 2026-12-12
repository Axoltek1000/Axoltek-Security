# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
import json
import urllib.error
from unittest.mock import patch, MagicMock
import pytest

from axoltek.llm.base import validate_json_schema, LlmResponse
from axoltek.llm.mock import MockProvider
from axoltek.llm.ollama import OllamaProvider
from axoltek.llm.cloud import AnthropicProvider, GeminiProvider, OpenAiProvider
from axoltek.llm.claude_cli import ClaudeCliProvider


TEST_SCHEMA = {
    "type": "object",
    "required": ["status", "confidence", "findings"],
    "properties": {
        "status": {"type": "string"},
        "confidence": {"type": "number"},
        "findings": {"type": "array"}
    }
}


def test_validate_json_schema_valid():
    data = {
        "status": "APPROVED",
        "confidence": 0.95,
        "findings": ["Port 443 open", "TLS 1.3 enabled"]
    }
    valid, err = validate_json_schema(data, TEST_SCHEMA)
    assert valid is True
    assert err is None


def test_validate_json_schema_missing_property():
    data = {
        "status": "APPROVED",
        "confidence": 0.95
    }
    valid, err = validate_json_schema(data, TEST_SCHEMA)
    assert valid is False
    assert err is not None
    assert "findings" in err.lower() or "missing" in err.lower()


def test_mock_provider_auto_synthesis():
    provider = MockProvider()
    resp = provider.generate(prompt="Analyze scan results", schema=TEST_SCHEMA)
    assert resp.is_valid is True
    assert resp.data is not None
    assert "status" in resp.data
    assert "confidence" in resp.data
    assert "findings" in resp.data
    assert len(provider.call_history) == 1


def test_mock_provider_canned_fenced_json():
    canned = """```json
{
  "status": "REJECTED",
  "confidence": 0.12,
  "findings": []
}
```"""
    provider = MockProvider(canned_responses=[canned])
    resp = provider.generate(prompt="Analyze target", schema=TEST_SCHEMA)
    assert resp.is_valid is True
    assert resp.data["status"] == "REJECTED"
    assert resp.data["confidence"] == 0.12


def test_mock_provider_invalid_json():
    canned = "Not valid json {"
    provider = MockProvider(canned_responses=[canned])
    resp = provider.generate(prompt="Analyze", schema=TEST_SCHEMA)
    assert resp.is_valid is False
    assert "Invalid JSON" in (resp.validation_error or "")


def test_ollama_provider_mocked_network():
    mock_body = {
        "message": {
            "role": "assistant",
            "content": json.dumps({"status": "SUCCESS", "confidence": 0.99, "findings": ["Host alive"]})
        },
        "prompt_eval_count": 15,
        "eval_count": 25
    }
    mock_resp = MagicMock()
    mock_resp.read.return_value = json.dumps(mock_body).encode("utf-8")
    mock_resp.__enter__.return_value = mock_resp

    # The provider reaches a loopback model server through its own no-proxy opener (never urlopen).
    with patch("urllib.request.OpenerDirector.open", return_value=mock_resp):
        provider = OllamaProvider(model_id="qwen2.5-coder:7b")
        resp = provider.generate(prompt="Scan analysis", schema=TEST_SCHEMA)
        assert resp.is_valid is True
        assert resp.data["status"] == "SUCCESS"
        assert resp.input_tokens == 15
        assert resp.output_tokens == 25


def test_ollama_provider_connection_failure():
    with patch("urllib.request.OpenerDirector.open", side_effect=urllib.error.URLError("Connection refused")):
        provider = OllamaProvider(base_url="http://127.0.0.1:99999")
        resp = provider.generate(prompt="Ping")
        assert resp.is_valid is False
        assert "Ollama request error" in (resp.validation_error or "")


def test_anthropic_provider_missing_key():
    with patch.dict("os.environ", {}, clear=True):
        provider = AnthropicProvider(api_key="")
        resp = provider.generate(prompt="Hello")
        assert resp.is_valid is False
        assert "not configured" in (resp.validation_error or "")


def test_gemini_provider_missing_key():
    with patch.dict("os.environ", {}, clear=True):
        provider = GeminiProvider(api_key="")
        resp = provider.generate(prompt="Hello")
        assert resp.is_valid is False
        assert "not configured" in (resp.validation_error or "")


def test_openai_provider_missing_key():
    with patch.dict("os.environ", {}, clear=True):
        provider = OpenAiProvider(api_key="")
        resp = provider.generate(prompt="Hello")
        assert resp.is_valid is False
        assert "not configured" in (resp.validation_error or "")


def test_claude_cli_provider_missing_binary():
    with patch("shutil.which", return_value=None):
        provider = ClaudeCliProvider()
        resp = provider.generate(prompt="Hello")
        assert resp.is_valid is False
        assert "not found on PATH" in (resp.validation_error or "")


def test_claude_cli_provider_success():
    with patch("shutil.which", return_value="/bin/claude"), patch("subprocess.run") as mock_run:
        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = json.dumps({"status": "CLI_OK", "confidence": 1.0, "findings": ["Verified"]})
        mock_run.return_value = mock_proc

        provider = ClaudeCliProvider()
        resp = provider.generate(prompt="Evaluate", schema=TEST_SCHEMA)
        assert resp.is_valid is True
        assert resp.data["status"] == "CLI_OK"

