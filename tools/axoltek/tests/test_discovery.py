# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
import os
import json
import subprocess
from unittest.mock import patch, MagicMock
import pytest

from axoltek.bootstrap.discovery import (
    ProviderStatus,
    probe_ollama,
    probe_claude,
    probe_gemini,
    probe_openai,
    discover_all_providers,
)


def test_probe_ollama_offline():
    with patch("shutil.which", return_value=None), patch("urllib.request.urlopen", side_effect=Exception("Connection refused")):
        status = probe_ollama("http://127.0.0.1:99999")
        assert status.provider == "ollama"
        assert not status.installed
        assert not status.active
        assert not status.verified
        assert status.badge in ("OFFLINE", "INSTALLED")
        assert "not running" in status.details.lower() or "binary on path" in status.details.lower()


def test_probe_ollama_online():
    mock_response = MagicMock()
    mock_response.status = 200
    mock_response.read.return_value = json.dumps({
        "models": [
            {"name": "qwen2.5-coder:7b"},
            {"name": "deepseek-r1:8b"}
        ]
    }).encode("utf-8")
    mock_response.__enter__.return_value = mock_response

    with patch("shutil.which", return_value="/usr/local/bin/ollama"), patch("urllib.request.urlopen", return_value=mock_response):
        status = probe_ollama("http://127.0.0.1:11434")
        assert status.installed
        assert status.active
        assert status.verified
        assert status.badge == "VERIFIED LOCAL"
        assert len(status.models) == 2
        assert "qwen2.5-coder:7b" in status.models


def test_probe_claude_cli_verified():
    with patch("shutil.which", return_value="/usr/local/bin/claude"), \
         patch("os.path.exists", return_value=True), \
         patch("subprocess.run") as mock_run, \
         patch.dict(os.environ, {}, clear=True):
        
        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = "Claude Code 2.1.168\n"
        mock_run.return_value = mock_proc

        status = probe_claude()
        assert status.installed
        assert status.active
        assert status.verified
        assert status.auth_type == "cli_session"
        assert status.badge == "CLI VERIFIED"
        assert "2.1.168" in status.details


def test_probe_claude_api_key():
    with patch("shutil.which", return_value=None), \
         patch("os.path.exists", return_value=False), \
         patch.dict(os.environ, {"ANTHROPIC_API_KEY": "sk-ant-api03-abcdefghijklmnopqrstuvwxyz12345"}):
        
        status = probe_claude()
        assert status.active
        assert status.verified
        assert status.auth_type == "api_key"
        assert status.badge == "KEY FORMAT OK" and status.code == "key_format_ok"


def test_probe_gemini_gcloud():
    with patch("shutil.which", return_value="/usr/bin/gcloud"), \
         patch("subprocess.run") as mock_run, \
         patch.dict(os.environ, {}, clear=True):
        
        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = "engineer@example.com\n"
        mock_run.return_value = mock_proc

        status = probe_gemini()
        assert status.installed
        assert status.active
        assert status.verified
        assert status.auth_type == "gcloud_adc"
        assert status.badge == "GCLOUD VERIFIED"
        assert "engineer@example.com" in status.details


def test_probe_gemini_api_key():
    with patch("shutil.which", return_value=None), \
         patch.dict(os.environ, {"GEMINI_API_KEY": "AIzaSyDummyValidGeminiApiKeyForTesting39CharsLong"}):
        
        status = probe_gemini()
        assert status.active
        assert status.verified
        assert status.auth_type == "api_key"
        assert status.badge == "KEY FORMAT OK" and status.code == "key_format_ok"


def test_probe_openai_key():
    with patch.dict(os.environ, {"OPENAI_API_KEY": "sk-proj-DummyOpenAiKeyForTestingFormatAtLeast20Chars"}):
        status = probe_openai()
        assert status.installed
        assert status.active
        assert status.verified
        assert status.auth_type == "api_key"
        assert status.badge == "KEY FORMAT OK" and status.code == "key_format_ok"


def test_discover_all_providers():
    with patch("axoltek.bootstrap.discovery.probe_ollama") as m_ol, \
         patch("axoltek.bootstrap.discovery.probe_claude") as m_cl, \
         patch("axoltek.bootstrap.discovery.probe_gemini") as m_ge, \
         patch("axoltek.bootstrap.discovery.probe_openai") as m_op:
        
        m_ol.return_value = ProviderStatus(provider="ollama", verified=True)
        m_cl.return_value = ProviderStatus(provider="claude", verified=True)
        m_ge.return_value = ProviderStatus(provider="gemini", verified=False)
        m_op.return_value = ProviderStatus(provider="openai", verified=False)

        res = discover_all_providers()
        assert "ollama" in res
        assert "claude" in res
        assert res["ollama"]["verified"] is True
        assert res["gemini"]["verified"] is False

