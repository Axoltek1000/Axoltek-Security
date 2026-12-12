# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
import io
import json
import urllib.error
from unittest.mock import patch, MagicMock
import pytest

from axoltek.bootstrap.ollama_installer import (
    get_ollama_install_instruction,
    is_ollama_installed,
    pull_model_stream,
)


def test_get_ollama_install_instruction_windows():
    with patch("platform.system", return_value="Windows"):
        inst = get_ollama_install_instruction()
        assert inst["platform"] == "windows"
        assert "winget" in inst["command"]


def test_get_ollama_install_instruction_linux():
    with patch("platform.system", return_value="Linux"):
        inst = get_ollama_install_instruction()
        assert inst["platform"] == "linux"
        assert "curl" in inst["command"]


def test_get_ollama_install_instruction_macos():
    with patch("platform.system", return_value="Darwin"):
        inst = get_ollama_install_instruction()
        assert inst["platform"] == "macos"
        assert "brew" in inst["command"]


def test_is_ollama_installed():
    with patch("shutil.which", return_value="/usr/local/bin/ollama"):
        assert is_ollama_installed() is True

    with patch("shutil.which", return_value=None):
        assert is_ollama_installed() is False


def test_pull_model_stream_success():
    chunks = [
        json.dumps({"status": "pulling manifest"}).encode("utf-8") + b"\n",
        json.dumps({"status": "downloading", "completed": 500, "total": 1000}).encode("utf-8") + b"\n",
        json.dumps({"status": "verifying sha256"}).encode("utf-8") + b"\n",
        json.dumps({"status": "success"}).encode("utf-8") + b"\n",
    ]
    mock_resp = MagicMock()
    mock_resp.__iter__.return_value = chunks
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        events = list(pull_model_stream("qwen2.5-coder:7b"))
        assert len(events) == 4
        assert events[1]["percent"] == 50.0
        assert events[1]["completed"] == 500
        assert events[3]["done"] is True
        assert events[3]["status"] == "success"


def test_pull_model_stream_api_error():
    chunks = [
        json.dumps({"error": "model 'nonexistent-model' not found"}).encode("utf-8") + b"\n"
    ]
    mock_resp = MagicMock()
    mock_resp.__iter__.return_value = chunks
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        events = list(pull_model_stream("nonexistent-model"))
        assert len(events) == 1
        assert events[0]["done"] is True
        assert events[0]["error"] is not None
        assert "not found" in events[0]["error"]


def test_pull_model_stream_connection_error():
    with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("Connection refused")):
        events = list(pull_model_stream("any-model", base_url="http://127.0.0.1:99999"))
        assert len(events) == 1
        assert events[0]["done"] is True
        assert "Failed to connect" in (events[0]["error"] or "")

