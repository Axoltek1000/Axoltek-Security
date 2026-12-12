# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Unit tests for gui_server trust boundary and cloud-sync blocking endpoints."""

import json
import os
import tempfile
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest


def test_gui_server_trust_status(tmp_path: Path):
    from gui_server import OrchestratorHandler

    handler = OrchestratorHandler.__new__(OrchestratorHandler)
    handler.path = f"/api/trust/status?eng={tmp_path.as_posix()}"
    sent_data = {}

    def mock_send_json(data, code=200):
        nonlocal sent_data
        sent_data = data

    handler.send_json = mock_send_json
    handler.send_error = MagicMock()
    handler._guard = MagicMock(return_value=True)

    with patch("gui_server.resolve_eng_dir", return_value=str(tmp_path)):
        # Run do_GET logic
        handler.do_GET()

    assert sent_data.get("ok") is True
    assert "isCloudBlocked" in sent_data
    assert "hasOperatorKey" in sent_data
    assert "signaturesValid" in sent_data


def test_gui_server_cloud_sync_blocks_run(tmp_path: Path):
    from gui_server import OrchestratorHandler

    handler = OrchestratorHandler.__new__(OrchestratorHandler)
    handler.path = "/api/run-assessment"
    sent_data = {}
    sent_code = None

    def mock_send_json(data, code=200):
        nonlocal sent_data, sent_code
        sent_data = data
        sent_code = code

    handler.send_json = mock_send_json
    handler.send_error = MagicMock()
    handler._guard = MagicMock(return_value=True)
    handler.headers = {"Content-Type": "application/json", "Content-Length": "100"}

    # Mock payload pointing inside OneDrive without override
    payload = {
        "tier": 1,
        "engagementDir": str(tmp_path / "OneDrive" / "engagement"),
        "approverName": "Alice Auditor",
        "aiProvider": "none"
    }
    raw_body = json.dumps(payload).encode("utf-8")
    handler.rfile = MagicMock()
    handler.rfile.read = MagicMock(return_value=raw_body)
    handler.headers["Content-Length"] = str(len(raw_body))

    with patch("gui_server.resolve_eng_dir", return_value=payload["engagementDir"]), \
         patch("gui_server.cloud_sync_provider", return_value="OneDrive"):
        handler.do_POST()

    assert sent_code == 400
    assert sent_data.get("ok") is False
    assert sent_data.get("error") == "cloud_sync_blocked"
    assert "OneDrive" in sent_data.get("message", "")


def test_gui_server_init_keys_and_sign(tmp_path: Path, monkeypatch):
    import gui_server
    from gui_server import OrchestratorHandler
    # Never write a test key into the real ~/.axoltek/keys.
    monkeypatch.setattr(gui_server, "operator_keys_dir", lambda: str(tmp_path / "keys"))

    eng_dir = tmp_path / "engagement"
    eng_dir.mkdir()
    scope_file = eng_dir / "scope.json"
    scope_file.write_text('{"authorizedBy": "Auditor", "inScopeHosts": ["10.0.0.1"]}', encoding="utf-8")

    handler = OrchestratorHandler.__new__(OrchestratorHandler)
    handler.path = "/api/trust/init-keys"
    sent_data = {}

    def mock_send_json(data, code=200):
        nonlocal sent_data
        sent_data = data

    handler.send_json = mock_send_json
    handler.send_error = MagicMock()
    handler._guard = MagicMock(return_value=True)
    handler.headers = {"Content-Type": "application/json"}

    payload = {
        "engagementDir": str(eng_dir),
        "passphrase": "test-password-1234",
        "signerName": "Alice Auditor"
    }
    raw_body = json.dumps(payload).encode("utf-8")
    handler.rfile = MagicMock()
    handler.rfile.read = MagicMock(return_value=raw_body)
    handler.headers["Content-Length"] = str(len(raw_body))

    with patch("gui_server.resolve_eng_dir", return_value=str(eng_dir)):
        handler.do_POST()

    assert sent_data.get("ok") is True
    assert "fingerprint" in sent_data
    assert "scope.json" in sent_data.get("signedFiles", [])
    assert (eng_dir / "operator.pub").exists()
    assert (eng_dir / "scope.json.sig").exists()

