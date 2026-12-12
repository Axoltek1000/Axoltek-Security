# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Unit tests for gui_server HITL Queue & Router Info endpoints (Phase P3)."""

import json
import time
from pathlib import Path
from unittest.mock import patch, MagicMock
import pytest


def test_gui_server_router_info():
    from gui_server import OrchestratorHandler

    handler = OrchestratorHandler.__new__(OrchestratorHandler)
    handler.path = "/api/router/info"
    sent_data = {}

    def mock_send_json(data, code=200):
        nonlocal sent_data
        sent_data = data

    handler.send_json = mock_send_json
    handler.send_error = MagicMock()
    handler._guard = MagicMock(return_value=True)

    handler.do_GET()

    assert sent_data.get("ok") is True
    assert "modes" in sent_data
    assert "local_only" in sent_data["modes"]
    assert "hybrid" in sent_data["modes"]
    assert "subscriptions" in sent_data


def test_gui_server_hitl_queue_lifecycle(tmp_path: Path, monkeypatch):
    import gui_server
    from gui_server import OrchestratorHandler, PENDING_HITL_PROPOSALS
    # Wave 0: decisions are recorded in the folder the SERVER resolves (never the proposal's eng_dir).
    monkeypatch.setattr(gui_server, "hitl_engagement_dir", lambda: str(tmp_path))

    handler = OrchestratorHandler.__new__(OrchestratorHandler)
    sent_data = {}
    sent_code = 200

    def mock_send_json(data, code=200):
        nonlocal sent_data, sent_code
        sent_data = data
        sent_code = code

    handler.send_json = mock_send_json
    handler.send_error = MagicMock()
    handler._guard = MagicMock(return_value=True)
    handler.headers = {"Content-Type": "application/json"}

    # 1. Submit proposal
    handler.path = "/api/hitl/submit-proposal"
    proposal = {
        "id": "PROP-TEST-001",
        "tool": "Invoke-Tier2And3Validation.ps1",
        "target": "10.50.20.10",
        "tier": 2,
        "risk_class": "R2",
        "rationale": "Audit SMB credentials on domain member",
        "eng_dir": str(tmp_path)
    }

    raw_body = json.dumps(proposal).encode("utf-8")
    handler.rfile = MagicMock()
    handler.rfile.read = MagicMock(return_value=raw_body)
    handler.headers["Content-Length"] = str(len(raw_body))
    handler.do_POST()

    assert sent_data.get("ok") is True
    assert sent_data.get("proposalId") == "PROP-TEST-001"

    # 2. Query pending queue
    handler.path = "/api/hitl/pending"
    handler.do_GET()

    assert sent_data.get("ok") is True
    pending = sent_data.get("pending", [])
    assert len(pending) >= 1
    p0 = [p for p in pending if p["id"] == "PROP-TEST-001"][0]
    assert p0["target"] == "10.50.20.10"
    assert p0["expires_in_sec"] > 250.0
    assert "operator_advisory" not in sent_data and sent_data.get("recordsToName")

    # 3. Approve proposal
    handler.path = "/api/hitl/decision"
    decision_payload = {
        "proposalId": "PROP-TEST-001",
        "decision": "APPROVE",
        "operator": "Security Lead"
    }

    raw_dec = json.dumps(decision_payload).encode("utf-8")
    handler.rfile.read = MagicMock(return_value=raw_dec)
    handler.headers["Content-Length"] = str(len(raw_dec))
    handler.do_POST()

    assert sent_data.get("ok") is True
    assert sent_data.get("decision") == "APPROVE"

    # 4. Verify queue is now empty
    handler.path = "/api/hitl/pending"
    handler.do_GET()
    pending_after = sent_data.get("pending", [])
    assert all(p["id"] != "PROP-TEST-001" for p in pending_after)


@pytest.fixture(autouse=True)
def _legacy_in_memory_hitl(monkeypatch):
    """These tests cover the older in-memory approval list (the fallback while the Wave 3 file-based queue,
    axoltek.swarm.hitl_queue, is not installed). The queue path itself is covered by test_wave3_gui_console."""
    import gui_server as _gs
    real = _gs.swarm_module
    monkeypatch.setattr(_gs, "swarm_module", lambda name: None if name == "hitl_queue" else real(name))
